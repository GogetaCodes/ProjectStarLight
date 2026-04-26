"""REM-015 \u2014 OOD-aware dynamic ensemble re-weighting tests.

Verifies:
  1. In-distribution flow (is_ood=False) keeps the static
     35/20/15/15/15 weight map unchanged.
  2. OOD flow (is_ood=True) shifts the classifier arm down by 15pp and
     the anomaly arm up by 15pp \u2014 the documented direction of REM-015's
     dynamic re-weighter.
  3. The per-arm shift is bounded by ``_OOD_MAX_SHIFT_PP`` (15pp), so
     accidentally setting an aggressive delta in ``_OOD_WEIGHT_DELTAS``
     cannot starve a downstream arm.
  4. When the anomaly engine is disabled (legacy artefact / pre-REM-015
     load), the absent ``is_ood`` field is treated as False and the
     scoring path falls back to the static weights without raising.
  5. Signature, behavioural, and payload arms are *never* discounted by
     the OOD re-weighter \u2014 they are distribution-agnostic by design and
     REM-015 must not penalise them when the XGBoost arm is OOD.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

BACKEND_ROOT = Path(__file__).resolve().parents[3] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

# torch is required by model_manager at import time.
torch = pytest.importorskip("torch")

from ml.model_manager import MLModelManager  # noqa: E402


def _bare_manager() -> MLModelManager:
    """Construct a manager bypassing __init__'s side effects (no model load)."""
    return MLModelManager.__new__(MLModelManager)


class TestResolveEnsembleWeights:
    def test_in_distribution_returns_static_weights(self):
        mgr = _bare_manager()
        w = mgr._resolve_ensemble_weights(is_ood=False)

        assert w == MLModelManager._STATIC_ENSEMBLE_WEIGHTS
        # Static weights must already sum to 1.0 by construction.
        assert sum(w.values()) == pytest.approx(1.0, abs=1e-9)

    def test_ood_shifts_classifier_to_anomaly(self):
        mgr = _bare_manager()
        w = mgr._resolve_ensemble_weights(is_ood=True)

        # Classifier shifted -15pp (35 \u2192 20), anomaly +15pp (15 \u2192 30).
        # After re-normalisation deltas sum to 0 so totals are preserved.
        assert w["classification"] == pytest.approx(0.20, abs=1e-9)
        assert w["anomaly"] == pytest.approx(0.30, abs=1e-9)
        # Untouched arms preserve their static weight (re-normalisation is
        # a no-op when deltas sum to zero).
        for arm in ("payload", "behavioral", "signature"):
            assert w[arm] == pytest.approx(
                MLModelManager._STATIC_ENSEMBLE_WEIGHTS[arm], abs=1e-9
            )
        assert sum(w.values()) == pytest.approx(1.0, abs=1e-9)

    def test_ood_shift_is_bounded_at_15pp(self, monkeypatch):
        """A future tuning that sets a delta > 15pp must still be clamped."""
        mgr = _bare_manager()
        # Pretend someone set an aggressive -50pp shift on classifier.
        monkeypatch.setattr(
            MLModelManager, "_OOD_WEIGHT_DELTAS",
            {"classification": -0.50, "anomaly": +0.50},
        )

        w = mgr._resolve_ensemble_weights(is_ood=True)

        # Per-arm delta must be clamped to 15pp before re-normalisation.
        # Pre-norm: classifier=0.20 (35-15), anomaly=0.30 (15+15) \u2014 deltas
        # sum to zero so re-normalisation is a no-op.
        assert w["classification"] == pytest.approx(0.20, abs=1e-9)
        assert w["anomaly"] == pytest.approx(0.30, abs=1e-9)


class TestEnsembleThreatScore:
    def _full_score_block(self, *, is_ood: bool):
        """Synthetic score block where each arm reports the same value (0.8).

        With identical per-arm values the weighted average equals 0.8
        regardless of weights \u2014 useful for exercising the re-weighter
        without confounding the assertion with score variance. To detect
        the OOD shift we vary the *classifier* score and verify the
        ensemble moves in the documented direction.
        """
        return {
            "anomaly": {
                "ensemble_score": 0.8,
                "is_anomalous": True,
                "confidence": 0.9,
                "is_ood": is_ood,
            },
            "classification": {
                "predicted_class": "DENIAL_OF_SERVICE",
                "confidence": 0.2,  # weak threat signal
            },
            "payload": {"malicious_probability": 0.8},
            "behavioral": {"overall_risk": 0.8},
            "signature": {"signature_score": 0.8},
        }

    def test_in_distribution_uses_static_weights(self):
        mgr = _bare_manager()
        scores = self._full_score_block(is_ood=False)

        ensemble = mgr._ensemble_threat_score(scores)

        # Static weights: 0.15*0.8 + 0.35*0.2 + 0.20*0.8 + 0.15*0.8 + 0.15*0.8
        # = 0.12 + 0.07 + 0.16 + 0.12 + 0.12 = 0.59
        assert ensemble == pytest.approx(0.59, abs=1e-9)

    def test_ood_increases_ensemble_when_classifier_is_weak(self):
        """OOD must shift weight off the under-confident classifier and onto
        the (high-scoring) anomaly arm — the ensemble should rise."""
        mgr = _bare_manager()
        scores = self._full_score_block(is_ood=True)

        ensemble = mgr._ensemble_threat_score(scores)

        # OOD weights: anomaly 0.30 / classification 0.20 / others unchanged.
        # = 0.30*0.8 + 0.20*0.2 + 0.20*0.8 + 0.15*0.8 + 0.15*0.8
        # = 0.24 + 0.04 + 0.16 + 0.12 + 0.12 = 0.68
        assert ensemble == pytest.approx(0.68, abs=1e-9)
        # And it must be strictly greater than the in-distribution result \u2014
        # this is the load-bearing behavioural assertion of REM-015.
        in_dist = mgr._ensemble_threat_score(self._full_score_block(is_ood=False))
        assert ensemble > in_dist

    def test_missing_anomaly_arm_does_not_raise(self):
        """Legacy artefacts predating REM-015 produce no is_ood field. The
        absent anomaly block must be treated as in-distribution and the
        scoring path must complete without raising."""
        mgr = _bare_manager()
        scores = {
            # No 'anomaly' key at all (engine disabled by schema guard).
            "classification": {"predicted_class": "BENIGN", "confidence": 0.9},
            "payload": {"malicious_probability": 0.1},
            "behavioral": {"overall_risk": 0.0},
            "signature": {"signature_score": 0.0},
        }

        # Must not raise.
        ensemble = mgr._ensemble_threat_score(scores)
        assert 0.0 <= ensemble <= 1.0

    def test_signature_and_behavioral_weights_unchanged_under_ood(self):
        """REM-015 spec: distribution-agnostic arms (signature / behavioural
        / payload) must retain their static weight even when the anomaly
        engine reports OOD."""
        mgr = _bare_manager()
        w_id = mgr._resolve_ensemble_weights(is_ood=False)
        w_ood = mgr._resolve_ensemble_weights(is_ood=True)

        for arm in ("payload", "behavioral", "signature"):
            assert w_ood[arm] == pytest.approx(w_id[arm], abs=1e-9), (
                f"{arm} weight must not change under OOD (got {w_ood[arm]} "
                f"vs static {w_id[arm]})"
            )
