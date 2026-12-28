"""
REM-001 Option-A validator — unit test for `_enforce_feature_schema`.

Verifies that the canonical schema guard:
  * Disables the anomaly detector when its scaler width != NUM_FEATURES.
  * Disables the threat classifier when its booster width != NUM_FEATURES.
  * Leaves both engines intact when widths match.
  * Tolerates an XGBoost booster that does not expose ``num_features()``.

Discovery context (2026-04-25): the 2026-04-23 production artifacts in
G:/outside-data/models reported width=196, demonstrating that this guard is
the load-bearing safety net that keeps stale-schema artifacts out of
inference. This test prevents silent regression of that guard.
"""

from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

BACKEND_ROOT = Path(__file__).resolve().parents[3] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

# torch is required by model_manager at import time.
torch = pytest.importorskip("torch")

from ml.contracts import NUM_FEATURES  # noqa: E402
from ml.model_manager import MLModelManager  # noqa: E402


def _make_manager() -> MLModelManager:
    """Build a manager without invoking real load_models()."""
    mgr = MLModelManager.__new__(MLModelManager)
    mgr.anomaly_detector = None
    mgr.threat_classifier = None
    mgr.payload_analyzer = None
    mgr.behavioral_analyzer = None
    return mgr


class TestSchemaGuard:
    def test_disables_anomaly_detector_on_width_mismatch(self, caplog):
        mgr = _make_manager()
        scaler = MagicMock()
        scaler.n_features_in_ = 196  # 2026-04-23 artifact width
        mgr.anomaly_detector = MagicMock(scaler=scaler)

        with caplog.at_level("ERROR"):
            mgr._enforce_feature_schema()

        assert mgr.anomaly_detector is None
        assert any("FeatureCountMismatchError" in m for m in caplog.messages)
        # REM-014: 196 must be tagged as the pre-canonical legacy width.
        assert any("REM-001" in m for m in caplog.messages)

    def test_keeps_anomaly_detector_when_width_matches(self):
        mgr = _make_manager()
        scaler = MagicMock()
        scaler.n_features_in_ = NUM_FEATURES
        ad = MagicMock(scaler=scaler)
        mgr.anomaly_detector = ad

        mgr._enforce_feature_schema()

        assert mgr.anomaly_detector is ad

    def test_disables_threat_classifier_on_width_mismatch(self, caplog):
        mgr = _make_manager()
        booster = MagicMock()
        booster.num_features.return_value = 196
        mgr.threat_classifier = MagicMock(model=booster)

        with caplog.at_level("ERROR"):
            mgr._enforce_feature_schema()

        assert mgr.threat_classifier is None
        assert any("FeatureCountMismatchError" in m for m in caplog.messages)
        assert any("threat_classifier" in m for m in caplog.messages)

    def test_rejects_rem001b_46_wide_artifact(self, caplog):
        """REM-014: the pre-pruning 46-wide artefact must be rejected with
        the REM-001b/REM-001d provenance tag so operators can see it is
        the fingerprint-quartet schema, not the pre-canonical 196-wide."""
        mgr = _make_manager()
        booster = MagicMock()
        booster.num_features.return_value = 46
        mgr.threat_classifier = MagicMock(model=booster)

        with caplog.at_level("ERROR"):
            mgr._enforce_feature_schema()

        assert mgr.threat_classifier is None
        joined = "\n".join(caplog.messages)
        assert "FeatureCountMismatchError" in joined
        assert "REM-001b" in joined or "REM-001d" in joined
        # Must surface the fail-closed semantics so operators understand the
        # scoring path falls through to UNKNOWN.
        assert "UNKNOWN" in joined

    def test_rejects_rem014_42_wide_artifact(self, caplog):
        """REM-016c: the pre-time-pruning 42-wide artefact must be rejected
        with REM-014 provenance so operators can see it is the
        fingerprint-quartet-pruned-but-not-yet-time-pruned schema."""
        mgr = _make_manager()
        booster = MagicMock()
        booster.num_features.return_value = 42
        mgr.threat_classifier = MagicMock(model=booster)

        with caplog.at_level("ERROR"):
            mgr._enforce_feature_schema()

        assert mgr.threat_classifier is None
        joined = "\n".join(caplog.messages)
        assert "FeatureCountMismatchError" in joined
        assert "REM-014" in joined
        assert "UNKNOWN" in joined

    def test_canonical_width_is_35_post_rem016c(self):
        """REM-016c: NUM_FEATURES is the load-bearing constant. If anyone
        intentionally changes it we want this test to fail loudly so the
        ledger / model-version bump / SCHEMA_VERSION are forced in lockstep."""
        assert NUM_FEATURES == 35, (
            f"REM-016c expects NUM_FEATURES == 35 (post-time-pruning); "
            f"got {NUM_FEATURES}. Bump SCHEMA_VERSION + retrain DANN."
        )

    def test_blacklisted_features_absent(self):
        """REM-016c: the seven time/IAT/idle features pruned to break
        CICFlowMeter↔Argus measurement-leakage MUST never reappear in
        FEATURE_NAMES. This guards against accidental reverts of the
        contract."""
        from ml.contracts import (
            BLACKLISTED_FEATURES_REM016C,
            FEATURE_NAMES,
            PRUNED_FEATURES_REM014,
        )

        for feat in BLACKLISTED_FEATURES_REM016C:
            assert feat not in FEATURE_NAMES, (
                f"REM-016c blacklisted feature '{feat}' reappeared in "
                f"FEATURE_NAMES — edit BLACKLISTED_FEATURES_REM016C, not "
                f"FEATURE_NAMES."
            )
        for feat in PRUNED_FEATURES_REM014:
            assert feat not in FEATURE_NAMES, (
                f"REM-014 pruned feature '{feat}' reappeared in FEATURE_NAMES."
            )

    def test_keeps_threat_classifier_when_width_matches(self):
        mgr = _make_manager()
        booster = MagicMock()
        booster.num_features.return_value = NUM_FEATURES
        clf = MagicMock(model=booster)
        mgr.threat_classifier = clf

        mgr._enforce_feature_schema()

        assert mgr.threat_classifier is clf

    def test_tolerates_booster_without_num_features(self):
        mgr = _make_manager()
        booster = MagicMock()
        booster.num_features.side_effect = AttributeError("legacy booster")
        clf = MagicMock(model=booster)
        mgr.threat_classifier = clf

        # Must not raise; engine stays loaded (best-effort fallback).
        mgr._enforce_feature_schema()

        assert mgr.threat_classifier is clf

    def test_disables_both_when_both_drift(self):
        mgr = _make_manager()
        a_scaler = MagicMock(); a_scaler.n_features_in_ = 196
        booster = MagicMock(); booster.num_features.return_value = 196
        mgr.anomaly_detector = MagicMock(scaler=a_scaler)
        mgr.threat_classifier = MagicMock(model=booster)

        mgr._enforce_feature_schema()

        assert mgr.anomaly_detector is None
        assert mgr.threat_classifier is None
