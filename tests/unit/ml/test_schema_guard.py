"""
REM-001 Option-A validator — unit test for `_enforce_feature_schema`.

Verifies that the canonical schema guard:
  * Disables the anomaly detector when its scaler width != NUM_FEATURES.
  * Disables the threat classifier when its booster width != NUM_FEATURES.
  * Leaves both engines intact when widths match.
  * Tolerates an XGBoost booster that does not expose ``num_features()``.

Discovery context (2026-04-25): the 2026-04-23 production artifacts in
G:/aegis-data/models reported width=196, demonstrating that this guard is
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

        with caplog.at_level("WARNING"):
            mgr._enforce_feature_schema()

        assert mgr.anomaly_detector is None
        assert any("Anomaly detector disabled" in m for m in caplog.messages)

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

        with caplog.at_level("WARNING"):
            mgr._enforce_feature_schema()

        assert mgr.threat_classifier is None
        assert any("Threat classifier disabled" in m for m in caplog.messages)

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
