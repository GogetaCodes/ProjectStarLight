"""Tests for the REM-006 minority-class support guard.

Covers:
- ``contracts.compute_class_support`` correctly partitions classes into
  zero-sample / undertrained / sufficient buckets.
- ``MLModelManager._load_classifier_manifest`` loads the sidecar JSON and
  populates the override sets.
- ``MLModelManager._score_classification`` overrides predictions for
  classes in the override sets to ``UNKNOWN`` with
  ``requires_human_review=True``.
"""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock

import numpy as np
import pytest

from ml.contracts import (
    MINIMUM_SAMPLES_PER_CLASS,
    NUM_CLASSES,
    UNKNOWN_CLASS_NAME,
    compute_class_support,
)


class TestComputeClassSupport:
    def test_zero_sample_classes_detected(self):
        # Only class 0 has any samples
        y = np.zeros(500, dtype=np.int64)
        out = compute_class_support(y)
        assert "BENIGN" not in out["zero_sample_classes"]
        assert "EXFILTRATION" in out["zero_sample_classes"]
        assert "LATERAL_MOVEMENT" in out["zero_sample_classes"]
        assert "INSIDER_THREAT" in out["zero_sample_classes"]
        assert out["undertrained_classes"] == []
        assert out["support"][0] == 500

    def test_undertrained_class_below_threshold(self):
        # Exactly 11 EXPLOITATION rows (the historical Heartbleed count).
        y = np.concatenate([
            np.zeros(1000, dtype=np.int64),
            np.full(11, 3, dtype=np.int64),  # EXPLOITATION
        ])
        out = compute_class_support(y)
        assert "EXPLOITATION" in out["undertrained_classes"]
        assert "EXPLOITATION" not in out["zero_sample_classes"]
        assert out["support"][3] == 11

    def test_sufficient_class_passes_guard(self):
        y = np.concatenate([
            np.zeros(1000, dtype=np.int64),
            np.full(MINIMUM_SAMPLES_PER_CLASS, 2, dtype=np.int64),
        ])
        out = compute_class_support(y)
        assert "DENIAL_OF_SERVICE" not in out["undertrained_classes"]
        assert "DENIAL_OF_SERVICE" not in out["zero_sample_classes"]


class TestModelManagerGuard:
    @pytest.fixture
    def manager(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
        # ``MLModelManager`` imports torch at module load time. On dev hosts
        # without torch (Windows host running unit tests outside the GPU
        # container) we skip the manager-level tests; the contracts-level
        # tests above still cover the partition logic.
        pytest.importorskip("torch")
        # Avoid touching the real /var/lib/outside/models in CI.
        monkeypatch.setenv("MODEL_CACHE_DIR", str(tmp_path))
        from ml.model_manager import MLModelManager
        return MLModelManager(models_dir=str(tmp_path))

    def _write_manifest(self, dirpath: Path, **overrides):
        meta = {
            "minimum_samples_per_class": MINIMUM_SAMPLES_PER_CLASS,
            "class_support": [10000, 0, 50000, 11, 0, 200, 0, 8000, 6000, 0],
            "undertrained_classes": ["EXPLOITATION"],
            "zero_sample_classes": [
                "RECONNAISSANCE",
                "EXFILTRATION",
                "LATERAL_MOVEMENT",
                "INSIDER_THREAT",
            ],
            "total_train_rows": 74211,
        }
        meta.update(overrides)
        path = dirpath / "threat_classifier_manifest.json"
        path.write_text(json.dumps(meta), encoding="utf-8")
        return path

    def test_load_manifest_populates_override_sets(self, manager, tmp_path):
        self._write_manifest(tmp_path)
        manager._load_classifier_manifest()
        assert "EXPLOITATION" in manager._undertrained_classes
        assert "EXFILTRATION" in manager._zero_sample_classes
        assert "INSIDER_THREAT" in manager._zero_sample_classes

    def test_missing_manifest_leaves_guard_inactive(self, manager, tmp_path):
        # No file written.
        manager._load_classifier_manifest()
        assert manager._undertrained_classes == set()
        assert manager._zero_sample_classes == set()

    def test_score_classification_overrides_zero_sample_class(self, manager, tmp_path):
        self._write_manifest(tmp_path)
        manager._load_classifier_manifest()

        # Stub classifier whose predict() returns a zero-sample class.
        clf = MagicMock()
        clf.predict.return_value = {
            "predicted_class": "EXFILTRATION",
            "confidence": 0.97,
            "top_3_classes": [
                {"class": "EXFILTRATION", "confidence": 0.97},
                {"class": "BENIGN", "confidence": 0.02},
                {"class": "C2_COMMUNICATION", "confidence": 0.01},
            ],
        }
        manager.threat_classifier = clf

        result = manager._score_classification(np.zeros(46, dtype=np.float32))
        scores = result["scores"]
        assert scores["predicted_class"] == UNKNOWN_CLASS_NAME
        assert scores["requires_human_review"] is True
        assert scores["original_predicted_class"] == "EXFILTRATION"
        assert scores["override_reason"] == "zero_sample_class"

    def test_score_classification_overrides_undertrained_class(self, manager, tmp_path):
        self._write_manifest(tmp_path)
        manager._load_classifier_manifest()

        clf = MagicMock()
        clf.predict.return_value = {
            "predicted_class": "EXPLOITATION",  # 11 samples in manifest
            "confidence": 0.85,
            "top_3_classes": [],
        }
        manager.threat_classifier = clf

        result = manager._score_classification(np.zeros(46, dtype=np.float32))
        scores = result["scores"]
        assert scores["predicted_class"] == UNKNOWN_CLASS_NAME
        assert scores["requires_human_review"] is True
        assert scores["override_reason"] == "undertrained_class"

    def test_score_classification_passes_through_well_supported_class(
        self, manager, tmp_path,
    ):
        self._write_manifest(tmp_path)
        manager._load_classifier_manifest()

        clf = MagicMock()
        clf.predict.return_value = {
            "predicted_class": "DENIAL_OF_SERVICE",  # 50_000 samples
            "confidence": 0.93,
            "top_3_classes": [],
        }
        manager.threat_classifier = clf

        result = manager._score_classification(np.zeros(46, dtype=np.float32))
        scores = result["scores"]
        assert scores["predicted_class"] == "DENIAL_OF_SERVICE"
        assert scores["requires_human_review"] is False
        assert scores["original_predicted_class"] is None
        assert scores["override_reason"] is None
