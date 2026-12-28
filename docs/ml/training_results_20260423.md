# 2026-04-23 ML Training Run — Validation Report

**Status:** ❌ ARTIFACTS REJECTED — schema mismatch with canonical contract
**Date validated:** 2026-04-25
**Validator:** REM-001 (Option A) — accept-and-validate path
**Outcome:** Artifacts must be re-trained against the canonical 46-feature schema before they can be served. The current code's schema guard (`backend/ml/model_manager.py::_enforce_feature_schema`) will disable all three engines at boot if these files are loaded as-is.

---

## 1. Manifest summary

Source: `G:/outside-data/models/training_manifest.json`

| Field | Value |
|---|---|
| `trained_at_utc` | 2026-04-23T22:54:08+00:00 |
| `duration_seconds` | 1268.1 |
| `dataset` | combined (CICIDS2017 + UNSW-NB15) |
| `source_csvs` | 8 CICIDS + 2 UNSW splits |
| `rows_used` | null (no row-budget cap) |
| Artifacts | `pipeline_scaler.pkl`, `threat_classifier.json`, `payload_analyzer.pth`, `anomaly_detector/{isolation_forest,autoencoder,scaler}` |

## 2. Schema-width validation

The canonical engineered feature vector is defined in `backend/ml/contracts.py::FEATURE_NAMES` and contains **46** entries (`NUM_FEATURES = 46`). Every artifact loaded by `MLModelManager` MUST report `n_features_in_ == 46` (sklearn scalers) or `num_features() == 46` (XGBoost booster) or it is disabled per the FIX-4 schema guard.

Measured widths of the 2026-04-23 artifacts:

| Artifact | Reported width | Canonical (`NUM_FEATURES`) | Match |
|---|---|---|---|
| `pipeline_scaler.pkl` (`scaler.n_features_in_`) | 196 | 46 | ❌ |
| `threat_classifier.json` (`booster.num_features()`) | 196 | 46 | ❌ |
| `anomaly_detector/scaler.pkl` (`scaler.n_features_in_`) | 196 | 46 | ❌ |

**Reproduction (run 2026-04-25):**

```text
$ docker compose run --rm --no-deps -T \
    -v G:/outside-data/models:/var/lib/outside/models backend \
    python -c "import joblib; ...; print(s.n_features_in_)"

scaler.n_features_in_:        196
booster.num_features:         196
anomaly_scaler.n_features_in_: 196
```

The eval helper `scripts/_eval_classifier.py` aborts with the same finding when run against the merged CICIDS CSV that ships next to the artifacts:

```text
INFO   Raw shape: (2827876, 79)
INFO   After cleaning: 2827876 rows × 78 features
INFO Loading scaler from /var/lib/outside/models/pipeline_scaler.pkl ...
ERROR Feature count mismatch: CSV has 78, scaler expects 196
```

The 196-wide signature is consistent with a pre-canonical pipeline that one-hot-encoded protocol/service columns from the combined CICIDS+UNSW table without first projecting onto `FEATURE_NAMES`. These artifacts therefore predate the canonical-schema refactor that produced the current `training_pipeline._cicids_to_canonical()` projector.

## 3. Per-class P/R/F1 — NOT GENERATED

A held-out test split could not be produced because the scaler refuses to transform any input that is not 196-wide; the canonical pipeline produces 46-wide vectors only. Generating fake metrics by feeding the scaler raw CSV columns would not reflect what the production pipeline does at inference time and is therefore omitted.

## 4. Schema guard — current behaviour at boot

`backend/ml/model_manager.py::_enforce_feature_schema` (logs verbatim):

```text
WARNING Anomaly detector disabled: artifact expects 196 features but canonical
        FEATURE_NAMES is 46. Retrain with the current pipeline
        (python -m ml.train_models) to re-enable.
WARNING Threat classifier disabled: booster expects 196 features but ...
```

`/readyz` will therefore return `503` with `models_loaded=False` until valid (46-feature) artifacts are written, which is the correct fail-closed behaviour.

## 5. Recommended next action

**REM-001 must move from Option A → Option B (re-train against canonical schema).** Specifically:

1. Run `python -m ml.train_models --dataset cicids2017 --cic-dir "G:/outside-data/datasets/cicids2017" --output-dir "G:/outside-data/models"` inside the `backend` container. This invokes `_cicids_to_canonical()` so the scaler/booster are fitted on a 46-wide matrix.
2. The training pipeline now writes `threat_classifier_manifest.json` (REM-006), so the minority-class guard is active on the new artifacts automatically.
3. Re-run this validator. With 46-wide artifacts the eval script will produce per-class P/R/F1 and the schema guard will report `models_loaded=true`.
4. Acceptance criterion is unchanged from REM-001: `macro-F1 ≥ 0.85` on the held-out 20% test split, `n_features_in_ == 46` on every loaded artifact, `/readyz` returns 200.

The 2026-04-23 artifacts should be archived under `G:/outside-data/models/_archive/2026-04-23/` rather than deleted, so the operator has provenance for the schema-drift incident.
