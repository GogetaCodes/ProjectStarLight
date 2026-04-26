# OOD-Aware Dynamic Ensemble Re-Weighting (REM-015)

**Status:** ✅ Implemented (S-2026-04-26-05)
**Owner:** ML / Detection Engineering
**Touches:** [backend/ml/model_manager.py](../../backend/ml/model_manager.py), [backend/ml/anomaly_detector.py](../../backend/ml/anomaly_detector.py)

---

## Problem statement

The static Phase-4 ensemble weights (35% threat-classifier, 20% payload,
15% anomaly, 15% behavioural, 15% signature) are calibrated for flows
whose feature vector lies inside the joint training manifold (CICIDS2017
+ UNSW-NB15 after the REM-014 quantile alignment). REM-013's adversarial
validation showed that the XGBoost threat classifier is the arm most
prone to *confidently* hallucinating on out-of-distribution (OOD) input —
it interpolates inside its training feature-space well but extrapolates
poorly. On a production capture point that drifts away from the lab
manifold (different MTU, different application mix, different jitter
profile), an over-trusted classifier silently drives false positives.

REM-015 mitigates this without retraining the classifier or changing the
static weights for in-distribution traffic.

## Mechanism

The unsupervised autoencoder in
[`AnomalyDetectionEngine`](../../backend/ml/anomaly_detector.py) already
produces a per-flow reconstruction error. At training time we persist the
95th and 99th percentiles of that error on the in-distribution training
set into `anomaly_config.json` (`recon_p95_train`, `recon_p99_train`).

At score time, the engine flags a flow as **OOD** when its reconstruction
error meets or exceeds `recon_p95_train`. The OOD verdict is forwarded
through `_score_anomaly` (`scores.anomaly.is_ood`) and consumed by the
re-weighter [`MLModelManager._resolve_ensemble_weights`](../../backend/ml/model_manager.py).

When `is_ood = True`, the per-arm deltas in `_OOD_WEIGHT_DELTAS` are
applied to the static weight map:

| Arm            | Static | OOD shift | OOD weight |
| -------------- | -----: | --------: | ---------: |
| anomaly        | 0.15   | **+0.15** | 0.30       |
| classification | 0.35   | **−0.15** | 0.20       |
| payload        | 0.20   |       0.0 | 0.20       |
| behavioral     | 0.15   |       0.0 | 0.15       |
| signature      | 0.15   |       0.0 | 0.15       |

Each per-arm shift is **clamped at ±15 percentage points** by
`_OOD_MAX_SHIFT_PP` before re-normalisation, so a future tuning of
`_OOD_WEIGHT_DELTAS` cannot accidentally produce a >15pp swing or starve
a downstream arm. After clamping the weight map is re-normalised to sum
to 1.0 (defensive — the current deltas already sum to zero).

### Why these arms move and the others don't

* **Anomaly (+15pp)** — a high reconstruction error *is itself* the OOD
  signal; on OOD flows it is the most informative arm we have.
* **Classifier (−15pp)** — the arm REM-013 identified as over-trusting
  the lab manifold; discounting it on OOD flows is the load-bearing
  correction.
* **Signature (unchanged)** — exact-match rule engine; correctness is
  independent of feature distribution.
* **Behavioural (unchanged)** — host-relative profile analytics;
  distribution-agnostic by construction.
* **Payload (unchanged)** — CNN over byte-level features; does not share
  the tabular feature-space leakage of the XGBoost arm.

## Failure modes considered

| Scenario                                      | Behaviour                                      |
| --------------------------------------------- | ---------------------------------------------- |
| Anomaly engine disabled (REM-014 schema reject) | `is_ood` defaults to False → static weights   |
| Legacy `anomaly_config.json` (no `recon_p95_train`) | `load_models()` falls back to `ae_threshold` (same value by construction) |
| Reconstruction error exactly at p95           | `is_ood = True` (inclusive bound — matches spec) |
| `_OOD_WEIGHT_DELTAS` retuned >15pp            | Clamped at 15pp, then re-normalised            |
| Score block missing arms                      | Each arm contributes 0 weight; remaining arms re-normalise via `total_weight` divisor |

## Operator surfaces

`/api/v1/ml/score` (and the Flow Detail modal in the React UI) now
surfaces three additional fields on the anomaly score block:

* `is_ood` — boolean OOD verdict.
* `recon_error` — raw reconstruction error (units: float32 MSE).
* `recon_error_ratio_p95` — unclipped `recon_error / recon_p95_train`.
  Useful for grading the OOD excursion: 1.0 = at the bound,
  ≥ 2.0 = severely outside the training manifold.

## Tests

[tests/unit/ml/test_ensemble_ood_reweight.py](../../tests/unit/ml/test_ensemble_ood_reweight.py)

* `test_in_distribution_returns_static_weights` — non-OOD flows preserve
  the static map.
* `test_ood_shifts_classifier_to_anomaly` — exact ±15pp shift verified.
* `test_ood_shift_is_bounded_at_15pp` — monkey-patches an aggressive
  −50pp delta and asserts clamping still produces a 15pp shift.
* `test_in_distribution_uses_static_weights` (end-to-end) — verifies the
  weighted-average produces the documented 0.59 in-distribution number
  and 0.68 OOD number on a synthetic score block.
* `test_missing_anomaly_arm_does_not_raise` — legacy artefact path.
* `test_signature_and_behavioral_weights_unchanged_under_ood` — the
  spec's "do not starve distribution-agnostic arms" invariant.

## Related work

* **REM-013** — adversarial validation that exposed the classifier's
  over-trust on OOD data (Adversarial AUC = 1.0000 on the legacy schema).
* **REM-014** — schema pruning + QuantileTransformer that reduces *how
  often* a flow goes OOD. REM-015 handles the residual case.
* **REM-016** — generalisation re-train + sign-off gate. The new
  artefacts produced by REM-016 will populate `recon_p95_train` /
  `recon_p99_train` automatically; no operator action required.
