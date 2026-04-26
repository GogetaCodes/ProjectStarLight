# REM-013 — Adversarial Validation Report

_Generated: 2026-04-26T18:19:58.414440+00:00_

## Method

Binary classifier (RandomForest, 200 trees, stratified 80/20 split, `min_samples_leaf=20`, `class_weight='balanced'`) trained to predict the source dataset (`0=CICIDS2017`, `1=UNSW-NB15`) of each row, after both frames are projected onto the canonical 46-feature schema via `_cicids_to_canonical()` and `_unsw_to_canonical()` ([backend/ml/training_pipeline.py](../../backend/ml/training_pipeline.py)).

## Decision rule (REM-013)

| AUC range | Interpretation | Action |
|-----------|----------------|--------|
| `≥ 0.85` | Severe lab bias | **Mandatory** REM-014 pruning + REM-015 OOD ensemble + REM-016 re-train |
| `0.70 – 0.85` | Significant lab bias | REM-014 pruning recommended |
| `0.60 – 0.70` | Mild lab bias | REM-014 pruning beneficial |
| `< 0.60` | Aligned | Cross-dataset gap not domain-drift; investigate label/sample skew |

## Result

- **Held-out ROC-AUC: `1.0000`**
- Verdict: 🔴 **SEVERE lab bias** — distributions are nearly fully separable. Pruning the top features is mandatory before Phase II sign-off.

### Sample sizes

- CICIDS2017 rows (post-projection, sampled): **200,000**
- UNSW-NB15 rows (post-projection, sampled): **200,000**
- Adversarial training rows: **320,000**
- Adversarial held-out rows: **80,000**

## Top 15 lab-bias features (RF importance)

These are the features the classifier relies on most to tell CIC and UNSW apart. They are the candidate prune list for **REM-014**.

| Rank | Feature | Importance |
|------|---------|------------|
| 1 | `flow_duration` | 0.1911 |
| 2 | `packet_size_max` | 0.1405 |
| 3 | `packet_size_std` | 0.1145 |
| 4 | `bytes_fwd` | 0.0696 |
| 5 | `dst_port_well_known` | 0.0678 |
| 6 | `inter_arrival_mean` | 0.0505 |
| 7 | `packet_size_min` | 0.0391 |
| 8 | `payload_size_fwd` | 0.0373 |
| 9 | `protocol_tcp` | 0.0365 |
| 10 | `flow_iat_mean` | 0.0354 |
| 11 | `avg_packet_size` | 0.0308 |
| 12 | `bytes_total` | 0.0173 |
| 13 | `packet_size_mean` | 0.0172 |
| 14 | `tcp_flags_count` | 0.0134 |
| 15 | `connection_established` | 0.0133 |

## Full feature importances (JSON)

<details><summary>Expand</summary>

```json
[
  {
    "feature": "flow_duration",
    "importance": 0.19113624768637874
  },
  {
    "feature": "packet_size_max",
    "importance": 0.1405213389668496
  },
  {
    "feature": "packet_size_std",
    "importance": 0.11446119239276575
  },
  {
    "feature": "bytes_fwd",
    "importance": 0.06963394035298359
  },
  {
    "feature": "dst_port_well_known",
    "importance": 0.0677662325091403
  },
  {
    "feature": "inter_arrival_mean",
    "importance": 0.0505215873508441
  },
  {
    "feature": "packet_size_min",
    "importance": 0.03907431396581233
  },
  {
    "feature": "payload_size_fwd",
    "importance": 0.03729624453340919
  },
  {
    "feature": "protocol_tcp",
    "importance": 0.03648372117771535
  },
  {
    "feature": "flow_iat_mean",
    "importance": 0.03536809257787557
  },
  {
    "feature": "avg_packet_size",
    "importance": 0.03075002319036764
  },
  {
    "feature": "bytes_total",
    "importance": 0.017318807115143386
  },
  {
    "feature": "packet_size_mean",
    "importance": 0.017199108144981046
  },
  {
    "feature": "tcp_flags_count",
    "importance": 0.013378822941563591
  },
  {
    "feature": "connection_established",
    "importance": 0.013297215805976198
  },
  {
    "feature": "connection_closed",
    "importance": 0.013203174233705591
  },
  {
    "feature": "tcp_fin_count",
    "importance": 0.012189087953266602
  },
  {
    "feature": "inter_arrival_std",
    "importance": 0.010927034470476321
  },
  {
    "feature": "packet_rate_mean",
    "importance": 0.010399334369201109
  },
  {
    "feature": "flow_iat_std",
    "importance": 0.008959870918975144
  },
  {
    "feature": "byte_rate",
    "importance": 0.008391841637016334
  },
  {
    "feature": "psh_flag_count",
    "importance": 0.007669547806135116
  },
  {
    "feature": "packets_fwd",
    "importance": 0.007189270957281659
  },
  {
    "feature": "packets_rev",
    "importance": 0.006880302941798856
  },
  {
    "feature": "bytes_asymmetry",
    "importance": 0.005612795266848932
  },
  {
    "feature": "packet_count",
    "importance": 0.005101563693626532
  },
  {
    "feature": "fwd_rev_ratio",
    "importance": 0.004630577397366552
  },
  {
    "feature": "tcp_syn_count",
    "importance": 0.004503865922235538
  },
  {
    "feature": "bytes_rev",
    "importance": 0.004297773919457237
  },
  {
    "feature": "protocol_udp",
    "importance": 0.004025234074121412
  },
  {
    "feature": "payload_size_rev",
    "importance": 0.002960753479742864
  },
  {
    "feature": "ack_flag_count",
    "importance": 0.0025503001748783155
  },
  {
    "feature": "packet_asymmetry",
    "importance": 0.0023579029386949194
  },
  {
    "feature": "urg_flag_count",
    "importance": 0.0019603933156394785
  },
  {
    "feature": "dst_port_ephemeral",
    "importance": 0.0017034345016708535
  },
  {
    "feature": "idle_time_mean",
    "importance": 0.00012533594783619586
  },
  {
    "feature": "idle_time_max",
    "importance": 0.00012194862253488765
  },
  {
    "feature": "active_time_mean",
    "importance": 2.4359385473413797e-05
  },
  {
    "feature": "tcp_rst_count",
    "importance": 5.034046062629334e-06
  },
  {
    "feature": "connection_reset",
    "importance": 2.373314147282813e-06
  },
  {
    "feature": "payload_entropy_fwd",
    "importance": 0.0
  },
  {
    "feature": "payload_entropy_rev",
    "importance": 0.0
  },
  {
    "feature": "packet_rate_std",
    "importance": 0.0
  },
  {
    "feature": "src_port_well_known",
    "importance": 0.0
  },
  {
    "feature": "src_port_ephemeral",
    "importance": 0.0
  },
  {
    "feature": "protocol_icmp",
    "importance": 0.0
  }
]
```

</details>

## Analyst note (REM-013 → REM-014 hand-off)

The 1.0000 AUC has **two distinct contributors**, and REM-014 must treat them differently:

1. **Genuine lab-bias features** (real distribution shift between testbeds):
   - `flow_duration` (0.1911), `bytes_fwd` (0.0696), `inter_arrival_mean` (0.0505),
     `payload_size_fwd` (0.0373), `protocol_tcp` (0.0365), `flow_iat_mean` (0.0354),
     `avg_packet_size` (0.0308), `bytes_total` (0.0173), `packet_size_mean` (0.0172),
     `tcp_flags_count` (0.0134), `connection_established` (0.0133).
   - These are present in both projections with non-zero variance; the classifier learns the testbed-specific scale of each. **REM-014 action:** robust normalisation (`QuantileTransformer` per feature) is the right tool — pruning would lose signal that is also useful for threat detection.

2. **Projection-artifact features** (UNSW projection zero-fills these by construction; see `_unsw_to_canonical` in [backend/ml/training_pipeline.py](../../backend/ml/training_pipeline.py)):
   - `packet_size_max` (0.1405), `packet_size_std` (0.1145), `packet_size_min` (0.0391),
     `dst_port_well_known` (0.0678).
   - These are effectively "is_unsw" indicators because UNSW's pre-split aggregates do not carry per-packet stddev/min/max or port numbers. The classifier picks them up trivially. **REM-014 action:** either (a) prune them from `FEATURE_NAMES` (loses CIC signal too) or (b) leave them, but document that any model trained on the merged set will learn them as proxy labels — the OOD-aware re-weighting in REM-015 then relies on the autoencoder reconstruction error rather than these features for distribution shift detection. Recommended: **prune (a)**, since the live extractor's `packet_size_*` aggregates are themselves capture-environment-sensitive (link MTU, OS-level GSO/TSO), so dropping them helps generalisation to production traffic too.

Re-running this script after REM-014 lands should give an AUC < 0.65; that is the REM-016 acceptance gate.

## Next steps

- **REM-014** — drop the 4 projection-artifact features (`packet_size_min/max/std`, `dst_port_well_known`) from `FEATURE_NAMES` in [backend/ml/contracts.py](../../backend/ml/contracts.py) (canonical schema 46 → 42) and update both `_*_to_canonical()` projections; replace `StandardScaler` with `QuantileTransformer(output_distribution='normal', n_quantiles=10_000)` so the genuine lab-bias features (`flow_duration`, `bytes_fwd`, etc.) have aligned per-feature CDFs across datasets.
- **REM-015** — wire the autoencoder reconstruction error into the ensemble as an OOD signal that down-weights the threat classifier on far-from-CIC flows.
- **REM-016** — re-train CIC+UNSW combined on the pruned schema; acceptance gates: val acc ≥ 0.95, val macro-F1 ≥ 0.70, **UNSW held-out macro-F1 ≥ 0.85**, this AUC re-run < 0.65.
