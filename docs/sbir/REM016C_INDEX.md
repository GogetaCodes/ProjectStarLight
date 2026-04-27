# REM-016c — Documentation Hub

> Eliminate measurement leakage (invariance failure) — Series-A audit pathway.

REM-016c upgrades AEGIS Firewall's threat-classification pipeline from
**REM-016b's structural-failure state** (DANN trunk AUC = 0.9998 between
CIC and UNSW; the trunk learned the dataset *measurement fingerprint*
rather than threat behaviour) to a 4-domain, measurement-invariant model
trained against a representative cross-section of real-world traffic.

This document is the **single entry point** for everything REM-016c
delivered. Source-of-truth for status / decisions remains
[REMEDIATION_LEDGER.md → REM-016c](../audit/REMEDIATION_LEDGER.md).

---

## 1 · Plain-language summary

The REM-016b classifier (DANN v3) had memorised *how* CICIDS-2017 was
captured (CICFlowMeter packet-level, libpcap ns timestamps) versus *how*
UNSW-NB15 was captured (Argus NetFlow aggregates, µs timestamps). It
could perfectly distinguish the two even after our domain-adversarial
trunk projection — meaning at deploy time it would project real Aegis
traffic onto whichever dataset's "measurement style" it most resembled,
not onto its actual threat class. Customer audits would catch this
within minutes.

**REM-016c fixes this in two coordinated changes:**

1. **Surgical feature pruning (42 → 35).** Seven features that *encode*
   the measurement methodology (timing-related — `flow_duration`,
   `inter_arrival_*`, `flow_iat_*`, `idle_time_*`) are removed from the
   contract. The model can no longer use timing artefacts as a
   dataset-identity shortcut.
2. **3-source training corpus.** Training mixes 50% labeled CIC + UNSW
   with 25% MAWI 2026 (real internet backbone traces) and 25% locally
   captured "valuation gold-set" (real Aegis-instrumented traffic). MAWI
   and GOLD are *unlabeled* — they teach the discriminator + MK-MMD
   heads what real-world distributions look like, while the threat head
   trains only on the labeled half. A "cleanliness gate" autoencoder
   (trained on CIC BENIGN) drops the noisiest 5% of MAWI/GOLD rows so
   internet pathologies don't poison the supervision.

**Result:** the trunk's invariant 64-d representation must overlap
across all four domains — measured by 4-way silhouette, RF macro-AUC,
and MK-MMD². Any one of those failing flags structural leakage.

---

## 2 · Acceptance gates

| Gate | Test | Threshold | Source of truth |
|------|------|-----------|-----------------|
| **G1** | UNSW held-out threat accuracy | ≥ 0.55 | `threat_classifier_dann_manifest.json` |
| **G2** | Trunk-rep RF macro-AUC (4-way OVR) | < 0.70 | `_adversarial_validation_rem016c.md` |
| **G3** | 4-way trunk silhouette | ≤ 0.10 | `_silhouette_rem016c.md` |
| **G4** | Raw-input RF macro-AUC (post-prune) | < 0.95 | `_adversarial_validation_rem016c.md` |
| **G5** | Domain-discriminator accuracy | ∈ [0.30, 0.45] | `threat_classifier_dann_manifest.json` |
| **G6** | MK-MMD² | ≤ 0.05 | `threat_classifier_dann_manifest.json` |
| **G7** | No blacklisted feature in `FEATURE_NAMES` | static | `tests/unit/ml/test_schema_guard.py` ✅ |
| **G8** | All 35 features present, no dupes | static | `tests/unit/ml/test_schema_guard.py` ✅ |
| **G9** | Cleanliness-gate drop rate per source | < 25% | `*.gate_manifest.json` |

Verdict bands (G3): ≤ 0.10 GREEN · 0.10–0.25 AMBER · > 0.25 RED.

---

## 3 · File index

### Schema (the contract that everything else snaps to)

* [backend/ml/contracts.py](../../backend/ml/contracts.py) — `SCHEMA_VERSION = 3`, `NUM_FEATURES == 35`, `BLACKLISTED_FEATURES_REM016C`.
* [backend/ml/model_manager.py](../../backend/ml/model_manager.py) — boot-time schema guard rejects 42-wide REM-014 artefacts.
* [tests/unit/ml/test_schema_guard.py](../../tests/unit/ml/test_schema_guard.py) — 10 tests including `test_canonical_width_is_35_post_rem016c`, `test_blacklisted_features_absent`, `test_rejects_rem014_42_wide_artifact` (all green ✅).

### DANN training (4-domain, masked-CE)

* [backend/ml/threat_classifier_dann.py](../../backend/ml/threat_classifier_dann.py) — domain head 2→4; `is_labeled` threat-CE mask; MK-MMD over all unordered domain pairs.
* [backend/ml/training_pipeline.py](../../backend/ml/training_pipeline.py) — `prepare_three_source(...)`; single QT fit on the merged 4-domain matrix.
* [scripts/_train_dann.py](../../scripts/_train_dann.py) — `--three-source --mawi-parquet --gold-parquet --target-unlabeled-frac --mawi-share`.

### Data acquisition

* [scripts/_capture_valuation_gold.ps1](../../scripts/_capture_valuation_gold.ps1) — host-side Windows tshark capture (3 × 300 s default).
* [scripts/_download_mawi.py](../../scripts/_download_mawi.py) — checksum-pinned MAWI 2026 fetcher.
* [scripts/_extract_pcap_to_canonical.py](../../scripts/_extract_pcap_to_canonical.py) — scapy PCAP → 35-wide canonical parquet (MAWI + GOLD).
* [scripts/_cleanliness_gate.py](../../scripts/_cleanliness_gate.py) — CIC-BENIGN AE drop-gate (Gate G9).

### Validation

* [scripts/_adversarial_validation_dann.py](../../scripts/_adversarial_validation_dann.py) — 4-way RF probe (Gates G2, G4) — `--mawi-parquet/--gold-parquet`.
* [scripts/_silhouette_cross_dataset.py](../../scripts/_silhouette_cross_dataset.py) — 4-way + 6 pairwise silhouette on the trunk (Gate G3).

### Orchestration

* [scripts/rem016c_runbook.ps1](../../scripts/rem016c_runbook.ps1) — six-phase operator runbook.

---

## 4 · Operator runbook

Run from a Windows PowerShell 5.1 prompt (or `pwsh` 7+ if installed):

```powershell
# end-to-end (all six phases, with prompts at each)
.\scripts\rem016c_runbook.ps1 -Phase all

# dry-run to see what would happen
.\scripts\rem016c_runbook.ps1 -Phase all -WhatIf

# individual phases
.\scripts\rem016c_runbook.ps1 -Phase archive
.\scripts\rem016c_runbook.ps1 -Phase capture-gold
.\scripts\rem016c_runbook.ps1 -Phase extract-pcaps
.\scripts\rem016c_runbook.ps1 -Phase clean-gate
.\scripts\rem016c_runbook.ps1 -Phase train
.\scripts\rem016c_runbook.ps1 -Phase validate
```

If execution policy blocks the script:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\rem016c_runbook.ps1 -Phase all -WhatIf
```

**MAWI download is intentionally NOT in the runbook** because per-quarter
SHA-256 checksums must be operator-supplied:

```powershell
docker compose run --rm --no-deps -v "${PWD}:/repo:ro" -v "G:/AI Firewall/TrainingData:/training" backend `
  python /repo/scripts/_download_mawi.py `
    --year 2026 --quarter Q1 `
    --out /training/mawi_2026/2026Q1.pcap.gz `
    --sha256 <operator-supplied-sha256>
```

---

## 5 · Mathematical rationale

The structural-failure analysis is in
[docs/ml/rem016b_dann_mathematical_foundation.md](../ml/rem016b_dann_mathematical_foundation.md)
§6.2 (Ben-David `d_{\mathcal{H}\Delta\mathcal{H}}` divergence under
non-shared measurement operators `M_S ≠ M_T`). REM-016c collapses
`M_S, M_T, M_{MAWI}, M_{GOLD}` onto a single Aegis-native projection
via the canonical 35-feature contract, so the residual divergence the
DANN must align is genuine *behavioural* drift rather than measurement
artefact.

---

## 6 · Status

* ✅ Implementation complete (schema, DANN, pipeline, scripts, runbook).
* ✅ Schema-guard tests green (10/10) at width 35.
* ✅ UNSW canonical-projection tests green (4/4) at width 35.
* 🟡 Pending operator execution of `rem016c_runbook.ps1 -Phase all`
     and gate evaluation (G1–G6, G9) on freshly-trained artefacts.
