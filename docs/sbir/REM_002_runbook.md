# REM-002 — End-to-End Live-Traffic Test (operator runbook)

> The deployment-relevant test that gates Phase II sign-off. Answers the
> question REM-016c's G2 was a research proxy for: *does the model produce
> sensible verdicts on real traffic when the full capture → flow tracker →
> ensemble → decision → audit-chain pipeline is exercised end-to-end?*

This runbook is the operator-facing companion to the automated harness at
[tests/integration/test_e2e_capture_to_audit.py](../../tests/integration/test_e2e_capture_to_audit.py).
The harness gives a CI-runnable smoke test against a replayed PCAP; this
runbook is the manual ≥30 min soak against live traffic that produces the
audit-grade evidence Phase II sign-off requires.

Source-of-truth status remains [REMEDIATION_LEDGER.md → REM-002](../audit/REMEDIATION_LEDGER.md).

---

## 1 · Plain-language summary

REM-016c shipped a 4-domain DANN that aligns by silhouette and MK-MMD but is
still discriminable in the trunk by a non-linear RF probe (G2 ❌). The
structural diagnosis (§6.2 of the math doc) is that 2 of 4 training domains
came in via their original CSVs (CICFlowMeter, Argus) while only MAWI and
GOLD were re-extracted through the scapy pipeline. **In production there is
only one extractor — the scapy one.** The G2 failure may not transfer into
deployment-time error.

This runbook measures it directly.

---

## 2 · Acceptance criteria

| ID | Test | Threshold |
|----|------|-----------|
| **A1** | Soak duration | ≥ 30 min wall-clock |
| **A2** | Schema-guard WARNs raised during the soak | 0 (any `ARTIFACT DISABLED` line fails the run) |
| **A3** | `_classifier_error_logged` / `_anomaly_error_logged` triggered | 0 (these are one-shot dedup flags; if either fires, classification or anomaly scoring is bypassed for the rest of the run) |
| **A4** | Flows scored | ≥ 100 (otherwise the decision distribution isn't statistically meaningful) |
| **A5** | BENIGN-decision share on a "quiet" baseline window | ≥ 0.85 (operator captures a 5 min window of known-benign loopback traffic before the soak as the calibration baseline) |
| **A6** | Corroborated detection events | ≥ 1 (signature engine + ML head agree on a non-BENIGN class on the same flow) |
| **A7** | LLM narrative TTFT (live mode) | P50 < 2,000 ms, P95 < 5,000 ms (soft target — Phase II final requires 400/1,200 ms; this run establishes the first measurement) |
| **A8** | Audit chain integrity | Every entry's `prev_hash` matches the prior entry's `entry_hash`; Merkle root verifies under the Ed25519 audit signing key end-to-end |
| **A9** | UNKNOWN-class verdict share | ≤ 0.05 unless the operator can name the trigger (e.g. EXFILTRATION-shaped flow that REM-006 routes to UNKNOWN by design) |

A1, A2, A3, A8 are mandatory. A4–A7 produce the deployment-quality
evidence. A9 is a sanity check on REM-006's minority-class guard.

---

## 3 · Prerequisites

- Change 1 of [pan-all-7-changes-fluffy-bee](../../C:/Users/theco/.claude/plans/pan-all-7-changes-fluffy-bee.md): REM-016c artefacts promoted, backend reloaded, log shows `✓ Threat classifier loaded (DANN, REM-016c)`.
- Change 3: Ollama overlay up, `/api/v1/llm/status` reports `live: true`.
- The full docker compose stack is healthy:
  ```powershell
  docker compose -f docker-compose.yml -f compose.llm.yml ps
  ```
  All eight services (`backend`, `worker`, `capture-service`, `frontend`, `postgres`, `redis`, `influxdb`, `ollama`) report `healthy`.
- A running test interface for the capture service. Default Compose maps `cap0` to a bridge; in `monitor_only` mode (the safe default) any traffic on that bridge is observed without packets being intercepted.

---

## 4 · File index

| File | Role |
|------|------|
| [backend/capture/packet_capture.py](../../backend/capture/packet_capture.py) | Scapy-based capture loop |
| [backend/capture/flow_tracker.py](../../backend/capture/flow_tracker.py) | 5-tuple flow aggregation, TCP state machine |
| [backend/capture/metadata_extractor.py](../../backend/capture/metadata_extractor.py) | Flow → 35-feature canonical vector |
| [backend/ml/model_manager.py](../../backend/ml/model_manager.py) | Ensemble dispatch + `_ensemble_threat_score` + OOD re-weight |
| [backend/response/engine.py](../../backend/response/engine.py) | `AdaptiveResponseEngine.decide()` — produces `ResponseDecision` |
| [backend/utils/audit_chain.py](../../backend/utils/audit_chain.py) | Ed25519 hash-chain + Merkle root signer |
| [backend/llm/narrative_generator.py](../../backend/llm/narrative_generator.py) | Ollama-or-template narrative emission |
| [tests/integration/test_e2e_capture_to_audit.py](../../tests/integration/test_e2e_capture_to_audit.py) | REM-002 automated harness (Change 2 of the plan) |
| [docs/sbir/REM_002_test_plan.md](REM_002_test_plan.md) | Companion: harness assertions + replay procedure |

---

## 5 · Operator runbook

### 5.1 Calibration baseline (5 min)

Capture a known-benign loopback window so the soak's BENIGN share has a
reference. Run only the OS background traffic — no browsing, no transfers.

```powershell
$start = Get-Date -Format o
Start-Sleep -Seconds 300
$end = Get-Date -Format o
$apiKey = Get-Content .secrets/api_key -Raw
$baseline = Invoke-RestMethod -Uri "http://localhost:8000/api/v1/flows?from=$start&to=$end" -Headers @{ "X-API-Key" = $apiKey.Trim() }
$baseline | Group-Object decision | Format-Table Name, Count
```

Record the BENIGN share — that's the calibration value for A5.

### 5.2 Soak (≥ 30 min)

```powershell
$soakStart = Get-Date -Format o
$startHash = (Invoke-RestMethod -Uri "http://localhost:8000/api/v1/audit/tail" -Headers @{ "X-API-Key" = $apiKey.Trim() }).entry_hash

# Side-channel ground-truth capture (separate terminal, run as Administrator):
#   tcpdump -i <iface> -w "soak_$(Get-Date -UFormat %s).pcap"
# On Windows, use:
#   & "C:\Program Files\Wireshark\dumpcap.exe" -i <iface-id> -w soak.pcapng

# Generate representative traffic for at least 30 minutes. A reasonable
# scripted mix:
#   - browse 10 known-benign top-1k sites (BENIGN baseline)
#   - run nmap -sS -p- localhost from a peer host (RECONNAISSANCE)
#   - hydra -l admin -P passwords.txt ssh://localhost (BRUTE_FORCE)
#   - curl -A "() { :; }; echo VULN" http://localhost (WEB_ATTACK)
# The mix is the operator's choice; the assertion is that the verdicts on
# whatever traffic flows through during the window are sensible.

Start-Sleep -Seconds 1800

$soakEnd = Get-Date -Format o
$endHash = (Invoke-RestMethod -Uri "http://localhost:8000/api/v1/audit/tail" -Headers @{ "X-API-Key" = $apiKey.Trim() }).entry_hash
```

### 5.3 Snapshot (immediately after the soak)

```powershell
# Pull every flow scored during the soak window
$flows = Invoke-RestMethod `
  -Uri "http://localhost:8000/api/v1/flows?from=$soakStart&to=$soakEnd&limit=10000" `
  -Headers @{ "X-API-Key" = $apiKey.Trim() }

# Decision distribution
$flows | Group-Object decision | Format-Table Name, Count

# Top-10 highest threat scores with narratives
$flows | Sort-Object threat_score -Descending | Select-Object -First 10 `
  | Format-Table flow_key, threat_score, decision, predicted_class, response_severity, response_source

# UNKNOWN-class share (A9)
$total = $flows.Count
$unknown = ($flows | Where-Object predicted_class -eq "UNKNOWN").Count
"UNKNOWN share: {0:P2} ({1}/{2})" -f ($unknown / $total), $unknown, $total

# Schema-guard / engine-disabled WARN check (A2 + A3)
docker compose logs --since "$soakStart" backend `
  | Select-String -Pattern "ARTIFACT DISABLED|_classifier_error_logged|_anomaly_error_logged"

# LLM TTFT distribution (A7)
$narratives = $flows | Where-Object { $_.narrative_latency_ms -gt 0 } | ForEach-Object { $_.narrative_latency_ms }
[Math]::Round(($narratives | Measure-Object -Average).Average, 0); "P50/P95 ms via numpy:"
docker compose exec backend python -c "import sys, json; xs=json.load(sys.stdin); import numpy as np; print(f'P50={np.percentile(xs,50):.0f}  P95={np.percentile(xs,95):.0f}')" <<< ($narratives | ConvertTo-Json -Compress)
```

### 5.4 Audit chain verification (A8)

```powershell
# Pull every audit entry between the bookend hashes and verify the chain.
docker compose exec backend python -c @"
from backend.utils.audit_chain import verify_chain
ok, n_entries, root = verify_chain('/var/log/outside/audit.jsonl', start_hash='$startHash', end_hash='$endHash')
print(f'verified={ok}  entries={n_entries}  merkle_root={root}')
"@
```

The function returns `verified=True` when every entry's `prev_hash` matches
the previous entry's `entry_hash` and the Merkle root is signed by the
configured Ed25519 audit key.

### 5.5 Corroborated-detection check (A6)

```powershell
# A flow is corroborated when both the signature engine fired and the ML
# threat head emitted the same non-BENIGN class.
$flows `
  | Where-Object { $_.signature_hits -gt 0 -and $_.predicted_class -ne "BENIGN" -and $_.predicted_class -ne "UNKNOWN" } `
  | Format-Table flow_key, predicted_class, signature_hits, threat_score
```

A6 passes if at least one row appears.

---

## 6 · What to do with the result

```
                           ┌──────────────────────────┐
                           │   All A1–A8 met + A9 ≤ 5% │
                           └────────────┬─────────────┘
                                        │
                                       YES
                                        │
                                        ▼
        ┌─────────────────────────────────────────────────────────────┐
        │ Append result note to this file (§ 7).                       │
        │ Close REM-002 in REMEDIATION_LEDGER.md.                      │
        │ Phase II sign-off proceeds — REM-016d and REM-001e are the   │
        │ only remaining structural items, both Phase III.             │
        └─────────────────────────────────────────────────────────────┘

   ┌─────────────────────┬─────────────────────┬────────────────────────┐
   │ A2 / A3 fired       │ A5 fail             │ A6 fail                │
   │ → file REM-002b     │ → file REM-002c     │ → file REM-002d        │
   │  (engine disabled)  │  (false-positive    │  (no corroborated      │
   │                     │   storm on baseline) │   non-BENIGN signal —  │
   │                     │                     │   ML head undertrained │
   │                     │                     │   on prod traffic shape)│
   └─────────────────────┴─────────────────────┴────────────────────────┘
```

A9 fail (high UNKNOWN share) is *expected* if real traffic contains many
EXFILTRATION-shaped flows; the REM-006 minority-class guard is doing its
job. Look at the trigger before treating it as a defect.

---

## 7 · Result note template (append after each soak)

```markdown
### Soak result — <YYYY-MM-DD HH:MM UTC>

- Operator: <name>
- Build: REM-016c artefacts (manifest sha256: <16-char prefix>)
- Stack overlay: docker-compose.yml + compose.llm.yml
- Duration: <N> min
- Flows scored: <N>

| ID | Acceptance | Result | PASS/FAIL |
|----|------------|--------|-----------|
| A1 | Duration ≥ 30 min | <N> min | |
| A2 | Schema-guard WARNs | <N> | |
| A3 | Engine-disabled flags | <N> | |
| A4 | Flows scored ≥ 100 | <N> | |
| A5 | BENIGN baseline share | <%> (calibration: <%>) | |
| A6 | Corroborated detections | <N> | |
| A7 | LLM TTFT P50/P95 | <ms>/<ms> | |
| A8 | Audit chain verified | <bool> | |
| A9 | UNKNOWN share | <%> | |

**Notes:** <free-form observations — what generated the corroborated
detection, anything surprising in the verdict distribution, anything the
narrative layer got wrong.>
```
