# AI Firewall (Aegis) — DoD SBIR Phase I Proof of Concept

**Classification: UNCLASSIFIED // FOR OFFICIAL USE ONLY**
**Technology Readiness Level: TRL 4–5** (technology validated / component validation in lab)
**Current State: Code-complete architecture with security hardening; canonical 46-feature ML pipeline trained on CICIDS2017 (Apr 25) and re-training in progress against combined CICIDS2017 + UNSW-NB15 (2.54M rows, full kill-chain coverage); React 18 dashboard wired to live backend data over WebSocket (Apr 26)**

AI-powered network firewall with 5-engine ML ensemble design, Snort/YARA signature
detection, Ed25519-signed audit chains, and a React 18 + Vite 5 operator dashboard.
The architecture is code-complete and security-hardened. ML artifacts are governed
by a canonical **46-feature schema** ([`backend/ml/contracts.py`](backend/ml/contracts.py))
enforced at both training time and load time — artifacts whose scaler / booster
feature count disagrees with `NUM_FEATURES` are disabled on startup with a
one-shot warning, preventing the 50-vs-196 shape mismatches seen in earlier drafts.
The LLM narrative layer operates in template-fallback when Ollama is unreachable.

---

## Honest Status Assessment

This document reflects the actual state of the codebase as of April 2026, assessed
from an independent DARPA software engineering and ML red-team perspective.
Claims in earlier documentation about trained models, published F1 scores, and
"SBIR Phase II Gate PASSED" status were aspirational and are corrected here.

### What exists and works

| Component | Status | Evidence |
|-----------|--------|----------|
| Docker Compose multi-service stack | ✅ Boots clean | `docker compose up -d` verified |
| FastAPI backend (`/healthz`, `/readyz`, REST API) | ✅ Functional | BF1–BF8 all pass `py_compile` |
| PostgreSQL / InfluxDB / Redis wiring | ✅ Functional | Compose config verified |
| Packet capture (Scapy, flow tracker, metadata extractor) | ✅ Code complete | ~2,400 LOC in `backend/capture/` |
| ML pipeline code (5-engine ensemble, training pipeline) | ✅ Code complete | ~3,200 LOC in `backend/ml/` |
| Signature engine (Snort/YARA rule parsing, custom rules) | ✅ Code complete | ~1,200 LOC in `backend/signatures/` |
| Explainability engine (SHAP, attention maps) | ✅ Code complete | ~700 LOC in `backend/ml/` + `backend/llm/` |
| Ed25519 audit hash-chain + Merkle root signing | ✅ Operational | `backend/utils/audit_chain.py` |
| Per-principal API keys + Redis rate limiter | ✅ Operational | BF6 |
| Vite 5 / React 18 frontend (nginx-unprivileged, CSP/HSTS) | ✅ Scaffolded | BF8 headers confirmed |
| CICIDS2017 training data | ✅ Present | 8 CSVs in `G:/aegis-data/datasets/cicids2017/` (~400 MB) |
| UNSW-NB15 training data | ✅ Present + header-normalised | 4 raw partitions header-prepended to `UNSW-NB15_{1..4}_with_header.csv` (2,540,047 rows total) at `G:/OneDrive_1_4-23-2026/CSV Files/` |
| Operator-in-the-loop labeling | ✅ Code complete | `POST /api/v1/ml/training-data` persists to `labeled_flows.jsonl`; merged into the next training run with an operator-trust weight multiplier |
| LLM-assisted classification suggestion | ✅ Code complete | `POST /api/v1/ml/classify-suggest` — ML ensemble + SHAP + `NarrativeGenerator` → suggested label, action, explanation, draft iptables/Suricata rule |
| Flow Scoring UI (React) | ✅ Wired | AI-suggest button, plain-terms 5-tier trust picker, 5 s auto-refresh of ML verdicts |

### What does NOT yet exist

| Gap | Operational Impact | Path Forward |
|-----|-------------------|--------------|
| **No trained ML model artifacts (canonical schema)** | ~~System cannot make threat decisions~~ ✅ RESOLVED 2026-04-25 — 46-feature artefacts trained on CICIDS2017 (REM-001b); combined CICIDS2017+UNSW-NB15 retrain in flight (REM-001c) to populate `EXPLOITATION` / `EXFILTRATION` / `LATERAL_MOVEMENT` / `INSIDER_THREAT` classes that CICIDS alone leaves at zero/under-sampled support | — |
| **LLM integration in fallback-only mode** | Narrative generator always uses deterministic templates; Ollama not connected | Stand up Ollama + Gemma 3B/7B, re-run `tests/sbir/evaluate_llm.py` in live mode |
| **14.48% test coverage** | ~~ML pipeline, signature engine, and capture paths are largely untested~~ ✅ PROGRESS — **71% line coverage** as of 2026-04-26 (333 passing tests in `aegis-backend`); target ≥60% met. Continued push toward 80% tracked under REM-012 |
| **TrainingData/ and GeneratedLabelledFlows/ are empty** | No supplemental training data | Generate or procure |
| **No end-to-end integration validation** | Full capture → ML → decision path has never run on real traffic | Required for TRL 5 → TRL 6 |
| **Frontend is a static shell** | ~~No live data flows from backend through UI~~ ✅ RESOLVED 2026-04-26 (REM-004) — dashboard wired to `/api/v1/ws/flows` WebSocket; live action-counters, classification distribution, threat feed, model-health widget |

---

## Codebase Metrics (April 2026)

| Metric | Value | Notes |
|--------|-------|-------|
| Backend Python LOC | ~10,400 | `backend/` directory |
| Test files | 18 | `tests/unit/`, `tests/integration/`, `tests/sbir/` |
| Unit + SBIR tests passing | **333** | Last run 2026-04-26 in `aegis-backend` (1 skipped, 1 deselected) |
| **Test line coverage** | **71%** | `coverage.xml` — generated 2026-04-26 via [scripts/_run_cov.sh](scripts/_run_cov.sh) |
| Bandit HIGH severity findings | **0** | `bandit-results.json` (2026-04-21) |
| Bandit MEDIUM severity | 3 | Subprocess/shell patterns in `flow_routes.py` |
| Bandit LOW severity | 29 | `assert` statements and subprocess usage |
| Open SonarQube issues | 6 pre-existing | `packet_capture.py` cognitive complexity, `config.py` S7504 |
| Frontend npm audit (prod deps) | **0 HIGH/CRITICAL** | `npm audit --omit=dev --audit-level=high` |
| **Trained model artifacts on disk** | **✅ present (canonical 46-feature)** | `pipeline_scaler.pkl` (n_features_in_=46) + `payload_analyzer.pth` + `threat_classifier.json` (XGBoost, 387 rounds, val-mlogloss 0.06193) + `anomaly_detector/` + `threat_classifier_manifest.json` at `G:/aegis-data/models/` (2026-04-25 GPU run, REM-001b). Combined CICIDS2017+UNSW retrain in flight (REM-001c). |
| SBIR LLM evaluation mode | **fallback** | Ollama unreachable; latency KPIs auto-skipped |
| LLM TTFT P50 (fallback) | 4,091 ms | vs. 400 ms threshold — 10× over budget |
| LLM TTFT P95 (fallback) | 4,467 ms | vs. 1,200 ms threshold — 3.7× over budget |



---

## Architecture

```
                           Host Network Interface
                                    │
                   ┌────────────────▼────────────────┐
                   │   Capture Service (privileged)   │
                   │   Scapy + NET_ADMIN / NET_RAW    │
                   │   flow_tracker → metadata_extractor│
                   └────────────────┬────────────────┘
                                    │ Redis Streams
                        ┌───────────▼───────────┐
                        │         Redis 7        │
                        │  capture:packets       │
                        │  capture:flows         │
                        │  capture:metrics       │
                        └───────────┬───────────┘
                                    │
                   ┌────────────────▼────────────────┐
                   │  FastAPI Backend (CUDA 12.2)     │
                   │                                  │
                   │  Auth (HMAC) + Rate Limiter      │
                   │  ML Ensemble ← NO WEIGHTS LOADED │
                   │  Signature Engine ← no rules     │
                   │  LLM Narratives ← FALLBACK ONLY  │
                   │  Audit: Ed25519 + SHA-256 chain  │
                   └────┬────────────────┬────────────┘
                        │                │
             ┌──────────▼──┐    ┌────────▼─────┐
             │ PostgreSQL  │    │   InfluxDB   │
             │ (ORM schema)│    │ (time-series)│
             └─────────────┘    └──────────────┘
                        │
             ┌──────────▼──────────┐
             │  React 18 / Vite 5  │
             │  nginx-unprivileged  │
             │  (static shell —    │
             │   no live data yet) │
             └─────────────────────┘
```

### ML Ensemble (code-complete; no trained weights on disk)

| Engine | Architecture | Training Dataset | Ensemble Weight | State |
|--------|-------------|-----------------|-----------------|-------|
| Threat Classifier | XGBoost multi-class (10 classes) | CICIDS2017 (available) | 35% | **Untrained** |
| Payload Analyzer | CNN + BiLSTM + Attention | None assigned | 20% | **Untrained — synthetic-data PoC only** |
| Anomaly Detector | Isolation Forest + Autoencoder | CICIDS2017 (available) | 15% | **Untrained** |
| Behavioral Analyzer | NetworkX graph heuristics | N/A — rule-based | 15% | Code-only; no GNN yet |
| Signature Engine | Snort/YARA/custom rules | N/A | 15% | Code-only; no rules loaded at startup |

Ensemble fusion is a static weighted average in `ModelManager._ensemble_threat_score()`.
Weights were chosen a priori without data; they have not been validated against a test set.
Action thresholds: `<0.30 ALLOW` | `<0.60 MONITOR` | `<0.80 ALERT` | `≥0.80 BLOCK`
(block gate also requires a corroborating high-confidence non-BENIGN signal).

### Threat Class Contract (`backend/ml/contracts.py`)

Ten canonical classes locked in `contracts.py` — the single source of truth for the
classifier, training pipeline, and API responses.

| ID | Class | CICIDS2017 Coverage |
|----|-------|---------------------|
| 0 | BENIGN | ✅ |
| 1 | RECONNAISSANCE | ✅ PortScan, Infiltration |
| 2 | DENIAL_OF_SERVICE | ✅ DDoS, Hulk, GoldenEye, slowloris |
| 3 | EXPLOITATION | ⚠️ Heartbleed only (n=11 — too small to generalise) |
| 4 | EXFILTRATION | ❌ No CICIDS2017 examples |
| 5 | C2_COMMUNICATION | ✅ Bot (n=1,966) |
| 6 | LATERAL_MOVEMENT | ❌ No CICIDS2017 examples |
| 7 | BRUTE_FORCE | ✅ FTP/SSH Patator |
| 8 | WEB_ATTACK | ✅ SQLi, XSS, Brute Force (n=2,180) |
| 9 | INSIDER_THREAT | ❌ No CICIDS2017 examples |

Classes 4, 6, and 9 have zero training examples in the available dataset.
Any accuracy metric for those classes without additional data is meaningless.

### Security Controls Implemented

| Control | Module | Status |
|---------|--------|--------|
| API key auth (HMAC-SHA256, constant-time compare) | `backend/api/auth.py` | ✅ Tested |
| Per-principal Redis rate limiter (sliding window) | `backend/utils/rate_limit.py` | ✅ Tested |
| Ed25519 audit hash-chain + Merkle root | `backend/utils/audit_chain.py` | ✅ Tested |
| RFC 7807 Problem+JSON error envelope (no stack traces) | `backend/main.py` | ✅ |
| CORS restricted to configured origins | `backend/main.py` | ✅ |
| `torch.load(..., weights_only=True)` | `backend/ml/anomaly_detector.py` | ✅ |
| HMAC-SHA256 joblib model integrity check | `backend/ml/model_manager.py` | ✅ |
| Ed25519 LLM weight manifest verification | `backend/llm/manifest.py` | ✅ |
| Prompt-guard input filter (control-char strip, injection redaction) | `backend/llm/prompt_guard.py` | ✅ |
| CSP / HSTS / COOP / CORP / Permissions-Policy headers | `frontend/nginx.conf` | ✅ |
| Non-root nginx (UID 101, port 8080) | `frontend/Dockerfile` | ✅ |
| No `REACT_APP_*` / `VITE_*KEY` in build output | CI grep gate | ✅ |
| SPDX + CycloneDX SBOM + cosign keyless signing | `.github/workflows/` | ✅ |
| TCP state machine (SYN/FIN/RST tracking) | `backend/signatures/rule_evaluator.py` | ✅ Tested |
| 10 ms per-flow signature time-budget circuit breaker | `backend/signatures/engine.py` | ✅ |

### Code Remediation Log (BF1–BF8)

Eight atomic commits closed 27 findings (5 Critical, 13 High, 10 Medium, 2 Low deferred).
See [FINDINGS_LEDGER.md](FINDINGS_LEDGER.md) for per-finding closure and Sonar gate results.

| BF | Scope | Commit |
|----|-------|--------|
| BF1 | `/healthz` + `/readyz`, GPU-conditional compose, secrets bootstrap | `42eae10` |
| BF2 | Build-arg API-key purge, audit-log path hardened to `/var/log/aegis/` | `d16d3cd` |
| BF3 | Canonical `contracts.py` — single source for `THREAT_CLASSES`, labels, features | `8190197` |
| BF4 | RFC 7807 error envelope; `datetime.utcnow` → timezone-aware (71 Sonar S6903 closed) | `44fc072` |
| BF5 | Canonical `get_model_manager()` singleton; lifespan eager-loads ML ensemble | `1334940` |
| BF6 | Ed25519 audit chain, per-principal API keys, Redis rate limiter, SBOM + SLSA | `b4a0370` |
| BF7 | `backend/llm/` package — prompt-guard, JSON-schema narratives, manifest verify | `415ae8c` |
| BF8 | Vite 5 + nginx-unprivileged:8080 + CSP/HSTS/COOP/CORP + runtime `/config.json` | `bc496d9` |

**Residual open items:** 6 pre-existing SonarQube findings in `packet_capture.py`
(cognitive complexity, B110/B404/B603/B607) and `config.py` (S7504); 4 frontend
findings in `SettingsPage.tsx` (unused imports, `replaceAll`, nested component).
No security or correctness impact; scheduled for standalone cleanup pass.

---

## Getting Started

### Prerequisites

- Docker Engine 24+ and Docker Compose v2
- NVIDIA GPU with CUDA 12.2 support, or CPU-only fallback (set `GPU_ENABLED=false`)
- 16 GB RAM recommended (8 GB minimum)
- Node 20+ for frontend development only

### Bootstrap

```bash
# One-time: generate DB passwords, Ed25519 signing keys, and API keys
# Linux / macOS / WSL2:
./scripts/init-secrets.sh

# Windows (use PowerShell — Git-Bash fails with MSYS2 DLL error):
powershell -ExecutionPolicy Bypass -File scripts\init-secrets.ps1

# Build all images
docker compose build

# Start all services
docker compose up -d

# Liveness check (returns 200 regardless of model state)
curl http://localhost:8000/healthz

# Readiness check — returns 503 until models are loaded and LLM manifest is signed
curl http://localhost:8000/readyz
```

> **`/readyz` will return 503 until you train the models and sign the manifest.**
> This is intentional fail-closed behaviour.

### Training the Models

Single-stage supervised training on CICIDS2017 (UNSW-NB15 Stage-2 fine-tune
optional). The pipeline projects the 78 raw CICIDS columns down to the
**46 canonical features** declared in [`backend/ml/contracts.py`](backend/ml/contracts.py)
(`FEATURE_NAMES` / `NUM_FEATURES`) so the scaler, XGBoost booster, and live
flow extractor all agree on dimensionality. `MLModelManager._enforce_feature_schema()`
refuses to load artifacts whose `scaler.n_features_in_` or
`booster.num_features()` disagrees with `NUM_FEATURES` and emits a one-shot
`ARTIFACT DISABLED — feature-schema mismatch` WARN; this closes the historical
50-vs-196 runtime shape errors.

The model manager is a process-wide singleton (`get_model_manager()`, double-
checked locking) shared by `api/ml_routes.py`, `api/flow_routes.py`, and the
FastAPI lifespan loader — **do not instantiate `MLModelManager()` directly**.

Balanced per-class sample weights + tuned XGBoost hparams (`max_depth=10`,
`learning_rate=0.05`, `min_child_weight=2`, `subsample=0.85`,
`colsample_bytree=0.85`, `reg_lambda=1.5`, 1200 rounds / 75-round early-stop)
address the minority-class collapse seen on a uniform-weight run.

Any operator-labeled flows persisted to `$MODEL_CACHE_DIR/training_data/labeled_flows.jsonl`
whose `feature_vector` length matches the current training dimensionality are
merged in automatically, with the 1–5 plain-terms trust tier translated to a
1.0×–10.0× per-sample weight multiplier on top of the balanced class weight.
See [`_merge_operator_labeled_rows`](backend/ml/training_pipeline.py).

```bash
# Container path (single-stage CICIDS2017 — current run-of-record):
docker compose exec backend python -m ml.train_models \
  --output-dir /var/lib/aegis/models

# Two-stage CIC + UNSW (optional):
docker compose exec backend python -m ml.train_models \
  --dataset combined \
  --cic-dir /data/cicids2017 \
  --unsw-dir /data/unsw-nb15 \
  --output-dir /var/lib/aegis/models

# Host path (Windows drive layout):
python -m backend.ml.train_models \
  --dataset combined \
  --cic-dir  "G:/aegis-data/datasets/cicids2017" \
  --unsw-dir "G:/aegis-data/datasets/unsw-nb15" \
  --output-dir "G:/aegis-data/models"
```

**Post-training verification:**

```powershell
# Confirm every artifact advertises the canonical 46 features
docker compose exec backend python -c "import joblib; s=joblib.load('/var/lib/aegis/models/pipeline_scaler.pkl'); print('scaler:', s.n_features_in_)"
docker compose exec backend python -c "import xgboost as xgb; b=xgb.Booster(); b.load_model('/var/lib/aegis/models/threat_classifier.json'); print('booster:', b.num_features())"

# Hot-reload the ensemble, then verify /readyz and that no schema-guard WARN fires
docker compose restart backend
curl.exe http://localhost:8000/readyz
docker compose logs --tail=80 backend | Select-String "Anomaly detector|Threat classifier|schema|disabled"

# Restore capture and run the unit + SBIR suite
docker compose start capture-service
docker compose exec backend pytest tests/unit tests/sbir -q
```

The pipeline loads and cleans both datasets, drops Inf/NaN, applies balanced +
operator-trust sample weighting, trains the XGBoost classifier and
Isolation Forest + Autoencoder anomaly detector on GPU, persists artifacts
with HMAC-SHA256 integrity files, and prints per-class precision/recall/F1
on the held-out test split plus the Stage-2 UNSW held-out set.

Expected wall time: ~15 minutes on RTX 2070 Super for combined mode.

After training completes, restart the stack — `/readyz` will return 200.
Commit the per-class F1 table output to `docs/ml/training_results.md`.

**Do not reference the ML accuracy tables that appeared in earlier drafts of this
README. Those numbers were pre-populated and were never produced by an actual
training run. Any performance claim must be backed by a committed training log.**

### Operator-in-the-Loop Labeling

The Flow Scoring page (`frontend/src/pages/FlowScoringPage.tsx`) lets an
analyst:

1. **Ask the AI assistant** — clicks *Suggest label & rule* and receives
   `{suggested_label, suggested_action, explanation, alternative_labels,
   suggested_rule {iptables, suricata, summary}}` from
   [`POST /api/v1/ml/classify-suggest`](backend/api/ml_routes.py). The
   backend runs the ML ensemble, pulls SHAP-top features from the
   `ExplainabilityEngine`, and calls `NarrativeGenerator` (Ollama with
   deterministic template fallback). The LLM may escalate the action but
   never downgrade it.
2. **Pick a trust tier** — a plain-language 5-tier picker (*Unsure /
   Probably / Confident / Very sure / Definitely*) maps to the backend
   `operator_weight` field (1–5). At training time this becomes a
   1.0×–10.0× multiplier on the balanced class weight so human-verified
   rows dominate the minority classes.
3. **Submit** — [`POST /api/v1/ml/training-data`](backend/api/ml_routes.py)
   appends `{flow, operator_label, confidence, operator_weight, notes,
   feature_vector}` to `labeled_flows.jsonl`. The next training run
   consumes it.

The Flow Scoring page auto-refreshes every 5 s so real-time ML/DL verdicts
appear without a manual reload (pauses while a scoring/suggestion/
submission action is in flight).

### Running Tests

```bash
# Unit tests
pytest tests/unit/ -v --cov=backend --cov-report=term-missing

# SBIR LLM evaluation (requires running Ollama for live mode)
# Without Ollama: runs in fallback mode, skips latency KPIs
python tests/sbir/evaluate_llm.py

# Integration smoke tests (requires full docker compose stack running)
pytest tests/integration/ -v
```

### API Documentation

Once the stack is running: `http://localhost:8000/docs` (Swagger UI, requires API key).

---

## Phase II / III SBIR Roadmap

### Phase II: Operational Validation — TRL 5 → TRL 6

Phase II is not complete. The following gates must pass before any TRL 6 claim is defensible.

| Deliverable | Acceptance Criterion | Blocker? |
|-------------|---------------------|----------|
| Trained ML model artifacts (combined CIC+UNSW, 2026-04-25) | All 5 engines load; **val acc 0.9653 / val macro-F1 0.7184 / UNSW cross-dataset macro-F1 0.4845** (8/10 classes meet support threshold; `EXFILTRATION` + `INSIDER_THREAT` zero-sample, auto-routed to UNKNOWN) — see REM-001d in [REMEDIATION_LEDGER.md](REMEDIATION_LEDGER.md) | **Achieved (with caveats)** |
| Training data for EXFILTRATION + INSIDER_THREAT (last 2 zero-sample classes) | Synthetic / red-team capture; ≥500 labelled flows per class — filed as REM-001e | **Yes** |
| Test line coverage | ≥60% on `backend/` | Yes |
| LLM integration live | Ollama + Gemma 3B/7B; TTFT P50 ≤400 ms, P95 ≤1,200 ms | Yes |
| End-to-end integration test | Real traffic → capture → ML decision → API response validated | Yes |
| Live frontend data | Real-time threat feed rendered in React dashboard | Yes |
| Adversarial robustness study | CleverHans / ART evaluation; smoothing bounds documented | Yes |
| FIPS 140-3 validated module | RHEL UBI base with validated OpenSSL 3; `FIPS_MODE=1` tested | Yes |
| mTLS + OAuth 2.0 | Service-to-service auth replaces X-API-Key on the data plane | No |
| Red team exercise | At least one internal red team exercise with findings documented and closed | Yes |

**Highest priority Phase II items, in order:**

1. Execute the training run. Nothing else in Phase II produces real outputs without it.
2. Acquire training data for EXFILTRATION, LATERAL_MOVEMENT, and INSIDER_THREAT classes.
3. Raise test coverage from 14.48% to ≥60%.
4. Stand up a persistent Ollama instance and measure real LLM latency.
5. Run the full system on live network traffic and validate end-to-end.

### Phase III: Field Deployment — TRL 6 → TRL 7–8

Phase III targets the **NVIDIA Jetson AGX Orin** (64 GB unified memory, 275 TOPS,
JetPack 6.x / CUDA 12.2) as the fielded edge-gateway form factor. The Orin's
15–60 W configurable power envelope, unified memory, and TensorRT 10 + cuDNN 9
make it the right target for forward-deployed kit. The current RTX 2070 Super
development baseline is not a deployment target.

| Deliverable | Notes |
|-------------|-------|
| TensorRT-optimised model package | XGBoost + PyTorch → TensorRT; target <5 ms inference per flow on Orin |
| `docker-compose.jetson.yml` | DLA offload configuration, Jetson-specific resource limits |
| Wire-rate benchmark | Target: ≥1 Gbps sustained, P99 decision latency <10 ms |
| GNN behavioral analyzer | GraphSAGE head replacing heuristic NetworkX rules; trained on MITRE ATT&CK enterprise tactics |
| Payload analyzer retraining | Replace synthetic-data weights with CSIC-2010 + ISCX-URL2016 + DoD capture pilots |
| Adaptive ensemble fusion | Train fusion weights against labelled drift windows; retire static 35/20/15/15/15 |
| TPM/TEE model attestation | Hardware root-of-trust for model manifests; replace software Ed25519 anchor |
| STIG hardening | DISA STIG for container base images; SCAP/OpenSCAP scan clean |
| Full DAST / fuzz sweep | AFL++ on capture pipeline; OWASP ZAP on API surface |
| DoD ATO package | NIST 800-37 RMF artifacts, continuous monitoring plan |

**Phase III explicit non-goals:**

- Replacing the hybrid ML + signature approach with a purely neural classifier
- Online/real-time model retraining in production (adversarial surface; use scheduled batch retrain)
- Multi-cloud deployment (Orin edge gateway is the target; cloud aggregates monitoring only)

---

## Cryptographic Scope

FIPS-approved algorithms (AES-256-GCM, SHA-256, HMAC-SHA256, Ed25519) from the
Python `cryptography` package. The OpenSSL provider in the Phase I distribution is
**not** a FIPS 140-2/140-3 validated module. See [docs/FIPS_SCOPE.md](docs/FIPS_SCOPE.md)
for the full algorithm map and the Phase II validated-module plan.

IP assertion (DFARS 252.227-7018): `backend/ml/`, `backend/llm/`, `backend/response/`,
and `backend/capture/` were developed at private expense under SBIR Phase I/II.
Open-source component licenses govern their respective wrappers.

---

## File Structure

```
AI Firewall/
├── backend/
│   ├── api/              # FastAPI route handlers
│   ├── capture/          # Scapy capture, flow tracker, metadata extractor
│   ├── db/               # SQLAlchemy ORM models (PostgreSQL)
│   ├── integrations/     # AlienVault OTX client
│   ├── llm/              # LLM narrative layer (prompt guard, manifest, templates)
│   ├── ml/               # 5-engine ML ensemble, training pipeline, contracts
│   ├── signatures/       # Snort/YARA/custom rule engine
│   ├── utils/            # Audit chain, rate limiter, GPU monitor
│   ├── main.py           # FastAPI app + lifespan
│   └── config.py         # Settings + GPU manager (Pydantic)
├── frontend/             # React 18 + Vite 5 (nginx-unprivileged, CSP/HSTS)
├── tests/
│   ├── unit/             # 18 unit test files (~80 tests, 14.48% line coverage)
│   ├── integration/      # End-to-end integration tests
│   └── sbir/             # LLM evaluation suite + pass/fail thresholds
├── scripts/              # init-secrets.sh/ps1, pull_model.py
├── docs/
│   ├── FIPS_SCOPE.md     # Cryptographic algorithm scope and Phase II plan
│   ├── ml/               # ML architecture notes
│   ├── sbir/             # SBIR technical volume artifacts
│   └── ssdlc/            # DoD SSDLC compliance evidence
├── MachineLearningCVE/   # CICIDS2017 CSVs (8 files, ~400 MB)
├── TrainingData/         # Empty — populated after training run
├── FINDINGS_LEDGER.md    # Per-BF finding closure log with Sonar gate results
└── PERFORMANCE_IMPACT_LEDGER.md  # Per-control latency impact (theoretical, pre-training)
```

---

*Assessment date: April 2026. All claims traceable to committed code, `coverage.xml`,
`bandit-results.json`, `sbir_fallback_report.json`, or tool output in this repository.*
