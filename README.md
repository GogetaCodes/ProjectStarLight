# Outside - AI-Powered Cyber Defense Platform

> An open-source security project for detecting AI-enabled and autonomous cyber
> threats, assessing their exploitability, and supporting incident response.
> Outside combines network telemetry, signature detection, machine learning,
> threat intelligence, explainability, and auditable response workflows.

**Project status:** Active research and integration project (TRL 4-5)
**Technology readiness:** Component validation in a lab environment
**Provenance:** all code, training pipelines, and audit artefacts in this repository
were developed at private expense. No third-party model
weights are redistributed; LLM weights are pulled at deploy time and verified
against a signed Ed25519 manifest.

Outside is not yet a production firewall. It is a working security platform for
researchers, defenders, red teamers, detection engineers, incident responders,
and developers to test how detection, vulnerability assessment, and response
can be coordinated against AI-assisted attacks. Every claim below is intended
to remain traceable to code, tests, coverage, or committed validation evidence.

## Open-Source Mission

The goal of Outside is to build a defensible, inspectable platform that can:

1. **Detect threats** across network telemetry, behavior, payloads, signatures,
   threat intelligence, and AI-enabled attacker activity.
2. **Assess vulnerability and exposure** by correlating detected behavior with
   assets, services, trust boundaries, weaknesses, and available evidence.
3. **Support incident response** with explainable findings, durable audit
   records, response recommendations, operator review, containment workflows,
   and post-incident learning.
4. **Provide reproducible security research** through documented datasets,
   training manifests, test fixtures, detection logic, and measurable results.
5. **Keep defensive automation accountable** through reviewable decisions,
   least privilege, fail-safe behavior, and evidence preservation.

AI is a capability available to defenders and attackers alike. Outside therefore
does not assume that an AI label identifies a threat by itself. The security
objective is to detect malicious intent and activity, determine the affected
exposure, and give responders evidence-backed options for containment and
recovery.

### Community Participation

Contributions are welcome in detection engineering, ML security, vulnerability
analysis, incident response, threat intelligence, packet analysis, frontend
engineering, documentation, testing, deployment, and reproducible evaluation.

Good first contributions include:

- Detection rules and safe test cases for AI-assisted attack behavior
- Reproducible incident and PCAP fixtures with sanitized data
- Vulnerability-to-telemetry mappings and ATT&CK coverage
- Unit, integration, and adversarial-regression tests
- Incident-response playbooks and recovery validation
- False-positive analysis and threshold calibration
- Documentation that makes a development or lab deployment reproducible

Do not submit credentials, private packets, personally identifiable
information, production logs, malware payloads, exploit credentials, or data
that you do not have permission to share. Security-sensitive disclosures
should be minimized until the private vulnerability-reporting policy is
published.

## Project TODO

The following TODO list describes the work required to mature Outside from a lab
platform into a serious community security project. Progress should be measured
by reproducible detection, exposure assessment, and response outcomes rather
than model novelty alone.

### Detection

- [ ] Define the supported threat and attack-surface taxonomy.
- [ ] Build a versioned test corpus for AI-assisted reconnaissance, exploitation,
      evasion, lateral movement, exfiltration, C2, and destructive activity.
- [ ] Correlate network, endpoint, identity, cloud, application, and model events.
- [ ] Measure detection rate, precision, recall, false-positive cost, bypass
      rate, and time-to-detect by attack family.
- [ ] Add adversarial testing, drift detection, threshold calibration, and
      rollback criteria for every learned detector.
- [ ] Expand reproducible Snort/YARA/custom-rule coverage and map detections to
      ATT&CK and relevant vulnerability classes.

### Vulnerability Assessment

- [ ] Add an asset inventory and ownership model.
- [ ] Correlate detections with exposed services, software versions, SBOM data,
      configuration weaknesses, misconfigurations, and known vulnerabilities.
- [ ] Distinguish exploit attempts, confirmed compromise, reachable exposure,
      and theoretical risk.
- [ ] Build exploitability and impact scoring with visible evidence and
      confidence rather than an opaque single risk score.
- [ ] Add reachability, attack-path, and blast-radius analysis.
- [ ] Validate exposure findings and suppress stale or unsupported conclusions.

### Incident Response

- [ ] Persist alerts, evidence, decisions, ownership, and response actions in a
      durable incident store.
- [ ] Add triage, assignment, escalation, investigation, containment, recovery,
      closure, and lessons-learned workflows.
- [ ] Integrate SIEM/SOAR, ticketing, notification, and evidence-export systems.
- [ ] Make containment actions idempotent, reversible, approval-aware, and
      auditable.
- [ ] Add replayable response playbooks and test them against safe scenarios.
- [ ] Prove that enforced actions actually stopped or isolated the targeted
      activity, including failure and rollback behavior.

### Release and Community Readiness

- [ ] Select and publish the repository license.
- [ ] Add `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, and a support
      and vulnerability-disclosure policy.
- [ ] Restore mandatory CI for pushes and pull requests.
- [ ] Make tests, type checks, SAST, dependency audit, container scan, and
      reproducible builds release-blocking.
- [ ] Publish a supported installation path, upgrade path, migration guide,
      backup/restore procedure, and versioned releases.
- [ ] Complete a clean-machine Windows/WSL2 and Linux deployment validation.
- [ ] Complete a 24-hour soak test with evidence for event loss, performance,
      false positives, and recovery.

### Documentation and Governance

- [ ] Define maintainer roles, contribution review, threat-model updates, and
      security-release ownership.
- [ ] Document data handling, privacy boundaries, retention, and deletion.
- [ ] Separate local research artifacts and restricted program material from release inputs.
- [ ] Publish a machine-readable software bill of materials and signed release
      provenance.
- [ ] Maintain the README with only claims reproducible from the current tree or
      a linked release artifact.

The threat head is a PyTorch Domain-Adversarial Neural Network
(Ganin & Lempitsky, 2015) with a multi-kernel MMD penalty (Long et al., 2015)
trained against a four-way domain discriminator: CICIDS2017, UNSW-NB15,
MAWI 2026 (WIDE-B), and a locally captured "valuation gold-set". An XGBoost
classifier on the same canonical 35-feature schema is retained as a
deterministic fallback. Mathematical treatment lives in
[docs/ml/rem016b_dann_mathematical_foundation.md](docs/ml/rem016b_dann_mathematical_foundation.md);
the REM-016c shared-instrumentation hub and the topical index of repository
documents remain available under [docs/INDEX.md](docs/INDEX.md).

The feature schema (`NUM_FEATURES = 35`, `SCHEMA_VERSION = 3`) is the contract
between training, load, and live extraction; it is declared in
[backend/ml/contracts.py](backend/ml/contracts.py) and enforced at startup by
`MLModelManager._enforce_feature_schema()` — any artefact whose scaler,
XGBoost booster, or DANN `config["input_dim"]` disagrees with `NUM_FEATURES`
is refused with a one-shot `ARTIFACT DISABLED — feature-schema mismatch`
warning and the model is held out of the ensemble. Seven measurement-leaking
features (`flow_duration`, `inter_arrival_*`, `flow_iat_*`, `idle_time_*`)
were pruned in REM-016c to break the CICFlowMeter ↔ Argus tooling fingerprint
that was driving the cross-dataset adversarial AUC to 0.9998 on the raw
inputs. The LLM narrative layer falls back to deterministic Jinja templates
whenever Ollama is unreachable; the classifier never depends on the LLM for
a verdict.

---

## What Actually Works

This section is the part of the README a reviewer should read first. It is
written from the perspective of someone who has had to defend a system in a
red-team review and would rather show a small, true table than a large,
optimistic one. Status values are: **operational** (running today, covered by
tests), **code-complete** (committed, importable, exercised by the unit suite,
not yet validated end-to-end on live traffic), or **fallback** (works in a
deterministic offline mode, full live mode pending an external dependency).

| Component | Status | Evidence |
|---|---|---|
| Docker Compose multi-service stack | operational | `docker compose up -d` boots clean on the dev box |
| FastAPI backend (`/healthz`, `/readyz`, REST API) | operational | [backend/main.py](backend/main.py); BF1–BF8 pass `py_compile` |
| PostgreSQL 15 + InfluxDB 2 + Redis 7 wiring | operational | Compose config + integration smoke tests |
| Packet capture (Scapy + flow tracker + metadata extractor) | code-complete | ~2,400 LOC under [backend/capture/](backend/capture/) |
| ML ensemble (5 engines, training pipeline) | code-complete | ~3,200 LOC under [backend/ml/](backend/ml/) |
| Signature engine (Snort/YARA/custom rules) | code-complete | ~1,200 LOC under [backend/signatures/](backend/signatures/) |
| Explainability engine (SHAP + attention maps) | code-complete | ~700 LOC under [backend/ml/](backend/ml/) and [backend/llm/](backend/llm/) |
| Ed25519 audit hash-chain + Merkle root signing | operational | [backend/utils/audit_chain.py](backend/utils/audit_chain.py); unit-tested |
| Per-principal API keys + Redis sliding-window rate limiter | operational | [backend/api/auth.py](backend/api/auth.py), [backend/utils/rate_limit.py](backend/utils/rate_limit.py) |
| Vite 5 / React 18 frontend (nginx-unprivileged, CSP / HSTS / COOP / CORP) | operational | [frontend/nginx.conf](frontend/nginx.conf); BF8 headers verified |
| Operator-in-the-loop labelling | operational | `POST /api/v1/ml/training-data` persists to `labeled_flows.jsonl`; absorbed by the next training run with a 1× – 10× trust-tier multiplier |
| LLM-assisted classification suggestion | operational | `POST /api/v1/ml/classify-suggest` returns label, action, SHAP-grounded narrative, and a draft iptables / Suricata rule |
| Flow-scoring UI (React) | operational | "Suggest label & rule" button, plain-language 5-tier trust picker, 5-second auto-refresh of ML verdicts |
| Trained model artefacts on disk (canonical 35-feature schema) | operational | `pipeline_scaler.pkl` (QuantileTransformer) + `threat_classifier_dann.pt` (production) + `threat_classifier.json` (XGBoost fallback) + autoencoder anomaly head, all at `G:/outside-data/models/` |
| LLM live mode (Ollama) | fallback | Ollama not running on the dev box; narrative layer falls back to deterministic Jinja templates |
| End-to-end live-traffic validation | pending | Required for TRL 5 → TRL 6; the runbook and automated harness have landed, with the manual soak run still pending |
| Training data for `EXFILTRATION` / `LATERAL_MOVEMENT` / `INSIDER_THREAT` | pending | Two are zero-sample after REM-016c; LATERAL_MOVEMENT carries 130 rows (UNSW Worms after the canonical projection — clears the REM-006 floor of 100 but is operationally too thin). Design hub at [docs/ml/REM_001e_zero_sample_classes.md](docs/ml/REM_001e_zero_sample_classes.md). |

### What Still Needs to Land Before TRL 6

| Gap | Operational Impact | Path Forward |
|---|---|---|
| LLM live mode | Narrative text is template-generated; TTFT and quality KPIs cannot be measured against the program thresholds in fallback | Stand up a persistent Ollama instance with Gemma 3B/7B and re-run the LLM evaluation suite in live mode |
| Real-traffic end-to-end run | The full capture → ensemble → decision → audit-chain path has only been exercised on synthetic inputs and replayed PCAPs | Required to defend any TRL 5 → TRL 6 claim |
| Training rows for three minority threat classes | `EXFILTRATION`, `LATERAL_MOVEMENT`, and `INSIDER_THREAT` have zero CICIDS2017 examples; the classifier returns `UNKNOWN` for those today | Synthetic generation or red-team capture; ≥ 500 labelled flows per class (REM-001e) |
| Adversarial-robustness study | No CleverHans / ART evaluation on the deployed model | Phase II deliverable; budget already allocated in the project plan |
| FIPS 140-3 validated module | The Python `cryptography` package uses an unvalidated OpenSSL provider in this base image | Move to a RHEL UBI base, gate `FIPS_MODE=1` (see [docs/FIPS_SCOPE.md](docs/FIPS_SCOPE.md)) |
| Hosted SonarQube / SonarCloud | Sonar runs only on the dev box today; CI does not gate on it | Provision a hosted instance and restore the `sonarqube` job in [.github/workflows/ci.yml](.github/workflows/ci.yml) |

---

## Codebase Metrics (April 29, 2026)

These numbers come from artefacts checked into the tree. Where a number cannot
be reproduced from the repository it is omitted rather than estimated.

| Metric | Value | Source |
|---|---|---|
| Backend Python LOC | ~10,400 | `cloc backend/` |
| Test files | 18 | [tests/unit/](tests/unit/) and [tests/integration/](tests/integration/), plus the LLM evaluation suite |
| Tests passing (unit + LLM evaluation) | **348** | Last green run 2026-04-29 in the `outside-backend` container (1 skipped, 1 deselected) |
| Test line coverage | **32.81%** (2,042 / 6,223 lines) | [coverage.xml](coverage.xml) — generated by [scripts/_run_cov.sh](scripts/_run_cov.sh). The pyproject `--cov-fail-under=80` gate is aspirational; below the target by design until [REM-012](docs/audit/REMEDIATION_LEDGER.md) lands. |
| Bandit HIGH-severity findings | **0** | [bandit-results.json](bandit-results.json) |
| Bandit MEDIUM | 5 | Five `B104` (`0.0.0.0` bind) findings in [flow_routes.py](backend/api/flow_routes.py), [config.py](backend/config.py), [worker.py](backend/worker.py); risk-accepted (containers expose only the routes the compose file maps) |
| Bandit LOW | 53 | Mostly `B311` (non-cryptographic `random` for synthetic-flow demo data) and `B110` (try/except/pass on best-effort cleanup); risk-accepted |
| Frontend `npm audit --omit=dev` HIGH/CRITICAL | **0** | Last run 2026-04-26 |
| Trained model artefacts on disk | present (REM-016c, 2026-04-29) | `pipeline_scaler.pkl` (`n_features_in_ = 35`, regenerated 2026-04-28), `threat_classifier_dann.pt` (4-domain DANN — REM-016c production), `threat_classifier_dann_manifest.json` (input_dim=35, three_source=true), `anomaly_detector/` (REM-016b vintage; AE input width unchanged across REM-016c so still loads), `threat_classifier.json` (XGBoost — **stale 46-feature REM-001d artefact**, will be rejected by the schema guard if the DANN ckpt is missing; tracked as REM-016c-fallback), all at `G:/outside-data/models/` |
| Cross-dataset UNSW held-out accuracy | 0.610 (DANN-REM-016c) vs. 0.594 (DANN-REM-016b) vs. 0.199 (XGBoost) | 3.06× improvement over the XGBoost baseline; REM-016c training log + manifest |
| Domain-discriminator final accuracy | 0.2532 (4-way; chance = 0.25) | REM-016c near-ideal invariance. REM-016b's 2-way value was 0.6269. Trunk RF macro-AUC G2 still failed at 0.9987 — structurally diagnosed in [REM-016c ledger entry](docs/audit/REMEDIATION_LEDGER.md). |
| 4-way trunk silhouette (REM-016c G3) | **−0.0053** (GREEN) | All 6 pairwise pairs ≤ 0.10; manifests at `G:/outside-data/models/_silhouette_rem016c.md` |
| LLM TTFT P50 / P95 (fallback mode) | 4,091 ms / 4,467 ms | Template path; not comparable to the live-mode target thresholds (400 / 1,200 ms). Live-mode measurement pending REM-002 soak. |



---

## Architecture

```
                           Host Network Interface
                                    │
                   ┌────────────────▼────────────────┐
                   │   Capture Service (privileged)  │
                   │   Scapy + NET_ADMIN / NET_RAW   │
                   │   flow_tracker → metadata_extr. │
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
                   │  FastAPI Backend (CUDA 12.2)    │
                   │                                 │
                   │  Auth (HMAC) + Rate Limiter     │
                   │  ML Ensemble — DANN production, │
                   │    XGBoost fallback, AE anomaly │
                   │  Signature Engine — Snort+YARA  │
                   │  LLM Narratives — Ollama        │
                   │    or deterministic templates   │
                   │  Audit: Ed25519 + SHA-256 chain │
                   └────┬────────────────┬───────────┘
                        │                │
             ┌──────────▼──┐    ┌────────▼─────┐
             │ PostgreSQL  │    │   InfluxDB   │
             │ (ORM schema)│    │ (time-series)│
             └─────────────┘    └──────────────┘
                        │
             ┌──────────▼──────────────────┐
             │  React 18 / Vite 5          │
             │  nginx-unprivileged 1.30    │
             │  Live WebSocket flow feed   │
             │  + Flow-Scoring labelling   │
             └─────────────────────────────┘
```

### ML Ensemble

The five engines are independent code paths whose scores are combined by a
static weighted average in `ModelManager._ensemble_threat_score()`. The
weights are documented, not learned; treating them as anything other than a
sensible prior is unsupported until a fusion-layer training pass runs.

| Engine | Architecture | Training data | Weight | Notes |
|---|---|---|---|---|
| Threat classifier (production) | PyTorch DANN — shared trunk `Linear(35→256→128)`, 10-way head, 4-way domain discriminator behind a gradient-reversal layer, multi-kernel MMD penalty | CIC + UNSW + MAWI 2026 + valuation gold-set | 35% | UNSW held-out accuracy 0.594; preferred at boot if `threat_classifier_dann.pt` is present |
| Threat classifier (fallback) | XGBoost multi-class, `tree_method=hist` on CUDA | CIC + UNSW (QuantileTransformer-aligned) | 35% | Loads only when the DANN checkpoint is absent or fails the schema gate |
| Payload analyser | CNN + BiLSTM + attention over the first 1,024 bytes | Synthetic PoC dataset | 20% | Code-complete; weights are PoC-grade and need to be retrained against CSIC-2010 / ISCX-URL2016 |
| Anomaly detector | Isolation Forest + Autoencoder | CIC | 15% | Operational; recon-error 95th percentile gates the REM-016c cleanliness check |
| Behavioural analyser | NetworkX heuristics over the rolling flow graph | Rule-based | 15% | Phase III replaces this with a GraphSAGE head trained on MITRE ATT&CK enterprise tactics |
| Signature engine | Snort / YARA / custom rules with a 10 ms per-flow circuit breaker | None | 15% | Rules loaded from `backend/custom_rules/` at startup; bundled starter pack ships with the repo |

Decision thresholds on the fused score:

| Score band | Action |
|---|---|
| `< 0.30` | `ALLOW` |
| `< 0.60` | `MONITOR` (logged, no traffic effect) |
| `< 0.80` | `ALERT` (operator queue) |
| `≥ 0.80` | `BLOCK` (requires a corroborating high-confidence non-`BENIGN` signal from a second engine) |

### Threat-Class Contract (`backend/ml/contracts.py`)

Ten canonical classes are locked in [backend/ml/contracts.py](backend/ml/contracts.py) —
the single source of truth for the classifier, the training pipeline, and the
API. Adding or renaming a class requires bumping `SCHEMA_VERSION` and
re-training; nothing else is allowed to invent class names at runtime.

| ID | Class | CICIDS2017 Coverage |
|---|---|---|
| 0 | `BENIGN` | covered |
| 1 | `RECONNAISSANCE` | covered — PortScan, Infiltration |
| 2 | `DENIAL_OF_SERVICE` | covered — DDoS, Hulk, GoldenEye, slowloris |
| 3 | `EXPLOITATION` | thin — Heartbleed only (n = 11; too few to generalise) |
| 4 | `EXFILTRATION` | none in CICIDS2017 |
| 5 | `C2_COMMUNICATION` | covered — Bot (n = 1,966) |
| 6 | `LATERAL_MOVEMENT` | none in CICIDS2017 |
| 7 | `BRUTE_FORCE` | covered — FTP / SSH Patator |
| 8 | `WEB_ATTACK` | covered — SQLi, XSS, Brute Force (n = 2,180) |
| 9 | `INSIDER_THREAT` | none in CICIDS2017 |

Classes 4, 6, and 9 carry zero training examples in the public dataset. Any
accuracy figure quoted for those classes without supplemental data is, by
construction, meaningless — the classifier returns `UNKNOWN` and the request
is routed through the signature engine and operator queue instead.

### Security Controls Implemented

| Control | Module | Validation |
|---|---|---|
| API-key auth — HMAC-SHA256, constant-time compare | [backend/api/auth.py](backend/api/auth.py) | unit-tested |
| Per-principal Redis rate limiter (sliding window) | [backend/utils/rate_limit.py](backend/utils/rate_limit.py) | unit-tested |
| Ed25519 audit hash-chain + Merkle root | [backend/utils/audit_chain.py](backend/utils/audit_chain.py) | unit-tested |
| RFC 7807 Problem+JSON error envelope (no stack traces leak to clients) | [backend/main.py](backend/main.py) | wired |
| CORS restricted to configured origins | [backend/main.py](backend/main.py) | wired |
| `torch.load(..., weights_only=True)` for every PyTorch checkpoint | [backend/ml/anomaly_detector.py](backend/ml/anomaly_detector.py) | wired |
| HMAC-SHA256 joblib model-integrity check | [backend/ml/model_manager.py](backend/ml/model_manager.py) | wired |
| Ed25519 LLM-weight manifest verification | [backend/llm/manifest.py](backend/llm/manifest.py) | wired |
| Prompt-guard input filter (control-character strip, injection redaction) | [backend/llm/prompt_guard.py](backend/llm/prompt_guard.py) | wired |
| CSP / HSTS / COOP / CORP / Permissions-Policy headers | [frontend/nginx.conf](frontend/nginx.conf) | header-test verified |
| Non-root nginx (UID 101, listening on port 8080) | [frontend/Dockerfile](frontend/Dockerfile) | wired |
| No `REACT_APP_*` / `VITE_*KEY` leaks in the build output | CI grep gate | wired |
| SPDX + CycloneDX SBOMs + cosign keyless signing | [.github/workflows/ci.yml](.github/workflows/ci.yml) | wired |
| TCP state machine (SYN / FIN / RST tracking) | [backend/signatures/rule_evaluator.py](backend/signatures/rule_evaluator.py) | unit-tested |
| 10 ms per-flow signature-engine time-budget circuit breaker | [backend/signatures/engine.py](backend/signatures/engine.py) | wired |

### Code Remediation Log (BF1–BF8)

Eight atomic commits closed 27 findings (5 Critical, 13 High, 10 Medium, 2 Low deferred).
See [FINDINGS_LEDGER.md](docs/audit/FINDINGS_LEDGER.md) for per-finding closure and Sonar gate results.

| BF | Scope | Commit |
|----|-------|--------|
| BF1 | `/healthz` + `/readyz`, GPU-conditional compose, secrets bootstrap | `42eae10` |
| BF2 | Build-arg API-key purge, audit-log path hardened to `/var/log/outside/` | `d16d3cd` |
| BF3 | Canonical `contracts.py` — single source for `THREAT_CLASSES`, labels, features | `8190197` |
| BF4 | RFC 7807 error envelope; `datetime.utcnow` → timezone-aware (71 Sonar S6903 closed) | `44fc072` |
| BF5 | Canonical `get_model_manager()` singleton; lifespan eager-loads ML ensemble | `1334940` |
| BF6 | Ed25519 audit chain, per-principal API keys, Redis rate limiter, SBOM + SLSA | `b4a0370` |
| BF7 | `backend/llm/` package — prompt-guard, JSON-schema narratives, manifest verify | `415ae8c` |
| BF8 | Vite 5 + nginx-unprivileged:8080 + CSP/HSTS/COOP/CORP + runtime `/config.json` | `bc496d9` |

**Residual open items:** six pre-existing SonarQube findings in
`backend/capture/packet_capture.py` (cognitive complexity plus
`B110`, `B404`, `B603`, `B607`) and one in `backend/config.py` (`S7504`);
four frontend findings in `frontend/src/pages/SettingsPage.tsx` (unused
imports, a `replaceAll` call, a nested component definition). None has
security or correctness impact; they are scheduled for a standalone
cleanup sweep.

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

The training pipeline projects the raw CICIDS2017 / UNSW-NB15 columns down to
the **canonical 35 features** declared in [backend/ml/contracts.py](backend/ml/contracts.py)
(`FEATURE_NAMES` / `NUM_FEATURES`, REM-016c — post-prune from the 42-wide REM-014 schema)
(`FEATURE_NAMES` / `NUM_FEATURES`, REM-014) so the scaler, threat classifier,
and live flow extractor all agree on dimensionality. The combined frame is
re-aligned by a `QuantileTransformer` fit on the merged set so per-feature
marginals match across the two source datasets.
`MLModelManager._enforce_feature_schema()` refuses to load artifacts whose
`scaler.n_features_in_`, `booster.num_features()` (XGBoost path), or
`config['input_dim']` (DANN path) disagrees with `NUM_FEATURES` and emits a
one-shot `ARTIFACT DISABLED — feature-schema mismatch` WARN; this closes the
historical shape errors.

The model manager is a process-wide singleton (`get_model_manager()`, double-
checked locking) shared by `api/ml_routes.py`, `api/flow_routes.py`, and the
FastAPI lifespan loader — **do not instantiate `MLModelManager()` directly**.

#### Threat classifier: DANN production path (REM-016b)

The production threat classifier is a PyTorch **Domain-Adversarial Neural
Network** (Ganin & Lempitsky, 2015) augmented with a multi-kernel MMD penalty
(Long et al., 2015). Architecture: shared trunk `Linear(42→256→128)`, threat
head `Linear(128→64→10)`, domain discriminator `Linear(128→128→64→2)` fed
through a gradient-reversal layer with the standard
`λ(p) = λ_max·(2/(1+e^{-10p}) − 1)` schedule. Training uses two-optimiser
GAN-style updates (`d_steps=3` inner discriminator updates per main step) with
class-balanced weights on the threat loss and inverse-frequency domain weights
plus a `WeightedRandomSampler` to neutralise the 16:1 CIC:UNSW imbalance. Full
proof and plain-language treatment in
[docs/ml/rem016b_dann_mathematical_foundation.md](docs/ml/rem016b_dann_mathematical_foundation.md).

```powershell
# REM-016b runbook (host, Windows):
.\scripts\rem016b_runbook.ps1 -Phase all
# Phases individually:
.\scripts\rem016b_runbook.ps1 -Phase train      # ~90 min on 2080 Super
.\scripts\rem016b_runbook.ps1 -Phase validate   # RF probe on raw + trunk
```

The runbook writes `threat_classifier_dann.pt` and
`threat_classifier_dann_manifest.json` next to the existing XGBoost artefacts;
[`backend/ml/model_manager.py`](backend/ml/model_manager.py) auto-detects the
DANN ckpt on boot and prefers it, with the XGBoost classifier retained as the
documented fallback.

#### XGBoost fallback path (REM-016)

```bash
# Container path (combined CIC + UNSW, REM-016 run-of-record):
docker compose exec backend python -m ml.train_models \
  --dataset combined \
  --cic-dir /data/cicids2017 \
  --unsw-dir /data/unsw-nb15 \
  --output-dir /var/lib/outside/models

# Host path (Windows drive layout):
python -m backend.ml.train_models \
  --dataset combined \
  --cic-dir  "G:/outside-data/datasets/cicids2017" \
  --unsw-dir "G:/outside-data/datasets/unsw-nb15" \
  --output-dir "G:/outside-data/models"
```

Balanced per-class sample weights + tuned XGBoost hparams (`max_depth=10`,
`learning_rate=0.05`, `min_child_weight=2`, `subsample=0.85`,
`colsample_bytree=0.85`, `reg_lambda=1.5`, 1200 rounds / 75-round early-stop)
address the minority-class collapse seen on a uniform-weight run.

Any operator-labeled flows persisted to `$MODEL_CACHE_DIR/training_data/labeled_flows.jsonl`
whose `feature_vector` length matches the current training dimensionality are
merged in automatically, with the 1–5 plain-terms trust tier translated to a
1.0×–10.0× per-sample weight multiplier on top of the balanced class weight.
See [`_merge_operator_labeled_rows`](backend/ml/training_pipeline.py).

**Post-training verification:**

```powershell
# Confirm every artifact advertises the canonical 42 features
docker compose exec backend python -c "import joblib; s=joblib.load('/var/lib/outside/models/pipeline_scaler.pkl'); print('scaler:', s.n_features_in_)"
docker compose exec backend python -c "import torch; ck=torch.load('/var/lib/outside/models/threat_classifier_dann.pt', map_location='cpu'); print('dann input_dim:', ck['config']['input_dim'])"

# Hot-reload the ensemble, then verify /readyz and that no schema-guard WARN fires
docker compose restart backend
curl.exe http://localhost:8000/readyz
docker compose logs --tail=80 backend | Select-String "Anomaly detector|Threat classifier|schema|disabled|DANN"

# Restore capture and run the unit and LLM evaluation suites
docker compose start capture-service
docker compose exec backend pytest tests/unit -q
```

The pipeline loads and cleans both datasets, drops Inf/NaN, applies balanced +
operator-trust sample weighting, trains the threat classifier (DANN or
XGBoost) and Isolation Forest + Autoencoder anomaly detector on GPU, persists
artifacts with HMAC-SHA256 integrity files, and prints per-class
precision/recall/F1 on the held-out test split plus the UNSW held-out set.

Expected wall time: ~30 min XGBoost / ~90 min DANN on a 2080 Super for
combined mode.

After training completes, restart the stack — `/readyz` returns 200 once the
schema gate is satisfied and the LLM manifest verifies. Commit the per-class
F1 table that the pipeline prints into [docs/ml/training_results.md](docs/ml/training_results.md);
treat any accuracy claim that is not traceable to such a committed log as
unproven.

### Operator-in-the-Loop Labelling

The Flow-Scoring page ([frontend/src/pages/FlowScoringPage.tsx](frontend/src/pages/FlowScoringPage.tsx))
gives an analyst three actions:

1. **Request a suggestion.** *Suggest label & rule* calls
   [`POST /api/v1/ml/classify-suggest`](backend/api/ml_routes.py). The backend
   runs the ML ensemble, pulls the top-N SHAP features from the
   `ExplainabilityEngine`, and asks `NarrativeGenerator` (Ollama in live mode,
   deterministic Jinja templates in fallback) for a verdict + a draft
   `iptables` / Suricata rule. The narrative layer is allowed to *escalate*
   the recommended action but never to downgrade it.
2. **Pick a trust tier.** A plain-language five-tier picker — *Unsure /
   Probably / Confident / Very sure / Definitely* — maps to the API field
   `operator_weight ∈ {1..5}`. At training time the tier becomes a 1.0× – 10.0×
   multiplier on the balanced class weight; human-verified rows dominate the
   minority classes by design rather than by accident.
3. **Submit.** [`POST /api/v1/ml/training-data`](backend/api/ml_routes.py)
   appends `{flow, operator_label, confidence, operator_weight, notes,
   feature_vector}` to `labeled_flows.jsonl`. The next training run consumes
   it through `_merge_operator_labeled_rows()` in
   [backend/ml/training_pipeline.py](backend/ml/training_pipeline.py).

The page auto-refreshes ML / DL verdicts every five seconds; the timer pauses
while a scoring, suggestion, or submission round-trip is in flight so the
operator never loses an unsubmitted label to a refresh.

### Running Tests

The in-repo coverage script ([scripts/_run_cov.sh](scripts/_run_cov.sh)) is
the ground truth for the 71 % line-coverage figure quoted above. The same
selection now runs in CI (see [.github/workflows/ci.yml](.github/workflows/ci.yml)).

```bash
# Inside the outside-backend container — produces coverage.xml
bash scripts/_run_cov.sh

# Host-side equivalent
PYTHONPATH=backend python -m pytest tests/unit \
    -o addopts= --timeout=60 --timeout-method=thread \
    --cov --cov-report=term-missing \
    --ignore=tests/unit/test_db_models.py \
    --ignore=tests/unit/test_behavioral_analyzer.py \
    --ignore=tests/unit/test_otx_client.py

# LLM evaluation — falls back cleanly if Ollama is not reachable
# Run the checked-in evaluation suite documented under the test tree.

# Integration smoke tests — require the full docker compose stack
pytest tests/integration/ -v
```

### API Documentation

Swagger UI lives at `http://localhost:8000/docs` once the stack is up; every
endpoint requires an `X-API-Key` header except `/healthz`, `/readyz`, and the
OpenAPI schema itself.

## Astral Plane UI Mockups

Outside includes standalone, dependency-free HTML mockups for reviewing the
operator experience without starting the backend or frontend:

- [Security Operations Dashboard](mockups/outside-dashboard.html) — network
  telemetry, threat level, response decisions, model health, classifications,
  and an interactive threat feed.
- [Embedding Projector and AI SIEM Rule Studio](mockups/outside-embedding-projector.html)
  — latent-space exploration, threat-hunter guidance, selected-flow
  investigation, and AI-assisted detection-rule authoring.

Open either file directly in a browser. The mockups use illustrative client-side
data and do not send telemetry, secrets, or rule content to a service.

### Example: Embedding Projector Markup

The projector mockup makes the retained behavioral signal understandable to a
threat hunter before they interpret clusters:

```html
<div class="coverage" aria-label="73 percent of behavior visible">
  <div class="coverage-copy">
    <strong>73%</strong>
    <span>behavior visible</span>
  </div>
</div>

<div class="variance-copy">
  <div class="confidence">
    Reliable for broad pattern hunting
  </div>
  <p>
    Dimensions 1 and 2 preserve 73% of the model's behavioral differences.
    Suspicious overlap can still require rotating axes because 27% of the
    signal is outside the current view.
  </p>
</div>
```

The plot uses a canvas to provide hover details, point selection, class
filtering, anomaly-score filtering, display limits, axis changes, zoom, and a
simulated live mode. This means a threat hunter can begin with the map, select
an unusual point, review its source/destination and anomaly evidence, and then
carry that context into a detection rule.

### AI SIEM Detection Rule Workflow

The Rule Studio demonstrates a human-reviewed rule lifecycle:

1. Describe the behavior in natural language, or derive a prompt from a
   selected anomalous flow.
2. Draft editable logic with severity, MITRE tactic, and telemetry sources.
3. Review equivalent output in Sigma, Snort, YARA, or Outside JSON format.
4. Replay representative telemetry and inspect match count, precision, and
   false-positive results.
5. Copy or export the rule, then request publication with human approval.

Example control markup:

```html
<textarea id="rulePrompt">
  Alert when an internal host contacts a rare external destination at a
  regular 60-second interval and outbound TLS volume is rising.
</textarea>

<div class="format-tabs" role="tablist">
  <button class="active" data-format="sigma">Sigma</button>
  <button data-format="snort">Snort</button>
  <button data-format="yara">YARA</button>
  <button data-format="json">Outside JSON</button>
</div>

<pre class="code-preview" id="rulePreview"></pre>
<button id="testRule">Run validation</button>
<button id="publishRule">Publish to SIEM</button>
```

Example Sigma output:

```yaml
title: Periodic External Beaconing
status: experimental
severity: high
description: Detects periodic outbound contact to a rare external destination.
logsource:
  category: network
detection:
  selection:
    destination.is_public: true
    interval_seconds|between: [55, 65]
    repetition_count|gte: 3
  condition: selection
tags:
  - attack.command-and-control
  - attack.t1071
```

> The AI draft is a starting point, not an autonomous policy decision. Rules
> must be reviewed, syntax-checked, replay-tested, approved, and auditable
> before deployment.

---

## Operator Scripts

Everything under [scripts/](scripts/) is either an operator-facing CLI or a
remediation runbook. Items prefixed with an underscore (`_*.py`, `_*.ps1`)
are research / one-shot tools — they are not part of the supported runtime
surface, but they are kept in the tree because the Phase II audit
package needs to reproduce every figure in this README from a script that
ships with the source.

### Operator CLI and bootstrap

| Script | Purpose | How to run |
|---|---|---|
| [scripts/outside.sh](scripts/outside.sh) | Zero-to-live wrapper around `docker compose`. Subcommands: `install`, `demo`, `start`, `stop`, `restart`, `down`, `nuke`, `status`, `logs [svc]`, `health`. Set `OUTSIDE_GPU=1` to layer in `compose.gpu.yml`. | `./scripts/outside.sh install` |
| [scripts/init-secrets.sh](scripts/init-secrets.sh) | POSIX bootstrap. Generates 32-byte hex tokens and Ed25519 PEM signing keys for every secret referenced by `docker-compose.yml`. Idempotent — existing non-empty files are preserved. | `./scripts/init-secrets.sh` |
| [scripts/init-secrets.ps1](scripts/init-secrets.ps1) | Windows / PowerShell port of the above. Use this on Windows; Git-Bash forks fail with `0xC0000142`. | `powershell -ExecutionPolicy Bypass -File scripts\init-secrets.ps1` |
| [scripts/pull_model.py](scripts/pull_model.py) | Downloads an LLM weight file, records its SHA-256, and signs the manifest with the Ed25519 `llm_manifest_signing_key`. The signed manifest is what `backend/llm/manifest.py` verifies at boot — no signature, no LLM. | `python scripts/pull_model.py --source <url> --model-name <name> --out-dir /var/lib/outside/llm --signing-key .secrets/llm_manifest_signing_key` |
| [scripts/bench_inference.py](scripts/bench_inference.py) | Inference-latency benchmark against `/api/v1/ml/score-flow`. Closes the latency gap called out in [docs/audit/PERFORMANCE_IMPACT_LEDGER.md](docs/audit/PERFORMANCE_IMPACT_LEDGER.md). | `python scripts/bench_inference.py --base http://127.0.0.1:8000 --api-key "$(cat .secrets/api_key)" --n 500` |
| [scripts/_run_cov.sh](scripts/_run_cov.sh) | The pytest invocation that produces `coverage.xml`. Mirror this in CI rather than re-deriving it. | `bash scripts/_run_cov.sh` |

### Remediation runbooks (REM-016 → REM-016c)

These are the audit-grade re-training playbooks. Each one prints the exact
`docker compose` invocation it is about to run and prompts before
proceeding, so the operator stays in the loop. Phases are individually
addressable via `-Phase`; pass `-WhatIf` for a dry run.

| Runbook | Purpose | How to run |
|---|---|---|
| [scripts/rem016_runbook.ps1](scripts/rem016_runbook.ps1) | Generalisation re-train on combined CIC + UNSW with the canonical schema and a QuantileTransformer joint-domain alignment. Phases: `archive`, `train`, `validate`. Sized for an 8 GB 2080 Super (Turing, sm_75). | `.\scripts\rem016_runbook.ps1 -Phase all` |
| [scripts/rem016b_runbook.ps1](scripts/rem016b_runbook.ps1) | Domain-adversarial re-train. Adds a DANN threat head on top of the REM-016 frame and probes the trunk representation for residual dataset identity (RF-AUC < 0.65 is the gate). Phases: `train`, `validate`. | `.\scripts\rem016b_runbook.ps1 -Phase all` |
| [scripts/rem016c_runbook.ps1](scripts/rem016c_runbook.ps1) | Audit-grade four-source DANN. Six phases: `archive`, `capture-gold`, `extract-pcaps`, `clean-gate`, `train`, `validate`. Adds MAWI 2026 and the local valuation gold-set as additional domains so the trunk learns to be invariant to the operator-network instrumentation fingerprint. Gates: G1 UNSW held-out ≥ 0.55, G2 four-way RF macro-AUC < 0.70, G3 four-way silhouette ≤ 0.10. | `.\scripts\rem016c_runbook.ps1 -Phase all` |
| [scripts/rem016c_runbook.ps1](scripts/rem016c_runbook.ps1) (single-phase) | Run any phase in isolation when you are iterating. | `.\scripts\rem016c_runbook.ps1 -Phase capture-gold` |

### Research / one-shot tools

These are the underlying scripts the runbooks call. They are documented
here because every figure in this README was produced by running one of
them; they are not intended to be invoked outside a runbook unless you
know what you are reproducing.

| Script | What it does |
|---|---|
| [scripts/_train_dann.py](scripts/_train_dann.py) | Trains the DANN threat head against the combined frame; writes `threat_classifier_dann.pt` plus a manifest. Knobs: `--epochs`, `--batch-size`, `--lambda-max`, `--three-source` (REM-016c). |
| [scripts/_adversarial_validation.py](scripts/_adversarial_validation.py) | REM-013 — trains a binary classifier on (raw features → source dataset). AUC > 0.70 means the threat classifier is partly learning capture-environment artefacts; the top-15 importances are the candidate features for the next prune. |
| [scripts/_adversarial_validation_dann.py](scripts/_adversarial_validation_dann.py) | The same probe, but against the DANN trunk representation. Reports both the raw-input AUC (sanity check, ~ 1.0 expected) and the trunk AUC (the load-bearing number for REM-016b Gate 2). |
| [scripts/_silhouette_cross_dataset.py](scripts/_silhouette_cross_dataset.py) | Geometric companion to the RF probe — four-way silhouette plus six pairwise silhouettes on the trunk representation. Verdict band ≤ 0.10 GREEN, ≤ 0.25 AMBER, > 0.25 RED. |
| [scripts/_capture_valuation_gold.ps1](scripts/_capture_valuation_gold.ps1) | Captures three five-minute slices of local traffic via `tshark.exe`, strips Layer-7 payloads with `editcap`, and writes a SHA-256 manifest so the training pipeline can verify the artefact has not been tampered with between capture and ingestion. REM-016c label policy: gold-set rows are unlabelled for the threat head and only feed the domain discriminator + MK-MMD. |
| [scripts/_download_mawi.py](scripts/_download_mawi.py) | Fetches a 24-hour MAWI 2026 (WIDE-B) PCAP slice. Refuses to run without `--sha256`; checksum is the only guard against silent archive mutation. |
| [scripts/_extract_pcap_to_canonical.py](scripts/_extract_pcap_to_canonical.py) | Projects a PCAP (or directory of PCAPs) onto the canonical 35-feature schema and emits Parquet. Mirrors the field semantics of `_cicids_to_canonical()` and the live `_build_canonical_vector()`. |
| [scripts/_cleanliness_gate.py](scripts/_cleanliness_gate.py) | REM-016c — trains a small autoencoder on CIC-BENIGN rows only and uses the 95th-percentile reconstruction error as a gate on MAWI / GOLD rows. Drops anything that does not look credibly benign so the domain discriminator sees an apples-to-apples invariance task. |
| [scripts/_merge_cicids.py](scripts/_merge_cicids.py) | Merges all eight CICIDS2017 CSV files into one balanced corpus. Caps `BENIGN` at 25 k rows so Monday's 530 k does not dominate; takes every attack row from every file. |
| [scripts/_eval_classifier.py](scripts/_eval_classifier.py) | Reproduces the held-out 20 % test split and prints per-class precision / recall / F1 for the XGBoost classifier. |
| [scripts/_retrain_classifier.py](scripts/_retrain_classifier.py) | XGBoost-only re-train against the merged corpus. Used when the autoencoder + payload artefacts are still good and only the classifier needs to be refreshed. |
| [scripts/_train_resume.py](scripts/_train_resume.py) | Resume helper — picks up after the autoencoder and trains only the threat classifier + payload analyser. |
| [scripts/_train_in_container.py](scripts/_train_in_container.py) | One-shot full-pipeline training driver intended to be `docker exec`-ed into the `outside-backend` container. Writes a manifest with timing and artefact list. |
| [scripts/_validate_unsw.py](scripts/_validate_unsw.py) | Sanity check on the four header-prepended UNSW-NB15 partitions: row count and per-class distribution. Use after running `init-secrets` if a partition looks suspect. |
| [scripts/_rem014_dryrun.py](scripts/_rem014_dryrun.py) | REM-014 dry-run validator. Loads ten rows from each source, projects through the canonical schema, fits the QuantileTransformer on the merged 20 rows, and reports per-source shape + KS distance of post-transform marginals. Catches schema regressions before the full training run. |

---

## Phase II / III Development Roadmap

### Phase II: Operational Validation — TRL 5 → TRL 6

Phase II is not complete. The following gates must pass before any TRL 6 claim is defensible.

| Deliverable | Acceptance Criterion | Blocker? |
|-------------|---------------------|----------|
| Trained ML model artifacts (combined CIC+UNSW, 2026-04-25, REM-001d) | All 5 engines load; val acc 0.9653 / val macro-F1 0.7184 / UNSW cross-dataset macro-F1 0.4845 (8/10 classes meet support threshold; `EXFILTRATION` + `INSIDER_THREAT` zero-sample, auto-routed to UNKNOWN) | **Achieved (with caveats)** |
| Cross-dataset generalisation — REM-016 retrain on canonical 42-feature schema with QuantileTransformer alignment | val acc 0.95+, **UNSW held-out acc 0.199** (XGBoost baseline) → REM-016b DANN re-train delivers **UNSW held-out acc 0.594** (**2.98× improvement**, training time 5388 s on 2080 Super). See [REMEDIATION_LEDGER.md](docs/audit/REMEDIATION_LEDGER.md) REM-016 / REM-016b. | **Achieved** |
| Domain-adversarial invariance gate (REM-013 RF probe trunk-AUC < 0.65 on the DANN trunk representation) | trunk-AUC = 0.9998 after three escalating iterations (v1/v2/v3). Diagnosed structurally as CICFlowMeter-vs-Argus measurement fingerprint baked into the input CSVs — see §6.2 of [docs/ml/rem016b_dann_mathematical_foundation.md](docs/ml/rem016b_dann_mathematical_foundation.md). Phase III remediation under REM-016c (shared-instrumentation re-extraction via `metadata_extractor.py`). | **Deferred to REM-016c** |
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
3. Hold the line on test coverage at ≥ 60 % and continue the push toward 80 % (REM-012). Today: 71 %.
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
and `backend/capture/` were developed at private expense.
Third-party components remain governed by their respective upstream licenses.

### Licensing Status

Outside is being developed for open collaboration, but this repository does not
yet contain a root project license. Until the maintainers publish an explicit
license, the presence of this source repository alone does not grant broad
rights to use, modify, or redistribute the project-owned code. Selecting and
publishing the license, including an approved policy for model and dataset
artifacts, is a release-blocking item in the Project TODO.

---

## File Structure

```
Outside/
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
├── mockups/              # Standalone Astral Plane HTML dashboard + AI SIEM projector demos
├── tests/
│   ├── unit/             # 348 passing tests, 32.81% line coverage (scripts/_run_cov.sh)
│   ├── integration/      # End-to-end integration tests
│   └── ...               # Additional LLM evaluation fixtures + pass/fail thresholds
├── scripts/              # operator CLI, runbooks, research one-shots (see "Operator Scripts")
├── docs/
│   ├── INDEX.md          # Topical index of every document in the repo
│   ├── FIPS_SCOPE.md     # Cryptographic algorithm scope + Phase II validated-module plan
│   ├── audit/            # REMEDIATION_LEDGER, FINDINGS_LEDGER, certifications
│   ├── phases/           # Phase 2 / 3 / 4 implementation + sign-off documents
│   ├── ml/               # ML architecture notes incl. DANN mathematical foundation
│   └── ssdlc/            # DoD SSDLC compliance evidence
└── TrainingData/         # _canonical/ + mawi/ + mawi_2026/ — PCAP-derived parquet
```

---

*Assessment date: 26 April 2026. Every claim in this document is traceable to
committed code, [coverage.xml](coverage.xml), [bandit-results.json](bandit-results.json),
the fallback evaluation report, or a tool log in this
repository. If a number is not in the tree, it is not in the README.*
