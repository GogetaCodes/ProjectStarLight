# AEGIS Firewall — Findings Ledger
# Kiroba Systems | SBIR Phase II Remediation

**Baseline commit:** `3c0b9ee287c4d4b4c0c47bce9b57c26dcaecae13`
**Branch strategy:** `fix/bfN-<slug>` branches from prior BF head.
**Serena mode:** ACTIVE — `serena start-mcp-server --context=vscode` running (PID 32344, v1.1.2, 21 tools exposed, dashboard http://127.0.0.1:24283). Agent uses Serena symbolic tools where available, falls back to native VS Code tools for reads/edits.

## Pre-Flight Baseline (Phase 0.3)

| Check | Expected Failure | Result | Disposition |
|-------|------------------|--------|-------------|
| PF-1 `/healthz` in main.py | 0 matches | 0 matches | BF1 NEEDED |
| PF-2 `_models_loaded = True` | 0 matches | 0 matches | BF1 NEEDED |
| PF-3 NVIDIA unconditional in compose | matches | 2 matches | BF1 NEEDED |
| PF-4 `REACT_APP_DEFAULT_API_KEY` in build args | matches | 16 matches | BF2/BF8 NEEDED |
| PF-5 `THREAT_CLASSES` duplicates | >1 | 1 in threat_classifier.py + label_map in training_pipeline.py; contracts.py absent | BF3 NEEDED |
| PF-6 `MLModelManager()` in flow_routes | match | 1 match (L32) | BF5 NEEDED |
| PF-7 `/tmp` in audit_logging.py | match | 1 match (L13) | BF2 NEEDED |
| PF-8 API key in client.ts | matches | 2 matches (L11, L14) | BF8 NEEDED |

All eight BFs required. No findings closed on baseline.

## Batch Fix Ledger

| BF  | Findings Closed | Gate | Commit SHA | Date |
|-----|----------------|------|------------|------|
| BF1 | PF-1, PF-2, PF-3 (GPU split); zero-to-live compose + secrets + /healthz + /readyz + model load gate | `docker compose config` (x2) + py syntax | `42eae10` | 2026-04-21 |
| BF2 | PF-4 (build-arg API key purge: Dockerfile/frontend/.env/client.ts), PF-7 (audit_logging: legacy /tmp duplicate block stripped, hardened module is sole source) | py syntax + residual-string grep (0 hits) | `d16d3cd` | 2026-04-21 |
| BF3 | PF-5 (canonical `backend/ml/contracts.py`: THREAT_CLASSES, LABEL_TO_CLASS_ID, FEATURE_NAMES — threat_classifier + training_pipeline refactored to import) | py syntax + duplicate-literal grep | `8190197` | 2026-04-21 |
| BF4 | Sonar S6903 (71 closed: `datetime.utcnow` purged — db/models.py `_utcnow` helper + timezone-aware default_factory in capture/flow_tracker.py); RFC 7807 Problem+JSON response envelope wired for AegisError / HTTPException / catch-all (backend/main.py) | py syntax + pytest 40 passed + pysonar rescan (open issues 344→286) | `44fc072` | 2026-04-21 |
| BF5 | PF-6 (canonical `get_model_manager()` promoted to `backend/ml/model_manager.py`; `api/ml_routes.py` + `api/flow_routes.py` refactored to import it). Also restores BF1 regressions accidentally dropped by BF4: `/healthz` + `/readyz` routes, lifespan eager-loads ML ensemble via canonical singleton, audit middleware probe-path allow-list. | py syntax + pytest 40 passed + pysonar rescan (open issues 286 unchanged, 0 new duplications, no new BLOCKERs) | `1334940` | 2026-04-21 |
| BF6 | Audit hash-chain + Ed25519 Merkle signer (`backend/utils/audit_chain.py`), wired into `audit_logging.py` so every event carries `prev_hash`+`entry_hash`. Per-principal API keys (`API_KEYS` JSON env, legacy `API_KEY` folded to `default` principal). Redis-backed sliding-window rate limiter (`backend/utils/rate_limit.py`) keyed on `(principal, route)` with in-memory fallback; `TRUSTED_PROXIES` CIDR allowlist controls X-Forwarded-For honouring. Strict CORS allowlist validation (rejects `*`). CI supply-chain job: SPDX+CycloneDX SBOMs via syft, cosign keyless sign (OIDC), SLSA v1 provenance attestation. `docs/FIPS_SCOPE.md` documents honest Phase I algorithm scope. `scripts/init-secrets.sh` now generates Ed25519 PEM for `audit_signing_key` / `llm_manifest_signing_key`. | py syntax + pytest 62 passed (22 new BF6 tests) + pysonar rescan (new violations from BF6 code: 0; gate FAILED on pre-existing `capture/packet_capture.py` + `config.py` + `flow_routes.py` issues outside BF6 scope — see `.sonar-scan-BF6.log`) | `b4a0370` | 2026-04-21 |
| BF7 | Gate items 11 + 12 + 23: canonical `backend/llm/` package — `contracts.py` (ThreatContext, NarrativeResponse Pydantic schema, NARRATIVE_JSON_SCHEMA), `prompt_guard.py` (control-char strip, injection-phrase redaction, bounded scalar/list/telemetry sanitizers), `narrative_generator.py` (Ollama via httpx with `format=<schema>`, template fallback, bounded timeout), `context_builder.py` (ExplainabilityEngine → ThreatContext), `manifest.py` (Ed25519 sign + verify of LLM weights manifest, env-driven loader). Backend lifespan now calls `verify_manifest_from_env()` and fail-closes `/readyz` in production on tamper. New `POST /api/v1/llm/narrative` + `GET /api/v1/llm/status` routes (`backend/api/llm_routes.py`). `scripts/pull_model.py` downloads weights, computes SHA-256, emits signed manifest. Legacy `backend/ml/narrative_generator.py` reduced to DeprecationWarning shim. | py syntax + pytest 80 passed (18 new BF7 tests, +0 regressions) + pysonar rescan (new violations from BF7 code: 0; 6 pre-existing issues in `capture/packet_capture.py` + `config.py` remain outside scope — see `.sonar-scan-BF7.log`) | `415ae8c` | 2026-04-21 |
| BF8 |                |      |            |      |

## Residual Risk (accepted, not gating Phase II)
- ML-T02: multi-dataset harmonization — Phase II.5 deliverable
- SE-DB02 partial: extended forensic retention — deployment-specific
- SE-B02: tenant-scoped rate limiting — Phase III
- LLM guardrails: full adversarial red-team corpus — parallel DoD effort
- LLM-T03 (BF7): Ollama server is co-located with the appliance; remote LLM offload (mTLS + tenant isolation) deferred to Phase III
- LLM-T04 (BF7): manifest trust anchor is the private `llm_manifest_signing_key` secret; hardware-root-of-trust attestation (TPM / TEE) deferred to Phase II.5
- SQ-T01 (BF7): 6 pre-existing SonarQube findings in `backend/capture/packet_capture.py` (cognitive complexity + bandit B110/B404/B603/B607) and `backend/config.py` (S7504) remain open; scheduled for standalone remediation pass, do not affect appliance correctness

## IP Assertion (DFARS 252.227-7018)
**Restricted SBIR Data (developed at private expense under SBIR Phase I/II):**
- `backend/ml/` — ML pipeline, canonical contracts module, model artifacts
- `backend/llm/` — narrative generator, prompt templates, JSON schema
- `backend/response/` — adaptive response / enforcement decision engine
- `backend/capture/` — feature extraction pipeline (CICIDS2017 + OTX fusion)

**Excluded from restriction (open-source components, respective licenses govern):**
- Suricata / Snort integration code (GPL-2.0 upstream)
- nginx configuration (BSD-2-Clause upstream)
- Standard library and framework wrappers (FastAPI MIT, SQLAlchemy MIT, React MIT, Vite MIT, llama.cpp MIT)
- `redis-py`, `httpx`, `xgboost`, `shap`, `cryptography` — respective OSS licenses
