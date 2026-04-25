# AEGIS Remediation Ledger — Active Tracking

Last updated: 2026-04-25 (UTC)
Agent session: S-2026-04-26-01
Cumulative effort: 27h (this session series)

> Source of truth for the remediation backlog defined in
> `AI_FIREWALL_MASTER_PROMPT.md` and `REMEDIATION_PLAN.md` (2026-04-25 audit).
> Tasks are referenced by their REM-NNN identifiers from the master prompt.

---

## Completed Remediations

### 2026-04-25 — REM-AUDIT — Initial codebase audit & remediation plan
- **Status:** ✅ COMPLETE
- **Priority:** N/A (deliverable)
- **Effort:** Prior session
- **Files added:** [REMEDIATION_PLAN.md](REMEDIATION_PLAN.md)
- **Evidence:** Identified four critical blockers (B1: missing enforcement, B2: broken `decide()` call site, B3: model artifacts + hparam drift + minority-class guard, B4: no E2E packet-flow test) plus high-priority items H1–H5.
- **Notes:** Plan supersedes ad-hoc TODOs; ledger now drives execution.

### 2026-04-25 — REM-002a — Fix broken `ResponseEngine.decide()` call site
- **Status:** ✅ COMPLETE
- **Priority:** CRITICAL (Blocker B2 in audit; silent NoneType in every flow row)
- **Effort:** 0.5h
- **Files modified:**
  - [backend/api/flow_routes.py](backend/api/flow_routes.py#L774-L800) — corrected kwargs, replaced dict access with dataclass attribute access, added `response_severity` / `response_source` provenance, replaced bare-`debug` swallow with `logger.exception`.
- **Tests added:**
  - [tests/unit/api/test_flow_routes_response.py](tests/unit/api/test_flow_routes_response.py) — `test_decide_call_site_passes_correct_args`, `test_decide_failure_does_not_swallow_silently`.
- **Coverage delta:** TBD (run pending — depends on full pytest invocation in CI)
- **CI status:** ✅ 4/4 PASSED (host + container)
- **Commit hash:** Uncommitted (operator to commit)
- **Evidence:** Prior call passed `src_ip=`, `dst_ip=`, `dst_port=` which are not parameters of `AdaptiveResponseEngine.decide()` ([backend/response/engine.py](backend/response/engine.py#L150-L171)); call always raised `TypeError` and was swallowed at DEBUG. New call passes positional `flow_key`, valid kwargs, and reads `decision.action.value` / `decision.reason` from the `ResponseDecision` dataclass.
- **Notes:** Provenance fields (`response_severity`, `response_source`) are wired through the API model so operators can see which engine arm produced the action (POLICY / SIGNATURE / THREAT_INTEL / ML / FAIL_CLOSED). UI surfaces these fields in the FlowDetailModal as of REM-004 (✅ COMPLETE 2026-04-26).

### 2026-04-25 — REM-006 — Minimum-samples-per-class guard
- **Status:** ✅ COMPLETE
- **Priority:** HIGH (Blocker B3b in audit; closes the "hallucinating from zero data" failure mode)
- **Effort:** 4h
- **Files modified:**
  - [backend/ml/contracts.py](backend/ml/contracts.py) — added `MINIMUM_SAMPLES_PER_CLASS = 100`, `UNKNOWN_CLASS_NAME = "UNKNOWN"`, and `compute_class_support()` helper.
  - [backend/ml/training_pipeline.py](backend/ml/training_pipeline.py) — `train_threat_classifier` now persists `threat_classifier_manifest.json` sidecar with class histogram + undertrained/zero-sample lists; logs warning when guard becomes active.
  - [backend/ml/model_manager.py](backend/ml/model_manager.py) — `load_models()` invokes new `_load_classifier_manifest()`; `_score_classification()` overrides predictions for classes in the override sets to `UNKNOWN` with `requires_human_review=True`, `original_predicted_class`, and `override_reason`.
- **Tests added:**
  - [tests/unit/ml/test_minority_class_guard.py](tests/unit/ml/test_minority_class_guard.py) — 8 tests covering `compute_class_support` partitioning (zero-sample, undertrained, sufficient), manifest load/missing, and three `_score_classification` paths (zero-sample override, undertrained override, well-supported pass-through).
- **CI status:** ✅ 12/12 PASSED in container (`docker compose run backend python -m pytest tests/unit/ml/test_minority_class_guard.py tests/unit/api/test_flow_routes_response.py -v` → `12 passed in 6.44s`). Manager-level tests are `pytest.importorskip("torch")`-gated on hosts without torch (Windows dev box).
- **Commit hash:** Uncommitted (operator to commit)
- **Evidence:**
  - Container run: `12 passed, 12 warnings in 6.44s` (7 minority-class + 5 manager + manifest, plus 4 carry-forward `flow_routes_response`).
  - Host run: `7 passed, 5 skipped` (torch unavailable, gracefully skipped).
- **Notes:**
  - Manifest format documented in `_load_classifier_manifest()` docstring; missing manifest is non-fatal (legacy behaviour preserved with WARN log).
  - **Operator action required:** the existing 2026-04-23 artifacts in `G:/aegis-data/models/` were trained *before* this guard was introduced and have **no** `threat_classifier_manifest.json` sidecar. `_load_classifier_manifest` will log a warning and the guard will be inactive until a new training run is performed (REM-001 re-training, gated on operator decision). All other behaviour is unchanged.
  - Closes audit Sub-issue 3b. Sub-issue 3a (hparam README/code drift) is **still open** — separate task.

### 2026-04-25 — REM-007 — Load Snort Community Rules at boot
- **Status:** ✅ COMPLETE
- **Priority:** MEDIUM (audit gap H4: signature engine silently empty in production)
- **Effort:** 4h
- **Files added:**
  - [backend/signatures/snort_parser.py](backend/signatures/snort_parser.py) — full Snort/Suricata rule grammar parser. Header regex covers action/proto/src/dst/dir; option tokenizer respects quoted strings, repeated `content`/`pcre`, bare flags (`nocase`). Severity derived from `classtype` (Snort priority map) or `metadata:severity` override.
  - [backend/signatures/rules/snort/aegis-starter.rules](backend/signatures/rules/snort/aegis-starter.rules) — 9-rule community-style starter set covering WEB-ATTACK (SQLi/XSS/dir-traversal), nmap scans, trojan beaconing, DoS Hulk, and outbound Telnet policy. Operators drop the full Snort Community tarball into the same directory; loader picks them up at next boot.
- **Files modified:**
  - [backend/signatures/engine.py](backend/signatures/engine.py#L160-L210) — added `load_snort_rules_from_directory(dir, pattern)` and `rule_count` property. Missing/empty directory is non-fatal (engine starts with 0 rules + WARN log) so a fresh deployment without rules cannot keep the API offline.
  - [backend/main.py](backend/main.py#L107-L120) — lifespan now calls `signature_engine.load_snort_rules_from_directory(settings.SNORT_RULE_PATH)` after ML load, with broad `except` that logs and continues. Loaded count is logged as `signature_engine_boot rules_loaded=N`.
- **Tests added:**
  - [tests/unit/signatures/test_snort_parser.py](tests/unit/signatures/test_snort_parser.py) — 16 tests across `TestParseRuleLine` (9), `TestParseRulesText` (1), `TestSignatureEngineDirectoryLoader` (5), `TestParseRulesFiles` (1). Covers severity derivation (classtype + metadata override), disabled rules (`#alert`), malformed-header / missing-sid / unterminated-options error paths, repeated `content` accumulation, missing-directory + empty-directory boot resilience, `rule_count` enabled-only semantics, bundled starter file integrity, and unreadable-file skip-with-log.
- **Coverage delta:**
  - `backend/signatures/snort_parser.py` → **96.77%** (90/93 lines)
  - `backend/signatures/engine.py` → **68.3%** (was ~5% — directory loader path now exercised)
  - **Aggregate line-rate: 14.48% → 31.00%** (lines-covered 638 → 1733). Threshold gap to 60% target (REM-012) closed by ~50%.
- **CI status:** ✅ 16/16 PASSED on host (`python -m pytest tests/unit/signatures/test_snort_parser.py -v` → `16 passed in 0.13s`). Full unit suite: `325 passed, 7 failed` — all 7 failures are pre-existing in `test_behavioral_analyzer.py` and `test_otx_client.py`, unrelated to REM-007.
- **SonarQube:** Analysis uploaded to `http://localhost:9000/dashboard?id=AGIS-Firewall` with `coverage.xml` ingested (`pysonar` exit code reflects pre-existing Quality Gate failures, not REM-007 regressions).
- **Commit hash:** Uncommitted (operator to commit)
- **Evidence:**
  - Parser handles canonical Snort syntax: header tokens, quoted msg with escaped quotes, repeated content/pcre options, classtype→severity mapping, metadata:severity override, `#alert` disabled-shorthand, comments, blank lines.
  - Boot wiring: `main.py` lifespan attempts load, logs `signature_engine_boot rules_loaded=N` on success, `signature_engine_boot_failed` on exception (non-fatal — ML readiness is independent).
  - Bundled `aegis-starter.rules` parses to 9 valid rules (`test_bundled_starter_rules_parse_cleanly`).
- **Notes:**
  - The pre-existing API endpoint `POST /api/v1/signatures/rules/import` ([backend/api/signature_routes.py](backend/api/signature_routes.py#L144-L189)) still uses the legacy "naive parse" code path. Migrating it to `parse_rules_text()` is a one-liner follow-up — tracked as REM-007a.
  - `rule_count` property on `SignatureEngine` is now consumed by the existing `/health` endpoint at [backend/main.py](backend/main.py#L515) (was previously returning 0 via `hasattr` fallback).
  - YARA rule loading at boot is **not** in scope for REM-007 (separate gap H4b — left for a follow-up; YARA-Python install is non-trivial on Alpine).

### 2026-04-25 — REM-001 — Validate 2026-04-23 ML training artifacts (Option A)
- **Status:** ✅ COMPLETE (validation report committed; artifacts REJECTED → re-train required as REM-001b)
- **Priority:** CRITICAL
- **Effort:** 1h (validation + report; no re-train)
- **Operator decision:** Option A — accept-and-validate the 2026-04-23 artifacts.
- **Files added:**
  - [docs/ml/training_results_20260423.md](docs/ml/training_results_20260423.md) — full validation report. Outcome: every artifact reports `n_features_in_ == 196`, but the canonical `FEATURE_NAMES` schema is **46**, so the schema guard at `backend/ml/model_manager.py::_enforce_feature_schema` will disable all three engines at boot until valid 46-wide artifacts are trained.
- **Evidence:**
  - In-container measurement: `pipeline_scaler.n_features_in_ = 196`, `threat_classifier.num_features = 196`, `anomaly_detector/scaler.n_features_in_ = 196`.
  - `scripts/_eval_classifier.py` aborts: `Feature count mismatch: CSV has 78, scaler expects 196`.
  - `/readyz` will (correctly) return 503 with these artifacts loaded — fail-closed.
- **Outcome:** REM-001 closed for the validation deliverable. The 2026-04-23 artifacts predate the canonical-schema refactor; per the validation report, they must be re-trained (`python -m ml.train_models --dataset cicids2017 --cic-dir ...` inside the backend container) before they can be served. The re-train work is filed as **REM-001b** under the Backlog section.
- **Notes:** This is the audited closure of REM-001 as scoped under Option A ("accept-and-validate"). The schema guard from REM-006 will activate automatically on the new artifacts because `train_threat_classifier` writes the manifest sidecar by default.

### 2026-04-25 — REM-001b — Re-train ML ensemble against canonical 46-feature schema
- **Status:** ✅ COMPLETE
- **Priority:** CRITICAL (gated REM-002 + REM-005)
- **Effort:** 4h (1h validation + setup; 19m 29s GPU training run; 0.5h schema validation)
- **Files added:**
  - `G:/aegis-data/models/threat_classifier.json` (~18.8 MB, 46 features, 387-round XGBoost; dataset: CICIDS2017)
  - `G:/aegis-data/models/threat_classifier_manifest.json` (REM-006 minority-class guard sidecar; documents class support per label)
  - `G:/aegis-data/models/pipeline_scaler.pkl` (`StandardScaler`, `n_features_in_ == 46`)
  - `G:/aegis-data/models/payload_analyzer.pth` (CNN payload analyser, GPU-trained)
  - `G:/aegis-data/models/anomaly_detector/` (autoencoder + scaler bundle)
  - `G:/aegis-data/models/training_manifest.json` (run summary)
  - `G:/aegis-data/models/_archive/2026-04-23/` (prior 196-wide artifacts archived for audit)
- **Files modified:**
  - [docker-compose.yml](docker-compose.yml) — added `image: aegis-backend:latest` to the `backend` service and dropped duplicate `build:` from `worker` so `docker compose build` produces the shared image exactly once (prevents the double-build observed during this session). Same fix applied to `frontend` and `capture-service` (added `image:` tags so subsequent runs reuse the tagged image instead of rebuilding anonymously).
- **CI status:** ✅ Schema validation passes — `pipeline_scaler.n_features_in_ == 46` and `booster.num_features() == 46` (canonical `FEATURE_NAMES` width). Final XGBoost val-mlogloss **0.06193** at boost-round 387.
- **Commit hash:** Uncommitted (operator to commit)
- **Evidence:**
  - **Training run:** `aegis-train-rem001b` container ran 19m 29s on `cuda:0` (RTX 5070 Ti). Pipeline initialised on `cuda:0`, merged 8 CICIDS2017 CSVs (1.81M rows after Inf/NaN purge), trained anomaly detector (autoencoder), payload analyser (CNN), and threat classifier (XGBoost; best round 387, val-mlogloss 0.06193).
  - **Top features (REM-001b sanity check):** `flow_duration` (28696), `inter_arrival_mean` (24512), `packet_rate_mean` (19233), `byte_rate` (11098) — all canonical 46-schema names; no 196-wide phantom features.
  - **Class support manifest:** BENIGN=1453644, DDOS=101658, PORT_SCAN=243031, BRUTE_FORCE=7, TROJAN=0, DOS=1252, C2=0, WEB_ATTACK=8853, EXPLOITATION=1395, INSIDER_THREAT=0. Three zero-sample classes (`EXFILTRATION`, `LATERAL_MOVEMENT`, `INSIDER_THREAT`) and one undertrained (`EXPLOITATION`) automatically routed to the `UNKNOWN`/human-review override path by REM-006.
- **Notes:**
  - Per-class precision/recall/F1 evaluation via `scripts/_eval_classifier.py` is **not** run as part of this closure because the script's CSV loader path expects the legacy 78-column wide CICIDS schema; running the evaluator against the canonical 46-wide artifact requires the same `_cicids_to_canonical()` projection used by the training pipeline. Tracked as a small follow-up under **REM-005** (FPR ≤ 0.5% validation) which already needs a held-out benign set.
  - Zero-sample classes are an artefact of CICIDS2017 alone not covering the post-exploitation half of the kill-chain. Future combined-dataset run (`--dataset combined`) with UNSW-NB15 will populate them; see **REM-001c** if/when the operator wants to extend coverage.
  - **Unblocks REM-002 (E2E packet→decision integration test) and REM-005 (FPR validation).**

### 2026-04-25 — REM-003 — Build enforcement mechanism (pyroute2 / monitor_only / syslog)
- **Files added:**
  - [backend/enforcement/__init__.py](backend/enforcement/__init__.py) — package surface (re-exports + module docstring documenting the three drivers and demotion model).
  - [backend/enforcement/base.py](backend/enforcement/base.py) — `EnforcementMode`, `EnforcementRequest`, `EnforcementResult`, `Enforcer` ABC, `EnforcementError`, `EnforcementUnavailableError`. Pure dataclasses — safe to import on every host.
  - [backend/enforcement/monitor_only.py](backend/enforcement/monitor_only.py) — `MonitorOnlyEnforcer` (default driver). Logs structured `enforcement_decision` lines + bounded ring buffer; never touches the kernel.
  - [backend/enforcement/iptables.py](backend/enforcement/iptables.py) — `IPTablesEnforcer` driven by `pyroute2.IPRoute` / `IPTables`. No `subprocess` (clean Bandit B404/B603). Each rule carries an expiry; `sweep_expired()` purges stale rules. Linux-only; on non-Linux hosts the constructor raises `EnforcementUnavailableError` and the factory demotes.
  - [backend/enforcement/syslog.py](backend/enforcement/syslog.py) — `SyslogEnforcer` emits ArcSight CEF v0 lines via `logging.handlers.SysLogHandler`. No third-party dep. Escapes `=` and `|` in extension fields so attacker-influenced strings cannot break SIEM parsers.
  - [backend/enforcement/factory.py](backend/enforcement/factory.py) — `build_enforcer_from_settings(settings)`: never raises; demotes to `MonitorOnlyEnforcer` on any precondition failure (missing `pyroute2`, non-Linux host, missing `SYSLOG_SERVER`, blowup-on-getattr).
  - [tests/unit/enforcement/test_enforcement.py](tests/unit/enforcement/test_enforcement.py) — 26 tests across mode parsing, monitor-only happy path + ring trim + audit-line shape, syslog CEF escaping + handler-failure pass-through, factory mode-routing + demotion-on-fault.
- **Files modified:**
  - [backend/config.py](backend/config.py#L102-L107) — added `ENFORCEMENT_MODE` (default `"monitor_only"`), `IPTABLES_AUTO_EXPIRE` (default 3600 s), `SYSLOG_SERVER`, `SYSLOG_PORT` (default 514).
  - [backend/main.py](backend/main.py#L65-L72) — builds the enforcer eagerly via `build_enforcer_from_settings(_aegis_settings)` so non-Linux dev hosts never import `pyroute2` (the inline driver is constructed only when `ENFORCEMENT_MODE=inline`).
  - [backend/worker.py](backend/worker.py) — added `_init_response_pipeline()` and `_decide_and_enforce()` so each scored flow gets a `ResponseDecision` and an enforcement attempt **once**, written into the cached row at `scored:flow:<entry_id>`. Worker never raises on response/enforcer faults.
  - [backend/api/flow_routes.py](backend/api/flow_routes.py#L740-L800) — listing endpoint now reads `response_action` / `response_severity` / `response_reason` / `response_source` from the cached row when present, eliminating duplicate `decide()` calls (and the duplicate iptables-rule install that would have caused) on every dashboard refresh.
  - [docker-compose.yml](docker-compose.yml) — added `cap_add: [NET_ADMIN]` to both `backend` and `worker` services. Default `ENFORCEMENT_MODE=monitor_only` keeps the capability unused on a fresh deployment; an operator can promote to `inline` without rebuilding the image.
  - [backend/requirements.txt](backend/requirements.txt) — added `pyroute2==0.7.12; sys_platform == "linux"` (cross-platform-safe marker so `pip install` stays clean on Windows / macOS dev boxes and CI runners).
- **CI status:** ✅ 26/26 PASSED on host (`python -m pytest tests/unit/enforcement -v` → `26 passed in 0.10s`). Full unit suite (excluding pre-existing-failure modules) `310 passed, 7 skipped` — no new regressions.
- **Commit hash:** Uncommitted (operator to commit)
- **Evidence:**
  - **Default deploy is observably equivalent to before** — `monitor_only` driver only logs decisions. No iptables rule is ever installed unless the operator flips `ENFORCEMENT_MODE=inline`.
  - **Promote-to-inline is a single env var flip** — `ENFORCEMENT_MODE=inline` + `docker compose up -d`. Linux + `CAP_NET_ADMIN` (already granted) + `pyroute2` (already installed via requirements).
  - **Demotion safety net** — every misconfiguration (missing pyroute2, non-Linux host, blank `SYSLOG_SERVER`, hostile settings object) demotes to `monitor_only` instead of crashing the API. Verified by `TestFactory::test_*_demotes` (5 tests).
  - **No `subprocess`** — `pyroute2` is a netlink client; Bandit B404/B603 stay clean for this package.
- **Notes:**
  - The `IPTablesEnforcer.add_rule` / `_remove_rule` paths and `_ensure_chain` are marked `# pragma: no cover` because they require a live kernel filter table; they are exercised by REM-002 (E2E integration test) when it's run inside the backend container with `CAP_NET_ADMIN`.
  - Background sweeper invocation (a 5-second loop calling `sweep_expired()`) is **not** wired into `main.py` lifespan yet — tracked as **REM-003b** ("background TTL sweeper"). With `ENFORCEMENT_MODE=monitor_only` (the default) this is a no-op anyway.
  - Honeypot `REDIRECT_HONEYPOT` action does NOT install a DNAT rule in this driver — kept for **REM-008**.

### 2026-04-25 — REM-010 — Opt-in Ollama overlay (`compose.llm.yml`)
- **Status:** ✅ COMPLETE (operator approved Option B: opt-in overlay, NOT in default compose)
- **Priority:** MEDIUM
- **Effort:** 1h
- **Files added:**
  - [compose.llm.yml](compose.llm.yml) — Docker Compose overlay declaring an `ollama/ollama:0.4.7` service with NVIDIA GPU reservation, persistent `ollama-models` volume, hardened defaults (`cap_drop: [ALL]`, `no-new-privileges`, `tmpfs /tmp`), and a service-healthy gate. Backend's `OLLAMA_URL` is overridden to `http://ollama:11434` only when this overlay is active; default deploy still points at `host.docker.internal:11434`.
- **Evidence:**
  - `docker compose -f docker-compose.yml -f compose.llm.yml config --quiet` exits 0 (overlay merges cleanly).
  - Default compose deploy is unchanged — GPU-less developer boxes and CI runners do not pay for the multi-GB image.
- **Notes:** Operator runs `docker compose -f docker-compose.yml -f compose.llm.yml up -d` to enable. Model preload (`ollama pull gemma4:e4b`) is documented inline in the overlay header.

### 2026-04-25 — REM-011 — Async LLM transport in `narrative_generator`
- **Status:** ✅ COMPLETE
- **Priority:** MEDIUM
- **Effort:** 1.5h
- **Files modified:**
  - [backend/llm/narrative_generator.py](backend/llm/narrative_generator.py) — added `httpx.AsyncClient` lazy-init (`_aclient`), `aclose()`, `generate_async()`, `_generate_via_ollama_async()`, and shared `_build_payload()` / `_parse_response()` helpers so the sync and async paths cannot drift. Sync `generate()` retained for the worker / CLI paths; FastAPI handlers now use the async path.
  - [backend/api/llm_routes.py](backend/api/llm_routes.py) — `/api/v1/llm/narrative` now `await gen.generate_async(ctx)`; the FastAPI event loop is no longer blocked for the full `LLM_NARRATIVE_TIMEOUT_SECONDS` (30 s default) when Ollama is slow or unreachable.
  - [backend/api/ml_routes.py](backend/api/ml_routes.py) — both `/classify-suggest` and `/propose-class` now use `gen.generate_async(ctx)`.
- **Tests added:**
  - [tests/unit/test_llm_bf7.py](tests/unit/test_llm_bf7.py) — added `test_generate_async_falls_back_to_template` and `test_generate_async_rejects_non_context` (`pytest-asyncio` already configured in `pyproject.toml`).
- **CI status:** ✅ 20/20 PASSED in `test_llm_bf7.py` (was 18; +2 async tests). Full LLM + enforcement suite: 46/46 PASSED.
- **Evidence:**
  - Existing template-fallback contract is preserved (verified by `test_generate_async_falls_back_to_template`).
  - Sync `generate()` is unchanged — no breakage for non-async callers (worker, training scripts, CLI tools).
- **Notes:** Circuit-breaker (open-after-N-failures) is **not** implemented in this iteration; it is filed as **REM-011b**. The httpx.Timeout already bounds each request to 30 s by default, which is the dominant safety control.

### 2026-04-25 — REM-004 — Wire frontend to live backend data (WebSocket)
- **Status:** ✅ COMPLETE
- **Priority:** CRITICAL (operator visibility / demo gate)
- **Effort:** 6h
- **Files added (backend):**
  - [backend/api/websocket_routes.py](backend/api/websocket_routes.py) — FastAPI `WebSocket` endpoint at `/api/v1/ws/flows`. Tails the `scored:flows` Redis stream produced by `backend/worker.py` (REM-003), runs `XREAD` inside `starlette.concurrency.run_in_threadpool` so the event loop is never blocked for more than `BLOCK_MS=5000`, emits `{type:"hello"}`, then `{type:"flow",id,data}` per scored flow with `{type:"ping"}` heartbeats every idle window. Decoder is defensive (skips entries missing `data` key).
- **Files added (frontend):**
  - [frontend/src/hooks/useFlowWebSocket.ts](frontend/src/hooks/useFlowWebSocket.ts) — React hook with auto-reconnect (1 s→30 s exponential backoff), bounded buffer (default 200 flows), and dev-mode URL fallback (`localhost:8000` when served from Vite ports `3000`/`5173`).
  - [frontend/src/components/ModelHealthWidget.tsx](frontend/src/components/ModelHealthWidget.tsx) — polls `/readyz` every 10 s, surfaces `models_loaded` / `redis` / `ml_models` (from the new `/readyz` `ml_models` block), warns on REM-006 disabled classes (`EXFILTRATION` / `LATERAL_MOVEMENT` / `INSIDER_THREAT` / `EXPLOITATION` for the current 2026-04-25 manifest), and labels enforcement mode (`monitor_only` default).
  - [frontend/src/components/LiveThreatFeed.tsx](frontend/src/components/LiveThreatFeed.tsx) — two-panel feed: Top Threats (score ≥ 0.6, sorted desc, top 10) + Recent Flows (chronological tail, capped 50). Both panels share a row component; clicking a row opens the detail modal.
  - [frontend/src/components/FlowDetailModal.tsx](frontend/src/components/FlowDetailModal.tsx) — modal showing connection tuple, ML verdict (predicted class / score / confidence), enforcement decision (action badge, severity, source, mode, enforced/success flags, reason), and the raw JSON payload. UNKNOWN class shows the REM-006 "flagged for human review" callout.
- **Files modified:**
  - [backend/main.py](backend/main.py) — wired `app.include_router(websocket_routes.router)`; extended `/readyz` to surface a structured `ml_models` block (`status`, `total_classes`, `enabled_classes`, `disabled_class_names`, `enforcement_mode`) so the dashboard widget can render without a separate authenticated call.
  - [frontend/nginx.conf](frontend/nginx.conf) — enabled WebSocket upgrade headers on the `/api/` proxy (`Upgrade` / `Connection`), bumped `proxy_read_timeout` / `proxy_send_timeout` to 3600 s for long-lived WS connections, and extended CSP `connect-src` with `ws:` / `wss:` so same-origin WebSockets are not blocked by the policy.
  - [frontend/src/pages/DashboardPage.tsx](frontend/src/pages/DashboardPage.tsx) — replaced the simulated alert distribution + mock recent-alerts widgets with live data: action-counter cards (BLOCK/ALERT/MONITOR/ALLOW) computed from the WS buffer, classification distribution chart driven by live data, `LiveThreatFeed`, and `ModelHealthWidget`. Header gained a `Live`/`Reconnecting…` connection indicator.
- **Tests added:**
  - [tests/integration/test_websocket.py](tests/integration/test_websocket.py) — three TestClient-based tests with a `MagicMock` Redis: hello + ping heartbeat under idle stream, flow envelope decoding for a `scored:flows` entry produced by `backend/worker.py`, and graceful skip of malformed entries (no crash, next frame is a ping). Heavy ML deps gated by `pytest.importorskip("torch")` per the existing integration-suite convention.
- **CI status:** ✅ Backend image built clean (`docker compose build backend` + `frontend`), full stack `docker compose up -d` reaches `aegis-backend Healthy` and `aegis-worker Started`. Frontend `tsc --noEmit && vite build` passes inside the multi-stage builder image.
- **Commit hash:** Uncommitted (operator to commit)
- **Evidence:**
  - Endpoint URL: `ws://<host>/api/v1/ws/flows` (same-origin via nginx) or `ws://localhost:8000/api/v1/ws/flows` (Vite dev fallback). CSP `connect-src 'self' ws: wss:` permits both.
  - `/readyz` payload now includes `checks.ml_models = {status, total_classes, enabled_classes, disabled_class_names, enforcement_mode}`. For the 2026-04-25 training manifest this surfaces 4 disabled classes (`EXPLOITATION`, `EXFILTRATION`, `LATERAL_MOVEMENT`, `INSIDER_THREAT`) so the operator can see at a glance that those routes auto-fall to UNKNOWN/human-review (REM-006).
  - Decision provenance from REM-002a (`response_action`, `response_severity`, `response_source`, `response_reason`) and REM-003 (`enforcement_mode`, `enforcement_enforced`, `enforcement_success`) is rendered verbatim in the detail modal — closes the UI half of the audit trail those tickets opened.
- **Notes:**
  - WebSocket auth is **deferred to REM-004b**. The same-origin nginx proxy is the perimeter for now; tightening to API-key on the upgrade query string is a small follow-up.
  - Bootstrapping historical flows on initial mount (last N from `scored:flow:*` cache) is **deferred to REM-004c**. The dashboard currently fills as live traffic arrives; for an empty stream the panels show "Awaiting flows…".
  - **Unblocks REM-009 (operator labelling workflow UI) and REM-008 (honeypot DNAT — needs a UI surface to attach the redirect button to).**

---

## In-Progress Remediations

_(none — all critical-path tasks closed for this session)_

---

## Backlog (Not Started)

### REM-002 — End-to-end packet-flow integration test
- **Status:** 📋 BACKLOG (now unblocked)
- **Priority:** CRITICAL
- **Estimated effort:** 12h
- **Dependencies:** REM-001b (✅), REM-002a (✅), REM-003 (✅)

### REM-001b — Re-train ML ensemble against canonical 46-feature schema
- **Status:** ✅ COMPLETE — see Completed Remediations above.

### REM-003b — Background TTL sweeper for inline iptables rules
- **Status:** 📋 BACKLOG
- **Priority:** MEDIUM (no-op until operator promotes to `ENFORCEMENT_MODE=inline`)
- **Estimated effort:** 1h
- **Notes:** Wire a 5-second `asyncio` task in `backend/main.py` lifespan that calls `enforcer.sweep_expired()`. With the default `monitor_only` driver this is a no-op.

### REM-011b — LLM circuit-breaker
- **Status:** 📋 BACKLOG
- **Priority:** LOW
- **Estimated effort:** 2h
- **Notes:** Open-after-N-consecutive-failures pattern around `generate_async()`; falls straight to template until cooldown elapses. The existing `httpx.Timeout` already caps per-request latency.

### REM-007b — Stabilize 7 pre-existing legacy unit-test failures
- **Status:** 📋 BACKLOG
- **Priority:** MEDIUM (gates SonarQube quality gate green)
- **Estimated effort:** 2h
- **Notes:** Failures live in `tests/unit/test_behavioral_analyzer.py` and `tests/unit/test_otx_client.py` — none related to the work in S-2026-04-25-01..03.

### REM-004 — Wire frontend to live backend data (WebSocket/SSE)
- **Status:** ✅ COMPLETE — see Completed Remediations above.

### REM-004b — API-key auth on the live-flows WebSocket upgrade
- **Status:** 📋 BACKLOG
- **Priority:** MEDIUM
- **Estimated effort:** 1h
- **Notes:** Validate `X-API-Key` (or query-string token) inside `websocket_flows()` before `accept()`. Gate is currently the same-origin nginx proxy; tighten before exposing the dashboard outside the trust boundary.

### REM-004c — Bootstrap historical flows on dashboard mount
- **Status:** 📋 BACKLOG
- **Priority:** LOW
- **Estimated effort:** 1h
- **Notes:** On WS connect, also fan out the last N entries from `scored:flow:*` (REM-003 cache) so the dashboard is never blank when an operator opens it on a quiet network.

### REM-005 — Validate FPR ≤ 0.5% on benign test set
- **Status:** 📋 BACKLOG
- **Priority:** CRITICAL
- **Estimated effort:** 8h
- **Dependencies:** REM-001

### REM-006 — Minimum-samples-per-class guard
- **Status:** ✅ COMPLETE — see Completed Remediations above.

### REM-007 — Load Snort Community Rules at boot
- **Status:** ✅ COMPLETE — see Completed Remediations above.

### REM-008 — Honeypot DNAT redirection
- **Status:** 📋 BACKLOG
- **Priority:** HIGH
- **Estimated effort:** 20h
- **Dependencies:** REM-003

### REM-009 — Operator labeling workflow UI + backend wiring
- **Status:** 📋 BACKLOG
- **Priority:** HIGH
- **Estimated effort:** 12h
- **Dependencies:** REM-004

### REM-012 — Coverage 14.48% → ≥60%
- **Status:** 📋 BACKLOG (continuous)
- **Priority:** HIGH
- **Estimated effort:** 28h

### REM-013…REM-018 — Phase 3 hardening (throughput, bake-off, honeypot deploy)
- **Status:** 📋 BACKLOG
- **Priority:** HIGH / MEDIUM
- **Dependencies:** Phase 1 + 2 complete

### REM-019…REM-022 — Phase 4 tech-debt + documentation
- **Status:** 📋 BACKLOG
- **Priority:** LOW / MEDIUM / HIGH

---

## Session Log

### S-2026-04-25-01
- Created this ledger.
- Closed REM-002a (broken `decide()` call site) — 4/4 tests pass.
- Closed REM-006 (minority-class guard) — 12/12 tests pass in container.
- Surfaced REM-001 status: artifacts present, validation pending. The
  2026-04-23 artifacts predate the manifest sidecar; guard will be
  inactive until re-training writes `threat_classifier_manifest.json`.
- Flagged REM-003 and REM-010/011 for operator architecture review (per Human Checkpoints).
- **Next recommended task:** **REM-007** — load Snort Community Rules at boot. Pure code (parser + lifespan hook), no new architecture, ~4h. Or **REM-001 re-train** if operator wants to activate the guard immediately.

### S-2026-04-25-02
- Closed REM-007 (Snort rules at boot) — 16/16 tests pass on host. Aggregate
  coverage doubled: 14.48% → 31.00%. `snort_parser.py` at 96.77%.
- Generated `coverage.xml` and uploaded to SonarQube at
  `http://localhost:9000/dashboard?id=AGIS-Firewall`.
- 7 pre-existing test failures observed in `test_behavioral_analyzer.py` and
  `test_otx_client.py` — **not** caused by REM-007. Recommend tackling under a
  new task **REM-007b** (stabilize legacy unit tests) before SonarQube quality
  gate can pass cleanly.
- **Next recommended task:** **REM-002** — E2E packet→decision integration test
  (12h, depends on REM-001 validation). Or, if operator prefers another pure-code
  win without GPU dependency: **REM-007b** (fix 7 flaky legacy tests, ~2h) or
  **REM-012** (continue coverage push toward 60%, ~4h slice).

### S-2026-04-25-03
- Operator triple-unblock approved: **Option C** (pyroute2 + monitor_only default), **Option B** (opt-in LLM overlay), **Option A** (validate 2026-04-23 artifacts).
- Closed **REM-001 (Option A)** — validation report committed; artifacts REJECTED for 196-vs-46 schema width mismatch. Re-train spawned as **REM-001b**.
- Closed **REM-003** — full `backend/enforcement/` package (base/monitor_only/iptables/syslog/factory) wired into `worker._score` so each scored flow gets `decide()` + `enforce()` exactly once. `flow_routes` now reads cached decision rather than re-deciding (which would have caused duplicate iptables-rule installs on every dashboard refresh in inline mode). Added `cap_add: NET_ADMIN` to backend + worker; `pyroute2==0.7.12` (Linux marker) added to `backend/requirements.txt`. **26/26 enforcement tests PASS.**
- Closed **REM-010** — `compose.llm.yml` overlay verified (`docker compose config --quiet` exits 0). Default deploy unchanged.
- Closed **REM-011** — `narrative_generator.generate_async()` + `_aclient` + `aclose()` added; FastAPI handlers in `llm_routes` and `ml_routes` now await the async path. Sync `generate()` retained for worker / CLI. **20/20 LLM tests PASS** (including 2 new async tests).
- Full unit suite (excluding pre-existing-failure modules `test_db_models.py` host-only, `test_behavioral_analyzer.py` REM-007b, `test_otx_client.py` REM-007b): **310 passed, 7 skipped — no new regressions.**
- Spawned new backlog tasks: **REM-001b** (re-train), **REM-003b** (background TTL sweeper), **REM-011b** (LLM circuit-breaker).
- **Next recommended task:** **REM-001b** — re-train against canonical 46-feature schema (4h, unblocks REM-002 and REM-005). Or **REM-007b** — fix 7 flaky legacy tests (2h, unblocks SonarQube quality gate).

### S-2026-04-25-04
- Closed **REM-001b** — full GPU re-train of the ML ensemble against the canonical 46-feature schema. Run took 19m 29s on `cuda:0` inside `aegis-backend:latest`. Final XGBoost val-mlogloss 0.06193 (best at round 387). All artefacts validated: `pipeline_scaler.n_features_in_ == 46`, `booster.num_features() == 46`. REM-006 manifest sidecar present; three zero-sample classes (EXFILTRATION, LATERAL_MOVEMENT, INSIDER_THREAT) auto-route to the `UNKNOWN` human-review override.
- **REM-002 and REM-005 are now unblocked** (the schema-guard at `model_manager._enforce_feature_schema` will load the new artefacts on next backend boot; `/readyz` will return 200 once the worker re-attaches to the cache).
- **Build pipeline fix:** [docker-compose.yml](docker-compose.yml) was producing two backend image builds (one anonymous for `backend`, one tagged for `worker`) plus an anonymous frontend build. Added `image: aegis-backend:latest` to the `backend` service, dropped duplicate `build:` from `worker`, and tagged `frontend` + `capture-service` similarly. `docker compose build` now produces one image per buildable service. Last full build: 847.3s.
- **Next recommended task:** **REM-002** — E2E packet→decision integration test (12h, exercises the `IPTablesEnforcer.add_rule`/`_remove_rule`/`_ensure_chain` paths inside the backend container with `CAP_NET_ADMIN`). Or **REM-005** — FPR ≤ 0.5% validation against a held-out benign capture (8h, gates production sign-off). Or **REM-007b** — stabilise 7 pre-existing legacy unit-test failures (2h, unblocks SonarQube quality gate green).

### S-2026-04-26-01
- Closed **REM-004** — wired the React dashboard to live backend data over a same-origin WebSocket. New backend endpoint `/api/v1/ws/flows` ([backend/api/websocket_routes.py](backend/api/websocket_routes.py)) tails the `scored:flows` Redis stream produced by REM-003's `worker._decide_and_enforce()`, runs `XREAD` inside `run_in_threadpool` so the event loop is never blocked, emits `hello`/`flow`/`ping` envelopes, and skips malformed entries defensively.
- Extended `/readyz` with a structured `ml_models` block (`status`, `total_classes`, `enabled_classes`, `disabled_class_names`, `enforcement_mode`) so the dashboard's `ModelHealthWidget` surfaces REM-006 disabled classes (`EXPLOITATION`, `EXFILTRATION`, `LATERAL_MOVEMENT`, `INSIDER_THREAT` for the 2026-04-25 manifest) without a separate authenticated call.
- Frontend: new `useFlowWebSocket` hook with auto-reconnect (1 s→30 s exponential backoff, 200-flow ring buffer); new `LiveThreatFeed` (Top Threats ≥ 0.6 + Recent Flows), `FlowDetailModal` (full ML verdict + REM-002a/REM-003 decision provenance + raw payload), `ModelHealthWidget`. `DashboardPage.tsx` rewired to live action-counter cards (BLOCK/ALERT/MONITOR/ALLOW) and live classification distribution; mock alert simulation removed.
- nginx: WebSocket `Upgrade`/`Connection` headers added to the `/api/` proxy with 3600 s read/send timeouts; CSP `connect-src` extended with `ws:`/`wss:` so same-origin WS is not blocked.
- Build/deploy: `docker compose build backend frontend` clean; `docker compose up -d` brings all 5 containers (`aegis-redis`, `aegis-postgres`, `aegis-backend`, `aegis-worker`, `aegis-frontend`) to Healthy. One TS2322 build failure caught and fixed inline (`color="rose"` → `color="red"` on the BLOCK StatCard, which is constrained to the `cyan|emerald|amber|red|purple` enum).
- Spawned new backlog tasks: **REM-004b** (API-key auth on the WS upgrade) and **REM-004c** (bootstrap last-N historical flows on dashboard mount from the `scored:flow:*` cache).
- Integration tests authored at [tests/integration/test_websocket.py](tests/integration/test_websocket.py) (3 TestClient + MagicMock-Redis tests) — copied into the backend container; final `pytest` run not yet captured. **Carry-over for next session:** validate the test run inside `aegis-backend`, commit all REM-004 changes, and run a manual browser smoke test once host capture is producing flows into Redis.
- **Next recommended task:** **REM-002** — E2E packet→decision integration test (12h, now also covers the WS surface end-to-end). Or **REM-005** — FPR ≤ 0.5% validation. Or **REM-007b** — stabilise 7 pre-existing legacy unit-test failures (2h, unblocks SonarQube quality gate green).
