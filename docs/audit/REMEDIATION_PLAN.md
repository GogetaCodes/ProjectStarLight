# Outside Remediation Plan — 2026-04-25

**Scope:** Comprehensive technical audit of the Outside codebase against
the production-readiness criteria in `docs/OUTSIDE_MASTER_PROMPT.md`.

**Method:** Direct read of `backend/`, `frontend/`, `tests/`, `docker-compose.yml`,
`coverage.xml`. No claim below is made without a file:line citation.

**Headline finding:** the architecture is sound and the ML/LLM/audit layers are
genuinely code-complete, but **two claims in the README are not borne out by the
code**: (a) there is no real enforcement layer — `ResponseEngine` records
decisions in memory only, no `iptables`/`nftables`/`netfilter` call ever runs;
and (b) the single call site that *would* wire ML decisions into flow records is
**broken at runtime** (wrong kwargs + dict access on a dataclass) and the
exception is swallowed by a bare `except`. Net effect: the `response_action`
field on every analysed flow is silently `None`. Until both are fixed, Outside is a
**threat-detection** product, not a **firewall**.

---

## Audit Evidence Summary

| Area | Status | Evidence |
|------|--------|----------|
| 46-feature canonical schema | ✅ Correct & enforced | [`backend/ml/contracts.py`](backend/ml/contracts.py#L115-L151), [`model_manager._enforce_feature_schema`](backend/ml/model_manager.py#L189-L230) |
| CICIDS 78→46 projection | ✅ Implemented | [`backend/ml/training_pipeline.py`](backend/ml/training_pipeline.py#L30-L103) `_cicids_to_canonical()` |
| Operator trust multiplier (1.0×–10.0×) | ✅ Implemented | [`backend/ml/training_pipeline.py`](backend/ml/training_pipeline.py#L412-L520) `_merge_operator_labeled_rows` |
| `get_model_manager()` singleton | ✅ Double-checked locking | [`backend/ml/model_manager.py`](backend/ml/model_manager.py#L856-L887) |
| Trained model artifacts on disk | ❌ **None** | `G:/outside-data/models`, `/var/lib/outside/models` — empty |
| `MINIMUM_SAMPLES_PER_CLASS` guard | ❌ Missing | n/a |
| XGBoost hparams | ⚠️ **README/code drift** | README says `max_depth=10, lr=0.05`; CICIDS path in [`threat_classifier.py`](backend/ml/threat_classifier.py#L78-L90) defaults to `max_depth=8, lr=0.1`. UNSW path in [`training_pipeline.py`](backend/ml/training_pipeline.py#L587-L596) matches README. |
| Scapy `sniff()` capture | ✅ Works, ⚠️ slow | [`packet_capture.py`](backend/capture/packet_capture.py#L318-L329) — synchronous Python, ~1–5 kpps ceiling |
| TCP state machine | ✅ Implemented + tested | [`flow_tracker._update_tcp_state`](backend/capture/flow_tracker.py#L95-L128) + [`tests/unit/test_flow_tracker.py`](tests/unit/test_flow_tracker.py) |
| Capture → backend transport | ✅ Redis Streams | [`capture_service.py`](backend/capture_service.py#L108-L135) producer / [`worker.py`](backend/worker.py#L251-L268) consumer |
| **Real enforcement (iptables/nft/eBPF)** | ❌ **Does not exist** | Workspace search: zero `subprocess`/`iptables` execution. The only `iptables` string is a UI suggestion in [`api/ml_routes.py`](backend/api/ml_routes.py#L578-L600). |
| `ResponseEngine.decide()` integration | ❌ **Broken at runtime** | [`api/flow_routes.py`](backend/api/flow_routes.py#L774-L786) — see Blocker 2 |
| Honeypot redirection | ⚠️ Enum + branch only | [`response/engine.py`](backend/response/engine.py#L244-L250) sets `REDIRECT_HONEYPOT`; no DNAT, no routing |
| Frontend wiring | ✅ Polling (3–5 s) | `Dashboard`, `FlowScoringPage` use axios; `classifySuggest`/`submitTrainingData` are real |
| WebSocket / SSE | ❌ Neither side has any | grep negative on `WebSocket`, `EventSource` in `frontend/`, `backend/api/` |
| Ollama in compose | ❌ Absent | [`docker-compose.yml`](docker-compose.yml#L141) expects `host.docker.internal:11434` |
| LLM call site | ⚠️ Synchronous httpx | [`narrative_generator.py`](backend/llm/narrative_generator.py#L237-L242), default model `gemma4:e4b` |
| Signature engine | ⚠️ Loaders exist, no rules loaded at boot | [`signatures/engine.py`](backend/signatures/engine.py#L161-L199) — empty lists at `__init__`, no `load_*_at_startup` call |
| Test coverage | ⚠️ 14.48% | `coverage.xml` line-rate `0.1448` (722 / 4985) |
| Integration tests | ❌ No E2E packet path | [`tests/integration/test_api.py`](tests/integration/test_api.py) — auth & headers only |

---

## Critical Blockers (Must fix for production)

### Blocker 1 — No real enforcement layer

**Files:** `backend/response/engine.py`, `backend/api/flow_routes.py`, `backend/api/ml_routes.py`, `docker-compose.yml`

**Issue.** Workspace-wide grep shows zero `subprocess`/`pyroute2`/`python-iptables`/
`nft` execution. The strings `iptables -A FORWARD …` in
[`api/ml_routes.py`](backend/api/ml_routes.py#L578-L600) are *draft suggestions*
returned to the UI (`suggested_rule.iptables`, `suggested_rule.suricata`), not
executed. `ResponseEngine._record()`
([`response/engine.py`](backend/response/engine.py#L381-L387)) appends to an
in-memory bounded list. The product positioning ("Outside enforces inline OR feeds
intel to PA/Fortinet") is currently **unbacked by code**.

**Fix.** Add a pluggable `Enforcer` abstraction with three concrete drivers,
selected by `ENFORCEMENT_MODE` in `backend/config.py`:

1. `monitor_only` — current behaviour (record only). Default for tests/dev.
2. `inline` — Linux netfilter via `pyroute2.IPRoute()` or `python-iptables`
   (avoid `subprocess` to clear Bandit B602/B603/B607). Maintain a TTL'd
   nftables set `outside_blocked_v4` so rules auto-expire after
   `IPTABLES_AUTO_EXPIRE` seconds. Required caps: `NET_ADMIN` on `backend`
   (today only `capture-service` has it — `docker-compose.yml` line 280).
3. `integration` — CEF-formatted UDP/514 syslog to PA/Fortinet/QRadar,
   `python-stdlib` `logging.handlers.SysLogHandler`. No new dependency.

Wire it into the **single** call site in
[`flow_routes.py`](backend/api/flow_routes.py#L774-L786) **after** Blocker 2 is
fixed, so `decision.action` actually drives an effect.

**Test.** New `tests/integration/test_enforcement.py`:
- monitor_only: `decide(action=DROP)` → no kernel state change, decision recorded.
- inline (skipped on Windows CI; runs in `docker compose -f compose.linux.yml`): inject DROP → assert nft set membership; advance clock by TTL → membership expires.
- integration: assert CEF line emitted on a UDP capture socket; verify `cs1Label=ThreatScore`, `proto=`, severity 1–10.

**Effort.** 4 days (1 abstraction, 1 inline driver, 0.5 syslog driver, 1.5 tests + Sonar/Bandit cleanup).

---

### Blocker 2 — `ResponseEngine.decide()` call site is broken (silent NoneType)

**File:** `backend/api/flow_routes.py` lines 774–786.

**Issue.** Current call:

```python
decision = re_engine.decide(
    classification=classification_val,
    confidence=score,
    src_ip=src,        # not a parameter of decide()
    dst_ip=dst,        # not a parameter of decide()
    dst_port=dp,       # not a parameter of decide()
)
resp_action = decision.get("action")    # ResponseDecision is a dataclass, no .get()
resp_reason = decision.get("reason")
```

`ResponseEngine.decide()` ([`response/engine.py`](backend/response/engine.py#L115))
expects a positional `flow_key: str` and returns a `ResponseDecision`
dataclass. The above **always raises** `TypeError`, but the surrounding
`except Exception as re_err: logger.debug(...)` swallows it at DEBUG level.
Production effect: `response_action` and `response_reason` on every
`FlowAnalysis` row are silently `None`, the audit chain receives no decision
provenance, and the UI's "Action" column is dead.

**Fix.**

```python
flow_key = f"{src}:{sp}->{dst}:{dp}:{proto}"
try:
    decision = re_engine.decide(
        flow_key,
        classification=classification_val,
        confidence=score,
        metadata={"src_ip": src, "dst_ip": dst, "dst_port": dp},
    )
    resp_action = decision.action.value
    resp_reason = decision.reason
    resp_severity = decision.severity.value
    resp_source = decision.source
except Exception:
    logger.exception("Response engine decision failed for flow=%s", flow_key)
    resp_action = resp_reason = resp_severity = resp_source = None
```

Replace bare `except…: logger.debug` with `logger.exception` so future
regressions are loud. Add `response_severity` and `response_source` to
`FlowAnalysis` so the operator sees provenance (POLICY / SIGNATURE /
THREAT_INTEL / ML / FAIL_CLOSED).

**Test.** `tests/unit/api/test_flow_routes_response.py`:
- monkeypatch `_get_response_engine` to return a stub returning a known
  `ResponseDecision`; assert `analysis.response_action == "DROP"`.
- monkeypatch the engine to raise; assert the request still returns 200, the
  field is `None`, and `caplog` contains the exception traceback (proves the
  silent-failure regression is closed).

**Effort.** 0.5 day. **Do this first** — it unlocks every downstream story.

---

### Blocker 3 — No trained model artifacts; system is fail-closed

**Files:** `backend/ml/train_models.py`, `backend/ml/training_pipeline.py`,
`backend/ml/threat_classifier.py`, `backend/ml/model_manager.py`.

**Issue.** No `pipeline_scaler.pkl`, `threat_classifier.json`, or
`anomaly_detector/` exist in `G:/outside-data/models` or `/var/lib/outside/models`.
`/readyz` therefore returns 503 by design.

**Sub-issue 3a — README/code hparam drift.** README claims XGBoost
`max_depth=10, learning_rate=0.05, min_child_weight=2, subsample=0.85,
colsample_bytree=0.85, reg_lambda=1.5, 1200 rounds`. The CICIDS path
([`threat_classifier.py` L78–L90](backend/ml/threat_classifier.py#L78-L90))
defaults to `max_depth=8, learning_rate=0.1, min_child_weight=1, subsample=0.8,
colsample_bytree=0.8, reg_lambda=1`. Only the UNSW Stage-2 path
([`training_pipeline.py` L587–L596](backend/ml/training_pipeline.py#L587-L596))
uses the README values. **Decide which is canonical and align both sides.**

**Sub-issue 3b — No minority-class guard.** Classes 4 (EXFILTRATION),
6 (LATERAL_MOVEMENT), 9 (INSIDER_THREAT) have zero CICIDS examples; class 3
(EXPLOITATION) has 11. `compute_sample_weight(class_weight="balanced")` on
`y` containing 11 EXPLOITATION rows yields a per-row weight ≈ `n / (10 × 11)`,
which can dominate gradient updates and produce a model that *appears* to
learn classes it has never seen.

**Fix 3a.** Promote the README hparams to the canonical CICIDS path. Add a
`ThreatClassifierConfig` dataclass in `contracts.py` so the README, training
script, and evaluator all import from one source.

**Fix 3b — `MINIMUM_SAMPLES_PER_CLASS` guard.** Add to
`backend/ml/contracts.py`:

```python
MINIMUM_SAMPLES_PER_CLASS: int = 100
"""Per-class floor below which the classifier MUST emit UNKNOWN
and force human review rather than predict from undertrained probability mass."""
```

In `training_pipeline.py`, before `fit()`:

```python
counts = np.bincount(y_train, minlength=len(THREAT_CLASSES))
undertrained = [
    THREAT_CLASSES[i] for i, n in enumerate(counts)
    if 0 < n < MINIMUM_SAMPLES_PER_CLASS
]
zero_sample = [THREAT_CLASSES[i] for i, n in enumerate(counts) if n == 0]
manifest["undertrained_classes"] = undertrained
manifest["zero_sample_classes"] = zero_sample
```

Persist `manifest.json` next to `threat_classifier.json`. In
`model_manager.predict()`, if the predicted class is in
`manifest["undertrained_classes"] | manifest["zero_sample_classes"]`,
**override the prediction to `UNKNOWN` and set `requires_human_review=True`**.
This closes the "hallucinating from zero data" failure mode and lets the
ensemble still deploy on the seven well-supported classes.

**Fix 3c — Run the training.** I am **not** auto-executing this; it is a
multi-hour GPU job and the operator should babysit it. The exact command
(matches the README, runs against the host dataset path):

```powershell
# Single-stage CICIDS2017 (current run-of-record)
python -m backend.ml.train_models `
  --dataset cicids2017 `
  --cic-dir "G:/outside-data/datasets/cicids2017" `
  --output-dir "G:/outside-data/models" `
  2>&1 | Tee-Object -FilePath "docs/ml/training_log_$((Get-Date).ToString('yyyyMMdd_HHmm')).txt"
```

Acceptance: macro-F1 ≥ 0.85 on held-out test split (relaxed from Phase II
gate of 0.90). Commit per-class P/R/F1 to `docs/ml/training_results_YYYYMMDD.md`.

**Test.** Add `tests/unit/test_training_pipeline_guards.py` covering:
- artificial `y` with class-3 frequency = 50 → manifest lists EXPLOITATION as undertrained.
- `model_manager.predict()` returns `UNKNOWN` when the predicted class is undertrained.

**Effort.** 1 day code + ~0.5 day GPU wall-time (RTX 2070 Super, CICIDS only).

---

### Blocker 4 — No end-to-end packet→decision integration test

**Files:** new `tests/integration/test_e2e_packet_flow.py`,
`docker-compose.test.yml` (new), `tests/integration/conftest.py`.

**Issue.** README claims the E2E gate is required for Phase II, but
[`tests/integration/test_api.py`](tests/integration/test_api.py) covers only
auth and headers. The full path
`scapy → Redis → worker → ML → ResponseEngine → enforcement` has never been
validated automatically.

**Fix.** Three test cases, all deterministic and CI-friendly:

1. **Benign HTTPS** — synthetic flow (no Scapy needed; inject directly into the `capture:flows` stream with a hand-built feature vector that `_cicids_to_canonical` would produce for a TLS handshake). Assert `action == ALLOW`, `threat_score < 0.30`, no entry in the enforcer's blocklist.
2. **SQLi WEB_ATTACK** — feature vector with `payload_entropy_fwd` low, `dst_port_well_known=1` on 80, `payload_size_fwd` carrying the SQLi token signature. Assert `threat_class == WEB_ATTACK`, `action == BLOCK`, blocklist contains src.
3. **DoS Hulk** — high `packet_rate_mean`, asymmetric `packets_fwd >> packets_rev`. Assert `action ∈ {BLOCK, MONITOR}` and `threat_class == DENIAL_OF_SERVICE`.

Use the `monitor_only` enforcer in CI; the `inline` driver test runs only
on Linux runners with `--cap-add=NET_ADMIN`.

**Test.** This *is* the test. Wire it into `.github/workflows/test.yml`.

**Effort.** 3 days.

---

## High-Priority Improvements (Phase II gate)

### H1 — Test coverage 14.48% → ≥60%

**Targets, in priority order (by uncovered LOC × blast-radius):**

1. `backend/ml/model_manager.py` — `predict_flow`, `_ensemble_threat_score`, `_enforce_feature_schema` (have evidence; few tests).
2. `backend/capture/flow_tracker.py` — has tests, but expand: SYN flood, half-open, RST-mid-stream, out-of-order seq, FIN-WAIT timeout.
3. `backend/signatures/rule_evaluator.py` — TCP state correlation (the README calls it out as tested; verify branch coverage).
4. `backend/api/flow_routes.py` — currently 0 unit tests for the score-and-enrich loop.
5. `backend/response/engine.py` — policy precedence, fail-closed branch, honeypot threshold.

Add `coverage report --fail-under=60` to CI. Effort: **5–7 days** depending on
how much of `model_manager` is exercised by an actual trained model fixture.

### H2 — LLM latency: 4,091 ms → ≤400 ms TTFT

**Diagnosis.** `narrative_generator.py` uses synchronous `httpx.Client.post` on
the request thread; `gemma4:e4b` (~4.5 B effective params) is heavy. There is
no Ollama service in `docker-compose.yml` — the backend dials
`host.docker.internal:11434`, which on Linux fails unless the host runs Ollama
explicitly.

**Fix.**

1. Add `ollama` service to `docker-compose.yml` with NVIDIA runtime and a named volume.
2. Switch default model env to `gemma3:3b-instruct-q4_K_M` (3 B, 4-bit GGUF).
3. Convert the call to `httpx.AsyncClient` and make `generate()` async; have FastAPI handlers `await` it. The request thread is no longer blocked on tokens.
4. Cap context to 512 tokens (`options.num_ctx=512`), `num_predict=256`, `temperature=0.2`.
5. For the *flow-scoring path* specifically, generate the narrative as a background task and return the suggested label/action immediately — the narrative arrives via a follow-up GET on `/api/v1/ml/explanations/{flow_id}`.

**Test.** Re-run `tests/sbir/evaluate_llm.py` in live mode after standing up Ollama. Acceptance: TTFT P50 ≤ 400 ms, P95 ≤ 1,200 ms on 10 golden cases.

**Effort.** 2 days.

### H3 — Signature engine: load Snort Community Rules at boot

**Files:** new `scripts/fetch_snort_rules.py`, `backend/main.py` lifespan, `backend/signatures/engine.py`.

The loader API exists ([`engine.py` L167–L199](backend/signatures/engine.py#L167-L199)) but nothing calls it. Add a Snort/Suricata rule parser (regex-based for `alert tcp ANY any -> ANY $port (msg:"..."; …; sid:NNN; …)`), pull the Snort Community ruleset at image-build time (or on first boot via volume), filter to the top 100–200 by CVE severity, and load them in the FastAPI lifespan. Acceptance: a Heartbleed PoC packet matches `sid:30510` and the ensemble's `signature_score` becomes 1.0.

**Effort.** 1 day.

### H4 — Frontend: WebSocket/SSE replacement for 3–5 s polling

**Files:** new `backend/api/stream_routes.py`, new `frontend/src/api/liveStream.ts`, `frontend/src/pages/DashboardPage.tsx`, `frontend/src/pages/FlowScoringPage.tsx`.

Add an SSE endpoint `GET /api/v1/stream/flows` (simpler than WebSocket, one-way, survives nginx without `proxy_buffering off` on the upstream block). Use `EventSource` on the frontend. Drop the 3 s `setInterval`. Test that the dashboard receives a flow within 200 ms of the worker writing it. Effort: 2 days.

### H5 — False-positive rate ground-truth set

Capture 10 k benign flows (`tcpdump -w benign.pcap` on a workstation doing real browsing for an hour). Replay through `_cicids_to_canonical`-equivalent feature extraction → `model_manager.predict_flow()`. Acceptance: FPR @ `score≥0.80` ≤ 0.5%. If higher, root-cause via SHAP on the false-positive cohort. Effort: 2 days.

---

## Medium-Priority Enhancements

| # | Item | Effort | Notes |
|---|------|--------|-------|
| M1 | Honeypot DNAT redirection | 5 d | iptables `-t nat PREROUTING -j DNAT` + Cowrie/Dionaea VMs. Currently only an enum branch. |
| M2 | Throughput benchmark (tcpreplay 100 Mbps → 1 Gbps) | 3 d | Will surface Scapy bottleneck at ≥ 50 kpps. Document for Phase III DPDK migration. |
| M3 | Replace `decide()` bare `except` everywhere with `logger.exception` | 0.5 d | Same anti-pattern in `flow_routes.py` lines 786, 826. Silent failures are worse than loud ones. |
| M4 | Bandit MEDIUM cleanup in `flow_routes.py` (3 findings) | 0.5 d | Subprocess/shell patterns. Move to `pyroute2` if any actually call the kernel. |
| M5 | SonarQube cleanup (`packet_capture.py` cognitive complexity, `config.py` S7504, 4 frontend findings) | 1 d | All pre-existing. |
| M6 | Bake-off (PA-440 / FortiGate VM trial) on identical PCAP | 5 d | Required to defend "10× better" claim; not blocking deployment. |

---

## Technical Debt — Phase III

| # | Item | Why later |
|---|------|-----------|
| T1 | Replace Scapy capture with DPDK or eBPF/AF_XDP | Phase III edge-gateway target (Jetson AGX Orin); Scapy ceiling ~1–5 kpps blocks 10 Gbps. |
| T2 | TensorRT export of XGBoost + Autoencoder for Orin | DLA offload, target <5 ms/flow. Requires trained artifacts first. |
| T3 | GraphSAGE replacement for `behavioral_analyzer.py` heuristics | Currently NetworkX rule-based; train against MITRE ATT&CK enterprise tactics. |
| T4 | Adaptive ensemble fusion weights | Today's 35/20/15/15/15 are a priori. Train against labelled drift windows once we have ≥6 months of operator labels. |
| T5 | TPM/TEE attestation of model manifest | Replace software-only Ed25519 root with hardware. |
| T6 | FIPS 140-3 validated module on RHEL UBI base | Phase II commits to this; today the OpenSSL provider is *not* validated. |

---

## Prioritized Execution Order (single-developer, ~7 weeks)

| Day | Task | Blocker? |
|-----|------|----------|
| 1 | **B2** — fix `decide()` call site + `logger.exception` everywhere | ✅ YES — pre-req for everything |
| 2–3 | **B3a/B3b** — hparam alignment + `MINIMUM_SAMPLES_PER_CLASS` guard | ✅ YES |
| 3 | **B3c** — kick off training run; capture log; while it runs… | ✅ YES |
| 4–7 | **B1** — `Enforcer` abstraction + `monitor_only`/`inline`/`integration` drivers | ✅ YES |
| 8–10 | **B4** — E2E integration test (3 cases) | ✅ YES |
| 11–12 | **H2** — Ollama in compose + async LLM + 3 B 4-bit | High |
| 13 | **H3** — Snort Community Rules at boot | High |
| 14–15 | **H4** — SSE live stream replacing polling | High |
| 16–17 | **H5** — FPR ground-truth measurement | High |
| 18–24 | **H1** — push coverage to ≥60% (interleaved with everything above) | High |
| 25–29 | **M1** — honeypot DNAT (differentiator) | Medium |
| 30–32 | **M2** — throughput benchmark | Medium |
| 33–37 | **M6** — competitive bake-off | Medium |

**Total to defensible Phase II posture: ~37 engineering days.**

---

## What I Did NOT Do (and why)

- **Did not run `train_models.py`.** Multi-hour GPU job. Operator decision; the
  command is in Blocker 3 above.
- **Did not patch `flow_routes.py` inline.** The fix is small but it composes
  with the new `Enforcer` abstraction (Blocker 1), and shipping the broken-call
  fix without provenance fields would just paper over the bug. Recommend
  treating B1+B2 as a single PR.
- **Did not add Ollama to `docker-compose.yml`.** Same reason — couples to H2's
  async refactor; one PR is cleaner.
- **Did not modify any existing file.** This is an audit deliverable; every
  change above is in a remediation queue, not committed.

---

*All findings traceable to commits in the workspace as of 2026-04-25. Where a
claim disagrees with `README.md`, the code is treated as ground truth.*
