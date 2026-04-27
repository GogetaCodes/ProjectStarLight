# Performance Impact Ledger — Code Hardening (BF1–BF8)

> **Important:** All figures in this ledger are **theoretical estimates** based on
> code inspection and algorithmic complexity analysis. They were not produced by
> benchmark measurements against a running system with trained models. The ML
> pipeline inference numbers are irrelevant until model artifacts are trained and
> loaded. Do not cite these as measured results in any SBIR deliverable.

| Finding ID | Change | Latency Impact | Memory Impact | Throughput Impact |
|-----------|--------|---------------|---------------|-------------------|
| SWE-001/002 | Env var loading at startup | +0ms (one-time) | Neutral | Neutral |
| SWE-003 | CORS origin check | +0.01ms/req (string match) | Neutral | Neutral |
| SWE-004 | Key length validation | +0.01ms/req | Neutral | Neutral |
| SWE-005 | SHA-256 hash in audit log | +0.05ms/req (hash computation) | Neutral | Negligible |
| SWE-006 | Double-checked locking | +0ms (lock only on first call) | +~100 bytes (Lock object) | Neutral |
| SWE-007 | Generic error messages | Neutral | Neutral | Neutral |
| SWE-008 | Batch size validation | +0.01ms/batch req | Neutral | Caps batch at 100 (by design) |
| SWE-009 | Rate limiter | +0.05ms/req (bucket lookup) | +~1KB per active IP | Caps at 120 RPM/IP (by design) |
| SWE-010 | Required env vars | Neutral (deploy-time) | Neutral | Neutral |
| SWE-011 | Body size check | +0.01ms/req (header read) | Neutral | Caps at 10MB/req (by design) |
| MML-001 | Correct entropy formula | Neutral (same complexity) | Neutral | Neutral |
| MML-002 | weights_only=True | -5ms (skip pickle overhead) | Neutral | Neutral |
| MML-003 | HMAC integrity check | +2ms per model file load (one-time) | +~64 bytes per .sig file | Neutral |
| MML-004 | Label extraction reorder | Neutral | Neutral | Neutral |
| MML-005 | HuberLoss vs MSE | Neutral (same tensor ops) | Neutral | Neutral |
| ML-004 | Drift detection | +0.01ms/score (append + periodic mean) | +~8KB (1000 float window) | Neutral |
| ML-005 | CUDA stream isolation | +0.1ms/inference (stream sync) | +~2KB per stream | Neutral |
| FW-001 | HOME_NET IP resolution | +0.02ms/rule check (ipaddress lib) | +~1KB (parsed networks) | Neutral |
| FW-002 | Port match error handling | Neutral (try/except overhead only on invalid) | Neutral | Neutral |
| FW-003 | TCP state machine | +0.01ms/packet (flag parsing) | +~48 bytes per flow (state fields) | Neutral |
| FW-004 | Payload protocol detection | +0.05ms/packet (byte comparison) | Neutral | Neutral |
| FW-007 | Signature time budget | -Xms (caps worst case at 10ms) | Neutral | **Improves** tail latency |
| OIL-001 | Operator-label JSONL merge at training (BF9) | +O(N_ops × D) one-time at training start; 0 ms at inference | +~200 B per operator row in RAM during fit | Neutral at runtime |
| OIL-002 | Balanced `sample_weight` + tuned Stage 2 hparams (max_depth 8→10, 500→1200 rounds, lr 0.1→0.05) | Training wall time +~35% on UNSW (est.); 0 ms at inference | Neutral on deployed model size | Neutral |
| OIL-003 | `POST /api/v1/ml/classify-suggest` (BF9) | One-shot = ensemble score (~50 ms) + optional SHAP (~5 ms) + LLM narrative (Ollama 300–800 ms typical, template <1 ms fallback) | +~1 KB response payload | Bounded by LLM timeout (`LLM_NARRATIVE_TIMEOUT_SECONDS`, default 30 s); falls back to template on any fault |
| OIL-004 | Flow Scoring UI auto-refresh every 5 s | +1 `GET /api/v1/flows` + 1 `GET /training-data/stats` per 5 s per open tab | Neutral | Rate-limiter aware; pauses during in-flight operator actions |

## Aggregate Impact

| Metric | Before | After | Delta |
|--------|--------|-------|-------|
| Per-request overhead (auth + middleware) | ~0.1ms | ~0.25ms | +0.15ms |
| Per-inference overhead (ML pipeline) | ~50ms | ~50.2ms | +0.2ms |
| Model load time (one-time) | ~2s | ~2.005s | +5ms (theoretical; models not yet trained) |
| Memory per active flow | ~512 bytes | ~560 bytes | +48 bytes |
| Worst-case signature latency | Unbounded | 10ms | **Improved** (circuit breaker implemented) |
| Tail latency (P99) | Unbounded | Bounded | **Improved** (circuit breaker implemented) |

**Conclusion (code-level):** Auth and middleware overhead is approximately +0.15 ms/request
based on algorithm complexity (HMAC comparison, Redis bucket lookup). Two changes
(MML-002: skip pickle overhead; FW-007: 10 ms signature cap) improve performance.

**What this ledger does NOT measure:** ML inference latency. The per-inference overhead
numbers (+0.2 ms over a ~50 ms baseline) are hypothetical. The 50 ms ML baseline itself
was never benchmarked — no trained model artifacts exist to benchmark against. Actual
end-to-end latency figures must be produced after the training run and committed to
`docs/ml/training_results.md`.
