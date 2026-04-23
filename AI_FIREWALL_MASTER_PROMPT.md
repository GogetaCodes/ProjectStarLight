# AI FIREWALL — MASTER BUILD PROMPT
## DoD Technology Program — Proof of Concept
### UNCLASSIFIED // FOR OFFICIAL USE ONLY
**Version 2.0 — Corrected & Reconciled | Kiroba Systems | SBIR Phase I (hardening) → Phase II (training + validation)**

> **Status banner (April 2026):** This document is the *design specification* for
> the AI Firewall build. It describes the target architecture and engineering
> requirements. For the actual current state of the codebase, see [README.md](README.md).
> Briefly: code is complete and hardened; ML models are not yet trained; LLM
> integration is fallback-only; TRL is 4–5, not 6.

---

## RECONCILIATION NOTICE

This is the corrected version of the Master Build Prompt. Five structural conflicts between the original prompt and the AEGIS Firewall analysis (Batches 1–7) have been resolved. Two DoD-required additions have been incorporated. All corrections are marked inline.

### Five Conflicts Resolved

> **FIX 1 — Frontend Runtime Config**
> REACT_APP_* build-time secret embedding eliminated. All config is runtime-injected via `/config.json` served by nginx. No build-time environment variable embedding of secrets or API endpoints. No `REACT_APP_*` variables in production.

> **FIX 2 — Docker GPU Syntax**
> Deprecated `runtime: nvidia` top-level key is prohibited. Use Compose v2 `deploy.resources.reservations.devices` pattern in a separate `compose.gpu.yml` override file. The base `docker-compose.yml` must work on all platforms with no GPU required.

> **FIX 3 — FIPS Honest Scope**
> Phase I = FIPS-approved algorithms only (AES-256-GCM, SHA-256, Ed25519 via Python `cryptography` library). Phase II = validated OpenSSL module on RHEL UBI base image. False FIPS 140-2/3 validated claims removed from Phase I requirements.

> **FIX 4 — Canonical Contract Module**
> `backend/ml/contracts.py` is the single source of truth for `THREAT_CLASSES`, `SEVERITY_MAP`, `CANONICAL_FEATURE_SCHEMA`, and `MITRE_MAP`. No other file may define these. Enforced by CI import-time assertion.

> **FIX 5 — Missing Worker Service**
> `backend/worker.py` added to project structure and `docker-compose.yml` as a first-class service. It is the Redis Streams consumer that drives the ML inference pipeline. Without it, the entire Learn/Analyze Zero-to-Live doctrine fails.

### Two DoD Additions

> **ADD 1 — Data Rights Assertion**
> DFARS 252.227-7018 IP assertion table added to Phase 6 deliverables. ML pipeline, LLM prompt templates, and response engine are restricted SBIR data. Open-source components (Suricata/Snort, nginx) are explicitly excluded.

> **ADD 2 — Adversarial Robustness Gate**
> Phase 6 now includes a mandatory adversarial robustness smoke test — 5 known evasion patterns against the classifier, degradation below 60% accuracy is a blocking failure. Gate 18 in CI. Required for DARPA Phase II review.

---

## CONTEXT

You are assisting a professional Cybersecurity Subject Matter Expert (CISSP, CRTO) in building an AI-powered network firewall for a Department of Defense (DoD) technology program Proof of Concept (PoC). This system will be deployed on a virtual machine. All code must be production-quality, fully functional, secure, and compliant with DoD Secure Software Development Lifecycle (SSDLC) standards.

**This is NOT a mockup.** All AI/ML/neural network components must be real, functional, and trainable. All threat detection must use real analysis — no simulated or fake detection logic.

### Zero-to-Live Doctrine

The system must satisfy the Zero-to-Live Doctrine: a single `docker compose up -d` command brings the entire system alive with no manual intervention. Immediately after startup the system must:

- **BEGIN LEARNING** — passive traffic capture starts automatically; the ML pipeline ingests flows and begins building behavioral baselines without any operator action
- **BEGIN MAPPING** — network topology discovery runs automatically; asset fingerprinting begins; the internal network map is populated in real time
- **BEGIN ANALYZING** — the ML classifier begins scoring flows; the LLM layer begins generating threat summaries for anomalous events; the policy engine begins evaluating rules against observed traffic
- **BEGIN VISUALIZING** — the operator console is immediately accessible at `http://localhost:3000`; displays live traffic, baseline status, active alerts, and topology map — all without login friction in development mode

Any gap that prevents Zero-to-Live is a CRITICAL finding. The `worker.py` service is the architectural keystone that makes Zero-to-Live real — it consumes Redis Streams and drives the ML inference pipeline continuously.

### Token & Cost Efficiency Guidance

- **Be concise in code generation:** Reuse existing code where possible; avoid unnecessary duplication
- **Focus on one component per phase:** Complete and test a phase before moving forward
- **Minimize context complexity:** Reference specific files/functions by path rather than re-pasting large code blocks
- **Batch related work:** Within a phase, group related components into single coherent builds when possible
- **Large changes are OK:** If a phase requires significant refactoring or architectural changes for security/efficiency, make them — prioritize correctness over incremental changes

---

## SYSTEM ARCHITECTURE OVERVIEW

### 1. Network Traffic Capture & Protocol Analysis Engine

**Full OSI Layer Analysis (Layers 1–7):** Capture and inspect traffic across all 7 OSI layers.

- **Layer 2:** Ethernet frame analysis, MAC anomaly detection, ARP spoofing detection
- **Layer 3:** IP packet inspection, routing anomalies, IP reputation scoring
- **Layer 4:** TCP/UDP session tracking, port scanning detection, SYN flood detection
- **Layer 5–6:** Session hijacking detection, SSL/TLS inspection (certificate anomalies, cipher suite analysis)
- **Layer 7:** Deep packet inspection for HTTP/HTTPS, DNS, SMTP, FTP, SSH, SMB, RDP, and custom protocols
- **Protocol Decoders:** Parse and normalize all major network protocols into structured data for ML ingestion
- **Packet Capture:** Raw socket capture or libpcap/npcap for high-performance packet acquisition
- **Traffic Flow Reconstruction:** Reassemble TCP streams, track sessions, correlate bidirectional flows
- **Metadata Extraction:** src/dst IP, ports, payload size, timing, flags, headers, certificates, DNS queries, HTTP methods/URIs, user agents, all protocol-specific fields

---

### 2. Machine Learning Threat Detection Engine (Fully Functional)

Build real, trainable ML models — not placeholders.

> **⚠ CANONICAL TAXONOMY RULE**
> All threat taxonomy (`THREAT_CLASSES`, `SEVERITY_MAP`, `CANONICAL_FEATURE_SCHEMA`, `MITRE_MAP`) must be defined exclusively in `backend/ml/contracts.py`. No other file may define these. Enforced by CI import-time assertion. This is non-negotiable.

#### a. Anomaly Detection Model

- **Algorithm:** Isolation Forest + Autoencoder hybrid
- **Features:** Traffic volume, packet size distribution, connection frequency, protocol ratios, time-of-day patterns, byte entropy, inter-arrival times
- **Training:** Unsupervised learning on baseline normal traffic; continuously updates as network evolves
- **Output:** Anomaly score (0.0–1.0) per flow/session with explainability vector

#### b. Supervised Classification Model

- **Algorithm:** Gradient Boosted Trees (XGBoost) — GPU backend when CUDA available
- **Training Data:** CICIDS2017, UNSW-NB15, CSE-CIC-IDS2018 datasets; fine-tuned on live traffic with operator labeling
- **Threat Categories (defined in `contracts.py`):** `BENIGN`, `RECON`, `DOS`, `BRUTE_FORCE`, `LATERAL_MOVEMENT`, `C2`, `EXFILTRATION`, `WEB_ATTACK`, `CRYPTOMINING`, `ZERO_DAY`
- **Output:** Classification label + confidence score + feature importance breakdown
- **Class imbalance:** `compute_sample_weight('balanced')` passed to XGBoost `fit()` — required, not optional
- **XGBoost GPU syntax:** Use `tree_method='hist'` with `device='cuda'` (XGBoost 2.x) — `gpu_hist` is deprecated

#### c. Deep Neural Network — Payload Analysis

- **Architecture:** 1D Convolutional Neural Network (CNN) + Bidirectional LSTM
- **Input:** Raw packet payload bytes (first 1024 bytes), converted to numerical sequences
- **Purpose:** Detect malicious payloads, shellcode, obfuscated commands, encoded exfiltration, polymorphic malware signatures
- **Output:** Malicious probability score + attention heatmap showing which byte regions triggered detection

#### d. Network Behavior Neural Network

- **Architecture:** Graph Neural Network (GNN) or Temporal Convolutional Network
- **Input:** Network communication graphs (which hosts talk to which, over what protocols, at what frequencies)
- **Purpose:** Detect lateral movement patterns, beaconing behavior, data staging, anomalous communication paths
- **Output:** Behavioral risk score per host + graph visualization of suspicious communication patterns

#### e. ML Operator Visibility & Transparency Layer

- **Feature Importance Dashboard:** Real-time display of which features drive each model's decisions
- **Model Performance Metrics:** Accuracy, precision, recall, F1, false positive rate — live and historical
- **Training Status:** Current epoch, loss curves, validation metrics during model updates
- **Decision Explainability:** SHAP values, attention maps, feature contributions for every alert. `ExplanationResult` dataclass — partial failure surfaced as `PARTIAL` status, never hidden in a bare dict.
- **Model Drift Detection:** Alert operators when performance degrades or data distribution shifts
- **Operator Feedback Loop:** Confirm/reject ML decisions, feeding corrections back into training

---

### 3. Signature-Based Threat Detection Engine

- **Signature Database:** Import and parse Snort/Suricata rule format for DoD signature set compatibility
- **Rule Matching Engine:** High-performance multi-pattern matching (Aho-Corasick) against packet payloads. Implement full Snort options: PCRE, `nocase`, `offset`, `depth`, `within`. Fail-loud on malformed rules with line/char pointer in error message.
- **Built-in Signatures:** Known CVE exploits, malware C2 indicators (IP, domain, JA3/JA3S hashes), DNS tunneling, ICMP exfiltration, TLS anomalies (expired certs, self-signed certs, known-bad CAs)
- **Signature Auto-Update:** Fetch updated signature sets from configured threat intelligence feeds via secure API
- **Performance:** Signatures must not degrade throughput below acceptable thresholds; benchmark and display match rate

---

### 4. Custom Threat Detection Rules Engine

> **FIX — YAML Rules, No Custom DSL**
> Rule definition is YAML-based with a structured schema that operators can write without code changes. No custom DSL parser in Phase I — a full DSL parser is Phase III scope.

- **Rule Types:**
  - **Threshold rules:** `Alert if >100 connections from single IP in 60 seconds`
  - **Sequence rules:** `Alert if host does DNS lookup → connects to new external IP → transfers >10MB within 5 minutes`
  - **Composite rules:** Combine ML scores + signature matches + custom conditions
  - **Time-based rules:** `Alert if any SMB traffic occurs outside business hours`
  - **Geolocation rules:** `Block/alert on traffic to/from specified countries`
- **Rule Editor UI:** In-dashboard rule editor with syntax highlighting, validation, and test-against-captured-traffic capability
- **Rule Versioning:** Track rule changes with timestamps and author attribution

---

### 5. LLM Threat Analysis Engine

> **FIX — No Fine-Tuning in Phase I**
> Phase I uses a quantized open-weight model served via Ollama — NO fine-tuning. Fine-tuning is a Phase II deliverable requiring a curated labeled dataset. Phase I uses structured prompt templates only with schema-constrained JSON output.

**Model Selection Matrix:**

| Model | VRAM | Quantization | Use Case |
|---|---|---|---|
| Phi-3-mini-4k-instruct | 4 GB | Q4_K_M | Default — CPU-safe, demo, laptop |
| Mistral-7B-Instruct-v0.3 | 8 GB | Q4_K_M | Standard GPU deployment |
| Foundation-sec-8B (Cisco) | 10 GB | Q5_K_M | Security-domain production |
| Llama-3.1-8B-Instruct | 12 GB | Q8_0 | High-fidelity GPU |

- **Model served via Ollama container** on `firewall-net` only — no external network access from the LLM service
- **Model auto-pulled** on first container start; stored in named Docker volume `llm_models` for persistence
- **Input:** Structured metadata ONLY — ML model outputs, signature match rule IDs, flow statistics, historical patterns. **NEVER** raw packet content, DNS names, HTTP headers, or User-Agent strings (prompt injection prevention)
- **Output:** Severity assessment with reasoning, recommended response actions, MITRE ATT&CK technique mapping, plain-English explanation
- **Output format:** JSON-schema-constrained output (guided generation) — free-form output is rejected by the parser
- **Operator Chat Interface:** Query the LLM directly — `Summarize threats in the last hour`, `What is 10.0.1.45 doing?`, `Explain this alert`
- **Guardrails:** LLM must NOT make autonomous blocking decisions — it advises, operators decide. LLM output cannot directly modify firewall rules without human-in-the-loop confirmation.
- **Fallback:** If LLM service is unhealthy, template-based narratives activate automatically. Zero-to-Live is NOT gated on LLM availability.

---

### 6. Real-Time Threat Response Engine

- **Block:** Drop packets and add source to block list (configurable duration)
- **Sandbox:** Redirect suspicious traffic to an isolated analysis environment for safe detonation/observation
- **Rate Limit:** Throttle suspicious sources without full block
- **Alert Only:** Log and notify without disrupting traffic
- **Quarantine Host:** Isolate a compromised internal host from the network
- **Automated Response Rules:** Configurable thresholds (e.g., `Auto-block if ML confidence >0.95 AND signature match`). Enforcement via gRPC sidecar with narrow capability set — not embedded in backend service. Phase I: simulated enforcement; Phase II: live gRPC call.
- **Confidence Threshold:** Must be consulted before any automated action — flows below threshold are logged as `MONITOR` only, never auto-actioned
- **Manual Override:** Operators can override any automated action immediately
- **Response Audit Log:** Every action logged with timestamp, trigger reason, operator (if manual), and outcome

---

### 7. Secure API Integration Layer

- **Authentication:** mTLS + per-principal API keys (bcrypt-hashed at rest, rotatable) + OAuth 2.0 support. Single static API keys are prohibited.
- **Encryption:** TLS 1.3 minimum for all API communications
- **Rate Limiting:** Redis-backed token bucket keyed on `(api_key_id, route)`. Honor `X-Forwarded-For` only when `TRUSTED_PROXIES` matches.
- **External integrations:** SIEM (Splunk, Elastic), Threat Intel (STIX/TAXII auto-consumed on startup, MISP, VirusTotal, AbuseIPDB), SOAR, Vulnerability Scanners, AD/LDAP
- **Internal REST API:** Full CRUD for all firewall configuration, rule management, alert management, and dashboard data
- **Error envelope:** RFC 7807 Problem+JSON for all error responses — no bare `{'error': str(e)}` returns anywhere
- **API Documentation:** Auto-generated OpenAPI/Swagger docs

---

### 8. Analytics & Drill-Down Dashboard

> **FIX — Frontend Runtime Config Rule**
> Frontend configuration is runtime-injected via `/config.json` served by nginx. No `REACT_APP_*` variables. API base URL, WebSocket URL, and version are set by the nginx container entrypoint at startup from Docker secrets. Use **Vite 5**, not react-scripts (EOL).

#### a. Main Operations Dashboard

- **Threat Level Indicator:** Large animated gauge showing current network threat posture (Green/Yellow/Orange/Red/Critical)
- **Live Traffic Globe/Map:** Animated geographic visualization with threat coloring
- **Real-Time Metrics Strip:** Packets/sec, active connections, threats blocked, alerts pending, ML model confidence average
- **Threat Feed Timeline:** Scrolling timeline with severity color-coding and one-click drill-down
- **Top Threats Table:** Sortable, filterable table with severity, source, type, ML confidence, and suggested action

#### b. ML/AI Transparency Dashboard

- **Model Status Cards:** Each ML model with health status, last training time, current accuracy metrics
- **Live Inference Visualization:** Animated display showing data flowing through ML pipeline in real-time
- **Feature Importance Charts:** Bar/radar charts of features driving current detections
- **Training Curves:** Loss and accuracy plots updated in real-time during training
- **Confusion Matrix:** Interactive confusion matrix for classification model performance
- **Anomaly Score Distribution:** Histogram with threshold lines and alert zones
- **Neural Network Attention Maps:** Heatmaps of which packet bytes the neural network is focusing on

##### Custom TensorBoard-Style Embedding Projector

**This is a key Phase II differentiator. Implement fully.**

- Interactive 2D/3D visualization of ML feature spaces using t-SNE, UMAP, or PCA dimensionality reduction
- Each data point represents a network flow/session, colored by threat class (`BENIGN`/`RECON`/`DOS`/`C2`/`EXFILTRATION`/etc.)
- Hover over points to see raw traffic metadata; click to drill into threat details
- Real-time projection updates as new traffic is analyzed
- Search/filter points by threat class, IP, protocol, time range
- Animated transitions between projection methods (t-SNE ↔ UMAP ↔ PCA)
- Density heatmaps showing where threat clusters form in feature space
- Timeline slider to see how threat distribution evolves over time
- Exportable projections (PNG, JSON) for reports and analysis
- **Implementation:** Three.js (3D) + scikit-learn (t-SNE/UMAP/PCA) + Plotly.js

#### c. Network Analysis Dashboard

- **Protocol Distribution:** Animated donut/sunburst chart breaking down traffic by protocol across OSI layers
- **Network Topology Graph:** Interactive force-directed graph showing host communications, colored by risk
- **Traffic Volume Heatmap:** Time-of-day × day-of-week heatmap showing traffic patterns and anomalies
- **Top Talkers:** Bar charts of highest-volume sources and destinations
- **Connection Geolocation Map:** World map with connection lines colored by threat level
- **Bandwidth Utilization:** Real-time line charts with normal baseline overlay

#### d. Threat Investigation Drill-Down

- Click any alert → full detail view with:
  - Complete packet capture replay
  - ML model decision breakdown (every model's score and reasoning)
  - LLM-generated threat narrative
  - Timeline of related events from the same source/destination
  - MITRE ATT&CK mapping visualization
  - Raw packet hex view with highlighted suspicious regions
  - One-click actions: Block, Sandbox, Whitelist, Escalate
- **Threat Hunt Interface:** Search across all captured data with complex queries (IP, port, protocol, payload content, time range, ML score range)
- **IOC Search:** Search for specific indicators across all historical traffic

#### e. System Health Dashboard

- **VM Resource Utilization:** CPU, RAM, disk, network utilization with trend lines
- **GPU Status Widget** (if CUDA available): GPU name/model, utilization %, memory used/total GB, temperature `°C`, power draw `W`, health status (Green/Yellow/Red)
- **Pipeline Throughput:** Packets processed per second through each system component
- **Model Inference Latency:** GPU vs CPU comparison when available; speedup factor display; `GPU inference is 15× faster than CPU`
- **GPU Acceleration Stats:** Training throughput (samples/sec on GPU vs CPU), GPU efficiency (samples/watt)
- **API Health:** Status of all external integrations with latency and error rates
- **Log Volume:** Ingestion rates and storage utilization

#### f. Design Requirements

- **Dark theme** as default (SOC/NOC environments), with light theme option
- **Responsive layout** — works on 4K monitors down to laptop screens
- **Smooth animations** — all charts animate on data updates (no jarring refreshes)
- **Color scheme:** Dark backgrounds, severity accents (blue=info, green=safe, yellow=caution, orange=warning, red=critical)
- **Real-time updates:** WebSocket-driven, sub-second dashboard refresh for critical metrics
- **Health poll:** Exponential backoff (5s → 60s, reset on success); `AbortController` on unmount; pause when tab is hidden via `visibilitychange`
- **WebSocket decoupling:** Packet-stream WS and flow-stream WS are separate — L2/L3 display renders even when ML is warming
- **Accessibility:** WCAG 2.1 AA compliant

---

## TECHNOLOGY STACK

| Component | Technology |
|---|---|
| **Backend** | Python 3.11+ (FastAPI) |
| **ML/AI** | PyTorch, scikit-learn, XGBoost 2.x |
| **GPU/CUDA** | NVIDIA CUDA Toolkit 12.2+, cuDNN 8.x, PyTorch CUDA (auto-detects, graceful CPU fallback) |
| **GPU Monitoring** | py3nvml, CUDA device enumeration & utilization tracking |
| **Neural Networks** | PyTorch (CNN, LSTM, GNN) — GPU-accelerated where CUDA available, auto-fallback to CPU |
| **LLM** | Ollama + Phi-3-mini (default) / Foundation-sec-8B (GPU prod) — **NO fine-tuning in Phase I** |
| **Packet Capture** | Scapy + pyshark (libpcap/npcap) |
| **Signature Engine** | Custom Aho-Corasick + full Snort option support (PCRE, nocase, offset, depth, within) |
| **Frontend Build** | **Vite 5** + React 18 + TypeScript + Tailwind CSS (**NOT** react-scripts — EOL) |
| **Frontend Runtime** | nginx:1.27-alpine serving `/config.json` with runtime-injected config |
| **Charting** | Apache ECharts or D3.js |
| **Embedding Projector** | Three.js (3D) + scikit-learn (t-SNE/UMAP/PCA) + Plotly.js |
| **Real-Time** | WebSockets (FastAPI WebSocket) — separate packet-stream and flow-stream channels |
| **Database** | PostgreSQL (tz-aware TIMESTAMPTZ, JSONB, monthly partitioning) + InfluxDB 2.7 + Redis |
| **Message Queue** | Redis Streams (bounded `MAXLEN 100,000 APPROX`) |
| **API Docs** | OpenAPI/Swagger auto-generated |
| **Containerization** | Docker + Docker Compose v2 (base: CPU-safe; GPU: `compose.gpu.yml` override) |
| **Testing** | pytest + Jest + Cypress |
| **SAST/SCA** | bandit + semgrep (OWASP config) + trivy + ruff + mypy --strict |
| **Supply Chain** | cosign (keyless) + SLSA v1 provenance + SPDX 2.3 + CycloneDX 1.5 SBOMs |

---

## GPU / CUDA ARCHITECTURE

> **FIX — Compose GPU Syntax**
> The deprecated `runtime: nvidia` top-level key is prohibited. Use the Compose v2 `deploy.resources.reservations.devices` pattern in a separate `compose.gpu.yml` override file. The base `docker-compose.yml` must work on all platforms — Linux bare metal, macOS Docker Desktop, Windows WSL2 Docker Desktop, GitHub Actions `ubuntu-latest` — with no GPU required.

### Base docker-compose.yml Pattern (GPU-free, OS-agnostic)

```yaml
# docker-compose.yml — base, no GPU dependency
name: ai-firewall

services:
  backend:
    build: { context: ., dockerfile: Dockerfile.backend }
    restart: unless-stopped
    security_opt: [no-new-privileges:true]
    networks: [firewall-net, frontend-net]
    secrets: [db_password, redis_password, api_key, influx_token]
    environment:
      DB_PASSWORD_FILE: /run/secrets/db_password
      REDIS_PASSWORD_FILE: /run/secrets/redis_password
    healthcheck:
      test: ["CMD-SHELL", "curl -fs http://localhost:8000/healthz"]
      interval: 15s
      timeout: 10s
      retries: 5
      start_period: 60s

  worker:                              # ⚠ REQUIRED: Redis Streams consumer — drives ML pipeline
    build: { context: ., dockerfile: Dockerfile.backend }
    command: python worker.py
    restart: unless-stopped
    depends_on:
      backend: { condition: service_healthy }
      redis: { condition: service_healthy }
    networks: [firewall-net]
    secrets: [redis_password]

  llm-service:
    image: ghcr.io/ggml-org/llama.cpp:server
    restart: unless-stopped
    networks: [firewall-net]           # isolated — no external network access
    volumes: [llm_models:/models]
    environment:
      LLAMA_ARG_N_GPU_LAYERS: "0"      # CPU default; overridden in compose.gpu.yml
    healthcheck:
      test: ["CMD-SHELL", "curl -fs http://localhost:8001/health | grep -q ok"]
      interval: 30s
      timeout: 10s
      retries: 5
      start_period: 120s

  capture-service:
    build: { context: ., dockerfile: Dockerfile.capture }
    restart: unless-stopped
    cap_add: [NET_ADMIN, NET_RAW]      # minimum required for packet capture
    security_opt: [no-new-privileges:true]
    # NO privileged: true
    # NO network_mode: host — breaks Docker Desktop on Mac/Windows
    networks: [capture-net, firewall-net]

  frontend:
    build: { context: ./frontend, dockerfile: ../Dockerfile.frontend }
    restart: unless-stopped
    networks: [frontend-net]
    depends_on:
      backend: { condition: service_healthy }
    healthcheck:
      test: ["CMD-SHELL", "curl -fs http://localhost/healthz"]
      interval: 15s
      timeout: 5s
      retries: 3

  postgres:
    image: postgres:15-alpine
    restart: unless-stopped
    networks: [firewall-net]
    secrets: [db_password]
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U ${POSTGRES_USER:-aegis}"]
      interval: 10s
      timeout: 5s
      retries: 5

  redis:
    image: redis:7-alpine
    restart: unless-stopped
    networks: [firewall-net]
    healthcheck:
      test: ["CMD-SHELL", "redis-cli ping | grep -q PONG"]
      interval: 10s
      timeout: 5s
      retries: 5

  influxdb:
    image: influxdb:2.7-alpine
    restart: unless-stopped
    networks: [firewall-net]
    healthcheck:
      test: ["CMD-SHELL", "curl -fs http://localhost:8086/health | grep -q pass"]
      interval: 10s
      timeout: 5s
      retries: 5

volumes:
  models_data: {}
  llm_models: {}
  audit_log: {}
  training_data: {}
  stix_cache: {}
  pcap_data: {}

networks:
  capture-net: { driver: bridge }
  firewall-net: { driver: bridge, internal: true }
  frontend-net: { driver: bridge }

secrets:
  db_password:    { file: .secrets/db_password }
  redis_password: { file: .secrets/redis_password }
  api_key:        { file: .secrets/api_key }
  influx_token:   { file: .secrets/influx_token }
```

### GPU Override File

```yaml
# compose.gpu.yml — GPU override (merge with base, never standalone)
# Usage: docker compose -f docker-compose.yml -f compose.gpu.yml up -d

services:
  backend:
    deploy:
      resources:
        reservations:
          devices:
            - driver: nvidia
              count: 1
              capabilities: [gpu]

  llm-service:
    environment:
      LLAMA_ARG_N_GPU_LAYERS: "32"
    deploy:
      resources:
        reservations:
          devices:
            - driver: nvidia
              count: 1
              capabilities: [gpu]
```

### GPU Detection & Configuration

- **On Startup:** Auto-detect NVIDIA CUDA via `torch.cuda.is_available()`
- **Enumeration:** Query GPU model, memory, compute capability (SM version), CUDA driver version, cuDNN version, utilization
- **Fallback:** If no CUDA — seamlessly fall back to CPU-only execution, no errors, no crash, log only
- **Config in `backend/config.py`:** `GPU_ENABLED` (auto-detected, manual override), `GPU_DEVICE_ID` (default 0), `GPU_MEMORY_FRACTION`, `BATCH_SIZE_GPU` vs `BATCH_SIZE_CPU`
- **Environment:** Support `CUDA_VISIBLE_DEVICES` for container GPU binding
- **XGBoost GPU:** Use `tree_method='hist'` with `device='cuda'` (XGBoost 2.x syntax — `gpu_hist` is deprecated)

---

## DoD SSDLC COMPLIANCE REQUIREMENTS

> **FIX — FIPS Honest Scope**
> **Phase I:** FIPS-approved algorithm selection only — AES-256-GCM, SHA-256, Ed25519 via the Python `cryptography` library. Do NOT claim FIPS 140-2/3 validated module status in Phase I. The module is renamed `crypto.py` (not `fips_crypto.py`).
> **Phase II target:** `cryptography` wheel built against FIPS-validated OpenSSL 3 on RHEL UBI base image (CMVP certificate number documented in Phase II technical volume). When `FIPS_MODE=1` is set and the validated module is not present, the backend must fail closed at startup.

1. **NIST SP 800-218 (SSDF):** Secure Software Development Framework practices. Single source of truth for all ML taxonomy via `contracts.py` (SSDF PS.1).
2. **NIST SP 800-53 Rev 5:** Security and privacy controls — AC, AU, IA, SC, SI families.
3. **DISA STIGs:** Applicable Security Technical Implementation Guides for all components.
4. **OWASP Top 10:** No web application vulnerabilities. Run `semgrep --config p/owasp-top-ten` in CI.
5. **CWE/SANS Top 25:** No dangerous software weaknesses.
6. **Zero Trust Architecture:** Assume breach; authenticate and authorize every request; per-principal API keys; session cookie auth for UI; CORS allowlist only — no wildcard.
7. **Supply Chain Security:** Pin all dependencies with hashes; generate SPDX 2.3 + CycloneDX 1.5 SBOMs; cosign keyless image signing; SLSA v1 provenance attestation.
8. **Code Signing:** All builds reproducible and signable. LLM weight manifest Ed25519-signed using `llm_manifest_signing_key` — a **separate** Docker secret from `audit_signing_key`. Different trust domains require different keys.
9. **Audit Logging:** Every security-relevant action logged per AU-2, AU-3, AU-12. Hash-chained append-only log with hourly Merkle root signed with `audit_signing_key`. Dual-write to Postgres `audit_events` table. Stored in named Docker volume at `/var/log/ai-firewall/audit.log` — **NOT `/tmp`**. Query params scrubbed of secrets before write.
10. **FIPS 140-2/3:** Phase I = FIPS-approved algorithms. Phase II = validated module. See FIX 3 above.
11. **Least Privilege:** All containers run as non-root. `cap_add: [NET_ADMIN, NET_RAW]` only for capture service — `privileged: true` is prohibited everywhere.
12. **Input Validation:** All external inputs validated and sanitized per SI-10. RFC 7807 Problem+JSON error responses. No raw packet content to LLM.
13. **Secrets Management:** No hardcoded secrets. Docker secrets via `/run/secrets/*` with `*_FILE` indirection in `config.py`. No secrets in inspectable container environment variables.

---

## PROJECT STRUCTURE

> **Changes from original:** `worker.py` added (CRITICAL — Redis Streams consumer), `contracts.py` added (canonical ML taxonomy), `compose.gpu.yml` added (GPU override pattern), `scripts/` directory added, `FINDINGS_LEDGER.md` added, `custom_rules/rule_language.py` renamed to `rule_schema.py` (YAML schema, no DSL parser), `utils/fips_crypto.py` renamed to `utils/crypto.py`.

```
ai-firewall/
├── docker-compose.yml            # Base compose — CPU-safe, OS-agnostic, all platforms
├── compose.gpu.yml               # GPU override — merged with base on GPU hosts only
├── Dockerfile.backend
├── Dockerfile.frontend           # Vite 5 builder + nginx:1.27-alpine runtime
├── Dockerfile.capture
├── README.md
├── SBOM.json                     # SPDX 2.3 + CycloneDX 1.5
├── FINDINGS_LEDGER.md            # Remediation audit trail
├── .env.example                  # Template only — no secrets committed
├── .mcp.json                     # Serena MCP config for Claude Code sessions
├── project.yml                   # Serena project config (language: python)
│
├── scripts/
│   ├── aegis.sh                  # install | demo | smoke | teardown | purge (POSIX)
│   ├── aegis.ps1                 # Windows PowerShell equivalent
│   ├── init-secrets.sh           # Generate all 6 Docker secrets
│   ├── fetch_training_data.sh    # CICIDS2017 offline path documentation
│   ├── pull_model.py             # LLM model pull + SHA-256 + Ed25519 manifest signing
│   ├── verify_weights.py         # LLM weight manifest verification (used by llm-service entrypoint)
│   ├── verify_audit_chain.sh     # Audit hash chain verification
│   └── replay.sh                 # PCAP replay for demo scenarios
│
├── backend/
│   ├── main.py                   # FastAPI entry + lifespan + /healthz + /readyz
│   ├── worker.py                 # ⚠ REQUIRED: Redis Streams consumer — drives ML pipeline
│   │                             #   Infinite loop, exponential backoff reconnect, structured errors
│   ├── config.py                 # Settings with *_FILE secret indirection for all credentials
│   ├── requirements.txt          # Pinned with hashes
│   │
│   ├── capture/
│   │   ├── packet_capture.py     # Raw packet acquisition (Scapy + pyshark)
│   │   ├── protocol_decoder.py   # OSI Layer 2–7 protocol parsing
│   │   ├── flow_tracker.py       # TCP stream reassembly & bidirectional flow tracking
│   │   └── metadata_extractor.py # Feature extraction for ML pipeline
│   │
│   ├── ml/
│   │   ├── contracts.py          # ⚠ CANONICAL SOURCE — single definition of:
│   │   │                         #   FEATURE_SCHEMA_V1 (78 CICIDS features)
│   │   │                         #   OTX_FEATURE_NAMES (8 OTX features)
│   │   │                         #   CANONICAL_FEATURE_SCHEMA (86 total)
│   │   │                         #   THREAT_CLASSES, SEVERITY_MAP, MITRE_MAP
│   │   │                         #   Compile-time assertions enforced at import
│   │   │                         #   NO OTHER FILE MAY DEFINE THESE
│   │   ├── anomaly_detector.py   # Isolation Forest + Autoencoder hybrid
│   │   ├── classifier.py         # XGBoost — imports taxonomy from contracts.py
│   │   ├── payload_analyzer.py   # CNN + Bidirectional LSTM
│   │   ├── behavior_network.py   # GNN or Temporal Convolutional Network
│   │   ├── model_manager.py      # load_models() called ONCE from lifespan only
│   │   │                         # Failure sets models_loaded=False; surfaces via /readyz
│   │   │                         # Never raises — app stays bootable
│   │   ├── explainability.py     # SHAP, attention maps — ExplanationResult dataclass
│   │   ├── drift_detector.py     # Model drift monitoring and alerting
│   │   ├── training_pipeline.py  # Imports from contracts.py; sample_weight; Inf/NaN handling
│   │   ├── embedding_projector.py # t-SNE/UMAP/PCA projections for dashboard
│   │   └── models/               # Named volume mount point: /data/models
│   │                             # Models versioned by data hash with latest symlink
│   │
│   ├── llm/
│   │   ├── narrative_generator.py # Calls Ollama REST API; JSON-schema-constrained output
│   │   │                          # ThreatContext dataclass — NO raw packet content to LLM
│   │   │                          # Template fallback if LLM unavailable
│   │   ├── chat_interface.py     # Operator chat WebSocket API
│   │   └── prompts/              # Versioned Jinja2 prompt templates
│   │
│   ├── signatures/
│   │   ├── engine.py             # Aho-Corasick + full Snort options (PCRE, nocase, etc.)
│   │   ├── rule_parser.py        # Snort/Suricata rule parser; fail-loud on malformed rules
│   │   ├── signature_updater.py  # Auto-update from threat intelligence feeds
│   │   └── rules/                # Signature rule files
│   │
│   ├── custom_rules/
│   │   ├── rule_engine.py        # YAML-based rule evaluation engine
│   │   ├── rule_schema.py        # YAML schema definition (no custom DSL parser in Phase I)
│   │   └── default_rules/        # Default YAML rule files
│   │
│   ├── response/
│   │   ├── engine.py             # Consults confidence_threshold before any action
│   │   │                         # gRPC to enforcement sidecar (Phase I: simulated)
│   │   ├── sandbox_manager.py    # Sandbox environment management
│   │   └── rules.py              # Automated response configuration
│   │
│   ├── api/
│   │   ├── routes/               # API route modules
│   │   ├── auth.py               # Per-principal API keys; session cookie for UI
│   │   ├── middleware.py         # CORS allowlist, rate limit, audit middleware
│   │   └── schemas.py            # Pydantic request/response models
│   │
│   ├── integrations/
│   │   ├── otx_client.py         # CA pinning (verify=True always); no key in logs; bounded executor
│   │   ├── siem_connector.py     # Splunk/Elastic SIEM
│   │   ├── threat_intel.py       # STIX/TAXII auto-consumed on startup; MISP; VirusTotal
│   │   ├── soar_connector.py     # SOAR platform integration
│   │   └── directory_service.py  # AD/LDAP integration
│   │
│   ├── db/
│   │   ├── models.py             # tz-aware TIMESTAMPTZ, JSONB, monthly partitioning on ThreatAlert
│   │   ├── timeseries.py         # InfluxDB 2.7 interface
│   │   └── migrations/           # Alembic migrations (tz-aware baseline, JSONB, partitioning)
│   │
│   ├── data/
│   │   ├── os_fingerprints.yaml  # Not hardcoded in route files — loaded at startup
│   │   └── port_services.yaml    # UTF-8 encoded
│   │
│   └── utils/
│       ├── audit_logging.py      # Hash-chained; /var/log/ai-firewall/; dual-write to Postgres
│       ├── crypto.py             # FIPS-approved algorithms (renamed from fips_crypto.py)
│       ├── errors.py             # AegisError + ErrorCode enum; RFC 7807 Problem+JSON helpers
│       ├── validators.py         # Input validation (NIST SI-10)
│       ├── gpu_manager.py        # GPU device detection, enumeration, initialization
│       ├── gpu_monitor.py        # GPU utilization & health monitoring
│       └── device_utils.py       # PyTorch device placement helpers
│
├── frontend/
│   ├── vite.config.ts            # Vite 5 — NOT react-scripts (EOL, CVEs)
│   ├── package.json
│   ├── public/
│   │   └── config.json.template  # Runtime-injected by nginx entrypoint at container start
│   └── src/
│       ├── App.tsx
│       ├── main.tsx              # Calls loadConfig() before rendering app tree
│       ├── components/
│       │   ├── dashboard/        # Main operations dashboard
│       │   ├── ml-transparency/  # ML/AI visibility dashboard
│       │   │   └── embedding-projector/
│       │   │       ├── ProjectorViewer.tsx      # Three.js 3D visualization
│       │   │       ├── ProjectionControls.tsx   # t-SNE/UMAP/PCA selector
│       │   │       ├── PointDetailPopover.tsx   # Hover/click details
│       │   │       └── TimelineSlider.tsx       # Temporal scrubbing
│       │   ├── network-analysis/ # Network analysis views
│       │   ├── threat-drilldown/ # Investigation & drill-down
│       │   ├── rule-editor/      # YAML rule editor with validation
│       │   ├── chat/             # LLM operator chat interface
│       │   ├── system-health/
│       │   │   ├── ResourceUtilization.tsx
│       │   │   ├── GPUStatus.tsx            # GPU widget (conditional on CUDA)
│       │   │   ├── GPUComparison.tsx        # GPU vs CPU inference speed
│       │   │   ├── PipelineThroughput.tsx
│       │   │   └── APIHealth.tsx
│       │   └── shared/           # Reusable UI components
│       ├── hooks/
│       ├── services/
│       │   └── client.ts         # Loads config from /config.json at boot (never baked at build)
│       ├── stores/
│       ├── types/
│       └── styles/
│
├── nginx/
│   ├── nginx.conf                # CSP headers, SRI, no server tokens, /healthz, SPA routing
│   └── docker-entrypoint.sh     # Injects API_BASE, WS_BASE into /config.json at container start
│
├── tests/
│   ├── test_contracts.py         # CI gate: single source of truth assertion (5 tests)
│   ├── test_inference_integrity.py
│   ├── test_training_pipeline.py
│   ├── test_adversarial_robustness.py  # Gate 18: 5 evasion patterns; floor 60% accuracy
│   └── frontend/
│
└── TrainingData/                 # Operator-managed: drop CICIDS2017 CSVs here before first run
                                  # Git-ignored. NEVER modified by code.
```

---

## GIT WORKFLOW & COMMIT CHECKPOINTS

Build each phase incrementally with clear git commits between phases. After each phase is **complete and tested**, pause and prepare a commit before proceeding.

### Commit Message Template

```
Phase N: <Phase Title>

- Implemented: <list of components/features completed>
- Tests: <test coverage status>
- Status: <Ready for next phase | Code review recommended>

All security requirements met for this phase.
```

### Phase Commit Reference

| Phase | Title | Key Commit Message |
|---|---|---|
| 1 | Foundation | `Phase 1: scaffolding, Docker, GPU detection, packet capture, contracts.py, worker skeleton, API` |
| 2 | Detection Engines | `Phase 2: signature engine, YAML rules, fully functional GPU-accelerated ML models` |
| 3 | AI Layer | `Phase 3: explainability, embedding projector, LLM integration, operator chat, model mgmt` |
| 4 | Response & Integration | `Phase 4: threat response, secure API integrations (SIEM/SOAR), operator feedback loop` |
| 5 | Dashboard | `Phase 5: full analytics dashboard, ML transparency, GPU monitoring, threat drill-down` |
| 6 | Hardening & Compliance | `Phase 6: DoD SSDLC, STIG hardening, comprehensive testing, SBOM, IP assertions, deployment guide` |

### Workflow Steps (per Phase)

1. **Build & Implement:** Write code for the phase components
2. **Test & Validate:** Run unit tests, integration tests, and manual validation
3. **Quality Check:** Ensure code meets security and DoD compliance standards
4. **Pause & Review:** Stop and review with operator
5. **Commit:** Create git commit with the phase message (on operator approval)
6. **Proceed:** Move to next phase

---

## PHASE BUILD INSTRUCTIONS

### Phase 1: Foundation

**Commit:** `Phase 1: scaffolding, Docker, GPU detection, packet capture, contracts.py, worker skeleton, API`

1. Project scaffolding: full directory structure, base `docker-compose.yml` + `compose.gpu.yml`, all Dockerfiles, database schemas, Alembic baseline migration
2. **GPU Detection & Initialization:** auto-detect CUDA via `torch.cuda.is_available()`, enumerate devices, configure PyTorch/XGBoost backends, graceful CPU fallback
3. Packet capture engine with full OSI Layer 1–7 protocol decoding
4. Traffic flow reconstruction and metadata extraction pipeline
5. Backend API skeleton: lifespan startup, `/healthz` (liveness), `/readyz` (checks DB + Redis + `models_loaded`), auth, audit logging, GPU status endpoints
6. **`backend/worker.py` skeleton:** Redis Streams consumer infinite loop, exponential backoff reconnect (max 60s + jitter), structured `AegisError` taxonomy — service must start and loop without crashing even with empty stream
7. **`backend/ml/contracts.py`:** Full implementation with `FEATURE_SCHEMA_V1` (78 CICIDS features), `OTX_FEATURE_NAMES` (8), `CANONICAL_FEATURE_SCHEMA` (86 total), `THREAT_CLASSES`, `SEVERITY_MAP`, `MITRE_MAP`, and compile-time assertions
8. **`scripts/init-secrets.sh`:** Generate all 6 Docker secrets: `db_password`, `redis_password`, `api_key`, `influx_token`, `audit_signing_key`, `llm_manifest_signing_key` (two separate keys — different trust domains)

**Phase 1 Gate:** `docker compose up -d` succeeds on CPU host with no GPU; `/healthz` returns 200; `/readyz` returns `db:true, redis:true`; no secrets visible in `docker inspect`; `pytest tests/test_contracts.py` all 5 tests pass.

---

### Phase 2: Detection Engines

**Commit:** `Phase 2: signature engine, YAML rules, fully functional GPU-accelerated ML models`

1. Signature-based detection engine: Aho-Corasick + full Snort option support (PCRE, `nocase`, `offset`, `depth`, `within`); fail-loud on malformed rules with line/char pointer in error
2. Custom rule engine: YAML-based rule schema and evaluation engine, default rules. **No custom DSL parser.**
3. ML anomaly detection model (Isolation Forest + Autoencoder): fully functional, trainable, GPU-accelerated
4. Supervised classification model (XGBoost): imports `THREAT_CLASSES` from `contracts.py`; `compute_sample_weight('balanced')` for class imbalance; `tree_method='hist'` with `device='cuda'`; model persisted to `/data/models/` with version hash + `latest.json` symlink
5. Deep neural network payload analyzer (CNN + LSTM): fully functional, trainable, GPU-accelerated
6. Behavioral analysis neural network (GNN/TCN): fully functional, trainable, GPU-accelerated
7. `training_pipeline.py`: replace boolean-frame Infinity hack with per-column `pd.to_numeric` + `np.isfinite()` mask; log rows dropped with percentage; `sample_weight` passed to XGBoost
8. `model_manager.py`: `load_models()` called **ONCE from lifespan only**; failure sets `models_loaded=False` and surfaces via `/readyz` without crashing app; never raises

**Phase 2 Gate:** Models train on CICIDS2017 CSVs (if present) or degrade gracefully with informative log; `/api/v1/ml/health` returns `classifier_version`; GPU vs CPU inference latency comparison logged at startup.

---

### Phase 3: AI Layer

**Commit:** `Phase 3: explainability, embedding projector, LLM integration, operator chat, model management`

1. ML explainability: SHAP values, attention maps, feature importance — `ExplanationResult` dataclass; partial failure surfaced as `status: PARTIAL`, never hidden in bare dict; guard `np.mean([])` empty array
2. **Custom Embedding Projector:** TensorBoard-style 2D/3D with t-SNE, UMAP, PCA; Three.js + Plotly.js; real-time updates; timeline slider; animated transitions; density heatmaps; exportable PNG/JSON
3. LLM integration: `narrative_generator.py` calls Ollama REST API; `ThreatContext` dataclass (structured metadata only — no raw packet content); JSON-schema-constrained output; prompt injection guard; template fallback if LLM unavailable
4. Operator chat interface: WebSocket-based LLM query API
5. Model management pipeline: training, evaluation, deployment, drift detection

**Phase 3 Gate:** SHAP values render for all models; embedding projector shows threat clustering with correct class colors; LLM narrative endpoint returns schema-valid JSON `<5s` GPU / `<30s` CPU; fallback template activates when LLM service is down.

---

### Phase 4: Response & Integration

**Commit:** `Phase 4: threat response, secure API integrations (SIEM/SOAR), operator feedback loop`

1. Real-time threat response engine: Block, Sandbox, Rate Limit, Alert Only, Quarantine. Confidence threshold consulted before any automated action — flows below threshold logged as `MONITOR` only. Enforcement via gRPC sidecar (Phase I: simulated; Phase II: live).
2. Secure API integration layer: SIEM (Splunk, Elastic), STIX/TAXII (auto-consumed on startup), MISP, VirusTotal, SOAR, Vulnerability Scanners, AD/LDAP
3. OTX client: `session.verify = True` always; no API key in logs (use key hash for correlation); `ThreadPoolExecutor` with `atexit.register(shutdown)`
4. Operator feedback loop: confirm/reject ML decisions, corrections fed back into training pipeline

**Phase 4 Gate:** End-to-end test — trigger threats via PCAP replay; verify response actions execute; confidence threshold correctly blocks low-confidence auto-actions; API integrations tested with mock SIEM.

---

### Phase 5: Dashboard

**Commit:** `Phase 5: full analytics dashboard, ML transparency, GPU monitoring, threat drill-down`

1. Main operations dashboard: threat gauge, live traffic map, metrics strip, threat feed timeline, top threats table
2. ML/AI transparency dashboard: model status cards, live inference visualization, feature importance, training curves, confusion matrix, anomaly score distribution, attention maps, **Embedding Projector** (fully wired)
3. Network analysis dashboard: protocol distribution, topology graph, traffic heatmap, top talkers, geolocation map, bandwidth utilization
4. Threat investigation drill-down: packet capture replay, per-model decision breakdown, LLM narrative, MITRE ATT&CK visualization, hex view, one-click actions
5. System health dashboard: VM resources, GPU status widget (conditional), pipeline throughput, GPU vs CPU inference latency comparison, API health, log volume
6. Custom rule editor UI: YAML syntax highlighting, schema validation, test-against-captured-traffic
7. Dark/light theme, WCAG 2.1 AA, smooth animations, responsive layout
8. Health poll: exponential backoff (5s → 60s); `AbortController` on unmount; `visibilitychange` pause; separate packet-stream WS and flow-stream WS channels

**Phase 5 Gate:** All charts render live data; GPU status widget correct with/without CUDA; responsive on 4K and laptop; `npm run build` produces zero `REACT_APP_*` strings in bundle; CSP headers present in nginx response.

---

### Phase 6: Hardening & Compliance

**Commit:** `Phase 6: DoD SSDLC, STIG hardening, comprehensive testing, SBOM, IP assertions, deployment guide`

1. DoD SSDLC compliance review and remediation against NIST SP 800-53 Rev 5, CMMC L2, OWASP Top 10
2. STIG hardening for all components
3. Comprehensive testing: unit tests (coverage ≥80%), integration tests, security scanning (`bandit`, `semgrep`, `trivy`)
4. SBOM generation: SPDX 2.3 JSON + CycloneDX 1.5 for all images
5. Cosign keyless image signing + SLSA v1 provenance attestation
6. **DFARS 252.227-7018 IP assertion table:** ML pipeline, LLM prompt templates, response engine = restricted SBIR data; Suricata/Snort integration code and nginx config = open-source, explicitly excluded from restriction
7. **Adversarial robustness smoke test (Gate 18):** `tests/test_adversarial_robustness.py` — 5 known evasion patterns against classifier; degradation below 60% accuracy = blocking CI failure
8. Audit chain verification: `scripts/verify_audit_chain.sh` runs clean; Merkle root Ed25519 signature verifies
9. Deployment packaging and VM configuration guide

**Phase 6 Gate:** `bandit -r backend/ -ll` = 0 HIGH; `semgrep --config p/owasp-top-ten` = 0 ERROR; `trivy` HIGH/CRIT = 0 unignored; `npm audit --omit=dev --audit-level=high` = 0; all 18 CI gate tests green; go/no-go checklist 25/25.

---

## CI PIPELINE (.github/workflows/aegis-ci.yml)

18 gate tests across 7 CI jobs. All must be green before `release-gate` runs.

| Job | Gates | Key Tools |
|---|---|---|
| `lint-sast` | 5 | ruff, mypy --strict, bandit, semgrep OWASP, trivy |
| `contracts` | 1 | pytest test_contracts.py; grep THREAT_CLASSES count == 1 |
| `unit` | 2 | pytest --cov ≥80%; test_inference_integrity.py |
| `frontend` | 4 | npm audit HIGH=0; vite build; no API key in bundle; Lighthouse a11y ≥95 |
| `zero-to-live` | 4 | docker compose up --wait; all services healthy; /readyz; no secrets in inspect |
| `supply-chain` | 1 | SBOM; cosign sign; SLSA v1 provenance |
| `adversarial` | 1 (Gate 18) | pytest test_adversarial_robustness.py; 5 evasion patterns; floor 60% accuracy |

---

## ONE-COMMAND DEMO RUNBOOK

Three scenarios for the DARPA/DoD Phase II review. Present in this order.

### Scenario A — Zero-to-Live Cold Start

Fresh machine, no pre-existing data. Timed to first alert. Target: under 10 minutes from `compose up` to first ML classification visible in UI.

```bash
git clone <repo> && cd aegis-firewall
./scripts/aegis.sh install   # detects GPU profile; seeds all 6 secrets
./scripts/aegis.sh demo      # compose up; waits for models_loaded=true
# Open http://localhost:3000 — dashboard live, traffic flowing
```

### Scenario B — Threat Detection Demo (Money Shot)

Pre-loaded CICIDS traffic replay. Evaluator watches UI classify, explain, and generate LLM narrative in real time.

```bash
./scripts/replay.sh samples/portscan.pcap
# ML/AI panel fires RECON classification
# SHAP feature importance renders
# LLM narrative renders <5s GPU / <30s CPU
# MITRE T1046 mapped automatically
```

### Scenario C — Resilience Demo

Kill Redis mid-run. System recovers automatically. Demonstrates appliance reliability.

```bash
docker compose kill redis
# capture-service enters reconnect with exponential backoff log line
# UI shows degraded banner — no crash, no data loss

docker compose start redis
# recovery within 30s; in-flight flow count preserved ± 1

./scripts/verify_audit_chain.sh
# Merkle root Ed25519 signature verifies
# tamper test fails as expected
```

---

## GO / NO-GO CHECKLIST (Phase II Gate)

25 items. A single NO-GO blocks the review. Every item derives from a finding closed in BF1–BF8.

| # | Checklist Item | Source |
|---|---|---|
| 1 | CI: last main run green (all 18 gates) | CI pipeline |
| 2 | CI: SBOM (SPDX + CycloneDX) attached to latest image digest | BF6 |
| 3 | CI: cosign signature verifies offline | BF6 |
| 4 | CI: SLSA v1 provenance attestation verifies | BF6 |
| 5 | Appliance: `docker compose up -d --wait` succeeds in <5 min on CPU host | BF1 |
| 6 | Appliance: `/readyz` reports `db:true`, `redis:true`, `models_loaded:true` | BF1/BF4 |
| 7 | Appliance: no secrets visible in `docker inspect` | BF2 |
| 8 | ML: classifier, anomaly, payload, behavior models load from `/data/models` | BF4 |
| 9 | ML: SHAP/attention/feature-importance panels render non-empty for replayed flow | BF5 |
| 10 | ML: `contracts.py` is the only source of `THREAT_CLASSES`/`SEVERITY_MAP` | BF3 |
| 11 | LLM: narrative endpoint returns schema-valid JSON `<5s` GPU / `<30s` CPU | BF7 |
| 12 | LLM: weights manifest Ed25519 signature verifies at container start | BF7 |
| 13 | Response: auto-block fires only when `confidence >= threshold` AND signature match | BF5 |
| 14 | Audit: hash chain verifies; Merkle root Ed25519 sig verifies | BF6 |
| 15 | Audit: `/var/log/ai-firewall/audit.log` survives container restart | BF2 |
| 16 | Auth: per-principal API keys; rate limit Redis-backed; CORS allowlisted | BF6 |
| 17 | FIPS: documented as Phase I FIPS-approved algorithms; no false validated claim | BF6 |
| 18 | Frontend: no `REACT_APP_*` secret strings in build artifacts | BF8 |
| 19 | Frontend: CSP + SRI headers; session cookie `HttpOnly+Secure+SameSite=Strict` | BF8 |
| 20 | Frontend: Lighthouse a11y ≥95; `npm audit --omit=dev` HIGH == 0 | BF8 |
| 21 | Docs: README one-command install works on clean Win/Mac/Linux host | BF1 |
| 22 | Docs: MITRE ATT&CK coverage table current (T1046, T1498, T1071, T1041, T1021, T1110) | BF3 |
| 23 | Docs: Residual risk ledger acknowledges ML-T02 and any deferred items | BF7 |
| 24 | IP: DFARS 252.227-7018 assertion table filed in Volume 2 Section 12 | ADD 1 |
| 25 | Adversarial: robustness smoke test passes (5 evasion patterns; floor 60% accuracy) | ADD 2 |

---

## CRITICAL REQUIREMENTS SUMMARY

| Requirement | Rule |
|---|---|
| **Real ML** | ALL models must be REAL and FUNCTIONAL — trained on actual data. No mock data, no fake scores, no placeholder models. |
| **Real Detection** | ALL threat detection must be REAL — actual signature matching, actual anomaly scoring, actual payload analysis. |
| **One Source** | All taxonomy defined exclusively in `backend/ml/contracts.py`. CI import-time assertion enforces this. Violation is a blocking CI failure. |
| **Zero-to-Live** | `docker compose up -d` is the single operator action. No pre-flight scripts, no manual config. `worker.py` is the keystone — do not omit it. |
| **Runtime Config** | Frontend configuration is runtime-injected via `/config.json`. No `REACT_APP_*` variables. No API keys in the JS bundle. Use Vite 5, not react-scripts (EOL). |
| **FIPS Honest** | Phase I: FIPS-approved algorithms only. Do not claim FIPS 140-2/3 validated module status. Phase II delivers the validated module on RHEL UBI. |
| **GPU Safe** | Base `docker-compose.yml` has zero GPU dependency. GPU via `compose.gpu.yml` override only. System must boot and function on any machine without NVIDIA GPU. |
| **Two Signing Keys** | `audit_signing_key` and `llm_manifest_signing_key` are separate Docker secrets. Different trust domains — different keys. Never reuse. |
| **No LLM Injection** | Attacker-controlled data (packet payloads, DNS names, HTTP headers, User-Agent strings) must NEVER reach the LLM prompt. `ThreatContext` dataclass enforces this boundary. |
| **No Lazy Init** | No lazy instantiation of `MLModelManager`. Singleton via FastAPI `app.state`, injected via `Depends()`. One instance, one path. |
| **Non-Root Containers** | All containers run as non-root. `cap_add: [NET_ADMIN, NET_RAW]` only for capture service. `privileged: true` is prohibited everywhere. |
| **DoD SSDLC** | NIST SP 800-218, NIST SP 800-53 Rev 5, CMMC L2, OWASP Top 10, DISA STIGs — non-negotiable. |
| **SOC Dashboard** | Beautiful, intuitive, SOC-grade dashboard — operators will live in this interface. The embedding projector is a key Phase II differentiator. Implement fully. |

---

## RESIDUAL RISK (Accepted — Not Gating Phase II)

| ID | Residual | Accepted Because | Target |
|---|---|---|---|
| ML-T02 | Single-dataset (CICIDS2017) ground truth; UNSW-NB15 + CTU-13 are stubs | Demonstrates methodology; multi-dataset harmonization is a Phase II research deliverable | Phase II.5 / III |
| SE-DB02 (partial) | 30-day partition retention only; long-tail forensic replay limited | Exceeds DoD 30-day audit floor; extended retention is deployment-time decision | Deployment-specific |
| SE-B02 | Per-route rate limit is route-scoped, not tenant-scoped | Single-tenant appliance; tenant isolation is multi-instance territory | Phase III |
| LLM guardrails | No adversarial red-team corpus beyond baseline injection suite | Defense-in-depth via schema-constrained output; full red-team is parallel DoD effort | Phase III |

---

*This prompt is provided to an AI coding assistant to build each component incrementally, one phase at a time. Start with Phase 1, complete all work and testing for that phase, commit with the provided message, then proceed to Phase 2. After each phase is committed, provide a new prompt incorporating the next phase.*

---

**AEGIS Firewall — Master Build Prompt v2.0 | Kiroba Systems | SBIR Phase II**
**UNCLASSIFIED // FOR OFFICIAL USE ONLY**