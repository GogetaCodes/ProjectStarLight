# AI FIREWALL — MASTER BUILD PROMPT
## DoD Technology Program — Proof of Concept
### Classification: UNCLASSIFIED // FOR OFFICIAL USE ONLY

---

## CONTEXT

You are assisting a professional Cybersecurity Subject Matter Expert (CISSP, CRTO) in building an AI-powered network firewall for a Department of Defense (DoD) technology program Proof of Concept (PoC). This system will be deployed on a virtual machine. All code must be production-quality, fully functional, secure, and compliant with DoD Secure Software Development Lifecycle (SSDLC) standards.

**This is NOT a mockup.** All AI/ML/neural network components must be real, functional, and trainable. All threat detection must use real analysis — no simulated or fake detection logic.

### TOKEN & COST EFFICIENCY GUIDANCE
- **Be concise in code generation:** Reuse existing code where possible; avoid unnecessary duplication
- **Focus on one component per phase:** Complete and test a phase before moving forward
- **Minimize context complexity:** Reference specific files/functions by path rather than re-pasting large code blocks
- **Batch related work:** Within a phase, group related components into single coherent builds when possible
- **Optimize prompts:** When requesting code changes, provide precise specifications rather than open-ended requirements
- **Large changes are OK:** If a phase requires significant refactoring or architectural changes for security/efficiency, make them — prioritize correctness over incremental changes

---

## SYSTEM ARCHITECTURE OVERVIEW

Build a full-stack AI-powered network firewall system with the following major subsystems:

### 1. NETWORK TRAFFIC CAPTURE & PROTOCOL ANALYSIS ENGINE
- **Full OSI Layer Analysis (Layers 1–7):** Capture and inspect traffic across all 7 OSI layers
  - Layer 2: Ethernet frame analysis, MAC anomaly detection, ARP spoofing detection
  - Layer 3: IP packet inspection, routing anomalies, IP reputation scoring
  - Layer 4: TCP/UDP session tracking, port scanning detection, SYN flood detection
  - Layer 5–6: Session hijacking detection, SSL/TLS inspection (certificate anomalies, cipher suite analysis)
  - Layer 7: Deep packet inspection for HTTP/HTTPS, DNS, SMTP, FTP, SSH, SMB, RDP, and custom protocols
- **Protocol Decoders:** Parse and normalize all major network protocols into structured data for ML ingestion
- **Packet Capture:** Use raw socket capture or integrate with libpcap/npcap for high-performance packet acquisition
- **Traffic Flow Reconstruction:** Reassemble TCP streams, track sessions, and correlate bidirectional flows
- **Metadata Extraction:** Extract src/dst IP, ports, payload size, timing, flags, headers, certificates, DNS queries, HTTP methods/URIs, user agents, and all protocol-specific fields

### 2. MACHINE LEARNING THREAT DETECTION ENGINE (Fully Functional)
Build real, trainable ML models — not placeholders:

#### a. Anomaly Detection Model
- **Algorithm:** Isolation Forest + Autoencoder hybrid
- **Features:** Traffic volume, packet size distribution, connection frequency, protocol ratios, time-of-day patterns, byte entropy, inter-arrival times
- **Training:** Unsupervised learning on baseline "normal" network traffic; continuously updates baseline as network evolves
- **Output:** Anomaly score (0.0–1.0) per flow/session with explainability vector showing which features contributed

#### b. Supervised Classification Model
- **Algorithm:** Gradient Boosted Trees (XGBoost/LightGBM) for fast inference
- **Training Data:** CICIDS2017, UNSW-NB15, CSE-CIC-IDS2018 datasets for initial training; fine-tuned on live captured traffic with operator labeling
- **Threat Categories:** Normal, Reconnaissance, DoS/DDoS, Exploitation, Exfiltration, C2 Communication, Lateral Movement, Brute Force, Web Attack, Insider Threat, Zero-Day (unknown anomaly)
- **Output:** Classification label + confidence score + feature importance breakdown

#### c. Deep Neural Network — Payload Analysis
- **Architecture:** 1D Convolutional Neural Network (CNN) + Bidirectional LSTM
- **Input:** Raw packet payload bytes (first 1024 bytes), converted to numerical sequences
- **Purpose:** Detect malicious payloads, shellcode, obfuscated commands, encoded exfiltration, polymorphic malware signatures
- **Training:** Trained on known malicious payloads (Metasploit, Cobalt Strike, custom payloads) vs benign traffic
- **Output:** Malicious probability score + attention heatmap showing which byte regions triggered detection

#### d. Network Behavior Neural Network
- **Architecture:** Graph Neural Network (GNN) or Temporal Convolutional Network
- **Input:** Network communication graphs (which hosts talk to which, over what protocols, at what frequencies)
- **Purpose:** Detect lateral movement patterns, beaconing behavior, data staging, anomalous communication paths
- **Output:** Behavioral risk score per host + graph visualization of suspicious communication patterns

#### e. ML Operator Visibility & Transparency Layer
- **Feature Importance Dashboard:** Real-time display of which features drive each model's decisions
- **Model Performance Metrics:** Accuracy, precision, recall, F1, false positive rate — live and historical
- **Training Status:** Show current training epoch, loss curves, validation metrics during model updates
- **Decision Explainability:** For every alert, show exactly why the ML model flagged it (SHAP values, attention maps, feature contributions)
- **Model Drift Detection:** Alert operators when model performance degrades or data distribution shifts
- **Operator Feedback Loop:** Allow operators to confirm/reject ML decisions, feeding corrections back into training

### 3. SIGNATURE-BASED THREAT DETECTION ENGINE
- **Signature Database:** Import and parse Snort/Suricata rule format for compatibility with existing DoD signature sets
- **Rule Matching Engine:** High-performance multi-pattern matching (Aho-Corasick algorithm) against packet payloads
- **Built-in Signatures:** Ship with default rules for:
  - Known CVE exploits
  - Malware C2 indicators (IP, domain, JA3/JA3S hashes)
  - Suspicious protocol behavior (DNS tunneling patterns, ICMP exfiltration, oversized packets)
  - TLS anomalies (expired certs, self-signed certs, known-bad certificate authorities)
- **Signature Auto-Update:** Fetch updated signature sets from configured threat intelligence feeds via secure API
- **Performance:** Signatures must not degrade throughput below acceptable thresholds; benchmark and display match rate

### 4. CUSTOM THREAT DETECTION RULES ENGINE
- **Rule Definition Language:** Create a domain-specific rule language (or use YAML-based rules) that operators can write without code changes
- **Rule Types:**
  - Threshold rules: "Alert if >100 connections from single IP in 60 seconds"
  - Sequence rules: "Alert if host does DNS lookup → connects to new external IP → transfers >10MB within 5 minutes"
  - Composite rules: Combine ML scores + signature matches + custom conditions
  - Time-based rules: "Alert if any SMB traffic occurs outside business hours"
  - Geolocation rules: "Block/alert on traffic to/from specified countries"
- **Rule Editor UI:** In-dashboard rule editor with syntax highlighting, validation, and test-against-captured-traffic capability
- **Rule Versioning:** Track rule changes with timestamps and author attribution

### 5. CUSTOM LLM THREAT ANALYSIS ENGINE
- **Model:** Fine-tuned local LLM (use a quantized open-source model — Llama 3, Mistral, or Phi-3 — sized for VM deployment)
- **Purpose:**
  - Analyze aggregated threat data and produce natural-language threat assessments
  - Categorize and prioritize threats using contextual reasoning
  - Correlate multiple low-confidence alerts into high-confidence threat narratives
  - Generate human-readable incident summaries for operator review
  - Answer operator queries about current network state in natural language
- **Input Context:** Feed the LLM structured summaries: ML model outputs, signature matches, traffic metadata, historical patterns
- **Output:**
  - Threat category and severity assessment with reasoning
  - Recommended response actions (block, sandbox, monitor, escalate)
  - Plain-English explanation of what the threat is and why it matters
  - MITRE ATT&CK technique mapping where applicable
- **Operator Chat Interface:** Allow operators to query the LLM directly: "Summarize threats in the last hour," "What is 10.0.1.45 doing?," "Explain this alert"
- **Guardrails:** The LLM must NOT make autonomous blocking decisions — it advises, operators decide (unless auto-response rules are explicitly configured)

### 6. REAL-TIME THREAT RESPONSE ENGINE
- **Actions:**
  - **Block:** Drop packets and add source to block list (configurable duration)
  - **Sandbox:** Redirect suspicious traffic to an isolated analysis environment for safe detonation/observation
  - **Rate Limit:** Throttle suspicious sources without full block
  - **Alert Only:** Log and notify without disrupting traffic
  - **Quarantine Host:** Isolate a compromised internal host from the network
- **Automated Response Rules:** Configurable thresholds for automatic action (e.g., "Auto-block if ML confidence >0.95 AND signature match")
- **Manual Override:** Operators can override any automated action immediately
- **Response Audit Log:** Every action logged with timestamp, trigger reason, operator (if manual), and outcome

### 7. SECURE API INTEGRATION LAYER
- **Authentication:** Mutual TLS (mTLS) + API key + OAuth 2.0 support
- **Encryption:** TLS 1.3 minimum for all API communications
- **External Platform Integrations:**
  - SIEM platforms (Splunk, Elastic SIEM) — forward alerts and logs
  - Threat Intelligence feeds (STIX/TAXII, MISP, VirusTotal, AbuseIPDB) — ingest IOCs
  - SOAR platforms — trigger automated playbooks
  - Vulnerability scanners — correlate with known host vulnerabilities
  - Active Directory/LDAP — map traffic to users/hosts
- **Internal REST API:** Full CRUD API for all firewall configuration, rule management, alert management, and dashboard data
- **API Rate Limiting & Audit Logging:** All API calls logged with authentication identity, action, and result
- **API Documentation:** Auto-generated OpenAPI/Swagger docs

### 8. ANALYTICS & DRILL-DOWN DASHBOARD (Beautiful, Intuitive)
Build a modern, visually stunning dashboard using React + Tailwind CSS + a premium charting library (Recharts, D3.js, or Apache ECharts):

#### a. Main Operations Dashboard
- **Threat Level Indicator:** Large, animated gauge showing current network threat posture (Green/Yellow/Orange/Red/Critical)
- **Live Traffic Globe/Map:** Animated geographic visualization showing traffic origins/destinations with threat coloring
- **Real-Time Metrics Strip:** Packets/sec, active connections, threats blocked, alerts pending, ML model confidence average
- **Threat Feed Timeline:** Scrolling timeline of detected threats with severity color-coding and one-click drill-down
- **Top Threats Table:** Sortable, filterable table of active threats with severity, source, type, ML confidence, and suggested action

#### b. ML/AI Transparency Dashboard
- **Model Status Cards:** Each ML model shown with health status, last training time, current accuracy metrics
- **Live Inference Visualization:** Animated display showing data flowing through ML pipeline in real-time
- **Feature Importance Charts:** Bar/radar charts showing what features are driving current detections
- **Training Curves:** Loss and accuracy plots for each model, updated in real-time during training
- **Confusion Matrix:** Interactive confusion matrix for classification model performance
- **Anomaly Score Distribution:** Histogram of anomaly scores with threshold lines and alert zones
- **Neural Network Attention Maps:** Visual heatmaps of which packet bytes/features the neural network is focusing on
- **Custom TensorBoard-Style Embedding Projector:**
  - Interactive 2D/3D visualization of ML feature spaces using t-SNE, UMAP, or PCA dimensionality reduction
  - Each data point represents a network flow/session, colored by threat class (Normal/Recon/DoS/C2/Exfil/etc.)
  - Hover over points to see raw traffic metadata; click to drill into threat details
  - Real-time projection updates as new traffic is analyzed
  - Search/filter points by threat class, IP, protocol, time range
  - Animated transitions between different projection methods (t-SNE ↔ UMAP ↔ PCA)
  - Density heatmaps showing where threat clusters form in feature space
  - Timeline slider to see how threat distribution evolves over time
  - Exportable projections (PNG, JSON) for reports and analysis

#### c. Network Analysis Dashboard
- **Protocol Distribution:** Animated donut/sunburst chart breaking down traffic by protocol across OSI layers
- **Network Topology Graph:** Interactive force-directed graph showing host communications, colored by risk
- **Traffic Volume Heatmap:** Time-of-day × day-of-week heatmap showing traffic patterns and anomalies
- **Top Talkers:** Bar charts of highest-volume sources and destinations
- **Connection Geolocation Map:** World map with connection lines colored by threat level
- **Bandwidth Utilization:** Real-time line charts with normal baseline overlay

#### d. Threat Investigation Drill-Down
- **Click any alert → Full Detail View** with:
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
- **GPU Status Widget** (if CUDA available):
  - GPU name/model (e.g., "NVIDIA A100 80GB")
  - Current utilization: `<GPU_UTIL>%` with sparkline trend
  - Memory usage: `<USED_MEM>/<TOTAL_MEM> GB` with bar chart
  - Temperature: `<TEMP>°C` with status indicator (Green/Yellow/Red)
  - Power draw: `<POWER>W` (if available)
  - Status: Health indicator (Healthy/Throttling/Error)
- **Pipeline Throughput:** Packets processed per second through each system component
- **Model Inference Latency:** Response time for each ML model (GPU vs CPU comparison when available)
- **GPU Acceleration Stats** (if CUDA available):
  - Speedup factor: "GPU inference is 15× faster than CPU"
  - Training throughput: "samples/second on GPU vs CPU"
  - GPU efficiency: "samples/watt"
- **API Health:** Status of all external integrations with latency and error rates
- **Log Volume:** Ingestion rates and storage utilization

#### f. Design Requirements
- **Dark theme** as default (appropriate for SOC/NOC environments), with light theme option
- **Responsive layout** — works on 4K monitors down to laptop screens
- **Smooth animations** — all charts animate on data updates (no jarring refreshes)
- **Color scheme:** Use a professional, military-grade aesthetic — dark backgrounds, accent colors for severity (blue=info, green=safe, yellow=caution, orange=warning, red=critical)
- **Typography:** Clean, readable sans-serif fonts with clear hierarchy
- **Accessibility:** WCAG 2.1 AA compliant
- **Real-time updates:** WebSocket-driven, sub-second dashboard refresh for critical metrics

---

## TECHNOLOGY STACK

| Component | Technology |
|---|---|
| **Backend** | Python 3.11+ (FastAPI) |
| **ML/AI** | PyTorch, scikit-learn, XGBoost |
| **GPU/CUDA** | NVIDIA CUDA Toolkit 12.2+, cuDNN 8.x, PyTorch with CUDA support (auto-detects GPU) |
| **GPU Monitoring** | py3nvml (NVIDIA GPU stats), CUDA device enumeration & utilization tracking |
| **Neural Networks** | PyTorch (CNN, LSTM, GNN) — GPU-accelerated where CUDA available, auto-fallback to CPU |
| **LLM** | Ollama + Llama 3 8B (quantized for VM) or Phi-3 — GPU inference when CUDA available |
| **Packet Capture** | Scapy + pyshark (libpcap/npcap) |
| **Signature Engine** | Custom Aho-Corasick implementation or Hyperscan |
| **Frontend** | React 18 + TypeScript + Tailwind CSS |
| **Charting** | Apache ECharts or D3.js |
| **Embedding Projector** | Custom TensorBoard-style: Three.js (3D) + scikit-learn (t-SNE/UMAP/PCA) + Plotly.js |
| **Dimensionality Reduction** | scikit-learn (t-SNE, UMAP), TensorFlow/PyTorch (PCA, custom autoencoders) — GPU offload when available |
| **Real-Time** | WebSockets (FastAPI WebSocket) |
| **Database** | PostgreSQL (config/rules) + InfluxDB or TimescaleDB (time-series metrics) + Redis (caching/queues) |
| **Message Queue** | Redis Streams or RabbitMQ |
| **API Docs** | OpenAPI/Swagger auto-generated |
| **Containerization** | Docker + Docker Compose (for VM deployment, NVIDIA Container Runtime for GPU) |
| **Testing** | pytest + Jest + Cypress |

---

## GPU / CUDA ACCELERATION SUPPORT

The AI Firewall must intelligently detect and utilize available GPU hardware for machine learning inference and training:

### Hardware Detection & Enumeration
- **On Startup:** Automatically detect NVIDIA CUDA capabilities
- **Enumeration:** Query and report:
  - Number of CUDA-capable devices
  - GPU model, memory, compute capability (SM version)
  - CUDA driver version, cuDNN version
  - Current GPU utilization and memory usage
- **Fallback:** If no CUDA devices detected, seamlessly fall back to CPU-only execution (no errors, graceful degradation)
- **VM Support:** If running on VM with GPU passthrough or vGPU, detect and utilize (e.g., NVIDIA Tesla vGPU, Hyper-V GPU, KVM GPU)

### Configuration & Initialization
- **Auto-Detection:** On first run, auto-detect GPU and set PyTorch/TensorFlow device placement
- **Config File:** `backend/config.py` includes GPU settings:
  - `GPU_ENABLED` (auto-detected, can be override manually)
  - `GPU_DEVICE_ID` (default: 0, supports multi-GPU)
  - `GPU_MEMORY_FRACTION` (allow operators to limit GPU memory usage)
  - `BATCH_SIZE_GPU` vs `BATCH_SIZE_CPU` (different optimal batch sizes for each)
- **Environment Variables:** Support `CUDA_VISIBLE_DEVICES` for container deployment (Docker/Kubernetes GPU binding)

### ML Model GPU Utilization
- **Model Loading:** Load all trained models onto GPU device if available (e.g., `model.to('cuda:0')`)
- **Inference:** All model inference routed through GPU:
  - Anomaly detector (Isolation Forest + Autoencoder)
  - XGBoost classifier (GPU backend: `tree_method='gpu_hist'`)
  - CNN+LSTM payload analyzer
  - GNN/TCN behavioral analyzer
  - Dimensionality reduction (t-SNE on GPU if available using RAPIDS or custom GPU kernels)
- **Training:** Model retraining on new data uses GPU (requires significantly less wall-clock time)
- **Batch Processing:** Optimize batch sizes per device type for throughput

### Monitoring & Dashboard Reporting
- **GPU Status Widget** (System Health Dashboard):
  - GPU name, memory (e.g., "NVIDIA A100 80GB")
  - Current utilization: `<GPU_UTIL>%` (0–100%)
  - Memory usage: `<USED_MEM>/<TOTAL_MEM> GB`
  - Temperature: `<TEMP>°C`
  - Power draw: `<POWER>W` (if available)
  - Status indicator: Green (healthy), Yellow (throttling), Red (error)
- **ML Model Inference Latency Comparison:**
  - Side-by-side metrics: GPU inference time vs CPU inference time for each model
  - Speedup factor: `GPU faster by X×`
  - Real-time graphs showing latency over time
- **Training Progress:**
  - Training speed (samples/sec) on GPU vs CPU
  - Estimated time-to-convergence
  - GPU power efficiency (samples/watt)

### Docker & VM Deployment
- **Docker:** Use `nvidia/cuda:12.2-runtime-ubuntu22.04` as base image
- **Docker Compose:** `docker-compose.yml` includes GPU runtime config:
  ```yaml
  services:
    backend:
      runtime: nvidia
      environment:
        - NVIDIA_VISIBLE_DEVICES=all
        - NVIDIA_DRIVER_CAPABILITIES=compute,utility
  ```
- **Kubernetes:** GPU resource requests/limits supported (if deployed on K8s)
- **Graceful Fallback:** If GPU not available in Docker, system auto-detects and switches to CPU

### Error Handling & Logging
- **CUDA Errors:** If GPU operations fail (OOM, hardware error), log error and fall back to CPU for that operation
- **Device Loss:** If GPU device disappears (hot unplug, driver crash), detect and recover gracefully
- **Audit Log:** Log all GPU initialization, device switches, and performance metrics for compliance

---

## DoD SSDLC COMPLIANCE REQUIREMENTS

All code must adhere to:

1. **NIST SP 800-218 (SSDF):** Secure Software Development Framework practices
2. **NIST SP 800-53 Rev 5:** Security and privacy controls (AC, AU, IA, SC, SI families)
3. **DISA STIGs:** Applicable Security Technical Implementation Guides for all components
4. **OWASP Top 10:** No web application vulnerabilities
5. **CWE/SANS Top 25:** No dangerous software weaknesses
6. **Zero Trust Architecture:** Assume breach; authenticate and authorize every request
7. **Supply Chain Security:** Pin all dependencies with hashes; use SBOMs (SPDX or CycloneDX)
8. **Code Signing:** All builds must be reproducible and signable
9. **Audit Logging:** Every security-relevant action logged (per AU-2, AU-3, AU-12)
10. **FIPS 140-2/3:** Use FIPS-validated cryptographic modules where applicable
11. **Least Privilege:** All components run with minimum necessary permissions
12. **Input Validation:** All external inputs validated and sanitized (per SI-10)
13. **Secrets Management:** No hardcoded secrets; use environment variables or vault

---

## PROJECT STRUCTURE

```
ai-firewall/
├── docker-compose.yml
├── Dockerfile.backend
├── Dockerfile.frontend
├── README.md
├── SBOM.json
├── .env.example
│
├── backend/
│   ├── main.py                      # FastAPI application entry
│   ├── config.py                    # Configuration management
│   ├── requirements.txt
│   │
│   ├── capture/                     # Packet capture & protocol analysis
│   │   ├── packet_capture.py        # Raw packet acquisition
│   │   ├── protocol_decoder.py      # OSI layer protocol parsing
│   │   ├── flow_tracker.py          # TCP stream reassembly & flow tracking
│   │   └── metadata_extractor.py    # Feature extraction for ML pipeline
│   │
│   ├── ml/                          # Machine learning engines
│   │   ├── anomaly_detector.py      # Isolation Forest + Autoencoder
│   │   ├── classifier.py            # XGBoost/LightGBM threat classifier
│   │   ├── payload_analyzer.py      # CNN + LSTM payload analysis
│   │   ├── behavior_network.py      # GNN/TCN behavioral analysis
│   │   ├── model_manager.py         # Model lifecycle (train, evaluate, deploy)
│   │   ├── explainability.py        # SHAP, attention maps, feature importance
│   │   ├── drift_detector.py        # Model drift monitoring
│   │   ├── embedding_projector.py   # TensorBoard-style t-SNE/UMAP/PCA projector
│   │   └── models/                  # Saved model artifacts
│   │
│   ├── signatures/                  # Signature-based detection
│   │   ├── signature_engine.py      # Aho-Corasick pattern matching
│   │   ├── rule_parser.py           # Snort/Suricata rule parser
│   │   ├── signature_updater.py     # Auto-update from threat feeds
│   │   └── rules/                   # Signature rule files
│   │
│   ├── custom_rules/                # Custom rule engine
│   │   ├── rule_engine.py           # Rule evaluation engine
│   │   ├── rule_language.py         # DSL parser and validator
│   │   └── default_rules/           # Default custom rules
│   │
│   ├── llm/                         # LLM analysis engine
│   │   ├── llm_engine.py            # LLM inference and management
│   │   ├── threat_analyzer.py       # Threat analysis prompts and chains
│   │   ├── chat_interface.py        # Operator chat API
│   │   └── prompt_templates/        # Structured prompt templates
│   │
│   ├── response/                    # Threat response engine
│   │   ├── response_engine.py       # Action execution (block, sandbox, etc.)
│   │   ├── sandbox_manager.py       # Sandbox environment management
│   │   └── response_rules.py        # Automated response configuration
│   │
│   ├── api/                         # REST API layer
│   │   ├── routes/                  # API route modules
│   │   ├── auth.py                  # mTLS + API key + OAuth
│   │   ├── middleware.py            # Security middleware
│   │   └── schemas.py               # Pydantic request/response models
│   │
│   ├── integrations/                # External platform connectors
│   │   ├── siem_connector.py        # Splunk/Elastic SIEM
│   │   ├── threat_intel.py          # STIX/TAXII, MISP, VirusTotal
│   │   ├── soar_connector.py        # SOAR platform integration
│   │   └── directory_service.py     # AD/LDAP integration
│   │
│   ├── db/                          # Database layer
│   │   ├── models.py                # SQLAlchemy ORM models
│   │   ├── timeseries.py            # Time-series DB interface
│   │   └── migrations/              # Alembic migrations
│   │
│   └── utils/                       # Shared utilities
│       ├── logging.py               # Audit logging (NIST AU compliance)
│       ├── crypto.py                # FIPS-compliant crypto utilities
│       ├── validators.py            # Input validation (NIST SI-10)
│       ├── gpu_manager.py           # GPU device detection, enumeration, initialization
│       ├── gpu_monitor.py           # GPU utilization & health monitoring
│       └── device_utils.py          # PyTorch/TensorFlow device placement helpers
│
├── frontend/
│   ├── package.json
│   ├── src/
│   │   ├── App.tsx
│   │   ├── index.tsx
│   │   ├── components/
│   │   │   ├── dashboard/           # Main operations dashboard
│   │   │   ├── ml-transparency/     # ML/AI visibility dashboard
│   │   │   │   ├── embedding-projector/  # TensorBoard-style 3D/2D embedding viewer
│   │   │   │   │   ├── ProjectorViewer.tsx  # 3D visualization (Three.js)
│   │   │   │   │   ├── ProjectionControls.tsx  # Method selector (t-SNE/UMAP/PCA)
│   │   │   │   │   ├── PointDetailPopover.tsx  # Hover/click details
│   │   │   │   │   └── TimelineSlider.tsx  # Temporal scrubbing
│   │   │   │   ├── model-status/
│   │   │   │   ├── feature-importance/
│   │   │   │   └── training-metrics/
│   │   │   ├── network-analysis/    # Network analysis views
│   │   │   ├── threat-drilldown/    # Investigation & drill-down
│   │   │   ├── rule-editor/         # Custom rule editor
│   │   │   ├── chat/                # LLM operator chat
│   │   │   ├── system-health/       # System health dashboard
│   │   │   │   ├── ResourceUtilization.tsx  # CPU/RAM/Disk/Network
│   │   │   │   ├── GPUStatus.tsx    # GPU widget (if CUDA available)
│   │   │   │   ├── GPUComparison.tsx  # GPU vs CPU inference speed comparison
│   │   │   │   ├── PipelineThroughput.tsx  # Packet/inference throughput
│   │   │   │   └── APIHealth.tsx     # External integrations status
│   │   │   └── shared/              # Reusable UI components
│   │   ├── hooks/                   # Custom React hooks
│   │   ├── services/                # API client services
│   │   ├── stores/                  # State management
│   │   ├── types/                   # TypeScript type definitions
│   │   └── styles/                  # Global styles and theme
│   │
│   └── public/
│
└── tests/
    ├── backend/
    └── frontend/
```

---

## GIT WORKFLOW & COMMIT CHECKPOINTS

Build each phase incrementally with clear git commits between phases. After each phase is **complete and tested**, pause and prepare a commit before proceeding to the next phase.

### Commit Message Template per Phase

```
Phase N: <Phase Title>

- Implemented: <list of components/features completed>
- Tests: <test coverage status>
- Status: <Ready for next phase | Code review recommended | etc>

All security requirements met for this phase.
```

### Phase-by-Phase Commits

| Phase | Title | Commit Message |
|-------|-------|---|
| 1 | Foundation | `Phase 1: Project scaffolding, Docker setup, GPU detection, packet capture, and backend API skeleton` |
| 2 | Detection Engines | `Phase 2: Signature engine, custom rules, and fully functional GPU-accelerated ML models (anomaly, classifier, payload, behavioral)` |
| 3 | AI Layer | `Phase 3: ML explainability, custom embedding projector, LLM integration, operator chat, and model management pipeline` |
| 4 | Response & Integration | `Phase 4: Real-time threat response, secure API integrations (SIEM/SOAR), and operator feedback loop` |
| 5 | Dashboard | `Phase 5: Full analytics dashboard suite with ML transparency, GPU monitoring, and threat drill-down views` |
| 6 | Hardening & Compliance | `Phase 6: DoD SSDLC compliance, STIG hardening, comprehensive testing, SBOM, and deployment guide` |

### Workflow Steps (per Phase)

1. **Build & Implement:** Write code for the phase components
2. **Test & Validate:** Run unit tests, integration tests, and manual validation
3. **Quality Check:** Ensure code meets security and DoD compliance standards for that phase
4. **Pause & Review:** Stop and review the phase with the user
5. **Commit:** Create a git commit with the phase message and push to repository (on user approval)
6. **Proceed:** Move to the next phase

---

## BUILD INSTRUCTIONS

When building this system, follow this order. **After each phase is complete and tested, PAUSE and prepare a commit before proceeding to the next phase.**

### Phase 1: Foundation
1. Project scaffolding, Docker setup, database schemas
2. **GPU Detection & Initialization:** Auto-detect CUDA capability, enumerate devices, configure PyTorch/XGBoost GPU backends
3. Packet capture engine with full OSI layer protocol decoding
4. Traffic flow reconstruction and metadata extraction pipeline
5. Backend API skeleton with authentication, audit logging, and GPU status endpoints

**After Phase 1 is complete:** Test GPU detection on systems with/without CUDA, verify config correctly sets device placement, confirm API returns GPU status. Commit with message: `Phase 1: Project scaffolding, Docker setup, GPU detection, packet capture, and backend API skeleton`

### Phase 2: Detection Engines
6. Signature-based detection engine with Snort/Suricata rule parsing
7. Custom rule engine with DSL parser
8. ML anomaly detection model (Isolation Forest + Autoencoder) — **fully functional, trainable, GPU-accelerated**
9. Supervised threat classification model (XGBoost) — **fully functional, trainable, GPU-accelerated where available**
10. Deep neural network payload analyzer (CNN + LSTM) — **fully functional, trainable, GPU-accelerated**
11. Behavioral analysis neural network — **fully functional, trainable, GPU-accelerated**

**After Phase 2 is complete:** Train models on CICIDS2017 dataset on available hardware (GPU if present, CPU otherwise), validate accuracy thresholds, test GPU vs CPU inference speed comparison, benchmark throughput. Commit with message: `Phase 2: Signature engine, custom rules, and fully functional GPU-accelerated ML models (anomaly, classifier, payload, behavioral)`

### Phase 3: AI Layer
11. ML explainability layer (SHAP values, attention maps, feature importance)
12. **Custom Embedding Projector** (TensorBoard-style 2D/3D visualization with t-SNE, UMAP, PCA)
13. LLM integration with threat analysis prompts
14. LLM operator chat interface
15. Model management pipeline (training, evaluation, deployment, drift detection)

**After Phase 3 is complete:** Verify SHAP values render correctly for all models, test embedding projector renders high-dimensional flow data in 2D/3D with correct threat clustering, test LLM prompts produce consistent threat categorizations, validate chat interface. Commit with message: `Phase 3: ML explainability, custom embedding projector, LLM integration, operator chat, and model management pipeline`

### Phase 4: Response & Integration
15. Real-time threat response engine (block, sandbox, rate limit, quarantine)
16. Secure API integration layer (SIEM, threat intel, SOAR)
17. Operator feedback loop for ML model improvement

**After Phase 4 is complete:** End-to-end test: manually trigger threats, verify response actions execute correctly, test API integrations with mock SIEM. Commit with message: `Phase 4: Real-time threat response, secure API integrations (SIEM/SOAR), and operator feedback loop`

### Phase 5: Dashboard
18. Main operations dashboard with real-time threat visualization
19. ML/AI transparency dashboard with model visibility
20. Network analysis dashboard with topology and protocol views
21. Threat investigation drill-down interface
22. System health monitoring dashboard (including GPU status widget and GPU vs CPU inference comparisons)
23. Custom rule editor UI
24. Dark/light theme, animations, responsive design polish

**After Phase 5 is complete:** UI/UX testing, verify all charts render live data, test GPU status widget displays correctly (with/without CUDA), test GPU acceleration comparison graphs, test responsive layout on multiple screen sizes, validate dark/light themes. Commit with message: `Phase 5: Full analytics dashboard suite with ML transparency, GPU monitoring, and threat drill-down views`

### Phase 6: Hardening & Compliance
25. DoD SSDLC compliance review and remediation
26. STIG hardening for all components
27. Comprehensive testing (unit, integration, security scanning)
28. SBOM generation and dependency audit
29. Deployment packaging and VM configuration guide

**After Phase 6 is complete:** Security scanning (OWASP, CWE), SBOM generated, deployment tested on fresh VM, all audit logging verified. Commit with message: `Phase 6: DoD SSDLC compliance, STIG hardening, comprehensive testing, SBOM, and deployment guide`

---

## CRITICAL REQUIREMENTS SUMMARY

- **ALL ML/neural network models must be REAL and FUNCTIONAL** — trained on actual data, producing real inference results
- **ALL threat detection must be REAL** — actual signature matching, actual anomaly scoring, actual payload analysis
- **NO mock data, NO fake scores, NO placeholder models** in the final system
- **Operator transparency** into every AI/ML decision is mandatory
- **DoD SSDLC compliance** is non-negotiable
- **Beautiful, intuitive, SOC-grade dashboard** — operators will live in this interface
- **Secure by default** — Zero Trust, least privilege, FIPS crypto, full audit trail

### Large Changes Policy
- **Prioritize correctness over incrementalism:** If a phase requires significant refactoring, architectural changes, or security improvements, make them rather than working around issues
- **Example:** If Phase 2 detection engines need a completely different data flow for better performance or security, redesign rather than patching
- **Efficiency over complexity:** Use simpler, more efficient solutions if they require fewer tokens and deliver better results
- **Document changes:** In commit messages, explain why large changes were necessary

---

*This prompt should be provided to an AI coding assistant to build each component incrementally, one phase at a time. Start with Phase 1, complete all work and testing for that phase, commit with the provided message, then proceed to Phase 2. After each phase is committed, provide a new prompt incorporating the next phase.*
