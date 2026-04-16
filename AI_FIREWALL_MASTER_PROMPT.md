# AI FIREWALL — MASTER BUILD PROMPT
## DoD Technology Program — Proof of Concept
### Classification: UNCLASSIFIED // FOR OFFICIAL USE ONLY

---

## CONTEXT

You are assisting a professional Cybersecurity Subject Matter Expert (CISSP, CRTO) in building an AI-powered network firewall for a Department of Defense (DoD) technology program Proof of Concept (PoC). This system will be deployed on a virtual machine. All code must be production-quality, fully functional, secure, and compliant with DoD Secure Software Development Lifecycle (SSDLC) standards.

**This is NOT a mockup.** All AI/ML/neural network components must be real, functional, and trainable. All threat detection must use real analysis — no simulated or fake detection logic.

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
- **Pipeline Throughput:** Packets processed per second through each system component
- **Model Inference Latency:** Response time for each ML model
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
| **Neural Networks** | PyTorch (CNN, LSTM, GNN) |
| **LLM** | Ollama + Llama 3 8B (quantized for VM) or Phi-3 |
| **Packet Capture** | Scapy + pyshark (libpcap/npcap) |
| **Signature Engine** | Custom Aho-Corasick implementation or Hyperscan |
| **Frontend** | React 18 + TypeScript + Tailwind CSS |
| **Charting** | Apache ECharts or D3.js |
| **Real-Time** | WebSockets (FastAPI WebSocket) |
| **Database** | PostgreSQL (config/rules) + InfluxDB or TimescaleDB (time-series metrics) + Redis (caching/queues) |
| **Message Queue** | Redis Streams or RabbitMQ |
| **API Docs** | OpenAPI/Swagger auto-generated |
| **Containerization** | Docker + Docker Compose (for VM deployment) |
| **Testing** | pytest + Jest + Cypress |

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
│       └── validators.py            # Input validation (NIST SI-10)
│
├── frontend/
│   ├── package.json
│   ├── src/
│   │   ├── App.tsx
│   │   ├── index.tsx
│   │   ├── components/
│   │   │   ├── dashboard/           # Main operations dashboard
│   │   │   ├── ml-transparency/     # ML/AI visibility dashboard
│   │   │   ├── network-analysis/    # Network analysis views
│   │   │   ├── threat-drilldown/    # Investigation & drill-down
│   │   │   ├── rule-editor/         # Custom rule editor
│   │   │   ├── chat/                # LLM operator chat
│   │   │   ├── system-health/       # System health dashboard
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

## BUILD INSTRUCTIONS

When building this system, follow this order:

### Phase 1: Foundation
1. Project scaffolding, Docker setup, database schemas
2. Packet capture engine with full OSI layer protocol decoding
3. Traffic flow reconstruction and metadata extraction pipeline
4. Backend API skeleton with authentication and audit logging

### Phase 2: Detection Engines
5. Signature-based detection engine with Snort/Suricata rule parsing
6. Custom rule engine with DSL parser
7. ML anomaly detection model (Isolation Forest + Autoencoder) — **fully functional, trainable**
8. Supervised threat classification model (XGBoost) — **fully functional, trainable**
9. Deep neural network payload analyzer (CNN + LSTM) — **fully functional, trainable**
10. Behavioral analysis neural network — **fully functional, trainable**

### Phase 3: AI Layer
11. ML explainability layer (SHAP values, attention maps, feature importance)
12. LLM integration with threat analysis prompts
13. LLM operator chat interface
14. Model management pipeline (training, evaluation, deployment, drift detection)

### Phase 4: Response & Integration
15. Real-time threat response engine (block, sandbox, rate limit, quarantine)
16. Secure API integration layer (SIEM, threat intel, SOAR)
17. Operator feedback loop for ML model improvement

### Phase 5: Dashboard
18. Main operations dashboard with real-time threat visualization
19. ML/AI transparency dashboard with model visibility
20. Network analysis dashboard with topology and protocol views
21. Threat investigation drill-down interface
22. System health monitoring dashboard
23. Custom rule editor UI
24. Dark/light theme, animations, responsive design polish

### Phase 6: Hardening & Compliance
25. DoD SSDLC compliance review and remediation
26. STIG hardening for all components
27. Comprehensive testing (unit, integration, security scanning)
28. SBOM generation and dependency audit
29. Deployment packaging and VM configuration guide

---

## CRITICAL REQUIREMENTS SUMMARY

- **ALL ML/neural network models must be REAL and FUNCTIONAL** — trained on actual data, producing real inference results
- **ALL threat detection must be REAL** — actual signature matching, actual anomaly scoring, actual payload analysis
- **NO mock data, NO fake scores, NO placeholder models** in the final system
- **Operator transparency** into every AI/ML decision is mandatory
- **DoD SSDLC compliance** is non-negotiable
- **Beautiful, intuitive, SOC-grade dashboard** — operators will live in this interface
- **Secure by default** — Zero Trust, least privilege, FIPS crypto, full audit trail

---

*This prompt should be provided to an AI coding assistant to build each component incrementally, one phase at a time. Start with Phase 1 and validate each phase before proceeding.*
