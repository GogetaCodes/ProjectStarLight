# AI Firewall - DoD Technology Program Proof of Concept

**Classification: UNCLASSIFIED // FOR OFFICIAL USE ONLY**

Production-grade AI-powered network firewall with full OSI layer analysis, GPU-accelerated ML threat detection, LLM analysis, and real-time response engine.

## Phase 2 Hardening Status ✅ (BF1 → BF8 complete)

The codebase has completed the SBIR Phase II "Unified Batch Fix Autopilot" — eight
Sonar-gated, atomic, cryptographically-signed remediation commits on
`fix/bf8-frontend-hardening` (HEAD `57676e2`). See [FINDINGS_LEDGER.md](FINDINGS_LEDGER.md)
for per-BF finding closure, Sonar scan logs (`.sonar-scan-BF*.log`), and residual
risk disposition.

| BF  | Scope                                                                                     | Commit    |
|-----|-------------------------------------------------------------------------------------------|-----------|
| BF1 | Zero-to-live compose, `/healthz` + `/readyz`, GPU-split services, secrets bootstrap       | `42eae10` |
| BF2 | Build-arg API-key purge, audit-log path hardening                                         | `d16d3cd` |
| BF3 | Canonical `backend/ml/contracts.py` — single source for `THREAT_CLASSES`, labels, features | `8190197` |
| BF4 | RFC 7807 Problem+JSON envelope, `datetime.utcnow` eradicated (71 × S6903 closed)          | `44fc072` |
| BF5 | Canonical `get_model_manager()`, lifespan eager-loads ML ensemble                         | `1334940` |
| BF6 | Audit hash-chain + Ed25519 signer, per-principal API keys, Redis rate limiter, SBOM + SLSA | `b4a0370` |
| BF7 | `backend/llm/` package — prompt-guard, JSON-schema narratives, Ed25519 manifest verify     | `415ae8c` |
| BF8 | Vite 5 frontend + `nginx-unprivileged:8080` + CSP/HSTS/COOP/CORP + runtime `/config.json`  | `bc496d9` |

**Security gates enforced:** CSP (`default-src 'self'; object-src 'none'; frame-ancestors 'none'`),
HSTS `max-age=63072000; includeSubDomains; preload`, X-Content-Type-Options `nosniff`,
X-Frame-Options `DENY`, COOP / CORP `same-origin`, Permissions-Policy deny camera/mic/geo.
Production bundle is grep-clean of `REACT_APP_*` strings and `npm audit --omit=dev
--audit-level=high` reports **0 vulnerabilities**. Ed25519 manifest verification
fail-closes `/readyz` in production on LLM-weight tamper.

### Running the hardened stack

```bash
# Bootstrap signing keys + DB credentials (one-time)
./scripts/init-secrets.sh

# Build + launch all services
docker compose build
docker compose up -d

# Smoke test
curl http://localhost:8000/healthz          # backend liveness
curl http://localhost:8000/readyz           # backend + ML ensemble + manifest OK
curl -I http://localhost:3000/healthz       # frontend (nginx) on :8080 → mapped to host :3000
```

The frontend image runs as UID 101 (`nginxinc/nginx-unprivileged`) and exposes port
8080 inside the container; `docker-compose.yml` maps it to `127.0.0.1:3000`. The API
base URL is resolved at boot from `/config.json` — operators edit
`frontend/public/config.json` (or bind-mount over it) to rebase the UI without
rebuilding the image.

---

## Phase 1: Foundation ✅

### Completed Components

#### 1. **Project Scaffolding**
- Docker Compose with 5 containerized services (PostgreSQL, InfluxDB, Redis, Capture Service, Backend API, Frontend)
- Dockerfile for GPU-accelerated backend (NVIDIA CUDA 12.2 base image)
- Environment configuration with `.env.example`
- NVIDIA Container Runtime support for GPU passthrough

#### 2. **GPU Detection & Initialization** ✨
- Automatic CUDA capability detection on startup
- GPU device enumeration and properties query
- PyTorch device placement configuration
- CPU fallback if CUDA unavailable
- GPU status reporting via REST API

**GPU Manager Features:**
- Auto-detects GPU model, memory, compute capability
- Supports NVIDIA 2070 Super and higher
- Graceful fallback to CPU if no GPU available
- Configurable GPU device selection
- Memory fraction limiting for shared VM deployment

#### 3. **Packet Capture Engine (Scapy)**
- Full OSI Layer analysis (Layers 1-7)
- Raw packet capture with detailed metadata extraction
- Layer 2: Ethernet frame analysis (MAC, EtherType)
- Layer 3: IPv4/IPv6 routing (IP, TTL, Flags, Protocol)
- Layer 4: TCP/UDP/ICMP session tracking (ports, flags)
- Layer 5-7: Protocol identification (HTTP, HTTPS, DNS, SSH, FTP, SMB, RDP)
- Payload entropy calculation for anomaly detection
- TCP stream flag tracking

**Protocol Support:**
- Ethernet, IPv4, IPv6, TCP, UDP, ICMP
- DNS, HTTP/HTTPS, SSH, FTP, SMTP, SMB, RDP
- Extensible protocol decoder framework

#### 4. **Network Flow Tracking**
- Bidirectional flow association (source ↔ destination)
- TCP stream reassembly framework
- Flow state management (NEW, ESTABLISHED, CLOSED, TIMEOUT)
- Flow timeout cleanup (configurable TTL)
- Per-flow statistics: packet counts, byte totals, duration
- TCP flag observation for session analysis
- Payload entropy per flow

#### 5. **Metadata Extraction Pipeline**
- ML-ready feature vector generation from packets and flows
- OSI layer-based feature extraction:
  - Layer 2: MAC broadcast detection, EtherType ratios
  - Layer 3: IP classification (A/B/C), private IP detection, TTL analysis
  - Layer 4: Port classification (ephemeral, well-known, registered)
  - Layer 7: Payload size, entropy, protocol anomalies
- Flow aggregation features:
  - Duration, packet/byte rates, asymmetry metrics
  - TCP flag patterns, connection state transitions

#### 6. **Backend API Skeleton** 🔌
- FastAPI application with async/await support
- OpenAPI/Swagger documentation auto-generated at `/docs`
- CORS middleware for frontend communication
- HTTP exception handlers with proper status codes
- Request/Response Pydantic models

**Endpoints (Phase 1):**
- `GET /` - Service info
- `GET /health` - Health check (no auth required)
- `GET /api/v1/status/gpu` - GPU status and metrics (requires API key)
- `GET /api/v1/capture/stats` - Capture statistics from Redis (requires API key)
- `GET /api/v1/config` - System configuration (requires API key)
- `GET /api/v1/system/version` - Version info (requires API key)

#### 7. **Authentication Layer**
- Simple API key validation (Phase 1)
- X-API-Key header requirement
- HMAC-SHA256 key hashing for secure storage
- Audit logging of all authentication events
- Will upgrade to mTLS + OAuth 2.0 in Phase 4

#### 8. **Audit Logging (NIST AU Compliance)**
- JSON-formatted audit trail to `logs/audit.log`
- Security event logging:
  - Service startup/shutdown
  - API calls (method, endpoint, actor, status)
  - Threat detections
  - Configuration changes
  - Rule modifications
  - Authentication events
- Structured logging with timestamps and details

#### 9. **GPU Monitoring Utilities**
- Real-time GPU status polling via py3nvml
- Metrics: Utilization %, memory (MB/%), temperature, power draw (W)
- Health status indicators (Healthy, High Load, Throttling, Error)
- All GPU data available via REST API
- CPU fallback when GPU unavailable

#### 10. **Database Schema (Phase 1 Preparation)**
- PostgreSQL ORM models (SQLAlchemy):
  - `AuditLog` - Security-relevant actions
  - `ThreatAlert` - Detected threats
  - `CustomRule` - User-defined detection rules
  - `SignatureRule` - Snort/Suricata signatures
  - `BlockList` / `WhiteList` - IP/domain indicators
  - `APIKey` - API authentication
  - `SystemConfig` - Configuration parameters
  - `MLModelMetadata` - Model tracking (Phase 2+)

#### 11. **Packet Capture Service**
- Separate containerized service (feeds FastAPI backend)
- Redis Streams for packet pipeline:
  - Topic: `capture:packets` - Individual packet metadata
  - Topic: `capture:flows` - Network flow updates
  - Topic: `capture:metrics` - Aggregated statistics
- Graceful startup/shutdown with audit logging
- Automatic backend-to-Redis connectivity management

#### 12. **Configuration Management**
- Environment variable-based configuration
- Pydantic Settings for validation and defaults
- GPU-specific settings:
  - `GPU_ENABLED` - Toggle GPU usage
  - `GPU_DEVICE_ID` - Select GPU device
  - `GPU_MEMORY_FRACTION` - Limit GPU memory allocation
  - `CUDA_VISIBLE_DEVICES` - Docker GPU binding
- Database, Redis, API key configuration
- Capture interface and timeout settings

### Architecture Diagram (Phase 1)

```
┌─────────────────────────────────────────────────────────────────┐
│                       Docker Compose Network                     │
├─────────────────────────────────────────────────────────────────┤
│                                                                   │
│  ┌──────────────────┐  ┌──────────────────┐  ┌──────────────┐   │
│  │   PostgreSQL     │  │    InfluxDB      │  │    Redis     │   │
│  │    (Config)      │  │   (Time-Series)  │  │   (Queues)   │   │
│  └──────────────────┘  └──────────────────┘  └──────────────┘   │
│           △                     △                     △           │
│           │                     │                     │           │
│      ┌────────────────────┐  ┌──────────────────────┐            │
│      │  FastAPI Backend   │  │ Capture Service      │            │
│      │  (Main API)        │  │ (Packet Capture)     │            │
│      │  - Auth            │  │ - Scapy              │            │
│      │  - GPU Status      │  │ - Flow Tracking      │            │
│      │  - Audit Logging   │  │ - ML Features        │            │
│      │  - REST API        │  │ - Redis Publishing   │            │
│      └────────────────────┘  └──────────────────────┘            │
│      PORT: 8000             (PRIVILEGED)                          │
│           △                                                       │
│           └────────────────────────────────────────────────┐      │
│                                                            │      │
│      ┌────────────────────────────────────────────────────┘      │
│      │                                                            │
│      ▽                                                            │
│  ┌─────────────────────────────────────────────────────────┐    │
│  │          React Frontend (Phase 5)                        │    │
│  │  PORT: 3000                                             │    │
│  └─────────────────────────────────────────────────────────┘    │
│                                                                   │
│             NVDIA 2070 Super GPU (CUDA 12.2)                    │
│             - PyTorch Acceleration                               │
│             - Model Inference (Phase 2+)                         │
│                                                                   │
└─────────────────────────────────────────────────────────────────┘
```

### Technology Stack (Phase 1)
| Component | Technology |
|-----------|-----------|
| Packet Capture | Scapy + libpcap |
| Backend | FastAPI + Uvicorn |
| GPU Support | NVIDIA CUDA 12.2 + PyTorch |
| GPU Monitor | py3nvml |
| Databases | PostgreSQL 15 + InfluxDB 2 + Redis 7 |
| Message Queue | Redis Streams |
| Logging | JSON structured logs, audit trail |
| Containerization | Docker + Docker Compose |
| Frontend | React 18 (scaffolding only) |

### Getting Started

#### Prerequisites
- Docker & Docker Compose
- NVIDIA GPU with CUDA support (or CPU-only fallback)
- 8GB+ RAM for VM
- Linux or WSL2 on Windows

#### Quick Start (Local Testing)

1. **Clone and setup:**
   ```bash
   cd ~/ai-firewall
   cp .env.example .env
   # Edit .env with your settings if needed
   ```

2. **Build Docker images:**
   ```bash
   docker-compose build
   ```

3. **Start all services:**
   ```bash
   docker-compose up -d
   ```

4. **Verify health:**
   ```bash
   curl http://localhost:8000/health
   ```

5. **Check GPU status:**
   ```bash
   curl -H "X-API-Key: dev_key_insecure_change_in_production" \
        http://localhost:8000/api/v1/status/gpu
   ```

6. **View API documentation:**
   ```
   http://localhost:8000/docs
   ```

#### Database Migrations (Phase 2+)
```bash
# Create migrations
alembic revision --autogenerate -m "Initial schema"

# Apply migrations
alembic upgrade head
```

### Testing Phase 1

**Unit Tests:**
```bash
# Backend tests
cd backend
pytest tests/ -v

# Frontend tests (Phase 5+)
npm test
```

**Integration Tests:**
1. Start Docker Compose
2. Run packet capture on test interface
3. Verify Redis streams receive packets
4. Check FastAPI /api/v1/capture/stats returns non-zero counts

**GPU Benchmarking:**
```bash
curl -H "X-API-Key: KEY" http://localhost:8000/api/v1/status/gpu | jq '.gpu_metrics'
```

### Known Limitations (Phase 1)
- Packet capture requires elevated privileges (CAP_NET_ADMIN, CAP_NET_RAW)
- Scapy performance limited to ~100k packets/sec on CPU (GPU acceleration in Phase 2)
- Simple API key auth only (mTLS in Phase 4)
- No ML models yet (Phase 2)
- Frontend is scaffolding only (Phase 5)
- Database schema created but no migrations yet (Alembic in Phase 2)

### Next Steps → Phase 2

Phase 2 will add:
- **Signature-based detection** with Snort/Suricata rule parsing
- **Custom rule engine** with DSL
- **ML models** (Anomaly detection, XGBoost classifier, CNN+LSTM, GNN behavioral)
- **GPU-accelerated inference** for all models
- **Model training pipeline** with datasets (CICIDS2017, UNSW-NB15)
- **Explainability layer** (SHAP, attention maps)

### DoD SSDLC Compliance Notes

Phase 1 establishes baseline security practices:
- ✅ Audit logging for all security events (NIST AU-2, AU-3, AU-12)
- ✅ API authentication (will upgrade to mTLS in Phase 4)
- ✅ Error handling without information disclosure
- ✅ Input validation framework (Pydantic)
- ✅ Cryptographic hashing for secrets (HMAC-SHA256)
- ⏳ Full STIG hardening (Phase 6)
- ⏳ Comprehensive testing and scanning (Phase 6)
- ⏳ SBOM generation (Phase 6)

### Files Generated in Phase 1

```
ai-firewall/
├── docker-compose.yml              # Multi-service orchestration
├── Dockerfile.backend              # FastAPI backend (GPU-enabled)
├── Dockerfile.capture              # Packet capture service
├── frontend/Dockerfile             # React frontend (Phase 5)
├── .env.example                    # Configuration template
├── README.md                       # This file
├── SBOM.json                       # (Phase 6)
│
├── backend/
│   ├── main.py                     # FastAPI application
│   ├── config.py                   # GPU detection & configuration
│   ├── requirements.txt            # Python dependencies
│   ├── capture_service.py          # Separate capture service
│   │
│   ├── capture/
│   │   ├── packet_capture.py       # Scapy packet capture
│   │   ├── flow_tracker.py         # TCP stream reassembly
│   │   └── metadata_extractor.py   # ML feature extraction
│   │
│   ├── utils/
│   │   ├── gpu_monitor.py          # GPU status monitoring
│   │   ├── gpu_manager.py          # GPU device enumeration
│   │   └── audit_logging.py        # NIST AU compliance logging
│   │
│   ├── api/
│   │   ├── auth.py                 # API key authentication
│   │   └── schemas.py              # (Phase 2+)
│   │
│   └── db/
│       └── models.py               # SQLAlchemy ORM schema
│
└── frontend/
    └── package.json                # React dependencies
```

---

**Author:** Claude Code
**Last Updated:** Phase 1 Complete
**Status:** ✅ Ready for Phase 2 Implementation
