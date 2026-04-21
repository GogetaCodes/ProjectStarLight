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
# Linux / macOS / WSL2:
./scripts/init-secrets.sh

# Windows (native PowerShell — Git-Bash is NOT supported, see note below):
powershell -ExecutionPolicy Bypass -File scripts\init-secrets.ps1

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

> **Windows note:** Git-Bash on Windows frequently aborts shell scripts with
> `Error: Could not fork child process` / `exit code 0xC0000142` — a well-known
> MSYS2 DLL-rebase collision, not a script bug. Use the PowerShell port
> (`scripts/init-secrets.ps1`), which produces a byte-identical `.env` + `secrets/`
> layout, or run the `.sh` version inside a WSL2 Ubuntu shell.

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

**Endpoints (current):**
- `GET /` - Service info
- `GET /healthz` - Liveness probe (no auth)
- `GET /readyz` - Readiness probe: DB + ML ensemble + signed LLM manifest (no auth)
- `GET /api/v1/status/gpu` - GPU status and metrics (requires API key)
- `GET /api/v1/capture/stats` - Capture statistics from Redis (requires API key)
- `GET /api/v1/config` - System configuration (requires API key)
- `GET /api/v1/system/version` - Version info (requires API key)
- `GET /api/v1/threats/*`, `/api/v1/ml/*`, `/api/v1/llm/*` - Phase 2 detection, explainability, and LLM narratives (requires API key)

#### 7. **Authentication Layer**
- Per-principal API keys via `API_KEYS` JSON (BF6); legacy single `API_KEY` still accepted
- X-API-Key header requirement
- HMAC-SHA256 key hashing for secure storage
- Redis-backed sliding-window rate limiter
- Audit logging of all authentication events
- Will upgrade to mTLS + OAuth 2.0 in Phase 4

#### 8. **Audit Logging (NIST AU Compliance)**
- JSON-formatted audit trail to `/var/log/aegis/audit.log`
- Hash-chained entries (`prev_hash` + `entry_hash`) with Ed25519-signed Merkle roots (BF6)
- Tamper verification: `python -m backend.utils.audit_chain --verify <log>`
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
  │  │          React 18 + Vite 5 Frontend (BF8)              │    │
  │  │   nginx-unprivileged:8080 → host :3000 (CSP/HSTS/SRI)  │    │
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
| Frontend | React 18 + Vite 5 + TypeScript 5.7 (nginx-unprivileged) |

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
   curl http://localhost:8000/healthz
   curl http://localhost:8000/readyz
   ```

5. **Check GPU status:** (use the API key emitted by `init-secrets.sh` / `init-secrets.ps1` into `.env`)
   ```bash
   curl -H "X-API-Key: $API_KEY" \
        http://localhost:8000/api/v1/status/gpu
   ```

6. **View API documentation:**
   ```
   http://localhost:8000/docs
   ```

#### Database Migrations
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

# Frontend tests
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

### What Phase 2 (BF1–BF8) closed
- **Signature-based detection** with Snort/Suricata rule parsing (Phase 4 signatures)
- **ML ensemble** (Isolation Forest + XGBoost + CNN-LSTM) eager-loaded in lifespan (BF5)
- **GPU-accelerated inference** via PyTorch + CUDA 12.2
- **Explainability** (SHAP, attention maps) — see [PHASE_3_EXPLAINABILITY.md](PHASE_3_EXPLAINABILITY.md)
- **LLM narrative layer** with prompt-guard, JSON-schema output, Ed25519 manifest verify (BF7)
- **Supply chain**: SPDX + CycloneDX SBOMs (syft), cosign keyless sign, SLSA v1 provenance (BF6)
- **Frontend** rebuilt on Vite 5 + nginx-unprivileged:8080 with full CSP/HSTS/COOP/CORP (BF8)

### DoD SSDLC Compliance Notes

- ✅ Tamper-evident audit logging (NIST AU-2, AU-3, AU-10, AU-12) — hash chain + Ed25519 Merkle root
- ✅ Per-principal API-key authentication + rate limiting (mTLS upgrade planned for Phase 4)
- ✅ RFC 7807 Problem+JSON error envelope — no stack traces or internal paths leaked (BF4)
- ✅ Input validation framework (Pydantic v2)
- ✅ Cryptographic signing for secrets and LLM manifest (Ed25519)
- ✅ SBOM generation (SPDX + CycloneDX via syft) and SLSA v1 provenance (BF6)
- ✅ Frontend hardening — CSP, HSTS, COOP/CORP, SRI, non-root UID 101 (BF8)
- ⏳ Full STIG hardening (Phase 6)
- ⏳ Comprehensive DAST / fuzzing sweep (Phase 6)

### Files Generated in Phase 1

```
ai-firewall/
├── docker-compose.yml              # Multi-service orchestration
├── Dockerfile.backend              # FastAPI backend (GPU-enabled)
├── Dockerfile.capture              # Packet capture service
├── frontend/Dockerfile             # Vite 5 build → nginx-unprivileged:8080 (BF8)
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

**Last Updated:** Phase 2 (BF1–BF8) Complete
**Status:** ✅ SBIR Phase II hardening closed; ready for Phase 4 mTLS + Phase 6 STIG
