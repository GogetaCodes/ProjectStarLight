# AI Firewall (Aegis) — Build & Deployment Guide

**Current Status:** Code-complete, security-hardened. ML models not trained. LLM integration in fallback mode.
**TRL:** 4–5. See [README.md](README.md) for the honest state assessment and the training steps required before the system can make threat decisions.

## Phase 2 Hardening Addendum (BF1 → BF8)

This guide was authored during Phase 1. Phase 2 remediation (BF1 → BF8, see
[FINDINGS_LEDGER.md](docs/audit/FINDINGS_LEDGER.md)) has changed several build-time and
runtime details, and the subsequent SBIR Phase II code-remediation loop (27 / 27
findings dispositioned) layered on additional security controls. **Read this section
before the rest of the document.** Anywhere the legacy guide conflicts with the
notes here, the hardening notes win.

### What changed

| Area                | Phase 1 guide says                                 | Phase 2 (BF1–BF8) reality                                                                                |
|---------------------|----------------------------------------------------|----------------------------------------------------------------------------------------------------------|
| Frontend tooling    | Create React App (`react-scripts 5`)               | **Vite 5.4** (`frontend/package.json`, `frontend/vite.config.ts`). Requires Node 20+.                     |
| Frontend runtime    | `serve -s build -l 3000` (root node container)     | **`nginxinc/nginx-unprivileged:1.27-alpine`** on port **8080** (non-root UID 101, `frontend/nginx.conf`). |
| API URL in bundle   | `REACT_APP_API_URL` baked at build time            | `REACT_APP_*` strings are purged. Runtime `/config.json` served by nginx; bundle is grep-clean.           |
| Frontend health     | `GET /` on :3000                                   | `GET /healthz` on :8080 inside container (host port 3000 via compose mapping).                           |
| Backend health      | `GET /health` (legacy)                             | `GET /healthz` (liveness, no auth) + `GET /readyz` (ML + manifest + DB ready).                           |
| API authentication  | Single `API_KEY` env var                           | `API_KEYS` JSON (per-principal) + Redis-backed sliding-window rate limiter; legacy `API_KEY` still works. |
| Audit log path      | `/tmp/audit.log`                                   | `/var/log/aegis/audit.log`; every event now carries `prev_hash` + `entry_hash` + Ed25519 Merkle root.    |
| LLM weights         | Pulled ad hoc                                      | `scripts/pull_model.py` signs a manifest; backend verifies with Ed25519 at lifespan start.               |
| Default secrets     | Hard-coded in `.env.example`                       | **`scripts/init-secrets.sh`** generates DB / signing keys / API keys and emits a `.env` + `secrets/`.    |
| CI supply chain     | Not defined                                        | SPDX + CycloneDX SBOMs via syft, cosign keyless sign (OIDC), SLSA v1 provenance attestation.             |

### Hardened bootstrap (replaces the Phase 1 "Quick Start")

```bash
# One-time: generate DB + API + Ed25519 signing keys, write .env and secrets/
# Linux / macOS / WSL:
./scripts/init-secrets.sh

# Windows (native PowerShell — use this instead of Git-Bash, see note below):
powershell -ExecutionPolicy Bypass -File scripts\init-secrets.ps1
```

> **Windows note:** Git-Bash on Windows frequently fails to run shell scripts with
> `Error: Could not fork child process` / `exit code 0xC0000142`. This is a
> well-known MSYS/Cygwin DLL-rebase issue, not a bug in the script. Use the
> PowerShell port (`scripts/init-secrets.ps1`) instead — it produces byte-identical
> `.secrets/` output and is the supported path on Windows hosts. Alternatively,
> run the `.sh` version from inside a WSL2 Ubuntu shell.

```bash

# Build all services (buildx multi-stage; Node 20 + nginx-unprivileged for frontend)
docker compose build

# Launch — dev / cross-platform (bridge networking, Docker Desktop-safe)
docker compose up -d

# Launch — Phase 3 production mode (Linux host ONLY; adds host-net capture)
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d

# Liveness + readiness
curl http://localhost:8000/healthz        # backend (no auth)
curl http://localhost:8000/readyz         # backend + ML + LLM manifest + DB
curl -I http://localhost:3000/healthz     # frontend nginx → 200 "ok"

# Verify security headers on the frontend (gate 19)
curl -sI http://localhost:3000/ | grep -iE 'content-security|strict-transport|x-frame|x-content|referrer|permissions|coop|corp'

# Verify the production bundle contains zero REACT_APP_* strings (gate 18)
docker run --rm aegis-frontend sh -c \
  "grep -rE 'REACT_APP_|process\\.env\\.REACT_APP' /usr/share/nginx/html || echo CLEAN"
# Expect: CLEAN
```

### Frontend configuration at runtime (no rebuild required)

The API base URL is resolved at page-load time from `/config.json` so one image
ships everywhere. To point the dashboard at a non-default backend:

```bash
# Override /config.json at deploy time (bind-mount, no rebuild)
echo '{"api_base":"https://api.example.mil/api/v1"}' > /srv/aegis/config.json
docker run -d --name aegis-frontend \
  -p 3000:8080 \
  -v /srv/aegis/config.json:/usr/share/nginx/html/config.json:ro \
  aegis-frontend:latest
```

The operator enters the API key via the Settings page — it is stored in
`localStorage` only, never baked into the bundle, never written to env vars.

### ML model training (CICIDS2017)

The 5-engine ensemble is trained offline against the CICIDS2017 corpus and the
resulting artifacts (`anomaly_detector.joblib`, `threat_classifier.joblib`,
`payload_analyzer.pt`, scalers, class index, model manifest) are written to the
`model_cache` named volume mounted at `/var/lib/aegis/models`. The backend
lifespan handler eager-loads them and fail-closes `/readyz` if any artifact or
the Ed25519 manifest signature is missing/invalid.

```bash
# 1. Stage the eight CICIDS2017 CSVs into the backend container
#    (source: https://www.unb.ca/cic/datasets/ids-2017.html — MachineLearningCVE/)
docker cp MachineLearningCVE/. aegis-backend:/tmp/cicids/

# 2. Merge + class-balance (caps BENIGN at 25k, keeps all attack rows)
docker exec aegis-backend python /app/_merge_cicids.py
# → writes /var/lib/aegis/models/_cicids2017_merged.csv

# 3. Train the ensemble (Isolation Forest + Autoencoder + XGBoost + CNN-BiLSTM)
docker exec aegis-backend python -m ml.train_models \
    --data-dir /tmp/cicids \
    --output-dir /var/lib/aegis/models \
    --max-rows 60000

# 4. Evaluate (confusion matrix, per-class P/R/F1, ROC-AUC)
docker exec aegis-backend python /app/_eval_classifier.py

# 5. Sign the model manifest and restart so lifespan picks up new weights
docker exec aegis-backend python -m backend.llm.manifest --sign \
    /var/lib/aegis/models/model_manifest.json \
    --key /run/secrets/llm_manifest_signing_key
docker compose restart backend
curl http://localhost:8000/readyz   # expect {"status":"ready", ...}
```

Resumable training (`scripts/_train_resume.py`) picks up from checkpoints in the
model_cache volume, so killing the container mid-epoch is safe. `TRAIN_MAX_ROWS`
and `LOG_LEVEL` environment variables are honoured for constrained dev hosts.

### Supply-chain & audit validation (gate 22 / 25)

```bash
# SBOMs emitted by CI, but can be regenerated locally:
syft docker:aegis-backend   -o spdx-json > backend.sbom.spdx.json
syft docker:aegis-frontend  -o cyclonedx-json > frontend.sbom.cdx.json

# Verify the LLM manifest Ed25519 signature (same check the backend runs on startup)
python -m backend.llm.manifest --verify secrets/llm_manifest.json \
       --pubkey secrets/llm_manifest_signing_key.pub

# Verify an audit chain segment (tamper detection)
python -m backend.utils.audit_chain --verify /var/log/aegis/audit.log
```

### Python / Node prerequisites for local development

| Tool                | Version          | Notes                                                                 |
|---------------------|------------------|-----------------------------------------------------------------------|
| Python              | 3.11             | `pyproject.toml` pins the floor. Install `requirements.txt` in venv.  |
| Node.js             | **20 LTS**       | Required by Vite 5 + TypeScript 5.7 (`tsconfig.json` target ES2022).  |
| Docker Engine       | 24+              | Needed for BuildKit cache mounts used by `frontend/Dockerfile`.       |
| `pysonar`           | latest           | Mandatory before every commit during batch-fix windows.               |
| `cosign`, `syft`    | latest           | Supply-chain attestation (CI uses these; local dev optional).         |

---

## Professional Build Instructions

### System Requirements Validation

Before building, verify your environment meets these requirements:

#### Host System (for testing/benchmarking)
```bash
# Hardware
- CPU: 8+ cores (Intel i7/i9 or AMD Ryzen 7/9)
- RAM: 16+ GB
- GPU: NVIDIA RTX 2070 or better (for benchmarking)
- Storage: 50+ GB SSD (for models, datasets, Docker images)

# Software
- OS: Windows 11 Professional/Enterprise (for Hyper-V)
      Ubuntu 22.04 LTS or CentOS Stream 9 (native Linux)
- Docker: 20.10+ with Docker Compose 2.0+
- NVIDIA Driver: 560+ (required by the CUDA 12.6 base image; older drivers will fail container start)
- CUDA Toolkit: 12.6+ (only needed on the host for nvidia-smi / debugging; the runtime ships in the container)
- cuDNN: bundled with the torch 2.5 wheels (cuDNN 9); no host install required
- Python: 3.11 (installed via Docker, not required on host)
- Git: 2.30+
```

#### Validate Prerequisites

```bash
# Check Docker installation
docker --version
docker-compose --version

# Check GPU availability (if applicable)
nvidia-smi

# Check NVIDIA Container Runtime (if GPU available)
docker run --rm --gpus all nvidia/cuda:12.6.3-base-ubuntu22.04 nvidia-smi
```

---

## Building on Windows with WSL

The AI Firewall stack requires Linux kernel features (raw sockets, eBPF, `libpcap`) that are not natively available on Windows. The recommended approach is **WSL2 (Windows Subsystem for Linux 2)** combined with **Docker Desktop** configured to use the WSL2 backend.

### Prerequisites

| Requirement | Version | Notes |
|-------------|---------|-------|
| Windows 10 | 21H2+ (Build 19044+) | or Windows 11 |
| WSL2 kernel | 5.15+ | Updated via `wsl --update` |
| Docker Desktop | 4.20+ | WSL2 backend enabled |
| NVIDIA Driver (GPU) | 560+ | Windows-side only — do NOT install in WSL. Required by the CUDA 12.6 base image. |
| Git for Windows | 2.30+ | Optional; Git inside WSL is preferred |

> **Note:** Do not install the NVIDIA CUDA toolkit inside WSL manually. Docker Desktop with the NVIDIA Container Toolkit handles GPU passthrough automatically once the Windows driver is installed.

---

### Step 1 (Windows): Install and Configure WSL2

Open **PowerShell as Administrator**:

```powershell
# Install WSL2 with Ubuntu 22.04 (recommended distro)
wsl --install --distribution Ubuntu-22.04

# If WSL was already installed, ensure it is on version 2
wsl --set-default-version 2
wsl --set-version Ubuntu-22.04 2

# Update the WSL2 kernel to the latest version
wsl --update

# Verify WSL version
wsl --list --verbose
# Expect: Ubuntu-22.04  Running  2
```

After installation, launch Ubuntu from the Start menu and complete the initial user setup (username + password).

---

### Step 2 (Windows): Install Docker Desktop with WSL2 Backend

1. Download Docker Desktop from [https://www.docker.com/products/docker-desktop/](https://www.docker.com/products/docker-desktop/)
2. During installation, ensure **"Use WSL 2 instead of Hyper-V"** is selected.
3. After installation, open Docker Desktop → **Settings → Resources → WSL Integration** and enable it for your `Ubuntu-22.04` distro.
4. Apply & Restart.

Verify inside WSL:

```bash
# Open your WSL terminal (Ubuntu-22.04)
docker --version
docker compose version
# Both commands should work without sudo
```

If `docker` is not found, add your WSL user to the `docker` group:

```bash
sudo usermod -aG docker $USER
# Restart the WSL session: exit, then reopen
```

---

### Step 3 (Windows + GPU): Enable NVIDIA GPU Passthrough

This only applies if you have an NVIDIA GPU and want `GPU_ENABLED=true`.

1. Install the latest **NVIDIA Game Ready or Studio Driver** on Windows (not inside WSL).
2. Confirm the Windows driver exposes the WSL2 bridge:
   ```powershell
   # In PowerShell
   nvidia-smi
   # Should report your GPU
   ```
3. Inside WSL, install the NVIDIA Container Toolkit:
   ```bash
   # Inside Ubuntu-22.04 WSL terminal
   distribution=$(. /etc/os-release; echo $ID$VERSION_ID)
   curl -fsSL https://nvidia.github.io/libnvidia-container/gpgkey \
     | sudo gpg --dearmor -o /usr/share/keyrings/nvidia-container-toolkit-keyring.gpg
   curl -s -L https://nvidia.github.io/libnvidia-container/stable/deb/nvidia-container-toolkit.list \
     | sed 's#deb https://#deb [signed-by=/usr/share/keyrings/nvidia-container-toolkit-keyring.gpg] https://#g' \
     | sudo tee /etc/apt/sources.list.d/nvidia-container-toolkit.list
   sudo apt-get update && sudo apt-get install -y nvidia-container-toolkit
   ```
4. Restart Docker Desktop, then validate:
   ```bash
   # Inside WSL
   docker run --rm --gpus all nvidia/cuda:12.2-base nvidia-smi
   # Expect: GPU listed with driver version
   ```

---

### Step 4 (WSL): Clone the Repository

All subsequent build steps run **inside the WSL terminal**, not in PowerShell.

```bash
# Inside Ubuntu-22.04 WSL terminal
# Clone into the Linux filesystem (NOT /mnt/c/) for best performance
cd ~
git clone <repo-url> ai-firewall
cd ai-firewall

# Copy and edit environment file
cp .env.example .env
nano .env
```

> **Performance warning:** Do not clone into `/mnt/c/` (Windows filesystem). WSL2 I/O across the 9P filesystem boundary is slow and can cause Docker bind-mount issues. Use the native Linux filesystem (e.g., `~/ai-firewall`).

---

### Step 5 (WSL): Find the Correct Capture Interface

WSL2 creates a virtual network adapter. The interface name visible inside WSL is typically `eth0`.

```bash
# Inside WSL — list interfaces
ip link show

# Find the default route interface
ip route | grep default
# Example output: default via 172.28.240.1 dev eth0 ...
# → use eth0 in .env
```

Set `CAPTURE_INTERFACE=eth0` (or whichever interface appears above) in your `.env` file.

> **Note:** In WSL2, `eth0` bridges to the Windows vEthernet adapter. Packet capture here captures traffic to/from the WSL2 environment. To capture Windows host traffic, consider running the stack in a Linux VM with a mirrored/SPAN interface instead.

---

### Step 6 (WSL): Build and Run

Follow the standard build steps from the [Build Process](#build-process) section below, running all commands inside the WSL terminal:

```bash
# Build all services
docker compose build --progress=plain

# Start services
docker compose up -d

# Verify
docker compose ps
curl http://localhost:8000/health
```

The frontend will be accessible from your Windows browser at `http://localhost:3000`
(the nginx-unprivileged container listens on 8080 internally; `docker-compose.yml`
maps host `127.0.0.1:3000 → container 8080`).

---

### WSL-Specific Troubleshooting

| Symptom | Cause | Resolution |
|---------|-------|-----------|
| `docker: command not found` in WSL | Docker Desktop WSL integration not enabled | Settings → Resources → WSL Integration → enable Ubuntu-22.04 |
| 0 packets captured | Capture interface wrong or missing privileges | Verify `CAPTURE_INTERFACE` with `ip link show`; containers need `NET_ADMIN` capability (already set in `docker-compose.yml`) |
| GPU not visible inside container | Windows driver too old or Container Toolkit missing | Update Windows NVIDIA driver; reinstall `nvidia-container-toolkit` in WSL |
| Very slow build / disk I/O | Repo cloned on `/mnt/c/` | Move repo to `~/` (Linux filesystem) |
| Port already in use | Windows app using port 8000/3000 | Change port mapping in `docker-compose.yml` or stop the conflicting Windows app |
| `WSL 2 requires an update` error | WSL kernel outdated | Run `wsl --update` in PowerShell as Administrator |

---

## Build Process

### Step 1: Environment Setup

```bash
# Clone repository
cd ~/workspace
git clone <repo-url> ai-firewall
cd ai-firewall

# Create environment file
cp .env.example .env

# Edit .env for your environment
nano .env  # or vi, code, etc.

# CRITICAL: Review these settings in .env
```

**Required .env Parameters for Build:**

```ini
# GPU Configuration (CRITICAL)
GPU_ENABLED=true                    # false for CPU-only testing
CUDA_VISIBLE_DEVICES=0              # GPU device ID to use
GPU_DEVICE_ID=0                     # Matching device ID

# Network Capture Interface (CRITICAL)
CAPTURE_INTERFACE=eth0              # Linux: ip route | grep default
                                    # macOS: ifconfig (look for en0, en1)
                                    # Windows (WSL2): ip route | grep 0.0.0.0

# Database Credentials (CHANGE for production)
DB_PASSWORD=firewall_password_change_me
INFLUX_PASSWORD=influx_password_change_me
REDIS_PASSWORD=redis_password_change_me

# API Security (CHANGE for production)
API_KEY=dev_key_insecure_change_in_production

# Logging
LOG_LEVEL=INFO                      # DEBUG for development, INFO for production
```

### Step 2: Determine Capture Interface

This is critical for packet capture to function:

**Linux/WSL2:**
```bash
# List all interfaces
ip link show

# Find default interface
ip route | grep default

# Use that interface name in .env
# Example: eth0, wlan0, enp0s3, etc.
```

**macOS:**
```bash
# List interfaces
ifconfig

# Common interfaces: en0 (Ethernet), en1 (WiFi)
# Use in .env
```

**Windows (native - not supported in Phase 1):**
- Phase 1 requires Linux-based system or WSL2
- npcap/WinPcap support coming in Phase 2

### Step 3: Build Docker Images

```bash
# Build all services (backend, capture, frontend)
docker-compose build --progress=plain

# Verify images were created
docker images | grep ai-firewall

# Expected outputs:
# ai-firewall-backend:latest
# ai-firewall-capture:latest
# ai-firewall-frontend:latest
```

#### Build Troubleshooting

**Issue:** Build fails with "CUDA not found"
```bash
# Solution: Verify NVIDIA Container Runtime
docker info | grep nvidia

# If missing, install:
# Ubuntu: https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/install-guide.html
distribution=$(. /etc/os-release;echo $ID$VERSION_ID) \
   && curl -fsSL https://nvidia.github.io/libnvidia-container/gpgkey | sudo gpg --dearmor -o /usr/share/keyrings/nvidia-container-toolkit-keyring.gpg \
   && curl -s -L https://nvidia.github.io/libnvidia-container/stable/deb/nvidia-container-toolkit.list | \
     sed 's#deb https://#deb [signed-by=/usr/share/keyrings/nvidia-container-toolkit-keyring.gpg] https://#g' | \
     sudo tee /etc/apt/sources.list.d/nvidia-container-toolkit.list
sudo apt-get update && sudo apt-get install -y nvidia-container-toolkit
sudo systemctl restart docker
```

**Issue:** Build fails in capture service (Scapy/libpcap)
```bash
# Solution: Ensure libpcap-dev in base image
# This is handled in Dockerfile.capture, but verify:
docker build -f Dockerfile.capture -t ai-firewall-capture . --progress=plain
```

**Issue:** Frontend build fails
```bash
# Phase 2 (BF8): frontend is Vite 5 on Node 20. `npm run build` invokes
# `tsc --noEmit && vite build`. A failed type-check stops the build before
# Vite runs. Validate in one shot via Docker (no local Node needed):
docker build -t aegis-frontend:test ./frontend

# Or locally with Node 20+:
cd frontend && npm ci && npm run build
# Output: dist/ with content-hashed assets, dist/config.json (runtime API base).
```

### Step 4: Runtime Questions & Validation

These questions guide your deployment strategy:

#### Q1: GPU or CPU Mode?

**Decision Impact:**
- **GPU:** Better performance (2-15× faster inference), higher power consumption
- **CPU:** Sufficient for Phase 1 capture, no special hardware required

```bash
# To run in GPU mode:
GPU_ENABLED=true
docker-compose up -d

# To run in CPU mode:
GPU_ENABLED=false
docker-compose up -d

# Verify mode at runtime:
curl -H "X-API-Key: dev_key_insecure_change_in_production" \
     http://localhost:8000/api/v1/status/gpu | jq '.cuda_available'
```

**Recommendation:**
- Host (2070 Super): GPU mode for benchmarking
- Test VMs: CPU mode (unless GPU passthrough configured)

---

#### Q2: Packet Capture Interface Selection

**Decision Impact:**
- Wrong interface: No packets captured
- Multiple interfaces: Choose monitoring span port or mirror traffic

```bash
# Current capture interface
grep CAPTURE_INTERFACE .env

# To verify correct choice:
docker-compose exec capture-service tcpdump -i <interface> -c 10

# Expected: See network traffic
```

**Scenarios:**

| Scenario | Interface | Note |
|----------|-----------|------|
| **Host monitoring** | Any active NIC (eth0, wlan0, en0) | Captures traffic from that NIC |
| **Hypervisor bridge** | br0 or vnet0 | Captures traffic between VMs |
| **TAP/SPAN port** | mirror0 or dedicated tap | Pre-mirrored traffic from switch |
| **localhost only** | lo or 127.0.0.1 | Only for testing, very limited |
| **All traffic** | any (if supported) | High overhead, not recommended |

**Recommendation:**
- Local testing: Use your primary NIC (auto-detect with `ip route`)
- Lab deployment: Use SPAN port from network switch (no performance impact)

---

#### Q3: Persistence & Data Strategy

**Decision Impact:**
- Persistent volumes: Data survives container restarts
- Ephemeral: Clean slate on every restart

```bash
# Persistent deployment (production-like):
docker-compose up -d
# Data persists in postgres_data/, influxdb_data/, redis_data/

# Ephemeral deployment (testing):
docker-compose up -d
docker-compose down -v  # Remove volumes on shutdown
```

**Recommendation:**
- Local testing: Ephemeral (faster reset cycles)
- Integration testing: Persistent (see behavior across restarts)
- Production: Persistent + backups (see Phase 6)

---

#### Q4: Authentication Strategy

**Decision Impact:**
- Simple API key: Easier for Phase 1 testing, not production-safe
- mTLS: Production-ready but complex setup

```bash
# Phase 1: Simple API key
API_KEY=dev_key_insecure_change_in_production

curl -H "X-API-Key: dev_key_insecure_change_in_production" \
     http://localhost:8000/api/v1/capture/stats

# Phase 4: mTLS + key rotation
# (Implemented during security hardening phase)
```

**Recommendation:**
- Phase 1/2/3: Use simple API key (change defaults)
- Phase 4 hardening: Upgrade to mTLS + certificate pinning

---

#### Q5: Logging & Observability

**Decision Impact:**
- INFO: Normal operation, reasonable log volume
- DEBUG: Verbose, helps troubleshooting, high volume

```bash
# Development/debugging:
LOG_LEVEL=DEBUG

# Production:
LOG_LEVEL=INFO

# Verify in logs:
docker-compose logs backend | grep "Log level\|loglevel"
```

**Recommendation:**
- Phase 1: DEBUG (understand system behavior)
- Phase 2+: INFO (after stable, switch to DEBUG only when investigating)

---

## Runtime Validation Checklist

After `docker-compose up -d`, validate:

### Connectivity Tests

```bash
# 1. All services healthy
docker-compose ps
# Expect: All "Up" status

# 2. Backend reachable
curl http://localhost:8000/health
# Expect: 200 OK with status: "healthy"

# 3. Frontend accessible
curl http://localhost:3000/
# Expect: 200 OK with HTML content

# 4. Database connectivity
docker-compose exec postgres psql -U firewall_user -d aifirewall -c "SELECT 1;"
# Expect: Output "1" (successful query)

# 5. Redis connectivity
docker-compose exec redis redis-cli -a $(grep REDIS_PASSWORD .env | cut -d= -f2) ping
# Expect: PONG
```

### Capture Validation

```bash
# 1. Verify capture service is running
docker-compose logs capture-service | tail -20
# Expect: "Packet capture on interface: ..." messages

# 2. Generate traffic for capture
ping 8.8.8.8 &
sleep 3
kill %1

# 3. Check captured packets
curl -H "X-API-Key: dev_key_insecure_change_in_production" \
     http://localhost:8000/api/v1/capture/stats | jq '.packet_count'
# Expect: Non-zero number

# 4. Verify Redis streams
docker-compose exec redis redis-cli XLEN capture:packets
# Expect: Non-zero number
```

### GPU Validation (if GPU enabled)

```bash
# 1. Verify GPU detection
curl -H "X-API-Key: dev_key_insecure_change_in_production" \
     http://localhost:8000/api/v1/status/gpu | jq '.cuda_available'
# Expect: true

# 2. Check GPU metrics
curl -H "X-API-Key: dev_key_insecure_change_in_production" \
     http://localhost:8000/api/v1/status/gpu | jq '.gpu_metrics'
# Expect: GPU device info with utilization, memory, temperature

# 3. Monitor GPU during traffic generation
nvidia-smi -l 1
# In another terminal:
ping 8.8.8.8 -f  # Flood ping
# Expect: GPU utilization increases (Phase 2+)
```

### Performance Baseline

```bash
# Baseline metric collection
curl -H "X-API-Key: dev_key_insecure_change_in_production" \
     http://localhost:8000/api/v1/capture/stats > baseline.json

jq . baseline.json
# Expect: See packet_count, flow_count, bytes_processed

# Wait 60 seconds with traffic
ping 8.8.8.8 -f &
sleep 60
kill %1

# Check growth
curl -H "X-API-Key: dev_key_insecure_change_in_production" \
     http://localhost:8000/api/v1/capture/stats > after.json

# Calculate throughput
jq '.total_packets' baseline.json after.json  # Should show increase

# Phase 1 baseline (on NVIDIA 2070 Super):
# - Packet capture: 50k-100k pps
# - Memory: 500MB-1GB
# - CPU: 20-40% (single core)
# - GPU: ~5% (idle in Phase 1, no ML yet)
```

---

## Deployment Targets & Considerations

### Local Machine (Benchmarking)
- **Pros:** Full GPU access, fast iteration, real hardware
- **Cons:** Not isolated, affects host performance
- **Recommendation:** Use for Phase 1-3 development

```bash
docker-compose up -d
# Monitor real-time:
watch -n 1 'docker stats ai-firewall-backend'
```

### Linux VM (XenServer, KVM, Hyper-V)
- **Pros:** Isolated, realistic deployment, multiple VMs for testing
- **Cons:** Requires hypervisor setup, GPU passthrough optional
- **Recommendation:** Use for integration testing, QA

```bash
# On hypervisor host:
virt-install ... --graphics none --serial pty input=pty output=pty

# Inside VM:
# - Install Ubuntu 22.04 minimal
# - Install Docker
# - Clone ai-firewall repo
# - Follow build steps above
```

### Windows VM (Hyper-V)
- **Pros:** Can test on same hardware as expected deployment
- **Cons:** WSL2 adds complexity, no native Docker
- **Recommendation:** Phase 2+ (after capture stabilized)

```bash
# In Windows VM:
wsl --install --distribution Ubuntu-22.04
# Inside WSL:
# - Follow Linux build steps
# - Docker Desktop for Windows with WSL2 backend enabled
```

---

## Troubleshooting Matrix

| Symptom | Cause | Resolution |
|---------|-------|-----------|
| 0 packets captured | Wrong interface | Verify CAPTURE_INTERFACE with `ip link show` |
| "Cannot connect to Redis" | Redis not running/password wrong | `docker-compose logs redis`, check REDIS_PASSWORD |
| GPU not detected | NVIDIA runtime missing | Install nvidia-container-toolkit |
| High latency (>100ms) | CPU oversubscribed | Reduce LOG_LEVEL to INFO, disable DEBUG |
| Frontend blank page | API not reachable | Check backend logs, verify firewall |
| Database migration error | Schema not initialized | `alembic upgrade head` (Phase 2+) |

---

## Security Considerations (Phase 1)

- ⚠️ **API Key is plaintext in .env** — Keep out of version control, use secrets manager in production
- ⚠️ **Database passwords default** — Change all default passwords before any network exposure
- ⚠️ **Audit logs readable by all containers** — Restrict file permissions in production
- ✅ **JSON audit trail** — Already structured for SIEM ingestion

---

## Next Steps

Phase 1 \u2192 Phase 4 are complete and the SBIR Phase II code-remediation loop has
closed all 5 Critical / 13 High / 10 Medium findings (see
[FINAL_CERTIFICATION.md](docs/audit/FINAL_CERTIFICATION.md)). Remaining work:

1. **Phase 4 extension** \u2014 mTLS + OAuth 2.0 client-cert pinning on the API boundary.
2. **Phase 5 dashboard polish** \u2014 live flow graph, SHAP waterfall panel, signature-rule\n   editor (tracked in [PHASE_3_EXPLAINABILITY.md](docs/phases/PHASE_3_EXPLAINABILITY.md)).\n3. **Phase 6 STIG hardening** \u2014 DISA STIG baseline, DAST / fuzzing sweep, FIPS 140-3\n   validated crypto modules, SCAP scan integration.\n4. **Operational telemetry** \u2014 OpenTelemetry traces \u2192 SIEM, drift-monitor alerting\n   on the Z-score ensemble score channel.\n\nReference docs:\n- [PHASE_2_ML_GUIDE.md](docs/phases/PHASE_2_ML_GUIDE.md) \u2014 ML model specs + training procedures\n- [PHASE_3_EXPLAINABILITY.md](docs/phases/PHASE_3_EXPLAINABILITY.md) \u2014 SHAP + attention pipeline\n- [PHASE_4_SIGNATURES.md](docs/phases/PHASE_4_SIGNATURES.md) \u2014 Snort / YARA rule ingestion\n- [DEPLOYMENT.md](DEPLOYMENT.md) \u2014 production compose overlays and secrets handling\n- [PERFORMANCE_IMPACT_LEDGER.md](docs/audit/PERFORMANCE_IMPACT_LEDGER.md) \u2014 per-fix latency deltas
