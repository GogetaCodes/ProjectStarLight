# AI Firewall - Deployment & Testing Guide

> **Status (April 2026):** This guide covers bringing up the code stack. The
> system will run but will not make real threat decisions until the ML training
> pipeline is executed \u2014 see [README.md](README.md) \u00a7 "Training the Models".
> `/readyz` will return 503 until trained model artifacts exist and the LLM
> manifest is signed. This is fail-closed behaviour by design.

## System Requirements

### Minimum (CPU-only mode)
- 4 CPU cores
- 8 GB RAM
- 20 GB disk space
- Docker & Docker Compose installed

### Recommended (GPU acceleration)
- 8 CPU cores
- 16 GB RAM
- 50 GB disk space
- NVIDIA GPU (2070 Super or equivalent)
- NVIDIA Driver 560+ (required by the CUDA 12.6 base image; older drivers will fail container start)
- CUDA Toolkit 12.6+ (host-side `nvidia-smi` only — the runtime ships in the container)
- Docker with NVIDIA Container Runtime

## Pre-Deployment Checklist

### On Local Machine (NVIDIA 2070 Super Host)

```bash
# 1. Verify NVIDIA driver
nvidia-smi

# Expected output:
# GPU 0: NVIDIA GeForce RTX 2070 SUPER
# Driver Version: 560+ (or newer)
# CUDA Version: 12.6 (or newer)

# 2. Verify NVIDIA Container Runtime
docker run --rm --gpus all nvidia/cuda:12.6.3-runtime-ubuntu22.04 nvidia-smi

# 3. Verify Docker Compose
docker-compose --version

# 4. Clone AI Firewall repository
git clone <repo-url> ~/ai-firewall
cd ~/ai-firewall
```

## Deployment Steps

### Step 1: Configure Environment

```bash
# Copy environment template
cp .env.example .env

# Edit .env with your settings
nano .env
```

**Key configuration for local testing:**

```bash
# GPU Configuration
GPU_ENABLED=true
CUDA_VISIBLE_DEVICES=0    # Use GPU 0

# Capture Interface (depends on your system)
# Linux: CAPTURE_INTERFACE=eth0 or enp0s3
# macOS: CAPTURE_INTERFACE=en0
# Windows: Requires WSL2 with appropriate adapter
CAPTURE_INTERFACE=eth0

# API Key (CHANGE THIS for production)
API_KEY=dev_key_insecure_change_in_production

# Database passwords (CHANGE THESE for production)
DB_PASSWORD=firewall_password_change_me
INFLUX_PASSWORD=influx_password_change_me
REDIS_PASSWORD=redis_password_change_me
```

### Step 2: Build Docker Images

```bash
# Build all images (includes GPU support layer)
docker-compose build

# Verify GPU runtime is available
docker run --rm --gpus all nvidia/cuda:12.6.3-runtime-ubuntu22.04 nvidia-smi
```

### Step 3: Start Services

```bash
# Start all containers
docker-compose up -d

# Verify all services are running
docker-compose ps

# Expected output:
# NAME                  STATUS
# ai-firewall-postgres  Up (healthy)
# ai-firewall-influxdb  Up (healthy)
# ai-firewall-redis     Up (healthy)
# ai-firewall-capture   Up
# ai-firewall-backend   Up
# ai-firewall-frontend  Up
```

### Step 4: Verify Health

```bash
# Wait 10 seconds for services to initialize, then:

# 1. Check backend health
curl http://localhost:8000/health | jq .

# 2. Check capture service logs
docker-compose logs capture-service

# 3. Test API with authentication
curl -H "X-API-Key: dev_key_insecure_change_in_production" \
     http://localhost:8000/api/v1/status/gpu | jq .

# 4. Check API documentation
open http://localhost:8000/docs

# 5. Monitor logs in real-time
docker-compose logs -f backend
```

### Step 5: Verify Packet Capture

```bash
# SSH into capture container
docker-compose exec capture-service bash

# Inside container:
# 1. List network interfaces
ip link show

# 2. Start packet capture (if not already running):
# (Already running as background service, check logs)
docker-compose logs capture-service | grep -i "packet capture"

# 3. Check Redis for captured packets
redis-cli -a redis_password_change_me XLEN capture:packets

# Expected: A number > 0 (packets captured)
```

### Step 6: Test Frontend

```bash
# Open browser to frontend
open http://localhost:3000

# Should show:
# - System Status card (Healthy)
# - GPU Status card (CUDA available, device count)
# - Link to API documentation
```

## Testing Scenarios

### Scenario 1: Verify GPU Acceleration

```bash
# Get GPU status
curl -H "X-API-Key: dev_key_insecure_change_in_production" \
     http://localhost:8000/api/v1/status/gpu | jq '.gpu_metrics'

# Expected output:
# {
#   "available": true,
#   "device_id": 0,
#   "name": "NVIDIA GeForce RTX 2070 SUPER",
#   "memory": {
#     "total_mb": 8192.0,
#     "used_mb": 1024.0,
#     "free_mb": 7168.0,
#     "utilized_percent": 12.5
#   },
#   "utilization": {
#     "gpu_percent": 15,
#     "memory_percent": 12
#   },
#   "temperature_celsius": 45,
#   "power": {
#     "draw_watts": 45.0,
#     "limit_watts": 215.0
#   },
#   "status": "Healthy",
#   "timestamp": "2026-04-26T12:00:00.000000Z"
# }
```

### Scenario 2: Verify Packet Capture

```bash
# 1. Generate network traffic (e.g., ping)
ping 8.8.8.8

# 2. Check capture statistics
curl -H "X-API-Key: dev_key_insecure_change_in_production" \
     http://localhost:8000/api/v1/capture/stats | jq .

# Expected: non-zero packet_count
```

### Scenario 3: Verify Audit Logging

```bash
# 1. Check audit log file
docker-compose exec backend cat logs/audit.log | tail -20

# 2. Verify JSON entries with:
# - timestamp
# - action (e.g., API_CALL, THREAT_DETECTED)
# - actor (e.g., api_key, capture_service)
# - result (SUCCESS/FAILURE)
```

### Scenario 4: Test CPU Fallback

```bash
# 1. Stop GPU in config (for testing):
# Edit .env: GPU_ENABLED=false
# docker-compose restart backend

# 2. Verify CPU mode:
curl -H "X-API-Key: dev_key_insecure_change_in_production" \
     http://localhost:8000/api/v1/status/gpu | jq '.cuda_available'

# Expected: false
```

## Deployment to Fresh VMs

### Windows VM (Hyper-V with GPU)

```powershell
# 1. Install WSL2 with Ubuntu 22.04
wsl --install --distribution Ubuntu-22.04

# 2. Inside WSL:
# - Install Docker Desktop for Windows with WSL2 backend
# - Enable GPU device pass-through in Docker Desktop settings

# 3. Follow deployment steps above
```

### Linux VM (KVM with vGPU)

```bash
# 1. Verify GPU passthrough
lspci | grep -i nvidia

# 2. Verify NVIDIA drivers in VM
nvidia-smi

# 3. Follow deployment steps above
```

## Performance Benchmarking

### Baseline Capture Performance

```bash
# While packet capture is running:

# 1. Monitor CPU usage
docker stats ai-firewall-capture

# 2. Monitor GPU usage
docker-compose exec backend nvidia-smi -l 1

# 3. Check packet throughput
curl -H "X-API-Key: KEY" http://localhost:8000/api/v1/capture/stats | \
  jq '.total_packets / (.timestamp | fromdateiso8601) | floor'
```

### Expected Performance (Phase 1)
- **CPU mode:** 50k-100k packets/second
- **GPU mode:** 100k-200k packets/second (with GPU acceleration in Phase 2)
- **Memory:** 500MB-2GB depending on active flows

## Troubleshooting

### Issue: GPU not detected

```bash
# 1. Verify GPU in host
nvidia-smi

# 2. Verify Docker GPU support
docker run --rm --gpus all nvidia/cuda:12.6.3-runtime-ubuntu22.04 nvidia-smi

# 3. Check backend logs
docker-compose logs backend | grep -i gpu

# 4. If GPU unavailable, system falls back to CPU automatically
```

### Issue: Capture service not capturing packets

```bash
# 1. Verify capture interface
docker-compose exec capture-service ip link show

# 2. Verify interface name matches .env CAPTURE_INTERFACE

# 3. Check capture privileges (should be inside container with CAP_NET_ADMIN)
docker-compose exec capture-service cat /proc/net/dev

# 4. Try different interface:
CAPTURE_INTERFACE=any docker-compose up capture-service

# 5. Check Scapy version in container
docker-compose exec capture-service pip show scapy
```

### Issue: Redis connection error

```bash
# 1. Verify Redis is running
docker-compose ps

# 2. Test Redis connection
docker-compose exec redis redis-cli ping

# 3. Check Redis password
docker-compose exec redis redis-cli -a redis_password_change_me ping

# 4. Verify REDIS_PASSWORD in .env matches all services
```

### Issue: Backend API returning 503

```bash
# 1. Check database connections
docker-compose logs postgres | grep -i error

# 2. Check InfluxDB
curl http://localhost:8086/health

# 3. Check Redis
docker-compose exec redis redis-cli ping

# 4. Restart backend
docker-compose restart backend
```

## Cleanup & Teardown

```bash
# Stop all services
docker-compose down

# Remove volumes (cleans databases)
docker-compose down -v

# Remove images (rebuilds on next `docker-compose up`)
docker rmi ai-firewall-backend ai-firewall-capture ai-firewall-frontend
```

## Next Steps → Phase 2

After Phase 1 validation:

1. **On local machine:** Train ML models with CICIDS2017 dataset
2. **Test GPU acceleration:** Measure inference speed (CPU vs GPU)
3. **Deploy to Linux VM:** Test multi-component system on isolated network
4. **Deploy to Windows VM:** Test capture on Windows guests
5. **Generate SBOM:** Document all dependencies for compliance

## Support & Logs

### View All Logs

```bash
# Backend logs
docker-compose logs backend

# Capture service logs
docker-compose logs capture-service

# Database logs
docker-compose logs postgres

# All logs with timestamps
docker-compose logs --timestamps
```

### Enable Debug Logging

```bash
# Edit .env
LOG_LEVEL=DEBUG

# Restart backend
docker-compose restart backend
```

### Export Logs for Analysis

```bash
# Export all logs to file
docker-compose logs > ai-firewall-logs-$(date +%Y%m%d).txt

# Export audit log only
docker-compose exec backend cat logs/audit.log > audit-$(date +%Y%m%d).jsonl
```

---

**Last updated:** April 26, 2026 (CUDA 12.6 / torch 2.5 base image; REM-016c pipeline live).
**Status:** Phase 4 complete — 5-engine ML ensemble, signature engine, DANN threat classifier, Ed25519 audit chain, per-principal API keys, and LLM narrative layer all operational.
**See also:** [REMEDIATION_LEDGER.md](docs/audit/REMEDIATION_LEDGER.md) for per-finding status; [docs/INDEX.md](docs/INDEX.md) for the topical doc index.
