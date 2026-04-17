"""
FastAPI backend for AI Firewall.
Main application entry point with API endpoints.
"""
import logging
import os
import time
import threading
from typing import Dict, Any, Optional
from datetime import datetime
from contextlib import asynccontextmanager

from fastapi import FastAPI, Depends, HTTPException, status, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from config import settings, gpu_manager, validate_required_settings
from utils.gpu_monitor import get_gpu_monitor, shutdown_gpu_monitor
from utils.audit_logging import log_api_call, log_audit_event
from api.auth import verify_api_key_header
from api import explainability_routes
from api import signature_routes
from api import flow_routes
from api import threat_intel_routes
from api import ml_routes
from ml.explainability_engine import ExplainabilityEngine
from ml.narrative_generator import NarrativeGenerator
from signatures.engine import SignatureEngine

# Configure logging
logging.basicConfig(
    level=getattr(logging, settings.LOG_LEVEL),
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# ============================================================================
# Phase 3: Explainability Engine and Narrative Generator
# ============================================================================

# Initialize singletons for explainability and narrative generation
explainability_engine = ExplainabilityEngine()
narrative_generator = NarrativeGenerator()

# ============================================================================
# Phase 4: Signature Detection Engine
# ============================================================================

# Initialize signature engine for rule-based threat detection
signature_engine = SignatureEngine()

# Will be populated when models are loaded
_models_loaded = False


# ============================================================================
# Lifespan management
# ============================================================================

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application startup and shutdown."""
    # Startup — validate required configuration
    validate_required_settings()
    logger.info("AI Firewall backend starting...")
    gpu_status = gpu_manager.get_status()
    logger.info(f"GPU Manager Status: {gpu_status}")

    log_audit_event(
        action="BACKEND_STARTED",
        actor="backend_service",
        resource="api",
        result="SUCCESS",
        details=gpu_status
    )

    yield

    # Shutdown
    logger.info("AI Firewall backend shutting down...")
    shutdown_gpu_monitor()

    log_audit_event(
        action="BACKEND_STOPPED",
        actor="backend_service",
        resource="api",
        result="SUCCESS"
    )


# ============================================================================
# FastAPI Application
# ============================================================================

app = FastAPI(
    title="AI Firewall Backend",
    description="Production-grade AI-powered network firewall for DoD",
    version="0.1.0-phase1",
    lifespan=lifespan
)

# CORS middleware — restrict to configured origins
_cors_origins_raw = os.environ.get("CORS_ALLOWED_ORIGINS", "http://localhost:3000")
CORS_ALLOWED_ORIGINS = [o.strip() for o in _cors_origins_raw.split(",") if o.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Content-Type", "X-API-Key", "Authorization"],
)

# Request body size limit (default 10 MB)
MAX_REQUEST_BODY_BYTES = int(os.environ.get("MAX_REQUEST_BODY_BYTES", str(10 * 1024 * 1024)))

# ============================================================================
# Register API Routes (Phase 3+)
# ============================================================================

# Register explainability routes
app.include_router(explainability_routes.router)
explainability_routes.set_explainability_engine(explainability_engine)

# Register signature detection routes (Phase 4+)
app.include_router(signature_routes.router)
signature_routes.set_signature_engine(signature_engine)

# Register flow analysis routes
app.include_router(flow_routes.router)

# Register threat intelligence routes
app.include_router(threat_intel_routes.router)

# Register ML model routes (scoring, embeddings)
app.include_router(ml_routes.router)


# ============================================================================
# Request/Response Models
# ============================================================================

class HealthCheckResponse(BaseModel):
    """Health check response."""
    status: str
    timestamp: str
    version: str
    gpu_status: Dict[str, Any]


class GPUStatusResponse(BaseModel):
    """GPU status response."""
    cuda_available: bool
    device_count: int
    devices: list
    current_device: str
    gpu_info: Dict[int, Dict[str, Any]]
    gpu_metrics: Optional[Dict[str, Any]] = None


class CaptureStatsResponse(BaseModel):
    """Capture statistics response."""
    packet_count: int
    flow_count: int
    active_flows: int
    total_bytes: int
    total_packets: int
    timestamp: str


class APIErrorResponse(BaseModel):
    """Standard error response."""
    error: str
    detail: str
    timestamp: str


# ============================================================================
# Rate Limiter (in-memory, per-IP)
# ============================================================================

class _RateLimiter:
    """Token-bucket rate limiter per client IP."""

    def __init__(self, requests_per_minute: int = 60):
        self._rpm = requests_per_minute
        self._lock = threading.Lock()
        self._buckets: Dict[str, list] = {}  # ip -> [timestamps]

    def is_allowed(self, client_ip: str) -> bool:
        now = time.monotonic()
        window = 60.0  # 1 minute
        with self._lock:
            bucket = self._buckets.setdefault(client_ip, [])
            # Prune old entries
            bucket[:] = [t for t in bucket if now - t < window]
            if len(bucket) >= self._rpm:
                return False
            bucket.append(now)
            return True


_rate_limiter = _RateLimiter(
    requests_per_minute=int(os.environ.get("RATE_LIMIT_RPM", "120"))
)

# ============================================================================
# Middleware for audit logging
# ============================================================================

@app.middleware("http")
async def audit_middleware(request: Request, call_next):
    """Log all API calls for audit trail with rate limiting."""
    try:
        # Skip logging and rate limiting for health checks
        if request.url.path in ["/health", "/docs", "/openapi.json"]:
            return await call_next(request)

        # Rate limiting
        client_ip = request.client.host if request.client else "unknown"
        if not _rate_limiter.is_allowed(client_ip):
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded. Try again later."},
            )

        # Enforce request body size limit
        content_length = request.headers.get("content-length")
        if content_length and int(content_length) > MAX_REQUEST_BODY_BYTES:
            return JSONResponse(
                status_code=413,
                content={"detail": f"Request body too large. Max {MAX_REQUEST_BODY_BYTES} bytes."},
            )

        response = await call_next(request)

        # Log API call
        actor = request.client.host if request.client else "unknown"
        api_key = request.headers.get("X-API-Key")
        if api_key:
            # Log only a truncated hash, never raw key material
            import hashlib
            key_id = hashlib.sha256(api_key.encode()).hexdigest()[:8]
            actor = f"key_id:{key_id}"

        log_api_call(
            method=request.method,
            endpoint=request.url.path,
            actor=actor,
            status_code=response.status_code,
            details={"query": str(request.query_params)} if request.query_params else None
        )

        return response
    except Exception as e:
        logger.error(f"Middleware error: {e}")
        return await call_next(request)


# ============================================================================
# Health & Status Endpoints (Public)
# ============================================================================

@app.get("/health", response_model=HealthCheckResponse)
async def health_check() -> HealthCheckResponse:
    """Health check endpoint - no auth required."""
    return HealthCheckResponse(
        status="healthy",
        timestamp=datetime.utcnow().isoformat(),
        version="0.1.0-phase1",
        gpu_status=gpu_manager.get_status()
    )


@app.get("/api/v1/status/gpu", response_model=GPUStatusResponse)
async def get_gpu_status(api_key: str = Depends(verify_api_key_header)) -> GPUStatusResponse:
    """Get GPU status and metrics."""
    gpu_monitor = get_gpu_monitor()
    metrics = gpu_monitor.get_gpu_status(gpu_manager.settings.GPU_DEVICE_ID)

    return GPUStatusResponse(
        cuda_available=gpu_manager.cuda_available,
        device_count=gpu_manager.device_count,
        devices=gpu_manager.devices,
        current_device=gpu_manager.get_device(),
        gpu_info=gpu_manager.gpu_info,
        gpu_metrics=metrics
    )


# ============================================================================
# Capture Statistics Endpoints (Authenticated)
# ============================================================================

@app.get("/api/v1/capture/stats", response_model=CaptureStatsResponse)
async def get_capture_stats(api_key: str = Depends(verify_api_key_header)) -> CaptureStatsResponse:
    """Get packet capture statistics from capture service."""
    try:
        import redis
        import json

        redis_client = redis.Redis(
            host=settings.REDIS_HOST,
            port=settings.REDIS_PORT,
            password=settings.REDIS_PASSWORD,
            db=settings.REDIS_DB,
            decode_responses=True
        )

        metrics_json = redis_client.get("capture:metrics")
        if not metrics_json:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Capture service not running"
            )

        metrics = json.loads(metrics_json)

        return CaptureStatsResponse(
            packet_count=metrics.get("packet_count", 0),
            flow_count=metrics.get("flow_count", 0),
            active_flows=metrics.get("active_flows", 0),
            total_bytes=metrics.get("total_bytes", 0),
            total_packets=metrics.get("total_packets", 0),
            timestamp=datetime.utcnow().isoformat()
        )

    except redis.ConnectionError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Cannot connect to Redis - capture service may be down"
        )
    except Exception as e:
        logger.error(f"Error getting capture stats: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(e)
        )


# ============================================================================
# Configuration Endpoints (Authenticated)
# ============================================================================

@app.get("/api/v1/config")
async def get_config(api_key: str = Depends(verify_api_key_header)) -> Dict[str, Any]:
    """Get current system configuration."""
    return {
        "host": settings.HOST,
        "port": settings.PORT,
        "capture_interface": settings.CAPTURE_INTERFACE,
        "gpu_enabled": settings.GPU_ENABLED,
        "gpu_device_id": settings.GPU_DEVICE_ID,
        "max_flows_tracked": settings.MAX_FLOWS_TRACKED,
        "flow_timeout": settings.FLOW_TIMEOUT,
    }


# ============================================================================
# System Management Endpoints (Authenticated)
# ============================================================================

@app.get("/api/v1/system/version")
async def get_version(api_key: str = Depends(verify_api_key_header)) -> Dict[str, str]:
    """Get system version information."""
    try:
        import torch
        torch_version = torch.__version__
    except ImportError:
        torch_version = "not installed"

    return {
        "version": "0.1.0-phase1",
        "component": "Backend",
        "python": "3.11+",
        "pytorch": torch_version,
        "gpu_support": "yes" if gpu_manager.cuda_available else "no",
    }


# ============================================================================
# Error Handlers
# ============================================================================

@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    """Custom HTTP exception handler with audit logging."""
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": exc.detail,
            "detail": exc.detail,
            "timestamp": datetime.utcnow().isoformat(),
        }
    )


@app.exception_handler(Exception)
async def general_exception_handler(request: Request, exc: Exception):
    """General exception handler."""
    logger.error(f"Unhandled exception: {exc}", exc_info=True)

    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "error": "Internal Server Error",
            "detail": str(exc) if settings.LOG_LEVEL == "DEBUG" else "An error occurred",
            "timestamp": datetime.utcnow().isoformat(),
        }
    )


# ============================================================================
# Root Endpoint
# ============================================================================

@app.get("/")
async def root() -> Dict[str, str]:
    """Root endpoint."""
    return {
        "name": "AI Firewall",
        "version": "0.1.0-phase1",
        "status": "operational",
        "docs": "/docs",
        "health": "/health"
    }


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        app,
        host=settings.HOST,
        port=settings.PORT,
        log_level=settings.LOG_LEVEL.lower()
    )
