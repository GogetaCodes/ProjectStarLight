"""
FastAPI backend for AI Firewall.
Main application entry point with API endpoints.
"""
import logging
import os
import time
import threading
from typing import Dict, Any, Optional
from datetime import datetime, timezone
from contextlib import asynccontextmanager

from fastapi import FastAPI, Depends, HTTPException, status, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from config import settings, gpu_manager, validate_required_settings
from utils.gpu_monitor import get_gpu_monitor, shutdown_gpu_monitor
from utils.audit_logging import log_api_call, log_audit_event
from utils.errors import AegisError, ErrorCode
from utils.rate_limit import client_ip_from_request, get_limiter
from api.auth import verify_api_key_header
from api import explainability_routes
from api import signature_routes
from api import flow_routes
from api import threat_intel_routes
from api import ml_routes
from api import llm_routes
from api import websocket_routes  # REM-004
from ml.explainability_engine import ExplainabilityEngine
from llm.narrative_generator import NarrativeGenerator
from llm.manifest import verify_manifest_from_env
from signatures.engine import SignatureEngine
from response.engine import AdaptiveResponseEngine
from utils.fips_crypto import fips_audit_report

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

# ============================================================================
# Phase 5: Adaptive Response Engine
# ============================================================================

# Initialize the adaptive response engine for decision-making
response_engine = AdaptiveResponseEngine()

# REM-003: enforcement driver. Default ``monitor_only`` is built eagerly
# so non-Linux dev hosts do not import pyroute2; the inline driver is
# only constructed if ENFORCEMENT_MODE=inline at boot.
from enforcement import build_enforcer_from_settings  # noqa: E402
from config import settings as _aegis_settings  # noqa: E402
enforcer = build_enforcer_from_settings(_aegis_settings)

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

    # Eager-load the ML ensemble through the canonical singleton so /readyz
    # can gate traffic until inference is hot (BF1 liveness contract, unified
    # in BF5 via ml.model_manager.get_model_manager — closes PF-2 / PF-6).
    global _models_loaded
    try:
        from ml.model_manager import get_model_manager
        get_model_manager()
        _models_loaded = True
        logger.info("ML models loaded; readiness gate open.")
    except Exception as exc:  # pragma: no cover — readiness stays closed on failure
        _models_loaded = False
        logger.exception("ML model load failed; /readyz will remain 503: %s", exc)

    # REM-007: load Snort/Suricata rules from disk so the signature engine is
    # not silently empty at boot. Failures here are non-fatal — we still want
    # the ML arm to come up — but every empty load is logged loudly so ops
    # can see it on /api/v1/signatures/stats.
    try:
        from config import settings as _settings
        rules_dir = _settings.SNORT_RULE_PATH
        loaded = signature_engine.load_snort_rules_from_directory(rules_dir)
        logger.info("signature_engine_boot rules_loaded=%d directory=%s", loaded, rules_dir)
    except Exception as exc:  # pragma: no cover — log only, do not crash boot
        logger.exception("signature_engine_boot_failed: %s", exc)

    # BF7: Verify the Ed25519 signature on the LLM weights manifest.
    # Result is attached to app.state so /readyz and /api/v1/llm/status can
    # surface it. Unsigned manifests are tolerated outside production.
    manifest_result = verify_manifest_from_env()
    app.state.llm_manifest_verified = manifest_result
    if manifest_result.verified:
        logger.info(
            "llm_manifest_verified model=%s digest=%s",
            manifest_result.model_name,
            manifest_result.model_digest,
        )
    elif os.environ.get("AEGIS_ENV") == "production" and manifest_result.reason not in (
        "manifest_path_unset",
    ):
        # In production a configured-but-unverified manifest is fail-closed:
        # we leave /readyz closed by flipping _models_loaded back to False so
        # the container stays out of service rotation.
        _models_loaded = False
        logger.error(
            "llm_manifest_verification_failed reason=%s — readiness held closed",
            manifest_result.reason,
        )
    else:
        logger.warning("llm_manifest_unverified reason=%s", manifest_result.reason)

    log_audit_event(
        action="BACKEND_STARTED",
        actor="backend_service",
        resource="api",
        result="SUCCESS",
        details={
            **gpu_status,
            "models_loaded": _models_loaded,
            "llm_manifest": manifest_result.to_dict(),
        },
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
    title="AEGIS AI Firewall",
    description="AI-powered adaptive network defense system",
    version="1.0.0-phase2",
    lifespan=lifespan,
    docs_url="/docs" if os.environ.get("AEGIS_ENV", "development") != "production" else None,
    redoc_url=None,
)

# CORS middleware — strict allowlist (BF6). Wildcards are rejected.
_cors_origins_raw = os.environ.get("CORS_ALLOWED_ORIGINS", "http://localhost:3000")
CORS_ALLOWED_ORIGINS = [o.strip() for o in _cors_origins_raw.split(",") if o.strip()]
if "*" in CORS_ALLOWED_ORIGINS:
    raise RuntimeError(
        "CORS_ALLOWED_ORIGINS must not contain '*' — configure an explicit allowlist"
    )
logger.info("cors_allowlist origins=%s", CORS_ALLOWED_ORIGINS)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Content-Type", "X-API-Key", "Authorization"],
)

# Request body size limit (default 10 MB)
MAX_REQUEST_BODY_BYTES = int(os.environ.get("MAX_REQUEST_BODY_BYTES", str(10 * 1024 * 1024)))


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    """Add security headers to all responses (OWASP best practice)."""
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "0"  # Disabled per OWASP — rely on CSP instead
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    if os.environ.get("AEGIS_ENV") == "production":
        response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'"
        )
    return response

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

# Register LLM narrative routes (BF7)
app.include_router(llm_routes.router)
llm_routes.set_narrative_generator(narrative_generator)

# Register WebSocket fan-out for live flows (REM-004)
app.include_router(websocket_routes.router)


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
# Rate Limiter (BF6: Redis-backed with in-memory fallback, keyed on principal+route)
# ============================================================================

_rate_limiter = get_limiter()

# ============================================================================
# Middleware for audit logging
# ============================================================================

@app.middleware("http")
async def audit_middleware(request: Request, call_next):
    """Log all API calls for audit trail with rate limiting."""
    try:
        # Skip logging and rate limiting for health/readiness probes and docs
        if request.url.path in ["/health", "/healthz", "/readyz", "/docs", "/openapi.json"]:
            return await call_next(request)

        # Resolve bucket identity (principal when authenticated, IP otherwise).
        principal = getattr(request.state, "principal", None) or client_ip_from_request(request)
        route = getattr(request.scope.get("route"), "path", None) or request.url.path
        allowed, _ = _rate_limiter.check(principal, route)
        if not allowed:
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
        actor = client_ip_from_request(request)
        api_key = request.headers.get("X-API-Key")
        principal_id = getattr(request.state, "principal", None)
        if principal_id:
            actor = f"principal:{principal_id}"
        elif api_key:
            # Auth dependency hasn't resolved yet; fall back to truncated hash.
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
        timestamp=datetime.now(timezone.utc).isoformat(),
        version="1.0.0-phase2",
        gpu_status=gpu_manager.get_status()
    )


@app.get("/healthz", include_in_schema=False)
async def healthz() -> JSONResponse:
    """Liveness probe — 200 iff the process is serving.

    Must remain trivial (no I/O, no locks) so an unhealthy dependency cannot
    cause a liveness failure and trigger a container restart loop.
    """
    return JSONResponse(status_code=200, content={"status": "alive"})


@app.get("/readyz", include_in_schema=False)
async def readyz() -> JSONResponse:
    """Readiness probe — 200 only when models are loaded and deps reachable.

    Used as the backend healthcheck in docker-compose.yml and gated by
    ``depends_on: condition: service_healthy`` for the frontend. A 503 here
    keeps traffic away from a half-initialized backend.
    """
    checks: Dict[str, Any] = {}
    ok = True

    checks["models_loaded"] = "ok" if _models_loaded else "pending"
    if not _models_loaded:
        ok = False

    # REM-004: Surface per-class readiness so the frontend Model Health
    # widget can warn the operator about classes that auto-route to
    # UNKNOWN (REM-006). Failures here are non-fatal — readiness is
    # gated by ``models_loaded`` + ``redis``, not by manifest detail.
    try:
        if _models_loaded:
            from ml.model_manager import get_model_manager
            from ml.contracts import THREAT_CLASSES  # canonical list
            mgr = get_model_manager()
            disabled = sorted(
                set(getattr(mgr, "_undertrained_classes", set()))
                | set(getattr(mgr, "_zero_sample_classes", set()))
            )
            total = len(THREAT_CLASSES)
            checks["ml_models"] = {
                "status": "healthy" if not disabled else "degraded",
                "total_classes": total,
                "enabled_classes": total - len(disabled),
                "disabled_class_names": disabled,
                "enforcement_mode": getattr(
                    settings, "ENFORCEMENT_MODE", "monitor_only"
                ),
            }
    except Exception as exc:  # pragma: no cover — diagnostic-only
        checks["ml_models"] = {"status": "error", "detail": type(exc).__name__}

    # Redis reachability — fast, bounded failure.
    try:
        import redis
        r = redis.Redis(
            host=settings.REDIS_HOST,
            port=settings.REDIS_PORT,
            password=settings.REDIS_PASSWORD,
            db=settings.REDIS_DB,
            socket_connect_timeout=2,
            socket_timeout=2,
        )
        r.ping()
        checks["redis"] = "ok"
    except Exception as exc:  # pragma: no cover — exercised in compose, not unit tests
        ok = False
        checks["redis"] = f"down: {type(exc).__name__}"

    status_code = 200 if ok else 503
    return JSONResponse(
        status_code=status_code,
        content={
            "status": "ready" if ok else "not_ready",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "checks": checks,
        },
    )


@app.get("/api/v1/status/gpu", response_model=GPUStatusResponse)
async def get_gpu_status(api_key: str = Depends(verify_api_key_header)) -> GPUStatusResponse:
    """Get GPU status and metrics."""
    gpu_monitor = get_gpu_monitor()
    metrics = gpu_monitor.get_gpu_status(settings.GPU_DEVICE_ID)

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
            timestamp=datetime.now(timezone.utc).isoformat()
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
            detail="Failed to retrieve capture statistics"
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
        "version": "1.0.0-phase2",
        "component": "AEGIS Backend",
        "python": "3.11+",
        "pytorch": torch_version,
        "gpu_support": "yes" if gpu_manager.cuda_available else "no",
    }


# ============================================================================
# ML Model Health & FIPS Compliance Endpoints (Authenticated)
# ============================================================================

@app.get("/api/v1/ml/health")
async def get_ml_health(api_key: str = Depends(verify_api_key_header)) -> Dict[str, Any]:
    """Get ML model health status for all ensemble engines."""
    engines = {
        "anomaly_detector": {"status": "loaded" if _models_loaded else "not_loaded", "type": "IsolationForest+Autoencoder"},
        "threat_classifier": {"status": "loaded" if _models_loaded else "not_loaded", "type": "XGBoost"},
        "payload_analyzer": {"status": "loaded" if _models_loaded else "not_loaded", "type": "CNN+BiLSTM+Attention"},
        "behavioral_analyzer": {"status": "loaded" if _models_loaded else "not_loaded", "type": "NetworkX Graph"},
        "signature_engine": {"status": "active", "type": "Snort/YARA", "rules_loaded": signature_engine.rule_count if hasattr(signature_engine, 'rule_count') else 0},
    }

    response_stats = response_engine.get_stats()

    return {
        "ensemble_status": "operational" if _models_loaded else "degraded",
        "engines": engines,
        "response_engine": {
            "status": "active",
            "fail_closed": response_engine.fail_closed,
            "stats": response_stats,
        },
        "gpu_available": gpu_manager.cuda_available,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/api/v1/compliance/fips")
async def get_fips_status(api_key: str = Depends(verify_api_key_header)) -> Dict[str, Any]:
    """Get FIPS 140-2 cryptographic compliance audit report."""
    report = fips_audit_report()
    return {
        "fips_status": report["status"],
        "approved_algorithms": report["approved_algorithms"],
        "findings": report["findings"],
        "prohibited_algorithms": report["prohibited_algorithms"],
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


# ============================================================================
# Error Handlers — RFC 7807 Problem+JSON (BF4)
# ============================================================================
#
# All error responses carry the ``application/problem+json`` content type
# and the canonical RFC 7807 member set: ``type``, ``title``, ``status``,
# ``detail``, ``instance``. AEGIS extends the envelope with a stable
# machine-readable ``code`` drawn from :class:`utils.errors.ErrorCode`
# and, for AegisError, an optional ``extra`` dict for structured context.
#
# Security posture: detail strings are always caller-supplied (never
# exception message reflection) so internal stack frames, file paths,
# and DB DSNs cannot leak. The catch-all collapses every uncaught
# exception to a generic INTERNAL_ERROR problem while the full trace
# is logged server-side.

_PROBLEM_CONTENT_TYPE = "application/problem+json"
_PROBLEM_TYPE_BASE = "https://aegis.kiroba.systems/errors/"


def _problem_response(
    *,
    status_code: int,
    code: str,
    title: str,
    detail: str,
    request: Request,
    extra: Optional[Dict[str, Any]] = None,
) -> JSONResponse:
    body: Dict[str, Any] = {
        "type": f"{_PROBLEM_TYPE_BASE}{code.lower()}",
        "title": title,
        "status": status_code,
        "detail": detail,
        "instance": str(request.url.path),
        "code": code,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    if extra:
        body["extra"] = extra
    return JSONResponse(
        status_code=status_code,
        content=body,
        media_type=_PROBLEM_CONTENT_TYPE,
    )


@app.exception_handler(AegisError)
async def aegis_error_handler(request: Request, exc: AegisError):
    """Translate a structured AegisError into an RFC 7807 response."""
    logger.warning(
        "aegis_error path=%s code=%s status=%d detail=%s",
        request.url.path, exc.code.value, exc.status_code, exc.detail,
    )
    return _problem_response(
        status_code=exc.status_code,
        code=exc.code.value,
        title=exc.code.value.replace("_", " ").title(),
        detail=exc.detail,
        request=request,
        extra=exc.extra or None,
    )


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    """Map FastAPI HTTPException to RFC 7807. Detail is operator-supplied."""
    # Map status code to a best-effort ErrorCode; default to VALIDATION_ERROR
    # for 4xx and INTERNAL_ERROR for 5xx so clients get a stable machine key.
    if exc.status_code == 401:
        code = ErrorCode.UNAUTHORIZED.value
    elif exc.status_code == 403:
        code = ErrorCode.FORBIDDEN.value
    elif exc.status_code == 429:
        code = ErrorCode.RATE_LIMITED.value
    elif 400 <= exc.status_code < 500:
        code = ErrorCode.VALIDATION_ERROR.value
    else:
        code = ErrorCode.INTERNAL_ERROR.value
    return _problem_response(
        status_code=exc.status_code,
        code=code,
        title=str(exc.detail) if exc.detail else "HTTP Error",
        detail=str(exc.detail) if exc.detail else "",
        request=request,
    )


@app.exception_handler(Exception)
async def general_exception_handler(request: Request, exc: Exception):
    """Catch-all — never leak internal detail to the wire."""
    logger.error(
        "unhandled_exception path=%s method=%s exc_type=%s",
        request.url.path, request.method, type(exc).__name__,
        exc_info=True,
    )
    return _problem_response(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        code=ErrorCode.INTERNAL_ERROR.value,
        title="Internal Server Error",
        detail="An unexpected error occurred. Contact your administrator if the problem persists.",
        request=request,
    )


# ============================================================================
# Root Endpoint
# ============================================================================

@app.get("/")
async def root() -> Dict[str, str]:
    """Root endpoint."""
    return {
        "name": "AEGIS AI Firewall",
        "version": "1.0.0-phase2",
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
