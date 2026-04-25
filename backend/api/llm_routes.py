"""
LLM narrative API routes (BF7).

Exposes:

* ``POST /api/v1/llm/narrative`` — generate a schema-valid narrative
  from an ExplainabilityEngine payload.
* ``GET  /api/v1/llm/status``     — report Ollama backend + manifest
  verification state.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Annotated, Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field

from api.auth import verify_api_key_header
from llm.context_builder import build_threat_context
from llm.narrative_generator import NarrativeGenerator

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/llm", tags=["llm"])

_generator: Optional[NarrativeGenerator] = None

ApiKeyDep = Annotated[str, Depends(verify_api_key_header)]


def set_narrative_generator(gen: NarrativeGenerator) -> None:
    """Called once at startup to inject the process-wide generator."""
    global _generator
    _generator = gen


def _get_generator() -> NarrativeGenerator:
    if _generator is None:  # pragma: no cover — wired in main.py lifespan
        raise RuntimeError("NarrativeGenerator not initialized")
    return _generator


class NarrativeRequest(BaseModel):
    flow_key: str = Field(..., description="Stable flow identifier")
    explainability: Dict[str, Any] = Field(
        ..., description="ExplainabilityEngine.explain_flow_threat() output"
    )


class NarrativeAPIResponse(BaseModel):
    flow_key: str
    summary: str
    severity: str
    recommended_action: str
    mitre_techniques: List[str]
    confidence: float
    backend: str
    latency_ms: float
    timestamp: str


@router.post("/narrative")
async def generate_narrative(
    request: NarrativeRequest,
    _api_key: ApiKeyDep,
) -> NarrativeAPIResponse:
    """Generate a schema-valid LLM narrative for a single flow."""
    gen = _get_generator()
    ctx = build_threat_context(request.flow_key, request.explainability)
    # REM-011: use the async transport so the FastAPI event loop is not
    # blocked for the full ``timeout_seconds`` budget when Ollama is slow.
    result = await gen.generate_async(ctx)
    return NarrativeAPIResponse(
        flow_key=ctx.flow_key,
        summary=result.summary,
        severity=result.severity,
        recommended_action=result.recommended_action,
        mitre_techniques=result.mitre_techniques,
        confidence=result.confidence,
        backend=gen.last_backend or "unknown",
        latency_ms=gen.last_latency_ms or 0.0,
        timestamp=datetime.now(timezone.utc).isoformat(),
    )


@router.get("/status")
async def llm_status(
    request: Request,
    _api_key: ApiKeyDep,
) -> Dict[str, Any]:
    """Report LLM backend config + manifest verification state."""
    gen = _get_generator()
    manifest = getattr(request.app.state, "llm_manifest_verified", None)
    return {
        "ollama_url": gen.ollama_url,
        "model_name": gen.model_name,
        "timeout_seconds": gen.timeout_seconds,
        "last_backend": gen.last_backend,
        "last_latency_ms": gen.last_latency_ms,
        "manifest": manifest.to_dict() if manifest is not None else None,
    }
