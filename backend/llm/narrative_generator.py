"""
backend/llm/narrative_generator.py
==================================
Canonical threat-narrative generator (BF7).

This module supersedes ``backend/ml/narrative_generator.py`` (which
remains as a thin backward-compat shim). It wraps a local Ollama server
behind ``httpx`` with:

* **ThreatContext boundary.** Callers build a
  :class:`backend.llm.contracts.ThreatContext` from detection output;
  raw packet payloads / HTTP headers / DNS names never reach this code.
* **Prompt-injection guard.** Every string that ends up in the prompt
  is passed through :mod:`backend.llm.prompt_guard` first.
* **JSON-schema-constrained output.** The Ollama request is sent with
  ``format=<NARRATIVE_JSON_SCHEMA>`` and the response is validated
  against :class:`NarrativeResponse` before it is returned.
* **Template fallback.** If Ollama is unreachable, the generator emits
  a deterministic template narrative that satisfies the same schema so
  downstream code can treat the two paths identically.
* **Timing budget.** Each call is bounded by
  ``LLM_NARRATIVE_TIMEOUT_SECONDS`` (default 30s on CPU, 5s on GPU).
"""
from __future__ import annotations

import json
import logging
import os
import time
from typing import Any, Dict, Optional

import httpx
from llm.contracts import (
    ALLOWED_ACTIONS,
    ALLOWED_SEVERITIES,
    NARRATIVE_JSON_SCHEMA,
    NarrativeResponse,
    ThreatContext,
)
from llm.prompt_guard import sanitize_scalar, sanitize_string_list, sanitize_telemetry
from pydantic import ValidationError

logger = logging.getLogger(__name__)

# System instructions sent with every request. Kept short and static so
# they cannot be confused with user-supplied (attacker-controlled) text.
#
# NOTE: Tuned for Gemma 4 (gemma4:4b default). Gemma 4 follows terse
# imperative instructions and schema-constrained JSON output well; we
# therefore keep the system turn compact and explicitly forbid any
# prose outside the JSON envelope.
_SYSTEM_INSTRUCTIONS = (
    "You are Outside, a cybersecurity analyst. "
    "Summarize the structured threat context in 2-3 sentences. "
    "Respond with a single JSON object conforming to the provided schema. "
    "Do not emit markdown, code fences, commentary, or any text outside the JSON. "
    "Do not invent facts. "
    "Use only the severity and recommended_action values enumerated in the schema."
)


def _action_to_severity(action: str, score: float) -> str:
    """Derive a severity label from a recommended action and ensemble score."""
    if action == "BLOCK" or score >= 0.85:
        return "CRITICAL"
    if action == "ALERT" or score >= 0.65:
        return "HIGH"
    if action == "MONITOR" or score >= 0.35:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "INFO"


def _template_narrative(ctx: ThreatContext) -> NarrativeResponse:
    """Produce a deterministic template narrative that matches the schema."""
    features = sanitize_string_list(ctx.top_features)
    alerts = sanitize_string_list(ctx.behavioral_alerts)
    threat = sanitize_scalar(ctx.threat_type) or "unknown"
    action = ctx.recommended_action if ctx.recommended_action in ALLOWED_ACTIONS else "MONITOR"

    parts = [
        f"{threat} threat detected with {ctx.confidence:.0%} classifier confidence "
        f"(ensemble score {ctx.ensemble_score:.2f})."
    ]
    if features:
        parts.append("Key indicators: " + ", ".join(features[:3]) + ".")
    if alerts:
        parts.append("Behavioral anomalies: " + ", ".join(alerts[:2]) + ".")
    if ctx.payload_malicious_probability is not None and ctx.payload_malicious_probability > 0.7:
        parts.append(
            f"Payload analysis suggests malicious content ({ctx.payload_malicious_probability:.0%})."
        )
    parts.append(
        {
            "ALLOW": "No action required.",
            "MONITOR": "Continuous monitoring recommended.",
            "ALERT": "Immediate investigation recommended.",
            "BLOCK": "Immediate block and isolation recommended.",
        }[action]
    )

    severity = _action_to_severity(action, ctx.ensemble_score)
    mitre = sanitize_string_list(ctx.mitre_techniques)
    # The template only emits MITRE ids that already passed regex validation
    # upstream; the schema's pattern will drop anything malformed.
    mitre = [m for m in mitre if _looks_like_mitre_id(m)]

    return NarrativeResponse(
        summary=" ".join(parts),
        severity=severity,
        recommended_action=action,
        mitre_techniques=mitre,
        confidence=float(max(0.0, min(1.0, ctx.confidence))),
    )


def _looks_like_mitre_id(value: str) -> bool:
    """Match ``Tnnnn`` or ``Tnnnn.nnn`` — same as NARRATIVE_JSON_SCHEMA."""
    if not value.startswith("T") or len(value) < 5:
        return False
    tail = value[1:]
    if "." in tail:
        main, sub = tail.split(".", 1)
        return main.isdigit() and len(main) == 4 and sub.isdigit() and len(sub) == 3
    return tail.isdigit() and len(tail) == 4


def _build_user_prompt(ctx: ThreatContext) -> str:
    """Build the sanitized user-turn prompt."""
    payload = {
        "flow_key": sanitize_scalar(ctx.flow_key),
        "threat_type": sanitize_scalar(ctx.threat_type),
        "confidence": round(float(ctx.confidence), 4),
        "ensemble_score": round(float(ctx.ensemble_score), 4),
        "recommended_action": (
            ctx.recommended_action if ctx.recommended_action in ALLOWED_ACTIONS else "MONITOR"
        ),
        "top_features": sanitize_string_list(ctx.top_features),
        "behavioral_alerts": sanitize_string_list(ctx.behavioral_alerts),
        "mitre_techniques": [m for m in sanitize_string_list(ctx.mitre_techniques) if _looks_like_mitre_id(m)],
        "payload_malicious_probability": ctx.payload_malicious_probability,
        "telemetry": sanitize_telemetry(ctx.telemetry),
        "allowed_severity_values": ALLOWED_SEVERITIES,
        "allowed_action_values": ALLOWED_ACTIONS,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


class NarrativeGenerator:
    """Generate schema-valid JSON threat narratives via Ollama or template."""

    def __init__(
        self,
        ollama_url: Optional[str] = None,
        model_name: Optional[str] = None,
        timeout_seconds: Optional[float] = None,
    ) -> None:
        self.ollama_url = (ollama_url or os.environ.get("OLLAMA_URL") or "http://localhost:11434").rstrip("/")
        # Default upgraded to Gemma 4 E4B (SBIR Phase II migration, 2026-04-21).
        # Overridable via LLM_MODEL_NAME. Rationale: fits 8GB VRAM alongside
        # the ML ensemble, native function calling, stronger JSON compliance
        # than llama3.1:8b-instruct at the same or smaller footprint.
        # Official Ollama tag is ``gemma4:e4b`` (E = "effective" parameters,
        # 4.5B active / 8B with embeddings). Use ``gemma4:e2b`` on tighter
        # VRAM budgets (<6 GB free) at the cost of reasoning quality.
        self.model_name = model_name or os.environ.get("LLM_MODEL_NAME") or "gemma4:e4b"
        self.timeout_seconds = float(
            timeout_seconds
            if timeout_seconds is not None
            else os.environ.get("LLM_NARRATIVE_TIMEOUT_SECONDS", "30")
        )
        self._http: Optional[httpx.Client] = None
        # REM-011: async transport. The sync ``_http`` client stays for
        # the worker / CLI paths; FastAPI handlers should call
        # :meth:`generate_async` so the event loop is not blocked for the
        # full ``timeout_seconds`` budget when Ollama is slow or down.
        self._ahttp: Optional[httpx.AsyncClient] = None
        self.last_latency_ms: Optional[float] = None
        self.last_backend: Optional[str] = None

    # --------------------------------------------------------------
    # Lifecycle
    # --------------------------------------------------------------

    def _client(self) -> httpx.Client:
        if self._http is None:
            self._http = httpx.Client(
                base_url=self.ollama_url,
                timeout=httpx.Timeout(self.timeout_seconds),
            )
        return self._http

    def _aclient(self) -> httpx.AsyncClient:
        # Lazily constructed inside an async call so it binds to the
        # running event loop (httpx.AsyncClient must be awaited on the
        # same loop it was created on).
        if self._ahttp is None:
            self._ahttp = httpx.AsyncClient(
                base_url=self.ollama_url,
                timeout=httpx.Timeout(self.timeout_seconds),
            )
        return self._ahttp

    def close(self) -> None:
        if self._http is not None:
            try:
                self._http.close()
            finally:
                self._http = None

    async def aclose(self) -> None:
        """Async counterpart to :meth:`close`. Safe to call multiple times."""
        if self._ahttp is not None:
            try:
                await self._ahttp.aclose()
            finally:
                self._ahttp = None

    # --------------------------------------------------------------
    # Public API
    # --------------------------------------------------------------

    def generate(self, ctx: ThreatContext) -> NarrativeResponse:
        """Return a schema-valid narrative for ``ctx``.

        Never raises for transport / LLM faults — those fall back to
        the deterministic template path. Raises ``TypeError`` only when
        ``ctx`` is the wrong type (programmer error).

        FastAPI handlers should prefer :meth:`generate_async` to avoid
        blocking the event loop for up to ``timeout_seconds`` when
        Ollama is slow or unreachable (REM-011).
        """
        if not isinstance(ctx, ThreatContext):
            raise TypeError("generate() requires a ThreatContext")

        start = time.perf_counter()
        try:
            response = self._generate_via_ollama(ctx)
            self.last_backend = "ollama"
            return response
        except Exception as exc:  # noqa: BLE001 — deliberately broad
            logger.warning("llm_narrative_fallback reason=%s", type(exc).__name__)
            self.last_backend = "template"
            return _template_narrative(ctx)
        finally:
            self.last_latency_ms = (time.perf_counter() - start) * 1000.0

    async def generate_async(self, ctx: ThreatContext) -> NarrativeResponse:
        """Async counterpart to :meth:`generate` (REM-011).

        Identical contract to :meth:`generate`: never raises for
        transport / LLM faults; only ``TypeError`` for programmer error.
        Uses :class:`httpx.AsyncClient` so the FastAPI event loop is not
        blocked while the LLM is generating.
        """
        if not isinstance(ctx, ThreatContext):
            raise TypeError("generate_async() requires a ThreatContext")

        start = time.perf_counter()
        try:
            response = await self._generate_via_ollama_async(ctx)
            self.last_backend = "ollama"
            return response
        except Exception as exc:  # noqa: BLE001 — deliberately broad
            logger.warning("llm_narrative_fallback reason=%s", type(exc).__name__)
            self.last_backend = "template"
            return _template_narrative(ctx)
        finally:
            self.last_latency_ms = (time.perf_counter() - start) * 1000.0

    # --------------------------------------------------------------
    # Ollama transport
    # --------------------------------------------------------------

    def _generate_via_ollama(self, ctx: ThreatContext) -> NarrativeResponse:
        payload: Dict[str, Any] = {
            "model": self.model_name,
            "stream": False,
            "format": NARRATIVE_JSON_SCHEMA,
            "options": {"temperature": 0.2, "num_predict": 256},
            "messages": [
                {"role": "system", "content": _SYSTEM_INSTRUCTIONS},
                {"role": "user", "content": _build_user_prompt(ctx)},
            ],
        }
        resp = self._client().post("/api/chat", json=payload)
        resp.raise_for_status()
        body = resp.json()

        # Ollama returns {"message": {"role": "assistant", "content": "<json>"}, ...}
        message = body.get("message") or {}
        content = message.get("content")
        if not isinstance(content, str) or not content:
            raise ValueError("ollama_response_missing_content")

        try:
            parsed = json.loads(content)
        except json.JSONDecodeError as exc:  # pragma: no cover — schema forbids
            raise ValueError("ollama_response_not_json") from exc

        try:
            return NarrativeResponse.model_validate(parsed)
        except ValidationError as exc:
            raise ValueError(f"ollama_response_schema_violation: {exc.errors()[:1]}") from exc

    def _build_payload(self, ctx: ThreatContext) -> Dict[str, Any]:
        return {
            "model": self.model_name,
            "stream": False,
            "format": NARRATIVE_JSON_SCHEMA,
            "options": {"temperature": 0.2, "num_predict": 256},
            "messages": [
                {"role": "system", "content": _SYSTEM_INSTRUCTIONS},
                {"role": "user", "content": _build_user_prompt(ctx)},
            ],
        }

    @staticmethod
    def _parse_response(body: Dict[str, Any]) -> NarrativeResponse:
        message = body.get("message") or {}
        content = message.get("content")
        if not isinstance(content, str) or not content:
            raise ValueError("ollama_response_missing_content")
        try:
            parsed = json.loads(content)
        except json.JSONDecodeError as exc:  # pragma: no cover — schema forbids
            raise ValueError("ollama_response_not_json") from exc
        try:
            return NarrativeResponse.model_validate(parsed)
        except ValidationError as exc:
            raise ValueError(f"ollama_response_schema_violation: {exc.errors()[:1]}") from exc

    async def _generate_via_ollama_async(self, ctx: ThreatContext) -> NarrativeResponse:
        payload = self._build_payload(ctx)
        resp = await self._aclient().post("/api/chat", json=payload)
        resp.raise_for_status()
        return self._parse_response(resp.json())


__all__ = ["NarrativeGenerator"]
