"""
backend/llm/contracts.py
========================
Canonical LLM subsystem contracts (BF7).

This module is the **sole** source of:

* :class:`ThreatContext` — the sanitized dataclass boundary between the
  Outside detection pipeline and the LLM prompt. No attacker-controlled
  raw bytes (packet payloads, DNS names, HTTP headers, User-Agent
  strings) ever cross this boundary unescaped. See
  :mod:`backend.llm.prompt_guard` for the enforcement logic.
* :class:`NarrativeResponse` — the Pydantic model that enforces the JSON
  shape returned by :class:`backend.llm.narrative_generator.NarrativeGenerator`.
* :data:`NARRATIVE_JSON_SCHEMA` — the JSON Schema passed to Ollama via
  ``format="json"`` / ``format=<schema>`` so the model can only emit a
  response that conforms.

BF7 closes Phase II gate items 11 (schema-valid JSON), 12 (manifest
signature verification — see :mod:`backend.llm.manifest`), and 23
(residual risk ledger — see ``docs/audit/FINDINGS_LEDGER.md``).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

# The canonical severity labels the LLM is allowed to emit. Kept in lock-step
# with ``backend.ml.contracts.SEVERITY_MAP`` so the narrative never contradicts
# the classifier.
ALLOWED_SEVERITIES: List[str] = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]

# The canonical recommended-action labels the response engine emits. The LLM
# is allowed to echo but never invent an action.
ALLOWED_ACTIONS: List[str] = ["ALLOW", "MONITOR", "ALERT", "BLOCK"]


@dataclass(frozen=True)
class ThreatContext:
    """Sanitized, structured context handed to the LLM.

    Only typed scalar / bounded-list fields are permitted. Raw bytes,
    free-form strings from packet payloads, and anything else that could
    carry a prompt-injection payload must be filtered upstream and passed
    as a bounded enumerated value (e.g. an MITRE technique id) or a
    numeric indicator.

    Callers MUST build this object via :func:`build_threat_context` (or an
    equivalent vetted constructor) rather than instantiating it with raw
    dictionary content.
    """

    flow_key: str
    threat_type: str
    confidence: float
    ensemble_score: float
    recommended_action: str
    top_features: List[str] = field(default_factory=list)
    behavioral_alerts: List[str] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)
    payload_malicious_probability: Optional[float] = None
    # Free-form dict reserved for **already-sanitized** numeric telemetry
    # (e.g. packets-per-second, bytes counters). String values are rejected
    # by :mod:`backend.llm.prompt_guard` before they reach the prompt.
    telemetry: Dict[str, float] = field(default_factory=dict)


class NarrativeResponse(BaseModel):
    """Pydantic schema for the JSON object the LLM must return."""

    summary: str = Field(
        ...,
        min_length=1,
        max_length=2000,
        description="2-3 sentence human-readable threat summary.",
    )
    severity: str = Field(
        ...,
        description="One of INFO / LOW / MEDIUM / HIGH / CRITICAL.",
    )
    recommended_action: str = Field(
        ...,
        description="One of ALLOW / MONITOR / ALERT / BLOCK.",
    )
    mitre_techniques: List[str] = Field(
        default_factory=list,
        max_length=10,
        description="MITRE ATT&CK technique identifiers (e.g. T1046).",
    )
    confidence: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description="LLM-reported confidence, 0.0-1.0.",
    )

    def model_post_init(self, __context: Any) -> None:  # type: ignore[override]
        if self.severity not in ALLOWED_SEVERITIES:
            raise ValueError(
                f"severity must be one of {ALLOWED_SEVERITIES}, got {self.severity!r}"
            )
        if self.recommended_action not in ALLOWED_ACTIONS:
            raise ValueError(
                f"recommended_action must be one of {ALLOWED_ACTIONS}, "
                f"got {self.recommended_action!r}"
            )


# JSON Schema shipped to Ollama so the model can only emit conforming output.
# This mirrors :class:`NarrativeResponse` but is the format Ollama's
# ``format`` parameter accepts. Keep these in sync.
NARRATIVE_JSON_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "required": ["summary", "severity", "recommended_action", "confidence"],
    "additionalProperties": False,
    "properties": {
        "summary": {"type": "string", "minLength": 1, "maxLength": 2000},
        "severity": {"type": "string", "enum": ALLOWED_SEVERITIES},
        "recommended_action": {"type": "string", "enum": ALLOWED_ACTIONS},
        "mitre_techniques": {
            "type": "array",
            "maxItems": 10,
            "items": {"type": "string", "pattern": "^T[0-9]{4}(\\.[0-9]{3})?$"},
        },
        "confidence": {"type": "number", "minimum": 0.0, "maximum": 1.0},
    },
}


__all__ = [
    "ALLOWED_ACTIONS",
    "ALLOWED_SEVERITIES",
    "NARRATIVE_JSON_SCHEMA",
    "NarrativeResponse",
    "ThreatContext",
]
