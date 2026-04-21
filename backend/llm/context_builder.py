"""
backend/llm/context_builder.py
==============================
Build a sanitized :class:`ThreatContext` from ExplainabilityEngine output.

Kept out of ``narrative_generator.py`` so the generator has no knowledge
of the ML ensemble internals and can be unit-tested with synthetic
contexts alone.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from llm.contracts import ALLOWED_ACTIONS, ThreatContext
from llm.prompt_guard import sanitize_scalar


_TELEMETRY_KEYS = ("packets_per_second", "bytes_per_second", "duration_seconds")


def _nested(d: Dict[str, Any], *path: str) -> Dict[str, Any]:
    """Safely walk nested dicts, returning {} on any miss."""
    cur: Any = d
    for key in path:
        if not isinstance(cur, dict):
            return {}
        cur = cur.get(key)
    return cur if isinstance(cur, dict) else {}


def _sanitized_name_list(items: Any, name_key: str) -> List[str]:
    """Pull `name_key` out of each dict (or use the scalar) and sanitize."""
    out: List[str] = []
    if not isinstance(items, list):
        return out
    for entry in items[:10]:
        name = entry.get(name_key) if isinstance(entry, dict) else entry
        if name:
            out.append(sanitize_scalar(name))
    return out


def _safe_action(raw: Any) -> str:
    action = sanitize_scalar(raw or "MONITOR")
    return action if action in ALLOWED_ACTIONS else "MONITOR"


def _safe_mitre(raw: Any) -> List[str]:
    if not isinstance(raw, list):
        return []
    out: List[str] = []
    for tid in raw[:10]:
        safe = sanitize_scalar(tid)
        if safe:
            out.append(safe)
    return out


def _numeric_telemetry(src: Dict[str, Any]) -> Dict[str, float]:
    out: Dict[str, float] = {}
    for key in _TELEMETRY_KEYS:
        val = src.get(key)
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            out[key] = float(val)
    return out


def _payload_probability(pay: Dict[str, Any]) -> Optional[float]:
    prob = pay.get("malicious_probability")
    if isinstance(prob, (int, float)) and not isinstance(prob, bool):
        return float(prob)
    return None


def build_threat_context(
    flow_key: str,
    explainability: Dict[str, Any],
) -> ThreatContext:
    """Flatten an ``ExplainabilityEngine.explain_flow_threat`` dict.

    Unknown / missing fields collapse to safe defaults. Any free-form
    string is passed through :func:`sanitize_scalar` immediately so
    downstream equality checks on enumerated values behave predictably.
    """
    cls = _nested(explainability, "explainability", "classifier")
    beh = _nested(explainability, "explainability", "behavioral")
    pay = _nested(explainability, "explainability", "payload")

    return ThreatContext(
        flow_key=sanitize_scalar(flow_key),
        threat_type=sanitize_scalar(cls.get("predicted_class") or "unknown"),
        confidence=float(cls.get("confidence") or 0.0),
        ensemble_score=float(explainability.get("ensemble_threat_score") or 0.0),
        recommended_action=_safe_action(explainability.get("recommended_action")),
        top_features=_sanitized_name_list(cls.get("top_contributing_features"), "feature"),
        behavioral_alerts=_sanitized_name_list(beh.get("detected_alerts"), "type"),
        mitre_techniques=_safe_mitre(explainability.get("mitre_techniques")),
        payload_malicious_probability=_payload_probability(pay),
        telemetry=_numeric_telemetry(explainability),
    )


__all__ = ["build_threat_context"]
