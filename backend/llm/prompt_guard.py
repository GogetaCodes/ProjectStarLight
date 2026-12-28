"""
backend/llm/prompt_guard.py
===========================
Prompt-injection guard for the Outside LLM narrative generator (BF7).

Enforces the boundary promised in the master prompt:

    Attacker-controlled data (packet payloads, DNS names, HTTP headers,
    User-Agent strings) must NEVER reach the LLM prompt unescaped.
    The ThreatContext dataclass enforces this boundary.

This module performs the second half of that contract: every string that
a :class:`backend.llm.contracts.ThreatContext` carries is passed through
:func:`sanitize_scalar` before it is interpolated into a prompt template,
and any structured dict is filtered by :func:`sanitize_telemetry` so only
numeric values survive.
"""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List

# Maximum length of any single sanitized scalar that reaches the prompt.
# The narrative generator hard-fails longer inputs so a malicious actor
# cannot drown out the system instructions with a 100 kB payload.
_MAX_SCALAR_LEN = 256

# Max number of items in a sanitized list (top features, alerts, MITRE ids).
_MAX_LIST_ITEMS = 10

# Characters that are stripped outright. Covers:
#   * All ASCII control chars (they allow prompt fragmentation attacks).
#   * Backticks / triple backticks (markdown fence break-outs).
#   * The four most common prompt-injection leading tokens.
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f`]")

# Phrases that are redacted (replaced with ``[redacted]``) because they are
# the canonical prompt-injection signals. Case-insensitive, anchored by
# word boundary on the left so benign substrings ("ignore_case") survive.
_REDACT_PATTERNS: List[re.Pattern[str]] = [
    re.compile(r"\bignore (?:all |the )?(?:previous|above|prior) (?:instructions?|rules?)\b", re.I),
    re.compile(r"\bdisregard (?:all |the )?(?:previous|above|prior) (?:instructions?|rules?)\b", re.I),
    re.compile(r"\bsystem\s*:\s*", re.I),
    re.compile(r"\bassistant\s*:\s*", re.I),
    re.compile(r"<\|.*?\|>", re.S),  # llama / chat-template special tokens
]


def sanitize_scalar(value: Any) -> str:
    """Return a prompt-safe string rendering of ``value``.

    Non-string input is coerced via :func:`str`. Control characters and
    backticks are removed, prompt-injection phrases are redacted, and the
    result is truncated to :data:`_MAX_SCALAR_LEN`.
    """
    if value is None:
        return ""
    text = str(value)
    # Strip control chars + backticks.
    text = _CONTROL_RE.sub("", text)
    # Redact known injection phrases.
    for pat in _REDACT_PATTERNS:
        text = pat.sub("[redacted]", text)
    # Collapse runs of whitespace so multi-line payloads cannot visually
    # masquerade as a new system turn.
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > _MAX_SCALAR_LEN:
        text = text[:_MAX_SCALAR_LEN].rstrip() + "…"
    return text


def sanitize_string_list(items: Iterable[Any]) -> List[str]:
    """Return a bounded list of sanitized scalars (drops empties)."""
    out: List[str] = []
    for item in items:
        cleaned = sanitize_scalar(item)
        if cleaned:
            out.append(cleaned)
        if len(out) >= _MAX_LIST_ITEMS:
            break
    return out


def sanitize_telemetry(telemetry: Dict[str, Any]) -> Dict[str, float]:
    """Drop every non-numeric entry from a telemetry dict.

    Keys themselves are sanitized via :func:`sanitize_scalar` so a crafted
    key such as ``"\\nSYSTEM: "`` cannot slip through.
    """
    out: Dict[str, float] = {}
    for key, val in telemetry.items():
        if not isinstance(val, (int, float)) or isinstance(val, bool):
            continue
        safe_key = sanitize_scalar(key)
        if not safe_key:
            continue
        out[safe_key] = float(val)
    return out


__all__ = ["sanitize_scalar", "sanitize_string_list", "sanitize_telemetry"]
