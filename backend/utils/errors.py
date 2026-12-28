"""
backend/utils/errors.py
=======================
Structured error taxonomy for Outside.

Replaces ad-hoc ``{"error": str(e)}`` dictionaries with a typed
``OutsideError`` that carries an ``ErrorCode`` enum and an HTTP
status code. This is the foundation for RFC 7807 Problem+JSON
responses (wired up in BF5) and the structured audit trail
(wired up in BF6).

Usage:
    from utils.errors import OutsideError, ErrorCode

    raise OutsideError(
        ErrorCode.REDIS_UNAVAILABLE,
        "redis connection refused after 60s backoff",
        status_code=503,
    )
"""
from __future__ import annotations

from enum import Enum
from typing import Any, Dict, Optional


class ErrorCode(str, Enum):
    """Canonical Outside error codes. String-valued so they serialize cleanly."""

    REDIS_UNAVAILABLE = "REDIS_UNAVAILABLE"
    DB_UNAVAILABLE = "DB_UNAVAILABLE"
    MODEL_NOT_LOADED = "MODEL_NOT_LOADED"
    CAPTURE_DISCONNECTED = "CAPTURE_DISCONNECTED"
    CAPTURE_FATAL = "CAPTURE_FATAL"
    RATE_LIMITED = "RATE_LIMITED"
    UNAUTHORIZED = "UNAUTHORIZED"
    FORBIDDEN = "FORBIDDEN"
    VALIDATION_ERROR = "VALIDATION_ERROR"
    AUDIT_WRITE_FAILED = "AUDIT_WRITE_FAILED"
    LLM_UNAVAILABLE = "LLM_UNAVAILABLE"
    INTERNAL_ERROR = "INTERNAL_ERROR"


class OutsideError(Exception):
    """
    Structured exception for Outside subsystems.

    Every OutsideError carries a machine-readable ``code`` drawn from
    :class:`ErrorCode`, a human-readable ``detail`` string, and an
    HTTP ``status_code`` for translation into API responses.
    """

    def __init__(
        self,
        code: ErrorCode,
        detail: str,
        status_code: int = 500,
        extra: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.code = code
        self.detail = detail
        self.status_code = status_code
        self.extra: Dict[str, Any] = dict(extra) if extra else {}
        super().__init__(f"[{code.value}] {detail}")

    def to_dict(self) -> Dict[str, Any]:
        """Serialize for structured logging and RFC 7807 envelopes."""
        payload: Dict[str, Any] = {
            "code": self.code.value,
            "detail": self.detail,
            "status": self.status_code,
        }
        if self.extra:
            payload["extra"] = self.extra
        return payload
