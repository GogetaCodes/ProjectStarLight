"""
backend/utils/audit_logging.py
==============================
NIST AU-2, AU-3, AU-12 compliant audit logging.

BF2 hardening:
* Default log directory is /var/log/outside/audit (env override:
  ``AUDIT_LOG_DIR``), not /tmp. The file write MUST succeed â€” if it
  fails we raise OutsideError(AUDIT_WRITE_FAILED) rather than silently
  drop the event.
* Optional dual-write to the Postgres ``audit_logs`` table is
  fire-and-forget: a DB failure is logged but does not take down the
  caller. The file write remains the system of record.

Hash chaining / Merkle root / Ed25519 signing is intentionally
*not* implemented here â€” that is BF6 scope. This module provides
the durable append path those features build on.
"""
from __future__ import annotations

import json
import logging
import os
import threading
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional

from pythonjsonlogger import jsonlogger
from utils.audit_chain import GENESIS_HASH, chain_event
from utils.errors import OutsideError, ErrorCode

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

_DEFAULT_LOG_DIR = "/var/log/outside/audit"
_LOG_DIR = os.environ.get("AUDIT_LOG_DIR") or os.environ.get("LOG_DIR") or _DEFAULT_LOG_DIR
_LOG_FILE = os.path.join(_LOG_DIR, "audit.log")
_CHAIN_HEAD_FILE = _LOG_FILE + ".chain_head"

try:
    os.makedirs(_LOG_DIR, exist_ok=True)
except OSError as exc:
    # Defer failure to first write so non-audit code paths still import.
    logging.getLogger(__name__).warning(
        "audit_log_dir_create_failed dir=%s error=%s", _LOG_DIR, exc
    )

_logger = logging.getLogger(__name__)

audit_logger = logging.getLogger("audit")
audit_logger.setLevel(logging.INFO)
# Prevent duplicate handlers under hot-reload / pytest collection.
if not any(
    isinstance(h, logging.FileHandler)
    and getattr(h, "baseFilename", None) == _LOG_FILE
    for h in audit_logger.handlers
):
    try:
        _handler: logging.Handler = logging.FileHandler(_LOG_FILE, encoding="utf-8")
    except OSError as exc:
        # As a last resort write to stderr so the process is still auditable.
        _logger.error("audit_file_handler_fallback path=%s error=%s", _LOG_FILE, exc)
        _handler = logging.StreamHandler()
    _handler.setFormatter(jsonlogger.JsonFormatter())
    audit_logger.addHandler(_handler)
    audit_logger.propagate = False

# ---------------------------------------------------------------------------
# Dual-write hook (Postgres audit_logs table)
# ---------------------------------------------------------------------------
# The backend application registers a callable that persists a single audit
# event to the database. We keep this module DB-agnostic so capture_service
# (which does not run SQLAlchemy) can share the same file writer.

_DBWriter = Callable[[Dict[str, Any]], None]
_db_writer: Optional[_DBWriter] = None
_db_lock = threading.Lock()

# Hash-chain state (BF6). Persisted to disk alongside the audit log so
# chain continuity survives process restarts.
_chain_lock = threading.Lock()


def _load_chain_head() -> str:
    try:
        with open(_CHAIN_HEAD_FILE, "r", encoding="utf-8") as fh:
            head = fh.read().strip()
    except OSError:
        return GENESIS_HASH
    if len(head) != 64:
        return GENESIS_HASH
    return head


def _store_chain_head(head: str) -> None:
    try:
        with open(_CHAIN_HEAD_FILE, "w", encoding="utf-8") as fh:
            fh.write(head)
    except OSError as exc:
        _logger.warning("chain_head_write_failed path=%s error=%s", _CHAIN_HEAD_FILE, exc)


_chain_head: str = _load_chain_head()


def register_db_writer(writer: Optional[_DBWriter]) -> None:
    """Install (or clear) the fire-and-forget Postgres audit writer."""
    global _db_writer
    with _db_lock:
        _db_writer = writer


def current_chain_head() -> str:
    """Return the current hash-chain head (hex SHA-256). Test/diagnostic use."""
    with _chain_lock:
        return _chain_head


# ---------------------------------------------------------------------------
# Core writer
# ---------------------------------------------------------------------------

def _emit(event: Dict[str, Any]) -> None:
    """Write one audit event to disk, then best-effort to Postgres."""
    global _chain_head
    # Canonicalize the event body first (deterministic key order) so the
    # chain hash is reproducible by any verifier.
    body_json = json.dumps(event, separators=(",", ":"), sort_keys=True)
    with _chain_lock:
        chained = chain_event(body_json, _chain_head)
        wire_event = {
            **event,
            "prev_hash": chained.prev_hash,
            "entry_hash": chained.entry_hash,
        }
        line = json.dumps(wire_event, separators=(",", ":"), sort_keys=True)
        try:
            with open(_LOG_FILE, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError as exc:
            # File-write failure is a hard failure. The audit trail must not be
            # silently lost.
            raise OutsideError(
                ErrorCode.AUDIT_WRITE_FAILED,
                f"audit log file write failed: {exc}",
                status_code=500,
                extra={"path": _LOG_FILE},
            ) from exc
        _chain_head = chained.entry_hash
        _store_chain_head(_chain_head)

    # Also echo to the stdlib logger so container stdout captures the event
    # for Docker / Kubernetes log collection.
    audit_logger.info(line)

    # Fire-and-forget DB write.
    writer = _db_writer
    if writer is not None:
        try:
            writer(wire_event)
        except Exception as exc:  # noqa: BLE001 — DB failure must not propagate
            _logger.warning("audit_db_write_failed error=%s", exc)


# ---------------------------------------------------------------------------
# Public API  (preserved from pre-BF2 callers)
# ---------------------------------------------------------------------------

def log_audit_event(
    action: str,
    actor: str,
    resource: str,
    result: str,
    details: Optional[Dict[str, Any]] = None,
) -> None:
    """Log security-relevant action to the audit trail.

    Args:
        action: What action (ALERT, BLOCK, API_CALL, LOGIN, RULE_MODIFIED).
        actor: Who/what performed action (user, service name, IP).
        resource: What was affected (IP, rule ID, host).
        result: SUCCESS or FAILURE.
        details: Additional context as dict.
    """
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": action,
        "actor": actor,
        "resource": resource,
        "result": result,
        "details": details or {},
    }
    _emit(event)


def log_threat_detected(
    src_ip: str,
    threat_type: str,
    severity: str,
    reason: str,
    engine: str = "unknown",
) -> None:
    """Log detection of threat (AU-3)."""
    log_audit_event(
        action="THREAT_DETECTED",
        actor="detection_engine",
        resource=src_ip,
        result="SUCCESS",
        details={
            "threat_type": threat_type,
            "severity": severity,
            "reason": reason,
            "detection_engine": engine,
        },
    )


def log_response_action(
    action: str,
    src_ip: str,
    reason: str,
    operator: Optional[str] = None,
) -> None:
    """Log response action (block, quarantine, etc.)."""
    log_audit_event(
        action=f"RESPONSE_{action}",
        actor=operator or "system",
        resource=src_ip,
        result="SUCCESS",
        details={"reason": reason},
    )


def log_api_call(
    method: str,
    endpoint: str,
    actor: str,
    status_code: int,
    details: Optional[Dict[str, Any]] = None,
) -> None:
    """Log API call for access control audit (AU-12)."""
    result = "SUCCESS" if 200 <= status_code < 300 else "FAILURE"
    log_audit_event(
        action="API_CALL",
        actor=actor,
        resource=endpoint,
        result=result,
        details={
            "method": method,
            "status_code": status_code,
            **(details or {}),
        },
    )


def log_config_change(
    config_key: str,
    actor: str,
    old_value: Any,
    new_value: Any,
) -> None:
    """Log configuration changes."""
    log_audit_event(
        action="CONFIG_MODIFIED",
        actor=actor,
        resource=config_key,
        result="SUCCESS",
        details={
            "old_value": str(old_value),
            "new_value": str(new_value),
        },
    )


def log_rule_change(
    rule_id: str,
    rule_name: str,
    change_type: str,
    actor: str,
    details: Optional[Dict[str, Any]] = None,
) -> None:
    """Log detection rule changes (CREATE, MODIFY, DELETE, ENABLE, DISABLE)."""
    log_audit_event(
        action=f"RULE_{change_type}",
        actor=actor,
        resource=rule_id,
        result="SUCCESS",
        details={
            "rule_name": rule_name,
            **(details or {}),
        },
    )


def log_authentication_event(
    actor: str,
    success: bool,
    method: str = "api_key",
    details: Optional[Dict[str, Any]] = None,
) -> None:
    """Log authentication events."""
    log_audit_event(
        action="AUTHENTICATION",
        actor=actor,
        resource="api",
        result="SUCCESS" if success else "FAILURE",
        details={
            "method": method,
            **(details or {}),
        },
    )
