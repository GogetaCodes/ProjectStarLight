"""
Audit logging utilities - NIST AU-2, AU-3, AU-12 compliance.
All security-relevant actions are logged.
"""
import logging
import json
import os
from datetime import datetime, timezone
from typing import Dict, Any, Optional
from pythonjsonlogger import jsonlogger

# Configure JSON logging for audit trail
_log_dir = os.environ.get("LOG_DIR", "/tmp/logs")
os.makedirs(_log_dir, exist_ok=True)
audit_logger = logging.getLogger("audit")
audit_handler = logging.FileHandler(os.path.join(_log_dir, "audit.log"))
formatter = jsonlogger.JsonFormatter()
audit_handler.setFormatter(formatter)
audit_logger.addHandler(audit_handler)
audit_logger.setLevel(logging.INFO)


def log_audit_event(
    action: str,
    actor: str,
    resource: str,
    result: str,
    details: Optional[Dict[str, Any]] = None
) -> None:
    """
    Log security-relevant action to audit trail.

    Args:
        action: What action (ALERT, BLOCK, API_CALL, LOGIN, RULE_MODIFIED)
        actor: Who/what performed action (user, service name, IP)
        resource: What was affected (IP, rule ID, host)
        result: SUCCESS or FAILURE
        details: Additional context as dict
    """
    audit_event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": action,
        "actor": actor,
        "resource": resource,
        "result": result,
        "details": details or {},
    }

    audit_logger.info(json.dumps(audit_event))


def log_threat_detected(
    src_ip: str,
    threat_type: str,
    severity: str,
    reason: str,
    engine: str = "unknown"
) -> None:
    """Log detection of threat (AU-3)."""
    log_audit_event(
        action="THREAT_DETECTED",
        actor="detection_engine",
        resource=f"{src_ip}",
        result="SUCCESS",
        details={
            "threat_type": threat_type,
            "severity": severity,
            "reason": reason,
            "detection_engine": engine,
        }
    )


def log_response_action(
    action: str,
    src_ip: str,
    reason: str,
    operator: Optional[str] = None
) -> None:
    """Log response action (block, quarantine, etc.)."""
    log_audit_event(
        action=f"RESPONSE_{action}",
        actor=operator or "system",
        resource=f"{src_ip}",
        result="SUCCESS",
        details={"reason": reason}
    )


def log_api_call(
    method: str,
    endpoint: str,
    actor: str,
    status_code: int,
    details: Optional[Dict[str, Any]] = None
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
            **(details or {})
        }
    )


def log_config_change(
    config_key: str,
    actor: str,
    old_value: Any,
    new_value: Any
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
        }
    )


def log_rule_change(
    rule_id: str,
    rule_name: str,
    change_type: str,  # CREATE, MODIFY, DELETE, ENABLE, DISABLE
    actor: str,
    details: Optional[Dict[str, Any]] = None
) -> None:
    """Log detection rule changes."""
    log_audit_event(
        action=f"RULE_{change_type}",
        actor=actor,
        resource=rule_id,
        result="SUCCESS",
        details={
            "rule_name": rule_name,
            **(details or {})
        }
    )


def log_authentication_event(
    actor: str,
    success: bool,
    method: str = "api_key",
    details: Optional[Dict[str, Any]] = None
) -> None:
    """Log authentication events."""
    log_audit_event(
        action="AUTHENTICATION",
        actor=actor,
        resource="api",
        result="SUCCESS" if success else "FAILURE",
        details={
            "method": method,
            **(details or {})
        }
    )
