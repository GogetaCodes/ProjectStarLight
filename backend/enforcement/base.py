"""
Enforcement contracts (REM-003).

Pure typing/dataclass module — no Linux-specific imports. Safe to import
on every host the backend runs on (Windows dev box, macOS, Linux
container).
"""

from __future__ import annotations

import enum
import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

logger = logging.getLogger(__name__)


class EnforcementMode(str, enum.Enum):
    """Operating modes for the enforcement layer."""

    MONITOR_ONLY = "monitor_only"
    INLINE = "inline"
    SYSLOG = "syslog"

    @classmethod
    def from_value(cls, raw: Optional[str]) -> "EnforcementMode":
        """Lenient parser — unknown / blank values fall back to monitor-only."""
        if not raw:
            return cls.MONITOR_ONLY
        try:
            return cls(raw.strip().lower())
        except ValueError:
            logger.warning(
                "enforcement_mode_unknown value=%r — falling back to monitor_only",
                raw,
            )
            return cls.MONITOR_ONLY


class EnforcementError(RuntimeError):
    """Base class for enforcement faults; subclasses are caught and logged."""


class EnforcementUnavailableError(EnforcementError):
    """Raised when a driver's runtime preconditions cannot be satisfied.

    The factory catches this and demotes to :class:`MonitorOnlyEnforcer`
    rather than letting the application crash at boot.
    """


@dataclass(frozen=True)
class EnforcementRequest:
    """Driver-agnostic request envelope.

    Built by the upstream caller (``flow_routes`` / worker) from a
    :class:`backend.response.engine.ResponseDecision`. Drivers translate
    this into iptables rules, syslog messages, or audit-log lines as
    appropriate for the active mode.

    Attributes:
        action: One of ALLOW / DROP / ALERT / RATE_LIMIT / QUARANTINE /
            REDIRECT_HONEYPOT (mirrors ``ResponseAction``). Drivers MAY
            no-op for actions they do not implement (e.g. monitor_only
            no-ops everything; iptables no-ops ALERT).
        severity: ResponseDecision severity (NONE / LOW / ... / CRITICAL).
        flow_key: Canonical flow id ``"src_ip:src_port-dst_ip:dst_port/proto"``.
        src_ip / dst_ip / src_port / dst_port / protocol: parsed flow tuple.
            Drivers must validate these themselves before passing to a
            kernel API; the factory does not pre-validate to keep the
            contract permissive for upstream callers.
        reason: Free-text explanation written into the audit log.
        source: Origin engine (POLICY / SIGNATURE / ML / ...).
        ttl_seconds: Auto-expire window for inline rules. ``None`` means
            "use driver default" (`IPTABLES_AUTO_EXPIRE` setting).
    """

    action: str
    severity: str
    flow_key: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str  # "tcp" / "udp" / "icmp"
    reason: str
    source: str
    ttl_seconds: Optional[int] = None
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


@dataclass(frozen=True)
class EnforcementResult:
    """Outcome of a driver's enforcement attempt."""

    mode: EnforcementMode
    enforced: bool
    """True iff the driver actually mutated state (added a rule / sent a syslog
    packet). Monitor-only always returns False with success=True."""
    success: bool
    """False only on driver fault. Application code should NOT fail-open on
    success=False; the audit row stays in place via ``reason``."""
    reason: str
    """Human-readable summary — written to the audit log unmodified."""


class Enforcer(ABC):
    """Driver interface. Implementations live in sibling modules."""

    mode: EnforcementMode

    @abstractmethod
    def enforce(self, request: EnforcementRequest) -> EnforcementResult:
        """Apply *request*. MUST NOT raise; convert faults to a result with
        ``success=False`` so the caller can log and move on."""

    def close(self) -> None:  # pragma: no cover — default no-op
        """Release any held kernel handles. Optional override."""
        return
