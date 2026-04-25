"""
Enforcer factory (REM-003).

The factory is the only place application code should look at the
``ENFORCEMENT_MODE`` setting. It centralises the demotion logic:

* ``monitor_only`` → :class:`MonitorOnlyEnforcer` always (it has no
  preconditions).
* ``inline`` → :class:`IPTablesEnforcer` if Linux + pyroute2 + root;
  otherwise demote to monitor-only with a WARN.
* ``syslog`` → :class:`SyslogEnforcer` if SYSLOG_SERVER is set; otherwise
  demote to monitor-only with a WARN.

The function never raises so a misconfigured ENFORCEMENT_MODE cannot
keep the API offline; it just falls back to safe-by-default monitor-only.
"""

from __future__ import annotations

import logging
from typing import Optional

from .base import (
    Enforcer,
    EnforcementMode,
    EnforcementUnavailableError,
)
from .monitor_only import MonitorOnlyEnforcer

logger = logging.getLogger(__name__)


def build_enforcer_from_settings(settings: object) -> Enforcer:
    """Construct the configured driver, falling back to monitor-only on error.

    *settings* is duck-typed — any object exposing the documented
    attributes (ENFORCEMENT_MODE, IPTABLES_AUTO_EXPIRE, SYSLOG_SERVER,
    SYSLOG_PORT) is accepted. This keeps the factory unit-testable
    without a full pydantic Settings instance.
    """
    raw_mode = getattr(settings, "ENFORCEMENT_MODE", None)
    mode = EnforcementMode.from_value(raw_mode)

    if mode is EnforcementMode.MONITOR_ONLY:
        return MonitorOnlyEnforcer()

    if mode is EnforcementMode.INLINE:
        ttl: int = int(getattr(settings, "IPTABLES_AUTO_EXPIRE", 3600))
        try:
            from .iptables import IPTablesEnforcer  # local import: pyroute2
            return IPTablesEnforcer(default_ttl_seconds=ttl)
        except EnforcementUnavailableError as exc:
            logger.warning(
                "enforcer_inline_unavailable reason=%s — demoting to monitor_only",
                exc,
            )
            return MonitorOnlyEnforcer()
        except Exception:  # noqa: BLE001 — never crash boot on enforcer issues
            logger.exception(
                "enforcer_inline_init_failed — demoting to monitor_only"
            )
            return MonitorOnlyEnforcer()

    if mode is EnforcementMode.SYSLOG:
        server: Optional[str] = getattr(settings, "SYSLOG_SERVER", "") or ""
        port: int = int(getattr(settings, "SYSLOG_PORT", 514))
        try:
            from .syslog import SyslogEnforcer
            return SyslogEnforcer(server=server, port=port)
        except EnforcementUnavailableError as exc:
            logger.warning(
                "enforcer_syslog_unavailable reason=%s — demoting to monitor_only",
                exc,
            )
            return MonitorOnlyEnforcer()
        except Exception:  # noqa: BLE001
            logger.exception(
                "enforcer_syslog_init_failed — demoting to monitor_only"
            )
            return MonitorOnlyEnforcer()

    # Should be unreachable thanks to EnforcementMode.from_value(), but be
    # explicit so a future enum value cannot silently crash the API.
    logger.warning("enforcer_unknown_mode mode=%r — using monitor_only", mode)
    return MonitorOnlyEnforcer()
