"""
MonitorOnlyEnforcer (REM-003 default driver).

Records every decision in a structured audit-log line and never touches
the network. Designed to be the safe boot-time default: a fresh
deployment, a CI runner, or a Windows/macOS dev workstation gets a fully
functional code path that exercises the entire ResponseDecision →
EnforcementRequest → driver pipeline without requiring CAP_NET_ADMIN or
a kernel netfilter table.

The driver also serves as the demotion target when an inline driver
fails its preconditions check (factory.build_enforcer_from_settings).
"""

from __future__ import annotations

import logging
from typing import List

from .base import (
    EnforcementMode,
    EnforcementRequest,
    EnforcementResult,
    Enforcer,
)

logger = logging.getLogger(__name__)


class MonitorOnlyEnforcer(Enforcer):
    """Logs the request; performs no enforcement.

    The recent-decisions ring is bounded so memory cannot grow without
    bound on a long-running container; it's exposed solely for tests
    and the ``/api/v1/enforcement/recent`` debug endpoint (out of scope
    for REM-003 itself).
    """

    mode = EnforcementMode.MONITOR_ONLY
    _RING_SIZE: int = 1000

    def __init__(self) -> None:
        self._recent: List[EnforcementRequest] = []
        logger.info("enforcer_initialized mode=monitor_only")

    def enforce(self, request: EnforcementRequest) -> EnforcementResult:
        # Single-line audit format — operators can grep the container log
        # for ``enforcement_decision`` and pipe through ``jq``-friendly tools.
        logger.info(
            "enforcement_decision mode=monitor_only action=%s severity=%s "
            "flow=%s source=%s reason=%s",
            request.action,
            request.severity,
            request.flow_key,
            request.source,
            request.reason,
        )
        self._recent.append(request)
        if len(self._recent) > self._RING_SIZE:
            # Trim from the head — cheap O(1) on a list this small; we don't
            # use deque because tests need indexed access.
            del self._recent[: len(self._recent) - self._RING_SIZE]
        return EnforcementResult(
            mode=self.mode,
            enforced=False,
            success=True,
            reason="monitor_only: decision logged, no kernel mutation",
        )

    @property
    def recent(self) -> List[EnforcementRequest]:
        """Return a *copy* so callers can iterate without locking."""
        return list(self._recent)
