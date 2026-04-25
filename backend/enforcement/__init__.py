"""
backend.enforcement
===================

REM-003 — adaptive-response enforcement layer.

Three drivers, selected via the ``ENFORCEMENT_MODE`` setting:

* ``monitor_only`` (default) — :class:`MonitorOnlyEnforcer`. Records the
  decision but never touches the network. Safe for CI, dev workstations,
  and any deployment where the appliance is bridged in passive (SPAN)
  mode. Production deployments MUST start here, observe FPR for ≥ 24h,
  then promote to ``inline`` once the operator is satisfied.

* ``inline`` — :class:`IPTablesEnforcer`. Adds REJECT/DROP rules to the
  Linux netfilter table via :mod:`pyroute2.IPRoute` (no ``subprocess``,
  clean Bandit). Requires ``CAP_NET_ADMIN`` on the backend container.
  Each rule carries an expiry so a transient FP cannot cause a permanent
  outage; a background sweeper removes expired rules.

* ``syslog`` — :class:`SyslogEnforcer`. Emits a structured CEF/RFC-5424
  message to ``SYSLOG_SERVER:SYSLOG_PORT`` for an upstream firewall
  (PAN-OS / Fortinet / pfSense) to act on. The appliance itself never
  modifies its own datapath.

The factory :func:`build_enforcer_from_settings` is what application code
should call; it isolates every driver-specific import behind the mode
flag so that ``pyroute2`` is *not* imported on Windows / macOS dev hosts
where it has no working backend. Drivers raise
:class:`EnforcementUnavailableError` if their runtime preconditions are
unmet (missing capability, library not installed); the factory falls
back to :class:`MonitorOnlyEnforcer` and logs the demotion.

This package contains **no flow-routing code** — the upstream caller
(``flow_routes`` and the worker) decides whether a
:class:`backend.response.engine.ResponseDecision` warrants enforcement
and translates it into the :class:`EnforcementRequest` consumed here.
"""

from __future__ import annotations

from .base import (
    EnforcementError,
    EnforcementMode,
    EnforcementRequest,
    EnforcementResult,
    EnforcementUnavailableError,
    Enforcer,
)
from .factory import build_enforcer_from_settings
from .monitor_only import MonitorOnlyEnforcer

__all__ = [
    "Enforcer",
    "EnforcementMode",
    "EnforcementRequest",
    "EnforcementResult",
    "EnforcementError",
    "EnforcementUnavailableError",
    "MonitorOnlyEnforcer",
    "build_enforcer_from_settings",
]
