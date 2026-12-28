"""
SyslogEnforcer (REM-003).

Forwards each enforcement decision as a structured CEF (Common Event
Format) message to ``SYSLOG_SERVER:SYSLOG_PORT``. Use this driver when
the Outside appliance sits *next to* — not in line with — an enterprise
firewall (PAN-OS / Fortinet / pfSense) that consumes CEF feeds from
its SIEM. The kernel datapath is never touched on the Outside host.

We use the standard library :class:`logging.handlers.SysLogHandler` so
no third-party dependency is added; the handler is bound once and
reused across requests (creating it per-call would leak file
descriptors).
"""

from __future__ import annotations

import logging
import logging.handlers
from typing import Tuple

from .base import (
    EnforcementMode,
    EnforcementRequest,
    EnforcementResult,
    EnforcementUnavailableError,
    Enforcer,
)

logger = logging.getLogger(__name__)


def _cef(request: EnforcementRequest) -> str:
    """Render *request* as an ArcSight CEF v0 line.

    CEF format:
        CEF:0|Vendor|Product|Version|SignatureID|Name|Severity|Extension
    """
    severity_map = {"NONE": 0, "LOW": 3, "MEDIUM": 5, "HIGH": 7, "CRITICAL": 10}
    cef_severity = severity_map.get(request.severity.upper(), 5)

    # Extension fields use ``key=value`` separated by spaces; values with
    # ``=`` or ``\`` must be escaped per the CEF spec.
    def esc(value: object) -> str:
        s = str(value)
        return s.replace("\\", "\\\\").replace("=", "\\=").replace("|", "\\|")

    extension = (
        f"src={esc(request.src_ip)} dst={esc(request.dst_ip)} "
        f"spt={request.src_port} dpt={request.dst_port} "
        f"proto={esc(request.protocol)} "
        f"act={esc(request.action)} "
        f"reason={esc(request.reason)} "
        f"source={esc(request.source)} "
        f"flowKey={esc(request.flow_key)}"
    )
    return (
        f"CEF:0|Outside|Outside|1.0|{esc(request.action)}|"
        f"Outside-{esc(request.action)}-{esc(request.severity)}|"
        f"{cef_severity}|{extension}"
    )


class SyslogEnforcer(Enforcer):
    mode = EnforcementMode.SYSLOG

    def __init__(self, server: str, port: int = 514) -> None:
        if not server:
            raise EnforcementUnavailableError(
                "syslog enforcement requires SYSLOG_SERVER to be set"
            )
        if not (0 < port <= 65535):
            raise EnforcementUnavailableError(
                f"syslog enforcement got out-of-range SYSLOG_PORT={port}"
            )
        self._server: Tuple[str, int] = (server, port)
        try:
            self._handler = logging.handlers.SysLogHandler(
                address=self._server,
                facility=logging.handlers.SysLogHandler.LOG_LOCAL4,
            )
        except OSError as exc:
            raise EnforcementUnavailableError(
                f"unable to open syslog socket to {server}:{port}: {exc}"
            ) from exc

        # Bind to a dedicated logger so we can tune format/levels without
        # interfering with the rest of the application logger tree.
        self._cef_logger = logging.getLogger("outside.enforcement.syslog")
        self._cef_logger.setLevel(logging.INFO)
        self._cef_logger.addHandler(self._handler)
        self._cef_logger.propagate = False

        logger.info(
            "enforcer_initialized mode=syslog server=%s port=%d", server, port
        )

    def enforce(self, request: EnforcementRequest) -> EnforcementResult:
        try:
            self._cef_logger.info(_cef(request))
        except Exception as exc:  # noqa: BLE001 — translate
            logger.exception("enforcement_syslog_send_failed flow=%s", request.flow_key)
            return EnforcementResult(
                mode=self.mode,
                enforced=False,
                success=False,
                reason=f"syslog transport error: {exc}",
            )

        # Mirror the audit row to the application log, exactly like the
        # other drivers do, so operators can correlate decisions even when
        # the upstream syslog collector is down.
        logger.info(
            "enforcement_decision mode=syslog action=%s flow=%s server=%s",
            request.action, request.flow_key, self._server[0],
        )
        return EnforcementResult(
            mode=self.mode,
            enforced=True,
            success=True,
            reason=f"CEF event delivered to {self._server[0]}:{self._server[1]}",
        )

    def close(self) -> None:
        try:
            self._handler.close()
        except Exception:  # pragma: no cover — defensive
            pass
        self._cef_logger.removeHandler(self._handler)
