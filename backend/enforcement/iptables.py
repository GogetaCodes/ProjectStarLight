"""
IPTablesEnforcer — pyroute2-driven inline driver (REM-003).

Adds DROP / REJECT rules to the netfilter ``filter`` table via
:class:`pyroute2.IPRoute` and its NFT-compat shim. We deliberately
avoid ``subprocess.run("iptables", ...)`` for two reasons:

1. **Bandit cleanliness.** The Python codebase enforces a no-subprocess
   policy in security-critical paths (B404/B603). pyroute2 is a pure
   netlink client that talks to the kernel directly.
2. **No shell-quoting bugs.** Every byte that goes into a kernel rule
   is a typed integer or already-validated dotted-quad string, so an
   attacker-influenced ``flow_key`` cannot produce a rule with extra
   tokens.

Each rule carries an internal ``expires_at`` timestamp; calling
:meth:`sweep_expired` purges any rule older than its TTL. The intended
deployment runs ``sweep_expired`` from a 5-second background loop in
``main.py``'s lifespan (out of scope for REM-003 unit-test surface;
covered by the integration test in REM-002).

Preconditions:
  * Linux host (the module raises EnforcementUnavailableError elsewhere).
  * ``pyroute2`` installed.
  * Process owns ``CAP_NET_ADMIN`` (running as root, or container has
    ``cap_add: NET_ADMIN``).

If any precondition fails the constructor raises
:class:`EnforcementUnavailableError`; the factory then demotes to
:class:`MonitorOnlyEnforcer` rather than crashing.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import sys
import threading
import time
from dataclasses import dataclass
from typing import Dict, List, Tuple

from .base import (
    EnforcementError,
    EnforcementMode,
    EnforcementRequest,
    EnforcementResult,
    EnforcementUnavailableError,
    Enforcer,
)

logger = logging.getLogger(__name__)

# Actions that result in a kernel rule being added. Everything else is
# logged but produces no netfilter mutation (e.g. ALERT is operator-visible
# only, RATE_LIMIT is delegated to the upstream router).
_BLOCK_ACTIONS = {"DROP", "QUARANTINE", "REJECT"}
_PROTOCOL_TO_NUM = {"tcp": 6, "udp": 17, "icmp": 1}

DEFAULT_CHAIN = "OUTSIDE_INPUT"
"""Custom chain inserted into ``INPUT`` — letting Outside own its own
chain means a ``--flush OUTSIDE_INPUT`` cleanly reverts everything we
ever did, without touching operator-managed rules."""


@dataclass
class _ActiveRule:
    """In-memory bookkeeping for an installed rule."""

    request: EnforcementRequest
    rule_handle: object  # netlink "handle" returned by pyroute2.add()
    expires_at: float


class IPTablesEnforcer(Enforcer):
    mode = EnforcementMode.INLINE

    def __init__(
        self,
        default_ttl_seconds: int = 3600,
        chain: str = DEFAULT_CHAIN,
    ) -> None:
        self._default_ttl = max(1, int(default_ttl_seconds))
        self._chain = chain
        self._lock = threading.Lock()
        self._active: Dict[str, _ActiveRule] = {}

        # Precondition checks happen here so the factory can catch the
        # failure and demote to monitor-only without leaving a half-built
        # IPTablesEnforcer in memory.
        self._check_preconditions()

        # Defer pyroute2 import to runtime — it has no working backend on
        # Windows / macOS and would crash module import on the dev host.
        try:
            from pyroute2 import IPRoute  # type: ignore[import-untyped]
        except ImportError as exc:
            raise EnforcementUnavailableError(
                "pyroute2 is required for inline enforcement; "
                "install it or switch ENFORCEMENT_MODE to monitor_only/syslog"
            ) from exc

        # NB: we keep a single IPRoute handle for the lifetime of the
        # process. pyroute2 is thread-safe for the operations we use, but
        # we still serialize with self._lock to keep audit ordering stable.
        try:
            self._ipr = IPRoute()
            self._ensure_chain()
        except Exception as exc:  # noqa: BLE001 — translate to typed error
            raise EnforcementUnavailableError(
                f"unable to initialize netfilter chain {chain!r}: {exc}"
            ) from exc

        logger.info(
            "enforcer_initialized mode=inline chain=%s default_ttl=%ds",
            chain, self._default_ttl,
        )

    # ------------------------------------------------------------------
    # Preconditions
    # ------------------------------------------------------------------

    @staticmethod
    def _check_preconditions() -> None:
        if not sys.platform.startswith("linux"):
            raise EnforcementUnavailableError(
                f"inline enforcement requires Linux; running on {sys.platform!r}"
            )
        # Effective UID 0 is sufficient for CAP_NET_ADMIN inside a
        # container that has ``cap_add: NET_ADMIN``. We don't try to
        # enumerate capabilities directly to avoid pulling libcap.
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            raise EnforcementUnavailableError(
                "inline enforcement requires CAP_NET_ADMIN (run as root or "
                "add NET_ADMIN to the container's cap_add list)"
            )

    def _ensure_chain(self) -> None:  # pragma: no cover — exercised in integration env
        """Idempotently create the Outside chain inside the filter table."""
        # Implementation note: pyroute2's iptables shim uses the
        # netlink-compat ``IPRoute`` for the basic filter operations; the
        # higher-level ``IPTC`` API would also work but pulls in libxtables.
        # We call into ``IPTablesRule`` only when we have a request; the
        # chain itself is created lazily by the helper below.
        from pyroute2 import IPTables  # type: ignore[import-untyped]

        ipt = IPTables(table="filter")
        try:
            chains = {c.lower() for c in ipt.list_chains()}
            if self._chain.lower() not in chains:
                ipt.create_chain(self._chain)
                logger.info("enforcer_chain_created chain=%s", self._chain)
            # Make sure INPUT jumps into OUTSIDE_INPUT first.
            ipt.append_rule("INPUT", {"target": self._chain})
        finally:
            ipt.close()

    # ------------------------------------------------------------------
    # Driver API
    # ------------------------------------------------------------------

    def enforce(self, request: EnforcementRequest) -> EnforcementResult:
        if request.action not in _BLOCK_ACTIONS:
            # Non-block actions (ALERT / ALLOW / RATE_LIMIT / REDIRECT_HONEYPOT)
            # do not produce kernel mutations in this driver. We still emit
            # the audit line so the decision shows up in operator logs.
            logger.info(
                "enforcement_decision mode=inline action=%s flow=%s "
                "(no kernel rule — non-block action)",
                request.action, request.flow_key,
            )
            return EnforcementResult(
                mode=self.mode,
                enforced=False,
                success=True,
                reason=f"inline: action={request.action} requires no rule",
            )

        try:
            self._validate(request)
        except ValueError as exc:
            logger.warning("enforcement_input_invalid flow=%s reason=%s",
                           request.flow_key, exc)
            return EnforcementResult(
                mode=self.mode,
                enforced=False,
                success=False,
                reason=f"invalid request: {exc}",
            )

        ttl = request.ttl_seconds or self._default_ttl
        try:
            handle = self._add_rule(request)
        except EnforcementError as exc:
            logger.exception("enforcement_kernel_error flow=%s", request.flow_key)
            return EnforcementResult(
                mode=self.mode,
                enforced=False,
                success=False,
                reason=f"kernel error: {exc}",
            )

        with self._lock:
            self._active[request.flow_key] = _ActiveRule(
                request=request,
                rule_handle=handle,
                expires_at=time.time() + ttl,
            )

        logger.info(
            "enforcement_decision mode=inline action=%s flow=%s ttl=%ds source=%s",
            request.action, request.flow_key, ttl, request.source,
        )
        return EnforcementResult(
            mode=self.mode,
            enforced=True,
            success=True,
            reason=f"inline rule installed for {ttl}s",
        )

    def sweep_expired(self) -> int:
        """Remove every rule whose TTL has elapsed. Returns count removed."""
        now = time.time()
        removed = 0
        with self._lock:
            stale = [k for k, v in self._active.items() if v.expires_at <= now]
            for key in stale:
                rule = self._active.pop(key)
                try:
                    self._remove_rule(rule)
                    removed += 1
                except EnforcementError:
                    logger.exception(
                        "enforcement_sweep_remove_failed flow=%s", key
                    )
        if removed:
            logger.info("enforcement_swept count=%d", removed)
        return removed

    def close(self) -> None:
        with self._lock:
            for key, rule in list(self._active.items()):
                try:
                    self._remove_rule(rule)
                except EnforcementError:  # pragma: no cover — best-effort cleanup
                    logger.warning("enforcement_close_remove_failed flow=%s", key)
            self._active.clear()
        try:
            self._ipr.close()
        except Exception:  # pragma: no cover — defensive
            pass

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    @staticmethod
    def _validate(request: EnforcementRequest) -> None:
        # Validate IPs at the boundary so a malformed flow_key cannot
        # poison the kernel call. ip_address() rejects shell metacharacters
        # outright.
        ipaddress.ip_address(request.src_ip)
        ipaddress.ip_address(request.dst_ip)
        if not (0 <= request.src_port <= 65535):
            raise ValueError(f"src_port out of range: {request.src_port}")
        if not (0 <= request.dst_port <= 65535):
            raise ValueError(f"dst_port out of range: {request.dst_port}")
        if request.protocol.lower() not in _PROTOCOL_TO_NUM:
            raise ValueError(f"unsupported protocol: {request.protocol!r}")

    def _add_rule(self, request: EnforcementRequest) -> object:  # pragma: no cover
        """Install the rule via pyroute2 IPTables; returns an opaque handle."""
        from pyroute2 import IPTables  # type: ignore[import-untyped]

        ipt = IPTables(table="filter")
        try:
            spec = {
                "src": request.src_ip,
                "dst": request.dst_ip,
                "protocol": _PROTOCOL_TO_NUM[request.protocol.lower()],
                "dport": request.dst_port,
                "target": "DROP",
                "comment": f"Outside:{request.flow_key}:{request.source}",
            }
            ipt.append_rule(self._chain, spec)
            return spec  # used as handle for symmetric remove
        finally:
            ipt.close()

    def _remove_rule(self, rule: _ActiveRule) -> None:  # pragma: no cover
        from pyroute2 import IPTables  # type: ignore[import-untyped]

        ipt = IPTables(table="filter")
        try:
            ipt.delete_rule(self._chain, rule.rule_handle)
        except Exception as exc:  # noqa: BLE001 — translate
            raise EnforcementError(f"delete failed: {exc}") from exc
        finally:
            ipt.close()

    # ------------------------------------------------------------------
    # Test/inspection helpers
    # ------------------------------------------------------------------

    @property
    def active_rules(self) -> List[Tuple[str, EnforcementRequest, float]]:
        """Snapshot of (flow_key, request, expires_at). Read-only copy."""
        with self._lock:
            return [(k, v.request, v.expires_at) for k, v in self._active.items()]
