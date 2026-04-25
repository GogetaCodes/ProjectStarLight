"""
Unit tests for ``backend.enforcement`` (REM-003).

Covers the three driver-agnostic concerns:
  * :class:`EnforcementMode` parsing (case insensitive, fallback to safe default).
  * :class:`MonitorOnlyEnforcer` happy path + ring buffer.
  * :class:`SyslogEnforcer` happy path, CEF rendering, validation errors.
  * :func:`build_enforcer_from_settings` factory: each mode returns the right
    class, and any precondition failure demotes to monitor-only rather than
    crashing.

The Linux-specific :class:`IPTablesEnforcer` netlink path is exercised by the
integration test in REM-002 (needs ``CAP_NET_ADMIN`` and a live kernel filter
table). Here we verify only the precondition guard, which is portable.
"""

from __future__ import annotations

import logging
import sys
from types import SimpleNamespace
from unittest.mock import patch

import pytest

# The package is importable on every host (Windows / macOS / Linux) — only
# the iptables driver does platform-specific work, and that lives behind
# a lazy import in the factory.
from enforcement import (
    EnforcementMode,
    EnforcementRequest,
    MonitorOnlyEnforcer,
    build_enforcer_from_settings,
)
from enforcement.base import EnforcementUnavailableError
from enforcement.syslog import SyslogEnforcer, _cef


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def sample_request() -> EnforcementRequest:
    return EnforcementRequest(
        action="DROP",
        severity="HIGH",
        flow_key="10.0.0.5:54321->8.8.8.8:443:tcp",
        src_ip="10.0.0.5",
        dst_ip="8.8.8.8",
        src_port=54321,
        dst_port=443,
        protocol="tcp",
        reason="ML classified MALICIOUS confidence=0.94",
        source="ML",
    )


# ---------------------------------------------------------------------------
# EnforcementMode parsing
# ---------------------------------------------------------------------------

class TestEnforcementMode:
    """Lenient parsing — operator typos must not keep the API offline."""

    def test_canonical_values_parse(self) -> None:
        assert EnforcementMode.from_value("monitor_only") is EnforcementMode.MONITOR_ONLY
        assert EnforcementMode.from_value("inline") is EnforcementMode.INLINE
        assert EnforcementMode.from_value("syslog") is EnforcementMode.SYSLOG

    def test_case_and_whitespace_normalized(self) -> None:
        assert EnforcementMode.from_value("  Inline  ") is EnforcementMode.INLINE
        assert EnforcementMode.from_value("MONITOR_ONLY") is EnforcementMode.MONITOR_ONLY

    @pytest.mark.parametrize("raw", ["", None, "not-a-real-mode", "block-everything"])
    def test_invalid_falls_back_to_monitor_only(self, raw) -> None:
        # The factory's safety contract: a typo must NEVER select an enforcing
        # driver. Always demote to the safe default.
        assert EnforcementMode.from_value(raw) is EnforcementMode.MONITOR_ONLY


# ---------------------------------------------------------------------------
# MonitorOnlyEnforcer
# ---------------------------------------------------------------------------

class TestMonitorOnlyEnforcer:

    def test_enforce_returns_unenforced_success(self, sample_request) -> None:
        enf = MonitorOnlyEnforcer()
        result = enf.enforce(sample_request)
        assert result.mode is EnforcementMode.MONITOR_ONLY
        assert result.enforced is False  # never touches the kernel
        assert result.success is True
        assert "monitor_only" in result.reason

    def test_recent_buffer_records_each_request(self, sample_request) -> None:
        enf = MonitorOnlyEnforcer()
        enf.enforce(sample_request)
        enf.enforce(sample_request)
        assert len(enf.recent) == 2
        assert enf.recent[0] is sample_request

    def test_ring_size_caps_memory(self, sample_request) -> None:
        # Push more than the ring's bound and ensure trimming occurs from
        # the head — long-running deployments must not grow unbounded.
        enf = MonitorOnlyEnforcer()
        enf._RING_SIZE = 5  # type: ignore[attr-defined] — tighten for the test
        for _ in range(20):
            enf.enforce(sample_request)
        assert len(enf.recent) == 5

    def test_audit_log_emits_decision(self, sample_request, caplog) -> None:
        # Audit-line shape is part of the operator-facing contract; greppable
        # ``enforcement_decision mode=monitor_only`` token must remain stable.
        enf = MonitorOnlyEnforcer()
        with caplog.at_level(logging.INFO, logger="enforcement.monitor_only"):
            enf.enforce(sample_request)
        assert any("enforcement_decision" in rec.getMessage() for rec in caplog.records)
        assert any("monitor_only" in rec.getMessage() for rec in caplog.records)


# ---------------------------------------------------------------------------
# SyslogEnforcer
# ---------------------------------------------------------------------------

class TestSyslogEnforcer:

    def test_constructor_rejects_blank_server(self) -> None:
        with pytest.raises(EnforcementUnavailableError):
            SyslogEnforcer(server="", port=514)

    @pytest.mark.parametrize("port", [0, -1, 65536, 99999])
    def test_constructor_rejects_invalid_port(self, port) -> None:
        with pytest.raises(EnforcementUnavailableError):
            SyslogEnforcer(server="syslog.example.test", port=port)

    def test_cef_renders_required_fields(self, sample_request) -> None:
        line = _cef(sample_request)
        # CEF prefix + every extension key the SIEM relies on.
        assert line.startswith("CEF:0|AEGIS|AIFirewall|1.0|DROP|")
        for token in ("src=10.0.0.5", "dst=8.8.8.8", "spt=54321", "dpt=443",
                      "proto=tcp", "act=DROP", "source=ML"):
            assert token in line

    def test_cef_escapes_pipe_and_equals(self) -> None:
        # An attacker-influenced ``reason`` containing CEF metacharacters
        # must not break the parser on the receiving SIEM.
        req = EnforcementRequest(
            action="ALERT", severity="LOW", flow_key="x", src_ip="1.1.1.1",
            dst_ip="2.2.2.2", src_port=1, dst_port=1, protocol="tcp",
            reason="weird=val|pipe", source="ML",
        )
        line = _cef(req)
        assert "weird\\=val\\|pipe" in line

    def test_enforce_returns_success_when_handler_accepts(self, sample_request) -> None:
        enf = SyslogEnforcer.__new__(SyslogEnforcer)
        # Bypass the real socket — the SyslogHandler init is what we're
        # avoiding; we still want to exercise enforce()'s branching.
        enf._server = ("syslog.example.test", 514)  # type: ignore[attr-defined]
        enf.mode = EnforcementMode.SYSLOG  # type: ignore[attr-defined]

        sent = []

        class _FakeLogger:
            def info(self, msg):
                sent.append(msg)

        enf._cef_logger = _FakeLogger()  # type: ignore[attr-defined]
        result = enf.enforce(sample_request)
        assert result.success is True
        assert result.enforced is True
        assert sent and sent[0].startswith("CEF:0|AEGIS|AIFirewall|1.0|DROP|")

    def test_enforce_returns_failure_when_handler_raises(self, sample_request) -> None:
        enf = SyslogEnforcer.__new__(SyslogEnforcer)
        enf._server = ("syslog.example.test", 514)  # type: ignore[attr-defined]
        enf.mode = EnforcementMode.SYSLOG  # type: ignore[attr-defined]

        class _ExplodingLogger:
            def info(self, _msg):
                raise OSError("connection refused")

        enf._cef_logger = _ExplodingLogger()  # type: ignore[attr-defined]
        result = enf.enforce(sample_request)
        # Driver MUST NOT raise even when the upstream syslog collector
        # is unreachable — application code relies on that contract.
        assert result.success is False
        assert "connection refused" in result.reason


# ---------------------------------------------------------------------------
# build_enforcer_from_settings
# ---------------------------------------------------------------------------

class TestFactory:

    def test_default_returns_monitor_only(self) -> None:
        settings = SimpleNamespace()  # no ENFORCEMENT_MODE attribute at all
        enf = build_enforcer_from_settings(settings)
        assert isinstance(enf, MonitorOnlyEnforcer)

    def test_explicit_monitor_only(self) -> None:
        settings = SimpleNamespace(ENFORCEMENT_MODE="monitor_only")
        enf = build_enforcer_from_settings(settings)
        assert isinstance(enf, MonitorOnlyEnforcer)

    def test_unknown_mode_demotes(self) -> None:
        settings = SimpleNamespace(ENFORCEMENT_MODE="paranoid_block_all")
        enf = build_enforcer_from_settings(settings)
        assert isinstance(enf, MonitorOnlyEnforcer)

    def test_inline_on_non_linux_demotes(self) -> None:
        settings = SimpleNamespace(
            ENFORCEMENT_MODE="inline", IPTABLES_AUTO_EXPIRE=600,
        )
        # On any non-Linux dev host (or container without root) the inline
        # driver fails preconditions and the factory demotes — never raises.
        if sys.platform.startswith("linux"):
            pytest.skip("skipping demotion check on Linux runners")
        enf = build_enforcer_from_settings(settings)
        assert isinstance(enf, MonitorOnlyEnforcer)

    def test_syslog_without_server_demotes(self) -> None:
        settings = SimpleNamespace(
            ENFORCEMENT_MODE="syslog", SYSLOG_SERVER="", SYSLOG_PORT=514,
        )
        enf = build_enforcer_from_settings(settings)
        assert isinstance(enf, MonitorOnlyEnforcer)

    def test_syslog_with_server_returns_syslog_enforcer(self) -> None:
        settings = SimpleNamespace(
            ENFORCEMENT_MODE="syslog",
            SYSLOG_SERVER="syslog.example.test",
            SYSLOG_PORT=514,
        )
        # SyslogHandler attempts a UDP socket connection at construction
        # time. We patch it out so the test does not require a live
        # collector.
        with patch("logging.handlers.SysLogHandler.__init__", return_value=None):
            with patch("logging.handlers.SysLogHandler.close", return_value=None):
                enf = build_enforcer_from_settings(settings)
        assert isinstance(enf, SyslogEnforcer)

    def test_factory_never_raises_even_on_internal_error(self) -> None:
        # Hostile settings object that throws on attribute access — factory
        # must still produce a usable enforcer (safe default).
        class _Hostile:
            def __getattribute__(self, name):
                if name == "ENFORCEMENT_MODE":
                    return "monitor_only"
                raise RuntimeError(f"boom on {name}")

        enf = build_enforcer_from_settings(_Hostile())
        assert isinstance(enf, MonitorOnlyEnforcer)
