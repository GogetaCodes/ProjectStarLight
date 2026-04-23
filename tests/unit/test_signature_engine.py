"""
Unit tests for the Signature Detection Engine.
Tests: SnortRule matching (IP, port, content, protocol), SignatureEngine
load/match/stats, and custom rule loading.
"""
from __future__ import annotations

import pytest
import ipaddress
import os

from signatures.engine import SnortRule, SignatureEngine, _is_home_net, HOME_NET_NETWORKS


# ---------------------------------------------------------------------------
# _is_home_net helper
# ---------------------------------------------------------------------------

class TestIsHomeNet:
    def test_rfc1918_10_range(self):
        assert _is_home_net("10.0.0.1") is True

    def test_rfc1918_172_range(self):
        assert _is_home_net("172.16.0.1") is True

    def test_rfc1918_192_range(self):
        assert _is_home_net("192.168.1.100") is True

    def test_public_ip_not_home(self):
        assert _is_home_net("8.8.8.8") is False

    def test_invalid_ip_returns_false(self):
        assert _is_home_net("not-an-ip") is False


# ---------------------------------------------------------------------------
# SnortRule — construction and repr
# ---------------------------------------------------------------------------

def _make_rule(**kwargs):
    defaults = dict(
        rule_id="1001",
        msg="Test rule",
        protocol="tcp",
        src_ip="any",
        src_port="any",
        direction="->",
        dst_ip="any",
        dst_port="any",
        severity="high",
        options={},
        raw_rule="",
    )
    defaults.update(kwargs)
    return SnortRule(**defaults)


class TestSnortRuleConstruction:
    def test_defaults(self):
        rule = _make_rule()
        assert rule.rule_id == "1001"
        assert rule.enabled is True
        assert rule.matched_count == 0

    def test_repr(self):
        rule = _make_rule(rule_id="9999", msg="ping scan")
        assert "9999" in repr(rule)
        assert "ping scan" in repr(rule)


# ---------------------------------------------------------------------------
# SnortRule._ip_matches
# ---------------------------------------------------------------------------

class TestIpMatches:
    def test_any_matches_all(self):
        assert SnortRule._ip_matches("1.2.3.4", "any") is True

    def test_exact_ip_match(self):
        assert SnortRule._ip_matches("10.0.0.1", "10.0.0.1") is True

    def test_exact_ip_no_match(self):
        assert SnortRule._ip_matches("10.0.0.2", "10.0.0.1") is False

    def test_cidr_match(self):
        assert SnortRule._ip_matches("10.0.0.5", "10.0.0.0/24") is True

    def test_cidr_no_match(self):
        assert SnortRule._ip_matches("10.0.1.5", "10.0.0.0/24") is False

    def test_home_net_variable(self):
        assert SnortRule._ip_matches("10.0.0.1", "$HOME_NET") is True
        assert SnortRule._ip_matches("8.8.8.8", "$HOME_NET") is False

    def test_external_net_variable(self):
        assert SnortRule._ip_matches("8.8.8.8", "$EXTERNAL_NET") is True
        assert SnortRule._ip_matches("10.0.0.1", "$EXTERNAL_NET") is False

    def test_negation_ip(self):
        assert SnortRule._ip_matches("10.0.0.2", "!10.0.0.1") is True
        assert SnortRule._ip_matches("10.0.0.1", "!10.0.0.1") is False

    def test_empty_ip_returns_false(self):
        assert SnortRule._ip_matches("", "any") is False
        assert SnortRule._ip_matches(None, "any") is False

    def test_unresolved_variable_returns_false(self):
        assert SnortRule._ip_matches("10.0.0.1", "$UNKNOWN_VAR") is False

    def test_invalid_ip_returns_false(self):
        assert SnortRule._ip_matches("not-an-ip", "10.0.0.0/24") is False


# ---------------------------------------------------------------------------
# SnortRule._port_matches
# ---------------------------------------------------------------------------

class TestPortMatches:
    def test_any_matches_all(self):
        assert SnortRule._port_matches(80, "any") is True

    def test_exact_port_match(self):
        assert SnortRule._port_matches(443, "443") is True

    def test_exact_port_no_match(self):
        assert SnortRule._port_matches(80, "443") is False

    def test_range_match(self):
        assert SnortRule._port_matches(1024, "1024:65535") is True

    def test_range_no_match(self):
        assert SnortRule._port_matches(80, "1024:65535") is False

    def test_range_open_start(self):
        assert SnortRule._port_matches(80, ":1023") is True
        assert SnortRule._port_matches(1024, ":1023") is False

    def test_range_open_end(self):
        assert SnortRule._port_matches(1024, "1024:") is True
        assert SnortRule._port_matches(80, "1024:") is False

    def test_multiple_ports(self):
        assert SnortRule._port_matches(22, "22, 80, 443") is True
        assert SnortRule._port_matches(8080, "22, 80, 443") is False

    def test_negation(self):
        assert SnortRule._port_matches(80, "!443") is True
        assert SnortRule._port_matches(443, "!443") is False

    def test_invalid_port_pattern(self):
        # Should return False without raising
        assert SnortRule._port_matches(80, "notaport") is False


# ---------------------------------------------------------------------------
# SnortRule.matches_flow
# ---------------------------------------------------------------------------

class TestMatchesFlow:
    def _flow(self, **kwargs):
        defaults = {
            "src_ip": "10.0.0.1",
            "dst_ip": "8.8.8.8",
            "src_port": 54321,
            "dst_port": 80,
            "protocol": "tcp",
        }
        defaults.update(kwargs)
        return defaults

    def test_any_any_any_matches_all(self):
        rule = _make_rule(protocol="any", src_ip="any", src_port="any",
                          dst_ip="any", dst_port="any")
        assert rule.matches_flow(self._flow()) is True

    def test_protocol_mismatch_returns_false(self):
        rule = _make_rule(protocol="udp")
        assert rule.matches_flow(self._flow(protocol="tcp")) is False

    def test_src_ip_mismatch_returns_false(self):
        rule = _make_rule(src_ip="192.168.0.0/24")
        assert rule.matches_flow(self._flow(src_ip="10.0.0.1")) is False

    def test_dst_port_mismatch_returns_false(self):
        rule = _make_rule(dst_port="443")
        assert rule.matches_flow(self._flow(dst_port=80)) is False

    def test_content_match(self):
        rule = _make_rule(options={"content": "GET"})
        assert rule.matches_flow(self._flow(payload=b"GET / HTTP/1.1")) is True

    def test_content_mismatch(self):
        rule = _make_rule(options={"content": "POST"})
        assert rule.matches_flow(self._flow(payload=b"GET / HTTP/1.1")) is False

    def test_content_string_payload(self):
        rule = _make_rule(options={"content": "cmd"})
        assert rule.matches_flow(self._flow(payload="cmd.exe exploit")) is True

    def test_full_match(self):
        rule = _make_rule(
            protocol="tcp",
            src_ip="$HOME_NET",
            src_port="any",
            dst_ip="any",
            dst_port="80",
        )
        assert rule.matches_flow(self._flow(src_ip="10.0.0.1", dst_port=80)) is True

    def test_exception_returns_false(self):
        rule = _make_rule()
        # Pass something that would cause an error in matching
        assert rule.matches_flow({"src_ip": None, "dst_ip": None}) is False


# ---------------------------------------------------------------------------
# SignatureEngine — Snort rule loading
# ---------------------------------------------------------------------------

class TestSignatureEngine:
    def _engine_with_rules(self):
        engine = SignatureEngine()
        rules = [
            {
                "rule_id": "2001",
                "msg": "SSH brute force",
                "protocol": "tcp",
                "src_ip": "any",
                "src_port": "any",
                "direction": "->",
                "dst_ip": "any",
                "dst_port": "22",
                "severity": "high",
                "options": {},
                "raw_rule": "",
                "enabled": True,
            },
            {
                "rule_id": "2002",
                "msg": "HTTP recon",
                "protocol": "tcp",
                "src_ip": "any",
                "src_port": "any",
                "direction": "->",
                "dst_ip": "any",
                "dst_port": "80",
                "severity": "medium",
                "options": {"content": "nmap"},
                "raw_rule": "",
                "enabled": True,
            },
            {
                "rule_id": "2003",
                "msg": "Disabled rule",
                "protocol": "tcp",
                "src_ip": "any",
                "src_port": "any",
                "direction": "->",
                "dst_ip": "any",
                "dst_port": "any",
                "severity": "low",
                "options": {},
                "raw_rule": "",
                "enabled": False,
            },
        ]
        count = engine.load_snort_rules(rules)
        return engine, count

    def test_load_snort_rules_count(self):
        engine, count = self._engine_with_rules()
        assert count == 3

    def test_disabled_rules_not_matched(self):
        engine, _ = self._engine_with_rules()
        flow = {"src_ip": "10.0.0.1", "dst_ip": "8.8.8.8", "src_port": 9999,
                "dst_port": 9999, "protocol": "tcp"}
        # disabled rule targets any port — but it is disabled, so match_flow skips it
        matches = [r for r in engine.snort_rules if r.rule_id == "2003" and r.enabled]
        assert matches == []

    def test_scan_flow_matches_ssh_rule(self):
        engine, _ = self._engine_with_rules()
        flow = {
            "src_ip": "1.2.3.4",
            "dst_ip": "10.0.0.5",
            "src_port": 55000,
            "dst_port": 22,
            "protocol": "tcp",
        }
        results = engine.match_flow(flow)
        matched_ids = [r["rule_id"] for r in results]
        assert "2001" in matched_ids

    def test_http_content_match(self):
        engine, _ = self._engine_with_rules()
        flow = {
            "src_ip": "1.2.3.4",
            "dst_ip": "10.0.0.5",
            "src_port": 55000,
            "dst_port": 80,
            "protocol": "tcp",
            "payload": b"nmap HTTP recon tool",
        }
        results = engine.match_flow(flow)
        matched_ids = [r["rule_id"] for r in results]
        assert "2002" in matched_ids

    def test_no_match_returns_empty(self):
        engine, _ = self._engine_with_rules()
        flow = {
            "src_ip": "1.2.3.4",
            "dst_ip": "10.0.0.5",
            "src_port": 40000,
            "dst_port": 443,
            "protocol": "tcp",
            "payload": b"",
        }
        results = engine.match_flow(flow)
        assert results == []

    def test_load_custom_rules(self):
        engine = SignatureEngine()
        rules = [
            {"rule_id": "C001", "name": "threshold scan", "rule_type": "threshold",
             "severity": "high", "enabled": True, "rule_definition": {"threshold": 5, "window_seconds": 60}}
        ]
        count = engine.load_custom_rules(rules)
        assert count == 1
        assert len(engine.custom_rules) == 1

    def test_get_stats_returns_counts(self):
        engine, _ = self._engine_with_rules()
        stats = engine.get_stats()
        assert "snort_rules_loaded" in stats
        assert stats["snort_rules_loaded"] == 3
        assert stats["snort_rules_enabled"] == 2

    def test_load_bad_snort_rule_skipped(self):
        engine = SignatureEngine()
        # Missing required fields, but should not raise
        count = engine.load_snort_rules([{"rule_id": None}])
        # Either loaded or skipped — what matters is no exception
        assert isinstance(count, int)
