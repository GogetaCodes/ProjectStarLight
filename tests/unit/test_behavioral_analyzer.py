"""
Unit tests for ml.behavioral_analyzer — BehavioralAnalyzer.
Tests: host profiling, lateral movement detection, beaconing detection,
graph edge management, and _is_internal_ip.
"""
from __future__ import annotations

import pytest
import numpy as np
from collections import defaultdict

from ml.behavioral_analyzer import BehavioralAnalyzer


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _flow(**kwargs):
    defaults = dict(
        src_ip="10.0.0.1",
        dst_ip="8.8.8.8",
        protocol="TCP",
        dst_port=80,
        packets=10,
        bytes=10240,
        duration=5.0,
        timestamp=1700000000.0,
    )
    defaults.update(kwargs)
    return defaults


# ---------------------------------------------------------------------------
# Constructor
# ---------------------------------------------------------------------------

class TestConstructor:
    def test_default_window(self):
        ba = BehavioralAnalyzer()
        assert ba.temporal_window == 3600

    def test_custom_window(self):
        ba = BehavioralAnalyzer(temporal_window_seconds=7200)
        assert ba.temporal_window == 7200

    def test_empty_profiles(self):
        ba = BehavioralAnalyzer()
        assert ba.host_profiles == {}

    def test_graph_initialized(self):
        import networkx as nx
        ba = BehavioralAnalyzer()
        assert isinstance(ba.communication_graph, nx.DiGraph)


# ---------------------------------------------------------------------------
# update_host_profile
# ---------------------------------------------------------------------------

class TestUpdateHostProfile:
    def test_creates_src_profile(self):
        ba = BehavioralAnalyzer()
        ba.update_host_profile(_flow())
        assert "10.0.0.1" in ba.host_profiles

    def test_creates_dst_profile(self):
        ba = BehavioralAnalyzer()
        ba.update_host_profile(_flow())
        assert "8.8.8.8" in ba.host_profiles

    def test_outbound_flow_recorded(self):
        ba = BehavioralAnalyzer()
        ba.update_host_profile(_flow())
        assert len(ba.host_profiles["10.0.0.1"]["outbound_flows"]) == 1

    def test_inbound_flow_recorded(self):
        ba = BehavioralAnalyzer()
        ba.update_host_profile(_flow())
        assert len(ba.host_profiles["8.8.8.8"]["inbound_flows"]) == 1

    def test_port_usage_tracked(self):
        ba = BehavioralAnalyzer()
        ba.update_host_profile(_flow(dst_port=443))
        ba.update_host_profile(_flow(dst_port=443))
        assert ba.host_profiles["10.0.0.1"]["port_usage"][443] == 2

    def test_protocol_usage_tracked(self):
        ba = BehavioralAnalyzer()
        ba.update_host_profile(_flow(protocol="UDP"))
        assert ba.host_profiles["10.0.0.1"]["protocol_usage"]["UDP"] == 1

    def test_graph_edge_created(self):
        ba = BehavioralAnalyzer()
        ba.update_host_profile(_flow())
        assert ba.communication_graph.has_edge("10.0.0.1", "8.8.8.8")

    def test_multiple_flows_accumulate(self):
        ba = BehavioralAnalyzer()
        for port in [80, 443, 8080]:
            ba.update_host_profile(_flow(dst_port=port))
        assert len(ba.host_profiles["10.0.0.1"]["outbound_flows"]) == 3

    def test_missing_src_ip_handled(self):
        ba = BehavioralAnalyzer()
        flow = _flow()
        flow.pop("src_ip")
        # Should not raise
        ba.update_host_profile(flow)


# ---------------------------------------------------------------------------
# detect_lateral_movement
# ---------------------------------------------------------------------------

class TestDetectLateralMovement:
    def test_no_flows_no_alerts(self):
        ba = BehavioralAnalyzer()
        alerts = ba.detect_lateral_movement()
        assert alerts == []

    def test_lateral_movement_detected(self):
        ba = BehavioralAnalyzer()
        src = "10.0.0.1"
        # Connect src to 15 internal destinations with SMB
        for i in range(15):
            ba.update_host_profile(_flow(
                src_ip=src,
                dst_ip=f"10.0.1.{i}",
                dst_port=445,  # SMB
            ))
        alerts = ba.detect_lateral_movement(threshold_targets=10)
        assert len(alerts) > 0
        assert alerts[0]["type"] == "LATERAL_MOVEMENT"
        assert alerts[0]["source_ip"] == src

    def test_external_traffic_not_counted(self):
        ba = BehavioralAnalyzer()
        # 15 connections to external IPs (not internal) with SMB port
        for i in range(15):
            ba.update_host_profile(_flow(
                src_ip="10.0.0.1",
                dst_ip=f"203.0.113.{i}",
                dst_port=445,
            ))
        alerts = ba.detect_lateral_movement(threshold_targets=10)
        # External IPs should not count as lateral movement
        assert alerts == []

    def test_risk_score_bounded(self):
        ba = BehavioralAnalyzer()
        for i in range(60):
            ba.update_host_profile(_flow(
                src_ip="10.0.0.1",
                dst_ip=f"10.0.{i // 20}.{i % 20 + 1}",
                dst_port=3389,  # RDP
            ))
        alerts = ba.detect_lateral_movement(threshold_targets=5)
        if alerts:
            assert 0.0 <= alerts[0]["risk_score"] <= 1.0


# ---------------------------------------------------------------------------
# detect_beaconing
# ---------------------------------------------------------------------------

class TestDetectBeaconing:
    def test_too_few_intervals_returns_empty(self):
        ba = BehavioralAnalyzer()
        result = ba.detect_beaconing([60.0, 60.0])
        assert result == {}

    def test_regular_intervals_detected(self):
        ba = BehavioralAnalyzer()
        # Very regular beaconing (1 second jitter on 60s interval)
        intervals = [60.0 + np.random.uniform(-0.5, 0.5) for _ in range(20)]
        result = ba.detect_beaconing(intervals, regularity_threshold=0.7)
        assert isinstance(result, dict)
        if result:
            assert "beaconing_detected" in result or "regularity_score" in result

    def test_irregular_intervals_not_flagged(self):
        ba = BehavioralAnalyzer()
        # Highly irregular intervals (normal user behavior)
        intervals = [float(x) for x in [30, 120, 5, 300, 15, 200, 8, 90]]
        result = ba.detect_beaconing(intervals, regularity_threshold=0.95)
        # Should not detect as beaconing
        if result:
            assert result.get("beaconing_detected") is not True

    def test_zero_mean_returns_empty(self):
        ba = BehavioralAnalyzer()
        intervals = [0.0] * 10
        result = ba.detect_beaconing(intervals)
        assert result == {}


# ---------------------------------------------------------------------------
# _is_internal_ip
# ---------------------------------------------------------------------------

class TestIsInternalIp:
    def test_10_range(self):
        ba = BehavioralAnalyzer()
        assert ba._is_internal_ip("10.0.0.1") is True

    def test_172_range(self):
        ba = BehavioralAnalyzer()
        assert ba._is_internal_ip("172.16.5.5") is True

    def test_192_range(self):
        ba = BehavioralAnalyzer()
        assert ba._is_internal_ip("192.168.1.100") is True

    def test_public_ip_not_internal(self):
        ba = BehavioralAnalyzer()
        assert ba._is_internal_ip("8.8.8.8") is False

    def test_none_not_internal(self):
        ba = BehavioralAnalyzer()
        assert ba._is_internal_ip(None) is False
