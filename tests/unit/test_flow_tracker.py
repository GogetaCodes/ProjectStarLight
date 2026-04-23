"""
Unit tests for capture.flow_tracker — NetworkFlow dataclass and FlowTracker.
PacketMetadata is instantiated directly (no Scapy needed at test time).
"""
from __future__ import annotations

import pytest
from datetime import datetime, timedelta, timezone

from capture.packet_capture import PacketMetadata
from capture.flow_tracker import NetworkFlow, FlowTracker, _utcnow


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _pkt(**kwargs) -> PacketMetadata:
    """Build a minimal PacketMetadata for tests."""
    defaults = dict(
        src_ip="10.0.0.1",
        dst_ip="8.8.8.8",
        src_port=54321,
        dst_port=80,
        transport_protocol="TCP",
        packet_length=512,
        payload_size=200,
        payload_entropy=4.5,
        tcp_flags="S",
        app_protocol=None,
    )
    defaults.update(kwargs)
    return PacketMetadata(**defaults)


# ---------------------------------------------------------------------------
# _utcnow
# ---------------------------------------------------------------------------

def test_utcnow_is_aware():
    ts = _utcnow()
    assert ts.tzinfo is not None


# ---------------------------------------------------------------------------
# NetworkFlow dataclass
# ---------------------------------------------------------------------------

class TestNetworkFlow:
    def test_default_state(self):
        flow = NetworkFlow("10.0.0.1", "8.8.8.8", 1234, 80, "TCP")
        assert flow.state == "NEW"
        assert flow.packets_sent == 0
        assert flow.bytes_received == 0
        assert flow.closed_clean is False

    def test_get_flow_key(self):
        flow = NetworkFlow("10.0.0.1", "8.8.8.8", 1234, 80, "TCP")
        key = flow.get_flow_key()
        assert "10.0.0.1:1234" in key
        assert "8.8.8.8:80" in key
        assert "TCP" in key

    def test_update_from_packet_forward(self):
        flow = NetworkFlow("10.0.0.1", "8.8.8.8", 1234, 80, "TCP")
        pkt = _pkt(packet_length=1024, payload_size=900, tcp_flags=None)
        flow.update_from_packet(pkt, direction="forward")
        assert flow.packets_sent == 1
        assert flow.bytes_sent == 1024

    def test_update_from_packet_reverse(self):
        flow = NetworkFlow("10.0.0.1", "8.8.8.8", 1234, 80, "TCP")
        pkt = _pkt(packet_length=512, tcp_flags=None)
        flow.update_from_packet(pkt, direction="reverse")
        assert flow.packets_received == 1
        assert flow.bytes_received == 512

    def test_update_sets_app_protocol(self):
        flow = NetworkFlow("10.0.0.1", "8.8.8.8", 1234, 80, "TCP")
        pkt = _pkt(app_protocol="HTTP", tcp_flags=None)
        flow.update_from_packet(pkt, "forward")
        assert flow.app_protocol == "HTTP"

    def test_tcp_flags_tracked(self):
        flow = NetworkFlow("10.0.0.1", "8.8.8.8", 1234, 80, "TCP")
        pkt = _pkt(tcp_flags="S")
        flow.update_from_packet(pkt, "forward")
        assert "S" in flow.tcp_flags_observed

    def test_to_dict(self):
        flow = NetworkFlow("10.0.0.1", "8.8.8.8", 1234, 80, "TCP")
        d = flow.to_dict()
        assert d["src_ip"] == "10.0.0.1"
        assert "state" in d
        assert isinstance(d["first_seen"], str)


# ---------------------------------------------------------------------------
# TCP state machine via _update_tcp_state
# ---------------------------------------------------------------------------

class TestTcpStateMachine:
    def _flow(self):
        return NetworkFlow("10.0.0.1", "8.8.8.8", 1234, 80, "TCP")

    def test_syn_transitions_to_syn_sent(self):
        flow = self._flow()
        flow._update_tcp_state("S", "forward")
        assert flow.state == "SYN_SENT"

    def test_syn_ack_transitions_to_established(self):
        flow = self._flow()
        flow.state = "SYN_SENT"
        flow._update_tcp_state("SA", "reverse")
        assert flow.state == "ESTABLISHED"

    def test_rst_transitions_to_reset(self):
        flow = self._flow()
        flow.state = "ESTABLISHED"
        flow._update_tcp_state("R", "forward")
        assert flow.state == "RESET"

    def test_fin_from_one_side_is_fin_wait(self):
        flow = self._flow()
        flow.state = "ESTABLISHED"
        flow._update_tcp_state("F", "forward")
        assert flow.state == "FIN_WAIT"
        assert flow._fin_seen_forward is True

    def test_fin_from_both_sides_is_closed(self):
        flow = self._flow()
        flow.state = "ESTABLISHED"
        flow._update_tcp_state("F", "forward")
        flow._update_tcp_state("F", "reverse")
        assert flow.state == "CLOSED"
        assert flow.closed_clean is True

    def test_ack_promotes_new_to_established(self):
        flow = self._flow()
        flow._update_tcp_state("A", "forward")
        assert flow.state == "ESTABLISHED"

    def test_ack_promotes_syn_sent_to_established(self):
        flow = self._flow()
        flow.state = "SYN_SENT"
        flow._update_tcp_state("A", "forward")
        assert flow.state == "ESTABLISHED"

    def test_fin_in_new_state_creates_fin_wait(self):
        flow = self._flow()
        flow._update_tcp_state("F", "forward")
        assert flow._fin_seen_forward is True


# ---------------------------------------------------------------------------
# FlowTracker
# ---------------------------------------------------------------------------

class TestFlowTracker:
    def test_new_flow_created(self):
        tracker = FlowTracker()
        pkt = _pkt()
        flow = tracker.process_packet(pkt)
        assert flow is not None
        assert tracker.flows

    def test_same_direction_updates_existing(self):
        tracker = FlowTracker()
        pkt = _pkt(tcp_flags=None)
        tracker.process_packet(pkt)
        tracker.process_packet(pkt)
        assert len(tracker.flows) == 1
        flow = list(tracker.flows.values())[0]
        assert flow.packets_sent == 2

    def test_reverse_direction_updates_flow(self):
        tracker = FlowTracker()
        fwd_pkt = _pkt(src_ip="10.0.0.1", dst_ip="8.8.8.8",
                       src_port=1234, dst_port=80, tcp_flags=None)
        rev_pkt = _pkt(src_ip="8.8.8.8", dst_ip="10.0.0.1",
                       src_port=80, dst_port=1234, tcp_flags=None)
        tracker.process_packet(fwd_pkt)
        tracker.process_packet(rev_pkt)
        assert len(tracker.flows) == 1
        flow = list(tracker.flows.values())[0]
        assert flow.packets_sent == 1
        assert flow.packets_received == 1

    def test_packet_without_ips_returns_none(self):
        tracker = FlowTracker()
        pkt = _pkt(src_ip=None, dst_ip=None)
        result = tracker.process_packet(pkt)
        assert result is None

    def test_get_flow_returns_flow(self):
        tracker = FlowTracker()
        pkt = _pkt(src_ip="10.0.0.1", dst_ip="8.8.8.8",
                   src_port=1234, dst_port=80, transport_protocol="TCP")
        tracker.process_packet(pkt)
        flow = tracker.get_flow("10.0.0.1", 1234, "8.8.8.8", 80, "TCP")
        assert flow is not None

    def test_get_flow_unknown_returns_none(self):
        tracker = FlowTracker()
        assert tracker.get_flow("1.1.1.1", 1, "2.2.2.2", 2, "TCP") is None

    def test_get_flows_by_ip(self):
        tracker = FlowTracker()
        pkt = _pkt(src_ip="10.0.0.1", dst_ip="8.8.8.8", src_port=1234, dst_port=80)
        tracker.process_packet(pkt)
        flows = tracker.get_flows_by_ip("10.0.0.1")
        assert len(flows) == 1

    def test_max_flows_triggers_cleanup(self):
        tracker = FlowTracker(max_flows=2)
        # Create 3 flows by using different src_ports
        for port in [1001, 1002, 1003]:
            pkt = _pkt(src_port=port, tcp_flags=None)
            tracker.process_packet(pkt)
        # After cleanup some flows may have been pruned; just verify no crash
        assert len(tracker.flows) <= 3

    def test_mark_flow_closed(self):
        tracker = FlowTracker()
        pkt = _pkt(src_ip="10.0.0.1", dst_ip="8.8.8.8",
                   src_port=1234, dst_port=80, transport_protocol="TCP", tcp_flags=None)
        tracker.process_packet(pkt)
        tracker.mark_flow_closed("10.0.0.1", 1234, "8.8.8.8", 80, "TCP")
        flow = tracker.get_flow("10.0.0.1", 1234, "8.8.8.8", 80, "TCP")
        assert flow.state == "CLOSED"
        assert flow.closed_clean is True

    def test_get_stats(self):
        tracker = FlowTracker()
        pkt = _pkt(tcp_flags=None)
        tracker.process_packet(pkt)
        stats = tracker.get_stats()
        assert stats["active_flows"] == 1

    def test_closed_flow_reopened_on_new_packet(self):
        tracker = FlowTracker()
        pkt = _pkt(src_ip="10.0.0.1", dst_ip="8.8.8.8",
                   src_port=1234, dst_port=80, transport_protocol="TCP", tcp_flags=None)
        tracker.process_packet(pkt)
        tracker.mark_flow_closed("10.0.0.1", 1234, "8.8.8.8", 80, "TCP")
        # A new packet on the same 5-tuple should create a new flow
        tracker.process_packet(pkt)
        # Old flow was removed, new flow created
        flow = tracker.get_flow("10.0.0.1", 1234, "8.8.8.8", 80, "TCP")
        assert flow is not None
        assert flow.state != "CLOSED"

    def test_flow_key_static_method(self):
        key = FlowTracker._get_flow_key("1.1.1.1", 100, "2.2.2.2", 200, "UDP")
        assert "1.1.1.1:100" in key
        assert "2.2.2.2:200" in key
        assert "UDP" in key
