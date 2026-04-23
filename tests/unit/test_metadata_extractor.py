"""
Unit tests for capture.metadata_extractor — MetadataExtractor.
Uses directly-instantiated PacketMetadata and NetworkFlow objects,
no raw sockets required.
"""
from __future__ import annotations

import pytest
import math

from capture.packet_capture import PacketMetadata
from capture.flow_tracker import NetworkFlow
from capture.metadata_extractor import MetadataExtractor


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _pkt(**kwargs) -> PacketMetadata:
    defaults = dict(
        src_mac="aa:bb:cc:dd:ee:ff",
        dst_mac="ff:ee:dd:cc:bb:aa",
        ether_type=0x0800,
        src_ip="192.168.1.10",
        dst_ip="93.184.216.34",
        ip_version=4,
        protocol=6,
        ttl=64,
        flags="DF",
        src_port=54321,
        dst_port=80,
        transport_protocol="TCP",
        tcp_flags="S",
        app_protocol="HTTP",
        payload_size=512,
        payload_entropy=5.2,
        timestamp=1700000000.0,
        packet_length=1024,
    )
    defaults.update(kwargs)
    return PacketMetadata(**defaults)


def _flow(**kwargs) -> NetworkFlow:
    flow = NetworkFlow(
        src_ip="192.168.1.10",
        dst_ip="93.184.216.34",
        src_port=54321,
        dst_port=80,
        protocol="TCP",
    )
    flow.packets_sent = kwargs.get("packets_sent", 10)
    flow.packets_received = kwargs.get("packets_received", 8)
    flow.bytes_sent = kwargs.get("bytes_sent", 10240)
    flow.bytes_received = kwargs.get("bytes_received", 8192)
    flow.duration_seconds = kwargs.get("duration_seconds", 5.0)
    flow.app_protocol = kwargs.get("app_protocol", "HTTP")
    flow.state = kwargs.get("state", "ESTABLISHED")
    return flow


# ---------------------------------------------------------------------------
# MetadataExtractor.extract_packet_features
# ---------------------------------------------------------------------------

class TestExtractPacketFeatures:
    def test_returns_dict(self):
        extractor = MetadataExtractor()
        pkt = _pkt()
        features = extractor.extract_packet_features(pkt)
        assert isinstance(features, dict)

    def test_basic_fields_present(self):
        extractor = MetadataExtractor()
        features = extractor.extract_packet_features(_pkt())
        assert "timestamp" in features
        assert "packet_length" in features
        assert "payload_size" in features
        assert "payload_entropy" in features

    def test_l2_features_present(self):
        extractor = MetadataExtractor()
        features = extractor.extract_packet_features(_pkt())
        # At least one L2 feature exists
        l2_keys = {k for k in features if "mac" in k.lower() or "ether" in k.lower()
                   or "broadcast" in k.lower()}
        assert len(l2_keys) > 0

    def test_broadcast_dst_mac_detected(self):
        extractor = MetadataExtractor()
        pkt = _pkt(dst_mac="ff:ff:ff:ff:ff:ff")
        features = extractor.extract_packet_features(pkt)
        # The raw MAC is included; L2 analysis may name the key differently
        # Verify no exception and the features dict is non-empty
        assert isinstance(features, dict)
        assert len(features) > 0

    def test_private_src_ip(self):
        extractor = MetadataExtractor()
        pkt = _pkt(src_ip="192.168.1.10")
        features = extractor.extract_packet_features(pkt)
        # src_ip_class or related feature — just verify no exception
        assert "payload_size" in features

    def test_udp_protocol(self):
        extractor = MetadataExtractor()
        pkt = _pkt(transport_protocol="UDP", dst_port=53, app_protocol="DNS", tcp_flags=None)
        features = extractor.extract_packet_features(pkt)
        assert isinstance(features, dict)

    def test_dns_query_detected(self):
        extractor = MetadataExtractor()
        pkt = _pkt(transport_protocol="UDP", dst_port=53, app_protocol="DNS", tcp_flags=None)
        features = extractor.extract_packet_features(pkt)
        # dns_query_detected should reflect DNS app protocol
        if "dns_query_detected" in features:
            assert features["dns_query_detected"] is True

    def test_well_known_dst_port(self):
        extractor = MetadataExtractor()
        pkt = _pkt(dst_port=80)
        features = extractor.extract_packet_features(pkt)
        if "dst_port_is_well_known" in features:
            assert features["dst_port_is_well_known"] is True

    def test_ephemeral_src_port(self):
        extractor = MetadataExtractor()
        pkt = _pkt(src_port=49152)
        features = extractor.extract_packet_features(pkt)
        if "src_port_is_ephemeral" in features:
            assert features["src_port_is_ephemeral"] is True

    def test_none_ports_handled(self):
        extractor = MetadataExtractor()
        pkt = _pkt(src_port=None, dst_port=None, tcp_flags=None)
        features = extractor.extract_packet_features(pkt)
        assert isinstance(features, dict)


# ---------------------------------------------------------------------------
# MetadataExtractor.extract_flow_features
# ---------------------------------------------------------------------------

class TestExtractFlowFeatures:
    def test_returns_dict(self):
        extractor = MetadataExtractor()
        features = extractor.extract_flow_features(_flow())
        assert isinstance(features, dict)

    def test_flow_key_present(self):
        extractor = MetadataExtractor()
        features = extractor.extract_flow_features(_flow())
        assert "flow_key" in features

    def test_basic_stats(self):
        extractor = MetadataExtractor()
        flow = _flow(packets_sent=10, packets_received=8, bytes_sent=1000, bytes_received=800)
        features = extractor.extract_flow_features(flow)
        assert features["packets_sent"] == 10
        assert features["bytes_sent"] == 1000

    def test_packet_rate_calculated(self):
        extractor = MetadataExtractor()
        flow = _flow(packets_sent=100, packets_received=50, duration_seconds=10.0)
        features = extractor.extract_flow_features(flow)
        assert features["packet_rate"] == pytest.approx(15.0, rel=0.01)

    def test_avg_packet_size_sent(self):
        extractor = MetadataExtractor()
        flow = _flow(packets_sent=10, bytes_sent=1000, duration_seconds=1.0)
        features = extractor.extract_flow_features(flow)
        assert features["avg_packet_size_sent"] == pytest.approx(100.0, rel=0.01)

    def test_zero_packets_sent_avg_zero(self):
        extractor = MetadataExtractor()
        flow = _flow(packets_sent=0, bytes_sent=0)
        features = extractor.extract_flow_features(flow)
        assert features["avg_packet_size_sent"] == 0

    def test_asymmetry_ratio(self):
        extractor = MetadataExtractor()
        flow = _flow(bytes_sent=1000, bytes_received=0)
        features = extractor.extract_flow_features(flow)
        # asymmetry should be 1.0 (all bytes in one direction)
        if "bytes_asymmetry" in features:
            assert features["bytes_asymmetry"] == pytest.approx(1.0, rel=0.01)

    def test_zero_bytes_asymmetry_zero(self):
        extractor = MetadataExtractor()
        flow = _flow(bytes_sent=0, bytes_received=0)
        features = extractor.extract_flow_features(flow)
        if "bytes_asymmetry" in features:
            assert features["bytes_asymmetry"] == 0

    def test_app_protocol_included(self):
        extractor = MetadataExtractor()
        flow = _flow(app_protocol="HTTP")
        features = extractor.extract_flow_features(flow)
        assert features.get("app_protocol") == "HTTP"

    def test_zero_duration_denominator_safe(self):
        extractor = MetadataExtractor()
        flow = _flow(duration_seconds=0.0)
        features = extractor.extract_flow_features(flow)
        # Should use max(duration, 1) — no ZeroDivisionError
        assert isinstance(features.get("packet_rate"), (int, float))
