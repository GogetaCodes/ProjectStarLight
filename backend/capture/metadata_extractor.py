"""
Metadata extraction pipeline - transforms artifacts into ML-ready features.
"""
import logging
from typing import Dict, List, Any, Optional
import numpy as np
from datetime import datetime

from .packet_capture import PacketMetadata
from .flow_tracker import NetworkFlow

logger = logging.getLogger(__name__)


class MetadataExtractor:
    """Extracts ML-ready features from packets and flows."""

    # OSI Layer 2 features
    L2_FEATURES = [
        "src_mac_is_broadcast",
        "dst_mac_is_broadcast",
        "ether_type_ratio",  # Relative frequency of each ether type
    ]

    # OSI Layer 3 features
    L3_FEATURES = [
        "src_ip_class",  # A/B/C/D/E
        "dst_ip_private",
        "ip_version",  # 4 or 6
        "ttl_value",
        "flags_df",  # Don't Fragment flag
        "protocol_distribution",  # TCP/UDP/ICMP ratios
    ]

    # OSI Layer 4 features
    L4_FEATURES = [
        "src_port_is_ephemeral",
        "dst_port_is_well_known",
        "dst_port_registered",
        "tcp_syn_ratio",  # SYN packets / total TCP packets
        "tcp_ack_ratio",
        "tcp_reset_observed",
        "connection_state",
    ]

    # OSI Layer 7 features
    L7_FEATURES = [
        "payload_size_bytes",
        "payload_entropy",
        "protocol_mismatch",  # Port doesn't match expected protocol
        "http_method_detected",
        "dns_query_detected",
    ]

    # Flow-level features
    FLOW_FEATURES = [
        "flow_duration_seconds",
        "packets_sent",
        "packets_received",
        "bytes_sent",
        "bytes_received",
        "packet_rate_per_second",
        "avg_packet_size_sent",
        "avg_packet_size_received",
        "bytes_asymmetry_ratio",
    ]

    def extract_packet_features(self, metadata: PacketMetadata) -> Dict[str, Any]:
        """Extract ML features from individual packet."""
        features = {
            "timestamp": metadata.timestamp,
            "packet_length": metadata.packet_length,
            "payload_size": metadata.payload_size,
            "payload_entropy": metadata.payload_entropy,
        }

        # Layer 2 features
        features.update(self._extract_l2_features(metadata))

        # Layer 3 features
        features.update(self._extract_l3_features(metadata))

        # Layer 4 features
        features.update(self._extract_l4_features(metadata))

        # Layer 7 features
        features.update(self._extract_l7_features(metadata))

        return features

    def extract_flow_features(self, flow: NetworkFlow) -> Dict[str, Any]:
        """Extract ML features from network flow."""
        features = {
            "flow_key": flow.get_flow_key(),
            "src_ip": flow.src_ip,
            "dst_ip": flow.dst_ip,
            "src_port": flow.src_port,
            "dst_port": flow.dst_port,
            "protocol": flow.protocol,
            "app_protocol": flow.app_protocol,
        }

        # Flow statistics
        features["duration_seconds"] = flow.duration_seconds
        features["packets_sent"] = flow.packets_sent
        features["packets_received"] = flow.packets_received
        features["bytes_sent"] = flow.bytes_sent
        features["bytes_received"] = flow.bytes_received

        # Calculated features
        total_packets = flow.packets_sent + flow.packets_received
        total_bytes = flow.bytes_sent + flow.bytes_received

        features["packet_rate"] = total_packets / max(flow.duration_seconds, 1)
        features["byte_rate"] = total_bytes / max(flow.duration_seconds, 1)

        if flow.packets_sent > 0:
            features["avg_packet_size_sent"] = flow.bytes_sent / flow.packets_sent
        else:
            features["avg_packet_size_sent"] = 0

        if flow.packets_received > 0:
            features["avg_packet_size_received"] = flow.bytes_received / flow.packets_received
        else:
            features["avg_packet_size_received"] = 0

        # Asymmetry metrics
        if total_bytes > 0:
            features["bytes_asymmetry"] = abs(flow.bytes_sent - flow.bytes_received) / total_bytes
        else:
            features["bytes_asymmetry"] = 0

        # Port classification
        features["src_port_ephemeral"] = 49152 <= flow.src_port <= 65535
        features["dst_port_well_known"] = flow.dst_port <= 1024

        # TCP flags
        features["tcp_flags_count"] = len(flow.tcp_flags_observed)
        features["reset_observed"] = "RST" in flow.tcp_flags_observed

        # Payload entropy
        features["payload_entropy"] = flow.payload_entropy

        return features

    def _extract_l2_features(self, metadata: PacketMetadata) -> Dict[str, Any]:
        """Layer 2 (Ethernet) features."""
        return {
            "src_mac": metadata.src_mac,
            "dst_mac": metadata.dst_mac,
            "ether_type": metadata.ether_type,
        }

    def _extract_l3_features(self, metadata: PacketMetadata) -> Dict[str, Any]:
        """Layer 3 (IP) features."""
        features = {
            "ip_version": metadata.ip_version,
            "ttl": metadata.ttl,
            "protocol": metadata.protocol,
        }

        if metadata.src_ip:
            features["src_ip_class"] = self._classify_ip_class(metadata.src_ip)
            features["src_ip_private"] = self._is_private_ip(metadata.src_ip)

        if metadata.dst_ip:
            features["dst_ip_class"] = self._classify_ip_class(metadata.dst_ip)
            features["dst_ip_private"] = self._is_private_ip(metadata.dst_ip)

        return features

    def _extract_l4_features(self, metadata: PacketMetadata) -> Dict[str, Any]:
        """Layer 4 (Transport) features."""
        features = {
            "src_port": metadata.src_port,
            "dst_port": metadata.dst_port,
            "transport_protocol": metadata.transport_protocol,
            "tcp_flags": metadata.tcp_flags,
        }

        if metadata.src_port:
            features["src_port_ephemeral"] = 49152 <= metadata.src_port <= 65535

        if metadata.dst_port:
            features["dst_port_well_known"] = metadata.dst_port <= 1024
            features["dst_port_registered"] = 1024 < metadata.dst_port <= 49151

        return features

    def _extract_l7_features(self, metadata: PacketMetadata) -> Dict[str, Any]:
        """Layer 7 (Application) features."""
        return {
            "app_protocol": metadata.app_protocol,
            "payload_size": metadata.payload_size,
            "payload_entropy": metadata.payload_entropy,
        }

    @staticmethod
    def _classify_ip_class(ip: str) -> str:
        """Classify IP address into class A-E."""
        try:
            octets = [int(x) for x in ip.split(".")]
            first_octet = octets[0]

            if first_octet < 128:
                return "A"
            elif first_octet < 192:
                return "B"
            elif first_octet < 224:
                return "C"
            elif first_octet < 240:
                return "D"
            else:
                return "E"
        except Exception:
            return "UNKNOWN"

    @staticmethod
    def _is_private_ip(ip: str) -> bool:
        """Check if IP is in private range."""
        try:
            octets = [int(x) for x in ip.split(".")]

            # 10.0.0.0 - 10.255.255.255
            if octets[0] == 10:
                return True

            # 172.16.0.0 - 172.31.255.255
            if octets[0] == 172 and 16 <= octets[1] <= 31:
                return True

            # 192.168.0.0 - 192.168.255.255
            if octets[0] == 192 and octets[1] == 168:
                return True

            # 127.0.0.0 - 127.255.255.255 (loopback)
            if octets[0] == 127:
                return True

            return False
        except Exception:
            return False

    @staticmethod
    def vectorize_features(features: Dict[str, Any]) -> np.ndarray:
        """Convert feature dict to numeric vector for ML."""
        vector = []

        # Numeric features
        numeric_keys = [
            "duration_seconds", "packets_sent", "packets_received",
            "bytes_sent", "bytes_received", "packet_rate", "byte_rate",
            "avg_packet_size_sent", "avg_packet_size_received",
            "bytes_asymmetry", "payload_entropy", "ttl", "payload_size"
        ]

        for key in numeric_keys:
            if key in features:
                value = features[key]
                vector.append(float(value) if value is not None else 0.0)

        # Boolean features
        bool_keys = [
            "src_port_ephemeral", "dst_port_well_known", "src_ip_private",
            "dst_ip_private", "reset_observed"
        ]

        for key in bool_keys:
            if key in features:
                vector.append(1.0 if features[key] else 0.0)

        return np.array(vector, dtype=np.float32)
