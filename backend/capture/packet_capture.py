"""
Packet capture engine using Scapy.
Performs full OSI layer analysis (Layers 1-7).
"""
import logging
from typing import Dict, List, Any, Optional, Callable
from datetime import datetime
from dataclasses import dataclass, asdict

from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, DNS, DNSQR, Raw
from scapy.layers.inet import IP
from scapy.layers.l2 import Ether, ARP

logger = logging.getLogger(__name__)


@dataclass
class PacketMetadata:
    """Structured packet metadata for ML pipeline."""

    # Layer 2 (Ethernet)
    src_mac: Optional[str] = None
    dst_mac: Optional[str] = None
    ether_type: Optional[int] = None

    # Layer 3 (IP)
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    ip_version: Optional[int] = None
    protocol: Optional[int] = None
    ttl: Optional[int] = None
    flags: Optional[str] = None

    # Layer 4 (Transport)
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    transport_protocol: Optional[str] = None  # TCP, UDP, ICMP
    tcp_flags: Optional[str] = None

    # Layer 5-7 (Application)
    app_protocol: Optional[str] = None  # HTTP, HTTPS, DNS, SSH, etc.
    payload_size: int = 0
    payload_entropy: float = 0.0

    # Timing
    timestamp: float = 0.0
    packet_length: int = 0

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return asdict(self)


class PacketCapture:
    """Main packet capture engine."""

    def __init__(self, interface: str = "eth0", packet_count: int = 0):
        self.interface = interface
        self.packet_count = packet_count
        self.packets_captured = 0
        self.callback: Optional[Callable] = None

    def set_packet_callback(self, callback: Callable[[PacketMetadata], None]) -> None:
        """Set callback function for each captured packet."""
        self.callback = callback

    def start_capture(self) -> None:
        """Start packet capture on interface."""
        logger.info(f"Starting packet capture on interface: {self.interface}")
        sniff(
            iface=self.interface,
            prn=self._process_packet,
            store=False,
            count=self.packet_count if self.packet_count > 0 else 0,
        )

    def _process_packet(self, packet) -> None:
        """Process individual packet and extract metadata."""
        try:
            self.packets_captured += 1
            metadata = self._extract_metadata(packet)

            if self.callback:
                self.callback(metadata)

        except Exception as e:
            logger.warning(f"Error processing packet: {e}")

    def _extract_metadata(self, packet) -> PacketMetadata:
        """Extract full OSI layer metadata from packet."""
        metadata = PacketMetadata(timestamp=datetime.utcnow().timestamp())

        # Layer 2: Ethernet
        if Ether in packet:
            eth = packet[Ether]
            metadata.src_mac = eth.src
            metadata.dst_mac = eth.dst
            metadata.ether_type = eth.type

        # Layer 3: IP
        if IP in packet:
            ip = packet[IP]
            metadata.src_ip = ip.src
            metadata.dst_ip = ip.dst
            metadata.ip_version = 4
            metadata.protocol = ip.proto
            metadata.ttl = ip.ttl
            metadata.flags = str(ip.flags)

        if IPv6 in packet:
            ipv6 = packet[IPv6]
            metadata.src_ip = ipv6.src
            metadata.dst_ip = ipv6.dst
            metadata.ip_version = 6
            metadata.protocol = ipv6.nxt

        # Layer 4: Transport
        if TCP in packet:
            tcp = packet[TCP]
            metadata.src_port = tcp.sport
            metadata.dst_port = tcp.dport
            metadata.transport_protocol = "TCP"
            metadata.tcp_flags = self._extract_tcp_flags(tcp.flags)

        elif UDP in packet:
            udp = packet[UDP]
            metadata.src_port = udp.sport
            metadata.dst_port = udp.dport
            metadata.transport_protocol = "UDP"

        elif ICMP in packet:
            icmp = packet[ICMP]
            metadata.transport_protocol = "ICMP"
            metadata.src_port = 0
            metadata.dst_port = 0

        # Layer 7: Application
        self._extract_app_layer(packet, metadata)

        # Payload analysis
        if Raw in packet:
            raw = packet[Raw]
            metadata.payload_size = len(raw.load)
            metadata.payload_entropy = self._calculate_entropy(raw.load)

        metadata.packet_length = len(packet)

        return metadata

    def _extract_app_layer(self, packet, metadata: PacketMetadata) -> None:
        """Extract application layer (Layer 7) information using both port
        mapping and payload-based signatures for non-standard port detection."""
        # DNS (scapy-parsed)
        if DNS in packet:
            dns = packet[DNS]
            metadata.app_protocol = "DNS"
            if DNSQR in packet:
                query = packet[DNSQR]
                # Parse domain name if available

        # Attempt payload-based detection first (more reliable than port)
        payload = bytes(packet[Raw].load) if Raw in packet else b""
        if payload and not metadata.app_protocol:
            detected = self._detect_protocol_from_payload(payload)
            if detected:
                metadata.app_protocol = detected
                return

        # Fall back to port-based detection
        if not metadata.app_protocol:
            port = metadata.dst_port
            PORT_PROTOCOL_MAP = {
                80: "HTTP", 443: "HTTPS", 22: "SSH",
                20: "FTP", 21: "FTP", 25: "SMTP",
                137: "SMB", 139: "SMB", 445: "SMB", 3389: "RDP",
            }
            metadata.app_protocol = PORT_PROTOCOL_MAP.get(port)

    @staticmethod
    def _detect_protocol_from_payload(payload: bytes) -> Optional[str]:
        """Detect application protocol from payload signatures."""
        if len(payload) < 3:
            return None
        # HTTP request methods
        if payload[:4] in (b'GET ', b'POST', b'PUT ', b'HEAD', b'DELE'):
            return "HTTP"
        if payload[:8] == b'HTTP/1.' or payload[:8] == b'HTTP/2.':
            return "HTTP"
        # TLS ClientHello (record type 0x16, version 0x03xx)
        if payload[0:1] == b'\x16' and payload[1:2] == b'\x03':
            return "HTTPS"
        # SSH banner
        if payload[:4] == b'SSH-':
            return "SSH"
        # SMTP greeting
        if payload[:4] == b'220 ' or payload[:5] == b'EHLO ' or payload[:5] == b'HELO ':
            return "SMTP"
        # FTP greeting / commands
        if payload[:4] in (b'220-', b'USER', b'PASS', b'QUIT'):
            return "FTP"
        # SMB (NetBIOS Session Service header + SMB magic)
        if len(payload) > 8 and payload[4:8] == b'\xffSMB':
            return "SMB"
        # SMB2
        if len(payload) > 8 and payload[4:8] == b'\xfeSMB':
            return "SMB"
        # DNS over TCP (length-prefixed, then standard DNS header)
        if len(payload) > 14 and payload[2:4] in (b'\x01\x00', b'\x00\x00', b'\x81\x80'):
            return "DNS"
        # RDP / TPKT header (version 3)
        if payload[0:1] == b'\x03' and payload[1:2] == b'\x00':
            return "RDP"
        return None

    def _extract_tcp_flags(self, flags: int) -> str:
        """Convert TCP flags to readable string."""
        flag_names = []
        if flags & 0x01:  # FIN
            flag_names.append("FIN")
        if flags & 0x02:  # SYN
            flag_names.append("SYN")
        if flags & 0x04:  # RST
            flag_names.append("RST")
        if flags & 0x08:  # PSH
            flag_names.append("PSH")
        if flags & 0x10:  # ACK
            flag_names.append("ACK")
        if flags & 0x20:  # URG
            flag_names.append("URG")
        return ",".join(flag_names)

    @staticmethod
    def _calculate_entropy(data: bytes) -> float:
        """Calculate Shannon entropy of packet payload (bits per byte)."""
        if not data:
            return 0.0

        import math
        length = len(data)
        entropy = 0.0
        for i in range(256):
            freq = data.count(i) / length
            if freq > 0:
                entropy -= freq * math.log2(freq)

        return entropy
