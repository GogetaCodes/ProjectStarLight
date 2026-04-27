"""
Packet capture engine using Scapy.
Performs full OSI layer analysis (Layers 1-7).
"""
import logging
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from scapy.all import DNS, DNSQR, ICMP, IP, TCP, UDP, IPv6, Raw, sniff
from scapy.layers.inet import IP
from scapy.layers.l2 import Ether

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

    def _resolve_interface(self) -> Optional[str]:
        """Resolve the configured interface name to a valid capture interface.

        Autodetection strategy:
          1. If the configured name matches an existing interface exactly, use it.
          2. Partial / case-insensitive match against name and description.
          3. Fallback: pick the first non-loopback interface with an IP address
             (most likely the default gateway interface).

        Works on both Linux (kernel names like eth0, ens33, wlan0) and
        Windows (friendly names like 'Ethernet', 'Wi-Fi', or NPF GUIDs).
        """
        import platform
        configured = self.interface
        system = platform.system()

        # ── Gather available interfaces (cross-platform) ──────────────
        ifaces: List[Dict[str, Any]] = []
        try:
            if system == "Windows":
                from scapy.arch.windows import get_windows_if_list
                ifaces = get_windows_if_list()
            else:
                # Linux / macOS — use psutil if available, else /sys/class/net
                ifaces = self._enumerate_linux_interfaces()
        except Exception as e:
            logger.warning(f"Interface enumeration failed ({system}): {e}")
            return configured

        if not ifaces:
            logger.warning("No network interfaces found, using configured value")
            return configured

        self._log_available_interfaces(ifaces, system)

        # ── 1. Exact match ────────────────────────────────────────────
        for iface in ifaces:
            name = iface.get("name", "")
            if name == configured:
                logger.info(f"Interface exact match: '{configured}'")
                return name

        # ── 2. Partial / case-insensitive match ──────────────────────
        cfg_lower = configured.lower()
        for iface in ifaces:
            name = iface.get("name", "")
            desc = iface.get("description", "")
            if cfg_lower in name.lower() or cfg_lower in desc.lower():
                logger.info(f"Interface partial match: '{configured}' -> '{name}' ({desc})")
                return name

        # ── 3. Fallback: first non-loopback interface with an address ─
        best = self._pick_default_interface(ifaces)
        if best:
            logger.info(f"Interface '{configured}' not found — auto-selected '{best}'")
            return best

        logger.warning(f"No suitable interface found, falling back to '{configured}'")
        return configured

    @staticmethod
    def _enumerate_linux_interfaces() -> List[Dict[str, Any]]:
        """List network interfaces on Linux/macOS with name, description, and IP."""
        import os
        import subprocess
        ifaces: List[Dict[str, Any]] = []

        # Prefer psutil if installed (gives IPs + flags)
        try:
            import psutil
            addrs = psutil.net_if_addrs()
            stats = psutil.net_if_stats()
            for name, addr_list in addrs.items():
                ip = ""
                for a in addr_list:
                    if a.family.name == "AF_INET":
                        ip = a.address
                        break
                is_up = stats.get(name, None)
                ifaces.append({
                    "name": name,
                    "description": f"ip={ip}" if ip else "no-ip",
                    "ip": ip,
                    "is_up": is_up.isup if is_up else False,
                    "is_loopback": name == "lo" or ip == "127.0.0.1",
                })
            return ifaces
        except ImportError:
            pass

        # Fallback: read /sys/class/net (Linux only)
        net_dir = "/sys/class/net"
        if os.path.isdir(net_dir):
            for name in os.listdir(net_dir):
                is_loopback = False
                ip = ""
                try:
                    with open(os.path.join(net_dir, name, "type")) as f:
                        # type 772 = loopback
                        is_loopback = f.read().strip() == "772"
                except (OSError, IOError):
                    pass
                # Try to get IP via ip command
                try:
                    out = subprocess.check_output(
                        ["ip", "-4", "-o", "addr", "show", name],
                        timeout=2, stderr=subprocess.DEVNULL,
                    ).decode()
                    # format: "2: eth0    inet 10.0.2.15/24 ..."
                    for token in out.split():
                        if "/" in token and "." in token:
                            ip = token.split("/")[0]
                            break
                except Exception:
                    pass
                # Check operstate
                is_up = False
                try:
                    with open(os.path.join(net_dir, name, "operstate")) as f:
                        is_up = f.read().strip() == "up"
                except (OSError, IOError):
                    pass
                ifaces.append({
                    "name": name,
                    "description": f"ip={ip}" if ip else "no-ip",
                    "ip": ip,
                    "is_up": is_up,
                    "is_loopback": is_loopback,
                })
        return ifaces

    @staticmethod
    def _query_default_route_interface() -> Optional[str]:
        """Return the interface name used by the default route (Linux only).

        Runs ``ip route get 1.1.1.1`` and parses the ``dev <name>`` field so
        we always capture on the same interface the kernel would use for
        outbound traffic — not on a Docker bridge or veth pair.
        """
        import re
        import subprocess
        try:
            out = subprocess.check_output(
                ["ip", "route", "get", "1.1.1.1"],
                timeout=2, stderr=subprocess.DEVNULL,
            ).decode()
            # Output example: "1.1.1.1 via 192.168.1.1 dev eth0 src 192.168.1.10 ..."
            match = re.search(r"\bdev\s+(\S+)", out)
            if match:
                return match.group(1)
        except Exception:
            pass
        return None

    @staticmethod
    def _is_virtual_interface(name: str, ip: str) -> bool:
        """Return True for virtual/bridge interfaces that carry only Docker traffic.

        These interfaces bind to the 172.16.0.0/12 range that Docker uses for
        its bridge networks, or carry well-known virtual interface name prefixes.
        """
        virtual_prefixes = ("docker", "br-", "veth", "virbr", "vmnet", "vboxnet")
        if any(name.startswith(pfx) for pfx in virtual_prefixes):
            return True
        # Docker's default bridge subnet: 172.16.0.0 – 172.31.255.255
        if ip:
            try:
                first, second = ip.split(".")[:2]
                if int(first) == 172 and 16 <= int(second) <= 31:
                    return True
            except (ValueError, IndexError):
                pass
        return False

    def _pick_default_interface(self, ifaces: List[Dict[str, Any]]) -> Optional[str]:
        """Pick the best default interface: the egress NIC carrying real traffic.

        Detection order:
          1. Default-route interface (``ip route get 1.1.1.1``) — most reliable.
          2. First non-loopback, non-virtual, UP interface with a non-Docker IP.
          3. Relax: any non-loopback, non-virtual interface.
          4. Last resort: any non-loopback interface.
        """
        # 1. Ask the kernel which interface handles outbound traffic.
        route_iface = self._query_default_route_interface()
        if route_iface:
            # Verify it exists in our list (it may not if enumeration failed).
            names = {iface.get("name") for iface in ifaces}
            if route_iface in names or not ifaces:
                logger.info(f"Default-route interface selected: '{route_iface}'")
                return route_iface

        # Build helpers once
        def _is_lo(iface: Dict[str, Any]) -> bool:
            desc = iface.get("description", "").lower()
            return (
                iface.get("is_loopback", False)
                or "loopback" in desc
                or iface.get("name") == "lo"
            )

        # 2. Non-loopback, non-virtual, UP, with IP
        for iface in ifaces:
            if _is_lo(iface):
                continue
            name = iface.get("name", "")
            ip = iface.get("ip", "")
            is_up = iface.get("is_up", True)
            if ip and is_up and not self._is_virtual_interface(name, ip):
                return name

        # 3. Relax the UP requirement
        for iface in ifaces:
            if _is_lo(iface):
                continue
            name = iface.get("name", "")
            ip = iface.get("ip", "")
            if ip and not self._is_virtual_interface(name, ip):
                return name

        # 4. Last resort: any non-loopback interface (may be virtual)
        for iface in ifaces:
            if not _is_lo(iface):
                return iface.get("name")

        return None

    @staticmethod
    def _log_available_interfaces(ifaces: List[Dict[str, Any]], system: str) -> None:
        """Log discovered interfaces for troubleshooting."""
        summary = []
        for iface in ifaces[:15]:
            name = iface.get("name", "?")
            desc = iface.get("description", "")
            ip = iface.get("ip", "")
            tag = f"{name}"
            if ip:
                tag += f" ({ip})"
            elif desc:
                tag += f" [{desc[:40]}]"
            summary.append(tag)
        logger.info(f"Available interfaces ({system}): {', '.join(summary)}")

    def start_capture(self) -> None:
        """Start packet capture on interface."""
        resolved = self._resolve_interface()
        logger.info(f"Starting packet capture on interface: {resolved} (configured: {self.interface})")
        sniff(
            iface=resolved,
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

        except AttributeError as e:
            # Common on Wi-Fi: scapy's IPv6 / extension-header parser returns
            # a partial layer whose `.nxt` / `.proto` is missing (ICMPv6,
            # MLD, Hop-by-Hop options, fragmented v6). Not an error — just
            # a packet we can’t classify. Drop silently at debug level so
            # production logs stay clean.
            logger.debug("Skipping unparseable packet (%s): %s", type(e).__name__, e)
        except Exception as e:  # noqa: BLE001 — scapy raises a zoo of types
            logger.debug("Error processing packet: %s", e)

    def _extract_metadata(self, packet) -> PacketMetadata:
        """Extract full OSI layer metadata from packet."""
        metadata = PacketMetadata(timestamp=datetime.now(timezone.utc).timestamp())

        # Layer 2: Ethernet
        if Ether in packet:
            eth = packet[Ether]
            metadata.src_mac = eth.src
            metadata.dst_mac = eth.dst
            metadata.ether_type = eth.type

        # Layer 3: IP — use getattr so malformed / truncated layers do not
        # crash metadata extraction (scapy IPv6 extension headers are the
        # usual offender: `.nxt` can be absent on partial parses).
        if IP in packet:
            ip = packet[IP]
            metadata.src_ip = getattr(ip, "src", "")
            metadata.dst_ip = getattr(ip, "dst", "")
            metadata.ip_version = 4
            metadata.protocol = getattr(ip, "proto", 0)
            metadata.ttl = getattr(ip, "ttl", 0)
            metadata.flags = str(getattr(ip, "flags", ""))

        if IPv6 in packet:
            ipv6 = packet[IPv6]
            metadata.src_ip = getattr(ipv6, "src", "")
            metadata.dst_ip = getattr(ipv6, "dst", "")
            metadata.ip_version = 6
            metadata.protocol = getattr(ipv6, "nxt", 0)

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
