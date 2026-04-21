"""
Network flow tracking - reassembles TCP streams and tracks bidirectional sessions.
"""
import logging
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from collections import defaultdict

from .packet_capture import PacketMetadata

logger = logging.getLogger(__name__)


def _utcnow() -> datetime:
    """Aware UTC timestamp (BF4 / Sonar S6903 — replaces datetime.utcnow)."""
    return datetime.now(timezone.utc)


@dataclass
class NetworkFlow:
    """Represents a bidirectional network flow/session."""

    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str  # TCP, UDP, ICMP

    # Flow statistics
    packets_sent: int = 0
    packets_received: int = 0
    bytes_sent: int = 0
    bytes_received: int = 0

    # Timing
    first_seen: datetime = field(default_factory=_utcnow)
    last_seen: datetime = field(default_factory=_utcnow)
    duration_seconds: float = 0.0

    # Application layer
    app_protocol: Optional[str] = None
    tcp_flags_observed: List[str] = field(default_factory=list)

    # TCP stream reassembly (for analysis)
    payload_forward: bytes = field(default_factory=bytes)
    payload_reverse: bytes = field(default_factory=bytes)

    # Anomaly detection features
    avg_packet_size_sent: float = 0.0
    avg_packet_size_received: float = 0.0
    inter_arrival_times: List[float] = field(default_factory=list)
    payload_entropy: float = 0.0

    # State
    state: str = "NEW"  # NEW, SYN_SENT, ESTABLISHED, FIN_WAIT, CLOSED, RESET, TIMEOUT
    closed_clean: bool = False
    _fin_seen_forward: bool = field(default=False, repr=False)
    _fin_seen_reverse: bool = field(default=False, repr=False)

    def get_flow_key(self) -> str:
        """Get unique flow identifier."""
        return f"{self.src_ip}:{self.src_port}->{self.dst_ip}:{self.dst_port}:{self.protocol}"

    def update_from_packet(self, metadata: PacketMetadata, direction: str = "forward") -> None:
        """Update flow statistics from packet metadata."""
        self.last_seen = datetime.now(timezone.utc)
        self.duration_seconds = (self.last_seen - self.first_seen).total_seconds()

        if direction == "forward":
            self.packets_sent += 1
            self.bytes_sent += metadata.packet_length
            if metadata.payload_size > 0:
                self.payload_entropy = metadata.payload_entropy
        else:
            self.packets_received += 1
            self.bytes_received += metadata.packet_length

        # Track TCP flags
        if metadata.tcp_flags:
            if metadata.tcp_flags not in self.tcp_flags_observed:
                self.tcp_flags_observed.append(metadata.tcp_flags)
            # TCP state machine
            self._update_tcp_state(metadata.tcp_flags, direction)

        # Update app protocol
        if not self.app_protocol and metadata.app_protocol:
            self.app_protocol = metadata.app_protocol

    def _update_tcp_state(self, flags: str, direction: str) -> None:
        """Minimal TCP state machine for flow lifecycle tracking."""
        flags_upper = flags.upper()

        # RST always terminates
        if 'R' in flags_upper:
            self.state = "RESET"
            return

        # SYN (no ACK) — connection initiation
        if 'S' in flags_upper and 'A' not in flags_upper:
            if self.state == "NEW":
                self.state = "SYN_SENT"
            return

        # SYN-ACK — connection accepted
        if 'S' in flags_upper and 'A' in flags_upper:
            if self.state in ("NEW", "SYN_SENT"):
                self.state = "ESTABLISHED"
            return

        # FIN — graceful close (need FIN from both sides)
        if 'F' in flags_upper:
            if direction == "forward":
                self._fin_seen_forward = True
            else:
                self._fin_seen_reverse = True
            if self._fin_seen_forward and self._fin_seen_reverse:
                self.state = "CLOSED"
                self.closed_clean = True
            elif self.state == "ESTABLISHED":
                self.state = "FIN_WAIT"
            return

        # Regular data packet — promote NEW/SYN_SENT to ESTABLISHED
        # (handles midstream capture where SYN was missed)
        if 'A' in flags_upper and self.state in ("NEW", "SYN_SENT"):
            self.state = "ESTABLISHED"

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for serialization."""
        return {
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "app_protocol": self.app_protocol,
            "packets_sent": self.packets_sent,
            "packets_received": self.packets_received,
            "bytes_sent": self.bytes_sent,
            "bytes_received": self.bytes_received,
            "duration_seconds": self.duration_seconds,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "state": self.state,
            "tcp_flags": ",".join(self.tcp_flags_observed),
        }


class FlowTracker:
    """Tracks and manages network flows."""

    def __init__(self, max_flows: int = 10000, timeout_seconds: int = 300):
        self.max_flows = max_flows
        self.timeout_seconds = timeout_seconds

        # Flow storage: key -> NetworkFlow
        self.flows: Dict[str, NetworkFlow] = {}

        # Index for fast lookups
        self.ip_flows: Dict[str, List[str]] = defaultdict(list)

    def process_packet(self, metadata: PacketMetadata) -> Optional[NetworkFlow]:
        """Process packet and update or create flow."""
        if not metadata.src_ip or not metadata.dst_ip:
            return None

        # Determine direction
        forward_key = self._get_flow_key(
            metadata.src_ip, metadata.src_port,
            metadata.dst_ip, metadata.dst_port,
            metadata.transport_protocol or "UNKNOWN"
        )

        reverse_key = self._get_flow_key(
            metadata.dst_ip, metadata.dst_port,
            metadata.src_ip, metadata.src_port,
            metadata.transport_protocol or "UNKNOWN"
        )

        # Check if flow exists
        if forward_key in self.flows:
            flow = self.flows[forward_key]
            if flow.state in ("CLOSED", "RESET"):
                # Reopen: remove stale flow, fall through to create new one
                self._remove_flow(forward_key, flow)
            else:
                flow.update_from_packet(metadata, direction="forward")
                return flow

        if reverse_key in self.flows:
            flow = self.flows[reverse_key]
            if flow.state in ("CLOSED", "RESET"):
                self._remove_flow(reverse_key, flow)
            else:
                flow.update_from_packet(metadata, direction="reverse")
                return flow

        # Create new flow
        if len(self.flows) >= self.max_flows:
            self._cleanup_old_flows()

        flow = NetworkFlow(
            src_ip=metadata.src_ip,
            dst_ip=metadata.dst_ip,
            src_port=metadata.src_port or 0,
            dst_port=metadata.dst_port or 0,
            protocol=metadata.transport_protocol or "UNKNOWN"
        )

        flow.update_from_packet(metadata, direction="forward")
        self.flows[forward_key] = flow

        # Update index
        self.ip_flows[metadata.src_ip].append(forward_key)
        self.ip_flows[metadata.dst_ip].append(forward_key)

        logger.debug(f"New flow created: {forward_key}")
        return flow

    def get_flow(self, src_ip: str, src_port: int, dst_ip: str, dst_port: int, protocol: str) -> Optional[NetworkFlow]:
        """Get flow by 5-tuple."""
        key = self._get_flow_key(src_ip, src_port, dst_ip, dst_port, protocol)
        return self.flows.get(key)

    def get_flows_by_ip(self, ip: str) -> List[NetworkFlow]:
        """Get all flows involving an IP."""
        keys = self.ip_flows.get(ip, [])
        return [self.flows[k] for k in keys if k in self.flows]

    def _remove_flow(self, key: str, flow: NetworkFlow) -> None:
        """Remove a flow from storage and indexes."""
        self.flows.pop(key, None)
        if key in self.ip_flows.get(flow.src_ip, []):
            self.ip_flows[flow.src_ip].remove(key)
        if key in self.ip_flows.get(flow.dst_ip, []):
            self.ip_flows[flow.dst_ip].remove(key)

    def _cleanup_old_flows(self) -> None:
        """Remove timed out and terminated flows when reaching max capacity."""
        now = datetime.now(timezone.utc)
        timeout_delta = timedelta(seconds=self.timeout_seconds)

        to_remove = [
            key for key, flow in self.flows.items()
            if (now - flow.last_seen) > timeout_delta
            or flow.state in ("CLOSED", "RESET")
        ]

        for key in to_remove:
            flow = self.flows.pop(key, None)
            if flow:
                if key in self.ip_flows.get(flow.src_ip, []):
                    self.ip_flows[flow.src_ip].remove(key)
                if key in self.ip_flows.get(flow.dst_ip, []):
                    self.ip_flows[flow.dst_ip].remove(key)

        logger.debug(f"Cleaned up {len(to_remove)} expired flows")

    def mark_flow_closed(self, src_ip: str, src_port: int, dst_ip: str, dst_port: int, protocol: str) -> None:
        """Mark flow as cleanly closed (FIN received)."""
        key = self._get_flow_key(src_ip, src_port, dst_ip, dst_port, protocol)
        if key in self.flows:
            self.flows[key].state = "CLOSED"
            self.flows[key].closed_clean = True

    @staticmethod
    def _get_flow_key(src_ip: str, src_port: int, dst_ip: str, dst_port: int, protocol: str) -> str:
        """Generate unique flow key."""
        return f"{src_ip}:{src_port}->{dst_ip}:{dst_port}:{protocol}"

    def get_stats(self) -> Dict[str, Any]:
        """Get flow tracker statistics."""
        active_flows = len(self.flows)
        total_bytes = sum(f.bytes_sent + f.bytes_received for f in self.flows.values())
        total_packets = sum(f.packets_sent + f.packets_received for f in self.flows.values())

        return {
            "active_flows": active_flows,
            "max_flows": self.max_flows,
            "total_bytes_processed": total_bytes,
            "total_packets_processed": total_packets,
        }
