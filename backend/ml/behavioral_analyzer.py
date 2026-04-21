"""
Behavioral Analysis Engine - Detects network behavioral anomalies.
Uses graph-based analysis to detect lateral movement, command & control patterns,
data staging, and beaconing behavior.
"""
import logging
import numpy as np
from typing import Dict, List, Optional, Set
from collections import defaultdict
from datetime import datetime, timedelta, timezone
import networkx as nx

logger = logging.getLogger(__name__)


class BehavioralAnalyzer:
    """
    Analyzes network communication patterns to detect behavioral anomalies.
    """

    def __init__(self, temporal_window_seconds: int = 3600):
        """
        Args:
            temporal_window_seconds: Time window for aggregating flows (default 1 hour)
        """
        self.temporal_window = temporal_window_seconds
        self.host_profiles = {}  # IP -> behavioral profile
        self.communication_graph = nx.DiGraph()

    def update_host_profile(self, flow_dict: Dict) -> None:
        """
        Update behavioral profile for a host based on flow.

        Args:
            flow_dict: Flow information {
                'src_ip': str,
                'dst_ip': str,
                'protocol': str,
                'dst_port': int,
                'packets': int,
                'bytes': int,
                'duration': float,
                'timestamp': float
            }
        """
        src_ip = flow_dict.get('src_ip')
        dst_ip = flow_dict.get('dst_ip')

        # Initialize profiles if needed
        if src_ip not in self.host_profiles:
            self.host_profiles[src_ip] = {
                'outbound_flows': [],
                'inbound_flows': [],
                'external_connections': [],
                'port_usage': defaultdict(int),
                'protocol_usage': defaultdict(int),
                'last_activity': datetime.now(timezone.utc)
            }

        if dst_ip not in self.host_profiles:
            self.host_profiles[dst_ip] = {
                'outbound_flows': [],
                'inbound_flows': [],
                'external_connections': [],
                'port_usage': defaultdict(int),
                'protocol_usage': defaultdict(int),
                'last_activity': datetime.now(timezone.utc)
            }

        # Update profiles
        self.host_profiles[src_ip]['outbound_flows'].append(flow_dict)
        self.host_profiles[src_ip]['port_usage'][flow_dict.get('dst_port', 0)] += 1
        self.host_profiles[src_ip]['protocol_usage'][flow_dict.get('protocol', 'UNKNOWN')] += 1
        self.host_profiles[src_ip]['last_activity'] = datetime.now(timezone.utc)

        self.host_profiles[dst_ip]['inbound_flows'].append(flow_dict)

        # Add to communication graph
        self.communication_graph.add_edge(src_ip, dst_ip,
                                          weight=flow_dict.get('bytes', 0),
                                          protocol=flow_dict.get('protocol'))

    def detect_lateral_movement(self, threshold_targets: int = 10) -> List[Dict]:
        """
        Detect hosts exhibiting lateral movement patterns.
        (Reaching out to many internal targets, typically SMB/RDP)

        Args:
            threshold_targets: Alert if host reaches >N unique internal targets

        Returns:
            List of lateral movement alerts
        """
        alerts = []

        for src_ip, profile in self.host_profiles.items():
            outbound = profile['outbound_flows']

            if not outbound:
                continue

            # Count unique internal destinations
            unique_internal_targets = set()
            smb_rdp_connections = 0

            for flow in outbound:
                dst_ip = flow.get('dst_ip')
                dst_port = flow.get('dst_port', 0)

                if self._is_internal_ip(dst_ip):
                    unique_internal_targets.add(dst_ip)

                    # Check for lateral movement protocols
                    if dst_port in [139, 445, 3389]:  # SMB, RDP
                        smb_rdp_connections += 1

            # Alert if too many internal connections
            if len(unique_internal_targets) > threshold_targets and smb_rdp_connections > 0:
                alerts.append({
                    'type': 'LATERAL_MOVEMENT',
                    'source_ip': src_ip,
                    'target_count': len(unique_internal_targets),
                    'targets': list(unique_internal_targets),
                    'smb_rdp_attempts': smb_rdp_connections,
                    'risk_score': min(
                        (len(unique_internal_targets) / 50.0) * 0.5 +
                        (smb_rdp_connections / 10.0) * 0.5,
                        1.0
                    ),
                    'timestamp': datetime.now(timezone.utc).isoformat()
                })

        return alerts

    def detect_beaconing(self, flow_intervals: List[float],
                        regularity_threshold: float = 0.85) -> Dict:
        """
        Detect regular communication patterns (C2 beaconing).

        Args:
            flow_intervals: List of time intervals between flows (seconds)
            regularity_threshold: Threshold for detecting regularity (0-1)

        Returns:
            Beaconing alert if detected
        """
        if len(flow_intervals) < 5:
            return {}

        # Calculate coefficient of variation (lower = more regular)
        mean_interval = np.mean(flow_intervals)
        std_interval = np.std(flow_intervals)

        if mean_interval == 0:
            return {}

        coefficient_of_variation = std_interval / max(float(mean_interval), 1e-9)

        # High regularity (low CoV) indicates beaconing
        regularity_score = 1.0 - min(coefficient_of_variation, 1.0)

        if regularity_score > regularity_threshold:
            return {
                'type': 'BEACONING',
                'regularity_score': regularity_score,
                'mean_interval_seconds': mean_interval,
                'std_interval_seconds': std_interval,
                'beacon_period_estimate': int(mean_interval),
                'risk_score': regularity_score
            }

        return {}

    def detect_data_staging(self, src_ip: str,
                           large_transfer_threshold_mb: int = 100) -> Dict:
        """
        Detect data staging: internal host accumulating large amounts
        of data before exfiltration.

        Args:
            src_ip: Host to analyze
            large_transfer_threshold_mb: Threshold for "large" transfer

        Returns:
            Staging alert if detected
        """
        if src_ip not in self.host_profiles:
            return {}

        profile = self.host_profiles[src_ip]
        outbound = profile['outbound_flows']

        # Check for large data transfers
        total_bytes_out = sum(f.get('bytes', 0) for f in outbound)
        total_mb = total_bytes_out / (1024 * 1024)

        if total_mb > large_transfer_threshold_mb:
            # Check if targeting few external IPs (staging indicators)
            external_targets = set()
            for flow in outbound:
                if not self._is_internal_ip(flow.get('dst_ip')):
                    external_targets.add(flow.get('dst_ip'))

            if len(external_targets) <= 3:  # Few external targets = suspicious
                return {
                    'type': 'DATA_STAGING',
                    'source_ip': src_ip,
                    'total_bytes_transferred_mb': total_mb,
                    'external_targets': list(external_targets),
                    'risk_score': min(total_mb / 1000.0, 1.0),
                    'timestamp': datetime.now(timezone.utc).isoformat()
                }

        return {}

    def detect_port_scanning(self, src_ip: str,
                            port_threshold: int = 50) -> Dict:
        """
        Detect port scanning behavior.

        Args:
            src_ip: Host to analyze
            port_threshold: Alert if contacting >N unique ports

        Returns:
            Scanning alert if detected
        """
        if src_ip not in self.host_profiles:
            return {}

        profile = self.host_profiles[src_ip]
        unique_ports = set()

        for flow in profile['outbound_flows']:
            unique_ports.add(flow.get('dst_port', 0))

        if len(unique_ports) > port_threshold:
            return {
                'type': 'PORT_SCANNING',
                'source_ip': src_ip,
                'unique_ports_contacted': len(unique_ports),
                'ports': sorted(list(unique_ports)),
                'risk_score': min(len(unique_ports) / 200.0, 1.0),
                'timestamp': datetime.now(timezone.utc).isoformat()
            }

        return {}

    def detect_exfiltration_patterns(self, src_ip: str,
                                     external_threshold_mb: int = 50) -> Dict:
        """
        Detect exfiltration: large outbound transfer to external IP.

        Args:
            src_ip: Host to analyze
            external_threshold_mb: Threshold for large external transfer

        Returns:
            Exfiltration alert if detected
        """
        if src_ip not in self.host_profiles:
            return {}

        profile = self.host_profiles[src_ip]

        # Sum outbound to external IPs
        external_bytes = 0
        external_targets = defaultdict(int)

        for flow in profile['outbound_flows']:
            dst_ip = flow.get('dst_ip')
            if not self._is_internal_ip(dst_ip):
                bytes_transferred = flow.get('bytes', 0)
                external_bytes += bytes_transferred
                external_targets[dst_ip] += bytes_transferred

        external_mb = external_bytes / (1024 * 1024)

        if external_mb > external_threshold_mb:
            # Rank targets by volume
            top_targets = sorted(
                external_targets.items(),
                key=lambda x: x[1],
                reverse=True
            )[:5]

            return {
                'type': 'EXFILTRATION',
                'source_ip': src_ip,
                'external_bytes_transferred_mb': external_mb,
                'external_targets': [{'ip': ip, 'bytes_mb': b / (1024 * 1024)}
                                     for ip, b in top_targets],
                'risk_score': min(external_mb / 500.0, 1.0),
                'timestamp': datetime.now(timezone.utc).isoformat()
            }

        return {}

    def analyze_network_behavior(self) -> Dict:
        """
        Comprehensive network behavior analysis.

        Returns:
            {
                'alerts': [
                    {'type': 'LATERAL_MOVEMENT', ...},
                    {'type': 'BEACONING', ...},
                    ...
                ],
                'network_stats': {...},
                'risk_score': 0.0-1.0
            }
        """
        alerts = []

        # Detect various behavioral anomalies
        alerts.extend(self.detect_lateral_movement())

        # Per-host analysis
        all_risk_scores = []

        for src_ip in self.host_profiles.keys():
            # Scanning detection
            scan_alert = self.detect_port_scanning(src_ip)
            if scan_alert:
                alerts.append(scan_alert)
                all_risk_scores.append(scan_alert.get('risk_score', 0))

            # Data staging
            staging_alert = self.detect_data_staging(src_ip)
            if staging_alert:
                alerts.append(staging_alert)
                all_risk_scores.append(staging_alert.get('risk_score', 0))

            # Exfiltration
            exfil_alert = self.detect_exfiltration_patterns(src_ip)
            if exfil_alert:
                alerts.append(exfil_alert)
                all_risk_scores.append(exfil_alert.get('risk_score', 0))

        # Network statistics
        network_stats = {
            'total_hosts': len(self.host_profiles),
            'total_connections': self.communication_graph.number_of_edges(),
            'internal_hosts': sum(1 for ip in self.host_profiles.keys()
                                  if self._is_internal_ip(ip)),
            'external_hosts': sum(1 for ip in self.host_profiles.keys()
                                  if not self._is_internal_ip(ip))
        }

        # Overall risk score
        overall_risk = np.mean(all_risk_scores) if all_risk_scores else 0.0

        return {
            'alerts': alerts,
            'network_stats': network_stats,
            'overall_risk_score': float(overall_risk),
            'timestamp': datetime.now(timezone.utc).isoformat()
        }

    @staticmethod
    def _is_internal_ip(ip: str) -> bool:
        """Check if IP is in private/internal range."""
        try:
            octets = [int(x) for x in ip.split('.')]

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

    def get_host_risk_score(self, ip: str) -> float:
        """Calculate risk score for a specific host."""
        if ip not in self.host_profiles:
            return 0.0

        profile = self.host_profiles[ip]
        risk_factors = []

        # Factor 1: Number of unique outbound connections
        unique_outbound = len(set(f.get('dst_ip') for f in profile['outbound_flows']))
        risk_factors.append(min(unique_outbound / 50.0, 1.0))

        # Factor 2: Connections to external IPs
        external_count = sum(
            1 for f in profile['outbound_flows']
            if not self._is_internal_ip(f.get('dst_ip'))
        )
        risk_factors.append(min(external_count / 20.0, 1.0))

        # Factor 3: Total bytes transferred
        total_bytes = sum(f.get('bytes', 0) for f in profile['outbound_flows'])
        risk_factors.append(min((total_bytes / (1024**3)) / 5.0, 1.0))  # >5GB = high risk

        # Factor 4: Unusual ports
        unusual_ports = [p for p in profile['port_usage'].keys()
                        if p not in [80, 443, 22, 53, 25, 3389, 139, 445]]
        risk_factors.append(min(len(unusual_ports) / 20.0, 1.0))

        return np.mean(risk_factors) if risk_factors else 0.0
