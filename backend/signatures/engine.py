"""
Signature Detection Engine - Orchestrates Snort, YARA, and custom rules.
Hybrid threat detection combining known signatures with ML models.
"""
import logging
import os
from typing import Dict, List, Optional, Any
from datetime import datetime, timezone
import re
import ipaddress

logger = logging.getLogger(__name__)

# Configurable Snort variables — must reflect the actual deployment topology.
# HOME_NET defaults to RFC 1918; EXTERNAL_NET defaults to "not HOME_NET".
_HOME_NET_RAW = os.environ.get(
    "SNORT_HOME_NET", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
)
HOME_NET_NETWORKS = [
    ipaddress.ip_network(n.strip(), strict=False)
    for n in _HOME_NET_RAW.split(",") if n.strip()
]


def _is_home_net(ip_str: str) -> bool:
    """Return True if *ip_str* falls within any configured HOME_NET range."""
    try:
        addr = ipaddress.ip_address(ip_str)
        return any(addr in net for net in HOME_NET_NETWORKS)
    except ValueError:
        return False


class SnortRule:
    """Represents a parsed Snort/Suricata rule."""

    def __init__(self, rule_id: str, msg: str, protocol: str, src_ip: str, src_port: str,
                 direction: str, dst_ip: str, dst_port: str, severity: str = "unknown",
                 options: Dict = None, raw_rule: str = ""):
        self.rule_id = rule_id
        self.msg = msg
        self.protocol = protocol
        self.src_ip = src_ip
        self.src_port = src_port
        self.direction = direction
        self.dst_ip = dst_ip
        self.dst_port = dst_port
        self.severity = severity
        self.options = options or {}
        self.raw_rule = raw_rule
        self.enabled = True
        self.matched_count = 0

    def matches_flow(self, flow_dict: Dict) -> bool:
        """Check if flow matches this rule."""
        try:
            # Protocol match
            flow_protocol = flow_dict.get('protocol', 'tcp').lower()
            if self.protocol.lower() != 'any' and flow_protocol != self.protocol.lower():
                return False

            # Source/dest IP match
            if not self._ip_matches(flow_dict.get('src_ip'), self.src_ip):
                return False
            if not self._ip_matches(flow_dict.get('dst_ip'), self.dst_ip):
                return False

            # Port match
            if not self._port_matches(flow_dict.get('src_port'), self.src_port):
                return False
            if not self._port_matches(flow_dict.get('dst_port'), self.dst_port):
                return False

            # Content patterns (simplified - check if payload contains string)
            if 'content' in self.options:
                payload = flow_dict.get('payload', b'')
                if isinstance(payload, str):
                    payload = payload.encode()
                pattern = self.options['content']
                if isinstance(pattern, str):
                    pattern = pattern.encode()
                if pattern not in payload:
                    return False

            return True
        except Exception as e:
            logger.debug(f"Rule match error: {e}")
            return False

    @staticmethod
    def _ip_matches(ip: str, pattern: str) -> bool:
        """Check if IP matches pattern (supports CIDR, negation, any, Snort vars)."""
        if not ip:
            return False
        if pattern == 'any':
            return True
        # Resolve Snort variables against configured HOME_NET
        if pattern == '$HOME_NET':
            return _is_home_net(ip)
        if pattern == '$EXTERNAL_NET':
            return not _is_home_net(ip)

        if pattern.startswith('!'):
            return not SnortRule._ip_matches(ip, pattern[1:])

        # Handle variable references with CIDR (e.g. $HOME_NET/24) — strip var
        if pattern.startswith('$'):
            logger.debug(f"Unresolved Snort variable in IP pattern: {pattern}")
            return False

        try:
            if '/' in pattern:
                return ipaddress.ip_address(ip) in ipaddress.ip_network(pattern, strict=False)
            else:
                return ipaddress.ip_address(ip) == ipaddress.ip_address(pattern)
        except ValueError:
            return False

    @staticmethod
    def _port_matches(port: int, pattern: str) -> bool:
        """Check if port matches pattern (supports ranges, lists, negation, any)."""
        if pattern == 'any':
            return True

        if pattern.startswith('!'):
            return not SnortRule._port_matches(port, pattern[1:])

        if ',' in pattern:  # Multiple ports
            return any(SnortRule._port_matches(port, p.strip()) for p in pattern.split(','))

        if ':' in pattern:  # Range
            parts = pattern.split(':')
            try:
                if parts[0] == '':
                    return port <= int(parts[1])
                elif parts[1] == '':
                    return port >= int(parts[0])
                else:
                    return int(parts[0]) <= port <= int(parts[1])
            except (ValueError, IndexError):
                logger.debug(f"Invalid port range pattern: {pattern}")
                return False

        try:
            return port == int(pattern)
        except ValueError:
            # Handle Snort variables like $HTTP_PORTS
            logger.debug(f"Unresolved Snort variable in port pattern: {pattern}")
            return False

    def __repr__(self):
        return f"<SnortRule {self.rule_id} {self.msg}>"


class SignatureEngine:
    """
    Orchestrates all signature-based threat detection.
    Combines Snort/Suricata rules, YARA rules, and custom rules.
    """

    def __init__(self):
        self.snort_rules: List[SnortRule] = []
        self.yara_rules = {}  # name -> compiled rule
        self.custom_rules: List[Dict] = []
        self.logger = logging.getLogger(__name__)

    def load_snort_rules_from_directory(self, directory: str, pattern: str = "*.rules") -> int:
        """
        Discover and load all Snort/Suricata rule files under *directory*.

        Files are read non-recursively (one level deep is the standard layout
        for Snort Community / Emerging Threats releases). Parsing errors on
        individual lines are logged but do not abort the load — this is
        critical at boot, where one malformed community rule must not keep
        the engine offline.

        Returns the number of rules successfully loaded.
        """
        # Local import keeps the parser an internal implementation detail of
        # the signatures package and avoids a circular import at module load.
        from signatures.snort_parser import parse_rules_files
        from glob import glob
        import os.path

        if not os.path.isdir(directory):
            self.logger.warning(
                "snort_rules_dir_missing path=%s — engine will start with 0 rules", directory
            )
            return 0

        files = sorted(glob(os.path.join(directory, pattern)))
        if not files:
            self.logger.info("snort_rules_dir_empty path=%s pattern=%s", directory, pattern)
            return 0

        parsed = parse_rules_files(files)
        loaded = self.load_snort_rules(parsed)
        self.logger.info(
            "snort_rules_loaded count=%d files=%d directory=%s", loaded, len(files), directory
        )
        return loaded

    @property
    def rule_count(self) -> int:
        """Total enabled rules across every detector arm — exposed for /readyz."""
        return (
            sum(1 for r in self.snort_rules if r.enabled)
            + len(self.yara_rules)
            + sum(1 for r in self.custom_rules if r.get("enabled", True))
        )

    def load_snort_rules(self, rules_list: List[Dict]) -> int:
        """
        Load Snort/Suricata rules from list of parsed rule dicts.

        Args:
            rules_list: List of rule dicts from database

        Returns:
            Number of rules loaded
        """
        count = 0
        for rule_data in rules_list:
            try:
                rule = SnortRule(
                    rule_id=rule_data.get('rule_id', f'unknown_{count}'),
                    msg=rule_data.get('msg', ''),
                    protocol=rule_data.get('protocol', 'tcp'),
                    src_ip=rule_data.get('src_ip', 'any'),
                    src_port=rule_data.get('src_port', 'any'),
                    direction=rule_data.get('direction', '->'),
                    dst_ip=rule_data.get('dst_ip', 'any'),
                    dst_port=rule_data.get('dst_port', 'any'),
                    severity=rule_data.get('severity', 'unknown'),
                    options=rule_data.get('options', {}),
                    raw_rule=rule_data.get('raw_rule', '')
                )
                rule.enabled = rule_data.get('enabled', True)
                self.snort_rules.append(rule)
                count += 1
            except Exception as e:
                self.logger.error(f"Failed to load Snort rule: {e}")

        self.logger.info(f"Loaded {count} Snort/Suricata rules")
        return count

    def load_yara_rules(self, yara_dict: Dict) -> int:
        """
        Load YARA rules from dict.

        Args:
            yara_dict: Dict mapping rule name -> rule content

        Returns:
            Number of YARA rules loaded
        """
        try:
            import yara
        except ImportError:
            self.logger.warning("yara-python not installed; YARA rules unavailable")
            return 0

        count = 0
        for rule_name, rule_content in yara_dict.items():
            try:
                compiled = yara.compile(source=rule_content)
                self.yara_rules[rule_name] = compiled
                count += 1
            except Exception as e:
                self.logger.error(f"Failed to compile YARA rule {rule_name}: {e}")

        self.logger.info(f"Loaded {count} YARA rules")
        return count

    def load_custom_rules(self, custom_rules_list: List[Dict]) -> int:
        """
        Load custom threshold/sequence/time-based/geo rules.

        Args:
            custom_rules_list: List of custom rule dicts from database

        Returns:
            Number of custom rules loaded
        """
        count = 0
        for rule in custom_rules_list:
            if rule.get('enabled', True):
                self.custom_rules.append(rule)
                count += 1

        self.logger.info(f"Loaded {count} custom rules")
        return count

    def match_flow(self, flow_dict: Dict) -> List[Dict]:
        """
        Find all matching rules for a flow.

        Args:
            flow_dict: Flow data (src_ip, dst_ip, src_port, dst_port, protocol, payload)

        Returns:
            List of matched rules with metadata
        """
        import time
        start = time.monotonic()
        # Budget: max 10ms per flow for signature matching
        budget_ms = float(os.environ.get("SIG_MATCH_BUDGET_MS", "10"))
        matched = []

        # Check Snort rules
        for rule in self.snort_rules:
            if (time.monotonic() - start) * 1000 > budget_ms:
                self.logger.debug("Signature matching budget exceeded — skipping remaining rules")
                break
            if rule.enabled and rule.matches_flow(flow_dict):
                rule.matched_count += 1
                matched.append({
                    'type': 'snort',
                    'rule_id': rule.rule_id,
                    'msg': rule.msg,
                    'severity': rule.severity,
                    'protocol': rule.protocol
                })

        # Check YARA rules
        if self.yara_rules and 'payload' in flow_dict:
            payload = flow_dict['payload']
            if isinstance(payload, str):
                payload = payload.encode()

            for rule_name, compiled_rule in self.yara_rules.items():
                if (time.monotonic() - start) * 1000 > budget_ms:
                    self.logger.debug("Signature matching budget exceeded — skipping YARA rules")
                    break
                try:
                    matches = compiled_rule.match(data=payload)
                    if matches:
                        matched.append({
                            'type': 'yara',
                            'rule_name': rule_name,
                            'msg': f"YARA rule matched: {rule_name}",
                            'severity': 'HIGH'
                        })
                except Exception as e:
                    self.logger.debug(f"YARA match error: {e}")

        # Check custom rules (simplified)
        for custom_rule in self.custom_rules:
            if self._evaluate_custom_rule(custom_rule, flow_dict):
                matched.append({
                    'type': 'custom',
                    'rule_id': custom_rule.get('id'),
                    'rule_name': custom_rule.get('name'),
                    'msg': custom_rule.get('description'),
                    'severity': custom_rule.get('severity', 'MEDIUM')
                })

        return matched

    def _evaluate_custom_rule(self, rule: Dict, flow_dict: Dict) -> bool:
        """Evaluate a custom rule against flow data."""
        rule_type = rule.get('rule_type', 'threshold')

        if rule_type == 'threshold':
            # Threshold rule: alert if threshold events
            threshold = rule.get('rule_definition', {}).get('threshold', 5)
            # Simplified: just check event count (would need event tracking in production)
            return False

        elif rule_type == 'sequence':
            # Sequence rule: alert if events in order
            return False

        elif rule_type == 'time_based':
            # Time-based rule: alert if in specific time window
            now = datetime.now(timezone.utc)
            start_hour = rule.get('rule_definition', {}).get('start_hour', 0)
            end_hour = rule.get('rule_definition', {}).get('end_hour', 23)
            current_hour = now.hour

            if start_hour <= end_hour:
                return start_hour <= current_hour <= end_hour
            else:
                return current_hour >= start_hour or current_hour <= end_hour

        elif rule_type == 'geo':
            # Geo rule: alert on disallowed countries
            # Simplified: would need GeoIP database in production
            return False

        return False

    def score_signature(self, flow_dict: Dict) -> Dict:
        """
        Compute threat score based on signature matches.

        Args:
            flow_dict: Flow data

        Returns:
            {
                'signature_score': 0.0-1.0,
                'matched_rules_count': int,
                'matched_rules': [list of matched rules],
                'highest_severity': str,
                'inference_time_ms': float
            }
        """
        import time
        start = time.time()

        matched_rules = self.match_flow(flow_dict)

        # Convert matches to threat score
        if matched_rules:
            severity_weights = {
                'INFO': 0.1,
                'LOW': 0.3,
                'MEDIUM': 0.6,
                'HIGH': 0.9,
                'CRITICAL': 1.0
            }

            # Highest severity of matched rules
            severities = [r.get('severity', 'UNKNOWN') for r in matched_rules]
            highest_severity = max(
                severities,
                key=lambda x: severity_weights.get(x, 0)
            )

            signature_score = severity_weights.get(highest_severity, 0.5)
        else:
            signature_score = 0.0
            highest_severity = 'BENIGN'

        elapsed = (time.time() - start) * 1000  # ms

        return {
            'signature_score': signature_score,
            'matched_rules_count': len(matched_rules),
            'matched_rules': matched_rules,
            'highest_severity': highest_severity,
            'inference_time_ms': elapsed
        }

    def get_stats(self) -> Dict:
        """Get signature engine statistics."""
        return {
            'snort_rules_loaded': len(self.snort_rules),
            'snort_rules_enabled': sum(1 for r in self.snort_rules if r.enabled),
            'yara_rules_loaded': len(self.yara_rules),
            'custom_rules_loaded': len(self.custom_rules),
            'timestamp': datetime.now(timezone.utc).isoformat()
        }
