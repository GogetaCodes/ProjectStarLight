"""
Custom Rule Evaluator - Evaluates threshold, sequence, time-based, and geo rules.
Provides flexible rule evaluation logic for custom threat detection.
"""
import logging
from typing import Dict, List, Optional
from datetime import datetime, timedelta, timezone
from collections import defaultdict
import re

logger = logging.getLogger(__name__)


class EventTracker:
    """Tracks events for threshold and sequence rules."""

    def __init__(self, max_history: int = 10000):
        self.events: List[Dict] = []
        self.max_history = max_history
        self.by_source: Dict[str, List[Dict]] = defaultdict(list)

    def add_event(self, event_type: str, source_ip: str, timestamp: datetime, data: Dict = None):
        """Record an event."""
        event = {
            'type': event_type,
            'source_ip': source_ip,
            'timestamp': timestamp,
            'data': data or {}
        }

        self.events.append(event)
        self.by_source[source_ip].append(event)

        # Trim old events
        if len(self.events) > self.max_history:
            self.events.pop(0)

        # Trim old source events
        cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
        for ip in self.by_source:
            self.by_source[ip] = [e for e in self.by_source[ip] if e['timestamp'] > cutoff]

    def get_events_for_source(self, source_ip: str, within_seconds: int = None) -> List[Dict]:
        """Get events for a source IP."""
        events = self.by_source.get(source_ip, [])

        if within_seconds:
            cutoff = datetime.now(timezone.utc) - timedelta(seconds=within_seconds)
            events = [e for e in events if e['timestamp'] > cutoff]

        return events

    def get_recent_events(self, event_type: str, within_seconds: int = 60) -> List[Dict]:
        """Get recent events of a specific type."""
        cutoff = datetime.now(timezone.utc) - timedelta(seconds=within_seconds)
        return [e for e in self.events if e['type'] == event_type and e['timestamp'] > cutoff]


class RuleEvaluator:
    """Evaluates custom rule types against events/flows."""

    def __init__(self):
        self.event_tracker = EventTracker()

    def evaluate_threshold_rule(self, rule: Dict, flow_dict: Dict) -> bool:
        """
        Evaluate threshold rule: alert if N events from source in M seconds.

        Rule definition:
        {
            'event_type': 'alert',  # What event to count
            'threshold': 5,          # How many events
            'window_seconds': 60,    # Time window
            'group_by': 'source_ip'  # Group by source or dest
        }
        """
        rule_def = rule.get('rule_definition', {})
        threshold = rule_def.get('threshold', 5)
        window_seconds = rule_def.get('window_seconds', 60)
        group_by = rule_def.get('group_by', 'source_ip')

        src_ip = flow_dict.get('src_ip')
        if not src_ip:
            return False

        # Get events for this source in time window
        events = self.event_tracker.get_events_for_source(src_ip, within_seconds=window_seconds)

        return len(events) >= threshold

    def evaluate_sequence_rule(self, rule: Dict, flow_dict: Dict) -> bool:
        """
        Evaluate sequence rule: alert if events occur in specific order.

        Rule definition:
        {
            'events': ['SYN_SCAN', 'SMB_ATTEMPT', 'C2_COMMUNICATION'],
            'order_strict': True,    # Must be exact order
            'within_seconds': 3600   # Time window
        }
        """
        rule_def = rule.get('rule_definition', {})
        required_events = rule_def.get('events', [])
        order_strict = rule_def.get('order_strict', True)
        within_seconds = rule_def.get('within_seconds', 3600)

        if not required_events:
            return False

        src_ip = flow_dict.get('src_ip')
        if not src_ip:
            return False

        recent_events = self.event_tracker.get_events_for_source(src_ip, within_seconds=within_seconds)
        recent_types = [e['type'] for e in recent_events]

        if order_strict:
            # Check if sequence appears exactly
            return self._contains_sequence(recent_types, required_events)
        else:
            # Check if all events present (any order)
            return all(event_type in recent_types for event_type in required_events)

    def evaluate_time_based_rule(self, rule: Dict, flow_dict: Dict) -> bool:
        """
        Evaluate time-based rule: alert if activity in specific time window.

        Rule definition:
        {
            'start_hour': 0,        # 24-hour format
            'end_hour': 6,
            'days': ['Sunday', 'Saturday'],  # Optional day restriction
            'alert_within': True    # True = alert within window, False = alert outside
        }
        """
        rule_def = rule.get('rule_definition', {})
        start_hour = rule_def.get('start_hour', 0)
        end_hour = rule_def.get('end_hour', 23)
        days = rule_def.get('days', None)
        alert_within = rule_def.get('alert_within', True)

        now = datetime.now(timezone.utc)
        current_hour = now.hour
        current_day = now.strftime('%A')

        # Check day restriction
        if days and current_day not in days:
            return not alert_within

        # Check hour restriction
        if start_hour <= end_hour:
            in_window = start_hour <= current_hour <= end_hour
        else:  # Wrap around midnight
            in_window = current_hour >= start_hour or current_hour <= end_hour

        return in_window if alert_within else not in_window

    def evaluate_geo_rule(self, rule: Dict, flow_dict: Dict) -> bool:
        """
        Evaluate geo rule: alert on traffic to/from disallowed countries.

        Rule definition:
        {
            'allowed_countries': ['US', 'CA', 'UK'],
            'blocked_countries': [],
            'check_direction': 'outbound',  # outbound, inbound, both
            'alert_on_block': True
        }

        Note: Requires GeoIP database (not implemented in basic version).
        """
        rule_def = rule.get('rule_definition', {})
        allowed = rule_def.get('allowed_countries', [])
        blocked = rule_def.get('blocked_countries', [])

        # Simplified: without GeoIP DB, always return False
        # In production, would:
        # 1. Resolve destination IP to country
        # 2. Check against allowed/blocked lists
        # 3. Return True if violation detected

        logger.debug("Geo rule evaluation requires GeoIP database (not implemented)")
        return False

    def evaluate_rule(self, rule: Dict, flow_dict: Dict) -> bool:
        """
        Evaluate any custom rule type.

        Args:
            rule: Rule dict with 'rule_type' field
            flow_dict: Flow data

        Returns:
            True if rule condition met
        """
        rule_type = rule.get('rule_type', 'threshold')

        try:
            if rule_type == 'threshold':
                return self.evaluate_threshold_rule(rule, flow_dict)
            elif rule_type == 'sequence':
                return self.evaluate_sequence_rule(rule, flow_dict)
            elif rule_type == 'time_based':
                return self.evaluate_time_based_rule(rule, flow_dict)
            elif rule_type == 'geo':
                return self.evaluate_geo_rule(rule, flow_dict)
            else:
                logger.warning(f"Unknown rule type: {rule_type}")
                return False
        except Exception as e:
            logger.error(f"Error evaluating rule: {e}")
            return False

    def record_event(self, event_type: str, source_ip: str, data: Dict = None):
        """Record an event for threshold/sequence rule evaluation."""
        self.event_tracker.add_event(event_type, source_ip, datetime.now(timezone.utc), data)

    @staticmethod
    def _contains_sequence(haystack: List[str], needle: List[str]) -> bool:
        """Check if needle sequence appears in haystack."""
        if not needle or len(needle) > len(haystack):
            return False

        for i in range(len(haystack) - len(needle) + 1):
            if haystack[i:i+len(needle)] == needle:
                return True

        return False

    def get_stats(self) -> Dict:
        """Get evaluator statistics."""
        return {
            'total_events_tracked': len(self.event_tracker.events),
            'unique_sources': len(self.event_tracker.by_source),
            'max_history': self.event_tracker.max_history
        }
