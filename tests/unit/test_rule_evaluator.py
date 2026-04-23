"""
Unit tests for the custom rule evaluator.
Tests: EventTracker, RuleEvaluator threshold/sequence/time/geo rules, _contains_sequence.
"""
from __future__ import annotations

import pytest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from signatures.rule_evaluator import EventTracker, RuleEvaluator


# ---------------------------------------------------------------------------
# EventTracker
# ---------------------------------------------------------------------------

class TestEventTracker:
    def test_add_event_stores_entry(self):
        tracker = EventTracker()
        ts = datetime.now(timezone.utc)
        tracker.add_event("alert", "10.0.0.1", ts)
        assert len(tracker.events) == 1
        assert tracker.events[0]["type"] == "alert"
        assert tracker.events[0]["source_ip"] == "10.0.0.1"

    def test_add_event_by_source_index(self):
        tracker = EventTracker()
        ts = datetime.now(timezone.utc)
        tracker.add_event("scan", "192.168.1.1", ts, {"port": 22})
        tracker.add_event("scan", "10.0.0.2", ts)
        assert len(tracker.by_source["192.168.1.1"]) == 1
        assert len(tracker.by_source["10.0.0.2"]) == 1

    def test_max_history_trimmed(self):
        tracker = EventTracker(max_history=3)
        ts = datetime.now(timezone.utc)
        for i in range(5):
            tracker.add_event(f"ev{i}", "1.1.1.1", ts)
        assert len(tracker.events) == 3

    def test_get_events_for_source_no_window(self):
        tracker = EventTracker()
        ts = datetime.now(timezone.utc)
        tracker.add_event("X", "1.2.3.4", ts)
        tracker.add_event("Y", "1.2.3.4", ts)
        tracker.add_event("Z", "5.6.7.8", ts)
        events = tracker.get_events_for_source("1.2.3.4")
        assert len(events) == 2

    def test_get_events_for_source_with_window(self):
        tracker = EventTracker()
        old_ts = datetime.now(timezone.utc) - timedelta(seconds=200)
        new_ts = datetime.now(timezone.utc)
        tracker.add_event("old", "1.2.3.4", old_ts)
        tracker.add_event("new", "1.2.3.4", new_ts)
        recent = tracker.get_events_for_source("1.2.3.4", within_seconds=60)
        assert len(recent) == 1
        assert recent[0]["type"] == "new"

    def test_get_events_for_unknown_source_returns_empty(self):
        tracker = EventTracker()
        assert tracker.get_events_for_source("9.9.9.9") == []

    def test_get_recent_events_by_type(self):
        tracker = EventTracker()
        ts = datetime.now(timezone.utc)
        tracker.add_event("ALERT", "1.1.1.1", ts)
        tracker.add_event("INFO", "1.1.1.1", ts)
        tracker.add_event("ALERT", "2.2.2.2", ts)
        alerts = tracker.get_recent_events("ALERT", within_seconds=60)
        assert len(alerts) == 2

    def test_get_recent_events_excludes_old(self):
        tracker = EventTracker()
        old = datetime.now(timezone.utc) - timedelta(seconds=200)
        tracker.add_event("ALERT", "1.1.1.1", old)
        result = tracker.get_recent_events("ALERT", within_seconds=60)
        assert result == []

    def test_add_event_with_none_data(self):
        tracker = EventTracker()
        ts = datetime.now(timezone.utc)
        tracker.add_event("test", "1.1.1.1", ts, data=None)
        assert tracker.events[0]["data"] == {}


# ---------------------------------------------------------------------------
# RuleEvaluator — threshold rules
# ---------------------------------------------------------------------------

class TestThresholdRule:
    def _rule(self, threshold=3, window=60):
        return {
            "rule_type": "threshold",
            "rule_definition": {
                "event_type": "alert",
                "threshold": threshold,
                "window_seconds": window,
                "group_by": "source_ip",
            }
        }

    def test_below_threshold_returns_false(self):
        ev = RuleEvaluator()
        ts = datetime.now(timezone.utc)
        ev.event_tracker.add_event("alert", "1.2.3.4", ts)
        ev.event_tracker.add_event("alert", "1.2.3.4", ts)
        result = ev.evaluate_threshold_rule(self._rule(threshold=5), {"src_ip": "1.2.3.4"})
        assert result is False

    def test_at_threshold_returns_true(self):
        ev = RuleEvaluator()
        ts = datetime.now(timezone.utc)
        for _ in range(3):
            ev.event_tracker.add_event("alert", "1.2.3.4", ts)
        result = ev.evaluate_threshold_rule(self._rule(threshold=3), {"src_ip": "1.2.3.4"})
        assert result is True

    def test_missing_src_ip_returns_false(self):
        ev = RuleEvaluator()
        result = ev.evaluate_threshold_rule(self._rule(), {"dst_ip": "10.0.0.1"})
        assert result is False

    def test_different_sources_isolated(self):
        ev = RuleEvaluator()
        ts = datetime.now(timezone.utc)
        for _ in range(5):
            ev.event_tracker.add_event("ev", "10.10.10.1", ts)
        result = ev.evaluate_threshold_rule(self._rule(threshold=3), {"src_ip": "10.10.10.2"})
        assert result is False


# ---------------------------------------------------------------------------
# RuleEvaluator — sequence rules
# ---------------------------------------------------------------------------

class TestSequenceRule:
    def _rule(self, events, order_strict=True, within_seconds=3600):
        return {
            "rule_type": "sequence",
            "rule_definition": {
                "events": events,
                "order_strict": order_strict,
                "within_seconds": within_seconds,
            }
        }

    def test_strict_sequence_present_returns_true(self):
        ev = RuleEvaluator()
        ts = datetime.now(timezone.utc)
        for t in ["SYN_SCAN", "SMB_ATTEMPT", "C2"]:
            ev.event_tracker.add_event(t, "1.1.1.1", ts)
        rule = self._rule(["SYN_SCAN", "SMB_ATTEMPT", "C2"])
        assert ev.evaluate_sequence_rule(rule, {"src_ip": "1.1.1.1"}) is True

    def test_strict_sequence_wrong_order_returns_false(self):
        ev = RuleEvaluator()
        ts = datetime.now(timezone.utc)
        for t in ["C2", "SYN_SCAN", "SMB_ATTEMPT"]:
            ev.event_tracker.add_event(t, "1.1.1.1", ts)
        rule = self._rule(["SYN_SCAN", "SMB_ATTEMPT", "C2"], order_strict=True)
        assert ev.evaluate_sequence_rule(rule, {"src_ip": "1.1.1.1"}) is False

    def test_non_strict_any_order_returns_true(self):
        ev = RuleEvaluator()
        ts = datetime.now(timezone.utc)
        for t in ["C2", "SYN_SCAN", "SMB_ATTEMPT"]:
            ev.event_tracker.add_event(t, "1.1.1.1", ts)
        rule = self._rule(["SYN_SCAN", "SMB_ATTEMPT", "C2"], order_strict=False)
        assert ev.evaluate_sequence_rule(rule, {"src_ip": "1.1.1.1"}) is True

    def test_empty_required_events_returns_false(self):
        ev = RuleEvaluator()
        rule = self._rule([])
        assert ev.evaluate_sequence_rule(rule, {"src_ip": "1.1.1.1"}) is False

    def test_missing_src_ip_returns_false(self):
        ev = RuleEvaluator()
        rule = self._rule(["SYN_SCAN"])
        assert ev.evaluate_sequence_rule(rule, {}) is False


# ---------------------------------------------------------------------------
# RuleEvaluator — time-based rules
# ---------------------------------------------------------------------------

class TestTimeBasedRule:
    def _rule(self, start_hour, end_hour, days=None, alert_within=True):
        rd = {"start_hour": start_hour, "end_hour": end_hour, "alert_within": alert_within}
        if days:
            rd["days"] = days
        return {"rule_type": "time_based", "rule_definition": rd}

    def test_current_hour_within_window_returns_true(self):
        ev = RuleEvaluator()
        # Use a window that spans the full day — will always be True
        rule = self._rule(start_hour=0, end_hour=23, alert_within=True)
        assert ev.evaluate_time_based_rule(rule, {}) is True

    def test_alert_within_false_inverts(self):
        ev = RuleEvaluator()
        # Window 0–23 always contains current time → alert_within=False → False
        rule = self._rule(start_hour=0, end_hour=23, alert_within=False)
        assert ev.evaluate_time_based_rule(rule, {}) is False

    def test_day_restriction_wrong_day_returns_not_alert_within(self):
        ev = RuleEvaluator()
        # All weekdays listed — if today IS one of them, in_window=True; if not, False
        # But we can test that the code branches correctly by checking a specific pattern
        # The day check returns `not alert_within` when today is not in days
        rule = self._rule(start_hour=0, end_hour=23, days=["NeverDay"], alert_within=True)
        result = ev.evaluate_time_based_rule(rule, {})
        # "NeverDay" never matches, so returns `not alert_within` = False
        assert result is False

    def test_wrap_around_midnight_window(self):
        ev = RuleEvaluator()
        # start > end means wrap-around: hours 22–6 (e.g. night monitoring)
        rule = self._rule(start_hour=22, end_hour=6, alert_within=True)
        # Just verify it returns a bool without error
        result = ev.evaluate_time_based_rule(rule, {})
        assert isinstance(result, bool)


# ---------------------------------------------------------------------------
# RuleEvaluator — geo rules
# ---------------------------------------------------------------------------

class TestGeoRule:
    def test_geo_always_returns_false_without_geoip(self):
        ev = RuleEvaluator()
        rule = {
            "rule_type": "geo",
            "rule_definition": {
                "allowed_countries": ["US"],
                "blocked_countries": [],
            }
        }
        assert ev.evaluate_geo_rule(rule, {"dst_ip": "1.2.3.4"}) is False


# ---------------------------------------------------------------------------
# RuleEvaluator — evaluate_rule dispatcher
# ---------------------------------------------------------------------------

class TestEvaluateRule:
    def test_unknown_rule_type_returns_false(self):
        ev = RuleEvaluator()
        result = ev.evaluate_rule({"rule_type": "UNKNOWN"}, {"src_ip": "1.1.1.1"})
        assert result is False

    def test_threshold_dispatched(self):
        ev = RuleEvaluator()
        ts = datetime.now(timezone.utc)
        for _ in range(5):
            ev.event_tracker.add_event("x", "1.1.1.1", ts)
        rule = {
            "rule_type": "threshold",
            "rule_definition": {"threshold": 3, "window_seconds": 60}
        }
        assert ev.evaluate_rule(rule, {"src_ip": "1.1.1.1"}) is True

    def test_exception_returns_false(self):
        ev = RuleEvaluator()
        # Bad rule structure should not raise, should return False
        result = ev.evaluate_rule({"rule_type": "threshold", "rule_definition": None}, {})
        assert result is False


# ---------------------------------------------------------------------------
# RuleEvaluator — record_event and get_stats
# ---------------------------------------------------------------------------

class TestRecordEventAndStats:
    def test_record_event_stores_in_tracker(self):
        ev = RuleEvaluator()
        ev.record_event("SCAN", "1.2.3.4", {"port": 80})
        assert len(ev.event_tracker.events) == 1

    def test_get_stats_returns_dict(self):
        ev = RuleEvaluator()
        ev.record_event("X", "1.1.1.1")
        stats = ev.get_stats()
        assert isinstance(stats, dict)
        assert "total_events" in stats or len(stats) > 0


# ---------------------------------------------------------------------------
# _contains_sequence static helper
# ---------------------------------------------------------------------------

class TestContainsSequence:
    def test_exact_match(self):
        assert RuleEvaluator._contains_sequence(["A", "B", "C"], ["A", "B", "C"]) is True

    def test_subsequence_found(self):
        assert RuleEvaluator._contains_sequence(["X", "A", "B", "C", "Y"], ["A", "B", "C"]) is True

    def test_subsequence_not_found(self):
        assert RuleEvaluator._contains_sequence(["A", "C", "B"], ["A", "B", "C"]) is False

    def test_needle_longer_than_haystack(self):
        assert RuleEvaluator._contains_sequence(["A"], ["A", "B"]) is False

    def test_empty_needle_returns_false(self):
        assert RuleEvaluator._contains_sequence(["A", "B"], []) is False

    def test_empty_haystack_returns_false(self):
        assert RuleEvaluator._contains_sequence([], ["A"]) is False
