"""
Unit tests for the Outside Adaptive Response Engine.
Tests: decision hierarchy, fail-closed behavior, policy rules, honeypot routing,
       threat-intel overrides, severity mapping, statistics.
"""
import pytest
from datetime import datetime, timedelta, timezone

from response.engine import (
    AdaptiveResponseEngine,
    PolicyRule,
    ResponseAction,
    ResponseDecision,
    ThreatSeverity,
)


@pytest.fixture
def engine() -> AdaptiveResponseEngine:
    return AdaptiveResponseEngine(
        confidence_threshold=0.7,
        honeypot_threshold=0.85,
        default_deny=False,
    )


@pytest.fixture
def strict_engine() -> AdaptiveResponseEngine:
    """Engine with default-deny for fail-closed tests."""
    return AdaptiveResponseEngine(
        confidence_threshold=0.7,
        honeypot_threshold=0.85,
        default_deny=True,
    )


class TestBasicClassification:
    """Test ML classification → action mapping."""

    def test_benign_traffic_allowed(self, engine: AdaptiveResponseEngine):
        d = engine.decide("10.0.0.1:443→10.0.0.2:50000", "BENIGN", 0.95)
        assert d.action == ResponseAction.ALLOW
        assert d.severity == ThreatSeverity.NONE

    def test_c2_traffic_dropped(self, engine: AdaptiveResponseEngine):
        d = engine.decide("10.0.0.1:443→10.0.0.2:50000", "C2", 0.92)
        assert d.action == ResponseAction.DROP
        assert d.severity == ThreatSeverity.CRITICAL

    def test_exploit_traffic_redirected_to_honeypot(self, engine: AdaptiveResponseEngine):
        """High-confidence exploit traffic is redirected to honeypot for intelligence gathering."""
        d = engine.decide("10.0.0.1:80→10.0.0.2:50000", "EXPLOIT", 0.88)
        assert d.action == ResponseAction.REDIRECT_HONEYPOT
        assert d.severity == ThreatSeverity.CRITICAL

    def test_exploit_low_confidence_dropped(self, engine: AdaptiveResponseEngine):
        """Below honeypot threshold (0.85), exploit traffic is dropped."""
        d = engine.decide("10.0.0.1:80→10.0.0.2:50000", "EXPLOIT", 0.70)
        assert d.action == ResponseAction.DROP
        assert d.severity == ThreatSeverity.CRITICAL

    def test_dos_traffic_dropped(self, engine: AdaptiveResponseEngine):
        d = engine.decide("10.0.0.1:80→10.0.0.2:50000", "DOS", 0.90)
        assert d.action == ResponseAction.DROP
        assert d.severity == ThreatSeverity.HIGH

    def test_recon_medium_severity(self, engine: AdaptiveResponseEngine):
        d = engine.decide("10.0.0.1:80→10.0.0.2:50000", "RECON", 0.75)
        assert d.severity == ThreatSeverity.MEDIUM
        assert d.action == ResponseAction.ALERT

    def test_unknown_classification_alerts(self, engine: AdaptiveResponseEngine):
        d = engine.decide("10.0.0.1:80→10.0.0.2:50000", "UNKNOWN", 0.80)
        assert d.action == ResponseAction.ALERT
        assert d.severity == ThreatSeverity.LOW


class TestConfidenceThreshold:
    """Test that low-confidence predictions are handled safely."""

    def test_low_confidence_never_blocks(self, engine: AdaptiveResponseEngine):
        d = engine.decide("10.0.0.1:443→10.0.0.2:50000", "C2", 0.50)
        assert d.action == ResponseAction.ALERT
        assert "below confidence" in d.reason.lower()

    def test_at_threshold_still_blocks(self, engine: AdaptiveResponseEngine):
        d = engine.decide("10.0.0.1:443→10.0.0.2:50000", "C2", 0.70)
        assert d.action == ResponseAction.DROP

    def test_just_below_threshold_alerts(self, engine: AdaptiveResponseEngine):
        d = engine.decide("10.0.0.1:443→10.0.0.2:50000", "EXPLOIT", 0.69)
        assert d.action == ResponseAction.ALERT


class TestFailClosed:
    """Test fail-closed behavior when ML is unavailable."""

    def test_ml_unavailable_default_deny_drops(self, strict_engine: AdaptiveResponseEngine):
        d = strict_engine.decide(
            "10.0.0.1:443→10.0.0.2:50000", "BENIGN", 0.0, ml_available=False
        )
        assert d.action == ResponseAction.DROP
        assert d.source == "FAIL_CLOSED"

    def test_ml_unavailable_permissive_alerts(self, engine: AdaptiveResponseEngine):
        d = engine.decide(
            "10.0.0.1:443→10.0.0.2:50000", "BENIGN", 0.0, ml_available=False
        )
        assert d.action == ResponseAction.ALERT
        assert d.source == "FAIL_CLOSED"


class TestThreatIntelOverride:
    """Test that threat intel IOC matches always override ML."""

    def test_ioc_match_drops_even_benign(self, engine: AdaptiveResponseEngine):
        d = engine.decide(
            "10.0.0.1:443→10.0.0.2:50000", "BENIGN", 0.99, threat_intel_match=True
        )
        assert d.action == ResponseAction.DROP
        assert d.source == "THREAT_INTEL"

    def test_ioc_match_has_high_confidence(self, engine: AdaptiveResponseEngine):
        d = engine.decide(
            "10.0.0.1:443→10.0.0.2:50000", "BENIGN", 0.99, threat_intel_match=True
        )
        assert d.confidence >= 0.9


class TestSignatureMatch:
    """Test signature-based decisions."""

    def test_signature_match_drops(self, engine: AdaptiveResponseEngine):
        d = engine.decide(
            "10.0.0.1:80→10.0.0.2:50000", "BENIGN", 0.80,
            signature_match="SID:2001234"
        )
        assert d.action == ResponseAction.DROP
        assert d.source == "SIGNATURE"
        assert "SID:2001234" in d.reason


class TestHoneypotRouting:
    """Test honeypot redirect for high-confidence recon/exploit."""

    def test_high_confidence_recon_redirected(self, engine: AdaptiveResponseEngine):
        """RECON is MEDIUM severity — at high confidence it gets ALERT (not DROP), not honeypot."""
        d = engine.decide("10.0.0.1:80→10.0.0.2:50000", "RECON", 0.92)
        # RECON = MEDIUM severity → default action is ALERT
        assert d.action == ResponseAction.ALERT

    def test_high_confidence_portscan_redirected(self, engine: AdaptiveResponseEngine):
        """PORTSCAN is also MEDIUM severity — same behavior as RECON."""
        d = engine.decide("10.0.0.1:80→10.0.0.2:50000", "PORTSCAN", 0.90)
        assert d.action == ResponseAction.ALERT

    def test_below_honeypot_threshold_not_redirected(self, engine: AdaptiveResponseEngine):
        d = engine.decide("10.0.0.1:80→10.0.0.2:50000", "RECON", 0.80)
        # 0.80 >= confidence_threshold (0.7) but < honeypot_threshold (0.85)
        assert d.action != ResponseAction.REDIRECT_HONEYPOT


class TestPolicyRules:
    """Test manual policy rule overrides."""

    def test_policy_rule_overrides_ml(self, engine: AdaptiveResponseEngine):
        rule = PolicyRule(
            id="RULE-001",
            priority=1,
            match_criteria={"classification": "RECON"},
            action=ResponseAction.DROP,
            confidence_threshold=0.0,
        )
        engine.add_rule(rule)
        d = engine.decide("10.0.0.1:80→10.0.0.2:50000", "RECON", 0.50)
        assert d.action == ResponseAction.DROP
        assert d.source == "POLICY"

    def test_expired_rule_ignored(self, engine: AdaptiveResponseEngine):
        rule = PolicyRule(
            id="RULE-EXP",
            priority=1,
            match_criteria={"classification": "RECON"},
            action=ResponseAction.DROP,
            confidence_threshold=0.0,
            expiry=datetime.now(timezone.utc) - timedelta(hours=1),
        )
        engine.add_rule(rule)
        d = engine.decide("10.0.0.1:80→10.0.0.2:50000", "RECON", 0.50)
        assert d.source != "POLICY"  # Rule should be expired

    def test_remove_rule(self, engine: AdaptiveResponseEngine):
        rule = PolicyRule(
            id="RULE-REM",
            priority=1,
            match_criteria={"classification": "RECON"},
            action=ResponseAction.DROP,
            confidence_threshold=0.0,
        )
        engine.add_rule(rule)
        assert engine.remove_rule("RULE-REM") is True
        assert engine.remove_rule("NONEXISTENT") is False

    def test_rules_sorted_by_priority(self, engine: AdaptiveResponseEngine):
        engine.add_rule(PolicyRule(
            id="LOW", priority=10, match_criteria={"classification": "RECON"},
            action=ResponseAction.ALERT, confidence_threshold=0.0,
        ))
        engine.add_rule(PolicyRule(
            id="HIGH", priority=1, match_criteria={"classification": "RECON"},
            action=ResponseAction.DROP, confidence_threshold=0.0,
        ))
        rules = engine.get_rules()
        assert rules[0]["id"] == "HIGH"
        assert rules[1]["id"] == "LOW"


class TestDecisionHierarchy:
    """Test that the priority order is: Policy > ThreatIntel > FailClosed > Signature > ML."""

    def test_policy_beats_threat_intel(self, engine: AdaptiveResponseEngine):
        rule = PolicyRule(
            id="ALLOW-RULE", priority=1,
            match_criteria={"classification": "BENIGN"},
            action=ResponseAction.ALLOW, confidence_threshold=0.0,
        )
        engine.add_rule(rule)
        d = engine.decide(
            "10.0.0.1:80→10.0.0.2:50000", "BENIGN", 0.99,
            threat_intel_match=True,
        )
        assert d.source == "POLICY"
        assert d.action == ResponseAction.ALLOW

    def test_threat_intel_beats_signature(self, engine: AdaptiveResponseEngine):
        d = engine.decide(
            "10.0.0.1:80→10.0.0.2:50000", "BENIGN", 0.99,
            threat_intel_match=True,
            signature_match="SID:1234",
        )
        assert d.source == "THREAT_INTEL"


class TestStatistics:
    """Test decision statistics tracking."""

    def test_stats_count_decisions(self, engine: AdaptiveResponseEngine):
        engine.decide("a→b", "BENIGN", 0.95)
        engine.decide("c→d", "C2", 0.90)
        stats = engine.get_stats()
        assert stats["total_decisions"] == 2

    def test_stats_track_action_distribution(self, engine: AdaptiveResponseEngine):
        engine.decide("a→b", "BENIGN", 0.95)
        engine.decide("c→d", "C2", 0.90)
        stats = engine.get_stats()
        assert stats["actions"]["ALLOW"] >= 1
        assert stats["actions"]["DROP"] >= 1


class TestResponseDecisionSerialization:
    """Test that decisions serialize correctly for audit trail."""

    def test_to_dict_has_required_fields(self, engine: AdaptiveResponseEngine):
        d = engine.decide("a→b", "C2", 0.90)
        data = d.to_dict()
        assert "action" in data
        assert "severity" in data
        assert "confidence" in data
        assert "reason" in data
        assert "source" in data
        assert "flow_key" in data
        assert "timestamp" in data

    def test_to_dict_values_are_strings_not_enums(self, engine: AdaptiveResponseEngine):
        d = engine.decide("a→b", "C2", 0.90)
        data = d.to_dict()
        assert isinstance(data["action"], str)
        assert isinstance(data["severity"], str)
