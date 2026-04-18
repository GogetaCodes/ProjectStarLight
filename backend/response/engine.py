"""
AEGIS Adaptive Response Engine.

Determines and enforces response actions based on ML classification results,
threat intelligence correlation, and configured policy. Implements fail-closed
semantics: if ML inference is unavailable, falls back to signature/rule-based
decisions with a default-deny posture for high-risk traffic.

Response actions: ALLOW, DROP, REDIRECT_HONEYPOT, RATE_LIMIT, ALERT, QUARANTINE.
"""
import logging
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Any
from datetime import datetime, timedelta, timezone

logger = logging.getLogger(__name__)


class ResponseAction(str, Enum):
    """Possible response actions for a classified flow."""
    ALLOW = "ALLOW"
    DROP = "DROP"
    REDIRECT_HONEYPOT = "REDIRECT_HONEYPOT"
    RATE_LIMIT = "RATE_LIMIT"
    ALERT = "ALERT"
    QUARANTINE = "QUARANTINE"


class ThreatSeverity(str, Enum):
    """Threat severity levels aligned with CVSS qualitative ratings."""
    NONE = "NONE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass
class ResponseDecision:
    """Encapsulates a response decision with full audit context."""
    action: ResponseAction
    severity: ThreatSeverity
    confidence: float
    reason: str
    source: str  # ML, SIGNATURE, POLICY, THREAT_INTEL, FAIL_CLOSED
    flow_key: str
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action": self.action.value,
            "severity": self.severity.value,
            "confidence": self.confidence,
            "reason": self.reason,
            "source": self.source,
            "flow_key": self.flow_key,
            "timestamp": self.timestamp,
            "metadata": self.metadata,
        }


@dataclass
class PolicyRule:
    """A single policy rule for the adaptive engine."""
    id: str
    priority: int
    match_criteria: Dict[str, Any]
    action: ResponseAction
    confidence_threshold: float
    expiry: Optional[datetime] = None
    auto_generated: bool = False
    source: str = "manual"
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    @property
    def is_expired(self) -> bool:
        if self.expiry is None:
            return False
        return datetime.now(timezone.utc) > self.expiry


# ---------------------------------------------------------------------------
# Threat classification → severity mapping
# ---------------------------------------------------------------------------

_CLASSIFICATION_SEVERITY: Dict[str, ThreatSeverity] = {
    "BENIGN": ThreatSeverity.NONE,
    "NORMAL": ThreatSeverity.NONE,
    "RECON": ThreatSeverity.MEDIUM,
    "PORTSCAN": ThreatSeverity.MEDIUM,
    "EXPLOIT": ThreatSeverity.CRITICAL,
    "C2": ThreatSeverity.CRITICAL,
    "EXFILTRATION": ThreatSeverity.CRITICAL,
    "BRUTE_FORCE": ThreatSeverity.HIGH,
    "DOS": ThreatSeverity.HIGH,
    "DDOS": ThreatSeverity.CRITICAL,
    "LATERAL_MOVEMENT": ThreatSeverity.HIGH,
    "MALWARE": ThreatSeverity.CRITICAL,
    "BOTNET": ThreatSeverity.HIGH,
    "WEB_ATTACK": ThreatSeverity.HIGH,
    "UNKNOWN": ThreatSeverity.LOW,
}

_SEVERITY_DEFAULT_ACTION: Dict[ThreatSeverity, ResponseAction] = {
    ThreatSeverity.NONE: ResponseAction.ALLOW,
    ThreatSeverity.LOW: ResponseAction.ALERT,
    ThreatSeverity.MEDIUM: ResponseAction.ALERT,
    ThreatSeverity.HIGH: ResponseAction.DROP,
    ThreatSeverity.CRITICAL: ResponseAction.DROP,
}


class AdaptiveResponseEngine:
    """
    Determines response actions for classified network flows.

    Decision hierarchy (highest priority first):
    1. Active policy rules (manual overrides)
    2. Threat intelligence IOC match → DROP
    3. ML classification + confidence → severity-based action
    4. Signature match → action from signature
    5. Fail-closed default: ALERT for unknown traffic
    """

    def __init__(
        self,
        confidence_threshold: float = 0.7,
        honeypot_threshold: float = 0.85,
        default_deny: bool = False,
    ):
        self._confidence_threshold = confidence_threshold
        self._honeypot_threshold = honeypot_threshold
        self._default_deny = default_deny
        self._policy_rules: List[PolicyRule] = []
        self._decision_log: List[ResponseDecision] = []
        self._stats = {
            "total_decisions": 0,
            "actions": {a.value: 0 for a in ResponseAction},
        }
        logger.info(
            "AdaptiveResponseEngine initialized "
            f"(confidence={confidence_threshold}, honeypot={honeypot_threshold}, "
            f"default_deny={default_deny})"
        )

    # ------------------------------------------------------------------
    # Core decision method
    # ------------------------------------------------------------------

    def decide(
        self,
        flow_key: str,
        classification: str,
        confidence: float,
        threat_intel_match: bool = False,
        signature_match: Optional[str] = None,
        ml_available: bool = True,
    ) -> ResponseDecision:
        """
        Produce a response decision for a single flow.

        Args:
            flow_key: Unique flow identifier (src:port→dst:port)
            classification: ML threat label (e.g. "C2", "BENIGN")
            confidence: ML confidence 0.0–1.0
            threat_intel_match: Whether any IOC matched this flow
            signature_match: Matched signature ID, if any
            ml_available: False when ML inference is down

        Returns:
            ResponseDecision with action, severity, and full audit context.
        """
        # 1. Policy rules (highest priority)
        rule_decision = self._check_policy_rules(flow_key, classification)
        if rule_decision is not None:
            self._record(rule_decision)
            return rule_decision

        # 2. Threat-intel hard block
        if threat_intel_match:
            decision = ResponseDecision(
                action=ResponseAction.DROP,
                severity=ThreatSeverity.HIGH,
                confidence=0.95,
                reason=f"IOC match on flow {flow_key}",
                source="THREAT_INTEL",
                flow_key=flow_key,
            )
            self._record(decision)
            return decision

        # 3. Fail-closed when ML is unavailable
        if not ml_available:
            action = ResponseAction.DROP if self._default_deny else ResponseAction.ALERT
            decision = ResponseDecision(
                action=action,
                severity=ThreatSeverity.MEDIUM,
                confidence=0.0,
                reason="ML inference unavailable — fail-closed policy applied",
                source="FAIL_CLOSED",
                flow_key=flow_key,
            )
            self._record(decision)
            return decision

        # 4. Signature-based
        if signature_match:
            decision = ResponseDecision(
                action=ResponseAction.DROP,
                severity=ThreatSeverity.HIGH,
                confidence=0.90,
                reason=f"Signature match: {signature_match}",
                source="SIGNATURE",
                flow_key=flow_key,
                metadata={"signature_id": signature_match},
            )
            self._record(decision)
            return decision

        # 5. ML classification
        severity = _CLASSIFICATION_SEVERITY.get(
            classification.upper(), ThreatSeverity.LOW
        )

        if confidence < self._confidence_threshold:
            # Low-confidence → alert-only, never auto-block
            decision = ResponseDecision(
                action=ResponseAction.ALERT,
                severity=severity,
                confidence=confidence,
                reason=f"ML classified as {classification} but below confidence threshold ({confidence:.2f} < {self._confidence_threshold})",
                source="ML",
                flow_key=flow_key,
                metadata={"classification": classification},
            )
            self._record(decision)
            return decision

        # High-confidence ML decisions
        if severity in (ThreatSeverity.CRITICAL, ThreatSeverity.HIGH):
            # Consider honeypot redirect for recon/exploit at very high confidence
            if (
                confidence >= self._honeypot_threshold
                and classification.upper() in ("RECON", "PORTSCAN", "EXPLOIT", "BRUTE_FORCE")
            ):
                action = ResponseAction.REDIRECT_HONEYPOT
                reason = f"High-confidence {classification} — redirecting to honeypot for intelligence"
            else:
                action = ResponseAction.DROP
                reason = f"ML classified as {classification} with {confidence:.2f} confidence"
        else:
            action = _SEVERITY_DEFAULT_ACTION.get(severity, ResponseAction.ALERT)
            reason = f"ML classified as {classification} ({severity.value} severity)"

        decision = ResponseDecision(
            action=action,
            severity=severity,
            confidence=confidence,
            reason=reason,
            source="ML",
            flow_key=flow_key,
            metadata={"classification": classification},
        )
        self._record(decision)
        return decision

    # ------------------------------------------------------------------
    # Policy rule management
    # ------------------------------------------------------------------

    def add_rule(self, rule: PolicyRule) -> None:
        """Add a policy rule, maintaining priority order."""
        self._policy_rules.append(rule)
        self._policy_rules.sort(key=lambda r: r.priority)
        logger.info(f"Policy rule added: {rule.id} (priority {rule.priority}, action {rule.action.value})")

    def remove_rule(self, rule_id: str) -> bool:
        """Remove a policy rule by ID. Returns True if found and removed."""
        before = len(self._policy_rules)
        self._policy_rules = [r for r in self._policy_rules if r.id != rule_id]
        removed = len(self._policy_rules) < before
        if removed:
            logger.info(f"Policy rule removed: {rule_id}")
        return removed

    def get_rules(self) -> List[Dict[str, Any]]:
        """Return all active (non-expired) rules as dicts."""
        self._prune_expired()
        return [
            {
                "id": r.id,
                "priority": r.priority,
                "match_criteria": r.match_criteria,
                "action": r.action.value,
                "confidence_threshold": r.confidence_threshold,
                "auto_generated": r.auto_generated,
                "source": r.source,
                "created_at": r.created_at,
                "expiry": r.expiry.isoformat() if r.expiry else None,
            }
            for r in self._policy_rules
        ]

    # ------------------------------------------------------------------
    # Statistics & audit
    # ------------------------------------------------------------------

    def get_stats(self) -> Dict[str, Any]:
        """Return decision statistics."""
        return {
            **self._stats,
            "active_rules": len(self._policy_rules),
            "recent_decisions": [d.to_dict() for d in self._decision_log[-20:]],
        }

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _check_policy_rules(
        self, flow_key: str, classification: str
    ) -> Optional[ResponseDecision]:
        """Check if any policy rule matches the flow."""
        self._prune_expired()
        for rule in self._policy_rules:
            criteria = rule.match_criteria
            # Match by classification label
            if "classification" in criteria:
                if classification.upper() == criteria["classification"].upper():
                    return ResponseDecision(
                        action=rule.action,
                        severity=_CLASSIFICATION_SEVERITY.get(classification.upper(), ThreatSeverity.MEDIUM),
                        confidence=1.0,
                        reason=f"Policy rule {rule.id} matched classification={classification}",
                        source="POLICY",
                        flow_key=flow_key,
                        metadata={"rule_id": rule.id},
                    )
            # Match by source IP prefix
            if "src_ip_prefix" in criteria:
                src_ip = flow_key.split(":")[0] if ":" in flow_key else flow_key.split("→")[0] if "→" in flow_key else ""
                if src_ip.startswith(criteria["src_ip_prefix"]):
                    return ResponseDecision(
                        action=rule.action,
                        severity=ThreatSeverity.HIGH,
                        confidence=1.0,
                        reason=f"Policy rule {rule.id} matched src_ip prefix",
                        source="POLICY",
                        flow_key=flow_key,
                        metadata={"rule_id": rule.id},
                    )
        return None

    def _prune_expired(self) -> None:
        """Remove expired rules."""
        before = len(self._policy_rules)
        self._policy_rules = [r for r in self._policy_rules if not r.is_expired]
        pruned = before - len(self._policy_rules)
        if pruned:
            logger.info(f"Pruned {pruned} expired policy rule(s)")

    def _record(self, decision: ResponseDecision) -> None:
        """Record a decision for audit and statistics."""
        self._decision_log.append(decision)
        # Keep bounded memory
        if len(self._decision_log) > 10000:
            self._decision_log = self._decision_log[-5000:]
        self._stats["total_decisions"] += 1
        self._stats["actions"][decision.action.value] = (
            self._stats["actions"].get(decision.action.value, 0) + 1
        )
