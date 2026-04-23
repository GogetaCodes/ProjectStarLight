"""
Unit tests for db.models — SQLAlchemy ORM models.
No live DB connection needed; tests verify model construction,
field defaults, relationships, and __repr__ methods.
"""
from __future__ import annotations

import pytest
from datetime import datetime, timezone

from db.models import (
    Base, AuditLog, ThreatAlert, CustomRule, SignatureRule,
    YaraRule, BlockList, WhiteList, APIKey, SystemConfig,
    MLModelMetadata, ExplainabilityCache, _utcnow,
)


# ---------------------------------------------------------------------------
# _utcnow helper
# ---------------------------------------------------------------------------

def test_utcnow_is_tz_aware():
    ts = _utcnow()
    assert ts.tzinfo is not None


# ---------------------------------------------------------------------------
# AuditLog
# ---------------------------------------------------------------------------

class TestAuditLog:
    def test_create_minimal(self):
        log = AuditLog()
        assert log.id is None  # not committed

    def test_create_with_fields(self):
        log = AuditLog(
            action="BLOCK",
            actor="ml_engine",
            resource="10.0.0.1",
            result="SUCCESS",
            details={"reason": "DDoS"}
        )
        assert log.action == "BLOCK"
        assert log.actor == "ml_engine"
        assert log.result == "SUCCESS"

    def test_repr(self):
        log = AuditLog(action="ALERT", actor="api")
        assert "ALERT" in repr(log)
        assert "api" in repr(log)

    def test_tablename(self):
        assert AuditLog.__tablename__ == "audit_logs"


# ---------------------------------------------------------------------------
# ThreatAlert
# ---------------------------------------------------------------------------

class TestThreatAlert:
    def test_create_minimal(self):
        alert = ThreatAlert()
        assert alert.is_resolved is False  # default

    def test_create_full(self):
        alert = ThreatAlert(
            src_ip="10.0.0.1",
            dst_ip="8.8.8.8",
            src_port=54321,
            dst_port=443,
            protocol="TCP",
            threat_type="RECONNAISSANCE",
            severity="HIGH",
            confidence=0.95,
            detection_engine="ML",
            description="Port scan detected",
            raw_metadata={"ports_scanned": [22, 80, 443]},
        )
        assert alert.src_ip == "10.0.0.1"
        assert alert.confidence == 0.95
        assert alert.severity == "HIGH"

    def test_repr(self):
        alert = ThreatAlert(threat_type="DDoS", src_ip="1.1.1.1", dst_ip="2.2.2.2", severity="CRITICAL")
        r = repr(alert)
        assert "DDoS" in r
        assert "CRITICAL" in r

    def test_tablename(self):
        assert ThreatAlert.__tablename__ == "threat_alerts"

    def test_response_fields(self):
        alert = ThreatAlert(
            response_action="BLOCKED",
            is_resolved=True,
        )
        assert alert.response_action == "BLOCKED"
        assert alert.is_resolved is True


# ---------------------------------------------------------------------------
# CustomRule
# ---------------------------------------------------------------------------

class TestCustomRule:
    def test_create(self):
        rule = CustomRule(
            name="scan_threshold",
            description="Alert on port scan",
            rule_type="threshold",
            rule_definition={"threshold": 10, "window_seconds": 60},
            enabled=True,
        )
        assert rule.name == "scan_threshold"
        assert rule.rule_type == "threshold"

    def test_default_enabled(self):
        rule = CustomRule(name="test_rule")
        assert rule.enabled is True

    def test_tablename(self):
        assert CustomRule.__tablename__ == "custom_rules"

    def test_repr(self):
        rule = CustomRule(name="my_rule")
        assert "my_rule" in repr(rule)


# ---------------------------------------------------------------------------
# SignatureRule
# ---------------------------------------------------------------------------

class TestSignatureRule:
    def test_create(self):
        rule = SignatureRule(
            rule_id="2001",
            msg="Test rule",
            raw_rule='alert tcp any any -> any 80 (msg:"Test"; sid:2001;)',
            protocol="tcp",
            src_ip="any",
            src_port="any",
            direction="->",
            dst_ip="any",
            dst_port="80",
        )
        assert rule.rule_id == "2001"
        assert rule.protocol == "tcp"

    def test_default_enabled(self):
        rule = SignatureRule(rule_id="1")
        assert rule.enabled is True

    def test_tablename(self):
        assert SignatureRule.__tablename__ == "signature_rules"

    def test_repr(self):
        rule = SignatureRule(rule_id="9999")
        assert "9999" in repr(rule)


# ---------------------------------------------------------------------------
# YaraRule
# ---------------------------------------------------------------------------

class TestYaraRule:
    def test_create(self):
        rule = YaraRule(
            name="detect_mimikatz",
            rule_content="rule mimikatz { strings: $s1 = \"sekurlsa\" condition: $s1 }",
            description="Mimikatz detection",
        )
        assert rule.name == "detect_mimikatz"
        assert rule.enabled is True
        assert rule.matched_count == 0

    def test_tablename(self):
        assert YaraRule.__tablename__ == "yara_rules"

    def test_repr(self):
        rule = YaraRule(name="my_yara")
        assert "my_yara" in repr(rule)


# ---------------------------------------------------------------------------
# BlockList
# ---------------------------------------------------------------------------

class TestBlockList:
    def test_create(self):
        entry = BlockList(
            indicator="10.0.0.99",
            indicator_type="ip",
            threat_type="DDoS",
            source="OTX",
        )
        assert entry.indicator == "10.0.0.99"
        assert entry.active is True

    def test_tablename(self):
        assert BlockList.__tablename__ == "blocklists"

    def test_repr(self):
        entry = BlockList(indicator="1.2.3.4")
        assert "1.2.3.4" in repr(entry)


# ---------------------------------------------------------------------------
# WhiteList
# ---------------------------------------------------------------------------

class TestWhiteList:
    def test_create(self):
        wl = WhiteList(
            indicator="10.0.0.1",
            indicator_type="ip",
            reason="Internal monitoring server",
            added_by="admin",
        )
        assert wl.indicator == "10.0.0.1"
        assert wl.added_by == "admin"

    def test_tablename(self):
        assert WhiteList.__tablename__ == "whitelists"

    def test_repr(self):
        wl = WhiteList(indicator="192.168.1.1")
        assert "192.168.1.1" in repr(wl)


# ---------------------------------------------------------------------------
# APIKey
# ---------------------------------------------------------------------------

class TestAPIKey:
    def test_create(self):
        key = APIKey(
            key_hash="abc123hash",
            name="CI pipeline key",
            description="Used for automated testing",
        )
        assert key.name == "CI pipeline key"
        assert key.active is True

    def test_tablename(self):
        assert APIKey.__tablename__ == "api_keys"

    def test_repr(self):
        key = APIKey(name="my-key")
        assert "my-key" in repr(key)


# ---------------------------------------------------------------------------
# SystemConfig
# ---------------------------------------------------------------------------

class TestSystemConfig:
    def test_create(self):
        cfg = SystemConfig(
            key="ml_threshold",
            value="0.85",
        )
        assert cfg.key == "ml_threshold"
        assert cfg.value == "0.85"

    def test_tablename(self):
        assert SystemConfig.__tablename__ == "system_config"

    def test_repr(self):
        cfg = SystemConfig(key="my_key")
        assert "my_key" in repr(cfg)


# ---------------------------------------------------------------------------
# MLModelMetadata
# ---------------------------------------------------------------------------

class TestMLModelMetadata:
    def test_create(self):
        meta = MLModelMetadata(
            model_name="anomaly_detector_v1",
            model_type="anomaly",
            version=1,
            accuracy=0.97,
            precision=0.95,
            recall=0.93,
            f1_score=0.94,
            training_samples=50000,
            model_path="/models/anomaly_detector",
            gpu_accelerated=True,
        )
        assert meta.model_name == "anomaly_detector_v1"
        assert meta.version == 1
        assert meta.gpu_accelerated is True

    def test_tablename(self):
        assert MLModelMetadata.__tablename__ == "ml_models"

    def test_repr(self):
        meta = MLModelMetadata(model_name="test_model", version=2)
        assert "test_model" in repr(meta)
        assert "2" in repr(meta)


# ---------------------------------------------------------------------------
# ExplainabilityCache
# ---------------------------------------------------------------------------

class TestExplainabilityCache:
    def test_create(self):
        cache = ExplainabilityCache(
            flow_key="10.0.0.1:1234->8.8.8.8:80:TCP",
            classifier_shap_values={"feature_1": 0.5, "feature_2": -0.3},
            behavioral_factors={"risk": "HIGH"},
        )
        assert cache.flow_key == "10.0.0.1:1234->8.8.8.8:80:TCP"
        assert cache.classifier_shap_values["feature_1"] == 0.5

    def test_tablename(self):
        assert ExplainabilityCache.__tablename__ == "explainability_cache"

    def test_repr(self):
        cache = ExplainabilityCache(flow_key="test-flow-key")
        assert "test-flow-key" in repr(cache)



# ---------------------------------------------------------------------------
# _utcnow helper
# ---------------------------------------------------------------------------

def test_utcnow_is_tz_aware():
    ts = _utcnow()
    assert ts.tzinfo is not None


# ---------------------------------------------------------------------------
# AuditLog
# ---------------------------------------------------------------------------

class TestAuditLog:
    def test_create_minimal(self):
        log = AuditLog()
        assert log.id is None  # not committed
        assert log.action is None

    def test_create_with_fields(self):
        log = AuditLog(
            action="BLOCK",
            actor="ml_engine",
            resource="10.0.0.1",
            result="SUCCESS",
            details={"reason": "DDoS"}
        )
        assert log.action == "BLOCK"
        assert log.actor == "ml_engine"
        assert log.result == "SUCCESS"

    def test_repr(self):
        log = AuditLog(action="ALERT", actor="api")
        assert "ALERT" in repr(log)
        assert "api" in repr(log)

    def test_tablename(self):
        assert AuditLog.__tablename__ == "audit_logs"


# ---------------------------------------------------------------------------
# ThreatAlert
# ---------------------------------------------------------------------------

class TestThreatAlert:
    def test_create_minimal(self):
        alert = ThreatAlert()
        assert alert.is_resolved is False  # default

    def test_create_full(self):
        alert = ThreatAlert(
            src_ip="10.0.0.1",
            dst_ip="8.8.8.8",
            src_port=54321,
            dst_port=443,
            protocol="TCP",
            threat_type="RECONNAISSANCE",
            severity="HIGH",
            confidence=0.95,
            detection_engine="ML",
            description="Port scan detected",
            raw_metadata={"ports_scanned": [22, 80, 443]},
        )
        assert alert.src_ip == "10.0.0.1"
        assert alert.confidence == 0.95
        assert alert.severity == "HIGH"

    def test_repr(self):
        alert = ThreatAlert(threat_type="DDoS", src_ip="1.1.1.1", dst_ip="2.2.2.2", severity="CRITICAL")
        r = repr(alert)
        assert "DDoS" in r
        assert "CRITICAL" in r

    def test_tablename(self):
        assert ThreatAlert.__tablename__ == "threat_alerts"

    def test_response_fields(self):
        alert = ThreatAlert(
            response_action="BLOCKED",
            is_resolved=True,
        )
        assert alert.response_action == "BLOCKED"
        assert alert.is_resolved is True


# ---------------------------------------------------------------------------
# CustomRule
# ---------------------------------------------------------------------------

class TestCustomRule:
    def test_create(self):
        rule = CustomRule(
            name="scan_threshold",
            description="Alert on port scan",
            rule_type="threshold",
            severity="HIGH",
            rule_definition={"threshold": 10, "window_seconds": 60},
            enabled=True,
        )
        assert rule.name == "scan_threshold"
        assert rule.severity == "HIGH"

    def test_default_enabled(self):
        rule = CustomRule(name="test_rule")
        assert rule.enabled is True

    def test_tablename(self):
        assert CustomRule.__tablename__ == "custom_rules"


# ---------------------------------------------------------------------------
# SnortRuleModel
# ---------------------------------------------------------------------------

class TestSnortRuleModel:
    def test_create(self):
        rule = SnortRuleModel(
            rule_id="2001",
            msg="Test rule",
            raw_rule='alert tcp any any -> any 80 (msg:"Test rule"; sid:2001;)',
            protocol="tcp",
            src_ip="any",
            src_port="any",
            direction="->",
            dst_ip="any",
            dst_port="80",
            severity="medium",
        )
        assert rule.rule_id == "2001"
        assert rule.protocol == "tcp"

    def test_default_enabled(self):
        rule = SnortRuleModel(rule_id="1")
        assert rule.enabled is True

    def test_tablename(self):
        assert SnortRuleModel.__tablename__ == "snort_rules"


# ---------------------------------------------------------------------------
# YaraRule
# ---------------------------------------------------------------------------

class TestYaraRule:
    def test_create(self):
        rule = YaraRule(
            name="detect_mimikatz",
            content="rule mimikatz { strings: $s1 = \"sekurlsa\" condition: $s1 }",
            description="Mimikatz detection",
            severity="CRITICAL",
        )
        assert rule.name == "detect_mimikatz"
        assert rule.severity == "CRITICAL"

    def test_tablename(self):
        assert YaraRule.__tablename__ == "yara_rules"


# ---------------------------------------------------------------------------
# BlockedIP
# ---------------------------------------------------------------------------

class TestBlockedIP:
    def test_create(self):
        entry = BlockedIP(
            ip_address="10.0.0.99",
            reason="DDoS attack",
            blocked_by="auto_response",
            severity="HIGH",
        )
        assert entry.ip_address == "10.0.0.99"
        assert entry.is_active is True

    def test_tablename(self):
        assert BlockedIP.__tablename__ == "blocked_ips"

    def test_repr(self):
        entry = BlockedIP(ip_address="1.2.3.4", reason="Scan")
        r = repr(entry)
        assert "1.2.3.4" in r


# ---------------------------------------------------------------------------
# SystemConfig
# ---------------------------------------------------------------------------

class TestSystemConfig:
    def test_create(self):
        cfg = SystemConfig(
            key="ml_threshold",
            value="0.85",
            description="ML anomaly score threshold",
        )
        assert cfg.key == "ml_threshold"
        assert cfg.value == "0.85"

    def test_tablename(self):
        assert SystemConfig.__tablename__ == "system_config"


# ---------------------------------------------------------------------------
# TrainingJob
# ---------------------------------------------------------------------------

class TestTrainingJob:
    def test_create(self):
        job = TrainingJob(
            job_id="job-001",
            status="pending",
            dataset_path="/data/cicids2017.csv",
            model_types=["anomaly", "classifier"],
        )
        assert job.job_id == "job-001"
        assert job.status == "pending"

    def test_tablename(self):
        assert TrainingJob.__tablename__ == "training_jobs"

    def test_repr(self):
        job = TrainingJob(job_id="j1", status="running")
        assert "j1" in repr(job)


# ---------------------------------------------------------------------------
# OTXIndicator
# ---------------------------------------------------------------------------

class TestOTXIndicator:
    def test_create(self):
        indicator = OTXIndicator(
            indicator_type="ip",
            indicator_value="192.168.1.100",
            reputation_score=85,
            pulse_count=12,
            is_known_attacker=True,
        )
        assert indicator.indicator_value == "192.168.1.100"
        assert indicator.is_known_attacker is True
        assert indicator.pulse_count == 12

    def test_tablename(self):
        assert OTXIndicator.__tablename__ == "otx_indicators"
