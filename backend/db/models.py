"""
SQLAlchemy ORM models for PostgreSQL schema.
Handles alerts, rules, audit logs, configuration.

BF4 / Sonar S6903: ``datetime.utcnow`` is deprecated as a function
reference (naive, not tz-aware). All column defaults now use
:func:`_utcnow`, which returns an aware UTC timestamp.
"""
from datetime import datetime, timezone
from typing import Optional
from sqlalchemy import (
    Column, Integer, String, Float, Boolean, DateTime, Text, Enum, ForeignKey, JSON
)
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import relationship
import enum

Base = declarative_base()


def _utcnow() -> datetime:
    """Return a tz-aware UTC timestamp (replacement for datetime.utcnow)."""
    return datetime.now(timezone.utc)


class AuditLog(Base):
    """Audit log for security-relevant actions (NIST AU compliance)."""

    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, default=_utcnow, index=True)
    action = Column(String(255), index=True)  # e.g., "BLOCK", "ALERT", "API_CALL", "RULE_MODIFIED"
    actor = Column(String(255))  # User, service, or system
    resource = Column(String(255))  # What was affected (IP, Rule ID, etc.)
    result = Column(String(50))  # SUCCESS, FAILURE
    details = Column(JSON)  # Additional context

    def __repr__(self):
        return f"<AuditLog {self.action} {self.actor} {self.timestamp}>"


class ThreatAlert(Base):
    """Detected threat alert."""

    __tablename__ = "threat_alerts"

    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, default=_utcnow, index=True)
    src_ip = Column(String(45), index=True)  # IPv4 or IPv6
    dst_ip = Column(String(45), index=True)
    src_port = Column(Integer)
    dst_port = Column(Integer)
    protocol = Column(String(20))  # TCP, UDP, ICMP, etc.
    threat_type = Column(String(100), index=True)  # Anomaly, Signature, C2, DoS, etc.
    severity = Column(String(20), index=True)  # INFO, LOW, MEDIUM, HIGH, CRITICAL
    confidence = Column(Float)  # 0.0 - 1.0
    detection_engine = Column(String(50))  # ML, Signature, Custom Rule
    description = Column(Text)
    raw_metadata = Column(JSON)
    explainability_metadata = Column(JSON, nullable=True)  # Phase 3: SHAP, attention, behavioral

    # Response tracking
    response_action = Column(String(50))  # BLOCKED, ALERTED, MONITORED, QUARANTINED
    response_timestamp = Column(DateTime)
    is_resolved = Column(Boolean, default=False)

    def __repr__(self):
        return f"<ThreatAlert {self.threat_type} {self.src_ip}-{self.dst_ip} {self.severity}>"



class CustomRule(Base):
    """User-defined detection rule."""

    __tablename__ = "custom_rules"

    id = Column(Integer, primary_key=True)
    name = Column(String(255), unique=True)
    description = Column(Text)
    rule_type = Column(String(50))  # threshold, sequence, composite, time_based, geo
    rule_definition = Column(JSON)  # Structured rule parameters
    enabled = Column(Boolean, default=True)
    created_at = Column(DateTime, default=_utcnow)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)
    created_by = Column(String(255))

    def __repr__(self):
        return f"<CustomRule {self.name}>"


class SignatureRule(Base):
    """Imported Snort/Suricata signature rule."""

    __tablename__ = "signature_rules"

    id = Column(Integer, primary_key=True)
    rule_id = Column(String(50), unique=True)
    msg = Column(String(500))  # Rule message/description
    protocol = Column(String(50))  # tcp, udp, http, etc.
    src_ip = Column(String(255))
    src_port = Column(String(255))
    direction = Column(String(10))  # -> or <>
    dst_ip = Column(String(255))
    dst_port = Column(String(255))
    enabled = Column(Boolean, default=True)
    raw_rule = Column(Text)  # Original Snort/Suricata format
    imported_at = Column(DateTime, default=_utcnow)

    def __repr__(self):
        return f"<SignatureRule {self.rule_id}>"


class BlockList(Base):
    """IP/domain blocklist entries."""

    __tablename__ = "blocklists"

    id = Column(Integer, primary_key=True)
    indicator = Column(String(255), unique=True, index=True)  # IP or domain
    indicator_type = Column(String(20))  # ip, domain
    threat_type = Column(String(100))  # Malware, C2, Phishing, etc.
    source = Column(String(255))  # Where blockitem came from
    added_at = Column(DateTime, default=_utcnow)
    expires_at = Column(DateTime)  # Optional expiration
    active = Column(Boolean, default=True, index=True)

    def __repr__(self):
        return f"<BlockList {self.indicator}>"


class WhiteList(Base):
    """IP/domain whitelist entries (exceptions to blocking)."""

    __tablename__ = "whitelists"

    id = Column(Integer, primary_key=True)
    indicator = Column(String(255), unique=True, index=True)
    indicator_type = Column(String(20))  # ip, domain
    reason = Column(String(255))
    added_at = Column(DateTime, default=_utcnow)
    added_by = Column(String(255))

    def __repr__(self):
        return f"<WhiteList {self.indicator}>"


class APIKey(Base):
    """API authentication keys."""

    __tablename__ = "api_keys"

    id = Column(Integer, primary_key=True)
    key_hash = Column(String(255), unique=True)  # Hashed API key
    name = Column(String(255))
    description = Column(Text)
    created_at = Column(DateTime, default=_utcnow)
    expires_at = Column(DateTime)
    active = Column(Boolean, default=True)
    last_used = Column(DateTime)

    def __repr__(self):
        return f"<APIKey {self.name}>"


class SystemConfig(Base):
    """System-wide configuration parameters."""

    __tablename__ = "system_config"

    id = Column(Integer, primary_key=True)
    key = Column(String(255), unique=True)
    value = Column(JSON)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)

    def __repr__(self):
        return f"<SystemConfig {self.key}>"


class MLModelMetadata(Base):
    """Metadata about trained ML models (Phase 2+)."""

    __tablename__ = "ml_models"

    id = Column(Integer, primary_key=True)
    model_name = Column(String(100), unique=True)
    model_type = Column(String(100))  # anomaly, classifier, payload, behavioral
    version = Column(Integer)
    trained_at = Column(DateTime)
    accuracy = Column(Float)
    precision = Column(Float)
    recall = Column(Float)
    f1_score = Column(Float)
    training_samples = Column(Integer)
    model_path = Column(String(500))
    gpu_accelerated = Column(Boolean, default=False)

    def __repr__(self):
        return f"<MLModelMetadata {self.model_name} v{self.version}>"


class ExplainabilityCache(Base):
    """Cache for threat explanation data (Phase 3+)."""

    __tablename__ = "explainability_cache"

    id = Column(Integer, primary_key=True)
    flow_key = Column(String(255), unique=True, index=True)
    threat_alert_id = Column(Integer, ForeignKey("threat_alerts.id"))
    timestamp = Column(DateTime, default=_utcnow, index=True)

    # Explainability components (JSON)
    classifier_shap_values = Column(JSON)  # SHAP values and feature importance
    attention_heatmap = Column(JSON)  # Payload analyzer attention weights
    behavioral_factors = Column(JSON)  # Behavioral risk breakdown
    anomaly_details = Column(JSON)  # Anomaly detector ensemble score

    # Cache management
    cached_at = Column(DateTime, default=_utcnow)
    expires_at = Column(DateTime, index=True)  # TTL: 7 days by default

    def __repr__(self):
        return f"<ExplainabilityCache {self.flow_key}>"


class YaraRule(Base):
    """YARA pattern rules for binary/payload analysis (Phase 4+)."""

    __tablename__ = "yara_rules"

    id = Column(Integer, primary_key=True)
    name = Column(String(255), unique=True, index=True)
    description = Column(Text)
    rule_content = Column(Text)  # Raw YARA rule syntax
    enabled = Column(Boolean, default=True, index=True)
    compiled_at = Column(DateTime, default=_utcnow)
    matched_count = Column(Integer, default=0)
    false_positive_count = Column(Integer, default=0)
    created_at = Column(DateTime, default=_utcnow)
    created_by = Column(String(255))

    def __repr__(self):
        return f"<YaraRule {self.name}>"


