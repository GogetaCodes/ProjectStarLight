# AEGIS AI Firewall — STRIDE Threat Model

**Document Version:** 1.0  
**Classification:** UNCLASSIFIED // FOUO  
**Last Updated:** 2026-04-17  
**Prepared for:** SBIR Phase II Review  

---

## 1. System Overview

AEGIS is an AI-powered network firewall appliance that combines machine learning classification, behavioral analysis, signature-based detection, and adaptive honeypot routing to provide autonomous network threat defense.

### 1.1 Assets
| Asset | Sensitivity | Location |
|-------|-----------|----------|
| Network traffic (packets/flows) | CUI | Capture pipeline → Redis → ML inference |
| ML model weights | High | Filesystem, GPU memory |
| ML training data | CUI | TrainingData/, CICIDS2017 CSVs |
| API authentication keys | Critical | Environment variables |
| Threat intelligence IOCs | High | Redis cache, OTX API responses |
| Audit logs | High | PostgreSQL (append-only) |
| ACL/firewall rules | High | PostgreSQL, runtime memory |
| System configuration | High | .env, PostgreSQL |
| Admin session data | Critical | Redis |
| Honeypot interaction logs | Medium | PostgreSQL, filesystem |

### 1.2 Trust Boundaries
```
┌─────────────────────────────────────────────────────────┐
│  EXTERNAL NETWORK (Untrusted)                           │
│  - Attacker traffic                                     │
│  - Legitimate user traffic                              │
│  - Threat intel feeds (OTX, TAXII)                      │
└──────────────────────┬──────────────────────────────────┘
                       │ TB-1: Network Perimeter
┌──────────────────────▼──────────────────────────────────┐
│  DATA PLANE (Packet Capture)                            │
│  - eBPF/Scapy capture engine                            │
│  - Flow aggregation                                     │
│  - Feature extraction                                   │
└──────────────────────┬──────────────────────────────────┘
                       │ TB-2: Data → Processing
┌──────────────────────▼──────────────────────────────────┐
│  PROCESSING PLANE (ML + Policy)                         │
│  - ML inference ensemble (5 engines)                    │
│  - Policy engine (rules evaluation)                     │
│  - Honeypot decision engine                             │
│  - Threat intelligence correlation                      │
└──────────────────────┬──────────────────────────────────┘
                       │ TB-3: Processing → Management
┌──────────────────────▼──────────────────────────────────┐
│  MANAGEMENT PLANE (API + UI)                            │
│  - FastAPI REST API                                     │
│  - React dashboard                                      │
│  - Configuration management                             │
│  - Audit logging                                        │
└─────────────────────────────────────────────────────────┘
```

### 1.3 Data Flows
| Flow | Source | Destination | Protocol | Data | Auth |
|------|--------|-------------|----------|------|------|
| Packet capture | Network interface | Redis Streams | Internal | Raw packets | None (kernel) |
| Flow analysis | Redis | ML ensemble | Internal | Feature vectors | Service-level |
| ML inference | ML ensemble | Policy engine | Internal | Classification + confidence | Service-level |
| Threat intel sync | OTX API | Redis cache | HTTPS | IOC indicators | API key |
| Admin API | Browser | FastAPI | HTTPS | Config, rules, queries | X-API-Key |
| Audit events | All components | PostgreSQL | TCP | Structured logs | DB credentials |
| Honeypot redirect | Policy engine | iptables/SDN | Internal | Redirect rules | Root/NET_ADMIN |
| Metrics export | All services | InfluxDB | HTTP | Time-series metrics | Token |

---

## 2. STRIDE Analysis

### 2.1 Spoofing

| Threat ID | Component | Threat | DREAD Score | Priority | Mitigation |
|-----------|-----------|--------|-------------|----------|------------|
| S-1 | API Auth | Attacker brute-forces API key | D:7 R:8 E:6 A:9 D:7 = **37** | **P0** | Rate limiting (implemented), key complexity (32+ char), account lockout after N failures |
| S-2 | Threat Intel | Attacker spoofs OTX feed responses via MITM | D:8 R:5 E:4 A:9 D:5 = **31** | P1 | TLS certificate validation, feed response signature verification |
| S-3 | Admin UI | Session hijacking via XSS | D:8 R:6 E:5 A:8 D:6 = **33** | P1 | CSP headers, httpOnly cookies, input sanitization |
| S-4 | Honeypot | Attacker detects honeypot and evades | D:3 R:7 E:5 A:5 D:6 = **26** | P2 | High-fidelity deception, varied response timing |

### 2.2 Tampering

| Threat ID | Component | Threat | DREAD Score | Priority | Mitigation |
|-----------|-----------|--------|-------------|----------|------------|
| T-1 | ML Models | Model poisoning via adversarial training samples | D:9 R:4 E:4 A:9 D:4 = **30** | P1 | HMAC integrity verification (implemented), human-in-the-loop review, input validation |
| T-2 | Policy Engine | Unauthorized rule modification | D:9 R:6 E:5 A:9 D:5 = **34** | P1 | Auth-gated API, audit logging (implemented), rule change approval workflow |
| T-3 | Config | Configuration tampering via env injection | D:8 R:5 E:4 A:9 D:4 = **30** | P1 | Read-only filesystem in container, config validation at startup (implemented) |
| T-4 | Audit Log | Attacker modifies audit trail to cover tracks | D:7 R:5 E:5 A:9 D:5 = **31** | P1 | Append-only log table, hash chain verification, external syslog forwarding |

### 2.3 Repudiation

| Threat ID | Component | Threat | DREAD Score | Priority | Mitigation |
|-----------|-----------|--------|-------------|----------|------------|
| R-1 | Admin Actions | Admin denies making configuration change | D:5 R:7 E:8 A:7 D:7 = **34** | P1 | All admin actions logged with authenticated identity, timestamp, before/after state |
| R-2 | Rule Changes | Cannot prove who created/modified a rule | D:6 R:7 E:7 A:8 D:6 = **34** | P1 | Audit trail with actor binding (implemented), cryptographic log signing |
| R-3 | Model Updates | Cannot attribute model retraining trigger | D:5 R:5 E:6 A:7 D:5 = **28** | P2 | Model version metadata includes triggering actor and timestamp |

### 2.4 Information Disclosure

| Threat ID | Component | Threat | DREAD Score | Priority | Mitigation |
|-----------|-----------|--------|-------------|----------|------------|
| I-1 | API Errors | Stack traces leaked in error responses | D:5 R:9 E:9 A:9 D:9 = **41** | **P0** | Custom exception handlers, never return internal details in production |
| I-2 | Logs | Sensitive data in log output (keys, PII, packet payloads) | D:7 R:8 E:7 A:9 D:7 = **38** | **P0** | Structured logging with allowlisted fields (partially implemented), key hashing (implemented) |
| I-3 | ML Features | Feature vectors reveal network topology | D:6 R:6 E:5 A:7 D:5 = **29** | P2 | Feature anonymization option, access control on ML endpoints |
| I-4 | Honeypot | Honeypot logs expose attacker TTPs to unauthorized viewers | D:5 R:6 E:5 A:5 D:5 = **26** | P2 | RBAC on honeypot data endpoints |

### 2.5 Denial of Service

| Threat ID | Component | Threat | DREAD Score | Priority | Mitigation |
|-----------|-----------|--------|-------------|----------|------------|
| D-1 | ML Inference | Flood inference queue to exhaust GPU/CPU | D:8 R:9 E:8 A:9 D:8 = **42** | **P0** | Queue depth limit, backpressure, fail-closed to rule-based (partially implemented) |
| D-2 | Packet Buffer | High-volume traffic overflows capture buffer | D:7 R:8 E:8 A:9 D:7 = **39** | **P0** | Ring buffer with configurable size, drop oldest policy, eBPF kernel-level filtering |
| D-3 | API | API request flooding | D:5 R:9 E:9 A:8 D:8 = **39** | **P0** | Rate limiting (implemented: token bucket per-IP + global limit) |
| D-4 | Redis | Memory exhaustion from flow accumulation | D:6 R:7 E:6 A:9 D:6 = **34** | P1 | Max memory policy, TTL on all cached data, stream trimming |

### 2.6 Elevation of Privilege

| Threat ID | Component | Threat | DREAD Score | Priority | Mitigation |
|-----------|-----------|--------|-------------|----------|------------|
| E-1 | Capture Service | Container escape via NET_ADMIN/privileged | D:10 R:3 E:3 A:9 D:4 = **29** | P1 | Minimal capabilities (CAP_NET_RAW only), read-only rootfs, no-new-privileges |
| E-2 | Data→Management | Crafted packet triggers code execution in API | D:10 R:3 E:3 A:9 D:3 = **28** | P1 | Input validation at every boundary, no eval/exec, Scapy safe parsing |
| E-3 | ML Pipeline | Model file deserialization RCE | D:10 R:5 E:4 A:9 D:5 = **33** | P1 | weights_only=True (implemented), HMAC verification (implemented), no pickle for untrusted models |

---

## 3. Risk Summary

### P0 Findings (DREAD ≥ 35)
| ID | Threat | Score | Status |
|----|--------|-------|--------|
| D-1 | ML inference queue exhaustion | 42 | Mitigating — need queue depth limit |
| I-1 | Stack trace leakage | 41 | **Fix required** |
| D-2 | Packet buffer overflow | 39 | Mitigating — need eBPF pre-filter |
| D-3 | API request flooding | 39 | ✅ Implemented (rate limiter) |
| I-2 | Sensitive data in logs | 38 | Partially mitigated |
| S-1 | API key brute force | 37 | ✅ Mitigated (rate limit + key length) |

### P1 Findings (DREAD 28-34)
All P1 items have initial mitigations in place. Full remediation tracked via GitHub issues.

---

## 4. Residual Risk Acceptance

After all P0 mitigations are applied, residual risk is MEDIUM. The primary residual risks are:
1. **Adversarial ML evasion**: Sophisticated attackers may craft traffic that evades the classifier. Mitigated by ensemble approach + signature fallback + online learning.
2. **Zero-day exploitation of dependencies**: Mitigated by SCA scanning in CI, dependency pinning, and minimal container images.
3. **Insider threat**: Mitigated by audit logging, RBAC (Phase II), and principle of least privilege in container configuration.
