# AEGIS AI Firewall — Security Requirements

**Derived from:** NIST SP 800-53 Rev 5, mapped to CMMC Level 2  
**Classification:** UNCLASSIFIED // FOUO  
**Version:** 1.0  

---

## AC — Access Control

| Control | Requirement | Implementation | Status |
|---------|-------------|----------------|--------|
| AC-2 | Account management for all admin users | API key authentication with 32+ char minimum, SHA-256 hashed storage | ✅ Implemented |
| AC-3 | Enforce approved authorizations for system access | All management API endpoints require X-API-Key header | ✅ Implemented |
| AC-6 | Least privilege | Capture service: CAP_NET_RAW only; Backend: non-root user; Frontend: static file server | ✅ Implemented |
| AC-7 | Unsuccessful login attempts | Rate limiting (120 RPM default), invalid key attempts logged with hashed key ID | ✅ Implemented |
| AC-17 | Remote access | Management API accessible only via authenticated HTTPS | ⚠️ Partial — TLS not enforced in dev |
| AC-20 | Use of external systems | OTX threat intel integration with API key auth, TLS, timeout controls | ✅ Implemented |

## AU — Audit and Accountability

| Control | Requirement | Implementation | Status |
|---------|-------------|----------------|--------|
| AU-2 | Event logging | All API calls logged via middleware with actor, endpoint, status, timestamp | ✅ Implemented |
| AU-3 | Content of audit records | Structured JSON logs: timestamp, actor (hashed key ID), action, resource, result, details | ✅ Implemented |
| AU-6 | Audit log review | Dashboard page for audit log viewing and export | ✅ Implemented |
| AU-8 | Time stamps | UTC ISO 8601 timestamps on all audit events | ✅ Implemented |
| AU-9 | Protection of audit information | Append-only audit log table in PostgreSQL, separate from application data | ✅ Implemented |
| AU-11 | Audit record retention | Configurable retention policy, default 90 days | ⚠️ Phase II |
| AU-12 | Audit record generation | Automatic via FastAPI middleware + explicit audit_event calls for admin actions | ✅ Implemented |

## CM — Configuration Management

| Control | Requirement | Implementation | Status |
|---------|-------------|----------------|--------|
| CM-2 | Baseline configuration | Docker Compose defines reproducible deployment baseline | ✅ Implemented |
| CM-3 | Configuration change control | All config changes logged to audit trail with before/after values | ⚠️ Partial |
| CM-6 | Configuration settings | Security-critical settings validated at startup, fail-fast on misconfiguration | ✅ Implemented |
| CM-7 | Least functionality | Minimal container images, no unnecessary packages, no SSH in containers | ✅ Implemented |
| CM-8 | System component inventory | requirements.txt and package.json with pinned versions | ✅ Implemented |

## IA — Identification and Authentication

| Control | Requirement | Implementation | Status |
|---------|-------------|----------------|--------|
| IA-2 | Identification and authentication | X-API-Key header authentication on all management endpoints | ✅ Implemented |
| IA-5 | Authenticator management | Keys stored as SHA-256 hashes, minimum 32 chars, constant-time comparison | ✅ Implemented |
| IA-6 | Authentication feedback | Generic error messages, no key hints in error responses | ✅ Implemented |
| IA-8 | Identification of non-org users | Not applicable — single-tenant appliance deployment | N/A |
| IA-11 | Re-authentication | Session timeout enforcement | ⚠️ Phase II |

## SC — System and Communications Protection

| Control | Requirement | Implementation | Status |
|---------|-------------|----------------|--------|
| SC-7 | Boundary protection | Trust boundary enforcement between data/processing/management planes | ✅ Implemented |
| SC-8 | Transmission confidentiality | TLS 1.2+ for all external communications (OTX, DB, Redis) | ⚠️ Partial |
| SC-12 | Cryptographic key management | Keys via environment variables, HMAC-SHA256 for model integrity | ✅ Implemented |
| SC-13 | Cryptographic protection | SHA-256 for hashing, HMAC-SHA256 for integrity, AES-256 for encryption at rest | ⚠️ Phase II for at-rest encryption |
| SC-28 | Protection of information at rest | Database credentials via environment, model weights integrity-checked | ⚠️ Partial |

## SI — System and Information Integrity

| Control | Requirement | Implementation | Status |
|---------|-------------|----------------|--------|
| SI-2 | Flaw remediation | CI pipeline with SAST (Semgrep) + SCA (pip-audit, npm audit) | ✅ Implemented |
| SI-3 | Malicious code protection | ML-based network traffic classification as primary detection mechanism | ✅ Implemented |
| SI-4 | System monitoring | Real-time packet capture, flow analysis, ML classification, dashboard | ✅ Implemented |
| SI-5 | Security alerts | Threat classification with severity levels, dashboard alerts | ✅ Implemented |
| SI-7 | Software and information integrity | HMAC-SHA256 model file integrity verification, weights_only=True for deserialization | ✅ Implemented |
| SI-10 | Information input validation | Pydantic models for API input, feature range validation in ML pipeline | ✅ Implemented |
| SI-16 | Memory protection | No unsafe deserialization, no eval/exec on user input, subprocess with argument arrays | ✅ Implemented |
