# AEGIS AI Firewall — Incident Response Runbook

**Classification:** UNCLASSIFIED // FOUO  
**Version:** 1.0  

---

## 1. Incident Classification

| Severity | Definition | Response Time | Escalation |
|----------|-----------|--------------|------------|
| SEV-1 (Critical) | Active breach, data exfiltration, system compromise | Immediate (< 15 min) | SOC Lead + Engineering Lead |
| SEV-2 (High) | Vulnerability actively exploited, service degraded | < 1 hour | Engineering Lead |
| SEV-3 (Medium) | Vulnerability discovered, no active exploitation | < 4 hours | On-call engineer |
| SEV-4 (Low) | Minor security finding, no immediate risk | < 24 hours | Ticket filed |

## 2. Detection Sources

- ML ensemble alerts (anomaly score > threshold)
- Signature engine matches (Snort/YARA rules)
- Audit log anomalies (failed auth spikes, unusual admin actions)
- External threat intel correlation (IOC matches)
- Health check failures (model corruption, service degradation)
- SAST/SCA scan findings in CI pipeline

## 3. Response Procedures

### 3.1 Active Network Attack (SEV-1)
1. **Contain**: Verify ML classification. If high confidence (>0.8), automatic DROP rule applied.
2. **Identify**: Check flow details — source IP, destination, protocol, payload characteristics.
3. **Enrich**: Cross-reference with threat intel feeds (OTX IOCs).
4. **Escalate**: If attack is sophisticated (evasion detected, multi-vector), redirect to honeypot for intelligence gathering.
5. **Document**: All actions logged to audit trail automatically.
6. **Recover**: After threat neutralized, review auto-generated rules for false positive risk.

### 3.2 Model Integrity Failure (SEV-2)
1. **Detect**: Health check reports model integrity HMAC mismatch.
2. **Contain**: Immediately fall back to signature-based detection only (fail-closed).
3. **Investigate**: Check audit log for model file access. Verify backup model integrity.
4. **Recover**: Restore from verified backup. Re-validate with synthetic probe.
5. **Prevent**: Rotate MODEL_SIGNING_KEY, audit file system access controls.

### 3.3 API Key Compromise (SEV-2)
1. **Detect**: Unusual API activity, auth from unexpected IPs, key material found in logs.
2. **Contain**: Immediately rotate API_KEY in environment. Restart backend service.
3. **Investigate**: Review audit log for unauthorized actions during exposure window.
4. **Recover**: Revert any unauthorized configuration changes.
5. **Prevent**: Review key storage practices, enforce shorter rotation interval.

### 3.4 Dependency Vulnerability (SEV-3)
1. **Detect**: SCA scan flags critical CVE in dependency.
2. **Assess**: Check CVSS score, attack vector, and whether our usage is in the vulnerable path.
3. **Patch**: Update dependency to patched version. Run full test suite.
4. **Deploy**: Emergency release if actively exploited, normal release cycle otherwise.

## 4. Post-Incident

- Incident report within 48 hours (who, what, when, impact, root cause, corrective actions)
- Update threat model if new attack vector discovered
- Update ML training data with incident samples (if applicable)
- Update signature rules to cover attack pattern
- Review and update this runbook based on lessons learned

## 5. Communication

- Internal: Secure channel (encrypted messaging)
- External (if required): Through designated public affairs contact only
- Never disclose: specific vulnerability details, exploit code, internal network architecture, classification material
