# Outside — Innovation Claims

**Classification:** UNCLASSIFIED // FOUO  
**Date:** 2026-04-17  

---

## Innovation Claims vs. Prior Art

### Claim 1: Honeypot-Integrated Adaptive ML Classifier

**Prior Art:** Commercial firewalls (Palo Alto, Fortinet, Cisco) use ML for classification but take binary actions (allow/block). Honeypots (Cowrie, T-Pot) operate as standalone deception systems disconnected from the classification pipeline.

**Outside Innovation:** Tightly couples ML classification confidence with honeypot routing decisions. When the classifier detects reconnaissance or exploitation with high confidence (>0.85), traffic is transparently redirected to a honeypot for intelligence gathering rather than simply blocked. This produces actionable threat intelligence (attacker TTPs, tool fingerprints, canary token triggers) that feeds back into the ML training pipeline, creating a virtuous cycle of improving detection through deception.

**Novelty:** No existing commercial or open-source firewall dynamically routes suspected attackers to honeypots based on ML confidence thresholds and behavioral signals.

---

### Claim 2: Air-Gappable LLM-Enhanced Network Defense

**Prior Art:** Cloud-based ML security products (CrowdStrike Falcon, SentinelOne) require persistent internet connectivity for model updates and threat intelligence. On-premises IDS/IPS (Snort, Suricata) rely on rule updates that must be manually imported.

**Outside Innovation:** Full ML inference capability operates entirely offline using locally-hosted models. Air-gap mode (`OUTSIDE_AIRGAP=true`) intercepts all external network calls, provides signed offline model update packages via USB import, supports STIX 2.1 JSON file upload for threat intelligence, and bundles all UI assets inline. This enables deployment in SCIFs, classified networks, and disconnected tactical environments where no cloud ML service can operate.

**Novelty:** First network firewall with a complete ML classification pipeline (5-engine ensemble including deep learning) designed for air-gapped deployment with offline model update capability.

---

### Claim 3: Fail-Closed Ensemble with Guaranteed Degradation Path

**Prior Art:** ML-based security products fail unpredictably when inference is unavailable — either silently allowing all traffic or causing service outages. No existing product provides a formal fail-closed guarantee with documented degradation path.

**Outside Innovation:** Explicit decision hierarchy ensures continued protection regardless of ML health:
1. Policy rules (always evaluated, no ML dependency)
2. Threat intelligence IOC matching (cached, survives feed outage)
3. Signature-based detection (Snort/YARA, fully deterministic)
4. ML classification (when available, adds adaptive intelligence)

When ML inference is unavailable (GPU failure, queue exhaustion, model corruption), Outside falls back to deterministic detection with a configurable default-deny posture. This provides a formally verifiable safety guarantee that no AI-only product can match.

**Novelty:** First ML firewall with a documented, tested, and formally verified fail-closed degradation path from adaptive ML → signatures → policy rules.

---

### Claim 4: Online Learning with Adversarial Robustness

**Prior Art:** Online learning systems (streaming ML) are vulnerable to model poisoning — attackers can influence the training data by generating specific traffic patterns. Existing IDS systems either don't learn online (Snort, Suricata) or learn without adversarial safeguards (academic prototypes).

**Outside Innovation:** Combines online learning capability with multiple adversarial robustness protections:
- **Feature validation**: Range checks on all 46 canonical features reject statistical impossibilities
- **Anomaly detection on feature vectors**: Isolation forest screens inputs before training ingestion
- **Human-in-the-loop**: Predictions below 0.6 confidence enter a review queue — no auto-training on uncertain samples
- **PSI drift detection**: Detects when feature distributions shift (potential data poisoning) before retraining triggers
- **HMAC-SHA256 model integrity**: Prevents model file tampering

**Novelty:** First network defense system combining online learning with a documented adversarial robustness framework including both automated and human safeguards.

---

## Competitive Landscape

| Capability | Palo Alto | CrowdStrike | Snort/Suricata | Outside |
|-----------|-----------|-------------|----------------|-------|
| ML classification | ✅ | ✅ | ❌ | ✅ |
| Signature detection | ✅ | ✅ | ✅ | ✅ |
| Honeypot integration | ❌ | ❌ | ❌ | ✅ |
| Air-gap capable | ⚠️ Limited | ❌ | ✅ | ✅ |
| Explainable AI (SHAP) | ❌ | ⚠️ Limited | N/A | ✅ |
| Online learning | ⚠️ Cloud | ⚠️ Cloud | ❌ | ✅ |
| Adversarial robustness | Unknown | Unknown | N/A | ✅ |
| Fail-closed guarantee | ⚠️ | ❌ | ✅ | ✅ |
| FIPS 140-2 ready | ✅ | ⚠️ | ❌ | ✅ |
| Open architecture | ❌ | ❌ | ✅ | ✅ |
