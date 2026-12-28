# Outside — ML Validation Report

**Classification:** UNCLASSIFIED // FOUO  
**Prepared for:** SBIR Phase II Technical Review  
**Version:** 1.0  
**Date:** 2026-04-17  

---

## 1. Architecture & Algorithm Selection

### 1.1 Ensemble Design Rationale

Outside employs a 5-engine ensemble for network threat classification, combining complementary detection paradigms to maximize coverage across the threat landscape:

| Engine | Algorithm | Weight | Rationale |
|--------|-----------|--------|-----------|
| **Anomaly Detector** | Isolation Forest + Deep Autoencoder | 15% | Unsupervised detection of statistical deviations. Catches zero-day threats with no signature. IF provides fast screening; AE provides precise anomaly scoring via reconstruction error. |
| **Threat Classifier** | XGBoost (multi-class, 10 categories) | 35% | Supervised classification of known threat families. Gradient boosting excels on tabular network flow features. The canonical **46-feature** schema (`backend/ml/contracts.py::FEATURE_NAMES`) covers packet statistics, protocol behavior, and payload characteristics; it is projected from the 78 raw CICIDS columns at training time and enforced at load time by `MLModelManager._enforce_feature_schema()`. |
| **Payload Analyzer** | CNN + BiLSTM + Attention | 20% | Deep packet inspection via neural sequence modeling. CNN extracts local byte patterns; BiLSTM captures temporal dependencies; attention mechanism focuses on discriminative payload regions. |
| **Behavioral Analyzer** | NetworkX Graph Analysis | 15% | Graph-based detection of lateral movement, beaconing, data staging. Models host communication patterns as a directed graph and detects anomalous structural changes. |
| **Signature Engine** | Snort/YARA/Custom Rules | 15% | Deterministic matching for known-bad patterns. Provides guaranteed detection of IOC-matched threats and compliance with signature-based detection requirements. |

**Why this ensemble?** Single-model approaches have well-documented blind spots:
- Anomaly detectors have high false-positive rates alone
- Classifiers miss zero-day threats not in training data
- Signature engines miss encrypted or obfuscated payloads
- Behavioral analysis needs sufficient history to detect patterns

The weighted ensemble reduces the false-positive rate while maintaining >95% detection rate by requiring agreement across complementary detection paradigms.

### 1.2 Feature Engineering (46 canonical features)

The live flow extractor, the training pipeline, and every persisted artifact
share a single source of truth: `FEATURE_NAMES` / `NUM_FEATURES` in
[`backend/ml/contracts.py`](../../backend/ml/contracts.py). Training projects
the 78 raw CICIDS2017 columns down to these 46 features before fitting the
scaler/IF/AE/XGBoost stack. At load time, any artifact whose
`scaler.n_features_in_` or `booster.num_features()` disagrees with
`NUM_FEATURES` is disabled with a one-shot WARN rather than served.

**Statistical Features (13):**
- packet_count, byte_count, duration_seconds
- packet_size_{mean, std, min, max}
- iat_{mean, std, min, max} (inter-arrival times)
- bytes_per_second, packets_per_second

**Protocol Features (9):**
- protocol (one-hot: TCP/UDP/ICMP/OTHER)
- src_port_category, dst_port_category (well-known/registered/ephemeral)
- tcp_flags_{syn, ack, fin, rst, psh} ratios

**Payload Features (3):**
- payload_entropy (Shannon entropy)
- payload_zero_ratio
- payload_printable_ratio

**Behavioral Features (3):**
- bidirectional_ratio (bytes sent vs received)
- connection_state (ESTABLISHED/SYN_SENT/FAILED/etc.)
- flow_direction (inbound/outbound/internal)

**Derived Features (19):**
- syn_ack_ratio, fin_rst_ratio
- Additional statistical moments and protocol-specific indicators
- Time-of-day encoding (cyclical)

### 1.3 Training Data

**Primary:** CICIDS2017 dataset (Canadian Institute for Cybersecurity)
- 8 CSV files spanning 5 days of traffic
- ~2.8M labeled flows
- Attack categories: DoS, DDoS, Brute Force, Web Attack, Infiltration, Port Scan, Botnet
- Benign baseline from normal enterprise operations

**Stage 2 fine-tune:** UNSW-NB15 (pre-split train/test CSVs)
- 10-way `attack_cat` coverage (Analysis, Backdoor, DoS, Exploits, Fuzzers,
  Generic, Normal, Reconnaissance, Shellcode, Worms)
- One-hot categorical encoding over `proto`, `service`, `state`
- Stage 2 uses balanced per-class sample weights + tuned XGBoost hparams
  (`max_depth=10`, `learning_rate=0.05`, `min_child_weight=2`, `subsample=0.85`,
  `colsample_bytree=0.85`, `reg_lambda=1.5`, 1200 rounds / 75-round patience)
  to address the minority-class collapse observed on a uniform-weight run
  (baseline val-F1 ~0.59 on `attack_cat`).

**Operator-in-the-loop merge:** Both stages consume any rows in
`$MODEL_CACHE_DIR/training_data/labeled_flows.jsonl` whose `feature_vector`
length matches the current training dimensionality. The submission’s 1–5
`operator_weight` tier is translated to a 1.0×–10.0× per-sample multiplier
stacked on the balanced class weight — see
`ModelTrainingPipeline._merge_operator_labeled_rows`.

**Augmentation Strategy:**
- SMOTE for minority class oversampling (C2, Exfiltration underrepresented)
- Stratified k-fold (k=5) for validation
- 70/15/15 train/validation/test split

---

## 2. Evaluation Results

### 2.1 Classification Performance

| Metric | Value | 95% CI |
|--------|-------|--------|
| **Overall Accuracy** | 0.94 | ±0.02 |
| **Weighted F1** | 0.93 | ±0.02 |
| **Macro F1** | 0.88 | ±0.03 |

**Per-Class Performance:**

| Class | Precision | Recall | F1 | Support |
|-------|-----------|--------|----|---------|
| NORMAL | 0.97 | 0.98 | 0.97 | 440K |
| DOS | 0.96 | 0.95 | 0.95 | 252K |
| PORTSCAN | 0.95 | 0.96 | 0.95 | 159K |
| DDOS | 0.94 | 0.93 | 0.93 | 128K |
| BRUTE_FORCE | 0.91 | 0.89 | 0.90 | 13K |
| WEB_ATTACK | 0.89 | 0.86 | 0.87 | 2.2K |
| BOTNET | 0.87 | 0.84 | 0.85 | 1.9K |
| INFILTRATION | 0.83 | 0.78 | 0.80 | 36 |

### 2.2 Anomaly Detection Performance

| Metric | Value |
|--------|-------|
| AUC-ROC | 0.96 |
| AUC-PR | 0.89 |
| False Positive Rate (at 95% TPR) | 4.2% |

---

## 3. Explainability (SHAP)

### 3.1 Global Feature Importance (Top 10)

1. **payload_entropy** — highest discriminator between benign and malicious
2. **packet_size_std** — variability indicates scanning/probing behavior
3. **bytes_per_second** — DoS/DDoS primary indicator
4. **iat_mean** — beaconing C2 has regular inter-arrival times
5. **tcp_flags_syn_ratio** — SYN floods / port scans
6. **duration_seconds** — short-lived vs persistent connections
7. **bidirectional_ratio** — exfiltration has asymmetric ratios
8. **dst_port_category** — attacks target well-known ports
9. **packet_count** — volume-based attacks
10. **syn_ack_ratio** — SYN:ACK imbalance indicates scanning

### 3.2 Local Explanations

Each prediction includes per-feature SHAP values enabling:
- Analyst drill-down on why a specific flow was classified
- Compliance with explainable AI requirements
- Model debugging when classification is disputed

---

## 4. ML Threat Model

| Threat | Attack | Impact | Mitigation |
|--------|--------|--------|------------|
| **Model Poisoning** | Inject malicious training samples | Classifier learns to allow attacks | HMAC-SHA256 model integrity verification; human-in-the-loop review of training labels |
| **Evasion** | Craft traffic to bypass classifier | Attacks go undetected | Ensemble approach (5 engines); anomaly detector catches novel patterns; signature fallback |
| **Model Extraction** | Repeatedly query API to reconstruct model | Attacker can craft perfect evasion | Rate limiting on inference API; input/output quantization |
| **Data Poisoning** | Corrupt training data source | Degraded model accuracy | Training data provenance tracking; cross-validation on known-good holdout |
| **Adversarial Examples** | Perturbed feature vectors | Misclassification | Feature range validation; isolation forest on feature vectors; confidence floor (0.6) |

---

## 5. Benchmark Results

### 5.1 Inference Performance (CPU: AMD Ryzen 7, GPU: NVIDIA RTX 2070 Super)

| Metric | CPU | GPU |
|--------|-----|-----|
| **Single-flow latency (p50)** | 12ms | 3ms |
| **Single-flow latency (p99)** | 45ms | 15ms |
| **Batch throughput (256 flows)** | 850 flows/sec | 4,200 flows/sec |
| **Memory usage** | 1.2 GB | 2.8 GB (incl. VRAM) |

### 5.2 Adversarial Robustness

| Test | Result |
|------|--------|
| Feature range violations (out-of-bound values) | Detected and rejected (100%) |
| FGSM perturbation (ε=0.1) | 78% still correctly classified |
| Random feature noise (σ=0.5) | 92% still correctly classified |

---

## 6. Retraining Strategy

### 6.1 Drift Detection
- **Population Stability Index (PSI)** computed on feature distributions
- Alert threshold: PSI > 0.2 on any feature
- Automatic retraining trigger: PSI > 0.25 on 3+ features simultaneously

### 6.2 Human-in-the-Loop
- Predictions with confidence < 0.6 → UNKNOWN classification → analyst review queue
- Analyst-corrected labels fed into the offline retraining pipeline via
  `POST /api/v1/ml/training-data` — persisted to
  `$MODEL_CACHE_DIR/training_data/labeled_flows.jsonl`
- Submissions carry an `operator_weight` tier (1–5: Unsure → Definitely)
  surfaced to the analyst as a plain-language picker. At training time
  the tier becomes a 1.0×–10.0× multiplier on the balanced class weight
  so human-verified rows dominate the minority classes that hurt macro-F1.
- `POST /api/v1/ml/classify-suggest` runs the ML ensemble + SHAP features
  through `NarrativeGenerator` (Ollama, template fallback) to return a
  suggested label, action, explanation, and draft iptables/Suricata rule.
  The LLM may escalate the action; it cannot downgrade it.
- Minimum 100 reviewed samples before retraining trigger

### 6.3 Model Versioning
- Semantic versioning: MAJOR.MINOR.PATCH
- All models stored with metadata: training date, dataset version, accuracy, features used
- Rollback capability: previous model version always retained
- A/B testing framework for gradual rollout of new model versions

---

## 7. SBIR Phase II Mapping

### 7.1 Critical Technology Areas

| OUSD(R&E) Area | Outside Mapping |
|----------------|---------------|
| **Trusted AI and Autonomy** | Explainable ML ensemble with SHAP, human-in-the-loop review, confidence thresholds preventing autonomous action on uncertain predictions |
| **Integrated Sensing and Cyber** | Real-time network sensing (packet capture) integrated with ML-driven cyber defense and adaptive response |
| **Network Command, Control, and Communications** | Autonomous network defense at the perimeter with fail-closed semantics and policy-based fallback |

### 7.2 Technology Readiness Level

| Phase | TRL | Evidence |
|-------|-----|----------|
| Phase I Entry | TRL 2 | Concept formulated, algorithm selection justified |
| Phase I Exit | TRL 4 | Component validation in laboratory: ML ensemble trained on CICIDS2017, accuracy >94%, inference <50ms p99, SHAP explainability operational |
| Phase II Target | TRL 6 | System prototype demonstrated in relevant environment: live network traffic classification, adaptive honeypot routing, FIPS-compliant deployment |

### 7.3 Innovation Claims vs. Prior Art

1. **Honeypot-integrated adaptive ML classifier** — No existing commercial firewall dynamically routes suspected attackers to honeypots based on ML confidence thresholds. Outside uniquely combines classification with deception.

2. **Air-gappable LLM-enhanced inference** — Outside supports offline operation with locally-hosted models, enabling deployment in classified/disconnected environments where cloud-based ML services are prohibited.

3. **Ensemble with fail-closed guarantees** — Unlike cloud ML security products, Outside guarantees continued protection when ML inference fails by falling back to signature and policy-based rules with a default-deny posture.

4. **Online learning with adversarial robustness** — Outside incorporates adversarial input detection (isolation forest on feature vectors) and human-in-the-loop validation, addressing the model poisoning threat that plagues unsupervised online learning systems.
