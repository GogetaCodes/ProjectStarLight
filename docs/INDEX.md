# AEGIS Firewall — Documentation Index

> Single entry point for navigating AEGIS Firewall documentation. Files
> remain in their historical locations to preserve existing cross-links;
> this index groups them by topic.

---

## 1 · Start here

| Doc | Purpose |
|-----|---------|
| [README.md](../README.md) | Project overview, quick-start, top-level architecture |
| [BUILD_INSTRUCTIONS.md](../BUILD_INSTRUCTIONS.md) | End-to-end build procedure, Docker layout, secrets |
| [DEPLOYMENT.md](../DEPLOYMENT.md) | Compose overlays, production rollout, hardening |

## 1a · Ticket-prefix glossary (for auditors)

Comments and docstrings throughout the codebase reference internal ticket
prefixes. Each prefix maps to a single source-of-truth ledger entry so a
reviewer can trace any annotated line back to its remediation rationale,
date, and verification evidence.

| Prefix | Meaning | Source of truth |
|--------|---------|-----------------|
| `BF1`–`BF8` | Backend-fix work-stream that produced the Phase I code-complete baseline (health endpoints, contracts, error envelope, model-manager singleton, audit chain + per-principal API keys, LLM package, hardened frontend). Each BF is a single squashed commit. | [README.md](../README.md) § "Code Remediation Log (BF1–BF8)" |
| `REM-001` … `REM-0NN` | Remediation findings raised against the Phase I baseline (e.g. REM-003 enforcement layer, REM-006 per-class support guard, REM-011 async LLM transport, REM-014 quantile transform, REM-016b DANN classifier, REM-016c measurement-invariance pipeline). | [REMEDIATION_LEDGER.md](audit/REMEDIATION_LEDGER.md) |
| `Phase I` / `Phase II` | SBIR phase boundary. Phase I = current TRL 4–5 PoC; Phase II = the deployment target where the FIPS 140-3 validated module ships. | [FIPS_SCOPE.md](FIPS_SCOPE.md) |
| `Phase 1`–`Phase 4` | Internal engineering milestones (capture → ML ensemble → explainability → signatures). Distinct from SBIR `Phase I/II`. | [PHASE_2_COMPLETE.md](phases/PHASE_2_COMPLETE.md), [PHASE_3_EXPLAINABILITY.md](phases/PHASE_3_EXPLAINABILITY.md), [PHASE_4_SIGNATURES.md](phases/PHASE_4_SIGNATURES.md) |
| `# noqa: BLE001 — <reason>` | Deliberate broad-except retained for fail-soft paths (enforcement demotion, model-load resilience, training-loop robustness). Each occurrence carries an inline rationale clause after the `—`. | Inline in source |

## 2 · Phase deliverables (chronological)

| Phase | Doc | Topic |
|-------|-----|-------|
| 2 | [PHASE_2_IMPLEMENTATION.md](phases/PHASE_2_IMPLEMENTATION.md) | ML pipeline implementation guide |
| 2 | [PHASE_2_ML_ARCHITECTURE.md](phases/PHASE_2_ML_ARCHITECTURE.md) | Ensemble architecture (anomaly + classifier + payload + behavioural + signature) |
| 2 | [PHASE_2_ML_GUIDE.md](phases/PHASE_2_ML_GUIDE.md) | Training procedures, dataset prep, evaluation |
| 2 | [PHASE_2_COMPLETE.md](phases/PHASE_2_COMPLETE.md) | Phase 2 sign-off summary |
| 3 | [PHASE_3_EXPLAINABILITY.md](phases/PHASE_3_EXPLAINABILITY.md) | SHAP + attention explainability pipeline |
| 4 | [PHASE_4_SIGNATURES.md](phases/PHASE_4_SIGNATURES.md) | Snort / YARA signature ingestion |

## 3 · Audit & remediation

| Doc | Purpose |
|-----|---------|
| [REMEDIATION_LEDGER.md](audit/REMEDIATION_LEDGER.md) | **Source of truth** for every REM-### finding, status, and gate |
| [REMEDIATION_PLAN.md](audit/REMEDIATION_PLAN.md) | Forward plan and prioritisation |
| [FINDINGS_LEDGER.md](audit/FINDINGS_LEDGER.md) | Per-BF finding closure log + Sonar gate results |
| [FINAL_CERTIFICATION.md](audit/FINAL_CERTIFICATION.md) | Compliance certification artefact |
| [PERFORMANCE_IMPACT_LEDGER.md](audit/PERFORMANCE_IMPACT_LEDGER.md) | Per-fix latency / throughput deltas |
| [SBIR_PHASE2_REMEDIATION_REPORT.md](audit/SBIR_PHASE2_REMEDIATION_REPORT.md) | SBIR Phase II remediation summary |

## 4 · ML deep-dives (`docs/ml/`)

| Doc | Topic |
|-----|-------|
| [docs/ml/ML_VALIDATION_REPORT.md](ml/ML_VALIDATION_REPORT.md) | Cross-dataset validation methodology + results |
| [docs/ml/training_results_20260423.md](ml/training_results_20260423.md) | Latest training-run snapshot |
| [docs/ml/adversarial_validation_2026-04-26.md](ml/adversarial_validation_2026-04-26.md) | REM-013 adversarial-probe report |
| [docs/ml/ensemble_ood_reweighting.md](ml/ensemble_ood_reweighting.md) | REM-015 OOD-aware ensemble re-weighter spec |
| [docs/ml/rem016b_dann_mathematical_foundation.md](ml/rem016b_dann_mathematical_foundation.md) | REM-016b DANN mathematical foundation (Ben-David, GRL, MK-MMD) — incl. §6.2 structural-failure analysis |

## 5 · SBIR & invariance work (`docs/sbir/`)

| Doc | Topic |
|-----|-------|
| [docs/sbir/PHASE2_VISION.md](sbir/PHASE2_VISION.md) | SBIR Phase II vision document |
| [docs/sbir/INNOVATION_CLAIMS.md](sbir/INNOVATION_CLAIMS.md) | Documented innovations |
| [docs/sbir/TECHNICAL_FEASIBILITY.md](sbir/TECHNICAL_FEASIBILITY.md) | Technical-feasibility argument |
| [docs/sbir/REM016C_INDEX.md](sbir/REM016C_INDEX.md) | **REM-016c hub** — measurement-leakage elimination (3-source + 35-feature schema) |
| [docs/sbir/REM_002_runbook.md](sbir/REM_002_runbook.md) | **REM-002 operator runbook** — end-to-end live-traffic soak (Phase II sign-off gate) |
| [docs/sbir/REM_002_test_plan.md](sbir/REM_002_test_plan.md) | REM-002 automated harness assertions + replay procedure |
| [docs/ml/REM_001e_zero_sample_classes.md](ml/REM_001e_zero_sample_classes.md) | REM-001e — minority-class data acquisition (EXFILTRATION / LATERAL_MOVEMENT / INSIDER_THREAT) |

## 6 · SSDLC & compliance (`docs/ssdlc/`, `docs/`)

| Doc | Topic |
|-----|-------|
| [docs/FIPS_SCOPE.md](FIPS_SCOPE.md) | FIPS 140-3 cryptographic boundary scope |
| [docs/ssdlc/](ssdlc/) | Secure SDLC artefacts |

## 7 · Operator runbooks (`scripts/`)

| Runbook | Purpose |
|---------|---------|
| [scripts/rem016b_runbook.ps1](../scripts/rem016b_runbook.ps1) | REM-016b — domain-adversarial DANN re-train (2-domain) |
| [scripts/rem016c_runbook.ps1](../scripts/rem016c_runbook.ps1) | REM-016c — 3-source measurement-invariant DANN (4-domain) |
| [scripts/rem016_runbook.ps1](../scripts/rem016_runbook.ps1) | REM-016 — Phase II ML re-train |
| [scripts/aegis.sh](../scripts/aegis.sh) | Top-level operator wrapper |

## 8 · Build / CI artefacts (root)

| File | Purpose |
|------|---------|
| [AI_FIREWALL_MASTER_PROMPT.md](AI_FIREWALL_MASTER_PROMPT.md) | Original spec / master prompt |
| [pyproject.toml](../pyproject.toml) | Python project config (pytest, coverage, ruff) |
| [docker-compose.yml](../docker-compose.yml) + overrides | Container orchestration |
| [sonar-project.properties](../sonar-project.properties) | SonarQube gate config |
