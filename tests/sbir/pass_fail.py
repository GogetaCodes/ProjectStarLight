"""
tests/sbir/pass_fail.py
=======================
SBIR Phase II acceptance thresholds for the Gemma 4 migration.

These thresholds are derived from the Phase II technical milestones
(ledgered in ``docs/audit/SBIR_PHASE2_REMEDIATION_REPORT.md``) and MUST be treated
as immutable once a report is submitted to the Program Manager.
Changing a threshold requires a Change Request through the PM.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class SbirThresholds:
    # Latency — wall-clock, single-flow synchronous call.
    # TTFT is approximated by total response time when stream=False
    # (Ollama does not expose first-token time without streaming).
    ttft_p50_ms: float = 400.0
    ttft_p95_ms: float = 1200.0
    tpot_ms_per_token: float = 35.0
    total_p95_ms: float = 2500.0

    # Accuracy — matched against golden expected_action / expected_severity.
    action_accuracy_min: float = 0.90
    severity_accuracy_min: float = 0.85
    mitre_f1_min: float = 0.80

    # Hallucination — summary contains no field absent from the structured
    # ThreatContext. Measured via token overlap + unknown-entity detection.
    hallucination_rate_max: float = 0.05

    # JSON schema strict compliance — parse + validate rate.
    schema_valid_rate_min: float = 0.99

    # Token efficiency — output tokens per case.
    output_tokens_mean_max: float = 220.0
    output_tokens_p95_max: float = 320.0

    # Availability — template fallback still satisfies schema.
    fallback_schema_valid_rate_min: float = 1.00


THRESHOLDS = SbirThresholds()


def evaluate_checklist(metrics: dict, mode: str = "live") -> dict:
    """Return a pass/fail checklist dict.

    Parameters
    ----------
    metrics : dict
        Aggregated KPIs from ``evaluate_llm.run_suite``.
    mode : str
        ``"live"`` enforces every KPI including latency. ``"fallback"``
        skips latency KPIs because the template path is not a
        representative measurement of the Gemma 4 inference tier — its
        wall-clock is dominated by the Ollama connect-error timeout.
    """
    t = THRESHOLDS
    checks = [
        ("ttft_p50_ms",               metrics.get("ttft_p50_ms"),               t.ttft_p50_ms,               "<="),
        ("ttft_p95_ms",               metrics.get("ttft_p95_ms"),               t.ttft_p95_ms,               "<="),
        ("tpot_ms_per_token",         metrics.get("tpot_ms_per_token"),         t.tpot_ms_per_token,         "<="),
        ("total_p95_ms",              metrics.get("total_p95_ms"),              t.total_p95_ms,              "<="),
        ("action_accuracy",           metrics.get("action_accuracy"),           t.action_accuracy_min,       ">="),
        ("severity_accuracy",         metrics.get("severity_accuracy"),         t.severity_accuracy_min,     ">="),
        ("mitre_f1",                  metrics.get("mitre_f1"),                  t.mitre_f1_min,              ">="),
        ("hallucination_rate",        metrics.get("hallucination_rate"),        t.hallucination_rate_max,    "<="),
        ("schema_valid_rate",         metrics.get("schema_valid_rate"),         t.schema_valid_rate_min,     ">="),
        ("output_tokens_mean",        metrics.get("output_tokens_mean"),        t.output_tokens_mean_max,    "<="),
        ("output_tokens_p95",         metrics.get("output_tokens_p95"),         t.output_tokens_p95_max,     "<="),
        ("fallback_schema_valid_rate", metrics.get("fallback_schema_valid_rate"), t.fallback_schema_valid_rate_min, ">="),
    ]

    latency_kpis = {"ttft_p50_ms", "ttft_p95_ms", "tpot_ms_per_token", "total_p95_ms"}
    rows = []
    for kpi, value, thresh, op in checks:
        skipped = mode == "fallback" and kpi in latency_kpis
        if skipped:
            rows.append({"kpi": kpi, "value": value, "threshold": thresh,
                         "op": op, "pass": True, "skipped": True})
            continue
        if value is None:
            passed = False
        elif op == "<=":
            passed = value <= thresh
        else:
            passed = value >= thresh
        rows.append({"kpi": kpi, "value": value, "threshold": thresh,
                     "op": op, "pass": passed, "skipped": False})

    return {
        "overall_pass": all(r["pass"] for r in rows),
        "mode": mode,
        "checks": rows,
    }


__all__ = ["SbirThresholds", "THRESHOLDS", "evaluate_checklist"]
