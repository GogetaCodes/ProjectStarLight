"""
tests/sbir/test_sbir_gemma4.py
==============================
Pytest entrypoint for the SBIR Phase II Gemma 4 validation suite.

Default CI mode exercises the deterministic template fallback path:
every narrative is schema-valid by construction, so the schema,
fallback availability, and hallucination KPIs can be asserted without
a running Ollama instance. Live Ollama runs are orchestrated via the
``SBIR_LIVE=1`` env var and the ``evaluate_llm`` CLI for PM reporting.
"""
from __future__ import annotations

import pytest

from tests.sbir.evaluate_llm import run_suite
from tests.sbir.pass_fail import THRESHOLDS


@pytest.fixture(scope="module")
def report():
    return run_suite(live=False)


def test_all_cases_produced_output(report):
    assert report["metrics"]["n_cases"] == 10


def test_schema_valid_rate_meets_threshold(report):
    assert report["metrics"]["schema_valid_rate"] >= THRESHOLDS.schema_valid_rate_min


def test_fallback_schema_valid_rate_is_unity(report):
    # The template path MUST always satisfy the schema — it is the
    # availability guarantee behind the LLM tier.
    assert report["metrics"]["fallback_schema_valid_rate"] >= THRESHOLDS.fallback_schema_valid_rate_min


def test_hallucination_rate_within_threshold(report):
    assert report["metrics"]["hallucination_rate"] <= THRESHOLDS.hallucination_rate_max


def test_action_accuracy_within_threshold(report):
    # The template path derives action from the structured context, so in
    # fallback mode accuracy is 1.0. Live-mode regressions are caught by
    # the standalone CLI runner.
    assert report["metrics"]["action_accuracy"] >= THRESHOLDS.action_accuracy_min


def test_mitre_f1_within_threshold(report):
    assert report["metrics"]["mitre_f1"] >= THRESHOLDS.mitre_f1_min
