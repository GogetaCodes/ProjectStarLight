"""
tests/sbir/__init__.py
======================
SBIR Phase II Gemma 4 migration validation package.

Contents
--------
* ``golden_dataset.jsonl``    — 10-case benchmark (attack + benign mix).
* ``evaluate_llm.py``         — KPI harness (latency, F1, hallucination, tokens).
* ``pass_fail.py``            — SBIR Phase II acceptance thresholds.
* ``test_sbir_gemma4.py``     — Pytest entrypoint that runs the suite.

Run (offline / template fallback path exercised)::

    pytest tests/sbir -v

Run against a live Ollama + Gemma 4 server::

    OLLAMA_URL=http://localhost:11434 \\
    LLM_MODEL_NAME=gemma4:4b \\
    SBIR_LIVE=1 \\
    python -m tests.sbir.evaluate_llm --output sbir_report.json
"""
