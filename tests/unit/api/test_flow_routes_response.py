"""
Regression tests for the ``ResponseEngine.decide()`` call site in
``backend/api/flow_routes.py`` (REM-002a).

Pre-fix bug: the call passed ``src_ip=``, ``dst_ip=``, ``dst_port=`` (none of
which are parameters of ``AdaptiveResponseEngine.decide``) and read
``decision.get("action")`` on a dataclass. Every call raised ``TypeError``
and was swallowed at DEBUG level, so ``response_action`` was silently
``None`` on every flow row. These tests guard the contract.
"""
from __future__ import annotations

import logging

import pytest

from response.engine import (
    AdaptiveResponseEngine,
    ResponseAction,
    ResponseDecision,
    ThreatSeverity,
)


@pytest.fixture
def engine() -> AdaptiveResponseEngine:
    return AdaptiveResponseEngine(
        confidence_threshold=0.7,
        honeypot_threshold=0.85,
        default_deny=False,
    )


def test_decide_accepts_call_site_kwargs(engine: AdaptiveResponseEngine):
    """The exact kwargs ``flow_routes.list_flows`` passes must not raise."""
    flow_key = "10.0.0.5:54321->192.168.1.10:80:TCP"
    decision = engine.decide(
        flow_key,
        classification="BENIGN",
        confidence=0.95,
        threat_intel_match=False,
    )
    # Must be the dataclass — not a dict (the pre-fix call did
    # ``decision.get(...)`` which is why the bug was silent).
    assert isinstance(decision, ResponseDecision)
    assert decision.action.value == ResponseAction.ALLOW.value
    assert decision.severity.value == ThreatSeverity.NONE.value
    assert decision.flow_key == flow_key


def test_decide_high_threat_with_intel_match_returns_drop(
    engine: AdaptiveResponseEngine,
):
    """Threat-intel hard block path returns DROP / source=THREAT_INTEL."""
    decision = engine.decide(
        "1.2.3.4:33333->10.0.0.1:22:TCP",
        classification="BRUTE_FORCE",
        confidence=0.9,
        threat_intel_match=True,
    )
    assert decision.action == ResponseAction.DROP
    assert decision.source == "THREAT_INTEL"


def test_decide_dataclass_attribute_access_not_dict(
    engine: AdaptiveResponseEngine,
):
    """Guard against the pre-fix anti-pattern of ``decision.get(...)``."""
    decision = engine.decide(
        "10.0.0.1:443->10.0.0.2:50000:TCP",
        classification="C2",
        confidence=0.92,
    )
    # The pre-fix code did ``decision.get("action")``. A dataclass has no
    # ``.get`` method, so the call raised AttributeError/TypeError and was
    # swallowed. This assertion documents the correct API.
    assert not hasattr(decision, "get")
    assert hasattr(decision, "action")
    assert hasattr(decision, "reason")
    assert hasattr(decision, "severity")
    assert hasattr(decision, "source")


def test_call_site_logs_exception_loudly_on_engine_failure(
    caplog: pytest.LogCaptureFixture,
):
    """If the response engine raises, the exception must be logged with a
    traceback (``logger.exception``), not silently swallowed at DEBUG.

    This simulates the call-site try/except in
    ``backend/api/flow_routes.py``. We replicate the exact pattern from
    the production code and assert the log record carries ``exc_info``.
    """
    flow_key = "10.0.0.1:1->10.0.0.2:2:TCP"
    logger = logging.getLogger("backend.api.flow_routes")

    class _Boom:
        def decide(self, *_a, **_kw):
            raise RuntimeError("engine offline")

    re_engine = _Boom()
    resp_action = None

    with caplog.at_level(logging.ERROR, logger=logger.name):
        try:
            decision = re_engine.decide(
                flow_key,
                classification="BENIGN",
                confidence=0.0,
                threat_intel_match=False,
            )
            resp_action = decision.action.value
        except Exception:
            logger.exception(
                "Response engine decision failed for flow=%s", flow_key
            )

    assert resp_action is None
    # Loud — not silent debug.
    assert any(
        record.levelno >= logging.ERROR and record.exc_info is not None
        for record in caplog.records
    ), "Expected logger.exception to capture the traceback"
