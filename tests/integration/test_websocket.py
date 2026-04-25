"""
REM-004 — Integration tests for the live flow WebSocket fan-out.

These tests use FastAPI's TestClient (sync) so we don't need a running
event loop or a real Redis. The Redis client constructed inside the
endpoint is patched out before the connection is accepted.

They cover:
    1. The endpoint accepts an upgrade and emits the initial ``hello``
       envelope.
    2. When the worker has not posted anything new, a heartbeat
       ``ping`` is sent within the block window.
    3. New entries on ``scored:flows`` are decoded and pushed as
       ``{"type":"flow", ...}`` envelopes.
"""
from __future__ import annotations

import json
import os
import sys
from typing import Any, Dict, List
from unittest.mock import MagicMock

import pytest

# Ensure backend is importable (mirrors tests/integration/test_api.py).
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "backend"))

# Heavy ML deps required by the FastAPI app at import time.
pytest.importorskip("torch", reason="Integration tests require PyTorch")

from fastapi.testclient import TestClient  # noqa: E402

import api.websocket_routes as ws_module  # noqa: E402


def _make_fake_redis(stream_payloads: List[List[Dict[str, Any]]]) -> MagicMock:
    """Build a fake redis whose ``xread`` returns the next payload list each call.

    Each element of ``stream_payloads`` is what one ``xread`` call should
    return (or ``None`` for an idle window). After the list is exhausted
    every subsequent call returns ``None`` (idle).
    """
    fake = MagicMock()
    calls = {"i": 0}

    def _xread(_streams: Dict[str, str], count: int = 25, block: int = 5000):
        i = calls["i"]
        calls["i"] += 1
        if i < len(stream_payloads):
            payload = stream_payloads[i]
            if payload is None:
                return None
            return [("scored:flows", payload)]
        return None

    fake.xread.side_effect = _xread
    fake.close = MagicMock()
    return fake


@pytest.fixture
def app():
    from main import app as fastapi_app
    return fastapi_app


def test_websocket_emits_hello_and_ping(monkeypatch, app):
    """Idle stream → client gets ``hello`` then a ``ping`` heartbeat."""
    fake = _make_fake_redis([None])
    monkeypatch.setattr(ws_module, "_redis_client", lambda: fake)
    # Speed up the heartbeat cadence so the test isn't slow.
    monkeypatch.setattr(ws_module, "BLOCK_MS", 50)

    client = TestClient(app)
    with client.websocket_connect("/api/v1/ws/flows") as ws:
        hello = ws.receive_json()
        assert hello["type"] == "hello"
        assert hello["stream"] == "scored:flows"

        ping = ws.receive_json()
        assert ping["type"] == "ping"


def test_websocket_pushes_scored_flow(monkeypatch, app):
    """A ``scored:flows`` entry is decoded and forwarded as ``flow``."""
    flow_payload = {
        "entry_id": "1700000000000-0",
        "ts": "2026-04-26T10:30:00Z",
        "src_ip": "10.0.0.5",
        "dst_ip": "192.168.1.100",
        "src_port": 51234,
        "dst_port": 80,
        "protocol": "tcp",
        "threat_score": 0.95,
        "classification": "WEB_ATTACK",
        "confidence": 0.91,
        "recommended_action": "BLOCK",
        "response_action": "BLOCK",
        "response_severity": "HIGH",
        "response_source": "ML",
    }
    stream_messages = [
        ("1700000000000-0", {"data": json.dumps(flow_payload)})
    ]
    fake = _make_fake_redis([stream_messages])
    monkeypatch.setattr(ws_module, "_redis_client", lambda: fake)
    monkeypatch.setattr(ws_module, "BLOCK_MS", 50)

    client = TestClient(app)
    with client.websocket_connect("/api/v1/ws/flows") as ws:
        # First frame is hello.
        assert ws.receive_json()["type"] == "hello"
        # Second frame is the streamed flow.
        msg = ws.receive_json()
        assert msg["type"] == "flow"
        assert msg["id"] == "1700000000000-0"
        assert msg["data"]["classification"] == "WEB_ATTACK"
        assert msg["data"]["response_action"] == "BLOCK"
        assert msg["data"]["threat_score"] == pytest.approx(0.95)


def test_websocket_skips_undecodable_entries(monkeypatch, app):
    """Entries without a ``data`` key are silently skipped (no crash)."""
    bad = [("1700000000001-0", {"unrelated": "noise"})]
    fake = _make_fake_redis([bad, None])
    monkeypatch.setattr(ws_module, "_redis_client", lambda: fake)
    monkeypatch.setattr(ws_module, "BLOCK_MS", 50)

    client = TestClient(app)
    with client.websocket_connect("/api/v1/ws/flows") as ws:
        assert ws.receive_json()["type"] == "hello"
        # Bad entry is skipped; next message must be the heartbeat.
        msg = ws.receive_json()
        assert msg["type"] == "ping"
