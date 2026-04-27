"""BF6 unit tests: per-principal API key resolution."""
from __future__ import annotations

import json

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from api import auth


def _mk_request(headers: dict, peer: str = "127.0.0.1") -> Request:
    scope = {
        "type": "http",
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
        "client": (peer, 55555),
        "query_string": b"",
        "scheme": "http",
        "path": "/api/test",
        "raw_path": b"/api/test",
        "method": "GET",
        "server": ("testserver", 80),
    }
    return Request(scope)


def test_resolve_principal_matches_correct_entry():
    table = {
        "analyst-01": auth.hash_api_key("a" * 40),
        "analyst-02": auth.hash_api_key("b" * 40),
    }
    assert auth._resolve_principal("a" * 40, table) == "analyst-01"
    assert auth._resolve_principal("b" * 40, table) == "analyst-02"
    assert auth._resolve_principal("z" * 40, table) is None


@pytest.mark.asyncio
async def test_verify_api_key_header_rejects_missing(monkeypatch):
    monkeypatch.delenv("API_KEYS", raising=False)
    req = _mk_request({})
    with pytest.raises(HTTPException) as exc:
        await auth.verify_api_key_header(req)
    assert exc.value.status_code == 401


@pytest.mark.asyncio
async def test_verify_api_key_header_rejects_short():
    req = _mk_request({"X-API-Key": "short"})
    with pytest.raises(HTTPException) as exc:
        await auth.verify_api_key_header(req)
    assert exc.value.status_code == 401


@pytest.mark.asyncio
async def test_verify_api_key_header_multi_principal(monkeypatch):
    raw_a = "a" * 40
    raw_b = "b" * 40
    monkeypatch.setenv(
        "API_KEYS",
        json.dumps(
            {
                "analyst-01": auth.hash_api_key(raw_a),
                "analyst-02": auth.hash_api_key(raw_b),
            }
        ),
    )
    req_a = _mk_request({"X-API-Key": raw_a})
    principal_a = await auth.verify_api_key_header(req_a)
    assert principal_a == "analyst-01"
    assert req_a.state.principal == "analyst-01"

    req_b = _mk_request({"X-API-Key": raw_b})
    principal_b = await auth.verify_api_key_header(req_b)
    assert principal_b == "analyst-02"


@pytest.mark.asyncio
async def test_verify_api_key_header_legacy_fallback(monkeypatch):
    # No API_KEYS configured -- legacy API_KEY from config.settings must
    # resolve to the "default" principal. We pin BOTH the env var and the
    # cached settings.API_KEY attribute because Pydantic BaseSettings reads
    # the env once at module import and conftest's os.environ.setdefault
    # may race with that in some CI orderings.
    legacy_key = "test_api_key_minimum_32_characters_long_for_testing"
    monkeypatch.delenv("API_KEYS", raising=False)
    monkeypatch.setenv("API_KEY", legacy_key)
    from config import settings  # local import: same module auth.py uses
    monkeypatch.setattr(settings, "API_KEY", legacy_key, raising=False)
    req = _mk_request({"X-API-Key": legacy_key})
    principal = await auth.verify_api_key_header(req)
    assert principal == "default"


@pytest.mark.asyncio
async def test_verify_api_key_header_rejects_unknown(monkeypatch):
    monkeypatch.setenv(
        "API_KEYS",
        json.dumps({"analyst-01": auth.hash_api_key("a" * 40)}),
    )
    req = _mk_request({"X-API-Key": "z" * 40})
    with pytest.raises(HTTPException) as exc:
        await auth.verify_api_key_header(req)
    assert exc.value.status_code == 401
