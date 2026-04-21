"""BF6 unit tests: rate limiter behavior and trusted-proxy XFF handling."""
from __future__ import annotations

import pytest
from starlette.requests import Request

from utils import rate_limit
from utils.rate_limit import RateLimiter, _InMemoryLimiter, _is_trusted_proxy, client_ip_from_request


def _mk_request(headers: dict, peer: str = "127.0.0.1") -> Request:
    scope = {
        "type": "http",
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
        "client": (peer, 55555),
        "query_string": b"",
        "scheme": "http",
        "path": "/",
        "method": "GET",
        "server": ("testserver", 80),
    }
    return Request(scope)


def test_in_memory_limiter_enforces_cap():
    lim = _InMemoryLimiter(rpm=3)
    assert lim.allow("k") is True
    assert lim.allow("k") is True
    assert lim.allow("k") is True
    assert lim.allow("k") is False
    # Different key has its own bucket.
    assert lim.allow("k2") is True


def test_xff_ignored_when_proxy_untrusted(monkeypatch):
    monkeypatch.setattr(rate_limit, "_TRUSTED_PROXIES", tuple())
    req = _mk_request({"X-Forwarded-For": "203.0.113.7"}, peer="198.51.100.1")
    assert client_ip_from_request(req) == "198.51.100.1"


def test_xff_honored_from_trusted_proxy(monkeypatch):
    monkeypatch.setattr(rate_limit, "_TRUSTED_PROXIES", ("10.0.0.0/8",))
    req = _mk_request({"X-Forwarded-For": "203.0.113.7, 10.0.0.2"}, peer="10.0.0.5")
    assert client_ip_from_request(req) == "203.0.113.7"


def test_is_trusted_proxy_bad_cidr_ignored(monkeypatch):
    monkeypatch.setattr(rate_limit, "_TRUSTED_PROXIES", ("not-a-cidr", "10.0.0.0/8"))
    assert _is_trusted_proxy("10.0.0.7") is True
    assert _is_trusted_proxy("8.8.8.8") is False


def test_ratelimiter_facade_key_composition():
    lim = RateLimiter(rpm=2)
    ok1, key1 = lim.check("analyst-01", "/api/v1/flows")
    ok2, key2 = lim.check("analyst-01", "/api/v1/flows")
    ok3, _ = lim.check("analyst-01", "/api/v1/flows")
    assert ok1 and ok2 and not ok3
    assert key1 == key2 == "rl:analyst-01:/api/v1/flows"
    # Different principal, same route — independent bucket.
    ok4, _ = lim.check("analyst-02", "/api/v1/flows")
    assert ok4 is True
