"""
Unit tests for API authentication — 100% coverage required (security-critical path).
Tests: key validation, constant-time comparison, rejection of short/invalid keys,
       proper error codes, no key leakage in responses.
"""
import hashlib
import hmac
import pytest
from unittest.mock import AsyncMock, MagicMock, patch


def _make_request(api_key: str | None = None, client_host: str = "127.0.0.1"):
    """Create a mock FastAPI Request object."""
    request = MagicMock()
    request.headers = {}
    if api_key is not None:
        request.headers["X-API-Key"] = api_key
    request.client = MagicMock()
    request.client.host = client_host
    return request


class TestHashApiKey:
    """Tests for hash_api_key()."""

    def test_produces_sha256_hex(self):
        from api.auth import hash_api_key
        result = hash_api_key("test_key")
        assert len(result) == 64  # SHA-256 hex digest length
        assert all(c in "0123456789abcdef" for c in result)

    def test_deterministic(self):
        from api.auth import hash_api_key
        assert hash_api_key("same") == hash_api_key("same")

    def test_different_keys_different_hashes(self):
        from api.auth import hash_api_key
        assert hash_api_key("key_a") != hash_api_key("key_b")


class TestVerifyApiKey:
    """Tests for verify_api_key() — constant-time comparison."""

    def test_correct_key_returns_true(self):
        from api.auth import hash_api_key, verify_api_key
        key = "my_secret_key"
        stored = hash_api_key(key)
        assert verify_api_key(key, stored) is True

    def test_wrong_key_returns_false(self):
        from api.auth import hash_api_key, verify_api_key
        stored = hash_api_key("correct")
        assert verify_api_key("wrong", stored) is False

    def test_uses_constant_time_comparison(self):
        """Verify hmac.compare_digest is used (not ==)."""
        from api.auth import verify_api_key, hash_api_key
        stored = hash_api_key("key")
        with patch("api.auth.hmac.compare_digest", return_value=True) as mock_cmp:
            verify_api_key("key", stored)
            mock_cmp.assert_called_once()


class TestVerifyApiKeyHeader:
    """Tests for the FastAPI dependency verify_api_key_header()."""

    @pytest.mark.asyncio
    async def test_missing_header_returns_401(self):
        from api.auth import verify_api_key_header
        from fastapi import HTTPException
        request = _make_request(api_key=None)
        with pytest.raises(HTTPException) as exc_info:
            await verify_api_key_header(request)
        assert exc_info.value.status_code == 401
        assert "Missing" in exc_info.value.detail

    @pytest.mark.asyncio
    async def test_short_key_returns_401(self):
        from api.auth import verify_api_key_header
        from fastapi import HTTPException
        request = _make_request(api_key="too_short")
        with pytest.raises(HTTPException) as exc_info:
            await verify_api_key_header(request)
        assert exc_info.value.status_code == 401
        # Must NOT reveal the real reason (key too short) — generic message only
        assert "Invalid" in exc_info.value.detail

    @pytest.mark.asyncio
    async def test_wrong_key_returns_401(self):
        from api.auth import verify_api_key_header
        from fastapi import HTTPException
        request = _make_request(api_key="a" * 40)  # Valid length, wrong value
        with pytest.raises(HTTPException) as exc_info:
            await verify_api_key_header(request)
        assert exc_info.value.status_code == 401

    @pytest.mark.asyncio
    async def test_correct_key_returns_principal(self, api_key):
        """BF6: verify_api_key_header returns the resolved principal id, not the raw key."""
        from api.auth import verify_api_key_header
        request = _make_request(api_key=api_key)
        result = await verify_api_key_header(request)
        # Legacy single-key deployments resolve to the "default" principal.
        assert result == "default"
        # And the request state is tagged for downstream middleware.
        assert request.state.principal == "default"

    @pytest.mark.asyncio
    async def test_no_api_key_configured_returns_503(self):
        from api.auth import verify_api_key_header
        from fastapi import HTTPException
        request = _make_request(api_key="a" * 40)
        with patch("config.settings") as mock_settings:
            mock_settings.API_KEY = ""
            with pytest.raises(HTTPException) as exc_info:
                await verify_api_key_header(request)
            assert exc_info.value.status_code == 503

    @pytest.mark.asyncio
    async def test_error_detail_never_contains_key_material(self):
        """Verify that error responses never leak the actual API key."""
        from api.auth import verify_api_key_header
        from fastapi import HTTPException
        test_key = "attacker_supplied_key_that_is_at_least_32_chars_long"
        request = _make_request(api_key=test_key)
        with pytest.raises(HTTPException) as exc_info:
            await verify_api_key_header(request)
        assert test_key not in str(exc_info.value.detail)
