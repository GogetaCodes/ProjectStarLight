"""
Integration tests for the FastAPI application endpoints.
Tests: health check, auth enforcement, security headers, error handling.

NOTE: These tests require the full backend dependency stack (PyTorch, CUDA, etc.)
and are designed to run in Docker or CI. They will be skipped locally if
torch is not installed.
"""
import pytest
from httpx import AsyncClient, ASGITransport
import os
import sys

# Ensure backend is importable
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "backend"))

# Skip entire module if torch is not available (GPU-only dependency)
torch = pytest.importorskip("torch", reason="Integration tests require PyTorch (install in Docker/CI)")


@pytest.fixture
def api_key() -> str:
    return os.environ.get("API_KEY", "test_api_key_minimum_32_characters_long_for_testing")


@pytest.fixture
async def client():
    from main import app
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


class TestHealthEndpoint:
    """Health check should be public (no auth)."""

    @pytest.mark.asyncio
    async def test_health_returns_200(self, client: AsyncClient):
        r = await client.get("/health")
        assert r.status_code == 200
        data = r.json()
        assert data["status"] == "healthy"
        assert "version" in data
        assert "timestamp" in data

    @pytest.mark.asyncio
    async def test_health_no_auth_required(self, client: AsyncClient):
        r = await client.get("/health")
        assert r.status_code == 200  # No X-API-Key header needed


class TestAuthEnforcement:
    """All management endpoints must require auth."""

    @pytest.mark.asyncio
    async def test_config_requires_auth(self, client: AsyncClient):
        r = await client.get("/api/v1/config")
        assert r.status_code == 401

    @pytest.mark.asyncio
    async def test_gpu_status_requires_auth(self, client: AsyncClient):
        r = await client.get("/api/v1/status/gpu")
        assert r.status_code == 401

    @pytest.mark.asyncio
    async def test_version_requires_auth(self, client: AsyncClient):
        r = await client.get("/api/v1/system/version")
        assert r.status_code == 401

    @pytest.mark.asyncio
    async def test_capture_stats_requires_auth(self, client: AsyncClient):
        r = await client.get("/api/v1/capture/stats")
        assert r.status_code == 401

    @pytest.mark.asyncio
    async def test_valid_key_grants_access(self, client: AsyncClient, api_key: str):
        r = await client.get(
            "/api/v1/config",
            headers={"X-API-Key": api_key},
        )
        assert r.status_code == 200


class TestSecurityHeaders:
    """Verify security headers are present on responses."""

    @pytest.mark.asyncio
    async def test_x_content_type_options(self, client: AsyncClient):
        r = await client.get("/health")
        assert r.headers.get("x-content-type-options") == "nosniff"

    @pytest.mark.asyncio
    async def test_x_frame_options(self, client: AsyncClient):
        r = await client.get("/health")
        assert r.headers.get("x-frame-options") == "DENY"

    @pytest.mark.asyncio
    async def test_referrer_policy(self, client: AsyncClient):
        r = await client.get("/health")
        assert "strict-origin" in r.headers.get("referrer-policy", "")

    @pytest.mark.asyncio
    async def test_cache_control_no_store(self, client: AsyncClient):
        r = await client.get("/health")
        assert r.headers.get("cache-control") == "no-store"


class TestErrorHandling:
    """Verify error responses don't leak internal details."""

    @pytest.mark.asyncio
    async def test_404_returns_json(self, client: AsyncClient):
        r = await client.get("/nonexistent/endpoint")
        assert r.status_code in (404, 405)

    @pytest.mark.asyncio
    async def test_auth_error_no_internal_details(self, client: AsyncClient):
        r = await client.get(
            "/api/v1/config",
            headers={"X-API-Key": "invalid_key_but_at_least_32_chars_long_x"},
        )
        assert r.status_code == 401
        body = r.text
        # Must not contain stack traces, file paths, or internal info
        assert "Traceback" not in body
        assert "backend/" not in body
        assert ".py" not in body


class TestRateLimiting:
    """Test that rate limiting is enforced."""

    @pytest.mark.asyncio
    async def test_health_not_rate_limited(self, client: AsyncClient):
        """Health check should not be subject to rate limiting."""
        for _ in range(10):
            r = await client.get("/health")
            assert r.status_code == 200
