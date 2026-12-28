"""
Outside Test Suite — shared fixtures and configuration.
"""
import os
import sys
import pytest

# Ensure backend/ is on the import path for all tests
_backend_dir = os.path.join(os.path.dirname(__file__), "..", "backend")
if _backend_dir not in sys.path:
    sys.path.insert(0, os.path.abspath(_backend_dir))

# Override security-sensitive env vars for testing
os.environ.setdefault("API_KEY", "test_api_key_minimum_32_characters_long_for_testing")
os.environ.setdefault("DATABASE_URL", "sqlite:///test.db")
os.environ.setdefault("REDIS_HOST", "localhost")
os.environ.setdefault("REDIS_PORT", "6379")
os.environ.setdefault("REDIS_PASSWORD", "")
os.environ.setdefault("GPU_ENABLED", "false")
os.environ.setdefault("LOG_LEVEL", "WARNING")
os.environ.setdefault("OTX_ENABLED", "false")


@pytest.fixture
def api_key() -> str:
    """Return a valid test API key (≥32 chars)."""
    return os.environ["API_KEY"]


@pytest.fixture
def short_api_key() -> str:
    """Return an API key that is too short (should be rejected)."""
    return "short_key"


@pytest.fixture
def wrong_api_key() -> str:
    """Return a valid-length but incorrect API key."""
    return "x" * 40
