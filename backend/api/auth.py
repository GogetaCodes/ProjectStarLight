"""
API authentication utilities - simple API key for Phase 1.
Will upgrade to mTLS + OAuth in Phase 4.
"""
import hashlib
import hmac
import logging
from typing import Optional
from fastapi import HTTPException, status, Request
from fastapi.security import HTTPBearer

logger = logging.getLogger(__name__)

security = HTTPBearer()


def hash_api_key(key: str) -> str:
    """Hash API key for secure storage."""
    return hashlib.sha256(key.encode()).hexdigest()


def verify_api_key(provided_key: str, stored_hash: str) -> bool:
    """Verify provided key against stored hash."""
    return hmac.compare_digest(hash_api_key(provided_key), stored_hash)


async def verify_api_key_header(request: Request) -> str:
    """Extract and verify API key from X-API-Key header."""
    api_key = request.headers.get("X-API-Key")
    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing X-API-Key header"
        )

    # Reject trivially short keys (minimum 32 chars)
    if len(api_key) < 32:
        logger.warning(f"Rejected short API key from {request.client.host if request.client else 'unknown'}")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key"
        )

    from config import settings
    if not settings.API_KEY:
        logger.error("API_KEY not configured — rejecting all requests")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Service not configured"
        )

    expected_hash = hash_api_key(settings.API_KEY)

    if not verify_api_key(api_key, expected_hash):
        logger.warning(f"Invalid API key attempt from {request.client.host if request.client else 'unknown'}")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key"
        )

    return api_key

# Alias used by route modules as a FastAPI Depends() dependency
get_api_key = verify_api_key_header
