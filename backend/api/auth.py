"""
API authentication utilities.

BF6 upgrade: per-principal API keys. The legacy single ``API_KEY``
environment variable is still honored (principal id ``default``) for
backwards compatibility, and a new ``API_KEYS`` env variable accepts
a JSON object mapping principal id -> SHA-256 hex digest of that
principal's API key. Each incoming request resolves to a principal
identifier that is attached to ``request.state.principal`` and
returned from :func:`verify_api_key_header` so downstream code
(rate limiter, audit log) can attribute actions.

Static single-key deployments remain supported but will be marked
deprecated in the audit trail via an ``auth.method=legacy_single_key``
tag.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
from typing import Dict, Optional

from fastapi import HTTPException, Request, status
from fastapi.security import HTTPBearer

logger = logging.getLogger(__name__)

security = HTTPBearer()

# Minimum acceptable raw key length in characters. 32 is the SBIR Phase II
# floor; longer is fine. Keys shorter than this are rejected before any
# comparison so timing leaks cannot be used to probe configured length.
_MIN_KEY_LENGTH = 32

# Sentinel principal used for deployments that still configure only the
# legacy single API_KEY environment variable.
_LEGACY_PRINCIPAL = "default"


def hash_api_key(key: str) -> str:
    """Hash API key for secure storage (SHA-256 hex)."""
    return hashlib.sha256(key.encode()).hexdigest()


def verify_api_key(provided_key: str, stored_hash: str) -> bool:
    """Verify provided key against stored hash in constant time."""
    return hmac.compare_digest(hash_api_key(provided_key), stored_hash)


def _parse_api_keys_env() -> Dict[str, str]:
    """Parse the ``API_KEYS`` JSON env into a ``principal -> hash`` map.

    Invalid entries are dropped with a warning log and never surfaced to
    callers. Returns an empty dict when the env var is unset or invalid.
    """
    raw = os.environ.get("API_KEYS")
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        logger.error("API_KEYS invalid JSON; falling back to legacy key: %s", exc)
        return {}
    if not isinstance(parsed, dict):
        return {}
    mapping: Dict[str, str] = {}
    for principal, digest in parsed.items():
        if _is_valid_principal_entry(principal, digest):
            mapping[principal] = digest.lower()
    return mapping


def _is_valid_principal_entry(principal: object, digest: object) -> bool:
    if not isinstance(principal, str) or not isinstance(digest, str):
        return False
    if len(digest) != 64:
        logger.error(
            "API_KEYS entry principal=%s has wrong digest length=%d; skipped",
            principal, len(digest),
        )
        return False
    return True


def _load_principal_map() -> Dict[str, str]:
    """Build a principal_id -> stored_hash table from environment.

    ``API_KEYS`` takes precedence when set. It must be a JSON object of
    the form ``{"principal_id": "<sha256_hex>"}``. The legacy
    ``API_KEY`` variable, when present, is folded in under the
    ``default`` principal unless ``API_KEYS`` already defines one.
    """
    mapping = _parse_api_keys_env()
    # Legacy single-key fallback — fold in only if no principal already owns
    # the `default` slot.
    from config import settings  # local import to avoid circular at module load
    if settings.API_KEY and _LEGACY_PRINCIPAL not in mapping:
        mapping[_LEGACY_PRINCIPAL] = hash_api_key(settings.API_KEY)
    return mapping


def _resolve_principal(provided_key: str, table: Dict[str, str]) -> Optional[str]:
    """Return the principal id whose stored hash matches ``provided_key``.

    Every entry is compared to keep the work constant regardless of
    which principal (if any) matches, so timing analysis cannot be
    used to enumerate configured principal ids.
    """
    provided_hash = hash_api_key(provided_key)
    matched: Optional[str] = None
    for principal_id, stored_hash in table.items():
        if hmac.compare_digest(provided_hash, stored_hash):
            matched = principal_id
            # Do NOT break — continue the loop so runtime stays roughly
            # constant across the principal table.
    return matched


async def verify_api_key_header(request: Request) -> str:
    """Extract, verify, and attribute API key from X-API-Key header.

    Returns the resolved principal id (e.g., ``"default"``,
    ``"analyst-01"``) and attaches it to ``request.state.principal``
    for downstream middleware.
    """
    api_key = request.headers.get("X-API-Key")
    client = request.client.host if request.client else "unknown"
    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing X-API-Key header",
        )

    if len(api_key) < _MIN_KEY_LENGTH:
        logger.warning("Rejected short API key from %s", client)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key",
        )

    table = _load_principal_map()
    if not table:
        logger.error("No API keys configured (API_KEY/API_KEYS) — rejecting all requests")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Service not configured",
        )

    principal = _resolve_principal(api_key, table)
    if principal is None:
        logger.warning("Invalid API key attempt from %s", client)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key",
        )

    # Attribute the request for audit + rate-limit middleware.
    request.state.principal = principal
    return principal


# Alias used by route modules as a FastAPI Depends() dependency.
get_api_key = verify_api_key_header
