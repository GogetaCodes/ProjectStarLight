"""
backend/utils/rate_limit.py
===========================
BF6 rate limiter: Redis-backed sliding-window when available, with a
thread-safe in-memory fallback so local/dev/CI runs do not require a
Redis broker. The bucket key combines principal id and normalized
route, as required by the SBIR Phase II security brief:

    bucket_key = f"rl:{principal}:{route}"

``route`` is the FastAPI route template when available
(``/api/v1/flows/{flow_id}``) rather than the raw path, so fan-out
traffic against a single resource template cannot be used to evade
per-principal quotas.

Client IP is derived from ``request.client.host`` by default. Only
when the immediate peer is in the ``TRUSTED_PROXIES`` allowlist do we
honor the left-most entry of ``X-Forwarded-For`` — matching the NIST
SP 800-53 SC-7(5) guidance on trust boundary enforcement.
"""
from __future__ import annotations

import ipaddress
import logging
import os
import threading
import time
from typing import Optional, Tuple

logger = logging.getLogger(__name__)

DEFAULT_RPM = int(os.environ.get("RATE_LIMIT_RPM", "120"))
WINDOW_SECONDS = 60.0

_TRUSTED_PROXIES_RAW = os.environ.get("TRUSTED_PROXIES", "")
_TRUSTED_PROXIES = tuple(
    p.strip() for p in _TRUSTED_PROXIES_RAW.split(",") if p.strip()
)


def _is_trusted_proxy(peer: str) -> bool:
    """Return True iff ``peer`` belongs to any configured trusted CIDR."""
    if not peer or not _TRUSTED_PROXIES:
        return False
    try:
        addr = ipaddress.ip_address(peer)
    except ValueError:
        return False
    for cidr in _TRUSTED_PROXIES:
        try:
            if addr in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


def client_ip_from_request(request) -> str:
    """Resolve client IP honoring XFF only from trusted proxies."""
    peer = request.client.host if request.client else "unknown"
    xff = request.headers.get("x-forwarded-for", "")
    if xff and _is_trusted_proxy(peer):
        return xff.split(",")[0].strip() or peer
    return peer


class _InMemoryLimiter:
    """Thread-safe sliding-window limiter used when Redis is absent."""

    def __init__(self, rpm: int) -> None:
        self._rpm = rpm
        self._lock = threading.Lock()
        self._buckets: dict[str, list[float]] = {}

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            bucket = self._buckets.setdefault(key, [])
            bucket[:] = [t for t in bucket if now - t < WINDOW_SECONDS]
            if len(bucket) >= self._rpm:
                return False
            bucket.append(now)
            return True


class _RedisLimiter:
    """Redis sliding-window limiter using sorted sets."""

    def __init__(self, redis_client, rpm: int) -> None:
        self._r = redis_client
        self._rpm = rpm

    def allow(self, key: str) -> bool:
        now = time.time()
        cutoff = now - WINDOW_SECONDS
        try:
            pipe = self._r.pipeline()
            pipe.zremrangebyscore(key, 0, cutoff)
            pipe.zadd(key, {str(now): now})
            pipe.zcard(key)
            pipe.expire(key, int(WINDOW_SECONDS * 2))
            _, _, count, _ = pipe.execute()
        except Exception as exc:  # noqa: BLE001
            # Redis failure must never break the API; fall open, log once.
            logger.warning("rate_limiter_redis_error key=%s error=%s", key, exc)
            return True
        return int(count) <= self._rpm


class RateLimiter:
    """Facade that prefers Redis and transparently falls back."""

    def __init__(self, rpm: int = DEFAULT_RPM) -> None:
        self._rpm = rpm
        self._backend = self._build_backend(rpm)

    @staticmethod
    def _build_backend(rpm: int):
        host = os.environ.get("REDIS_HOST")
        if not host:
            return _InMemoryLimiter(rpm)
        try:
            import redis  # type: ignore
            client = redis.Redis(
                host=host,
                port=int(os.environ.get("REDIS_PORT", "6379")),
                password=os.environ.get("REDIS_PASSWORD") or None,
                db=int(os.environ.get("REDIS_DB", "0")),
                socket_timeout=0.25,
                socket_connect_timeout=0.25,
            )
            client.ping()
            logger.info("rate_limiter_backend=redis host=%s", host)
            return _RedisLimiter(client, rpm)
        except Exception as exc:  # noqa: BLE001 — Redis absent/unreachable
            logger.warning("rate_limiter_backend=memory reason=%s", exc)
            return _InMemoryLimiter(rpm)

    def check(self, principal: str, route: str) -> Tuple[bool, str]:
        key = f"rl:{principal}:{route}"
        return self._backend.allow(key), key


# Module-level default instance, cheap to construct.
default_limiter: Optional[RateLimiter] = None


def get_limiter() -> RateLimiter:
    global default_limiter
    if default_limiter is None:
        default_limiter = RateLimiter()
    return default_limiter
