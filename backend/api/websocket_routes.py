"""
REM-004 — Live flow WebSocket fan-out.

Streams entries from the ``scored:flows`` Redis stream (produced by
``backend/worker.py``) to every connected browser. The endpoint lives at
``/api/v1/ws/flows`` so it rides the existing same-origin nginx ``/api/``
proxy (CSP ``connect-src 'self'`` covers same-origin WebSockets).

Design notes:
    * One Redis ``XREAD`` poll per connection. Each connection tracks its
      own ``last_id`` so a slow client cannot back-pressure others.
    * Heartbeat ``{"type":"ping"}`` every cycle keeps proxies (nginx
      ``proxy_read_timeout 60s``) from terminating the upgrade.
    * No auth on the WS itself yet — the same-origin nginx proxy is the
      perimeter; tightening to API-key on the upgrade query string is
      tracked under REM-004b.
    * Synchronous redis-py is fine here: the call runs inside FastAPI's
      anyio worker thread via ``run_in_threadpool``. We never block the
      event loop for more than ``BLOCK_MS``.
"""
from __future__ import annotations

import json
import logging
from typing import Any, Dict, Optional

import redis
from config import settings
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from starlette.concurrency import run_in_threadpool

logger = logging.getLogger("outside.ws.flows")

router = APIRouter(prefix="/api/v1/ws", tags=["websocket"])

STREAM_KEY = "scored:flows"
BLOCK_MS = 5000  # 5s — also our heartbeat cadence
COUNT = 25


def _redis_client() -> redis.Redis:
    return redis.Redis(
        host=settings.REDIS_HOST,
        port=settings.REDIS_PORT,
        password=settings.REDIS_PASSWORD or None,
        db=settings.REDIS_DB,
        decode_responses=True,
        socket_keepalive=True,
        socket_connect_timeout=5,
    )


def _xread_blocking(r: redis.Redis, last_id: str) -> Optional[list]:
    """Run ``XREAD`` in a worker thread so the event loop stays responsive."""
    try:
        return r.xread({STREAM_KEY: last_id}, count=COUNT, block=BLOCK_MS)
    except redis.RedisError as exc:
        logger.warning("xread failed: %s", exc)
        return None


def _decode(entry_data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Worker writes ``{"data": <json>}``. Return the parsed object."""
    raw = entry_data.get("data")
    if not raw:
        return None
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return None


@router.websocket("/flows")
async def websocket_flows(websocket: WebSocket) -> None:
    """Stream scored flows to a browser tab in near real-time."""
    await websocket.accept()
    logger.info("ws_flows_connect client=%s", websocket.client)

    try:
        r = await run_in_threadpool(_redis_client)
    except Exception as exc:  # noqa: BLE001
        logger.exception("ws_flows_redis_init_failed: %s", exc)
        await websocket.send_json({"type": "error", "detail": "redis_unavailable"})
        await websocket.close(code=1011)
        return

    # ``$`` = only deliver entries added AFTER the consumer attached. Browsers
    # bootstrap historical flows via REST (/api/v1/flows) — the WS is for
    # live deltas only, which keeps the initial upgrade response cheap.
    last_id = "$"
    sent = 0

    try:
        await websocket.send_json({"type": "hello", "stream": STREAM_KEY})

        while True:
            streams = await run_in_threadpool(_xread_blocking, r, last_id)

            if streams:
                for _stream_name, messages in streams:
                    for msg_id, entry_data in messages:
                        last_id = msg_id
                        flow = _decode(entry_data)
                        if flow is None:
                            continue
                        await websocket.send_json(
                            {"type": "flow", "id": msg_id, "data": flow}
                        )
                        sent += 1
            else:
                # Idle window — emit a heartbeat so clients can detect
                # half-open connections and trigger the auto-reconnect path.
                await websocket.send_json({"type": "ping", "sent": sent})

    except WebSocketDisconnect:
        logger.info("ws_flows_disconnect client=%s sent=%d", websocket.client, sent)
    except Exception as exc:  # noqa: BLE001
        logger.exception("ws_flows_loop_error: %s", exc)
        try:
            await websocket.close(code=1011)
        except Exception:  # noqa: BLE001
            pass
    finally:
        try:
            r.close()
        except Exception:  # noqa: BLE001
            pass
