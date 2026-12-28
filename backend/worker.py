"""
Outside — ML Inference Worker (Master Prompt FIX 5)

Redis Streams consumer that drives the ML inference pipeline. Without this
service the Zero-to-Live Doctrine's "BEGIN LEARNING / BEGIN ANALYZING"
contract is not satisfied: the capture service enqueues flows, but nothing
scores them until a user loads the Traffic Monitor page — which is why the
UI was timing out (the HTTP handler was doing 100× synchronous ML forward
passes per page load).

This worker:
  1. Attaches a consumer group (``outside-ml-workers``) to ``capture:flows``.
  2. Reads flows in bounded batches using XREADGROUP.
  3. Runs the canonical ``MLModelManager.score_flow`` on each.
  4. Caches the result at ``scored:flow:<entry_id>`` with a short TTL so the
     API can serve pre-scored flows instantly.
  5. Publishes a lightweight event to ``scored:flows`` (bounded MAXLEN stream)
     for any future real-time subscribers (alerting, websocket fan-out).
  6. ACKs each entry so backlog doesn't grow unbounded.
  7. Tracks basic metrics at ``worker:metrics``.

The worker is intentionally CPU-safe: it does NOT require a GPU (scoring uses
whichever device model_manager loaded). If models fail to load the worker
still ACKs entries (stream would otherwise grow forever); it just skips
scoring and logs.
"""
from __future__ import annotations

import json
import logging
import os
import signal
import sys
import time
from typing import Any, Dict, List, Optional

import redis
from config import settings

logger = logging.getLogger("outside.worker")

# ── Tunables ──────────────────────────────────────────────────────────
STREAM_KEY = "capture:flows"
GROUP_NAME = "outside-ml-workers"
CONSUMER_NAME = os.environ.get("WORKER_CONSUMER_NAME", f"worker-{os.getpid()}")
BATCH_SIZE = int(os.environ.get("WORKER_BATCH_SIZE", "32"))
BLOCK_MS = int(os.environ.get("WORKER_BLOCK_MS", "5000"))
SCORED_TTL_SECONDS = int(os.environ.get("WORKER_SCORED_TTL", "3600"))
SCORED_STREAM_MAXLEN = int(os.environ.get("WORKER_SCORED_MAXLEN", "10000"))
METRICS_KEY = "worker:metrics"
METRICS_INTERVAL = 100  # flows


def _safe_json(obj: Any) -> Any:
    """JSON serializer that tolerates NaN/Inf/bytes (capture service uses same)."""
    import math
    if isinstance(obj, bytes):
        return obj.hex()
    if isinstance(obj, float):
        if math.isnan(obj) or math.isinf(obj):
            return 0.0
    raise TypeError(f"Not serializable: {type(obj)}")


class InferenceWorker:
    def __init__(self) -> None:
        self._running = False
        self._redis: Optional[redis.Redis] = None
        self._mgr = None
        self._processed = 0
        self._scored = 0
        self._errors = 0
        self._started_at = time.time()
        # REM-003: response engine + enforcer are constructed eagerly so a
        # cold-start flow gets a decision on the very first XREADGROUP
        # batch (no lazy-init drift between the worker and the API).
        # Both are duck-typed so unit tests can substitute fakes.
        self._response_engine = None
        self._enforcer = None
        self._init_response_pipeline()

    # ── Setup ──────────────────────────────────────────────────────
    def _connect_redis(self) -> redis.Redis:
        client = redis.Redis(
            host=settings.REDIS_HOST,
            port=settings.REDIS_PORT,
            password=settings.REDIS_PASSWORD or None,
            db=settings.REDIS_DB,
            decode_responses=True,
            socket_keepalive=True,
            health_check_interval=30,
        )
        client.ping()
        return client

    def _ensure_group(self) -> None:
        """Create the consumer group if it doesn't exist. MKSTREAM handles
        the case where the capture service hasn't started yet."""
        assert self._redis is not None
        try:
            # id="0" starts from the beginning of the stream so the worker
            # processes any historical backlog captured before the group
            # existed. The UI reads ``xrevrange`` (newest-first) and relies
            # on the scored-flow cache to avoid synchronous re-scoring on
            # every page load. ``MAXLEN`` on capture:flows keeps this
            # bounded in steady state.
            self._redis.xgroup_create(
                name=STREAM_KEY, groupname=GROUP_NAME, id="0", mkstream=True
            )
            logger.info("Created consumer group %s on %s", GROUP_NAME, STREAM_KEY)
        except redis.ResponseError as exc:
            if "BUSYGROUP" in str(exc):
                logger.info("Consumer group %s already exists", GROUP_NAME)
            else:
                raise

    def _load_models(self) -> None:
        try:
            from ml.model_manager import get_model_manager
            self._mgr = get_model_manager()
            logger.info("ML model manager loaded; worker ready to score.")
        except Exception as exc:  # noqa: BLE001 — degrade to ACK-only if load fails
            logger.exception("Failed to load ML models; worker will ACK without scoring: %s", exc)
            self._mgr = None

    def _init_response_pipeline(self) -> None:
        """REM-003: build the response engine + enforcement driver.

        Failure here MUST NOT prevent the worker from running — flows
        will still be scored and cached; enforcement just becomes a
        no-op (effectively monitor_only). All paths are wrapped so a
        misconfigured ENFORCEMENT_MODE or a missing pyroute2 cannot
        keep the worker from ACKing the stream.
        """
        try:
            from response.engine import AdaptiveResponseEngine
            self._response_engine = AdaptiveResponseEngine()
        except Exception:  # noqa: BLE001
            logger.exception("response_engine_init_failed; decisions disabled")
            self._response_engine = None

        try:
            from enforcement import build_enforcer_from_settings
            self._enforcer = build_enforcer_from_settings(settings)
        except Exception:  # noqa: BLE001
            logger.exception("enforcer_init_failed; falling back to no-op enforcement")
            self._enforcer = None

    # ── Scoring ────────────────────────────────────────────────────
    @staticmethod
    def _flow_dict_from_entry(entry_data: Dict[str, str]) -> Optional[Dict[str, Any]]:
        """Parse a ``capture:flows`` stream entry into a ``score_flow`` input."""
        try:
            raw = entry_data.get("data")
            if not raw:
                return None
            payload = json.loads(raw)
            fd = payload.get("flow_data", {}) or {}
            if not fd:
                return None
            pkts = int(fd.get("packets_sent", 0)) + int(fd.get("packets_received", 0))
            bs = int(fd.get("bytes_sent", 0)) + int(fd.get("bytes_received", 0))
            return {
                "src_ip": fd.get("src_ip", "0.0.0.0"),
                "dst_ip": fd.get("dst_ip", "0.0.0.0"),
                "src_port": int(fd.get("src_port", 0)),
                "dst_port": int(fd.get("dst_port", 0)),
                "protocol": fd.get("protocol", "UNKNOWN"),
                "duration": float(fd.get("duration_seconds", 0.0)),
                "packets": pkts,
                "bytes": bs,
                "tcp_flags": fd.get("tcp_flags", ""),
                "timestamp": time.time(),
            }
        except Exception as exc:  # noqa: BLE001
            logger.debug("Unparseable stream entry: %s", exc)
            return None

    def _score(self, entry_id: str, entry_data: Dict[str, str]) -> None:
        """Score one flow and cache the result. Swallows all errors."""
        flow_dict = self._flow_dict_from_entry(entry_data)
        if flow_dict is None or self._mgr is None:
            return

        try:
            result = self._mgr.score_flow(flow_dict)
        except Exception as exc:  # noqa: BLE001
            self._errors += 1
            logger.debug("score_flow failed for %s: %s", entry_id, exc)
            return

        cls_info = (result.get("scores") or {}).get("classification") or {}
        compact = {
            "entry_id": entry_id,
            "ts": result.get("timestamp"),
            "threat_score": float(result.get("ensemble_threat_score", 0.0)),
            "classification": cls_info.get("predicted_class") or "BENIGN",
            "confidence": float(cls_info.get("confidence", 0.0) or 0.0),
            "recommended_action": result.get("recommended_action"),
            "src_ip": flow_dict["src_ip"],
            "dst_ip": flow_dict["dst_ip"],
        }

        # REM-003: decide() once per scored flow, then hand to the
        # configured enforcer. The decision is persisted on ``compact`` so
        # the API can read it from cache without re-deciding on every
        # paginated dashboard refresh (which would re-fire enforcement).
        self._decide_and_enforce(entry_id, flow_dict, compact)

        try:
            assert self._redis is not None
            pipe = self._redis.pipeline(transaction=False)
            pipe.setex(
                f"scored:flow:{entry_id}",
                SCORED_TTL_SECONDS,
                json.dumps(compact, default=_safe_json),
            )
            pipe.xadd(
                "scored:flows",
                {"data": json.dumps(compact, default=_safe_json)},
                maxlen=SCORED_STREAM_MAXLEN,
                approximate=True,
            )
            pipe.execute()
            self._scored += 1
        except Exception as exc:  # noqa: BLE001
            self._errors += 1
            logger.debug("Cache write failed for %s: %s", entry_id, exc)

    def _decide_and_enforce(
        self,
        entry_id: str,
        flow_dict: Dict[str, Any],
        compact: Dict[str, Any],
    ) -> None:
        """REM-003: invoke the response engine + enforcer for one flow.

        Mutates ``compact`` in place to record the decision (so it lands
        in Redis alongside the score) and the enforcement result. Never
        raises — every fault is logged and swallowed so the worker keeps
        ACKing the stream.
        """
        if self._response_engine is None and self._enforcer is None:
            return

        src = flow_dict["src_ip"]
        dst = flow_dict["dst_ip"]
        sp = int(flow_dict.get("src_port", 0))
        dp = int(flow_dict.get("dst_port", 0))
        proto = str(flow_dict.get("protocol", "UNKNOWN")).lower() or "unknown"
        flow_key = f"{src}:{sp}->{dst}:{dp}:{proto}"
        classification_val = compact["classification"]
        confidence = compact["confidence"]

        decision = None
        if self._response_engine is not None:
            try:
                decision = self._response_engine.decide(
                    flow_key,
                    classification=classification_val,
                    confidence=confidence,
                    threat_intel_match=False,
                )
                compact["response_action"] = decision.action.value
                compact["response_severity"] = decision.severity.value
                compact["response_reason"] = decision.reason
                compact["response_source"] = decision.source
            except Exception:  # noqa: BLE001
                self._errors += 1
                logger.exception("decide_failed flow=%s", flow_key)
                decision = None

        # Only enforce if we have an actual decision; ALLOW is a no-op for
        # every driver but we still emit the audit row so operators can
        # see "yes the engine considered this flow".
        if decision is None or self._enforcer is None:
            return

        try:
            from enforcement import EnforcementRequest
            request = EnforcementRequest(
                action=decision.action.value,
                severity=decision.severity.value,
                flow_key=flow_key,
                src_ip=src,
                dst_ip=dst,
                src_port=sp,
                dst_port=dp,
                protocol=proto,
                reason=decision.reason,
                source=decision.source,
            )
            result = self._enforcer.enforce(request)
            compact["enforcement_mode"] = result.mode.value
            compact["enforcement_enforced"] = bool(result.enforced)
            compact["enforcement_success"] = bool(result.success)
            compact["enforcement_reason"] = result.reason
        except Exception:  # noqa: BLE001
            self._errors += 1
            logger.exception("enforce_failed flow=%s", flow_key)

    # ── Main loop ──────────────────────────────────────────────────
    def _publish_metrics(self) -> None:
        try:
            assert self._redis is not None
            self._redis.set(
                METRICS_KEY,
                json.dumps({
                    "consumer": CONSUMER_NAME,
                    "processed": self._processed,
                    "scored": self._scored,
                    "errors": self._errors,
                    "uptime_s": round(time.time() - self._started_at, 1),
                    "models_loaded": self._mgr is not None,
                }),
                ex=300,
            )
        except Exception:  # noqa: BLE001 — metrics are best-effort
            pass

    def _drain_backlog(self) -> None:
        """On start, process any PEL entries left behind by a prior consumer
        with our name (crash recovery). Uses id='0' then switches to '>'."""
        assert self._redis is not None
        try:
            resp = self._redis.xreadgroup(
                groupname=GROUP_NAME,
                consumername=CONSUMER_NAME,
                streams={STREAM_KEY: "0"},
                count=BATCH_SIZE,
                block=100,
            )
            if not resp:
                return
            for _, entries in resp:
                for entry_id, data in entries:
                    self._score(entry_id, data)
                    self._redis.xack(STREAM_KEY, GROUP_NAME, entry_id)
                    self._processed += 1
        except Exception as exc:  # noqa: BLE001
            logger.warning("Backlog drain error: %s", exc)

    def run(self) -> None:
        self._running = True
        self._redis = self._connect_redis()
        self._ensure_group()
        self._load_models()

        logger.info(
            "Worker %s started (stream=%s group=%s batch=%d block_ms=%d)",
            CONSUMER_NAME, STREAM_KEY, GROUP_NAME, BATCH_SIZE, BLOCK_MS,
        )

        self._drain_backlog()

        while self._running:
            try:
                resp = self._redis.xreadgroup(
                    groupname=GROUP_NAME,
                    consumername=CONSUMER_NAME,
                    streams={STREAM_KEY: ">"},
                    count=BATCH_SIZE,
                    block=BLOCK_MS,
                )
            except redis.ConnectionError as exc:
                logger.warning("Redis connection lost, reconnecting: %s", exc)
                time.sleep(2)
                try:
                    self._redis = self._connect_redis()
                except Exception:  # noqa: BLE001
                    time.sleep(3)
                continue
            except Exception as exc:  # noqa: BLE001
                logger.exception("xreadgroup failed: %s", exc)
                time.sleep(1)
                continue

            if not resp:
                # Idle — publish metrics heartbeat and keep polling.
                self._publish_metrics()
                continue

            ids_to_ack: List[str] = []
            for _, entries in resp:
                for entry_id, data in entries:
                    try:
                        self._score(entry_id, data)
                    finally:
                        ids_to_ack.append(entry_id)
                        self._processed += 1

            if ids_to_ack:
                try:
                    self._redis.xack(STREAM_KEY, GROUP_NAME, *ids_to_ack)
                except Exception as exc:  # noqa: BLE001
                    logger.warning("xack failed for %d ids: %s", len(ids_to_ack), exc)

            if self._processed % METRICS_INTERVAL == 0:
                self._publish_metrics()
                logger.info(
                    "Worker stats: processed=%d scored=%d errors=%d",
                    self._processed, self._scored, self._errors,
                )

        logger.info("Worker %s shutting down.", CONSUMER_NAME)

    def stop(self, *_: Any) -> None:
        logger.info("Stop signal received.")
        self._running = False


def main() -> None:
    logging.basicConfig(
        level=getattr(logging, settings.LOG_LEVEL, logging.INFO),
        format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    )
    worker = InferenceWorker()
    signal.signal(signal.SIGTERM, worker.stop)
    signal.signal(signal.SIGINT, worker.stop)
    try:
        worker.run()
    except Exception:
        logger.exception("Worker crashed")
        sys.exit(1)


if __name__ == "__main__":
    main()
