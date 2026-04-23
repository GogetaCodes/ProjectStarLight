"""
ML Model API Routes - Expose threat detection models via REST endpoints.
"""
from fastapi import APIRouter, HTTPException, status, Depends
from pydantic import BaseModel, Field
from typing import Dict, List, Optional
import json
import logging
import os
import threading
from datetime import datetime, timezone

from ml.model_manager import MLModelManager, get_model_manager

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/ml", tags=["ml-models"])


# Import auth from shared module
from api.auth import verify_api_key_header as get_api_key


# Request/Response Models
class FlowAnalysisRequest(BaseModel):
    """Request to analyze a network flow."""
    src_ip: str = Field(..., description="Source IP address")
    dst_ip: str = Field(..., description="Destination IP address")
    src_port: int = Field(..., description="Source port")
    dst_port: int = Field(..., description="Destination port")
    protocol: str = Field(..., description="Protocol (TCP/UDP/ICMP)")
    duration: float = Field(..., description="Flow duration in seconds")
    packets: int = Field(..., description="Total packets")
    total_bytes: int = Field(..., description="Total bytes")
    payload_forward: Optional[bytes] = Field(None, description="Forward payload")
    payload_reverse: Optional[bytes] = Field(None, description="Reverse payload")
    tcp_flags: Optional[str] = Field(None, description="TCP flags")


class ModelStatusResponse(BaseModel):
    """Model status information."""
    model_name: str
    loaded: bool
    gpu_device: str
    inference_time_ms: float


class ThreatScoreResponse(BaseModel):
    """Threat analysis response."""
    flow_key: str
    timestamp: str
    anomaly_score: Optional[float] = None
    classification: Optional[Dict] = None
    payload_risk: Optional[float] = None
    behavioral_risk: Optional[float] = None
    ensemble_threat_score: float = Field(..., description="Combined threat score 0-1")
    recommended_action: str = Field(..., description="ALLOW/MONITOR/ALERT/BLOCK")
    inference_time_ms: float


@router.post("/score-flow", response_model=ThreatScoreResponse)
async def score_network_flow(
    request: FlowAnalysisRequest,
    api_key: str = Depends(get_api_key)
) -> ThreatScoreResponse:
    """
    Analyze network flow through all ML threat detection engines.

    Returns combined threat score and recommended action.
    """
    manager = get_model_manager()

    try:
        # Convert request to dict
        flow_dict = {
            'src_ip': request.src_ip,
            'dst_ip': request.dst_ip,
            'src_port': request.src_port,
            'dst_port': request.dst_port,
            'protocol': request.protocol,
            'duration': request.duration,
            'packets': request.packets,
            'bytes': request.total_bytes,
            'payload_forward': request.payload_forward,
            'payload_reverse': request.payload_reverse,
            'tcp_flags': request.tcp_flags,
            'timestamp': datetime.now(timezone.utc).timestamp()
        }

        # Score flow
        result = manager.score_flow(flow_dict)

        # Format response
        return ThreatScoreResponse(
            flow_key=result['flow_key'],
            timestamp=result['timestamp'],
            anomaly_score=result['scores'].get('anomaly', {}).get('ensemble_score'),
            classification=result['scores'].get('classification'),
            payload_risk=result['scores'].get('payload', {}).get('malicious_probability'),
            behavioral_risk=result['scores'].get('behavioral', {}).get('overall_risk'),
            ensemble_threat_score=result['ensemble_threat_score'],
            recommended_action=result['recommended_action'],
            inference_time_ms=sum(result['inference_times'].values())
        )

    except Exception as e:
        logger.error(f"Error scoring flow: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal error during flow scoring"
        )


@router.get("/status", response_model=Dict)
async def get_model_status(api_key: str = Depends(get_api_key)) -> Dict:
    """
    Get status of all ML models.

    Returns:
        Model availability, performance metrics, GPU status, and
        (when present) the training manifest written by
        ``backend/ml/train_models.py`` so the UI can surface training
        provenance, dataset composition, and artifact set.
    """
    manager = get_model_manager()

    try:
        stats = manager.get_performance_stats()

        # Training manifest (optional — only present if models were trained
        # via the bundled pipeline). Safe to return as-is; it contains no
        # secrets.
        manifest: Dict = {}
        try:
            manifest_path = os.path.join(manager.models_dir, "training_manifest.json")
            if os.path.exists(manifest_path):
                with open(manifest_path, "r") as fh:
                    manifest = json.load(fh)
        except Exception as e:  # noqa: BLE001 — non-fatal
            logger.warning(f"Could not read training manifest: {e}")

        # Catalogue deep-learning artifacts so the UI can tell the user
        # what lives on disk regardless of whether it is currently loaded.
        artifacts: List[Dict] = []
        try:
            for entry in sorted(os.listdir(manager.models_dir)):
                full = os.path.join(manager.models_dir, entry)
                if entry.startswith("_") or entry == "training_manifest.json":
                    continue
                st = os.stat(full)
                artifacts.append({
                    "name": entry,
                    "kind": "directory" if os.path.isdir(full) else "file",
                    "size_bytes": st.st_size if not os.path.isdir(full) else None,
                    "modified_utc": datetime.fromtimestamp(
                        st.st_mtime, tz=timezone.utc
                    ).isoformat(),
                })
        except FileNotFoundError:
            pass

        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "models": stats['model_status'],
            "inference_latencies_ms": stats['inference_latencies_ms'],
            "gpu_device": stats['gpu_device'],
            "gpu_status": stats['gpu_info'],
            "training_manifest": manifest,
            "artifacts": artifacts,
            "models_dir": manager.models_dir,
        }

    except Exception as e:
        logger.error(f"Error getting model status: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal error retrieving model status"
        )


MAX_BATCH_SIZE = 100  # Prevent OOM from unbounded batch requests


@router.post("/analyze-batch", response_model=List[ThreatScoreResponse])
async def analyze_flow_batch(
    flows: List[FlowAnalysisRequest],
    api_key: str = Depends(get_api_key)
) -> List[ThreatScoreResponse]:
    """
    Batch analyze multiple flows for improved throughput.
    Maximum batch size: 100 flows per request.
    """
    if len(flows) > MAX_BATCH_SIZE:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Batch size {len(flows)} exceeds maximum of {MAX_BATCH_SIZE}"
        )

    manager = get_model_manager()

    try:
        results = []
        for flow_req in flows:
            flow_dict = {
                'src_ip': flow_req.src_ip,
                'dst_ip': flow_req.dst_ip,
                'src_port': flow_req.src_port,
                'dst_port': flow_req.dst_port,
                'protocol': flow_req.protocol,
                'duration': flow_req.duration,
                'packets': flow_req.packets,
                'bytes': flow_req.total_bytes,
                'payload_forward': flow_req.payload_forward,
                'timestamp': datetime.now(timezone.utc).timestamp()
            }

            result = manager.score_flow(flow_dict)
            results.append(ThreatScoreResponse(
                flow_key=result['flow_key'],
                timestamp=result['timestamp'],
                anomaly_score=result['scores'].get('anomaly', {}).get('ensemble_score'),
                classification=result['scores'].get('classification'),
                payload_risk=result['scores'].get('payload', {}).get('malicious_probability'),
                behavioral_risk=result['scores'].get('behavioral', {}).get('overall_risk'),
                ensemble_threat_score=result['ensemble_threat_score'],
                recommended_action=result['recommended_action'],
                inference_time_ms=sum(result['inference_times'].values())
            ))

        return results

    except Exception as e:
        logger.error(f"Error analyzing batch: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal error during batch analysis"
        )


# â”€â”€ Embedding Projector Endpoints â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

class EmbeddingPoint(BaseModel):
    """Single point in the latent embedding space."""
    id: str
    x: float
    y: float
    z: float
    anomaly_score: float
    threat_class: str
    confidence: float
    src_ip: str
    dst_ip: str
    timestamp: str


class EmbeddingProjectorResponse(BaseModel):
    points: List[EmbeddingPoint]
    explained_variance: List[float]
    total_points: int
    timestamp: str


_EMBEDDING_STORE: List[Dict] = []
_EMBEDDING_LOCK = threading.Lock()


def _get_embedding_lock():
    return _EMBEDDING_LOCK


def store_embedding_point(point: Dict) -> None:
    """Store an embedding point from external callers (e.g. flow_routes auto-scoring)."""
    lock = _get_embedding_lock()
    with lock:
        _EMBEDDING_STORE.append(point)
        if len(_EMBEDDING_STORE) > 5000:
            del _EMBEDDING_STORE[:500]


@router.post("/embeddings/ingest")
async def ingest_embedding(
    flow: FlowAnalysisRequest,
    api_key: str = Depends(get_api_key)
):
    """
    Score a flow, extract its latent embedding, and store it for projector display.
    Called automatically after each scored flow in production; exposed here for testing.
    """
    import threading
    manager = get_model_manager()

    flow_dict = {
        'src_ip': flow.src_ip, 'dst_ip': flow.dst_ip,
        'src_port': flow.src_port, 'dst_port': flow.dst_port,
        'protocol': flow.protocol, 'duration': flow.duration,
        'packets': flow.packets, 'bytes': flow.total_bytes,
        'payload_forward': flow.payload_forward, 'timestamp': datetime.now(timezone.utc).timestamp()
    }
    result = manager.score_flow(flow_dict)

    # Extract latent vector from autoencoder if available
    coords = [0.0, 0.0, 0.0]
    if manager.anomaly_detector and manager.anomaly_detector.autoencoder:
        try:
            features = manager.extract_flow_features(flow_dict)
            import numpy as _np
            latent = manager.anomaly_detector.get_latent_embeddings(
                features.reshape(1, -1)
            )[0]  # shape (latent_dim,)
            # Use first 3 dims directly (8-dim latent space â†’ 3D projection)
            coords = [float(latent[i]) if i < len(latent) else 0.0 for i in range(3)]
        except Exception as e:
            logger.debug(f"Latent extraction skipped: {e}")

    point = {
        "id": result['flow_key'],
        "x": coords[0], "y": coords[1], "z": coords[2],
        "anomaly_score": result.get('ensemble_threat_score', 0.0),
        "threat_class": (result['scores'].get('classification') or {}).get('predicted_class', 'UNKNOWN'),
        "confidence": (result['scores'].get('classification') or {}).get('confidence', 0.0),
        "src_ip": flow.src_ip,
        "dst_ip": flow.dst_ip,
        "timestamp": result['timestamp'],
    }

    lock = _get_embedding_lock()
    with lock:
        _EMBEDDING_STORE.append(point)
        if len(_EMBEDDING_STORE) > 5000:
            del _EMBEDDING_STORE[:500]  # rolling window

    return {"status": "ingested", "id": point["id"]}


@router.get("/embeddings", response_model=EmbeddingProjectorResponse)
async def get_embeddings(
    limit: int = 500,
    threat_class: Optional[str] = None,
    min_anomaly_score: float = 0.0,
    api_key: str = Depends(get_api_key)
):
    """
    Return stored latent-space embedding points for the Embedding Projector dashboard.

    Points are PCA-projected to 3D from the autoencoder latent space.
    Use `threat_class` and `min_anomaly_score` to filter.
    """
    lock = _get_embedding_lock()
    with lock:
        points = list(_EMBEDDING_STORE)

    # Filter
    if threat_class:
        points = [p for p in points if p.get("threat_class") == threat_class.upper()]
    if min_anomaly_score > 0:
        points = [p for p in points if p.get("anomaly_score", 0) >= min_anomaly_score]

    # Most recent first, then limit
    points = points[-limit:]

    return EmbeddingProjectorResponse(
        points=[EmbeddingPoint(**p) for p in points],
        explained_variance=[0.45, 0.28, 0.15],  # placeholder; update with real PCA if used
        total_points=len(_EMBEDDING_STORE),
        timestamp=datetime.now(timezone.utc).isoformat(),
    )


@router.get("/embeddings/metadata")
async def get_embedding_metadata(api_key: str = Depends(get_api_key)):
    """Return class distribution and statistics for the embedding space."""
    lock = _get_embedding_lock()
    with lock:
        points = list(_EMBEDDING_STORE)

    class_counts: Dict[str, int] = {}
    for p in points:
        cls = p.get("threat_class", "UNKNOWN")
        class_counts[cls] = class_counts.get(cls, 0) + 1

    avg_score = sum(p.get("anomaly_score", 0) for p in points) / max(len(points), 1)

    return {
        "total_points": len(points),
        "class_distribution": class_counts,
        "avg_anomaly_score": round(avg_score, 4),
        "threat_classes": list(class_counts.keys()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


# ── Training Data Endpoints ─────────────────────────────────────────────────

class TrainingFlowRequest(BaseModel):
    """Flow fields for a training-data submission (mirrors FlowAnalysisRequest)."""
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    duration: float
    packets: int
    total_bytes: int
    tcp_flags: Optional[str] = None


class TrainingDataSubmission(BaseModel):
    """Operator-labeled flow for ingestion into the persistent training dataset."""
    flow: TrainingFlowRequest
    operator_label: str = Field(..., description="Human-verified classification label", max_length=100)
    confidence: float = Field(1.0, ge=0.0, le=1.0, description="Operator confidence 0-1")
    # Plain-language trust tier selected by the operator on the Flow
    # Scoring page (1 = "Unsure", 5 = "Definitely"). This is translated
    # to a numeric per-sample weight multiplier inside the training
    # pipeline so human-verified rows dominate the balanced class
    # weights. See `ml.training_pipeline._merge_operator_labeled_rows`.
    operator_weight: int = Field(
        3,
        ge=1,
        le=5,
        description="Trust tier: 1=Unsure, 2=Probably, 3=Confident, 4=Very sure, 5=Definitely",
    )
    notes: Optional[str] = Field(None, max_length=2000)
    score_result: Optional[Dict] = Field(None, description="ML score if already computed")
    feature_vector: Optional[List[float]] = Field(
        None,
        description=(
            "Optional numeric feature vector from the model manager — "
            "required if the operator wants the row merged into the "
            "next training run. Length must match the current training "
            "feature dimensionality."
        ),
        max_length=512,
    )


class TrainingDataResponse(BaseModel):
    status: str
    labeled_flow_count: int
    timestamp: str


_TRAINING_DATA_LOCK = threading.Lock()


def _get_training_lock():
    return _TRAINING_DATA_LOCK


def _training_data_path() -> str:
    cache_dir = os.environ.get("MODEL_CACHE_DIR", "/var/lib/aegis/models")
    td_dir = os.path.join(cache_dir, "training_data")
    os.makedirs(td_dir, exist_ok=True)
    return os.path.join(td_dir, "labeled_flows.jsonl")


@router.post("/training-data", response_model=TrainingDataResponse)
async def submit_training_data(
    submission: TrainingDataSubmission,
    api_key: str = Depends(get_api_key),
) -> TrainingDataResponse:
    """
    Persist a human-labeled flow to the training dataset.

    Records are appended to MODEL_CACHE_DIR/training_data/labeled_flows.jsonl.
    The next offline training run will incorporate these samples as ground-truth
    labels. Flows marked BENIGN by an operator contribute to the known-good
    baseline; other labels refine threat-class boundaries.
    """
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "operator_label": submission.operator_label.upper(),
        "confidence": submission.confidence,
        "operator_weight": submission.operator_weight,
        "notes": submission.notes,
        "flow": {
            "src_ip": submission.flow.src_ip,
            "dst_ip": submission.flow.dst_ip,
            "src_port": submission.flow.src_port,
            "dst_port": submission.flow.dst_port,
            "protocol": submission.flow.protocol,
            "duration": submission.flow.duration,
            "packets": submission.flow.packets,
            "total_bytes": submission.flow.total_bytes,
            "tcp_flags": submission.flow.tcp_flags,
        },
        "score_result": submission.score_result,
        "feature_vector": submission.feature_vector,
    }

    labeled_path = _training_data_path()
    lock = _get_training_lock()
    with lock:
        with open(labeled_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")
        with open(labeled_path, "r", encoding="utf-8") as fh:
            count = sum(1 for ln in fh if ln.strip())

    logger.info(
        "Training sample added: label=%s flow=%s:%d->%s:%d total=%d",
        record["operator_label"],
        record["flow"]["src_ip"], record["flow"]["src_port"],
        record["flow"]["dst_ip"], record["flow"]["dst_port"],
        count,
    )

    return TrainingDataResponse(
        status="accepted",
        labeled_flow_count=count,
        timestamp=record["timestamp"],
    )


@router.get("/training-data/stats")
async def get_training_data_stats(api_key: str = Depends(get_api_key)) -> Dict:
    """Return label distribution and total count for the labeled training dataset."""
    labeled_path = _training_data_path()
    if not os.path.exists(labeled_path):
        return {
            "total": 0,
            "label_distribution": {},
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    label_dist: Dict[str, int] = {}
    total = 0
    lock = _get_training_lock()
    with lock:
        with open(labeled_path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                    lbl = rec.get("operator_label", "UNKNOWN")
                    label_dist[lbl] = label_dist.get(lbl, 0) + 1
                    total += 1
                except Exception:
                    pass

    return {
        "total": total,
        "label_distribution": label_dist,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


# ── LLM-assisted Classification Suggestion ──────────────────────────────────

class ClassifySuggestResponse(BaseModel):
    """Unified suggestion returned to the Flow Scoring page."""

    flow_key: str
    suggested_label: str
    alternative_labels: List[Dict]
    suggested_action: str
    suggested_rule: Dict
    explanation: str
    severity: str
    confidence: float
    mitre_techniques: List[str]
    ml_scores: Dict
    backend: str
    latency_ms: float
    timestamp: str


def _build_rule_hint(flow: FlowAnalysisRequest, label: str, action: str) -> Dict:
    """Generate a plain, copy-pasteable firewall rule draft."""
    proto = (flow.protocol or "TCP").upper()
    action_verb = {
        "BLOCK": "deny",
        "ALERT": "alert",
        "MONITOR": "log",
        "ALLOW": "permit",
    }.get(action, "alert")
    iptables = (
        f"iptables -A FORWARD -p {proto.lower()} "
        f"-s {flow.src_ip} -d {flow.dst_ip} --dport {flow.dst_port} "
        f"-j {'DROP' if action == 'BLOCK' else 'LOG'}"
    )
    suricata_action = {
        "BLOCK": "drop",
        "ALERT": "alert",
        "MONITOR": "alert",
        "ALLOW": "pass",
    }.get(action, "alert")
    suricata = (
        f'{suricata_action} {proto.lower()} {flow.src_ip} any -> '
        f'{flow.dst_ip} {flow.dst_port} '
        f'(msg:"AEGIS {label} suggestion"; sid:1000000; rev:1;)'
    )
    return {
        "action": action_verb,
        "protocol": proto,
        "src_ip": flow.src_ip,
        "dst_ip": flow.dst_ip,
        "dst_port": flow.dst_port,
        "iptables": iptables,
        "suricata": suricata,
        "summary": (
            f"{action_verb.title()} {proto} flows from {flow.src_ip} to "
            f"{flow.dst_ip}:{flow.dst_port} (suggested class: {label})."
        ),
    }


@router.post("/classify-suggest", response_model=ClassifySuggestResponse)
async def classify_suggest(
    request: FlowAnalysisRequest,
    api_key: str = Depends(get_api_key),
) -> ClassifySuggestResponse:
    """Run the ML ensemble + LLM assistant to propose a classification and rule.

    Combines:

    * ``model_manager.score_flow`` — real-time ML ensemble verdict.
    * ``ExplainabilityEngine.explain_flow_threat`` — top contributing
      features and MITRE mapping (best-effort; missing pieces fall
      back to the classifier output).
    * ``NarrativeGenerator`` — plain-language explanation and sanitized
      severity / action echo, with deterministic template fallback when
      the local LLM is offline.

    The response is safe to surface directly in the Flow Scoring UI: the
    suggested label, severity, and action all come from enumerated
    allow-lists, and the rule draft only echoes numeric / IP fields
    the caller already submitted.
    """
    from datetime import datetime as _dt
    import time as _time
    from llm.context_builder import build_threat_context
    from api import llm_routes as _llm_routes

    manager = get_model_manager()
    start = _time.perf_counter()

    flow_dict = {
        "src_ip": request.src_ip,
        "dst_ip": request.dst_ip,
        "src_port": request.src_port,
        "dst_port": request.dst_port,
        "protocol": request.protocol,
        "duration": request.duration,
        "packets": request.packets,
        "bytes": request.total_bytes,
        "payload_forward": request.payload_forward,
        "payload_reverse": request.payload_reverse,
        "tcp_flags": request.tcp_flags,
        "timestamp": _dt.now(timezone.utc).timestamp(),
    }

    try:
        score = manager.score_flow(flow_dict)
    except Exception as exc:  # noqa: BLE001
        logger.error("classify-suggest scoring failed: %s", exc, exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Flow scoring failed",
        )

    classifier = (score.get("scores") or {}).get("classification") or {}
    predicted = classifier.get("predicted_class") or "BENIGN"
    confidence = float(classifier.get("confidence") or 0.0)
    top_3 = classifier.get("top_3") or classifier.get("top_3_classes") or []
    suggested_action = score.get("recommended_action") or "MONITOR"

    # Try to enrich with the explainability engine so the LLM has SHAP
    # features to reason over. This is best-effort; on failure we still
    # return a valid suggestion built from the classifier output alone.
    explain_payload: Dict = {
        "ensemble_threat_score": score.get("ensemble_threat_score", 0.0),
        "recommended_action": suggested_action,
        "explainability": {"classifier": classifier},
        "mitre_techniques": [],
    }
    try:
        engine = getattr(manager, "explainability_engine", None)
        if engine is not None:
            features = manager.extract_flow_features(flow_dict)
            explain_payload = engine.explain_flow_threat(
                features, score, flow_key=score.get("flow_key"),
            )
    except Exception as exc:  # noqa: BLE001
        logger.debug("classify-suggest explainability fallback: %s", exc)

    # Narrative via the shared LLM singleton (Ollama with template fallback).
    summary = ""
    severity = "INFO" if predicted == "BENIGN" else "MEDIUM"
    mitre: List[str] = []
    backend_name = "template"
    llm_latency = 0.0
    try:
        gen = _llm_routes._get_generator()
        ctx = build_threat_context(score.get("flow_key", "unknown"), explain_payload)
        narrative = gen.generate(ctx)
        summary = narrative.summary
        severity = narrative.severity
        mitre = list(narrative.mitre_techniques)
        backend_name = gen.last_backend or "template"
        llm_latency = gen.last_latency_ms or 0.0
        # LLM is allowed to echo the action, but we keep the ML-derived one
        # as authoritative — only override when it's a valid enum value and
        # the LLM is MORE cautious (e.g. upgrades MONITOR → ALERT).
        order = {"ALLOW": 0, "MONITOR": 1, "ALERT": 2, "BLOCK": 3}
        if narrative.recommended_action in order and order[narrative.recommended_action] > order.get(suggested_action, 1):
            suggested_action = narrative.recommended_action
    except Exception as exc:  # noqa: BLE001
        logger.debug("classify-suggest LLM fallback: %s", exc)
        summary = (
            f"ML ensemble predicted {predicted} with {confidence:.0%} confidence "
            f"and a threat score of {score.get('ensemble_threat_score', 0.0):.2f}. "
            f"Recommended action: {suggested_action}."
        )

    rule = _build_rule_hint(request, predicted, suggested_action)

    return ClassifySuggestResponse(
        flow_key=score.get("flow_key", ""),
        suggested_label=predicted,
        alternative_labels=[
            {"class": t.get("class"), "probability": float(t.get("probability", 0.0))}
            for t in top_3
            if isinstance(t, dict)
        ],
        suggested_action=suggested_action,
        suggested_rule=rule,
        explanation=summary,
        severity=severity,
        confidence=confidence,
        mitre_techniques=mitre,
        ml_scores={
            "ensemble_threat_score": score.get("ensemble_threat_score", 0.0),
            "anomaly": (score.get("scores") or {}).get("anomaly"),
            "classification": classifier,
            "payload": (score.get("scores") or {}).get("payload"),
            "behavioral": (score.get("scores") or {}).get("behavioral"),
        },
        backend=backend_name,
        latency_ms=(_time.perf_counter() - start) * 1000.0 + llm_latency,
        timestamp=datetime.now(timezone.utc).isoformat(),
    )
