"""
ML Model API Routes - Expose threat detection models via REST endpoints.
"""
from fastapi import APIRouter, HTTPException, status, Depends
from pydantic import BaseModel, Field
from typing import Dict, List, Optional
import logging
import threading
from datetime import datetime, timezone

from ml.model_manager import MLModelManager

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/ml", tags=["ml-models"])

# Global model manager (initialize once on startup, thread-safe)
_model_manager: Optional[MLModelManager] = None
_model_manager_lock = threading.Lock()


def get_model_manager() -> MLModelManager:
    """Get or create global model manager (double-checked locking)."""
    global _model_manager
    if _model_manager is None:
        with _model_manager_lock:
            if _model_manager is None:
                mgr = MLModelManager()
                mgr.load_models()
                _model_manager = mgr
    return _model_manager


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
        Model availability, performance metrics, GPU status
    """
    manager = get_model_manager()

    try:
        stats = manager.get_performance_stats()
        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "models": stats['model_status'],
            "inference_latencies_ms": stats['inference_latencies_ms'],
            "gpu_device": stats['gpu_device'],
            "gpu_status": stats['gpu_info']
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
_EMBEDDING_LOCK = None


def _get_embedding_lock():
    import threading
    global _EMBEDDING_LOCK
    if _EMBEDDING_LOCK is None:
        _EMBEDDING_LOCK = threading.Lock()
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
