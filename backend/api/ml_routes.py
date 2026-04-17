"""
ML Model API Routes - Expose threat detection models via REST endpoints.
"""
from fastapi import APIRouter, HTTPException, status, Depends
from pydantic import BaseModel, Field
from typing import Dict, List, Optional
import logging
from datetime import datetime

from ..ml.model_manager import MLModelManager

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/ml", tags=["ml-models"])

# Global model manager (initialize once on startup)
_model_manager: Optional[MLModelManager] = None


def get_model_manager() -> MLModelManager:
    """Get or create global model manager."""
    global _model_manager
    if _model_manager is None:
        _model_manager = MLModelManager()
        _model_manager.load_models()
    return _model_manager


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
    bytes: int = Field(..., description="Total bytes")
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
            'bytes': request.bytes,
            'payload_forward': request.payload_forward,
            'payload_reverse': request.payload_reverse,
            'tcp_flags': request.tcp_flags,
            'timestamp': datetime.utcnow().timestamp()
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
        logger.error(f"Error scoring flow: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(e)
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
            "timestamp": datetime.utcnow().isoformat(),
            "models": stats['model_status'],
            "inference_latencies_ms": stats['inference_latencies_ms'],
            "gpu_device": stats['gpu_device'],
            "gpu_status": stats['gpu_info']
        }

    except Exception as e:
        logger.error(f"Error getting model status: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(e)
        )


@router.post("/analyze-batch", response_model=List[ThreatScoreResponse])
async def analyze_flow_batch(
    flows: List[FlowAnalysisRequest],
    api_key: str = Depends(get_api_key)
) -> List[ThreatScoreResponse]:
    """
    Batch analyze multiple flows for improved throughput.
    """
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
                'bytes': flow_req.bytes,
                'payload_forward': flow_req.payload_forward,
                'timestamp': datetime.utcnow().timestamp()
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
        logger.error(f"Error analyzing batch: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(e)
        )


# Helper function - import from auth module
from ..api.auth import verify_api_key_header
async def get_api_key(request) -> str:
    """Verify API key for ML endpoints."""
    return await verify_api_key_header(request)
