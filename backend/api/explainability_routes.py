"""
Explainability API Routes - FastAPI endpoints for threat explanation data.
Provides SHAP values, attention heatmaps, behavioral factors for security operations.
"""
import logging
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from typing import Dict, List, Optional
from datetime import datetime, timezone
import numpy as np
from ml.explainability_engine import ExplainabilityEngine
from api.auth import get_api_key

logger = logging.getLogger(__name__)

router = APIRouter(prefix='/api/v1/explain', tags=['explainability'])

# Shared explainability engine instance (initialized by main.py)
explainability_engine: Optional[ExplainabilityEngine] = None


def set_explainability_engine(engine: ExplainabilityEngine):
    """Register the explainability engine (called from main.py)."""
    global explainability_engine
    explainability_engine = engine


# Request/Response Models
class FlowExplanationRequest(BaseModel):
    flow_key: str
    flow_features: List[float]  # 50-dimensional feature vector
    threat_result: Dict  # Output from model_manager.score_flow()


class BatchExplanationRequest(BaseModel):
    flows: List[FlowExplanationRequest]


class FeatureImportanceResponse(BaseModel):
    feature: str
    importance: float
    rank: int


class ClassifierExplanation(BaseModel):
    predicted_class: str
    confidence: float
    explanation_method: str
    top_contributing_features: List[Dict]
    explanation_text: Optional[str] = None


class PayloadExplanation(BaseModel):
    malicious_probability: float
    confidence: float
    explanation_method: str
    top_triggering_bytes: List[Dict]
    attention_heatmap_summary: Optional[Dict] = None


class BehavioralExplanation(BaseModel):
    overall_risk_score: float
    explanation_method: str
    detected_alerts: List[Dict]
    risk_factor_breakdown: Dict
    network_context: Optional[Dict] = None


class AnomalyExplanation(BaseModel):
    ensemble_score: float
    is_anomalous: bool
    confidence: float
    explanation_method: str


class ThreatExplanation(BaseModel):
    flow_key: str
    ensemble_threat_score: float
    recommended_action: str
    explainability: Dict
    explanation_summary: str
    timestamp: str


class FeatureImportanceReport(BaseModel):
    method: str
    feature_importances: List[FeatureImportanceResponse]
    timestamp: str


# Endpoints

@router.get('/flow/{flow_key}', response_model=Dict)
async def explain_flow(
    flow_key: str,
    api_key: str = Depends(get_api_key)
) -> Dict:
    """
    Get comprehensive explainability for a specific flow.

    Args:
        flow_key: Flow identifier (e.g., "192.168.1.100:12345->10.0.0.1:443")

    Returns:
        Complete explainability breakdown including SHAP, attention, behavioral factors.

    Note: This is a simplified endpoint. In production, you would:
    1. Query the database for the cached threat result
    2. Retrieve the original flow features
    3. Generate fresh explainability or serve cached version
    """
    if not explainability_engine:
        raise HTTPException(status_code=503, detail="Explainability engine not initialized")

    logger.info(f"Generating explanation for flow: {flow_key}")

    # Placeholder: In production, would query database/cache
    # For now, return error indicating need for threat_result
    raise HTTPException(
        status_code=400,
        detail="Use POST /explain/batch or integrate with threat scoring pipeline"
    )


@router.post('/batch', response_model=Dict)
async def explain_batch(
    request: BatchExplanationRequest,
    api_key: str = Depends(get_api_key)
) -> Dict:
    """
    Generate explainability for multiple flows.

    Request:
        {
            "flows": [
                {
                    "flow_key": "192.168.1.1:1234->10.0.0.1:443",
                    "flow_features": [f0, f1, ..., f49],  # 50-dim feature vector
                    "threat_result": {...}  # Output from /ml/score-flow
                },
                ...
            ]
        }

    Returns:
        {
            "explanations": [ThreatExplanation, ...],
            "batch_summary": "...",
            "timestamp": "..."
        }
    """
    if not explainability_engine:
        raise HTTPException(status_code=503, detail="Explainability engine not initialized")

    if not request.flows:
        raise HTTPException(status_code=400, detail="Empty flows list")

    explanations = []

    for flow_req in request.flows:
        try:
            features = np.array(flow_req.flow_features, dtype=np.float32)

            if len(features) != 50:
                logger.warning(f"Flow {flow_req.flow_key} has {len(features)} features, expected 50")
                continue

            explanation = explainability_engine.explain_flow_threat(
                features,
                flow_req.threat_result,
                flow_key=flow_req.flow_key
            )

            # Convert to JSON-serializable format
            explanation = explainability_engine.format_explainability_for_json(explanation)
            explanations.append(explanation)

        except Exception as e:
            logger.error(f"Failed to explain flow {flow_req.flow_key}: {e}")
            explanations.append({
                'flow_key': flow_req.flow_key,
                'error': str(e),
                'timestamp': datetime.now(timezone.utc).isoformat()
            })

    return {
        'explanations': explanations,
        'count': len(explanations),
        'timestamp': datetime.now(timezone.utc).isoformat()
    }


@router.get('/feature-importance', response_model=Dict)
async def get_feature_importance(
    api_key: str = Depends(get_api_key)
) -> Dict:
    """
    Get global feature importance for threat classifier.

    Returns which features most influence threat detection overall.
    Based on XGBoost tree importance or SHAP mean absolute values.

    Returns:
        {
            "method": "XGBoost Tree Importance",
            "feature_importances": [
                {"feature": "tcp_syn_count", "importance": 125.3, "rank": 1},
                {"feature": "flow_duration", "importance": 110.2, "rank": 2},
                ...
            ],
            "timestamp": "2026-04-16T..."
        }
    """
    if not explainability_engine:
        raise HTTPException(status_code=503, detail="Explainability engine not initialized")

    try:
        logger.info("Generating global feature importance report")
        report = explainability_engine.generate_feature_importance_report({})
        return report
    except Exception as e:
        logger.error(f"Feature importance generation failed: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to generate feature importance: {e}")


@router.post('/interactive-shap', response_model=Dict)
async def interactive_shap(
    request: Dict,
    api_key: str = Depends(get_api_key)
) -> Dict:
    """
    Compute SHAP values for custom feature set (interactive explanation).

    Request:
        {
            "features": {
                "flow_duration": 123.5,
                "packet_count": 45,
                ...,  # All 50 features required
            }
        }

    Returns:
        {
            "predicted_class": "RECONNAISSANCE",
            "shap_values": [array of SHAP values per feature],
            "top_contributing_features": [...],
            "explanation_text": "..."
        }
    """
    if not explainability_engine or not explainability_engine.threat_classifier:
        raise HTTPException(status_code=503, detail="Threat classifier not initialized")

    try:
        features_dict = request.get('features', {})

        if not features_dict:
            raise HTTPException(status_code=400, detail="Empty features dict")

        # Convert to numpy array in correct order
        feature_names = explainability_engine.threat_classifier.FEATURE_NAMES
        features = np.array(
            [features_dict.get(fname, 0.0) for fname in feature_names],
            dtype=np.float32
        ).reshape(1, -1)

        # Get SHAP explanation
        explanation = explainability_engine.threat_classifier.explain_prediction(features)

        # Convert to JSON-serializable
        explanation = explainability_engine.format_explainability_for_json(explanation)

        return explanation

    except Exception as e:
        logger.error(f"Interactive SHAP failed: {e}")
        raise HTTPException(status_code=500, detail=f"SHAP computation failed: {e}")


@router.get('/health', response_model=Dict)
async def explainability_health(
    api_key: str = Depends(get_api_key)
) -> Dict:
    """Check explainability engine status."""
    if not explainability_engine:
        return {
            'status': 'unavailable',
            'message': 'Explainability engine not initialized'
        }

    status = {
        'status': 'healthy',
        'classifier_available': explainability_engine.threat_classifier is not None,
        'payload_available': explainability_engine.payload_analyzer is not None,
        'behavioral_available': explainability_engine.behavioral_analyzer is not None,
        'anomaly_available': explainability_engine.anomaly_detector is not None,
        'timestamp': datetime.now(timezone.utc).isoformat()
    }

    # Check if classifier has SHAP explainer
    if explainability_engine.threat_classifier:
        status['shap_enabled'] = explainability_engine.threat_classifier.explainer is not None

    return status
