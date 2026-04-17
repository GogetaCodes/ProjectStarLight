"""
Threat Intelligence API Routes — OTX enrichment, IP reputation lookups, and status.
"""
import logging
from typing import Dict, Any, Optional, List
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from api.auth import get_api_key
from integrations.otx_client import get_otx_client, OTXIPReputation

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/threat-intel", tags=["Threat Intelligence"])


# ── Response Models ────────────────────────────────────────────────────

class IPReputationResponse(BaseModel):
    ip: str
    reputation_score: int
    pulse_count: int
    threat_types: List[str]
    malware_families: List[str]
    country_code: str
    country_name: str
    city: str
    asn: int
    as_name: str
    is_known_attacker: bool
    is_known_scanner: bool
    is_tor_exit: bool
    is_proxy: bool
    related_pulses: List[Dict[str, Any]]
    categories: List[str]
    threat_score_normalized: float
    cached: bool
    query_timestamp: str
    error: Optional[str] = None


class ThreatAdjustmentResponse(BaseModel):
    adjusted_score: float
    original_score: float
    adjustment: float
    reasons: List[str]
    reclassification_hint: Optional[str]
    otx_src: Optional[Dict[str, Any]]
    otx_dst: Optional[Dict[str, Any]]


class ThreatIntelStatusResponse(BaseModel):
    enabled: bool
    server: str
    has_api_key: bool
    total_queries: int
    total_errors: int
    cache: Dict[str, Any]


class MLEnrichmentResponse(BaseModel):
    features: Dict[str, float]
    src_ip: str
    dst_ip: str
    timestamp: str


# ── Endpoints ──────────────────────────────────────────────────────────

@router.get("/status", response_model=ThreatIntelStatusResponse)
async def get_threat_intel_status(api_key: str = Depends(get_api_key)):
    """Get OTX threat intelligence service status and cache stats."""
    client = get_otx_client()
    return ThreatIntelStatusResponse(**client.get_status())


@router.get("/ip/{ip_address}", response_model=IPReputationResponse)
async def lookup_ip_reputation(
    ip_address: str,
    api_key: str = Depends(get_api_key),
):
    """
    Look up IP reputation via AlienVault OTX.
    Returns pulse count, threat types, geo data, and normalized threat score.
    """
    client = get_otx_client()

    if not client.enabled:
        raise HTTPException(
            status_code=503,
            detail="OTX threat intelligence is not configured. Set OTX_API_KEY and OTX_ENABLED=true.",
        )

    rep = await client.get_ip_reputation_async(ip_address)
    return IPReputationResponse(**rep.to_dict())


@router.post("/adjust-score", response_model=ThreatAdjustmentResponse)
async def adjust_threat_score(
    src_ip: str = Query(...),
    dst_ip: str = Query(...),
    base_score: float = Query(..., ge=0, le=1),
    classification: str = Query("BENIGN"),
    api_key: str = Depends(get_api_key),
):
    """
    Adjust an ML threat score using OTX intelligence data.
    Boosts score if IPs are linked to known threats.
    """
    client = get_otx_client()
    if not client.enabled:
        raise HTTPException(status_code=503, detail="OTX not configured")

    result = client.adjust_threat_score(base_score, classification, src_ip, dst_ip)
    return ThreatAdjustmentResponse(**result)


@router.get("/enrich", response_model=MLEnrichmentResponse)
async def get_ml_enrichment(
    src_ip: str = Query(...),
    dst_ip: str = Query(...),
    api_key: str = Depends(get_api_key),
):
    """
    Get OTX enrichment features formatted for ML model input.
    Returns 13 normalized float features (0-1) for both source and destination IPs.
    """
    client = get_otx_client()
    features = client.get_ml_enrichment(src_ip, dst_ip)
    return MLEnrichmentResponse(
        features=features,
        src_ip=src_ip,
        dst_ip=dst_ip,
        timestamp=datetime.utcnow().isoformat(),
    )
