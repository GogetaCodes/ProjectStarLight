"""
Threat Intelligence API Routes — OTX enrichment, IP reputation lookups, and status.
"""
import logging
from typing import Dict, Any, Optional, List
from datetime import datetime, timezone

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
        timestamp=datetime.now(timezone.utc).isoformat(),
    )


# ── Aggregated Stats & Dashboard Endpoints ─────────────────────────────

# In-memory store for recently seen IPs (populated by ML pipeline on each scored flow)
_seen_ips: List[Dict[str, Any]] = []
_seen_ips_lock = None


def _ip_lock():
    import threading
    global _seen_ips_lock
    if _seen_ips_lock is None:
        _seen_ips_lock = threading.Lock()
    return _seen_ips_lock


@router.post("/seen-ips/ingest")
async def ingest_seen_ip(
    src_ip: str = Query(...),
    dst_ip: str = Query(...),
    threat_score: float = Query(0.0),
    threat_class: str = Query("BENIGN"),
    api_key: str = Depends(get_api_key),
):
    """Record an IP pair observed in a scored flow for aggregated dashboard stats."""
    record = {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "threat_score": threat_score,
        "threat_class": threat_class,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    lock = _ip_lock()
    with lock:
        _seen_ips.append(record)
        if len(_seen_ips) > 10000:
            del _seen_ips[:1000]
    return {"status": "ok"}


@router.get("/dashboard/summary")
async def get_dashboard_summary(api_key: str = Depends(get_api_key)):
    """
    Aggregated threat intel summary for the dashboard overview panel.
    Returns feed health, top threats, geo distribution, and cache performance.
    """
    client = get_otx_client()
    status = client.get_status()

    lock = _ip_lock()
    with lock:
        recent = list(_seen_ips[-500:])

    # Aggregate threat class distribution
    class_dist: Dict[str, int] = {}
    country_dist: Dict[str, int] = {}
    high_risk_ips: List[Dict] = []

    for rec in recent:
        cls = rec.get("threat_class", "BENIGN")
        class_dist[cls] = class_dist.get(cls, 0) + 1

    # Top threat score IPs (cached only — no new OTX calls here)
    seen_src = list({r["src_ip"] for r in recent if r.get("threat_score", 0) > 0.5})[:20]
    for ip in seen_src:
        cached = client.cache.get(f"ip:{ip}")
        if cached:
            high_risk_ips.append({
                "ip": ip,
                "country": cached.country_code,
                "pulse_count": cached.pulse_count,
                "threat_score": cached.threat_score_normalized,
                "is_known_attacker": cached.is_known_attacker,
                "threat_types": cached.threat_types[:3],
            })
            country_dist[cached.country_code or "??"] = (
                country_dist.get(cached.country_code or "??", 0) + 1
            )

    high_risk_ips.sort(key=lambda x: x["threat_score"], reverse=True)

    return {
        "otx_enabled": client.enabled,
        "otx_server": client.server,
        "feed_status": "active" if client.enabled else "disabled",
        "cache": status.get("cache", {}),
        "total_queries": status.get("total_queries", 0),
        "total_errors": status.get("total_errors", 0),
        "threat_class_distribution": class_dist,
        "geo_distribution": country_dist,
        "high_risk_ips": high_risk_ips[:10],
        "total_flows_analyzed": len(_seen_ips),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/dashboard/ioc-trends")
async def get_ioc_trends(
    hours: int = Query(24, ge=1, le=168),
    api_key: str = Depends(get_api_key),
):
    """
    IOC trend data — threat class counts bucketed into hourly intervals
    for the Threat Intel dashboard trend chart.
    """
    from datetime import timedelta
    import collections

    lock = _ip_lock()
    with lock:
        recent = list(_seen_ips)

    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(hours=hours)

    buckets: Dict[str, Dict[str, int]] = collections.defaultdict(lambda: collections.defaultdict(int))

    for rec in recent:
        try:
            ts = datetime.fromisoformat(rec["timestamp"])
        except (KeyError, ValueError):
            continue
        if ts < cutoff:
            continue
        # Bucket by hour
        hour_key = ts.strftime("%Y-%m-%dT%H:00")
        buckets[hour_key][rec.get("threat_class", "BENIGN")] += 1

    # Build sorted time series
    sorted_hours = sorted(buckets.keys())
    trend = [{"hour": h, **buckets[h]} for h in sorted_hours]

    return {
        "hours": hours,
        "trend": trend,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@router.post("/bulk-lookup")
async def bulk_ip_lookup(
    ips: List[str],
    api_key: str = Depends(get_api_key),
):
    """
    Look up reputation for up to 20 IPs at once.
    Returns cached results immediately; uncached IPs are queried asynchronously.
    """
    if len(ips) > 20:
        raise HTTPException(status_code=400, detail="Maximum 20 IPs per request")

    client = get_otx_client()
    results = []

    for ip in ips:
        try:
            rep = await client.get_ip_reputation_async(ip)
            results.append(rep.to_dict())
        except Exception as e:
            results.append({"ip": ip, "error": str(e)})

    return {"results": results, "timestamp": datetime.now(timezone.utc).isoformat()}


@router.get("/feed-health")
async def get_feed_health(api_key: str = Depends(get_api_key)):
    """
    Real-time health of all threat intelligence feeds with staleness indicators.
    """
    client = get_otx_client()
    cache_stats = client.cache.stats

    return {
        "feeds": [
            {
                "name": "AlienVault OTX",
                "enabled": client.enabled,
                "status": "active" if client.enabled else "disabled",
                "cache_size": cache_stats["size"],
                "hit_rate": cache_stats["hit_rate"],
                "total_queries": client._total_queries,
                "total_errors": client._total_errors,
                "error_rate": round(
                    client._total_errors / max(client._total_queries, 1), 3
                ),
                "ttl_seconds": client.cache._ttl,
                "server": client.server,
            }
        ],
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
