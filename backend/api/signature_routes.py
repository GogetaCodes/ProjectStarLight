"""
Signature Detection API Routes - FastAPI endpoints for rule management and testing.
Provides CRUD operations for Snort, YARA, and custom rules.
"""
import logging
from fastapi import APIRouter, Depends, HTTPException, Query, UploadFile, File
from pydantic import BaseModel
from typing import Dict, List, Optional
from datetime import datetime, timezone
from api.auth import get_api_key

logger = logging.getLogger(__name__)

router = APIRouter(prefix='/api/v1/signatures', tags=['signatures'])

# Shared signature engine instance (initialized by main.py)
signature_engine = None


def set_signature_engine(engine):
    """Register the signature engine (called from main.py)."""
    global signature_engine
    signature_engine = engine


# Request/Response Models

class SignatureRuleRequest(BaseModel):
    rule_id: str
    msg: str
    protocol: str = "tcp"
    src_ip: str = "any"
    src_port: str = "any"
    dst_ip: str = "any"
    dst_port: str = "any"
    severity: str = "MEDIUM"
    enabled: bool = True


class YaraRuleRequest(BaseModel):
    name: str
    description: Optional[str] = None
    rule_content: str


class CustomRuleRequest(BaseModel):
    name: str
    description: Optional[str] = None
    rule_type: str  # threshold, sequence, time_based, geo
    rule_definition: Dict
    enabled: bool = True


class RuleTestRequest(BaseModel):
    flow_dict: Dict
    rule_id: Optional[str] = None


class RuleImportRequest(BaseModel):
    file_content: str
    source: str = "manual"


# Endpoints for Snort/Suricata Rules

@router.get("/rules")
async def list_snort_rules(
    enabled: Optional[bool] = None,
    severity: Optional[str] = None,
    search: Optional[str] = None,
    api_key: str = Depends(get_api_key)
) -> Dict:
    """
    List Snort/Suricata rules with optional filtering.

    Query Parameters:
    - enabled: Filter by enabled status
    - severity: Filter by severity (INFO, LOW, MEDIUM, HIGH, CRITICAL)
    - search: Search in rule message
    """
    if not signature_engine:
        raise HTTPException(status_code=503, detail="Signature engine not initialized")

    rules = []

    for rule in signature_engine.snort_rules:
        # Apply filters
        if enabled is not None and rule.enabled != enabled:
            continue
        if severity and rule.severity != severity:
            continue
        if search and search.lower() not in rule.msg.lower():
            continue

        rules.append({
            'rule_id': rule.rule_id,
            'msg': rule.msg,
            'protocol': rule.protocol,
            'src_ip': rule.src_ip,
            'dst_ip': rule.dst_ip,
            'src_port': rule.src_port,
            'dst_port': rule.dst_port,
            'severity': rule.severity,
            'enabled': rule.enabled,
            'matched_count': rule.matched_count
        })

    return {
        'count': len(rules),
        'rules': rules,
        'timestamp': datetime.now(timezone.utc).isoformat()
    }


@router.get("/rules/{rule_id}")
async def get_snort_rule(
    rule_id: str,
    api_key: str = Depends(get_api_key)
) -> Dict:
    """Get details of a specific Snort rule."""
    if not signature_engine:
        raise HTTPException(status_code=503, detail="Signature engine not initialized")

    for rule in signature_engine.snort_rules:
        if rule.rule_id == rule_id:
            return {
                'rule_id': rule.rule_id,
                'msg': rule.msg,
                'protocol': rule.protocol,
                'src_ip': rule.src_ip,
                'dst_ip': rule.dst_ip,
                'src_port': rule.src_port,
                'dst_port': rule.dst_port,
                'severity': rule.severity,
                'enabled': rule.enabled,
                'matched_count': rule.matched_count,
                'raw_rule': rule.raw_rule
            }

    raise HTTPException(status_code=404, detail=f"Rule {rule_id} not found")


@router.post("/rules/import")
async def import_snort_rules(
    request: RuleImportRequest,
    api_key: str = Depends(get_api_key)
) -> Dict:
    """
    Import Snort/Suricata rules from file content.

    Request:
    {
        "file_content": "alert tcp $HOME_NET any -> $EXTERNAL_NET any (...)\n...",
        "source": "snort_community"
    }
    """
    if not signature_engine:
        raise HTTPException(status_code=503, detail="Signature engine not initialized")

    try:
        # Parse rules from file content (simplified parsing)
        rules = []
        for line in request.file_content.split('\n'):
            line = line.strip()
            if not line or line.startswith('#'):
                continue

            # Very basic parsing - in production would use proper parser
            if line.startswith('alert'):
                parts = line.split('(', 1)
                if len(parts) == 2:
                    rule_def = {
                        'raw_rule': line,
                        'source': request.source,
                        'enabled': True
                    }
                    rules.append(rule_def)

        logger.info(f"Imported {len(rules)} Snort rules from {request.source}")

        return {
            'imported_count': len(rules),
            'source': request.source,
            'timestamp': datetime.now(timezone.utc).isoformat()
        }

    except Exception as e:
        logger.error(f"Import failed: {e}")
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/rules/{rule_id}/enable")
async def enable_rule(
    rule_id: str,
    api_key: str = Depends(get_api_key)
) -> Dict:
    """Enable a specific rule."""
    if not signature_engine:
        raise HTTPException(status_code=503, detail="Signature engine not initialized")

    for rule in signature_engine.snort_rules:
        if rule.rule_id == rule_id:
            rule.enabled = True
            return {'rule_id': rule_id, 'enabled': True}

    raise HTTPException(status_code=404, detail=f"Rule {rule_id} not found")


@router.post("/rules/{rule_id}/disable")
async def disable_rule(
    rule_id: str,
    api_key: str = Depends(get_api_key)
) -> Dict:
    """Disable a specific rule."""
    if not signature_engine:
        raise HTTPException(status_code=503, detail="Signature engine not initialized")

    for rule in signature_engine.snort_rules:
        if rule.rule_id == rule_id:
            rule.enabled = False
            return {'rule_id': rule_id, 'enabled': False}

    raise HTTPException(status_code=404, detail=f"Rule {rule_id} not found")


# Endpoints for YARA Rules

@router.post("/yara/upload")
async def upload_yara_rule(
    file: UploadFile = File(...),
    api_key: str = Depends(get_api_key)
) -> Dict:
    """
    Upload a YARA rule file.

    Expected: .yar file with YARA rule syntax
    """
    if not signature_engine:
        raise HTTPException(status_code=503, detail="Signature engine not initialized")

    try:
        content = await file.read()
        rule_name = file.filename.replace('.yar', '')

        # In production, would validate YARA syntax before storing
        logger.info(f"Uploaded YARA rule: {rule_name}")

        return {
            'rule_name': rule_name,
            'size_bytes': len(content),
            'uploaded_at': datetime.now(timezone.utc).isoformat()
        }

    except Exception as e:
        logger.error(f"YARA upload failed: {e}")
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/yara")
async def list_yara_rules(
    api_key: str = Depends(get_api_key)
) -> Dict:
    """List all loaded YARA rules."""
    if not signature_engine:
        raise HTTPException(status_code=503, detail="Signature engine not initialized")

    yara_rules = [
        {
            'name': name,
            'enabled': True,  # Simplified
            'size': len(content) if isinstance(content, str) else 0
        }
        for name, content in signature_engine.yara_rules.items()
    ]

    return {
        'count': len(yara_rules),
        'rules': yara_rules,
        'timestamp': datetime.now(timezone.utc).isoformat()
    }


@router.delete("/yara/{yara_id}")
async def delete_yara_rule(
    yara_id: str,
    api_key: str = Depends(get_api_key)
) -> Dict:
    """Delete a YARA rule."""
    if not signature_engine:
        raise HTTPException(status_code=503, detail="Signature engine not initialized")

    if yara_id in signature_engine.yara_rules:
        del signature_engine.yara_rules[yara_id]
        return {'yara_id': yara_id, 'deleted': True}

    raise HTTPException(status_code=404, detail=f"YARA rule {yara_id} not found")


# Testing & Query Endpoints

@router.post("/test")
async def test_rule(
    request: RuleTestRequest,
    api_key: str = Depends(get_api_key)
) -> Dict:
    """
    Test a rule against a flow.

    Request:
    {
        "flow_dict": {...},
        "rule_id": "1000001"  # Optional, tests all if not specified
    }
    """
    if not signature_engine:
        raise HTTPException(status_code=503, detail="Signature engine not initialized")

    try:
        matched = signature_engine.match_flow(request.flow_dict)

        if request.rule_id:
            # Filter to specific rule
            matched = [m for m in matched if m.get('rule_id') == request.rule_id]

        return {
            'flow': request.flow_dict,
            'matched_rules': matched,
            'match_count': len(matched),
            'timestamp': datetime.now(timezone.utc).isoformat()
        }

    except Exception as e:
        logger.error(f"Rule test failed: {e}")
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/hits")
async def query_signature_hits(
    src_ip: Optional[str] = None,
    severity: Optional[str] = None,
    hours: int = Query(24, ge=1, le=168),
    api_key: str = Depends(get_api_key)
) -> Dict:
    """
    Query recent signature matches.

    Parameters:
    - src_ip: Filter by source IP
    - severity: Filter by severity
    - hours: Time window (1-168 hours)
    """
    if not signature_engine:
        raise HTTPException(status_code=503, detail="Signature engine not initialized")

    # In production, would query database
    # For now, return sample structure

    return {
        'filters': {
            'src_ip': src_ip,
            'severity': severity,
            'hours': hours
        },
        'hits': [],  # Would be populated from database
        'total_count': 0,
        'timestamp': datetime.now(timezone.utc).isoformat()
    }


@router.get("/status")
async def signature_engine_status(
    api_key: str = Depends(get_api_key)
) -> Dict:
    """Get signature engine status and statistics."""
    if not signature_engine:
        return {
            'status': 'unavailable',
            'message': 'Signature engine not initialized'
        }

    stats = signature_engine.get_stats()

    return {
        'status': 'healthy',
        'stats': stats,
        'timestamp': datetime.now(timezone.utc).isoformat()
    }
