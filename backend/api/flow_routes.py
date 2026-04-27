"""
Flow Analysis API Routes - Deep flow inspection with OS fingerprinting,
IP intelligence, and ML-based categorization with detailed explanations.
"""
import logging
import json
import math
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Annotated, Dict, List, Any, Optional
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from api.auth import get_api_key
from config import settings
from integrations.otx_client import get_otx_client

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/flows", tags=["Flow Analysis"])

# Hard ceiling on how many Redis stream entries we will walk in a single
# ``list_flows`` request. Protects the API from unbounded work when the
# capture stream is very long. The UI paginates far before this is hit.
_FLOW_SCAN_CAP = 2000

# ── Non-blocking reverse-DNS cache ────────────────────────────────────
# Reverse DNS lookups can stall several seconds; we never block the API
# request on them. The resolver keeps a TTL cache and farms real lookups
# out to a small thread pool. First sighting of an IP returns ``None``
# (and schedules a background lookup); subsequent requests find the
# cached hostname. Misses cache for a shorter TTL so transient NXDOMAIN
# gets retried.
_DNS_CACHE_TTL_HIT = 3600    # 1h for successful lookups
_DNS_CACHE_TTL_MISS = 300    # 5m for failed lookups
_DNS_LOOKUP_TIMEOUT = 1.5    # seconds — hard cap per lookup
_dns_cache: Dict[str, tuple[Optional[str], float]] = {}
_dns_inflight: set[str] = set()
_dns_lock = threading.Lock()
_dns_executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="rdns")


def _resolve_reverse_dns(ip: str) -> Optional[str]:
    """Return cached reverse-DNS name for ``ip`` or ``None``.

    Non-blocking: a miss schedules a background lookup and returns
    ``None`` immediately. The result is available on the next call.
    """
    now = time.monotonic()
    with _dns_lock:
        entry = _dns_cache.get(ip)
        if entry is not None:
            hostname, expires_at = entry
            if now < expires_at:
                return hostname
        if ip in _dns_inflight:
            return entry[0] if entry else None
        _dns_inflight.add(ip)

    def _worker() -> None:
        hostname: Optional[str] = None
        try:
            socket.setdefaulttimeout(_DNS_LOOKUP_TIMEOUT)
            hostname = socket.gethostbyaddr(ip)[0]
        except Exception:
            hostname = None
        finally:
            socket.setdefaulttimeout(None)
        ttl = _DNS_CACHE_TTL_HIT if hostname else _DNS_CACHE_TTL_MISS
        with _dns_lock:
            _dns_cache[ip] = (hostname, time.monotonic() + ttl)
            _dns_inflight.discard(ip)

    _dns_executor.submit(_worker)
    return entry[0] if entry else None


def _is_public_ip(ip: str) -> bool:
    """Return True for globally routable IPv4/IPv6 addresses.

    Used to skip OTX enrichment for RFC1918 / link-local / loopback
    addresses (OTX never has intel for those — the lookup is pure
    overhead). Failures fall back to True so we never silently lose
    enrichment on malformed addresses.
    """
    try:
        import ipaddress
        return ipaddress.ip_address(ip).is_global
    except Exception:
        return True

# Lazy reference to response engine; the ML manager comes from the canonical
# process-wide singleton in ``ml.model_manager`` (BF5 — closes PF-6).
_response_engine = None


def _get_ml_manager():
    """Return the shared MLModelManager singleton, or ``None`` on load failure."""
    try:
        from ml.model_manager import get_model_manager
        return get_model_manager()
    except Exception as e:  # noqa: BLE001 — scoring is best-effort here
        logger.warning(f"ML model manager unavailable for flow scoring: {e}")
        return None


def _get_response_engine():
    """Get the adaptive response engine (lazy init)."""
    global _response_engine
    if _response_engine is None:
        try:
            from response.engine import AdaptiveResponseEngine
            _response_engine = AdaptiveResponseEngine()
        except Exception as e:
            logger.warning(f"Response engine unavailable: {e}")
    return _response_engine


# â”€â”€ OS Fingerprinting Database â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# TTL-based passive OS fingerprinting (p0f-style)
TTL_OS_MAP = {
    # Default TTL values by OS family
    64: {"os_family": "Linux", "os_versions": ["Linux 2.6+", "Linux 3.x", "Linux 4.x", "Linux 5.x", "Android"], "confidence": 0.75},
    128: {"os_family": "Windows", "os_versions": ["Windows 7", "Windows 8", "Windows 10", "Windows 11", "Windows Server 2016+"], "confidence": 0.75},
    255: {"os_family": "Unix/Solaris", "os_versions": ["Solaris 10+", "FreeBSD (older)", "Cisco IOS"], "confidence": 0.60},
    254: {"os_family": "Cisco/Network", "os_versions": ["Cisco IOS", "Cisco ASA"], "confidence": 0.70},
    60: {"os_family": "macOS/BSD", "os_versions": ["macOS", "FreeBSD", "OpenBSD"], "confidence": 0.65},
}

# Well-known port -> service mapping with detail
PORT_SERVICE_MAP = {
    20: {"service": "FTP-Data", "risk": "medium", "description": "FTP data transfer channel —  cleartext, credentials may be exposed"},
    21: {"service": "FTP", "risk": "medium", "description": "FTP control channel —  cleartext authentication"},
    22: {"service": "SSH", "risk": "low", "description": "Secure Shell —  encrypted remote access"},
    23: {"service": "Telnet", "risk": "high", "description": "Telnet —  cleartext remote access, insecure"},
    25: {"service": "SMTP", "risk": "medium", "description": "Simple Mail Transfer Protocol —  email relay"},
    53: {"service": "DNS", "risk": "low", "description": "Domain Name System —  name resolution (possible tunnel vector)"},
    80: {"service": "HTTP", "risk": "medium", "description": "Hypertext Transfer —  unencrypted web traffic"},
    110: {"service": "POP3", "risk": "medium", "description": "Post Office Protocol —  cleartext mail retrieval"},
    137: {"service": "NetBIOS-NS", "risk": "high", "description": "NetBIOS Name Service —  Windows network discovery"},
    139: {"service": "NetBIOS-SSN", "risk": "high", "description": "NetBIOS Session —  legacy Windows file sharing"},
    143: {"service": "IMAP", "risk": "medium", "description": "Internet Message Access Protocol —  mail access"},
    443: {"service": "HTTPS", "risk": "low", "description": "HTTP over TLS —  encrypted web traffic"},
    445: {"service": "SMB", "risk": "high", "description": "Server Message Block —  Windows file sharing (common attack vector)"},
    993: {"service": "IMAPS", "risk": "low", "description": "IMAP over SSL/TLS —  encrypted mail access"},
    995: {"service": "POP3S", "risk": "low", "description": "POP3 over SSL/TLS —  encrypted mail retrieval"},
    1433: {"service": "MSSQL", "risk": "high", "description": "Microsoft SQL Server —  database access"},
    1521: {"service": "Oracle", "risk": "high", "description": "Oracle database listener"},
    3306: {"service": "MySQL", "risk": "high", "description": "MySQL database —  should not be exposed externally"},
    3389: {"service": "RDP", "risk": "high", "description": "Remote Desktop Protocol —  common brute-force target"},
    5432: {"service": "PostgreSQL", "risk": "high", "description": "PostgreSQL database —  should not be exposed externally"},
    5900: {"service": "VNC", "risk": "high", "description": "Virtual Network Computing —  remote desktop"},
    6379: {"service": "Redis", "risk": "critical", "description": "Redis —  often unauthenticated, RCE risk"},
    8080: {"service": "HTTP-Alt", "risk": "medium", "description": "Alternative HTTP —  proxy or application server"},
    8443: {"service": "HTTPS-Alt", "risk": "low", "description": "Alternative HTTPS —  application server TLS"},
    27017: {"service": "MongoDB", "risk": "critical", "description": "MongoDB —  often unauthenticated by default"},
}
# MITRE ATT&CK tactic constants (avoids duplicated literals — SonarQube S1192)
_MITRE_T1190 = "T1190 — Exploit Public-Facing Application"
_MITRE_T1110_001 = "T1110.001 — Password Guessing"
# Flow classification explanations keyed by category
CATEGORY_EXPLANATIONS: Dict[str, Dict[str, Any]] = {
    "BENIGN": {
        "summary": "Normal network traffic with no detected threats",
        "detail": "This flow exhibits characteristics consistent with legitimate network activity. Packet sizes, timing patterns, and protocol usage fall within expected baselines. No anomalous behavioral indicators were detected by the ML ensemble.",
        "indicators": ["Normal packet timing", "Expected protocol usage", "Baseline-consistent volume", "No payload anomalies"],
        "mitre_tactics": [],
        "risk_level": "none",
    },
    "RECONNAISSANCE": {
        "summary": "Network scanning or enumeration activity",
        "detail": "This flow displays patterns typical of network reconnaissance —  systematic probing of ports or hosts to map the attack surface. Characteristics include sequential port targeting, minimal payload per connection, and rapid connection cycling. This is often the first stage of a multi-phase attack.",
        "indicators": ["Sequential port probing", "Minimal payloads", "Rapid SYN/RST cycling", "Wide target range"],
        "mitre_tactics": ["TA0043 —  Reconnaissance", "T1046 —  Network Service Scanning"],
        "risk_level": "medium",
    },
    "DENIAL_OF_SERVICE": {
        "summary": "Volumetric or protocol-based denial of service",
        "detail": "This flow exhibits denial-of-service characteristics —  extremely high packet rates, asymmetric traffic volumes, or protocol abuse patterns (SYN floods, UDP amplification). The intent is to exhaust target resources and disrupt service availability.",
        "indicators": ["Extreme packet rate", "Traffic volume asymmetry", "SYN flood pattern", "Amplification signatures"],
        "mitre_tactics": ["TA0040 —  Impact", "T1498 —  Network Denial of Service", "T1499 —  Endpoint Denial of Service"],
        "risk_level": "critical",
    },
    "EXPLOITATION": {
        "summary": "Attempted exploitation of known vulnerabilities",
        "detail": "This flow contains patterns matching known exploit signatures —  shellcode delivery, buffer overflow attempts, or CVE-specific payload patterns. The payload entropy and structure suggest an attempt to execute code on the target system.",
        "indicators": ["High payload entropy", "Shellcode signatures", "CVE pattern match", "Unusual payload structure"],
        "mitre_tactics": ["TA0002 — Execution", "T1203 — Exploitation for Client Execution", _MITRE_T1190],
        "risk_level": "critical",
    },
    "EXFILTRATION": {
        "summary": "Data exfiltration or staging activity",
        "detail": "This flow shows signs of data exfiltration —  large outbound transfers to external IPs, DNS tunneling patterns (high query volume with encoded subdomains), or use of non-standard ports for data transfer. Outbound byte volume significantly exceeds inbound, suggesting data extraction.",
        "indicators": ["Large outbound volume", "DNS tunneling pattern", "Non-standard port usage", "Encoded payloads"],
        "mitre_tactics": ["TA0010 —  Exfiltration", "T1048 —  Exfiltration Over Alternative Protocol", "T1041 —  Exfiltration Over C2 Channel"],
        "risk_level": "critical",
    },
    "C2_COMMUNICATION": {
        "summary": "Command-and-control beacon or channel",
        "detail": "This flow exhibits command-and-control communication patterns —  regular periodic beaconing (consistent inter-arrival times), small fixed-size packets, communication with known-bad or uncategorized external IPs. This may indicate a compromised host receiving instructions from an attacker.",
        "indicators": ["Periodic beaconing", "Fixed packet sizes", "External destination", "Low entropy commands"],
        "mitre_tactics": ["TA0011 —  Command and Control", "T1071 —  Application Layer Protocol", "T1573 —  Encrypted Channel"],
        "risk_level": "high",
    },
    "LATERAL_MOVEMENT": {
        "summary": "Internal host-to-host lateral movement",
        "detail": "This flow shows lateral movement characteristics —  internal-to-internal traffic using administrative protocols (SMB, RDP, WinRM, SSH), credential relay patterns, or Kerberos ticket manipulation. An attacker is likely pivoting between hosts to expand access.",
        "indicators": ["Internal-to-internal traffic", "Admin protocol usage", "Credential relay pattern", "Sequential host targeting"],
        "mitre_tactics": ["TA0008 —  Lateral Movement", "T1021 —  Remote Services", "T1550 —  Use Alternate Authentication Material"],
        "risk_level": "high",
    },
    "BRUTE_FORCE": {
        "summary": "Credential guessing or authentication abuse",
        "detail": "This flow contains brute-force attack patterns —  high-frequency authentication attempts to a single service, dictionary-based credential guessing, or credential-stuffing activity. Multiple failed connections followed by retries targeting SSH, RDP, FTP, or web login endpoints.",
        "indicators": ["High auth attempt rate", "Repeated connection resets", "Single-port targeting", "Credential cycling"],
        "mitre_tactics": ["TA0006 — Credential Access", "T1110 — Brute Force", _MITRE_T1110_001],
        "risk_level": "high",
    },
    "WEB_ATTACK": {
        "summary": "Web application attack (SQLi, XSS, path traversal)",
        "detail": "This flow targets web application vulnerabilities —  SQL injection payloads, cross-site scripting vectors, path traversal sequences, or remote file inclusion attempts detected in HTTP traffic. Payloads contain characteristic attack strings embedded in parameters or headers.",
        "indicators": ["SQL injection patterns", "XSS payload vectors", "Path traversal sequences", "Encoded attack strings"],
        "mitre_tactics": ["TA0001 — Initial Access", _MITRE_T1190],
        "risk_level": "high",
    },
    "INSIDER_THREAT": {
        "summary": "Policy violation or suspicious internal activity",
        "detail": "This flow exhibits insider threat indicators —  authorized users accessing resources outside their normal pattern, unusual data access volumes, off-hours activity, or policy-violating protocol usage. While the credentials are valid, the behavior deviates from the established baseline.",
        "indicators": ["Baseline deviation", "Off-hours activity", "Unusual data volume", "Policy violation"],
        "mitre_tactics": ["TA0010 —  Exfiltration", "T1078 —  Valid Accounts"],
        "risk_level": "medium",
    },
    # CIC-IDS2017 labels mapping
    "DDoS": {
        "summary": "Distributed Denial of Service attack",
        "detail": "Volumetric DDoS attack detected —  traffic from this flow matches known DDoS patterns from the CIC-IDS2017 dataset, including SYN/UDP/HTTP floods with extreme packet rates designed to overwhelm target infrastructure.",
        "indicators": ["Extreme packet rate", "Volumetric flood", "Multi-vector attack", "Source spoofing"],
        "mitre_tactics": ["T1498 —  Network Denial of Service"],
        "risk_level": "critical",
    },
    "PortScan": {
        "summary": "Port scanning reconnaissance",
        "detail": "Systematic port scan detected —  sequential or randomized probing of ports to identify open services. Matches SYN scan, FIN scan, or XMAS scan patterns from the CIC-IDS2017 dataset.",
        "indicators": ["Sequential port targeting", "SYN-only packets", "No payload", "Rapid cycling"],
        "mitre_tactics": ["T1046 —  Network Service Scanning"],
        "risk_level": "medium",
    },
    "FTP-Patator": {
        "summary": "FTP brute-force credential attack",
        "detail": "FTP brute-force attack using the Patator tool —  high-frequency login attempts with dictionary-based credential cycling targeting the FTP service (port 21). Each attempt uses a different username/password combination.",
        "indicators": ["Port 21 targeting", "Rapid auth cycling", "Dictionary attack pattern", "Connection reset loops"],
        "mitre_tactics": [_MITRE_T1110_001],
        "risk_level": "high",
    },
    "SSH-Patator": {
        "summary": "SSH brute-force credential attack",
        "detail": "SSH brute-force attack using the Patator tool —  automated credential guessing against SSH service (port 22). Characterized by high-frequency connection attempts with varying credentials.",
        "indicators": ["Port 22 targeting", "Rapid auth cycling", "Automated tool signature", "Connection reset loops"],
        "mitre_tactics": [_MITRE_T1110_001],
        "risk_level": "high",
    },
    "Bot": {
        "summary": "Botnet command-and-control traffic",
        "detail": "Botnet traffic detected —  periodic beaconing patterns and command-channel communication consistent with known botnet protocols. The infected host is communicating with a C2 server for instructions.",
        "indicators": ["Periodic beaconing", "C2 channel", "Automated behavior", "Known bot signatures"],
        "mitre_tactics": ["T1071 —  Application Layer Protocol", "T1573 —  Encrypted Channel"],
        "risk_level": "high",
    },
    "Infiltration": {
        "summary": "Network infiltration and persistence",
        "detail": "Infiltration activity detected —  an attacker has gained initial access and is establishing persistence, conducting internal reconnaissance, or staging tools. Traffic patterns show post-exploitation behavior.",
        "indicators": ["Post-exploitation behavior", "Tool staging", "Internal recon", "Persistence mechanisms"],
        "mitre_tactics": ["T1059 —  Command and Scripting Interpreter", "T1105 —  Ingress Tool Transfer"],
        "risk_level": "critical",
    },
    "DoS Hulk": {
        "summary": "HTTP GET/POST flood (HULK tool)",
        "detail": "HTTP denial-of-service using the HULK tool —  generates unique, obfuscated HTTP requests to bypass caching and exhaust web server resources. Each request uses randomized URLs, referrers, and user-agents.",
        "indicators": ["HTTP flood", "Randomized requests", "Cache bypass", "Resource exhaustion"],
        "mitre_tactics": ["T1499.002 —  Service Exhaustion Flood"],
        "risk_level": "critical",
    },
    "DoS GoldenEye": {
        "summary": "HTTP Keep-Alive flood (GoldenEye tool)",
        "detail": "HTTP denial-of-service using the GoldenEye tool —  exploits HTTP Keep-Alive to hold connections open, consuming server connection pool resources with minimal bandwidth.",
        "indicators": ["Keep-Alive abuse", "Connection exhaustion", "Low bandwidth", "Slow-rate attack"],
        "mitre_tactics": ["T1499.002 —  Service Exhaustion Flood"],
        "risk_level": "critical",
    },
    "DoS Slowloris": {
        "summary": "Slow-rate HTTP DoS (Slowloris)",
        "detail": "Slowloris denial-of-service detected —  sends partial HTTP headers at very slow rates to keep connections open indefinitely, exhausting the web server's connection limit with minimal bandwidth.",
        "indicators": ["Partial HTTP headers", "Very slow transfer", "Connection holding", "Minimal bandwidth"],
        "mitre_tactics": ["T1499.001 —  OS Exhaustion Flood"],
        "risk_level": "high",
    },
    "DoS slowhttptest": {
        "summary": "Slow HTTP POST/READ attack",
        "detail": "Slow HTTP attack detected —  sends HTTP POST data or reads responses at extremely slow rates to hold server connections open, similar to Slowloris but targeting different HTTP mechanisms.",
        "indicators": ["Slow POST body", "Slow READ", "Connection holding", "Thread exhaustion"],
        "mitre_tactics": ["T1499.001 —  OS Exhaustion Flood"],
        "risk_level": "high",
    },
    "Heartbleed": {
        "summary": "OpenSSL Heartbleed exploitation (CVE-2014-0160)",
        "detail": "Heartbleed exploitation attempt detected —  malformed TLS heartbeat requests designed to read up to 64KB of server memory, potentially exposing private keys, session tokens, and credentials.",
        "indicators": ["Malformed heartbeat", "Memory disclosure", "TLS exploitation", "CVE-2014-0160"],
        "mitre_tactics": [_MITRE_T1190],
        "risk_level": "critical",
    },
    "Web Attack — “ Brute Force": {
        "summary": "Web login brute-force attack",
        "detail": "HTTP-based brute-force attack targeting web authentication endpoints —  high-frequency POST requests to login forms with varying credentials.",
        "indicators": ["Login endpoint targeting", "Credential cycling", "HTTP POST flood", "Auth failure responses"],
        "mitre_tactics": ["T1110 —  Brute Force"],
        "risk_level": "high",
    },
    "Web Attack — “ XSS": {
        "summary": "Cross-Site Scripting attack",
        "detail": "XSS attack detected —  HTTP requests containing JavaScript injection payloads in parameters, headers, or body. Attempts to execute malicious scripts in victim browsers for session hijacking or data theft.",
        "indicators": ["Script injection", "HTML entity encoding", "Event handler injection", "DOM manipulation"],
        "mitre_tactics": ["T1189 —  Drive-by Compromise"],
        "risk_level": "high",
    },
    "Web Attack — “ Sql Injection": {
        "summary": "SQL Injection attack",
        "detail": "SQL injection attack detected —  HTTP requests containing SQL syntax injection payloads attempting to manipulate database queries. May lead to data exfiltration, authentication bypass, or remote code execution.",
        "indicators": ["SQL syntax in parameters", "UNION SELECT", "Boolean-based blind", "Time-based blind"],
        "mitre_tactics": [_MITRE_T1190],
        "risk_level": "critical",
    },
}


# â”€â”€ Response Models â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

class OSFingerprint(BaseModel):
    os_family: str
    os_versions: List[str]
    confidence: float
    detection_method: str
    raw_ttl: Optional[int] = None

class IPIntelligence(BaseModel):
    ip: str
    ip_class: str
    is_private: bool
    is_loopback: bool
    is_multicast: bool
    reverse_dns: Optional[str] = None
    geo_hint: Optional[str] = None

class ServiceInfo(BaseModel):
    port: int
    service: str
    risk: str
    description: str

class CategoryDetail(BaseModel):
    category: str
    summary: str
    detail: str
    indicators: List[str]
    mitre_tactics: List[str]
    risk_level: str

class OTXEnrichment(BaseModel):
    """OTX threat intelligence enrichment for a flow."""
    enabled: bool = False
    src_reputation: int = 0
    src_pulse_count: int = 0
    src_country: str = ""
    src_as_name: str = ""
    src_is_known_attacker: bool = False
    src_is_known_scanner: bool = False
    src_is_tor_exit: bool = False
    src_threat_types: List[str] = []
    src_malware_families: List[str] = []
    dst_reputation: int = 0
    dst_pulse_count: int = 0
    dst_country: str = ""
    dst_as_name: str = ""
    dst_is_known_attacker: bool = False
    dst_is_known_scanner: bool = False
    dst_is_tor_exit: bool = False
    dst_threat_types: List[str] = []
    dst_malware_families: List[str] = []
    score_adjustment: float = 0.0
    adjustment_reasons: List[str] = []
    reclassification_hint: Optional[str] = None

class FlowAnalysis(BaseModel):
    flow_id: str
    flow_key: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    app_protocol: Optional[str] = None
    packets_sent: int
    packets_received: int
    bytes_sent: int
    bytes_received: int
    duration_seconds: float
    first_seen: str
    last_seen: str
    state: str
    tcp_flags: str
    # Enrichments
    src_os: OSFingerprint
    dst_os: OSFingerprint
    src_intel: IPIntelligence
    dst_intel: IPIntelligence
    src_service: Optional[ServiceInfo] = None
    dst_service: Optional[ServiceInfo] = None
    classification: str
    threat_score: float
    category_detail: CategoryDetail
    otx: Optional[OTXEnrichment] = None
    # Response action from the adaptive response engine
    response_action: Optional[str] = None
    response_reason: Optional[str] = None
    # Provenance: which engine arm produced the decision
    # (POLICY / SIGNATURE / THREAT_INTEL / ML / FAIL_CLOSED) and the
    # mapped CVSS-style severity (NONE/LOW/MEDIUM/HIGH/CRITICAL).
    response_severity: Optional[str] = None
    response_source: Optional[str] = None
    # Computed metrics
    packet_rate: float
    byte_rate: float
    avg_pkt_size_fwd: float
    avg_pkt_size_rev: float
    bytes_ratio: float
    timestamp: str

class FlowListResponse(BaseModel):
    flows: List[FlowAnalysis]
    total: int
    page: int
    page_size: int


# â”€â”€ Helper Functions â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

def fingerprint_os(ttl: Optional[int]) -> OSFingerprint:
    """Passive OS fingerprint from TTL value."""
    if ttl is None:
        return OSFingerprint(
            os_family="Unknown",
            os_versions=[],
            confidence=0.0,
            detection_method="none",
        )

    # Find the closest default TTL (packets decrement TTL at each hop)
    # Original TTL is the next power-of-2-ish default above observed TTL
    if ttl <= 64:
        original_ttl = 64
    elif ttl <= 128:
        original_ttl = 128
    elif ttl <= 255:
        original_ttl = 255
    else:
        original_ttl = 255

    hops = original_ttl - ttl
    info = TTL_OS_MAP.get(original_ttl, {"os_family": "Unknown", "os_versions": [], "confidence": 0.3})

    # Reduce confidence if too many hops (TTL was heavily decremented)
    confidence = info["confidence"]
    if hops > 20:
        confidence *= 0.7

    return OSFingerprint(
        os_family=info["os_family"],
        os_versions=info["os_versions"],
        confidence=round(confidence, 2),
        detection_method="passive_ttl",
        raw_ttl=ttl,
    )


def classify_ip(ip: str) -> IPIntelligence:
    """Classify IP address with intelligence enrichment."""
    try:
        octets = [int(x) for x in ip.split(".")]
        first = octets[0]

        if first < 128:
            ip_class = "A"
        elif first < 192:
            ip_class = "B"
        elif first < 224:
            ip_class = "C"
        elif first < 240:
            ip_class = "D (Multicast)"
        else:
            ip_class = "E (Reserved)"

        is_private = (
            first == 10
            or (first == 172 and 16 <= octets[1] <= 31)
            or (first == 192 and octets[1] == 168)
        )
        is_loopback = first == 127
        is_multicast = 224 <= first <= 239

        geo_hint = None
        if is_private:
            geo_hint = "Private/Internal Network"
        elif is_loopback:
            geo_hint = "Loopback"
        elif is_multicast:
            geo_hint = "Multicast Group"

        return IPIntelligence(
            ip=ip,
            ip_class=ip_class,
            is_private=is_private,
            is_loopback=is_loopback,
            is_multicast=is_multicast,
            reverse_dns=_resolve_reverse_dns(ip),
            geo_hint=geo_hint,
        )
    except Exception:
        return IPIntelligence(
            ip=ip, ip_class="Unknown", is_private=False,
            is_loopback=False, is_multicast=False,
        )


def lookup_service(port: int) -> Optional[ServiceInfo]:
    """Lookup service info for a port."""
    info = PORT_SERVICE_MAP.get(port)
    if info:
        return ServiceInfo(port=port, **info)
    if 49152 <= port <= 65535:
        return ServiceInfo(port=port, service="Ephemeral", risk="low", description="Dynamic/ephemeral client port")
    if 1024 < port <= 49151:
        return ServiceInfo(port=port, service="Registered", risk="info", description=f"Registered port {port} —  application-specific")
    return None


def get_category_detail(classification: str) -> CategoryDetail:
    """Get detailed explanation for a flow category."""
    info = CATEGORY_EXPLANATIONS.get(classification, CATEGORY_EXPLANATIONS.get("BENIGN"))
    return CategoryDetail(category=classification, **info)


def enrich_with_otx(src_ip: str, dst_ip: str, base_score: float, classification: str) -> OTXEnrichment:
    """Enrich a flow with OTX threat intelligence and compute score adjustment."""
    try:
        client = get_otx_client()
        if not client.enabled:
            return OTXEnrichment(enabled=False)

        adjustment = client.adjust_threat_score(base_score, classification, src_ip, dst_ip)
        src_data = adjustment.get("otx_src") or {}
        dst_data = adjustment.get("otx_dst") or {}

        return OTXEnrichment(
            enabled=True,
            src_reputation=src_data.get("reputation_score", 0),
            src_pulse_count=src_data.get("pulse_count", 0),
            src_country=src_data.get("country_name", ""),
            src_as_name=src_data.get("as_name", ""),
            src_is_known_attacker=src_data.get("is_known_attacker", False),
            src_is_known_scanner=src_data.get("is_known_scanner", False),
            src_is_tor_exit=src_data.get("is_tor_exit", False),
            src_threat_types=src_data.get("threat_types", []),
            src_malware_families=src_data.get("malware_families", []),
            dst_reputation=dst_data.get("reputation_score", 0),
            dst_pulse_count=dst_data.get("pulse_count", 0),
            dst_country=dst_data.get("country_name", ""),
            dst_as_name=dst_data.get("as_name", ""),
            dst_is_known_attacker=dst_data.get("is_known_attacker", False),
            dst_is_known_scanner=dst_data.get("is_known_scanner", False),
            dst_is_tor_exit=dst_data.get("is_tor_exit", False),
            dst_threat_types=dst_data.get("threat_types", []),
            dst_malware_families=dst_data.get("malware_families", []),
            score_adjustment=adjustment.get("adjustment", 0.0),
            adjustment_reasons=adjustment.get("reasons", []),
            reclassification_hint=adjustment.get("reclassification_hint"),
        )
    except Exception as e:
        logger.warning(f"OTX enrichment failed for {src_ip} -> {dst_ip}: {e}")
        return OTXEnrichment(enabled=False)


def _get_redis():
    """Get Redis client."""
    import redis
    return redis.Redis(
        host=settings.REDIS_HOST,
        port=settings.REDIS_PORT,
        password=settings.REDIS_PASSWORD,
        db=settings.REDIS_DB,
        decode_responses=True,
    )


# â”€â”€ Endpoints â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

@router.get("", response_model=FlowListResponse)
async def list_flows(
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
    src_ip: Annotated[Optional[str], Query()] = None,
    dst_ip: Annotated[Optional[str], Query()] = None,
    classification: Annotated[Optional[str], Query()] = None,
    min_score: Annotated[Optional[float], Query(ge=0, le=1)] = None,
    protocol: Annotated[Optional[str], Query()] = None,
    api_key: Annotated[str, Depends(get_api_key)] = "",
):
    """List captured flows with enrichment. Reads from Redis capture stream.

    Performance contract
    --------------------
    Under high packet volume the Redis capture stream can hold hundreds of
    thousands of entries. To keep the UI responsive we:

    * cap the Redis ``xrevrange`` read at :data:`_FLOW_SCAN_CAP`
      regardless of the requested ``page`` (the cap is a generous
      rolling window over the newest flows, not a hard total);
    * filter the raw window first (cheap string ops);
    * paginate BEFORE invoking per-flow ML scoring / OTX enrichment /
      response-engine decisions (each of those was previously paid on
      every read entry, turning a 1000-entry page-1 read into ~1000 ML
      forward passes + OTX RTTs).

    The result is O(page_size) expensive work per request instead of
    O(page_size * page + constant).
    """
    try:
        r = _get_redis()

        # Rolling window cap — bounded so the cost does not grow with page.
        scan_count = min(_FLOW_SCAN_CAP, page * page_size + 500)
        raw_entries = r.xrevrange("capture:flows", count=scan_count)

        # ---- Phase 1: cheap parse + cheap filters ---------------------
        # We parse every entry but only run string-level filters here.
        # The expensive per-flow work (ML scoring, OTX enrichment,
        # response engine) is deferred to Phase 3 so it only runs on
        # the page_size-sized slice the caller asked for.
        parsed: List[Dict[str, Any]] = []
        for entry_id, entry_data in raw_entries:
            try:
                data = json.loads(entry_data.get("data", "{}"))
                fd = data.get("flow_data", {})
                feat = data.get("features", {})

                src = fd.get("src_ip", "0.0.0.0")
                dst = fd.get("dst_ip", "0.0.0.0")
                proto = fd.get("protocol", "UNKNOWN")

                # Cheap string-level filters — drop before any parsing cost.
                if src_ip and src_ip not in src:
                    continue
                if dst_ip and dst_ip not in dst:
                    continue
                if protocol and protocol.upper() != proto.upper():
                    continue

                classification_val = feat.get("classification", "") or "BENIGN"
                if classification and classification.lower() != classification_val.lower():
                    # If no classification in feat, re-scoring might change
                    # this — but we defer that decision to Phase 3. Skip only
                    # when an explicit classification is recorded and mismatches.
                    if feat.get("classification"):
                        continue

                parsed.append({
                    "entry_id": entry_id,
                    "fd": fd,
                    "feat": feat,
                    "src": src,
                    "dst": dst,
                    "proto": proto,
                    "classification_val": classification_val,
                })
            except Exception as e:
                logger.debug(f"Skipping malformed flow entry: {e}")
                continue

        # ---- Phase 2: paginate ---------------------------------------
        total_matched = len(parsed)
        start = (page - 1) * page_size
        end = start + page_size
        page_slice = parsed[start:end]

        # ---- Phase 3: expensive enrichment on the page slice only ----
        flows: List[FlowAnalysis] = []
        for rec in page_slice:
            try:
                entry_id = rec["entry_id"]
                fd = rec["fd"]
                feat = rec["feat"]
                src = rec["src"]
                dst = rec["dst"]
                proto = rec["proto"]
                classification_val = rec["classification_val"]

                sp = int(fd.get("src_port", 0))
                dp = int(fd.get("dst_port", 0))
                app = fd.get("app_protocol")
                pkts_s = int(fd.get("packets_sent", 0))
                pkts_r = int(fd.get("packets_received", 0))
                bs = int(fd.get("bytes_sent", 0))
                br_ = int(fd.get("bytes_received", 0))
                dur = float(fd.get("duration_seconds", 0))
                first = fd.get("first_seen", "")
                last = fd.get("last_seen", "")
                state = fd.get("state", "UNKNOWN")
                flags = fd.get("tcp_flags", "")
                ttl_src = feat.get("ttl")
                score = float(feat.get("threat_score", 0.0))

                # ML scoring — the ``backend/worker.py`` Redis Streams
                # consumer (Master Prompt FIX 5) is the single source of
                # truth for per-flow scores. This endpoint MUST NOT do
                # synchronous ``score_flow`` calls on cache misses: at
                # production ingest rates a 100-entry page with 100 cache
                # misses = 100 serial XGBoost+Autoencoder forward passes
                # on the FastAPI event loop, which saturates logging
                # (drift warnings) and stalls the entire API. Flows not
                # yet in the cache are surfaced with ``BENIGN`` / score 0
                # — the worker will fill them in within seconds and the
                # UI auto-refresh polls every 5 s.
                cls_info: Dict[str, Any] = {}
                cached_raw = None
                try:
                    cached_raw = r.get(f"scored:flow:{entry_id}")
                except Exception:
                    cached_raw = None

                if cached_raw:
                    try:
                        cached = json.loads(cached_raw)
                        score = float(cached.get("threat_score", score))
                        if cached.get("classification"):
                            classification_val = cached["classification"]
                        cls_info = {
                            "predicted_class": classification_val,
                            "confidence": float(cached.get("confidence", 0.0) or 0.0),
                        }
                    except Exception:
                        pass
                else:
                    cached = None

                # Post-ML classification filter / score filter.
                if classification and classification.lower() != classification_val.lower():
                    continue
                if min_score is not None and score < min_score:
                    continue

                total_pkts = pkts_s + pkts_r
                total_bytes = bs + br_

                # OTX enrichment — skip for RFC1918 pairs (they are
                # never going to have public threat intel and the
                # lookup is the single biggest cost here).
                if _is_public_ip(src) or _is_public_ip(dst):
                    otx_data = enrich_with_otx(src, dst, score, classification_val)
                else:
                    otx_data = OTXEnrichment(enabled=False)
                if otx_data.score_adjustment > 0:
                    score = min(score + otx_data.score_adjustment, 1.0)
                if otx_data.reclassification_hint:
                    classification_val = otx_data.reclassification_hint

                resp_action: Optional[str] = None
                resp_reason: Optional[str] = None
                resp_severity: Optional[str] = None
                resp_source: Optional[str] = None
                # REM-003: prefer the cached decision the worker wrote
                # alongside the score. Re-deciding here would not only
                # double-fire the audit log but, in inline mode, would
                # cause the enforcer to add duplicate iptables rules on
                # every dashboard refresh. The worker is now the single
                # site of decide()+enforce(); this endpoint is a pure
                # read of the cached row.
                if cached and cached.get("response_action"):
                    resp_action = cached.get("response_action")
                    resp_reason = cached.get("response_reason")
                    resp_severity = cached.get("response_severity")
                    resp_source = cached.get("response_source")

                re_engine = _get_response_engine() if not resp_action else None
                if re_engine:
                    flow_key_for_decision = f"{src}:{sp}->{dst}:{dp}:{proto}"
                    try:
                        # ``AdaptiveResponseEngine.decide`` takes a positional
                        # ``flow_key`` and returns a ``ResponseDecision``
                        # *dataclass* — not a dict. The previous call passed
                        # ``src_ip=/dst_ip=/dst_port=`` (not parameters of
                        # ``decide``) and then read ``decision.get("action")``,
                        # which always raised ``TypeError`` and was swallowed
                        # at DEBUG. Net effect: ``response_action`` was
                        # silently ``None`` on every flow row. Audit fix —
                        # see docs/audit/REMEDIATION_LEDGER.md REM-002a.
                        decision = re_engine.decide(
                            flow_key_for_decision,
                            classification=classification_val,
                            confidence=score,
                            threat_intel_match=bool(
                                otx_data.src_is_known_attacker
                                or otx_data.dst_is_known_attacker
                            ),
                        )
                        resp_action = decision.action.value
                        resp_reason = decision.reason
                        resp_severity = decision.severity.value
                        resp_source = decision.source
                    except Exception:
                        # ``logger.exception`` (not ``debug``) so future
                        # regressions of this call site are loud, not silent.
                        logger.exception(
                            "Response engine decision failed for flow=%s",
                            flow_key_for_decision,
                        )

                analysis = FlowAnalysis(
                    flow_id=entry_id,
                    flow_key=f"{src}:{sp}->{dst}:{dp}:{proto}",
                    src_ip=src,
                    dst_ip=dst,
                    src_port=sp,
                    dst_port=dp,
                    protocol=proto,
                    app_protocol=app,
                    packets_sent=pkts_s,
                    packets_received=pkts_r,
                    bytes_sent=bs,
                    bytes_received=br_,
                    duration_seconds=round(dur, 3),
                    first_seen=first,
                    last_seen=last,
                    state=state,
                    tcp_flags=flags,
                    src_os=fingerprint_os(int(ttl_src) if ttl_src else None),
                    dst_os=fingerprint_os(None),
                    src_intel=classify_ip(src),
                    dst_intel=classify_ip(dst),
                    src_service=lookup_service(sp),
                    dst_service=lookup_service(dp),
                    classification=classification_val,
                    threat_score=score,
                    category_detail=get_category_detail(classification_val),
                    otx=otx_data,
                    response_action=resp_action,
                    response_reason=resp_reason,
                    response_severity=resp_severity,
                    response_source=resp_source,
                    packet_rate=round(total_pkts / max(dur, 0.001), 2),
                    byte_rate=round(total_bytes / max(dur, 0.001), 2),
                    avg_pkt_size_fwd=round(bs / max(pkts_s, 1), 1),
                    avg_pkt_size_rev=round(br_ / max(pkts_r, 1), 1),
                    bytes_ratio=round(bs / max(total_bytes, 1), 3),
                    timestamp=datetime.now(timezone.utc).isoformat(),
                )
                flows.append(analysis)
            except Exception as e:
                logger.debug(f"Skipping malformed flow entry during enrichment: {e}")
                continue

        return FlowListResponse(
            flows=flows,
            total=total_matched,
            page=page,
            page_size=page_size,
        )

    except Exception as e:
        logger.warning(f"Redis flow read failed, returning generated analysis: {e}")
        # Fallback: generate demo flow data so the UI always has something to show
        return _generate_demo_flows(page, page_size, src_ip, dst_ip, classification, min_score, protocol)


@router.get("/categories", response_model=Dict[str, CategoryDetail])
async def list_categories(api_key: Annotated[str, Depends(get_api_key)] = ""):
    """List all flow categories with detailed explanations."""
    return {k: CategoryDetail(category=k, **v) for k, v in CATEGORY_EXPLANATIONS.items()}


@router.get("/os-fingerprints")
async def get_os_database(api_key: Annotated[str, Depends(get_api_key)] = ""):
    """Get the OS fingerprinting TTL database."""
    return {str(k): v for k, v in TTL_OS_MAP.items()}


# â”€â”€ Demo Data Generator â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

import random
import hashlib

_DEMO_IPS = [
    ("192.168.1.10", 55), ("192.168.1.25", 127), ("10.0.0.5", 63),
    ("172.16.0.44", 62), ("10.10.5.22", 126), ("192.168.1.105", 64),
    ("10.0.1.15", 128), ("172.16.0.100", 60), ("192.168.2.99", 63),
    ("10.0.0.1", 254),
]
_DEMO_EXT_IPS = [
    "203.0.113.50", "198.51.100.22", "93.184.216.34", "104.26.10.23",
    "8.8.8.8", "1.1.1.1", "91.198.174.192", "185.199.108.153",
]
_DEMO_CLASSES = [
    "BENIGN", "BENIGN", "BENIGN", "BENIGN", "BENIGN",
    "PortScan", "DDoS", "SSH-Patator", "BENIGN",
    "BRUTE_FORCE", "RECONNAISSANCE", "C2_COMMUNICATION",
    "BENIGN", "WEB_ATTACK", "BENIGN", "EXFILTRATION",
]

def _generate_demo_flows(page, page_size, src_ip_filter, dst_ip_filter, cls_filter, min_score, proto_filter):
    """Generate realistic demo flows for UI display."""
    random.seed(42)  # Deterministic for consistent pagination
    all_flows = []

    for i in range(200):
        src_info = random.choice(_DEMO_IPS)
        src = src_info[0]
        src_ttl = src_info[1]
        dst = random.choice(_DEMO_EXT_IPS) if random.random() > 0.3 else random.choice(_DEMO_IPS)[0]
        sp = random.randint(49152, 65535)
        dp = random.choice([80, 443, 22, 53, 8080, 3306, 445, 3389, 25, 21])
        proto = random.choice(["TCP", "TCP", "TCP", "UDP", "UDP", "ICMP"])
        cls = random.choice(_DEMO_CLASSES)
        score = random.random() * 0.25 if cls == "BENIGN" else 0.4 + random.random() * 0.6
        pkts_s = random.randint(1, 5000)
        pkts_r = random.randint(0, 3000)
        bs = pkts_s * random.randint(40, 1500)
        br_ = pkts_r * random.randint(40, 1500)
        dur = random.uniform(0.01, 300)

        app = None
        if dp == 80: app = "HTTP"
        elif dp == 443: app = "HTTPS"
        elif dp == 22: app = "SSH"
        elif dp == 53: app = "DNS"
        elif dp == 21: app = "FTP"
        elif dp == 445: app = "SMB"
        elif dp == 3389: app = "RDP"

        flags = ",".join(random.sample(["SYN", "ACK", "PSH", "FIN", "RST"], k=random.randint(1, 4)))

        if src_ip_filter and src_ip_filter not in src:
            continue
        if dst_ip_filter and dst_ip_filter not in dst:
            continue
        if cls_filter and cls_filter.lower() != cls.lower():
            continue
        if min_score is not None and score < min_score:
            continue
        if proto_filter and proto_filter.upper() != proto:
            continue

        total_pkts = pkts_s + pkts_r
        total_bytes = bs + br_

        fid = hashlib.sha256(f"flow-{i}".encode()).hexdigest()[:16]

        # OTX enrichment (also for demo flows —  will use live OTX if enabled)
        otx_data = enrich_with_otx(src, dst, score, cls)
        if otx_data.score_adjustment > 0:
            score = min(score + otx_data.score_adjustment, 1.0)
        if otx_data.reclassification_hint:
            cls = otx_data.reclassification_hint

        all_flows.append(FlowAnalysis(
            flow_id=f"demo-{fid}",
            flow_key=f"{src}:{sp}->{dst}:{dp}:{proto}",
            src_ip=src,
            dst_ip=dst,
            src_port=sp,
            dst_port=dp,
            protocol=proto,
            app_protocol=app,
            packets_sent=pkts_s,
            packets_received=pkts_r,
            bytes_sent=bs,
            bytes_received=br_,
            duration_seconds=round(dur, 3),
            first_seen=(datetime.now(timezone.utc)).isoformat(),
            last_seen=(datetime.now(timezone.utc)).isoformat(),
            state=random.choice(["ESTABLISHED", "CLOSED", "TIMEOUT"]),
            tcp_flags=flags,
            src_os=fingerprint_os(src_ttl),
            dst_os=fingerprint_os(random.choice([64, 128, None])),
            src_intel=classify_ip(src),
            dst_intel=classify_ip(dst),
            src_service=lookup_service(sp),
            dst_service=lookup_service(dp),
            classification=cls,
            threat_score=round(score, 3),
            category_detail=get_category_detail(cls),
            otx=otx_data,
            packet_rate=round(total_pkts / max(dur, 0.001), 2),
            byte_rate=round(total_bytes / max(dur, 0.001), 2),
            avg_pkt_size_fwd=round(bs / max(pkts_s, 1), 1),
            avg_pkt_size_rev=round(br_ / max(pkts_r, 1), 1),
            bytes_ratio=round(bs / max(total_bytes, 1), 3),
            timestamp=datetime.now(timezone.utc).isoformat(),
        ))

    start = (page - 1) * page_size
    end = start + page_size

    return FlowListResponse(
        flows=all_flows[start:end],
        total=len(all_flows),
        page=page,
        page_size=page_size,
    )
