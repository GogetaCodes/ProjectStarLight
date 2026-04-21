"""
AlienVault OTX (Open Threat Exchange) integration client.

Queries OTX for IP/domain/hash reputation and pulse data, caches results,
and provides enrichment signals that feed into the ML classification pipeline.
"""
import logging
import time
import asyncio
import hashlib
import threading
from typing import Dict, Any, Optional, List
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor

import requests

from config import settings

logger = logging.getLogger(__name__)


# ── Data Models ────────────────────────────────────────────────────────

@dataclass
class OTXIPReputation:
    """OTX reputation data for an IP address."""
    ip: str
    reputation_score: int = 0           # OTX reputation (0-100, higher = worse)
    pulse_count: int = 0                # Number of threat intel pulses referencing this IP
    threat_types: List[str] = field(default_factory=list)
    malware_families: List[str] = field(default_factory=list)
    country_code: str = ""
    country_name: str = ""
    city: str = ""
    asn: int = 0
    as_name: str = ""
    is_known_attacker: bool = False
    is_known_scanner: bool = False
    is_tor_exit: bool = False
    is_proxy: bool = False
    related_pulses: List[Dict[str, Any]] = field(default_factory=list)
    last_seen_attacking: Optional[str] = None
    whois_org: str = ""
    categories: List[str] = field(default_factory=list)    # e.g., "malicious host", "scanning host"
    # ML enrichment features (normalized 0-1)
    threat_score_normalized: float = 0.0
    pulse_density: float = 0.0          # pulses / max_expected_pulses
    cached: bool = False
    query_timestamp: str = ""
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def to_ml_features(self) -> Dict[str, float]:
        """Convert to numeric features for ML model enrichment."""
        return {
            "otx_reputation_score": self.threat_score_normalized,
            "otx_pulse_count": min(self.pulse_count / 100.0, 1.0),
            "otx_is_known_attacker": 1.0 if self.is_known_attacker else 0.0,
            "otx_is_known_scanner": 1.0 if self.is_known_scanner else 0.0,
            "otx_is_tor_exit": 1.0 if self.is_tor_exit else 0.0,
            "otx_is_proxy": 1.0 if self.is_proxy else 0.0,
            "otx_malware_family_count": min(len(self.malware_families) / 10.0, 1.0),
            "otx_threat_type_count": min(len(self.threat_types) / 5.0, 1.0),
        }


# ── Cache ──────────────────────────────────────────────────────────────

class TTLCache:
    """Thread-safe TTL cache for OTX lookups."""

    def __init__(self, ttl_seconds: int = 3600, max_size: int = 10000):
        self._cache: Dict[str, tuple] = {}  # key -> (value, expire_time)
        self._ttl = ttl_seconds
        self._max_size = max_size
        self._hits = 0
        self._misses = 0
        self._lock = threading.RLock()  # reentrant so get/set can be composed

    def get(self, key: str) -> Optional[Any]:
        with self._lock:
            entry = self._cache.get(key)
            if entry is None:
                self._misses += 1
                return None
            value, expire = entry
            if time.time() > expire:
                del self._cache[key]
                self._misses += 1
                return None
            self._hits += 1
            return value

    def set(self, key: str, value: Any) -> None:
        with self._lock:
            if len(self._cache) >= self._max_size:
                # Evict expired entries first
                now = time.time()
                expired = [k for k, (_, exp) in self._cache.items() if now > exp]
                for k in expired:
                    del self._cache[k]
                # If still full, evict oldest 10%
                if len(self._cache) >= self._max_size:
                    to_remove = list(self._cache.keys())[: self._max_size // 10]
                    for k in to_remove:
                        del self._cache[k]
            self._cache[key] = (value, time.time() + self._ttl)

    @property
    def stats(self) -> Dict[str, int]:
        with self._lock:
            return {
                "size": len(self._cache),
                "hits": self._hits,
                "misses": self._misses,
                "hit_rate": round(self._hits / max(self._hits + self._misses, 1), 3),
            }


# ── OTX Client ─────────────────────────────────────────────────────────

class OTXClient:
    """
    AlienVault OTX API v2 client.
    Queries IP reputation, pulse info, and geo data.
    Results are cached and converted to ML-ready features.
    """

    OTX_API_V2 = "/api/v1"

    def __init__(self):
        self.api_key = settings.OTX_API_KEY
        self.server = settings.OTX_SERVER.rstrip("/")
        self.enabled = settings.OTX_ENABLED and bool(self.api_key)
        self.timeout = settings.OTX_REQUEST_TIMEOUT_SECONDS
        self.cache = TTLCache(
            ttl_seconds=settings.OTX_CACHE_TTL_SECONDS,
            max_size=10000,
        )
        self._session: Optional[requests.Session] = None
        self._session_lock = threading.Lock()
        self._executor = ThreadPoolExecutor(
            max_workers=settings.OTX_MAX_CONCURRENT_REQUESTS,
            thread_name_prefix="otx",
        )
        self._total_queries = 0
        self._total_errors = 0

        if self.enabled:
            logger.info(f"OTX client initialized — server: {self.server}")
        else:
            reason = "no API key" if not self.api_key else "disabled in config"
            logger.info(f"OTX client disabled ({reason})")

    @property
    def session(self) -> requests.Session:
        # Double-checked locking: avoid lock overhead on the hot path
        if self._session is None:
            with self._session_lock:
                if self._session is None:
                    s = requests.Session()
                    s.headers.update({
                        "X-OTX-API-KEY": self.api_key,
                        "User-Agent": "AI-Firewall/1.0",
                        "Accept": "application/json",
                    })
                    self._session = s
        return self._session

    def _api_get(self, endpoint: str) -> Optional[Dict[str, Any]]:
        """Make authenticated GET request to OTX API."""
        url = f"{self.server}{self.OTX_API_V2}{endpoint}"
        try:
            resp = self.session.get(url, timeout=self.timeout)
            resp.raise_for_status()
            return resp.json()
        except requests.exceptions.Timeout:
            logger.warning(f"OTX request timed out: {endpoint}")
            self._total_errors += 1
            return None
        except requests.exceptions.HTTPError as e:
            if e.response is not None and e.response.status_code == 429:
                logger.warning("OTX rate limited — backing off")
            else:
                logger.warning(f"OTX HTTP error {e.response.status_code if e.response else 'N/A'}: {endpoint}")
            self._total_errors += 1
            return None
        except Exception as e:
            logger.warning(f"OTX request failed: {e}")
            self._total_errors += 1
            return None

    # ── IP Reputation ──────────────────────────────────────────────────

    def get_ip_reputation(self, ip: str) -> OTXIPReputation:
        """
        Get full IP reputation from OTX.
        Returns cached result if available, otherwise queries OTX API.
        """
        if not self.enabled:
            return OTXIPReputation(ip=ip, error="OTX disabled")

        # Check cache
        cached = self.cache.get(f"ip:{ip}")
        if cached is not None:
            cached.cached = True
            return cached

        self._total_queries += 1
        reputation = self._query_ip_reputation(ip)
        self.cache.set(f"ip:{ip}", reputation)
        return reputation

    def _query_ip_reputation(self, ip: str) -> OTXIPReputation:
        """Query OTX for IP indicators."""
        rep = OTXIPReputation(ip=ip, query_timestamp=datetime.now(timezone.utc).isoformat())

        # 1. General indicator data
        general = self._api_get(f"/indicators/IPv4/{ip}/general")
        if general:
            rep.pulse_count = general.get("pulse_info", {}).get("count", 0)
            rep.reputation_score = general.get("reputation", 0)
            rep.country_code = general.get("country_code") or ""
            rep.country_name = general.get("country_name") or ""
            rep.city = general.get("city") or ""
            raw_asn = general.get("asn")
            if isinstance(raw_asn, int):
                rep.asn = raw_asn
            elif isinstance(raw_asn, str):
                # OTX may return "AS15169 google llc" — extract number
                import re
                m = re.search(r'\d+', raw_asn)
                rep.asn = int(m.group()) if m else 0
            else:
                rep.asn = 0
            rep.whois_org = ""
            whois_data = general.get("whois")
            if isinstance(whois_data, dict):
                rep.whois_org = whois_data.get("org", "") or ""

            # Extract validation/section data
            sections = general.get("sections", [])
            if "malware" in sections:
                rep.is_known_attacker = True

            # Parse pulses for threat types
            pulses = general.get("pulse_info", {}).get("pulses", [])
            threat_types = set()
            malware_families = set()
            categories = set()
            related = []
            for pulse in pulses[:20]:  # Limit to prevent excessive processing
                tags = pulse.get("tags", [])
                for tag in tags:
                    tag_lower = tag.lower()
                    if any(kw in tag_lower for kw in ["malware", "trojan", "ransomware", "backdoor", "rat"]):
                        malware_families.add(tag)
                    if any(kw in tag_lower for kw in ["scan", "brute", "ddos", "exploit", "phish", "c2", "botnet"]):
                        threat_types.add(tag)

                adversary = pulse.get("adversary", "")
                if adversary:
                    categories.add(adversary)

                related.append({
                    "id": pulse.get("id", ""),
                    "name": pulse.get("name", "")[:100],
                    "created": pulse.get("created", ""),
                    "tags": tags[:5],
                })

            rep.threat_types = list(threat_types)
            rep.malware_families = list(malware_families)
            rep.categories = list(categories)
            rep.related_pulses = related[:10]

        # 2. Geo data
        geo = self._api_get(f"/indicators/IPv4/{ip}/geo")
        if geo:
            rep.country_code = geo.get("country_code") or rep.country_code or ""
            rep.country_name = geo.get("country_name") or rep.country_name or ""
            rep.city = geo.get("city") or rep.city or ""
            raw_asn = geo.get("asn")
            if isinstance(raw_asn, int):
                rep.asn = raw_asn
            elif isinstance(raw_asn, str):
                import re
                m = re.search(r'\d+', raw_asn)
                rep.asn = int(m.group()) if m else rep.asn
            rep.as_name = geo.get("as_name") or ""

            # Check known flags
            flag_url = geo.get("flag_url", "")
            # Additional geo parsing if needed

        # 3. Check for known categories via URL analysis
        url_list = self._api_get(f"/indicators/IPv4/{ip}/url_list")
        if url_list:
            urls = url_list.get("url_list", [])
            malicious_urls = 0
            for u in urls[:20]:
                result_data = u.get("result", {})
                if isinstance(result_data, dict):
                    safebrowsing = result_data.get("safebrowsing", {})
                    if isinstance(safebrowsing, dict) and safebrowsing.get("matches"):
                        malicious_urls += 1
            if malicious_urls >= 3:
                rep.is_known_attacker = True

        # Compute normalized scores
        rep.threat_score_normalized = min(rep.reputation_score / 100.0, 1.0) if rep.reputation_score else 0.0
        rep.pulse_density = min(rep.pulse_count / 100.0, 1.0)

        # Heuristic flags
        if rep.pulse_count >= 5:
            rep.is_known_attacker = True
        if any("scan" in t.lower() for t in rep.threat_types):
            rep.is_known_scanner = True
        if any("tor" in t.lower() for t in rep.threat_types + rep.categories):
            rep.is_tor_exit = True
        if any("proxy" in t.lower() for t in rep.threat_types + rep.categories):
            rep.is_proxy = True

        return rep

    # ── Async Wrapper ──────────────────────────────────────────────────

    async def get_ip_reputation_async(self, ip: str) -> OTXIPReputation:
        """Async wrapper around synchronous OTX query."""
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(self._executor, self.get_ip_reputation, ip)

    async def enrich_flow_ips(self, src_ip: str, dst_ip: str) -> Dict[str, OTXIPReputation]:
        """Enrich both IPs of a flow concurrently."""
        # Skip private/loopback IPs — OTX only has data for public IPs
        results = {}
        tasks = []

        for label, ip in [("src", src_ip), ("dst", dst_ip)]:
            if self._is_public_ip(ip):
                tasks.append((label, self.get_ip_reputation_async(ip)))
            else:
                results[label] = OTXIPReputation(
                    ip=ip,
                    query_timestamp=datetime.now(timezone.utc).isoformat(),
                    error="private_ip",
                )

        for label, coro in tasks:
            results[label] = await coro

        return results

    @staticmethod
    def _is_public_ip(ip: str) -> bool:
        """Check if IP is public (routable)."""
        try:
            parts = [int(x) for x in ip.split(".")]
            first = parts[0]
            return not (
                first == 10
                or (first == 172 and 16 <= parts[1] <= 31)
                or (first == 192 and parts[1] == 168)
                or first == 127
                or first == 0
                or first >= 224
            )
        except Exception:
            return False

    # ── ML Feature Extraction ──────────────────────────────────────────

    def get_ml_enrichment(self, src_ip: str, dst_ip: str) -> Dict[str, float]:
        """
        Get OTX enrichment features suitable for feeding into ML models.
        Returns a flat dict of normalized float features.
        """
        features = {
            "otx_src_reputation": 0.0,
            "otx_src_pulse_count": 0.0,
            "otx_src_is_attacker": 0.0,
            "otx_src_is_scanner": 0.0,
            "otx_src_is_tor": 0.0,
            "otx_src_malware_families": 0.0,
            "otx_dst_reputation": 0.0,
            "otx_dst_pulse_count": 0.0,
            "otx_dst_is_attacker": 0.0,
            "otx_dst_is_scanner": 0.0,
            "otx_dst_is_tor": 0.0,
            "otx_dst_malware_families": 0.0,
            "otx_combined_threat": 0.0,
        }

        if not self.enabled:
            return features

        src_rep = self.get_ip_reputation(src_ip)
        dst_rep = self.get_ip_reputation(dst_ip)

        src_ml = src_rep.to_ml_features()
        dst_ml = dst_rep.to_ml_features()

        features["otx_src_reputation"] = src_ml["otx_reputation_score"]
        features["otx_src_pulse_count"] = src_ml["otx_pulse_count"]
        features["otx_src_is_attacker"] = src_ml["otx_is_known_attacker"]
        features["otx_src_is_scanner"] = src_ml["otx_is_known_scanner"]
        features["otx_src_is_tor"] = src_ml["otx_is_tor_exit"]
        features["otx_src_malware_families"] = src_ml["otx_malware_family_count"]

        features["otx_dst_reputation"] = dst_ml["otx_reputation_score"]
        features["otx_dst_pulse_count"] = dst_ml["otx_pulse_count"]
        features["otx_dst_is_attacker"] = dst_ml["otx_is_known_attacker"]
        features["otx_dst_is_scanner"] = dst_ml["otx_is_known_scanner"]
        features["otx_dst_is_tor"] = dst_ml["otx_is_tor_exit"]
        features["otx_dst_malware_families"] = dst_ml["otx_malware_family_count"]

        # Combined threat: max of both sides
        features["otx_combined_threat"] = max(
            src_ml["otx_reputation_score"],
            dst_ml["otx_reputation_score"],
        )

        return features

    # ── Threat Score Adjustment ────────────────────────────────────────

    def adjust_threat_score(
        self, base_score: float, classification: str, src_ip: str, dst_ip: str
    ) -> Dict[str, Any]:
        """
        Adjust ML threat score based on OTX intelligence.
        Returns adjusted score and reasoning.
        """
        if not self.enabled:
            return {
                "adjusted_score": base_score,
                "adjustment": 0.0,
                "reason": "OTX disabled",
                "otx_src": None,
                "otx_dst": None,
            }

        src_rep = self.get_ip_reputation(src_ip)
        dst_rep = self.get_ip_reputation(dst_ip)

        adjustment = 0.0
        reasons = []

        # Boost threat score if OTX flags the source as malicious
        if src_rep.is_known_attacker:
            adjustment += 0.15
            reasons.append(f"Source {src_ip} flagged as known attacker (OTX pulses: {src_rep.pulse_count})")
        if src_rep.is_known_scanner and classification in ("BENIGN",):
            adjustment += 0.10
            reasons.append(f"Source {src_ip} flagged as known scanner — BENIGN classification may be incorrect")
        if src_rep.is_tor_exit:
            adjustment += 0.08
            reasons.append(f"Source {src_ip} is a Tor exit node")
        if src_rep.pulse_count >= 10:
            adjustment += min(src_rep.pulse_count / 200.0, 0.1)
            reasons.append(f"Source {src_ip} referenced in {src_rep.pulse_count} OTX pulses")

        # Boost if destination is known-bad (e.g., C2 server)
        if dst_rep.is_known_attacker:
            adjustment += 0.20
            reasons.append(f"Destination {dst_ip} flagged as known attacker — possible C2 or malware host")
        if dst_rep.pulse_count >= 10:
            adjustment += min(dst_rep.pulse_count / 200.0, 0.1)
            reasons.append(f"Destination {dst_ip} referenced in {dst_rep.pulse_count} OTX pulses")
        if len(dst_rep.malware_families) > 0:
            adjustment += 0.12
            families = ", ".join(dst_rep.malware_families[:3])
            reasons.append(f"Destination linked to malware families: {families}")

        # Cap adjustment
        adjustment = min(adjustment, 0.5)

        # If classification is BENIGN but OTX says bad, flag for reclassification
        reclassification_hint = None
        if classification == "BENIGN" and adjustment >= 0.2:
            if dst_rep.is_known_attacker:
                reclassification_hint = "C2_COMMUNICATION"
            elif src_rep.is_known_scanner:
                reclassification_hint = "RECONNAISSANCE"
            elif src_rep.is_known_attacker:
                reclassification_hint = "EXPLOITATION"
            reasons.append(f"Reclassification suggested: {reclassification_hint}")

        adjusted = min(base_score + adjustment, 1.0)

        return {
            "adjusted_score": round(adjusted, 4),
            "original_score": base_score,
            "adjustment": round(adjustment, 4),
            "reasons": reasons,
            "reclassification_hint": reclassification_hint,
            "otx_src": src_rep.to_dict(),
            "otx_dst": dst_rep.to_dict(),
        }

    # ── Status ─────────────────────────────────────────────────────────

    def get_status(self) -> Dict[str, Any]:
        """Return OTX client status for health checks."""
        return {
            "enabled": self.enabled,
            "server": self.server,
            "has_api_key": bool(self.api_key),
            "total_queries": self._total_queries,
            "total_errors": self._total_errors,
            "cache": self.cache.stats,
        }

    def shutdown(self) -> None:
        """Clean shutdown."""
        self._executor.shutdown(wait=False)
        if self._session:
            self._session.close()


# ── Singleton ──────────────────────────────────────────────────────────
_otx_client: Optional[OTXClient] = None


def get_otx_client() -> OTXClient:
    """Get or create the global OTX client singleton."""
    global _otx_client
    if _otx_client is None:
        _otx_client = OTXClient()
    return _otx_client
