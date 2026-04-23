"""
Unit tests for integrations.otx_client:
- OTXIPReputation dataclass
- TTLCache (get/set/eviction/stats)
- OTXClient (disabled when no API key, session lazy init, cache paths)
All HTTP calls are mocked via unittest.mock.
"""
from __future__ import annotations

import time
import threading
import pytest
from unittest.mock import patch, MagicMock, PropertyMock

from integrations.otx_client import (
    OTXIPReputation,
    TTLCache,
    OTXClient,
    get_otx_client,
)


# ---------------------------------------------------------------------------
# OTXIPReputation dataclass
# ---------------------------------------------------------------------------

class TestOTXIPReputation:
    def test_default_values(self):
        rep = OTXIPReputation(ip="1.2.3.4")
        assert rep.ip == "1.2.3.4"
        assert rep.reputation_score == 0
        assert rep.pulse_count == 0
        assert rep.is_known_attacker is False
        assert rep.threat_types == []
        assert rep.cached is False

    def test_to_dict(self):
        rep = OTXIPReputation(ip="1.2.3.4", reputation_score=80, pulse_count=5)
        d = rep.to_dict()
        assert d["ip"] == "1.2.3.4"
        assert d["reputation_score"] == 80
        assert d["pulse_count"] == 5

    def test_to_ml_features(self):
        rep = OTXIPReputation(
            ip="1.2.3.4",
            threat_score_normalized=0.8,
            pulse_count=10,
            is_known_attacker=True,
            is_tor_exit=True,
            malware_families=["Emotet", "Ryuk"],
            threat_types=["Malware", "C2"],
        )
        features = rep.to_ml_features()
        assert features["otx_is_known_attacker"] == 1.0
        assert features["otx_is_tor_exit"] == 1.0
        assert features["otx_reputation_score"] == pytest.approx(0.8)
        assert features["otx_malware_family_count"] == pytest.approx(0.2, abs=0.01)

    def test_to_ml_features_all_false(self):
        rep = OTXIPReputation(ip="10.0.0.1")
        features = rep.to_ml_features()
        assert features["otx_is_known_attacker"] == 0.0
        assert features["otx_pulse_count"] == 0.0

    def test_pulse_count_capped_at_one(self):
        rep = OTXIPReputation(ip="1.2.3.4", pulse_count=500)
        features = rep.to_ml_features()
        assert features["otx_pulse_count"] == 1.0  # min(500/100, 1.0)


# ---------------------------------------------------------------------------
# TTLCache
# ---------------------------------------------------------------------------

class TestTTLCache:
    def test_miss_returns_none(self):
        cache = TTLCache(ttl_seconds=60)
        assert cache.get("missing") is None

    def test_set_and_get(self):
        cache = TTLCache(ttl_seconds=60)
        cache.set("key1", {"data": 42})
        result = cache.get("key1")
        assert result == {"data": 42}

    def test_expired_returns_none(self):
        cache = TTLCache(ttl_seconds=1)
        cache.set("key1", "value")
        # Manually expire by setting past time
        cache._cache["key1"] = ("value", time.time() - 2)
        assert cache.get("key1") is None

    def test_hits_and_misses_tracked(self):
        cache = TTLCache(ttl_seconds=60)
        cache.set("k", "v")
        cache.get("k")   # hit
        cache.get("x")   # miss
        assert cache.stats["hits"] == 1
        assert cache.stats["misses"] == 1

    def test_hit_rate_calculated(self):
        cache = TTLCache(ttl_seconds=60)
        cache.set("k", "v")
        cache.get("k")  # hit
        cache.get("k")  # hit
        cache.get("x")  # miss
        assert cache.stats["hit_rate"] == pytest.approx(2/3, rel=0.01)

    def test_max_size_eviction(self):
        cache = TTLCache(ttl_seconds=3600, max_size=5)
        for i in range(6):
            cache.set(f"key{i}", f"val{i}")
        # After eviction, size should be <= max_size
        assert len(cache._cache) <= 5

    def test_thread_safe_concurrent_writes(self):
        cache = TTLCache(ttl_seconds=60)
        errors = []

        def write_worker(n):
            try:
                for i in range(50):
                    cache.set(f"key_{n}_{i}", f"val_{i}")
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=write_worker, args=(t,)) for t in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert errors == []

    def test_stats_size_correct(self):
        cache = TTLCache(ttl_seconds=60)
        for i in range(3):
            cache.set(f"k{i}", f"v{i}")
        assert cache.stats["size"] == 3


# ---------------------------------------------------------------------------
# OTXClient — disabled path (no API key)
# ---------------------------------------------------------------------------

class TestOTXClientDisabled:
    def _disabled_client(self):
        with patch("integrations.otx_client.settings") as mock_settings:
            mock_settings.OTX_API_KEY = ""
            mock_settings.OTX_SERVER = "https://otx.alienvault.com"
            mock_settings.OTX_ENABLED = False
            mock_settings.OTX_REQUEST_TIMEOUT_SECONDS = 5
            mock_settings.OTX_CACHE_TTL_SECONDS = 3600
            mock_settings.OTX_MAX_CONCURRENT_REQUESTS = 3
            client = OTXClient()
        return client

    def test_client_disabled_no_key(self):
        client = self._disabled_client()
        assert client.enabled is False

    def test_get_ip_reputation_disabled_returns_empty_object(self):
        client = self._disabled_client()
        result = client.get_ip_reputation("1.2.3.4")
        assert isinstance(result, OTXIPReputation)
        assert result.ip == "1.2.3.4"

    def test_adjust_threat_score_disabled_passthrough(self):
        client = self._disabled_client()
        result = client.adjust_threat_score(0.7, "BENIGN", "1.2.3.4", "8.8.8.8")
        assert isinstance(result, dict)
        assert result["adjusted_score"] == pytest.approx(0.7, abs=0.01)


# ---------------------------------------------------------------------------
# OTXClient — enabled path with mocked HTTP
# ---------------------------------------------------------------------------

class TestOTXClientEnabled:
    def _client_with_key(self):
        with patch("integrations.otx_client.settings") as mock_settings:
            mock_settings.OTX_API_KEY = "fake-api-key-1234"
            mock_settings.OTX_SERVER = "https://otx.alienvault.com"
            mock_settings.OTX_ENABLED = True
            mock_settings.OTX_REQUEST_TIMEOUT_SECONDS = 5
            mock_settings.OTX_CACHE_TTL_SECONDS = 3600
            mock_settings.OTX_MAX_CONCURRENT_REQUESTS = 3
            client = OTXClient()
        return client

    def test_client_enabled_with_key(self):
        client = self._client_with_key()
        assert client.enabled is True

    def test_session_lazy_creation(self):
        client = self._client_with_key()
        assert client._session is None
        session = client.session
        assert session is not None
        # Second access returns same object (singleton pattern)
        assert client.session is session

    def test_session_has_api_key_header(self):
        client = self._client_with_key()
        session = client.session
        assert "X-OTX-API-KEY" in session.headers

    def test_api_get_timeout_returns_none(self):
        import requests
        client = self._client_with_key()
        with patch.object(client, "session") as mock_session:
            mock_session.get.side_effect = requests.exceptions.Timeout()
            result = client._api_get("/indicators/IPv4/1.2.3.4/general")
        assert result is None
        assert client._total_errors == 1

    def test_api_get_http_error_returns_none(self):
        import requests
        client = self._client_with_key()
        mock_resp = MagicMock()
        mock_resp.status_code = 500
        with patch.object(client, "session") as mock_session:
            mock_session.get.side_effect = requests.exceptions.HTTPError(response=mock_resp)
            result = client._api_get("/indicators/IPv4/1.2.3.4/general")
        assert result is None

    def test_api_get_generic_exception_returns_none(self):
        client = self._client_with_key()
        with patch.object(client, "session") as mock_session:
            mock_session.get.side_effect = RuntimeError("unexpected")
            result = client._api_get("/any/endpoint")
        assert result is None
        assert client._total_errors >= 1

    def test_get_ip_reputation_uses_cache(self):
        client = self._client_with_key()
        # Prime cache with a result
        fake_rep = OTXIPReputation(ip="5.5.5.5", reputation_score=50, cached=True)
        client.cache.set("5.5.5.5", fake_rep)
        result = client.get_ip_reputation("5.5.5.5")
        assert result.reputation_score == 50
        assert result.cached is True

    def test_get_ip_reputation_api_failure_returns_default(self):
        client = self._client_with_key()
        with patch.object(client, "_api_get", return_value=None):
            result = client.get_ip_reputation("9.9.9.9")
        assert isinstance(result, OTXIPReputation)
        assert result.ip == "9.9.9.9"

    def test_adjust_threat_score_no_reputation(self):
        client = self._client_with_key()
        with patch.object(client, "get_ip_reputation") as mock_get:
            mock_get.return_value = OTXIPReputation(ip="1.1.1.1")
            result = client.adjust_threat_score(0.5, "BENIGN", "1.1.1.1", "2.2.2.2")
        assert "adjusted_score" in result
        assert "adjustment" in result
        assert "reasons" in result

    def test_adjust_threat_score_known_attacker_boosts_score(self):
        client = self._client_with_key()
        attacker_rep = OTXIPReputation(
            ip="1.1.1.1",
            is_known_attacker=True,
            reputation_score=90,
            threat_score_normalized=0.9,
        )
        with patch.object(client, "get_ip_reputation", return_value=attacker_rep):
            result = client.adjust_threat_score(0.3, "BENIGN", "1.1.1.1", "2.2.2.2")
        # Known attacker should increase score
        assert result["adjusted_score"] >= 0.3

    def test_get_stats(self):
        client = self._client_with_key()
        stats = client.get_stats()
        assert "total_queries" in stats or "cache" in stats
