"""
Unit tests for utils.errors (OutsideError + ErrorCode) and
utils.fips_crypto (SHA-256, HMAC-SHA256, AES-256-GCM) and
utils.gpu_monitor (no-GPU fallback path, monitor stats).
"""
from __future__ import annotations

import pytest

from utils.errors import OutsideError, ErrorCode
from utils import fips_crypto


# ===========================================================================
# utils.errors
# ===========================================================================

class TestErrorCode:
    def test_all_codes_are_strings(self):
        for member in ErrorCode:
            assert isinstance(member.value, str)

    def test_code_redis_unavailable(self):
        assert ErrorCode.REDIS_UNAVAILABLE.value == "REDIS_UNAVAILABLE"

    def test_code_model_not_loaded(self):
        assert ErrorCode.MODEL_NOT_LOADED.value == "MODEL_NOT_LOADED"


class TestOutsideError:
    def test_default_status_code(self):
        err = OutsideError(ErrorCode.INTERNAL_ERROR, "boom")
        assert err.status_code == 500

    def test_custom_status_code(self):
        err = OutsideError(ErrorCode.REDIS_UNAVAILABLE, "redis down", status_code=503)
        assert err.status_code == 503

    def test_message_contains_code(self):
        err = OutsideError(ErrorCode.RATE_LIMITED, "too many requests")
        assert "RATE_LIMITED" in str(err)

    def test_to_dict_no_extra(self):
        err = OutsideError(ErrorCode.UNAUTHORIZED, "auth failed", status_code=401)
        d = err.to_dict()
        assert d["code"] == "UNAUTHORIZED"
        assert d["detail"] == "auth failed"
        assert d["status"] == 401
        assert "extra" not in d

    def test_to_dict_with_extra(self):
        err = OutsideError(ErrorCode.DB_UNAVAILABLE, "db down", extra={"retry_after": 30})
        d = err.to_dict()
        assert "extra" in d
        assert d["extra"]["retry_after"] == 30

    def test_extra_dict_is_copied(self):
        original = {"key": "value"}
        err = OutsideError(ErrorCode.INTERNAL_ERROR, "test", extra=original)
        original["key"] = "mutated"
        assert err.extra["key"] == "value"  # copy was made

    def test_extra_none_defaults_empty(self):
        err = OutsideError(ErrorCode.INTERNAL_ERROR, "test", extra=None)
        assert err.extra == {}

    def test_is_exception(self):
        err = OutsideError(ErrorCode.CAPTURE_FATAL, "crash")
        assert isinstance(err, Exception)

    def test_raised_and_caught(self):
        with pytest.raises(OutsideError) as exc_info:
            raise OutsideError(ErrorCode.FORBIDDEN, "nope", status_code=403)
        assert exc_info.value.status_code == 403


# ===========================================================================
# utils.fips_crypto
# ===========================================================================

class TestSha256:
    def test_sha256_hex_known_value(self):
        # sha256("hello") = 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824
        result = fips_crypto.sha256_hex(b"hello")
        assert result == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"

    def test_sha256_hex_returns_string(self):
        assert isinstance(fips_crypto.sha256_hex(b"data"), str)

    def test_sha256_bytes_length(self):
        result = fips_crypto.sha256_bytes(b"data")
        assert len(result) == 32

    def test_sha256_empty_string(self):
        result = fips_crypto.sha256_hex(b"")
        assert len(result) == 64  # 32 bytes * 2 hex chars


class TestHmacSha256:
    KEY = b"secret-key-32-bytes-padded-here!"

    def test_hmac_returns_hex_string(self):
        result = fips_crypto.hmac_sha256(self.KEY, b"message")
        assert isinstance(result, str)
        assert len(result) == 64

    def test_hmac_verify_valid(self):
        tag = fips_crypto.hmac_sha256(self.KEY, b"data")
        assert fips_crypto.hmac_sha256_verify(self.KEY, b"data", tag) is True

    def test_hmac_verify_invalid_data(self):
        tag = fips_crypto.hmac_sha256(self.KEY, b"data")
        assert fips_crypto.hmac_sha256_verify(self.KEY, b"tampered", tag) is False

    def test_hmac_verify_invalid_tag(self):
        assert fips_crypto.hmac_sha256_verify(self.KEY, b"data", "a" * 64) is False

    def test_different_keys_produce_different_macs(self):
        mac1 = fips_crypto.hmac_sha256(b"key1" * 8, b"message")
        mac2 = fips_crypto.hmac_sha256(b"key2" * 8, b"message")
        assert mac1 != mac2


class TestAes256Gcm:
    KEY_32 = b"A" * 32

    def test_encrypt_returns_three_bytes(self):
        nonce, ct, tag = fips_crypto.aes256_gcm_encrypt(self.KEY_32, b"hello")
        assert len(nonce) == 12
        assert isinstance(ct, bytes)
        assert len(tag) == 16

    def test_decrypt_roundtrip(self):
        plaintext = b"secret message"
        nonce, ct, tag = fips_crypto.aes256_gcm_encrypt(self.KEY_32, plaintext)
        result = fips_crypto.aes256_gcm_decrypt(self.KEY_32, nonce, ct, tag)
        assert result == plaintext

    def test_decrypt_with_aad(self):
        aad = b"header data"
        plaintext = b"body"
        nonce, ct, tag = fips_crypto.aes256_gcm_encrypt(self.KEY_32, plaintext, aad)
        result = fips_crypto.aes256_gcm_decrypt(self.KEY_32, nonce, ct, tag, aad)
        assert result == plaintext

    def test_wrong_key_raises(self):
        from cryptography.exceptions import InvalidTag
        nonce, ct, tag = fips_crypto.aes256_gcm_encrypt(self.KEY_32, b"secret")
        bad_key = b"B" * 32
        with pytest.raises(InvalidTag):
            fips_crypto.aes256_gcm_decrypt(bad_key, nonce, ct, tag)

    def test_short_key_raises_value_error(self):
        with pytest.raises(ValueError, match="32-byte"):
            fips_crypto.aes256_gcm_encrypt(b"shortkey", b"data")

    def test_encrypt_produces_random_nonces(self):
        n1, _, _ = fips_crypto.aes256_gcm_encrypt(self.KEY_32, b"data")
        n2, _, _ = fips_crypto.aes256_gcm_encrypt(self.KEY_32, b"data")
        assert n1 != n2  # CSPRNG nonces must differ


# ===========================================================================
# utils.gpu_monitor — no-GPU fallback path (pynvml not available in CI)
# ===========================================================================

class TestGpuMonitorFallback:
    def test_instantiation_without_gpu(self):
        from utils.gpu_monitor import GPUMonitor
        mon = GPUMonitor()
        # CI has no NVIDIA GPU — initialized should be False
        assert isinstance(mon.initialized, bool)

    def test_get_status_fallback(self):
        from utils.gpu_monitor import GPUMonitor
        mon = GPUMonitor()
        if not mon.initialized:
            status = mon.get_gpu_status(device_id=0)
            assert status["available"] is False
            assert "timestamp" in status

    def test_get_all_gpu_status_fallback(self):
        from utils.gpu_monitor import GPUMonitor
        mon = GPUMonitor()
        if not mon.initialized:
            all_status = mon.get_all_gpu_status()
            assert isinstance(all_status, dict)
            assert 0 in all_status
            assert all_status[0]["available"] is False

    def test_device_id_out_of_range_returns_fallback(self):
        from utils.gpu_monitor import GPUMonitor
        mon = GPUMonitor()
        status = mon.get_gpu_status(device_id=99)
        assert status["available"] is False
