"""
backend/llm/manifest.py
=======================
Ed25519 signature verification for the LLM weights manifest (BF7).

The LLM weights distributed with Outside (e.g. a quantized llama.cpp GGUF,
or an Ollama model tag pinned to a digest) are described by a manifest
JSON document:

    {
      "model_name":   "gemma4-e4b-instruct-q4_k_m",
      "model_digest": "sha256:abcdef...",
      "file_size":    4912345678,
      "created_at":   "2026-04-21T00:00:00Z",
      "issuer":       "Kiroba Systems",
      "signature":    "<base64-ed25519-signature-over-canonical-json>"
    }

The ``signature`` field carries an Ed25519 signature over the canonical
JSON encoding (sorted keys, no whitespace) of every other field. The
signing key lives in the Docker secret ``llm_manifest_signing_key`` —
**separate** from ``audit_signing_key`` because the two have different
trust domains (see master prompt, "Two Signing Keys" rule).

At container start the backend lifespan hook calls
:func:`verify_manifest_from_env`. The result is attached to
``app.state.llm_manifest_verified`` and surfaced via ``/readyz`` so a
tampered weight bundle keeps the container out of service rotation.
Unsigned manifests (e.g. dev mode, ``OUTSIDE_ENV=development``) are
tolerated but tagged as ``verified=False, reason="unsigned"``.
"""
from __future__ import annotations

import base64
import json
import logging
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)

# Fields that are included in the signed payload. ``signature`` itself is
# excluded because you cannot sign the signature you are producing.
_SIGNED_FIELDS = (
    "model_name",
    "model_digest",
    "file_size",
    "created_at",
    "issuer",
)


@dataclass(frozen=True)
class ManifestVerification:
    """Result of :func:`verify_manifest`. Immutable, easy to ship as JSON."""

    verified: bool
    model_name: Optional[str]
    model_digest: Optional[str]
    reason: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "verified": self.verified,
            "model_name": self.model_name,
            "model_digest": self.model_digest,
            "reason": self.reason,
        }


def canonical_signing_payload(manifest: Dict[str, Any]) -> bytes:
    """Return the canonical bytes that the signature is computed over.

    Canonicalization rules:

    * Only the fields in :data:`_SIGNED_FIELDS` are included.
    * Missing optional fields are emitted as ``null``.
    * JSON is encoded with ``sort_keys=True`` and ``separators=(",", ":")``
      so the byte sequence is deterministic across languages.
    """
    payload = {name: manifest.get(name) for name in _SIGNED_FIELDS}
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_manifest(manifest: Dict[str, Any], private_key_pem: bytes) -> str:
    """Sign ``manifest`` with an Ed25519 PEM private key; return base64 sig.

    Used by ``scripts/pull_model.py``. The returned value is what you write
    into the manifest's ``signature`` field before shipping it.
    """
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = serialization.load_pem_private_key(private_key_pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("llm_manifest_signing_key must be an Ed25519 PEM key")
    sig = key.sign(canonical_signing_payload(manifest))
    return base64.b64encode(sig).decode("ascii")


def verify_manifest(
    manifest: Dict[str, Any],
    public_key_pem: bytes,
) -> ManifestVerification:
    """Verify an Ed25519 manifest signature using the provided PEM public key."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    name = manifest.get("model_name")
    digest = manifest.get("model_digest")

    sig_b64 = manifest.get("signature")
    if not isinstance(sig_b64, str) or not sig_b64:
        return ManifestVerification(False, name, digest, "signature_missing")

    try:
        sig = base64.b64decode(sig_b64, validate=True)
    except (ValueError, TypeError):
        return ManifestVerification(False, name, digest, "signature_not_base64")

    try:
        pub = serialization.load_pem_public_key(public_key_pem)
    except ValueError:
        return ManifestVerification(False, name, digest, "public_key_not_pem")
    if not isinstance(pub, Ed25519PublicKey):
        return ManifestVerification(False, name, digest, "public_key_not_ed25519")

    try:
        pub.verify(sig, canonical_signing_payload(manifest))
    except InvalidSignature:
        return ManifestVerification(False, name, digest, "invalid_signature")

    return ManifestVerification(True, name, digest, "ok")


def _derive_public_key_pem(private_pem: bytes) -> bytes:
    """Derive the Ed25519 public key PEM from a stored private key PEM.

    In production the public key would be shipped alongside the image
    separately from the private key; for the appliance deployment model
    the private key lives in a Docker secret and we derive the public
    half in-process for verification.
    """
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = serialization.load_pem_private_key(private_pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("llm_manifest_signing_key is not Ed25519")
    return key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _load_key_material() -> Optional[bytes]:
    """Load the Ed25519 signing key from a Docker secret file or env."""
    path = os.environ.get("LLM_MANIFEST_SIGNING_KEY_FILE")
    if path and os.path.isfile(path):
        with open(path, "rb") as fh:
            return fh.read()
    inline = os.environ.get("LLM_MANIFEST_SIGNING_KEY_PEM")
    if inline:
        return inline.encode("utf-8")
    return None


def _load_manifest(manifest_path: Path) -> Optional[Dict[str, Any]]:
    try:
        with manifest_path.open("r", encoding="utf-8") as fh:
            parsed = json.load(fh)
    except FileNotFoundError:
        return None
    except (json.JSONDecodeError, OSError) as exc:
        logger.error("llm_manifest_read_failed path=%s err=%s", manifest_path, exc)
        return None
    if not isinstance(parsed, dict):
        return None
    return parsed


def verify_manifest_from_env() -> ManifestVerification:
    """Verify the manifest at ``LLM_MODEL_MANIFEST_PATH``.

    Returns a :class:`ManifestVerification` even on error so the caller
    can attach a structured audit / readiness entry without needing to
    handle exceptions inline.
    """
    manifest_path_raw = os.environ.get("LLM_MODEL_MANIFEST_PATH")
    if not manifest_path_raw:
        return ManifestVerification(False, None, None, "manifest_path_unset")

    manifest = _load_manifest(Path(manifest_path_raw))
    if manifest is None:
        return ManifestVerification(False, None, None, "manifest_missing")

    key_pem = _load_key_material()
    if not key_pem:
        return ManifestVerification(
            False,
            manifest.get("model_name"),
            manifest.get("model_digest"),
            "signing_key_unavailable",
        )

    try:
        public_pem = _derive_public_key_pem(key_pem)
    except ValueError as exc:
        logger.error("llm_manifest_public_key_derivation_failed: %s", exc)
        return ManifestVerification(
            False,
            manifest.get("model_name"),
            manifest.get("model_digest"),
            "public_key_derivation_failed",
        )

    return verify_manifest(manifest, public_pem)


__all__ = [
    "ManifestVerification",
    "canonical_signing_payload",
    "sign_manifest",
    "verify_manifest",
    "verify_manifest_from_env",
]
