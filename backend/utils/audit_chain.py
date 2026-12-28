"""
backend/utils/audit_chain.py
============================
NIST AU-9 / AU-10 hash-chained append-only audit log with hourly
Merkle-root Ed25519 signing.

BF6 scope. Cryptographic primitives are sourced from
:mod:`utils.fips_crypto` (SHA-256, HMAC-SHA256) and the Python
``cryptography`` library (Ed25519) — all FIPS-approved algorithms per
the Phase I scope documented in ``docs/FIPS_SCOPE.md``.

Design
------
Each audit event, once serialized to canonical JSON by the audit
writer, is fed through :func:`chain_event` which produces:

* ``prev_hash`` — hex SHA-256 of the previous event line (or the
  zero-hash genesis marker for the first line in an epoch).
* ``entry_hash`` — hex SHA-256 of ``prev_hash || canonical_json``.

The chain head is persisted alongside the log file as
``<log>.chain_head`` (a single hex digest) so restarts preserve the
chain across process crashes.

Hourly, :class:`AuditChainSigner` bundles every entry_hash recorded in
the current epoch into a Merkle tree (SHA-256), signs the root with
Ed25519 using ``audit_signing_key``, and writes a signed manifest
next to the audit log:

    audit.merkle.<epoch_unix>.json::

        {
          "epoch_start": 1713657600,
          "epoch_end":   1713661200,
          "leaf_count":  18342,
          "merkle_root": "<hex>",
          "signature":   "<hex Ed25519 sig over merkle_root>",
          "public_key":  "<hex Ed25519 pub>"
        }

Key management
--------------
The Ed25519 signing key is loaded from one of:

1. ``AUDIT_SIGNING_KEY_PATH`` env pointing at a PEM-encoded private
   key (recommended; wire via Docker secret ``audit_signing_key``).
2. ``AUDIT_SIGNING_KEY_HEX`` env containing a 32-byte seed in hex
   (test/CI only).

If neither is set, signing is disabled and the module logs a warning
on first use but the hash chain itself still operates — operators can
verify the chain post-hoc and attach signatures later.
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from dataclasses import dataclass
from typing import Iterable, List, Optional, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from utils.fips_crypto import sha256_bytes, sha256_hex

logger = logging.getLogger(__name__)

GENESIS_HASH = "0" * 64


# ---------------------------------------------------------------------------
# Hash chain
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ChainedEvent:
    """An audit event augmented with its position in the hash chain."""

    prev_hash: str
    entry_hash: str
    canonical_json: str


def chain_event(canonical_json: str, prev_hash: str) -> ChainedEvent:
    """Compute the chained hashes for one audit event.

    Args:
        canonical_json: The exact JSON line that will be written to
            disk. Must be byte-stable — generate with
            ``json.dumps(event, separators=(",", ":"), sort_keys=True)``.
        prev_hash: Hex SHA-256 of the previous chained event line, or
            :data:`GENESIS_HASH` for the first event.

    Returns:
        A :class:`ChainedEvent` carrying ``prev_hash`` (echoed),
        ``entry_hash`` (to persist as the new chain head) and
        ``canonical_json`` (unchanged passthrough).
    """
    material = prev_hash.encode("ascii") + b"|" + canonical_json.encode("utf-8")
    entry_hash = sha256_hex(material)
    return ChainedEvent(prev_hash=prev_hash, entry_hash=entry_hash, canonical_json=canonical_json)


def verify_chain(lines: Iterable[str], expected_head: Optional[str] = None) -> bool:
    """Re-derive the chain from ``lines`` and confirm the head matches.

    Each line must be the canonical JSON of an event with
    ``prev_hash`` and ``entry_hash`` fields included. Returns True iff
    every entry_hash is consistent and the final head matches
    ``expected_head`` when supplied.
    """
    prev = GENESIS_HASH
    last: Optional[str] = None
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            return False
        claimed_prev = obj.get("prev_hash")
        claimed_entry = obj.get("entry_hash")
        if claimed_prev != prev:
            return False
        # Recompute over the event *without* the chain fields so the
        # hash is over the canonical event body + prev_hash only.
        body = {k: v for k, v in obj.items() if k not in {"prev_hash", "entry_hash"}}
        canonical = json.dumps(body, separators=(",", ":"), sort_keys=True)
        recomputed = chain_event(canonical, prev).entry_hash
        if recomputed != claimed_entry:
            return False
        prev = claimed_entry
        last = claimed_entry
    if expected_head is not None and last is not None and expected_head != last:
        return False
    return True


# ---------------------------------------------------------------------------
# Merkle tree
# ---------------------------------------------------------------------------


def merkle_root(leaves: Sequence[str]) -> str:
    """Compute the SHA-256 Merkle root of hex leaves.

    Leaves are treated as hex digests. Odd levels duplicate the last
    node (Bitcoin-style) to keep the tree balanced. Returns
    :data:`GENESIS_HASH` for an empty list so callers can always
    publish a root.
    """
    if not leaves:
        return GENESIS_HASH
    level: List[bytes] = [bytes.fromhex(h) for h in leaves]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        nxt: List[bytes] = []
        for i in range(0, len(level), 2):
            nxt.append(sha256_bytes(level[i] + level[i + 1]))
        level = nxt
    return level[0].hex()


# ---------------------------------------------------------------------------
# Ed25519 signer
# ---------------------------------------------------------------------------


class AuditChainSigner:
    """Thread-safe Ed25519 signer for Merkle roots.

    Loads the signing key lazily so that importing this module never
    fails in environments without a configured key (e.g., CI without
    secrets). Call :meth:`is_enabled` to check before signing.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sk: Optional[Ed25519PrivateKey] = None
        self._pk_hex: Optional[str] = None
        self._loaded = False

    def _load(self) -> None:
        if self._loaded:
            return
        with self._lock:
            if self._loaded:
                return
            sk = self._load_from_path() or self._load_from_hex()
            if sk is not None:
                self._sk = sk
                pk = sk.public_key().public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                )
                self._pk_hex = pk.hex()
            else:
                logger.warning(
                    "audit_signer_disabled reason=no_key_configured "
                    "set AUDIT_SIGNING_KEY_PATH or AUDIT_SIGNING_KEY_HEX to enable"
                )
            self._loaded = True

    @staticmethod
    def _load_from_path() -> Optional[Ed25519PrivateKey]:
        # Accept either AUDIT_SIGNING_KEY_PATH (explicit path) or
        # AUDIT_SIGNING_KEY_FILE (Docker secret convention used elsewhere
        # in Outside: <VAR>_FILE points at /run/secrets/<name>).
        path = os.environ.get("AUDIT_SIGNING_KEY_PATH") or os.environ.get(
            "AUDIT_SIGNING_KEY_FILE"
        )
        if not path or not os.path.isfile(path):
            return None
        try:
            with open(path, "rb") as fh:
                data = fh.read()
            key = serialization.load_pem_private_key(data, password=None)
        except (OSError, ValueError) as exc:
            logger.error("audit_signer_load_failed path=%s error=%s", path, exc)
            return None
        if not isinstance(key, Ed25519PrivateKey):
            logger.error("audit_signer_wrong_algo path=%s type=%s", path, type(key).__name__)
            return None
        return key

    @staticmethod
    def _load_from_hex() -> Optional[Ed25519PrivateKey]:
        seed_hex = os.environ.get("AUDIT_SIGNING_KEY_HEX")
        if not seed_hex:
            return None
        try:
            seed = bytes.fromhex(seed_hex)
        except ValueError:
            logger.error("audit_signer_invalid_hex")
            return None
        if len(seed) != 32:
            logger.error("audit_signer_seed_len=%d expected=32", len(seed))
            return None
        return Ed25519PrivateKey.from_private_bytes(seed)

    def is_enabled(self) -> bool:
        self._load()
        return self._sk is not None

    def sign_root(self, root_hex: str) -> Optional[str]:
        """Return hex Ed25519 signature over ``root_hex`` bytes, or None."""
        self._load()
        if self._sk is None:
            return None
        return self._sk.sign(bytes.fromhex(root_hex)).hex()

    def public_key_hex(self) -> Optional[str]:
        self._load()
        return self._pk_hex


def verify_merkle_signature(root_hex: str, signature_hex: str, public_key_hex: str) -> bool:
    """Verify an Ed25519 signature over a Merkle root. Returns True iff valid."""
    try:
        pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        pk.verify(bytes.fromhex(signature_hex), bytes.fromhex(root_hex))
    except (InvalidSignature, ValueError):
        return False
    return True


# ---------------------------------------------------------------------------
# Epoch manifest emission
# ---------------------------------------------------------------------------


def emit_merkle_manifest(
    directory: str,
    epoch_start: int,
    epoch_end: int,
    leaves: Sequence[str],
    signer: AuditChainSigner,
) -> str:
    """Write ``audit.merkle.<epoch_start>.json`` and return its path.

    The manifest is written even when the signer is disabled — the
    signature and public_key fields are then null, which still lets
    verifiers confirm chain integrity and attach signatures later.
    """
    root = merkle_root(leaves)
    sig = signer.sign_root(root) if signer.is_enabled() else None
    pk = signer.public_key_hex() if signer.is_enabled() else None
    payload = {
        "epoch_start": int(epoch_start),
        "epoch_end": int(epoch_end),
        "leaf_count": len(leaves),
        "merkle_root": root,
        "signature": sig,
        "public_key": pk,
        "generated_at": int(time.time()),
    }
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, f"audit.merkle.{int(epoch_start)}.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, sort_keys=True, separators=(",", ":"))
    return path


# Module-level default signer; cheap to import, lazy to load a key.
default_signer = AuditChainSigner()
