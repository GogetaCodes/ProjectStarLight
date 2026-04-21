"""Unit tests for BF6 audit hash chain + Merkle + Ed25519 signing."""
from __future__ import annotations

import json
import os
import tempfile

import pytest

from utils import audit_chain
from utils.audit_chain import (
    GENESIS_HASH,
    AuditChainSigner,
    chain_event,
    emit_merkle_manifest,
    merkle_root,
    verify_chain,
    verify_merkle_signature,
)


def _canonical(obj: dict) -> str:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True)


def test_chain_event_is_deterministic():
    body = _canonical({"action": "TEST", "n": 1})
    a = chain_event(body, GENESIS_HASH)
    b = chain_event(body, GENESIS_HASH)
    assert a.entry_hash == b.entry_hash
    assert a.prev_hash == GENESIS_HASH


def test_chain_event_depends_on_prev_hash():
    body = _canonical({"action": "TEST"})
    head0 = chain_event(body, GENESIS_HASH).entry_hash
    head1 = chain_event(body, head0).entry_hash
    assert head0 != head1
    assert head1 != GENESIS_HASH


def test_verify_chain_happy_path():
    events = [
        {"action": "A", "i": 1},
        {"action": "B", "i": 2},
        {"action": "C", "i": 3},
    ]
    lines = []
    prev = GENESIS_HASH
    for ev in events:
        body = _canonical(ev)
        ce = chain_event(body, prev)
        wire = {**ev, "prev_hash": ce.prev_hash, "entry_hash": ce.entry_hash}
        lines.append(json.dumps(wire, separators=(",", ":"), sort_keys=True))
        prev = ce.entry_hash
    assert verify_chain(lines, expected_head=prev) is True


def test_verify_chain_detects_tamper():
    body = _canonical({"action": "A"})
    ce = chain_event(body, GENESIS_HASH)
    wire = {"action": "A", "prev_hash": ce.prev_hash, "entry_hash": ce.entry_hash}
    line = json.dumps(wire, separators=(",", ":"), sort_keys=True)

    # Tamper with action payload
    bad = json.loads(line)
    bad["action"] = "EVIL"
    tampered = json.dumps(bad, separators=(",", ":"), sort_keys=True)
    assert verify_chain([tampered]) is False


def test_merkle_root_empty_is_genesis():
    assert merkle_root([]) == GENESIS_HASH


def test_merkle_root_single_leaf_reflects_leaf():
    leaf = "a" * 64
    assert merkle_root([leaf]) == leaf


def test_merkle_root_stable_and_branching():
    leaves_even = ["aa" * 32, "bb" * 32, "cc" * 32, "dd" * 32]
    leaves_odd = ["aa" * 32, "bb" * 32, "cc" * 32]
    r_even = merkle_root(leaves_even)
    r_odd = merkle_root(leaves_odd)
    # Both are 32-byte hex digests
    assert len(r_even) == 64
    assert len(r_odd) == 64
    assert r_even != r_odd


def test_ed25519_sign_and_verify_roundtrip(monkeypatch):
    seed = os.urandom(32).hex()
    monkeypatch.setenv("AUDIT_SIGNING_KEY_HEX", seed)
    signer = AuditChainSigner()
    assert signer.is_enabled() is True
    root = merkle_root(["11" * 32, "22" * 32])
    sig = signer.sign_root(root)
    pk = signer.public_key_hex()
    assert sig is not None and pk is not None
    assert verify_merkle_signature(root, sig, pk) is True
    # Flip a bit in the signature -> must not verify
    bad = bytearray.fromhex(sig)
    bad[0] ^= 0x01
    assert verify_merkle_signature(root, bad.hex(), pk) is False


def test_signer_disabled_without_key(monkeypatch):
    monkeypatch.delenv("AUDIT_SIGNING_KEY_HEX", raising=False)
    monkeypatch.delenv("AUDIT_SIGNING_KEY_PATH", raising=False)
    signer = AuditChainSigner()
    assert signer.is_enabled() is False
    assert signer.sign_root("ab" * 32) is None


def test_emit_merkle_manifest_unsigned_shape(monkeypatch, tmp_path):
    monkeypatch.delenv("AUDIT_SIGNING_KEY_HEX", raising=False)
    monkeypatch.delenv("AUDIT_SIGNING_KEY_PATH", raising=False)
    signer = AuditChainSigner()
    path = emit_merkle_manifest(
        directory=str(tmp_path),
        epoch_start=1_713_657_600,
        epoch_end=1_713_661_200,
        leaves=["aa" * 32, "bb" * 32],
        signer=signer,
    )
    payload = json.loads(open(path, "r", encoding="utf-8").read())
    assert payload["leaf_count"] == 2
    assert payload["signature"] is None
    assert payload["public_key"] is None
    assert len(payload["merkle_root"]) == 64


def test_emit_merkle_manifest_signed(monkeypatch, tmp_path):
    monkeypatch.setenv("AUDIT_SIGNING_KEY_HEX", os.urandom(32).hex())
    signer = AuditChainSigner()
    path = emit_merkle_manifest(
        directory=str(tmp_path),
        epoch_start=1,
        epoch_end=2,
        leaves=["cc" * 32],
        signer=signer,
    )
    payload = json.loads(open(path, "r", encoding="utf-8").read())
    assert payload["signature"] is not None
    assert payload["public_key"] is not None
    assert verify_merkle_signature(
        payload["merkle_root"], payload["signature"], payload["public_key"]
    )
