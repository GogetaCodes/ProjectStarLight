#!/usr/bin/env python3
"""
scripts/pull_model.py
=====================
Pull an LLM weight file, record its SHA-256 digest, and sign the manifest
with the Ed25519 ``llm_manifest_signing_key`` secret (BF7).

Usage::

    python scripts/pull_model.py \
        --source https://example.com/llama3.1-8b-instruct-q4_K_M.gguf \
        --model-name llama3.1-8b-instruct-q4_K_M \
        --out-dir /var/lib/outside/llm \
        --signing-key .secrets/llm_manifest_signing_key

The resulting ``manifest.json`` is what ``backend/llm/manifest.py`` verifies
at container start time. The script is intentionally dependency-light:
``urllib`` for download, ``cryptography`` for Ed25519.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Tuple

# Allow running this script without installing the backend package.
_BACKEND = Path(__file__).resolve().parent.parent / "backend"
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from llm.manifest import sign_manifest  # noqa: E402  (path setup above)


_ALLOWED_SCHEMES = {"https", "file"}
_CHUNK = 1024 * 1024  # 1 MiB


def _validated_url(raw: str) -> str:
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme not in _ALLOWED_SCHEMES:
        raise SystemExit(f"refusing to fetch non-https source: {raw!r}")
    return raw


def _download(url: str, dest: Path) -> Tuple[int, str]:
    """Stream ``url`` to ``dest`` returning (size, sha256_hex)."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    hasher = hashlib.sha256()
    size = 0
    # URL scheme is validated against an allowlist in _validated_url.
    with urllib.request.urlopen(url) as resp, dest.open("wb") as fh:  # noqa: S310
        while True:
            chunk = resp.read(_CHUNK)
            if not chunk:
                break
            fh.write(chunk)
            hasher.update(chunk)
            size += len(chunk)
    return size, hasher.hexdigest()


def _hash_local(path: Path) -> Tuple[int, str]:
    hasher = hashlib.sha256()
    size = 0
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(_CHUNK), b""):
            hasher.update(chunk)
            size += len(chunk)
    return size, hasher.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description="Outside LLM model pull + sign")
    ap.add_argument("--source", required=True, help="https:// URL or file path")
    ap.add_argument("--model-name", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--signing-key", required=True, help="Ed25519 PEM private key path")
    ap.add_argument("--issuer", default="Kiroba Systems")
    ap.add_argument("--manifest-name", default="manifest.json")
    args = ap.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    src = args.source
    if src.startswith(("http://", "https://")):
        url = _validated_url(src)
        target = out_dir / Path(urllib.parse.urlparse(url).path).name
        print(f"[pull_model] downloading {url} -> {target}", file=sys.stderr)
        size, digest_hex = _download(url, target)
    else:
        local = Path(src).resolve()
        if not local.is_file():
            print(f"[pull_model] source file not found: {local}", file=sys.stderr)
            return 2
        target = out_dir / local.name
        if target.resolve() != local:
            target.write_bytes(local.read_bytes())
        size, digest_hex = _hash_local(target)

    manifest = {
        "model_name": args.model_name,
        "model_digest": f"sha256:{digest_hex}",
        "file_size": size,
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "issuer": args.issuer,
    }

    key_path = Path(args.signing_key)
    if not key_path.is_file():
        print(f"[pull_model] signing key not found: {key_path}", file=sys.stderr)
        return 3
    key_pem = key_path.read_bytes()
    manifest["signature"] = sign_manifest(manifest, key_pem)

    manifest_path = out_dir / args.manifest_name
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True))
    os.chmod(manifest_path, 0o640)

    print(
        f"[pull_model] wrote manifest={manifest_path} "
        f"model={args.model_name} digest={manifest['model_digest']} size={size}",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
