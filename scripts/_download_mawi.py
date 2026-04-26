"""REM-016c -- Download a 24h MAWI 2026 (WIDE-B) PCAP slice for DANN domain alignment.

MAWI traces are pre-anonymised at source via ``tcpdpriv`` (the WIDE project's
anonymisation tool); the dump files contain only L2-L4 headers, never
application payloads. Even so, the project license restricts the data to
research use -- this script is read-only and does not redistribute the
artefact, only fetches it locally.

Default sample point: a single 24h slice from the WIDE-B archive's 2026 Q1
window (one transit-link tap). See https://mawi.wide.ad.jp/mawi/ for the
canonical archive index. The exact URL is supplied via ``--url`` because
MAWI rotates archive paths quarterly; bake the chosen URL + SHA-256 into a
runbook entry rather than hard-coding here so a CI replay is reproducible.

Usage::

    python scripts/_download_mawi.py \\
        --url https://mawi.wide.ad.jp/mawi/samplepoint-F/2026/<slice>.pcap.gz \\
        --sha256 <expected-sha-256> \\
        --out TrainingData/mawi_2026/202604XX_24h.pcap.gz

Without ``--sha256`` the script refuses to run -- a checksum is the only
guard against silent archive mutation between download and training.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import sys
import urllib.request
from typing import Optional


def _sha256_of(path: str, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for blk in iter(lambda: fh.read(chunk), b""):
            h.update(blk)
    return h.hexdigest()


def main(argv: Optional[list] = None) -> int:
    p = argparse.ArgumentParser(description="REM-016c MAWI 2026 fetch")
    p.add_argument("--url", required=True,
                   help="Canonical MAWI archive URL for the chosen 24h slice "
                        "(see https://mawi.wide.ad.jp/mawi/).")
    p.add_argument("--sha256", required=True,
                   help="Expected SHA-256 of the downloaded artefact. "
                        "Refuses to run without one -- this is the only guard "
                        "against silent archive mutation.")
    p.add_argument("--out", required=True,
                   help="Output path for the downloaded .pcap.gz.")
    p.add_argument("--force", action="store_true",
                   help="Overwrite the output if it already exists and matches "
                        "the checksum.")
    args = p.parse_args(argv)

    expected = args.sha256.lower().strip()
    if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
        print(f"ERROR: --sha256 must be 64 hex chars, got {args.sha256!r}",
              file=sys.stderr)
        return 2

    if os.path.isfile(args.out) and not args.force:
        actual = _sha256_of(args.out)
        if actual == expected:
            print(f"[+] {args.out} already present and checksum matches "
                  f"({expected[:12]}...) -- skipping download.")
            return 0
        print(f"WARN: {args.out} exists but checksum {actual[:12]}... != "
              f"expected {expected[:12]}... -- re-downloading.",
              file=sys.stderr)

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    tmp = args.out + ".part"
    print(f"[*] Fetching MAWI 2026 slice: {args.url}")
    urllib.request.urlretrieve(args.url, tmp)
    actual = _sha256_of(tmp)
    if actual != expected:
        os.remove(tmp)
        print(f"ERROR: SHA-256 mismatch -- expected {expected}, got {actual}. "
              f"The remote artefact has changed; verify the URL+checksum from "
              f"the MAWI archive index before retrying.", file=sys.stderr)
        return 3
    os.replace(tmp, args.out)
    size_mb = os.path.getsize(args.out) / (1024 ** 2)
    print(f"[+] Downloaded {args.out} ({size_mb:.1f} MiB), SHA-256 OK.")
    print()
    print("Next:")
    print(f"  python scripts/_extract_pcap_to_canonical.py \\")
    print(f"    --pcap {args.out} \\")
    print(f"    --out TrainingData/_canonical/mawi_2026.parquet \\")
    print(f"    --domain-id 2")
    return 0


if __name__ == "__main__":
    sys.exit(main())
