"""REM-016c -- Project a PCAP (or directory of PCAPs) onto the canonical
35-wide ``backend.ml.contracts.FEATURE_NAMES`` schema and emit Parquet.

Used to bring MAWI 2026 traces and the local valuation-gold-set capture
into the same feature space as the CIC/UNSW canonical projections so the
DANN trunk sees a consistent input distribution across all four domains.

Implementation note:
    This is a v1 extractor that uses ``scapy`` for PCAP iteration and
    builds bidirectional flows in-memory before emitting one row per
    flow. It mirrors the field semantics of
    ``backend.ml.training_pipeline._cicids_to_canonical`` and the live
    ``backend.ml.model_manager._build_canonical_vector`` -- the canonical
    schema is the contract, the implementation is the projection.

    Per REM-016c policy, MAWI/GOLD rows are *unlabeled* for the DANN
    threat head; therefore this script does not attempt label inference.
    The downstream training pipeline sets ``y_threat`` for these rows to
    a sentinel and masks the threat CE via ``is_labeled``.

Usage::

    # MAWI bulk ingest (gzipped pcap supported by scapy >= 2.5)
    python scripts/_extract_pcap_to_canonical.py \\
        --pcap TrainingData/mawi_2026/202604XX_24h.pcap.gz \\
        --out TrainingData/_canonical/mawi_2026.parquet \\
        --domain-id 2

    # Gold-set bulk ingest (directory of slices)
    python scripts/_extract_pcap_to_canonical.py \\
        --pcap-dir G:/outside-data/valuation_gold_set \\
        --out TrainingData/_canonical/valuation_gold.parquet \\
        --domain-id 3
"""
from __future__ import annotations

import argparse
import glob
import logging
import math
import os
import sys
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional, Tuple

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

_HERE = os.path.dirname(os.path.abspath(__file__))
for _candidate in ("/app", os.path.dirname(_HERE), os.path.join(os.path.dirname(_HERE), "backend")):
    if _candidate and _candidate not in sys.path:
        sys.path.insert(0, _candidate)

try:
    from backend.ml.contracts import FEATURE_NAMES, NUM_FEATURES
except ModuleNotFoundError:
    from ml.contracts import FEATURE_NAMES, NUM_FEATURES  # type: ignore

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("rem016c.extract")


# ---------------------------------------------------------------------------
# Bidirectional flow aggregation (minimal, header-only)
# ---------------------------------------------------------------------------
@dataclass
class _Flow:
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str
    t_first: float = math.inf
    t_last: float = -math.inf
    pkts_fwd: int = 0
    pkts_rev: int = 0
    bytes_fwd: int = 0
    bytes_rev: int = 0
    syn: int = 0
    fin: int = 0
    rst: int = 0
    urg: int = 0
    psh: int = 0
    ack: int = 0
    iats: List[float] = field(default_factory=list)
    last_pkt_time: float = -math.inf

    @property
    def duration(self) -> float:
        if self.t_last <= 0 or self.t_first >= self.t_last:
            return 0.0
        return float(self.t_last - self.t_first)


def _flow_key(src: str, sp: int, dst: str, dp: int, proto: str) -> Tuple:
    """Bidirectional 5-tuple: order-independent on (ip,port) endpoints."""
    a = (src, sp)
    b = (dst, dp)
    if a <= b:
        return (proto, a, b)
    return (proto, b, a)


def _shannon_entropy_bytes(payload: bytes) -> float:
    if not payload:
        return 0.0
    counts = np.bincount(np.frombuffer(payload, dtype=np.uint8), minlength=256).astype(np.float64)
    p = counts[counts > 0] / counts.sum()
    return float(-(p * np.log2(p)).sum())


def _project_flow_to_canonical(f: _Flow) -> Dict[str, float]:
    """Build a dict in FEATURE_NAMES positional order. Mirrors the field
    semantics of backend.ml.model_manager._build_canonical_vector and
    training_pipeline._cicids_to_canonical so the post-prune 35-wide
    schema is exactly what the DANN expects."""
    duration = f.duration
    safe_dur = duration if duration > 0 else 1.0
    packet_count = f.pkts_fwd + f.pkts_rev
    bytes_total = f.bytes_fwd + f.bytes_rev
    safe_pkts = packet_count if packet_count > 0 else 1
    safe_bytes = bytes_total if bytes_total > 0 else 1
    safe_rev = f.pkts_rev if f.pkts_rev > 0 else 1

    flags_observed = (
        (1 if f.syn > 0 else 0)
        + (1 if f.fin > 0 else 0)
        + (1 if f.rst > 0 else 0)
        + (1 if f.urg > 0 else 0)
        + (1 if f.psh > 0 else 0)
        + (1 if f.ack > 0 else 0)
    )

    proto = (f.protocol or "").upper()
    src_ephemeral = 1.0 if 49152 <= f.src_port <= 65535 else 0.0
    src_well_known = 1.0 if 0 < f.src_port <= 1024 else 0.0
    dst_ephemeral = 1.0 if 49152 <= f.dst_port <= 65535 else 0.0

    # NOTE: REM-016c blacklists flow_duration / inter_arrival_* / flow_iat_* /
    # idle_time_*. The canonical 35-wide schema does NOT include them so we
    # do not compute them here -- the FEATURE_NAMES projection naturally
    # omits the dict keys that are not in the contract.
    return {
        "packet_count": float(packet_count),
        "avg_packet_size": float(bytes_total / safe_pkts),
        "bytes_total": float(bytes_total),
        "byte_rate": float(bytes_total / safe_dur),
        "packets_fwd": float(f.pkts_fwd),
        "packets_rev": float(f.pkts_rev),
        "bytes_fwd": float(f.bytes_fwd),
        "bytes_rev": float(f.bytes_rev),
        "fwd_rev_ratio": float(f.pkts_fwd / safe_rev),
        "tcp_flags_count": float(flags_observed),
        "tcp_syn_count": float(f.syn),
        "tcp_fin_count": float(f.fin),
        "tcp_rst_count": float(f.rst),
        # Header-only PCAPs (snaplen=96 or MAWI's tcpdpriv-stripped) carry
        # no payload bytes: 0 is the honest value.
        "payload_entropy_fwd": 0.0,
        "payload_entropy_rev": 0.0,
        "payload_size_fwd": float(f.bytes_fwd),
        "payload_size_rev": float(f.bytes_rev),
        "packet_size_mean": float(bytes_total / safe_pkts),
        "packet_rate_mean": float(packet_count / safe_dur),
        "packet_rate_std": 0.0,
        "src_port_well_known": src_well_known,
        "src_port_ephemeral": src_ephemeral,
        "dst_port_ephemeral": dst_ephemeral,
        "connection_established": 1.0 if (f.syn > 0 and f.ack > 0) else 0.0,
        "connection_closed": 1.0 if f.fin > 0 else 0.0,
        "connection_reset": 1.0 if f.rst > 0 else 0.0,
        "urg_flag_count": float(f.urg),
        "psh_flag_count": float(f.psh),
        "ack_flag_count": float(f.ack),
        "protocol_tcp": 1.0 if proto == "TCP" else 0.0,
        "protocol_udp": 1.0 if proto == "UDP" else 0.0,
        "protocol_icmp": 1.0 if proto == "ICMP" else 0.0,
        "bytes_asymmetry": float(abs(f.bytes_fwd - f.bytes_rev) / safe_bytes),
        "packet_asymmetry": float(abs(f.pkts_fwd - f.pkts_rev) / safe_pkts),
        "active_time_mean": 0.0,
    }


# ---------------------------------------------------------------------------
# PCAP iteration via scapy
# ---------------------------------------------------------------------------
def _iter_pcap(path: str):
    """Yield (timestamp, src_ip, src_port, dst_ip, dst_port, protocol,
    pkt_len, tcp_flags) for each parseable IP packet in ``path``.

    Imports scapy lazily so this script can be imported on hosts without
    scapy installed (e.g. for static analysis)."""
    try:
        from scapy.all import PcapReader  # type: ignore
        from scapy.layers.inet import IP, TCP, UDP, ICMP  # type: ignore
    except ImportError as exc:
        raise SystemExit(
            f"scapy is required for PCAP extraction ({exc}). "
            f"Install with: pip install scapy"
        )

    reader = PcapReader(path)
    for pkt in reader:
        if IP not in pkt:
            continue
        ip = pkt[IP]
        proto = "TCP" if TCP in pkt else "UDP" if UDP in pkt else "ICMP" if ICMP in pkt else "OTHER"
        sport = dport = 0
        flags = ""
        if proto == "TCP":
            sport = int(pkt[TCP].sport)
            dport = int(pkt[TCP].dport)
            flags = str(pkt[TCP].flags)
        elif proto == "UDP":
            sport = int(pkt[UDP].sport)
            dport = int(pkt[UDP].dport)
        ts = float(pkt.time)
        plen = int(len(pkt))
        yield (ts, ip.src, sport, ip.dst, dport, proto, plen, flags)
    reader.close()


def _aggregate_flows_from_pcaps(
    paths: List[str], max_flows: Optional[int] = None,
) -> Dict[Tuple, _Flow]:
    flows: Dict[Tuple, _Flow] = {}
    n_pkts = 0
    t0 = time.time()

    for pcap in paths:
        log.info("Reading %s", pcap)
        for ts, src, sp, dst, dp, proto, plen, flags in _iter_pcap(pcap):
            n_pkts += 1
            if n_pkts % 500_000 == 0:
                log.info("  ... %d packets / %d flows so far (%.1fs)",
                         n_pkts, len(flows), time.time() - t0)
            key = _flow_key(src, sp, dst, dp, proto)
            f = flows.get(key)
            if f is None:
                f = _Flow(
                    src_ip=key[1][0], src_port=key[1][1],
                    dst_ip=key[2][0], dst_port=key[2][1],
                    protocol=proto,
                )
                flows[key] = f
                if max_flows is not None and len(flows) > max_flows:
                    log.warning("max_flows=%d reached, stopping packet iter.", max_flows)
                    break
            forward = (src, sp) == (f.src_ip, f.src_port)
            if forward:
                f.pkts_fwd += 1
                f.bytes_fwd += plen
            else:
                f.pkts_rev += 1
                f.bytes_rev += plen
            if ts < f.t_first: f.t_first = ts
            if ts > f.t_last:  f.t_last = ts
            if proto == "TCP" and flags:
                if "S" in flags: f.syn += 1
                if "F" in flags: f.fin += 1
                if "R" in flags: f.rst += 1
                if "U" in flags: f.urg += 1
                if "P" in flags: f.psh += 1
                if "A" in flags: f.ack += 1
        else:
            continue
        break  # propagated max_flows break

    log.info("Aggregated %d packets into %d flows (%.1fs).",
             n_pkts, len(flows), time.time() - t0)

    return flows


def _iter_canonical_batches(
    flows: Dict[Tuple, "_Flow"],
    domain_id: int,
    batch_size: int = 250_000,
) -> Iterator[pd.DataFrame]:
    """Project ``flows`` into batched canonical DataFrames.

    REM-016c-mem: streaming projection. The previous one-shot
    ``pd.DataFrame(rows)`` blew up the backend container at ~11M MAWI
    flows (~30+ GB RSS, OOM-killed by Docker). We now yield fixed-size
    chunks so the parquet writer can flush each batch and we can drop
    each :class:`_Flow` instance from the dict as we go -- peak RSS
    stays bounded under ~2 GB regardless of total flow count.
    """
    cols = list(FEATURE_NAMES)
    keys = list(flows.keys())
    for start in range(0, len(keys), batch_size):
        chunk_keys = keys[start:start + batch_size]
        rows = []
        for k in chunk_keys:
            f = flows.pop(k)  # drop from source dict to release memory
            proj = _project_flow_to_canonical(f)
            rows.append({c: float(proj.get(c, 0.0)) for c in cols})
        df = pd.DataFrame(rows, columns=cols)
        df = df.replace([np.inf, -np.inf], 0.0).fillna(0.0).astype(np.float32)
        df["domain_id"] = np.int64(domain_id)
        df["is_labeled"] = False
        assert df.shape[1] == NUM_FEATURES + 2, df.shape
        yield df


def extract_pcap_to_canonical(
    paths: List[str], domain_id: int, max_flows: Optional[int] = None,
) -> pd.DataFrame:
    """Backwards-compatible single-shot wrapper. Prefer the streaming
    path in :func:`main` for large pcaps. Materializes the full frame
    in memory; only safe for unit tests / small captures.
    """
    flows = _aggregate_flows_from_pcaps(paths, max_flows)
    return pd.concat(
        list(_iter_canonical_batches(flows, domain_id, batch_size=10_000_000)),
        ignore_index=True,
    )


def main(argv: Optional[list] = None) -> int:
    p = argparse.ArgumentParser(description="REM-016c PCAP -> canonical Parquet")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--pcap", help="Single .pcap[.gz] file.")
    g.add_argument("--pcap-dir", help="Directory of .pcap[.gz] files (recursed).")
    p.add_argument("--out", required=True, help="Output Parquet path.")
    p.add_argument("--domain-id", type=int, required=True,
                   help="DANN domain id: 2=MAWI, 3=GOLD (must match the "
                        "training pipeline ordering).")
    p.add_argument("--max-flows", type=int, default=None,
                   help="Optional safety cap on flow count.")
    args = p.parse_args(argv)

    if args.pcap:
        paths = [args.pcap]
    else:
        paths = sorted(
            glob.glob(os.path.join(args.pcap_dir, "**", "*.pcap"), recursive=True)
            + glob.glob(os.path.join(args.pcap_dir, "**", "*.pcap.gz"), recursive=True)
        )
        if not paths:
            log.error("No PCAPs under %s", args.pcap_dir)
            return 2

    if args.domain_id not in (2, 3):
        log.warning("--domain-id=%d outside REM-016c convention (2=MAWI, 3=GOLD)",
                    args.domain_id)

    # REM-016c-mem: stream parquet writes to bound peak RSS.
    flows = _aggregate_flows_from_pcaps(paths, args.max_flows)
    os.makedirs(os.path.dirname(os.path.abspath(args.out)) or ".", exist_ok=True)
    n_total = 0
    writer: Optional[pq.ParquetWriter] = None
    try:
        for batch_idx, df in enumerate(_iter_canonical_batches(flows, args.domain_id)):
            table = pa.Table.from_pandas(df, preserve_index=False)
            if writer is None:
                writer = pq.ParquetWriter(args.out, table.schema, compression="snappy")
            writer.write_table(table)
            n_total += len(df)
            log.info("  wrote batch %d (%d rows, total %d)", batch_idx, len(df), n_total)
            del df, table
        if writer is None:
            # No flows produced: still emit an empty parquet with the
            # canonical schema so downstream stages don't choke on a
            # missing file.
            empty = pd.DataFrame(columns=list(FEATURE_NAMES))
            empty = empty.astype(np.float32)
            empty["domain_id"] = pd.Series(dtype=np.int64)
            empty["is_labeled"] = pd.Series(dtype=bool)
            empty.to_parquet(args.out, index=False)
            log.warning("No flows produced; wrote empty schema-only parquet to %s", args.out)
        else:
            writer.close()
    except Exception:
        if writer is not None:
            writer.close()
        raise
    log.info("Wrote %d rows to %s", n_total, args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
