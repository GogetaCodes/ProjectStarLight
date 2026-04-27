"""
Inference latency benchmark for /api/v1/ml/score-flow.

Closes the "ML inference latency … must be produced after the training
run" gap called out in docs/audit/PERFORMANCE_IMPACT_LEDGER.md.

Usage:
    python scripts/bench_inference.py --base http://127.0.0.1:8000 \
        --api-key "$(cat .secrets/api_key)" --n 500
"""
from __future__ import annotations

import argparse
import json
import random
import statistics as stats
import sys
import time
from typing import List

import httpx


def make_flow(i: int) -> dict:
    """Generate a realistic-shape flow request."""
    rng = random.Random(i)
    return {
        "src_ip": f"10.0.{rng.randint(0, 255)}.{rng.randint(1, 254)}",
        "dst_ip": f"172.16.{rng.randint(0, 255)}.{rng.randint(1, 254)}",
        "src_port": rng.randint(1024, 65535),
        "dst_port": rng.choice([22, 80, 443, 445, 3389, 53, 8080, rng.randint(1024, 65535)]),
        "protocol": rng.choice(["TCP", "UDP"]),
        "duration": round(rng.uniform(0.01, 30.0), 3),
        "packets": rng.randint(1, 5000),
        "total_bytes": rng.randint(64, 10_000_000),
        "tcp_flags": rng.choice([None, "S", "SA", "PA", "FA", "R"]),
    }


def percentile(xs: List[float], p: float) -> float:
    xs = sorted(xs)
    k = max(0, min(len(xs) - 1, int(round((p / 100.0) * (len(xs) - 1)))))
    return xs[k]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8000")
    ap.add_argument("--api-key", required=True)
    ap.add_argument("--n", type=int, default=500, help="Requests to send (sequential)")
    ap.add_argument("--warmup", type=int, default=25)
    ap.add_argument("--out", default="docs/ml/inference_benchmark.md")
    args = ap.parse_args()

    url = f"{args.base.rstrip('/')}/api/v1/ml/score-flow"
    headers = {"X-API-Key": args.api_key.strip(), "Content-Type": "application/json"}

    wall: List[float] = []
    server: List[float] = []  # inference_time_ms reported by server
    errors = 0
    sample_response: dict | None = None

    with httpx.Client(timeout=30.0) as client:
        print(f"Warmup: {args.warmup} requests to {url}")
        for i in range(args.warmup):
            try:
                r = client.post(url, headers=headers, json=make_flow(i))
                if r.status_code != 200:
                    print(f"  warmup {i}: HTTP {r.status_code}: {r.text[:200]}")
            except Exception as e:
                print(f"  warmup {i}: {e}")

        print(f"Benchmark: {args.n} sequential requests")
        t_all = time.perf_counter()
        for i in range(args.n):
            t0 = time.perf_counter()
            try:
                r = client.post(url, headers=headers, json=make_flow(i + 1000))
                dt_ms = (time.perf_counter() - t0) * 1000.0
                if r.status_code == 200:
                    j = r.json()
                    wall.append(dt_ms)
                    server.append(float(j.get("inference_time_ms", 0.0)))
                    if sample_response is None:
                        sample_response = j
                else:
                    errors += 1
                    if errors <= 3:
                        print(f"  req {i}: HTTP {r.status_code}: {r.text[:200]}")
            except Exception as e:
                errors += 1
                if errors <= 3:
                    print(f"  req {i}: {e}")
        t_wall_all = time.perf_counter() - t_all

    if not wall:
        print("No successful responses. Aborting.")
        return 2

    def fmt(xs: List[float]) -> dict:
        return {
            "n": len(xs),
            "mean": round(stats.fmean(xs), 2),
            "median": round(stats.median(xs), 2),
            "p50": round(percentile(xs, 50), 2),
            "p95": round(percentile(xs, 95), 2),
            "p99": round(percentile(xs, 99), 2),
            "max": round(max(xs), 2),
            "min": round(min(xs), 2),
        }

    w = fmt(wall)
    s = fmt(server)
    tput = len(wall) / t_wall_all

    print("\n=== Results ===")
    print(f"Wall-clock latency (ms):   {json.dumps(w)}")
    print(f"Server inference_time_ms:  {json.dumps(s)}")
    print(f"Sequential throughput:     {tput:.1f} req/s over {t_wall_all:.2f} s")
    print(f"Errors: {errors} / {args.n}")

    # Write markdown report
    md = []
    md.append("# Inference Latency Benchmark\n")
    md.append(f"**Generated:** {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}\n")
    md.append(f"**Endpoint:** `POST {url}`\n")
    md.append(f"**Requests:** {args.n} sequential (warmup {args.warmup})\n")
    md.append(f"**Errors:** {errors}\n\n")
    md.append("## Latency distribution\n")
    md.append("| Source | n | mean | p50 | p95 | p99 | max |\n")
    md.append("|---|---|---|---|---|---|---|\n")
    md.append(f"| Wall-clock (HTTP round-trip) | {w['n']} | {w['mean']} | {w['p50']} | {w['p95']} | {w['p99']} | {w['max']} |\n")
    md.append(f"| Server-reported `inference_time_ms` | {s['n']} | {s['mean']} | {s['p50']} | {s['p95']} | {s['p99']} | {s['max']} |\n")
    md.append("\n## Throughput\n")
    md.append(f"Sequential single-client throughput: **{tput:.1f} req/s** over {t_wall_all:.2f}s.\n\n")
    md.append("## Comparison to documented targets\n")
    md.append("| Doc target | Measured (server-side) | Measured (wall) | Met? |\n")
    md.append("|---|---|---|---|\n")
    md.append(f"| PHASE_2_COMPLETE \"Combined ~14ms GPU / ~102ms CPU\" | {s['mean']} ms mean / {s['p95']} ms p95 | {w['mean']} ms mean / {w['p95']} ms p95 | see notes |\n")
    md.append(f"| PHASE_2_ML_GUIDE \"Inference (CPU) <50ms\" | p95 {s['p95']} ms | p95 {w['p95']} ms | {'YES' if s['p95'] < 50 else 'NO'} |\n\n")
    md.append("## Sample response (first successful call)\n")
    md.append("```json\n")
    md.append(json.dumps(sample_response, indent=2, default=str) + "\n")
    md.append("```\n")

    try:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.writelines(md)
        print(f"Wrote {args.out}")
    except OSError as e:
        print(f"Could not write {args.out}: {e}")

    return 0 if errors == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
