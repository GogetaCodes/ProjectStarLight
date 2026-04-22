"""
Train ML models from the CICIDS2017 CSV collection.

Merges all ``*.pcap_ISCX.csv`` files from ``--data-dir`` (or the
``CICIDS2017_DIR`` env var) into a single training frame, fits the
anomaly detector + threat classifier + payload analyzer placeholders,
and writes artifacts to the shared model cache so the backend can
hot-load them on the next restart.

Run (inside the backend container so paths + CUDA line up with runtime):
    docker exec -it aegis-backend python -m ml.train_models \
        --data-dir /data/cicids2017 \
        --output-dir /var/lib/aegis/models

Or on the host:
    python -m backend.ml.train_models \
        --data-dir "C:\\Users\\you\\Downloads\\MachineLearningCVE" \
        --output-dir backend/ml/models
"""
from __future__ import annotations

import argparse
import glob
import logging
import os
import sys
import time
from typing import List

import numpy as np
import pandas as pd

# Allow running both as `python -m backend.ml.train_models` and
# `python -m ml.train_models` (inside container where backend is CWD).
if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ml.training_pipeline import ModelTrainingPipeline  # type: ignore  # noqa: E402

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
)
log = logging.getLogger("train_models")


def _find_csvs(data_dir: str) -> List[str]:
    patterns = ["*.pcap_ISCX.csv", "*ISCX*.csv", "*.csv"]
    for pat in patterns:
        hits = sorted(glob.glob(os.path.join(data_dir, pat)))
        if hits:
            return hits
    return []


def _merge_csvs(csv_paths: List[str], merged_out: str, max_rows: int | None) -> str:
    """Merge CIC CSVs into a single file so the pipeline can load one frame."""
    log.info("Merging %d CSVs -> %s", len(csv_paths), merged_out)
    frames = []
    total = 0
    for p in csv_paths:
        log.info("  loading %s", os.path.basename(p))
        df = pd.read_csv(p, low_memory=False)
        frames.append(df)
        total += len(df)
        if max_rows and total >= max_rows:
            log.info("  max-rows cap reached at %d rows", total)
            break
    merged = pd.concat(frames, ignore_index=True)
    if max_rows and len(merged) > max_rows:
        merged = merged.sample(n=max_rows, random_state=42).reset_index(drop=True)
    # Some CIC CSVs embed ±Inf; strip so the pipeline can scale cleanly.
    merged = merged.replace([np.inf, -np.inf], np.nan).dropna()
    merged.to_csv(merged_out, index=False)
    log.info("Merged frame: %d rows x %d cols", len(merged), merged.shape[1])
    return merged_out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--data-dir",
        default=os.environ.get("CICIDS2017_DIR", "datasets/cicids2017"),
        help="Directory containing CICIDS2017 *.pcap_ISCX.csv files",
    )
    parser.add_argument(
        "--output-dir",
        default=os.environ.get("MODEL_CACHE_DIR", "backend/ml/models"),
        help="Where to write trained model artifacts",
    )
    parser.add_argument(
        "--max-rows",
        type=int,
        default=int(os.environ.get("TRAIN_MAX_ROWS", "300000")),
        help="Cap training rows (0 = no cap). Default 300k for fast dev training.",
    )
    args = parser.parse_args()

    if not os.path.isdir(args.data_dir):
        log.error("data-dir not found: %s", args.data_dir)
        return 2

    csv_paths = _find_csvs(args.data_dir)
    if not csv_paths:
        log.error("No CSVs found in %s", args.data_dir)
        return 2

    os.makedirs(args.output_dir, exist_ok=True)
    merged_csv = os.path.join(args.output_dir, "_cicids2017_merged.csv")
    cap = args.max_rows if args.max_rows and args.max_rows > 0 else None
    _merge_csvs(csv_paths, merged_csv, cap)

    log.info("Training against %s -> %s", merged_csv, args.output_dir)
    start = time.time()
    pipeline = ModelTrainingPipeline(
        dataset_dir=args.data_dir, output_dir=args.output_dir
    )
    pipeline.train_all_models(merged_csv)
    elapsed = time.time() - start
    log.info("Training complete in %.1fs", elapsed)

    # Write a manifest so the UI can surface training date / row count.
    manifest = {
        "trained_at_utc": pd.Timestamp.utcnow().isoformat(),
        "duration_seconds": round(elapsed, 1),
        "source_csvs": [os.path.basename(p) for p in csv_paths],
        "rows_used": cap,
        "artifacts": sorted(
            f for f in os.listdir(args.output_dir) if not f.startswith("_")
        ),
    }
    import json
    with open(os.path.join(args.output_dir, "training_manifest.json"), "w") as fh:
        json.dump(manifest, fh, indent=2)
    log.info("Wrote training_manifest.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
