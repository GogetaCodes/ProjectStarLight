"""
Train ML models from CICIDS2017 and/or UNSW-NB15 datasets.

Supported --dataset modes:
  * ``cicids2017`` — merges all ``*.pcap_ISCX.csv`` under ``--data-dir``
    (or ``$CICIDS2017_DIR``) and trains the end-to-end pipeline.
  * ``unsw-nb15``  — loads ``UNSW_NB15_training-set.csv`` and (if present)
    ``UNSW_NB15_testing-set.csv`` from ``--data-dir`` (or ``$UNSW_NB15_DIR``).
  * ``combined``   — trains on CICIDS2017, then fine-tunes/continues on
    UNSW-NB15 using the same output directory (XGBoost artifact is
    overwritten with the UNSW-trained model; the CIC anomaly detector
    remains as the unsupervised baseline).

Run (inside the backend container, GPU override active):
    docker exec -it outside-backend python -m ml.train_models \
        --dataset unsw-nb15 \
        --data-dir /data/unsw-nb15 \
        --output-dir /var/lib/outside/models

Or on the host (G:\\ drive layout):
    python -m backend.ml.train_models \
        --dataset combined \
        --cic-dir  "G:/outside-data/datasets/cicids2017" \
        --unsw-dir "G:/outside-data/datasets/unsw-nb15" \
        --output-dir "G:/outside-data/models"
"""
from __future__ import annotations

import argparse
import glob
import logging
import os
import sys
import time
from typing import List, Optional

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


def _resolve_unsw_paths(data_dir: str) -> tuple[str, Optional[str]]:
    train = os.path.join(data_dir, "UNSW_NB15_training-set.csv")
    test = os.path.join(data_dir, "UNSW_NB15_testing-set.csv")
    if not os.path.isfile(train):
        # fall back to any CSV with "training" in the name
        hits = sorted(glob.glob(os.path.join(data_dir, "*training*.csv")))
        if not hits:
            raise FileNotFoundError(
                f"UNSW-NB15 training CSV not found under {data_dir}"
            )
        train = hits[0]
    if not os.path.isfile(test):
        hits = sorted(glob.glob(os.path.join(data_dir, "*testing*.csv")))
        test = hits[0] if hits else None
    return train, test


def _train_cicids(pipeline: ModelTrainingPipeline, data_dir: str,
                  output_dir: str, max_rows: Optional[int]) -> List[str]:
    csv_paths = _find_csvs(data_dir)
    if not csv_paths:
        raise FileNotFoundError(f"No CICIDS2017 CSVs found in {data_dir}")
    merged_csv = os.path.join(output_dir, "_cicids2017_merged.csv")
    _merge_csvs(csv_paths, merged_csv, max_rows)
    pipeline.train_all_models(merged_csv)
    return [os.path.basename(p) for p in csv_paths]


def _train_unsw(pipeline: ModelTrainingPipeline, data_dir: str) -> List[str]:
    train_csv, test_csv = _resolve_unsw_paths(data_dir)
    pipeline.train_all_unsw_nb15(train_csv, test_csv)
    src = [os.path.basename(train_csv)]
    if test_csv:
        src.append(os.path.basename(test_csv))
    return src


def _train_combined(
    pipeline: ModelTrainingPipeline,
    cic_dir: str,
    unsw_dir: str,
    output_dir: str,
    max_rows: Optional[int],
) -> List[str]:
    """REM-001d Path B: true single-classifier merge of CIC + UNSW."""
    csv_paths = _find_csvs(cic_dir)
    if not csv_paths:
        raise FileNotFoundError(f"No CICIDS2017 CSVs found in {cic_dir}")
    merged_csv = os.path.join(output_dir, "_cicids2017_merged.csv")
    if not (os.path.isfile(merged_csv) and os.path.getsize(merged_csv) > 0):
        _merge_csvs(csv_paths, merged_csv, max_rows)
    else:
        log.info("Reusing existing merged CIC CSV: %s", merged_csv)

    train_csv, test_csv = _resolve_unsw_paths(unsw_dir)
    pipeline.train_all_combined(merged_csv, train_csv, test_csv)
    src = [os.path.basename(p) for p in csv_paths]
    src.append(os.path.basename(train_csv))
    if test_csv:
        src.append(os.path.basename(test_csv))
    return src


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dataset",
        choices=("cicids2017", "unsw-nb15", "combined"),
        default=os.environ.get("TRAIN_DATASET", "cicids2017"),
        help="Which dataset to train on (default: cicids2017).",
    )
    parser.add_argument(
        "--data-dir",
        default=None,
        help="Data directory (single-dataset modes). Overrides per-dataset env vars.",
    )
    parser.add_argument(
        "--cic-dir",
        default=os.environ.get("CICIDS2017_DIR", "/data/cicids2017"),
        help="CICIDS2017 directory (used by cicids2017 and combined modes).",
    )
    parser.add_argument(
        "--unsw-dir",
        default=os.environ.get("UNSW_NB15_DIR", "/data/unsw-nb15"),
        help="UNSW-NB15 directory (used by unsw-nb15 and combined modes).",
    )
    parser.add_argument(
        "--output-dir",
        default=os.environ.get("MODEL_CACHE_DIR", "/var/lib/outside/models"),
        help="Where to write trained model artifacts.",
    )
    parser.add_argument(
        "--max-rows",
        type=int,
        default=int(os.environ.get("TRAIN_MAX_ROWS", "0")),
        help="Row cap for CICIDS2017 merge (0 = full dataset).",
    )
    args = parser.parse_args()

    os.makedirs(args.output_dir, exist_ok=True)
    cap = args.max_rows if args.max_rows and args.max_rows > 0 else None

    # Resolve per-dataset paths (honour --data-dir for single-dataset modes)
    cic_dir = args.data_dir if (args.dataset == "cicids2017" and args.data_dir) else args.cic_dir
    unsw_dir = args.data_dir if (args.dataset == "unsw-nb15" and args.data_dir) else args.unsw_dir

    pipeline = ModelTrainingPipeline(
        dataset_dir=(cic_dir if args.dataset != "unsw-nb15" else unsw_dir),
        output_dir=args.output_dir,
    )

    start = time.time()
    sources: List[str] = []
    if args.dataset == "cicids2017":
        if not os.path.isdir(cic_dir):
            log.error("CICIDS2017 dir not found: %s", cic_dir); return 2
        sources = _train_cicids(pipeline, cic_dir, args.output_dir, cap)
    elif args.dataset == "unsw-nb15":
        if not os.path.isdir(unsw_dir):
            log.error("UNSW-NB15 dir not found: %s", unsw_dir); return 2
        sources = _train_unsw(pipeline, unsw_dir)
    else:  # combined
        if not os.path.isdir(cic_dir) or not os.path.isdir(unsw_dir):
            log.error("Combined mode needs both --cic-dir and --unsw-dir present"); return 2
        log.info("=== Combined mode: true CIC+UNSW merge (single classifier) ===")
        sources = _train_combined(pipeline, cic_dir, unsw_dir, args.output_dir, cap)

    elapsed = time.time() - start
    log.info("Training complete in %.1fs", elapsed)

    manifest = {
        "trained_at_utc": pd.Timestamp.utcnow().isoformat(),
        "duration_seconds": round(elapsed, 1),
        "dataset": args.dataset,
        "source_csvs": sources,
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
