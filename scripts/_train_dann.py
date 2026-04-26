"""REM-016b -- Train the domain-adversarial threat classifier (DANN).

Reuses ``ModelTrainingPipeline.prepare_combined`` to load CIC+UNSW with
the canonical 42-feature projections + QuantileTransformer alignment,
then attaches a domain label vector (0=CIC, 1=UNSW) and trains the
DANN end-to-end.

Usage (inside aegis-backend container)::

    docker compose run --rm \\
      -v G:/aegis-data:/data \\
      -v "G:/OneDrive_1_4-23-2026/CSV Files:/unsw-data:ro" \\
      -v "${PWD}:/repo:ro" \\
      backend \\
      python /repo/scripts/_train_dann.py \\
        --cic-dir   /data/datasets/cicids2017 \\
        --unsw-dir  "/unsw-data/Training and Testing Sets" \\
        --output-dir /data/models \\
        --epochs 30 --batch-size 1024 --lambda-max 1.0

Writes ``threat_classifier_dann.pt`` and a manifest next to the existing
XGBoost artefacts so REM-016b's adversarial re-run can score the trunk
representation in isolation.
"""
from __future__ import annotations

import argparse
import glob
import json
import logging
import os
import sys
import time
from datetime import datetime, timezone
from typing import List, Optional

import numpy as np
import pandas as pd

# Importable both as ``backend.ml.*`` (host) and ``ml.*`` (container).
_HERE = os.path.dirname(os.path.abspath(__file__))
for _candidate in ("/app", os.path.dirname(_HERE)):
    if _candidate and _candidate not in sys.path:
        sys.path.insert(0, _candidate)

try:
    from backend.ml.training_pipeline import ModelTrainingPipeline
    from backend.ml.threat_classifier_dann import ThreatClassifierDANN
    from backend.ml.contracts import THREAT_CLASSES, MINIMUM_SAMPLES_PER_CLASS
except ModuleNotFoundError:  # /app == backend/ in the container
    from ml.training_pipeline import ModelTrainingPipeline  # type: ignore
    from ml.threat_classifier_dann import ThreatClassifierDANN  # type: ignore
    from ml.contracts import THREAT_CLASSES, MINIMUM_SAMPLES_PER_CLASS  # type: ignore

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
)
log = logging.getLogger("rem016b")


def _find_cic_csv(cic_dir: str) -> str:
    """REM-001d uses a pre-merged CIC CSV. Prefer that if present, else
    glob for the standard partitioned CSVs and merge in-memory."""
    merged = os.path.join(cic_dir, "_cicids2017_merged.csv")
    if os.path.isfile(merged):
        return merged
    # Fall back: glob and write a merged CSV next door (mirrors the
    # behaviour of train_models.py's combined path).
    candidates = sorted(glob.glob(os.path.join(cic_dir, "*pcap_ISCX.csv")))
    if not candidates:
        candidates = sorted(glob.glob(os.path.join(cic_dir, "*.csv")))
    if not candidates:
        raise FileNotFoundError(f"No CIC CSVs under {cic_dir}")
    log.info("Merging %d CIC CSVs (no _cicids2017_merged.csv found)", len(candidates))
    frames = [pd.read_csv(p, low_memory=False) for p in candidates]
    merged_df = pd.concat(frames, ignore_index=True)
    out = os.path.join(cic_dir, "_cicids2017_merged.csv")
    merged_df.to_csv(out, index=False)
    return out


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="REM-016b DANN training")
    p.add_argument("--cic-dir", required=True)
    p.add_argument("--unsw-dir", required=True)
    p.add_argument("--output-dir", required=True)
    p.add_argument("--epochs", type=int, default=30)
    p.add_argument("--batch-size", type=int, default=1024)
    p.add_argument("--lr", type=float, default=1e-3)
    p.add_argument("--lambda-max", type=float, default=1.0)
    p.add_argument(
        "--unsw-train",
        default=None,
        help="Override UNSW training CSV (default: auto-detect under --unsw-dir).",
    )
    p.add_argument(
        "--unsw-test",
        default=None,
        help="Override UNSW held-out CSV (default: auto-detect under --unsw-dir).",
    )
    args = p.parse_args(argv)

    os.makedirs(args.output_dir, exist_ok=True)

    cic_csv = _find_cic_csv(args.cic_dir)
    unsw_train = args.unsw_train or os.path.join(
        args.unsw_dir, "UNSW_NB15_training-set.csv"
    )
    unsw_test = args.unsw_test or os.path.join(
        args.unsw_dir, "UNSW_NB15_testing-set.csv"
    )
    if not os.path.isfile(unsw_train):
        raise FileNotFoundError(unsw_train)
    if not os.path.isfile(unsw_test):
        log.warning("UNSW held-out test CSV missing: %s -- proceeding without", unsw_test)
        unsw_test = None

    pipeline = ModelTrainingPipeline(
        dataset_dir=args.cic_dir,
        output_dir=args.output_dir,
    )

    t0 = time.time()
    log.info("REM-016b: preparing combined frame (CIC + UNSW with QT alignment)")
    X_all, y_all, X_te, y_te, source_meta = pipeline.prepare_combined(
        cic_csv, unsw_train, unsw_test
    )
    n_cic = source_meta["cicids2017_rows"]
    n_unsw = source_meta["unsw_nb15_train_rows"]
    log.info(
        "Merged: %d rows (CIC=%d, UNSW=%d), %d features",
        len(X_all), n_cic, n_unsw, X_all.shape[1],
    )

    # prepare_combined concatenates [X_cic; X_unsw] without shuffling --
    # so the domain label vector is just [0]*n_cic + [1]*n_unsw.
    y_domain = np.concatenate([
        np.zeros(n_cic, dtype=np.int64),
        np.ones(n_unsw, dtype=np.int64),
    ])
    assert len(y_domain) == len(X_all), (len(y_domain), len(X_all))

    # Stratified shuffle so each minibatch sees both domains and a mix
    # of threat classes. We do *not* split into train/val here -- the
    # held-out UNSW test set is the load-bearing generalisation signal.
    rng = np.random.RandomState(42)
    idx = rng.permutation(len(X_all))
    X_all = X_all[idx]
    y_all = y_all[idx]
    y_domain = y_domain[idx]

    # Class-balanced sample weights (same logic as the XGBoost path,
    # just inlined here to avoid a hard dep on _build_balanced_weights).
    classes, counts = np.unique(y_all, return_counts=True)
    class_w = {int(c): float(len(y_all) / (len(classes) * cnt)) for c, cnt in zip(classes, counts)}
    sample_weight = np.array([class_w[int(y)] for y in y_all], dtype=np.float32)

    log.info("Training DANN: %d epochs, batch_size=%d, lambda_max=%.2f",
             args.epochs, args.batch_size, args.lambda_max)

    clf = ThreatClassifierDANN()
    history = clf.train(
        X_all, y_all, y_domain,
        X_val=X_te,
        y_val=y_te,
        epochs=args.epochs,
        batch_size=args.batch_size,
        lr=args.lr,
        lambda_max=args.lambda_max,
        sample_weight=sample_weight,
    )

    # Persist artefact + manifest.
    out_path = os.path.join(args.output_dir, "threat_classifier_dann.pt")
    clf.save(out_path)

    classes, counts = np.unique(y_all, return_counts=True)
    support = [0] * len(THREAT_CLASSES)
    for c, cnt in zip(classes, counts):
        if 0 <= int(c) < len(support):
            support[int(c)] = int(cnt)
    undertrained = [
        THREAT_CLASSES[i] for i, s in enumerate(support)
        if 0 < s < MINIMUM_SAMPLES_PER_CLASS
    ]
    zero_sample = [THREAT_CLASSES[i] for i, s in enumerate(support) if s == 0]
    manifest = {
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
        "duration_seconds": round(time.time() - t0, 1),
        "method": "DANN (Ganin & Lempitsky 2015)",
        "input_dim": int(X_all.shape[1]),
        "epochs": args.epochs,
        "batch_size": args.batch_size,
        "lr": args.lr,
        "lambda_max": args.lambda_max,
        "final_domain_acc": history["train_domain_acc"][-1],
        "final_threat_acc": history["train_threat_acc"][-1],
        "final_val_acc": history["val_acc"][-1] if "val_acc" in history else None,
        "minimum_samples_per_class": MINIMUM_SAMPLES_PER_CLASS,
        "class_support": support,
        "undertrained_classes": undertrained,
        "zero_sample_classes": zero_sample,
        "total_train_rows": int(len(y_all)),
        "source_meta": source_meta,
        "history": {k: [float(v) for v in vs] for k, vs in history.items()},
    }
    manifest_path = os.path.join(args.output_dir, "threat_classifier_dann_manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2)
    log.info("DANN manifest written to %s", manifest_path)

    print()
    print(f"REM-016b training complete in {manifest['duration_seconds']}s")
    print(f"  final threat train acc : {manifest['final_threat_acc']:.4f}")
    print(f"  final domain train acc : {manifest['final_domain_acc']:.4f}  (target <=0.65, ideal ~0.50)")
    if manifest["final_val_acc"] is not None:
        print(f"  UNSW held-out val acc  : {manifest['final_val_acc']:.4f}")
    print()
    print("Next: re-run REM-013 adversarial validation against the trunk")
    print("representation -- if domain_acc <=0.65 here AND adversarial AUC <0.65")
    print("on the held-out RF probe, both REM-016b gates pass.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
