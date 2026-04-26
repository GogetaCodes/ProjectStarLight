"""REM-016b -- Adversarial validation against the DANN trunk representation.

Loads ``threat_classifier_dann.pt``, projects CIC + UNSW onto the
canonical 42-feature schema, applies the deployed pipeline_scaler.pkl
(QuantileTransformer fit during prepare_combined), feeds both through
the DANN trunk to extract the 64-dim invariant representation, then
trains a RandomForest probe on (representation, source) pairs. If the
probe's held-out AUC is < 0.65, the trunk has succeeded in erasing
dataset identity from the feature space -- REM-016b Gate 2 passes.

Usage (inside aegis-backend container)::

    docker compose run --rm \\
      -v G:/aegis-data:/data \\
      -v "G:/OneDrive_1_4-23-2026/CSV Files:/unsw-data:ro" \\
      -v "${PWD}:/repo:ro" \\
      backend \\
      python /repo/scripts/_adversarial_validation_dann.py \\
        --models-dir /data/models \\
        --cic-dir    /data/datasets/cicids2017 \\
        --unsw-dir   "/unsw-data/Training and Testing Sets" \\
        --output     /data/models/_adversarial_validation_rem016b.md \\
        --sample 200000

Reports both the *raw-input* AUC (sanity check, expected ~1.0 -- the
input features still leak) and the *trunk-output* AUC (the load-bearing
number for REM-016b Gate 2).
"""
from __future__ import annotations

import argparse
import glob
import json
import logging
import os
import sys
from datetime import datetime, timezone
from typing import List, Optional

import joblib
import numpy as np
import pandas as pd
import torch
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import train_test_split

_HERE = os.path.dirname(os.path.abspath(__file__))
for _candidate in ("/app", os.path.dirname(_HERE)):
    if _candidate and _candidate not in sys.path:
        sys.path.insert(0, _candidate)

try:
    from backend.ml.training_pipeline import _cicids_to_canonical, _unsw_to_canonical
    from backend.ml.contracts import FEATURE_NAMES
    from backend.ml.threat_classifier_dann import ThreatClassifierDANN
except ModuleNotFoundError:
    from ml.training_pipeline import _cicids_to_canonical, _unsw_to_canonical  # type: ignore
    from ml.contracts import FEATURE_NAMES  # type: ignore
    from ml.threat_classifier_dann import ThreatClassifierDANN  # type: ignore

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
)
log = logging.getLogger("rem016b-adv")


def _find_cic_csvs(data_dir: str) -> List[str]:
    for pat in ("*.pcap_ISCX.csv", "*ISCX*.csv", "*.csv"):
        hits = sorted(glob.glob(os.path.join(data_dir, pat)))
        if hits:
            return hits
    return []


def load_cicids(cic_dir: str, sample: Optional[int]) -> pd.DataFrame:
    csvs = _find_cic_csvs(cic_dir)
    if not csvs:
        raise FileNotFoundError(cic_dir)
    log.info("CIC: loading %d CSVs from %s", len(csvs), cic_dir)
    frames, rows = [], 0
    for p in csvs:
        df = pd.read_csv(p, low_memory=False)
        frames.append(df)
        rows += len(df)
        if sample and rows >= sample * 4:
            break
    merged = pd.concat(frames, ignore_index=True).replace([np.inf, -np.inf], np.nan).dropna()
    label_col = " Label" if " Label" in merged.columns else "Label"
    drop_cols = [c for c in (label_col, "threat_class") if c in merged.columns]
    proj = _cicids_to_canonical(merged.drop(columns=drop_cols, errors="ignore"))
    proj = proj.replace([np.inf, -np.inf], 0.0).fillna(0.0)
    if sample and len(proj) > sample:
        proj = proj.sample(n=sample, random_state=42).reset_index(drop=True)
    log.info("CIC: %d rows", len(proj))
    return proj


def load_unsw(unsw_dir: str, sample: Optional[int]) -> pd.DataFrame:
    train = os.path.join(unsw_dir, "UNSW_NB15_training-set.csv")
    test = os.path.join(unsw_dir, "UNSW_NB15_testing-set.csv")
    paths = [p for p in (train, test) if os.path.isfile(p)] or sorted(
        glob.glob(os.path.join(unsw_dir, "*.csv"))
    )
    if not paths:
        raise FileNotFoundError(unsw_dir)
    frames = [pd.read_csv(p, low_memory=False) for p in paths]
    merged = pd.concat(frames, ignore_index=True).replace([np.inf, -np.inf], np.nan).dropna()
    drop_cols = [c for c in ("attack_cat", "label", "threat_class") if c in merged.columns]
    proj = _unsw_to_canonical(merged.drop(columns=drop_cols, errors="ignore"))
    proj = proj.replace([np.inf, -np.inf], 0.0).fillna(0.0)
    if sample and len(proj) > sample:
        proj = proj.sample(n=sample, random_state=42).reset_index(drop=True)
    log.info("UNSW: %d rows", len(proj))
    return proj


def adversarial_auc(X_cic: np.ndarray, X_unsw: np.ndarray, *, n_trees: int = 200) -> float:
    X = np.concatenate([X_cic, X_unsw]).astype(np.float32)
    y = np.concatenate([np.zeros(len(X_cic), dtype=np.int8),
                        np.ones(len(X_unsw), dtype=np.int8)])
    X_tr, X_te, y_tr, y_te = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=42,
    )
    rf = RandomForestClassifier(
        n_estimators=n_trees, max_depth=None, min_samples_leaf=20,
        n_jobs=-1, random_state=42, class_weight="balanced",
    )
    rf.fit(X_tr, y_tr)
    return float(roc_auc_score(y_te, rf.predict_proba(X_te)[:, 1]))


@torch.no_grad()
def trunk_features(clf: ThreatClassifierDANN, X: np.ndarray) -> np.ndarray:
    assert clf.model is not None
    clf.model.eval()
    Xt = torch.from_numpy(X.astype(np.float32)).to(clf.device)
    feat = clf.model.trunk(Xt).cpu().numpy()
    return feat


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="REM-016b adversarial validation against DANN trunk")
    p.add_argument("--models-dir", required=True)
    p.add_argument("--cic-dir", required=True)
    p.add_argument("--unsw-dir", required=True)
    p.add_argument("--output", required=True)
    p.add_argument("--sample", type=int, default=200_000)
    p.add_argument("--trees", type=int, default=200)
    args = p.parse_args(argv)

    log.info("FEATURE_NAMES width: %d", len(FEATURE_NAMES))

    # Load deployed scaler + DANN model.
    scaler_path = os.path.join(args.models_dir, "pipeline_scaler.pkl")
    dann_path = os.path.join(args.models_dir, "threat_classifier_dann.pt")
    if not os.path.isfile(scaler_path):
        raise FileNotFoundError(f"Missing pipeline_scaler.pkl at {scaler_path}")
    if not os.path.isfile(dann_path):
        raise FileNotFoundError(
            f"Missing threat_classifier_dann.pt at {dann_path}. "
            "Run scripts/_train_dann.py first."
        )
    scaler = joblib.load(scaler_path)
    clf = ThreatClassifierDANN()
    clf.load(dann_path)

    X_cic_raw = load_cicids(args.cic_dir, args.sample)
    X_unsw_raw = load_unsw(args.unsw_dir, args.sample)
    if list(X_cic_raw.columns) != list(X_unsw_raw.columns):
        raise ValueError("Column mismatch between CIC and UNSW projections")

    # Apply deployed QT.
    X_cic = scaler.transform(X_cic_raw.values).astype(np.float32)
    X_unsw = scaler.transform(X_unsw_raw.values).astype(np.float32)

    # 1. Raw-input AUC (sanity check; expected high -- inputs still leak).
    log.info("Probe 1/2: raw QT-scaled inputs (sanity check)")
    auc_raw = adversarial_auc(X_cic, X_unsw, n_trees=args.trees)
    log.info("  raw-input AUC = %.4f", auc_raw)

    # 2. Trunk-output AUC (load-bearing).
    log.info("Probe 2/2: DANN trunk representation")
    Z_cic = trunk_features(clf, X_cic)
    Z_unsw = trunk_features(clf, X_unsw)
    log.info("  trunk shape: CIC=%s  UNSW=%s", Z_cic.shape, Z_unsw.shape)
    auc_trunk = adversarial_auc(Z_cic, Z_unsw, n_trees=args.trees)
    log.info("  trunk-output AUC = %.4f", auc_trunk)

    # Verdict.
    if auc_trunk < 0.65:
        verdict = f"GREEN -- trunk AUC {auc_trunk:.4f} < 0.65 (REM-016b Gate 2 PASSES)"
    else:
        verdict = (
            f"RED -- trunk AUC {auc_trunk:.4f} >= 0.65. Increase --lambda-max "
            "and/or --epochs in scripts/_train_dann.py and re-train."
        )
    log.info(verdict)

    # Markdown report.
    lines = [
        "# REM-016b -- Adversarial Validation (DANN trunk)",
        "",
        f"_Generated: {datetime.now(timezone.utc).isoformat()}_",
        "",
        "## Method",
        "",
        "Two-probe RandomForest adversarial validation:",
        "1. **Raw inputs** (post pipeline_scaler.pkl QT): sanity baseline.",
        "2. **DANN trunk representation** (64-dim): the load-bearing test.",
        "",
        "Each probe is a 200-tree RF (`min_samples_leaf=20`, "
        "`class_weight='balanced'`) trained on a stratified 80/20 split "
        "of `(features, source_dataset)` pairs.",
        "",
        "## Results",
        "",
        "| Probe | AUC |",
        "|-------|-----|",
        f"| Raw QT-scaled inputs | `{auc_raw:.4f}` |",
        f"| **DANN trunk representation** | **`{auc_trunk:.4f}`** |",
        "",
        f"**Verdict:** {verdict}",
        "",
        "## Sample sizes",
        "",
        f"- CIC (post-projection, sampled): **{len(X_cic):,}**",
        f"- UNSW (post-projection, sampled): **{len(X_unsw):,}**",
        "",
        "## Acceptance gate (REM-016b)",
        "",
        "- Trunk AUC < 0.65: domain identity has been erased from the "
        "feature space; REM-016b Gate 2 passes.",
        "- Trunk AUC >= 0.65: residual leakage. Increase `--lambda-max` "
        "(currently the schedule saturates at 1.0) and/or `--epochs`, then re-train.",
        "",
    ]
    os.makedirs(os.path.dirname(os.path.abspath(args.output)) or ".", exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    log.info("Report written to %s", args.output)

    print()
    print(f"REM-016b raw-input AUC    = {auc_raw:.4f}")
    print(f"REM-016b trunk-output AUC = {auc_trunk:.4f}")
    print(f"Verdict: {verdict}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
