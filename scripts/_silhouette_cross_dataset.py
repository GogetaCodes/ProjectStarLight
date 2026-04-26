"""REM-016c -- Cross-dataset silhouette score on the DANN trunk representation.

Measures **how well-separated the four source domains are** in the 64-dim
invariant feature space the DANN trunk emits. A silhouette near 0 means
the per-domain manifolds overlap (target: REM-016c trunk has been
successfully pushed toward invariance). Near +1 means cleanly separable
by source (failure: trunk is still snitching). Negative means
over-aligned / collapsed (also a failure mode).

Reports:
  * 4-way silhouette  (CIC, UNSW, MAWI, GOLD jointly)
  * 6 pairwise silhouettes (one per unordered domain pair)
  * Verdict band:  <=0.10 GREEN, 0.10-0.25 AMBER, >0.25 RED

Companion to ``scripts/_adversarial_validation_dann.py`` -- silhouette
gives a *geometric* read on manifold overlap; the RF probe gives a
*statistical* read on linear separability. Passing both is the REM-016c
audit gate.

Usage::

    docker compose run --rm \\
      -v G:/aegis-data:/data \\
      -v "G:/OneDrive_1_4-23-2026/CSV Files:/unsw-data:ro" \\
      -v "G:/AI Firewall/TrainingData:/training:ro" \\
      -v "${PWD}:/repo:ro" \\
      backend \\
      python /repo/scripts/_silhouette_cross_dataset.py \\
        --models-dir /data/models \\
        --cic-dir /data/datasets/cicids2017 \\
        --unsw-dir "/unsw-data/Training and Testing Sets" \\
        --mawi-parquet /training/_canonical/mawi_2026.gated.parquet \\
        --gold-parquet /training/_canonical/valuation_gold.gated.parquet \\
        --output /data/models/_silhouette_rem016c.md
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

_HERE = os.path.dirname(os.path.abspath(__file__))
for _candidate in ("/app", os.path.dirname(_HERE), os.path.join(os.path.dirname(_HERE), "backend")):
    if _candidate and _candidate not in sys.path:
        sys.path.insert(0, _candidate)

try:
    from backend.ml.contracts import FEATURE_NAMES, NUM_FEATURES
    from backend.ml.training_pipeline import _cicids_to_canonical, _unsw_to_canonical
    from backend.ml.threat_classifier_dann import ThreatClassifierDANN
except ModuleNotFoundError:
    from ml.contracts import FEATURE_NAMES, NUM_FEATURES  # type: ignore
    from ml.training_pipeline import _cicids_to_canonical, _unsw_to_canonical  # type: ignore
    from ml.threat_classifier_dann import ThreatClassifierDANN  # type: ignore

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("rem016c.silhouette")

DOMAIN_NAMES = {0: "CIC", 1: "UNSW", 2: "MAWI", 3: "GOLD"}


def _load_labeled(cic_dir: str, unsw_dir: str, sample: int) -> Tuple[np.ndarray, np.ndarray]:
    """Return (X_unscaled, y_domain) for CIC + UNSW."""
    import glob
    merged = os.path.join(cic_dir, "_cicids2017_merged.csv")
    if not os.path.isfile(merged):
        cands = sorted(glob.glob(os.path.join(cic_dir, "*pcap_ISCX.csv")))
        if not cands:
            cands = sorted(glob.glob(os.path.join(cic_dir, "*.csv")))
        df = pd.concat([pd.read_csv(p, low_memory=False) for p in cands], ignore_index=True)
    else:
        df = pd.read_csv(merged)
    df = df.replace([np.inf, -np.inf], np.nan).dropna()
    if len(df) > sample:
        df = df.sample(n=sample, random_state=42)
    label_col = " Label" if " Label" in df.columns else "Label"
    X_cic = _cicids_to_canonical(df.drop(columns=[label_col], errors="ignore")).values

    unsw_path = os.path.join(unsw_dir, "UNSW_NB15_training-set.csv")
    df_u = pd.read_csv(unsw_path, low_memory=False)
    df_u = df_u.replace([np.inf, -np.inf], np.nan).dropna()
    if len(df_u) > sample:
        df_u = df_u.sample(n=sample, random_state=42)
    X_unsw = _unsw_to_canonical(df_u).values

    X = np.vstack([X_cic, X_unsw]).astype(np.float32)
    y = np.concatenate([
        np.zeros(len(X_cic), dtype=np.int64),
        np.ones(len(X_unsw), dtype=np.int64),
    ])
    return X, y


def _load_unlabeled_parquet(path: str, domain_id: int, sample: int) -> Tuple[np.ndarray, np.ndarray]:
    df = pd.read_parquet(path)
    if len(df) > sample:
        df = df.sample(n=sample, random_state=42)
    for col in FEATURE_NAMES:
        if col not in df.columns:
            df[col] = 0.0
    X = df[list(FEATURE_NAMES)].astype(np.float32).values
    X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
    y = np.full(len(X), domain_id, dtype=np.int64)
    return X, y


def _band(score: float) -> str:
    if score <= 0.10:
        return "GREEN"
    if score <= 0.25:
        return "AMBER"
    return "RED"


def main(argv: Optional[list] = None) -> int:
    p = argparse.ArgumentParser(description="REM-016c cross-dataset silhouette")
    p.add_argument("--models-dir", required=True,
                   help="Directory containing pipeline_scaler.pkl + threat_classifier_dann.pt")
    p.add_argument("--cic-dir", required=True)
    p.add_argument("--unsw-dir", required=True)
    p.add_argument("--mawi-parquet", default=None)
    p.add_argument("--gold-parquet", default=None)
    p.add_argument("--output", required=True)
    p.add_argument("--sample", type=int, default=50_000,
                   help="Per-domain sample size (default 50k).")
    p.add_argument("--silhouette-sample", type=int, default=20_000,
                   help="sklearn silhouette_score sample_size (default 20k -- "
                        "full pairwise distance is O(n^2) RAM).")
    args = p.parse_args(argv)

    import joblib
    from sklearn.metrics import silhouette_score
    import torch

    scaler_path = os.path.join(args.models_dir, "pipeline_scaler.pkl")
    dann_path = os.path.join(args.models_dir, "threat_classifier_dann.pt")
    if not os.path.isfile(scaler_path):
        log.error("Missing %s", scaler_path)
        return 2
    if not os.path.isfile(dann_path):
        log.error("Missing %s", dann_path)
        return 2

    scaler = joblib.load(scaler_path)
    if int(getattr(scaler, "n_features_in_", -1)) != NUM_FEATURES:
        log.error("Scaler width=%s, contract=%d. Schema mismatch.",
                  getattr(scaler, "n_features_in_", "<missing>"), NUM_FEATURES)
        return 3

    clf = ThreatClassifierDANN()
    clf.load(dann_path)

    log.info("Loading CIC + UNSW labeled samples (%d/domain)", args.sample)
    X_lab, y_lab = _load_labeled(args.cic_dir, args.unsw_dir, args.sample)
    parts: List[Tuple[np.ndarray, np.ndarray]] = [(X_lab, y_lab)]
    if args.mawi_parquet:
        log.info("Loading MAWI parquet: %s", args.mawi_parquet)
        parts.append(_load_unlabeled_parquet(args.mawi_parquet, 2, args.sample))
    if args.gold_parquet:
        log.info("Loading GOLD parquet: %s", args.gold_parquet)
        parts.append(_load_unlabeled_parquet(args.gold_parquet, 3, args.sample))

    X = np.vstack([x for x, _ in parts])
    y = np.concatenate([yy for _, yy in parts])
    log.info("Total: %d rows across %d domains", len(X), len(np.unique(y)))

    X_scaled = scaler.transform(X).astype(np.float32)

    # Push through trunk to get the invariant 64-d representation.
    log.info("Computing trunk representation...")
    clf.model.eval()
    chunks = []
    with torch.no_grad():
        for i in range(0, len(X_scaled), 16384):
            xb = torch.from_numpy(X_scaled[i:i + 16384]).to(clf.device)
            chunks.append(clf.model.trunk(xb).cpu().numpy())
    Z = np.vstack(chunks).astype(np.float32)

    # 4-way silhouette
    log.info("Computing 4-way silhouette (sample=%d)...", args.silhouette_sample)
    rng = np.random.RandomState(42)
    score_overall = float(silhouette_score(
        Z, y, metric="euclidean",
        sample_size=min(args.silhouette_sample, len(Z)),
        random_state=42,
    ))

    # Pairwise silhouettes
    pair_scores: Dict[str, float] = {}
    domains = sorted(set(y.tolist()))
    for i, di in enumerate(domains):
        for dj in domains[i + 1:]:
            mask = (y == di) | (y == dj)
            n_pair = int(mask.sum())
            if n_pair < 100:
                continue
            sample_n = min(args.silhouette_sample, n_pair)
            s = float(silhouette_score(
                Z[mask], y[mask], metric="euclidean",
                sample_size=sample_n, random_state=42,
            ))
            key = f"{DOMAIN_NAMES[di]}_vs_{DOMAIN_NAMES[dj]}"
            pair_scores[key] = s
            log.info("  silhouette[%s] = %.4f (n=%d)", key, s, n_pair)

    band_overall = _band(score_overall)
    lines = [
        "# REM-016c Cross-Dataset Silhouette Report",
        "",
        f"Generated: {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}",
        f"Models dir: `{args.models_dir}`",
        f"Sample per domain: {args.sample}",
        f"Silhouette sample_size: {args.silhouette_sample}",
        "",
        "## Method",
        "",
        "Each row was QuantileTransformer-scaled with the deployed",
        "`pipeline_scaler.pkl` and pushed through the DANN trunk to obtain",
        "its 64-dim invariant representation. `sklearn.metrics.silhouette_score`",
        "(metric=euclidean) was then computed against `domain_id` as the cluster",
        "label. Score interpretation:",
        "",
        "* near **+1** -- domains are cleanly separable in trunk space (REM-016c FAILURE)",
        "* near **0**   -- per-domain manifolds overlap (REM-016c TARGET)",
        "* negative     -- representations have collapsed / mis-aligned",
        "",
        "Verdict bands: <=0.10 GREEN, 0.10-0.25 AMBER, >0.25 RED.",
        "",
        "## 4-way silhouette",
        "",
        f"**{score_overall:.4f}**  (verdict: **{band_overall}**)",
        "",
        "## Pairwise silhouettes",
        "",
        "| Pair | Silhouette | Verdict |",
        "|------|-----------:|:-------:|",
    ]
    for k, v in sorted(pair_scores.items()):
        lines.append(f"| {k} | {v:+.4f} | {_band(v)} |")
    lines += [
        "",
        "## Verdict",
        "",
    ]
    if band_overall == "GREEN":
        lines.append(
            "**REM-016c G3 PASS.** Trunk representation has overlapping "
            "per-domain manifolds; the DANN has successfully internalised "
            "domain invariance across CIC, UNSW, MAWI, and GOLD."
        )
    elif band_overall == "AMBER":
        lines.append(
            "**REM-016c G3 PARTIAL.** Trunk shows mild residual domain "
            "structure. Inspect pairwise scores -- the worst pair is the "
            "remediation target. Consider increasing `--lambda-max` or "
            "`--mmd-weight` and continuing training."
        )
    else:
        lines.append(
            "**REM-016c G3 FAIL.** Trunk still cleanly separates domains. "
            "Likely root causes: (a) BLACKLISTED_FEATURES_REM016C is "
            "incomplete -- escalate to width=31 prune; (b) trunk capacity "
            "saturated -- widen the MLP; (c) MAWI/GOLD distributions are "
            "fundamentally far from CIC/UNSW -- consider domain-conditional "
            "BatchNorm."
        )

    os.makedirs(os.path.dirname(os.path.abspath(args.output)) or ".", exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")

    json_sidecar = args.output + ".json"
    with open(json_sidecar, "w", encoding="utf-8") as fh:
        json.dump({
            "rem": "REM-016c",
            "score_overall": score_overall,
            "verdict": band_overall,
            "pairwise": pair_scores,
            "n_domains": len(domains),
            "sample_per_domain": args.sample,
        }, fh, indent=2)
    log.info("Report: %s  (json: %s)", args.output, json_sidecar)
    return 0


if __name__ == "__main__":
    sys.exit(main())
