"""REM-013 — Adversarial validation: CICIDS2017 vs UNSW-NB15 domain drift.

Trains a binary classifier (source dataset = label) on the canonical
46-feature projections of CICIDS2017 and UNSW-NB15. If the classifier
can distinguish the two with ROC-AUC > 0.70, the threat classifier is
partly learning capture-environment artifacts rather than malicious vs
benign behaviour — i.e. the lab-bias gap diagnosed in REM-001d
(cross-dataset macro-F1 = 0.4845).

Usage (inside outside-backend container):

    docker compose run --rm \
      -v G:/outside-data:/data \
      -v "G:/OneDrive_1_4-23-2026/CSV Files:/unsw-data:ro" \
      backend \
      python /app/scripts/_adversarial_validation.py \
        --cic-dir   /data/datasets/cicids2017 \
        --unsw-dir  "/unsw-data/Training and Testing Sets" \
        --output    /data/models/_adversarial_validation.md \
        --sample    200000

Writes a markdown report with AUC + per-feature importances and prints
the same to stdout. Decision rule: AUC > 0.70 ⇒ lab bias; the top-15
importances are the candidate features for REM-014 pruning.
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

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import QuantileTransformer

# Make the in-tree pipeline helpers importable both as `backend.ml.*`
# (host run with PYTHONPATH=.) and as `ml.*` (inside the container, where
# the backend tree is mounted at /app and CWD-isolation keeps sys.path
# tied to the script's own directory). Prepend the two candidate roots
# explicitly so neither layout requires PYTHONPATH munging by the caller.
_HERE = os.path.dirname(os.path.abspath(__file__))
for _candidate in ("/app", os.path.dirname(_HERE)):
    if _candidate and _candidate not in sys.path:
        sys.path.insert(0, _candidate)

try:
    from backend.ml.training_pipeline import _cicids_to_canonical, _unsw_to_canonical
    from backend.ml.contracts import FEATURE_NAMES
except ModuleNotFoundError:  # container layout (/app == backend/)
    from ml.training_pipeline import _cicids_to_canonical, _unsw_to_canonical  # type: ignore
    from ml.contracts import FEATURE_NAMES  # type: ignore

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
)
log = logging.getLogger("rem013")


# ---------------------------------------------------------------------------
# Loaders
# ---------------------------------------------------------------------------
def _find_cic_csvs(data_dir: str) -> List[str]:
    for pat in ("*.pcap_ISCX.csv", "*ISCX*.csv", "*.csv"):
        hits = sorted(glob.glob(os.path.join(data_dir, pat)))
        if hits:
            return hits
    return []


def load_cicids(cic_dir: str, sample: Optional[int]) -> pd.DataFrame:
    """Return a 46-feature DataFrame (canonical) projected from CICIDS2017."""
    csvs = _find_cic_csvs(cic_dir)
    if not csvs:
        raise FileNotFoundError(f"No CIC CSVs under {cic_dir}")
    log.info("CIC: loading %d CSVs from %s", len(csvs), cic_dir)

    frames = []
    rows = 0
    for p in csvs:
        df = pd.read_csv(p, low_memory=False)
        frames.append(df)
        rows += len(df)
        # Generous early-exit: 4× the per-source sample lets stratified
        # sampling within the projection still hit the requested size.
        if sample and rows >= sample * 4:
            break
    merged = pd.concat(frames, ignore_index=True)
    merged = merged.replace([np.inf, -np.inf], np.nan).dropna()
    label_col = " Label" if " Label" in merged.columns else "Label"
    drop_cols = [c for c in (label_col, "threat_class") if c in merged.columns]
    proj = _cicids_to_canonical(merged.drop(columns=drop_cols, errors="ignore"))
    proj = proj.replace([np.inf, -np.inf], 0.0).fillna(0.0)
    if sample and len(proj) > sample:
        proj = proj.sample(n=sample, random_state=42).reset_index(drop=True)
    log.info("CIC: %d rows × %d canonical features", len(proj), proj.shape[1])
    return proj


def load_unsw(unsw_dir: str, sample: Optional[int]) -> pd.DataFrame:
    """Return a 46-feature DataFrame (canonical) projected from UNSW-NB15."""
    train = os.path.join(unsw_dir, "UNSW_NB15_training-set.csv")
    test = os.path.join(unsw_dir, "UNSW_NB15_testing-set.csv")
    paths = [p for p in (train, test) if os.path.isfile(p)]
    if not paths:
        # Fall back to glob — handles the 4-partition raw layout too.
        paths = sorted(glob.glob(os.path.join(unsw_dir, "*.csv")))
    if not paths:
        raise FileNotFoundError(f"No UNSW CSVs under {unsw_dir}")
    log.info("UNSW: loading %d CSVs from %s", len(paths), unsw_dir)

    frames = [pd.read_csv(p, low_memory=False) for p in paths]
    merged = pd.concat(frames, ignore_index=True)
    merged = merged.replace([np.inf, -np.inf], np.nan).dropna()
    drop_cols = [c for c in ("attack_cat", "label", "threat_class")
                 if c in merged.columns]
    proj = _unsw_to_canonical(merged.drop(columns=drop_cols, errors="ignore"))
    proj = proj.replace([np.inf, -np.inf], 0.0).fillna(0.0)
    if sample and len(proj) > sample:
        proj = proj.sample(n=sample, random_state=42).reset_index(drop=True)
    log.info("UNSW: %d rows × %d canonical features", len(proj), proj.shape[1])
    return proj


def _apply_quantile_alignment(
    X_cic: pd.DataFrame, X_unsw: pd.DataFrame, *, random_state: int = 42
) -> tuple:
    """Fit QuantileTransformer on the merged frame (REM-014 pattern) and
    return per-source DataFrames in the QT-scaled space.

    Mirrors `prepare_combined()` in backend/ml/training_pipeline.py: a
    single QT is fit on the concatenated CIC+UNSW frame so per-feature
    CDFs are aligned across datasets. Gate 2 of REM-016 explicitly
    requires running the adversarial check on this *deployed* feature
    space, not on raw projections.
    """
    if list(X_cic.columns) != list(X_unsw.columns):
        raise ValueError("Column mismatch -- both frames must share FEATURE_NAMES order")
    cols = list(X_cic.columns)
    merged = pd.concat([X_cic, X_unsw], ignore_index=True).astype(np.float32)
    n = len(merged)
    qt = QuantileTransformer(
        output_distribution="normal",
        n_quantiles=min(1000, n),
        subsample=200_000,
        random_state=random_state,
    )
    Z = qt.fit_transform(merged.values)
    Z = np.nan_to_num(Z, nan=0.0, posinf=0.0, neginf=0.0)
    Z_cic = pd.DataFrame(Z[: len(X_cic)], columns=cols)
    Z_unsw = pd.DataFrame(Z[len(X_cic) :], columns=cols)
    log.info(
        "QT-aligned: |Z|_inf=%.3f  CIC mean=%.3f std=%.3f  UNSW mean=%.3f std=%.3f",
        float(np.max(np.abs(Z))),
        float(Z_cic.values.mean()), float(Z_cic.values.std()),
        float(Z_unsw.values.mean()), float(Z_unsw.values.std()),
    )
    return Z_cic, Z_unsw


# ---------------------------------------------------------------------------
# Adversarial validation
# ---------------------------------------------------------------------------
def adversarial_validate(
    X_cic: pd.DataFrame,
    X_unsw: pd.DataFrame,
    n_trees: int = 200,
    test_size: float = 0.2,
    random_state: int = 42,
) -> dict:
    if list(X_cic.columns) != list(X_unsw.columns):
        raise ValueError("Column mismatch — both frames must share FEATURE_NAMES order")
    feat_names = list(X_cic.columns)

    X = pd.concat([X_cic, X_unsw], ignore_index=True).astype(np.float32)
    y = np.concatenate([
        np.zeros(len(X_cic), dtype=np.int8),   # 0 = CIC
        np.ones(len(X_unsw), dtype=np.int8),   # 1 = UNSW
    ])

    log.info(
        "Adversarial set: %d rows (CIC=%d, UNSW=%d), %d features",
        len(X), len(X_cic), len(X_unsw), X.shape[1],
    )

    X_tr, X_te, y_tr, y_te = train_test_split(
        X, y,
        test_size=test_size,
        stratify=y,
        random_state=random_state,
    )

    rf = RandomForestClassifier(
        n_estimators=n_trees,
        max_depth=None,
        min_samples_leaf=20,
        n_jobs=-1,
        random_state=random_state,
        class_weight="balanced",
    )
    log.info("Fitting RandomForest(%d trees) ...", n_trees)
    rf.fit(X_tr, y_tr)

    proba = rf.predict_proba(X_te)[:, 1]
    auc = float(roc_auc_score(y_te, proba))
    log.info("Held-out ROC-AUC = %.4f", auc)

    importances = sorted(
        zip(feat_names, rf.feature_importances_),
        key=lambda kv: kv[1],
        reverse=True,
    )

    return {
        "auc": auc,
        "n_train": int(len(X_tr)),
        "n_test": int(len(X_te)),
        "n_cic": int(len(X_cic)),
        "n_unsw": int(len(X_unsw)),
        "feature_importances": [
            {"feature": f, "importance": float(w)} for f, w in importances
        ],
    }


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------
def render_report(result: dict, args: argparse.Namespace) -> str:
    auc = result["auc"]
    if auc > 0.85:
        verdict = "🔴 **SEVERE lab bias** — distributions are nearly fully separable. Pruning the top features is mandatory before Phase II sign-off."
    elif auc > 0.70:
        verdict = "🟠 **Significant lab bias** — the threat classifier is partly learning capture-environment artifacts. REM-014 pruning recommended."
    elif auc > 0.60:
        verdict = "🟡 **Mild lab bias** — measurable but not dominant. REM-014 pruning likely beneficial."
    else:
        verdict = "🟢 **Distributions are aligned** — the cross-dataset macro-F1 gap is not driven by domain drift in the canonical schema."

    top15 = result["feature_importances"][:15]
    lines = []
    lines.append("# REM-013 — Adversarial Validation Report")
    lines.append("")
    lines.append(f"_Generated: {datetime.now(timezone.utc).isoformat()}_")
    lines.append("")
    lines.append("## Method")
    lines.append("")
    lines.append(
        "Binary classifier (RandomForest, "
        f"{args.trees} trees, stratified {int((1-args.test_size)*100)}/"
        f"{int(args.test_size*100)} split, `min_samples_leaf=20`, "
        "`class_weight='balanced'`) trained to predict the source dataset "
        "(`0=CICIDS2017`, `1=UNSW-NB15`) of each row, after both frames are "
        "projected onto the canonical 46-feature schema via "
        "`_cicids_to_canonical()` and `_unsw_to_canonical()` "
        "([backend/ml/training_pipeline.py](../../backend/ml/training_pipeline.py))."
    )
    lines.append("")
    lines.append("## Decision rule (REM-013)")
    lines.append("")
    lines.append(
        "| AUC range | Interpretation | Action |"
    )
    lines.append(
        "|-----------|----------------|--------|"
    )
    lines.append("| `≥ 0.85` | Severe lab bias | **Mandatory** REM-014 pruning + REM-015 OOD ensemble + REM-016 re-train |")
    lines.append("| `0.70 – 0.85` | Significant lab bias | REM-014 pruning recommended |")
    lines.append("| `0.60 – 0.70` | Mild lab bias | REM-014 pruning beneficial |")
    lines.append("| `< 0.60` | Aligned | Cross-dataset gap not domain-drift; investigate label/sample skew |")
    lines.append("")
    lines.append("## Result")
    lines.append("")
    lines.append(f"- **Held-out ROC-AUC: `{auc:.4f}`**")
    lines.append(f"- Verdict: {verdict}")
    lines.append("")
    lines.append("### Sample sizes")
    lines.append("")
    lines.append(f"- CICIDS2017 rows (post-projection, sampled): **{result['n_cic']:,}**")
    lines.append(f"- UNSW-NB15 rows (post-projection, sampled): **{result['n_unsw']:,}**")
    lines.append(f"- Adversarial training rows: **{result['n_train']:,}**")
    lines.append(f"- Adversarial held-out rows: **{result['n_test']:,}**")
    lines.append("")
    lines.append("## Top 15 lab-bias features (RF importance)")
    lines.append("")
    lines.append("These are the features the classifier relies on most to tell CIC and UNSW apart. They are the candidate prune list for **REM-014**.")
    lines.append("")
    lines.append("| Rank | Feature | Importance |")
    lines.append("|------|---------|------------|")
    for i, row in enumerate(top15, 1):
        lines.append(f"| {i} | `{row['feature']}` | {row['importance']:.4f} |")
    lines.append("")
    lines.append("## Full feature importances (JSON)")
    lines.append("")
    lines.append("<details><summary>Expand</summary>")
    lines.append("")
    lines.append("```json")
    lines.append(json.dumps(result["feature_importances"], indent=2))
    lines.append("```")
    lines.append("")
    lines.append("</details>")
    lines.append("")
    lines.append("## Next steps")
    lines.append("")
    lines.append("- **REM-014** — drop the top-N features from `FEATURE_NAMES` in [backend/ml/contracts.py](../../backend/ml/contracts.py) and update both `_*_to_canonical()` projections; replace `StandardScaler` with `QuantileTransformer(output_distribution='normal')` to align per-feature CDFs across datasets.")
    lines.append("- **REM-015** — wire the autoencoder reconstruction error into the ensemble as an OOD signal that down-weights the threat classifier on far-from-CIC flows.")
    lines.append("- **REM-016** — re-train CIC+UNSW combined on the pruned schema; acceptance gates: val acc ≥ 0.95, val macro-F1 ≥ 0.70, **UNSW held-out macro-F1 ≥ 0.85**, this AUC re-run < 0.65.")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="REM-013 adversarial validation")
    p.add_argument("--cic-dir", required=True, help="Directory of CICIDS2017 CSVs")
    p.add_argument("--unsw-dir", required=True, help="Directory of UNSW-NB15 CSVs")
    p.add_argument(
        "--output",
        default="docs/ml/adversarial_validation.md",
        help="Markdown report path (created if missing)",
    )
    p.add_argument(
        "--sample",
        type=int,
        default=200_000,
        help="Per-source row cap before adversarial fit (default 200000)",
    )
    p.add_argument(
        "--trees", type=int, default=200, help="RandomForest n_estimators"
    )
    p.add_argument(
        "--test-size", type=float, default=0.2, help="Held-out fraction"
    )
    p.add_argument(
        "--apply-qt",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Fit a QuantileTransformer on the merged frame before the "
             "adversarial fit (mirrors the deployed REM-014 pipeline). "
             "Default: True. Use --no-apply-qt to reproduce the original "
             "REM-013 raw-projection baseline.",
    )
    args = p.parse_args(argv)

    log.info("REM-013 adversarial validation starting")
    log.info("FEATURE_NAMES width: %d", len(FEATURE_NAMES))

    X_cic = load_cicids(args.cic_dir, args.sample)
    X_unsw = load_unsw(args.unsw_dir, args.sample)

    if args.apply_qt:
        log.info("Applying QuantileTransformer alignment (REM-014 pipeline)")
        X_cic, X_unsw = _apply_quantile_alignment(X_cic, X_unsw)
    else:
        log.info("Skipping QT alignment -- raw-projection baseline mode")

    result = adversarial_validate(
        X_cic, X_unsw,
        n_trees=args.trees,
        test_size=args.test_size,
    )

    report = render_report(result, args)
    out_path = os.path.abspath(args.output)
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(report)
    log.info("Report written to %s", out_path)

    # Echo the headline + top-15 to stdout for the operator log.
    print()
    print(f"REM-013 ROC-AUC = {result['auc']:.4f}")
    print("Top 15 lab-bias features:")
    for i, row in enumerate(result["feature_importances"][:15], 1):
        print(f"  {i:>2}. {row['feature']:<30s}  {row['importance']:.4f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
