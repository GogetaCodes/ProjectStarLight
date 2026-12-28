"""REM-016c -- Autoencoder-based "cleanliness gate" for MAWI / GOLD rows.

Trains a small autoencoder on **CIC BENIGN rows only** (post-prune,
post-QT) and uses its 95th-percentile reconstruction-error threshold as
a gate: any MAWI / GOLD row whose recon error exceeds this threshold is
dropped from the unlabeled domain-alignment pool.

Rationale (REM-016c):
    MAWI carries genuine internet noise (broken implementations,
    scanners, half-open flows) that would otherwise teach the DANN
    domain head a "MAWI = pathological" shortcut. The cleanliness gate
    keeps only credibly benign background traffic so the domain
    discriminator sees an apples-to-apples invariance task.

Usage::

    # Train AE on CIC benign + score+gate MAWI parquet
    python scripts/_cleanliness_gate.py \\
        --cic-csv  G:/outside-data/datasets/cicids2017/_cicids2017_merged.csv \\
        --in-parquet  TrainingData/_canonical/mawi_2026.parquet \\
        --out-parquet TrainingData/_canonical/mawi_2026.gated.parquet \\
        --scaler-pkl  G:/outside-data/models/pipeline_scaler.pkl

If ``--scaler-pkl`` is provided we use the existing QuantileTransformer so
the gate operates in the same feature space the DANN will see; otherwise
a fresh QT is fit on the CIC BENIGN slice (which is correct for the
gate's purpose but obviously will not match what the DANN trains on).
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from typing import Optional

import numpy as np
import pandas as pd

_HERE = os.path.dirname(os.path.abspath(__file__))
for _candidate in ("/app", os.path.dirname(_HERE), os.path.join(os.path.dirname(_HERE), "backend")):
    if _candidate and _candidate not in sys.path:
        sys.path.insert(0, _candidate)

try:
    from backend.ml.contracts import FEATURE_NAMES, NUM_FEATURES
    from backend.ml.training_pipeline import _cicids_to_canonical
except ModuleNotFoundError:
    from ml.contracts import FEATURE_NAMES, NUM_FEATURES  # type: ignore
    from ml.training_pipeline import _cicids_to_canonical  # type: ignore

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("rem016c.gate")


def _load_cic_benign(cic_csv: str) -> np.ndarray:
    log.info("Loading CIC for benign-only autoencoder training: %s", cic_csv)
    df = pd.read_csv(cic_csv)
    df = df.replace([np.inf, -np.inf], np.nan).dropna()
    label_col = " Label" if " Label" in df.columns else "Label"
    df = df[df[label_col].astype(str).str.strip() == "BENIGN"].copy()
    log.info("CIC BENIGN rows: %d", len(df))
    X = _cicids_to_canonical(df.drop(columns=[label_col], errors="ignore")).values
    return X.astype(np.float32)


def main(argv: Optional[list] = None) -> int:
    p = argparse.ArgumentParser(description="REM-016c cleanliness gate")
    p.add_argument("--cic-csv", required=True,
                   help="Path to merged CICIDS2017 CSV (rows with Label=BENIGN "
                        "are used to train the autoencoder).")
    p.add_argument("--in-parquet", required=True,
                   help="Canonical 35-wide parquet to gate (MAWI or GOLD).")
    p.add_argument("--out-parquet", required=True,
                   help="Output gated parquet (rows above P95 dropped).")
    p.add_argument("--scaler-pkl", default=None,
                   help="Optional pipeline_scaler.pkl from a prior REM-016b "
                        "run. If provided, used to QT-scale both CIC BENIGN "
                        "and the input parquet so the gate operates in the "
                        "same feature space the DANN will see.")
    p.add_argument("--epochs", type=int, default=20)
    p.add_argument("--batch-size", type=int, default=512)
    p.add_argument("--percentile", type=float, default=95.0,
                   help="Recon-error percentile used as the drop threshold. "
                        "Default 95 -> drops the noisiest 5%% of rows.")
    args = p.parse_args(argv)

    # Lazy imports for torch + the AnomalyDetector class.
    try:
        import torch  # noqa: F401
        try:
            from backend.ml.anomaly_detector import AnomalyDetector
        except ModuleNotFoundError:
            from ml.anomaly_detector import AnomalyDetector  # type: ignore
    except ImportError as exc:
        log.error("torch/anomaly_detector not importable: %s", exc)
        return 2

    X_cic = _load_cic_benign(args.cic_csv)
    df_in = pd.read_parquet(args.in_parquet)
    for col in FEATURE_NAMES:
        if col not in df_in.columns:
            df_in[col] = 0.0
    X_in_raw = df_in[list(FEATURE_NAMES)].astype(np.float32).values
    X_in_raw = np.nan_to_num(X_in_raw, nan=0.0, posinf=0.0, neginf=0.0)

    if args.scaler_pkl and os.path.isfile(args.scaler_pkl):
        import joblib
        scaler = joblib.load(args.scaler_pkl)
        if int(getattr(scaler, "n_features_in_", -1)) != NUM_FEATURES:
            log.error(
                "Scaler at %s reports n_features_in_=%s but contract is %d. "
                "Refusing to use a stale-schema scaler.",
                args.scaler_pkl,
                getattr(scaler, "n_features_in_", "<missing>"),
                NUM_FEATURES,
            )
            return 3
        X_cic_s = scaler.transform(X_cic).astype(np.float32)
        X_in_s = scaler.transform(X_in_raw).astype(np.float32)
        log.info("Reusing existing pipeline_scaler.pkl (%s)", args.scaler_pkl)
    else:
        from sklearn.preprocessing import QuantileTransformer
        n_q = min(1000, len(X_cic))
        scaler = QuantileTransformer(
            output_distribution="normal", n_quantiles=n_q,
            subsample=200_000, random_state=42, copy=False,
        )
        X_cic_s = scaler.fit_transform(X_cic).astype(np.float32)
        X_in_s = scaler.transform(X_in_raw).astype(np.float32)
        log.warning(
            "No --scaler-pkl supplied -- fitting fresh QT on CIC BENIGN. "
            "Re-run with --scaler-pkl pointing at the production scaler if "
            "one exists; otherwise gate output is still valid but will not "
            "match the DANN's own scaling exactly."
        )

    ad = AnomalyDetector(device="cuda" if (
        __import__("torch").cuda.is_available()
    ) else "cpu")
    ad.train(X_cic_s, epochs=args.epochs, batch_size=args.batch_size)

    # The autoencoder calibrates its own ae_threshold to the 95th percentile
    # of reconstruction error during train(); honour --percentile if it
    # differs.
    import torch  # noqa: F811
    self_ae = ad.autoencoder
    with torch.no_grad():
        Xt = torch.FloatTensor(X_cic_s).to(ad.device)
        cic_err = self_ae.anomaly_score(Xt).cpu().numpy()
    p_cut = float(np.percentile(cic_err, args.percentile))
    log.info("CIC BENIGN recon error: p%.0f=%.6f (max=%.6f)",
             args.percentile, p_cut, float(cic_err.max()))

    with torch.no_grad():
        Xt2 = torch.FloatTensor(X_in_s).to(ad.device)
        in_err = self_ae.anomaly_score(Xt2).cpu().numpy()
    keep = in_err <= p_cut
    drop_rate = float(1.0 - keep.mean()) if len(keep) > 0 else 0.0
    log.info("Input rows: %d  kept: %d  dropped: %d  drop_rate: %.4f",
             len(in_err), int(keep.sum()), int((~keep).sum()), drop_rate)

    df_out = df_in.iloc[np.where(keep)[0]].reset_index(drop=True)
    os.makedirs(os.path.dirname(os.path.abspath(args.out_parquet)) or ".", exist_ok=True)
    df_out.to_parquet(args.out_parquet, index=False)

    sidecar = args.out_parquet + ".gate_manifest.json"
    with open(sidecar, "w", encoding="utf-8") as fh:
        json.dump({
            "rem": "REM-016c",
            "in_parquet": args.in_parquet,
            "out_parquet": args.out_parquet,
            "in_rows": int(len(in_err)),
            "out_rows": int(keep.sum()),
            "drop_rate": drop_rate,
            "percentile": args.percentile,
            "p_cut_recon_error": p_cut,
            "scaler_source": (
                args.scaler_pkl if (args.scaler_pkl and os.path.isfile(args.scaler_pkl))
                else "fresh-QT-on-CIC-BENIGN"
            ),
            "ae_epochs": args.epochs,
            "ae_batch_size": args.batch_size,
        }, fh, indent=2)
    log.info("Gate manifest: %s", sidecar)
    if drop_rate > 0.25:
        log.warning(
            "Drop rate %.3f > 25%% -- gate may be mis-tuned (or the input "
            "really is mostly anomalous). Inspect the recon-error histogram "
            "before training.", drop_rate,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
