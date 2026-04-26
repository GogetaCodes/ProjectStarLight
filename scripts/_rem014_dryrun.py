"""REM-014 dry-run validator (NOT a unit test — exploratory).

Loads 10 rows each from CICIDS2017 and UNSW-NB15 (Training and Testing
Sets/UNSW_NB15_training-set.csv), projects both through the canonical
42-feature schema, fits the new QuantileTransformer on the merged 20
rows, and reports:

  1. Per-source feature shape (must be (N, 42)).
  2. The four pruned-feature names are absent.
  3. Post-quantile mean / std / max-abs per source — both should look
     standard-normal (mean ~0, std ~1, |max| ≤ ~5).
  4. KS distance of post-transform marginals between CIC and UNSW —
     should drop dramatically vs the raw projection.

Run inside the backend container with the workspace bind-mounted at
/app and the dataset volumes already wired by docker-compose.override.yml::

    docker compose run --rm --no-deps -v "${PWD}:/app:rw" -w /app backend \
        python scripts/_rem014_dryrun.py
"""
from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from ml.contracts import FEATURE_NAMES, NUM_FEATURES, PRUNED_FEATURES_REM014  # noqa: E402
from ml.training_pipeline import _cicids_to_canonical, _unsw_to_canonical  # noqa: E402
from sklearn.preprocessing import QuantileTransformer  # noqa: E402


CIC_CANDIDATES = [
    "/data/cicids2017/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
    "/data/cicids2017/Monday-WorkingHours.pcap_ISCX.csv",
    "/data/datasets/cicids2017/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
]
UNSW_CANDIDATES = [
    "/unsw-data/UNSW_NB15_training-set.csv",
    "/data/unsw-nb15/UNSW_NB15_training-set.csv",
    "/data/unsw-nb15/Training and Testing Sets/UNSW_NB15_training-set.csv",
]


def _first_existing(paths):
    for p in paths:
        if Path(p).is_file():
            return p
    raise SystemExit(f"None of these dataset paths exist: {paths}")


def _ks(a: np.ndarray, b: np.ndarray) -> float:
    """Two-sample KS distance (max |CDF_a - CDF_b|). Tiny-sample friendly."""
    a = np.sort(a)
    b = np.sort(b)
    grid = np.unique(np.concatenate([a, b]))
    cdf_a = np.searchsorted(a, grid, side="right") / len(a)
    cdf_b = np.searchsorted(b, grid, side="right") / len(b)
    return float(np.max(np.abs(cdf_a - cdf_b)))


def main() -> int:
    cic_path = _first_existing(CIC_CANDIDATES)
    unsw_path = _first_existing(UNSW_CANDIDATES)
    print(f"[REM-014 dry-run] CIC path : {cic_path}")
    print(f"[REM-014 dry-run] UNSW path: {unsw_path}")

    cic_df = pd.read_csv(cic_path, nrows=10).replace([np.inf, -np.inf], np.nan).dropna()
    unsw_df = pd.read_csv(unsw_path, nrows=10).replace([np.inf, -np.inf], np.nan).dropna()

    Xc = _cicids_to_canonical(cic_df).values.astype(np.float32)
    Xu = _unsw_to_canonical(unsw_df).values.astype(np.float32)

    print(f"\n[1] Shape check: CIC={Xc.shape}, UNSW={Xu.shape}, expected (-, {NUM_FEATURES})")
    assert Xc.shape[1] == NUM_FEATURES == 42, Xc.shape
    assert Xu.shape[1] == NUM_FEATURES == 42, Xu.shape

    print("[2] Pruned-feature absence check:")
    for name in PRUNED_FEATURES_REM014:
        present = name in FEATURE_NAMES
        print(f"    - {name:25s} present_in_FEATURE_NAMES={present}  (must be False)")
        assert not present, name

    # Pre-transform per-source moments (note: these are RAW canonical
    # projections — wildly different scales between CIC and UNSW).
    print("\n[3] RAW projection moments (before QuantileTransformer):")
    print(f"    CIC  mean range : [{Xc.mean(0).min():+.3e}, {Xc.mean(0).max():+.3e}]")
    print(f"    UNSW mean range : [{Xu.mean(0).min():+.3e}, {Xu.mean(0).max():+.3e}]")
    raw_ks = np.mean([_ks(Xc[:, j], Xu[:, j]) for j in range(NUM_FEATURES)])
    print(f"    Mean per-feature KS distance (CIC vs UNSW): {raw_ks:.4f}")

    # Fit QT on the MERGED frame (this is what prepare_combined does).
    X_all = np.vstack([Xc, Xu])
    n_q = max(2, min(1000, len(X_all)))
    qt = QuantileTransformer(
        output_distribution="normal", n_quantiles=n_q,
        subsample=200_000, random_state=42, copy=False,
    )
    Z_all = qt.fit_transform(X_all)
    Zc, Zu = Z_all[: len(Xc)], Z_all[len(Xc):]

    print(f"\n[4] POST-QuantileTransformer moments (n_quantiles={n_q}):")
    print(
        f"    CIC  mean={Zc.mean():+.3f}  std={Zc.std():.3f}  "
        f"|max|={np.abs(Zc).max():.3f}"
    )
    print(
        f"    UNSW mean={Zu.mean():+.3f}  std={Zu.std():.3f}  "
        f"|max|={np.abs(Zu).max():.3f}"
    )
    qt_ks = np.mean([_ks(Zc[:, j], Zu[:, j]) for j in range(NUM_FEATURES)])
    print(f"    Mean per-feature KS distance (CIC vs UNSW): {qt_ks:.4f}")
    print(
        f"    KS reduction: {raw_ks:.4f} -> {qt_ks:.4f}  "
        f"(lower is better; goal = converge marginals)"
    )

    # Acceptance bound: REM-014 spec — scaled values bounded by ~6 (≈6σ).
    bound = float(np.abs(Z_all).max())
    print(f"\n[5] Bounded-output check: ‖Z‖∞ = {bound:.3f}  (acceptance: ≤ ~6)")
    assert bound <= 6.0, f"QuantileTransformer output exceeded 6σ bound: {bound}"

    print("\n[OK] REM-014 dry-run projection PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
