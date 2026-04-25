"""
REM-001d — unit test for ``_unsw_to_canonical``.

Verifies that the UNSW-NB15 → canonical FEATURE_NAMES projection:
  * Produces exactly NUM_FEATURES columns in the documented positional order.
  * Maps proto/state categorical columns to binary indicators (no one-hot
    blowup) so the trained artifact passes the live extractor's schema
    guard (``n_features_in_ == 46``).
  * Tolerates missing source columns (resolves to 0 rather than raising).
  * Replaces ±inf / NaN with 0 and emits float32.

Without this projection, ``prepare_unsw_nb15`` previously emitted ~196
one-hot features and the resulting artifact was unloadable.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

BACKEND_ROOT = Path(__file__).resolve().parents[3] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

pd = pytest.importorskip("pandas")
np = pytest.importorskip("numpy")

from ml.contracts import FEATURE_NAMES, NUM_FEATURES  # noqa: E402
from ml.training_pipeline import _unsw_to_canonical  # noqa: E402


def _row(**overrides) -> dict:
    base = {
        "id": 1, "dur": 1.0, "proto": "tcp", "service": "http", "state": "FIN",
        "spkts": 10, "dpkts": 8, "sbytes": 1000, "dbytes": 800, "rate": 1800.0,
        "sttl": 64, "dttl": 64, "sload": 8000.0, "dload": 6400.0,
        "sloss": 0, "dloss": 0, "sinpkt": 0.1, "dinpkt": 0.12,
        "sjit": 0.01, "djit": 0.02, "swin": 8192, "stcpb": 0, "dtcpb": 0,
        "dwin": 8192, "tcprtt": 0.05, "synack": 0.02, "ackdat": 0.01,
        "smean": 100, "dmean": 100, "trans_depth": 0, "response_body_len": 0,
        "ct_srv_src": 1, "ct_state_ttl": 1, "ct_dst_ltm": 1,
        "ct_src_dport_ltm": 1, "ct_dst_sport_ltm": 1, "ct_dst_src_ltm": 1,
        "is_ftp_login": 0, "ct_ftp_cmd": 0, "ct_flw_http_mthd": 0,
        "ct_src_ltm": 1, "ct_srv_dst": 1, "is_sm_ips_ports": 0,
    }
    base.update(overrides)
    return base


def test_projection_emits_exact_canonical_schema():
    df = pd.DataFrame([_row(), _row(proto="udp", state="CON")])

    out = _unsw_to_canonical(df)

    assert out.shape == (2, NUM_FEATURES)
    assert list(out.columns) == list(FEATURE_NAMES)
    assert out.dtypes.unique().tolist() == [np.float32]


def test_projection_handles_categorical_without_blowup():
    # Many distinct proto/state values would historically explode into
    # one-hot columns. The canonical projection must collapse them to the
    # three protocol indicators + three connection-state indicators.
    df = pd.DataFrame([
        _row(proto="tcp", state="FIN"),
        _row(proto="udp", state="CON"),
        _row(proto="icmp", state="RST"),
        _row(proto="arp", state="INT"),
        _row(proto="ospf", state="REQ"),
    ])

    out = _unsw_to_canonical(df)

    assert out.shape == (5, NUM_FEATURES)
    # Protocol indicators
    assert out["protocol_tcp"].tolist() == [1.0, 0.0, 0.0, 0.0, 0.0]
    assert out["protocol_udp"].tolist() == [0.0, 1.0, 0.0, 0.0, 0.0]
    assert out["protocol_icmp"].tolist() == [0.0, 0.0, 1.0, 0.0, 0.0]
    # Connection state indicators
    assert out["connection_reset"].tolist() == [0.0, 0.0, 1.0, 0.0, 0.0]
    assert out["connection_established"].iloc[0] == 1.0  # FIN
    assert out["connection_established"].iloc[1] == 1.0  # CON
    assert out["connection_closed"].iloc[0] == 1.0       # FIN


def test_projection_tolerates_missing_columns():
    # A degenerate frame missing most numeric columns should still produce
    # a valid 46-wide matrix (zeros for missing inputs) rather than raise.
    df = pd.DataFrame([{"proto": "tcp", "state": "FIN", "attack_cat": "Normal"}])

    out = _unsw_to_canonical(df)

    assert out.shape == (1, NUM_FEATURES)
    assert not out.isna().any().any()


def test_projection_replaces_inf_and_nan():
    df = pd.DataFrame([_row(dur=0.0, spkts=10, dpkts=0, sbytes=1000, dbytes=0)])

    out = _unsw_to_canonical(df)

    assert out.shape == (1, NUM_FEATURES)
    # Division-by-zero candidates must be finite.
    finite = np.isfinite(out.values).all()
    assert finite, "Projection must emit only finite float32 values"
