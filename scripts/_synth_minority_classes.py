"""
REM-001e — minority-class synthetic generator (Track A scaffold).

Produces labelled rows for the three operationally-thin classes
(EXFILTRATION, LATERAL_MOVEMENT, INSIDER_THREAT) that REM-016c's
training manifest carries at zero / 130-sample support. Output is
appended to ``labeled_flows.jsonl`` and absorbed by the next training
run via ``backend.ml.training_pipeline._merge_operator_labeled_rows``.

This file is a SCAFFOLD ONLY. The body raises ``NotImplementedError``;
the argparse + output contract is the load-bearing surface so a future
session (or red-team capture exercise) can drop in either the SDV
mutation pipeline or a hand-curated row source without re-arguing
the interface.

Design hub:
    docs/ml/REM_001e_zero_sample_classes.md

Output contract (each JSONL line):
    {
        "operator_label": "EXFILTRATION" | "LATERAL_MOVEMENT" | "INSIDER_THREAT",
        "class_id": int,                        # canonical THREAT_CLASSES id
        "operator_weight": int,                 # 4 (synthetic) or 5 (red-team)
        "feature_vector": [float, ...],         # length == NUM_FEATURES (35)
        "feature_names": [str, ...],            # FEATURE_NAMES tuple, for self-checking
        "provenance": {
            "source": "synthetic" | "red-team",
            "generator_version": str,
            "mitre_techniques": [str, ...],
            "scenario": str | null,
            "captured_at_utc": str | null,
        },
    }

A sibling manifest ``labeled_flows_<class>_<utc>.manifest.json`` records
the SHA-256 of the JSONL slice plus the generator config, per B5 of the
design doc.
"""

from __future__ import annotations

import argparse
import sys


CLASS_TECHNIQUE_MAP = {
    "EXFILTRATION": ("T1041", "T1567", "T1048"),
    "LATERAL_MOVEMENT": ("T1021", "T1075", "T1550"),
    "INSIDER_THREAT": ("T1078", "T1052", "T1213"),
}


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="_synth_minority_classes",
        description=(
            "REM-001e Track A — generate synthetic labelled rows for "
            "EXFILTRATION / LATERAL_MOVEMENT / INSIDER_THREAT. SCAFFOLD ONLY."
        ),
    )
    p.add_argument(
        "--class",
        dest="target_class",
        required=True,
        choices=sorted(CLASS_TECHNIQUE_MAP),
        help="Threat class to synthesise.",
    )
    p.add_argument(
        "--count",
        type=int,
        default=500,
        help="Number of rows to emit (default 500 — meets B1).",
    )
    p.add_argument(
        "--cic-benign-csv",
        type=str,
        required=True,
        help=(
            "Path to CIC BENIGN rows used as the SDV base distribution. "
            "Mirrors the CIC merged CSV consumed by the training pipeline."
        ),
    )
    p.add_argument(
        "--output",
        type=str,
        default="labeled_flows.jsonl",
        help="JSONL sink (appended; not truncated).",
    )
    p.add_argument(
        "--operator-weight",
        type=int,
        default=4,
        choices=range(1, 6),
        help="Trust tier for the rows (REM-006 / training_pipeline merge).",
    )
    p.add_argument(
        "--seed",
        type=int,
        default=42,
        help="RNG seed for the SDV sampler + mutation magnitudes.",
    )
    p.add_argument(
        "--generator-version",
        type=str,
        default="rem001e-track-a-stub-v0",
        help="Stamped into the provenance manifest.",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    techniques = CLASS_TECHNIQUE_MAP[args.target_class]
    raise NotImplementedError(
        "REM-001e Track A is scaffold-only in this commit. "
        f"Target: {args.target_class} (MITRE {', '.join(techniques)}). "
        "Implementation hooks (see docs/ml/REM_001e_zero_sample_classes.md §4 Track A): "
        "1) load CIC BENIGN CSV via backend.ml.training_pipeline._cicids_to_canonical; "
        "2) fit sdv.single_table.GaussianCopulaSynthesizer on the 35-wide BENIGN frame; "
        "3) sample N = args.count rows; "
        "4) apply the per-class mutation profile from §4 Track A; "
        "5) write JSONL per the contract in this module's docstring; "
        "6) run the BENIGN-vs-synthetic adversarial-validation gate (RF AUC < 0.95). "
        "Track B (red-team capture) is documented in §4 of the same doc and "
        "lands rows directly via _extract_pcap_to_canonical.py + manual labelling."
    )


if __name__ == "__main__":
    sys.exit(main())
