"""
backend/ml/contracts.py
=======================
Canonical ML contracts for AEGIS Firewall (BF3 / PF-5).

This module is the **single source of truth** for the threat-class
enumeration, the CICIDS2017 label -> class-id mapping used by the
training pipeline, and the engineered feature-name vector consumed by
the XGBoost classifier. Any module that needs to reason about class
IDs, human-readable class names, or the dataset label mapping MUST
import from here. Duplicating these literals elsewhere is a CI-fail.

Shape of the contract
---------------------
* ``THREAT_CLASSES: dict[int, str]`` — id -> canonical upper-snake name.
  Ordered 0..N-1 contiguously so ``len(THREAT_CLASSES)`` is the
  XGBoost ``num_class``.
* ``THREAT_CLASS_NAMES: tuple[str, ...]`` — positional view suitable
  for sklearn ``target_names`` / ``classification_report``.
* ``LABEL_TO_CLASS_ID: dict[str, int]`` — raw dataset label ->
  canonical class id. Unknown labels default to ``0`` (BENIGN) via
  ``.get()``-style access at the call site.
* ``FEATURE_NAMES: tuple[str, ...]`` — engineered feature vector in
  the exact positional order the classifier was trained on.

Adding a class
--------------
1. Append ``(next_id, "NEW_CLASS")`` to ``THREAT_CLASSES`` (preserve
   contiguity).
2. Add any dataset labels that should map to it in
   ``LABEL_TO_CLASS_ID``.
3. Retrain and bump the model artifact version — the classifier
   encodes ``num_class`` at train time.
"""
from __future__ import annotations

from typing import Dict, Tuple

# ---------------------------------------------------------------------------
# Canonical class enumeration
# ---------------------------------------------------------------------------
THREAT_CLASSES: Dict[int, str] = {
    0: "BENIGN",
    1: "RECONNAISSANCE",      # Port scans, OS fingerprinting, infiltration probes
    2: "DENIAL_OF_SERVICE",   # SYN/UDP floods, DDoS, slow-HTTP variants
    3: "EXPLOITATION",        # Known-CVE attempts, shellcode, Heartbleed
    4: "EXFILTRATION",        # Data staging, DNS tunneling, large outbound transfers
    5: "C2_COMMUNICATION",    # Beaconing, command channels
    6: "LATERAL_MOVEMENT",    # Kerberos attacks, SMB lateral, pass-the-hash
    7: "BRUTE_FORCE",         # Credential guessing, auth floods (FTP/SSH patator)
    8: "WEB_ATTACK",          # SQLi, XSS, path traversal, RFI
    9: "INSIDER_THREAT",      # Policy violations, suspicious internal activity
}

THREAT_CLASS_NAMES: Tuple[str, ...] = tuple(
    THREAT_CLASSES[i] for i in range(len(THREAT_CLASSES))
)

NUM_CLASSES: int = len(THREAT_CLASSES)


# ---------------------------------------------------------------------------
# Dataset label -> canonical class id (CICIDS2017 + generated-flow variants)
# ---------------------------------------------------------------------------
LABEL_TO_CLASS_ID: Dict[str, int] = {
    "BENIGN": 0,
    # Reconnaissance
    "Infiltration": 1,
    "Port Scan": 1,
    "PortScan": 1,
    # Denial of service  (CICIDS2017 uses mixed casing across capture days)
    "DDoS": 2,
    "DoS GoldenEye": 2,
    "DoS SlowHTTPTest": 2,
    "DoS Slowhttptest": 2,
    "DoS Slowloris": 2,
    "DoS slowloris": 2,
    "DoS Hulk": 2,
    # Exploitation
    "Heartbleed": 3,
    # C2 communication
    "Bot": 5,
    # Brute force
    "FTP-Patator": 7,
    "SSH-Patator": 7,
    # Web attacks — the CICIDS2017 en-dash appears as 0x96 (Windows-1252) or
    # as the U+FFFD replacement char depending on the CSV encoding chain.
    "Web Attack - Brute Force": 8,
    "Web Attack \u0096 Brute Force": 8,
    "Web Attack \ufffd Brute Force": 8,
    "Web Attack - XSS": 8,
    "Web Attack \u0096 XSS": 8,
    "Web Attack \ufffd XSS": 8,
    "Web Attack - Sql Injection": 8,
    "Web Attack \u0096 Sql Injection": 8,
    "Web Attack \ufffd Sql Injection": 8,
    # ------------------------------------------------------------------
    # UNSW-NB15 attack_cat -> canonical class id
    # (https://research.unsw.edu.au/projects/unsw-nb15-dataset)
    # ------------------------------------------------------------------
    "Normal": 0,
    "Reconnaissance": 1,
    "Analysis": 1,            # vuln/port scanning pre-attack
    "DoS": 2,
    "Exploits": 3,
    "Shellcode": 3,
    "Generic": 3,             # generic cipher / protocol exploits
    "Fuzzers": 3,             # protocol fuzzing -> exploitation attempts
    "Worms": 6,               # self-propagating malware -> lateral movement
    "Backdoor": 5,            # installed C2 channel
    "Backdoors": 5,           # capitalisation variant seen in some splits
}


# ---------------------------------------------------------------------------
# Engineered feature vector (positional contract with trained artifact)
# ---------------------------------------------------------------------------
#
# REM-014 (2026-04-26) — "Fingerprint Quartet" pruning. The features
# ``packet_size_max``, ``packet_size_std``, ``packet_size_min``, and
# ``dst_port_well_known`` were removed from the canonical schema after
# REM-013 adversarial validation reported held-out ROC-AUC == 1.0000
# distinguishing CICIDS2017 from UNSW-NB15. The four pruned features were
# zero-filled by ``_unsw_to_canonical`` (UNSW pre-split aggregates carry
# neither per-packet stddev/min/max nor port numbers), so they functioned
# as proxy dataset-identity labels rather than threat-behaviour signal.
# In production they are also capture-environment-sensitive (link MTU,
# OS-level GSO/TSO, port allocation policy), so dropping them helps
# generalisation to live traffic, not just the CIC↔UNSW comparison.
# Schema width: 46 → 42.
#
# REM-016c (2026-04-26) — "Surgical Time-Pruning". REM-016b's DANN trunk
# probe plateaued at AUC=0.9998 after three iterations: the residual
# leakage was structural (CICFlowMeter vs Argus measurement methodology
# fingerprint baked into every timing/duration feature). Per the REM-013
# RF Gini ranking, the top-1 lab-bias feature was ``flow_duration``
# (Gini 0.1911) and the IAT/idle family (``inter_arrival_mean/std``,
# ``flow_iat_mean/std``, ``idle_time_max/mean``) collectively contributed
# >0.10 to dataset-id discrimination. These are CICFlowMeter-shaped
# timing artifacts with no faithful Argus or live-extractor analog —
# they were proxies for the sampling cadence of the capture instrument,
# not for threat behaviour. REM-016c removes seven such features.
# Schema width: 42 → 35.
BLACKLISTED_FEATURES_REM016C: Tuple[str, ...] = (
    "flow_duration",         # REM-013 rank-1 snitch (Gini 0.1911)
    "inter_arrival_mean",    # CICFlowMeter timing artifact (Gini 0.0505)
    "inter_arrival_std",     # same family
    "flow_iat_mean",         # CIC-only "iat" naming → instrumentation tell
    "flow_iat_std",          # same family
    "idle_time_max",         # CICFlowMeter active/idle splitter
    "idle_time_mean",        # same family
)

# Pre-REM-016c 42-wide schema, kept for archaeology and legacy-artefact
# rejection messaging in ``model_manager._enforce_feature_schema``.
FEATURE_NAMES_42_PRE_REM016C: Tuple[str, ...] = (
    "flow_duration", "packet_count", "avg_packet_size", "bytes_total", "byte_rate",
    "packets_fwd", "packets_rev", "bytes_fwd", "bytes_rev", "fwd_rev_ratio",
    "tcp_flags_count", "tcp_syn_count", "tcp_fin_count", "tcp_rst_count",
    "payload_entropy_fwd", "payload_entropy_rev", "payload_size_fwd", "payload_size_rev",
    "packet_size_mean",
    "inter_arrival_mean", "inter_arrival_std", "packet_rate_mean", "packet_rate_std",
    "src_port_well_known", "src_port_ephemeral", "dst_port_ephemeral",
    "connection_established", "connection_closed", "connection_reset",
    "urg_flag_count", "psh_flag_count", "ack_flag_count",
    "protocol_tcp", "protocol_udp", "protocol_icmp",
    "bytes_asymmetry", "packet_asymmetry", "idle_time_max",
    "active_time_mean", "idle_time_mean", "flow_iat_mean", "flow_iat_std",
)

FEATURE_NAMES: Tuple[str, ...] = tuple(
    f for f in FEATURE_NAMES_42_PRE_REM016C if f not in BLACKLISTED_FEATURES_REM016C
)

# REM-014 pruned features — kept here as documentation / for downstream
# code that needs to reject legacy 46-wide artifacts cleanly.
PRUNED_FEATURES_REM014: Tuple[str, ...] = (
    "packet_size_std",
    "packet_size_min",
    "packet_size_max",
    "dst_port_well_known",
)

# Bumped each time FEATURE_NAMES changes shape. Version 3 = REM-016c
# post-time-pruning (35-wide). On-disk artefacts persist this in their
# manifest; the schema guard rejects loads where it is unset or stale.
SCHEMA_VERSION: int = 3

NUM_FEATURES: int = len(FEATURE_NAMES)
assert NUM_FEATURES == 35, (
    f"REM-016c expects NUM_FEATURES == 35, got {NUM_FEATURES}. "
    f"Update FEATURE_NAMES intentionally, bump SCHEMA_VERSION, "
    f"and re-train (REM-016/016b/016c artefacts)."
)
assert all(f not in FEATURE_NAMES for f in BLACKLISTED_FEATURES_REM016C), (
    "REM-016c invariant violated: a blacklisted feature appears in "
    "FEATURE_NAMES. Edit BLACKLISTED_FEATURES_REM016C, not FEATURE_NAMES."
)
assert all(f not in FEATURE_NAMES for f in PRUNED_FEATURES_REM014), (
    "REM-014 invariant violated: a fingerprint-quartet feature reappeared."
)


# ---------------------------------------------------------------------------
# Minority-class safety guard (REM-006)
# ---------------------------------------------------------------------------
MINIMUM_SAMPLES_PER_CLASS: int = 100
"""Per-class floor below which the classifier MUST emit ``UNKNOWN_CLASS_NAME``
and force human review rather than predict from undertrained probability
mass.

Rationale: classes 4 (EXFILTRATION), 6 (LATERAL_MOVEMENT) and 9
(INSIDER_THREAT) have **zero** CICIDS2017 examples; class 3 (EXPLOITATION)
has only 11 (Heartbleed). With ``compute_sample_weight(class_weight="balanced")``
the per-row weight on a class with N=11 becomes ≈ ``n_total / (n_classes * 11)``,
which can dominate gradient updates and produce a model that *appears* to
learn classes it has never seen. The safe behaviour is to refuse to
classify into any class whose training support is below this floor and
escalate to human review."""


UNKNOWN_CLASS_NAME: str = "UNKNOWN"
"""Sentinel label for predictions overridden by the minority-class guard.

This is intentionally not part of ``THREAT_CLASSES`` (which mirrors the
trained XGBoost ``num_class``); it is an *output-side* sentinel emitted
by ``MLModelManager`` when the predicted class id is in the manifest's
``undertrained_classes`` or ``zero_sample_classes`` set."""


def compute_class_support(y, *, num_classes: int = NUM_CLASSES) -> Dict[str, list]:
    """Return per-class support and the under/zero-sampled splits.

    Args:
        y: Iterable of integer class labels (anything ``np.bincount`` accepts).
        num_classes: Total number of canonical classes — defaults to the
            module-level ``NUM_CLASSES`` so callers don't need to pass it.

    Returns:
        ``{"support": [counts...], "undertrained_classes": [names...],
        "zero_sample_classes": [names...]}``. ``undertrained_classes`` are
        classes with ``0 < n < MINIMUM_SAMPLES_PER_CLASS``;
        ``zero_sample_classes`` are classes with ``n == 0``. Class names
        come from ``THREAT_CLASSES`` so the manifest is human-readable.
    """
    import numpy as np  # local import — keeps contracts.py import-cheap

    counts = np.bincount(np.asarray(y, dtype=np.int64), minlength=num_classes)
    support = [int(c) for c in counts[:num_classes]]
    undertrained = [
        THREAT_CLASSES[i]
        for i, n in enumerate(support)
        if 0 < n < MINIMUM_SAMPLES_PER_CLASS
    ]
    zero_sample = [
        THREAT_CLASSES[i] for i, n in enumerate(support) if n == 0
    ]
    return {
        "support": support,
        "undertrained_classes": undertrained,
        "zero_sample_classes": zero_sample,
    }


__all__ = [
    "THREAT_CLASSES",
    "THREAT_CLASS_NAMES",
    "NUM_CLASSES",
    "LABEL_TO_CLASS_ID",
    "FEATURE_NAMES",
    "FEATURE_NAMES_42_PRE_REM016C",
    "NUM_FEATURES",
    "SCHEMA_VERSION",
    "PRUNED_FEATURES_REM014",
    "BLACKLISTED_FEATURES_REM016C",
    "MINIMUM_SAMPLES_PER_CLASS",
    "UNKNOWN_CLASS_NAME",
    "compute_class_support",
]
