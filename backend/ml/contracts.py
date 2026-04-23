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
    "Worms": 3,               # self-propagating exploitation
    "Backdoor": 5,            # installed C2 channel
    "Backdoors": 5,           # capitalisation variant seen in some splits
}


# ---------------------------------------------------------------------------
# Engineered feature vector (positional contract with trained artifact)
# ---------------------------------------------------------------------------
FEATURE_NAMES: Tuple[str, ...] = (
    "flow_duration", "packet_count", "avg_packet_size", "bytes_total", "byte_rate",
    "packets_fwd", "packets_rev", "bytes_fwd", "bytes_rev", "fwd_rev_ratio",
    "tcp_flags_count", "tcp_syn_count", "tcp_fin_count", "tcp_rst_count",
    "payload_entropy_fwd", "payload_entropy_rev", "payload_size_fwd", "payload_size_rev",
    "packet_size_mean", "packet_size_std", "packet_size_min", "packet_size_max",
    "inter_arrival_mean", "inter_arrival_std", "packet_rate_mean", "packet_rate_std",
    "src_port_well_known", "dst_port_well_known", "src_port_ephemeral", "dst_port_ephemeral",
    "connection_established", "connection_closed", "connection_reset",
    "urg_flag_count", "psh_flag_count", "ack_flag_count",
    "protocol_tcp", "protocol_udp", "protocol_icmp",
    "bytes_asymmetry", "packet_asymmetry", "idle_time_max",
    "active_time_mean", "idle_time_mean", "flow_iat_mean", "flow_iat_std",
)

NUM_FEATURES: int = len(FEATURE_NAMES)


__all__ = [
    "THREAT_CLASSES",
    "THREAT_CLASS_NAMES",
    "NUM_CLASSES",
    "LABEL_TO_CLASS_ID",
    "FEATURE_NAMES",
    "NUM_FEATURES",
]
