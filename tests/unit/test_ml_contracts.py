"""
Unit tests for ml.contracts:
- THREAT_CLASSES / THREAT_CLASS_NAMES / NUM_CLASSES
- LABEL_TO_CLASS_ID mapping
- FEATURE_NAMES vector structure
"""
from __future__ import annotations

import pytest
from ml.contracts import (
    THREAT_CLASSES,
    THREAT_CLASS_NAMES,
    NUM_CLASSES,
    LABEL_TO_CLASS_ID,
    FEATURE_NAMES,
)


class TestThreatClasses:
    def test_starts_at_zero(self):
        assert 0 in THREAT_CLASSES

    def test_contiguous_keys(self):
        expected = set(range(len(THREAT_CLASSES)))
        assert set(THREAT_CLASSES.keys()) == expected

    def test_benign_is_class_zero(self):
        assert THREAT_CLASSES[0] == "BENIGN"

    def test_class_names_tuple_matches_dict(self):
        for i, name in enumerate(THREAT_CLASS_NAMES):
            assert THREAT_CLASSES[i] == name

    def test_num_classes_matches_dict_len(self):
        assert NUM_CLASSES == len(THREAT_CLASSES)

    def test_all_values_are_strings(self):
        for v in THREAT_CLASSES.values():
            assert isinstance(v, str)


class TestLabelToClassId:
    def test_benign_maps_to_zero(self):
        assert LABEL_TO_CLASS_ID["BENIGN"] == 0

    def test_ddos_maps_to_dos(self):
        assert LABEL_TO_CLASS_ID["DDoS"] == 2

    def test_web_attack_brute_force(self):
        assert LABEL_TO_CLASS_ID["Web Attack - Brute Force"] == 8

    def test_unicode_variant_brute_force(self):
        assert LABEL_TO_CLASS_ID["Web Attack \u0096 Brute Force"] == 8
        assert LABEL_TO_CLASS_ID["Web Attack \ufffd Brute Force"] == 8

    def test_port_scan_variants(self):
        assert LABEL_TO_CLASS_ID["Port Scan"] == 1
        assert LABEL_TO_CLASS_ID["PortScan"] == 1

    def test_all_mapped_ids_in_threat_classes(self):
        for label, class_id in LABEL_TO_CLASS_ID.items():
            assert class_id in THREAT_CLASSES, f"{label} → {class_id} not in THREAT_CLASSES"

    def test_ftp_patator_maps_to_brute_force(self):
        assert LABEL_TO_CLASS_ID["FTP-Patator"] == 7

    def test_ssh_patator_maps_to_brute_force(self):
        assert LABEL_TO_CLASS_ID["SSH-Patator"] == 7

    def test_heartbleed_maps_to_exploitation(self):
        assert LABEL_TO_CLASS_ID["Heartbleed"] == 3

    def test_bot_maps_to_c2(self):
        assert LABEL_TO_CLASS_ID["Bot"] == 5


class TestFeatureNames:
    def test_is_tuple(self):
        assert isinstance(FEATURE_NAMES, tuple)

    def test_non_empty(self):
        assert len(FEATURE_NAMES) > 0

    def test_all_strings(self):
        for name in FEATURE_NAMES:
            assert isinstance(name, str), f"Expected str, got {type(name)} for {name!r}"

    def test_no_duplicates(self):
        assert len(FEATURE_NAMES) == len(set(FEATURE_NAMES))

    def test_contains_basic_features(self):
        # Spot-check that the canonical schema still carries the basic
        # per-flow volumetric features. Note: REM-016c (SCHEMA_VERSION=3)
        # pruned every CICFlowMeter timing/idle feature -- 'flow_duration',
        # 'flow_iat_*', 'inter_arrival_*', and 'idle_time_*' are all
        # blacklisted as measurement-methodology fingerprints, so they
        # MUST NOT appear here. Use REM-016c-surviving names only.
        names_lower = {n.lower() for n in FEATURE_NAMES}
        flow_features = {
            "packet_count",
            "bytes_total",
            "byte_rate",
            "packets_fwd",
            "packets_rev",
            "bytes_fwd",
            "bytes_rev",
            "avg_packet_size",
        }
        assert flow_features & names_lower, (
            "Expected basic flow-volumetric features in FEATURE_NAMES; "
            f"got {sorted(names_lower)!r}"
        )
