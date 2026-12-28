"""
Unit tests for REM-007 — Snort rule parser + boot-time directory loader.

Validates:
  * `parse_rule_line` extracts header, options, and severity correctly.
  * Disabled (#alert) rules are surfaced with enabled=False.
  * Malformed rules raise SnortRuleParseError without taking down the parser.
  * Pure comments and blank lines return None.
  * `parse_rules_text` continues past malformed lines (logs only).
  * `SignatureEngine.load_snort_rules_from_directory` integrates parser + loader.
  * The bundled `outside-starter.rules` file parses cleanly.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

# Tests target the backend package layout used in container (cwd=/app).
BACKEND_ROOT = Path(__file__).resolve().parents[3] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from signatures.snort_parser import (  # noqa: E402
    SnortRuleParseError,
    parse_rule_line,
    parse_rules_files,
    parse_rules_text,
)
from signatures.engine import SignatureEngine  # noqa: E402


WEB_ATTACK_RULE = (
    'alert tcp $EXTERNAL_NET any -> $HOME_NET 80 '
    '(msg:"WEB-ATTACK SQL injection union select"; '
    'flow:to_server,established; content:"union select"; nocase; '
    'classtype:web-application-attack; sid:9000001; rev:1;)'
)

CRITICAL_TROJAN_RULE = (
    'alert tcp $HOME_NET any -> $EXTERNAL_NET any '
    '(msg:"TROJAN beaconing"; classtype:trojan-activity; sid:9000020;)'
)

EXPLICIT_SEVERITY_RULE = (
    'alert udp any any -> any 53 '
    '(msg:"DNS suspicious TXT"; metadata:severity LOW, author outside; '
    'classtype:misc-activity; sid:9100001;)'
)


class TestParseRuleLine:
    def test_basic_web_attack_rule_parsed(self):
        rule = parse_rule_line(WEB_ATTACK_RULE)
        assert rule is not None
        assert rule["rule_id"] == "sid:9000001"
        assert rule["msg"] == "WEB-ATTACK SQL injection union select"
        assert rule["protocol"] == "tcp"
        assert rule["src_ip"] == "$EXTERNAL_NET"
        assert rule["dst_ip"] == "$HOME_NET"
        assert rule["dst_port"] == "80"
        assert rule["direction"] == "->"
        assert rule["severity"] == "HIGH"  # web-application-attack → HIGH
        assert rule["enabled"] is True
        # options
        assert rule["options"]["sid"] == "9000001"
        assert rule["options"]["content"] == "union select"
        assert rule["options"]["nocase"] is True  # bare flag
        assert rule["options"]["classtype"] == "web-application-attack"

    def test_classtype_drives_critical_severity(self):
        rule = parse_rule_line(CRITICAL_TROJAN_RULE)
        assert rule["severity"] == "CRITICAL"

    def test_metadata_severity_overrides_classtype(self):
        rule = parse_rule_line(EXPLICIT_SEVERITY_RULE)
        # classtype=misc-activity would yield LOW, metadata:severity LOW also LOW.
        # Use a separate case where they differ to make the test unambiguous.
        rule2 = parse_rule_line(
            'alert tcp any any -> any any '
            '(msg:"x"; metadata:severity CRITICAL; '
            'classtype:misc-activity; sid:9100002;)'
        )
        assert rule["severity"] == "LOW"
        assert rule2["severity"] == "CRITICAL"

    def test_disabled_rule_marked_enabled_false(self):
        rule = parse_rule_line("#" + WEB_ATTACK_RULE)
        assert rule is not None
        assert rule["enabled"] is False
        assert rule["rule_id"] == "sid:9000001"

    def test_blank_and_comment_lines_return_none(self):
        assert parse_rule_line("") is None
        assert parse_rule_line("   ") is None
        assert parse_rule_line("# this is a comment") is None
        assert parse_rule_line("## also a comment") is None

    def test_missing_sid_raises(self):
        with pytest.raises(SnortRuleParseError, match="missing required sid"):
            parse_rule_line(
                'alert tcp any any -> any any (msg:"no sid"; classtype:misc-activity;)'
            )

    def test_malformed_header_raises(self):
        # Starts with action keyword but cannot match the header grammar.
        with pytest.raises(SnortRuleParseError, match="Malformed rule header"):
            parse_rule_line('alert garbage (sid:1;)')

    def test_unterminated_options_raises(self):
        with pytest.raises(SnortRuleParseError, match="Unterminated"):
            parse_rule_line('alert tcp any any -> any any (msg:"x"; sid:1;')

    def test_repeated_content_options_accumulate(self):
        line = (
            'alert tcp any any -> any 80 '
            '(msg:"multi"; content:"first"; content:"second"; '
            'classtype:misc-activity; sid:9300001;)'
        )
        rule = parse_rule_line(line)
        assert rule["options"]["content"] == "first"  # primary
        assert rule["options"]["content_all"] == ["first", "second"]


class TestParseRulesText:
    def test_skips_malformed_lines_without_aborting(self, caplog):
        text = "\n".join([
            "# comment",
            WEB_ATTACK_RULE,
            'alert garbage (sid:1;)',  # malformed → logged, skipped
            "",
            CRITICAL_TROJAN_RULE,
        ])
        with caplog.at_level("WARNING"):
            rules = parse_rules_text(text)
        assert len(rules) == 2
        assert {r["rule_id"] for r in rules} == {"sid:9000001", "sid:9000020"}
        assert any("snort_rule_parse_error" in m for m in caplog.messages)


class TestSignatureEngineDirectoryLoader:
    def test_loads_rules_from_temp_directory(self, tmp_path):
        rules_file = tmp_path / "test.rules"
        rules_file.write_text(WEB_ATTACK_RULE + "\n" + CRITICAL_TROJAN_RULE + "\n")

        engine = SignatureEngine()
        loaded = engine.load_snort_rules_from_directory(str(tmp_path))

        assert loaded == 2
        assert len(engine.snort_rules) == 2
        ids = {r.rule_id for r in engine.snort_rules}
        assert ids == {"sid:9000001", "sid:9000020"}

    def test_missing_directory_returns_zero(self, tmp_path):
        engine = SignatureEngine()
        loaded = engine.load_snort_rules_from_directory(str(tmp_path / "nonexistent"))
        assert loaded == 0
        assert engine.snort_rules == []

    def test_empty_directory_returns_zero(self, tmp_path):
        engine = SignatureEngine()
        loaded = engine.load_snort_rules_from_directory(str(tmp_path))
        assert loaded == 0

    def test_rule_count_property_counts_enabled_only(self, tmp_path):
        text = WEB_ATTACK_RULE + "\n#" + CRITICAL_TROJAN_RULE + "\n"
        (tmp_path / "x.rules").write_text(text)

        engine = SignatureEngine()
        engine.load_snort_rules_from_directory(str(tmp_path))
        # 1 enabled + 1 disabled → rule_count counts enabled only.
        assert engine.rule_count == 1
        assert len(engine.snort_rules) == 2

    def test_bundled_starter_rules_parse_cleanly(self):
        starter = BACKEND_ROOT / "signatures" / "rules" / "snort" / "outside-starter.rules"
        assert starter.exists(), f"missing bundled ruleset: {starter}"
        rules = parse_rules_files([str(starter)])
        # We shipped >= 8 rules in the starter file.
        assert len(rules) >= 8
        # Every rule must have a sid and msg.
        for r in rules:
            assert r["rule_id"].startswith("sid:")
            assert r["msg"]
            assert r["severity"] in {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}


class TestParseRulesFiles:
    def test_unreadable_file_logged_and_skipped(self, tmp_path, caplog):
        good = tmp_path / "good.rules"
        good.write_text(WEB_ATTACK_RULE + "\n")
        bad = tmp_path / "missing.rules"
        # Don't create `bad` — parse_rules_files must not crash.
        with caplog.at_level("WARNING"):
            rules = parse_rules_files([str(good), str(bad)])
        assert len(rules) == 1
        assert any("snort_rule_file_unreadable" in m for m in caplog.messages)
