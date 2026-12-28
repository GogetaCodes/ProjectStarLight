"""
Snort/Suricata rule parser.

Converts raw rule strings of the form

    alert tcp $EXTERNAL_NET any -> $HOME_NET 80 (msg:"..."; sid:...; ...)

into the dict shape consumed by ``SignatureEngine.load_snort_rules`` (rule_id,
msg, protocol, src_ip, src_port, direction, dst_ip, dst_port, severity,
options, raw_rule, enabled).

The parser is intentionally narrow — it understands the subset of Snort syntax
that Outside evaluates today. It handles:

* Header tokens (action, protocol, src/dst ip+port, direction).
* Quoted ``msg`` values, including escaped quotes.
* Repeated ``content`` and ``pcre`` options (only the first is kept on the
  flat dict — full multi-content matching belongs in the engine).
* Severity derivation from ``classtype`` (Snort priority map) or an explicit
  ``metadata:severity <level>`` token.
* Comments (``# ...``) and blank lines.

Disabled rules — those starting with ``#alert`` after stripping leading
whitespace — are surfaced with ``enabled=False`` so operators can re-enable
them via the existing API without re-importing.
"""

from __future__ import annotations

import logging
import re
from typing import Dict, Iterable, List, Optional

logger = logging.getLogger(__name__)

# Snort built-in classtype → severity (subset; see Snort manual §3.4.6).
# Anything missing maps to "MEDIUM".
_CLASSTYPE_SEVERITY: Dict[str, str] = {
    "attempted-admin": "HIGH",
    "attempted-user": "HIGH",
    "successful-admin": "CRITICAL",
    "successful-user": "CRITICAL",
    "shellcode-detect": "CRITICAL",
    "trojan-activity": "CRITICAL",
    "web-application-attack": "HIGH",
    "web-application-activity": "MEDIUM",
    "attempted-recon": "MEDIUM",
    "successful-recon-largescale": "HIGH",
    "successful-recon-limited": "MEDIUM",
    "denial-of-service": "HIGH",
    "attempted-dos": "MEDIUM",
    "policy-violation": "LOW",
    "misc-activity": "LOW",
    "network-scan": "LOW",
    "not-suspicious": "INFO",
    "unknown": "MEDIUM",
}

# Header regex: action proto src_ip src_port dir dst_ip dst_port
# Tolerates one or more spaces, allows variables ($X) and CIDR.
_HEADER_RE = re.compile(
    r"""^
        (?P<action>alert|drop|reject|log|pass|sdrop)\s+
        (?P<protocol>tcp|udp|icmp|ip)\s+
        (?P<src_ip>\S+)\s+
        (?P<src_port>\S+)\s+
        (?P<direction>->|<>)\s+
        (?P<dst_ip>\S+)\s+
        (?P<dst_port>\S+)
        \s*\(
    """,
    re.IGNORECASE | re.VERBOSE,
)

# Option splitter — naive but adequate; respects ``;`` outside of quotes.
_OPTION_TOKEN_RE = re.compile(
    r"""
        (?P<key>[A-Za-z_][\w\.\-]*)
        (?:\s*:\s*(?P<value>"(?:\\.|[^"\\])*"|[^;]*))?
        ;
    """,
    re.VERBOSE,
)


class SnortRuleParseError(ValueError):
    """Raised when a single rule line is unparseable."""


def _strip_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        return value[1:-1].replace('\\"', '"')
    return value


def _derive_severity(options: Dict[str, object]) -> str:
    """Map classtype or metadata:severity to Outside severity bucket."""
    # Explicit metadata:severity wins.
    metadata = options.get("metadata")
    if isinstance(metadata, str):
        for token in metadata.split(","):
            token = token.strip().lower()
            if token.startswith("severity "):
                level = token.split(None, 1)[1].strip().upper()
                if level in {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}:
                    return level
    classtype = options.get("classtype")
    if isinstance(classtype, str):
        return _CLASSTYPE_SEVERITY.get(classtype.strip().lower(), "MEDIUM")
    return "MEDIUM"


def parse_rule_line(line: str) -> Optional[Dict]:
    """
    Parse a single Snort rule line into the dict shape ``SignatureEngine``
    expects. Returns ``None`` for blank/comment-only lines. Raises
    :class:`SnortRuleParseError` if the line *looks* like a rule but cannot be
    parsed.

    A line beginning with ``#alert`` is treated as a *disabled* rule.
    """
    raw = line.rstrip("\r\n")
    stripped = raw.strip()
    if not stripped:
        return None

    enabled = True
    if stripped.startswith("#"):
        # Disabled rule shorthand: "#alert tcp ..." — common in community rulesets.
        body = stripped.lstrip("#").lstrip()
        if not body or not _HEADER_RE.match(body):
            return None  # Pure comment.
        stripped = body
        enabled = False

    header = _HEADER_RE.match(stripped)
    if not header:
        # Looks like a rule line (starts with action keyword) but malformed.
        first_token = stripped.split(None, 1)[0].lower()
        if first_token in {"alert", "drop", "reject", "log", "pass", "sdrop"}:
            raise SnortRuleParseError(f"Malformed rule header: {stripped[:80]!r}")
        return None

    # Option body lives between the matching parens at the end of the line.
    open_idx = stripped.find("(", header.end() - 1)
    if open_idx < 0 or not stripped.endswith(")"):
        raise SnortRuleParseError(f"Unterminated option block: {stripped[:80]!r}")
    body = stripped[open_idx + 1 : -1]

    options: Dict[str, object] = {}
    for token in _OPTION_TOKEN_RE.finditer(body):
        key = token.group("key").lower()
        value = token.group("value")
        if value is not None:
            value = _strip_quotes(value)
        else:
            value = True  # Bare flag, e.g. "nocase;".

        # Repeated keys (content/pcre/reference) accumulate into a list.
        if key in options:
            existing = options[key]
            if isinstance(existing, list):
                existing.append(value)
            else:
                options[key] = [existing, value]
        else:
            options[key] = value

    sid = options.get("sid")
    if sid is None:
        raise SnortRuleParseError(f"Rule missing required sid: {stripped[:80]!r}")
    rule_id = f"sid:{sid}"

    msg_value = options.get("msg")
    msg = msg_value if isinstance(msg_value, str) else ""

    severity = _derive_severity(options)

    # ``content`` may be a list — engine matcher only looks at first one today.
    if isinstance(options.get("content"), list):
        first_content = options["content"][0]
        # Preserve the full list under a separate key for forward compatibility.
        options["content_all"] = options["content"]
        options["content"] = first_content

    return {
        "rule_id": rule_id,
        "msg": msg,
        "protocol": header.group("protocol").lower(),
        "src_ip": header.group("src_ip"),
        "src_port": header.group("src_port"),
        "direction": header.group("direction"),
        "dst_ip": header.group("dst_ip"),
        "dst_port": header.group("dst_port"),
        "severity": severity,
        "options": options,
        "raw_rule": raw,
        "enabled": enabled,
    }


def parse_rules_text(text: str) -> List[Dict]:
    """Parse every rule line in *text*; malformed lines are logged and skipped."""
    parsed: List[Dict] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        try:
            rule = parse_rule_line(line)
        except SnortRuleParseError as exc:
            logger.warning("snort_rule_parse_error line=%d reason=%s", lineno, exc)
            continue
        if rule is not None:
            parsed.append(rule)
    return parsed


def parse_rules_files(paths: Iterable[str]) -> List[Dict]:
    """Parse a sequence of file paths and concatenate the results."""
    parsed: List[Dict] = []
    for path in paths:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as exc:
            logger.warning("snort_rule_file_unreadable path=%s reason=%s", path, exc)
            continue
        parsed.extend(parse_rules_text(text))
    return parsed
