"""Wstępne reguły dla surowych logów, niezależne od predykcji modelu."""

import re
from collections import defaultdict
from uuid import NAMESPACE_URL, uuid5

from log_analyzer.contracts import Finding, NormalizedEvent
from log_analyzer.detection.catalog import RULE_NAMES, RULES_VERSION, rule_definition
from log_analyzer.detection.signature_rules import match_signatures
from log_analyzer.detection.sigma_rules import match_sigma_rules
from log_analyzer.detection.soc_rules import match_soc_rules
from log_analyzer.detection.thunderbird import parse_thunderbird_line
from log_analyzer.parsing.headers import BGL


_ERROR_HINT = re.compile(r"\b(?:error|fatal|exception|fail|failed|failure|critical|denied)\b", re.I)
_NO_ERRORS = re.compile(r"\bno\s+(?:errors?|failures?)\s+(?:detected|found)\b", re.I)
_BGL_ZERO_INTERRUPT_STATS = re.compile(
    r"\b\d+ total interrupts\.\s+0+ critical input interrupts\.\s+"
    r"0+ microseconds total spent on critical input interrupts,\s+"
    r"0+ microseconds max time in a critical input interrupt\.",
    re.I,
)
_APACHE = re.compile(r"^\[[^\]\r\n]+\]\s+\[(?:[a-z_]+:)?(?P<level>emerg|alert|crit|error|warn|notice|info|debug)\]\s*(?P<message>.*)$", re.I)
_WINDOWS = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\s*(?P<level>critical|error|warning|info)\s+(?P<message>.*)$", re.I)
_ANDROID = re.compile(r"^\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+\d+\s+\d+\s+(?P<level>[A-Z])\s+(?P<message>.*)$")
_TLS_KEY_FAILURE = re.compile(r"\b(?:tls|ssl)\b.{0,80}\b(?:private\s+)?key\b.{0,80}\b(?:failed|unable)\s+to\s+load\b|\b(?:tls|ssl)\b.{0,80}\b(?:failed|unable)\s+to\s+load\b.{0,80}\b(?:private\s+)?key\b", re.I)
_WINDOWS_DISK = re.compile(r"\bdisk\s+read\s+failure\b|\bstorage\s+is\s+full\b", re.I)
_WINDOWS_SERVICE = re.compile(r"\bservice\b.{0,80}\bfailed\s+to\s+start\b|\bfailed\s+to\s+start\b.{0,80}\bservice\b", re.I)
_ANDROID_EXCEPTION = re.compile(r"^AndroidRuntime\s*:\s*FATAL EXCEPTION\b", re.I)
_NO_SPACE = re.compile(r"\bno space left on device\b", re.I)


def _rule_ids(source: str, raw: str, *, include_generic: bool = True) -> tuple[str, ...]:
    source = source.casefold()
    ids = []
    if source == "apache":
        match = _APACHE.match(raw)
        if match:
            if match.group("level").casefold() in {"emerg", "alert", "crit"}:
                ids.append("APACHE-001")
            if _TLS_KEY_FAILURE.search(match.group("message")):
                ids.append("APACHE-002")
    elif source == "windows":
        match = _WINDOWS.match(raw)
        if match and match.group("level").casefold() in {"error", "critical"}:
            message = match.group("message")
            if _WINDOWS_DISK.search(message):
                ids.append("WIN-001")
            if _WINDOWS_SERVICE.search(message):
                ids.append("WIN-002")
    elif source in {"android v1", "android v2"}:
        match = _ANDROID.match(raw)
        if match and match.group("level") in {"E", "F"} and _ANDROID_EXCEPTION.match(match.group("message")):
            ids.append("ANDROID-001")
    if source in {"apache", "windows", "linux", "android v1", "android v2"} and _NO_SPACE.search(raw):
        ids.append("LOG-002")
    ids.extend(match_signatures(source, raw))
    ids.extend(match_sigma_rules(source, raw))
    ids.extend(match_soc_rules(source, raw))
    hint_text = _BGL_ZERO_INTERRUPT_STATS.sub("", raw) if source == "bgl" else raw
    if include_generic and not ids and _ERROR_HINT.search(_NO_ERRORS.sub("", hint_text)):
        ids.append("LOG-001")
    return tuple(ids)


def _rule_text(source: str, raw: str) -> str:
    if source.casefold() == "bgl" and BGL.fullmatch(raw.strip()):
        return raw.strip().split(maxsplit=6)[6]
    if source.casefold() == "thunderbird":
        parsed = parse_thunderbird_line(raw)
        if parsed is not None:
            return parsed[2]
    return raw


def evaluate_text_rules(source: str, events: list[NormalizedEvent], analysis_id: str,
                        *, include_generic: bool = True) -> list[Finding]:
    matches: dict[tuple[str, ...], list[NormalizedEvent]] = defaultdict(list)
    for event in events:
        ids = _rule_ids(source, _rule_text(source, event.raw), include_generic=include_generic)
        if ids:
            matches[ids].append(event)
    findings = []
    for rule_ids, members in matches.items():
        names = ", ".join(RULE_NAMES[rule_id] for rule_id in rule_ids)
        findings.append(Finding(
            finding_id=str(uuid5(NAMESPACE_URL, f"{analysis_id}:text:{','.join(rule_ids)}")),
            analysis_id=analysis_id, rule_ids=list(rule_ids), title=RULE_NAMES[rule_ids[0]],
            reason=(f"W {len(members)} wpisach dopasowano: {names}. "
                    "To zbiorcze wskazanie tekstowe; wpisy nie muszą dotyczyć jednego incydentu. "
                    "Sprawdź kontekst każdego wpisu; dopasowanie nie potwierdza awarii ani ataku."),
            source="rules", priority="unassessed",
            event_ids=[event.event_id for event in members],
            source_lines=[event.source_line for event in members if event.source_line is not None],
            details={"observed_count": len(members)}, rules_version=RULES_VERSION,
            rule_definitions=[rule_definition(rule_id) for rule_id in rule_ids],
        ))
    return findings
