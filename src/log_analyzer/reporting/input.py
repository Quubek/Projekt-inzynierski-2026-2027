"""Ograniczone wejście LLM z jawną informacją o agregacji i źródłach."""

import json
from collections import Counter
from dataclasses import dataclass

from log_analyzer.reporting.facts import event_details, report_facts

MAX_REPORT_EVENTS = 20
MAX_REPORT_INPUT_BYTES = 6500


@dataclass(frozen=True)
class PreparedReportInput:
    payload: dict
    event_ids: list[str]
    mode: str


def _size(payload: dict) -> int:
    return len(json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def prepare_report_input(events: list[dict], context: dict | None = None) -> PreparedReportInput:
    if not events:
        raise ValueError("Lista zdarzeń jest pusta.")
    minimal = [{
        "event_id": event["event_id"], "raw": event["raw"], "host": event.get("host"),
        "timestamp_utc": event.get("timestamp"),
        "source_line": event.get("source_line"),
        "czas_zrodlowy": event.get("timestamp_local") or event.get("timestamp_raw") or event.get("timestamp"),
    } for event in events]
    payload = {"mode": "full", "total_events": len(events), "omitted_events": 0,
               "metadata_note": "Puste pola czasu lub hosta oznaczają brak wyodrębnienia, nie dowód braku w surowym logu.",
               "context": context or {}, "events": minimal, "facts": report_facts(events), "time_facts": {
                   "events_with_source_time": sum(bool(event.get("timestamp_local") or event.get("timestamp_raw") or event.get("timestamp")) for event in events),
                   "events_with_utc": sum(bool(event.get("timestamp")) for event in events),
               }}
    if len(events) <= MAX_REPORT_EVENTS and _size(payload) <= MAX_REPORT_INPUT_BYTES:
        return PreparedReportInput(payload, [event["event_id"] for event in events], "full")

    # Agregaty obejmują wszystkie źródła. Oryginalne logi pozostają w raporcie i SQLite.
    details = [event_details(event) for event in events]
    payload.update(mode="aggregated", events=[], omitted_events=len(events), summary={
        "levels": dict(Counter(item["level"] for item in details)),
        "event_types": dict(Counter(event.get("event_type") or "other" for event in events)),
        "components_top_10": dict(Counter(item["component"] for item in details).most_common(10)),
        "events_without_utc": sum(not event.get("timestamp") for event in events),
        "hosts_top_10": dict(Counter(event.get("host") or "unknown" for event in events).most_common(10)),
        "events_without_host": sum(not event.get("host") for event in events),
    })
    if _size(payload) > MAX_REPORT_INPUT_BYTES:
        raise ValueError("Metadane raportu przekraczają limit wejścia LLM. Nie przycięto źródeł.")
    representative = {}
    for index, event in enumerate(events):
        representative.setdefault((event.get("event_type"), event.get("log_level")), index)
    # Najpierw wyjątki i różne rodzaje zdarzeń, dopiero potem kolejne podobne wpisy.
    exceptions = {}
    for index, item in enumerate(details):
        if item["accepted"] or item["session_opened"]:
            exceptions.setdefault("accepted" if item["accepted"] else "session_opened", index)
        if item["failed_marker"]:
            exceptions.setdefault("failed", index)
        for code in item["hresults"]:
            exceptions.setdefault(code, index)
    dominant_examples = {}
    top_sources = {item["value"] for item in payload["facts"]["source_ips_top_5"]}
    top_users = {item["value"] for item in payload["facts"]["users_top_5"]}
    for index, (event, item) in enumerate(zip(events, details)):
        if event.get("source_ip") in top_sources:
            dominant_examples.setdefault(("source", event["source_ip"]), index)
        if item["user"] in top_users:
            dominant_examples.setdefault(("user", item["user"]), index)
    important = [i for i, item in enumerate(details) if item["level"] in ("ERROR", "FATAL", "WARN", "WARNING")]
    candidates = dict.fromkeys([*exceptions.values(), 0, len(events) - 1, *dominant_examples.values(), *representative.values(), *important, *range(len(events))])
    selected = []
    for index in candidates:
        if len(selected) >= MAX_REPORT_EVENTS:
            break
        proposed = sorted([*selected, index])
        payload["events"] = [minimal[i] for i in proposed]
        payload["omitted_events"] = len(events) - len(proposed)
        if _size(payload) <= MAX_REPORT_INPUT_BYTES:
            selected = proposed
    payload["events"] = [minimal[i] for i in selected]
    payload["omitted_events"] = len(events) - len(selected)
    if not selected:
        raise ValueError("Pojedyncze wpisy są za długie dla wejścia LLM. Nie przycięto oryginalnych logów.")
    return PreparedReportInput(payload, [minimal[i]["event_id"] for i in selected], "aggregated")
