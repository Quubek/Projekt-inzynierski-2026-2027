"""Statystyki wybranego zakresu raportu; liczymy wpisy, nie incydenty."""

import re
from collections import Counter
from datetime import datetime


_AUTH = re.compile(r"^(Accepted|Failed) (?:password|publickey|keyboard-interactive(?:/pam)?) for (?:invalid user )?(\S+)")
_INVALID = re.compile(r"^Invalid user (\S+)")
_SERVICING = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\s+(Info|Warning|Warn|Error|Fatal|Debug)\s+(CBS|CSI)\s+", re.I)
_HRESULT = re.compile(r"\bHRESULT\s*=\s*(0x[0-9a-f]+)\b", re.I)


def event_details(event: dict) -> dict:
    raw = event.get("raw", "")
    message = event.get("message", raw)
    # Starsze zapisy mogą nie zawierać wyodrębnionej treści komunikatu.
    if ": " in message and re.match(r"^\w{3}\s+\d+\s+\d\d:\d\d:\d\d\s+\S+\s+sshd\[", message):
        message = message.split(": ", 1)[1]
    auth = _AUTH.match(message)
    invalid = _INVALID.match(message)
    servicing = _SERVICING.match(raw)
    parameters = event.get("parameters") or {}
    return {
        "user": parameters.get("user") or (auth[2] if auth else invalid[1] if invalid else None),
        "accepted": bool(auth and auth[1] == "Accepted") or event.get("event_type") == "login_succeeded",
        "failed_password": bool(re.search(r"\bFailed password for ", message)),
        "invalid_user": bool(invalid),
        "authentication_failure": "authentication failure;" in message,
        "session_opened": "pam_unix(sshd:session): session opened for user " in message,
        "level": event.get("log_level") or (servicing[1].upper() if servicing else "unknown"),
        "component": servicing[2].upper() if servicing else event.get("component") or "unknown",
        "failed_marker": bool(re.search(r"\bfailed\b", message, re.I)),
        "hresults": sorted({match.group(1).lower() for match in _HRESULT.finditer(message)
                            if int(match.group(1), 16) != 0}),
        "servicing": bool(servicing),
    }


def _top(counter: Counter) -> list[dict]:
    return [{"value": value, "entries": count} for value, count in counter.most_common(5)]


def report_facts(events: list[dict]) -> dict:
    details = [event_details(event) for event in events]
    local_times = [event.get("timestamp_local") for event in events if event.get("timestamp_local")]
    # Pełna data źródłowa pozwala ustalić zakres, ale nie strefę czasową.
    for event in events:
        if not event.get("timestamp_local") and event.get("timestamp_raw"):
            try:
                local_times.append(datetime.fromisoformat(event["timestamp_raw"]).isoformat())
            except ValueError:
                pass
    facts = {
        "counting_unit": "log_entries_not_unique_attempts_or_incidents",
        "total_entries": len(events),
        "hosts_top_5": _top(Counter(event["host"] for event in events if event.get("host"))),
        "source_ips_top_5": _top(Counter(event["source_ip"] for event in events if event.get("source_ip"))),
        "entries_with_extracted_source_ip": sum(bool(event.get("source_ip")) for event in events),
        "source_ip_counting_basis": "only_extracted_source_ip_not_all_mentions_in_raw_text",
        "users_top_5": _top(Counter(item["user"] for item in details if item["user"])),
        "entries_with_extracted_user": sum(bool(item["user"]) for item in details),
        "levels": dict(Counter(item["level"] for item in details)),
        "components_top_5": _top(Counter(item["component"] for item in details)),
        "first_source_time_in_file": next((event.get("timestamp_raw") for event in events if event.get("timestamp_raw")), None),
        "last_source_time_in_file": next((event.get("timestamp_raw") for event in reversed(events) if event.get("timestamp_raw")), None),
        "source_local_range": {"from": min(local_times), "to": max(local_times)} if local_times and len(local_times) == len(events) else None,
        "entries_missing_year": sum(event.get("time_issue") == "missing_year" for event in events),
        "entries_with_failed_word": sum(item["failed_marker"] for item in details),
        "entries_with_nonzero_hresult": sum(bool(item["hresults"]) for item in details),
        "hresults_top_5": _top(Counter(code for item in details for code in item["hresults"])),
    }
    if any(item["accepted"] or item["failed_password"] or item["authentication_failure"] or item["invalid_user"] for item in details):
        facts["ssh"] = {
            "accepted_authentication_entries": sum(item["accepted"] for item in details),
            "failed_password_entries": sum(item["failed_password"] for item in details),
            "authentication_failure_entries": sum(item["authentication_failure"] for item in details),
            "invalid_user_entries": sum(item["invalid_user"] for item in details),
            "session_opened_entries": sum(item["session_opened"] for item in details),
            "accepted_examples": [{"event_id": event["event_id"], "source_line": event.get("source_line"),
                                   "user": item["user"], "source_ip": event.get("source_ip"),
                                   "source_time": event.get("timestamp_raw") or event.get("timestamp_local") or event.get("timestamp")}
                                  for event, item in zip(events, details) if item["accepted"]][:3],
        }
    if any(item["servicing"] for item in details):
        facts["source_family"] = "Windows servicing CBS/CSI; not Windows Security or Sysmon"
    return facts
