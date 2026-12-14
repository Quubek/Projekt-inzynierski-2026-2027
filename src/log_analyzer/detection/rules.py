"""Wyjaśnialne reguły HDFS i SSH. Wskazania do sprawdzenia, bez potwierdzania incydentu."""

from bisect import bisect_right
from collections import defaultdict
from datetime import datetime, timedelta
from uuid import NAMESPACE_URL, uuid5

from log_analyzer.contracts import Finding, NormalizedEvent
from log_analyzer.detection.catalog import (
    EXCEPTION_BURST_COUNT, EXCEPTION_WINDOW_SECONDS, HDFS_REPEATED_FAILURE_COUNT,
    LARGE_DELETE_BLOCKS, RULE_NAMES, RULES_VERSION, SSH_FAILURES_BEFORE_SUCCESS,
    SSH_FAILURE_BURST_COUNT, SSH_INVALID_USER_COUNT, SSH_ROOT_USER,
    SSH_SPRAY_USER_COUNT, SSH_WINDOW_SECONDS, rule_definition,
)


def _time(event: NormalizedEvent):
    if event.time_issue not in (None, "missing_timezone"):
        return None, "unknown"
    value = event.timestamp or event.timestamp_local
    return (datetime.fromisoformat(value), "utc" if event.timestamp else "source_local") if value else (None, "unknown")


def _finding(analysis_id, rule_ids, title, reason, events, node, priority, details=None):
    event_ids = list(dict.fromkeys(event.event_id for event in events))
    times = [_time(event) for event in events]
    bases = {basis for value, basis in times if value is not None}
    basis = next(iter(bases)) if len(bases) == 1 and all(value is not None for value, _ in times) else "unknown"
    values = [value for value, _ in times] if basis != "unknown" else []
    return Finding(
        finding_id=str(uuid5(NAMESPACE_URL, f"{analysis_id}:{','.join(rule_ids)}:{'|'.join(sorted(event_ids))}")),
        analysis_id=analysis_id, rule_ids=rule_ids, title=title, reason=reason,
        event_ids=event_ids, node=node, priority=priority,
        time_from=min(values).isoformat() if values else None,
        time_to=max(values).isoformat() if values else None, time_basis=basis,
        details=details or {},
        rules_version=RULES_VERSION,
        rule_definitions=[rule_definition(rule_id, details=details) for rule_id in rule_ids],
    )


def evaluate_hdfs(events: list[NormalizedEvent], analysis_id: str) -> list[Finding]:
    findings = []
    exceptions = defaultdict(list)
    failed_blocks = defaultdict(list)
    standalone_failures = []
    for event in events:
        if event.event_type == "block_serving_exception":
            exceptions[event.parameters.get("node_ip")].append(event)
        if event.event_type == "block_integrity_failure":
            findings.append(_finding(
                analysis_id, ["HDFS-006"], RULE_NAMES["HDFS-006"],
                "Komunikat zawiera jawny sygnał błędu integralności/weryfikacji. Sprawdź BlockID, inne repliki i logi DataNode.",
                [event], event.parameters.get("node_ip"), "high",
                {"block_ids": ",".join(event.block_ids), "event_type": event.event_type},
            ))
        if event.event_type == "block_operation_failure":
            if event.block_ids:
                for block_id in event.block_ids:
                    failed_blocks[block_id].append(event)
            else:
                standalone_failures.append(event)
        if event.event_type == "block_delete_request" and len(event.block_ids) >= LARGE_DELETE_BLOCKS:
            findings.append(_finding(
                analysis_id, ["HDFS-003"], RULE_NAMES["HDFS-003"],
                f"Jedno polecenie obejmuje {len(event.block_ids)} bloków, przy demonstracyjnym progu {LARGE_DELETE_BLOCKS}. "
                "Może to być prawidłowa operacja utrzymaniowa; sprawdź jej kontekst.",
                [event], event.parameters.get("target_ip"), "low",
                {"block_count": len(event.block_ids), "threshold": LARGE_DELETE_BLOCKS},
            ))

    repeated_failure_ids = set()
    for block_id, block_events in failed_blocks.items():
        unique_events = list({event.event_id: event for event in block_events}.values())
        if len(unique_events) >= HDFS_REPEATED_FAILURE_COUNT:
            repeated_failure_ids.update(event.event_id for event in unique_events)
            findings.append(_finding(
                analysis_id, ["HDFS-007"], RULE_NAMES["HDFS-007"],
                f"W dostarczonej paczce znaleziono {len(unique_events)} komunikaty o nieudanej operacji dla BlockID {block_id}. Próbka może nie być kompletna.",
                unique_events, None, "medium",
                {"block_id": block_id, "observed_count": len(unique_events), "threshold": HDFS_REPEATED_FAILURE_COUNT},
            ))
    for event in standalone_failures:
        if event.event_id not in repeated_failure_ids:
            findings.append(_finding(
                analysis_id, ["HDFS-008"], RULE_NAMES["HDFS-008"],
                "Komunikat zawiera jawny wyjątek, timeout lub błąd operacji blokowej. Zweryfikuj wynik transferu, replikacji lub usunięcia i kontekst węzła.",
                [event], event.parameters.get("node_ip"), "low",
                {"event_type": event.event_type},
            ))
    for block_events in failed_blocks.values():
        for event in block_events:
            if event.event_id not in repeated_failure_ids:
                findings.append(_finding(
                    analysis_id, ["HDFS-008"], RULE_NAMES["HDFS-008"],
                    "Komunikat zawiera jawny wyjątek, timeout lub błąd operacji blokowej. Zweryfikuj wynik transferu, replikacji lub usunięcia i kontekst węzła.",
                    [event], event.parameters.get("node_ip"), "low",
                    {"block_ids": ",".join(event.block_ids), "event_type": event.event_type},
                ))

    for node, node_events in exceptions.items():
        covered = set()
        if node is not None:
            for basis in ("utc", "source_local"):
                timed = sorted(
                    [(value, event) for event in node_events for value, kind in [_time(event)] if value is not None and kind == basis],
                    key=lambda pair: pair[0],
                )
                times = [value for value, _ in timed]
                index = 0
                while index < len(timed):
                    end = bisect_right(times, times[index] + timedelta(seconds=EXCEPTION_WINDOW_SECONDS))
                    if end - index >= EXCEPTION_BURST_COUNT:
                        members = [event for _, event in timed[index:end]]
                        findings.append(_finding(
                            analysis_id, ["HDFS-001", "HDFS-002"], RULE_NAMES["HDFS-002"],
                            f"Węzeł {node}: {len(members)} wyjątków w oknie {EXCEPTION_WINDOW_SECONDS // 60} minut "
                            f"w dostarczonych danych. Demonstracyjny próg: {EXCEPTION_BURST_COUNT}. "
                            "Wskazanie nie potwierdza awarii ani ataku.",
                            members, node, "medium",
                            {"observed_count": len(members), "threshold": EXCEPTION_BURST_COUNT, "window_seconds": EXCEPTION_WINDOW_SECONDS},
                        ))
                        covered.update(event.event_id for event in members)
                        index = end
                    else:
                        index += 1
        remaining = [event for event in node_events if event.event_id not in covered]
        if remaining:
            findings.append(_finding(
                analysis_id, ["HDFS-001"], RULE_NAMES["HDFS-001"],
                f"Zarejestrowano {len(remaining)} komunikatów o wyjątku podczas udostępniania bloku"
                + (f" dla węzła {node}. " if node else ". ")
                + "To sygnał do sprawdzenia. Przyczyna i wpływ nie wynikają z samego komunikatu.",
                remaining, node, "low", {"observed_count": len(remaining)},
            ))
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unassessed": 4}
    return sorted(findings, key=lambda item: (rank[item.priority], item.time_from or "", item.finding_id))


def _rolling_windows(events, key, seconds: int):
    buckets = defaultdict(lambda: defaultdict(list))
    for event in events:
        value = key(event)
        at, basis = _time(event)
        if value and at is not None:
            buckets[value][basis].append((at, event))
    for value, bases in buckets.items():
        for timed in bases.values():
            timed.sort(key=lambda pair: pair[0])
            times = [item[0] for item in timed]
            index = 0
            while index < len(timed):
                end = bisect_right(times, times[index] + timedelta(seconds=seconds))
                if end - index > 0:
                    yield value, [event for _, event in timed[index:end]]
                index += 1


def _dedupe_auth_events(events):
    unique = {}
    for event in events:
        unique.setdefault(event.raw, event)

    buckets = defaultdict(list)
    for event in unique.values():
        if event.event_type != "login_invalid_user" or not event.parameters.get("pid"):
            continue
        at, basis = _time(event)
        if at is None:
            continue
        key = (event.host, event.parameters["pid"], event.parameters.get("source_ip"),
               event.parameters.get("user"), at.isoformat(), basis)
        buckets[key].append(event)

    duplicate_ids = set()
    for bucket in buckets.values():
        ports = {event.parameters["port"] for event in bucket if event.parameters.get("port")}
        if len(ports) > 1:
            continue
        invalid = [event for event in bucket if event.message.startswith("Invalid user ")]
        failed = [event for event in bucket if event.message.startswith("Failed ")]
        if len(invalid) == 1 and len(failed) == 1:
            duplicate_ids.add(invalid[0].event_id)
    return [event for event in unique.values() if event.event_id not in duplicate_ids]


def evaluate_ssh(events: list[NormalizedEvent], analysis_id: str) -> list[Finding]:
    findings = []
    attempts = _dedupe_auth_events([event for event in events if event.event_type in {
        "login_failed", "login_invalid_user", "login_auth_failure", "login_succeeded",
    }])
    failures = [event for event in attempts if event.event_type in {
        "login_failed", "login_invalid_user", "login_auth_failure",
    }]
    invalid_users = [event for event in failures if event.event_type == "login_invalid_user"]
    source_key = lambda event: (event.host, event.parameters["source_ip"]) if event.host and event.parameters.get("source_ip") else None

    reported_sources = set()
    for identity, window in _rolling_windows(failures, source_key, SSH_WINDOW_SECONDS):
        source = identity[1]
        if len(window) >= SSH_FAILURE_BURST_COUNT and identity not in reported_sources:
            reported_sources.add(identity)
            findings.append(_finding(
                analysis_id, ["SSH-001"], RULE_NAMES["SSH-001"],
                f"Adres {source} wygenerował {len(window)} nieudanych prób uwierzytelnienia w oknie {SSH_WINDOW_SECONDS} sekund.",
                window, window[0].host, "medium",
                {"source_ip": source, "observed_count": len(window), "threshold": SSH_FAILURE_BURST_COUNT,
                 "window_seconds": SSH_WINDOW_SECONDS},
            ))

    reported_sources = set()
    for identity, window in _rolling_windows(failures, source_key, SSH_WINDOW_SECONDS):
        source = identity[1]
        users = {event.parameters.get("user") for event in window if event.parameters.get("user")}
        if len(users) >= SSH_SPRAY_USER_COUNT and identity not in reported_sources:
            reported_sources.add(identity)
            findings.append(_finding(
                analysis_id, ["SSH-002"], RULE_NAMES["SSH-002"],
                f"Adres {source} próbował uwierzytelnienia do {len(users)} różnych kont w oknie {SSH_WINDOW_SECONDS} sekund.",
                window, window[0].host, "medium",
                {"source_ip": source, "distinct_users": len(users), "threshold": SSH_SPRAY_USER_COUNT,
                 "window_seconds": SSH_WINDOW_SECONDS},
            ))

    reported_sources = set()
    for identity, window in _rolling_windows(invalid_users, source_key, SSH_WINDOW_SECONDS):
        source = identity[1]
        if len(window) >= SSH_INVALID_USER_COUNT and identity not in reported_sources:
            reported_sources.add(identity)
            findings.append(_finding(
                analysis_id, ["SSH-003"], RULE_NAMES["SSH-003"],
                f"Adres {source} próbował użyć {len(window)} nazw nieistniejących użytkowników w oknie {SSH_WINDOW_SECONDS} sekund.",
                window, window[0].host, "low",
                {"source_ip": source, "observed_count": len(window), "threshold": SSH_INVALID_USER_COUNT,
                 "window_seconds": SSH_WINDOW_SECONDS},
            ))

    for event in attempts:
        if event.parameters.get("user", "").casefold() == SSH_ROOT_USER:
            findings.append(_finding(
                analysis_id, ["SSH-006"], RULE_NAMES["SSH-006"],
                ("Udane uwierzytelnienie" if event.event_type == "login_succeeded" else "Nieudane uwierzytelnienie")
                + f" konta root z adresu {event.parameters.get('source_ip', 'nieustalonego')}. Sprawdź politykę dostępu.",
                [event], event.host, "medium",
                {"user": SSH_ROOT_USER, "source_ip": event.parameters.get("source_ip", "unknown"),
                 "result": "success" if event.event_type == "login_succeeded" else "failure"},
            ))

    timed_by_identity = defaultdict(list)
    for event in attempts:
        at, basis = _time(event)
        source = event.parameters.get("source_ip")
        user = event.parameters.get("user")
        if at is not None and event.host and source and user:
            timed_by_identity[(event.host, source, user, basis)].append((at, event))
    for (_host, source, user, _basis), timed in timed_by_identity.items():
        timed.sort(key=lambda pair: pair[0])
        for index, (at, event) in enumerate(timed):
            if event.event_type != "login_succeeded":
                continue
            prior = [candidate for time_value, candidate in timed[:index]
                     if candidate.event_type in {"login_failed", "login_invalid_user", "login_auth_failure"}
                     and 0 <= (at - time_value).total_seconds() <= SSH_WINDOW_SECONDS]
            if len(prior) >= SSH_FAILURES_BEFORE_SUCCESS:
                members = [*prior, event]
                findings.append(_finding(
                    analysis_id, ["SSH-004"], RULE_NAMES["SSH-004"],
                    f"Udane logowanie konta {user} z adresu {source} nastąpiło po {len(prior)} nieudanych próbach w oknie {SSH_WINDOW_SECONDS} sekund.",
                    members, event.host, "high",
                    {"user": user, "source_ip": source, "failure_count": len(prior),
                     "threshold": SSH_FAILURES_BEFORE_SUCCESS, "window_seconds": SSH_WINDOW_SECONDS},
                ))
                break
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unassessed": 4}
    return sorted(findings, key=lambda item: (rank[item.priority], item.time_from or "", item.finding_id))
