"""Priorytety dołączonych wskazań i powiązania źródeł, bez ponownej detekcji."""

from collections import Counter

PRIORITY_ORDER = ("unassessed", "low", "medium", "high", "critical")


def field(item, name, default=None):
    return item.get(name, default) if isinstance(item, dict) else getattr(item, name, default)


def attached_findings(report):
    result, seen = [], set()
    items = [*(field(report, "findings", []) or [])]
    if field(report, "finding"):
        items.append(field(report, "finding"))
    for item in items:
        key = field(item, "finding_id")
        if key and key not in seen:
            seen.add(key)
            result.append(item)
    return result


def priority_summary(report):
    counts = Counter()
    for finding in attached_findings(report):
        value = field(finding, "priority", "unassessed")
        counts[value if value in PRIORITY_ORDER else "unassessed"] += 1
    return {
        "highest_priority": next((key for key in reversed(PRIORITY_ORDER) if counts[key]), None),
        "priority_counts": {key: counts[key] for key in reversed(PRIORITY_ORDER) if counts[key]},
    }


def event_group_index(groups):
    index = {}
    for group in groups:
        for event_id in field(group, "event_ids", []):
            index.setdefault(event_id, []).append(field(group, "group_id"))
    return index


def finding_groups(finding, index):
    ids = list(dict.fromkeys(group for event_id in field(finding, "event_ids", []) for group in index.get(event_id, [])))
    if not ids:
        explicit = field(finding, "details", {}).get("group_id")
        if explicit:
            ids = [str(explicit)]
    return ids
