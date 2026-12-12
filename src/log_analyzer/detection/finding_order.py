"""Klucze sortowania zgodne z wartościami pokazywanymi na liście wykryć."""

import math
from typing import Literal

from log_analyzer.contracts import Finding
from log_analyzer.detection.catalog import finding_rules, finding_title


FindingSortField = Literal["priority", "title", "source_lines", "node", "event_count", "rules", "source", "score"]
FINDING_SORT_FIELDS = {"priority", "title", "source_lines", "node", "event_count", "rules", "source", "score"}


def finding_score_value(finding: Finding) -> float | None:
    if finding.source != "ml":
        return None
    value = finding.details.get("score") if finding.details.get("score_type") == "outlier_score" else finding.score
    try:
        score = float(value) if value is not None else None
    except (ValueError, TypeError):
        return None
    return score if score is not None and math.isfinite(score) else None


def finding_sort_value(finding: Finding, field: FindingSortField) -> str | int | float | None:
    if field == "priority":
        return {"unassessed": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[finding.priority]
    if field == "title":
        return finding_title(finding).casefold()
    if field == "source_lines":
        return finding.source_lines[0] if finding.source_lines else None
    if field == "node":
        return finding.node.casefold() if finding.node else None
    if field == "event_count":
        return len(finding.event_ids)
    if field == "rules":
        return (", ".join(rule.name for rule in finding_rules(finding)) or "Brak").casefold()
    if field == "source":
        return {"rules": "Reguły", "ml": "Model ML", "both": "Reguły + model"}[finding.source].casefold()
    if field == "score":
        return finding_score_value(finding)
    raise ValueError(f"Nieznana kolumna sortowania: {field}")
