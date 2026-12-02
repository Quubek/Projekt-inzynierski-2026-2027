"""Build a saved analysis view from model-only inputs without a dedicated parser."""

from uuid import NAMESPACE_URL, uuid4, uuid5
from typing import Literal
import re

from log_analyzer.contracts import AnalysisResponse, EventGroup, Finding, ModelPredictionResponse, NormalizedEvent
from log_analyzer.detection.catalog import RULES_VERSION, rule_definition


_ANOMALY_LABELS = {"anomaly", "alert", "failure"}
_ERROR_HINT = re.compile(r"\b(?:error|fatal|exception|fail|failed|failure|critical|denied)\b", re.I)
_SOURCE_HEADERS = {
    "windows": re.compile(r"^(?P<time>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),"),
    "android v1": re.compile(r"^(?P<time>\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+"),
    "android v2": re.compile(r"^(?P<time>\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+"),
    "linux": re.compile(r"^(?P<time>(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"),
    "apache": re.compile(r"^\[(?P<time>(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) [A-Za-z]{3}\s+\d{1,2} \d{2}:\d{2}:\d{2} \d{4})\]"),
}


def _source_metadata(source: str, line: str) -> dict[str, str]:
    pattern = _SOURCE_HEADERS.get(source.casefold())
    match = pattern.match(line) if pattern else None
    if not match:
        return {}
    values = {"timestamp_raw": match.group("time")}
    if "host" in match.groupdict():
        values["host"] = match.group("host")
    return values


def build_model_analysis(source: str, logs: list[str], prediction: ModelPredictionResponse,
                         item_ids: list[str] | None = None,
                         data_scope: Literal["unknown", "sample", "complete"] = "unknown",
                         inspect_messages: bool = True,
                         source_line_numbers: list[int] | None = None) -> AnalysisResponse:
    analysis_id = str(uuid4())
    events = [NormalizedEvent(
        event_id=f"{analysis_id}:{index}",
        source_line=source_line_numbers[index - 1] if source_line_numbers is not None else index, raw=line,
        component=source, message=line, template=line, template_id=index,
        **(_source_metadata(source, line) if inspect_messages else {}),
    ) for index, line in enumerate(logs, start=1)]
    events_by_id = {event.event_id: event for event in events}

    input_ids = item_ids or [f"linia {index}" for index in range(1, len(events) + 1)]
    input_to_event = {item_id: events[index].event_id for index, item_id in enumerate(input_ids)
                      if index < len(events) and item_id}
    if prediction.task == "klasyfikacja aplikacji/job":
        item_events = {"aplikacja/job": [event.event_id for event in events]}
    else:
        item_events = {item_id: [event_id] for item_id, event_id in input_to_event.items()}
    for item in prediction.predictions:
        if item.source_lines is not None:
            item_events[item.item_id] = [
                events[index - 1].event_id for index in item.source_lines if 1 <= index <= len(events)
            ]

    groups_by_id = {}
    findings = []
    for item in prediction.predictions:
        event_ids = item_events.get(item.item_id, [])
        if not event_ids:
            continue
        group_score = (
            item.score
            if item.score_type != "outlier_score" and item.score is not None and 0 <= item.score <= 1
            else None
        )
        group = EventGroup(
            group_id=item.item_id, event_ids=event_ids,
            ml_prediction="anomaly" if item.label in _ANOMALY_LABELS else "normal",
            ml_score=group_score,
            ml_outlier_score=item.score if item.score_type == "outlier_score" else None,
            ml_priority=item.priority, ml_score_type=item.score_type,
            model_version=prediction.model_id, ml_evaluation_mode=prediction.evaluation_mode,
        )
        groups_by_id[group.group_id] = group
        if item.label in _ANOMALY_LABELS:
            findings.append(Finding(
                finding_id=str(uuid5(NAMESPACE_URL, f"{analysis_id}:ml:{item.item_id}:{prediction.model_id}")),
                analysis_id=analysis_id, rule_ids=[],
                title=f"{'Eksperymentalna predykcja' if prediction.evaluation_mode == 'experimental' else 'Predykcja'} modelu: {prediction.title}",
                reason=(f"Model {prediction.title} wskazał element jako {item.label}. "
                        + ("Wynik eksperymentalny: kompletność sekwencji nie jest potwierdzona. " if prediction.evaluation_mode == "experimental" else "")
                        + f"Typ score: {item.score_type}; sprawdź wpisy źródłowe."),
                source="ml", priority=item.priority or "medium", event_ids=event_ids,
                source_lines=[events_by_id[event_id].source_line for event_id in event_ids
                              if events_by_id[event_id].source_line is not None],
                score=group_score, model_version=prediction.model_id,
                details={"item_id": item.item_id, "score_type": item.score_type,
                         "evaluation_mode": prediction.evaluation_mode,
                         **({"score": str(round(item.score, 6))} if item.score is not None else {})},
            ))

    hinted_events = [event for event in events if _ERROR_HINT.search(event.raw)] if inspect_messages else []
    if hinted_events:
        findings.append(Finding(
            finding_id=str(uuid5(NAMESPACE_URL, f"{analysis_id}:LOG-001")),
            analysis_id=analysis_id, rule_ids=["LOG-001"],
            title="Wstępny sygnał tekstowy do sprawdzenia",
            reason=(f"W {len(hinted_events)} wpisach znaleziono słowa error, fatal, exception, fail, failed, failure, critical lub denied. "
                    "To wskazówka tekstowa, nie wynik ML ani dowód awarii; sprawdź kontekst każdego wpisu."),
            source="rules", priority="unassessed", event_ids=[event.event_id for event in hinted_events],
            source_lines=[event.source_line for event in hinted_events if event.source_line is not None],
            details={"observed_count": len(hinted_events)}, rules_version=RULES_VERSION,
            rule_definitions=[rule_definition("LOG-001")],
        ))

    return AnalysisResponse(
        analysis_id=analysis_id, log_format=source, events=events,
        groups=list(groups_by_id.values()), detection_status=prediction.detection_status,
        warnings=[("Dla tego źródła nie ma aktywnych reguł parsera. Prosty sygnał tekstowy LOG-001 "
                   "może wskazywać prawidłowe wpisy i pomijać błędy; nie jest oceną ML."
                   if inspect_messages else "Dla tego źródła nie ma aktywnych reguł parsera; wejście oceniono modelem."),
                  *prediction.warnings],
        diagnostics=[prediction.note], findings=findings, rules_status="completed" if inspect_messages else "unsupported",
        selected_model_id=prediction.model_id, selected_model_title=prediction.title,
        data_scope=data_scope,
    )
