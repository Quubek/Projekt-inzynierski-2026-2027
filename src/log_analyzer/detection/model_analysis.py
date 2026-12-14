"""Build a saved analysis view from model-only inputs without a dedicated parser."""

from uuid import NAMESPACE_URL, uuid4, uuid5
from typing import Literal
import re

from log_analyzer.contracts import AnalysisResponse, EventGroup, Finding, ModelPredictionResponse, NormalizedEvent
from log_analyzer.contracts import ModelPredictionRequest
from log_analyzer.detection.analysis_routing import predict_selected_lines
from log_analyzer.detection.model_registry import get_model_spec
from log_analyzer.detection.text_rules import _rule_ids, _rule_text, evaluate_text_rules
from log_analyzer.detection.thunderbird import parse_thunderbird_line
from log_analyzer.parsing.parser import parse_bgl_logs
from log_analyzer.parsing.file_input import remap_analysis_lines
from log_analyzer.parsing.linux import linux_fields
from log_analyzer.detection.rule_metadata import blocks_model


_ANOMALY_LABELS = {"anomaly", "alert", "failure"}
_LABEL_NAMES = {"anomaly": "anomalię", "alert": "alert", "failure": "awarię"}
_SOURCE_HEADERS = {
    "windows": re.compile(r"^(?P<time>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),"),
    "android v1": re.compile(r"^(?P<time>\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+"),
    "android v2": re.compile(r"^(?P<time>\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+"),
    "linux": re.compile(r"^(?P<time>(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"),
    "apache": re.compile(r"^\[(?P<time>(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) [A-Za-z]{3}\s+\d{1,2} \d{2}:\d{2}:\d{2} \d{4})\]"),
}


def _source_metadata(source: str, line: str) -> dict[str, str]:
    if source.casefold() == "linux":
        fields = linux_fields(line)
        if fields:
            return {"timestamp_raw": fields["time"], "host": fields["host"],
                    "parameters": {key: fields[key] for key in ("program", "actor", "command") if key in fields}}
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
                         inspect_messages: bool = True, model_was_run: bool = True,
                         source_line_numbers: list[int] | None = None) -> AnalysisResponse:
    analysis_id = str(uuid4())
    invalid_bgl = 0
    if source.casefold() == "bgl" and inspect_messages:
        events, invalid_bgl = parse_bgl_logs(logs, analysis_id)
    else:
        events = [NormalizedEvent(
            event_id=f"{analysis_id}:{index}", source_line=index, raw=line,
            component=source, message=line, template=line, template_id=index,
            **(_source_metadata(source, line) if inspect_messages else {}),
        ) for index, line in enumerate(logs, start=1)]
    invalid_thunderbird = (
        sum(parse_thunderbird_line(line) is None for line in logs)
        if source.casefold() == "thunderbird" and inspect_messages else 0
    )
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
            ml_label=item.label,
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
                reason=(f"Model {prediction.title} wskazał element jako {_LABEL_NAMES[item.label]}. "
                        + ("Wynik eksperymentalny; uwzględnij ograniczenia z uwag do analizy. " if prediction.evaluation_mode == "experimental" else "")
                        + f"Typ score: {item.score_type}; sprawdź wpisy źródłowe."),
                source="ml", priority=item.priority or "medium", event_ids=event_ids,
                source_lines=[events_by_id[event_id].source_line for event_id in event_ids
                              if events_by_id[event_id].source_line is not None],
                score=group_score, model_version=prediction.model_id,
                details={"item_id": item.item_id, "score_type": item.score_type,
                         "evaluation_mode": prediction.evaluation_mode,
                         **({"score": str(round(item.score, 6))} if item.score is not None else {})},
            ))

    rule_findings = evaluate_text_rules(source, events, analysis_id) if inspect_messages else []
    findings.extend(rule_findings)
    rule_events = {event_id for finding in rule_findings if blocks_model(finding.rule_ids) for event_id in finding.event_ids}
    model_events = {event_id for group in groups_by_id.values() for event_id in group.event_ids}
    unscored_lines = {line for item in prediction.unscored_items for line in item.source_lines}
    events = [event.model_copy(update={
        "decision_source": ("rules" if event.event_id in rule_events else
                            "model" if event.event_id in model_events and event.source_line not in unscored_lines
                            else "unscored"),
    }) for event in events]

    result = AnalysisResponse(
        analysis_id=analysis_id, log_format=source, events=events,
        groups=list(groups_by_id.values()), detection_status=("not_run" if not model_was_run else
                                                              "partial" if invalid_bgl else prediction.detection_status),
        warnings=[("Reguły tekstowe są wstępne, mogą wskazywać prawidłowe wpisy i pomijać błędy. "
                   "Dla modeli grupowych zachowano pełny kontekst; zbiorcze wskazanie nie oznacza jednego incydentu."
                   if inspect_messages else "Dla tego źródła nie ma aktywnych reguł parsera; wejście oceniono modelem."),
                  *prediction.warnings,
                  *([f"Nie rozpoznano nagłówka BGL w {invalid_bgl} wpisach; zachowano oryginalną treść bez szablonu. Reguły mogły uwzględnić nierozpoznaną etykietę."]
                    if invalid_bgl else []),
                  *([f"Nie rozpoznano nagłówka Thunderbird w {invalid_thunderbird} wpisach; reguły sprawdziły pełny tekst, który może zawierać etykietę."]
                    if invalid_thunderbird else [])],
        diagnostics=[prediction.note, *(["Identyfikatory Drain3 są lokalne dla paczki."] if source.casefold() == "bgl" and inspect_messages else [])],
        findings=findings, unscored_items=prediction.unscored_items,
        rules_status="completed" if inspect_messages else "unsupported",
        selected_model_id=prediction.model_id, selected_model_title=prediction.title,
        data_scope=data_scope,
    )
    if source.casefold() == "linux" and inspect_messages:
        command_count = sum("command" in event.parameters for event in events)
        result.warnings.append(
            f"Zapisane komendy sudo COMMAND=: {command_count} z {len(events)} wpisów. "
            "Reguły dotyczące poleceń sprawdzają tylko te zapisy; nie odtwarzają pełnej historii komend."
        )
    return remap_analysis_lines(result, source_line_numbers)


def analyze_model_request(request: ModelPredictionRequest, predictor, *, source_line_numbers=None) -> AnalysisResponse:
    spec = get_model_spec(request.model_id)
    if request.logs is None:
        if request.feature_rows is None:
            raise ValueError("Brak wejścia modelu.")
        prediction = predictor(request)
        item_ids = request.item_ids or [f"trace {index}" for index in range(1, len(request.feature_rows) + 1)]
        lines = [",".join([item_id, *map(str, row)]) for item_id, row in zip(item_ids, request.feature_rows)]
        return build_model_analysis(prediction.dataset, lines, prediction, item_ids, request.data_scope,
                                    inspect_messages=False, source_line_numbers=source_line_numbers)
    logs = request.logs
    indices = [
        index for index, raw in enumerate(logs)
        if not blocks_model(_rule_ids(spec["dataset"], _rule_text(spec["dataset"], raw)))
    ]
    if spec["input_type"] in {"hadoop_application", "hdfs_event_sequences", "hdfs_logs"}:
        prediction = predictor(request)
        return build_model_analysis(prediction.dataset, logs, prediction, data_scope=request.data_scope,
                                    source_line_numbers=source_line_numbers)
    if indices:
        prediction = predict_selected_lines(request, indices, predictor)
    else:
        prediction = ModelPredictionResponse(
            model_id=spec["model_id"], title=spec["title"], dataset=spec["dataset"], task=spec["task"],
            training_type=spec["training_type"], detection_status="completed", input_count=0,
            predicted_count=0, anomaly_count=0, predictions=[], note=spec["note"],
        )
    return build_model_analysis(spec["dataset"], logs, prediction, data_scope=request.data_scope,
                                model_was_run=bool(indices), source_line_numbers=source_line_numbers)
