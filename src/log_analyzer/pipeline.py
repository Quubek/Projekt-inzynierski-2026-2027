from collections import Counter
from typing import Literal
from uuid import uuid4
from uuid import NAMESPACE_URL, uuid5

from log_analyzer.contracts import AnalysisResponse, AnalyzeRequest, Finding
from log_analyzer.parsing.parser import group_events, parse_logs
from log_analyzer.detection.rules import evaluate_hdfs, evaluate_ssh
from log_analyzer.detection.text_rules import evaluate_text_rules
from log_analyzer.detection.analysis_routing import predict_selected_lines
from log_analyzer.contracts import ModelPredictionRequest
from log_analyzer.detection.model_inference import predict_with_model
from log_analyzer.detection.model_registry import get_model_spec
from log_analyzer.detection.model_selection import detect_model


def _evaluate_model(events, groups, analysis_id: str, model_id: str, log_format: str,
                    data_scope: Literal["unknown", "sample", "complete"], rule_event_ids: set[str]):
    try:
        spec = get_model_spec(model_id)
    except ValueError as error:
        return groups, [], "not_configured", str(error), [], set()
    is_hdfs_model = spec["input_type"] in {"hdfs_logs", "hdfs_event_sequences"}
    is_ssh_model = log_format == "ssh" and model_id == "ssh_outlier"
    if log_format == "hdfs" and not is_hdfs_model:
        return groups, [], "not_configured", "Wybrany model nie obsługuje grup BlockID. Wybierz model HDFS_v1.", [], set()
    if log_format == "ssh" and not is_ssh_model:
        return groups, [], "not_configured", "Do analizy parserem SSH wybierz model SSH Isolation Forest.", [], set()
    try:
        request = ModelPredictionRequest(model_id=model_id, logs=[event.raw for event in events], data_scope=data_scope)
        if is_ssh_model:
            indices = [index for index, event in enumerate(events) if event.event_id not in rule_event_ids]
            if not indices:
                return groups, [], "not_run", "Wszystkie wpisy zostały wskazane przez reguły; modelu nie uruchomiono.", [], set()
            model_result = predict_selected_lines(request, indices, predict_with_model)
        else:
            model_result = predict_with_model(request)
    except FileNotFoundError:
        return groups, [], "not_configured", f"Brak artefaktu {spec['title']} w katalogu models/.", [], set()
    except (OSError, EOFError, ImportError, AttributeError) as error:
        return groups, [], "not_configured", f"Nie można wczytać modelu {spec['title']}: {error}", [], set()
    predictions = {item.item_id: item for item in model_result.predictions}
    events_by_id = {event.event_id: event for event in events}
    prediction_by_event = {}
    model_event_ids = set()
    if is_ssh_model:
        for item in model_result.predictions:
            if not item.item_id.startswith("linia "):
                continue
            try:
                source_index = int(item.item_id.removeprefix("linia ")) - 1
            except ValueError:
                continue
            if 0 <= source_index < len(events):
                prediction_by_event[events[source_index].event_id] = item
                model_event_ids.add(events[source_index].event_id)
    scored_groups = []
    findings = []
    skipped = 0
    experimental = is_hdfs_model and data_scope != "complete"
    for group in groups:
        if is_ssh_model:
            group_events = [events_by_id[event_id] for event_id in group.event_ids if event_id in events_by_id]
            group_predictions = [prediction_by_event.get(event.event_id) for event in group_events]
            group_predictions = [item for item in group_predictions if item is not None]
            prediction = next((item for item in group_predictions if item.label == "anomaly"),
                              group_predictions[0] if group_predictions else None)
        else:
            group_events = []
            group_predictions = []
            prediction = predictions.get(group.group_id)
        if prediction is None:
            if not is_ssh_model or any(event.event_id not in rule_event_ids for event in group_events):
                skipped += 1
            scored_groups.append(group)
            continue
        if not is_ssh_model:
            if prediction.source_lines is not None:
                model_event_ids.update(events[index - 1].event_id for index in prediction.source_lines if 1 <= index <= len(events))
            else:
                model_event_ids.update(group.event_ids)
        label = prediction.label
        group_score = (
            prediction.score
            if not is_ssh_model and prediction.score is not None and 0 <= prediction.score <= 1
            else None
        )
        scored_groups.append(group.model_copy(update={
            "ml_prediction": "anomaly" if is_ssh_model and any(item.label == "anomaly" for item in group_predictions) else label,
            "ml_score": group_score,
            "ml_outlier_score": prediction.score if prediction.score_type == "outlier_score" else None,
            "ml_priority": prediction.priority,
            "ml_score_type": prediction.score_type,
            "model_version": model_id,
            "ml_evaluation_mode": "experimental" if experimental else "standard",
        }))
        if (any(item.label == "anomaly" for item in group_predictions) if is_ssh_model else label == "anomaly"):
            if is_ssh_model:
                model_members = [
                    event for event in group_events
                    if prediction_by_event.get(event.event_id)
                    and prediction_by_event[event.event_id].label == "anomaly"
                ]
            else:
                if prediction.source_lines is not None:
                    model_members = [events[index - 1] for index in prediction.source_lines if 1 <= index <= len(events)]
                else:
                    model_members = [
                        events_by_id[event_id] for event_id in group.event_ids if event_id in events_by_id
                        and events_by_id[event_id].block_ids
                        and events_by_id[event_id].block_ids[0] == group.group_id
                    ]
            details = {"host": group.group_id} if is_ssh_model else {"group_id": group.group_id}
            findings.append(Finding(
                finding_id=str(uuid5(NAMESPACE_URL, f"{analysis_id}:ml:{group.group_id}:{model_id}")),
                analysis_id=analysis_id,
                rule_ids=[],
                title=("Predykcja modelu: odstające wpisy SSH" if is_ssh_model else
                       "Eksperymentalna predykcja modelu: anomalia w grupie HDFS" if experimental else
                       "Predykcja modelu: anomalia w grupie HDFS"),
                reason=(
                    f"Model {model_id} wskazał {len(model_members)} odstających wpisów SSH dla hosta {group.group_id}. Score Isolation Forest nie jest prawdopodobieństwem."
                    if is_ssh_model else
                    f"Model {model_id} ocenił grupę BlockID {group.group_id} jako anomalię"
                    + (f" (wynik {prediction.score:.3f}). " if prediction.score is not None else ". ")
                    + ("Wynik eksperymentalny: kompletność sekwencji nie jest potwierdzona. " if experimental else "")
                    + "To wynik klasyfikatora, który wymaga weryfikacji na logach źródłowych."
                ),
                source="ml",
                event_ids=[event.event_id for event in model_members],
                priority=prediction.priority or "medium",
                score=group_score,
                model_version=model_id,
                details={**details, "score_type": prediction.score_type,
                         "evaluation_mode": "experimental" if experimental else "standard",
                         **({"score": str(round(prediction.score, 5))} if prediction.score is not None else {})},
            ))

    if skipped:
        return scored_groups, findings, "partial", (
            f"Model {model_id} ocenił {len(groups) - skipped} z {len(groups)} grup. "
            + " ".join(model_result.warnings)
        ), model_result.unscored_items, model_event_ids
    return (scored_groups, findings, model_result.detection_status,
            " ".join(model_result.warnings) or None, model_result.unscored_items, model_event_ids)


def analyze(request: AnalyzeRequest, *, source_line_numbers: list[int] | None = None) -> AnalysisResponse:
    analysis_id = str(uuid4())
    events = parse_logs(
        request.logs, request.log_format, analysis_id,
        source_timezone=request.source_timezone, source_year=request.source_year,
        source_line_numbers=source_line_numbers,
    )
    groups = group_events(events, request.log_format)
    warnings = []
    issues = Counter(event.time_issue for event in events if event.time_issue)
    if issues["missing_timezone"]:
        warnings.append(f"W {issues['missing_timezone']} wpisach jest data i godzina, ale nie określono strefy czasowej. Pokazujemy czas źródłowy bez przeliczania na UTC.")
    if issues["missing_year"]:
        warnings.append(f"W {issues['missing_year']} wpisach brakuje roku. Nie przypisano automatycznie bieżącego roku; rok źródła można podać przy imporcie.")
    dst_issues = issues["ambiguous_local_time"] + issues["nonexistent_local_time"]
    if dst_issues:
        warnings.append(f"W {dst_issues} wpisach czas lokalny jest niejednoznaczny lub nie istnieje w podanej strefie podczas zmiany czasu. Nie wyznaczono dla nich UTC.")
    missing_hosts = sum(event.host is None for event in events)
    if missing_hosts:
        warnings.append(f"Nie ustalono hosta źródłowego dla {missing_hosts} wpisów. Adresy w treści opisują uczestniczące węzły i nie zastępują hosta źródłowego.")
    invalid_addresses = sum(any(f"{role}_raw" in event.parameters for role in (
        "source_ip", "destination_ip", "node_ip", "target_ip",
    )) for event in events)
    if invalid_addresses:
        warnings.append(
            f"W {invalid_addresses} wpisach pole adresu nie zawiera poprawnego literału IP. "
            "Zachowano wartość źródłową w parametrach *_ip_raw; nie użyto jej do korelacji po IP."
        )
    model_id = request.model_id
    auto_detection = None
    if model_id == "auto":
        auto_detection = detect_model(request.logs[:100], request.log_format)
        model_id = auto_detection["model_id"] or ""
    try:
        model_title = get_model_spec(model_id)["title"] if model_id else None
    except ValueError:
        model_title = None
    findings = evaluate_hdfs(events, analysis_id) if request.log_format == "hdfs" else evaluate_ssh(events, analysis_id)
    findings.extend(evaluate_text_rules(request.log_format, events, analysis_id, include_generic=False))
    rule_event_ids = {event_id for finding in findings for event_id in finding.event_ids}
    model_event_ids = set()
    detection_status = "not_configured"
    unscored_items = []
    if model_id:
        groups, model_findings, detection_status, model_warning, unscored_items, model_event_ids = _evaluate_model(
            events, groups, analysis_id, model_id, request.log_format, request.data_scope, rule_event_ids
        )
        findings.extend(model_findings)
        if model_warning:
            warnings.append(model_warning)
    elif not model_id and auto_detection:
        warnings.append(auto_detection["reason"])
    if request.log_format == "hdfs":
        without_block = sum(not event.block_ids for event in events)
        if without_block:
            warnings.append(f"W {without_block} wpisach nie znaleziono BlockID. Są widoczne w zdarzeniach, ale nie tworzą grup HDFS.")
        multiple = sum(len(event.block_ids) > 1 for event in events)
        if multiple:
            warnings.append(f"{multiple} wpisów dotyczy wielu bloków. Liczba grup BlockID nie oznacza liczby wykryć ani incydentów.")
        single = sum(len(group.event_ids) == 1 for group in groups)
        if request.data_scope != "complete":
            warnings.append(f"Kompletność sekwencji nie jest potwierdzona. {single} z {len(groups)} grup BlockID zawiera tylko jeden wpis. Nie oceniono brakujących zakończeń ani kolejności pełnych operacji.")
        if findings:
            warnings.append("Wskazania reguł i predykcje ML są sygnałami do sprawdzenia. Progi reguł są demonstracyjne, a wynik nie potwierdza awarii ani ataku.")
    else:
        auth_events = [event for event in events if event.event_type.startswith("login_")]
        timed_auth_count = sum(
            event.event_type.startswith("login_")
            and (event.timestamp is not None or event.timestamp_local is not None)
            and event.time_issue in (None, "missing_timezone")
            for event in events
        )
        if auth_events and timed_auth_count < len(auth_events):
            missing_year_count = sum(event.time_issue == "missing_year" for event in auth_events)
            if timed_auth_count == 0 and missing_year_count == len(auth_events):
                warnings.append("Nie uruchomiono czasowych reguł korelacji SSH: wpisom brakuje roku. Podaj rok źródła, aby sprawdzić okna czasowe.")
            else:
                warnings.append(f"Czasowe reguły SSH mogły pominąć {len(auth_events) - timed_auth_count} wpisów bez jednoznacznego czasu.")
        warnings.append("SSH: grupowanie po hoście jest demonstracyjne. Reguły wskazują wzorce do sprawdzenia, a nie potwierdzone włamanie.")
    event_lines = {event.event_id: event.source_line for event in events}
    findings = [finding.model_copy(update={
        "source_lines": list(dict.fromkeys(
            event_lines[event_id] for event_id in finding.event_ids
            if event_id in event_lines and event_lines[event_id] is not None
        )),
    }) for finding in findings]
    events = [event.model_copy(update={
        "decision_source": ("rules" if event.event_id in rule_event_ids else
                            "model" if event.event_id in model_event_ids else "unscored"),
    }) for event in events]
    return AnalysisResponse(
        analysis_id=analysis_id, log_format=request.log_format, events=events,
        detection_status=detection_status,
        groups=groups, warnings=warnings, findings=findings, unscored_items=unscored_items,
        rules_status="completed",
        source_timezone=request.source_timezone, source_year=request.source_year, data_scope=request.data_scope,
        selected_model_id=model_id or None, selected_model_title=model_title,
        diagnostics=["Identyfikatory Drain3 są lokalne dla paczki. Nie są identyfikatorami cech modelu HD."],
    )
