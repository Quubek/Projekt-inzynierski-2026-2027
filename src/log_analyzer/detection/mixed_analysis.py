"""Conservative routing of individual entries in explicitly mixed log batches."""

import json
import re
from collections import defaultdict
from collections.abc import Callable
from uuid import uuid4

from log_analyzer.contracts import (
    AnalysisResponse, MixedAnalyzeRequest, ModelPredictionRequest, ModelPredictionResponse,
    ModelUnscoredItem, NormalizedEvent,
)
from log_analyzer.detection.analysis_routing import predict_selected_lines
from log_analyzer.detection.model_analysis import build_model_analysis
from log_analyzer.detection.model_registry import get_model_spec, list_models
from log_analyzer.detection.text_rules import evaluate_text_rules
from log_analyzer.detection.thunderbird import parse_thunderbird_line
from log_analyzer.parsing.headers import BGL, HDFS, SSH
from log_analyzer.parsing.file_input import remap_analysis_lines
from log_analyzer.detection.rule_metadata import blocks_model


_APACHE = re.compile(r"^\[(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) [A-Za-z]{3}\s+\d{1,2} "
                     r"\d{2}:\d{2}:\d{2} \d{4}\]\s+\[(?:[a-z_]+:)?"
                     r"(?:notice|error|warn|info|debug|crit|alert|emerg)\]", re.I)
_WINDOWS = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\s*"
                      r"(?:critical|error|warning|info)\s+", re.I)
_ANDROID = re.compile(r"^\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+"
                      r"\d+\s+\d+\s+[VDIWEF]\s+\S+:")
_LINUX = re.compile(r"^(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+"
                    r"\d{2}:\d{2}:\d{2}\s+\S+\s+(?:systemd|crond?|sshd\(pam_unix\)|"
                     r"useradd|crontab|sudo|rsyslogd|syslogd|syslog-ng|init|service|rc)"
                    r"(?:\[\d+\])?:", re.I)
_MAC = re.compile(r"^(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+"
                  r"\d{2}:\d{2}:\d{2}\s+\S+\s+(?:com\.apple\.\S+|launchd)(?:\[\d+\])?:", re.I)
_HEALTHAPP = re.compile(r"^\d{8}-\d{2}:\d{2}:\d{2}:\d{3}\|[^|]+\|\d+\|")
_PROXIFIER = re.compile(r"^\[\d{2}\.\d{2} \d{2}:\d{2}:\d{2}\]\s+\S+\.exe\s+-\s+.*\bproxy\b", re.I)
_HPC = re.compile(r"^\d+\s+node-\d+\s+unix\.hw\s+\S+\s+\d+\s+\d+\s+")
_SPARK = re.compile(r"^\d{2}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} "
                    r"(?:INFO|WARN|ERROR|DEBUG)\s+(?:spark|executor)\.", re.I)
_OPENSTACK = re.compile(r"^nova-[^ ]+\.log\.\S+\s+\d{4}-\d{2}-\d{2}\s")
_ZOOKEEPER = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d+\s+-\s+"
                        r"(?:INFO|WARN|ERROR|DEBUG)\s+\[[^\]]*(?:QuorumPeer|QuorumCnxManager)", re.I)
_HADOOP = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d+\s+"
                     r"(?:INFO|WARN|ERROR|DEBUG)\s+\[[^\]]+\]\s+org\.apache\.hadoop\.", re.I)


def _input_text(raw: str) -> tuple[str | None, str | None]:
    if not raw.lstrip().startswith("{"):
        return raw, None
    try:
        value = json.loads(raw)
    except json.JSONDecodeError:
        return None, "Niepoprawny JSON; nie wyodrębniono treści logu."
    if not isinstance(value, dict) or not isinstance(value.get("full_log"), str) or not value["full_log"].strip():
        return None, "JSON nie zawiera niepustego tekstowego pola full_log."
    if "\n" in value["full_log"] or "\r" in value["full_log"]:
        return None, "Pole full_log zawiera wiele wierszy; nie można bezpiecznie przypisać jednego modelu."
    return value["full_log"], None


def _classify(text: str) -> tuple[str, str | None]:
    if BGL.fullmatch(text):
        return "BGL", "bgl_alert"
    if parse_thunderbird_line(text) is not None:
        return "Thunderbird", "thunderbird_alert"
    if HDFS.fullmatch(text):
        return "HDFS", None
    if SSH.fullmatch(text):
        return "SSH", "ssh_outlier"
    if _APACHE.match(text):
        return "Apache", "apache_outlier"
    if _WINDOWS.match(text):
        return "Windows", "windows_outlier"
    if _ANDROID.match(text):
        return "Android v1", "android_v1_outlier"
    if _LINUX.match(text):
        return "Linux", "linux_outlier"
    if _MAC.match(text):
        return "Mac", "mac_outlier"
    if _HEALTHAPP.match(text):
        return "Healthapp", "healthapp_outlier"
    if _PROXIFIER.match(text):
        return "Proxifier", "proxifier_outlier"
    if _HPC.match(text):
        return "Hpc", "hpc_outlier"
    if _SPARK.match(text):
        return "Spark", "spark_outlier"
    if _OPENSTACK.match(text):
        return "OpenStack", "openstack_line"
    if _ZOOKEEPER.match(text):
        return "Zookeeper", "zookeeper_outlier"
    if _HADOOP.match(text):
        return "Hadoop", None
    return "raw", None


def analyze_mixed(
    request: MixedAnalyzeRequest,
    predictor: Callable[[ModelPredictionRequest], ModelPredictionResponse],
    *, source_line_numbers: list[int] | None = None,
) -> AnalysisResponse:
    analysis_id = str(uuid4())
    available = {model["model_id"] for model in list_models() if model["available"]}
    events = []
    texts = []
    candidates = []
    invalid: dict[int, str] = {}
    source_events: dict[str, list[NormalizedEvent]] = defaultdict(list)

    for index, raw in enumerate(request.logs):
        text, error = _input_text(raw)
        source, model_id = _classify(text) if text is not None else ("raw", None)
        event = NormalizedEvent(
            event_id=f"{analysis_id}:{index + 1}", source_line=index + 1, raw=raw,
            component=source, message=text if text is not None else raw,
            template=text if text is not None else raw, template_id=index + 1,
        )
        events.append(event)
        texts.append(text if text is not None else raw)
        candidates.append(model_id)
        if error:
            invalid[index] = error
        else:
            source_events[source].append(event.model_copy(update={"raw": text}))

    findings = []
    for source, members in source_events.items():
        findings.extend(evaluate_text_rules(source, members, analysis_id,
                                            include_generic=source not in {"SSH", "HDFS"}))
    rule_events = {event_id for finding in findings if blocks_model(finding.rule_ids) for event_id in finding.event_ids}
    selected: dict[str, list[int]] = defaultdict(list)
    unscored: list[ModelUnscoredItem] = []
    for index, event in enumerate(events):
        if event.event_id in rule_events:
            continue
        model_id = candidates[index]
        if index in invalid:
            reason = invalid[index]
        elif event.component in {"HDFS", "Hadoop"}:
            reason = "Model grupowy wymaga pełnego kontekstu bloku lub aplikacji; użyj dedykowanej analizy."
        elif model_id is None:
            reason = "Nie rozpoznano formatu wystarczająco pewnie, aby wybrać model."
        elif model_id not in available:
            reason = f"Model {model_id} jest niedostępny."
        else:
            selected[model_id].append(index)
            continue
        unscored.append(ModelUnscoredItem(item_id=f"linia {index + 1}", scope="line",
                                          source_lines=[index + 1], reason=reason))

    groups = []
    warnings = [
        "Tryb mieszany stosuje ostrożne rozpoznawanie formatów; nie gwarantuje poprawności ani obsługi każdego logu.",
        "Modele grupowe HDFS/Hadoop i czasowe reguły korelacji SSH wymagają osobnej analizy pełnego kontekstu.",
        "JSON jest analizowany tylko poprzez tekstowe pole full_log; metadane alertu nie są oceniane.",
        "Dla rozpoznanego Androida model v1 jest przybliżonym wyborem; model Thunderbird jest eksperymentalny.",
    ]
    scored: dict[int, str] = {}
    partial_model = False
    for model_id, indices in selected.items():
        model_request = ModelPredictionRequest(model_id=model_id, logs=texts)
        prediction = predict_selected_lines(model_request, indices, predictor)
        if prediction.model_id != model_id:
            raise ValueError(f"Odpowiedź modelu {model_id} ma niezgodny identyfikator.")
        expected = {f"linia {index + 1}" for index in indices}
        returned = [item.item_id for item in prediction.predictions] + [
            item.item_id for item in prediction.unscored_items
        ]
        if len(returned) != len(set(returned)) or not set(returned).issubset(expected):
            raise ValueError(f"Model {model_id} zwrócił niepoprawne identyfikatory wyników.")
        if set(returned) != expected:
            raise ValueError(f"Model {model_id} nie zwrócił wyniku ani powodu pominięcia dla każdej linii.")
        for item in [*prediction.predictions, *prediction.unscored_items]:
            expected_line = int(item.item_id.removeprefix("linia "))
            if item.source_lines is not None and item.source_lines != [expected_line]:
                raise ValueError(f"Model {model_id} zwrócił niezgodne numery linii.")
        partial_model = partial_model or prediction.detection_status == "partial"
        temporary = build_model_analysis(get_model_spec(model_id)["dataset"], texts, prediction,
                                         inspect_messages=False)
        event_map = {temporary.events[index].event_id: events[index].event_id for index in range(len(events))}
        groups.extend(group.model_copy(update={
            "event_ids": [event_map[event_id] for event_id in group.event_ids],
        }) for group in temporary.groups)
        findings.extend(finding.model_copy(update={
            "analysis_id": analysis_id,
            "event_ids": [event_map[event_id] for event_id in finding.event_ids],
        }) for finding in temporary.findings)
        for item in prediction.predictions:
            scored[int(item.item_id.removeprefix("linia ")) - 1] = model_id
        unscored.extend(prediction.unscored_items)
        warnings.extend(prediction.warnings)

    events = [event.model_copy(update={
        "decision_source": "rules" if event.event_id in rule_events else "model" if index in scored else "unscored",
        "decision_model_id": scored.get(index),
    }) for index, event in enumerate(events)]
    unscored.sort(key=lambda item: item.source_lines[0] if item.source_lines else 0)
    result = AnalysisResponse(
        analysis_id=analysis_id, log_format="mixed", events=events, groups=groups,
        findings=findings, unscored_items=unscored, rules_status="completed",
        detection_status="partial" if unscored or partial_model else "completed" if selected else "not_run",
        warnings=list(dict.fromkeys(warnings)),
    )
    return remap_analysis_lines(result, source_line_numbers)
