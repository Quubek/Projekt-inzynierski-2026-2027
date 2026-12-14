"""Model-catalog inference adapters for the Loghub artifacts."""

from __future__ import annotations

import csv
import math
import pickle
import re
from functools import lru_cache
from uuid import uuid4

import joblib
import numpy as np
from scipy.sparse import csr_matrix
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline

from log_analyzer.contracts import (
    ModelPredictionItem,
    ModelPredictionRequest,
    ModelPredictionResponse,
    ModelUnscoredItem,
)
from log_analyzer.detection.model_registry import get_available_model, list_models, model_dir
from log_analyzer.detection.thunderbird import parse_thunderbird_line, unlabeled_thunderbird_line
from log_analyzer.parsing.parser import BGL, group_events, parse_logs


_UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f-]{27,}\b", re.I)
_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_ISO_TIME = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?Z?\b")
_NUMBER = re.compile(r"\b\d+\b")


class NoKnownFeaturesError(ValueError):
    pass


def normalize_line(value: str) -> str:
    value = value.strip().lower()
    value = _UUID.sub(" uuid ", value)
    value = _IP.sub(" ipaddr ", value)
    value = _ISO_TIME.sub(" timestamp ", value)
    return _NUMBER.sub(" num ", value)


@lru_cache(maxsize=32)
def _load_artifact(model_id: str, modified_ns: int):
    _, path = get_available_model(model_id)
    try:
        return joblib.load(path)
    except (pickle.UnpicklingError, ValueError, TypeError, IndexError, KeyError) as error:
        # Uszkodzony artefakt jest błędem usługi, nie błędem przesłanych logów.
        raise OSError("Nie można odczytać artefaktu modelu; sprawdź plik i wersje bibliotek.") from error


@lru_cache(maxsize=4)
def _hdfs_event_templates(path):
    templates = []
    if not path.is_file():
        return templates
    with path.open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream):
            event_id = row.get("EventId")
            template = row.get("EventTemplate")
            if not event_id or not template:
                continue
            wildcard = re.escape("[*]")
            pattern = "^" + re.escape(template).replace(wildcard, ".*?") + "$"
            templates.append((event_id, re.compile(pattern)))
    return templates


def _event_id(message: str) -> str | None:
    for event_id, pattern in _hdfs_event_templates(model_dir() / "hdfs_v1_event_templates.csv"):
        if pattern.fullmatch(message):
            return event_id
    return None


def _prediction_result(artifact, text: str, *, vectorizer=None) -> tuple[str, float | None, str]:
    threshold = None
    if isinstance(artifact, dict):
        vectorizer = vectorizer or artifact.get("vectorizer")
        threshold = artifact.get("decision_threshold")
        classifier = artifact.get("classifier")
        if classifier is None:
            classifier = artifact.get("pipeline")
    elif hasattr(artifact, "predict"):
        classifier = artifact
    else:
        raise ValueError("Artefakt nie udostępnia klasyfikatora.")
    if classifier is None:
        raise ValueError("Artefakt nie zawiera klasyfikatora.")

    if vectorizer is not None:
        features = vectorizer.transform([text])
    elif isinstance(classifier, Pipeline):
        features = classifier[:-1].transform([text])
        classifier = classifier.steps[-1][1]
    else:
        features = [text]

    if getattr(features, "nnz", 1) == 0:
        raise NoKnownFeaturesError("Wiersz nie zawiera cech znanych modelowi.")

    prediction = int(classifier.predict(features)[0])
    classes = list(getattr(classifier, "classes_", []))
    if isinstance(classifier, IsolationForest):
        score = float(-classifier.decision_function(features)[0])
        return ("anomaly" if prediction == -1 else "normal"), score, "outlier_score"

    if not classes:
        classes = [0, 1]
    positive_index = classes.index(1) if 1 in classes else len(classes) - 1
    if hasattr(classifier, "predict_proba"):
        score = float(classifier.predict_proba(features)[0][positive_index])
        score_type = "probability"
    elif hasattr(classifier, "decision_function"):
        margin = float(np.ravel(classifier.decision_function(features))[0])
        score = 1.0 / (1.0 + math.exp(-max(-60.0, min(60.0, margin))))
        score_type = "estimated_probability_from_margin"
    else:
        score = float(prediction == 1)
        score_type = "binary_prediction"

    if threshold is not None:
        if (not isinstance(threshold, (float, int)) or not math.isfinite(threshold)
                or not 0 <= threshold <= 1 or score_type != "probability" or 1 not in classes):
            raise ValueError("Artefakt zawiera niepoprawny próg klasyfikacji.")
        prediction = int(score >= threshold)
        score_type = "uncalibrated_model_score"

    if prediction == 1:
        return "anomaly", score, score_type
    if prediction == 0:
        return "normal", score, score_type
    return ("alert" if prediction else "no_alert"), score, score_type


def _make_response(spec: dict, predictions: list[ModelPredictionItem], input_count: int,
                   warnings: list[str] | None = None,
                   unscored_items: list[ModelUnscoredItem] | None = None) -> ModelPredictionResponse:
    anomaly_labels = {"anomaly", "alert", "failure"}
    return ModelPredictionResponse(
        model_id=spec["model_id"], title=spec["title"], dataset=spec["dataset"],
        task=spec["task"], training_type=spec["training_type"],
        detection_status="partial" if len(predictions) < input_count or unscored_items else "completed",
        input_count=input_count, predicted_count=len(predictions),
        anomaly_count=sum(item.label in anomaly_labels for item in predictions),
        predictions=predictions, note=spec["note"], warnings=warnings or [],
        unscored_items=unscored_items or [],
    )


def _prediction_priority(label: str, score: float | None, score_type: str) -> str | None:
    if label not in {"anomaly", "alert", "failure"}:
        return None
    if score_type not in {"probability", "anomaly_probability"} or score is None:
        return "medium"
    if score >= 0.95:
        return "critical"
    if score >= 0.85:
        return "high"
    if score >= 0.70:
        return "medium"
    return "low"


def _predict_lines(spec: dict, artifact, logs: list[str]) -> ModelPredictionResponse:
    input_type = spec["input_type"]
    predictions = []
    warnings = []
    unscored_items = []
    for index, raw in enumerate(logs, start=1):
        text = raw
        if input_type == "bgl_line":
            fields = raw.strip().split(maxsplit=6)
            if len(fields) < 7 or not BGL.fullmatch(raw.strip()):
                warnings.append(f"Pominięto linię {index}: nie odpowiada formatowi BGL.")
                unscored_items.append(ModelUnscoredItem(
                    item_id=f"linia {index}", scope="line", source_lines=[index],
                    reason="Wpis nie odpowiada formatowi BGL wymaganemu przez model.",
                ))
                continue
            text = fields[6]
        elif input_type == "thunderbird_line":
            parsed = parse_thunderbird_line(raw)
            if parsed is None:
                warnings.append(f"Pominięto linię {index}: nie odpowiada formatowi Thunderbird.")
                unscored_items.append(ModelUnscoredItem(
                    item_id=f"linia {index}", scope="line", source_lines=[index],
                    reason="Wpis nie odpowiada formatowi Thunderbird wymaganemu przez model.",
                ))
                continue
            text = parsed[2]
        elif input_type == "thunderbird_outlier_line":
            unlabeled = unlabeled_thunderbird_line(raw)
            if unlabeled is None:
                warnings.append(f"Pominięto linię {index}: nie odpowiada formatowi Thunderbird.")
                unscored_items.append(ModelUnscoredItem(
                    item_id=f"linia {index}", scope="line", source_lines=[index],
                    reason="Wpis nie odpowiada formatowi Thunderbird wymaganemu przez model.",
                ))
                continue
            text = normalize_line(unlabeled)
        elif input_type == "raw_line":
            text = normalize_line(raw)
        try:
            label, score, score_type = _prediction_result(artifact, text)
        except NoKnownFeaturesError as error:
            warnings.append(f"Pominięto linię {index}: {error}")
            unscored_items.append(ModelUnscoredItem(
                item_id=f"linia {index}", scope="line", source_lines=[index], reason=str(error),
            ))
            continue
        if input_type in {"bgl_line", "thunderbird_line"}:
            label = "alert" if label == "anomaly" else "no_alert"
        if input_type == "thunderbird_line" or spec["model_id"] == "bgl_alert_loghub20_train_only":
            score_type = "uncalibrated_model_score"
        predictions.append(ModelPredictionItem(
            item_id=f"linia {index}", label=label, priority=_prediction_priority(label, score, score_type),
            score=score, score_type=score_type,
            source_preview=raw[:500],
        ))
    if spec["training_type"] == "unsupervised":
        warnings.append("Detektor jest trenowany bez etykiet. Wskazanie odstającego tekstu nie jest potwierdzeniem awarii.")
    if spec["model_id"] == "thunderbird_outlier":
        warnings.append("Podczas treningu tekst zawierał kolumnę etykiety LogHub; wynik może od niej zależeć.")
    if input_type == "thunderbird_outlier_line":
        warnings.append(
            "Model eksperymentalny bez etykiety w treningu i predykcji: w teście nie wskazał "
            "żadnego z 258 alertów. Nie używaj go jako detektora tych alertów."
        )
    if input_type == "thunderbird_line":
        warnings.append("Wynik jest eksperymentalną klasyfikacją etykiet LogHub, nie potwierdzonym incydentem. Score nie jest skalibrowany.")
    if spec["model_id"] == "bgl_alert_loghub20_train_only":
        warnings.append(
            "Model eksperymentalny BGL: wagi klas wyznaczono z treningu, ale test pochodzi "
            "z tego samego zbioru i może zawierać powtarzające się wzorce. Score nie jest skalibrowany."
        )
    if spec["model_id"] == "thunderbird_alert_loghub20_recall":
        warnings.append(
            "W teście 252 z 258 alertów powtarzały tekst próbki treningowej; "
            "z 6 pozostałych wykryto 1. Model może przeoczyć nowe kategorie."
        )
    response = _make_response(spec, predictions, len(logs), warnings, unscored_items)
    if input_type in {"thunderbird_line", "thunderbird_outlier_line"} or spec["model_id"] == "bgl_alert_loghub20_train_only":
        response.evaluation_mode = "experimental"
    return response


def _predict_hdfs_blocks(spec: dict, artifact, logs: list[str]) -> ModelPredictionResponse:
    analysis_id = str(uuid4())
    events = parse_logs(logs, "hdfs", analysis_id)
    groups = group_events(events, "hdfs")
    events_by_id = {event.event_id: event for event in events}
    predictions = []
    warnings = []
    unscored_items = [
        ModelUnscoredItem(
            item_id=f"linia {event.source_line}", scope="line", source_lines=[event.source_line],
            reason="Wpis nie zawiera BlockID wymaganego przez model HDFS.",
        )
        for event in events if not event.block_ids and event.source_line is not None
    ]
    unknown_template_count = 0
    missing_blocks = sum(not event.block_ids for event in events)
    for group in groups:
        group_members = [events_by_id[event_id] for event_id in group.event_ids]
        members = [event for event in group_members
                   if event.block_ids and event.block_ids[0] == group.group_id]
        if members:
            unscored_items.extend(
                ModelUnscoredItem(
                    item_id=f"linia {event.source_line} / {group.group_id}", scope="group_input",
                    source_lines=[event.source_line],
                    reason="Wpis pominięto dla tego bloku: model używa tylko pierwszego BlockID w wierszu.",
                )
                for event in group_members
                if event.block_ids and event.block_ids[0] != group.group_id and event.source_line is not None
            )
        sequence = []
        source_lines = []
        for event in members:
            mapped = _event_id(event.message)
            if mapped:
                sequence.append(mapped)
                if event.source_line is not None:
                    source_lines.append(event.source_line)
            else:
                unknown_template_count += 1
                if event.source_line is not None:
                    unscored_items.append(ModelUnscoredItem(
                        item_id=f"linia {event.source_line}", scope="line", source_lines=[event.source_line],
                        reason="Wpis nie pasuje do szablonów zdarzeń HDFS wymaganych przez model.",
                    ))
        if not sequence:
            unscored_items.append(ModelUnscoredItem(
                item_id=group.group_id, scope="group",
                source_lines=[event.source_line for event in group_members if event.source_line is not None],
                reason=("Brak dopasowanych zdarzeń dla tego bloku."
                        if members else "Model przypisuje wpis tylko do pierwszego BlockID w wierszu."),
            ))
            continue
        try:
            label, score, score_type = _prediction_result(artifact, " ".join(sequence))
        except NoKnownFeaturesError as error:
            warnings.append(f"Pominięto grupę {group.group_id}: {error}")
            unscored_items.append(ModelUnscoredItem(
                item_id=group.group_id, scope="group", source_lines=source_lines, reason=str(error),
            ))
            continue
        predictions.append(ModelPredictionItem(
            item_id=group.group_id, label=label, priority=_prediction_priority(label, score, score_type), score=score,
            score_type=score_type, event_count=len(sequence), source_lines=source_lines,
        ))
    if missing_blocks:
        warnings.append(f"W {missing_blocks} wpisach nie znaleziono BlockID; model nie mógł ich ocenić.")
    if unknown_template_count:
        warnings.append(f"Nie dopasowano {unknown_template_count} linii do szablonów HDFS_v1; pominięto je w sekwencjach.")
    warnings.append("Cechy E1–E29 są mapowane z szablonów Loghub HDFS_v1. Wynik zależy od poprawności tego dopasowania.")
    if spec["model_id"] == "hdfs_v1_loghub20_logreg":
        warnings.append(
            "Model eksperymentalny Loghub 2.0: próg wybrano na zbalansowanej walidacji; "
            "score nie jest skalibrowanym prawdopodobieństwem, a test nie obejmuje niezależnego systemu."
        )
    if spec["model_id"].endswith("linearsvc"):
        warnings.append("Score LinearSVC jest orientacyjnym przeliczeniem marginesu na zakres 0–1, nie kalibrowanym prawdopodobieństwem.")
    response = _make_response(spec, predictions, len(groups), warnings, unscored_items)
    if not groups or unknown_template_count or missing_blocks:
        response.detection_status = "partial"
    return response


def _predict_hadoop_application(spec: dict, artifact, logs: list[str]) -> ModelPredictionResponse:
    pipeline = artifact.get("pipeline") if isinstance(artifact, dict) else artifact
    text = " ".join(normalize_line(line) for line in logs)
    try:
        label, score, score_type = _prediction_result(pipeline, text)
    except NoKnownFeaturesError as error:
        return _make_response(spec, [], 1, [f"Nie oceniono aplikacji/job: {error}"], [
            ModelUnscoredItem(item_id="aplikacja/job", scope="group", reason=str(error),
                              source_lines=list(range(1, len(logs) + 1))),
        ])
    result = ModelPredictionItem(
        item_id="aplikacja/job", label=label, priority=_prediction_priority(label, score, score_type), score=score,
        score_type=score_type, event_count=len(logs),
    )
    return _make_response(spec, [result], 1, [
        "Nie zweryfikowano, czy wszystkie wpisy pochodzą z jednej aplikacji/job Hadoop.",
    ])


def _predict_trace_features(spec: dict, artifact, rows: list[list[float]],
                            feature_names: list[str], item_ids: list[str] | None) -> ModelPredictionResponse:
    model_feature_names = artifact["feature_names"]
    if feature_names != model_feature_names:
        raise ValueError("Nagłówek CSV nie odpowiada kolejności cech użytej przy treningu TraceBench.")
    if any(len(row) != len(model_feature_names) for row in rows):
        raise ValueError("Liczba wartości w wierszu nie zgadza się z liczbą cech TraceBench.")
    if item_ids is not None and len(item_ids) != len(rows):
        raise ValueError("Liczba TaskID nie zgadza się z liczbą wierszy TraceBench.")
    matrix = csr_matrix(np.asarray(rows, dtype=np.float32))
    classifier = artifact["classifier"]
    class_ids = classifier.predict(matrix)
    if hasattr(classifier, "predict_proba"):
        scores = classifier.predict_proba(matrix)[:, list(classifier.classes_).index(1)]
        score_type = "probability"
    else:
        margins = np.ravel(classifier.decision_function(matrix))
        scores = 1.0 / (1.0 + np.exp(-np.clip(margins, -60, 60)))
        score_type = "estimated_probability_from_margin"
    predictions = [ModelPredictionItem(
        item_id=(item_ids[index] if item_ids and item_ids[index] else f"trace {index + 1}"),
        label="anomaly" if int(prediction) == 1 else "normal",
        priority=_prediction_priority("anomaly" if int(prediction) == 1 else "normal", float(score), score_type),
        score=float(score), score_type=score_type,
    ) for index, (prediction, score) in enumerate(zip(class_ids, scores))]
    return _make_response(spec, predictions, len(rows))


def predict_with_model(request: ModelPredictionRequest) -> ModelPredictionResponse:
    spec, path = get_available_model(request.model_id)
    if spec["input_type"] == "trace_features" and request.feature_rows is None:
        raise ValueError("Wybrany model wymaga wierszy cech TraceBench.")
    if spec["input_type"] != "trace_features" and request.logs is None:
        raise ValueError("Wybrany model wymaga tekstowych wpisów logu.")
    artifact = _load_artifact(request.model_id, path.stat().st_mtime_ns)
    if spec["input_type"] in {"hdfs_logs", "hdfs_event_sequences"}:
        response = _predict_hdfs_blocks(spec, artifact, request.logs or [])
        if request.data_scope != "complete":
            response.evaluation_mode = "experimental"
            response.warnings.append(
                "Wyniki HDFS są eksperymentalne: kompletność sekwencji bloków nie jest potwierdzona; "
                "zarówno wskazania, jak i brak wskazania mogą być mylące."
            )
        else:
            response.warnings.append(
                "Pełność danych zadeklarował użytkownik; nie zweryfikowano kompletności sekwencji poszczególnych bloków."
            )
        return response
    if spec["input_type"] == "hadoop_application":
        return _predict_hadoop_application(spec, artifact, request.logs or [])
    if spec["input_type"] == "trace_features":
        return _predict_trace_features(spec, artifact, request.feature_rows or [],
                                       request.feature_names or [], request.item_ids)
    return _predict_lines(spec, artifact, request.logs or [])


def catalog_response() -> dict:
    return {"models": list_models()}
