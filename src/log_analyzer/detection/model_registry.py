"""Registry of model artifacts available in the project."""

from __future__ import annotations

import json
import os
from pathlib import Path
from log_analyzer.detection.model_choices import choice_metadata


def _project_root() -> Path:
    return Path(__file__).resolve().parents[3]


def model_dir() -> Path:
    return Path(os.getenv("MODEL_DIR", _project_root() / "models")).resolve()


def reports_dir() -> Path:
    return Path(os.getenv("MODEL_METRICS_DIR", _project_root() / "reports/model_metrics")).resolve()


def _spec(model_id: str, title: str, dataset: str, task: str, input_type: str,
          artifact: str, metrics: str, note: str, training: str = "supervised") -> dict:
    return {
        "model_id": model_id,
        "title": title,
        "dataset": dataset,
        "task": task,
        "input_type": input_type,
        "artifact": artifact,
        "metrics_file": metrics,
        "training_type": training,
        "note": note,
    }


MODEL_SPECS = [
    _spec("hdfs_v1_tfidf_logreg", "HDFS_v1 · TF-IDF + Logistic Regression",
          "HDFS_v1", "klasyfikacja bloku HDFS", "hdfs_event_sequences",
          "loghub_hdfs_v1_tfidf_logreg.joblib", "hdfs_v1_tfidf_logreg.json",
          "Wymaga mapowania logów do identyfikatorów zdarzeń E1…E29."),
    _spec("hdfs_v1_count_logreg", "HDFS_v1 · zliczenia + Logistic Regression",
          "HDFS_v1", "klasyfikacja bloku HDFS", "hdfs_event_sequences",
          "loghub_hdfs_v1_count_logreg.joblib", "hdfs_v1_count_logreg.json",
          "Najwyższe F1 w porównaniu HDFS_v1; model wejściowy to sekwencja E1…E29."),
    _spec("hdfs_v1_tfidf_linearsvc", "HDFS_v1 · TF-IDF + LinearSVC",
          "HDFS_v1", "klasyfikacja bloku HDFS", "hdfs_event_sequences",
          "loghub_hdfs_v1_tfidf_linearsvc.joblib", "hdfs_v1_tfidf_linearsvc.json",
          "Wynik jest marginesem przeliczonym na orientacyjny score, nie kalibrowanym prawdopodobieństwem."),
    _spec("hdfs_v1_loghub20_logreg", "HDFS_v1 · Loghub 2.0 · eksperymentalny",
          "HDFS_v1", "klasyfikacja bloku HDFS", "hdfs_event_sequences",
          "loghub_hdfs_v1_loghub20_logreg.joblib", "hdfs_v1_loghub20_logreg.json",
          "Wybierany ręcznie. Próg dobrano na zbalansowanej walidacji; test to inne bloki z tego samego zbioru, nie niezależny system."),
    _spec("bgl_alert", "BGL · klasyfikacja alertów", "BGL", "alert / brak alertu",
          "bgl_line", "loghub_bgl_hashing_sgd.joblib", "bgl_alert.json",
          "Wyodrębnia treść z formatu BGL; pierwsza kolumna zawiera etykietę w zbiorze treningowym. "
          "W istniejącym artefakcie waga klasy odpowiada proporcji etykiet całego zbioru, "
          "w tym testu; historyczny test nie jest w pełni niezależny."),
    _spec("bgl_alert_loghub20_train_only", "BGL · Loghub 2.0 · eksperymentalny",
          "BGL", "alert / brak alertu", "bgl_line",
          "loghub_bgl_loghub20_train_only_weights.joblib", "bgl_loghub20_train_only_weights.json",
          "Wybierany ręcznie. Wagi klas pochodzą tylko z treningu; test to późniejsze "
          "linie tego samego zbioru i może zawierać powtarzające się wzorce. "
          "Score nie jest skalibrowany; nowe wzorce mogą być pomijane."),
    _spec("thunderbird_alert", "Thunderbird · eksperymentalna klasyfikacja alertów",
          "Thunderbird", "alert / brak alertu", "thunderbird_line",
          "loghub_thunderbird_alert_hashing_sgd.joblib", "thunderbird_alert.json",
          "Eksperymentalny klasyfikator etykiet LogHub, nie potwierdzonych incydentów. "
          "Wymaga nagłówka Thunderbird; usuwa etykietę i metadane przed oceną."),
    _spec("thunderbird_alert_loghub20_recall", "Thunderbird · Loghub 2.0 · recall (eksperymentalny)",
          "Thunderbird", "alert / brak alertu", "thunderbird_line",
          "loghub_thunderbird_alert_loghub20_recall.joblib", "thunderbird_alert_loghub20_recall.json",
          "Wybierany ręcznie. Test pochodzi z tego samego zbioru: 252 z 258 alertów "
          "powtarzały tekst treningowy, a z 6 pozostałych wykryto 1. Nowe kategorie mogą być pomijane."),
    _spec("hdfs_v3_tracebench_logreg", "HDFS_v3 TraceBench · Logistic Regression",
          "HDFS_v3 TraceBench", "klasyfikacja śladu", "trace_features",
          "loghub_hdfs_v3_tracebench_logreg.joblib", "hdfs_v3_tracebench_logreg.json",
          "Wymaga wierszy liczników zdarzeń TraceBench, nie surowych linii logu."),
    _spec("hdfs_v3_tracebench_linearsvc", "HDFS_v3 TraceBench · LinearSVC",
          "HDFS_v3 TraceBench", "klasyfikacja śladu", "trace_features",
          "loghub_hdfs_v3_tracebench_linearsvc.joblib", "hdfs_v3_tracebench_linearsvc.json",
          "Wymaga wierszy liczników zdarzeń TraceBench, nie surowych linii logu."),
    _spec("hadoop_application", "Hadoop · TF-IDF Logistic Regression",
          "Hadoop", "klasyfikacja aplikacji/job", "hadoop_application",
          "loghub_hadoop_app_tfidf_logreg.joblib", "hadoop_application.json",
          "Wklej logi jednej aplikacji/job jako jedną paczkę. Wynik pochodzi z 5-fold CV na 55 aplikacjach."),
    _spec("openstack_line", "OpenStack · TF-IDF Logistic Regression",
          "OpenStack", "linia związana z anormalną VM", "raw_line",
          "loghub_openstack_line_tfidf_logreg.joblib", "openstack_line.json",
          "Etykiety pochodzą z czterech UUID instancji; wynik walidacji losowej może być zawyżony."),
]

MODEL_SPECS.append(_spec(
    "thunderbird_clean_outlier", "Thunderbird · Isolation Forest bez etykiety (eksperymentalny)",
    "Thunderbird", "nienadzorowane wykrywanie odstających linii", "thunderbird_outlier_line",
    "loghub_thunderbird_clean_isolation_forest.joblib", "thunderbird_clean_outlier.json",
    "Wybierany ręcznie, wyłącznie badawczo. W teście nie wskazał żadnego z 258 alertów; "
    "nie nadaje się jako detektor tych alertów. Trenowany bez etykiety; odstępstwo nie potwierdza awarii.",
    training="unsupervised",
))

for _dataset in ("android_v1", "android_v2", "windows", "mac", "linux", "ssh",
                 "apache", "hdfs_v2", "hpc", "healthapp", "proxifier", "spark",
                 "thunderbird", "zookeeper"):
    _title = ("SSH" if _dataset == "ssh" else
              _dataset.replace("_", " ").title().replace("V1", "v1").replace("V2", "v2"))
    MODEL_SPECS.append(_spec(
        f"{_dataset}_outlier", f"{_title} · Isolation Forest",
        _title, "nienadzorowane wykrywanie odstających linii", "raw_line",
        f"loghub_{_dataset}_isolation_forest.joblib", f"{_dataset}.json",
        ("Model odstających linii trenowano z kolumną etykiety w tekście; "
         "nie jest klasyfikatorem alertów i wynik może zależeć od etykiety."
         if _dataset == "thunderbird" else
         "Model nie ma etykiet Normal/Anomaly; score wskazuje odstępstwo od próbki treningowej."),
        training="unsupervised",
    ))


_SPECS_BY_ID = {item["model_id"]: item for item in MODEL_SPECS}


def get_model_spec(model_id: str) -> dict:
    spec = _SPECS_BY_ID.get(model_id)
    if spec is None:
        raise ValueError(f"Nieznany model: {model_id}.")
    return spec


def get_available_model(model_id: str) -> tuple[dict, Path]:
    spec = get_model_spec(model_id)
    path = model_dir() / spec["artifact"]
    if not path.is_file():
        raise FileNotFoundError(f"Brak artefaktu modelu {spec['title']}: {path}")
    return spec, path


def list_models() -> list[dict]:
    items = []
    for spec in MODEL_SPECS:
        artifact_path = model_dir() / spec["artifact"]
        item = {key: value for key, value in spec.items() if key not in {"artifact", "metrics_file"}}
        item["available"] = artifact_path.is_file()
        item.update(choice_metadata(item))
        item["metrics"] = None
        if spec["metrics_file"]:
            metrics_path = reports_dir() / spec["metrics_file"]
            if metrics_path.is_file() and metrics_path.stat().st_size <= 1024 * 1024:
                try:
                    item["metrics"] = json.loads(metrics_path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    pass
        items.append(item)
    return items
