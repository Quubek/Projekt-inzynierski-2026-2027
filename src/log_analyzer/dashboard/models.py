"""Model catalog and prediction-result presentation for the dashboard."""

from collections import defaultdict
import csv
import io
import os

import streamlit as st
from log_analyzer.contracts import EvaluationResults
from log_analyzer.dashboard import api_client
from log_analyzer.dashboard.api_client import ReportsApiError


MAX_TRACE_CSV_BYTES = 10 * 1024 * 1024
MAX_TRACE_ROWS = 100
_CONFUSION_KEYS = (
    "confusion_matrix",
    "confusion_matrix_labels_normal_anomaly",
    "confusion_matrix_normal_anomaly",
    "confusion_matrix_labels_no_alert_alert",
    "confusion_matrix_normal_alert",
)


def _metric_value(metrics: dict | None, key: str) -> float | None:
    if not isinstance(metrics, dict):
        return None
    value = metrics.get(key)
    if value is None:
        for section in ("test", "test_candidate"):
            if isinstance(metrics.get(section), dict):
                value = metrics[section].get(key)
                if value is not None:
                    break
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    return None


def _metric_text(metrics: dict | None, key: str) -> str:
    value = _metric_value(metrics, key)
    return f"{value:.2%}" if value is not None else "brak danych"


def _confusion_matrix(metrics: dict | None) -> list[list[int]] | None:
    if not isinstance(metrics, dict):
        return None
    sources = [metrics]
    for section in ("test", "test_candidate"):
        if isinstance(metrics.get(section), dict):
            sources.append(metrics[section])
    for source in sources:
        for key in _CONFUSION_KEYS:
            matrix = source.get(key)
            if (isinstance(matrix, list) and len(matrix) == 2
                    and all(isinstance(row, list) and len(row) == 2 for row in matrix)
                    and all(isinstance(v, int) and not isinstance(v, bool) and v >= 0 for row in matrix for v in row)):
                return matrix
    return None


def _delta_text(value: float | None, baseline: float | None, *, is_baseline: bool = False) -> str:
    if is_baseline:
        return "bazowy"
    if value is None or baseline is None:
        return "brak danych"
    return f"{(value - baseline) * 100:+.2f} pp"


def _matrix_summary(matrix: list[list[int]] | None) -> str:
    if not matrix:
        return "brak danych"
    (tn, fp), (fn, tp) = matrix
    return f"TN={tn:,}, FP={fp:,} / FN={fn:,}, TP={tp:,}"


def _render_confusion_matrix(matrix: list[list[int]]) -> None:
    (tn, fp), (fn, tp) = matrix
    total = tn + fp + fn + tp
    st.caption(
        f"Macierz pomyłek [0: normalne / brak alertu, 1: anomalia / alert] · "
        f"Próba: {total:,} · TN: {tn:,} · FP: {fp:,} · FN: {fn:,} · TP: {tp:,}"
    )
    st.dataframe([
        {
            "Klasa rzeczywista": "0 — Normalne / brak alertu",
            "Przewidziano 0 (normalne)": f"{tn:,} (TN)",
            "Przewidziano 1 (anomalia)": f"{fp:,} (FP)",
        },
        {
            "Klasa rzeczywista": "1 — Anomalia / alert",
            "Przewidziano 0 (normalne)": f"{fn:,} (FN)",
            "Przewidziano 1 (anomalia)": f"{tp:,} (TP)",
        },
    ], hide_index=True, width="stretch")


def _trace_rows(upload) -> tuple[list[str], list[list[float]], list[str]]:
    if upload is None:
        raise ValueError("Wybierz plik CSV TraceBench.")
    if upload.size > MAX_TRACE_CSV_BYTES:
        raise ValueError("Dla predykcji TraceBench wybierz plik CSV do 10 MB.")
    try:
        text = upload.getvalue().decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise ValueError("CSV TraceBench musi być zapisany w kodowaniu UTF-8.") from error
    reader = csv.reader(io.StringIO(text))
    header = next(reader, None)
    if not header or header[0] != "TaskID" or len(header) < 2:
        raise ValueError("CSV musi zawierać nagłówek TaskID oraz kolumny zdarzeń TraceBench.")
    rows = []
    item_ids = []
    for row in reader:
        if len(row) != len(header):
            raise ValueError("Wiersz CSV ma inną liczbę kolumn niż nagłówek TraceBench.")
        values = []
        for name, raw in zip(header[1:], row[1:]):
            try:
                values.append(float(raw) if raw.strip() else 0.0)
            except ValueError as error:
                raise ValueError(f"Niepoprawna wartość liczbowa w kolumnie {name}.") from error
        rows.append(values)
        item_ids.append(row[0])
        if len(rows) > MAX_TRACE_ROWS:
            raise ValueError(f"Wybierz najwyżej {MAX_TRACE_ROWS} wierszy danych TraceBench.")
    if not rows:
        raise ValueError("CSV nie zawiera wierszy z licznikami zdarzeń.")
    return header[1:], rows, item_ids


def _show_model_metrics(model: dict) -> None:
    metrics = model.get("metrics")
    if model["training_type"] == "unsupervised":
        st.info("Model nienadzorowany nie uczy się z etykiet. Precision, Recall i F1 wymagają odpowiednio oznaczonych danych testowych i odnoszą się do konkretnego zadania.")
        if metrics:
            rate = metrics.get("training_sample_outlier_rate")
            count = metrics.get("training_sample_rows")
            if rate is not None and count is not None:
                st.caption(f"Próbka treningowa: {count:,} linii; odstających w próbce oznaczono {rate:.2%}. To nie jest miara skuteczności.")
        return
    if metrics:
        cols = st.columns(5)
        for column, label, key in zip(
            cols, ("Precision", "Recall", "F1", "ROC AUC", "AP"),
            ("precision", "recall", "f1", "roc_auc", "average_precision"),
        ):
            column.metric(label, _metric_text(metrics, key))
        matrix = _confusion_matrix(metrics)
        if matrix:
            _render_confusion_matrix(matrix)
        if metrics.get("note"):
            st.caption(metrics["note"])


def _is_tfidf_model(model_id: str, title: str = "") -> bool:
    combined = f"{model_id} {title}".casefold()
    return "tfidf" in combined or "tf-idf" in combined


def _render_tfidf_comparison(models: list[dict]) -> None:
    grouped: dict[tuple, list[dict]] = defaultdict(list)
    for model in models:
        if model["training_type"] != "supervised" or not isinstance(model.get("metrics"), dict):
            continue
        metrics = model["metrics"]
        f1 = _metric_value(metrics, "f1")
        if f1 is None:
            continue
        split_key = (
            model["dataset"],
            metrics.get("n_train"),
            metrics.get("n_test"),
            str(metrics.get("split", "")),
        )
        grouped[split_key].append(model)

    comparison_blocks = []
    for (dataset, n_train, n_test, split_name), group in grouped.items():
        if len(group) < 2:
            continue
        tfidf_candidates = [m for m in group if _is_tfidf_model(m["model_id"], m["title"])]
        if not tfidf_candidates:
            continue
        baseline = next(
            (m for m in tfidf_candidates if "logreg" in m["model_id"].casefold()),
            tfidf_candidates[0],
        )
        base_metrics = baseline["metrics"]
        base_p = _metric_value(base_metrics, "precision")
        base_r = _metric_value(base_metrics, "recall")
        base_f1 = _metric_value(base_metrics, "f1")
        ordered = [baseline, *sorted(
            (m for m in group if m["model_id"] != baseline["model_id"]),
            key=lambda item: _metric_value(item["metrics"], "f1") or 0.0,
            reverse=True,
        )]
        rows = []
        for item in ordered:
            item_metrics = item["metrics"]
            is_base = item["model_id"] == baseline["model_id"]
            p = _metric_value(item_metrics, "precision")
            r = _metric_value(item_metrics, "recall")
            f1 = _metric_value(item_metrics, "f1")
            rows.append({
                "Model": f"{item['title']} (bazowy TF-IDF)" if is_base else item["title"],
                "Precision": _metric_text(item_metrics, "precision"),
                "Recall": _metric_text(item_metrics, "recall"),
                "F1-score": _metric_text(item_metrics, "f1"),
                "Δ Precision vs TF-IDF": _delta_text(p, base_p, is_baseline=is_base),
                "Δ Recall vs TF-IDF": _delta_text(r, base_r, is_baseline=is_base),
                "Δ F1 vs TF-IDF": _delta_text(f1, base_f1, is_baseline=is_base),
                "Macierz pomyłek [TN, FP / FN, TP]": _matrix_summary(_confusion_matrix(item_metrics)),
            })
        details = [part for part in (
            split_name or None,
            f"trening: {n_train:,}" if isinstance(n_train, int) else None,
            f"test: {n_test:,}" if isinstance(n_test, int) else None,
        ) if part]
        comparison_blocks.append((dataset, " · ".join(details), rows))

    for model in models:
        metrics = model.get("metrics")
        candidates = metrics.get("validation_candidates") if isinstance(metrics, dict) else None
        if not isinstance(candidates, list) or len(candidates) < 2:
            continue
        tfidf_cand = next((c for c in candidates if isinstance(c, dict) and _is_tfidf_model(str(c.get("model", "")))), None)
        if not tfidf_cand or not isinstance(tfidf_cand.get("selected_threshold"), dict):
            continue
        base_m = tfidf_cand["selected_threshold"]
        base_p, base_r, base_f1 = _metric_value(base_m, "precision"), _metric_value(base_m, "recall"), _metric_value(base_m, "f1")
        ordered_cands = [tfidf_cand, *[c for c in candidates if c is not tfidf_cand and isinstance(c, dict)]]
        rows = []
        for cand in ordered_cands:
            cand_m = cand.get("selected_threshold")
            if not isinstance(cand_m, dict):
                continue
            is_base = cand is tfidf_cand
            name = str(cand.get("model", "model"))
            p, r, f1 = _metric_value(cand_m, "precision"), _metric_value(cand_m, "recall"), _metric_value(cand_m, "f1")
            rows.append({
                "Model": f"{name} (bazowy TF-IDF)" if is_base else name,
                "Precision": _metric_text(cand_m, "precision"),
                "Recall": _metric_text(cand_m, "recall"),
                "F1-score": _metric_text(cand_m, "f1"),
                "Δ Precision vs TF-IDF": _delta_text(p, base_p, is_baseline=is_base),
                "Δ Recall vs TF-IDF": _delta_text(r, base_r, is_baseline=is_base),
                "Δ F1 vs TF-IDF": _delta_text(f1, base_f1, is_baseline=is_base),
                "Macierz pomyłek [TN, FP / FN, TP]": _matrix_summary(_confusion_matrix(cand_m)),
            })
        if len(rows) >= 2:
            n_val = base_m.get("n")
            subtitle = f"Loghub 2.0 — walidacja rozłącznych bloków ({n_val:,} próbek)" if isinstance(n_val, int) else "walidacja kandydatów"
            comparison_blocks.append((model["dataset"], subtitle, rows))

    if not comparison_blocks:
        return
    st.subheader("Porównanie z rozwiązaniem bazowym TF-IDF")
    st.caption(
        "Zestawienie miar Precision, Recall i F1-score oraz macierzy pomyłek względem modelu bazowego TF-IDF "
        "na tym samym zbiorze i podziale danych."
    )
    for dataset, subtitle, rows in comparison_blocks:
        st.markdown(f"**{dataset}**" + (f" · {subtitle}" if subtitle else ""))
        st.dataframe(rows, hide_index=True, width="stretch")


def _render_evaluation_experiments(evaluation: EvaluationResults | None) -> None:
    if not evaluation or not evaluation.experiments:
        return
    st.subheader("Wyniki eksperymentów porównawczych")
    if any(exp.data_source == "synthetic" for exp in evaluation.experiments):
        st.warning(
            "Część eksperymentów oznaczono jako dane syntetyczne (synthetic) — "
            "nie zastępują oceny na publicznych zbiorach Loghub."
        )
    baselines: dict[tuple, float] = {}
    for exp in evaluation.experiments:
        target = exp.test or exp.validation
        if target and _is_tfidf_model(exp.model):
            key = (exp.dataset, exp.split.train, exp.split.val, exp.split.test)
            baselines.setdefault(key, target.f1)
    rows = []
    for exp in evaluation.experiments:
        section_name = "test" if exp.test is not None else "walidacja"
        target = exp.test or exp.validation
        if target is None:
            continue
        key = (exp.dataset, exp.split.train, exp.split.val, exp.split.test)
        base_f1 = baselines.get(key)
        is_base = _is_tfidf_model(exp.model) and base_f1 == target.f1
        rows.append({
            "Model": f"{exp.model} (bazowy TF-IDF)" if is_base else exp.model,
            "Zbiór": exp.dataset,
            "Źródło danych": exp.data_source,
            "Ocena": f"{section_name} (n={target.n:,})",
            "Precision": f"{target.precision:.2%}",
            "Recall": f"{target.recall:.2%}",
            "F1-score": f"{target.f1:.2%}",
            "Δ F1 vs TF-IDF": _delta_text(target.f1, base_f1, is_baseline=is_base),
            "Macierz pomyłek [TN, FP / FN, TP]": _matrix_summary(target.confusion_matrix),
        })
    if rows:
        st.dataframe(rows, hide_index=True, width="stretch")
    for exp in evaluation.experiments:
        target = exp.test or exp.validation
        if target is not None:
            st.markdown(f"**Eksperyment: `{exp.model}`** · Zbiór: {exp.dataset} · Data: {exp.date.isoformat()}")
            _render_confusion_matrix(target.confusion_matrix)


def render_model_catalog() -> None:
    evaluation = None
    evaluation_error = None
    try:
        with api_client.ReportsApi(os.getenv("API_URL", "http://127.0.0.1:8000")) as api:
            catalog = api.models()
            try:
                evaluation = api.evaluation()
            except ReportsApiError as error:
                evaluation_error = str(error)
    except ReportsApiError as error:
        st.error(str(error))
        return
    available = [model for model in catalog.models if model.available]
    if not available:
        st.error("API nie znalazło artefaktów w katalogu models/.")
        return
    available_dicts = [model.model_dump() for model in available]
    _render_tfidf_comparison(available_dicts)
    if evaluation_error:
        st.warning(evaluation_error)
    else:
        _render_evaluation_experiments(evaluation)
    st.subheader("Modele dostępne w projekcie")
    st.caption("Katalog modeli z wymaganym formatem wejścia, metrykami oraz macierzą pomyłek.")
    st.caption(f"Liczba dostępnych modeli: {len(available)}.")
    for model_data in available_dicts:
        st.markdown(f"**{model_data['title']}** · `{model_data['model_id']}` · {model_data['dataset']}")
        st.caption(f"{model_data['note']} Wejście: {model_data['input_type']}.")
        _show_model_metrics(model_data)
