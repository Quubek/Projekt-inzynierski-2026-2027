"""Model catalog and prediction-result presentation for the dashboard."""

import csv
import io
import os

import streamlit as st
from log_analyzer.dashboard import api_client
from log_analyzer.dashboard.api_client import ReportsApiError


MAX_TRACE_CSV_BYTES = 10 * 1024 * 1024
MAX_TRACE_ROWS = 100


def _metric_text(metrics: dict | None, key: str) -> str:
    if not metrics:
        return "brak danych"
    value = metrics.get(key)
    if value is None:
        for section in ("test", "test_candidate"):
            if isinstance(metrics.get(section), dict):
                value = metrics[section].get(key)
                if value is not None:
                    break
    return f"{value:.2%}" if isinstance(value, (int, float)) else "brak danych"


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
        if metrics.get("note"):
            st.caption(metrics["note"])


def render_model_catalog() -> None:
    st.divider()
    st.subheader("Modele dostępne w projekcie")
    st.caption("Katalog modeli z wymaganym formatem wejścia i zapisanymi metrykami treningowymi.")
    try:
        with api_client.ReportsApi(os.getenv("API_URL", "http://127.0.0.1:8000")) as api:
            catalog = api.models()
    except ReportsApiError as error:
        st.error(str(error))
        return
    available = [model for model in catalog.models if model.available]
    if not available:
        st.error("API nie znalazło artefaktów w katalogu models/.")
        return
    st.caption(f"Liczba dostępnych modeli: {len(available)}.")
    rows = []
    for model in available:
        metrics = model.metrics or {}
        rows.append({
            "Model": model.title, "Zbiór": model.dataset, "Zadanie": model.task,
            "Wejście": model.input_type,
            "Uczenie": "nienadzorowane" if model.training_type == "unsupervised" else "nadzorowane",
            "Precision": _metric_text(metrics, "precision"), "Recall": _metric_text(metrics, "recall"),
            "F1": _metric_text(metrics, "f1"),
        })
    st.dataframe(rows, hide_index=True, width="stretch")
    with st.expander("Opis modeli i ograniczenia"):
        for model in available:
            st.markdown(f"**{model.title}** · `{model.model_id}` · {model.dataset}")
            st.caption(f"{model.note} Wejście: {model.input_type}.")
            _show_model_metrics(model.model_dump())
