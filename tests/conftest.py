"""Testy nigdy nie zapisują analiz ani raportów do bazy użytkownika."""

import re
from pathlib import Path

import pytest

from log_analyzer.storage import sqlite_repo

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def captured_tables(monkeypatch):
    """Most testowy dla komponentów HTML; zachowuje ich dane i kliknięcia."""
    import streamlit as st
    from log_analyzer.dashboard import report_table, findings

    captured = {"reports": [], "findings": []}

    def report_rows(*, rows, key, on_change):
        captured["reports"] = rows
        def select(report_id):
            st.session_state[key] = report_id
            on_change()
        for row in rows:
            st.button(row["values"][3], key=f"history_row_{row['id']}",
                      on_click=select, args=(row["id"],))

    def finding_rows(*, rows, expanded_id, details, key, on_change, **kwargs):
        captured["findings"] = rows
        def select(finding_id):
            st.session_state[key] = {"action": "open_details", "id": finding_id}
            on_change()
        for row in rows:
            st.button(row["values"][1], key=f"finding_details_{row['id']}",
                      on_click=select, args=(row["id"],))

    monkeypatch.setattr(report_table, "_report_table", report_rows)
    monkeypatch.setattr(findings, "_finding_table", finding_rows)
    return captured


@pytest.fixture(autouse=True)
def isolated_database(tmp_path, monkeypatch):
    monkeypatch.setattr(sqlite_repo, "SCIEZKA_BAZY", tmp_path / "test.sqlite3")
    # Domyślnie brak artefaktów modeli; testy modeli wskazują katalog jawnie.
    empty_models = tmp_path / "no-models"
    empty_models.mkdir()
    monkeypatch.setenv("MODEL_DIR", str(empty_models))
    monkeypatch.setenv("MODEL_METRICS_DIR", str(empty_models))


@pytest.fixture
def repo_models(monkeypatch):
    monkeypatch.setenv("MODEL_DIR", str(ROOT / "models"))
    monkeypatch.setenv("MODEL_METRICS_DIR", str(ROOT / "reports/model_metrics"))


@pytest.fixture
def model_artifacts(tmp_path, monkeypatch):
    """Katalog z pustymi artefaktami: API raportuje modele jako dostępne, ale nie da się ich wczytać."""
    from log_analyzer.detection.model_registry import MODEL_SPECS

    models = tmp_path / "fake-models"
    models.mkdir()
    for spec in MODEL_SPECS:
        (models / spec["artifact"]).write_bytes(b"")
    monkeypatch.setenv("MODEL_DIR", str(models))
    return models


@pytest.fixture
def fake_models(model_artifacts, monkeypatch):
    """Deterministyczny predyktor HDFS zamiast wczytywania prawdziwych modeli."""
    from log_analyzer import pipeline
    from log_analyzer.contracts import ModelPredictionItem, ModelPredictionResponse

    def predict(request):
        blocks: dict[str, list[str]] = {}
        for raw in request.logs or []:
            match = re.search(r"blk_-?\d+", raw)
            if match:
                blocks.setdefault(match.group(0), []).append(raw)
        items = [
            ModelPredictionItem(
                item_id=block, score_type="probability", event_count=len(lines),
                label="anomaly" if any("anomalous" in raw for raw in lines) else "normal",
                score=0.9 if any("anomalous" in raw for raw in lines) else 0.1,
            ) for block, lines in blocks.items()
        ]
        return ModelPredictionResponse(
            model_id=request.model_id, title="Model testowy", dataset="HDFS_v1", task="test",
            training_type="supervised", detection_status="completed", input_count=len(request.logs or []),
            predicted_count=len(items), anomaly_count=sum(item.label == "anomaly" for item in items),
            predictions=items, note="Deterministyczny model testowy.",
        )

    monkeypatch.setattr(pipeline, "predict_with_model", predict)
    return model_artifacts
