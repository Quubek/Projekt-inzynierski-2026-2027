"""Dobór źródła i modelu, potwierdzenie oraz reset nieaktualnego wyboru."""

import json
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import streamlit
from fastapi.testclient import TestClient
from streamlit.testing.v1 import AppTest

from log_analyzer.api.main import app
from log_analyzer.contracts import ModelCatalogResponse, ModelDetectionResponse, ModelPredictionRequest
from log_analyzer.dashboard import api_client
from log_analyzer.detection.model_choices import choice_metadata
from log_analyzer.detection.model_registry import MODEL_SPECS, list_models
from test_analysis_dashboard import sample


APP = Path(__file__).resolve().parents[1] / "src/log_analyzer/dashboard/app.py"


@pytest.fixture
def picker(monkeypatch, model_artifacts):
    client = MagicMock()
    client.__enter__.return_value = client
    client.models.return_value = ModelCatalogResponse(models=list_models())
    client.detect_model.return_value = ModelDetectionResponse(
        model_id="hdfs_v1_count_logreg", title="HDFS_v1", confidence="medium",
        reason="Wykryto identyfikatory BlockID.", input_type="hdfs_event_sequences",
    )
    monkeypatch.setattr(api_client, "ReportsApi", lambda url: client)
    page = AppTest.from_file(str(APP), default_timeout=15)
    page.query_params["view"] = "analysis"
    page.run()
    return page.button(key="mode_text").click().run(), client


def test_source_format_groups_are_shared_by_catalog(model_artifacts):
    response = TestClient(app).get("/api/v1/models")
    assert response.status_code == 200
    models = response.json()["models"]
    assert len(models) == len(MODEL_SPECS)
    for model in models:
        assert all(model[key] == value for key, value in choice_metadata(model).items())
    hdfs = [item for item in models if item["source_id"] == "hdfs"]
    assert {item["input_format"] for item in hdfs} == {"hdfs_v1_logs", "hdfs_v2_logs", "hdfs_tracebench_csv"}
    assert {item["input_format"] for item in models if item["source_id"] == "thunderbird"} == {"thunderbird_logs"}
    assert next(item for item in models if item["model_id"] == "windows_outlier")["source_description"].endswith("EVTX ani surowego XML.")


def test_cascade_resets_incompatible_model_and_changes_input(picker):
    page, client = picker
    assert page.selectbox(key="analysis_source_id").value == "auto"
    assert not any(item.key == "analysis_model_id" for item in page.selectbox)
    page.selectbox(key="analysis_source_id").set_value("hdfs").run()
    assert page.selectbox(key="analysis_input_format").value == "hdfs_v1_logs"
    assert page.selectbox(key="analysis_model_id").value == "hdfs_v1_count_logreg"
    assert len(page.selectbox(key="analysis_model_id").options) == 4
    page.selectbox(key="analysis_model_id").set_value("hdfs_v1_tfidf_linearsvc").run()
    page.selectbox(key="analysis_input_format").set_value("hdfs_tracebench_csv").run()
    assert page.selectbox(key="analysis_model_id").value == "hdfs_v3_tracebench_linearsvc"
    assert not page.text_area and page.get("file_uploader")
    page.selectbox(key="analysis_input_format").set_value("hdfs_v1_logs").run()
    assert page.selectbox(key="analysis_model_id").value == "hdfs_v1_count_logreg"
    assert page.text_area and not page.get("file_uploader")
    page.selectbox(key="analysis_source_id").set_value("ssh").run()
    assert page.selectbox(key="analysis_model_id").value == "ssh_outlier"
    assert page.selectbox(key="analysis_model_id").disabled
    assert not any(item.key == "analysis_input_format" for item in page.selectbox)
    assert not page.exception
    client.analyze.assert_not_called()
    client.analyze_model.assert_not_called()


def test_selection_change_invalidates_pending_confirmation(picker):
    page, client = picker
    page.text_area(key="analysis_text").set_value("\n".join(sample("hdfs")["logs"]))
    page.button(key="submit_analysis").click().run()
    assert page.button(key="confirm_analysis")
    assert any("HDFS" in item.value and "Format wejścia" in item.value and "Model:" in item.value for item in page.info)
    assert any("nie zostały jeszcze przesłane" in item.value for item in page.caption)
    page.selectbox(key="analysis_source_id").set_value("ssh").run()
    assert not any(item.key == "confirm_analysis" for item in page.button)
    page.text_area(key="analysis_text").set_value("\n".join(sample("ssh")["logs"]))
    page.button(key="submit_analysis").click().run()
    assert page.session_state["pending_analysis"]["request"]["model_id"] == "ssh_outlier"
    page.selectbox(key="analysis_source_id").set_value("hdfs").run()
    page.button(key="submit_analysis").click().run()
    page.selectbox(key="analysis_model_id").set_value("hdfs_v1_tfidf_logreg").run()
    assert not any(item.key == "confirm_analysis" for item in page.button)
    assert not page.exception
    client.analyze.assert_not_called()
    client.analyze_model.assert_not_called()


def test_automatic_proposal_can_be_edited_and_unknown_source_needs_manual_choice(picker):
    page, client = picker
    page.text_area(key="analysis_text").set_value("\n".join(sample("hdfs")["logs"]))
    page.button(key="submit_analysis").click().run()
    page.button(key="edit_detected_model").click().run()
    assert page.selectbox(key="analysis_source_id").value == "hdfs"
    assert page.selectbox(key="analysis_model_id").value == "hdfs_v1_count_logreg"
    assert not any(item.key == "confirm_analysis" for item in page.button)
    page.selectbox(key="analysis_source_id").set_value("auto").run()
    client.detect_model.return_value = ModelDetectionResponse(confidence="unknown", reason="Wybierz źródło ręcznie.")
    page.button(key="submit_analysis").click().run()
    assert page.error and not page.exception
    assert not any(item.key == "confirm_analysis" for item in page.button)
    client.analyze.assert_not_called()
    client.analyze_model.assert_not_called()


def test_source_format_model_persist_after_navigation(picker):
    page, _ = picker
    page.selectbox(key="analysis_source_id").set_value("hdfs").run()
    page.selectbox(key="analysis_input_format").set_value("hdfs_v2_logs").run()
    page.button(key="back_to_home").click().run()
    page.run()
    page.button(key="tile_analysis").click().run()
    assert not page.exception
    assert page.selectbox(key="analysis_source_id").value == "hdfs"
    assert page.selectbox(key="analysis_input_format").value == "hdfs_v2_logs"
    assert page.selectbox(key="analysis_model_id").value == "hdfs_v2_outlier"


def test_trace_csv_is_prepared_without_running_prediction(picker, monkeypatch):
    page, client = picker
    page.selectbox(key="analysis_source_id").set_value("hdfs").run()
    page.selectbox(key="analysis_input_format").set_value("hdfs_tracebench_csv").run()
    upload = SimpleNamespace(size=19, getvalue=lambda: b"TaskID,E1\ntask-1,2\n")
    monkeypatch.setattr(streamlit, "file_uploader", lambda *args, **kwargs: upload)
    page.run()
    page.button(key="submit_analysis").click().run()
    assert not page.exception and not page.error
    pending = page.session_state["pending_analysis"]
    request = ModelPredictionRequest.model_validate(pending["request"])
    assert request.model_id == "hdfs_v3_tracebench_linearsvc"
    assert request.item_ids == ["task-1"] and request.feature_rows == [[2.0]]
    assert page.button(key="confirm_analysis")
    client.analyze_model.assert_not_called()


def test_missing_artifact_is_not_shown_in_source_picker(picker):
    page, client = picker
    for model in client.models.return_value.models:
        if model.source_id == "windows":
            model.available = False
    page.run()
    assert "Windows" not in page.selectbox(key="analysis_source_id").options


def test_missing_preferred_artifact_uses_available_compatible_model(picker):
    page, client = picker
    for model in client.models.return_value.models:
        if model.model_id in {"hdfs_v1_count_logreg", "hdfs_v3_tracebench_linearsvc"}:
            model.available = False
    page.run()
    page.selectbox(key="analysis_source_id").set_value("hdfs").run()
    assert page.selectbox(key="analysis_model_id").value == "hdfs_v1_tfidf_logreg"
    page.selectbox(key="analysis_input_format").set_value("hdfs_tracebench_csv").run()
    assert page.selectbox(key="analysis_model_id").value == "hdfs_v3_tracebench_logreg"
    assert not page.exception and not page.error


def test_import_picker_javascript(model_artifacts):
    node = shutil.which("node")
    if node is None:
        pytest.skip("Opcjonalne testy formularza JS wymagają Node.js.")
    page = TestClient(app).get("/import").text
    runner = Path(__file__).with_name("js") / "import_model_picker.cjs"
    result = subprocess.run([node, str(runner)], input=json.dumps({"html": page, "models": list_models()}),
                            capture_output=True, text=True, encoding="utf-8", timeout=20)
    assert result.returncode == 0, result.stdout + result.stderr
