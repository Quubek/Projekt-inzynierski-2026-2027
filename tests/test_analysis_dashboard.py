import json
from pathlib import Path
from unittest.mock import MagicMock

import httpx
import pytest
from fastapi.testclient import TestClient
from streamlit.testing.v1 import AppTest

from log_analyzer.api.main import app as api_app
from log_analyzer.contracts import MAX_LOG_LINES, AnalyzeRequest, ModelCatalogResponse, ModelDetectionResponse
from log_analyzer.dashboard import api_client
from log_analyzer.dashboard.analysis import MAX_INPUT_BYTES, prepare_request
from log_analyzer.dashboard.api_client import ReportsApi, ReportsApiError
from log_analyzer.pipeline import analyze


ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "src/log_analyzer/dashboard/app.py"


def sample(log_format="ssh"):
    return json.loads((ROOT / f"data/samples/{log_format}_request.json").read_text(encoding="utf-8"))


def test_group_presentation_distinguishes_alerts_and_legacy_results():
    from log_analyzer.contracts import EventGroup
    from log_analyzer.dashboard.presentation import ml_group_text

    group = EventGroup(group_id="1", event_ids=["e1"], ml_prediction="anomaly",
                       ml_label="alert", ml_score_type="probability", ml_score=0.8)
    assert ml_group_text(group).startswith("Alert modelu")
    group.ml_prediction, group.ml_label = "normal", "no_alert"
    assert ml_group_text(group).startswith("Brak alertu modelu")
    group.ml_prediction, group.ml_label = "anomaly", None
    assert ml_group_text(group).startswith("Wskazanie modelu")


@pytest.mark.parametrize("log_format", ["ssh", "hdfs"])
def test_dashboard_client_uses_existing_analysis_endpoint(log_format):
    backend = TestClient(api_app)

    def respond(request):
        assert request.method == "POST" and request.url.path == "/api/v1/analyze"
        response = backend.post(request.url.path, json=json.loads(request.content))
        return httpx.Response(response.status_code, json=response.json())

    payload = sample(log_format)
    request = prepare_request("\n".join(payload["logs"]), log_format)
    with ReportsApi("http://testserver", transport=httpx.MockTransport(respond)) as client:
        result = client.analyze(request)
    assert len(result.events) == len(payload["logs"])
    assert result.events[0].raw == payload["logs"][0]
    assert result.detection_status == "not_configured"
    assert result.reporting_status == "not_run"


@pytest.mark.parametrize("text,log_format,message", [
    (" \n\n", "ssh", "Wklej logi"),
    ("x\n" * (MAX_LOG_LINES + 1), "ssh", str(MAX_LOG_LINES)),
    ("x" * 10001, "ssh", "10 000"),
    ("x", "unsupported", "format"),
    ("x" * (MAX_INPUT_BYTES + 1), "ssh", "2 MB"),
])
def test_input_validation(text, log_format, message):
    with pytest.raises(ValueError, match=message):
        prepare_request(text, log_format)


def test_utf8_bom_blank_lines_and_source_content():
    original = sample()["logs"][0]
    text = "\ufeff\n" + original + "\n\n"
    request = prepare_request(text, "ssh")
    assert request.logs == [original]


def test_upload_limit_is_shared_with_api_and_accepts_two_thousand_lines():
    line = sample("hdfs")["logs"][0]
    for count in (2000, MAX_LOG_LINES):
        request = prepare_request("\n".join([line] * count), "hdfs")
        assert len(request.logs) == count
    with pytest.raises(ValueError):
        AnalyzeRequest(logs=[line] * (MAX_LOG_LINES + 1), log_format="hdfs")


def test_backend_parser_error_is_shown_to_user():
    backend = TestClient(api_app)

    def respond(request):
        response = backend.post(request.url.path, json=json.loads(request.content))
        return httpx.Response(response.status_code, json=response.json())

    with ReportsApi("http://testserver", transport=httpx.MockTransport(respond)) as client:
        with pytest.raises(ReportsApiError, match="Wpis 1"):
            client.analyze(prepare_request("not an SSH log", "ssh"))


def mock_analysis_api(monkeypatch):
    client = MagicMock()
    client.__enter__.return_value = client
    client.models.return_value = ModelCatalogResponse(models=[{
        "model_id": "ssh_outlier", "title": "SSH · Isolation Forest", "dataset": "SSH",
        "task": "nienadzorowane wykrywanie odstających linii", "input_type": "raw_line",
        "training_type": "unsupervised", "note": "Test.", "available": True,
    }])
    client.detect_model.return_value = ModelDetectionResponse(
        model_id="ssh_outlier", title="SSH · Isolation Forest", confidence="high",
        reason="Rozpoznano wpisy SSH.", input_type="raw_line",
    )
    client.analyze.return_value = analyze(AnalyzeRequest.model_validate(sample()))
    monkeypatch.setattr(api_client, "ReportsApi", lambda url: client)
    return client


def analysis_page(*, select_text=True):
    page = AppTest.from_file(str(APP), default_timeout=15)
    page.query_params["view"] = "analysis"
    page.run(timeout=15)
    if select_text:
        page.button(key="mode_text").click().run(timeout=15)
    return page


def test_analysis_hides_forms_by_default_until_mode_button_clicked(monkeypatch):
    client = mock_analysis_api(monkeypatch)
    page = analysis_page(select_text=False)
    assert not page.exception
    assert page.button(key="mode_text").label == "Analiza z tekstu"
    assert page.button(key="mode_file").label == "Analiza z pliku"
    assert not page.text_area
    assert not page.selectbox
    assert not page.get("component_instance")
    assert not any(button.key == "submit_analysis" for button in page.button)
    client.models.assert_not_called()
    page.button(key="mode_text").click().run()
    assert not page.exception and page.text_area(key="analysis_text")
    assert not page.get("file_uploader")
    assert not page.expander
    page.button(key="mode_file").click().run()
    assert not page.exception and not page.text_area and page.get("component_instance")


def test_analysis_form_sends_logs_and_shows_parsing_only(monkeypatch):
    client = mock_analysis_api(monkeypatch)
    page = analysis_page()
    assert not page.exception
    client.analyze.assert_not_called()
    page.text_area(key="analysis_text").set_value("\n".join(sample()["logs"]))
    page.button(key="submit_analysis").click().run()
    assert not page.exception
    client.analyze.assert_not_called()
    page.button(key="confirm_analysis").click().run()
    assert not page.exception
    assert client.analyze.call_args.args[0].logs == sample()["logs"]
    assert client.analyze.call_args.args[0].model_id == "ssh_outlier"
    assert len(page.dataframe) == 3
    assert any("nie rozstrzyga" in item.value for item in page.info)
    link = page.get("link_button")[0].proto
    assert link.url == f"http://localhost:8000/results/{client.analyze.return_value.analysis_id}"
    assert not page.get("download_button")
    client.report.assert_not_called()
    page.button(key="back_to_home").click().run()
    page.button(key="tile_analysis").click().run()
    assert not page.exception and len(page.dataframe) == 3
    assert client.analyze.call_count == 1


def test_dashboard_hides_mixed_option_and_resets_previous_selection(monkeypatch):
    client = mock_analysis_api(monkeypatch)
    page = AppTest.from_file(str(APP), default_timeout=15)
    page.query_params["view"] = "analysis"
    page.session_state["analysis_model_id"] = "mixed"
    page.session_state["pending_analysis"] = {"kind": "mixed", "fingerprint": "old"}
    page.run(timeout=15)
    page.button(key="mode_text").click().run(timeout=15)
    assert not page.exception
    assert page.session_state["analysis_model_id"] == "auto"
    assert page.selectbox(key="analysis_source_id").value == "auto"
    assert not any(item.key == "analysis_model_id" for item in page.selectbox)
    assert all(button.key != "confirm_analysis" for button in page.button)
    client.analyze_mixed.assert_not_called()


def test_empty_input_never_calls_api(monkeypatch):
    client = mock_analysis_api(monkeypatch)
    page = analysis_page()
    page.button(key="submit_analysis").click().run()
    assert not page.exception
    assert "Wklej logi" in page.error[0].value
    assert not page.dataframe
    client.analyze.assert_not_called()


def test_thunderbird_auto_selection_explains_manual_choice_without_analysis(monkeypatch):
    client = mock_analysis_api(monkeypatch)
    client.detect_model.return_value = ModelDetectionResponse(
        model_id=None, title=None, confidence="unknown",
        reason="Rozpoznano Thunderbird. Wybierz model ręcznie.", input_type=None,
    )
    page = analysis_page()
    page.text_area(key="analysis_text").set_value(
        "- 1131566461 2005.11.09 dn228 Nov 9 12:01:01 dn228/dn228 crond: session closed"
    )
    page.button(key="submit_analysis").click().run()
    assert not page.exception
    assert any("Thunderbird" in item.value and "ręcznie" in item.value for item in page.error)
    assert all(item.key != "confirm_analysis" for item in page.button)
    client.analyze.assert_not_called()


def test_failed_new_request_clears_old_result(monkeypatch):
    client = mock_analysis_api(monkeypatch)
    page = analysis_page()
    page.text_area(key="analysis_text").set_value("\n".join(sample()["logs"]))
    page.button(key="submit_analysis").click().run()
    page.button(key="confirm_analysis").click().run()
    assert page.dataframe
    client.analyze.side_effect = ReportsApiError("Nie można połączyć się z API.")
    page.button(key="new_analysis").click().run()
    assert not page.text_area
    page.button(key="mode_text").click().run()
    page.button(key="submit_analysis").click().run()
    page.button(key="confirm_analysis").click().run()
    assert not page.exception
    assert "połączyć" in page.error[0].value
    assert not page.dataframe


def test_file_mode_uploads_directly_to_public_api_and_opens_in_same_tab(monkeypatch):
    from log_analyzer.dashboard import file_import as file_import_component

    client = mock_analysis_api(monkeypatch)
    result = client.analyze.return_value
    client.analysis.return_value = result
    monkeypatch.setenv("API_PUBLIC_URL", "http://localhost:8000")
    page = analysis_page(select_text=False)
    page.button(key="mode_file").click().run()
    assert not page.exception
    component = page.get("component_instance")[0].proto
    assert json.loads(component.json_args)["url"] == "http://localhost:8000/import"
    assert not page.get("file_uploader")
    client.analyze.assert_not_called()

    def fake_render(*, url, key, on_change):
        import streamlit
        def finish():
            streamlit.session_state[key] = {"analysis_id": result.analysis_id, "sequence": 1}
            on_change()
        streamlit.button("Zakończ import", key="finish_file_import", on_click=finish)

    monkeypatch.setattr(file_import_component, "_file_import", fake_render)
    page.run()
    page.button(key="finish_file_import").click().run()
    assert not page.exception
    assert page.query_params["view"] == "analysis"
    assert page.query_params["analysis_id"] == result.analysis_id
    assert len(page.dataframe[0].value) == len(result.events)


def test_saved_file_analysis_opens_from_link_once_and_new_input_replaces_it(monkeypatch):
    client = mock_analysis_api(monkeypatch)
    result = client.analyze.return_value
    client.analysis.return_value = result
    page = AppTest.from_file(str(APP), default_timeout=15)
    page.query_params.update(view="analysis", analysis_id=result.analysis_id)
    page.run()
    assert not page.exception and len(page.dataframe[0].value) == len(result.events)
    client.analysis.assert_called_once_with(result.analysis_id)
    page.run()
    client.analysis.assert_called_once()
    page.button(key="new_analysis").click().run()
    page.button(key="mode_text").click().run()
    page.text_area(key="analysis_text").set_value("\n".join(sample()["logs"]))
    page.button(key="submit_analysis").click().run()
    page.button(key="confirm_analysis").click().run()
    assert not page.exception and page.query_params["analysis_id"] == result.analysis_id
    client.analyze.assert_called_once()


def test_invalid_import_link_does_not_call_api_or_show_old_result(monkeypatch):
    client = mock_analysis_api(monkeypatch)
    page = AppTest.from_file(str(APP), default_timeout=15)
    page.query_params.update(view="analysis", analysis_id="invalid")
    page.session_state["analysis_result"] = client.analyze.return_value.model_dump(mode="json")
    page.run()
    assert not page.exception and not page.dataframe and page.error
    client.analysis.assert_not_called()


def test_legacy_isolation_forest_result_requires_reanalysis(monkeypatch):
    client = mock_analysis_api(monkeypatch)
    result = client.analyze.return_value
    result.groups[0].model_version = "ssh_outlier"
    result.groups[0].ml_score_type = "estimated_probability_from_margin"
    result.groups[0].ml_prediction = "anomaly"
    client.analysis.return_value = result
    page = AppTest.from_file(str(APP), default_timeout=15)
    page.query_params.update(view="analysis", analysis_id=result.analysis_id)
    page.run()
    assert not page.exception
    assert any("starsza analiza" in warning.value for warning in page.warning)
