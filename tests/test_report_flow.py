"""Przebieg wynik → wybór → podgląd → raport, z prawdziwym API i izolowaną bazą."""

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient
from streamlit.testing.v1 import AppTest

from log_analyzer.api.main import app
from log_analyzer.dashboard import api_client
from log_analyzer.dashboard.api_client import ReportsApi
from log_analyzer.reporting import ollama_klient
from test_hdfs_rules import line


APP = Path(__file__).resolve().parents[1] / "src/log_analyzer/dashboard/app.py"


@pytest.fixture
def flow(monkeypatch, fake_models):
    backend = TestClient(app)
    result = backend.post("/api/v1/analyze", json={"logs": [
        line("10.0.0.1:50010:Got exception while serving blk_1 to /10.0.0.2:", level="WARN"),
        line("odd anomalous pattern blk_2 peer 192.0.2.10"),
        line("BLOCK* ask 10.0.0.2:50010 to replicate blk_1 blk_2"),
    ]}).json()
    llm = MagicMock()
    llm.chat.return_value = SimpleNamespace(message=SimpleNamespace(content=json.dumps({
        "obserwacja": "Opis zdarzeń źródłowych.", "ograniczenia_oceny": [],
        "zalecenia": ["Sprawdzić kontekst zdarzeń.", "Przejrzeć logi węzła."],
    })))
    monkeypatch.setattr(ollama_klient, "Client", lambda **kwargs: llm)

    def respond(request):
        response = backend.request(request.method, request.url.path, params=request.url.params,
                                   json=json.loads(request.content) if request.content else None)
        return httpx.Response(response.status_code, json=response.json())

    monkeypatch.setattr(api_client, "ReportsApi", lambda url: ReportsApi(url, transport=httpx.MockTransport(respond)))
    return backend, result, llm


def open_results(result):
    page = AppTest.from_file(str(APP), default_timeout=15)
    page.query_params.update(view="analysis", analysis_id=result["analysis_id"])
    return page.run()


def test_multiple_rule_and_model_findings_keep_reasons_and_unique_sources(flow):
    backend, result, llm = flow
    findings = result["findings"]
    assert {item["source"] for item in findings} == {"ml", "rules"}
    response = backend.post(f"/api/v1/analyses/{result['analysis_id']}/reports",
                            json={"finding_ids": [item["finding_id"] for item in reversed(findings)]})
    assert response.status_code == 201
    report = response.json()
    expected_ids = {event_id for item in findings for event_id in item["event_ids"]}
    assert report["event_ids"] == [item["event_id"] for item in result["events"] if item["event_id"] in expected_ids]
    assert report["findings"] == findings
    assert report["report_kind"] == "findings"
    assert report["source_group_ids"] == ["blk_1", "blk_2"]
    assert report["finding"] is None
    for item in findings:
        assert item["reason"] in report["tresc"]["powod_wskazania"]
    assert backend.get("/api/v1/reports/" + report["report_id"]).json() == report
    llm.chat.assert_called_once()


@pytest.mark.parametrize("kind", ["finding_ids", "event_ids"])
def test_invalid_or_foreign_sources_never_generate_or_save(flow, kind):
    backend, result, llm = flow
    valid_id = result["findings"][0]["finding_id"] if kind == "finding_ids" else result["events"][0]["event_id"]
    other = backend.post("/api/v1/analyze", json={"logs": [line("odd anomalous pattern blk_5")]}).json()
    foreign_id = other["findings"][0]["finding_id"] if kind == "finding_ids" else other["events"][0]["event_id"]
    for payload in ({kind: []}, {kind: [valid_id, valid_id]}, {kind: [foreign_id]},
                    {kind: [str(uuid4())]}, {kind: [valid_id], "group_ids": ["blk_1"]}):
        response = backend.post(f"/api/v1/analyses/{result['analysis_id']}/reports", json=payload)
        assert response.status_code == 422
    llm.chat.assert_not_called()
    assert backend.get("/api/v1/reports").json()["total"] == 0


def test_individual_logs_are_manual_and_use_original_order(flow):
    backend, result, llm = flow
    ids = [item["event_id"] for item in result["events"]]
    response = backend.post(f"/api/v1/analyses/{result['analysis_id']}/reports",
                            json={"event_ids": [ids[-1], ids[0]]})
    assert response.status_code == 201
    report = response.json()
    assert report["event_ids"] == [ids[0], ids[-1]]
    assert report["report_kind"] == "events"
    assert report["source_group_ids"] == ["blk_1", "blk_2"]
    assert not report["findings"] and report["finding"] is None
    assert "Wpisy wybrano ręcznie" in report["tresc"]["powod_wskazania"]
    payload = json.loads(llm.chat.call_args.kwargs["messages"][1]["content"])
    assert payload["context"]["manual_selection"]["event_count"] == 2


def test_preview_preserves_selection_and_retry_after_ollama_failure(flow):
    backend, result, llm = flow
    page = open_results(result)
    assert not page.exception and page.button(key="prepare_analysis_report").disabled
    ids = [item["event_id"] for item in result["events"][:2]]
    page.radio(key=f"report_kind_{result['analysis_id']}").set_value("events").run()
    key = f"report_events_{result['analysis_id']}"
    page.multiselect(key=key).set_value(ids).run()
    page.button(key="prepare_analysis_report").click().run()
    assert page.title[0].value == "Podgląd zakresu raportu"
    llm.chat.assert_not_called()
    page.button(key="back_to_report_selection").click().run()
    assert page.multiselect(key=key).value == ids
    page.button(key="prepare_analysis_report").click().run()
    llm.chat.side_effect = ConnectionError("Ollama wyłączona")
    page.button(key="confirm_generate_report").click().run()
    assert not page.exception and page.error
    assert page.query_params["view"] == "report_preview"
    assert not page.button(key="confirm_generate_report").disabled
    assert backend.get("/api/v1/reports").json()["total"] == 0
    llm.chat.side_effect = None
    page.button(key="confirm_generate_report").click().run()
    assert not page.exception and not page.error
    assert page.title[0].value == "Szczegóły raportu"
    report_id = page.query_params["report_id"]
    assert backend.get("/api/v1/reports/" + report_id).json()["event_ids"] == ids
    page.button(key="back_from_report").click().run()
    assert page.query_params["analysis_id"] == result["analysis_id"]
    assert page.multiselect(key=key).value == ids
    page.button(key="prepare_analysis_report").click().run()
    assert page.button(key="open_prepared_report")
    page.button(key="open_prepared_report").click().run()
    assert page.query_params["report_id"] == report_id
    page.button(key="report_history").click().run()
    assert not page.exception and page.title[0].value == "Historia raportów"
    assert llm.chat.call_count == 2


def test_findings_selection_roundtrip(flow):
    backend, result, llm = flow
    page = open_results(result)
    page.radio(key=f"report_kind_{result['analysis_id']}").set_value("findings").run()
    ids = [item["finding_id"] for item in result["findings"]]
    page.multiselect(key=f"report_findings_{result['analysis_id']}").set_value(ids).run()
    page.button(key="prepare_analysis_report").click().run()
    llm.chat.assert_not_called()
    assert not page.exception
    page.button(key="confirm_generate_report").click().run()
    assert not page.exception and not page.error
    report = backend.get("/api/v1/reports/" + page.query_params["report_id"]).json()
    assert len(report["findings"]) == len(ids)
    page.button(key="report_source_analysis").click().run()
    assert page.multiselect(key=f"report_findings_{result['analysis_id']}").value == ids


def test_import_and_results_link_to_configured_dashboard(monkeypatch):
    monkeypatch.setenv("DASHBOARD_PUBLIC_URL", "http://example.test:8501")
    backend = TestClient(app)
    for path in ("/import", f"/results/{uuid4()}"):
        page = backend.get(path)
        assert page.status_code == 200
        assert "http://example.test:8501/" in page.text
        assert "__DASHBOARD_URL_JSON__" not in page.text
        assert 'target="_blank"' in page.text and 'rel="noopener"' in page.text
        assert 'target="_top"' not in page.text


def test_preview_without_session_draft_offers_return(flow):
    _, result, llm = flow
    page = AppTest.from_file(str(APP), default_timeout=15)
    page.query_params.update(view="report_preview", analysis_id=result["analysis_id"])
    page.run()
    assert not page.exception and page.info
    llm.chat.assert_not_called()


def test_analyze_and_report_generates_per_finding_and_combined_reports(flow):
    backend, _, llm = flow
    logs = [
        line("10.0.0.1:50010:Got exception while serving blk_1 to /10.0.0.2:", level="WARN"),
        line("odd anomalous pattern blk_2 peer 192.0.2.10"),
    ]
    response = backend.post("/api/v1/analyze-and-report", json={"logs": logs})
    assert response.status_code == 200
    data = response.json()
    assert data["reporting_status"] == "completed"
    assert len(data["findings"]) == 2
    assert len(data["reports"]) == 2
    assert all(report["generation_mode"] == "automatic" for report in data["reports"])
    assert {report["finding"]["finding_id"] for report in data["reports"]} == {f["finding_id"] for f in data["findings"]}
    saved = backend.get("/api/v1/analyses/" + data["analysis_id"]).json()
    assert saved["reporting_status"] == "completed" and len(saved["reports"]) == 2
    assert backend.get("/api/v1/reports").json()["total"] == 2

    combined = backend.post("/api/v1/analyze", json={
        "logs": logs, "generate_reports": True, "report_mode": "combined",
    }).json()
    assert combined["reporting_status"] == "completed"
    assert len(combined["reports"]) == 1
    assert combined["reports"][0]["generation_mode"] == "automatic"
    assert len(combined["reports"][0]["findings"]) == 2


def test_analyze_and_report_handles_no_findings_and_ollama_offline(flow):
    backend, _, llm = flow
    llm.chat.reset_mock()
    clean = backend.post("/api/v1/analyze-and-report", json={
        "logs": [line("Receiving block blk_9 src: /10.0.0.1:1234 dest: /10.0.0.2:50010")],
    })
    assert clean.status_code == 200
    clean_data = clean.json()
    assert clean_data["findings"] == []
    assert clean_data["reporting_status"] == "no_findings"
    assert clean_data["reports"] == []
    llm.chat.assert_not_called()

    llm.chat.side_effect = ConnectionError("Ollama wyłączona")
    failed = backend.post("/api/v1/analyze-and-report", json={
        "logs": [line("10.0.0.1:50010:Got exception while serving blk_1 to /10.0.0.2:", level="WARN")],
    })
    assert failed.status_code == 200
    failed_data = failed.json()
    assert len(failed_data["findings"]) == 1
    assert failed_data["reporting_status"] == "failed"
    assert failed_data["reports"] == []
    assert any("Ollamą" in warning for warning in failed_data["warnings"])
    saved = backend.get("/api/v1/analyses/" + failed_data["analysis_id"]).json()
    assert saved["reporting_status"] == "failed" and len(saved["findings"]) == 1
