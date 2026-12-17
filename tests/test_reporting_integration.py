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
from log_analyzer.storage import sqlite_repo


ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def ollama_client(monkeypatch):
    client = MagicMock()
    client.chat.return_value = SimpleNamespace(message=SimpleNamespace(content=json.dumps({
        "obserwacja": "Opis przekazanych zdarzeń.",
        "ograniczenia_oceny": ["Nie ustalono pełnego czasu ze strefą."],
        "zalecenia": ["Zweryfikować kontekst zdarzeń.", "Sprawdzić powiązane wpisy źródłowe."],
    })))
    monkeypatch.setattr(ollama_klient, "Client", lambda **kwargs: client)
    return client


def analyze(backend, log_format="ssh"):
    payload = json.loads((ROOT / f"data/samples/{log_format}_request.json").read_text(encoding="utf-8"))
    response = backend.post("/api/v1/analyze", json=payload)
    assert response.status_code == 200
    return response.json()


def expanded_answer(client):
    body = json.loads(client.chat.return_value.message.content)
    body.pop("obserwacja")
    body["komentarz_do_obserwacji"] = "Opis dominujących komunikatów i wybranych przykładów."
    client.chat.return_value.message.content = json.dumps(body)


@pytest.mark.parametrize("log_format", ["ssh", "hdfs"])
def test_analysis_report_history_roundtrip(ollama_client, log_format):
    backend = TestClient(app)
    analysis = analyze(backend, log_format)
    assert backend.get(f"/api/v1/analyses/{analysis['analysis_id']}").json() == analysis
    group = analysis["groups"][0]
    response = backend.post(f"/api/v1/analyses/{analysis['analysis_id']}/reports", json={
        "group_id": group["group_id"],
    })
    assert response.status_code == 201
    report = response.json()
    assert report["event_ids"] == group["event_ids"]
    assert report["analysis_id"] == analysis["analysis_id"]
    assert report["group_id"] == group["group_id"]
    assert report["generation_mode"] == "manual"
    assert report["tresc"]["schema_version"] == 2
    assert len(report["tresc"]["zalecenia"]) == 2
    assert report["prompt_version"] == "log-report-v7"
    assert "wybrano ręcznie" in report["tresc"]["powod_wskazania"]
    assert any("nie została w pełni sprawdzona" in note for note in report["uwagi_weryfikacji"])
    assert any("nie oznacza braku anomalii" in note for note in report["uwagi_weryfikacji"])
    if log_format == "hdfs":
        assert any("Czas źródłowy wyodrębniono do metadanych dla" in note and "czas UTC ustalono dla 0" in note
                   for note in report["uwagi_weryfikacji"])
    messages = ollama_client.chat.call_args.kwargs["messages"]
    assert [message["role"] for message in messages] == ["system", "user"]
    assert json.loads(messages[1]["content"])["total_events"] == len(group["event_ids"])
    assert "time_facts" in json.loads(messages[1]["content"])
    source = {event["event_id"]: event["raw"] for event in analysis["events"]}
    assert report["tresc"]["kluczowe_zdarzenia"] == [f"{eid}: {source[eid]}" for eid in group["event_ids"]]
    assert backend.get(f"/api/v1/reports/{report['report_id']}").json() == report
    assert backend.get("/api/v1/reports").json()["total"] == 1
    assert backend.get(f"/api/v1/analyses/{analysis['analysis_id']}").json()["detection_status"] == "not_configured"
    ollama_client.chat.assert_called_once()


def test_unknown_analysis_group_and_forged_sources_do_not_call_llm(ollama_client):
    backend = TestClient(app)
    assert backend.post(f"/api/v1/analyses/{uuid4()}/reports", json={"group_id": "x"}).status_code == 404
    analysis = analyze(backend)
    url = f"/api/v1/analyses/{analysis['analysis_id']}/reports"
    assert backend.post(url, json={"group_id": "not-in-analysis"}).status_code == 422
    assert backend.post(url, json={"group_id": "server01", "events": [{"raw": "fake"}]}).status_code == 422
    ollama_client.chat.assert_not_called()


@pytest.mark.parametrize("failure,status", [
    (ConnectionError("offline"), 503),
    (httpx.ReadTimeout("timeout"), 504),
])
def test_ollama_failure_preserves_analysis_without_creating_report(ollama_client, failure, status):
    backend = TestClient(app)
    analysis = analyze(backend)
    ollama_client.chat.side_effect = failure
    response = backend.post(f"/api/v1/analyses/{analysis['analysis_id']}/reports", json={"group_id": "server01"})
    assert response.status_code == status
    assert backend.get(f"/api/v1/analyses/{analysis['analysis_id']}").status_code == 200
    assert backend.get("/api/v1/reports").json()["total"] == 0


def test_invalid_llm_json_is_not_saved(ollama_client):
    backend = TestClient(app)
    analysis = analyze(backend)
    ollama_client.chat.return_value.message.content = '{"unexpected": "value"}'
    response = backend.post(f"/api/v1/analyses/{analysis['analysis_id']}/reports", json={"group_id": "server01"})
    assert response.status_code == 502
    assert backend.get("/api/v1/reports").json()["total"] == 0


def test_llm_cannot_override_deterministic_reason(ollama_client):
    backend = TestClient(app)
    analysis = analyze(backend)
    ollama_client.chat.return_value.message.content = json.dumps({
        "obserwacja": "Opis.", "powod_wskazania": "Model wykrył anomalię.",
        "ograniczenia_oceny": [], "zalecenia": ["Sprawdź log.", "Sprawdź kontekst."],
    })
    response = backend.post(f"/api/v1/analyses/{analysis['analysis_id']}/reports",
                            json={"group_id": analysis["groups"][0]["group_id"]})
    assert response.status_code == 502
    assert backend.get("/api/v1/reports").json()["total"] == 0


def test_llm_time_contradiction_is_retried_and_not_saved_if_repeated(ollama_client):
    backend = TestClient(app)
    analysis = analyze(backend, "hdfs")
    group = analysis["groups"][0]
    ollama_client.chat.return_value.message.content = json.dumps({
        "obserwacja": "Brak danych czasu źródłowego.",
        "ograniczenia_oceny": [], "zalecenia": ["Sprawdź log.", "Sprawdź kontekst."],
    })
    response = backend.post(f"/api/v1/analyses/{analysis['analysis_id']}/reports",
                            json={"group_id": group["group_id"]})
    assert response.status_code == 502 and "sprzeczny z metadanymi" in response.json()["detail"]
    assert backend.get("/api/v1/reports").json()["total"] == 0
    assert ollama_client.chat.call_count == 2
    assert "Poprzednia odpowiedź była sprzeczna" in ollama_client.chat.call_args.kwargs["messages"][0]["content"]


def test_llm_metadata_correction_can_succeed_on_retry(ollama_client):
    backend = TestClient(app)
    analysis = analyze(backend, "hdfs")
    group = analysis["groups"][0]
    bad = {"obserwacja": "Wpisy nie zawierają czasu źródłowego.",
           "ograniczenia_oceny": [], "zalecenia": ["Sprawdź log.", "Sprawdź kontekst."]}
    good = {**bad, "obserwacja": "Wpisy zawierają czas źródłowy."}
    ollama_client.chat.side_effect = [
        SimpleNamespace(message=SimpleNamespace(content=json.dumps(answer))) for answer in (bad, good)
    ]
    response = backend.post(f"/api/v1/analyses/{analysis['analysis_id']}/reports",
                            json={"group_id": group["group_id"]})
    assert response.status_code == 201 and ollama_client.chat.call_count == 2
    assert response.json()["tresc"]["obserwacja"] == good["obserwacja"]


def test_large_text_hint_report_keeps_sources_but_bounds_finding_context(ollama_client):
    expanded_answer(ollama_client)
    from log_analyzer.contracts import ModelPredictionResponse
    from log_analyzer.detection.model_analysis import build_model_analysis
    from log_analyzer.reporting.service import generate_finding_report

    prediction = ModelPredictionResponse(model_id="test", title="test", dataset="test", task="test",
        training_type="unsupervised", detection_status="partial", input_count=100,
        predicted_count=0, anomaly_count=0, note="test", predictions=[])
    analysis = build_model_analysis("test", ["error in operation"] * 100, prediction)
    finding = analysis.findings[0]
    report = generate_finding_report(analysis, finding.finding_id)
    context = json.loads(ollama_client.chat.call_args.kwargs["messages"][1]["content"])["context"]["finding"]
    assert context["source_lines_preview"] == list(range(1, 11))
    assert context["omitted_source_lines"] == 90
    assert report.tresc.powod_wskazania == finding.reason
    assert report.event_ids == finding.event_ids and len(report.tresc.kluczowe_zdarzenia) == 100


def test_finding_report_preserves_other_sources_only_for_shared_events(ollama_client, monkeypatch):
    from log_analyzer.contracts import ModelPredictionItem, ModelPredictionResponse
    from log_analyzer.detection.model_analysis import build_model_analysis
    from log_analyzer.reporting.service import generate_finding_report

    prediction = ModelPredictionResponse(model_id="test", title="test", dataset="Apache", task="test",
        training_type="unsupervised", detection_status="completed", input_count=3,
        predicted_count=3, anomaly_count=2, note="test", predictions=[
            ModelPredictionItem(item_id=f"linia {i}", label="anomaly" if i != 2 else "normal",
                                score_type="outlier_score", score=0.5)
            for i in range(1, 4)
        ])
    logs = ["[Wed Dec 02 10:00:01 2026] [emerg] could not bind socket",
            "[Wed Dec 02 10:00:02 2026] [emerg] configuration invalid",
            "[Wed Dec 02 10:00:03 2026] [notice] listening"]
    analysis = build_model_analysis("Apache", logs, prediction)
    rule = next(finding for finding in analysis.findings if finding.source == "rules")
    report = generate_finding_report(analysis, rule.finding_id)
    assert len(report.related_findings) == 1
    related = report.related_findings[0]
    assert related.source == "ml" and related.model_version == "test"
    assert related.shared_source_lines == [1]
    assert related.shared_event_ids == [analysis.events[0].event_id]
    assert report.event_ids == [analysis.events[0].event_id, analysis.events[1].event_id]
    context = json.loads(ollama_client.chat.call_args.kwargs["messages"][1]["content"])["context"]
    assert "related_findings" not in context
    assert TestClient(app).get(f"/api/v1/reports/{report.report_id}").json() == report.model_dump(mode="json")
    client = MagicMock()
    client.__enter__.return_value = client
    client.report.return_value = report
    monkeypatch.setattr(api_client, "ReportsApi", lambda url: client)
    page = AppTest.from_file(str(ROOT / "src/log_analyzer/dashboard/app.py"), default_timeout=15)
    page.query_params.update(view="report", report_id=str(report.report_id))
    page.run()
    assert not page.exception
    assert any("Inne wskazania dla wspólnych wpisów" in item.label for item in page.expander)
    assert page.dataframe[0].value.iloc[0]["Źródło"] == "ml"

    model_finding = next(finding for finding in analysis.findings if finding.finding_id == related.finding_id)
    model_report = generate_finding_report(analysis, model_finding.finding_id)
    assert model_report.related_findings[0].source == "rules"
    assert model_report.related_findings[0].rule_ids == ["APACHE-001"]
    assert model_report.related_findings[0].shared_source_lines == [1]


def test_empty_llm_response_is_a_generator_error_and_is_not_saved(ollama_client):
    backend = TestClient(app)
    analysis = analyze(backend)
    ollama_client.chat.return_value.message.content = "  "
    response = backend.post(f"/api/v1/analyses/{analysis['analysis_id']}/reports", json={"group_id": "server01"})
    assert response.status_code == 502
    assert backend.get("/api/v1/reports").json()["total"] == 0


def test_large_group_uses_explicit_aggregation_and_preserves_all_sources(ollama_client):
    expanded_answer(ollama_client)
    backend = TestClient(app)
    line = "Nov 4 10:14:03 server01 sshd[1234]: Failed password for admin from 192.0.2.10 port 51234 ssh2"
    analysis = backend.post("/api/v1/analyze", json={"log_format": "ssh", "logs": [line] * 21}).json()
    response = backend.post(f"/api/v1/analyses/{analysis['analysis_id']}/reports", json={"group_id": "server01"})
    assert response.status_code == 201
    report = response.json()
    assert report["llm_input_mode"] == "aggregated"
    assert report["liczba_zdarzen"] == len(report["event_ids"]) == 21
    assert len(report["tresc"]["obserwacja"].split("\n\n")) == 3
    assert len(report["tresc"]["kluczowe_zdarzenia"]) == 21
    assert len(report["llm_event_ids"]) + report["llm_omitted_events"] == 21
    ollama_client.chat.assert_called_once()
    assert set(ollama_client.chat.call_args.kwargs["format"]["properties"]) == {
        "komentarz_do_obserwacji", "ograniczenia_oceny", "zalecenia",
    }


def test_missing_analysis_read_does_not_create_database():
    assert TestClient(app).get(f"/api/v1/analyses/{uuid4()}").status_code == 404
    assert not sqlite_repo.SCIEZKA_BAZY.exists()


def test_dashboard_can_generate_and_open_report_through_real_api(ollama_client, model_artifacts, monkeypatch):
    backend = TestClient(app)

    def respond(request):
        response = backend.request(
            request.method, request.url.path,
            json=json.loads(request.content) if request.content else None,
        )
        return httpx.Response(response.status_code, json=response.json())

    monkeypatch.setattr(api_client, "ReportsApi", lambda url: ReportsApi(url, transport=httpx.MockTransport(respond)))
    page = AppTest.from_file(str(ROOT / "src/log_analyzer/dashboard/app.py"), default_timeout=15)
    page.query_params["view"] = "analysis"
    page.run()
    page.button(key="mode_text").click().run()
    payload = json.loads((ROOT / "data/samples/ssh_request.json").read_text(encoding="utf-8"))
    page.text_area(key="analysis_text").set_value("\n".join(payload["logs"]))
    page.button(key="submit_analysis").click().run()
    page.button(key="confirm_analysis").click().run()
    page.multiselect(key=f"report_groups_{page.query_params['analysis_id']}").set_value(["server01"]).run()
    page.button(key="prepare_analysis_report").click().run()
    ollama_client.chat.assert_not_called()
    page.button(key="confirm_generate_report").click().run()
    assert not page.exception and not page.error
    assert page.success
    assert page.title[0].value == "Szczegóły raportu"
    assert payload["logs"][0] in page.code[0].value
    page.button(key="back_from_report").click().run()
    assert not page.exception
    page.button(key="prepare_analysis_report").click().run()
    assert page.button(key="open_prepared_report")
    ollama_client.chat.assert_called_once()
