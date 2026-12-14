"""Regresje: brak strefy/kontekstu nie jest brakiem czasu lub hosta."""

import json

import pytest
from fastapi.testclient import TestClient

from log_analyzer.api.main import app
from log_analyzer.reporting.input import prepare_report_input
from log_analyzer.reporting.ollama_klient import OpisModelu, _metadata_conflict, _metadata_instructions
from test_reporting_integration import analyze, ollama_client


EVENT = {"event_id": "e1", "raw": "source", "timestamp_local": "2008-11-09T20:36:15", "host": "server01"}


def content(text):
    return OpisModelu(obserwacja="Zarejestrowano zdarzenie.", ograniczenia_oceny=[text],
                     zalecenia=["Sprawdzić kontekst.", "Przejrzeć logi."])


@pytest.mark.parametrize("text", [
    "Brak strefy czasowej dla czasu źródłowego.",
    "Brak informacji o strefie czasowej czasu lokalnego.",
    "Nie ustalono strefy czasowej dla czasu źródłowego.",
    "Brak kontekstu pozwalającego ocenić czas źródłowy.",
    "Brak czasu źródłowego w UTC.",
    "Nie podano czasu źródłowego w strefie UTC.",
    "Czas źródłowy nie jest w UTC.",
    "Brak informacji o roli hosta.",
    "Brak kontekstu działania hosta.",
    "Nie ustalono właściciela hosta.",
])
def test_missing_context_or_timezone_is_not_a_missing_field(text):
    assert _metadata_conflict(content(text), [EVENT]) is None


@pytest.mark.parametrize("text", [
    "Brak czasu źródłowego.",
    "Brak danych czasu źródłowego.",
    "Brak informacji o czasie źródłowym.",
    "Nie podano czasu lokalnego.",
    "Wpisy nie zawierają czasu źródłowego.",
    "Czas źródłowy jest nieznany.",
    "Czas lokalny nie jest dostępny.",
    "Brak hosta.",
    "Brak informacji o hoście.",
    "Nie ustalono hosta.",
    "Czas źródłowy jest zapisany w UTC.",
    "Czas źródłowy w strefie UTC.",
])
def test_direct_contradictions_are_still_rejected(text):
    assert _metadata_conflict(content(text), [EVENT]) is not None


def test_partial_metadata_does_not_claim_every_source_has_time_or_host():
    assert _metadata_conflict(content("Brak czasu źródłowego."), [EVENT, {"raw": "unknown"}]) is None
    assert _metadata_conflict(content("Brak hosta."), [EVENT, {"raw": "unknown"}]) is None
    assert "Każdy wpis ma dostępny czas" not in _metadata_instructions([EVENT, {"raw": "unknown"}])


def test_utc_timestamp_is_also_available_as_source_time_in_llm_input():
    event = {"event_id": "e1", "raw": "source", "timestamp": "2026-12-01T10:00:00+00:00"}
    prepared = prepare_report_input([event])
    assert prepared.payload["events"][0]["czas_zrodlowy"] == event["timestamp"]
    assert prepared.payload["time_facts"]["events_with_source_time"] == 1
    assert "Każdy wpis ma ustalony czas UTC" in _metadata_instructions([event])


def test_legitimate_timezone_limitation_saves_report_without_retry(ollama_client):
    backend = TestClient(app)
    analysis = analyze(backend, "hdfs")
    answer = content("Brak strefy czasowej dla czasu źródłowego.").model_dump()
    ollama_client.chat.return_value.message.content = json.dumps(answer)
    response = backend.post(f"/api/v1/analyses/{analysis['analysis_id']}/reports",
                            json={"group_id": analysis["groups"][0]["group_id"]})
    assert response.status_code == 201
    assert response.json()["tresc"]["ograniczenia_oceny"] == answer["ograniczenia_oceny"]
    ollama_client.chat.assert_called_once()
    prompt = ollama_client.chat.call_args.kwargs["messages"][0]["content"]
    assert "Każdy wpis ma dostępny czas" in prompt
    assert "nie ustalono czasu UTC" in prompt


def test_repeated_contradiction_sees_previous_answer_and_remains_unsaved(ollama_client):
    backend = TestClient(app)
    analysis = analyze(backend, "hdfs")
    answer = content("Brak czasu źródłowego.").model_dump()
    raw = json.dumps(answer)
    ollama_client.chat.return_value.message.content = raw
    response = backend.post(f"/api/v1/analyses/{analysis['analysis_id']}/reports",
                            json={"group_id": analysis["groups"][0]["group_id"]})
    assert response.status_code == 502
    assert ollama_client.chat.call_count == 2
    messages = ollama_client.chat.call_args.kwargs["messages"]
    assert messages[2] == {"role": "assistant", "content": raw}
    assert "Popraw poprzednią odpowiedź" in messages[3]["content"]
    assert backend.get("/api/v1/reports").json()["total"] == 0
