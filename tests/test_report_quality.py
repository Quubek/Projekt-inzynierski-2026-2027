import json
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from log_analyzer.api.main import app
from log_analyzer.reporting import ollama_klient
from log_analyzer.reporting.facts import report_facts
from log_analyzer.reporting.input import MAX_REPORT_INPUT_BYTES, prepare_report_input
from log_analyzer.reporting.validation import observation_conflict
from log_analyzer.reporting.observation import compose_observation


def ssh(index, message, **extra):
    return {"event_id": f"e{index}", "source_line": index, "message": message,
            "raw": f"Dec 10 09:32:20 LabSZ sshd[24680]: {message}", "host": "LabSZ",
            "timestamp_raw": "Dec 10 09:32:20", "time_issue": "missing_year", **extra}


SUCCESS = ssh(956, "Accepted password for fztu from 119.137.62.142 port 49116 ssh2",
              event_type="login_succeeded", source_ip="119.137.62.142", parameters={"user": "fztu"})
FAILURE = ssh(955, "Failed password for invalid user test from 192.0.2.1 port 50000 ssh2",
              event_type="login_invalid_user", source_ip="192.0.2.1", parameters={"user": "test"})


def test_counts_describe_entries_not_unique_authentication_attempts():
    pam = ssh(954, "pam_unix(sshd:auth): authentication failure; rhost=192.0.2.1 user=test")
    events = [pam, FAILURE, SUCCESS]
    before = deepcopy(events)
    facts = report_facts(events)
    assert facts["ssh"]["accepted_authentication_entries"] == 1
    assert facts["ssh"]["failed_password_entries"] == 1
    assert facts["ssh"]["authentication_failure_entries"] == 1
    assert facts["ssh"]["invalid_user_entries"] == 0
    assert facts["ssh"]["accepted_examples"][0]["source_line"] == 956
    assert facts["source_local_range"] is None
    assert facts["entries_missing_year"] == 3
    assert "unique_attempts" in facts["counting_unit"]
    assert events == before


def test_servicing_info_is_not_mistaken_for_successful_operation_or_security_event():
    events = [{"event_id": "w1", "raw": "2016-09-28 04:30:30, Info CBS Failed to open package [HRESULT = 0x800f0805]",
               "timestamp_raw": "2016-09-28 04:30:30", "component": "Windows"},
              {"event_id": "w2", "raw": "2016-09-28 04:31:30, Info CSI Loaded package [HRESULT = 0x00000000]",
               "timestamp_raw": "2016-09-28 04:31:30", "component": "Windows"}]
    facts = report_facts(events)
    assert facts["levels"] == {"INFO": 2}
    assert facts["entries_with_failed_word"] == 1
    assert facts["entries_with_nonzero_hresult"] == 1
    assert facts["source_local_range"] == {"from": "2016-09-28T04:30:30", "to": "2016-09-28T04:31:30"}
    assert facts["components_top_5"] == [{"value": "CBS", "entries": 1}, {"value": "CSI", "entries": 1}]
    assert "ssh" not in facts
    assert "not Windows Security" in facts["source_family"]


def test_minority_success_survives_large_number_of_warning_examples():
    events = [ssh(i, "Connection closed", event_type="other", log_level="WARN") for i in range(1, 2001)]
    events[955] = deepcopy(SUCCESS)
    prepared = prepare_report_input(events)
    assert SUCCESS["event_id"] in prepared.event_ids
    assert prepared.payload["facts"]["ssh"]["accepted_authentication_entries"] == 1
    assert len(prepared.event_ids) + prepared.payload["omitted_events"] == 2000
    assert len(json.dumps(prepared.payload, ensure_ascii=False, separators=(",", ":")).encode()) <= MAX_REPORT_INPUT_BYTES
    assert next(item for item in prepared.payload["events"] if item["event_id"] == SUCCESS["event_id"])["raw"] == SUCCESS["raw"]


@pytest.mark.parametrize("text", [
    "Brak udanych logowań.",
    "Nie odnotowano pomyślnych uwierzytelnień.",
    "Wpisy nie zawierają żadnych zapisów o sukcesie logowania.",
    "Wszystkie próby logowania były nieudane.",
    "Zarejestrowano 2 udane logowania.",
    "Zarejestrowano jedynie nieudane uwierzytelnienia.",
])
def test_success_cannot_be_denied_miscounted_or_omitted(text):
    assert observation_conflict(text, [], [FAILURE, SUCCESS]) is not None


@pytest.mark.parametrize("text", [
    "Zarejestrowano 1 udane logowanie konta fztu. Nie potwierdzono legalności dostępu.",
    "Odnotowano udane uwierzytelnienie. Brak potwierdzenia włamania.",
    "W linii 956 występuje Accepted password for fztu.",
    "Wystąpił 1 sukces uwierzytelnienia dla konta fztu.",
    "Odnotowano poprawne uwierzytelnienie konta fztu.",
    "Zidentyfikowano 1 sukces SSH z konta fztu.",
])
def test_success_does_not_prove_authorized_access_or_compromise(text):
    assert observation_conflict(text, [], [FAILURE, SUCCESS]) is None


def test_absence_of_success_can_be_reported_without_inventing_one():
    assert observation_conflict("Brak udanych logowań.", [], [FAILURE]) is None
    assert observation_conflict("Zarejestrowano udane logowanie.", [], [FAILURE]) is not None


def answer(text):
    return SimpleNamespace(message=SimpleNamespace(content=json.dumps({
        "obserwacja": text, "ograniczenia_oceny": [],
        "zalecenia": ["Sprawdź, czy dostęp konta fztu był oczekiwany.", "Przejrzyj aktywność sesji."],
    })))


def test_generator_retries_with_conflicting_answer_and_accepts_correction(monkeypatch):
    client = MagicMock()
    client.chat.side_effect = [answer("Nie ma udanych logowań."), answer("Odnotowano 1 udane logowanie konta fztu.")]
    monkeypatch.setattr(ollama_klient, "Client", lambda **kwargs: client)
    report = ollama_klient.generuj_raport([FAILURE, SUCCESS])
    assert client.chat.call_count == 2
    messages = client.chat.call_args.kwargs["messages"]
    assert messages[2]["role"] == "assistant"
    assert "wpisy Accepted" in messages[3]["content"]
    assert report.preparation.validation_scope == "selected_fact_checks"
    assert report.tresc.kluczowe_zdarzenia == [f"{event['event_id']}: {event['raw']}" for event in [FAILURE, SUCCESS]]


def test_repeated_denial_does_not_return_report(monkeypatch):
    client = MagicMock()
    client.chat.return_value = answer("Nie ma udanych logowań.")
    monkeypatch.setattr(ollama_klient, "Client", lambda **kwargs: client)
    with pytest.raises(ollama_klient.ContradictoryModelOutputError, match="Accepted"):
        ollama_klient.generuj_raport([FAILURE, SUCCESS])
    assert client.chat.call_count == 2


def test_api_does_not_save_repeatedly_contradictory_ssh_report(monkeypatch):
    client = MagicMock()
    client.chat.return_value = answer("Nie ma udanych logowań.")
    monkeypatch.setattr(ollama_klient, "Client", lambda **kwargs: client)
    backend = TestClient(app)
    analysis = backend.post("/api/v1/analyze", json={"log_format": "ssh", "logs": [FAILURE["raw"], SUCCESS["raw"]]})
    assert analysis.status_code == 200
    result = backend.post(f"/api/v1/analyses/{analysis.json()['analysis_id']}/reports",
                          json={"group_id": "LabSZ"})
    assert result.status_code == 502
    assert backend.get("/api/v1/reports").json()["total"] == 0


def test_numeric_zero_success_is_consistent_with_only_failed_authentication():
    assert observation_conflict("Odnotowano 0 udanych logowań.", [], [FAILURE]) is None


@pytest.mark.parametrize("text,conflict", [
    ("Wszystkie wpisy mają poziom INFO, bez żadnych błędów lub ostrzeżeń.", True),
    ("Komunikaty INFO opisują 1 niepowodzenie Failed z HRESULT.", False),
    ("Obsługa składników działała normalnie.", True),
])
def test_info_level_does_not_hide_servicing_failures(text, conflict):
    events = [{"event_id": "w1", "raw": "2016-09-28 04:30:30, Info CBS Failed to open package [HRESULT = 0x800f0805]"}]
    assert (observation_conflict(text, [], events) is not None) == conflict


def test_large_report_joins_internal_sections_without_changing_public_report_schema(monkeypatch):
    client = MagicMock()
    client.chat.return_value = SimpleNamespace(message=SimpleNamespace(content=json.dumps({
        "komentarz_do_obserwacji": "Komunikaty działania systemu wymagają odczytania kontekstu operacji.",
        "ograniczenia_oceny": [], "zalecenia": ["Sprawdź zakres danych.", "Przejrzyj dalsze komunikaty."],
    })))
    monkeypatch.setattr(ollama_klient, "Client", lambda **kwargs: client)
    report = ollama_klient.generuj_raport([{"event_id": str(i), "raw": "source"} for i in range(21)])
    assert len(report.tresc.obserwacja.split("\n\n")) == 3
    assert "21 wpisów" in report.tresc.obserwacja
    assert "Komunikaty działania systemu wymagają odczytania kontekstu operacji." in report.tresc.obserwacja
    assert isinstance(report.model_dump()["tresc"]["obserwacja"], str)
    assert report.tresc.schema_version == 2
    assert "komentarz_do_obserwacji" in client.chat.call_args.kwargs["format"]["required"]


def test_ip_counter_cannot_be_taken_from_account_counter():
    assert observation_conflict("Adres 192.0.2.1 (737 wpisów). Odnotowano sukces uwierzytelnienia fztu.", [], [FAILURE, SUCCESS]) is not None
    assert observation_conflict("Adres 192.0.2.1 (1 wpis). Odnotowano sukces uwierzytelnienia fztu.", [], [FAILURE, SUCCESS]) is None


def test_available_year_cannot_be_denied_and_info_does_not_hide_failures_in_limitations():
    events = [{"event_id": "w1", "timestamp_raw": "2016-09-28 04:30:30",
               "raw": "2016-09-28 04:30:30, Info CBS Failed to open package [HRESULT = 0x800f0805]"}]
    assert observation_conflict("Wystąpił komunikat Failed bez roku i strefy.", [], events) is not None
    assert observation_conflict("Wystąpił komunikat Failed.", ["INFO nie pozwala na wykrycie błędów operacyjnych."], events) is not None
    assert observation_conflict("Wystąpił komunikat Failed.", ["INFO nie pozwala na ocenę skutków błędów."], events) is None


def test_examples_include_dominant_sources_beyond_start_of_file():
    events = [ssh(i, "Connection closed", event_type="other") for i in range(1, 2001)]
    for i in range(1800, 2000):
        events[i]["source_ip"] = "192.0.2.55"
    prepared = prepare_report_input(events)
    assert events[1800]["event_id"] in prepared.event_ids


def test_servicing_prompt_does_not_introduce_ssh_authentication_instructions(monkeypatch):
    client = MagicMock()
    client.chat.return_value = answer("Komunikat Failed dotyczy obsługi pakietu.")
    monkeypatch.setattr(ollama_klient, "Client", lambda **kwargs: client)
    ollama_klient.generuj_raport([{"event_id": "w1", "raw": "2016-09-28 04:30:30, Info CBS Failed to open package"}])
    prompt = client.chat.call_args.kwargs["messages"][0]["content"]
    assert "ŹRÓDŁO WINDOWS CBS/CSI" in prompt
    assert "ŹRÓDŁO SSH" not in prompt


def test_ssh_prompt_does_not_introduce_servicing_instructions(monkeypatch):
    client = MagicMock()
    client.chat.return_value = answer("Odnotowano nieudane uwierzytelnienie.")
    monkeypatch.setattr(ollama_klient, "Client", lambda **kwargs: client)
    ollama_klient.generuj_raport([FAILURE])
    prompt = client.chat.call_args.kwargs["messages"][0]["content"]
    assert "ŹRÓDŁO SSH" in prompt
    assert "ŹRÓDŁO WINDOWS CBS/CSI" not in prompt


def test_observation_keeps_authentication_evidence_even_if_comment_does_not_repeat_it():
    text = compose_observation([FAILURE, SUCCESS], "Komunikaty opisują etapy uwierzytelniania.")
    assert len(text.split("\n\n")) == 3
    assert "Accepted — 1" in text
    assert "konto fztu" in text and "119.137.62.142" in text and "linia 956" in text
    assert "Failed password — 1" in text
    assert "nie niezależnych prób" in text
    assert all(paragraph.endswith(".") for paragraph in text.split("\n\n"))


def test_observation_keeps_servicing_errors_and_year_without_relying_on_llm():
    events = [{"event_id": "w1", "source_line": 27, "timestamp_raw": "2016-09-28 04:30:30",
               "raw": "2016-09-28 04:30:30, Info CBS Failed to open package [HRESULT = 0x800f0805]"}]
    text = compose_observation(events, "Komunikat dotyczy obsługi pakietu.")
    assert "2016-09-28" in text and "brakuje roku" not in text
    assert "INFO — 1" in text and "niezerowy HRESULT w 1" in text
    assert "0x800f0805" in text and "linia 27" in text
