"""Czytelne informacje aplikacji, konkretne ograniczenia i zgodność starszych raportów."""

from pathlib import Path
from unittest.mock import MagicMock

import pytest
from pydantic import ValidationError
from streamlit.testing.v1 import AppTest

from log_analyzer.contracts import RaportZdarzen
from log_analyzer.dashboard import api_client
from log_analyzer.dashboard.report_notes import preparation_facts
from log_analyzer.reporting.ollama_klient import generuj_raport
from test_structured_reports import new_report
from test_reporting_integration import ollama_client


APP = Path(__file__).resolve().parents[1] / "src/log_analyzer/dashboard/app.py"


def report_with_facts(*, source=3, utc=3, hosts=3, zone=0, scope="unknown"):
    data = new_report().model_dump(mode="json")
    data.update(event_ids=["e1", "e2", "e3"], liczba_zdarzen=3,
        liczba_zdarzen_bez_czasu=3 - utc, liczba_zdarzen_bez_hosta=3 - hosts,
        host="server01" if hosts == 3 else None, hosts=["server01"] if hosts else [],
        czas_od="2026-12-01T10:00:00Z" if utc else None,
        czas_do="2026-12-01T10:02:00Z" if utc else None,
        group_ids=["blk_1"], report_kind="groups", prompt_version="log-report-v6",
        preparation={"events_with_source_time": source, "events_with_utc": utc,
                     "events_with_host": hosts, "events_without_timezone": zone, "data_scope": scope},
        uwagi_weryfikacji=[
            "Treść LLM nie została w pełni sprawdzona pod kątem zgodności z logami; sprawdź ją ze źródłami.",
            "Automatycznie sprawdzono tylko wybrane sprzeczności dotyczące wyodrębnionego czasu i hosta; nie jest to pełna weryfikacja treści.",
            f"Czas źródłowy wyodrębniono do metadanych dla {source} z 3 zdarzeń; czas UTC ustalono dla {utc}.",
            "Powód wskazania pochodzi z danych analizy lub ręcznego wyboru, nie z odpowiedzi LLM.",
            "Ręczny wybór danych nie przekazuje wyniku detekcji do raportu i nie oznacza braku anomalii.",
            "Kompletność danych źródłowych nie jest potwierdzona.",
        ])
    return RaportZdarzen.model_validate(data)


def render(report, monkeypatch):
    client = MagicMock()
    client.__enter__.return_value = client
    client.report.return_value = report
    monkeypatch.setattr(api_client, "ReportsApi", lambda url: client)
    page = AppTest.from_file(str(APP), default_timeout=15)
    page.query_params.update(view="report", report_id=str(report.report_id))
    return page.run()


def test_complete_metadata_has_one_ai_notice_and_collapsed_details(monkeypatch):
    report = report_with_facts(scope="sample")
    original = report.model_dump_json()
    page = render(report, monkeypatch)
    assert not page.exception and not page.error
    assert len(page.info) == 1 and "Raport wygenerowany przez AI" in page.info[0].value
    assert not page.warning
    details = next(item for item in page.expander if item.label == "Jak przygotowano raport")
    assert details.proto.expanded is False
    table = page.table[0].value
    assert list(table["Dostępność"]) == ["3 z 3 zdarzeń"] * 3
    assert any("Kompletność danych: Próbka danych" == item.value for item in page.text)
    assert any("Źródło raportu: Ręcznie wybrane grupy" == item.value for item in page.caption)
    assert any("Ograniczenia wskazane przez Ollamę" in item.value for item in page.caption)
    assert any(report.tresc.obserwacja == item.value for item in page.text)
    assert report.model_dump_json() == original


def test_unknown_timezone_is_one_specific_warning(monkeypatch):
    page = render(report_with_facts(utc=0, zone=3), monkeypatch)
    assert not page.exception and len(page.warning) == 1
    assert "Nie ustalono strefy czasowej" in page.warning[0].value
    assert "Dostępne są czasy źródłowe" in page.warning[0].value
    assert list(page.table[0].value["Dostępność"]) == ["3 z 3 zdarzeń", "0 z 3 zdarzeń", "3 z 3 zdarzeń"]


def test_partial_metadata_shows_counts_without_claiming_missing_timezone(monkeypatch):
    page = render(report_with_facts(utc=1, hosts=1), monkeypatch)
    assert not page.exception and len(page.warning) == 2
    assert any("czasu UTC dla 2 z 3" in item.value for item in page.warning)
    assert any("Dla 2 z 3 zdarzeń nie wyodrębniono hosta" in item.value for item in page.warning)
    assert not any("Nie ustalono strefy" in item.value for item in page.warning)


def test_missing_source_time_does_not_claim_source_timestamps_exist(monkeypatch):
    page = render(report_with_facts(source=0, utc=0), monkeypatch)
    assert len(page.warning) == 1
    assert "Nie wyodrębniono czasu zdarzeń" in page.warning[0].value


def test_aggregation_warning_is_not_duplicated(monkeypatch):
    report = report_with_facts()
    report.llm_input_mode = "aggregated"
    report.llm_event_ids = ["e1"]
    report.llm_omitted_events = 2
    page = render(report, monkeypatch)
    assert len(page.warning) == 1
    assert "Zdarzenia objęte raportem: 3. Oryginalne wpisy przekazane modelowi: 1." in page.warning[0].value
    assert len(page.info) == 1


def test_declared_completeness_is_described_as_user_declaration(monkeypatch):
    page = render(report_with_facts(scope="complete"), monkeypatch)
    assert not page.warning
    assert any("Zadeklarowany pełny zapis — deklaracja użytkownika" in item.value for item in page.text)


def test_legacy_counts_are_recovered_without_modifying_report(monkeypatch):
    report = report_with_facts(utc=0)
    report.preparation = None
    original = report.model_dump_json()
    page = render(report, monkeypatch)
    assert not page.exception
    assert list(page.table[0].value["Dostępność"]) == ["3 z 3 zdarzeń", "0 z 3 zdarzeń", "3 z 3 zdarzeń"]
    assert len(page.warning) == 1 and "Nie ustalono czasu UTC" in page.warning[0].value
    assert report.model_dump_json() == original


def test_legacy_unknown_counts_are_not_replaced_with_assumptions(monkeypatch):
    report = new_report()
    facts = preparation_facts(report)
    assert facts["events_with_source_time"] is None and facts["events_with_host"] is None
    page = render(report, monkeypatch)
    assert not page.exception
    assert list(page.table[0].value["Dostępność"]) == ["Nie zapisano liczby w tym raporcie", "0 z 1 zdarzenia", "Nie zapisano liczby w tym raporcie"]
    assert any("nie zapisano pełnego zakresu automatycznej weryfikacji" in item.value for item in page.text)


def test_unknown_saved_warning_remains_visible(monkeypatch):
    report = report_with_facts()
    report.uwagi_weryfikacji += ["Dodatkowe ograniczenie zapisane w raporcie."] * 2
    page = render(report, monkeypatch)
    assert len(page.warning) == 1
    assert page.warning[0].value == "Dodatkowe ograniczenie zapisane w raporcie."


def test_generator_records_actual_counts_and_scope(ollama_client):
    report = generuj_raport([
        {"event_id": "e1", "raw": "source 1", "timestamp": "2026-12-01T10:00:00Z", "host": "server01"},
        {"event_id": "e2", "raw": "source 2", "timestamp_local": "2026-12-01T10:01:00", "host": None, "timezone_source": "unknown"},
        {"event_id": "e3", "raw": "source 3", "host": "server02"},
    ], context={"data_scope": "sample"})
    facts = report.preparation
    assert (facts.events_with_source_time, facts.events_with_utc, facts.events_with_host, facts.events_without_timezone) == (2, 1, 2, 1)
    assert facts.data_scope == "sample"
    assert RaportZdarzen.model_validate_json(report.model_dump_json()).preparation == facts


@pytest.mark.parametrize("change", [
    {"events_with_source_time": 4}, {"events_with_source_time": 2},
    {"events_with_utc": 2}, {"events_with_host": 2}, {"events_without_timezone": 1},
])
def test_inconsistent_preparation_counts_are_rejected(change):
    data = report_with_facts().model_dump(mode="json")
    data["preparation"].update(change)
    with pytest.raises(ValidationError):
        RaportZdarzen.model_validate(data)
