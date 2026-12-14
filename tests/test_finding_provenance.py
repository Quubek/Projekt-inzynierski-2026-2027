"""Pochodzenie wskazań, zapisane priorytety i jednoznaczne powiązania raportów."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID

import httpx
import pytest
import streamlit
from fastapi.testclient import TestClient
from streamlit.testing.v1 import AppTest

from log_analyzer.api.main import app
from log_analyzer.contracts import AnalysisResponse, EventGroup, Finding, NormalizedEvent
from log_analyzer.dashboard import api_client
from log_analyzer.dashboard.api_client import ReportsApi
from log_analyzer.reporting.metadata import priority_summary
from log_analyzer.storage import sqlite_repo
from test_report_history import make_report


APP = Path(__file__).resolve().parents[1] / "src/log_analyzer/dashboard/app.py"


def build_analysis(number, log_format):
    analysis_id = str(UUID(int=number))
    events = [NormalizedEvent(event_id=f"{analysis_id}:{i}", raw=f"raw-{number}-{i}", component="test",
                message=f"message-{i}", template="template", template_id=1, source_line=i,
                log_level="INFO", host="server01") for i in (1, 2)]
    priorities = ("low", "high", "unassessed") if log_format == "hdfs" else ("critical",)
    findings = [Finding(finding_id=str(UUID(int=number * 10 + i)), analysis_id=analysis_id,
                rule_ids=["LOG-001"] if priority != "high" else [], title=f"Wskazanie-{number}-{i}",
                reason=f"Zapisane uzasadnienie-{number}-{i}", priority=priority,
                source="ml" if priority in ("high", "critical") else "rules",
                event_ids=[events[i - 1].event_id] if i <= 2 else [event.event_id for event in events],
                source_lines=[i] if i <= 2 else [1, 2]) for i, priority in enumerate(priorities, 1)]
    return AnalysisResponse(analysis_id=analysis_id, log_format=log_format, events=events,
        groups=[EventGroup(group_id=f"group-{number}-{i}", event_ids=[event.event_id]) for i, event in enumerate(events, 1)],
        findings=findings, warnings=[], rules_status="completed")


@pytest.fixture
def provenance(monkeypatch):
    a, b = build_analysis(100, "hdfs"), build_analysis(200, "ssh")
    for analysis in (a, b):
        sqlite_repo.zapisz_analize(analysis.model_dump_json())
    with closing(sqlite3.connect(sqlite_repo.SCIEZKA_BAZY)) as connection:
        connection.execute("UPDATE analizy SET created_at=? WHERE analysis_id=?", ("2026-12-01T10:00:00Z", a.analysis_id))
        connection.execute("UPDATE analizy SET created_at=? WHERE analysis_id=?", ("2026-12-02T11:00:00Z", b.analysis_id))
        connection.commit()
    reports = []
    for number, analysis, selected in ((1, a, [a.findings[1]]), (2, a, a.findings), (3, a, []),
                                        (4, b, b.findings), (5, a, [a.findings[2]]), (6, a, [a.findings[0]])):
        report = make_report(number, f"2026-12-0{number}T12:00:00Z", "server01")
        report.analysis_id = analysis.analysis_id
        report.event_ids = [event.event_id for event in analysis.events]
        report.liczba_zdarzen = report.liczba_zdarzen_bez_czasu = 2
        report.tresc.kluczowe_zdarzenia = [f"{event.event_id}: {event.raw}" for event in analysis.events]
        report.findings = list(selected)
        report.finding = selected[0] if selected else None
        if not selected:
            report.group_ids = [group.group_id for group in analysis.groups]
            report.tresc.podsumowanie = "Tekst wspomina krytyczny problem, ale nie zawiera dołączonej detekcji."
        sqlite_repo.zapisz_raport(report.model_dump_json())
        reports.append(report)
    backend = TestClient(app)
    def respond(request):
        response = backend.get(request.url.path, params=request.url.params)
        return httpx.Response(response.status_code, json=response.json())
    monkeypatch.setattr(api_client, "ReportsApi", lambda url: ReportsApi(url, transport=httpx.MockTransport(respond)))
    return a, b, reports, backend


def open_page(view, **params):
    page = AppTest.from_file(str(APP), default_timeout=20)
    page.query_params.update(view=view, **params)
    return page.run()


def test_priority_summary_deduplicates_single_and_multiple_fields(provenance):
    _, _, reports, backend = provenance
    result = backend.get("/api/v1/reports").json()
    rows = {item["report_id"]: item for item in result["reports"]}
    multi = rows[str(reports[1].report_id)]
    assert multi["highest_priority"] == "high"
    assert multi["priority_counts"] == {"high": 1, "low": 1, "unassessed": 1}
    assert rows[str(reports[2].report_id)]["highest_priority"] is None
    assert rows[str(reports[2].report_id)]["priority_counts"] == {}
    assert rows[str(reports[4].report_id)]["highest_priority"] == "unassessed"
    assert rows[str(reports[3].report_id)]["highest_priority"] == "critical"


def test_report_priorities_are_snapshots_not_live_detection(provenance):
    a, _, reports, backend = provenance
    finding = a.findings[1].model_copy(update={"priority": "low"})
    original = sqlite_repo.pobierz_raport(str(reports[0].report_id))
    with closing(sqlite3.connect(sqlite_repo.SCIEZKA_BAZY)) as connection:
        connection.execute("UPDATE wykrycia SET priority=?, finding_json=? WHERE finding_id=?",
                           ("low", finding.model_dump_json(), finding.finding_id))
        connection.commit()
    rows = backend.get("/api/v1/reports").json()["reports"]
    assert next(item for item in rows if item["report_id"] == str(reports[0].report_id))["highest_priority"] == "high"
    assert sqlite_repo.pobierz_raport(str(reports[0].report_id)) == original


def test_related_reports_require_explicit_finding_reference(provenance):
    a, _, reports, backend = provenance
    data = backend.get("/api/v1/reports", params={"finding_id": a.findings[1].finding_id, "limit": 1}).json()
    assert data["total"] == 2
    assert data["reports"][0]["report_id"] == str(reports[1].report_id)
    second = backend.get("/api/v1/reports", params={"finding_id": a.findings[1].finding_id, "limit": 1, "offset": 1}).json()
    assert second["reports"][0]["report_id"] == str(reports[0].report_id)
    assert backend.get("/api/v1/reports", params={"finding_id": str(UUID(int=99))}).json()["total"] == 0
    assert backend.get("/api/v1/reports", params={"finding_id": "invalid"}).status_code == 422


def test_origins_disambiguate_equal_local_line_numbers(provenance):
    a, b, _, backend = provenance
    data = backend.get("/api/v1/findings").json()
    origins = data["origins"]
    assert origins[a.findings[0].finding_id]["group_ids"] == ["group-100-1"]
    assert origins[a.findings[2].finding_id]["group_ids"] == ["group-100-1", "group-100-2"]
    assert origins[a.findings[0].finding_id]["analysis"]["created_at"] == "2026-12-01T10:00:00Z"
    assert origins[b.findings[0].finding_id]["analysis"]["log_format"] == "ssh"
    assert a.findings[0].source_lines == b.findings[0].source_lines == [1]
    assert origins[a.findings[0].finding_id]["analysis"]["analysis_id"] != origins[b.findings[0].finding_id]["analysis"]["analysis_id"]


def test_analysis_list_is_paginated_searchable_and_read_only(provenance):
    a, b, _, backend = provenance
    raw = sqlite_repo.pobierz_analize(a.analysis_id)
    first = backend.get("/api/v1/analyses", params={"limit": 1}).json()
    assert first["total"] == 2 and first["analyses"][0]["analysis_id"] == b.analysis_id
    second = backend.get("/api/v1/analyses", params={"limit": 1, "offset": 1}).json()
    assert second["analyses"][0]["analysis_id"] == a.analysis_id
    assert backend.get("/api/v1/analyses", params={"query": "HDFS"}).json()["total"] == 1
    assert backend.get("/api/v1/analyses", params={"query": "%"}).json()["total"] == 0
    assert sqlite_repo.pobierz_analize(a.analysis_id) == raw
    for params in ({"limit": 101}, {"offset": -1}, {"query": "x" * 513}):
        assert backend.get("/api/v1/analyses", params=params).status_code == 422


def test_history_and_report_show_saved_priorities_without_inference(provenance, captured_tables):
    _, _, reports, _ = provenance
    page = open_page("history")
    rows = captured_tables["reports"]
    assert any("Brak dołączonej oceny" in row["values"][5] for row in rows)
    assert {row["priority"] for row in rows} == {None, "high", "critical", "low", "unassessed"}
    page = open_page("report", report_id=str(reports[1].report_id))
    assert not page.exception and not page.error
    assert any("Najwyższy priorytet wskazań" in item.value and "Wysoki" in item.value for item in page.markdown)
    assert any("Dołączone wskazania: 3" in item.value for item in page.caption)
    assert len(page.dataframe[0].value) == 3
    page = open_page("report", report_id=str(reports[2].report_id))
    assert any("Najwyższy priorytet wskazań" in item.value and "Brak dołączonej oceny" in item.value for item in page.markdown)
    assert not page.dataframe


def test_report_finding_selection_shows_only_its_original_sources(provenance, monkeypatch):
    a, _, reports, _ = provenance
    monkeypatch.setattr(streamlit, "dataframe", lambda *args, **kwargs: SimpleNamespace(selection=SimpleNamespace(rows=[1])))
    page = open_page("report", report_id=str(reports[1].report_id))
    assert not page.exception
    assert any("Szczegóły wybranego wskazania" == item.label for item in page.expander)
    assert any(item.value == a.findings[1].reason for item in page.text)
    assert page.code[0].value == a.events[1].raw
    assert "raw-100-1" not in page.code[0].value


def test_findings_filter_selects_source_analysis_and_preserves_choice(provenance, captured_tables):
    a, b, _, _ = provenance
    page = open_page("findings")
    assert {row["analysis"]["id"] for row in captured_tables["findings"]} == {a.analysis_id, b.analysis_id}
    assert all(len(row["values"]) == 8 for row in captured_tables["findings"])
    page.selectbox(key="finding_analysis_id").set_value(b.analysis_id).run()
    assert page.query_params["analysis_id"] == b.analysis_id
    assert len(captured_tables["findings"]) == 1
    assert captured_tables["findings"][0]["analysis"]["id"] == b.analysis_id
    page.selectbox(key="finding_analysis_id").set_value("all").run()
    assert "analysis_id" not in page.query_params and len(captured_tables["findings"]) == 4
    page.text_input(key="analysis_search").set_value("HDFS").run()
    assert any("hdfs" in item for item in page.selectbox(key="finding_analysis_id").options)
    assert not any("ssh" in item for item in page.selectbox(key="finding_analysis_id").options)
    assert not page.exception


def test_related_report_navigation_returns_to_same_finding(provenance, monkeypatch):
    a, _, reports, _ = provenance
    def select_first(*args, **kwargs):
        return SimpleNamespace(selection=SimpleNamespace(rows=[0]))
    monkeypatch.setattr(streamlit, "dataframe", select_first)
    page = open_page("finding", finding_id=a.findings[1].finding_id, analysis_id=a.analysis_id)
    assert not page.exception and not page.error
    assert any("Analiza źródłowa: " + a.analysis_id == item.value for item in page.text)
    page.button(key="open_related_report").click().run()
    assert page.query_params["report_id"] == str(reports[1].report_id)
    page.button(key="back_from_report").click().run()
    assert page.query_params["finding_id"] == a.findings[1].finding_id
    page.button(key="finding_source_analysis").click().run()
    assert page.query_params["view"] == "analysis" and page.query_params["analysis_id"] == a.analysis_id
    assert not page.exception and not page.error


def test_unassessed_is_distinct_from_no_attached_finding():
    assert priority_summary({}) == {"highest_priority": None, "priority_counts": {}}
    assert priority_summary({"finding": {"finding_id": "old-id"}}) == {"highest_priority": "unassessed", "priority_counts": {"unassessed": 1}}


def test_analysis_filter_can_reach_analyses_beyond_first_hundred(provenance, captured_tables):
    a, _, _, _ = provenance
    for number in range(300, 401):
        analysis = build_analysis(number, "hdfs")
        sqlite_repo.zapisz_analize(analysis.model_dump_json())
    with closing(sqlite3.connect(sqlite_repo.SCIEZKA_BAZY)) as connection:
        connection.execute("UPDATE analizy SET created_at=? WHERE analysis_id=?", ("2000-01-01T10:00:00Z", a.analysis_id))
        connection.commit()
    page = open_page("findings")
    assert page.number_input(key="analysis_choices_page").value == 1
    page.number_input(key="analysis_choices_page").set_value(3).run()
    page.selectbox(key="finding_analysis_id").set_value(a.analysis_id).run()
    assert page.query_params["analysis_id"] == a.analysis_id
    assert len(captured_tables["findings"]) == 3
    assert not page.exception and not page.error


def test_missing_analysis_metadata_is_not_taken_from_another_analysis(provenance, captured_tables):
    a, _, _, backend = provenance
    with closing(sqlite3.connect(sqlite_repo.SCIEZKA_BAZY)) as connection:
        connection.execute("DELETE FROM analizy WHERE analysis_id=?", (a.analysis_id,))
        connection.commit()
    data = backend.get("/api/v1/findings", params={"analysis_id": a.analysis_id}).json()
    assert all(item["analysis"] is None for item in data["origins"].values())
    assert all(item["group_ids"] == [] for item in data["origins"].values())
    page = open_page("findings", analysis_id=a.analysis_id)
    assert not page.exception and not page.error
    assert len(captured_tables["findings"]) == 3
    assert all(row["analysis"]["id"] == a.analysis_id for row in captured_tables["findings"])
    assert all(row["analysis"]["created"] == "Data analizy niedostępna" for row in captured_tables["findings"])


def test_analysis_list_read_does_not_create_database(tmp_path, monkeypatch):
    path = tmp_path / "missing" / "reports.sqlite3"
    monkeypatch.setattr(sqlite_repo, "SCIEZKA_BAZY", path)
    data = TestClient(app).get("/api/v1/analyses").json()
    assert data["total"] == 0 and data["analyses"] == []
    assert not path.parent.exists()
