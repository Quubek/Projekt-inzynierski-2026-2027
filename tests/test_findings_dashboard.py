import json
import sqlite3
from datetime import date, datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import httpx
import pytest
import streamlit
from fastapi.testclient import TestClient
from streamlit.testing.v1 import AppTest

from log_analyzer.api.main import app
from log_analyzer.contracts import AnalysisHistory, AnalysisResponse, Finding, FindingAnalysisGroup, GroupedFindingHistory
from log_analyzer.dashboard import api_client, findings as findings_dashboard
from log_analyzer.dashboard.api_client import ReportsApi
from log_analyzer.reporting import ollama_klient
from log_analyzer.storage import sqlite_repo
from test_report_history import make_report


ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "src/log_analyzer/dashboard/app.py"
WARN = "081109 203615 148 WARN dfs.DataNode$DataXceiver: 10.0.0.1:50010:Got exception while serving blk_1 to /10.0.0.2:"


@pytest.fixture
def connected_api(monkeypatch, model_artifacts):
    backend = TestClient(app)
    analysis = backend.post("/api/v1/analyze", json={"logs": [WARN], "log_format": "hdfs", "data_scope": "sample"}).json()

    def respond(request):
        response = backend.request(request.method, request.url.path, params=request.url.params,
                                   json=json.loads(request.content) if request.content else None)
        return httpx.Response(response.status_code, json=response.json())

    monkeypatch.setattr(api_client, "ReportsApi", lambda url: ReportsApi(url, transport=httpx.MockTransport(respond)))
    return backend, analysis


@pytest.fixture
def fake_finding_tables(monkeypatch):
    def render(groups, *, expanded_id, details, analysis_reports=None, analysis_report_errors=None):
        analysis_reports = analysis_reports or {}
        analysis_report_errors = analysis_report_errors or {}

        def emit(event):
            streamlit.session_state["_test_finding_event"] = event
            findings_dashboard._select_finding("_test_finding_event")

        streamlit.button("Sortuj ocenę", key="test_sort_score",
                         on_click=emit, args=({"sort_by": "score"},))
        for group in groups:
            analysis_id = group.analysis_id
            if analysis_report_errors.get(analysis_id):
                streamlit.error(analysis_report_errors[analysis_id])
            streamlit.button("Wygeneruj raport", key=f"generate_analysis_report_{analysis_id}",
                             disabled=bool(analysis_reports.get(analysis_id)), on_click=emit,
                             args=({"action": "generate_analysis", "analysis_id": analysis_id},))
            if analysis_reports.get(analysis_id):
                streamlit.button("Otwórz raport", key=f"open_analysis_report_{analysis_id}",
                                 on_click=emit,
                                 args=({"action": "open_analysis_report", "analysis_id": analysis_id},))
        for item in (item for group in groups for item in group.findings):
            def select(finding_id=item.finding_id):
                emit({"action": "select", "id": finding_id,
                      "expanded": streamlit.session_state.get("expanded_finding_id") != finding_id})
            streamlit.button(findings_dashboard._finding_table_row(item)["values"][1],
                             key=f"finding_row_{item.finding_id}", on_click=select)
        if details and details.get("error"):
            streamlit.error(details["error"])
        elif details:
            streamlit.code(details["raw"])
            streamlit.download_button("Pobierz źródła JSON", details["download"], file_name="sources.json")
            if details["report_error"]:
                streamlit.error(details["report_error"])
            streamlit.button("Generuj raport wykrycia", key=f"generate_finding_report_{expanded_id}",
                             disabled=bool(details["report_id"]), on_click=emit,
                             args=({"action": "generate", "id": expanded_id},))
            if details["report_id"]:
                streamlit.button("Otwórz raport", key=f"open_finding_report_{expanded_id}",
                                 on_click=emit, args=({"action": "open_report", "id": expanded_id},))

    monkeypatch.setattr(findings_dashboard, "_render_finding_table", render)


def test_findings_list_detail_and_report_roundtrip(connected_api, monkeypatch):
    backend, analysis = connected_api
    llm = MagicMock()
    llm.chat.return_value = SimpleNamespace(message=SimpleNamespace(content=json.dumps({
        "obserwacja": "Wyjątek podczas udostępniania bloku.",
        "ograniczenia_oceny": ["Przyczyna wyjątku nie jest znana."],
        "zalecenia": ["Sprawdzić kontekst operacji.", "Przejrzeć powiązane logi węzła."],
    })))
    monkeypatch.setattr(ollama_klient, "Client", lambda **kwargs: llm)
    page = AppTest.from_file(str(APP), default_timeout=15)
    page.query_params.update(view="finding", finding_id=analysis["findings"][0]["finding_id"])
    page.run()
    assert not page.exception and not page.error
    assert "reguły" in page.warning[0].value.casefold()
    assert WARN in page.code[0].value
    page.button(key="prepare_finding_report").click().run()
    assert not page.exception and not page.error
    llm.chat.assert_not_called()
    page.button(key="confirm_generate_report").click().run()
    assert not page.exception and page.title[0].value == "Szczegóły raportu"
    report = backend.get(f"/api/v1/reports/{page.query_params['report_id']}").json()
    assert report["finding"]["finding_id"] == analysis["findings"][0]["finding_id"]
    assert report["event_ids"] == analysis["findings"][0]["event_ids"]
    assert report["czas_zrodlowy_od"] == "2008-11-09T20:36:15"
    page.button(key="back_from_report").click().run()
    assert not page.exception and page.title[0].value == "Szczegóły wykrycia"
    page.button(key="prepare_finding_report").click().run()
    assert page.button(key="open_prepared_report")
    llm.chat.assert_called_once()


def test_finding_table_details_keep_source_events_and_rules(connected_api, monkeypatch):
    _, analysis_data = connected_api
    analysis = AnalysisResponse.model_validate(analysis_data)
    finding = analysis.findings[0]
    monkeypatch.setattr(findings_dashboard.st, "session_state", {})
    details = findings_dashboard._finding_details_data(finding, analysis)
    assert details["id"] == finding.finding_id
    assert details["rules"] == [rule.model_dump() for rule in findings_dashboard.finding_rules(finding)]
    assert details["raw"] == WARN
    assert details["events"][0]["message"] == analysis.events[0].message
    assert json.loads(details["download"])[0]["raw"] == WARN


def test_findings_selection_and_filters_use_real_api(connected_api, fake_finding_tables):
    backend, analysis = connected_api
    finding_id = analysis["findings"][0]["finding_id"]
    page = AppTest.from_file(str(APP), default_timeout=15)
    page.query_params["view"] = "findings"
    page.run()
    assert not page.exception and not page.error
    assert not page.expander
    assert not any(item.value == "Filtry wykryć" for item in page.subheader)
    assert page.selectbox(key="finding_priority")
    assert page.selectbox(key="finding_rule")
    assert page.text_input(key="finding_query")
    page.text_input(key="finding_query").set_value("not-present").run()
    assert page.info and not page.exception
    page.text_input(key="finding_query").set_value("10.0.0.1").run()
    assert not any(button.key == "open_finding" for button in page.button)
    page.button(key=f"finding_row_{finding_id}").click().run()
    assert not page.exception and page.title[0].value == "Historia analiz"
    assert WARN in page.code[0].value
    assert page.button(key=f"generate_finding_report_{finding_id}")
    assert page.get("download_button")
    page.button(key=f"finding_row_{finding_id}").click().run()
    assert not page.exception and not page.code


def test_findings_filter_uses_analysis_date_and_preserves_it(connected_api, fake_finding_tables):
    _, analysis = connected_api
    finding_id = analysis["findings"][0]["finding_id"]
    with sqlite3.connect(sqlite_repo.SCIEZKA_BAZY) as connection:
        connection.execute("UPDATE analizy SET created_at=? WHERE analysis_id=?",
                           ("2026-02-01T23:59:59.999999+00:00", analysis["analysis_id"]))
    page = AppTest.from_file(str(APP), default_timeout=15)
    page.query_params["view"] = "findings"
    page.run()
    page.date_input(key="finding_date_from").set_value(date(2026, 2, 1)).run()
    page.date_input(key="finding_date_to").set_value(date(2026, 2, 1)).run()
    assert not page.exception and page.button(key=f"finding_row_{finding_id}")
    page.date_input(key="finding_date_to").set_value(date(2026, 1, 31)).run()
    assert any("Data początkowa" in item.value for item in page.warning)
    assert not page.exception
    page.date_input(key="finding_date_to").set_value(date(2026, 2, 1)).run()
    page.button(key="back_to_home").click().run()
    page.button(key="tile_findings").click().run()
    assert page.date_input(key="finding_date_from").value == date(2026, 2, 1)
    assert page.date_input(key="finding_date_to").value == date(2026, 2, 1)
    assert page.button(key=f"finding_row_{finding_id}")
    page.date_input(key="finding_date_from").set_value(None).run()
    page.date_input(key="finding_date_to").set_value(date(2026, 1, 31)).run()
    assert page.info and not page.exception


def test_sorting_in_findings_view_keeps_row_interaction(connected_api, fake_finding_tables):
    _, analysis = connected_api
    finding_id = analysis["findings"][0]["finding_id"]
    page = AppTest.from_file(str(APP), default_timeout=15)
    page.query_params["view"] = "findings"
    page.run()
    page.button(key="test_sort_score").click().run()
    assert not page.exception and not page.error
    assert page.session_state["finding_sort_order"] == "asc"
    page.button(key=f"finding_row_{finding_id}").click().run()
    assert WARN in page.code[0].value
    page.button(key="test_sort_score").click().run()
    assert not page.exception and page.session_state["finding_sort_order"] == "desc"
    assert not page.code


def test_inline_finding_report_returns_to_expanded_row(connected_api, monkeypatch, fake_finding_tables):
    backend, analysis = connected_api
    finding_id = analysis["findings"][0]["finding_id"]
    llm = MagicMock()
    llm.chat.return_value = SimpleNamespace(message=SimpleNamespace(content=json.dumps({
        "obserwacja": "Wyjątek podczas udostępniania bloku.",
        "ograniczenia_oceny": ["Przyczyna wyjątku nie jest znana."],
        "zalecenia": ["Sprawdzić kontekst operacji.", "Przejrzeć powiązane logi węzła."],
    })))
    monkeypatch.setattr(ollama_klient, "Client", lambda **kwargs: llm)
    page = AppTest.from_file(str(APP), default_timeout=15)
    page.query_params.update(view="findings", analysis_id=analysis["analysis_id"])
    page.run()
    page.button(key=f"finding_row_{finding_id}").click().run()
    page.button(key=f"generate_finding_report_{finding_id}").click().run()
    assert not page.exception and not page.error
    assert page.query_params["view"] == "report_preview"
    llm.chat.assert_not_called()
    page.button(key="confirm_generate_report").click().run()
    assert page.title[0].value == "Szczegóły raportu"
    report = backend.get(f"/api/v1/reports/{page.query_params['report_id']}").json()
    assert report["finding"]["finding_id"] == finding_id
    page.button(key="back_from_report").click().run()
    assert not page.exception and page.title[0].value == "Historia analiz"
    assert page.query_params["analysis_id"] == analysis["analysis_id"]
    assert WARN in page.code[0].value
    assert page.button(key=f"generate_finding_report_{finding_id}").disabled
    page.button(key=f"open_finding_report_{finding_id}").click().run()
    assert page.title[0].value == "Szczegóły raportu"
    llm.chat.assert_called_once()


def test_inline_report_failure_can_be_retried(connected_api, monkeypatch, fake_finding_tables):
    _, analysis = connected_api
    finding_id = analysis["findings"][0]["finding_id"]
    report = make_report(1, "2026-12-01T10:00:00Z", "server01")
    sqlite_repo.zapisz_raport(report.model_dump_json())
    generate = MagicMock(side_effect=[api_client.ReportsApiError("Raport niedostępny"),
                                      report])
    monkeypatch.setattr(ReportsApi, "generate_report", generate)
    page = AppTest.from_file(str(APP), default_timeout=15)
    page.query_params["view"] = "findings"
    page.run()
    page.button(key=f"finding_row_{finding_id}").click().run()
    page.button(key=f"generate_finding_report_{finding_id}").click().run()
    generate.assert_not_called()
    page.button(key="confirm_generate_report").click().run()
    assert not page.exception
    assert [error.value for error in page.error] == ["Raport niedostępny"]
    assert page.button(key="confirm_generate_report").disabled is False
    page.button(key="confirm_generate_report").click().run()
    assert not page.exception
    page.button(key="back_from_report").click().run()
    assert page.button(key=f"open_finding_report_{finding_id}")
    assert generate.call_count == 2


def test_findings_pagination_above_and_below_results(monkeypatch, fake_finding_tables):
    findings = [
        Finding(finding_id=f"finding-{i}", analysis_id="analysis", rule_ids=[], title=f"Wykrycie {i}",
                reason="Test", event_ids=["event"], source_lines=[i + 1])
        for i in range(35)
    ]
    client = MagicMock()
    client.__enter__.return_value = client
    client.analyses.return_value = AnalysisHistory(analyses=[], total=0, limit=50, offset=0)

    def get_findings(limit, offset=0, **params):
        filtered = findings
        if params.get("query") == "jeden":
            filtered = findings[:1]
        elif params.get("query") == "brak":
            filtered = []
        items = filtered[offset:offset + limit]
        groups = [{"analysis_id": "analysis", "created_at": None, "findings": items,
                   "continued_from_previous": offset > 0, "continues_on_next": offset + limit < len(filtered)}] if items else []
        return GroupedFindingHistory(groups=groups, total=len(filtered), limit=limit, offset=offset)

    client.grouped_findings.side_effect = get_findings
    monkeypatch.setattr(api_client, "ReportsApi", lambda url: client)
    page = AppTest.from_file(str(APP), default_timeout=15)
    page.query_params["view"] = "findings"
    page.run()
    assert not page.exception
    assert page.button(key="finding_row_finding-0")
    assert not any(button.key == "finding_row_finding-30" for button in page.button)
    assert not page.dataframe
    client.finding.assert_not_called()
    client.analysis.assert_not_called()
    client.finding.side_effect = api_client.ReportsApiError("Nie można pobrać wykrycia.")
    page.button(key="finding_row_finding-0").click().run()
    assert [error.value for error in page.error] == ["Nie można pobrać wykrycia."]
    assert page.button(key="finding_row_finding-1")
    page.button(key="finding_row_finding-1").click().run()
    assert [error.value for error in page.error] == ["Nie można pobrać wykrycia."]
    assert client.finding.call_args.args == ("finding-1",)
    page.text_input(key="finding_query").set_value("jeden").run()
    assert not page.error
    page.text_input(key="finding_query").set_value("").run()
    assert page.button(key="finding_prev").disabled
    assert page.button(key="finding_prev_bottom").disabled
    assert not page.button(key="finding_next").disabled
    assert not page.button(key="finding_next_bottom").disabled
    assert sum("Strona 1 z 2" in item.value for item in page.caption) == 2
    page.button(key="finding_next_bottom").click().run()
    assert not page.exception
    assert page.button(key="finding_row_finding-30")
    assert not any(button.key == "finding_row_finding-0" for button in page.button)
    assert not page.button(key="finding_prev").disabled
    assert not page.button(key="finding_prev_bottom").disabled
    assert page.button(key="finding_next").disabled
    assert page.button(key="finding_next_bottom").disabled
    assert sum("Strona 2 z 2" in item.value for item in page.caption) == 2
    assert any(call.kwargs.get("offset") == 30 for call in client.grouped_findings.call_args_list)
    page.button(key="finding_prev").click().run()
    assert page.button(key="finding_row_finding-0")
    page.button(key="finding_next").click().run()
    page.text_input(key="finding_query").set_value("jeden").run()
    assert not page.exception
    assert page.button(key="finding_row_finding-0")
    assert not any(button.key == "finding_row_finding-1" for button in page.button)
    assert page.button(key="finding_next_bottom").disabled
    assert sum("Strona 1 z 1" in item.value for item in page.caption) == 2
    page.text_input(key="finding_query").set_value("brak").run()
    assert page.info and not page.exception
    assert not page.dataframe


def test_finding_table_preserves_separate_columns():
    finding = Finding(finding_id="f1", analysis_id="a1", rule_ids=[], title="Przykład",
                      reason="Test", event_ids=["e1"], source_lines=[7], node="host")
    row = findings_dashboard._finding_table_row(finding)
    assert row["id"] == "f1"
    assert row["values"][1:6] == ["Przykład", "7", "host", "1", "Brak"]
    assert len(row["values"]) == 9


def test_finding_table_passes_group_dates_and_continuation(monkeypatch):
    item = Finding(finding_id="f1", analysis_id="a1", rule_ids=[], title="Przykład",
                   reason="Test", event_ids=["e1"])
    group = FindingAnalysisGroup(analysis_id="a1", created_at=datetime(2026, 12, 12, 13, 30, tzinfo=timezone.utc),
                                 findings=[item], continued_from_previous=True, continues_on_next=True)
    component = MagicMock()
    monkeypatch.setattr(findings_dashboard, "_finding_table", component)
    monkeypatch.setattr(findings_dashboard.st, "session_state", {})
    findings_dashboard._render_finding_table([group], expanded_id=None, details=None)
    assert component.call_args.kwargs["rows"][0]["analysis"] == {
        "id": "a1", "created": "12.12.2026 13:30:00 UTC",
        "continued_from_previous": True, "continues_on_next": True,
    }


def test_grouped_findings_page_boundaries_sorting_and_filters(tmp_path, monkeypatch):
    monkeypatch.setattr(sqlite_repo, "SCIEZKA_BAZY", tmp_path / "groups.sqlite3")
    for analysis_id, count in (("older", 15), ("newer", 22)):
        items = [Finding(finding_id=f"{analysis_id}-{i:02}", analysis_id=analysis_id,
                         rule_ids=[], title=f"Wykrycie {i:02}", reason="Test",
                         event_ids=["e"], source_lines=[i], priority="high" if i < 2 else "low")
                 for i in range(count)]
        sqlite_repo.zapisz_analize(json.dumps({
            "analysis_id": analysis_id, "findings": [item.model_dump() for item in items],
        }))
    with sqlite3.connect(sqlite_repo.SCIEZKA_BAZY) as connection:
        connection.execute("UPDATE analizy SET created_at=? WHERE analysis_id='older'", ("2026-01-01T10:00:00+00:00",))
        connection.execute("UPDATE analizy SET created_at=? WHERE analysis_id='newer'", ("2026-02-01T11:00:00+00:00",))
    with TestClient(app) as client:
        params = {"limit": 30, "sort_by": "source_lines", "sort_order": "desc"}
        first = client.get("/api/v1/findings/grouped", params=params)
        second = client.get("/api/v1/findings/grouped", params={**params, "offset": 30})
        assert first.status_code == second.status_code == 200
        one, two = first.json(), second.json()
        assert one["total"] == two["total"] == 37
        assert [group["analysis_id"] for group in one["groups"]] == ["newer", "older"]
        assert [len(group["findings"]) for group in one["groups"]] == [22, 8]
        assert one["groups"][0]["created_at"].startswith("2026-02-01T11:00:00")
        assert one["groups"][1]["continues_on_next"]
        assert two["groups"][0]["continued_from_previous"]
        assert not two["groups"][0]["continues_on_next"]
        combined = one["groups"][1]["findings"] + two["groups"][0]["findings"]
        assert [item["source_lines"][0] for item in combined] == list(reversed(range(15)))
        filtered = client.get("/api/v1/findings/grouped", params={"priority": "high"}).json()
        assert filtered["total"] == 4
        assert all(not group["continues_on_next"] for group in filtered["groups"])
        ascending = client.get("/api/v1/findings/grouped", params={"sort_by": "analysis", "sort_order": "asc"}).json()
        assert ascending["groups"][0]["analysis_id"] == "older"
        descending = client.get("/api/v1/findings/grouped", params={"sort_by": "analysis", "sort_order": "desc"}).json()
        assert descending["groups"][0]["analysis_id"] == "newer"
        boundary = client.get("/api/v1/findings/grouped", params={"limit": 22, "offset": 22}).json()
        assert boundary["groups"][0]["analysis_id"] == "older"
        assert not boundary["groups"][0]["continued_from_previous"]
    with sqlite3.connect(sqlite_repo.SCIEZKA_BAZY) as connection:
        connection.execute("DROP TABLE analizy")
    missing = sqlite_repo.pobierz_wykrycia(grouped=True)
    assert missing["total"] == 37
    assert all(group["created_at"] is None for group in missing["groups"])
    assert sqlite_repo.pobierz_wykrycia(grouped=True, analysis_date_from="2026-01-01")["total"] == 0


def test_grouped_findings_analysis_date_range_is_inclusive(tmp_path, monkeypatch):
    monkeypatch.setattr(sqlite_repo, "SCIEZKA_BAZY", tmp_path / "dates.sqlite3")
    for analysis_id, created in (
        ("before", "2026-01-01T23:59:59.999999+00:00"),
        ("start", "2026-01-02T00:00:00.000000+00:00"),
        ("end", "2026-01-02T23:59:59.999999+00:00"),
        ("after", "2026-01-03T00:00:00.000000+00:00"),
    ):
        finding = Finding(finding_id=analysis_id, analysis_id=analysis_id, rule_ids=[],
                          title=analysis_id, reason="Test", event_ids=["event"], priority="high")
        sqlite_repo.zapisz_analize(json.dumps({"analysis_id": analysis_id, "findings": [finding.model_dump()]}))
        with sqlite3.connect(sqlite_repo.SCIEZKA_BAZY) as connection:
            connection.execute("UPDATE analizy SET created_at=? WHERE analysis_id=?", (created, analysis_id))
    with TestClient(app) as client:
        endpoint = "/api/v1/findings/grouped"
        params = {"analysis_date_from": "2026-01-02", "analysis_date_to": "2026-01-02", "priority": "high"}
        first = client.get(endpoint, params={**params, "limit": 1})
        second = client.get(endpoint, params={**params, "limit": 1, "offset": 1})
        assert first.status_code == second.status_code == 200
        assert first.json()["total"] == second.json()["total"] == 2
        assert {first.json()["groups"][0]["analysis_id"], second.json()["groups"][0]["analysis_id"]} == {"start", "end"}
        assert client.get(endpoint, params={"analysis_date_from": "2026-01-03"}).json()["total"] == 1
        assert client.get(endpoint, params={"analysis_date_to": "2026-01-01"}).json()["total"] == 1
        assert client.get(endpoint, params={"analysis_date_from": "2026-01-03", "analysis_date_to": "2026-01-02"}).status_code == 422
        assert client.get(endpoint, params={"analysis_date_from": "2026-02-30"}).status_code == 422


def test_table_selection_toggles_only_visible_findings(monkeypatch):
    state = {"finding_table": {"action": "select", "id": "f1", "expanded": True}, "visible_finding_ids": ["f1"]}
    monkeypatch.setattr(findings_dashboard.st, "session_state", state)
    findings_dashboard._select_finding("finding_table")
    assert state["expanded_finding_id"] == "f1"
    state["finding_table"]["expanded"] = False
    findings_dashboard._select_finding("finding_table")
    assert state["expanded_finding_id"] is None
    state["finding_table"] = {"action": "select", "id": "other", "expanded": True}
    findings_dashboard._select_finding("finding_table")
    assert state["expanded_finding_id"] is None


def test_table_sort_toggle_resets_page_and_expansion(monkeypatch):
    state = {"finding_table": {"sort_by": "score"}, "finding_page": 4, "expanded_finding_id": "f1"}
    monkeypatch.setattr(findings_dashboard.st, "session_state", state)
    findings_dashboard._select_finding("finding_table")
    assert (state["finding_sort_by"], state["finding_sort_order"], state["finding_page"]) == ("score", "asc", 1)
    assert "expanded_finding_id" not in state
    findings_dashboard._select_finding("finding_table")
    assert state["finding_sort_order"] == "desc"
    state["finding_table"] = {"sort_by": "node"}
    findings_dashboard._select_finding("finding_table")
    assert (state["finding_sort_by"], state["finding_sort_order"]) == ("node", "asc")
    state["finding_table"] = {"sort_by": "analysis"}
    findings_dashboard._select_finding("finding_table")
    assert (state["finding_sort_by"], state["finding_sort_order"]) == ("analysis", "asc")
    findings_dashboard._select_finding("finding_table")
    assert state["finding_sort_order"] == "desc"


@pytest.fixture
def sortable_findings_api(tmp_path, monkeypatch):
    monkeypatch.setattr(sqlite_repo, "SCIEZKA_BAZY", tmp_path / "sort.sqlite3")
    common = {"analysis_id": "a1", "reason": "Test"}
    findings = [
        Finding(**common, finding_id="a", title="Zebra", priority="low", source="ml", score=0.9,
                rule_ids=["HDFS-001"], source_lines=[10], node="beta", event_ids=["1", "2"]),
        Finding(**common, finding_id="b", title="Alpha", priority="high", source="ml", score=0.2,
                rule_ids=["SSH-001"], source_lines=[2], node="alpha", event_ids=["1"]),
        Finding(**common, finding_id="c", title="inne", priority="medium", source="rules",
                rule_ids=["HDFS-002"], source_lines=[], node=None, event_ids=["1", "2", "3"]),
        Finding(**common, finding_id="d", title="Gamma", priority="unassessed", source="both",
                rule_ids=[], source_lines=[1], node="omega", event_ids=["1"]),
    ]
    sqlite_repo.zapisz_analize(json.dumps({"analysis_id": "a1", "findings": [item.model_dump() for item in findings]}))
    with TestClient(app) as client:
        yield client


@pytest.mark.parametrize(("field", "expected"), [
    ("priority", ["d", "a", "c", "b"]),
    ("title", ["b", "d", "c", "a"]),
    ("source_lines", ["d", "b", "a", "c"]),
    ("node", ["b", "a", "d", "c"]),
    ("event_count", ["b", "d", "a", "c"]),
    ("rules", ["d", "c", "a", "b"]),
    ("source", ["a", "b", "c", "d"]),
    ("score", ["b", "a", "c", "d"]),
])
def test_api_sorts_all_results_before_pagination(sortable_findings_api, field, expected):
    client = sortable_findings_api
    first = client.get("/api/v1/findings", params={"sort_by": field, "limit": 2}).json()
    second = client.get("/api/v1/findings", params={"sort_by": field, "limit": 2, "offset": 2}).json()
    assert first["total"] == second["total"] == 4
    assert [item["finding_id"] for item in first["findings"] + second["findings"]] == expected


def test_api_sort_descending_missing_values_filters_and_validation(sortable_findings_api):
    client = sortable_findings_api
    response = client.get("/api/v1/findings")
    assert [item["finding_id"] for item in response.json()["findings"]] == ["b", "c", "a", "d"]
    response = client.get("/api/v1/findings", params={"sort_by": "score", "sort_order": "desc"})
    assert [item["finding_id"] for item in response.json()["findings"]] == ["a", "b", "c", "d"]
    response = client.get("/api/v1/findings", params={"sort_by": "source_lines", "priority": "high"})
    assert [item["finding_id"] for item in response.json()["findings"]] == ["b"]
    assert client.get("/api/v1/findings", params={"sort_by": "unknown"}).status_code == 422
    assert client.get("/api/v1/findings", params={"sort_order": "bad"}).status_code == 422


def test_outlier_score_sort_uses_displayed_score_and_places_invalid_last(tmp_path, monkeypatch):
    monkeypatch.setattr(sqlite_repo, "SCIEZKA_BAZY", tmp_path / "outliers.sqlite3")
    findings = [
        Finding(finding_id=ident, analysis_id="a1", title=ident, reason="Test", source="ml",
                rule_ids=[], event_ids=["1"], details={"score_type": "outlier_score", "score": value})
        for ident, value in [("a", "10.5"), ("b", "-2"), ("c", "invalid")]
    ]
    sqlite_repo.zapisz_analize(json.dumps({"analysis_id": "a1", "findings": [item.model_dump() for item in findings]}))
    result = sqlite_repo.pobierz_wykrycia(sort_by="score", sort_order="asc")
    assert [item["finding_id"] for item in result["findings"]] == ["b", "a", "c"]
    assert "Brak wyniku liczbowego" in findings_dashboard._finding_score(findings[-1])


def test_report_cannot_use_finding_from_another_analysis(connected_api):
    backend, analysis = connected_api
    second = backend.post("/api/v1/analyze", json={"logs": [WARN]}).json()
    response = backend.post(f"/api/v1/analyses/{second['analysis_id']}/reports", json={"finding_id": analysis["findings"][0]["finding_id"]})
    assert response.status_code == 422


def test_report_requires_exactly_one_source(connected_api):
    backend, analysis = connected_api
    url = f"/api/v1/analyses/{analysis['analysis_id']}/reports"
    assert backend.post(url, json={}).status_code == 422
    assert backend.post(url, json={"group_id": "blk_1", "finding_id": analysis["findings"][0]["finding_id"]}).status_code == 422


def test_analysis_filters_show_level_and_source_details(connected_api, monkeypatch):
    backend, analysis = connected_api
    monkeypatch.setattr(streamlit, "dataframe", lambda *args, **kwargs: SimpleNamespace(selection=SimpleNamespace(rows=[0])))
    page = AppTest.from_file(str(APP), default_timeout=15)
    page.query_params["view"] = "analysis"
    page.session_state["analysis_result"] = analysis
    page.run()
    assert not page.exception
    assert WARN in page.code[0].value
    page.text_input(key=f"search_{analysis['analysis_id']}").set_value("not-present").run()
    assert not page.exception and not page.code


def test_findings_page_has_no_manual_case_status(connected_api):
    _, analysis = connected_api
    page = AppTest.from_file(str(APP), default_timeout=15)
    page.query_params.update(view="finding", finding_id=analysis["findings"][0]["finding_id"])
    page.run()
    assert not page.exception
    assert all("Zamknij" not in button.label for button in page.button)
    assert all("status" not in widget.label.lower() for widget in page.selectbox)


def test_analysis_column_report_prepares_all_findings_and_returns(connected_api, monkeypatch, fake_finding_tables):
    backend, _ = connected_api
    second_warn = "081109 203616 149 WARN dfs.DataNode$DataXceiver: 10.0.0.3:50010:Got exception while serving blk_2 to /10.0.0.4:"
    multi = backend.post("/api/v1/analyze", json={
        "logs": [WARN, second_warn], "log_format": "hdfs", "data_scope": "sample",
    }).json()
    analysis_id = multi["analysis_id"]
    assert len(multi["findings"]) == 2
    llm = MagicMock()
    llm.chat.return_value = SimpleNamespace(message=SimpleNamespace(content=json.dumps({
        "obserwacja": "Wyjątki podczas udostępniania bloków na dwóch węzłach.",
        "ograniczenia_oceny": ["Próbka danych."],
        "zalecenia": ["Sprawdzić logi węzłów.", "Zweryfikować stan replikacji bloków."],
    })))
    monkeypatch.setattr(ollama_klient, "Client", lambda **kwargs: llm)
    page = AppTest.from_file(str(APP), default_timeout=15)
    page.query_params["view"] = "findings"
    page.run()
    # Filtrujemy tabelę do jednego węzła, ale przycisk pod datą analizy obejmuje wszystkie wykrycia tej analizy.
    page.text_input(key="finding_query").set_value("10.0.0.3").run()
    assert not page.exception and page.title[0].value == "Historia analiz"
    assert page.button(key=f"generate_analysis_report_{analysis_id}").disabled is False
    page.button(key=f"generate_analysis_report_{analysis_id}").click().run()
    assert not page.exception and not page.error
    assert page.query_params["view"] == "report_preview"
    assert page.title[0].value == "Podgląd zakresu raportu"
    llm.chat.assert_not_called()
    page.button(key="confirm_generate_report").click().run()
    assert not page.exception and not page.error
    assert page.title[0].value == "Szczegóły raportu"
    report = backend.get(f"/api/v1/reports/{page.query_params['report_id']}").json()
    assert report["analysis_id"] == analysis_id
    assert report["report_kind"] == "findings"
    assert {item["finding_id"] for item in report["findings"]} == {item["finding_id"] for item in multi["findings"]}
    page.button(key="back_from_report").click().run()
    assert not page.exception and page.title[0].value == "Historia analiz"
    assert page.text_input(key="finding_query").value == "10.0.0.3"
    assert page.button(key=f"generate_analysis_report_{analysis_id}").disabled is True
    page.button(key=f"open_analysis_report_{analysis_id}").click().run()
    assert not page.exception and page.title[0].value == "Szczegóły raportu"
    llm.chat.assert_called_once()


def test_analysis_column_report_handles_fetch_error_and_ignores_hidden_ids(connected_api, monkeypatch, fake_finding_tables):
    _, analysis = connected_api
    analysis_id = analysis["analysis_id"]
    monkeypatch.setattr(ReportsApi, "analysis", MagicMock(side_effect=api_client.ReportsApiError("Brak połączenia z API.")))
    page = AppTest.from_file(str(APP), default_timeout=15)
    page.query_params["view"] = "findings"
    page.run()
    page.button(key=f"generate_analysis_report_{analysis_id}").click().run()
    assert not page.exception
    assert [error.value for error in page.error] == ["Brak połączenia z API."]
    assert page.query_params["view"] == "findings"
    assert page.button(key=f"generate_analysis_report_{analysis_id}").disabled is False

    state = {
        "finding_table": {"action": "generate_analysis", "analysis_id": "hidden"},
        "visible_analysis_finding_ids": {"visible": ["f1"]},
    }
    monkeypatch.setattr(findings_dashboard.st, "session_state", state)
    findings_dashboard._select_finding("finding_table")
    assert "report_draft" not in state
