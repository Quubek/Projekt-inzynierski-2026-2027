"""Przegląd wszystkich wyników powyżej 500 pozycji, filtry źródła i eksporty."""

import json
import shutil
import subprocess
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
from log_analyzer.storage import sqlite_repo


APP = Path(__file__).resolve().parents[1] / "src/log_analyzer/dashboard/app.py"


def large_analysis(count=1001):
    analysis_id = str(UUID(int=1000000))
    events, groups, findings = [], [], []
    for index in range(1, count + 1):
        event_id = f"{analysis_id}:{index}"
        message = f"{'needle' if index <= 120 else 'event'} {index} blk_{index}"
        events.append(NormalizedEvent(event_id=event_id, raw=message, message=message,
            component="component", template="event <*>", template_id=1, source_line=index,
            log_level="ERROR" if index % 2 == 0 else "INFO", block_ids=[f"blk_{index}"]))
        groups.append(EventGroup(group_id=f"blk_{index}", event_ids=[event_id]))
        source = ("rules", "ml", "both")[index % 3]
        findings.append(Finding(finding_id=str(UUID(int=index)), analysis_id=analysis_id,
            rule_ids=[] if source == "ml" else ["LOG-001"], title=f"Wskazanie {index}",
            reason=f"Uzasadnienie {index}", event_ids=[event_id], source_lines=[index], source=source,
            priority="low", node=f"node-{index}", details={"group_id": f"blk_{index}"}))
    return AnalysisResponse(analysis_id=analysis_id, events=events, groups=groups, findings=findings,
                            log_format="hdfs", warnings=[], rules_status="completed")


@pytest.fixture
def results(monkeypatch):
    result = large_analysis()
    sqlite_repo.zapisz_analize(result.model_dump_json())
    backend = TestClient(app)

    def respond(request):
        response = backend.get(request.url.path, params=request.url.params)
        return httpx.Response(response.status_code, json=response.json())

    monkeypatch.setattr(api_client, "ReportsApi", lambda url: ReportsApi(url, transport=httpx.MockTransport(respond)))
    page = AppTest.from_file(str(APP), default_timeout=20)
    page.query_params.update(view="analysis", analysis_id=result.analysis_id)
    return result, backend, page.run()


def test_all_three_tables_have_independent_last_pages_and_page_sizes(results):
    result, _, page = results
    prefix = result.analysis_id
    assert [len(table.value) for table in page.dataframe] == [50, 50, 50]
    page.number_input(key=f"events_{prefix}_page").set_value(21).run()
    assert list(page.dataframe[0].value["Nr wpisu"]) == [1001]
    assert page.number_input(key=f"groups_{prefix}_page").value == 1
    page.number_input(key=f"groups_{prefix}_page").set_value(21).run()
    assert list(page.dataframe[1].value["Grupa"]) == ["blk_1001"]
    page.number_input(key=f"analysis_findings_{prefix}_page").set_value(21).run()
    assert len(page.dataframe[2].value) == 1
    page.selectbox(key=f"events_{prefix}_size").set_value(100).run()
    assert page.number_input(key=f"events_{prefix}_page").value == 1
    assert len(page.dataframe[0].value) == 100
    assert page.number_input(key=f"groups_{prefix}_page").value == 21
    page.button(key=f"events_{prefix}_next").click().run()
    assert page.dataframe[0].value.iloc[0]["Nr wpisu"] == 101
    page.button(key=f"events_{prefix}_previous").click().run()
    assert page.dataframe[0].value.iloc[0]["Nr wpisu"] == 1
    assert page.button(key=f"events_{prefix}_previous").disabled
    assert not page.exception and not page.error


def test_event_filter_resets_page_and_clear_restores_all_events(results):
    result, _, page = results
    prefix = result.analysis_id
    page.number_input(key=f"events_{prefix}_page").set_value(3).run()
    page.number_input(key=f"groups_{prefix}_page").set_value(2).run()
    page.text_input(key=f"search_{prefix}").set_value("needle").run()
    assert page.number_input(key=f"events_{prefix}_page").value == 1
    assert page.number_input(key=f"groups_{prefix}_page").value == 2
    assert any("Pasuje do filtrów: 120." in caption.value for caption in page.caption)
    page.text_input(key=f"search_{prefix}").set_value("missing").run()
    assert len(page.dataframe[0].value) == 0
    assert page.button(key=f"events_{prefix}_next").disabled
    assert any(item.value == "Brak wyników dla wybranych filtrów." for item in page.info)
    page.button(key=f"clear_event_filters_{prefix}").click().run()
    assert page.text_input(key=f"search_{prefix}").value == ""
    assert len(page.dataframe[0].value) == 50
    assert any("W całej analizie: zdarzenia: 1001" in caption.value for caption in page.caption)
    assert not page.exception


def test_source_filter_includes_both_and_does_not_filter_events_or_groups(results):
    result, _, page = results
    prefix = result.analysis_id
    page.number_input(key=f"analysis_findings_{prefix}_page").set_value(3).run()
    page.selectbox(key=f"analysis_finding_source_{prefix}").set_value("rules").run()
    expected = sum(item.source in ("rules", "both") for item in result.findings)
    assert any(f"Pasuje do filtrów: {expected}." in caption.value for caption in page.caption)
    assert set(page.dataframe[2].value["Źródło"]) == {"Reguły", "Reguły + model"}
    assert page.number_input(key=f"analysis_findings_{prefix}_page").value == 1
    page.selectbox(key=f"analysis_finding_source_{prefix}").set_value("ml").run()
    assert set(page.dataframe[2].value["Źródło"]) == {"Model ML", "Reguły + model"}
    assert len(page.dataframe[0].value) == len(page.dataframe[1].value) == 50
    page.button(key=f"clear_analysis_finding_source_{prefix}").click().run()
    assert page.selectbox(key=f"analysis_finding_source_{prefix}").value == "all"
    assert not page.exception


def test_selected_event_details_use_current_page_not_first_page(results, monkeypatch):
    result, _, page = results
    page.number_input(key=f"events_{result.analysis_id}_page").set_value(21).run()
    monkeypatch.setattr(streamlit, "dataframe", lambda *args, **kwargs: SimpleNamespace(selection=SimpleNamespace(rows=[0])))
    page.run()
    assert any(item.value == result.events[-1].raw for item in page.code)
    assert not page.exception


def test_empty_source_filter_can_be_cleared_without_hiding_source_events(results):
    result, _, page = results
    result = result.model_copy(update={"findings": [item for item in result.findings if item.source == "rules"]})
    page.session_state["analysis_result"] = result.model_dump(mode="json")
    page.run()
    prefix = result.analysis_id
    page.selectbox(key=f"analysis_finding_source_{prefix}").set_value("ml").run()
    assert len(page.dataframe) == 2
    assert page.button(key=f"analysis_findings_{prefix}_next").disabled
    assert any(item.value == "Brak wyników dla wybranych filtrów." for item in page.info)
    page.button(key=f"clear_analysis_finding_source_{prefix}").click().run()
    assert len(page.dataframe) == 3
    assert not page.exception


@pytest.mark.parametrize("source", ["rules", "ml"])
def test_api_filters_source_before_counting_and_pagination(results, source):
    result, backend, _ = results
    expected = [item.finding_id for item in result.findings if item.source in (source, "both")]
    response = backend.get("/api/v1/findings", params={"analysis_id": result.analysis_id,
        "source": source, "limit": 100, "offset": 600})
    assert response.status_code == 200
    data = response.json()
    assert data["total"] == len(expected)
    assert [item["finding_id"] for item in data["findings"]] == expected[600:700]
    assert backend.get("/api/v1/findings", params={"source": "invalid"}).status_code == 422


def test_api_source_combines_with_existing_filters(results):
    result, backend, _ = results
    expected = [item for item in result.findings if item.source == "both" and "node-1" in item.node]
    data = backend.get("/api/v1/findings", params={"analysis_id": result.analysis_id,
        "source": "ml", "rule_id": "LOG-001", "priority": "low", "query": "node-1", "limit": 25}).json()
    assert data["total"] == len(expected)
    assert all(item["source"] == "both" for item in data["findings"])


def test_findings_page_keeps_source_scope_and_page_after_details(results, monkeypatch):
    result, _, page = results
    page.query_params.update(view="findings", analysis_id=result.analysis_id)
    page.run()
    page.selectbox(key="finding_source").set_value("ml").run()
    page.number_input(key="finding_page").set_value(2).run()
    monkeypatch.setattr(streamlit, "dataframe", lambda *args, **kwargs: SimpleNamespace(selection=SimpleNamespace(rows=[0])))
    page.run()
    page.button(key="open_finding").click().run()
    page.run()
    page.button(key="back_to_findings").click().run()
    assert page.query_params["analysis_id"] == result.analysis_id
    assert page.selectbox(key="finding_source").value == "ml"
    assert page.number_input(key="finding_page").value == 2
    assert not page.exception and not page.error


def test_results_page_javascript_paginates_and_exports_full_analysis(results):
    result, backend, _ = results
    node = shutil.which("node")
    if node is None:
        pytest.skip("Opcjonalne testy JS wymagają Node.js.")
    html = backend.get(f"/results/{result.analysis_id}").text
    assert "MAX_ROWS" not in html
    runner = Path(__file__).with_name("js") / "results_pagination.cjs"
    response = subprocess.run([node, str(runner)],
        input=json.dumps({"html": html, "analysis": result.model_dump(mode="json")}),
        capture_output=True, text=True, encoding="utf-8", timeout=20)
    assert response.returncode == 0, response.stdout + response.stderr
