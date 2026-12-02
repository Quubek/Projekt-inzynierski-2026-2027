"""Historia: rodzaj, identyfikatory źródeł i zgodność ze starszym JSON."""

from pathlib import Path
from types import SimpleNamespace
from uuid import UUID

import httpx
import pytest
import streamlit
from fastapi.testclient import TestClient
from streamlit.testing.v1 import AppTest

from log_analyzer.api.main import app
from log_analyzer.contracts import Finding
from log_analyzer.dashboard import api_client
from log_analyzer.dashboard.api_client import ReportsApi
from log_analyzer.storage import sqlite_repo
from test_report_history import make_report


APP = Path(__file__).resolve().parents[1] / "src/log_analyzer/dashboard/app.py"


@pytest.fixture
def reports(monkeypatch):
    sqlite_repo.inicjalizuj_baze()
    items = []
    for number in range(1, 6):
        item = make_report(number, f"2026-11-0{number}T10:00:00Z", "server01" if number in (1, 3) else "server02")
        items.append(item)
    items[0].group_ids = ["blk_100", "blk_200", "blk_201", "blk_202"]
    items[0].tresc.podsumowanie = "Długi opis raportu.\n" * 30
    items[1].finding = Finding(
        finding_id=str(UUID(int=20)), analysis_id=str(UUID(int=21)), rule_ids=[],
        title="Wskazanie modelu", reason="Wynik klasyfikatora.", event_ids=["event-2"],
        source="ml", details={"group_id": "blk_300"},
    )
    items[2].report_kind = "events"
    items[2].source_group_ids = ["blk_100", "server03"]
    items[4].group_id = "blk_old"
    for item in items:
        # Symulujemy starsze pliki JSON bez nowych pól.
        raw = item.model_dump_json(exclude={"report_kind", "source_group_ids"}) if item is not items[2] else item.model_dump_json()
        sqlite_repo.zapisz_raport(raw)
    backend = TestClient(app)

    def respond(request):
        response = backend.get(request.url.path, params=request.url.params)
        return httpx.Response(response.status_code, json=response.json())

    monkeypatch.setattr(api_client, "ReportsApi", lambda url: ReportsApi(url, transport=httpx.MockTransport(respond)))
    return backend, items


def test_kinds_and_groups_are_inferred_without_rewriting_old_reports(reports):
    backend, items = reports
    raw = sqlite_repo.pobierz_raport(str(items[0].report_id))
    rows = backend.get("/api/v1/reports").json()["reports"]
    by_id = {row["report_id"]: row for row in rows}
    assert [by_id[str(item.report_id)]["report_kind"] for item in items] == ["groups", "findings", "events", "legacy", "groups"]
    assert by_id[str(items[1].report_id)]["group_ids"] == ["blk_300"]
    assert by_id[str(items[2].report_id)]["group_ids"] == ["blk_100", "server03"]
    assert by_id[str(items[4].report_id)]["group_ids"] == ["blk_old"]
    assert sqlite_repo.pobierz_raport(str(items[0].report_id)) == raw


@pytest.mark.parametrize("query,numbers", [
    ("BLK_100", [3, 1]), ("blk_300", [2]), ("blk_old", [5]), ("server03", [3]),
    ("000000000004", [4]), ("%", []), ("' OR 1=1 --", []), ("nieistniejący", []),
])
def test_combined_id_and_group_search_is_literal_and_case_insensitive(reports, query, numbers):
    backend, _ = reports
    response = backend.get("/api/v1/reports", params={"query": query})
    assert response.status_code == 200
    data = response.json()
    assert data["total"] == len(numbers)
    assert [row["report_id"] for row in data["reports"]] == [str(UUID(int=n)) for n in numbers]


def test_query_kind_host_dates_and_pagination_combine(reports):
    backend, _ = reports
    data = backend.get("/api/v1/reports", params={"query": "blk_100", "report_kind": "events", "host": "server01",
        "created_from": "2026-11-03T00:00:00Z", "created_before": "2026-11-04T00:00:00Z"}).json()
    assert data["total"] == 1 and data["reports"][0]["report_id"] == str(UUID(int=3))
    data = backend.get("/api/v1/reports", params={"report_kind": "groups", "limit": 1, "offset": 1}).json()
    assert data["total"] == 2 and data["reports"][0]["report_id"] == str(UUID(int=1))
    assert data["known_host_count"] == 2
    assert backend.get("/api/v1/reports", params={"report_kind": "legacy"}).json()["total"] == 1
    assert backend.get("/api/v1/reports", params={"query": "  "}).json()["total"] == 5


@pytest.mark.parametrize("params", [{"report_kind": "invalid"}, {"query": "x" * 513}])
def test_invalid_new_filters_are_rejected(reports, params):
    backend, _ = reports
    assert backend.get("/api/v1/reports", params=params).status_code == 422


def test_history_ui_shows_types_short_descriptions_and_group_preview(reports, monkeypatch):
    _, items = reports
    page = AppTest.from_file(str(APP), default_timeout=15)
    page.query_params["view"] = "history"
    page.run()
    assert not page.exception and not page.error
    assert not any("Znane hosty" in item.value for item in page.caption)
    assert page.text_input(key="filter_id").label.startswith("Szukaj raportu")
    assert "Filtry dodatkowe" in [item.label for item in page.expander]
    table = page.dataframe[0].value
    assert list(table.columns) == ["Priorytet wskazań", "Utworzono (UTC)", "Host", "Rodzaj raportu", "Liczba zdarzeń", "Krótki opis", "ID"]
    assert max(map(len, table["Krótki opis"])) <= 150
    page.text_input(key="filter_id").set_value("blk_100").run()
    assert len(page.dataframe[0].value) == 2
    page.selectbox(key="filter_kind").set_value("groups").run()
    assert len(page.dataframe[0].value) == 1
    monkeypatch.setattr(streamlit, "dataframe", lambda *args, **kwargs: SimpleNamespace(selection=SimpleNamespace(rows=[0])))
    page.run()
    assert any("Grupy źródłowe: 4" in item.value and "i 1 więcej" in item.value for item in page.text)
    page.button(key="open_report").click().run()
    page.run()  # Usunięcie widgetów historii nie może usunąć zapamiętanych filtrów.
    assert page.title[0].value == "Szczegóły raportu"
    assert any("Wybrane grupy (4)" == item.label for item in page.expander)
    assert any(items[0].tresc.podsumowanie.strip() == item.value.strip() for item in page.text)
    page.button(key="back_from_report").click().run()
    assert page.text_input(key="filter_id").value == "blk_100"
    assert page.selectbox(key="filter_kind").value == "groups"
    page.button(key="clear_filters").click().run()
    assert page.text_input(key="filter_id").value == "" and page.selectbox(key="filter_kind").value == "all"
    assert not page.exception and not page.error
