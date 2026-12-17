from datetime import date
from pathlib import Path
from unittest.mock import MagicMock

import pytest
import streamlit
from streamlit.testing.v1 import AppTest

from log_analyzer.contracts import EvaluationResults, ModelCatalogResponse, ReportHistory
from log_analyzer.dashboard import api_client, report_table
from log_analyzer.dashboard.models import _metric_text
from test_report_history import make_report


APP = Path(__file__).resolve().parents[1] / "src/log_analyzer/dashboard/app.py"


@pytest.fixture
def fake_report_table(monkeypatch):
    def render(*, rows, key, on_change):
        def select(report_id):
            streamlit.session_state[key] = report_id
            on_change()
        for row in rows:
            streamlit.button(row["values"][3], key=f"history_row_{row['id']}",
                             on_click=select, args=(row["id"],))
    monkeypatch.setattr(report_table, "_report_table", render)


def test_model_catalog_reads_candidate_test_metrics():
    assert _metric_text({"test_candidate": {"recall": 0.75}}, "recall") == "75.00%"
    assert _metric_text({"test_candidate": {"recall": None}}, "recall") == "brak danych"


def mock_api(monkeypatch, *, empty=False, error=False):
    report = make_report(1, "2026-11-04T10:00:00Z", "server01")
    history = ReportHistory(
        reports=[] if empty else [{
            "report_id": report.report_id, "created_at": report.created_at,
            "host": report.host, "liczba_zdarzen": 1,
            "podsumowanie": report.tresc.podsumowanie,
        }],
        total=0 if empty else 1, known_hosts=[] if empty else ["server01"],
        known_host_count=0 if empty else 1,
        latest_created_at=None if empty else report.created_at, limit=25, offset=0,
    )
    api = MagicMock()
    api.__enter__.return_value = api
    api.history.return_value = history
    api.report.return_value = report
    api.evaluation.return_value = EvaluationResults()
    api.models.return_value = ModelCatalogResponse(models=[])
    if error:
        api.history.side_effect = api_client.ReportsApiError("Nie można połączyć się z API.")
    monkeypatch.setattr(api_client, "ReportsApi", lambda url: api)
    return api


def test_home_tiles_do_not_load_history(monkeypatch):
    api = mock_api(monkeypatch)
    app = AppTest.from_file(str(APP)).run(timeout=15)
    assert not app.exception
    assert app.title[0].value == "Analizator logów"
    assert app.button(key="tile_history")
    assert app.button(key="tile_analysis")
    assert app.button(key="tile_evaluation")
    assert not app.dataframe and not app.text_input
    assert not app.sidebar.button
    assert not any(button.key == "back_to_home" for button in app.button)
    api.history.assert_not_called()


def test_history_is_a_separate_view_without_report_content(monkeypatch, fake_report_table):
    api = mock_api(monkeypatch)
    app = AppTest.from_file(str(APP)).run(timeout=15)
    app.button(key="tile_history").click().run()
    assert not app.exception
    assert app.title[0].value == "Historia raportów"
    assert app.button(key=f"history_row_{api.report.return_value.report_id}")
    assert [item.label for item in app.expander] == ["Filtry dodatkowe"]
    assert app.text_input(key="filter_id")
    assert app.selectbox(key="filter_host")
    assert app.date_input(key="filter_from")
    assert app.date_input(key="filter_to")
    assert not app.get("download_button")
    assert not app.code
    assert not any(button.key == "open_report" for button in app.button)
    assert not app.checkbox
    api.report.assert_not_called()
    app.button(key="back_to_home").click().run()
    assert not app.exception
    assert app.title[0].value == "Analizator logów"


def test_direct_report_link_opens_detail_and_download(monkeypatch):
    api = mock_api(monkeypatch)
    app = AppTest.from_file(str(APP))
    app.query_params.update(view="report", report_id=str(api.report.return_value.report_id))
    app.run(timeout=15)
    assert not app.exception
    assert app.title[0].value == "Szczegóły raportu"
    assert not app.dataframe and not app.text_input
    assert [button.label for button in app.get("download_button")] == ["Pobierz JSON", "Pobierz Markdown"]
    assert [tab.label for tab in app.tabs] == ["Podsumowanie", "Zdarzenia źródłowe", "Dane raportu"]
    assert any("źródłowy log" in element.value for element in app.code)
    assert app.warning
    assert app.button(key="back_to_home")
    assert app.button(key="back_from_report")
    assert not app.sidebar.button
    api.history.assert_not_called()


def test_dashboard_shows_empty_history(monkeypatch):
    mock_api(monkeypatch, empty=True)
    app = AppTest.from_file(str(APP))
    app.query_params["view"] = "history"
    app.run(timeout=15)
    assert not app.exception
    assert any("Historia jest pusta" in element.value for element in app.info)
    assert not app.dataframe


def test_dashboard_shows_connection_error(monkeypatch):
    mock_api(monkeypatch, error=True)
    app = AppTest.from_file(str(APP))
    app.query_params["view"] = "history"
    app.run(timeout=15)
    assert not app.exception
    assert "połączyć" in app.error[0].value


def test_dashboard_passes_filter_and_clears_it(monkeypatch):
    api = mock_api(monkeypatch)
    app = AppTest.from_file(str(APP))
    app.query_params["view"] = "history"
    app.run(timeout=15)
    app.text_input(key="filter_id").set_value("example-id").run()
    assert not app.exception
    assert any(call.kwargs.get("query") == "example-id" for call in api.history.call_args_list)
    app.button(key="clear_filters").click().run()
    assert not app.exception
    assert app.text_input(key="filter_id").value == ""


def test_back_from_report_preserves_history_filters_and_page(monkeypatch):
    api = mock_api(monkeypatch)
    api.history.return_value.total = 30
    app = AppTest.from_file(str(APP))
    app.query_params["view"] = "history"
    app.run(timeout=15)
    app.text_input(key="filter_id").set_value("example-id").run()
    app.date_input(key="filter_from").set_value(date(2026, 11, 3)).run()
    app.button(key="history_next").click().run()
    app.query_params.update(view="report", report_id=str(api.report.return_value.report_id))
    app.run(timeout=15)
    app.run(timeout=15)  # Widgety historii są już usunięte przez Streamlit.
    app.button(key="back_from_report").click().run()
    assert not app.exception
    assert app.title[0].value == "Historia raportów"
    assert app.text_input(key="filter_id").value == "example-id"
    assert app.date_input(key="filter_from").value == date(2026, 11, 3)
    assert app.session_state["history_page"] == 2
    assert sum("Strona 2 z 2" in caption.value for caption in app.caption) == 2


def test_history_pagination_above_and_below_results(monkeypatch, fake_report_table):
    api = mock_api(monkeypatch)
    reports = [make_report(i, "2026-11-04T10:00:00Z", "server01") for i in range(1, 31)]

    def history(limit, offset=0, **params):
        matching = reports[:1] if params.get("query") == "jeden" else reports
        return ReportHistory(
            reports=[{"report_id": report.report_id, "created_at": report.created_at,
                      "host": report.host, "liczba_zdarzen": report.liczba_zdarzen,
                      "podsumowanie": report.tresc.podsumowanie}
                     for report in matching[offset:offset + limit]],
            total=len(matching), known_hosts=["server01"], known_host_count=1,
            latest_created_at=matching[0].created_at,
            limit=limit, offset=offset,
        )

    api.history.side_effect = history
    app = AppTest.from_file(str(APP))
    app.query_params["view"] = "history"
    app.run(timeout=15)
    assert not app.exception
    assert [item.label for item in app.expander] == ["Filtry dodatkowe"]
    assert sum(bool(button.key and button.key.startswith("history_row_")) for button in app.button) == 25
    assert app.button(key="history_prev").disabled
    assert app.button(key="history_prev_bottom").disabled
    assert not app.button(key="history_next").disabled
    assert not app.button(key="history_next_bottom").disabled
    assert sum("Strona 1 z 2" in caption.value for caption in app.caption) == 2

    app.button(key="history_next_bottom").click().run()
    assert not app.exception
    assert sum(bool(button.key and button.key.startswith("history_row_")) for button in app.button) == 5
    assert app.button(key="history_next").disabled
    assert app.button(key="history_next_bottom").disabled
    assert not app.button(key="history_prev").disabled
    assert not app.button(key="history_prev_bottom").disabled
    assert sum("Strona 2 z 2" in caption.value for caption in app.caption) == 2
    assert any(call.kwargs.get("offset") == 25 for call in api.history.call_args_list)

    app.button(key="history_prev").click().run()
    assert sum(bool(button.key and button.key.startswith("history_row_")) for button in app.button) == 25
    app.button(key="history_next").click().run()
    app.text_input(key="filter_id").set_value("jeden").run()
    assert not app.exception
    assert sum(bool(button.key and button.key.startswith("history_row_")) for button in app.button) == 1
    assert app.button(key="history_prev").disabled
    assert app.button(key="history_next_bottom").disabled
    assert sum("Strona 1 z 1" in caption.value for caption in app.caption) == 2


def test_clicking_report_row_navigates_to_detail(monkeypatch, fake_report_table):
    api = mock_api(monkeypatch)
    app = AppTest.from_file(str(APP))
    app.query_params["view"] = "history"
    app.run(timeout=15)
    app.button(key=f"history_row_{api.report.return_value.report_id}").click().run()
    assert not app.exception
    assert app.title[0].value == "Szczegóły raportu"
    assert app.query_params["report_id"] == str(api.report.return_value.report_id)
    api.report.assert_called_once_with(str(api.report.return_value.report_id))


def test_report_table_ignores_id_not_on_visible_page(monkeypatch):
    state = {"history_report_table": "other", "visible_history_report_ids": ["visible"]}
    navigate = MagicMock()
    monkeypatch.setattr(report_table.st, "session_state", state)
    monkeypatch.setattr(report_table, "navigate", navigate)
    report_table._open_report()
    navigate.assert_not_called()
    state["history_report_table"] = "visible"
    report_table._open_report()
    navigate.assert_called_once_with("report", "visible", "history")


def test_invalid_report_link_does_not_call_api(monkeypatch):
    api = mock_api(monkeypatch)
    app = AppTest.from_file(str(APP))
    app.query_params.update(view="report", report_id="not-a-report-id")
    app.run(timeout=15)
    assert not app.exception
    assert "Niepoprawny identyfikator" in app.error[0].value
    api.report.assert_not_called()


def test_evaluation_shows_model_catalog_without_experiments_section(monkeypatch):
    api = mock_api(monkeypatch)
    api.models.return_value = ModelCatalogResponse(models=[{
        "model_id": "test_model", "title": "Model testowy", "dataset": "Test",
        "task": "Wykrywanie", "input_type": "raw_line", "training_type": "supervised",
        "note": "Test", "available": True, "metrics": {"precision": 0.75},
    }])
    app = AppTest.from_file(str(APP)).run(timeout=15)
    app.button(key="tile_evaluation").click().run()
    assert not app.exception
    assert app.title[0].value == "Ocena modeli"
    assert app.subheader[0].value == "Modele dostępne w projekcie"
    assert not app.dataframe
    assert not app.expander
    assert any("Model testowy" in element.value for element in app.markdown)
    assert any(metric.label == "Precision" and metric.value == "75.00%" for metric in app.metric)
    assert not any(button.key == "refresh_evaluation" for button in app.button)
    assert not any("Nie ma osobnych wyników" in element.value for element in app.info)
    api.evaluation.assert_called_once()
    api.models.assert_called_once()
    api.history.assert_not_called()


def test_evaluation_renders_tfidf_baseline_comparison_and_confusion_matrices(monkeypatch):
    api = mock_api(monkeypatch)
    api.models.return_value = ModelCatalogResponse(models=[
        {
            "model_id": "hdfs_v1_tfidf_logreg", "title": "HDFS_v1 · TF-IDF + Logistic Regression",
            "dataset": "HDFS_v1", "task": "klasyfikacja bloku HDFS", "input_type": "hdfs_event_sequences",
            "training_type": "supervised", "note": "Bazowy TF-IDF.", "available": True,
            "metrics": {
                "split": "stratified 80/20", "n_train": 460048, "n_test": 115013,
                "precision": 0.9490, "recall": 0.9997, "f1": 0.9737,
                "confusion_matrix_labels_normal_anomaly": [[111464, 181], [1, 3367]],
            },
        },
        {
            "model_id": "hdfs_v1_count_logreg", "title": "HDFS_v1 · zliczenia + Logistic Regression",
            "dataset": "HDFS_v1", "task": "klasyfikacja bloku HDFS", "input_type": "hdfs_event_sequences",
            "training_type": "supervised", "note": "Wariant zliczeniowy.", "available": True,
            "metrics": {
                "split": "stratified 80/20", "n_train": 460048, "n_test": 115013,
                "precision": 0.9768, "recall": 0.9994, "f1": 0.9880,
                "confusion_matrix_labels_normal_anomaly": [[111565, 80], [2, 3366]],
            },
        },
    ])
    app = AppTest.from_file(str(APP)).run(timeout=15)
    app.button(key="tile_evaluation").click().run()
    assert not app.exception
    assert [sub.value for sub in app.subheader] == [
        "Porównanie z rozwiązaniem bazowym TF-IDF",
        "Modele dostępne w projekcie",
    ]
    # Tabela porównawcza + dwie macierze pomyłek 2x2 dla obu modeli
    assert len(app.dataframe) == 3
    comparison_df = app.dataframe[0].value
    assert "(bazowy TF-IDF)" in comparison_df.iloc[0]["Model"]
    assert comparison_df.iloc[0]["Δ F1 vs TF-IDF"] == "bazowy"
    assert comparison_df.iloc[1]["Δ F1 vs TF-IDF"] == "+1.43 pp"
    assert "TN=111,464" in comparison_df.iloc[0]["Macierz pomyłek [TN, FP / FN, TP]"]
    cm_df = app.dataframe[1].value
    assert list(cm_df["Przewidziano 0 (normalne)"]) == ["111,464 (TN)", "1 (FN)"]
    assert list(cm_df["Przewidziano 1 (anomalia)"]) == ["181 (FP)", "3,367 (TP)"]


def test_evaluation_renders_experiments_with_synthetic_warning_and_tfidf_delta(monkeypatch):
    api = mock_api(monkeypatch)
    api.models.return_value = ModelCatalogResponse(models=[{
        "model_id": "test_model", "title": "Model testowy", "dataset": "Test",
        "task": "Wykrywanie", "input_type": "raw_line", "training_type": "supervised",
        "note": "Test", "available": True, "metrics": {"precision": 0.75},
    }])
    api.evaluation.return_value = EvaluationResults.model_validate({
        "experiments": [
            {
                "model": "tfidf-logreg-baseline", "date": "2026-11-16", "dataset": "demo",
                "data_source": "synthetic", "class_labels": [0, 1],
                "split": {"train": 70, "val": 0, "test": 14},
                "test": {"precision": 0.75, "recall": 0.60, "f1": 0.6667, "confusion_matrix": [[8, 1], [2, 3]], "n": 14},
            },
            {
                "model": "count-logreg-v2", "date": "2026-11-17", "dataset": "demo",
                "data_source": "synthetic", "class_labels": [0, 1],
                "split": {"train": 70, "val": 0, "test": 14},
                "test": {"precision": 0.80, "recall": 0.80, "f1": 0.8000, "confusion_matrix": [[8, 1], [1, 4]], "n": 14},
            },
        ],
    })
    app = AppTest.from_file(str(APP)).run(timeout=15)
    app.button(key="tile_evaluation").click().run()
    assert not app.exception
    assert any("Wyniki eksperymentów porównawczych" == sub.value for sub in app.subheader)
    assert any("syntetyczne" in warn.value for warn in app.warning)
    exp_df = app.dataframe[0].value
    assert "(bazowy TF-IDF)" in exp_df.iloc[0]["Model"]
    assert exp_df.iloc[1]["Δ F1 vs TF-IDF"] == "+13.33 pp"


def test_report_can_return_to_analysis(monkeypatch):
    api = mock_api(monkeypatch)
    app = AppTest.from_file(str(APP))
    app.query_params.update(
        view="report", report_id=str(api.report.return_value.report_id), back="analysis",
    )
    app.run(timeout=15)
    app.button(key="back_from_report").click().run()
    assert not app.exception
    assert app.title[0].value == "Analiza logów"
    app.button(key="back_to_home").click().run()
    assert not app.exception
    assert app.title[0].value == "Analizator logów"
