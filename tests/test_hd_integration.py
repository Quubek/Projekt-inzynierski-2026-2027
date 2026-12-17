import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import httpx
from fastapi.testclient import TestClient
from streamlit.testing.v1 import AppTest

from log_analyzer.api.main import app
from log_analyzer.dashboard import api_client
from log_analyzer.dashboard.api_client import ReportsApi
from log_analyzer.reporting import ollama_klient
from test_hdfs_rules import line


ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "src/log_analyzer/dashboard/app.py"


def analyze_ml(backend):
    response = backend.post("/api/v1/analyze", json={"logs": [
        line("normal healthy stable blk_1"), line("odd anomalous pattern blk_2"),
    ], "log_format": "hdfs", "data_scope": "sample"})
    assert response.status_code == 200
    return response.json()


def connect_dashboard(monkeypatch, backend):
    def respond(request):
        response = backend.request(request.method, request.url.path, params=request.url.params,
                                   json=json.loads(request.content) if request.content else None)
        return httpx.Response(response.status_code, json=response.json())
    monkeypatch.setattr(api_client, "ReportsApi", lambda url: ReportsApi(url, transport=httpx.MockTransport(respond)))


def test_model_predictions_and_evidence_are_saved_with_analysis(fake_models):
    backend = TestClient(app)
    result = analyze_ml(backend)
    assert backend.get("/health").json()["detection"] == "configured"
    assert result["detection_status"] == "completed"
    assert [group["ml_prediction"] for group in result["groups"]] == ["normal", "anomaly"]
    assert result["groups"][0]["ml_score"] < 0.5 < result["groups"][1]["ml_score"]
    finding = result["findings"][0]
    assert finding["source"] == "ml" and finding["rule_ids"] == []
    assert finding["event_ids"] == [result["events"][1]["event_id"]]
    assert finding["details"]["group_id"] == "blk_2"
    assert finding["details"]["evaluation_mode"] == "experimental"
    assert "Eksperymentalna" in finding["title"]
    assert all(group["ml_evaluation_mode"] == "experimental" for group in result["groups"])
    assert backend.get("/api/v1/analyses/" + result["analysis_id"]).json() == result
    assert backend.get("/api/v1/findings/" + finding["finding_id"]).json() == finding


def test_ml_report_uses_new_schema_and_opens_in_dashboard(fake_models, monkeypatch):
    backend = TestClient(app)
    result = analyze_ml(backend)
    finding = result["findings"][0]
    llm = MagicMock()
    llm.chat.return_value = SimpleNamespace(message=SimpleNamespace(content=json.dumps({
        "obserwacja": "Wpis źródłowy zawiera komunikat błędu.",
        "ograniczenia_oceny": ["Model jest testowy; wynik nie potwierdza incydentu."],
        "zalecenia": ["Przejrzeć zdarzenia źródłowe.", "Sprawdzić kontekst operacji."],
    })))
    monkeypatch.setattr(ollama_klient, "Client", lambda **kwargs: llm)
    connect_dashboard(monkeypatch, backend)
    page = AppTest.from_file(str(APP), default_timeout=15)
    page.query_params.update(view="finding", finding_id=finding["finding_id"])
    page.run()
    assert not page.exception and not page.error
    assert not any("Dopasowane reguły" in item.value for item in page.caption)
    assert any("blk_2" in item.value for item in page.caption)
    page.button(key="prepare_finding_report").click().run()
    llm.chat.assert_not_called()
    page.button(key="confirm_generate_report").click().run()
    assert not page.exception and not page.error
    assert page.title[0].value == "Szczegóły raportu"
    report = backend.get("/api/v1/reports/" + page.query_params["report_id"]).json()
    assert report["tresc"]["schema_version"] == 2 and report["finding"]["source"] == "ml"
    assert report["tresc"]["powod_wskazania"] == finding["reason"]
    assert report["event_ids"] == finding["event_ids"]
    assert backend.get("/api/v1/reports").json()["total"] == 1


def test_streaming_import_and_ip_filters_keep_model_predictions(fake_models, monkeypatch):
    backend = TestClient(app)
    raw = line("odd anomalous pattern blk_2 peer 192.0.2.10")
    response = backend.post("/api/v1/analyze/file", params={"log_format": "hdfs"},
                            content=iter([raw[:30].encode(), raw[30:].encode()]))
    assert response.status_code == 200 and response.json()["finding_count"] == 1
    result = backend.get("/api/v1/analyses/" + response.json()["analysis_id"]).json()
    connect_dashboard(monkeypatch, backend)
    page = AppTest.from_file(str(APP), default_timeout=15)
    page.query_params.update(view="analysis", analysis_id=result["analysis_id"])
    page.run()
    assert not page.exception and not page.error
    assert "Wskazanie modelu" in page.dataframe[1].value.iloc[0]["Ocena ML"]
    page.selectbox(key=f"any_ip_{result['analysis_id']}").set_value("192.0.2.10").run()
    assert len(page.dataframe[0].value) == 1 and not page.exception


def test_multiblock_entry_is_not_claimed_as_evidence_for_secondary_block(fake_models):
    result = TestClient(app).post("/api/v1/analyze", json={"logs": [
        line("normal healthy stable blk_1 blk_2"), line("odd anomalous pattern blk_2"),
    ]}).json()
    ml_finding = next(item for item in result["findings"] if item["source"] == "ml")
    assert ml_finding["event_ids"] == [result["events"][1]["event_id"]]


def test_secondary_only_group_is_marked_unassessed(fake_models):
    result = TestClient(app).post("/api/v1/analyze", json={"logs": [line("normal healthy stable blk_1 blk_2")]}).json()
    assert result["detection_status"] == "partial"
    assert result["groups"][0]["ml_prediction"] == "normal"
    assert result["groups"][1]["ml_prediction"] is None


def test_missing_or_empty_artifact_does_not_break_parsing(tmp_path, monkeypatch):
    backend = TestClient(app)
    assert analyze_ml(backend)["detection_status"] == "not_configured"
    models = tmp_path / "broken-models"
    models.mkdir()
    (models / "loghub_hdfs_v1_count_logreg.joblib").write_bytes(b"")
    monkeypatch.setenv("MODEL_DIR", str(models))
    result = analyze_ml(backend)
    assert result["detection_status"] == "not_configured"
    assert not [item for item in result["findings"] if item["source"] == "ml"]
    assert len(result["events"]) == 2


def test_repository_hdfs_artifact_loads_and_predictions_are_saved(repo_models):
    payload = json.loads((ROOT / "data/samples/hdfs_request.json").read_text(encoding="utf-8"))
    backend = TestClient(app)
    response = backend.post("/api/v1/analyze", json=payload)
    assert response.status_code == 200
    result = response.json()
    assert result["detection_status"] in ("completed", "partial")
    scored = [group for group in result["groups"] if group["ml_prediction"] is not None]
    assert scored and all(group["ml_prediction"] in ("normal", "anomaly") for group in scored)
    assert backend.get("/api/v1/analyses/" + result["analysis_id"]).json() == result


def test_hdfs_unknown_templates_are_partial_and_sources_are_precise(repo_models):
    payload = {"model_id": "hdfs_v1_count_logreg", "logs": [
        line("Received block blk_1 of size 100 from /10.0.0.2"),
        line("Unknown message for blk_1"),
        line("Message without a block"),
    ]}
    backend = TestClient(app)
    prediction = backend.post("/api/v1/model-predictions", json=payload).json()
    assert prediction["detection_status"] == "partial"
    assert prediction["predictions"][0]["source_lines"] == [1]
    assert prediction["evaluation_mode"] == "experimental"
    assert any("nie znaleziono BlockID" in warning for warning in prediction["warnings"])
    assert {(item["scope"], item["item_id"]) for item in prediction["unscored_items"]} == {
        ("line", "linia 2"), ("line", "linia 3"),
    }
    result = backend.post("/api/v1/analyze", json=payload).json()
    assert result["detection_status"] == "partial"
    assert result["selected_model_id"] == payload["model_id"]
    assert any("Nie dopasowano" in warning for warning in result["warnings"])
    assert result["unscored_items"] == prediction["unscored_items"]
    assert backend.get("/api/v1/analyses/" + result["analysis_id"]).json() == result
    model_only = backend.post("/api/v1/analyze/model", json=payload).json()
    assert model_only["groups"][0]["event_ids"] == [model_only["events"][0]["event_id"]]
    assert model_only["groups"][0]["ml_evaluation_mode"] == "experimental"
    assert model_only["unscored_items"] == prediction["unscored_items"]
    assert backend.get("/api/v1/analyses/" + model_only["analysis_id"]).json() == model_only


def test_hdfs_unscored_blocks_and_secondary_block_inputs(repo_models):
    backend = TestClient(app)
    payload = {"model_id": "hdfs_v1_count_logreg", "logs": [
        line("Received block blk_1 of size 100 from /10.0.0.2 blk_2 blk_3"),
        line("Received block blk_2 of size 100 from /10.0.0.2"),
        line("Unknown message for blk_4"),
    ]}
    prediction = backend.post("/api/v1/model-predictions", json=payload)
    assert prediction.status_code == 200
    result = prediction.json()
    assert result["detection_status"] == "partial"
    assert {item["item_id"] for item in result["predictions"]} == {"blk_1", "blk_2"}
    unscored = {(item["scope"], item["item_id"]): item for item in result["unscored_items"]}
    assert unscored[("group_input", "linia 1 / blk_2")]["source_lines"] == [1]
    assert unscored[("group", "blk_3")]["source_lines"] == [1]
    assert unscored[("group", "blk_4")]["source_lines"] == [3]
    assert unscored[("line", "linia 3")]["source_lines"] == [3]
    analysis = backend.post("/api/v1/analyze", json=payload).json()
    assert analysis["unscored_items"] == result["unscored_items"]


def test_dashboard_displays_unscored_model_items(repo_models, monkeypatch):
    backend = TestClient(app)
    response = backend.post("/api/v1/analyze", json={"model_id": "hdfs_v1_count_logreg", "logs": [
        line("Received block blk_1 of size 100 from /10.0.0.2"),
        line("Unknown message for blk_1"),
    ]})
    assert response.status_code == 200
    result = response.json()
    connect_dashboard(monkeypatch, backend)
    page = AppTest.from_file(str(APP), default_timeout=15)
    page.query_params.update(view="analysis", analysis_id=result["analysis_id"])
    page.run()
    assert not page.exception and not page.error
    assert any("Elementy nieocenione przez model" in item.value for item in page.subheader)
    table = page.dataframe[0].value
    assert table.iloc[0]["Element"] == "linia 2"
    assert table.iloc[0]["Numery wpisów"] == "2"
    assert "szablonów" in table.iloc[0]["Powód"]


def test_dashboard_can_select_new_thunderbird_model(repo_models, monkeypatch):
    backend = TestClient(app)
    connect_dashboard(monkeypatch, backend)
    page = AppTest.from_file(str(APP), default_timeout=15)
    page.query_params["view"] = "analysis"
    page.run()
    page.button(key="mode_text").click().run()
    page.selectbox(key="analysis_source_id").set_value("thunderbird").run()
    page.selectbox(key="analysis_model_id").set_value("thunderbird_alert_loghub20_recall")
    page.text_area(key="analysis_text").set_value(
        "- 1131566461 2005.11.09 dn228 Nov 9 12:01:01 dn228/dn228 service: disk error\ninvalid header"
    )
    page.button(key="submit_analysis").click().run()
    assert not page.exception and not page.error
    page.button(key="confirm_analysis").click().run()
    assert not page.exception and not page.error
    assert any("thunderbird_alert_loghub20_recall" in item.value for item in page.caption)
    assert any("Elementy nieocenione" in item.value for item in page.subheader)


def test_hdfs_model_receives_rule_matched_events_and_full_sequence(fake_models, monkeypatch):
    from log_analyzer import pipeline
    original_predict = pipeline.predict_with_model
    received = []

    def record(request):
        received.extend(request.logs)
        return original_predict(request)

    monkeypatch.setattr(pipeline, "predict_with_model", record)
    logs = [line("Got exception while serving blk_1"), line("odd anomalous pattern blk_1")]
    result = TestClient(app).post("/api/v1/analyze", json={
        "logs": logs, "log_format": "hdfs", "data_scope": "complete",
    }).json()
    assert received == logs
    assert result["groups"][0]["ml_evaluation_mode"] == "standard"
    assert {finding["source"] for finding in result["findings"]} == {"rules", "ml"}


def test_ssh_model_receives_only_unmatched_events(monkeypatch):
    from log_analyzer import pipeline
    from log_analyzer.contracts import ModelPredictionItem, ModelPredictionResponse

    received = []

    def predict(request):
        received.extend(request.logs)
        return ModelPredictionResponse(model_id="ssh_outlier", title="SSH", dataset="SSH", task="test",
            training_type="unsupervised", detection_status="completed", input_count=1, predicted_count=1,
            anomaly_count=1, note="test", predictions=[
                ModelPredictionItem(item_id="linia 1", label="anomaly", score_type="outlier_score", score=0.5)
            ])

    monkeypatch.setattr(pipeline, "predict_with_model", predict)
    logs = [f"Dec  2 10:00:{i:02d} host01 sshd[123]: Failed password for admin from 198.51.100.7 port 5000 ssh2"
            for i in range(5)]
    logs.append("Dec  2 10:01:00 host01 sshd[124]: session closed for user admin")
    backend = TestClient(app)
    response = backend.post("/api/v1/analyze", json={
        "logs": logs, "log_format": "ssh", "source_year": 2026, "model_id": "ssh_outlier",
    })
    assert response.status_code == 200
    result = response.json()
    assert received == logs[5:] and result["detection_status"] == "completed"
    rule = next(item for item in result["findings"] if "SSH-001" in item["rule_ids"])
    model = next(item for item in result["findings"] if item["source"] == "ml")
    assert rule["source_lines"] == [1, 2, 3, 4, 5]
    assert model["source_lines"] == [6]
    assert [event["decision_source"] for event in result["events"]] == ["rules"] * 5 + ["model"]
    assert backend.get("/api/v1/analyses/" + result["analysis_id"]).json() == result


def test_ssh_partial_host_group_preserves_unscored_line(repo_models, monkeypatch):
    from log_analyzer.detection import model_inference

    def predict(artifact, text):
        if "unknown_token" in text:
            raise model_inference.NoKnownFeaturesError("Wiersz nie zawiera cech znanych modelowi.")
        return "normal", -0.2, "outlier_score"

    monkeypatch.setattr(model_inference, "_prediction_result", predict)
    backend = TestClient(app)
    response = backend.post("/api/v1/analyze", json={
        "log_format": "ssh", "model_id": "ssh_outlier", "logs": [
            "Dec  2 10:00:00 host01 sshd[123]: heartbeat ok",
            "Dec  2 10:00:01 host01 sshd[123]: unknown_token",
        ],
    })
    assert response.status_code == 200
    result = response.json()
    assert result["detection_status"] == "partial"
    assert result["groups"][0]["ml_prediction"] == "normal"
    assert result["unscored_items"][0]["source_lines"] == [2]
    assert not [item for item in result["findings"] if item["source"] == "ml"]
    assert backend.get("/api/v1/analyses/" + result["analysis_id"]).json() == result


def test_direct_hdfs_complete_scope_is_a_declaration_not_a_guarantee(repo_models):
    result = TestClient(app).post("/api/v1/model-predictions", json={
        "model_id": "hdfs_v1_count_logreg", "data_scope": "complete",
        "logs": [line("Received block blk_1 of size 100 from /10.0.0.2")],
    }).json()
    assert result["evaluation_mode"] == "standard"
    assert any("nie zweryfikowano kompletności" in warning for warning in result["warnings"])


def test_hdfs_missing_block_has_no_completed_model_prediction(repo_models):
    response = TestClient(app).post("/api/v1/model-predictions", json={
        "model_id": "hdfs_v1_count_logreg", "logs": [line("Message without a block")],
    })
    assert response.status_code == 200
    assert response.json()["detection_status"] == "partial"
    assert response.json()["predicted_count"] == 0


def test_hdfs_finding_references_only_lines_used_by_model(fake_models, monkeypatch):
    from log_analyzer import pipeline
    from log_analyzer.contracts import ModelPredictionItem, ModelPredictionResponse

    monkeypatch.setattr(pipeline, "predict_with_model", lambda request: ModelPredictionResponse(
        model_id=request.model_id, title="Test", dataset="HDFS_v1", task="test",
        training_type="supervised", detection_status="partial", input_count=1, predicted_count=1,
        anomaly_count=1, note="Test.", predictions=[
            ModelPredictionItem(item_id="blk_1", label="anomaly", score=0.9, score_type="probability",
                                event_count=1, source_lines=[1]),
        ], warnings=["Część wpisów pominięto."],
    ))
    result = TestClient(app).post("/api/v1/analyze", json={
        "logs": [line("normal blk_1"), line("unknown blk_1")],
    }).json()
    assert result["detection_status"] == "partial"
    assert result["findings"][0]["event_ids"] == [result["events"][0]["event_id"]]
