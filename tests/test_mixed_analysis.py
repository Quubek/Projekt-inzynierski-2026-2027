import json

from fastapi.testclient import TestClient
import pytest

from log_analyzer.api.main import app
from log_analyzer.contracts import ModelPredictionItem, ModelPredictionResponse, ModelUnscoredItem
from log_analyzer.detection.model_registry import get_model_spec


APACHE = "[Sun Dec 04 04:47:44 2005] [notice] worker started"
SSH = "Dec 10 06:55:46 host sshd[24200]: session closed for user admin"
WINDOWS = "2016-09-28 04:30:30, Info CBS Loaded Servicing Stack"
HDFS = "081109 203615 148 INFO dfs.DataNode: Received block blk_123"


def test_mixed_routes_after_rules_and_preserves_input(monkeypatch, model_artifacts):
    from log_analyzer.api import main

    calls = {}

    def predictor(request):
        calls[request.model_id] = request.logs
        spec = get_model_spec(request.model_id)
        return ModelPredictionResponse(
            model_id=request.model_id, title=spec["title"], dataset=spec["dataset"], task=spec["task"],
            training_type=spec["training_type"], detection_status="completed",
            input_count=len(request.logs), predicted_count=len(request.logs), anomaly_count=0,
            predictions=[ModelPredictionItem(item_id=f"linia {i}", label="normal", score_type="outlier_score")
                         for i in range(1, len(request.logs) + 1)], note="test",
        )

    monkeypatch.setattr(main, "predict_model", predictor)
    wrapped = json.dumps({"full_log": SSH, "rule": {"description": "error unrelated metadata"}})
    logs = [APACHE, "[Sun Dec 04 04:47:44 2005] [crit] connection refused", wrapped,
            WINDOWS, "unrecognized message", HDFS]
    client = TestClient(app)
    response = client.post("/api/v1/analyze/mixed", json={"logs": logs})
    assert response.status_code == 200
    result = response.json()
    assert calls == {"apache_outlier": [APACHE], "ssh_outlier": [SSH], "windows_outlier": [WINDOWS]}
    assert [event["raw"] for event in result["events"]] == logs
    assert [event["decision_source"] for event in result["events"]] == [
        "model", "rules", "model", "model", "unscored", "unscored",
    ]
    assert result["events"][2]["decision_model_id"] == "ssh_outlier"
    assert result["events"][1]["decision_model_id"] is None
    assert [item["source_lines"] for item in result["unscored_items"]] == [[5], [6]]
    assert result["detection_status"] == "partial"
    assert client.get("/api/v1/analyses/" + result["analysis_id"]).json() == result


def test_mixed_missing_model_and_partial_prediction_are_explicit(monkeypatch, model_artifacts):
    from log_analyzer.api import main

    (model_artifacts / get_model_spec("windows_outlier")["artifact"]).unlink()

    def predictor(request):
        spec = get_model_spec(request.model_id)
        return ModelPredictionResponse(
            model_id=request.model_id, title=spec["title"], dataset=spec["dataset"], task=spec["task"],
            training_type=spec["training_type"], detection_status="partial", input_count=1,
            predicted_count=0, anomaly_count=0, predictions=[], note="test",
            unscored_items=[ModelUnscoredItem(item_id="linia 1", scope="line",
                                            source_lines=[1], reason="brak cech")],
            warnings=["Pominięto linię 1: brak cech."],
        )

    monkeypatch.setattr(main, "predict_model", predictor)
    result = TestClient(app).post("/api/v1/analyze/mixed", json={"logs": [WINDOWS, APACHE]}).json()
    assert [event["decision_source"] for event in result["events"]] == ["unscored", "unscored"]
    assert "niedostępny" in result["unscored_items"][0]["reason"]
    assert result["unscored_items"][1]["source_lines"] == [2]
    assert any("Pominięto linię 2:" in warning for warning in result["warnings"])


def test_mixed_json_without_full_log_does_not_treat_metadata_as_log(model_artifacts):
    data = json.dumps({"rule": {"description": "error"}, "agent": {"name": "server"}})
    result = TestClient(app).post("/api/v1/analyze/mixed", json={"logs": [data]}).json()
    assert result["events"][0]["decision_source"] == "unscored"
    assert not result["findings"]
    assert "full_log" in result["unscored_items"][0]["reason"]


def test_file_import_mixed_mode_uses_same_analysis(monkeypatch, model_artifacts):
    from log_analyzer.api import main

    def predictor(request):
        spec = get_model_spec(request.model_id)
        return ModelPredictionResponse(
            model_id=request.model_id, title=spec["title"], dataset=spec["dataset"], task=spec["task"],
            training_type=spec["training_type"], detection_status="completed", input_count=1,
            predicted_count=1, anomaly_count=0,
            predictions=[ModelPredictionItem(item_id="linia 1", label="normal", score_type="outlier_score")],
            note="test",
        )

    monkeypatch.setattr(main, "predict_model", predictor)
    client = TestClient(app)
    response = client.post("/api/v1/analyze/file?source=mixed", content=f"{APACHE}\nunknown")
    assert response.status_code == 200
    result = client.get("/api/v1/analyses/" + response.json()["analysis_id"]).json()
    assert [event["decision_source"] for event in result["events"]] == ["model", "unscored"]


@pytest.mark.parametrize(("line", "source", "model"), [
    ("Jul  1 09:00:55 host kernel[0]: device initialized", "raw", None),
    ("Jul  1 09:00:55 host com.apple.CDScheduler[43]: ready", "Mac", "mac_outlier"),
    ("Jun 14 15:16:01 host systemd[1]: started worker", "Linux", "linux_outlier"),
    ("20171223-22:15:29:606|Step_LSC|30002312|steps 1", "Healthapp", "healthapp_outlier"),
    ("[10.30 16:49:06] chrome.exe - open through proxy example:123 HTTPS", "Proxifier", "proxifier_outlier"),
    ("17/06/09 20:10:40 INFO spark.SecurityManager: ready", "Spark", "spark_outlier"),
    ("2015-10-18 18:01:47,978 INFO [main] org.apache.hadoop.mapreduce.MRAppMaster: ready",
     "Hadoop", None),
    ("- 1131566461 2005.11.09 dn228 Nov 9 12:01:01 dn228/dn228 crond[2915]: session closed",
     "Thunderbird", "thunderbird_alert"),
])
def test_source_routing_requires_specific_format(line, source, model):
    from log_analyzer.detection.mixed_analysis import _classify

    assert _classify(line) == (source, model)


def test_mixed_unavailable_models_does_not_prevent_rule_analysis():
    result = TestClient(app).post("/api/v1/analyze/mixed", json={
        "logs": ["[Sun Dec 04 04:47:44 2005] [crit] connection refused", APACHE],
    }).json()
    assert [event["decision_source"] for event in result["events"]] == ["rules", "unscored"]
    assert "niedostępny" in result["unscored_items"][0]["reason"]


def test_mixed_with_actual_models(repo_models):
    result = TestClient(app).post("/api/v1/analyze/mixed", json={"logs": [APACHE, SSH, "unknown text"]})
    assert result.status_code == 200
    data = result.json()
    assert [event["decision_model_id"] for event in data["events"][:2]] == ["apache_outlier", "ssh_outlier"]
    assert data["events"][2]["decision_source"] == "unscored"
    assert {group["model_version"] for group in data["groups"]} == {"apache_outlier", "ssh_outlier"}


def test_invalid_json_and_multiline_full_log_are_unscored(model_artifacts):
    logs = ['{"full_log":', json.dumps({"full_log": "first\nsecond"})]
    data = TestClient(app).post("/api/v1/analyze/mixed", json={"logs": logs}).json()
    assert all(event["decision_source"] == "unscored" for event in data["events"])
    assert "JSON" in data["unscored_items"][0]["reason"]
    assert "wiele wierszy" in data["unscored_items"][1]["reason"]


def test_mixed_rejects_bad_model_response(monkeypatch, model_artifacts):
    from log_analyzer.api import main

    def predictor(request):
        spec = get_model_spec(request.model_id)
        return ModelPredictionResponse(
            model_id=request.model_id, title=spec["title"], dataset=spec["dataset"], task=spec["task"],
            training_type=spec["training_type"], detection_status="completed", input_count=1,
            predicted_count=0, anomaly_count=0, predictions=[], note="test",
        )

    monkeypatch.setattr(main, "predict_model", predictor)
    result = TestClient(app).post("/api/v1/analyze/mixed", json={"logs": [APACHE]})
    assert result.status_code == 422
    assert "nie zwrócił wyniku" in result.json()["detail"]
