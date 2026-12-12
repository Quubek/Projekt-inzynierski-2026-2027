import json
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from log_analyzer.api.main import app
from log_analyzer.contracts import MAX_LOG_LINES
from log_analyzer.storage import sqlite_repo

client = TestClient(app)
SAMPLES = Path(__file__).resolve().parents[1] / "data" / "samples"


def test_health():
    assert client.get("/health").json()["status"] == "ok"


def test_hdfs_groups_and_templates():
    payload = json.loads((SAMPLES / "hdfs_request.json").read_text())
    response = client.post("/api/v1/analyze", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert len(data["events"]) == 3
    assert sorted(len(group["event_ids"]) for group in data["groups"]) == [1, 2]
    first, second, _ = data["events"]
    assert first["template"] == second["template"]
    assert "1608999687919862906" not in first["template"]
    assert first["timestamp"] is None and first["timestamp_raw"] == "2008-11-09T20:35:18"
    assert first["host"] is None
    assert data["detection_status"] == "not_configured"
    assert "is_anomaly" not in data


def test_ssh_fields():
    payload = json.loads((SAMPLES / "ssh_request.json").read_text())
    data = client.post("/api/v1/analyze", json=payload).json()
    event = data["events"][0]
    assert event["host"] == "server01"
    assert event["parameters"]["source_ip"] == "192.0.2.10"
    assert event["parameters"]["user"] == "admin"
    assert event["timestamp"] is None
    assert event["raw"] == payload["logs"][0]


@pytest.mark.parametrize("payload", [
    {}, {"logs": []}, {"logs": [""]}, {"logs": ["   "]},
    {"logs": [123]}, {"logs": ["x"], "log_format": "unknown"},
    {"logs": ["x"]}, {"logs": ["x"] * (MAX_LOG_LINES + 1)},
    {"logs": ["081332 203518 143 INFO dfs.DataNode: bad date"]},
])
def test_invalid_input(payload):
    assert client.post("/api/v1/analyze", json=payload).status_code == 422


def test_unique_event_ids_between_requests():
    payload = json.loads((SAMPLES / "hdfs_request.json").read_text())
    first = client.post("/api/v1/analyze", json=payload).json()
    second = client.post("/api/v1/analyze", json=payload).json()
    assert first["events"][0]["event_id"] != second["events"][0]["event_id"]


def test_two_thousand_hdfs_lines_are_not_truncated_or_split():
    payload = json.loads((SAMPLES / "hdfs_request.json").read_text(encoding="utf-8"))
    line = payload["logs"][0]
    response = client.post("/api/v1/analyze", json={"logs": [line] * 2000, "log_format": "hdfs"})
    assert response.status_code == 200
    analysis = response.json()
    assert len(analysis["events"]) == 2000
    assert len(analysis["groups"]) == 1
    assert len(analysis["groups"][0]["event_ids"]) == 2000
    assert len({event["event_id"] for event in analysis["events"]}) == 2000
    assert client.get(f"/api/v1/analyses/{analysis['analysis_id']}").json() == analysis


def test_read_existing_jf_report(tmp_path, monkeypatch):
    monkeypatch.setattr(sqlite_repo, "SCIEZKA_BAZY", tmp_path / "reports.sqlite3")
    sqlite_repo.inicjalizuj_baze()
    report = {"report_id": str(uuid4()), "created_at": "2026-11-04T12:00:00Z", "host": None}
    sqlite_repo.zapisz_raport(json.dumps(report))
    response = client.get(f"/api/v1/reports/{report['report_id']}")
    assert response.status_code == 200
    assert response.json() == report
    assert client.get(f"/api/v1/reports/{uuid4()}").status_code == 404


def test_missing_database(tmp_path, monkeypatch):
    monkeypatch.setattr(sqlite_repo, "SCIEZKA_BAZY", tmp_path / "missing.sqlite3")
    assert client.get(f"/api/v1/reports/{uuid4()}").status_code == 404
    assert not sqlite_repo.SCIEZKA_BAZY.exists()


@pytest.mark.parametrize(("model_id", "logs"), [
    ("openstack_line", ["2024-01-01 nova.compute.manager VM started"]),
    ("hadoop_application", ["2024-01-01 org.apache.hadoop application_123_001 task completed"]),
])
def test_pipeline_artifacts_predict_text(repo_models, model_id, logs):
    response = client.post("/api/v1/model-predictions", json={"model_id": model_id, "logs": logs})
    assert response.status_code == 200
    result = response.json()
    assert result["detection_status"] == "completed"
    assert result["predicted_count"] == 1
    assert result["predictions"][0]["label"] in ("normal", "anomaly")


def test_openstack_unknown_features_are_not_classified(repo_models):
    response = client.post("/api/v1/model-predictions", json={
        "model_id": "openstack_line", "logs": ["zzqvnonexistentfeaturezzqv"],
    })
    assert response.status_code == 200
    result = response.json()
    assert result["detection_status"] == "partial"
    assert result["predicted_count"] == 0
    assert "nie zawiera cech" in result["warnings"][0]
    assert result["unscored_items"][0]["source_lines"] == [1]
    assert result["unscored_items"][0]["scope"] == "line"
    assert "nie zawiera cech" in result["unscored_items"][0]["reason"]


def test_partial_openstack_analysis_preserves_unscored_input(repo_models):
    payload = {"model_id": "openstack_line", "logs": [
        "2024-01-01 nova.compute.manager VM started", "zzqvnonexistentfeaturezzqv",
    ]}
    prediction = client.post("/api/v1/model-predictions", json=payload).json()
    assert prediction["detection_status"] == "partial"
    assert [item["item_id"] for item in prediction["predictions"]] == ["linia 1"]
    assert [item["item_id"] for item in prediction["unscored_items"]] == ["linia 2"]
    response = client.post("/api/v1/analyze/model", json=payload)
    assert response.status_code == 200
    result = response.json()
    assert result["unscored_items"] == prediction["unscored_items"]
    assert client.get(f"/api/v1/analyses/{result['analysis_id']}").json() == result


def test_hadoop_job_without_known_features_is_unscored(repo_models):
    payload = {"model_id": "hadoop_application", "logs": ["zzqvnonexistentfeaturezzqv"]}
    prediction = client.post("/api/v1/model-predictions", json=payload)
    assert prediction.status_code == 200
    result = prediction.json()
    assert result["detection_status"] == "partial"
    assert result["predicted_count"] == 0 and result["predictions"] == []
    assert result["unscored_items"][0]["item_id"] == "aplikacja/job"
    assert result["unscored_items"][0]["source_lines"] == [1]
    analysis = client.post("/api/v1/analyze/model", json=payload).json()
    assert analysis["unscored_items"] == result["unscored_items"]
    assert not analysis["groups"]


def test_hadoop_rules_run_when_model_cannot_score(repo_models, monkeypatch):
    from log_analyzer.detection import model_inference

    def no_features(*args, **kwargs):
        raise model_inference.NoKnownFeaturesError("Wiersz nie zawiera cech znanych modelowi.")

    monkeypatch.setattr(model_inference, "_prediction_result", no_features)
    response = client.post("/api/v1/analyze/model", json={
        "model_id": "hadoop_application", "logs": ["fatal error in synthetic job"],
    })
    assert response.status_code == 200
    result = response.json()
    assert result["detection_status"] == "partial" and result["unscored_items"]
    assert [finding["source"] for finding in result["findings"]] == ["rules"]


def test_isolation_forest_labels_and_scores_match_artifact(repo_models):
    from log_analyzer.detection.model_inference import _load_artifact, normalize_line
    from log_analyzer.detection.model_registry import get_available_model

    raw = "Dec 10 06:55:46 LabSZ sshd[24200]: Invalid user webmaster from 173.234.31.186"
    _, path = get_available_model("ssh_outlier")
    artifact = _load_artifact("ssh_outlier", path.stat().st_mtime_ns)
    features = artifact["vectorizer"].transform([normalize_line(raw)])
    predicted = int(artifact["classifier"].predict(features)[0])
    expected_score = -float(artifact["classifier"].decision_function(features)[0])
    response = client.post("/api/v1/model-predictions", json={"model_id": "ssh_outlier", "logs": [raw]})
    assert response.status_code == 200
    item = response.json()["predictions"][0]
    assert predicted == 1
    assert item["label"] == "normal"
    assert item["score_type"] == "outlier_score"
    assert item["score"] == pytest.approx(expected_score)
    assert item["priority"] is None


def test_isolation_forest_negative_label_is_an_outlier(monkeypatch):
    import numpy as np
    from sklearn.ensemble import IsolationForest
    from sklearn.feature_extraction.text import HashingVectorizer

    from log_analyzer.detection.model_inference import _prediction_result

    classifier = IsolationForest()
    monkeypatch.setattr(classifier, "predict", lambda features: np.array([-1]))
    monkeypatch.setattr(classifier, "decision_function", lambda features: np.array([-0.25]))
    label, score, score_type = _prediction_result({
        "vectorizer": HashingVectorizer(), "classifier": classifier,
    }, "example log")
    assert (label, score, score_type) == ("anomaly", 0.25, "outlier_score")


def test_experimental_threshold_is_used_instead_of_classifier_default():
    import numpy as np
    from log_analyzer.detection.model_inference import _prediction_result

    class Classifier:
        classes_ = np.array([0, 1])

        def predict(self, features):
            return np.array([0])

        def predict_proba(self, features):
            return np.array([[0.52, 0.48]])

    artifact = {"classifier": Classifier(), "decision_threshold": 0.47}
    assert _prediction_result(artifact, "example") == ("anomaly", 0.48, "uncalibrated_model_score")
    artifact["decision_threshold"] = 0.5
    assert _prediction_result(artifact, "example") == ("normal", 0.48, "uncalibrated_model_score")
    artifact["decision_threshold"] = float("nan")
    with pytest.raises(ValueError, match="próg"):
        _prediction_result(artifact, "example")


def test_experimental_hdfs_artifact_is_opt_in_and_reports_its_limitations(repo_models):
    import joblib

    line = "081109 203518 143 INFO dfs.DataNode: Receiving block blk_1 src: /192.0.2.1:5000 dest: /192.0.2.2:5000"
    response = client.post("/api/v1/model-predictions", json={
        "model_id": "hdfs_v1_loghub20_logreg", "logs": [line], "data_scope": "complete",
    })
    assert response.status_code == 200
    result = response.json()
    assert result["predicted_count"] == 1
    item = result["predictions"][0]
    artifact = joblib.load(Path(__file__).resolve().parents[1] / "models/loghub_hdfs_v1_loghub20_logreg.joblib")
    score = float(artifact["classifier"].predict_proba(artifact["vectorizer"].transform(["E5"]))[0, 1])
    assert item["score"] == pytest.approx(score)
    assert item["label"] == ("anomaly" if score >= artifact["decision_threshold"] else "normal")
    assert item["score_type"] == "uncalibrated_model_score"
    assert any("zbalansowanej walidacji" in warning for warning in result["warnings"])
    detected = client.post("/api/v1/models/detect", json={"logs": [line], "log_format": "hdfs"}).json()
    assert detected["model_id"] == "hdfs_v1_count_logreg"


@pytest.mark.parametrize(("line", "expected"), [
    ("081109 203518 143 INFO dfs.DataNode: Receiving block blk_-123 src: /10.0.0.1 dest: /10.0.0.2",
     "hdfs_v1_count_logreg"),
    ("2015-10-18 18:03:17,562 INFO org.apache.hadoop.mapred.Task: Reading blk_-123",
     None),
    ("17/06/09 20:10:54 INFO storage.BlockManager: Found block blk_-123 locally", None),
    ("[Thu Jun 09 06:07:04 2005] [notice] LDAP: SSL support unavailable", "apache_outlier"),
    ('127.0.0.1 - - [10/Oct/2000:13:55:36 -0700] "GET / HTTP/1.1" 200 123', None),
])
def test_auto_detection_matches_model_training_format(line, expected):
    response = client.post("/api/v1/models/detect", json={"logs": [line]})
    assert response.status_code == 200
    assert response.json()["model_id"] == expected


def test_auto_detection_does_not_send_mixed_hdfs_format_to_strict_parser():
    hdfs = "081109 203518 143 INFO dfs.DataNode: Receiving block blk_-123"
    other = "2015-10-18 18:03:17,562 INFO org.apache.hadoop.mapred.Task: Reading blk_-123"
    result = client.post("/api/v1/models/detect", json={"logs": [hdfs, other]}).json()
    assert result["model_id"] is None


@pytest.mark.parametrize(("line", "expected"), [
    ("2015-10-18 18:05:57,009 WARN org.apache.hadoop.hdfs.DFSClient: "
     "Error reading BP-1347369012-10.0.0.1-1444972147527:blk_123", None),
    ("2015-10-18 18:05:57,009 INFO org.apache.hadoop.mapred.MRAppMaster: "
     "application_123_456 reading BP-123:blk_123", "hadoop_application"),
    ("hadoop-hdfs-datanode: starting BlockPool service", "hdfs_v2_outlier"),
])
def test_blockpool_id_alone_does_not_identify_hdfs_v2(line, expected):
    result = client.post("/api/v1/models/detect", json={"logs": [line]}).json()
    assert result["model_id"] == expected


def test_bgl_thunderbird_detection_rejects_ambiguous_or_mixed_sources():
    bgl = "- 1117838570 2005.06.03 R02-M1-N0-C:J12-U11 2005-06-03-15.42.50.675872 R02-M1-N0-C:J12-U11 RAS KERNEL INFO message"
    thunderbird = "- 1131566461 2005.11.09 dn228 Nov 9 12:01:01 dn228/dn228 crond: session closed"
    for line, expected in [(bgl, "bgl_alert"), (thunderbird, None),
                           (thunderbird[2:], None),
                           ("- 1131566461 2005.11.09 dn228", None),
                           ("thunderbird imap: mailnews connected", None)]:
        result = client.post("/api/v1/models/detect", json={"logs": [line]}).json()
        assert result["model_id"] == expected
        if line in (thunderbird, thunderbird[2:]):
            assert "Thunderbird" in result["reason"] and "ręcznie" in result["reason"]
    result = client.post("/api/v1/models/detect", json={"logs": [bgl, thunderbird]}).json()
    assert result["model_id"] is None and result["confidence"] == "unknown"


@pytest.mark.usefixtures("repo_models")
def test_experimental_bgl_model_is_manual_and_ignores_dataset_label():
    header = "1117838570 2005.06.03 node 2005-06-03-15.42.50.675872 node RAS KERNEL INFO "
    logs = ["- " + header + "service ready", "ALERT " + header + "service ready"]
    detected = client.post("/api/v1/models/detect", json={"logs": logs}).json()
    assert detected["model_id"] == "bgl_alert"
    response = client.post("/api/v1/model-predictions", json={
        "model_id": "bgl_alert_loghub20_train_only", "logs": logs,
    })
    assert response.status_code == 200
    result = response.json()
    assert result["evaluation_mode"] == "experimental"
    assert [item["score_type"] for item in result["predictions"]] == ["uncalibrated_model_score"] * 2
    assert result["predictions"][0]["score"] == result["predictions"][1]["score"]
    assert result["predictions"][0]["label"] == result["predictions"][1]["label"]
    assert any("powtarzające się wzorce" in warning for warning in result["warnings"])


@pytest.mark.parametrize("model_id", ["thunderbird_alert", "experimental_thunderbird"])
def test_thunderbird_classifier_drops_only_recognized_metadata(monkeypatch, model_id):
    from log_analyzer.detection import model_inference
    from log_analyzer.detection.model_registry import get_model_spec

    texts = []
    def predict(artifact, text):
        texts.append(text)
        return "anomaly", 0.9, "probability"

    monkeypatch.setattr(model_inference, "_prediction_result", predict)
    remainder = "1131566461 2005.11.09 dn228 Nov 9 12:01:01 dn228/dn228 service: failed"
    spec = {**get_model_spec("thunderbird_alert"), "model_id": model_id}
    result = model_inference._predict_lines(spec, None, [
        "- " + remainder, "VAPI " + remainder, remainder, "VAPI malformed header",
    ])
    assert texts == ["service: failed"] * 3
    assert result.detection_status == "partial" and result.evaluation_mode == "experimental"
    assert [item.label for item in result.predictions] == ["alert"] * 3
    assert all(item.score_type == "uncalibrated_model_score" for item in result.predictions)
    assert any("Pominięto linię 4" in warning for warning in result.warnings)
    assert result.unscored_items[0].source_lines == [4]
    assert "Thunderbird" in result.unscored_items[0].reason


def test_loghub20_thunderbird_model_uses_threshold_and_hides_input_label(repo_models):
    import joblib
    import numpy as np

    artifact = joblib.load(
        Path(__file__).resolve().parents[1] / "models/loghub_thunderbird_alert_loghub20_recall.joblib"
    )
    message = "kernel: synthetic disk read failure"
    remainder = f"1131566461 2005.11.09 dn228 Nov 9 12:01:01 dn228/dn228 {message}"
    logs = ["- " + remainder, "ECC " + remainder, remainder, "invalid header"]
    response = client.post("/api/v1/model-predictions", json={
        "model_id": "thunderbird_alert_loghub20_recall", "logs": logs,
    })
    assert response.status_code == 200
    result = response.json()
    score = float(artifact["classifier"].predict_proba(artifact["vectorizer"].transform([message]))[
        0, np.flatnonzero(artifact["classifier"].classes_ == 1)[0]
    ])
    expected = "alert" if score >= artifact["decision_threshold"] else "no_alert"
    assert [item["label"] for item in result["predictions"]] == [expected] * 3
    assert all(item["score"] == pytest.approx(score) for item in result["predictions"])
    assert result["evaluation_mode"] == "experimental" and result["detection_status"] == "partial"
    assert any("z 6 pozostałych wykryto 1" in warning for warning in result["warnings"])
    assert result["unscored_items"][0]["source_lines"] == [4]
    analysis = client.post("/api/v1/analyze/model", json={
        "model_id": "thunderbird_alert_loghub20_recall", "logs": logs,
    }).json()
    assert analysis["unscored_items"] == result["unscored_items"]
    assert client.get(f"/api/v1/analyses/{analysis['analysis_id']}").json() == analysis
    detected = client.post("/api/v1/models/detect", json={"logs": logs[:1]}).json()
    assert detected["model_id"] is None and "ręcznie" in detected["reason"]


def test_bgl_malformed_header_is_unscored(monkeypatch):
    from log_analyzer.detection import model_inference
    from log_analyzer.detection.model_registry import get_model_spec

    monkeypatch.setattr(model_inference, "_prediction_result", lambda *args: ("normal", 0.1, "probability"))
    result = model_inference._predict_lines(get_model_spec("bgl_alert"), None, [
        "- 1117838570 2005.06.03 node 2005-06-03-15.42.50.675872 node RAS KERNEL INFO message",
        "malformed", "- 1117838570 2005.06.03 node timestamp node RAS KERNEL INFO message",
    ])
    assert result.detection_status == "partial" and result.predicted_count == 1
    assert [item.source_lines for item in result.unscored_items] == [[2], [3]]
    assert "BGL" in result.unscored_items[0].reason


def test_legacy_saved_analysis_without_unscored_field_can_be_read():
    from log_analyzer.contracts import AnalyzeRequest
    from log_analyzer.pipeline import analyze

    legacy = analyze(AnalyzeRequest.model_validate(
        json.loads((SAMPLES / "hdfs_request.json").read_text())
    )).model_dump(mode="json")
    legacy.pop("unscored_items")
    sqlite_repo.zapisz_analize(json.dumps(legacy))
    response = client.get(f"/api/v1/analyses/{legacy['analysis_id']}")
    assert response.status_code == 200
    assert response.json()["unscored_items"] == []


def test_trace_rows_without_ids_are_linked_to_their_predictions(monkeypatch):
    from log_analyzer.api import main
    from log_analyzer.contracts import ModelPredictionItem, ModelPredictionResponse

    monkeypatch.setattr(main, "predict_with_model", lambda request: ModelPredictionResponse(
        model_id=request.model_id, title="TraceBench", dataset="HDFS_v3 TraceBench", task="klasyfikacja śladu",
        training_type="supervised", detection_status="completed", input_count=2, predicted_count=2,
        anomaly_count=1, note="Test.", predictions=[
            ModelPredictionItem(item_id="trace 1", label="normal", score_type="probability", score=0.1),
            ModelPredictionItem(item_id="trace 2", label="anomaly", score_type="probability", score=0.9),
        ],
    ))
    response = client.post("/api/v1/analyze/model", json={
        "model_id": "hdfs_v3_tracebench_logreg", "feature_names": ["E1"], "feature_rows": [[1], [2]],
    })
    assert response.status_code == 200
    result = response.json()
    assert result["selected_model_id"] == "hdfs_v3_tracebench_logreg"
    assert [group["group_id"] for group in result["groups"]] == ["trace 1", "trace 2"]
    assert result["findings"][0]["event_ids"] == [result["events"][1]["event_id"]]
    assert result["rules_status"] == "unsupported"


@pytest.mark.parametrize("item_ids", [["same", "same"], ["", "other"], ["one"]])
def test_invalid_trace_ids_are_rejected(item_ids):
    response = client.post("/api/v1/analyze/model", json={
        "model_id": "hdfs_v3_tracebench_logreg", "feature_names": ["E1"],
        "feature_rows": [[1], [2]], "item_ids": item_ids,
    })
    assert response.status_code == 422


def test_non_finite_trace_features_are_rejected():
    response = client.post("/api/v1/model-predictions", content=(
        '{"model_id":"hdfs_v3_tracebench_logreg","feature_names":["E1"],"feature_rows":[[NaN]]}'
    ), headers={"Content-Type": "application/json"})
    assert response.status_code == 422
