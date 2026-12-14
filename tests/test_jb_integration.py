"""Regresje wejścia API, pochodzenia wpisów i współpracy z modelami."""

import sqlite3

import pytest
from fastapi.testclient import TestClient

from log_analyzer.api import file_import, main
from log_analyzer.contracts import ModelPredictionItem, ModelPredictionResponse, ModelUnscoredItem
from log_analyzer.detection import model_inference
from log_analyzer.storage import sqlite_repo
from test_hdfs_rules import line


CLIENT = TestClient(main.app)
SSH = "2026-11-17T10:00:00Z server01 sshd[1]: Failed password for root from 192.0.2.1 port 1234 ssh2"


def import_file(text, **params):
    return CLIENT.post("/api/v1/analyze/file", params=params, content=text.encode("utf-8"),
                       headers={"Content-Type": "application/octet-stream"})


def read_import(response):
    assert response.status_code == 200, response.text
    return CLIENT.get("/api/v1/analyses/" + response.json()["analysis_id"]).json()


def prediction(request):
    ids = request.item_ids or [f"linia {index}" for index in range(1, len(request.logs) + 1)]
    return ModelPredictionResponse(
        model_id=request.model_id, title="Model kontrolowany", dataset="Apache", task="test",
        training_type="supervised", detection_status="completed", input_count=len(ids),
        predicted_count=len(ids), anomaly_count=1, note="Test integracji, nie pomiar jakości modelu.",
        predictions=[ModelPredictionItem(item_id=item_id, label="anomaly" if index == 0 else "normal",
                                        score_type="probability", score=0.9 if index == 0 else 0.1)
                     for index, item_id in enumerate(ids)],
    )


def test_file_line_numbers_survive_blanks_save_and_rule_evidence():
    result = read_import(import_file("\ufeff\r\n" + SSH + "\r\n\r\n \r\n" + SSH.replace("sshd[1]", "sshd[2]"), log_format="ssh"))
    assert [event["source_line"] for event in result["events"]] == [2, 5]
    assert result["events"][1]["event_id"].endswith(":2")
    assert sorted(number for finding in result["findings"] for number in finding["source_lines"]) == [2, 5]


def test_parser_error_points_to_physical_file_line_without_partial_save():
    response = import_file("\n" + SSH + "\n\ninvalid log", log_format="ssh")
    assert response.status_code == 422 and "Wpis 4:" in response.json()["detail"]
    assert not sqlite_repo.SCIEZKA_BAZY.exists()


def test_ml_indices_map_to_physical_lines_after_import(fake_models, monkeypatch):
    from log_analyzer import pipeline

    def predict(request):
        assert len(request.logs) == 2
        return ModelPredictionResponse(
            model_id=request.model_id, title="HDFS", dataset="HDFS_v1", task="test",
            training_type="supervised", detection_status="partial", input_count=1,
            predicted_count=1, anomaly_count=1, note="Test.",
            predictions=[ModelPredictionItem(item_id="blk_1", label="anomaly", score=0.9,
                                             score_type="probability", source_lines=[2])],
            warnings=["Pominięto pierwszy wpis bez rozpoznanego szablonu."],
        )

    monkeypatch.setattr(pipeline, "predict_with_model", predict)
    result = read_import(import_file("\n" + line("unknown blk_1") + "\n\n\n" +
                                    line("Received block blk_1 of size 100 from /10.0.0.2"), log_format="hdfs"))
    finding = next(item for item in result["findings"] if item["source"] == "ml")
    assert finding["event_ids"] == [result["events"][1]["event_id"]]
    assert finding["source_lines"] == [5] and result["detection_status"] == "partial"


def test_model_only_import_keeps_scope_explicit_model_and_physical_lines(model_artifacts, monkeypatch):
    seen = []

    def predict(request):
        seen.append(request.model_id)
        return prediction(request)

    monkeypatch.setattr(file_import, "predict_with_model", predict)
    result = read_import(import_file("\nfirst error\n\nsecond", model_id="apache_outlier", data_scope="complete"))
    assert seen == ["apache_outlier"]
    assert result["data_scope"] == "complete"
    assert [event["source_line"] for event in result["events"]] == [2, 4]
    assert next(finding for finding in result["findings"] if finding["source"] == "rules")["source_lines"] == [2]
    assert next(finding for finding in result["findings"] if finding["source"] == "ml")["source_lines"] == [4]


@pytest.mark.parametrize("mode", ["model", "mixed"])
def test_cascade_keeps_physical_lines_for_predictions_and_unscored_items(model_artifacts, monkeypatch, mode):
    raw = "[Sun Dec 04 04:47:44 2005] [error] [client 192.0.2.1] Directory index forbidden by rule: /srv/www/"
    routine = "[Sun Dec 04 04:47:45 2005] [notice] worker started successfully"

    def partial(request):
        assert request.logs == [routine, routine]
        return ModelPredictionResponse(
            model_id=request.model_id, title="Test", dataset="Apache", task="test",
            training_type="supervised", detection_status="partial", input_count=2,
            predicted_count=1, anomaly_count=1, note="Test.",
            predictions=[ModelPredictionItem(item_id="linia 1", label="anomaly", score=0.9,
                                             score_type="probability", source_lines=[1])],
            unscored_items=[ModelUnscoredItem(item_id="linia 2", scope="line", source_lines=[2], reason="Test.")],
            warnings=["Pominięto linię 2: brak wyniku."],
        )

    monkeypatch.setattr(file_import, "predict_with_model", partial)
    monkeypatch.setattr(main, "predict_model", partial)
    params = {"source": "mixed"} if mode == "mixed" else {"model_id": "apache_outlier"}
    result = read_import(import_file("\n" + raw + "\n\n" + routine + "\n\n" + routine, **params))
    assert [event["source_line"] for event in result["events"]] == [2, 4, 6]
    assert [event["decision_source"] for event in result["events"]] == ["rules", "model", "unscored"]
    assert next(item for item in result["findings"] if item["source"] == "ml")["source_lines"] == [4]
    assert result["unscored_items"][0]["source_lines"] == [6]
    assert any("linię 6:" in warning for warning in result["warnings"])


def test_trace_import_keeps_explicit_model_scope_and_line_after_header(model_artifacts, monkeypatch):
    monkeypatch.setattr(file_import, "predict_with_model", prediction)
    result = read_import(import_file("\nTaskID,E1\n\ntask-1,2\n\ntask-2,3\n",
                                    model_id="hdfs_v3_tracebench_logreg", data_scope="sample"))
    assert result["selected_model_id"] == "hdfs_v3_tracebench_logreg"
    assert result["data_scope"] == "sample"
    assert [event["source_line"] for event in result["events"]] == [4, 6]
    assert result["findings"][0]["source_lines"] == [4]


@pytest.mark.parametrize("csv_text", ['TaskID,E1\n"task-1,2', 'TaskID,E1\n"task\n1",2'])
def test_invalid_or_multiline_trace_record_is_rejected(model_artifacts, monkeypatch, csv_text):
    called = []
    monkeypatch.setattr(file_import, "predict_with_model", lambda request: called.append(request))
    response = import_file(csv_text, model_id="hdfs_v3_tracebench_logreg")
    assert response.status_code == 422 and not called
    assert not sqlite_repo.SCIEZKA_BAZY.exists()


def test_invalid_timezone_is_rejected_before_stream_consumption():
    consumed = []

    def chunks():
        consumed.append(True)
        yield SSH.encode()

    response = CLIENT.post("/api/v1/analyze/file", params={"source_timezone": "invalid/zone"}, content=chunks())
    assert response.status_code == 422 and not consumed


@pytest.mark.parametrize("path", ["/api/v1/analyze", "/api/v1/analyze/file", "/api/v1/analyze/model"])
def test_database_failure_has_consistent_response(path, model_artifacts, monkeypatch):
    def fail(_):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(sqlite_repo, "zapisz_analize", fail)
    monkeypatch.setattr(main, "predict_with_model", prediction)
    if path.endswith("/file"):
        response = import_file(SSH, log_format="ssh")
    else:
        payload = ({"logs": [SSH], "log_format": "ssh"} if path.endswith("/analyze") else
                   {"logs": ["test"], "model_id": "apache_outlier"})
        response = CLIENT.post(path, json=payload)
    assert response.status_code == 503 and response.json()["detail"] == "Nie można zapisać analizy."


@pytest.mark.parametrize("content", [b"\x80\x04bad", b"not a model artifact"])
def test_corrupt_artifact_returns_unavailable_without_losing_parser_output(model_artifacts, content):
    model_inference._load_artifact.cache_clear()
    (model_artifacts / "loghub_hdfs_v1_count_logreg.joblib").write_bytes(content)
    payload = {"model_id": "hdfs_v1_count_logreg", "logs": [line("Received block blk_1")]}
    response = CLIENT.post("/api/v1/model-predictions", json=payload)
    assert response.status_code == 503
    result = CLIENT.post("/api/v1/analyze", json=payload).json()
    assert result["processing_status"] == "completed" and result["rules_status"] == "completed"
    assert result["detection_status"] == "not_configured" and len(result["events"]) == 1
    assert not [item for item in result["findings"] if item["source"] == "ml"]


@pytest.mark.parametrize("clock,utc", [("10:00:00+0130", "2026-11-17T08:30:00+00:00"),
                                     ("10:00:00.123456Z", "2026-11-17T10:00:00.123456+00:00")])
def test_ssh_explicit_zone_overrides_config_and_preserves_source(clock, utc):
    raw = SSH.replace("10:00:00Z", clock)
    response = CLIENT.post("/api/v1/analyze", json={"logs": [raw], "log_format": "ssh", "source_timezone": "UTC"})
    assert response.status_code == 200
    event = response.json()["events"][0]
    assert event["timestamp"] == utc and event["timestamp_raw"] == "2026-11-17T" + clock
    assert event["timezone_source"] == "log" and event["raw"] == raw


@pytest.mark.parametrize("source,destination", [("10.0.0.1", "10.0.0.2"),
                                              ("[2001:db8::1]", "[2001:db8::2]")])
def test_explicit_hdfs_endpoints_without_ports_are_not_left_unassigned(source, destination):
    raw = line(f"Receiving block blk_1 src: /{source} dest: /{destination}")
    event = CLIENT.post("/api/v1/analyze", json={"logs": [raw]}).json()["events"][0]
    assert event["source_ip"] == source.strip("[]")
    assert event["destination_ip"] == destination.strip("[]")
    assert event["other_ips"] == [] and event["host"] is None


@pytest.mark.parametrize("address", ["999.0.0.1", "peer.example"])
def test_invalid_ip_is_not_used_as_a_rule_correlation_key(address):
    logs = [SSH.replace("root", "admin").replace("192.0.2.1", address).replace("sshd[1]", f"sshd[{i}]")
            for i in range(1, 7)]
    result = CLIENT.post("/api/v1/analyze", json={"logs": logs, "log_format": "ssh"}).json()
    assert all(event["source_ip"] is None and "source_ip" not in event["parameters"] for event in result["events"])
    assert all(event["parameters"]["source_ip_raw"] == address for event in result["events"])
    assert not result["findings"]


@pytest.mark.parametrize("date", ["Jan  9", "Aug 17", "Dec 31"])
def test_english_syslog_months_with_explicit_year(date):
    raw = SSH.replace("2026-11-17T10:00:00Z", date + " 10:00:00")
    response = CLIENT.post("/api/v1/analyze", json={"logs": [raw], "log_format": "ssh",
                                                   "source_year": 2026, "source_timezone": "UTC"})
    assert response.status_code == 200
    event = response.json()["events"][0]
    assert event["timestamp"].startswith("2026-") and event["timezone_source"] == "configuration"
    assert event["timestamp_raw"] == date + " 10:00:00"
