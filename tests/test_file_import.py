from uuid import UUID

import pytest
from fastapi.testclient import TestClient

from log_analyzer.api.main import app
from log_analyzer.contracts import MAX_LOG_LINES
from log_analyzer.parsing import file_input
from log_analyzer.parsing.file_input import FileTooLarge, LogFileReader, LogImportError, MAX_FILE_BYTES
from log_analyzer.storage import sqlite_repo
from log_analyzer.detection.catalog import RULES_VERSION


CLIENT = TestClient(app)
LINE = "2026-11-17T10:00:00Z server01 sshd[1]: Failed password for admin from 192.0.2.1 port 1234 ssh2"


def upload(chunks, **params):
    return CLIENT.post("/api/v1/analyze/file", params={"log_format": "ssh", **params},
                       content=chunks, headers={"Content-Type": "application/octet-stream"})


def test_utf8_bom_crlf_and_multibyte_characters_across_arbitrary_chunk_boundaries():
    content = ("\ufeff\r\n" + LINE + " użytkownik\r\n\t\n" + LINE + "\r").encode("utf-8")
    reader = LogFileReader()
    for byte in content:
        reader.feed(bytes([byte]))
    assert reader.finish() == [LINE + " użytkownik", LINE]


def test_exact_two_gib_boundary_does_not_require_allocating_two_gib():
    assert MAX_FILE_BYTES == 2 * 1024**3
    LogFileReader.check_size(MAX_FILE_BYTES)
    with pytest.raises(FileTooLarge, match="2 GB"):
        LogFileReader.check_size(MAX_FILE_BYTES + 1)


def test_streaming_byte_limit_is_enforced_without_content_length(monkeypatch):
    monkeypatch.setattr(file_input, "MAX_FILE_BYTES", len(LINE.encode("utf-8")))
    response = upload(iter([LINE.encode(), b"\n"]))
    assert response.status_code == 413 and "2 GB" in response.json()["detail"]
    assert not sqlite_repo.SCIEZKA_BAZY.exists()


def test_declared_oversized_file_is_rejected_before_body_is_read():
    consumed = []

    def chunks():
        consumed.append(True)
        yield b"not read"

    response = CLIENT.post("/api/v1/analyze/file", content=chunks(),
                           headers={"Content-Length": str(MAX_FILE_BYTES + 1)})
    assert response.status_code == 413 and not consumed
    assert not sqlite_repo.SCIEZKA_BAZY.exists()


def test_import_accepts_ten_thousand_lines_and_preserves_sources():
    response = upload(iter([(LINE + "\n").encode()] * MAX_LOG_LINES))
    assert response.status_code == 200
    result = response.json()
    UUID(result["analysis_id"])
    assert result["event_count"] == 10000
    assert "events" not in result  # upload zwraca małe potwierdzenie, nie kopię całej analizy
    saved = CLIENT.get("/api/v1/analyses/" + result["analysis_id"]).json()
    assert len(saved["events"]) == 10000
    assert saved["events"][0]["raw"] == saved["events"][-1]["raw"] == LINE


def test_import_above_previous_two_mb_limit_uses_same_pipeline_and_source_options():
    line = LINE + " " + "a" * 1100
    content = ((line + "\n") * 2000).encode()
    assert len(content) > 2 * 1024**2
    response = upload((content[i:i + 65536] for i in range(0, len(content), 65536)),
                      source_timezone="Europe/Warsaw", data_scope="sample")
    assert response.status_code == 200 and response.json()["event_count"] == 2000
    saved = CLIENT.get("/api/v1/analyses/" + response.json()["analysis_id"]).json()
    assert saved["data_scope"] == "sample" and saved["source_timezone"] == "Europe/Warsaw"
    assert saved["events"][0]["timezone_source"] == "log"


@pytest.mark.parametrize("content,message", [
    (b"", "niepustych"),
    (b"\n\t\r\n ", "niepustych"),
    (b"\xff\xfe", "UTF-8"),
    (b"\xc5", "UTF-8"),
    (b"x" * 10001, "10 000"),
    ((LINE + "\n").encode() * (MAX_LOG_LINES + 1), str(MAX_LOG_LINES)),
    (b"not an SSH log", "Wpis 1"),
])
def test_invalid_import_never_saves_partial_analysis(content, message):
    response = upload(iter([content]))
    assert response.status_code == 422 and message in response.json()["detail"]
    assert not sqlite_repo.SCIEZKA_BAZY.exists()


@pytest.mark.usefixtures("model_artifacts")
def test_auto_import_asks_for_manual_selection_for_non_hdfs_block_log():
    line = "2015-10-18 18:03:17,562 INFO org.apache.hadoop.mapred.Task: Reading blk_-123"
    response = CLIENT.post("/api/v1/analyze/file", content=line.encode())
    assert response.status_code == 422
    assert "Wybierz format ręcznie" in response.json()["detail"]
    assert not sqlite_repo.SCIEZKA_BAZY.exists()


@pytest.mark.usefixtures("repo_models")
@pytest.mark.parametrize("params", [{}, {"source": "Thunderbird"}])
def test_thunderbird_file_import_requires_explicit_model(params):
    line = "- 1131566461 2005.11.09 dn228 Nov 9 12:01:01 dn228/dn228 crond: session closed"
    response = CLIENT.post("/api/v1/analyze/file", params=params, content=line.encode())
    assert response.status_code == 422
    assert "Thunderbird" in response.json()["detail"] and "ręcznie" in response.json()["detail"]
    assert not sqlite_repo.SCIEZKA_BAZY.exists()


@pytest.mark.usefixtures("repo_models")
@pytest.mark.parametrize("source", ["auto", "Thunderbird"])
def test_thunderbird_file_import_accepts_explicit_model_and_keeps_warning(source):
    line = "- 1131566461 2005.11.09 dn228 Nov 9 12:01:01 dn228/dn228 crond: session closed"
    response = CLIENT.post("/api/v1/analyze/file", params={
        "source": source, "model_id": "thunderbird_outlier",
    }, content=line.encode())
    assert response.status_code == 200
    saved = CLIENT.get("/api/v1/analyses/" + response.json()["analysis_id"]).json()
    assert saved["selected_model_id"] == "thunderbird_outlier"
    assert any("etykiet" in warning for warning in saved["warnings"])


def test_long_unterminated_line_is_rejected_before_reading_remainder():
    reader = LogFileReader()
    reader.feed(b"x" * 10000)
    with pytest.raises(LogImportError, match="10 000"):
        reader.feed(b"x")


def test_blank_chunks_do_not_accumulate_or_count_as_events():
    reader = LogFileReader()
    for _ in range(100):
        reader.feed(b" " * 65536)
    reader.feed(("\n" + LINE).encode())
    assert reader.finish() == [LINE]


@pytest.mark.parametrize("params", [{"source_timezone": "invalid/zone"}, {"source_year": 1800},
                                     {"log_format": "unknown"}, {"data_scope": "invalid"}])
def test_invalid_source_options_are_rejected_without_saving(params):
    assert upload(iter([LINE.encode()]), **params).status_code == 422
    assert not sqlite_repo.SCIEZKA_BAZY.exists()


def test_import_form_uses_raw_file_upload_and_links_to_results_page():
    response = CLIENT.get("/import")
    assert response.status_code == 200 and "text/html" in response.headers["content-type"]
    assert str(MAX_FILE_BYTES) in response.text and "10000" in response.text
    assert "__MAX_BYTES__" not in response.text and "__MAX_LINES__" not in response.text
    assert "Analiza mieszana" not in response.text
    assert "Rozpoznaj automatycznie" in response.text
    assert 'id="results-link"' in response.text and 'target="_blank"' in response.text
    assert 'rel="noopener"' in response.text and 'target="_top"' not in response.text
    assert "__DASHBOARD_URL_JSON__" not in response.text
    assert "http://localhost:8501/" in response.text
    assert "xhr.send(file)" in response.text and "FileReader" not in response.text


def test_results_page_is_shared_and_reads_saved_analysis():
    analysis = CLIENT.post("/api/v1/analyze", json={"logs": [LINE], "log_format": "ssh"}).json()
    page = CLIENT.get(f"/results/{analysis['analysis_id']}")
    assert page.status_code == 200 and "text/html" in page.headers["content-type"]
    assert "Pobierz JSON" in page.text and "/api/v1/analyses/" in page.text
    assert CLIENT.get("/results/not-a-uuid").status_code == 422


def test_model_only_analysis_is_saved_and_has_a_results_page(monkeypatch):
    from log_analyzer.api import main
    from log_analyzer.contracts import ModelPredictionItem, ModelPredictionResponse

    monkeypatch.setattr(main, "predict_with_model", lambda request: ModelPredictionResponse(
        model_id=request.model_id, title="Model testowy", dataset="Apache", task="test",
        training_type="unsupervised", detection_status="completed", input_count=2, predicted_count=2,
        anomaly_count=1, note="Test.", predictions=[
            ModelPredictionItem(item_id="linia 1", label="normal", score_type="outlier_score", score=0.1),
            ModelPredictionItem(item_id="linia 2", label="anomaly", score_type="outlier_score", score=0.9),
        ]))
    response = CLIENT.post("/api/v1/analyze/model", json={"model_id": "apache_outlier", "logs": ["a", "b"]})
    assert response.status_code == 200
    result = response.json()
    assert len(result["events"]) == 2 and len(result["findings"]) == 1
    assert result["groups"][1]["ml_score"] is None
    assert result["groups"][1]["ml_outlier_score"] == 0.9
    assert result["findings"][0]["score"] is None
    assert CLIENT.get(f"/api/v1/analyses/{result['analysis_id']}").json() == result
    assert CLIENT.get(f"/results/{result['analysis_id']}").status_code == 200


def test_model_analysis_routes_only_unmatched_lines_and_preserves_numbers(monkeypatch):
    from log_analyzer.api import main
    from log_analyzer.contracts import ModelPredictionItem, ModelPredictionResponse, ModelUnscoredItem

    received = []

    def predict(request):
        received.extend(request.logs)
        return ModelPredictionResponse(
            model_id=request.model_id, title="Model", dataset="Apache", task="test",
            training_type="unsupervised", detection_status="partial", input_count=2, predicted_count=1,
            anomaly_count=0, note="test",
            predictions=[ModelPredictionItem(item_id="linia 1", label="normal", score_type="outlier_score", score=0.1)],
            unscored_items=[ModelUnscoredItem(item_id="linia 2", scope="line", source_lines=[2], reason="brak cech")],
            warnings=["Pominięto linię 2: brak cech."],
        )

    monkeypatch.setattr(main, "predict_with_model", predict)
    logs = ["[notice] no listening sockets available", "[notice] service started", "[notice] unknown"]
    response = CLIENT.post("/api/v1/analyze/model", json={"model_id": "apache_outlier", "logs": logs})
    assert response.status_code == 200
    data = response.json()
    assert received == logs[1:]
    assert [event["decision_source"] for event in data["events"]] == ["rules", "model", "unscored"]
    assert [group["group_id"] for group in data["groups"]] == ["linia 2"]
    assert data["unscored_items"][0]["source_lines"] == [3]
    assert data["unscored_items"][0]["item_id"] == "linia 3"
    assert any("Pominięto linię 3:" in warning for warning in data["warnings"])
    assert CLIENT.get(f"/api/v1/analyses/{data['analysis_id']}").json() == data


def test_model_analysis_does_not_invoke_model_when_rules_cover_all_lines(monkeypatch):
    from log_analyzer.api import main

    def fail_if_called(request):
        raise AssertionError("Model nie powinien zostać uruchomiony.")

    monkeypatch.setattr(main, "predict_with_model", fail_if_called)
    response = CLIENT.post("/api/v1/analyze/model", json={"model_id": "apache_outlier", "logs": ["no listening sockets available"]})
    assert response.status_code == 200
    assert response.json()["events"][0]["decision_source"] == "rules"
    assert response.json()["detection_status"] == "not_run"


def test_invalid_bgl_header_does_not_suggest_model_was_run(monkeypatch):
    from log_analyzer.api import main

    def fail_if_called(request):
        raise AssertionError("Model nie powinien zostać uruchomiony.")

    monkeypatch.setattr(main, "predict_with_model", fail_if_called)
    response = CLIENT.post("/api/v1/analyze/model", json={"model_id": "bgl_alert", "logs": ["kernel panic"]})
    assert response.status_code == 200
    result = response.json()
    assert result["detection_status"] == "not_run"
    assert result["events"][0]["decision_source"] == "rules"
    assert any("Nie rozpoznano nagłówka BGL" in warning for warning in result["warnings"])


def test_hadoop_model_keeps_complete_application_context(monkeypatch):
    from log_analyzer.api import main
    from log_analyzer.contracts import ModelPredictionItem, ModelPredictionResponse

    logs = ["application_42 job started", "application_42 task failed 4 times", "application_42 retry succeeded"]
    received = []

    def predict(request):
        received.extend(request.logs)
        return ModelPredictionResponse(
            model_id=request.model_id, title="Hadoop", dataset="Hadoop", task="klasyfikacja aplikacji/job",
            training_type="supervised", detection_status="completed", input_count=1, predicted_count=1,
            anomaly_count=0, note="test",
            predictions=[ModelPredictionItem(item_id="aplikacja/job", label="normal", score_type="probability", score=0.1)],
        )

    monkeypatch.setattr(main, "predict_with_model", predict)
    response = CLIENT.post("/api/v1/analyze/model", json={"model_id": "hadoop_application", "logs": logs})
    assert response.status_code == 200
    assert received == logs
    assert [event["decision_source"] for event in response.json()["events"]] == ["model", "rules", "model"]


def test_bgl_parser_groups_messages_and_preserves_predictions(repo_models):
    prefix = "1117838570 2005.06.03 R02-M1-N0 2005-06-03-15.42.50.675872 R02-M1-N0 RAS KERNEL INFO "
    logs = ["- " + prefix + "disk 12 status ok", "ALERT " + prefix + "disk 34 status ok"]
    response = CLIENT.post("/api/v1/analyze/model", json={"model_id": "bgl_alert", "logs": logs})
    assert response.status_code == 200
    result = response.json()
    assert [event["raw"] for event in result["events"]] == logs
    assert [event["message"] for event in result["events"]] == ["disk 12 status ok", "disk 34 status ok"]
    assert result["events"][0]["template_id"] == result["events"][1]["template_id"]
    assert result["events"][0]["host"] == "R02-M1-N0"
    assert len(result["groups"]) == 2
    assert CLIENT.get("/api/v1/analyses/" + result["analysis_id"]).json() == result


@pytest.mark.parametrize(("source", "model_id", "header"), [
    ("BGL", "bgl_alert",
     "1117838570 2005.06.03 node 2005-06-03-15.42.50.675872 node RAS KERNEL INFO "),
    ("Thunderbird", "thunderbird_alert",
     "1131566461 2005.11.09 dn228 Nov 9 12:01:01 dn228/dn228 "),
])
def test_model_analysis_rules_ignore_recognized_dataset_labels(monkeypatch, source, model_id, header):
    from log_analyzer.api import main
    from log_analyzer.contracts import ModelPredictionItem, ModelPredictionResponse

    logs = [label + " " + header + message for label, message in [
        ("FAILURE", "healthy operation"),
        ("-", "healthy operation"),
        ("FAILURE", "kernel panic"),
        ("-", "kernel panic"),
    ]]
    monkeypatch.setattr(main, "predict_with_model", lambda request: ModelPredictionResponse(
        model_id=model_id, title="Model", dataset=source, task="alert / brak alertu",
        training_type="supervised", detection_status="completed", input_count=2, predicted_count=2,
        anomaly_count=0, note="Test.", predictions=[
            ModelPredictionItem(item_id=f"linia {i}", label="no_alert",
                                score_type="probability", score=0.1)
            for i in range(1, 3)
        ]))
    response = CLIENT.post("/api/v1/analyze/model", json={"model_id": model_id, "logs": logs})
    assert response.status_code == 200
    result = response.json()
    assert [event["raw"] for event in result["events"]] == logs
    rules = [finding for finding in result["findings"] if finding["source"] == "rules"]
    assert len(rules) == 1 and rules[0]["source_lines"] == [3, 4]
    assert [group["ml_label"] for group in result["groups"]] == ["no_alert", "no_alert"]
    assert [event["decision_source"] for event in result["events"]] == ["model", "model", "rules", "rules"]
    assert CLIENT.get(f"/api/v1/analyses/{result['analysis_id']}").json() == result


def test_bgl_zero_interrupt_statistics_only_suppress_the_statistics():
    from log_analyzer.contracts import ModelPredictionResponse
    from log_analyzer.detection.model_analysis import build_model_analysis

    stats = ("123 total interrupts. 0 critical input interrupts. "
             "0 microseconds total spent on critical input interrupts, "
             "0 microseconds max time in a critical input interrupt.")
    header = "1117838570 2005.06.03 node 2005-06-03-15.42.50.675872 node RAS KERNEL INFO "
    logs = [
        "FAILURE " + header + stats,
        "- " + header + stats + " disk error",
        "- " + header + stats.replace("0 critical input", "1 critical input", 1),
        "- " + header + stats.replace("0 microseconds max", "1 microseconds max", 1),
        "- " + header + stats.replace("0 microseconds total", "1 microseconds total", 1),
        "- " + header + stats.replace("max time", "maximum time"),
    ]
    prediction = ModelPredictionResponse(
        model_id="test", title="test", dataset="BGL", task="test", training_type="supervised",
        detection_status="partial", input_count=len(logs), predicted_count=0, anomaly_count=0,
        note="test", predictions=[],
    )
    result = build_model_analysis("BGL", logs, prediction)
    assert [event.raw for event in result.events] == logs
    assert result.findings[0].rule_ids == ["LOG-001"]
    assert result.findings[0].source_lines == [2, 3, 4, 5, 6]
    assert result.findings[0].rules_version == RULES_VERSION


def test_zero_interrupt_statistics_are_not_suppressed_for_other_sources():
    from log_analyzer.detection.text_rules import _rule_ids

    stats = ("123 total interrupts. 0 critical input interrupts. "
             "0 microseconds total spent on critical input interrupts, "
             "0 microseconds max time in a critical input interrupt.")
    assert _rule_ids("Linux", stats) == ("LOG-001",)


@pytest.mark.parametrize(("source", "message", "expected"), [
    ("BGL", "kernel panic on processor", "Panic jądra"),
    ("BGL", "compute node stopped responding", "BGL: utrata węzła obliczeniowego"),
    ("Linux", "systemd: failed to start worker.service", "Linux: awaria usługi systemd"),
    ("Apache", "server reached maxrequestworkers", "Apache: wyczerpane procesy robocze"),
    ("Android v1", "ActivityManager: ANR in org.example", "Android: brak odpowiedzi aplikacji"),
    ("Hadoop", "task failed 4 times", "Hadoop: zadanie wyczerpało próby"),
    ("Spark", "job aborted due to stage failure", "Spark: anulowany job"),
    ("OpenStack", "no valid host was found", "OpenStack: brak hosta"),
    ("Zookeeper", "quorum lost", "ZooKeeper: utrata kworum"),
])
def test_source_specific_signatures_explain_matching_evidence(source, message, expected):
    from log_analyzer.detection.catalog import rule_definition
    from log_analyzer.detection.text_rules import _rule_ids

    definitions = [rule_definition(rule_id) for rule_id in _rule_ids(source, message)]
    assert expected in [definition.name for definition in definitions]
    assert all(definition.description for definition in definitions)


def test_signatures_do_not_match_wrong_source_or_negated_phrase():
    from log_analyzer.detection.signature_rules import match_signatures

    assert not match_signatures("Linux", "ANR in org.example")
    assert not match_signatures("BGL", "no kernel panic detected")
    assert not match_signatures("BGL", "kernel panic-free startup")
    assert match_signatures("BGL", "no kernel panic detected; later kernel panic")


def test_bgl_parser_keeps_different_messages_separate():
    from log_analyzer.parsing.parser import parse_bgl_logs

    prefix = "- 1117838570 2005.06.03 R02-M1-N0 2005-06-03-15.42.50.675872 R02-M1-N0 RAS KERNEL INFO "
    events, invalid = parse_bgl_logs(
        [prefix + "worker 1 failed reading disk", prefix + "worker 2 failed writing network"], "test")
    assert invalid == 0
    assert events[0].template_id != events[1].template_id


def test_bgl_parser_masks_variable_hex_addresses_without_losing_source():
    from log_analyzer.parsing.parser import parse_bgl_logs

    prefix = "- 1117838570 2005.06.03 node 2005-06-03-15.42.50.675872 node RAS KERNEL INFO "
    lines = [prefix + "iar 001061dc dear 0x1feaa260",
             prefix + "iar 003a9260 dear 0x1feaa1c0",
             prefix + "instruction address: 0x00004ed8",
             prefix + "instruction address: 0x0062fe04",
             prefix + "iar 003a926Z",
             prefix + "iar 003a926Y"]
    events, invalid = parse_bgl_logs(lines, "test")
    assert invalid == 0 and [event.raw for event in events] == lines
    assert events[0].template_id == events[1].template_id
    assert events[2].template_id == events[3].template_id
    assert events[0].template_id != events[2].template_id
    assert events[4].template_id != events[5].template_id


def test_bgl_file_import_uses_the_same_parser(repo_models):
    prefix = "- 1117838570 2005.06.03 R02-M1-N0 2005-06-03-15.42.50.675872 R02-M1-N0 RAS KERNEL INFO "
    lines = [prefix + "disk 12 status ok", prefix + "disk 34 status ok"]
    response = CLIENT.post("/api/v1/analyze/file", params={"source": "BGL"},
                           content=("\n".join(lines) + "\n").encode())
    assert response.status_code == 200
    result = CLIENT.get("/api/v1/analyses/" + response.json()["analysis_id"]).json()
    assert [event["raw"] for event in result["events"]] == lines
    assert result["events"][0]["template_id"] == result["events"][1]["template_id"]


def test_bgl_unrecognized_header_is_reported_without_losing_the_line(monkeypatch):
    from log_analyzer.api import main
    from log_analyzer.contracts import ModelPredictionItem, ModelPredictionResponse

    monkeypatch.setattr(main, "predict_with_model", lambda request: ModelPredictionResponse(
        model_id=request.model_id, title="Model", dataset="BGL", task="test",
        training_type="supervised", detection_status="completed", input_count=1, predicted_count=1,
        anomaly_count=0, note="Test.", predictions=[
            ModelPredictionItem(item_id="linia 1", label="normal", score_type="probability", score=0.1),
        ]))
    result = CLIENT.post("/api/v1/analyze/model", json={"model_id": "bgl_alert", "logs": ["invalid"]}).json()
    assert result["detection_status"] == "partial"
    assert result["events"][0]["raw"] == "invalid"
    assert any("Nie rozpoznano nagłówka BGL" in warning for warning in result["warnings"])


def test_model_only_text_hints_are_separate_and_keep_original_lines(monkeypatch):
    from log_analyzer.api import main
    from log_analyzer.contracts import ModelPredictionItem, ModelPredictionResponse

    logs = ["[Thu Jun 09 06:07:04 2005] [error] Factory error creating channel",
            "[Thu Jun 09 06:07:05 2005] [notice] service started",
            "[Thu Jun 09 06:07:06 2005] [error] Factory error creating channel"]
    monkeypatch.setattr(main, "predict_with_model", lambda request: ModelPredictionResponse(
        model_id=request.model_id, title="Model", dataset="Apache", task="test",
        training_type="unsupervised", detection_status="completed", input_count=len(request.logs), predicted_count=len(request.logs),
        anomaly_count=0, note="Test.", predictions=[
            ModelPredictionItem(item_id=f"linia {i}", label="normal", score_type="outlier_score", score=-0.1)
            for i in range(1, len(request.logs) + 1)
        ],
    ))
    result = CLIENT.post("/api/v1/analyze/model", json={"model_id": "apache_outlier", "logs": logs}).json()
    assert all(group["ml_prediction"] == "normal" for group in result["groups"])
    assert [event["decision_source"] for event in result["events"]] == ["model", "model", "model"]
    assert result["rules_status"] == "completed"
    finding = result["findings"][0]
    assert finding["source"] == "rules" and finding["rule_ids"] == ["LOG-001"]
    assert finding["source_lines"] == [1, 3] and finding["details"]["observed_count"] == 2
    assert finding["event_ids"] == [result["events"][0]["event_id"], result["events"][2]["event_id"]]
    assert result["events"][0]["timestamp_raw"] == "Thu Jun 09 06:07:04 2005"
    assert CLIENT.get(f"/api/v1/analyses/{result['analysis_id']}").json() == result


@pytest.mark.parametrize(("source", "raw", "timestamp", "host"), [
    ("Windows", "2016-09-28 04:30:30, Info CBS started", "2016-09-28 04:30:30", None),
    ("Android v1", "12-17 19:31:36.263 1795 1825 I tag: started", "12-17 19:31:36.263", None),
    ("Linux", "Jun  9 06:06:20 combo syslog: started", "Jun  9 06:06:20", "combo"),
    ("Apache", "[Thu Jun 09 06:07:04 2005] [notice] started", "Thu Jun 09 06:07:04 2005", None),
    ("Linux", "no recognizable header", None, None),
])
def test_model_only_source_metadata_is_extracted_without_guessing(source, raw, timestamp, host):
    from log_analyzer.contracts import ModelPredictionResponse
    from log_analyzer.detection.model_analysis import build_model_analysis

    prediction = ModelPredictionResponse(model_id="test", title="test", dataset=source, task="test",
        training_type="unsupervised", detection_status="partial", input_count=1,
        predicted_count=0, anomaly_count=0, note="test", predictions=[])
    event = build_model_analysis(source, [raw], prediction).events[0]
    assert (event.timestamp_raw, event.host, event.timestamp) == (timestamp, host, None)


def test_many_text_hints_are_aggregated_without_losing_source_lines():
    from log_analyzer.contracts import ModelPredictionResponse
    from log_analyzer.detection.model_analysis import build_model_analysis

    prediction = ModelPredictionResponse(model_id="test", title="test", dataset="test", task="test",
        training_type="unsupervised", detection_status="partial", input_count=10000,
        predicted_count=0, anomaly_count=0, note="test", predictions=[])
    result = build_model_analysis("test", ["error in operation"] * 10000, prediction)
    assert len(result.findings) == 1
    assert result.findings[0].source_lines == list(range(1, 10001))
    assert len(result.findings[0].event_ids) == 10000


@pytest.mark.parametrize(("source", "raw", "expected"), [
    ("Apache", "[Wed Dec 02 10:00:01 2026] [emerg] Server could not bind any listening socket", ["APACHE-001"]),
    ("Apache", "[Wed Dec 02 10:00:02 2026] [core:crit] no space left on device", ["APACHE-001", "LOG-002"]),
    ("Apache", "[Wed Dec 02 10:00:03 2026] [error] TLS private key failed to load", ["APACHE-002"]),
    ("Windows", "2026-12-02 10:00:01, Error CBS Disk read failure prevents servicing", ["WIN-001"]),
    ("Windows", "2026-12-02 10:00:02, Critical Service Print Spooler failed to start", ["WIN-002"]),
    ("Android v1", "12-02 10:00:01.000 1000 1001 E AndroidRuntime: FATAL EXCEPTION: main", ["ANDROID-001"]),
    ("Android v2", "12-02 10:00:01.000 1000 1001 F AndroidRuntime: FATAL EXCEPTION: main", ["ANDROID-001"]),
])
def test_format_specific_rules_preserve_sources_without_generic_duplicate(source, raw, expected):
    from log_analyzer.contracts import ModelPredictionItem, ModelPredictionResponse
    from log_analyzer.detection.model_analysis import build_model_analysis

    prediction = ModelPredictionResponse(model_id="test", title="test", dataset=source, task="test",
        training_type="unsupervised", detection_status="completed", input_count=1,
        predicted_count=1, anomaly_count=1, note="test",
        predictions=[ModelPredictionItem(item_id="linia 1", label="anomaly", score_type="outlier_score", score=0.5)])
    result = build_model_analysis(source, [raw], prediction)
    assert {finding.source for finding in result.findings} == {"rules", "ml"}
    rule = next(finding for finding in result.findings if finding.source == "rules")
    assert rule.rule_ids == expected
    assert rule.source_lines == [1] and rule.event_ids == [result.events[0].event_id]
    assert [definition.rule_id for definition in rule.rule_definitions] == expected
    assert rule.priority == "unassessed"


@pytest.mark.parametrize(("source", "raw"), [
    ("Apache", "[Wed Dec 02 10:00:01 2026] [notice] no errors detected"),
    ("Apache", "[Wed Dec 02 10:00:02 2026] [info] server started successfully"),
    ("Windows", "2026-12-02 10:00:03, Info CBS no failure found"),
    ("Android v1", "12-02 10:00:04.000 1000 1001 I ActivityManager: system services started"),
])
def test_routine_lines_are_not_flagged(source, raw):
    from log_analyzer.contracts import ModelPredictionResponse
    from log_analyzer.detection.model_analysis import build_model_analysis

    prediction = ModelPredictionResponse(model_id="test", title="test", dataset=source, task="test",
        training_type="unsupervised", detection_status="partial", input_count=1,
        predicted_count=0, anomaly_count=0, note="test", predictions=[])
    assert not build_model_analysis(source, [raw], prediction).findings


def test_negation_does_not_hide_other_errors():
    from log_analyzer.contracts import ModelPredictionResponse
    from log_analyzer.detection.model_analysis import build_model_analysis

    prediction = ModelPredictionResponse(model_id="test", title="test", dataset="Apache", task="test",
        training_type="unsupervised", detection_status="partial", input_count=1,
        predicted_count=0, anomaly_count=0, note="test", predictions=[])
    result = build_model_analysis("Apache", ["[Wed Dec 02 10:00:01 2026] [notice] no errors detected but connection failed"], prediction)
    assert result.findings[0].rule_ids == ["LOG-001"]


def test_specific_rule_keeps_all_ten_thousand_source_lines():
    from log_analyzer.contracts import ModelPredictionResponse
    from log_analyzer.detection.model_analysis import build_model_analysis

    prediction = ModelPredictionResponse(model_id="test", title="test", dataset="Apache", task="test",
        training_type="unsupervised", detection_status="partial", input_count=10000,
        predicted_count=0, anomaly_count=0, note="test", predictions=[])
    line = "[Wed Dec 02 10:00:01 2026] [crit] no space left on device"
    result = build_model_analysis("Apache", [line] * 10000, prediction)
    assert len(result.findings) == 1
    assert result.findings[0].rule_ids == ["APACHE-001", "LOG-002"]
    assert result.findings[0].source_lines == list(range(1, 10001))
    assert len(result.findings[0].event_ids) == 10000


def test_file_import_persists_specific_rule(monkeypatch):
    from log_analyzer.api import file_import
    from log_analyzer.contracts import ModelPredictionResponse

    monkeypatch.setattr(file_import, "list_models", lambda: [{
        "dataset": "Apache", "available": True, "model_id": "apache_outlier", "input_type": "raw_lines",
    }])
    monkeypatch.setattr(file_import, "predict_with_model", lambda request: ModelPredictionResponse(
        model_id=request.model_id, title="test", dataset="Apache", task="test",
        training_type="unsupervised", detection_status="partial", input_count=1,
        predicted_count=0, anomaly_count=0, note="test", predictions=[]))
    line = "[Wed Dec 02 10:00:01 2026] [emerg] could not bind socket"
    response = CLIENT.post("/api/v1/analyze/file", params={"source": "Apache"}, content=line.encode())
    assert response.status_code == 200
    result = CLIENT.get(f"/api/v1/analyses/{response.json()['analysis_id']}").json()
    assert result["findings"][0]["rule_ids"] == ["APACHE-001"]
    assert result["findings"][0]["source_lines"] == [1]
