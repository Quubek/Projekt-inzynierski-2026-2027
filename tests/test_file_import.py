from uuid import UUID

import pytest
from fastapi.testclient import TestClient

from log_analyzer.api.main import app
from log_analyzer.contracts import MAX_LOG_LINES
from log_analyzer.parsing import file_input
from log_analyzer.parsing.file_input import FileTooLarge, LogFileReader, LogImportError, MAX_FILE_BYTES
from log_analyzer.storage import sqlite_repo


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
    assert 'id="results-link"' in response.text and 'target="_blank"' in response.text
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


def test_model_only_text_hints_are_separate_and_keep_original_lines(monkeypatch):
    from log_analyzer.api import main
    from log_analyzer.contracts import ModelPredictionItem, ModelPredictionResponse

    logs = ["[Thu Jun 09 06:07:04 2005] [error] Factory error creating channel",
            "[Thu Jun 09 06:07:05 2005] [notice] service started",
            "[Thu Jun 09 06:07:06 2005] [error] Factory error creating channel"]
    monkeypatch.setattr(main, "predict_with_model", lambda request: ModelPredictionResponse(
        model_id=request.model_id, title="Model", dataset="Apache", task="test",
        training_type="unsupervised", detection_status="completed", input_count=3, predicted_count=3,
        anomaly_count=0, note="Test.", predictions=[
            ModelPredictionItem(item_id=f"linia {i}", label="normal", score_type="outlier_score", score=-0.1)
            for i in range(1, 4)
        ],
    ))
    result = CLIENT.post("/api/v1/analyze/model", json={"model_id": "apache_outlier", "logs": logs}).json()
    assert all(group["ml_prediction"] == "normal" for group in result["groups"])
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
