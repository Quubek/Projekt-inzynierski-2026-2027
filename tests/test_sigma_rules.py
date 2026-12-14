"""Warunki sześciu adaptacji, ich źródła i zachowanie w pełnym przepływie API."""

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from streamlit.testing.v1 import AppTest

from log_analyzer.api import main
from log_analyzer.contracts import Finding, ModelPredictionItem, ModelPredictionResponse
from log_analyzer.detection import catalog
from log_analyzer.detection.model_registry import get_model_spec
from log_analyzer.detection.sigma_rules import SIGMA_RULES, match_sigma_rules
from log_analyzer.detection.text_rules import _rule_ids


def linux(program, message):
    return f"Dec 14 10:00:00 server01 {program}[100]: {message}"


def apache(message):
    return f"[Mon Dec 14 10:00:00 2026] [error] {message}"


THREAD = ("__pthread_tpp_change_priority: Assertion `new_prio == -1 || "
          "(new_prio >= fifo_min_prio && new_prio <= fifo_max_prio)' failed.")
CASES = [
    ("SIGMA-SSH-001", "SSH", linux("sshd", "error: Corrupted MAC on input")),
    ("SIGMA-LNX-001", "Linux", linux("useradd", "new user: name=testadmin, UID=0, GID=0, home=/root, shell=/bin/bash")),
    ("SIGMA-LNX-002", "Linux", linux("systemd", "Stopping firewalld.service - firewalld daemon...")),
    ("SIGMA-LNX-003", "Linux", linux("rsyslogd", "imuxsock begins to drop messages from pid 200 due to rate-limiting")),
    ("SIGMA-LNX-004", "Linux", linux("kernel", "*** stack smashing detected ***: terminated")),
    ("SIGMA-APACHE-001", "Apache", apache(THREAD)),
]


@pytest.mark.parametrize("rule_id,source,raw", CASES)
def test_positive_cases_are_specific_and_do_not_create_generic_duplicates(rule_id, source, raw):
    assert match_sigma_rules(source, raw) == [rule_id]
    assert _rule_ids(source, raw) == (rule_id,)
    assert not match_sigma_rules("Windows", raw)
    assert not match_sigma_rules("HDFS", raw)


@pytest.mark.parametrize("message", [
    "unexpected internal error", "unknown or unsupported key type", "invalid certificate signing key",
    "invalid elliptic curve value", "incorrect signature", "error in libcrypto",
    "unexpected bytes remain after decoding", "fatal: buffer_get_string: bad string",
    "Local: crc32 compensation attack", "bad client public DH value", "Corrupted MAC on input",
])
def test_all_original_ssh_phrases_work_for_ssh_and_linux(message):
    for source in ("SSH", "Linux"):
        assert match_sigma_rules(source, linux("sshd", message)) == ["SIGMA-SSH-001"]


@pytest.mark.parametrize("source,raw", [
    ("SSH", linux("sshd", "Accepted publickey for admin from 192.0.2.1 port 5000 ssh2")),
    ("SSH", linux("sshd", "no error in libcrypto")),
    ("SSH", linux("sshd", "without evidence of incorrect signature")),
    ("SSH", linux("sshd", "incorrect signature-free operation")),
    ("SSH", linux("application", "Corrupted MAC on input")),
    ("Linux", linux("useradd", "new user: name=admin, UID=1000, GID=0, home=/home/admin")),
    ("Linux", linux("useradd", "new user: name=admin, UID=1000, GID=27, home=/home/admin")),
    ("Linux", linux("useradd", "new user: name=admin, UID=01, GID=1000, home=/home/admin")),
    ("Linux", linux("useradd", "new user: name=admin, UID=" + "9" * 5000 + ", GID=1000")),
    ("Linux", linux("useradd", "new user: name=admin, UID=0invalid, GID=0")),
    ("Linux", linux("application", "new user: name=admin, UID=0, GID=0")),
    ("Linux", linux("useradd", "documentation: new user: name=admin, UID=0, GID=0")),
    ("Linux", linux("systemd", "Started firewalld.service")),
    ("Linux", linux("systemd", "Stopping firewalld-backup.service")),
    ("Linux", linux("systemd", "Stopping firewalld.service-helper")),
    ("Linux", linux("systemd", "Stopping ordinary-worker.service")),
    ("Linux", linux("application", "Stopping firewalld")),
    ("Linux", linux("systemd", "not stopping firewalld")),
    ("Linux", linux("application", "imuxsock begins to drop messages")),
    ("Linux", linux("rsyslogd", "no imuxsock begins to drop messages")),
    ("Linux", linux("rsyslogd", "imuxsock resumed processing messages")),
    ("Linux", linux("kernel", "no stack smashing detected")),
    ("Linux", linux("application", "documentation contains stack smashing detected")),
    ("Linux", linux("application", "attempt to execute code on stack by test")),
    ("Linux", linux("kernel", "A" * 150)),
    ("Linux", linux("kernel", "0bin0sh1")),
    ("Apache", apache("pthread_create failed due to temporary resource limit")),
    ("Apache", apache("Assertion failed in unrelated module")),
    ("Apache", "documentation: " + THREAD),
])
def test_negatives_keep_context_and_do_not_claim_sigma_detection(source, raw):
    assert match_sigma_rules(source, raw) == []


@pytest.mark.parametrize("service", ["iptables", "ip6tables", "firewalld", "cbdaemon", "falcon-sensor"])
def test_stopping_matches_only_complete_security_service_names(service):
    assert match_sigma_rules("Linux", linux("systemd", f"Stopping {service}.service...")) == ["SIGMA-LNX-002"]


def test_kernel_execute_stack_and_glibc_failure_have_explicit_context():
    assert match_sigma_rules("Linux", linux("kernel", "[123.000] attempt to execute code on stack by process")) == ["SIGMA-LNX-004"]
    assert match_sigma_rules("Linux", linux("worker", "*** stack smashing detected ***: terminated")) == ["SIGMA-LNX-004"]


def normal_prediction(request):
    spec = get_model_spec(request.model_id)
    return ModelPredictionResponse(
        model_id=request.model_id, title=spec["title"], dataset=spec["dataset"], task=spec["task"],
        training_type=spec["training_type"], detection_status="completed", input_count=len(request.logs),
        predicted_count=len(request.logs), anomaly_count=0, note="Kontrolowana predykcja testowa.",
        predictions=[ModelPredictionItem(item_id=f"linia {i}", label="normal", score_type="outlier_score", score=-0.1)
                     for i in range(1, len(request.logs) + 1)],
    )


@pytest.mark.parametrize("rule_id,source,raw", CASES)
def test_api_saves_rule_provenance_and_routes_only_remaining_lines(rule_id, source, raw, monkeypatch):
    from log_analyzer import pipeline

    calls = []

    def predictor(request):
        calls.append(request.logs)
        return normal_prediction(request)

    monkeypatch.setattr(main, "predict_model", predictor)
    monkeypatch.setattr(pipeline, "predict_with_model", predictor)
    model_id = {"SSH": "ssh_outlier", "Linux": "linux_outlier", "Apache": "apache_outlier"}[source]
    routine = (apache("worker started successfully").replace("[error]", "[notice]") if source == "Apache" else
               linux("sshd", "session closed for user admin") if source == "SSH" else
               linux("systemd", "Started worker.service"))
    client = TestClient(main.app)
    payload = {"logs": [raw, routine], "model_id": model_id}
    if source == "SSH":
        payload["log_format"] = "ssh"
    response = client.post("/api/v1/analyze" if source == "SSH" else "/api/v1/analyze/model", json=payload)
    assert response.status_code == 200, response.text
    result = response.json()
    assert calls == [[routine]]
    assert [event["decision_source"] for event in result["events"]] == ["rules", "model"]
    finding = next(item for item in result["findings"] if rule_id in item["rule_ids"])
    assert finding["rule_ids"] == [rule_id] and finding["source_lines"] == [1]
    assert finding["priority"] == "unassessed" and finding["priority_is_provisional"]
    definition = finding["rule_definitions"][0]
    assert SIGMA_RULES[rule_id].sigma_id in definition["description"]
    assert SIGMA_RULES[rule_id].authors in definition["description"]
    assert "DRL-1.1" in definition["description"] and definition["version"] == catalog.RULES_VERSION
    assert client.get("/api/v1/analyses/" + result["analysis_id"]).json() == result
    assert client.get("/api/v1/findings/" + finding["finding_id"]).json() == finding


def test_mixed_batch_routes_known_linux_components_before_model_calls(model_artifacts, monkeypatch):
    calls = []
    monkeypatch.setattr(main, "predict_model", lambda request: calls.append(request))
    response = TestClient(main.app).post("/api/v1/analyze/mixed", json={"logs": [raw for _, _, raw in CASES]})
    assert response.status_code == 200, response.text
    result = response.json()
    assert not calls
    # Sam nagłówek kernel nie odróżnia Linuxa od np. macOS; ręczny wybór jest osobnym testem.
    assert [item["source_lines"] for item in result["unscored_items"]] == [[5]]
    assert result["events"][4]["decision_source"] == "unscored"
    assert all(event["decision_source"] == "rules" for index, event in enumerate(result["events"]) if index != 4)
    assert {rule_id for finding in result["findings"] for rule_id in finding["rule_ids"]} == set(SIGMA_RULES) - {"SIGMA-LNX-004"}


def test_grouped_findings_keep_all_source_ids_without_generic_duplicate():
    logs = [CASES[0][2], CASES[0][2]]
    result = TestClient(main.app).post("/api/v1/analyze", json={"logs": logs, "log_format": "ssh"}).json()
    finding = result["findings"][0]
    assert len(result["findings"]) == 1 and finding["details"]["observed_count"] == 2
    assert finding["source_lines"] == [1, 2]
    assert finding["event_ids"] == [event["event_id"] for event in result["events"]]


def test_catalog_keeps_v7_descriptions_and_saved_sigma_provenance(monkeypatch):
    assert len(catalog.RULE_NAMES) == 181 and len(SIGMA_RULES) == 6
    assert "Źródło:" in catalog.rule_definition("SIGMA-SSH-001").description
    assert "wcześniejszej wersji" in catalog.rule_definition("SIGMA-SSH-001", version="log-rules-v7").description
    assert catalog.rule_definition("SIG-01-01", version="log-rules-v7").description == catalog.rule_definition("SIG-01-01").description
    assert "zerowymi licznikami" in catalog.rule_definition("LOG-001", version="log-rules-v7").description
    assert "/usunięcia" in catalog.rule_definition("HDFS-008", version="log-rules-v7").description
    result = TestClient(main.app).post("/api/v1/analyze", json={"logs": [CASES[0][2]], "log_format": "ssh"}).json()
    saved = Finding.model_validate(result["findings"][0])
    description = saved.rule_definitions[0].description
    monkeypatch.setattr(catalog, "SIGMA_RULES", {})
    assert catalog.finding_rules(saved)[0].description == description


def test_sigma_rule_is_searchable_in_dashboard_without_api(monkeypatch):
    from test_dashboard import mock_api

    mock_api(monkeypatch)
    app = Path(__file__).resolve().parents[1] / "src/log_analyzer/dashboard/app.py"
    page = AppTest.from_file(str(app), default_timeout=15)
    page.query_params["view"] = "rules"
    page.run()
    page.text_input(key="rule_catalog_search").set_value("SIGMA-SSH-001").run()
    assert not page.exception
    assert any(item.value == "SIGMA-SSH-001" for item in page.text)
    assert any("e76b413a-83d0-4b94-8e4c-85db4a5b8bdc" in item.value for item in page.text)


def test_new_linux_sources_can_be_selected_automatically():
    from log_analyzer.detection.model_selection import detect_model

    for index in (1, 2, 3):
        assert detect_model([CASES[index][2]])["model_id"] == "linux_outlier"


@pytest.mark.parametrize("rule_id,source,raw", CASES)
def test_file_import_runs_rules_without_loading_model_and_persists_sources(rule_id, source, raw, model_artifacts, monkeypatch):
    from log_analyzer.api import file_import
    from log_analyzer import pipeline

    def unexpected_call(request):
        pytest.fail("Wpis objęty regułą nie powinien trafić do modelu liniowego.")

    monkeypatch.setattr(file_import, "predict_with_model", unexpected_call)
    monkeypatch.setattr(pipeline, "predict_with_model", unexpected_call)
    params = {"log_format": "ssh", "model_id": "ssh_outlier"} if source == "SSH" else {
        "source": source, "model_id": "linux_outlier" if source == "Linux" else "apache_outlier",
    }
    client = TestClient(main.app)
    response = client.post("/api/v1/analyze/file", params=params, content=raw.encode("utf-8"))
    assert response.status_code == 200, response.text
    saved = client.get("/api/v1/analyses/" + response.json()["analysis_id"]).json()
    finding = saved["findings"][0]
    assert finding["rule_ids"] == [rule_id] and finding["source_lines"] == [1]
    assert saved["events"][0]["raw"] == raw and saved["events"][0]["decision_source"] == "rules"


def test_report_saves_sigma_author_and_original_id_with_finding(monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import MagicMock
    from log_analyzer.reporting import ollama_klient

    llm = MagicMock()
    llm.chat.return_value = SimpleNamespace(message=SimpleNamespace(content=json.dumps({
        "obserwacja": "Zarejestrowano komunikat błędu protokołu SSH.",
        "ograniczenia_oceny": [],
        "zalecenia": ["Sprawdzić konfigurację klienta SSH.", "Zweryfikować sąsiednie wpisy serwera."],
    })))
    monkeypatch.setattr(ollama_klient, "Client", lambda **kwargs: llm)
    client = TestClient(main.app)
    analysis = client.post("/api/v1/analyze", json={"logs": [CASES[0][2]], "log_format": "ssh"}).json()
    finding = analysis["findings"][0]
    response = client.post("/api/v1/analyses/" + analysis["analysis_id"] + "/reports",
                           json={"finding_id": finding["finding_id"]})
    assert response.status_code == 201, response.text
    report = response.json()
    assert report["finding"]["rule_definitions"] == finding["rule_definitions"]
    assert "Florian Roth" in report["finding"]["rule_definitions"][0]["description"]
    assert client.get("/api/v1/reports/" + report["report_id"]).json() == report
