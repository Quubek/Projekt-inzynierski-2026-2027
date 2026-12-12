import json

import pytest
from fastapi.testclient import TestClient

from log_analyzer.api.main import app


@pytest.fixture
def results_file(tmp_path, monkeypatch):
    path = tmp_path / "results.json"
    monkeypatch.setenv("EVALUATION_RESULTS_PATH", str(path))
    return path


def example_results():
    return {
        "model": "tfidf-logreg-v1", "date": "2026-11-16", "dataset": "synthetic-demo",
        "data_source": "synthetic", "class_labels": [0, 1],
        "split": {"train": 70, "val": 14, "test": 15},
        "validation": {
            "precision": 0.75, "recall": 0.6, "f1": 0.6667,
            "confusion_matrix": [[8, 1], [2, 3]], "n": 14,
        },
    }


def test_missing_results_are_empty_without_creating_file(results_file):
    response = TestClient(app).get("/api/v1/evaluation")
    assert response.status_code == 200 and response.json() == {"experiments": []}
    assert not results_file.exists()


def test_existing_hd_format_and_multiple_experiments(results_file):
    backend = TestClient(app)
    data = example_results()
    for content in (data, {"experiments": [data, {**data, "model": "embedding-classifier-v1"}]}):
        results_file.write_text(json.dumps(content), encoding="utf-8")
        response = backend.get("/api/v1/evaluation")
        assert response.status_code == 200
        assert response.json()["experiments"][0]["validation"]["f1"] == 0.6667
    assert len(response.json()["experiments"]) == 2


@pytest.mark.parametrize("mutation", [
    lambda data: data["validation"].update(f1=1.1),
    lambda data: data["validation"].update(confusion_matrix=[[14]]),
    lambda data: data["validation"].update(n=15),
    lambda data: data.update(class_labels=[1, 0]),
    lambda data: data["split"].update(val=20),
])
def test_invalid_metrics_are_not_displayed(results_file, mutation):
    data = example_results()
    mutation(data)
    results_file.write_text(json.dumps(data), encoding="utf-8")
    assert TestClient(app).get("/api/v1/evaluation").status_code == 503
