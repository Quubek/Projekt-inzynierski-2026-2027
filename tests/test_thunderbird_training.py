import io
import importlib.util
import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path

import joblib
import numpy as np
import pytest
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.ensemble import IsolationForest
from sklearn.linear_model import LogisticRegression


ROOT = Path(__file__).resolve().parents[1]


def test_clean_outlier_training_and_inference_remove_dataset_label(tmp_path):
    from log_analyzer.detection.model_inference import _predict_lines
    from log_analyzer.detection.model_registry import get_model_spec

    spec = importlib.util.spec_from_file_location(
        "train_clean_thunderbird", ROOT / "trening-modelu/train_thunderbird_clean_outlier.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    header = "1131600000 2005.11.10 node Nov 10 01:02:03 node/node "
    training = [f"- {header}service normal {index}\n" for index in range(20)]
    testing = [f"- {header}service normal\n", f"SCSI {header}disk failure\n"]
    logs = tmp_path / "input.log"
    logs.write_text("".join(training + testing))
    vectorizer = HashingVectorizer(n_features=2**10, alternate_sign=False)
    classifier = IsolationForest(random_state=42).fit(vectorizer.transform(["normal", "failure"]))
    baseline = tmp_path / "baseline.joblib"
    joblib.dump({"vectorizer": vectorizer, "classifier": classifier}, baseline)
    artifact, report = module.train(logs, baseline, 20, 22, 1, 1)
    assert report["train_sample_rows"] == 20
    assert report["test_sample_categories"] == {"-": 1, "SCSI": 1}
    assert report["results"]["clean_model"]["scored"] == 2
    assert report["existing_model_label_sensitivity"]["compared"] == 2
    response = _predict_lines(get_model_spec("thunderbird_clean_outlier"), artifact, [
        f"- {header}disk failure", f"SCSI {header}disk failure", f"{header}disk failure", "invalid",
    ])
    assert response.evaluation_mode == "experimental" and response.detection_status == "partial"
    assert len({(item.label, item.score) for item in response.predictions}) == 1
    assert response.unscored_items[0].source_lines == [4]


def test_thunderbird_training_uses_disjoint_time_ranges_and_reports_skips(tmp_path, monkeypatch):
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join(filter(None, [str(ROOT / "src"), os.environ.get("PYTHONPATH")])))
    def line(label, epoch, message):
        return f"{label} {epoch} 2005.11.10 node Nov 10 01:02:03 node/node {message}\n"

    data = (
        line("-", 1131600000, "ordinary message") * 20
        + line("VAPI", 1131600001, "fatal hardware failure") * 10
        + line("-", 1131700000, "ordinary message") * 10
        + line("ECC", 1131700001, "memory failure") * 2
        + "invalid entry\n"
    ).encode()
    archive_path = tmp_path / "input.tar.gz"
    with tarfile.open(archive_path, "w:gz") as archive:
        member = tarfile.TarInfo("Thunderbird.log")
        member.size = len(data)
        archive.addfile(member, io.BytesIO(data))
    model, metrics = tmp_path / "model.joblib", tmp_path / "metrics.json"
    command = [
        sys.executable, str(ROOT / "trening-modelu/train_thunderbird_alert.py"),
        str(archive_path), "--max-lines", "43", "--cutoff-epoch", "1131696000",
        "--model", str(model), "--metrics", str(metrics),
    ]
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    result_metrics = json.loads(metrics.read_text())
    assert result_metrics["train_categories"] == {"-": 20, "VAPI": 10}
    assert result_metrics["test_categories"] == {"-": 10, "ECC": 2}
    assert result_metrics["skipped"] == {"invalid_format": 1}
    assert result_metrics["train_epoch_min_max"][1] < 1131696000
    assert result_metrics["test_epoch_min_max"][0] >= 1131696000
    assert sum(map(sum, result_metrics["confusion_matrix_labels_no_alert_alert"])) == 12
    rerun = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    assert rerun.returncode != 0 and "Nie nadpisuję" in rerun.stderr


def test_loghub20_threshold_prioritizes_recall_under_validation_fpr():
    spec = importlib.util.spec_from_file_location(
        "train_loghub20_thunderbird", ROOT / "trening-modelu/train_loghub20_thunderbird.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    result = module.choose_threshold(np.array([0.1, 0.2]), np.array([0.3, 0.9]))
    assert result["threshold"] == 0.3
    assert result["recall"] == 1 and result["false_positive_rate"] == 0
    with pytest.raises(ValueError, match="obu klas"):
        module.choose_threshold(np.array([0.1]), np.array([]))


def test_loghub20_training_keeps_test_data_out_of_model_selection(tmp_path):
    def line(label, epoch, message):
        return f"{label} {epoch} 2005.11.10 node Nov 10 01:02:03 node/node {message}\n"

    training = (
        line("-", 1131600000, "daemon heartbeat normal") * 4
        + line("ECC", 1131600001, "fatal disk failure") * 2
    )
    validation = (
        line("-", 1131700000, "daemon heartbeat normal") * 3
        + line("ECC", 1131700001, "fatal disk failure")
        + line("-", 1131700002, "!!!")
        + "invalid entry\n"
    )
    test = line("-", 1131800000, "daemon heartbeat normal") * 3 + line("ECC", 1131800001, "fatal disk failure")
    logs = tmp_path / "input.log"
    logs.write_text(training + validation + test)
    vectorizer = HashingVectorizer(n_features=2**10, alternate_sign=False)
    baseline = LogisticRegression().fit(vectorizer.transform(["healthy", "fatal"]), [0, 1])
    baseline_path = tmp_path / "baseline.joblib"
    joblib.dump({"vectorizer": vectorizer, "classifier": baseline}, baseline_path)

    def run(name):
        model, report = tmp_path / f"{name}.joblib", tmp_path / f"{name}.json"
        result = subprocess.run([
            sys.executable, str(ROOT / "trening-modelu/train_loghub20_thunderbird.py"),
            "--logs", str(logs), "--train-end", "6", "--validation-end", "12",
            "--test-end", "16", "--baseline", str(baseline_path),
            "--model", str(model), "--metrics", str(report),
        ], cwd=ROOT, capture_output=True, text=True)
        assert result.returncode == 0, result.stderr
        return joblib.load(model), json.loads(report.read_text())

    first_model, first = run("first")
    assert first["split_lines_inclusive"] == {"train": [1, 6], "validation": [7, 12], "test": [13, 16]}
    assert first["skipped_invalid_or_unlabeled"]["validation"] == 1
    assert first["validation_unscored"] == 1
    assert first["test_candidate"]["scored"] == 4
    assert sum(first["test_alerts_by_exact_training_sample_overlap"]["seen"].values()) == 1
    logs.write_text(training + validation + test.replace("ECC ", "- ", 1))
    second_model, second = run("second")
    assert first["validation_selection"] == second["validation_selection"]
    assert first_model["decision_threshold"] == second_model["decision_threshold"]
    np.testing.assert_array_equal(first_model["classifier"].coef_, second_model["classifier"].coef_)
    assert first["test_categories"] != second["test_categories"]
