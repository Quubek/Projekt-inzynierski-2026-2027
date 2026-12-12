import importlib.util
import json
import subprocess
import sys
import zipfile
from pathlib import Path

import joblib
import numpy as np
import pytest


ROOT = Path(__file__).resolve().parents[1]


def load_training_module():
    spec = importlib.util.spec_from_file_location("train_bgl", ROOT / "trening-modelu/train_bgl.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_logs(path, labels):
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("BGL.log", "".join(
            f"{label} 1117838570 2005.06.03 node 2005-06-03-15.42.50 node "
            f"RAS KERNEL INFO message {index}\n"
            for index, label in enumerate(labels)
        ))


def test_bgl_training_does_not_use_test_labels_for_class_weights(tmp_path, monkeypatch):
    module = load_training_module()
    logs = tmp_path / "BGL.zip"
    monkeypatch.setattr(module, "ARCHIVE", logs)
    training = ["-"] * 8 + ["ALERT"] * 8
    models = []
    for name, test in [("first", ["-", "-", "ALERT", "ALERT"]),
                       ("second", ["-", "ALERT", "ALERT", "ALERT"])]:
        write_logs(logs, training + test)
        output = tmp_path / name
        monkeypatch.setattr(module, "OUT", output)
        module.main()
        models.append(joblib.load(output / "bgl_hashing_sgd.joblib")["classifier"])
    assert models[0].class_weight == models[1].class_weight == {0: 1.0, 1: 1.0}
    np.testing.assert_array_equal(models[0].coef_, models[1].coef_)
    metrics = json.loads((tmp_path / "first" / "bgl_metrics.json").read_text())
    assert metrics["class_counts_train_normal_anomaly"] == [8, 8]


def test_bgl_training_requires_both_classes_in_training_split(tmp_path, monkeypatch):
    module = load_training_module()
    logs = tmp_path / "BGL.zip"
    write_logs(logs, ["-"] * 16 + ["ALERT"] * 4)
    monkeypatch.setattr(module, "ARCHIVE", logs)
    monkeypatch.setattr(module, "OUT", tmp_path / "output")
    with pytest.raises(ValueError, match="trening"):
        module.main()


def test_bgl_training_accepts_log_file_without_overwriting_output(tmp_path):
    archive_path = tmp_path / "input.zip"
    write_logs(archive_path, ["-"] * 8 + ["ALERT"] * 8 + ["-", "-", "ALERT", "ALERT"])
    logs = tmp_path / "BGL.log"
    with zipfile.ZipFile(archive_path) as archive:
        logs.write_bytes(archive.read("BGL.log"))
    output = tmp_path / "experiment"
    command = [sys.executable, str(ROOT / "trening-modelu/train_bgl.py"),
               "--logs", str(logs), "--output-dir", str(output)]
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    metrics = json.loads((output / "bgl_metrics.json").read_text())
    assert metrics["class_counts_train_normal_anomaly"] == [8, 8]
    assert metrics["skipped_invalid_lines"] == 0
    comparison_path = tmp_path / "comparison.json"
    model_path = output / "bgl_hashing_sgd.joblib"
    compared = subprocess.run([
        sys.executable, str(ROOT / "scripts/compare_bgl_temporal_models.py"),
        "--logs", str(logs), "--training-metrics", str(output / "bgl_metrics.json"),
        "--old-model", str(model_path), "--new-model", str(model_path),
        "--output", str(comparison_path),
    ], cwd=ROOT, capture_output=True, text=True)
    assert compared.returncode == 0, compared.stderr
    comparison = json.loads(comparison_path.read_text())
    assert comparison["test_lines_inclusive"] == [17, 20]
    assert comparison["results"][0]["confusion_normal_alert"] == comparison["results"][1]["confusion_normal_alert"]
    logs.write_text(logs.read_text().replace("message 0", "message changed"))
    assert subprocess.run([
        sys.executable, str(ROOT / "scripts/compare_bgl_temporal_models.py"),
        "--logs", str(logs), "--training-metrics", str(output / "bgl_metrics.json"),
        "--old-model", str(model_path), "--new-model", str(model_path),
        "--output", str(tmp_path / "bad.json"),
    ], cwd=ROOT, capture_output=True, text=True).returncode != 0
    rerun = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    assert rerun.returncode != 0 and "Nie nadpisuję" in rerun.stderr
