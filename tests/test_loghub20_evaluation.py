import csv
import importlib.util
import random
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[1]


def load_script(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_training_split_excludes_previous_sample_and_keeps_blocks_disjoint(tmp_path, monkeypatch):
    training = load_script("trening-modelu/train_loghub20_hdfs.py")
    monkeypatch.setattr(training, "TRAIN_PER_CLASS", 2)
    monkeypatch.setattr(training, "VALIDATION_PER_CLASS", 1)
    monkeypatch.setattr(training, "TEST_PER_CLASS", 1)
    path = tmp_path / "labels.csv"
    blocks = {label: [f"blk_{prefix}{i:03}" for i in range(154)]
              for label, prefix in [("Normal", "1"), ("Anomaly", "2")]}
    with path.open("w", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["BlockId", "Label"])
        for label, ids in blocks.items():
            writer.writerows((block, label) for block in ids)
    labels, splits = training.split_blocks(path)
    rng = random.Random(20261212)
    earlier = {block for label in ("Normal", "Anomaly") for block in rng.sample(blocks[label], 150)}
    split_sets = [set(items) for items in splits.values()]
    assert not earlier.intersection(labels)
    assert all(not left.intersection(right) for i, left in enumerate(split_sets) for right in split_sets[i + 1:])
    assert [len(items) for items in splits.values()] == [4, 2, 2]
    assert training.split_blocks(path) == (labels, splits)


def test_training_rejects_different_label_order_before_reading_logs(tmp_path, monkeypatch):
    training = load_script("trening-modelu/train_loghub20_hdfs.py")
    labels = tmp_path / "labels.csv"
    labels.write_text("BlockId,Label\nblk_1,Normal\n")
    monkeypatch.setattr(sys, "argv", ["train", "--labels", str(labels), "--logs", str(tmp_path / "missing"),
                                     "--output-dir", str(tmp_path / "out")])
    with pytest.raises(ValueError, match="wersji Loglizer"):
        training.main()
    assert not (tmp_path / "out").exists()


def test_parser_metrics_penalize_split_and_merged_reference_groups():
    benchmark = load_script("scripts/evaluate_loghub20_parsers.py")
    events = [SimpleNamespace(template_id=i) for i in (1, 1, 2, 3, 3)]
    result = benchmark.evaluate_window(events, ["a", "a", "a", "b", "c"])
    assert result == {
        "n": 5, "exact_lines": 0, "matching_pairs": 1,
        "predicted_pairs": 2, "reference_pairs": 3,
    }


def test_full_dataset_selection_benchmark_checks_line_counts(tmp_path, monkeypatch):
    benchmark = load_script("scripts/evaluate_loghub20_selection.py")
    monkeypatch.setattr(benchmark, "WINDOWS", 2)
    monkeypatch.setattr(benchmark, "WINDOW_SIZE", 2)
    directory = tmp_path / "Apache"
    directory.mkdir()
    logs = directory / "Apache_full.log"
    line = "[Thu Jun 09 06:07:04 2005] [notice] service started"
    logs.write_text((line + "\n") * 8)
    templates = directory / "Apache_full.log_templates.csv"
    templates.write_text("Occurrences\n8\n")
    result = benchmark.evaluate_dataset(tmp_path, "Apache", "apache_outlier")
    assert result["window_starts"] == [2, 5]
    assert result["suggestions"] == {"apache_outlier": 2}
    logs.write_text((line + "\n") * 7)
    with pytest.raises(ValueError, match="wierszy danych"):
        benchmark.evaluate_dataset(tmp_path, "Apache", "apache_outlier")


def test_saved_bgl_unseen_comparison_preserves_training_templates_and_checks_ids(tmp_path):
    import hashlib
    import json

    import joblib
    from sklearn.feature_extraction.text import HashingVectorizer
    from sklearn.linear_model import SGDClassifier

    benchmark = load_script("scripts/compare_bgl_temporal_unseen.py")
    vectorizer = HashingVectorizer(n_features=128)
    classifier = SGDClassifier(loss="log_loss", random_state=1).fit(
        vectorizer.transform(["normal service", "failed service"]), [0, 1]
    )
    model = tmp_path / "model.joblib"
    joblib.dump({"vectorizer": vectorizer, "classifier": classifier}, model)
    header = "1117838570 2005.06.03 node 2005-06-03-15.42.50.675872 node RAS KERNEL INFO "
    contents = ["normal service", "failed service", "failed service", "normal service", "failed service"]
    logs = tmp_path / "logs"
    logs.write_text("".join(f"{label} {header}{content}\n" for label, content in
                            zip(["-", "ALERT", "ALERT", "-", "ALERT"], contents)))
    annotations = tmp_path / "annotations.csv"
    rows = [
        [1, contents[0], "E1", "seen normal"],
        [2, "wrong content", "E2", "seen alert"],
        [3, contents[2], "E2", "seen alert"],
        [4, contents[3], "E3", "new template"],
        [5, contents[4], "E3", "new template"],
    ]
    def write_rows():
        with annotations.open("w", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(["LineId", "Content", "EventId", "EventTemplate"])
            writer.writerows(rows)

    write_rows()
    metrics = tmp_path / "metrics.json"
    metrics.write_text(json.dumps({
        "n_train": 2, "n_total": 5, "skipped_invalid_lines": 0,
        "source_sha256": hashlib.sha256(logs.read_bytes()).hexdigest(),
    }))
    result = benchmark.compare(logs, annotations, metrics, model, model)
    assert result["counts"]["train_annotation_mismatches"] == 1
    assert result["counts"]["test_seen_template"] == 1
    assert result["counts"]["test_unseen_template"] == 2
    assert result["unseen_test_template_count"] == 1
    assert all(item["scored"] == 2 for item in result["results"])
    rows[2][0] = 4
    write_rows()
    with pytest.raises(ValueError, match="numeracji"):
        benchmark.compare(logs, annotations, metrics, model, model)


def test_bgl_severity_candidate_separates_development_and_holdout(tmp_path, monkeypatch):
    import hashlib
    import json

    import joblib
    from sklearn.feature_extraction.text import HashingVectorizer
    from sklearn.linear_model import SGDClassifier

    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    benchmark = load_script("scripts/evaluate_bgl_severity_candidate.py")
    vectorizer = HashingVectorizer(n_features=128)
    classifier = SGDClassifier(loss="log_loss", random_state=1).fit(
        vectorizer.transform(["normal service", "failed service"]), [0, 1]
    )
    model = tmp_path / "model.joblib"
    joblib.dump({"vectorizer": vectorizer, "classifier": classifier}, model)
    header = "1117838570 2005.06.03 node 2005-06-03-15.42.50.675872 node RAS APP "
    lines = [
        f"- {header}INFO normal service",
        f"MONPOW {header}FAILURE failed service",
        f"APPOUT {header}FATAL failed service",
        f"- {header}INFO normal service",
        f"APPOUT {header}FATAL failed service",
        f"MONPOW {header}FAILURE failed service",
        f"- {header}FATAL normal service",
        f"- {header}INFO normal service",
    ]
    logs = tmp_path / "logs"
    logs.write_text("\n".join(lines) + "\n")
    metrics = tmp_path / "metrics.json"
    metrics.write_text(json.dumps({
        "n_train": 2, "n_total": len(lines), "skipped_invalid_lines": 0,
        "source_sha256": hashlib.sha256(logs.read_bytes()).hexdigest(),
    }))
    result = benchmark.evaluate(logs, metrics, model, ((3, 4),))
    assert result["training_category_counts"] == {"APPOUT": 0, "MONPOW": 1}
    assert result["splits"]["development"]["methods"]["severity_only"]["scored"] == 2
    assert result["splits"]["holdout"]["methods"]["severity_only"]["confusion_normal_alert"] == [[1, 1], [0, 2]]
    assert result["splits"]["holdout"]["methods"]["existing_rules"]["by_category"]["APPOUT"] == {"alert": 1}
    assert result["target_text_overlap"]["APPOUT"]["holdout_lines_with_development_text"] == 1
    assert result["splits"]["holdout"]["methods"]["model_or_severity"]["scored"] == 4
    with pytest.raises(ValueError, match="nakładać"):
        benchmark.evaluate(logs, metrics, model, ((3, 4), (4, 5)))
    logs.write_text(logs.read_text().replace("normal", "changed"))
    with pytest.raises(ValueError, match="metrykami treningu"):
        benchmark.evaluate(logs, metrics, model, ((3, 4),))


def test_loghub2k_benchmark_checks_alignment_and_converts_masks(tmp_path):
    benchmark = load_script("scripts/evaluate_loghub2k_parsers.py")
    directory = tmp_path / "HDFS"
    directory.mkdir()
    logs = ["081109 203615 148 INFO dfs.DataNode: worker 12 ready",
            "081109 203615 148 INFO dfs.DataNode: worker 13 ready",
            "invalid entry"]
    (directory / "HDFS_2k.log").write_text("\n".join(logs) + "\n")
    annotations = directory / "HDFS_2k.log_structured_corrected.csv"
    with annotations.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=["LineId", "Content", "EventTemplate"])
        writer.writeheader()
        writer.writerows([
            {"LineId": 1, "Content": "worker 12 ready", "EventTemplate": "worker <*> ready"},
            {"LineId": 2, "Content": "worker 13 ready", "EventTemplate": "worker <*> ready"},
            {"LineId": 3, "Content": "invalid entry", "EventTemplate": "invalid entry"},
        ])
    def scorer(reference, predicted, messages):
        assert reference == predicted == ["worker <*> ready"] * 2
        assert messages == ["worker 12 ready", "worker 13 ready"]
        return {"grouping_accuracy": 1.0}

    result = benchmark.evaluate_dataset(tmp_path, "HDFS", "corrected", scorer)
    assert result["input_lines"] == 3 and result["evaluated_lines"] == 2
    assert result["invalid_lines"] == 1 and result["content_mismatches"] == 0
    annotations.write_text("LineId,Content,EventTemplate\n2,worker 12 ready,worker <*> ready\n")
    with pytest.raises(ValueError, match="numeracji"):
        benchmark.evaluate_dataset(tmp_path, "HDFS", "corrected", scorer)
