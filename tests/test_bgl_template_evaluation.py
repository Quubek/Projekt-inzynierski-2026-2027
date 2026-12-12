import csv
import importlib.util
from pathlib import Path

import joblib
import numpy as np
import pytest
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.linear_model import SGDClassifier

from log_analyzer.detection.text_rules import _rule_ids


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "bgl_template_evaluation", ROOT / "scripts/evaluate_bgl_unseen_templates.py"
)
evaluation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evaluation)


def test_rule_features_do_not_contain_the_bgl_label():
    raw = ("FAILURE 1117838570 2005.06.03 node 2005-06-03-15.42.50.675872 "
           "node RAS KERNEL INFO healthy operation")
    category, text = evaluation.model_text(raw)
    assert category == "FAILURE"
    assert "FAILURE" not in text
    assert not _rule_ids("BGL", text)


def test_validation_threshold_controls_validation_fpr_and_requires_both_classes():
    labels = np.array([0, 0, 0, 1, 1])
    probabilities = np.array([0.6, 0.4, 0.1, 0.7, 0.5])
    threshold = evaluation.validation_threshold(labels, probabilities, max_fpr=0.0)
    assert threshold == 0.7
    with pytest.raises(ValueError, match="obu klas"):
        evaluation.validation_threshold(np.array([0, 0]), np.array([0.2, 0.3]))


def test_seeded_validation_split_is_disjoint_and_deterministic():
    templates = [f"template {index}" for index in range(100)]
    first = [evaluation.template_split(template, 123, True) for template in templates]
    assert first == [evaluation.template_split(template, 123, True) for template in templates]
    assert set(first) == {"train", "validation", "test"}
    assert first != [evaluation.template_split(template, 456, True) for template in templates]


def test_rule_reduction_evaluation_uses_disjoint_templates_and_checks_alignment(tmp_path, monkeypatch):
    import hashlib
    import json

    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    module_spec = importlib.util.spec_from_file_location(
        "bgl_rule_reduction", ROOT / "scripts/evaluate_bgl_rule_reduction.py"
    )
    benchmark = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(benchmark)
    templates = [f"template {index}" for index in range(100)]
    development = [item for item in templates if evaluation.template_split(item, benchmark.SEED) == "train"]
    holdout = [item for item in templates if evaluation.template_split(item, benchmark.SEED) == "test"]
    stats = ("123 total interrupts. 0 critical input interrupts. "
             "0 microseconds total spent on critical input interrupts, "
             "0 microseconds max time in a critical input interrupt.")
    samples = [
        ("-", stats, development[0]),
        ("ALERT", "fatal hardware failure", development[1]),
        ("-", stats, holdout[0]),
        ("ALERT", stats + " disk failure", holdout[1]),
    ]
    logs = tmp_path / "logs"
    annotation = tmp_path / "structured.csv"
    with annotation.open("w", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["LineId", "Content", "EventId", "EventTemplate"])
        for index, (_, message, template) in enumerate(samples, 1):
            writer.writerow([index, message, f"E{index}", template])
    logs.write_text("".join(
        f"{label} 1117838570 2005.06.03 node 2005-06-03-15.42.50.675872 "
        f"node RAS KERNEL INFO {message}\n" for label, message, _ in samples
    ))
    metrics = tmp_path / "metrics.json"
    metrics.write_text(json.dumps({
        "n_train": 2, "n_total": 4, "skipped_invalid_lines": 0,
        "source_sha256": hashlib.sha256(logs.read_bytes()).hexdigest(),
    }))
    result = benchmark.evaluate(logs, annotation, metrics)
    assert result["overlapping_template_split_count"] == 0
    for split in ("template_holdout", "temporal_holdout"):
        assert result["splits"][split]["before"]["confusion_normal_alert"] == [[0, 1], [0, 1]]
        assert result["splits"][split]["candidate"]["confusion_normal_alert"] == [[1, 0], [0, 1]]
    original_annotation = annotation.read_text()
    annotation.write_text(original_annotation.replace(stats, "different message", 1))
    assert benchmark.evaluate(logs, annotation, metrics)["excluded"] == {"content_mismatch": 1}
    annotation.write_text(original_annotation.replace("\n3,", "\n4,"))
    with pytest.raises(ValueError, match="numeracji"):
        benchmark.evaluate(logs, annotation, metrics)
    annotation.write_text(original_annotation)
    logs.write_text(logs.read_text().replace("disk failure", "disk error"))
    with pytest.raises(ValueError, match="metrykami treningu"):
        benchmark.evaluate(logs, annotation, metrics)


@pytest.mark.parametrize("algorithm", ["logreg", "sgd"])
@pytest.mark.parametrize("validate_threshold", [False, True])
def test_grouped_evaluation_compares_same_valid_lines(tmp_path, algorithm, validate_threshold):
    train_templates = []
    test_templates = []
    validation_templates = []
    for index in range(100):
        template = f"template {index}"
        split = evaluation.template_split(template, validation=validate_threshold)
        {"train": train_templates, "validation": validation_templates, "test": test_templates}[split].append(template)
    assert len(train_templates) >= 2 and len(test_templates) >= 2
    samples = [
        ("-", "healthy operation", train_templates[0]),
        ("ALERT", "fatal hardware failure", train_templates[1]),
        ("-", "healthy operation", test_templates[0]),
        ("ALERT", "fatal hardware failure", test_templates[1]),
    ]
    if validate_threshold:
        samples.extend([
            ("-", "healthy operation", validation_templates[0]),
            ("ALERT", "fatal hardware failure", validation_templates[1]),
        ])
    logs = tmp_path / "BGL.log"
    structured = tmp_path / "structured.csv"
    lines = []
    with structured.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=["LineId", "Content", "EventId", "EventTemplate"])
        writer.writeheader()
        for index, (category, message, template) in enumerate(samples, start=1):
            lines.append(f"{category} 1117838570 2005.06.03 node 2005-06-03-15.42.50.675872 "
                         f"node RAS KERNEL INFO {message}\n")
            writer.writerow({"LineId": index, "Content": message, "EventId": f"E{index}",
                             "EventTemplate": template})
        writer.writerow({"LineId": len(samples) + 1, "Content": "different", "EventId": "E-mismatch",
                         "EventTemplate": "mismatch"})
    lines.append(lines[0])
    logs.write_text("".join(lines))
    vectorizer = HashingVectorizer(n_features=1024, alternate_sign=False)
    classifier = SGDClassifier(loss="log_loss", random_state=42).fit(
        vectorizer.transform(["healthy", "fatal failure"]), [0, 1]
    )
    baseline = tmp_path / "baseline.joblib"
    joblib.dump({"vectorizer": vectorizer, "classifier": classifier}, baseline)
    result = evaluation.evaluate(logs, structured, baseline, algorithm, validate_threshold=validate_threshold)
    assert result["grouped_training_algorithm"] == algorithm
    expected_groups = {"train": 2, "test": 2}
    if validate_threshold:
        expected_groups["validation"] = 2
        assert result["validation_threshold"]["scored"] == 2
        assert result["validation_threshold"]["fpr"] <= 0.05
    assert result["group_counts"] == expected_groups
    assert result["overlapping_templates"] == 0
    assert result["excluded"] == {"content_mismatch": 1}
    assert result["adapter_check"] == 2
    for method in result["results"].values():
        assert method["scored"] == 2 and method["unscored"] == 0
    assert result["results"]["rules"]["confusion_normal_alert"] == [[1, 0], [0, 1]]
