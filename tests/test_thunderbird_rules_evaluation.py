import importlib.util
from pathlib import Path

import joblib
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.linear_model import LogisticRegression


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "thunderbird_rules_evaluation", ROOT / "scripts/evaluate_thunderbird_rules.py"
)
evaluation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evaluation)


def test_comparison_excludes_dataset_label_from_rules(tmp_path):
    def line(label, text):
        return f"{label} 1131566461 2005.11.09 dn228 Nov 9 12:01:01 dn228/dn228 service: {text}\n"

    logs = tmp_path / "input.log"
    logs.write_text(
        line("-", "healthy")
        + line("FAILURE", "healthy")
        + line("-", "fatal error")
        + line("ECC", "fatal error")
        + "invalid header\n"
    )
    vectorizer = HashingVectorizer(n_features=1024, alternate_sign=False)
    classifier = LogisticRegression().fit(vectorizer.transform(["healthy", "fatal error"]), [0, 1])
    baseline, candidate = tmp_path / "baseline.joblib", tmp_path / "candidate.joblib"
    joblib.dump({"vectorizer": vectorizer, "classifier": classifier}, baseline)
    joblib.dump({"vectorizer": vectorizer, "classifier": classifier, "decision_threshold": 0.5}, candidate)
    result = evaluation.evaluate(logs, 1, 5, baseline, candidate)
    assert result["invalid_or_unlabeled"] == 1
    assert result["production_adapter_checks_per_model"] == 4
    assert result["results"]["rules"]["confusion_normal_alert"] == [[1, 1], [1, 1]]
    for method in result["results"].values():
        assert method["scored"] == 4 and method["unscored"] == 0
