#!/usr/bin/env python3
"""Train and evaluate a manually selected Thunderbird detector without label features."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import HashingVectorizer

from log_analyzer.detection.model_inference import normalize_line
from log_analyzer.detection.thunderbird import parse_thunderbird_line, unlabeled_thunderbird_line


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _results(artifact: dict, texts: list[str], labels: list[str]) -> dict:
    features = artifact["vectorizer"].transform(texts)
    mask = np.asarray(features.getnnz(axis=1)).ravel() > 0
    predicted = np.zeros(len(labels), dtype=np.int8)
    if mask.any():
        predicted[mask] = artifact["classifier"].predict(features[mask]) == -1
    categories: dict[str, Counter] = {}
    matrix = np.zeros((2, 2), dtype=np.int64)
    for i in np.flatnonzero(mask):
        actual = int(labels[i] != "-")
        value = int(predicted[i])
        matrix[actual, value] += 1
        categories.setdefault(labels[i], Counter())["outlier" if value else "inlier"] += 1
    tn, fp, fn, tp = (int(value) for value in matrix.ravel())
    return {
        "confusion_normal_alert": [[tn, fp], [fn, tp]],
        "scored": int(mask.sum()), "unscored": int((~mask).sum()),
        "recall_against_alert_labels": tp / (tp + fn) if tp + fn else None,
        "precision_against_alert_labels": tp / (tp + fp) if tp + fp else None,
        "fpr_against_alert_labels": fp / (fp + tn) if fp + tn else None,
        "by_category": {key: dict(value) for key, value in categories.items()},
    }


def train(logs: Path, baseline_path: Path, train_end: int, test_end: int,
          train_stride: int, test_stride: int) -> tuple[dict, dict]:
    if not 0 < train_end < test_end or min(train_stride, test_stride) < 1:
        raise ValueError("Niepoprawne granice lub kroki próbkowania.")
    train_text: list[str] = []
    test_text: list[str] = []
    test_labels: list[str] = []
    test_population = Counter()
    digest = hashlib.sha256()
    final = 0
    print("Odczyt próbek chronologicznych Thunderbird...", flush=True)
    with logs.open("rb") as stream:
        for index, raw in enumerate(stream, start=1):
            if index > test_end:
                break
            final = index
            digest.update(raw)
            if index <= train_end and index % train_stride:
                continue
            line = raw.decode("utf-8", errors="strict").rstrip("\r\n")
            label = line.split(maxsplit=1)[0] if line.strip() else ""
            if index > train_end:
                test_population[label] += 1
                if label == "-" and index % test_stride:
                    continue
            parsed = parse_thunderbird_line(line)
            text = unlabeled_thunderbird_line(line)
            if parsed is None or parsed[0] is None or text is None:
                raise ValueError(f"Wiersz {index}: niepoprawny oznaczony wpis Thunderbird.")
            if index <= train_end:
                train_text.append(normalize_line(text))
            else:
                test_text.append(normalize_line(text))
                test_labels.append(parsed[0])
    if final != test_end:
        raise ValueError(f"Plik zawiera tylko {final} wierszy; oczekiwano {test_end}.")
    if len(train_text) < 2 or not test_text:
        raise ValueError("Za mało danych treningowych lub testowych.")
    vectorizer = HashingVectorizer(
        n_features=2**16, alternate_sign=False, norm="l2", ngram_range=(1, 2),
        lowercase=False, token_pattern=r"(?u)\b[a-z][a-z0-9_]{1,}\b",
    )
    classifier = IsolationForest(
        n_estimators=200, max_samples=min(256, len(train_text)),
        contamination=0.01, random_state=42, n_jobs=2,
    )
    print(f"Trening na {len(train_text)} wpisach bez etykiet...", flush=True)
    features = vectorizer.transform(train_text)
    if not np.all(np.asarray(features.getnnz(axis=1)).ravel() > 0):
        raise ValueError("Próbka treningowa zawiera wpis bez cech.")
    classifier.fit(features)
    artifact = {
        "vectorizer": vectorizer, "classifier": classifier,
        "metadata": {
            "dataset": "Loghub 2.0 Thunderbird", "task": "unsupervised line-level outlier detection",
            "feature_text": "normalized header and message, without dataset label",
            "train_end": train_end, "train_stride": train_stride, "seed": 42,
        },
    }
    baseline = joblib.load(baseline_path)
    clean_result = _results(artifact, test_text, test_labels)
    old_result = _results(baseline, test_text, test_labels)
    with_label = ["scsi " + text for text in test_text]
    original_x = baseline["vectorizer"].transform(test_text)
    altered_x = baseline["vectorizer"].transform(with_label)
    original_scores = baseline["classifier"].decision_function(original_x)
    altered_scores = baseline["classifier"].decision_function(altered_x)
    sensitivity = {
        "counterfactual_label": "SCSI",
        "score_changed": int(np.count_nonzero(np.abs(original_scores - altered_scores) > 1e-12)),
        "prediction_changed": int(np.count_nonzero(
            baseline["classifier"].predict(original_x) != baseline["classifier"].predict(altered_x)
        )),
        "compared": len(test_text),
    }
    metrics = {
        "dataset": "Loghub 2.0 Thunderbird", "source_prefix_sha256": digest.hexdigest(),
        "baseline_sha256": _sha256(baseline_path),
        "train_lines_inclusive": [1, train_end], "train_stride": train_stride,
        "train_sample_rows": len(train_text), "test_lines_inclusive": [train_end + 1, test_end],
        "test_normal_stride": test_stride, "test_population_categories": dict(test_population),
        "test_sample_categories": dict(Counter(test_labels)),
        "results": {"clean_model": clean_result, "existing_model_without_label": old_result},
        "existing_model_label_sensitivity": sensitivity,
        "limitations": [
            "Próbka normalnych wpisów jest systematyczna, nie losowa; alerty są wszystkie.",
            "Precision zależy od proporcji w próbce i nie opisuje częstości wskazań w całym zbiorze.",
            "Podział chronologiczny dotyczy tego samego zbioru; powtórzenia tekstu między częściami nie zostały wykluczone.",
            "Model nienadzorowany wykrywa odstające wpisy, a etykieta alertu nie jest potwierdzeniem awarii.",
            "Stary model był trenowany z etykietą; jej usunięcie tylko przy predykcji nie usuwa wpływu z treningu.",
        ],
    }
    return artifact, metrics


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--logs", type=Path, required=True)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--output-model", type=Path, required=True)
    parser.add_argument("--output-metrics", type=Path, required=True)
    parser.add_argument("--train-end", type=int, default=12_000_000)
    parser.add_argument("--test-end", type=int, default=16_601_745)
    parser.add_argument("--train-stride", type=int, default=200)
    parser.add_argument("--test-stride", type=int, default=100)
    args = parser.parse_args()
    if args.output_model.exists() or args.output_metrics.exists():
        raise FileExistsError("Nie nadpisuję istniejącego modelu ani wyników.")
    artifact, metrics = train(args.logs, args.baseline, args.train_end, args.test_end,
                              args.train_stride, args.test_stride)
    args.output_model.parent.mkdir(parents=True, exist_ok=True)
    args.output_metrics.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(artifact, args.output_model, compress=3)
    metrics["model_sha256"] = _sha256(args.output_model)
    args.output_metrics.write_text(json.dumps(metrics, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(metrics["results"], ensure_ascii=False, indent=2), flush=True)
    print(json.dumps(metrics["existing_model_label_sensitivity"], ensure_ascii=False, indent=2), flush=True)


if __name__ == "__main__":
    main()
