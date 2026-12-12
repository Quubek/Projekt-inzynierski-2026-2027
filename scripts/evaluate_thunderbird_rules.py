#!/usr/bin/env python3
"""Compare saved Thunderbird alert classifiers and text rules on the same lines."""

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

import joblib
import numpy as np

from log_analyzer.detection.model_inference import _predict_lines
from log_analyzer.detection.model_registry import get_model_spec
from log_analyzer.detection.text_rules import _rule_ids
from log_analyzer.detection.thunderbird import parse_thunderbird_line


def metrics(matrix: np.ndarray, unscored: int) -> dict:
    tn, fp, fn, tp = (int(value) for value in matrix.ravel())
    return {
        "confusion_normal_alert": [[tn, fp], [fn, tp]],
        "scored": tn + fp + fn + tp,
        "unscored": unscored,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
        "fpr": fp / (fp + tn) if fp + tn else None,
        "f1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None,
    }


def evaluate(logs: Path, start: int, end: int, baseline_path: Path, candidate_path: Path) -> dict:
    if start <= 0 or end < start:
        raise ValueError("Zakres wierszy musi być dodatni i rosnący.")
    artifacts = {"existing_model": joblib.load(baseline_path), "recall_model": joblib.load(candidate_path)}
    matrices = {key: np.zeros((2, 2), dtype=np.int64) for key in (*artifacts, "rules")}
    unscored = Counter()
    categories = Counter()
    by_category: dict[str, dict[str, Counter]] = {key: {} for key in matrices}
    batch_text: list[str] = []
    batch_labels: list[str] = []
    examples: list[str] = []
    invalid = 0
    digest = hashlib.sha256()

    def consume() -> None:
        if not batch_text:
            return
        y = np.asarray([int(label != "-") for label in batch_labels], dtype=np.int8)
        predictions = {
            "rules": (np.ones(len(y), dtype=bool),
                      np.asarray([bool(_rule_ids("Thunderbird", text)) for text in batch_text], dtype=np.int8)),
        }
        for key, artifact in artifacts.items():
            features = artifact["vectorizer"].transform(batch_text)
            mask = np.asarray(features.getnnz(axis=1)).ravel() > 0
            classifier = artifact["classifier"]
            if not mask.any():
                values = []
            elif "decision_threshold" in artifact:
                scores = classifier.predict_proba(features[mask])[:, list(classifier.classes_).index(1)]
                values = scores >= artifact["decision_threshold"]
            else:
                values = classifier.predict(features[mask])
            predictions[key] = (mask, values)
        for key, (mask, values) in predictions.items():
            unscored[key] += int((~mask).sum())
            for index, value in zip(np.flatnonzero(mask), values):
                actual, predicted = int(y[index]), int(value)
                matrices[key][actual, predicted] += 1
                by_category[key].setdefault(batch_labels[index], Counter())[
                    "alert" if predicted else "no_alert"
                ] += 1
        batch_text.clear()
        batch_labels.clear()

    print("Porównywanie klasyfikatorów i reguły na tych samych liniach...", flush=True)
    final = 0
    with logs.open("rb") as stream:
        for index, raw in enumerate(stream, start=1):
            if index > end:
                break
            final = index
            digest.update(raw)
            if index < start:
                continue
            line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            parsed = parse_thunderbird_line(line)
            if parsed is None or parsed[0] is None:
                invalid += 1
                continue
            category, _, text = parsed
            categories[category] += 1
            if len(examples) < 20:
                examples.append(line)
            batch_text.append(text)
            batch_labels.append(category)
            if len(batch_text) == 10_000:
                consume()
    if final != end:
        raise ValueError(f"Plik zawiera tylko {final} wierszy; oczekiwano {end}.")
    consume()
    model_ids = {"existing_model": "thunderbird_alert", "recall_model": "thunderbird_alert_loghub20_recall"}
    for key, artifact in artifacts.items():
        response = _predict_lines(get_model_spec(model_ids[key]), artifact, examples)
        if response.predicted_count != len(examples):
            raise ValueError("Próbka kontrolna adaptera zawiera nieocenione wpisy.")
        expected_x = artifact["vectorizer"].transform([parse_thunderbird_line(raw)[2] for raw in examples])
        classifier = artifact["classifier"]
        if "decision_threshold" in artifact:
            expected = classifier.predict_proba(expected_x)[:, list(classifier.classes_).index(1)] >= artifact["decision_threshold"]
        else:
            expected = classifier.predict(expected_x)
        if not np.array_equal([item.label == "alert" for item in response.predictions], expected):
            raise ValueError("Predykcje zbiorcze różnią się od adaptera Thunderbird aplikacji.")

    return {
        "dataset": "Loghub 2.0 Thunderbird",
        "source_prefix_sha256": digest.hexdigest(),
        "model_sha256": {
            "existing_model": hashlib.sha256(baseline_path.read_bytes()).hexdigest(),
            "recall_model": hashlib.sha256(candidate_path.read_bytes()).hexdigest(),
        },
        "lines_inclusive": [start, end],
        "categories": dict(categories),
        "invalid_or_unlabeled": invalid,
        "results": {key: {**metrics(matrix, int(unscored[key])),
                          "by_category": {category: dict(value) for category, value in by_category[key].items()}}
                    for key, matrix in matrices.items()},
        "production_adapter_checks_per_model": len(examples),
        "limitations": [
            "Ta część jednego zbioru została już wcześniej oceniona; wynik nie jest nowym ślepym testem.",
            "Nowy model był uczony na wcześniejszych liniach tego samego zbioru, a większość alertów testowych powtarza tekst treningowy.",
            "Nakładanie się treningu starego modelu z tym zbiorem nie zostało wykluczone.",
            "Regułę zastosowano do treści po usunięciu etykiety, czasu i węzła; etykieta nie mogła wpływać na wynik.",
            "Etykiety alertów nie potwierdzają awarii ani ataku; małe kategorie nie wystarczają do oceny uniwersalności.",
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--logs", type=Path, required=True)
    parser.add_argument("--start", type=int, required=True)
    parser.add_argument("--end", type=int, required=True)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(f"Nie nadpisuję istniejącego wyniku: {args.output}")
    result = evaluate(args.logs, args.start, args.end, args.baseline, args.candidate)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result["results"], ensure_ascii=False, indent=2), flush=True)


if __name__ == "__main__":
    main()
