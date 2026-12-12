#!/usr/bin/env python3
"""Evaluate an experimental BGL severity signal beside the saved model and existing rules."""

from __future__ import annotations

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
from log_analyzer.parsing.parser import BGL
from evaluate_bgl_unseen_templates import scores, sha256_file


DEVELOPMENT_WINDOWS = ((3_958_000, 3_960_000), (4_558_000, 4_558_500))
BATCH_SIZE = 10_000
TARGET_CATEGORIES = ("APPOUT", "MONPOW")
METHODS = ("model", "severity_only", "model_or_severity", "existing_rules", "model_or_existing_rules")


def evaluate(logs: Path, training_metrics: Path, model_path: Path,
             development_windows: tuple[tuple[int, int], ...] = DEVELOPMENT_WINDOWS) -> dict:
    training = json.loads(training_metrics.read_text(encoding="utf-8"))
    train_end, total_expected = training["n_train"], training["n_total"]
    if training["skipped_invalid_lines"]:
        raise ValueError("Eksperyment wymaga treningu bez pominiętych linii.")
    ordered = sorted(development_windows)
    if not ordered or any(start <= train_end or start > end or end > total_expected
                          for start, end in ordered):
        raise ValueError("Niepoprawne okna rozwojowe.")
    if any(left[1] >= right[0] for left, right in zip(ordered, ordered[1:])):
        raise ValueError("Okna rozwojowe nie mogą się nakładać.")
    model = joblib.load(model_path)
    if model.get("decision_threshold") is not None:
        raise ValueError("Skrypt nie obsługuje progów decyzji zapisanych w modelu.")

    matrices = {split: {method: np.zeros((2, 2), dtype=np.int64) for method in METHODS}
                for split in ("development", "holdout")}
    category_results = {split: {method: {} for method in METHODS} for split in matrices}
    unscored = {split: Counter() for split in matrices}
    invalid = Counter()
    training_categories = Counter()
    duplicates = {split: {category: Counter() for category in TARGET_CATEGORIES} for split in matrices}
    examples: list[str] = []
    texts: list[str] = []
    categories: list[str] = []
    severities: list[bool] = []
    batches: list[str] = []
    digest = hashlib.sha256()

    def consume() -> None:
        if not texts:
            return
        x = model["vectorizer"].transform(texts)
        mask = np.asarray(x.getnnz(axis=1)).ravel() > 0
        model_prediction = np.zeros(len(texts), dtype=np.int8)
        if mask.any():
            model_prediction[mask] = model["classifier"].predict(x[mask]).astype(np.int8)
        labels = np.asarray([int(category != "-") for category in categories], dtype=np.int8)
        severity = np.asarray(severities, dtype=np.int8)
        rules = np.asarray([int(bool(_rule_ids("BGL", text))) for text in texts], dtype=np.int8)
        all_scored = np.ones(len(texts), dtype=bool)
        methods = {
            "model": (mask, model_prediction),
            "severity_only": (all_scored, severity),
            "model_or_severity": (mask, model_prediction | severity),
            "existing_rules": (all_scored, rules),
            "model_or_existing_rules": (mask, model_prediction | rules),
        }
        split_array = np.asarray(batches)
        for split in matrices:
            for name, (scored, predicted) in methods.items():
                selection = (split_array == split) & scored
                unscored[split][name] += int(((split_array == split) & ~scored).sum())
                np.add.at(matrices[split][name], (labels[selection], predicted[selection]), 1)
                for index in np.flatnonzero(selection):
                    category_results[split][name].setdefault(categories[index], Counter())[
                        "alert" if predicted[index] else "no_alert"
                    ] += 1
        texts.clear()
        categories.clear()
        severities.clear()
        batches.clear()

    total = 0
    with logs.open("rb") as stream:
        for total, raw_bytes in enumerate(stream, 1):
            digest.update(raw_bytes)
            raw = raw_bytes.decode("utf-8").strip()
            fields = raw.split(maxsplit=6)
            if total <= train_end:
                if len(fields) < 7:
                    raise ValueError(f"Niepoprawna linia treningowa {total}.")
                if fields[0] in TARGET_CATEGORIES:
                    training_categories[fields[0]] += 1
                continue
            split = "development" if any(start <= total <= end for start, end in ordered) else "holdout"
            match = BGL.fullmatch(raw)
            if len(fields) < 7 or match is None:
                invalid[split] += 1
                continue
            label, text = fields[0], fields[6]
            if label in TARGET_CATEGORIES:
                duplicates[split][label][hashlib.sha256(text.encode("utf-8")).digest()] += 1
            if len(examples) < 20:
                examples.append(raw)
            texts.append(text)
            categories.append(label)
            severities.append(match["level"].upper() in {"FATAL", "FAILURE"})
            batches.append(split)
            if len(texts) >= BATCH_SIZE:
                consume()
    consume()
    if total != total_expected or digest.hexdigest() != training["source_sha256"]:
        raise ValueError("Dane wejściowe nie zgadzają się z metrykami treningu.")
    if examples:
        response = _predict_lines(get_model_spec("bgl_alert_loghub20_train_only"), model, examples)
        expected = model["classifier"].predict(model["vectorizer"].transform(
            [line.split(maxsplit=6)[6] for line in examples]
        ))
        if len(response.predictions) != len(examples) or [
            int(item.label == "alert") for item in response.predictions
        ] != expected.tolist():
            raise ValueError("Predykcje wsadowe i adapter API różnią się.")
    result = {}
    for split in matrices:
        result[split] = {
            "invalid_lines": invalid[split],
            "methods": {
                name: {
                    **scores(matrices[split][name], unscored[split][name]),
                    "by_category": {key: dict(value) for key, value in category_results[split][name].items()},
                }
                for name in METHODS
            },
        }
    return {
        "source_sha256": digest.hexdigest(), "model_sha256": sha256_file(model_path),
        "train_lines": train_end, "total_lines": total,
        "development_windows_inclusive": ordered,
        "holdout": "All lines after training outside the development windows; not necessarily later than development.",
        "training_category_counts": {key: training_categories[key] for key in TARGET_CATEGORIES},
        "target_text_overlap": {
            category: {
                "development_distinct_texts": len(duplicates["development"][category]),
                "holdout_distinct_texts": len(duplicates["holdout"][category]),
                "holdout_lines_with_development_text": sum(
                    count for text_hash, count in duplicates["holdout"][category].items()
                    if text_hash in duplicates["development"][category]
                ),
            } for category in TARGET_CATEGORIES
        },
        "adapter_checked_lines": len(examples), "splits": result,
        "limitations": [
            "Wszystkie dane były wcześniej badane; ten test nie jest ślepy ani z niezależnego systemu.",
            "Okna rozwojowe wybrano po sprawdzeniu pozycji kategorii; próbka nie jest losowa.",
            "Powtórzenia i wspólne incydenty między rozwojem a testem mogą zawyżać wynik.",
            "Kandydat to wyłącznie badany sygnał poziomu FATAL/FAILURE, nie zmiana działania aplikacji.",
            "Połączenie oznacza sumę wskazań modelu i reguły, a nie predykcję wytrenowanego modelu.",
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--logs", type=Path, required=True)
    parser.add_argument("--training-metrics", type=Path, required=True)
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(f"Nie nadpisuję istniejącego wyniku: {args.output}")
    result = evaluate(args.logs, args.training_metrics, args.model)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2, ensure_ascii=False)
        stream.write("\n")


if __name__ == "__main__":
    main()
