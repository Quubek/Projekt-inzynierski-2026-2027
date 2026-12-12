#!/usr/bin/env python3
"""Compare saved BGL models on later templates absent from the new model's training period."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
from collections import Counter
from itertools import zip_longest
from pathlib import Path

import joblib
import numpy as np

from log_analyzer.detection.model_inference import _predict_lines
from log_analyzer.detection.model_registry import get_model_spec
from log_analyzer.parsing.parser import BGL


MODEL_IDS = ("bgl_alert", "bgl_alert_loghub20_train_only")
BATCH_SIZE = 10_000


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def compare(logs: Path, structured: Path, training_metrics: Path,
            old_path: Path, new_path: Path) -> dict:
    metrics = json.loads(training_metrics.read_text(encoding="utf-8"))
    if metrics["skipped_invalid_lines"]:
        raise ValueError("Ocena wymaga treningu bez pominiętych wierszy.")
    models = [joblib.load(path) for path in (old_path, new_path)]
    if any(model.get("decision_threshold") is not None for model in models):
        raise ValueError("Ten skrypt nie obsługuje progów decyzji zapisanych w modelu.")
    train_templates: set[str] = set()
    unseen_templates: set[str] = set()
    counts = Counter({
        "train_annotation_mismatches": 0, "test_missing_template": 0,
        "test_invalid_format": 0, "test_content_mismatch": 0,
        "test_seen_template": 0, "test_unseen_template": 0,
    })
    categories = Counter()
    matrices = [np.zeros((2, 2), dtype=np.int64) for _ in models]
    unscored = [Counter() for _ in models]
    by_category = [dict() for _ in models]
    texts: list[str] = []
    labels: list[str] = []
    examples: list[str] = []

    def consume() -> None:
        if not texts:
            return
        y = np.asarray([int(label != "-") for label in labels], dtype=np.int8)
        for index, model in enumerate(models):
            features = model["vectorizer"].transform(texts)
            mask = np.asarray(features.getnnz(axis=1)).ravel() > 0
            for position in np.flatnonzero(~mask):
                unscored[index]["alert" if y[position] else "non_alert"] += 1
            if mask.any():
                predicted = model["classifier"].predict(features[mask]).astype(np.int8)
                np.add.at(matrices[index], (y[mask], predicted), 1)
                for position, value in zip(np.flatnonzero(mask), predicted):
                    by_category[index].setdefault(labels[position], Counter())[
                        "alert" if value else "no_alert"
                    ] += 1
        texts.clear()
        labels.clear()

    digest = hashlib.sha256()
    total = 0
    with logs.open("rb") as source, structured.open(encoding="utf-8", newline="") as annotation:
        reader = csv.DictReader(annotation)
        if not {"LineId", "Content", "EventId", "EventTemplate"} <= set(reader.fieldnames or []):
            raise ValueError("Brakuje wymaganych kolumn adnotacji BGL.")
        for total, (raw_bytes, reference) in enumerate(zip_longest(source, reader), start=1):
            if raw_bytes is None or reference is None or int(reference["LineId"]) != total:
                raise ValueError(f"Niezgodność liczby lub numeracji wierszy przy {total}.")
            digest.update(raw_bytes)
            template = reference["EventTemplate"]
            if total <= metrics["n_train"]:
                if not template or not reference["EventId"]:
                    raise ValueError(f"Brak szablonu treningowego dla linii {total}.")
                train_templates.add(template)
                raw = raw_bytes.decode("utf-8").strip()
                match = BGL.fullmatch(raw)
                if match is None or " ".join(match["message"].split()) != " ".join(reference["Content"].split()):
                    counts["train_annotation_mismatches"] += 1
                continue
            if not template or not reference["EventId"]:
                counts["test_missing_template"] += 1
                continue
            raw = raw_bytes.decode("utf-8").strip()
            match = BGL.fullmatch(raw)
            if match is None:
                counts["test_invalid_format"] += 1
                continue
            if " ".join(match["message"].split()) != " ".join(reference["Content"].split()):
                counts["test_content_mismatch"] += 1
                continue
            if template in train_templates:
                counts["test_seen_template"] += 1
                continue
            fields = raw.split(maxsplit=6)
            unseen_templates.add(template)
            counts["test_unseen_template"] += 1
            categories[fields[0]] += 1
            if len(examples) < 20:
                examples.append(raw)
            texts.append(fields[6])
            labels.append(fields[0])
            if len(texts) >= BATCH_SIZE:
                consume()
    consume()
    if total != metrics["n_total"] or digest.hexdigest() != metrics["source_sha256"]:
        raise ValueError("Dane wejściowe nie zgadzają się z metrykami treningu.")
    if unseen_templates & train_templates:
        raise ValueError("Szablon testowy występuje w treningu.")
    for model_id, model in zip(MODEL_IDS, models) if examples else ():
        response = _predict_lines(get_model_spec(model_id), model, examples)
        expected = model["classifier"].predict(model["vectorizer"].transform(
            [line.split(maxsplit=6)[6] for line in examples]
        ))
        if len(response.predictions) != len(examples) or [
            int(item.label == "alert") for item in response.predictions
        ] != expected.tolist():
            raise ValueError(f"Wyniki wsadowe i adapter API różnią się dla {model_id}.")
    results = []
    for model_id, path, matrix, missing, category_counts in zip(
        MODEL_IDS, (old_path, new_path), matrices, unscored, by_category
    ):
        tn, fp, fn, tp = (int(value) for value in matrix.ravel())
        results.append({
            "model_id": model_id, "model_sha256": sha256_file(path),
            "confusion_normal_alert": matrix.tolist(), "scored": tn + fp + fn + tp,
            "unscored": dict(missing),
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
            "false_positive_rate": fp / (fp + tn) if fp + tn else None,
            "by_category": {key: dict(value) for key, value in category_counts.items()},
        })
    return {
        "source_sha256": digest.hexdigest(), "structured_sha256": sha256_file(structured),
        "train_lines": metrics["n_train"], "total_lines": total,
        "train_template_count": len(train_templates), "unseen_test_template_count": len(unseen_templates),
        "counts": dict(counts), "unseen_test_categories": dict(categories),
        "adapter_checked_lines": len(examples), "results": results,
        "limitations": [
            "Nieznany szablon oznacza brak dokładnie tego tekstu adnotacji w okresie treningowym nowego modelu.",
            "Adnotacje mogą zawierać błędy; szablony i komunikaty mogą być podobne mimo różnego tekstu.",
            "Starszy model mógł być trenowany na testowanych liniach lub szablonach.",
            "Test pochodzi z wcześniej badanego zbioru, nie z nowego systemu; etykieta nie potwierdza awarii.",
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--logs", type=Path, required=True)
    parser.add_argument("--structured", type=Path, required=True)
    parser.add_argument("--training-metrics", type=Path, required=True)
    parser.add_argument("--old-model", type=Path, required=True)
    parser.add_argument("--new-model", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(f"Nie nadpisuję istniejącego wyniku: {args.output}")
    result = compare(args.logs, args.structured, args.training_metrics, args.old_model, args.new_model)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2, ensure_ascii=False)
        stream.write("\n")


if __name__ == "__main__":
    main()
