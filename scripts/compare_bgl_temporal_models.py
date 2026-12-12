#!/usr/bin/env python3
"""Compare saved BGL models on the temporal test split of a training run."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import joblib
import numpy as np

from log_analyzer.detection.model_inference import _predict_lines
from log_analyzer.detection.model_registry import get_model_spec
from log_analyzer.parsing.parser import BGL


MODEL_IDS = ("bgl_alert", "bgl_alert_loghub20_train_only")
BATCH_SIZE = 10_000


def compare(logs: Path, training_metrics: Path, old_path: Path, new_path: Path) -> dict:
    metrics = json.loads(training_metrics.read_text(encoding="utf-8"))
    if metrics["skipped_invalid_lines"]:
        raise ValueError("Porównanie wymaga treningu bez pominiętych linii.")
    models = [joblib.load(path) for path in (old_path, new_path)]
    if any(model.get("decision_threshold") is not None for model in models):
        raise ValueError("Ten skrypt nie obsługuje progów decyzji zapisanych w modelu.")
    matrices = [np.zeros((2, 2), dtype=np.int64) for _ in models]
    unscored = [0 for _ in models]
    texts: list[str] = []
    labels: list[int] = []
    examples: list[str] = []
    invalid = 0

    def consume() -> None:
        if not texts:
            return
        y = np.asarray(labels, dtype=np.int8)
        for index, model in enumerate(models):
            features = model["vectorizer"].transform(texts)
            mask = np.asarray(features.getnnz(axis=1)).ravel() > 0
            unscored[index] += int((~mask).sum())
            if mask.any():
                predicted = model["classifier"].predict(features[mask]).astype(np.int8)
                np.add.at(matrices[index], (y[mask], predicted), 1)
        texts.clear()
        labels.clear()

    digest = hashlib.sha256()
    total = 0
    with logs.open("rb") as stream:
        for total, raw_bytes in enumerate(stream, start=1):
            digest.update(raw_bytes)
            if total <= metrics["n_train"]:
                continue
            raw = raw_bytes.decode("utf-8").strip()
            fields = raw.split(maxsplit=6)
            if len(fields) < 7 or not BGL.fullmatch(raw):
                invalid += 1
                continue
            if len(examples) < 20:
                examples.append(raw)
            labels.append(int(fields[0] != "-"))
            texts.append(fields[6])
            if len(texts) >= BATCH_SIZE:
                consume()
    consume()
    if total != metrics["n_total"] or digest.hexdigest() != metrics["source_sha256"]:
        raise ValueError("Dane wejściowe nie zgadzają się z metrykami treningu.")
    if matrices[1].tolist() != metrics["confusion_matrix_labels_normal_anomaly"] or unscored[1] or invalid:
        raise ValueError("Wynik nowego modelu nie zgadza się z treningiem lub parser odrzucił wpisy.")
    for model_id, model in zip(MODEL_IDS, models):
        response = _predict_lines(get_model_spec(model_id), model, examples)
        expected = model["classifier"].predict(model["vectorizer"].transform(
            [line.split(maxsplit=6)[6] for line in examples]
        ))
        if len(response.predictions) != len(examples) or [
            int(item.label == "alert") for item in response.predictions
        ] != expected.tolist():
            raise ValueError(f"Wyniki wsadowe i adapter API różnią się dla {model_id}.")

    results = []
    for model_id, path, matrix, missing in zip(MODEL_IDS, (old_path, new_path), matrices, unscored):
        tn, fp, fn, tp = (int(value) for value in matrix.ravel())
        results.append({
            "model_id": model_id,
            "model_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "confusion_normal_alert": matrix.tolist(),
            "scored": tn + fp + fn + tp,
            "unscored": missing,
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
            "false_positive_rate": fp / (fp + tn) if fp + tn else None,
        })
    return {
        "source_sha256": digest.hexdigest(),
        "test_lines_inclusive": [metrics["n_train"] + 1, total],
        "invalid_lines": invalid,
        "adapter_checked_lines": len(examples),
        "results": results,
        "limitations": [
            "Nowy model testowano na późniejszych liniach tego samego zbioru; wzorce mogą się powtarzać.",
            "Starszy model mógł być trenowany na danych testowych i używał wag z całego oryginalnego zbioru.",
            "Porównanie nie jest niezależnym testem nowego systemu ani dowodem ogólnej przewagi modelu.",
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--logs", type=Path, required=True)
    parser.add_argument("--training-metrics", type=Path, required=True)
    parser.add_argument("--old-model", type=Path, required=True)
    parser.add_argument("--new-model", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(f"Nie nadpisuję istniejącego wyniku: {args.output}")
    result = compare(args.logs, args.training_metrics, args.old_model, args.new_model)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2, ensure_ascii=False)
        stream.write("\n")


if __name__ == "__main__":
    main()
