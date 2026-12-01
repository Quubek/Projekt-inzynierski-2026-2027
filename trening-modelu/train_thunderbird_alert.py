#!/usr/bin/env python3
"""Train and evaluate a bounded Thunderbird sample with a fixed time holdout."""

from __future__ import annotations

import argparse
import json
import tarfile
from collections import Counter
from pathlib import Path

import joblib
import numpy as np
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.linear_model import SGDClassifier

from log_analyzer.detection.thunderbird import parse_thunderbird_line


def rows(archive_path: Path, max_lines: int):
    with tarfile.open(archive_path, "r|gz") as archive:
        member = next((item for item in archive if item.isfile() and item.name.endswith("Thunderbird.log")), None)
        if member is None:
            raise ValueError("Archiwum nie zawiera Thunderbird.log.")
        stream = archive.extractfile(member)
        if stream is None:
            raise ValueError("Nie można odczytać Thunderbird.log.")
        for index, raw in enumerate(stream):
            if index >= max_lines:
                break
            yield parse_thunderbird_line(raw.decode("utf-8", errors="replace"))


def train(archive: Path, max_lines: int, cutoff: int, model_path: Path, metrics_path: Path) -> None:
    if model_path.exists() or metrics_path.exists():
        raise FileExistsError("Nie nadpisuję istniejącego modelu ani metryk.")
    vectorizer = HashingVectorizer(
        n_features=2**20, alternate_sign=False, norm="l2", ngram_range=(1, 2),
        lowercase=True, strip_accents="unicode", token_pattern=r"(?u)\b\w+\b",
    )
    classifier = SGDClassifier(loss="log_loss", alpha=1e-5, max_iter=1, tol=None, random_state=42)
    batch_text: list[str] = []
    batch_labels: list[int] = []
    counts = {"train": Counter(), "test": Counter(), "skipped": Counter()}
    epochs: dict[str, list[int]] = {"train": [], "test": []}
    trained = False

    def fit_batch() -> None:
        nonlocal trained
        if not batch_text:
            return
        features = vectorizer.transform(batch_text)
        labels = np.asarray(batch_labels, dtype=np.int8)
        if not trained:
            classifier.partial_fit(features, labels, classes=np.array([0, 1], dtype=np.int8))
            trained = True
        else:
            classifier.partial_fit(features, labels)
        batch_text.clear()
        batch_labels.clear()

    for row in rows(archive, max_lines):
        if row is None:
            counts["skipped"]["invalid_format"] += 1
            continue
        label, epoch, message = row
        if label is None:
            counts["skipped"]["missing_label"] += 1
            continue
        if epoch >= cutoff:
            continue
        counts["train"][label] += 1
        epochs["train"].append(epoch)
        batch_text.append(message)
        batch_labels.append(int(label != "-"))
        if len(batch_text) == 10_000:
            fit_batch()
    fit_batch()
    if not trained or not counts["train"]["-"] or sum(counts["train"].values()) == counts["train"]["-"]:
        raise ValueError("Próba treningowa musi zawierać obie klasy.")

    confusion = [[0, 0], [0, 0]]
    by_category: dict[str, Counter] = {}
    test_text: list[str] = []
    test_labels: list[str] = []

    def evaluate_batch() -> None:
        if not test_text:
            return
        predictions = classifier.predict(vectorizer.transform(test_text))
        for label, prediction in zip(test_labels, predictions):
            actual = int(label != "-")
            confusion[actual][int(prediction)] += 1
            by_category.setdefault(label, Counter())["alert" if prediction else "no_alert"] += 1
        test_text.clear()
        test_labels.clear()

    for row in rows(archive, max_lines):
        if row is None:
            continue
        label, epoch, message = row
        if label is None or epoch < cutoff:
            continue
        counts["test"][label] += 1
        epochs["test"].append(epoch)
        test_text.append(message)
        test_labels.append(label)
        if len(test_text) == 10_000:
            evaluate_batch()
    evaluate_batch()
    if not epochs["test"]:
        raise ValueError("Próba testowa jest pusta; wybierz wcześniejszą granicę czasu.")

    _, fp = confusion[0]
    fn, tp = confusion[1]
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    metrics = {
        "dataset": "LogHub Thunderbird", "sample": f"pierwsze {max_lines} wierszy archiwum",
        "cutoff_epoch": cutoff, "split": "train: epoch < cutoff; test: epoch >= cutoff",
        "feature_extraction": "treść po usunięciu etykiety, czasu i węzła",
        "class_weights": "brak", "seed": 42,
        "train_categories": dict(counts["train"]), "test_categories": dict(counts["test"]),
        "skipped": dict(counts["skipped"]),
        "train_epoch_min_max": [min(epochs["train"]), max(epochs["train"])],
        "test_epoch_min_max": [min(epochs["test"]), max(epochs["test"])],
        "confusion_matrix_labels_no_alert_alert": confusion,
        "test_predictions_by_category": {key: dict(value) for key, value in by_category.items()},
        "precision": precision, "recall": recall,
        "limitations": "Ograniczona próba z jednego zbioru; nie jest niezależnym środowiskiem. Powtarzające się komunikaty mogą występować po obu stronach podziału.",
    }
    model_path.parent.mkdir(parents=True, exist_ok=True)
    metrics_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"vectorizer": vectorizer, "classifier": classifier,
                 "metadata": {"dataset": "LogHub Thunderbird", "cutoff_epoch": cutoff}}, model_path, compress=3)
    metrics_path.write_text(json.dumps(metrics, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(metrics, ensure_ascii=False, indent=2), flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--max-lines", type=int, required=True)
    parser.add_argument("--cutoff-epoch", type=int, required=True)
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--metrics", type=Path, required=True)
    args = parser.parse_args()
    if args.max_lines <= 0 or args.cutoff_epoch <= 0:
        parser.error("max-lines i cutoff-epoch muszą być dodatnie")
    train(args.archive, args.max_lines, args.cutoff_epoch, args.model, args.metrics)


if __name__ == "__main__":
    main()
