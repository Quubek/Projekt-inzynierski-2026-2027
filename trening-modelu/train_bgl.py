#!/usr/bin/env python3
"""Train a line-level BGL anomaly classifier from Loghub's labeled BGL log."""

from __future__ import annotations

import argparse
import hashlib
import json
import time
import zipfile
from contextlib import contextmanager
from pathlib import Path

import joblib
import numpy as np
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.linear_model import SGDClassifier
from sklearn.metrics import (accuracy_score, average_precision_score,
                             classification_report, confusion_matrix,
                             f1_score, precision_score, recall_score,
                             roc_auc_score)


ROOT = Path(__file__).resolve().parent
ARCHIVE = ROOT / "dane" / "BGL.zip"
OUT = ROOT / "wyniki" / "bgl"
TRAIN_FRACTION = 0.8
CHUNK_SIZE = 10_000
SEED = 42


def parse(line: str) -> tuple[str, int] | None:
    fields = line.strip().split(maxsplit=6)
    if len(fields) < 7:
        return None
    # Loghub marks non-alert lines with '-'; any other first-column tag is an alert.
    # The leading label, timestamps, and node identifiers are excluded.
    # The message starts after the repeated timestamp/node metadata.
    return fields[6], int(fields[0] != "-")


@contextmanager
def open_logs(log_path: Path | None):
    if log_path is not None:
        with log_path.open("rb") as stream:
            yield stream
    else:
        with zipfile.ZipFile(ARCHIVE) as archive, archive.open("BGL.log") as stream:
            yield stream


def main(log_path: Path | None = None, output_dir: Path | None = None) -> None:
    if log_path is not None and output_dir is None:
        raise ValueError("Dla pliku logu podaj nowy katalog wyników.")
    if log_path is None and not ARCHIVE.is_file():
        raise FileNotFoundError(f"Brak archiwum: {ARCHIVE}")
    if output_dir is not None and output_dir.exists():
        raise FileExistsError(f"Nie nadpisuję istniejącego katalogu: {output_dir}")
    output = output_dir if output_dir is not None else OUT
    vectorizer = HashingVectorizer(
        n_features=2**20, alternate_sign=False, norm="l2",
        ngram_range=(1, 2), lowercase=True, strip_accents="unicode",
        token_pattern=r"(?u)\b\w+\b")

    start = time.time()
    counts = np.zeros(2, dtype=np.int64)
    total = 0
    skipped = 0
    train_x, train_y = [], []
    test_y_parts, test_pred_parts, test_score_parts = [], [], []
    clf: SGDClassifier | None = None
    trained = False
    chunk_text: list[str] = []
    chunk_y: list[int] = []
    train_rows = test_rows = 0

    def process_chunk(texts: list[str], labels: list[int]) -> None:
        nonlocal clf, trained, train_rows, test_rows
        if not texts:
            return
        X = vectorizer.transform(texts)
        y = np.asarray(labels, dtype=np.int8)
        # Split chronologically: the final fifth remains unseen during fitting.
        is_train = np.arange(len(y)) + process_chunk.position < train_limit
        if np.any(is_train):
            Xt, yt = X[is_train], y[is_train]
            if clf is None:
                clf = SGDClassifier(loss="log_loss", alpha=1e-5,
                                    class_weight=class_weights,
                                    max_iter=1, tol=None, random_state=SEED)
            if not trained:
                clf.partial_fit(Xt, yt, classes=np.array([0, 1], dtype=np.int8))
                trained = True
            else:
                clf.partial_fit(Xt, yt)
            train_rows += int(is_train.sum())
        is_test = ~is_train
        if np.any(is_test):
            if clf is None or not trained:
                raise RuntimeError("BGL train/test boundary is invalid")
            Xv, yv = X[is_test], y[is_test]
            test_y_parts.append(yv)
            test_pred_parts.append(clf.predict(Xv))
            test_score_parts.append(clf.decision_function(Xv))
            test_rows += len(yv)
        process_chunk.position += len(y)

    process_chunk.position = 0
    # Count valid lines before choosing the chronological split.
    digest = hashlib.sha256()
    with open_logs(log_path) as f:
        for raw in f:
            digest.update(raw)
            parsed = parse(raw.decode("utf-8", errors="replace"))
            if parsed is not None:
                counts[parsed[1]] += 1
                total += 1
            else:
                skipped += 1
    train_limit = int(total * TRAIN_FRACTION)
    if not train_limit:
        raise ValueError("Zbiór treningowy BGL jest pusty.")
    train_counts = np.zeros(2, dtype=np.int64)
    train_seen = 0
    with open_logs(log_path) as f:
        for raw in f:
            parsed = parse(raw.decode("utf-8", errors="replace"))
            if parsed is not None:
                train_counts[parsed[1]] += 1
                train_seen += 1
                if train_seen == train_limit:
                    break
    if not train_counts[0] or not train_counts[1]:
        raise ValueError(f"Zbiór treningowy BGL musi zawierać obie klasy: {train_counts.tolist()}")
    class_weights = {0: 1.0, 1: float(train_counts[0] / train_counts[1])}
    print(f"BGL rows={total:,}; skipped={skipped:,}; Normal={counts[0]:,}, Anomaly={counts[1]:,}; "
          f"chronological split={train_limit:,}/{total-train_limit:,}")

    with open_logs(log_path) as f:
        for raw in f:
            parsed = parse(raw.decode("utf-8", errors="replace"))
            if parsed is None:
                continue
            chunk_text.append(parsed[0])
            chunk_y.append(parsed[1])
            if len(chunk_text) >= CHUNK_SIZE:
                process_chunk(chunk_text, chunk_y)
                chunk_text, chunk_y = [], []
                if train_rows and train_rows % 500_000 < CHUNK_SIZE:
                    print(f"trained {train_rows:,} lines; evaluated {test_rows:,}")
        if chunk_text:
            process_chunk(chunk_text, chunk_y)

    y_test = np.concatenate(test_y_parts)
    prediction = np.concatenate(test_pred_parts)
    score = np.concatenate(test_score_parts)
    metrics = {
        "dataset": "Loghub BGL",
        "source_sha256": digest.hexdigest(),
        "target_unit": "log line",
        "features": "message text after dropping label, timestamps, and node identifiers",
        "model": "HashingVectorizer + SGDClassifier(log_loss)",
        "seed": SEED,
        "split": "chronological first 80% train / final 20% test",
        "n_total": int(total), "n_train": int(train_rows), "n_test": int(test_rows),
        "skipped_invalid_lines": skipped,
        "class_counts_total_normal_anomaly": counts.tolist(),
        "class_counts_train_normal_anomaly": train_counts.tolist(),
        "class_weights": class_weights,
        "accuracy": float(accuracy_score(y_test, prediction)),
        "precision": float(precision_score(y_test, prediction, zero_division=0)),
        "recall": float(recall_score(y_test, prediction, zero_division=0)),
        "f1": float(f1_score(y_test, prediction, zero_division=0)),
        "roc_auc": float(roc_auc_score(y_test, score)),
        "average_precision": float(average_precision_score(y_test, score)),
        "confusion_matrix_labels_normal_anomaly": confusion_matrix(y_test, prediction, labels=[0, 1]).tolist(),
        "classification_report": classification_report(
            y_test, prediction, labels=[0, 1], target_names=["Normal", "Anomaly"],
            output_dict=True, zero_division=0),
        "fit_and_evaluation_seconds": round(time.time() - start, 2),
        "note": "Oddzielne zadanie na poziomie linii BGL; model nie jest zgodny z wejściem HDFS API.",
    }
    output.mkdir(parents=True, exist_ok=output_dir is None)
    joblib.dump({
        "vectorizer": vectorizer,
        "classifier": clf,
        "metadata": {"dataset": "Loghub BGL", "target_unit": "log line",
        "positive_label": "any first-column tag other than '-' (alert)",
        "feature_extraction": "message-only"},
    }, output / "bgl_hashing_sgd.joblib", compress=3)
    (output / "bgl_metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(f"\nBGL: F1={metrics['f1']:.4f}, P={metrics['precision']:.4f}, "
          f"R={metrics['recall']:.4f}, ROC-AUC={metrics['roc_auc']:.4f}, "
          f"AP={metrics['average_precision']:.4f}")
    print(f"Saved model and metrics under {output}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--logs", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    main(args.logs, args.output_dir)
