#!/usr/bin/env python3
"""Train and compare HDFS block-level models from the Loghub HDFS_v1 archive."""

from __future__ import annotations

import csv
import json
import re
import time
import zipfile
from pathlib import Path

import joblib
import numpy as np
from sklearn.feature_extraction.text import CountVectorizer, TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, average_precision_score,
                             classification_report, confusion_matrix,
                             f1_score, precision_score, recall_score,
                             roc_auc_score)
from sklearn.model_selection import train_test_split
from sklearn.svm import LinearSVC


ROOT = Path(__file__).resolve().parent
ARCHIVE = ROOT / "dane" / "HDFS_v1.zip"
OUT = ROOT / "wyniki" / "hdfs"
SEED = 42


def load_hdfs_rows() -> tuple[list[str], np.ndarray]:
    if not ARCHIVE.exists():
        raise FileNotFoundError(f"Brak archiwum: {ARCHIVE}")
    with zipfile.ZipFile(ARCHIVE) as archive:
        with archive.open("preprocessed/anomaly_label.csv") as f:
            labels = {
                row["BlockId"]: 1 if row["Label"].strip().lower() == "anomaly" else 0
                for row in csv.DictReader(line.decode("utf-8") for line in f)
            }

        texts: list[str] = []
        targets: list[int] = []
        with archive.open("preprocessed/Event_traces.csv") as f:
            reader = csv.DictReader(line.decode("utf-8") for line in f)
            for row in reader:
                block_id = row.get("BlockId", "")
                target = labels.get(block_id)
                feature_text = row.get("Features", "")
                if target is None or not feature_text:
                    continue
                # Keep the event sequence (order and repetitions), not BlockId/Label.
                events = re.findall(r"E\d+", feature_text)
                if events:
                    texts.append(" ".join(events))
                    targets.append(target)
    return texts, np.asarray(targets, dtype=np.int8)


def evaluate(name: str, vectorizer, classifier, train_text, test_text,
             y_train: np.ndarray, y_test: np.ndarray) -> dict:
    started = time.time()
    x_train = vectorizer.fit_transform(train_text)
    x_test = vectorizer.transform(test_text)
    classifier.fit(x_train, y_train)
    prediction = classifier.predict(x_test)
    if hasattr(classifier, "predict_proba"):
        score = classifier.predict_proba(x_test)[:, 1]
    else:
        score = classifier.decision_function(x_test)
    metrics = {
        "dataset": "Loghub HDFS_v1",
        "target_unit": "BlockId",
        "features": "ordered event-ID sequence from preprocessed/Event_traces.csv",
        "model": name,
        "seed": SEED,
        "split": "stratified 80/20 by BlockId",
        "n_train": int(len(y_train)),
        "n_test": int(len(y_test)),
        "n_features": int(x_train.shape[1]),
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
        "fit_and_evaluation_seconds": round(time.time() - started, 2),
    }
    OUT.mkdir(parents=True, exist_ok=True)
    artifact = {
        "vectorizer": vectorizer,
        "classifier": classifier,
        "metadata": {
            "dataset": "Loghub HDFS_v1",
            "target_unit": "BlockId",
            "input": "space-separated event IDs such as E5 E22 E11",
            "positive_label": "Anomaly",
            "seed": SEED,
        },
    }
    joblib.dump(artifact, OUT / f"{name}.joblib", compress=3)
    (OUT / f"{name}_metrics.json").write_text(
        json.dumps(metrics, indent=2), encoding="utf-8")
    print(f"\n{name}: F1={metrics['f1']:.4f}, P={metrics['precision']:.4f}, "
          f"R={metrics['recall']:.4f}, ROC-AUC={metrics['roc_auc']:.4f}, "
          f"AP={metrics['average_precision']:.4f}; model saved")
    return metrics


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    print("Loading HDFS_v1 preprocessed event traces...")
    texts, y = load_hdfs_rows()
    print(f"Loaded {len(y):,} blocks; anomaly fraction={y.mean():.4%}")
    indices = np.arange(len(y))
    train_i, test_i = train_test_split(
        indices, test_size=0.2, random_state=SEED, stratify=y)
    train_text = [texts[i] for i in train_i]
    test_text = [texts[i] for i in test_i]
    y_train, y_test = y[train_i], y[test_i]
    del texts, y, indices, train_i, test_i

    configs = [
        ("hdfs_tfidf_logreg",
         TfidfVectorizer(token_pattern=r"(?u)\bE\d+\b", ngram_range=(1, 2),
                         min_df=2, sublinear_tf=True, lowercase=False),
         LogisticRegression(class_weight="balanced", max_iter=5000,
                            solver="liblinear", random_state=SEED)),
        ("hdfs_count_logreg",
         CountVectorizer(token_pattern=r"(?u)\bE\d+\b", ngram_range=(1, 2),
                         min_df=2, lowercase=False),
         LogisticRegression(class_weight="balanced", max_iter=5000,
                            solver="liblinear", random_state=SEED)),
        ("hdfs_tfidf_linearsvc",
         TfidfVectorizer(token_pattern=r"(?u)\bE\d+\b", ngram_range=(1, 2),
                         min_df=2, sublinear_tf=True, lowercase=False),
         LinearSVC(class_weight="balanced", max_iter=50000, random_state=SEED)),
    ]
    results = [evaluate(name, vectorizer, model, train_text, test_text,
                        y_train, y_test)
               for name, vectorizer, model in configs]
    summary = {
        "dataset": "Loghub HDFS_v1",
        "seed": SEED,
        "split": "stratified 80/20 by BlockId",
        "models": [{k: m[k] for k in ("model", "precision", "recall", "f1", "roc_auc", "average_precision", "confusion_matrix_labels_normal_anomaly")} for m in results],
        "note": "Jedna walidacja hold-out; wyniki nie zastępują powtórzonych podziałów ani testu na innym zbiorze.",
    }
    (OUT / "comparison.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"\nSaved models and metrics under {OUT}")


if __name__ == "__main__":
    main()
