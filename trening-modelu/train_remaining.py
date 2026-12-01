#!/usr/bin/env python3
"""Process the remaining Loghub archives; use labels where available."""

from __future__ import annotations

import csv
import hashlib
import json
import random
import re
import tarfile
import time
import zipfile
from collections import defaultdict
from pathlib import Path

import joblib
import numpy as np
from scipy.sparse import csr_matrix, vstack
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression, SGDClassifier
from sklearn.metrics import (accuracy_score, average_precision_score,
                             classification_report, confusion_matrix,
                             f1_score, precision_score, recall_score,
                             roc_auc_score)
from sklearn.model_selection import (StratifiedKFold, cross_val_predict,
                                     train_test_split)
from sklearn.pipeline import make_pipeline

from train_unlabeled import MAX_SAMPLE, OUT as UNSUP_OUT, clean, fit_dataset


ROOT = Path(__file__).resolve().parent
DATA = ROOT / "dane"
OUT = ROOT / "wyniki" / "pozostale"
SEED = 42


def systematic_zip_logs(path: Path, name: str) -> tuple[list[str], int, str]:
    with zipfile.ZipFile(path) as archive:
        infos = [i for i in archive.infolist()
                 if not i.is_dir() and i.filename.lower().endswith(".log")]
        total_bytes = sum(i.file_size for i in infos)
        stride = max(1, total_bytes // (150 * MAX_SAMPLE))
        rows: list[str] = []
        scanned = 0
        for info in infos:
            with archive.open(info) as f:
                local_line = 0
                for raw in f:
                    local_line += 1
                    scanned += 1
                    if local_line % stride == 0 and len(rows) < MAX_SAMPLE:
                        text = clean(raw.decode("utf-8", errors="replace"))
                        if len(text) >= 3:
                            rows.append(text)
        return rows, scanned, f"systematic every {stride}th line across {len(infos)} log files"


def systematic_tar_logs(path: Path, name: str) -> tuple[list[str], int, str]:
    rows: list[str] = []
    scanned = 0
    log_files = 0
    with tarfile.open(path, mode="r|gz") as archive:
        for member in archive:
            if not member.isfile() or not member.name.lower().endswith(".log"):
                continue
            stream = archive.extractfile(member)
            if stream is None:
                continue
            log_files += 1
            if member.size > 500_000_000:
                stride = max(1, member.size // (150 * MAX_SAMPLE))
            elif log_files > 1:
                stride = max(1, member.size // (150 * 20))
            else:
                stride = max(1, member.size // (150 * MAX_SAMPLE))
            local_line = 0
            for raw in stream:
                local_line += 1
                scanned += 1
                if local_line % stride == 0 and len(rows) < MAX_SAMPLE:
                    text = clean(raw.decode("utf-8", errors="replace"))
                    if len(text) >= 3:
                        rows.append(text)
            if scanned and scanned % 10_000_000 < local_line:
                print(f"  {name}: scanned {scanned:,} lines", flush=True)
    return rows, scanned, f"systematic, per-file stride; scanned all {log_files} log files"


def train_unlabeled_remaining(name: str, archive_name: str, kind: str) -> dict:
    path = DATA / archive_name
    print(f"Sampling {name} from {archive_name}...", flush=True)
    if kind == "zip":
        lines, scanned, sampling = systematic_zip_logs(path, name)
    else:
        lines, scanned, sampling = systematic_tar_logs(path, name)
    return fit_dataset(name, lines, f"{archive_name}: all .log members", scanned, sampling)


def parse_hadoop_labels(text: str) -> dict[str, int]:
    labels: dict[str, int] = {}
    current_label = 1
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.lower().startswith("normal:"):
            current_label = 0
        elif stripped.endswith(":") and stripped.lower() != "normal:":
            current_label = 1
        match = re.search(r"application_\d+_\d+", stripped)
        if match:
            labels[match.group(0)] = current_label
    return labels


def train_hadoop() -> dict:
    print("Training Hadoop application-level classifier...", flush=True)
    with zipfile.ZipFile(DATA / "Hadoop.zip") as archive:
        labels = parse_hadoop_labels(archive.read("abnormal_label.txt").decode("utf-8", "replace"))
        docs: dict[str, list[str]] = defaultdict(list)
        for name in archive.namelist():
            if not name.endswith(".log"):
                continue
            match = re.search(r"(application_\d+_\d+)/", name)
            if not match:
                continue
            app_id = match.group(1)
            with archive.open(name) as f:
                for raw in f:
                    docs[app_id].append(clean(raw.decode("utf-8", errors="replace")))
    app_ids = sorted(app_id for app_id in docs if app_id in labels)
    texts = [" ".join(docs[app_id]) for app_id in app_ids]
    y = np.asarray([labels[app_id] for app_id in app_ids], dtype=np.int8)
    if len(np.unique(y)) != 2 or min(np.bincount(y)) < 5:
        raise ValueError("Not enough labeled Hadoop applications for stratified CV")
    estimator = make_pipeline(
        TfidfVectorizer(max_features=20_000, ngram_range=(1, 2), min_df=1,
                        sublinear_tf=True, strip_accents="unicode"),
        LogisticRegression(class_weight="balanced", max_iter=2000,
                           solver="liblinear", random_state=SEED))
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED)
    started = time.time()
    scores = cross_val_predict(estimator, texts, y, cv=cv, method="predict_proba")[:, 1]
    prediction = (scores >= 0.5).astype(np.int8)
    estimator.fit(texts, y)
    metrics = build_metrics("Loghub Hadoop", "application/job", y, prediction, scores,
                            len(y), len(y), "5-fold stratified CV by application", time.time() - started)
    metrics["n_applications"] = len(y)
    metrics["class_counts_normal_anomaly"] = [int((y == 0).sum()), int((y == 1).sum())]
    metrics["note"] = "Mały zbiór aplikacji; 5-fold CV jest orientacyjne. Model rozpoznaje logi całej aplikacji, nie pojedynczą linię."
    OUT.mkdir(parents=True, exist_ok=True)
    joblib.dump({"pipeline": estimator, "metadata": {
        "dataset": "Loghub Hadoop", "target_unit": "application/job",
        "positive_label": "injected failure", "seed": SEED}},
        OUT / "hadoop_app_tfidf_logreg.joblib", compress=3)
    (OUT / "hadoop_metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(f"Hadoop: apps={len(y)}, F1={metrics['f1']:.4f}, saved", flush=True)
    return metrics


def build_metrics(dataset: str, target: str, y_true, prediction, score,
                  n_train: int, n_test: int, split: str, seconds: float) -> dict:
    return {
        "dataset": dataset, "target_unit": target, "split": split,
        "n_train": int(n_train), "n_test": int(n_test),
        "accuracy": float(accuracy_score(y_true, prediction)),
        "precision": float(precision_score(y_true, prediction, zero_division=0)),
        "recall": float(recall_score(y_true, prediction, zero_division=0)),
        "f1": float(f1_score(y_true, prediction, zero_division=0)),
        "roc_auc": float(roc_auc_score(y_true, score)),
        "average_precision": float(average_precision_score(y_true, score)),
        "confusion_matrix_labels_normal_anomaly": confusion_matrix(y_true, prediction, labels=[0, 1]).tolist(),
        "classification_report": classification_report(y_true, prediction, labels=[0, 1],
            target_names=["Normal", "Anomaly"], output_dict=True, zero_division=0),
        "seconds": round(seconds, 2),
    }


def train_openstack() -> dict:
    """Weakly supervised line classifier from explicitly labeled instance UUIDs."""
    print("Training OpenStack weakly supervised line classifier...", flush=True)
    rng = random.Random(SEED)
    cap_negative = 20_000
    negatives: list[str] = []
    negative_seen = 0
    positives: list[str] = []
    with tarfile.open(DATA / "OpenStack.tar.gz", mode="r:gz") as archive:
        ids_text = archive.extractfile("anomaly_labels.txt").read().decode("utf-8", "replace")
        anomaly_ids = [line.strip() for line in ids_text.splitlines()
                       if re.fullmatch(r"[0-9a-f-]{36}", line.strip())]
        for name in ("openstack_abnormal.log", "openstack_normal1.log", "openstack_normal2.log"):
            stream = archive.extractfile(name)
            if stream is None:
                continue
            positive_source = name == "openstack_abnormal.log"
            for raw in stream:
                line = raw.decode("utf-8", errors="replace")
                if positive_source and any(instance_id in line for instance_id in anomaly_ids):
                    # UUIDs are normalized before vectorization to prevent direct ID lookup.
                    positives.append(clean(line))
                elif not positive_source:
                    text = clean(line)
                    if len(text) < 3:
                        continue
                    negative_seen += 1
                    if len(negatives) < cap_negative:
                        negatives.append(text)
                    else:
                        j = rng.randrange(negative_seen)
                        if j < cap_negative:
                            negatives[j] = text
    texts = positives + negatives
    y = np.asarray([1] * len(positives) + [0] * len(negatives), dtype=np.int8)
    if len(positives) < 40:
        raise ValueError(f"Too few OpenStack positive lines: {len(positives)}")
    train_i, test_i = train_test_split(np.arange(len(y)), test_size=0.25,
                                       random_state=SEED, stratify=y)
    pipeline = make_pipeline(
        TfidfVectorizer(max_features=30_000, ngram_range=(1, 2), min_df=2,
                        sublinear_tf=True, strip_accents="unicode"),
        LogisticRegression(class_weight="balanced", max_iter=2000,
                           solver="liblinear", random_state=SEED))
    started = time.time()
    pipeline.fit([texts[i] for i in train_i], y[train_i])
    score = pipeline.predict_proba([texts[i] for i in test_i])[:, 1]
    prediction = (score >= 0.5).astype(np.int8)
    metrics = build_metrics("Loghub OpenStack", "log line associated with injected VM anomaly",
                            y[test_i], prediction, score, len(train_i), len(test_i),
                            "stratified random 75/25 by line", time.time() - started)
    metrics["positive_lines_from_labeled_instance_ids"] = len(positives)
    metrics["sampled_normal_lines"] = len(negatives)
    metrics["labeled_anomaly_instances"] = len(anomaly_ids)
    metrics["note"] = "Słabe etykiety pochodzą z 4 UUID anormalnych instancji; UUID usunięto z cech. Losowy podział linii może zawyżać wynik przez powtarzalne szablony i te same incydenty w treningu oraz teście."
    pipeline.fit(texts, y)
    OUT.mkdir(parents=True, exist_ok=True)
    joblib.dump({"pipeline": pipeline, "metadata": {
        "dataset": "Loghub OpenStack", "target_unit": "log line",
        "positive_label": "line contains one of the four labeled anomalous instance IDs before UUID normalization",
        "seed": SEED}}, OUT / "openstack_line_tfidf_logreg.joblib", compress=3)
    (OUT / "openstack_metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(f"OpenStack: positive lines={len(positives)}, F1={metrics['f1']:.4f}, saved", flush=True)
    return metrics


def train_tracebench() -> list[dict]:
    print("Loading HDFS TraceBench numeric traces...", flush=True)
    archive_path = DATA / "HDFS_v3_TraceBench.zip"
    matrices, targets, task_ids = [], [], []
    feature_names: list[str] | None = None
    chunk_rows, chunk_cols, chunk_values = [], [], []
    chunk_targets, chunk_ids = [], []
    n_features = 0

    def flush_chunk():
        nonlocal chunk_rows, chunk_cols, chunk_values, chunk_targets, chunk_ids
        if not chunk_targets:
            return
        matrices.append(csr_matrix((np.asarray(chunk_values, dtype=np.float32),
                                    (np.asarray(chunk_rows), np.asarray(chunk_cols))),
                                   shape=(len(chunk_targets), n_features)))
        targets.extend(chunk_targets)
        task_ids.extend(chunk_ids)
        chunk_rows, chunk_cols, chunk_values, chunk_targets, chunk_ids = [], [], [], [], []

    with zipfile.ZipFile(archive_path) as archive:
        for member, label in (("preprocessed/normal_trace.csv", 0),
                              ("preprocessed/failure_trace.csv", 1)):
            with archive.open(member) as f:
                reader = csv.reader(line.decode("utf-8", errors="replace") for line in f)
                header = next(reader)
                if feature_names is None:
                    feature_names = header[1:]
                    n_features = len(feature_names)
                elif header[1:] != feature_names:
                    raise ValueError("TraceBench normal/failure feature columns do not match")
                for row in reader:
                    if len(row) != n_features + 1:
                        continue
                    row_num = len(chunk_targets)
                    for col, raw in enumerate(row[1:]):
                        value = float(raw)
                        if value:
                            chunk_rows.append(row_num)
                            chunk_cols.append(col)
                            chunk_values.append(value)
                    chunk_targets.append(label)
                    chunk_ids.append(row[0])
                    if len(chunk_targets) >= 10_000:
                        flush_chunk()
            flush_chunk()
    X = vstack(matrices, format="csr")
    y = np.asarray(targets, dtype=np.int8)
    ids = np.asarray(task_ids)
    # Keep a task ID together if it appears more than once.
    group_bucket = np.asarray([int(hashlib.sha1(x.encode()).hexdigest()[:8], 16) % 5
                               for x in ids])
    test_mask = group_bucket == 0
    if len(np.unique(y[test_mask])) < 2 or len(np.unique(y[~test_mask])) < 2:
        train_idx, test_idx = train_test_split(np.arange(len(y)), test_size=0.2,
                                               random_state=SEED, stratify=y)
        split_name = "stratified random 80/20 trace holdout (fallback)"
    else:
        test_idx, train_idx = np.flatnonzero(test_mask), np.flatnonzero(~test_mask)
        split_name = "deterministic TaskID SHA1 bucket 80/20 holdout"
    y_train, y_test = y[train_idx], y[test_idx]
    configs = [
        ("hdfs_v3_traces_logreg", LogisticRegression(class_weight="balanced", max_iter=2000,
            solver="liblinear", random_state=SEED)),
        ("hdfs_v3_traces_linearsvc", __import__("sklearn.svm", fromlist=["LinearSVC"]).LinearSVC(
            class_weight="balanced", max_iter=10000, random_state=SEED)),
    ]
    results = []
    OUT.mkdir(parents=True, exist_ok=True)
    for name, classifier in configs:
        started = time.time()
        classifier.fit(X[train_idx], y_train)
        prediction = classifier.predict(X[test_idx])
        score = (classifier.predict_proba(X[test_idx])[:, 1]
                 if hasattr(classifier, "predict_proba") else classifier.decision_function(X[test_idx]))
        metrics = build_metrics("Loghub HDFS_v3 TraceBench", "trace/task",
                                y_test, prediction, score, len(train_idx), len(test_idx),
                                split_name, time.time() - started)
        metrics["n_event_features"] = int(n_features)
        metrics["note"] = "Etykiety Normal/Failure pochodzą z osobnych plików TraceBench. Model korzysta z liczników zdarzeń, nie surowego tekstu."
        joblib.dump({"classifier": classifier, "feature_names": feature_names,
                     "metadata": {"dataset": "Loghub HDFS_v3 TraceBench",
                                  "target_unit": "trace/task", "positive_label": "Failure"}},
                    OUT / f"{name}.joblib", compress=3)
        (OUT / f"{name}_metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
        print(f"{name}: train={len(train_idx):,}, test={len(test_idx):,}, "
              f"F1={metrics['f1']:.4f}, saved", flush=True)
        results.append(metrics)
    return results


def main() -> None:
    results = []
    # Remaining archives without Normal/Anomaly labels.
    for name, archive_name, kind in [
        ("Apache", "Apache.tar.gz", "tar"),
        ("HDFS_v2", "HDFS_v2.zip", "zip"),
        ("HPC", "HPC.zip", "zip"),
        ("HealthApp", "HealthApp.tar.gz", "tar"),
        ("Proxifier", "Proxifier.tar.gz", "tar"),
        ("Spark", "Spark.tar.gz", "tar"),
        ("Thunderbird", "Thunderbird.tar.gz", "tar"),
        ("Zookeeper", "Zookeeper.tar.gz", "tar"),
    ]:
        results.append(train_unlabeled_remaining(name, archive_name, kind))

    results.extend(train_tracebench())
    results.append(train_hadoop())
    results.append(train_openstack())
    (OUT / "comparison.json").write_text(
        json.dumps({"remaining_datasets": results,
                    "note": "Datasets with labels use supervised models; unlabelled archives use exploratory Isolation Forest."},
                   indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nAll remaining datasets processed. Results: {OUT}", flush=True)


if __name__ == "__main__":
    main()
