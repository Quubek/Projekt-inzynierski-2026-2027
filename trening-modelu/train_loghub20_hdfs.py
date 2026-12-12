#!/usr/bin/env python3
"""Train an experimental HDFS model without fitting on its validation or test blocks."""

import argparse
import csv
import hashlib
import json
import random
from pathlib import Path

import joblib
import numpy as np
from sklearn.feature_extraction.text import CountVectorizer, TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score

from log_analyzer.detection.model_inference import _event_id
from log_analyzer.detection.model_registry import model_dir
from log_analyzer.parsing.parser import BLOCK, HDFS


SEED = 20261213
LABELS_SHA256 = "78de297d3862e37295951484028c1749bee4e3f06c2d563242c9d1999ff1abb0"
TRAIN_PER_CLASS = 2000
VALIDATION_PER_CLASS = 500
TEST_PER_CLASS = 500


def split_blocks(labels_path: Path) -> tuple[dict[str, int], dict[str, list[str]]]:
    by_label: dict[str, list[str]] = {"Normal": [], "Anomaly": []}
    with labels_path.open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream):
            if row["Label"] not in by_label:
                raise ValueError(f"Nieznana etykieta HDFS: {row['Label']}")
            by_label[row["Label"]].append(row["BlockId"])
    all_blocks = by_label["Normal"] + by_label["Anomaly"]
    if any(not block for block in all_blocks) or len(set(all_blocks)) != len(all_blocks):
        raise ValueError("Identyfikatory bloków w pliku etykiet muszą być niepuste i unikalne.")
    # These blocks were inspected in the earlier evaluation and must not enter the test.
    earlier = random.Random(20261212)
    excluded = set()
    for label in ("Normal", "Anomaly"):
        excluded.update(earlier.sample(by_label[label], 150))
    rng = random.Random(SEED)
    splits = {"train": [], "validation": [], "test": []}
    labels = {}
    needed = TRAIN_PER_CLASS + VALIDATION_PER_CLASS + TEST_PER_CLASS
    for label in ("Normal", "Anomaly"):
        available = [block for block in by_label[label] if block not in excluded]
        if len(available) < needed:
            raise ValueError(f"Za mało bloków {label}: potrzeba {needed}.")
        selected = rng.sample(available, needed)
        splits["train"].extend(selected[:TRAIN_PER_CLASS])
        splits["validation"].extend(selected[TRAIN_PER_CLASS:TRAIN_PER_CLASS + VALIDATION_PER_CLASS])
        splits["test"].extend(selected[TRAIN_PER_CLASS + VALIDATION_PER_CLASS:])
        labels.update({block: int(label == "Anomaly") for block in selected})
    return labels, splits


def load_sequences(log_path: Path, labels: dict[str, int]) -> tuple[dict[str, str], dict[str, int]]:
    sequences: dict[str, list[str]] = {block: [] for block in labels}
    counts = {"selected_lines": 0, "mapped_lines": 0}
    with log_path.open(encoding="utf-8") as stream:
        for line in stream:
            blocks = BLOCK.findall(line)
            if not blocks or blocks[0] not in sequences:
                continue
            match = HDFS.fullmatch(line.rstrip("\r\n"))
            if match is None:
                raise ValueError("Wybrany wpis HDFS nie pasuje do parsera.")
            counts["selected_lines"] += 1
            event_id = _event_id(match["message"])
            if event_id:
                sequences[blocks[0]].append(event_id)
                counts["mapped_lines"] += 1
    missing = sum(not sequence for sequence in sequences.values())
    if missing:
        raise ValueError(f"{missing} bloków nie ma żadnych dopasowanych zdarzeń.")
    return {block: " ".join(sequence) for block, sequence in sequences.items()}, counts


def evaluate(y: np.ndarray, scores: np.ndarray, threshold: float) -> dict:
    predicted = scores >= threshold
    return {
        "n": int(len(y)),
        "threshold": threshold,
        "accuracy": float(accuracy_score(y, predicted)),
        "precision": float(precision_score(y, predicted, zero_division=0)),
        "recall": float(recall_score(y, predicted, zero_division=0)),
        "f1": float(f1_score(y, predicted, zero_division=0)),
        "confusion_matrix_normal_anomaly": confusion_matrix(y, predicted, labels=[0, 1]).tolist(),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--logs", type=Path, required=True)
    parser.add_argument("--labels", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    if args.output_dir.exists():
        raise FileExistsError(f"Katalog wyników już istnieje: {args.output_dir}")
    labels_hash = hashlib.sha256(args.labels.read_bytes()).hexdigest()
    if labels_hash != LABELS_SHA256:
        raise ValueError("Plik etykiet nie odpowiada wersji Loglizer użytej do wykluczenia wcześniejszej próbki.")
    labels, splits = split_blocks(args.labels)
    print("Odczyt i mapowanie kompletnych bloków...", flush=True)
    sequences, coverage = load_sequences(args.logs, labels)
    texts = {name: [sequences[block] for block in blocks] for name, blocks in splits.items()}
    targets = {name: np.array([labels[block] for block in blocks]) for name, blocks in splits.items()}
    candidates = []
    for name, vectorizer in (
        ("count_logreg", CountVectorizer(token_pattern=r"(?u)\bE\d+\b", ngram_range=(1, 2),
                                        min_df=2, lowercase=False)),
        ("tfidf_logreg", TfidfVectorizer(token_pattern=r"(?u)\bE\d+\b", ngram_range=(1, 2),
                                        min_df=2, sublinear_tf=True, lowercase=False)),
    ):
        classifier = LogisticRegression(class_weight="balanced", max_iter=5000,
                                        solver="liblinear", random_state=SEED)
        train_x = vectorizer.fit_transform(texts["train"])
        classifier.fit(train_x, targets["train"])
        validation_x = vectorizer.transform(texts["validation"])
        if np.any(validation_x.getnnz(axis=1) == 0):
            raise ValueError(f"{name}: blok walidacyjny bez cech znanych modelowi.")
        validation_scores = classifier.predict_proba(validation_x)[:, 1]
        thresholds = [i / 100 for i in range(10, 91)]
        scored = [evaluate(targets["validation"], validation_scores, threshold) for threshold in thresholds]
        best = max(scored, key=lambda row: (row["f1"], row["precision"], -abs(row["threshold"] - 0.5)))
        candidates.append((name, vectorizer, classifier, best,
                           evaluate(targets["validation"], validation_scores, 0.5)))
        print(f"{name}: validation F1={best['f1']:.4f}, threshold={best['threshold']:.2f}", flush=True)
    winner = max(candidates, key=lambda item: (item[3]["f1"], item[3]["precision"]))
    name, vectorizer, classifier, validation, default_validation = winner
    test_x = vectorizer.transform(texts["test"])
    if np.any(test_x.getnnz(axis=1) == 0):
        raise ValueError("Blok testowy nie zawiera cech znanych modelowi.")
    test_scores = classifier.predict_proba(test_x)[:, 1]
    test = evaluate(targets["test"], test_scores, validation["threshold"])
    existing = {}
    for model_name in ("count_logreg", "tfidf_logreg", "tfidf_linearsvc"):
        path = model_dir() / f"loghub_hdfs_v1_{model_name}.joblib"
        if not path.is_file():
            existing[model_name] = {"status": "unavailable"}
            continue
        artifact = joblib.load(path)
        features = artifact["vectorizer"].transform(texts["test"])
        assessed = features.getnnz(axis=1) > 0
        old_classifier = artifact["classifier"]
        if hasattr(old_classifier, "predict_proba"):
            scores = old_classifier.predict_proba(features[assessed])[:, 1]
        else:
            margin = np.clip(old_classifier.decision_function(features[assessed]), -60, 60)
            scores = 1 / (1 + np.exp(-margin))
        existing[model_name] = {
            "status": "potential_training_overlap",
            "unscored": int((~assessed).sum()),
            "test": evaluate(targets["test"][assessed], scores, 0.5),
        }
    report = {
        "dataset": "Loghub 2.0 HDFS with Loglizer HDFS_v1 block labels",
        "labels_sha256": labels_hash,
        "seed": SEED,
        "split": {name: {"normal": sum(labels[b] == 0 for b in blocks),
                         "anomaly": sum(labels[b] == 1 for b in blocks),
                         "block_id_sha256": hashlib.sha256("\n".join(sorted(blocks)).encode()).hexdigest()}
                  for name, blocks in splits.items()},
        "excluded_previously_inspected_blocks": 300,
        "coverage": coverage,
        "validation_candidates": [{"model": item[0], "selected_threshold": item[3],
                                   "default_threshold": item[4]} for item in candidates],
        "selected_model": name,
        "test": test,
        "existing_models_same_blocks": existing,
        "limitations": [
            "Losowy podział po bloku w tym samym zbiorze, nie test między systemami lub okresami.",
            "Zbalansowane klasy: precision i accuracy nie odzwierciedlają częstości produkcyjnej.",
            "Etykiety HDFS pochodzą z wcześniejszych reguł i nie potwierdzają incydentu.",
            "Porównanie z dotychczasowymi artefaktami może obejmować ich dane treningowe.",
        ],
    }
    args.output_dir.mkdir(parents=True)
    artifact = {"vectorizer": vectorizer, "classifier": classifier,
                "decision_threshold": validation["threshold"],
                "metadata": {"dataset": "Loghub 2.0 HDFS", "model": name,
                             "split_seed": SEED, "target_unit": "BlockId"}}
    joblib.dump(artifact, args.output_dir / "hdfs_loghub20_experimental.joblib", compress=3)
    (args.output_dir / "metrics.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
