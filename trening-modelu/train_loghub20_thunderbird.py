#!/usr/bin/env python3
"""Train a recall-oriented Thunderbird model with a fixed, disjoint line holdout."""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import random
from collections import Counter
from pathlib import Path

import joblib
import numpy as np
import scipy
import sklearn
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.linear_model import LogisticRegression

from log_analyzer.detection.thunderbird import parse_thunderbird_line


SEED = 20261212
NORMAL_SAMPLE_LIMIT = 50_000
ALERT_SAMPLE_LIMIT_PER_CATEGORY = 5_000
VALIDATION_MAX_FPR = 0.001
BATCH_SIZE = 10_000


def choose_threshold(normal_scores: np.ndarray, alert_scores: np.ndarray) -> dict:
    if not len(normal_scores) or not len(alert_scores):
        raise ValueError("Walidacja musi zawierać ocenione wpisy obu klas.")
    normal_scores = np.sort(normal_scores)
    alert_scores = np.sort(alert_scores)
    thresholds = np.arange(1001, dtype=np.float64) / 1000
    fp = len(normal_scores) - np.searchsorted(normal_scores, thresholds, side="left")
    tp = len(alert_scores) - np.searchsorted(alert_scores, thresholds, side="left")
    eligible = np.flatnonzero(fp / len(normal_scores) <= VALIDATION_MAX_FPR)
    if not len(eligible):
        raise ValueError("Żaden próg nie spełnia limitu fałszywych alarmów w walidacji.")
    best = max(eligible, key=lambda i: (tp[i], -fp[i], thresholds[i]))
    return {
        "threshold": float(thresholds[best]),
        "normal_scored": int(len(normal_scores)),
        "alerts_scored": int(len(alert_scores)),
        "true_positives": int(tp[best]),
        "false_positives": int(fp[best]),
        "recall": float(tp[best] / len(alert_scores)),
        "false_positive_rate": float(fp[best] / len(normal_scores)),
        "max_false_positive_rate": VALIDATION_MAX_FPR,
    }


def metrics(matrix: np.ndarray, unscored: int, by_category: dict[str, Counter]) -> dict:
    tn, fp, fn, tp = (int(value) for value in matrix.ravel())
    return {
        "confusion_matrix_normal_alert": [[tn, fp], [fn, tp]],
        "scored": tn + fp + fn + tp,
        "unscored": unscored,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
        "false_positive_rate": fp / (fp + tn) if fp + tn else None,
        "f1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None,
        "by_category": {key: dict(value) for key, value in sorted(by_category.items())},
    }


def train(args: argparse.Namespace) -> None:
    if not (0 < args.train_end < args.validation_end < args.test_end):
        raise ValueError("Granice treningu, walidacji i testu muszą być dodatnie i rosnące.")
    if args.model.exists() or args.metrics.exists():
        raise FileExistsError("Nie nadpisuję istniejącego modelu ani metryk.")
    if args.model.resolve() == args.metrics.resolve():
        raise ValueError("Ścieżki modelu i metryk muszą być różne.")

    baseline = joblib.load(args.baseline)
    old_vectorizer, old_classifier = baseline["vectorizer"], baseline["classifier"]
    rng = random.Random(SEED)
    samples: dict[str, list[str]] = {}
    seen: Counter = Counter()
    skipped: Counter = Counter()
    epochs: dict[str, list[int]] = {}

    def observe_epoch(split: str, epoch: int) -> None:
        if split not in epochs:
            epochs[split] = [epoch, epoch]
        else:
            epochs[split][0] = min(epochs[split][0], epoch)
            epochs[split][1] = max(epochs[split][1], epoch)

    print("Zbieranie próbki treningowej...", flush=True)
    with args.logs.open("rb") as stream:
        for index, raw in enumerate(stream, start=1):
            if index > args.train_end:
                break
            row = parse_thunderbird_line(raw.decode("utf-8", errors="replace"))
            if row is None or row[0] is None:
                skipped["train"] += 1
                continue
            category, epoch, text = row
            observe_epoch("train", epoch)
            seen[category] += 1
            limit = NORMAL_SAMPLE_LIMIT if category == "-" else ALERT_SAMPLE_LIMIT_PER_CATEGORY
            bucket = samples.setdefault(category, [])
            if len(bucket) < limit:
                bucket.append(text)
            else:
                chosen = rng.randrange(seen[category])
                if chosen < limit:
                    bucket[chosen] = text
    if not samples.get("-") or not any(category != "-" and values for category, values in samples.items()):
        raise ValueError("Próba treningowa musi zawierać obie klasy.")

    examples = [(text, int(category != "-")) for category, values in samples.items() for text in values]
    rng.shuffle(examples)
    texts = [text for text, _ in examples]
    labels = np.asarray([label for _, label in examples], dtype=np.int8)
    sample_texts = set(texts)
    vectorizer = HashingVectorizer(
        n_features=2**20, alternate_sign=False, norm="l2", ngram_range=(1, 2),
        lowercase=True, strip_accents="unicode", token_pattern=r"(?u)\b\w+\b",
    )
    train_matrix = vectorizer.transform(texts)
    usable = np.asarray(train_matrix.getnnz(axis=1)).ravel() > 0
    if len(np.unique(labels[usable])) != 2:
        raise ValueError("Po odrzuceniu pustych wektorów trening nie zawiera obu klas.")
    classifier = LogisticRegression(
        class_weight="balanced", max_iter=500, solver="liblinear", random_state=SEED,
    )
    classifier.fit(train_matrix[usable], labels[usable])
    print(f"Wytrenowano na {int(usable.sum())} wpisach. Walidacja i test...", flush=True)

    validation_scores: dict[str, list[np.ndarray]] = {"normal": [], "alert": []}
    split_counts: dict[str, Counter] = {"validation": Counter(), "test": Counter()}
    matrices = {"baseline": np.zeros((2, 2), dtype=np.int64),
                "candidate": np.zeros((2, 2), dtype=np.int64)}
    category_results: dict[str, dict[str, Counter]] = {"baseline": {}, "candidate": {}}
    alert_overlap: dict[str, Counter] = {"seen": Counter(), "unseen": Counter()}
    unscored: Counter = Counter()
    test_sample_overlap = 0
    threshold_result: dict | None = None
    digest = hashlib.sha256()
    batch_text: list[str] = []
    batch_categories: list[str] = []

    def consume(split: str) -> None:
        nonlocal test_sample_overlap
        if not batch_text:
            return
        y = np.asarray([int(category != "-") for category in batch_categories], dtype=np.int8)
        candidate_x = vectorizer.transform(batch_text)
        candidate_mask = np.asarray(candidate_x.getnnz(axis=1)).ravel() > 0
        scores = classifier.predict_proba(candidate_x[candidate_mask])[:, list(classifier.classes_).index(1)]
        if split == "validation":
            validation_scores["normal"].append(scores[y[candidate_mask] == 0])
            validation_scores["alert"].append(scores[y[candidate_mask] == 1])
            unscored["validation_candidate"] += int((~candidate_mask).sum())
        else:
            if threshold_result is None:
                raise RuntimeError("Nie wyznaczono progu na walidacji.")
            test_sample_overlap += sum(text in sample_texts for text in batch_text)
            old_x = old_vectorizer.transform(batch_text)
            old_mask = np.asarray(old_x.getnnz(axis=1)).ravel() > 0
            old_predictions = old_classifier.predict(old_x[old_mask])
            predictions = {
                "candidate": (candidate_mask, scores >= threshold_result["threshold"]),
                "baseline": (old_mask, old_predictions),
            }
            for name, (mask, predicted) in predictions.items():
                unscored[f"test_{name}"] += int((~mask).sum())
                for index, value in zip(np.flatnonzero(mask), predicted):
                    category = batch_categories[index]
                    actual = y[index]
                    value = int(value)
                    matrices[name][int(actual), value] += 1
                    category_results[name].setdefault(category, Counter())[
                        "alert" if value else "no_alert"
                    ] += 1
                    if name == "candidate" and actual:
                        overlap = "seen" if batch_text[index] in sample_texts else "unseen"
                        alert_overlap[overlap]["alert" if value else "no_alert"] += 1
        batch_text.clear()
        batch_categories.clear()

    final_index = 0
    with args.logs.open("rb") as stream:
        for index, raw in enumerate(stream, start=1):
            if index > args.test_end:
                break
            final_index = index
            digest.update(raw)
            if index <= args.train_end:
                continue
            if index == args.validation_end + 1:
                consume("validation")
                if not validation_scores["normal"] or not validation_scores["alert"]:
                    raise ValueError("Walidacja nie zawiera ocenionych wpisów obu klas.")
                threshold_result = choose_threshold(
                    np.concatenate(validation_scores["normal"]),
                    np.concatenate(validation_scores["alert"]),
                )
                print(f"Próg walidacyjny: {threshold_result['threshold']:.3f}", flush=True)
            split = "validation" if index <= args.validation_end else "test"
            row = parse_thunderbird_line(raw.decode("utf-8", errors="replace"))
            if row is None or row[0] is None:
                skipped[split] += 1
                continue
            category, epoch, text = row
            observe_epoch(split, epoch)
            split_counts[split][category] += 1
            batch_text.append(text)
            batch_categories.append(category)
            if len(batch_text) == BATCH_SIZE:
                consume(split)
    if final_index != args.test_end:
        raise ValueError(f"Plik zawiera tylko {final_index} wierszy; oczekiwano {args.test_end}.")
    consume("test")
    if threshold_result is None:
        raise ValueError("Nie wyznaczono progu walidacyjnego.")

    report = {
        "dataset": "Loghub 2.0 Thunderbird",
        "source_prefix_sha256": digest.hexdigest(),
        "software": {"python": platform.python_version(), "scikit_learn": sklearn.__version__,
                     "scipy": scipy.__version__, "numpy": np.__version__, "joblib": joblib.__version__},
        "seed": SEED,
        "split_lines_inclusive": {
            "train": [1, args.train_end], "validation": [args.train_end + 1, args.validation_end],
            "test": [args.validation_end + 1, args.test_end],
        },
        "epoch_min_max": epochs,
        "train_categories": dict(seen),
        "train_sample_categories": {key: len(value) for key, value in samples.items()},
        "train_unscored": int((~usable).sum()),
        "validation_categories": dict(split_counts["validation"]),
        "test_categories": dict(split_counts["test"]),
        "skipped_invalid_or_unlabeled": dict(skipped),
        "validation_unscored": int(unscored["validation_candidate"]),
        "validation_selection": threshold_result,
        "test_candidate": metrics(matrices["candidate"], int(unscored["test_candidate"]),
                                  category_results["candidate"]),
        "test_baseline": metrics(matrices["baseline"], int(unscored["test_baseline"]),
                                 category_results["baseline"]),
        "test_exact_message_overlap_with_training_sample": test_sample_overlap,
        "test_alerts_by_exact_training_sample_overlap": {
            key: dict(value) for key, value in alert_overlap.items()
        },
        "baseline_sha256": hashlib.sha256(args.baseline.read_bytes()).hexdigest(),
        "limitations": [
            "Podział po kolejnych wierszach jednego zbioru; nie jest to niezależny system.",
            "Liczebności kategorii w segmentach obejmujących test sprawdzono przed wyborem granic; wyniki testu nie służyły do wyboru modelu ani progu.",
            "Etykiety alertów Loghub nie potwierdzają awarii ani ataku. Rzadkie kategorie mają małe próby.",
            "Powtórzenia komunikatów i zdarzeń między częściami mogą zawyżać wynik; liczony jest tylko dokładny tekst z próbki treningowej.",
            "Nie można potwierdzić, czy stary model widział dane testowe. Porównanie jest orientacyjne.",
            "Próg maksymalizuje recall przy FPR <= 0,1% na walidacji; nie gwarantuje tego limitu na innych danych. Score nie jest skalibrowany.",
        ],
    }
    args.model.parent.mkdir(parents=True, exist_ok=True)
    args.metrics.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({
        "vectorizer": vectorizer, "classifier": classifier,
        "decision_threshold": threshold_result["threshold"],
        "metadata": {"dataset": "Loghub 2.0 Thunderbird", "train_end": args.train_end,
                     "validation_end": args.validation_end, "test_end": args.test_end,
                     "source_prefix_sha256": digest.hexdigest()},
    }, args.model, compress=3)
    args.metrics.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"validation": threshold_result, "test_candidate": report["test_candidate"],
                      "test_baseline": report["test_baseline"]}, ensure_ascii=False, indent=2), flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--logs", type=Path, required=True)
    parser.add_argument("--train-end", type=int, required=True)
    parser.add_argument("--validation-end", type=int, required=True)
    parser.add_argument("--test-end", type=int, required=True)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--metrics", type=Path, required=True)
    train(parser.parse_args())


if __name__ == "__main__":
    main()
