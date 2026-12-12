#!/usr/bin/env python3
"""Evaluate BGL alert detection on disjoint Loghub 2.0 templates."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
from collections import Counter
from itertools import zip_longest
from pathlib import Path

import joblib
import numpy as np
from sklearn.base import clone
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_curve

from log_analyzer.detection.model_inference import _predict_lines
from log_analyzer.detection.model_registry import get_model_spec
from log_analyzer.detection.text_rules import _rule_ids
from log_analyzer.parsing.parser import BGL


SEED = 20261212
NORMAL_LIMIT = 50_000
ALERT_LIMIT = 5_000
BATCH_SIZE = 10_000


def template_split(template: str, seed: int = SEED, validation: bool = False) -> str:
    digest = hashlib.sha256(f"{seed}:{template}".encode("utf-8")).digest()
    bucket = int.from_bytes(digest[:8], "big") % 5
    return "test" if bucket == 0 else "validation" if validation and bucket == 1 else "train"


def validation_threshold(labels: np.ndarray, probabilities: np.ndarray, max_fpr: float = 0.05) -> float:
    if set(np.unique(labels)) != {0, 1}:
        raise ValueError("Walidacja musi zawierać ocenione wpisy obu klas.")
    fpr, recall, thresholds = roc_curve(labels, probabilities, drop_intermediate=False)
    eligible = np.flatnonzero(fpr <= max_fpr)
    index = eligible[np.argmax(recall[eligible])]
    threshold = float(thresholds[index])
    return threshold if np.isfinite(threshold) else float(np.nextafter(1.0, 2.0))


def model_text(raw: str) -> tuple[str, str] | None:
    fields = raw.strip().split(maxsplit=6)
    if len(fields) < 7 or not BGL.fullmatch(raw.strip()):
        return None
    return fields[0], fields[6]


def rows(logs: Path, structured: Path, counters: Counter, raw_hash=None):
    with logs.open("rb") as source, structured.open(encoding="utf-8", newline="") as annotations:
        reader = csv.DictReader(annotations)
        if not {"LineId", "Content", "EventId", "EventTemplate"} <= set(reader.fieldnames or []):
            raise ValueError("Brakuje wymaganych kolumn adnotacji BGL.")
        for line_id, (raw_bytes, reference) in enumerate(zip_longest(source, reader), start=1):
            if raw_bytes is None or reference is None or int(reference["LineId"]) != line_id:
                raise ValueError(f"Niezgodna numeracja surowych danych i adnotacji przy wierszu {line_id}.")
            if raw_hash is not None:
                raw_hash.update(raw_bytes)
            raw = raw_bytes.decode("utf-8", errors="strict").rstrip("\r\n")
            parsed = model_text(raw)
            match = BGL.fullmatch(raw)
            if parsed is None or match is None:
                counters["invalid_format"] += 1
                continue
            if " ".join(match["message"].split()) != " ".join(reference["Content"].split()):
                counters["content_mismatch"] += 1
                continue
            template = reference["EventTemplate"]
            if not template or not reference["EventId"]:
                counters["missing_template"] += 1
                continue
            category, text = parsed
            yield template, category, text, raw


def scores(matrix: np.ndarray, unscored: int) -> dict:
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


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def evaluate(logs: Path, structured: Path, baseline_path: Path, algorithm: str = "logreg",
             seed: int = SEED, validate_threshold: bool = False) -> dict:
    if algorithm not in {"logreg", "sgd"}:
        raise ValueError(f"Nieznana metoda treningu: {algorithm}")
    baseline = joblib.load(baseline_path)
    vectorizer = HashingVectorizer(
        n_features=2**20, alternate_sign=False, norm="l2", ngram_range=(1, 2),
        lowercase=True, strip_accents="unicode", token_pattern=r"(?u)\b\w+\b",
    )
    rng = random.Random(seed)
    samples: dict[str, list[str]] = {}
    splits = ("train", "validation", "test") if validate_threshold else ("train", "test")
    seen: dict[str, Counter] = {split: Counter() for split in splits}
    groups: dict[str, set[str]] = {split: set() for split in splits}
    excluded = Counter()
    raw_hash = hashlib.sha256()
    print("Odczyt danych i próbkowanie szablonów treningowych...", flush=True)
    for template, category, text, _ in rows(logs, structured, excluded, raw_hash):
        split = template_split(template, seed, validate_threshold)
        groups[split].add(template)
        seen[split][category] += 1
        if split != "train":
            continue
        limit = NORMAL_LIMIT if category == "-" else ALERT_LIMIT
        bucket = samples.setdefault(category, [])
        if len(bucket) < limit:
            bucket.append(text)
        else:
            chosen = rng.randrange(seen["train"][category])
            if chosen < limit:
                bucket[chosen] = text
    if any(groups[left] & groups[right] for index, left in enumerate(splits) for right in splits[index + 1:]):
        raise ValueError("Szablon występuje w treningu i teście.")
    if not samples.get("-") or not any(key != "-" and value for key, value in samples.items()):
        raise ValueError("Trening nie zawiera obu klas.")
    examples = [(text, int(category != "-")) for category, values in samples.items() for text in values]
    rng.shuffle(examples)
    texts = [text for text, _ in examples]
    y = np.asarray([target for _, target in examples], dtype=np.int8)
    features = vectorizer.transform(texts)
    mask = np.asarray(features.getnnz(axis=1)).ravel() > 0
    if len(np.unique(y[mask])) != 2:
        raise ValueError("Po odrzuceniu pustych wektorów trening nie zawiera obu klas.")
    if algorithm == "sgd":
        model = clone(baseline["classifier"]).set_params(class_weight="balanced")
    else:
        model = LogisticRegression(class_weight="balanced", max_iter=500, solver="liblinear", random_state=seed)
    model.fit(features[mask], y[mask])
    print(f"Wytrenowano na {int(mask.sum())} wpisach; trwa ocena nieznanych szablonów...", flush=True)

    matrices = {key: np.zeros((2, 2), dtype=np.int64) for key in ("grouped_model", "existing_model", "rules")}
    if validate_threshold:
        matrices["validation_threshold_model"] = np.zeros((2, 2), dtype=np.int64)
        val_labels: list[int] = []
        val_scores: list[float] = []
        val_unscored = 0
        val_excluded = Counter()
        val_text: list[str] = []
        val_categories: list[str] = []

        def consume_validation() -> None:
            nonlocal val_unscored
            if not val_text:
                return
            val_x = vectorizer.transform(val_text)
            val_mask = np.asarray(val_x.getnnz(axis=1)).ravel() > 0
            val_unscored += int((~val_mask).sum())
            val_labels.extend(int(val_categories[i] != "-") for i in np.flatnonzero(val_mask))
            if val_mask.any():
                val_scores.extend(model.predict_proba(val_x[val_mask])[:, list(model.classes_).index(1)].tolist())
            val_text.clear()
            val_categories.clear()

        for template, category, text, _ in rows(logs, structured, val_excluded):
            if template_split(template, seed, True) == "validation":
                val_text.append(text)
                val_categories.append(category)
                if len(val_text) == BATCH_SIZE:
                    consume_validation()
        consume_validation()
        if excluded != val_excluded:
            raise ValueError("Wynik kontroli danych zmienił się pomiędzy przebiegami.")
        threshold = validation_threshold(np.asarray(val_labels), np.asarray(val_scores))
        val_y = np.asarray(val_labels, dtype=np.int8)
        val_predictions = np.asarray(val_scores) >= threshold
        val_matrix = np.zeros((2, 2), dtype=np.int64)
        np.add.at(val_matrix, (val_y, val_predictions.astype(np.int8)), 1)
        validation_info = {
            "max_fpr": 0.05, "threshold": threshold, "scored": len(val_labels),
            **scores(val_matrix, val_unscored),
        }
        print(f"Próg z walidacji: {threshold:.6g}; trwa ocena grup testowych...", flush=True)
    unscored = Counter()
    category_results: dict[str, dict[str, Counter]] = {key: {} for key in matrices}
    batch_text: list[str] = []
    batch_labels: list[str] = []
    adapter_examples: list[str] = []

    def consume() -> None:
        if not batch_text:
            return
        labels = np.asarray([int(label != "-") for label in batch_labels], dtype=np.int8)
        candidate_x = vectorizer.transform(batch_text)
        candidate_mask = np.asarray(candidate_x.getnnz(axis=1)).ravel() > 0
        existing_x = baseline["vectorizer"].transform(batch_text)
        existing_mask = np.asarray(existing_x.getnnz(axis=1)).ravel() > 0
        predictions = {
            "grouped_model": (candidate_mask, model.predict(candidate_x[candidate_mask]) if candidate_mask.any() else []),
            "existing_model": (existing_mask, baseline["classifier"].predict(existing_x[existing_mask]) if existing_mask.any() else []),
            "rules": (np.ones(len(labels), dtype=bool),
                      np.asarray([bool(_rule_ids("BGL", text)) for text in batch_text], dtype=np.int8)),
        }
        if validate_threshold:
            predictions["validation_threshold_model"] = (
                candidate_mask,
                model.predict_proba(candidate_x[candidate_mask])[:, list(model.classes_).index(1)] >= threshold
                if candidate_mask.any() else [],
            )
        for name, (scored, predicted) in predictions.items():
            unscored[name] += int((~scored).sum())
            for index, prediction in zip(np.flatnonzero(scored), predicted):
                actual, value = int(labels[index]), int(prediction)
                matrices[name][actual, value] += 1
                category_results[name].setdefault(batch_labels[index], Counter())[
                    "alert" if value else "no_alert"
                ] += 1
        batch_text.clear()
        batch_labels.clear()

    second_excluded = Counter()
    for template, category, text, raw in rows(logs, structured, second_excluded):
        if template_split(template, seed, validate_threshold) != "test":
            continue
        if len(adapter_examples) < 20:
            adapter_examples.append(raw)
        batch_text.append(text)
        batch_labels.append(category)
        if len(batch_text) == BATCH_SIZE:
            consume()
    consume()
    if excluded != second_excluded:
        raise ValueError("Wynik kontroli danych zmienił się pomiędzy przebiegami.")
    response = _predict_lines(get_model_spec("bgl_alert"), baseline, adapter_examples)
    actual = [item.label == "alert" for item in response.predictions]
    expected_x = baseline["vectorizer"].transform([model_text(raw)[1] for raw in adapter_examples])
    expected = baseline["classifier"].predict(expected_x)
    if len(actual) != len(expected) or not np.array_equal(actual, expected):
        raise ValueError("Predykcje zbiorcze różnią się od adaptera BGL aplikacji.")

    return {
        "dataset": "Loghub 2.0 BGL",
        "grouped_training_algorithm": algorithm,
        "grouped_model_parameters": str(model),
        "source_sha256": raw_hash.hexdigest(),
        "structured_sha256": sha256_file(structured),
        "baseline_sha256": sha256_file(baseline_path),
        "split": ("sha256(seed + EventTemplate) mod 5: 0 test, 1 walidacja, pozostałe trening"
                  if validate_threshold else
                  "sha256(seed + EventTemplate) mod 5: 0 test, pozostałe trening; bez etykiet w podziale"),
        "seed": seed,
        "validation_threshold": validation_info if validate_threshold else None,
        "group_counts": {key: len(value) for key, value in groups.items()},
        "overlapping_templates": len(set().union(
            *(groups[left] & groups[right] for index, left in enumerate(splits) for right in splits[index + 1:])
        )),
        "categories": {key: dict(value) for key, value in seen.items()},
        "train_sample_categories": {key: len(value) for key, value in samples.items()},
        "train_unscored": int((~mask).sum()),
        "excluded": dict(excluded),
        "results": {key: {**scores(matrices[key], int(unscored[key])),
                          "by_category": {category: dict(value) for category, value in categories.items()}}
                    for key, categories in category_results.items()},
        "adapter_check": len(actual),
        "limitations": [
            "Nowy model to procedura treningowa wyłącznie na szablonach treningowych, nie zapisany model aplikacji.",
            "Stary model mógł być trenowany na szablonach testowych; jego porównanie jest orientacyjne.",
            "Podział po dokładnych szablonach nie wyklucza podobnych wzorców ani wspólnych incydentów.",
            "Szablony Loghub 2.0 opracowano na całym zbiorze; nie jest to niezależny system ani nieoglądany wcześniej zbiór.",
            "Etykiety oznaczają alerty zbioru, a nie potwierdzone ataki; regułę oceniono bez kolumny etykiety.",
            "Model i reguły mają różne przeznaczenie; progi i reguła nie były dostrajane do testu.",
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--logs", type=Path, required=True)
    parser.add_argument("--structured", type=Path, required=True)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--algorithm", choices=("logreg", "sgd"), default="logreg")
    parser.add_argument("--seed", type=int, default=SEED)
    parser.add_argument("--validate-threshold", action="store_true")
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(f"Nie nadpisuję istniejącego wyniku: {args.output}")
    result = evaluate(args.logs, args.structured, args.baseline, args.algorithm, args.seed, args.validate_threshold)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"group_counts": result["group_counts"], "excluded": result["excluded"],
                      "results": result["results"]}, ensure_ascii=False, indent=2), flush=True)


if __name__ == "__main__":
    main()
