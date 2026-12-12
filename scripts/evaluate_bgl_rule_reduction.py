#!/usr/bin/env python3
"""Compare BGL text rules before and after excluding interrupt statistics."""

import argparse
import csv
import hashlib
import json
import re
from collections import Counter
from itertools import zip_longest
from pathlib import Path

import numpy as np

from evaluate_bgl_unseen_templates import scores, sha256_file, template_split
from log_analyzer.parsing.parser import BGL


SEED = 20261217
# Snapshot of the v5 BGL generic rule, retained for reproducible comparisons.
V5_ERROR_HINT = re.compile(r"\b(?:error|fatal|exception|fail|failed|failure|critical|denied)\b", re.I)
V5_NO_ERRORS = re.compile(r"\bno\s+(?:errors?|failures?)\s+(?:detected|found)\b", re.I)
V6_ZERO_INTERRUPTS = re.compile(
    r"\b\d+ total interrupts\.\s+0+ critical input interrupts\.\s+"
    r"0+ microseconds total spent on critical input interrupts,\s+"
    r"0+ microseconds max time in a critical input interrupt\.",
    re.I,
)


def evaluate(logs: Path, structured: Path, training_metrics: Path) -> dict:
    training = json.loads(training_metrics.read_text(encoding="utf-8"))
    if training["skipped_invalid_lines"]:
        raise ValueError("Eksperyment wymaga treningu bez pominiętych linii.")
    splits = ("template_development", "template_holdout", "temporal_development", "temporal_holdout")
    matrices = {split: {name: np.zeros((2, 2), dtype=np.int64) for name in ("before", "candidate")}
                for split in splits}
    templates = {split: set() for split in splits}
    changes = {split: Counter() for split in splits}
    excluded = Counter()
    digest = hashlib.sha256()
    total = 0
    with logs.open("rb") as source, structured.open(encoding="utf-8", newline="") as annotation:
        reader = csv.DictReader(annotation)
        if not {"LineId", "Content", "EventId", "EventTemplate"} <= set(reader.fieldnames or []):
            raise ValueError("Brakuje wymaganych kolumn adnotacji BGL.")
        for total, (raw_bytes, reference) in enumerate(zip_longest(source, reader), 1):
            if raw_bytes is None or reference is None or int(reference["LineId"]) != total:
                raise ValueError(f"Niezgodność liczby lub numeracji wierszy przy {total}.")
            digest.update(raw_bytes)
            raw = raw_bytes.decode("utf-8").strip()
            match = BGL.fullmatch(raw)
            if not match:
                excluded["invalid_format"] += 1
                continue
            if " ".join(match["message"].split()) != " ".join(reference["Content"].split()):
                excluded["content_mismatch"] += 1
                continue
            template = reference["EventTemplate"]
            if not template or not reference["EventId"]:
                excluded["missing_template"] += 1
                continue
            fields = raw.split(maxsplit=6)
            label, text = fields[0], fields[6]
            actual = int(label != "-")
            before = int(bool(V5_ERROR_HINT.search(V5_NO_ERRORS.sub("", text))))
            candidate = int(bool(V5_ERROR_HINT.search(V5_NO_ERRORS.sub("", V6_ZERO_INTERRUPTS.sub("", text)))))
            if candidate > before:
                raise ValueError("Kandydat nie powinien dodawać wskazań.")
            partitions = (
                "template_holdout" if template_split(template, SEED) == "test" else "template_development",
                "temporal_development" if total <= training["n_train"] else "temporal_holdout",
            )
            for split in partitions:
                templates[split].add(template)
                matrices[split]["before"][actual, before] += 1
                matrices[split]["candidate"][actual, candidate] += 1
                if before != candidate:
                    changes[split][label] += 1
    if total != training["n_total"] or digest.hexdigest() != training["source_sha256"]:
        raise ValueError("Dane wejściowe nie zgadzają się z metrykami treningu.")
    overlap = templates["template_development"] & templates["template_holdout"]
    if overlap:
        raise ValueError("Szablony części rozwojowej i testowej nakładają się.")
    return {
        "source_sha256": digest.hexdigest(), "structured_sha256": sha256_file(structured),
        "training_metrics_sha256": sha256_file(training_metrics),
        "source_lines": total, "temporal_boundary": training["n_train"], "template_hash_seed": SEED,
        "excluded": dict(excluded), "overlapping_template_split_count": len(overlap),
        "overlapping_temporal_template_count": len(templates["temporal_development"] & templates["temporal_holdout"]),
        "splits": {
            split: {
                "template_count": len(templates[split]),
                "before": scores(matrices[split]["before"], 0),
                "candidate": scores(matrices[split]["candidate"], 0),
                "removed_signals_by_category": dict(changes[split]),
            } for split in splits
        },
        "limitations": [
            "Dane i szablony były wcześniej badane; ten test nie jest ślepy ani z innego systemu.",
            "Podział według dokładnego tekstu szablonu nie wyklucza podobnych wzorców i wspólnych incydentów.",
            "Kandydata wybrano na podstawie części rozwojowej szablonów, która obejmuje również późniejsze linie podziału czasowego; nie jest to dla niego niezależny test.",
            "Podział czasowy może zawierać te same szablony po obu stronach.",
            "Etykieta logu nie potwierdza ani nie wyklucza faktycznej awarii.",
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--logs", type=Path, required=True)
    parser.add_argument("--structured", type=Path, required=True)
    parser.add_argument("--training-metrics", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(f"Nie nadpisuję istniejącego wyniku: {args.output}")
    result = evaluate(args.logs, args.structured, args.training_metrics)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2, ensure_ascii=False)
        stream.write("\n")


if __name__ == "__main__":
    main()
