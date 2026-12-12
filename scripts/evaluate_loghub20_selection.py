#!/usr/bin/env python3
"""Measure model suggestions on spaced windows of the full Loghub 2.0 datasets."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
from collections import Counter
from pathlib import Path

from log_analyzer.detection.model_selection import detect_model


EXPECTED_MODELS = {
    "Apache": "apache_outlier",
    "BGL": "bgl_alert",
    "HDFS": "hdfs_v1_count_logreg",
    "HPC": "hpc_outlier",
    "Hadoop": "hadoop_application",
    "HealthApp": "healthapp_outlier",
    "Linux": "linux_outlier",
    "Mac": "mac_outlier",
    "OpenSSH": "ssh_outlier",
    "OpenStack": "openstack_line",
    "Proxifier": "proxifier_outlier",
    "Spark": "spark_outlier",
    "Thunderbird": "thunderbird_outlier",
    "Zookeeper": "zookeeper_outlier",
}
WINDOWS = 50
WINDOW_SIZE = 100


def evaluate_dataset(root: Path, dataset: str, expected: str) -> dict:
    directory = root / dataset
    templates_path = directory / f"{dataset}_full.log_templates.csv"
    with templates_path.open(encoding="utf-8", newline="") as stream:
        total = sum(int(row["Occurrences"]) for row in csv.DictReader(stream))
    if total < WINDOWS * WINDOW_SIZE:
        raise ValueError(f"{dataset}: zbiór jest za mały dla wybranego próbkowania.")
    starts = [1 + (2 * index + 1) * (total - WINDOW_SIZE) // (2 * WINDOWS)
              for index in range(WINDOWS)]
    samples: list[list[str]] = [[] for _ in starts]
    source_path = directory / f"{dataset}_full.log"
    digest = hashlib.sha256()
    pointer = 0
    blank = 0
    count = 0
    with source_path.open("rb") as stream:
        for count, raw in enumerate(stream, start=1):
            digest.update(raw)
            while pointer < WINDOWS and count >= starts[pointer] + WINDOW_SIZE:
                pointer += 1
            if pointer < WINDOWS and count >= starts[pointer]:
                line = raw.decode("utf-8").strip()
                if line:
                    samples[pointer].append(line)
                else:
                    blank += 1
    if count != total:
        raise ValueError(f"{dataset}: {count} wierszy danych, ale {total} w tabeli szablonów.")
    if any(not sample for sample in samples):
        raise ValueError(f"{dataset}: pusta próbka po odrzuceniu pustych wierszy.")
    suggestions = Counter(
        detect_model(sample)["model_id"] or "unrecognized" for sample in samples
    )
    return {
        "dataset": dataset,
        "source_sha256": digest.hexdigest(),
        "templates_sha256": hashlib.sha256(templates_path.read_bytes()).hexdigest(),
        "source_lines": count,
        "window_starts": starts,
        "window_size": WINDOW_SIZE,
        "blank_lines": blank,
        "expected_model": expected,
        "suggestions": dict(sorted(suggestions.items())),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.output and args.output.exists():
        raise FileExistsError(f"Nie nadpisuję istniejącego wyniku: {args.output}")
    result = {
        "source": "https://github.com/logpai/loghub-2.0",
        "sampling": "50 równomiernych, rozłącznych okien po 100 linii na zbiór.",
        "limitations": [
            "Zgodność sugestii ze źródłem nie mierzy wykrywania anomalii ani poprawności jednostki analizy.",
            "Dane wykorzystano wcześniej w projekcie; nie są niezależnym testem.",
            "Okna nie są losowe ani reprezentatywne dla wszystkich możliwych okresów lub systemów.",
        ],
        "datasets": [evaluate_dataset(args.data_dir, name, model)
                     for name, model in EXPECTED_MODELS.items()],
    }
    text = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x", encoding="utf-8") as stream:
            stream.write(text)
    print(text, end="")


if __name__ == "__main__":
    main()
