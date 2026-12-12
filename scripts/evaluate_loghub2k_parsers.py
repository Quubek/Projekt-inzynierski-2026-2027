#!/usr/bin/env python3
"""Evaluate project parsers using the supplied Loghub-2.0 benchmark."""

from __future__ import annotations

import argparse
import contextlib
import csv
import hashlib
import importlib
import io
import json
import re
import sys
import time
from itertools import zip_longest
from pathlib import Path
from typing import Callable

from log_analyzer.parsing.parser import BGL, HDFS, SSH, parse_bgl_logs, parse_logs


FORMATS = {"BGL": (BGL, "bgl"), "HDFS": (HDFS, "hdfs"), "OpenSSH": (SSH, "ssh")}
MASKS = re.compile(r"<(?:ADDR|BLOCK|IP|NUM|TARGETS)>")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def load_official_metrics(benchmark: Path) -> Callable:
    benchmark = benchmark.resolve()
    required = (
        benchmark / "logparser/utils/evaluator.py",
        benchmark / "evaluation/utils/PA_calculator.py",
        benchmark / "evaluation/utils/template_level_analysis.py",
    )
    if not all(path.is_file() for path in required):
        raise FileNotFoundError(f"Brakuje oficjalnego kodu ewaluacji w {benchmark}.")
    sys.path.insert(0, str(benchmark))
    try:
        import pandas as pd

        grouping = importlib.import_module("logparser.utils.evaluator")
        parsing = importlib.import_module("evaluation.utils.PA_calculator")
        templates = importlib.import_module("evaluation.utils.template_level_analysis")
    except ImportError as error:
        raise ImportError(
            "Brakuje zależności lokalnego benchmarku Loghub; zobacz jego requirements.txt."
        ) from error

    def score(reference: list[str], predicted: list[str], messages: list[str]) -> dict:
        truth = pd.DataFrame({"EventTemplate": reference, "Content": messages})
        actual = pd.DataFrame({"EventTemplate": predicted, "Content": messages})
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            ga, fga = grouping.evaluate(truth, actual)
            pa = parsing.calculate_parsing_accuracy(truth, actual)
            pred_count, ref_count, fta, pta, rta = templates.evaluate_template_level(
                "project", truth, actual
            )
        return {
            "grouping_accuracy": float(ga), "grouping_f1": float(fga),
            "parsing_accuracy_exact_text": float(pa),
            "template_precision": float(pta), "template_recall": float(rta),
            "template_f1": float(fta), "predicted_templates": int(pred_count),
            "reference_templates": int(ref_count),
        }

    return score


def evaluate_dataset(root: Path, dataset: str, reference_kind: str, score: Callable) -> dict:
    pattern, log_format = FORMATS[dataset]
    directory = root / dataset
    log_path = directory / f"{dataset}_2k.log"
    suffix = "_structured_corrected.csv" if reference_kind == "corrected" else "_structured.csv"
    reference_path = directory / f"{dataset}_2k.log{suffix}"
    lines: list[str] = []
    references: list[str] = []
    invalid = 0
    mismatches = 0
    missing_templates = 0
    with log_path.open(encoding="utf-8", newline="") as source, reference_path.open(
        encoding="utf-8", newline=""
    ) as annotations:
        reader = csv.DictReader(annotations)
        if not {"LineId", "Content", "EventTemplate"} <= set(reader.fieldnames or []):
            raise ValueError(f"{dataset}: brak wymaganych kolumn adnotacji.")
        for line_id, (raw, annotation) in enumerate(zip_longest(source, reader), start=1):
            if raw is None or annotation is None or int(annotation["LineId"]) != line_id:
                raise ValueError(f"{dataset}: niezgodność numeracji lub liczby wierszy przy {line_id}.")
            raw = raw.rstrip("\r\n")
            match = pattern.fullmatch(raw)
            if match is None:
                invalid += 1
            elif " ".join(match["message"].split()) != " ".join(annotation["Content"].split()):
                mismatches += 1
            elif not annotation["EventTemplate"]:
                missing_templates += 1
            else:
                lines.append(raw)
                references.append(annotation["EventTemplate"])
    if not lines:
        raise ValueError(f"{dataset}: brak prawidłowych danych do oceny.")
    started = time.perf_counter()
    if log_format == "bgl":
        events, rejected = parse_bgl_logs(lines, "benchmark")
        if rejected:
            raise ValueError("Parser BGL odrzucił wcześniej sprawdzony wpis.")
    else:
        events = parse_logs(lines, log_format, "benchmark")
    parse_seconds = time.perf_counter() - started
    predictions = [MASKS.sub("<*>", event.template) for event in events]
    metrics = score(references, predictions, [event.message for event in events])
    return {
        "dataset": dataset, "reference": reference_kind,
        "raw_sha256": _sha256(log_path), "annotation_sha256": _sha256(reference_path),
        "input_lines": len(lines) + invalid + mismatches + missing_templates,
        "evaluated_lines": len(lines), "invalid_lines": invalid,
        "content_mismatches": mismatches, "missing_templates": missing_templates,
        "parse_seconds": round(parse_seconds, 3), "metrics": metrics,
        "limitations": [
            "Jeden batch na zbiór 2k; identyfikatory i szablony są lokalne dla tej paczki.",
            "Maski ADDR, BLOCK, IP, NUM i TARGETS zamieniono na <*> wyłącznie do porównania tekstu.",
            "Ewentualne odrzucone wiersze nie wchodzą do metryk; pełne porównanie wymaga tego samego wejścia.",
            "Wynik dotyczy parsowania, nie wykrywania anomalii. 2k nie jest niezależnym nowym systemem.",
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--loghub-root", type=Path, required=True)
    parser.add_argument("--dataset", choices=[*FORMATS, "all"], default="all")
    parser.add_argument("--reference", choices=("corrected", "original"), default="corrected")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.output and args.output.exists():
        raise FileExistsError(f"Nie nadpisuję istniejącego wyniku: {args.output}")
    score = load_official_metrics(args.loghub_root / "benchmark")
    names = list(FORMATS) if args.dataset == "all" else [args.dataset]
    result = {
        "benchmark": "Loghub-2.0 2k",
        "benchmark_source": "https://github.com/logpai/loghub-2.0",
        "datasets": [
            evaluate_dataset(args.loghub_root / "2k_dataset", name, args.reference, score)
            for name in names
        ],
    }
    text = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x", encoding="utf-8") as stream:
            stream.write(text)
    print(text, end="")


if __name__ == "__main__":
    main()
