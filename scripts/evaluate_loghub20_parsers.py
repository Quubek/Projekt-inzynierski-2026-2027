#!/usr/bin/env python3
"""Compare batch-local parser clusters with Loghub 2.0 template annotations."""

import argparse
import csv
import json
import random
from collections import Counter, defaultdict
from pathlib import Path

from log_analyzer.detection.model_inference import _event_id
from log_analyzer.parsing.parser import BGL, HDFS, SSH, parse_bgl_logs, parse_logs


WINDOWS = 20
WINDOW_SIZE = 500
FORMATS = {"HDFS": (HDFS, "hdfs"), "OpenSSH": (SSH, "ssh"), "BGL": (BGL, "bgl")}


def evaluate_window(events, reference_ids):
    if len(events) != len(reference_ids):
        raise ValueError("Liczba zdarzeń i etykiet nie jest zgodna.")
    reference = Counter(reference_ids)
    predicted = Counter(event.template_id for event in events)
    pairs = Counter((ref, event.template_id) for ref, event in zip(reference_ids, events))

    def pair_count(n):
        return n * (n - 1) // 2

    return {
        "n": len(events),
        "exact_lines": sum(count for (ref, pred), count in pairs.items()
                           if count == reference[ref] == predicted[pred]),
        "matching_pairs": sum(pair_count(count) for count in pairs.values()),
        "predicted_pairs": sum(pair_count(count) for count in predicted.values()),
        "reference_pairs": sum(pair_count(count) for count in reference.values()),
    }


def evaluate_dataset(root: Path, dataset: str) -> dict:
    directory = root / dataset
    pattern, log_format = FORMATS[dataset]
    with (directory / f"{dataset}_full.log_templates.csv").open(newline="", encoding="utf-8") as stream:
        total = sum(int(row["Occurrences"]) for row in csv.DictReader(stream))
    if total < WINDOWS * WINDOW_SIZE:
        raise ValueError(f"{dataset}: zbiór jest za mały dla wybranego próbkowania.")
    starts = [1 + (2 * index + 1) * (total - WINDOW_SIZE) // (2 * WINDOWS)
              for index in range(WINDOWS)]
    references = [[] for _ in starts]
    pointer = 0
    with (directory / f"{dataset}_full.log_structured.csv").open(newline="", encoding="utf-8") as stream:
        for row in csv.DictReader(stream):
            line_id = int(row["LineId"])
            while pointer < WINDOWS and line_id >= starts[pointer] + WINDOW_SIZE:
                pointer += 1
            if pointer == WINDOWS:
                break
            if line_id >= starts[pointer]:
                references[pointer].append((line_id, row["Content"], row["EventId"]))
    source_lines = {}
    wanted = {line_id for window in references for line_id, _, _ in window}
    with (directory / f"{dataset}_full.log").open(encoding="utf-8") as stream:
        for line_id, line in enumerate(stream, start=1):
            if line_id in wanted:
                source_lines[line_id] = line.rstrip("\r\n")
            if line_id >= starts[-1] + WINDOW_SIZE - 1:
                break
    totals = Counter()
    details = []
    for window in references:
        lines, ids = [], []
        mismatches = invalid = 0
        for line_id, content, event_id in window:
            raw = source_lines.get(line_id)
            match = pattern.fullmatch(raw) if raw is not None else None
            if match is None:
                invalid += 1
                continue
            if " ".join(match["message"].split()) != " ".join(content.split()):
                mismatches += 1
                continue
            lines.append(raw)
            ids.append(event_id)
        if log_format == "bgl":
            events, invalid_bgl = parse_bgl_logs(lines, "benchmark")
            if invalid_bgl:
                raise ValueError("Parser BGL nie zaakceptował wcześniej zweryfikowanego nagłówka.")
        else:
            events = parse_logs(lines, log_format, "benchmark")
        window_result = evaluate_window(events, ids)
        window_result.update({"invalid": invalid, "content_mismatches": mismatches})
        if dataset == "HDFS":
            window_result["unknown_model_templates"] = sum(_event_id(event.message) is None for event in events)
        details.append(window_result)
        totals.update(window_result)
    expected = WINDOWS * WINDOW_SIZE
    if sum(map(len, references)) != expected:
        raise ValueError(f"{dataset}: oczekiwano {expected} adnotacji w wybranych oknach.")
    n = totals["n"]
    return {
        "dataset": dataset, "source_lines": total, "window_starts": starts,
        "window_size": WINDOW_SIZE, "evaluated_lines": n,
        "invalid_lines": totals["invalid"], "content_mismatches": totals["content_mismatches"],
        "exact_group_line_fraction": totals["exact_lines"] / n if n else None,
        "pair_precision": totals["matching_pairs"] / totals["predicted_pairs"] if totals["predicted_pairs"] else None,
        "pair_recall": totals["matching_pairs"] / totals["reference_pairs"] if totals["reference_pairs"] else None,
        "unknown_model_templates": totals["unknown_model_templates"] if dataset == "HDFS" else None,
        "windows": details,
    }


def evaluate_templates(root: Path, dataset: str) -> dict:
    directory = root / dataset
    pattern, log_format = FORMATS[dataset]
    rng = random.Random(20261213)
    counts = Counter()
    reservoirs = defaultdict(list)
    with (directory / f"{dataset}_full.log_structured.csv").open(newline="", encoding="utf-8") as stream:
        for row in csv.DictReader(stream):
            event_id = row["EventId"]
            counts[event_id] += 1
            sample = reservoirs[event_id]
            entry = (int(row["LineId"]), row["Content"], event_id)
            if len(sample) < 8:
                sample.append(entry)
            elif (index := rng.randrange(counts[event_id])) < 8:
                sample[index] = entry
    reference = sorted(entry for items in reservoirs.values() for entry in items)
    wanted = {line_id for line_id, _, _ in reference}
    source_lines = {}
    with (directory / f"{dataset}_full.log").open(encoding="utf-8") as stream:
        for line_id, line in enumerate(stream, start=1):
            if line_id in wanted:
                source_lines[line_id] = line.rstrip("\r\n")
            if line_id >= reference[-1][0]:
                break
    lines, ids = [], []
    invalid = mismatches = 0
    for line_id, content, event_id in reference:
        raw = source_lines.get(line_id)
        match = pattern.fullmatch(raw) if raw is not None else None
        if match is None:
            invalid += 1
        elif " ".join(match["message"].split()) != " ".join(content.split()):
            mismatches += 1
        else:
            lines.append(raw)
            ids.append(event_id)
    if log_format == "bgl":
        events, invalid_bgl = parse_bgl_logs(lines, "benchmark")
        if invalid_bgl:
            raise ValueError("Parser BGL nie zaakceptował wcześniej zweryfikowanego nagłówka.")
    else:
        events = parse_logs(lines, log_format, "benchmark")
    result = evaluate_window(events, ids)
    return {
        "dataset": dataset, "sampling": "do 8 linii na szablon; reservoir seed 20261213",
        "reference_templates": len(reservoirs), "sampled_lines": len(reference),
        "invalid_lines": invalid, "content_mismatches": mismatches,
        "evaluated_lines": result["n"],
        "exact_group_line_fraction": result["exact_lines"] / result["n"] if result["n"] else None,
        "pair_precision": result["matching_pairs"] / result["predicted_pairs"] if result["predicted_pairs"] else None,
        "pair_recall": result["matching_pairs"] / result["reference_pairs"] if result["reference_pairs"] else None,
        "unknown_model_templates": sum(_event_id(event.message) is None for event in events) if dataset == "HDFS" else None,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, required=True)
    parser.add_argument("--dataset", choices=[*FORMATS, "all"], default="all")
    parser.add_argument("--sampling", choices=["windows", "templates"], default="windows")
    args = parser.parse_args()
    names = list(FORMATS) if args.dataset == "all" else [args.dataset]
    evaluate = evaluate_dataset if args.sampling == "windows" else evaluate_templates
    print(json.dumps([evaluate(args.data_dir, name) for name in names], indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
