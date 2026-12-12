#!/usr/bin/env python3
"""Evaluate model selection and BGL alert predictions on local Loghub samples."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

from log_analyzer.contracts import ModelPredictionRequest
from log_analyzer.detection.model_inference import predict_with_model
from log_analyzer.detection.model_registry import get_available_model
from log_analyzer.detection.model_selection import detect_model


EXPECTED_MODELS = {
    "Android": "android_v1_outlier",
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
    "Windows": "windows_outlier",
    "Zookeeper": "zookeeper_outlier",
}


def bgl_alert_metrics(lines: list[str]) -> dict:
    labels = [line.split(maxsplit=1)[0] != "-" for line in lines]
    _, model_path = get_available_model("bgl_alert")
    result = predict_with_model(ModelPredictionRequest(model_id="bgl_alert", logs=lines))
    counts = Counter()
    seen: set[int] = set()
    for prediction in result.predictions:
        prefix, separator, number = prediction.item_id.partition(" ")
        if prefix != "linia" or not separator or not number.isdigit():
            raise ValueError(f"Nieoczekiwany identyfikator predykcji: {prediction.item_id}")
        index = int(number) - 1
        if index < 0 or index >= len(lines) or index in seen:
            raise ValueError(f"Niepoprawny lub powtórzony numer predykcji: {prediction.item_id}")
        if prediction.label not in {"alert", "no_alert"}:
            raise ValueError(f"Nieoczekiwana etykieta predykcji: {prediction.label}")
        seen.add(index)
        actual = labels[index]
        predicted = prediction.label == "alert"
        counts[("tp" if predicted else "fn") if actual else ("fp" if predicted else "tn")] += 1
    missed = [label for index, label in enumerate(labels) if index not in seen]
    return {
        "model_id": result.model_id,
        "model_sha256": hashlib.sha256(model_path.read_bytes()).hexdigest(),
        "total": len(lines),
        "scored": len(seen),
        "unscored_alerts": sum(missed),
        "unscored_non_alerts": len(missed) - sum(missed),
        "tp": counts["tp"], "fn": counts["fn"], "fp": counts["fp"], "tn": counts["tn"],
    }


def evaluate(root: Path, loghub2_samples: Path | None = None) -> dict:
    if loghub2_samples is not None and not loghub2_samples.is_dir():
        raise FileNotFoundError(f"Brakuje katalogu próbek Loghub 2.0: {loghub2_samples}")
    datasets = []
    bgl_lines = None
    for name, expected in EXPECTED_MODELS.items():
        path = root / name / f"{name}_2k.log"
        data = path.read_bytes()
        lines = data.decode("utf-8").splitlines()
        if not lines or any(not line.strip() for line in lines):
            raise ValueError(f"{name}: brak danych albo pusty wpis.")
        suggestions = Counter(
            detect_model(lines[start:start + 100])["model_id"] or "unrecognized"
            for start in range(0, len(lines), 100)
        )
        dataset_result = {
            "dataset": name,
            "sha256": hashlib.sha256(data).hexdigest(),
            "lines": len(lines),
            "expected_model": expected,
            "suggestions": dict(sorted(suggestions.items())),
        }
        if loghub2_samples is not None:
            comparison = loghub2_samples / name / f"{name}_2k.log"
            if comparison.is_file():
                other_data = comparison.read_bytes()
                other_lines = other_data.decode("utf-8").splitlines()
                dataset_result["loghub2_comparison"] = {
                    "sha256": hashlib.sha256(other_data).hexdigest(),
                    "lines": len(other_lines),
                    "same_lines_in_order": lines == other_lines,
                    "multiset_overlap": sum((Counter(lines) & Counter(other_lines)).values()),
                }
            else:
                dataset_result["loghub2_comparison"] = None
        datasets.append(dataset_result)
        if name == "BGL":
            bgl_lines = lines
    if bgl_lines is None:
        raise ValueError("Brakuje próbki BGL.")
    return {
        "source": "https://github.com/logpai/loghub",
        "sampling": "Kolejne rozłączne paczki po 100 linii; model sugerowany na podstawie zawartości paczki.",
        "limitations": [
            "Zgodność sugestii ze źródłem nie jest oceną wykrywania anomalii.",
            "Próbki mogą pokrywać się z treningiem modeli i danymi Loghub 2.0; nie są niezależnym testem.",
            "Wybór modelu Thunderbird nie potwierdza jego jakości ani niezależności od etykiety.",
        ],
        "datasets": datasets,
        "bgl_alerts": bgl_alert_metrics(bgl_lines),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--loghub-root", type=Path, required=True)
    parser.add_argument("--loghub2-samples", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.output and args.output.exists():
        raise FileExistsError(f"Nie nadpisuję istniejącego wyniku: {args.output}")
    text = json.dumps(evaluate(args.loghub_root, args.loghub2_samples), indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x", encoding="utf-8") as stream:
            stream.write(text)
    print(text, end="")


if __name__ == "__main__":
    main()
