#!/usr/bin/env python3
"""Train exploratory, per-dataset unsupervised log outlier detectors."""

from __future__ import annotations

import json
import random
import re
import tarfile
import time
import zipfile
from pathlib import Path

import joblib
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import HashingVectorizer


ROOT = Path(__file__).resolve().parent
DATA = ROOT / "dane"
OUT = ROOT / "wyniki" / "unsupervised"
SEED = 42
MAX_SAMPLE = 60_000

UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f-]{27,}\b", re.I)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
ISO_TIME_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?Z?\b")
NUM_RE = re.compile(r"\b\d+\b")


def clean(line: str) -> str:
    line = line.strip().lower()
    line = UUID_RE.sub(" uuid ", line)
    line = IP_RE.sub(" ipaddr ", line)
    line = ISO_TIME_RE.sub(" timestamp ", line)
    line = NUM_RE.sub(" num ", line)
    return line


def reservoir(lines, capacity: int, rng: random.Random) -> tuple[list[str], int]:
    sample: list[str] = []
    seen = 0
    for raw in lines:
        text = clean(raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw)
        if len(text) < 3:
            continue
        seen += 1
        if len(sample) < capacity:
            sample.append(text)
        else:
            j = rng.randrange(seen)
            if j < capacity:
                sample[j] = text
    return sample, seen


def sample_zip_single(archive_path: Path, member: str, cap: int) -> tuple[list[str], int]:
    with zipfile.ZipFile(archive_path) as z, z.open(member) as f:
        return reservoir(f, cap, random.Random(SEED))


def sample_android_v2_bounded(cap_per_issue: int = 1_500) -> tuple[list[str], int]:
    path = DATA / "Android_v2.zip"
    rows: list[str] = []
    files = 0
    with zipfile.ZipFile(path) as z:
        members = [n for n in z.namelist()
                   if n.startswith(("duplicate_type1/", "duplicate_type2/"))
                   and n.endswith("/applogcat.log")]
        for member in sorted(members):
            files += 1
            accepted = 0
            with z.open(member) as f:
                for raw in f:
                    text = clean(raw.decode("utf-8", errors="replace"))
                    if len(text) >= 3:
                        rows.append(text)
                        accepted += 1
                    if accepted >= cap_per_issue:
                        break
    return rows, files


def sample_tar(archive_path: Path, member_name: str, *, reservoir_size: int | None = None,
               stride: int | None = None) -> tuple[list[str], int]:
    rng = random.Random(SEED)
    sample: list[str] = []
    seen = 0
    raw_lines = 0
    with tarfile.open(archive_path, mode="r|gz") as archive:
        for member in archive:
            if member.name != member_name:
                continue
            stream = archive.extractfile(member)
            if stream is None:
                raise RuntimeError(f"Cannot read {member_name} from {archive_path.name}")
            for raw in stream:
                raw_lines += 1
                if stride is not None:
                    if raw_lines % stride:
                        continue
                    text = clean(raw.decode("utf-8", errors="replace"))
                    if len(text) >= 3 and len(sample) < MAX_SAMPLE:
                        sample.append(text)
                    if raw_lines % 10_000_000 == 0:
                        print(f"  scanned {raw_lines:,} lines from {archive_path.name}", flush=True)
                else:
                    text = clean(raw.decode("utf-8", errors="replace"))
                    if len(text) < 3:
                        continue
                    seen += 1
                    if len(sample) < (reservoir_size or MAX_SAMPLE):
                        sample.append(text)
                    else:
                        j = rng.randrange(seen)
                        if j < (reservoir_size or MAX_SAMPLE):
                            sample[j] = text
            break
    return sample, raw_lines


def fit_dataset(name: str, lines: list[str], source: str, source_rows: int,
                sampling: str) -> dict:
    if len(lines) < 100:
        raise ValueError(f"Too few usable lines for {name}: {len(lines)}")
    vectorizer = HashingVectorizer(
        n_features=2**16, alternate_sign=False, norm="l2", ngram_range=(1, 2),
        lowercase=False, token_pattern=r"(?u)\b[a-z][a-z0-9_]{1,}\b")
    X = vectorizer.transform(lines)
    model = IsolationForest(
        n_estimators=200, max_samples=min(256, len(lines)),
        contamination=0.01, random_state=SEED, n_jobs=-1)
    started = time.time()
    model.fit(X)
    training_flags = model.predict(X)
    outliers = int((training_flags == -1).sum())
    OUT.mkdir(parents=True, exist_ok=True)
    joblib.dump({
        "vectorizer": vectorizer,
        "classifier": model,
        "metadata": {
            "dataset": name,
            "task": "unsupervised line-level outlier detection",
            "feature_text": "normalized log line; no ground-truth labels available",
            "seed": SEED,
            "contamination_parameter": 0.01,
        },
    }, OUT / f"{name.lower()}_isolation_forest.joblib", compress=3)
    metrics = {
        "dataset": name,
        "task": "unsupervised line-level outlier detection",
        "source": source,
        "source_rows_scanned_or_sampled": int(source_rows),
        "training_sample_rows": len(lines),
        "sampling_method": sampling,
        "model": "HashingVectorizer + IsolationForest",
        "n_estimators": 200,
        "max_samples_per_tree": min(256, len(lines)),
        "contamination_parameter": 0.01,
        "training_sample_outliers_flagged": outliers,
        "training_sample_outlier_rate": outliers / len(lines),
        "fit_seconds": round(time.time() - started, 2),
        "supervised_metrics": None,
        "note": "Zbiór nie ma etykiet Normal/Anomaly; precision, recall, F1, ROC AUC i AP nie mogą być tu rzetelnie wyliczone.",
    }
    (OUT / f"{name.lower()}_metrics.json").write_text(
        json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"{name}: sampled={len(lines):,}, training outlier rate="
          f"{metrics['training_sample_outlier_rate']:.2%}; saved", flush=True)
    return metrics


def main() -> None:
    results = []

    print("Sampling Android_v1...")
    lines, raw_count = sample_zip_single(DATA / "Android_v1.zip", "Android.log", MAX_SAMPLE)
    results.append(fit_dataset("Android_v1", lines, "Android_v1.zip:Android.log",
                               raw_count, "reservoir sample, up to 60,000 lines"))

    print("Sampling Android_v2 issue logs...")
    lines, issue_files = sample_android_v2_bounded()
    results.append(fit_dataset("Android_v2", lines, "Android_v2.zip: issue logs",
                               len(lines), f"first 1,500 usable lines from each of {issue_files} issue files"))

    for name, archive, member, stride in [
        ("Windows", "Windows.tar.gz", "Windows.log", 2_500),
        ("Mac", "Mac.tar.gz", "Mac.log", None),
        ("Linux", "Linux.tar.gz", "Linux.log", None),
        ("SSH", "SSH.tar.gz", "SSH.log", None),
    ]:
        print(f"Sampling {name}...")
        rows, raw_count = sample_tar(DATA / archive, member,
                                     reservoir_size=MAX_SAMPLE if stride is None else None,
                                     stride=stride)
        method = (f"systematic sample every {stride}th line across the entire file, "
                  f"up to {MAX_SAMPLE:,}" if stride else "reservoir sample, up to 60,000 lines")
        results.append(fit_dataset(name, rows, f"{archive}:{member}", raw_count, method))

    summary = {
        "datasets": results,
        "global_note": "All listed datasets are unlabelled for anomaly detection in these archives. These are exploratory outlier detectors, not supervised anomaly classifiers.",
    }
    (OUT / "comparison.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nSaved unsupervised models and reports under {OUT}")


if __name__ == "__main__":
    main()
