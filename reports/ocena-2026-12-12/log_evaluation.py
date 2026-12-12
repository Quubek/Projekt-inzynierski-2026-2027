import json
import random
import re
import tarfile
import tempfile
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from log_analyzer.api.main import app
from log_analyzer.storage import sqlite_repo

ROOT = Path(__file__).resolve().parents[2]
OUTPUT = Path(__file__).with_name("log_evaluation_results.json")
rng = random.Random(20261212)
client = TestClient(app)


def metrics(labels, predicted):
    tp = sum(y and p for y, p in zip(labels, predicted))
    fp = sum(not y and p for y, p in zip(labels, predicted))
    fn = sum(y and not p for y, p in zip(labels, predicted))
    tn = sum(not y and not p for y, p in zip(labels, predicted))
    return {
        "n": len(labels), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "accuracy": (tp + tn) / len(labels),
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
        "f1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None,
    }


def ssh_line(at, host, pid, status, user, ip, port):
    return (f"{at.isoformat().replace('+00:00', 'Z')} {host} sshd[{pid}]: "
            f"{status} password for {user} from {ip} port {port} ssh2")


def finding_lines(result, source):
    return {n for finding in result["findings"] if finding["source"] == source
            for n in finding["source_lines"]}


def upload(logs, **params):
    start = time.monotonic()
    response = client.post(
        "/api/v1/analyze/file", params=params,
        content=("\n".join(logs) + "\n").encode("utf-8"),
        headers={"content-type": "application/octet-stream"},
    )
    elapsed = time.monotonic() - start
    response.raise_for_status()
    receipt = response.json()
    saved = client.get("/api/v1/analyses/" + receipt["analysis_id"])
    saved.raise_for_status()
    result = saved.json()
    assert receipt["event_count"] == len(logs) == len(result["events"])
    assert [event["raw"] for event in result["events"]] == logs
    return result, round(elapsed, 2)


def ssh_data():
    rows = []
    start = datetime(2026, 12, 2, 10, tzinfo=timezone.utc)

    def add(at, pid, status, user, ip, group, label):
        rows.append((ssh_line(at, "server01", pid, status, user, ip, 10000 + pid % 50000), label, group))

    for i in range(1000):
        add(start + timedelta(seconds=i), 1000 + i, "Accepted", "admin",
            f"10.0.{i // 250}.{i % 250 + 1}", "normal_success", False)
    for i in range(100):
        for j in range(5):
            add(start + timedelta(seconds=2 * j), 3000 + 5 * i + j, "Failed", "admin",
                f"198.51.100.{i + 1}", "burst", True)
    for i in range(200):
        add(start + timedelta(seconds=i), 4000 + i, "Failed", "admin",
            f"203.0.113.{i + 1}", "isolated_failure", False)
    for i in range(200):
        add(start + timedelta(seconds=i), 5000 + i, "Accepted", "root",
            f"192.0.2.{i + 1}", "root", True)
    for i in range(25):
        for j in range(4):
            add(start + timedelta(seconds=j), 6000 + i * 4 + j,
                "Failed" if j < 3 else "Accepted", "admin",
                f"172.16.0.{i + 1}", "success_after_failures", True)
    rng.shuffle(rows)
    return rows


def summarize_rows(rows, result, elapsed):
    labels = [r[1] for r in rows]
    categories = [r[2] for r in rows]
    rules = finding_lines(result, "rules")
    ml = finding_lines(result, "ml")
    report = {"seconds": elapsed, "status": result["detection_status"],
              "warnings": result["warnings"], "findings": len(result["findings"])}
    for name, indicated in [("rules", rules), ("ml", ml), ("union", rules | ml)]:
        predictions = [i in indicated for i in range(1, len(rows) + 1)]
        by_category = {}
        for category in sorted(set(categories)):
            indices = [i for i, value in enumerate(categories) if value == category]
            by_category[category] = {
                "total": len(indices),
                "flagged": sum(predictions[i] for i in indices),
            }
        report[name] = {"metrics": metrics(labels, predictions), "categories": by_category}
    return report


def openstack_data():
    with tarfile.open(ROOT / "trening-modelu/dane/OpenStack.tar.gz", "r:gz") as archive:
        ids = [line.strip() for line in archive.extractfile("anomaly_labels.txt").read().decode().splitlines()
               if re.fullmatch(r"[0-9a-f-]{36}", line.strip())]
        assert len(ids) == 4
        positive = []
        negative = []
        for name in ("openstack_abnormal.log", "openstack_normal1.log", "openstack_normal2.log"):
            for raw in archive.extractfile(name):
                line = raw.decode("utf-8", errors="replace").strip()
                if not line or len(line) > 10000:
                    continue
                if name == "openstack_abnormal.log" and any(value in line for value in ids):
                    positive.append(line)
                elif name != "openstack_abnormal.log":
                    negative.append(line)
        p = rng.sample(positive, min(1000, len(positive)))
        n = rng.sample(negative, min(1000, len(negative)))
        rows = [(line, True, "anomaly_instance") for line in p]
        rows += [(line, False, "normal_file") for line in n]
        rng.shuffle(rows)
        return rows, {"available_positive": len(positive), "available_negative": len(negative)}


def targeted_ssh(logs):
    response = client.post("/api/v1/analyze", json={
        "log_format": "ssh", "model_id": "unconfigured_for_test", "logs": logs,
    })
    response.raise_for_status()
    result = response.json()
    return {
        "rules": [{"ids": f["rule_ids"], "lines": f["source_lines"], "reason": f["reason"]}
                  for f in result["findings"] if f["source"] == "rules"],
        "warnings": result["warnings"],
    }


def main():
    with tempfile.TemporaryDirectory(prefix="log-eval-") as directory:
        sqlite_repo.SCIEZKA_BAZY = Path(directory) / "isolated.sqlite3"
        result = {}
        rows = ssh_data()
        analysis, seconds = upload([r[0] for r in rows], log_format="ssh", model_id="ssh_outlier")
        result["ssh_synthetic"] = summarize_rows(rows, analysis, seconds)
        rows, population = openstack_data()
        analysis, seconds = upload([r[0] for r in rows], source="OpenStack", model_id="openstack_line")
        result["openstack_weak_labels"] = summarize_rows(rows, analysis, seconds)
        result["openstack_weak_labels"]["population"] = population

        base = datetime(2026, 12, 2, 10, tzinfo=timezone.utc)
        burst = [ssh_line(base + timedelta(minutes=m, seconds=j), "server01", 100 + 10 * m + j,
                          "Failed", "admin", "198.51.100.10", 10000 + 10 * m + j)
                 for m in (0, 10) for j in range(5)]
        result["two_bursts_same_source"] = targeted_ssh(burst)
        hosts = [ssh_line(base + timedelta(seconds=j), "serverA" if j < 3 else "serverB",
                          100 + j, "Failed", "admin", "198.51.100.11", 10000 + j)
                 for j in range(5)]
        result["same_source_different_hosts"] = targeted_ssh(hosts)
        cross = [ssh_line(base + timedelta(seconds=j), "serverA", 200 + j, "Failed", "admin",
                          "198.51.100.12", 20000 + j) for j in range(3)]
        cross.append(ssh_line(base + timedelta(seconds=10), "serverB", 300, "Accepted", "admin",
                              "198.51.100.12", 20010))
        result["failure_success_different_hosts"] = targeted_ssh(cross)
        result["sample_definition"] = {
            "ssh": "synthetic labels: brute-force and success-after-failure scenario lines, plus root attempts; isolated failures and ordinary logins treated as normal",
            "openstack": "weak labels: abnormal-file line contains one of four anomalous VM UUIDs versus line in normal files; same dataset as fitted model",
            "seed": 20261212,
        }
        OUTPUT.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
        print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
