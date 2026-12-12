import json
import random
import tempfile
import time
from pathlib import Path

from fastapi.testclient import TestClient

from log_analyzer.api.main import app
from log_analyzer.storage import sqlite_repo
from log_evaluation import finding_lines, metrics

OUTPUT = Path(__file__).with_name("hdfs_evaluation_results.json")
rng = random.Random(20261212)
rows = []
cases = [
    ("received", 400, False, "Received block blk_{i} of size 100 from /10.0.0.2"),
    ("responder_finished", 200, False, "PacketResponder 1 for block blk_{i} terminating"),
    ("deleted", 200, False, "Deleting block blk_{i} file /tmp/blk_{i}"),
    ("verification_ok", 200, False, "Verification succeeded for blk_{i}"),
    ("serving_exception", 250, True, "10.0.0.1:50010:Got exception while serving blk_{i} to /10.0.0.2:"),
    ("transfer_failure", 250, True, "10.0.0.1:50010:Failed to transfer block blk_{i} to /10.0.0.2 got timeout"),
    ("checksum_mismatch", 250, True, "Checksum mismatch for block blk_{i}"),
    ("verification_failure", 250, True, "Verification failed for block blk_{i}"),
]
for case, count, label, pattern in cases:
    for _ in range(count):
        i = len(rows) + 1
        message = pattern.format(i=i)
        rows.append((f"081109 203615 148 INFO dfs.DataNode$DataXceiver: {message}", label, case))
rng.shuffle(rows)
logs = [row[0] for row in rows]

with tempfile.TemporaryDirectory(prefix="hdfs-eval-") as directory:
    sqlite_repo.SCIEZKA_BAZY = Path(directory) / "isolated.sqlite3"
    client = TestClient(app)
    start = time.monotonic()
    response = client.post("/api/v1/analyze/file", params={
        "log_format": "hdfs", "model_id": "hdfs_v1_count_logreg", "data_scope": "sample",
    }, content=("\n".join(logs) + "\n").encode())
    elapsed = time.monotonic() - start
    response.raise_for_status()
    receipt = response.json()
    response = client.get("/api/v1/analyses/" + receipt["analysis_id"])
    response.raise_for_status()
    result = response.json()
    assert receipt["event_count"] == len(result["events"]) == len(logs)
    assert [item["raw"] for item in result["events"]] == logs
    rule_lines = finding_lines(result, "rules")
    ml_lines = finding_lines(result, "ml")
    assigned = {int(event_id.rsplit(":", 1)[1]): group["ml_prediction"]
                for group in result["groups"] for event_id in group["event_ids"]
                if group["ml_prediction"] is not None}
    report = {
        "seconds": round(elapsed, 2), "status": result["detection_status"],
        "warnings": result["warnings"], "evaluated_blocks": len(assigned),
        "total_blocks": len(result["groups"]),
    }
    for name, flagged in (("rules", rule_lines), ("ml_findings", ml_lines), ("union", rule_lines | ml_lines)):
        predicted = [i in flagged for i in range(1, len(rows) + 1)]
        report[name] = {
            "metrics_treat_unscored_as_unflagged": metrics([r[1] for r in rows], predicted),
            "categories": {case: {"total": sum(r[2] == case for r in rows),
                                   "flagged": sum(predicted[i] for i, row in enumerate(rows) if row[2] == case),
                                   "scored_by_ml": sum((i + 1) in assigned for i, row in enumerate(rows) if row[2] == case)}
                           for case, _, _, _ in cases},
        }
    assessed = [(rows[i - 1][1], value == "anomaly") for i, value in assigned.items()]
    report["ml_scored_blocks_only"] = metrics([r[0] for r in assessed], [r[1] for r in assessed])
    OUTPUT.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))
