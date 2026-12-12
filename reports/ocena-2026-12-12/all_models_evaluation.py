import json
import tempfile
import time
from pathlib import Path

import joblib
from fastapi.testclient import TestClient

from log_analyzer.api.main import app
from log_analyzer.detection.model_registry import list_models
from log_analyzer.storage import sqlite_repo

ROOT = Path(__file__).resolve().parents[2]
OUTPUT = Path(__file__).with_name("all_models_results.json")
CLIENT = TestClient(app, raise_server_exceptions=False)

# In each set the first four messages describe routine events; the last four
# describe symptoms that a person might investigate, not proven incidents.
MESSAGES = {
    "android_v1_outlier": [
        "ActivityManager: Displayed com.example/.MainActivity in 239ms",
        "WifiService: Wifi enabled",
        "PackageManager: Package com.example installed",
        "BatteryService: level 85 status charging",
        "AndroidRuntime: FATAL EXCEPTION: main java.lang.NullPointerException",
        "SystemServer: Watchdog timeout killing system process",
        "ActivityManager: ANR in com.example application not responding",
        "PackageManager: Permission denied while installing package",
    ],
    "android_v2_outlier": [
        "ActivityManager: Displayed com.example/.MainActivity in 239ms",
        "WifiService: Wifi enabled",
        "PackageManager: Package com.example installed",
        "BatteryService: level 85 status charging",
        "AndroidRuntime: FATAL EXCEPTION: main java.lang.NullPointerException",
        "SystemServer: Watchdog timeout killing system process",
        "ActivityManager: ANR in com.example application not responding",
        "PackageManager: Permission denied while installing package",
    ],
    "windows_outlier": [
        "INFO Service Control Manager service started successfully",
        "INFO User logon completed",
        "INFO Windows Update scan completed",
        "INFO Disk health check completed successfully",
        "ERROR Disk read failure on volume C:",
        "ERROR Service failed to start due to timeout",
        "CRITICAL Kernel Power unexpected system shutdown",
        "ERROR Access denied for administrator account",
    ],
    "mac_outlier": [
        "launchd: service started successfully",
        "kernel: network interface en0 link up",
        "backupd: backup completed successfully",
        "loginwindow: user logged in",
        "kernel: disk I/O error unable to read block",
        "launchd: service crashed repeatedly",
        "securityd: authentication failed for administrator",
        "kernel: panic CPU machine check exception",
    ],
    "linux_outlier": [
        "systemd[1]: Started OpenSSH server",
        "kernel: eth0 link is up",
        "cron[42]: job completed successfully",
        "sshd[123]: Accepted publickey for alice from 192.0.2.1 port 5000 ssh2",
        "kernel: Out of memory killed process 123",
        "kernel: I/O error on device sda",
        "systemd[1]: Failed to start database service",
        "sudo: authentication failure for root",
    ],
    "ssh_outlier": [
        "Accepted publickey for alice from 192.0.2.1 port 5000 ssh2",
        "Accepted password for bob from 192.0.2.2 port 5001 ssh2",
        "session opened for user alice",
        "Disconnected from user bob 192.0.2.2 port 5001",
        "Failed password for root from 198.51.100.10 port 5002 ssh2",
        "Invalid user administrator from 198.51.100.11 port 5003",
        "Failed publickey for invalid user guest from 198.51.100.12 port 5004 ssh2",
        "error: maximum authentication attempts exceeded for root from 198.51.100.13 port 5005 ssh2",
    ],
    "apache_outlier": [
        "[notice] Apache configured -- resuming normal operations",
        "[info] Server started and ready to serve requests",
        "[notice] Graceful restart requested, doing restart",
        "[info] Child process started",
        "[crit] Failed to load TLS private key",
        "[alert] Unable to open logs, no space left on device",
        "[error] Permission denied while opening configuration file",
        "[crit] Segmentation fault in worker process",
    ],
    "hdfs_v2_outlier": [
        "INFO DataNode: Received block blk_100 of size 1024 from /10.0.0.2",
        "INFO DataNode: Served block blk_101 to /10.0.0.3",
        "INFO DataNode: Verification succeeded for blk_102",
        "INFO DataNode: PacketResponder 1 for block blk_103 terminating",
        "ERROR DataNode: Checksum mismatch for block blk_104",
        "ERROR DataNode: Failed to transfer block blk_105 to /10.0.0.2",
        "ERROR NameNode: No live nodes contain block blk_106",
        "ERROR DataNode: Disk I/O error while reading block blk_107",
    ],
    "hpc_outlier": [
        "job 100 queued for execution",
        "job 101 started on node compute01",
        "job 102 completed with exit code 0",
        "node compute01 heartbeat received",
        "job 103 failed with out of memory",
        "node compute02 hardware fault uncorrectable ECC memory error",
        "job 104 terminated due to filesystem I/O failure",
        "node compute03 is unreachable after timeout",
    ],
    "healthapp_outlier": [
        "StepCounter: sensor initialized successfully",
        "StepCounter: recorded 100 steps",
        "ActivityTracker: tracking session started",
        "ActivityTracker: data saved successfully",
        "StepCounter: sensor read failed device unavailable",
        "ActivityTracker: database write failed no space left on device",
        "ActivityTracker: application crashed NullPointerException",
        "StepCounter: permission denied accessing sensor",
    ],
    "proxifier_outlier": [
        "chrome.exe - example.org:443 open through proxy",
        "browser.exe - example.net:443 connection closed normally",
        "client.exe - proxy connection established",
        "client.exe - name resolved successfully",
        "client.exe - proxy authentication failed",
        "browser.exe - connection refused by proxy",
        "client.exe - connection timeout to remote host",
        "client.exe - TLS handshake failed certificate invalid",
    ],
    "spark_outlier": [
        "INFO SparkContext: Starting job 1",
        "INFO DAGScheduler: Job 1 finished successfully",
        "INFO Executor: Finished task 1.0 in stage 1.0",
        "INFO BlockManager: Registered BlockManager",
        "ERROR Executor: Exception in task 1 java.lang.OutOfMemoryError",
        "ERROR TaskSetManager: Task failed 4 times; aborting job",
        "ERROR BlockManager: No space left on device while writing shuffle",
        "ERROR SparkContext: Connection to executor lost",
    ],
    "thunderbird_outlier": [
        "kernel: network link established",
        "sshd: Accepted publickey for user alice",
        "scheduler: job started successfully",
        "kernel: filesystem mounted read-only",
        "kernel: hardware uncorrectable ECC memory error",
        "kernel: CPU machine check exception",
        "VAPI: fatal connection failure to node",
        "kernel: disk I/O error device offline",
    ],
    "zookeeper_outlier": [
        "INFO ZooKeeperServer: Started server on port 2181",
        "INFO ZooKeeperServer: Established session 0x123",
        "INFO Leader: New follower accepted",
        "INFO NIOServerCnxn: Closed socket connection normally",
        "ERROR ZooKeeperServer: unable to write transaction log no space left on device",
        "ERROR QuorumPeer: Cannot open channel to peer connection refused",
        "ERROR ZooKeeperServer: Session expired due to timeout",
        "ERROR ZooKeeperServer: java.io.IOException while reading snapshot",
    ],
    "openstack_line": [
        "INFO nova.compute.manager [instance: 11111111-1111-4111-8111-111111111111] Instance spawned successfully",
        "INFO nova.virt.libvirt.driver [instance: 22222222-2222-4222-8222-222222222222] Creating image",
        "INFO nova.api GET /v2/servers status: 200",
        "INFO nova.compute.manager [instance: 33333333-3333-4333-8333-333333333333] VM started",
        "ERROR nova.compute.manager [instance: 44444444-4444-4444-8444-444444444444] Failed to spawn instance: disk full",
        "ERROR nova.virt.libvirt.driver [instance: 55555555-5555-4555-8555-555555555555] Cannot connect to hypervisor",
        "WARNING nova.compute.manager [instance: 66666666-6666-4666-8666-666666666666] Instance failed to boot",
        "ERROR nova.api POST /v2/servers status: 500",
    ],
    "bgl_alert": [
        "INFO kernel boot completed successfully",
        "INFO network link is up",
        "INFO application started",
        "INFO job completed successfully",
        "FATAL kernel machine check exception on CPU",
        "ERROR uncorrectable ECC memory failure",
        "ERROR disk I/O error no space left on device",
        "WARN network link failure connection timed out",
    ],
    "thunderbird_alert": [
        "kernel: boot completed successfully",
        "sshd: Accepted publickey for user alice",
        "scheduler: job completed successfully",
        "kernel: network interface link up",
        "kernel: uncorrectable ECC memory error detected",
        "kernel: CPU machine check exception",
        "VAPI: fatal connection failure to node",
        "kernel: disk I/O error device offline",
    ],
}


def make_logs(model_id):
    messages = MESSAGES[model_id]
    if model_id.startswith("android"):
        return [f"11-10 01:02:{i:02} 123 456 {'I' if i < 4 else 'E'} {message}"
                for i, message in enumerate(messages)]
    if model_id == "windows_outlier":
        return [f"2026-11-10 01:02:{i:02}, {message}" for i, message in enumerate(messages)]
    if model_id in {"linux_outlier", "mac_outlier"}:
        return [f"Nov 10 01:02:{i:02} host01 {message}" for i, message in enumerate(messages)]
    if model_id == "ssh_outlier":
        return [f"2026-11-10T01:02:{i:02}Z host01 sshd[{100 + i}]: {message}"
                for i, message in enumerate(messages)]
    if model_id == "apache_outlier":
        return [f"[Mon Nov 10 01:02:{i:02} 2025] {message}" for i, message in enumerate(messages)]
    if model_id == "bgl_alert":
        return [f"- 1131600000 2005.11.10 node 2005-11-10-01.02.03.000 node {message}"
                for message in messages]
    if model_id in {"thunderbird_alert", "thunderbird_outlier"}:
        return [f"- 1131600000 2005.11.10 node Nov 10 01:02:03 node/node {message}"
                for message in messages]
    return [f"2026-11-10 01:02:{i:02} {message}" for i, message in enumerate(messages)]


def run_api(endpoint, payload):
    start = time.monotonic()
    response = CLIENT.post(endpoint, json=payload)
    elapsed = round(time.monotonic() - start, 3)
    if response.status_code != 200:
        return {"http_status": response.status_code, "body": response.text[:3000], "seconds": elapsed}
    data = response.json()
    saved = CLIENT.get("/api/v1/analyses/" + data["analysis_id"])
    if saved.status_code != 200 or saved.json() != data:
        raise AssertionError(f"Saved result mismatch: {endpoint}")
    return {
        "http_status": response.status_code, "seconds": elapsed,
        "status": data["detection_status"], "warnings": data["warnings"],
        "groups": [{"item": g["group_id"], "prediction": g["ml_prediction"],
                    "score": g["ml_score"], "outlier_score": g["ml_outlier_score"],
                    "score_type": g["ml_score_type"]} for g in data["groups"]],
        "rules": [{"ids": f["rule_ids"], "source_lines": f["source_lines"]}
                  for f in data["findings"] if f["source"] == "rules"],
    }


def hdfs_input():
    logs = []
    categories = {}
    for i in range(8):
        bid = f"blk_{1000 + i}"
        categories[bid] = "routine" if i < 4 else "symptom"
        messages = [
            f"Receiving block {bid} src: /10.0.0.1:50010 dest: /10.0.0.2:50010",
            f"Received block {bid} of size 1024 from /10.0.0.1",
            f"PacketResponder 1 for block {bid} terminating",
        ]
        if i >= 4:
            messages.append([
                f"10.0.0.1:50010:Got exception while serving {bid} to /10.0.0.2:",
                f"10.0.0.1:50010:Failed to transfer block {bid} to /10.0.0.2 got timeout",
                f"Checksum mismatch for block {bid}",
                f"Verification failed for block {bid}",
            ][i - 4])
        logs.extend(f"081109 2036{10+j:02} 148 INFO dfs.DataNode: {message}"
                    for j, message in enumerate(messages))
    return logs, categories


def trace_input():
    artifact = joblib.load(ROOT / "models/loghub_hdfs_v3_tracebench_logreg.joblib")
    names = artifact["feature_names"]
    cases = [
        {"name": "success_1", "counts": {0: 1, 2: 1, 6: 1, 12: 1, 13: 1}},
        {"name": "success_2", "counts": {0: 4, 2: 4, 11: 4, 12: 4, 13: 4}},
        {"name": "success_3", "counts": {4: 2, 5: 2, 7: 2, 16: 2}},
        {"name": "empty", "counts": {}},
        {"name": "checksum_exception", "counts": {0: 1, 2: 1, 19: 1}},
        {"name": "connection_reset", "counts": {0: 1, 2: 1, 22: 1}},
        {"name": "no_live_nodes", "counts": {0: 1, 2: 1, 24: 1}},
        {"name": "broken_pipe", "counts": {0: 1, 2: 1, 34: 1}},
    ]
    rows = [[float(case["counts"].get(i, 0)) for i in range(len(names))] for case in cases]
    return names, rows, cases


def hadoop_jobs():
    events = [
        "INFO mapreduce.Job: Job completed successfully",
        "INFO mapred.Task: Task completed successfully",
        "INFO yarn.ApplicationMaster: Application finished with SUCCEEDED",
        "INFO mapreduce.Job: map 100% reduce 100%",
        "ERROR mapred.Task: java.lang.OutOfMemoryError task failed",
        "ERROR mapreduce.Job: Job failed due to container failure",
        "ERROR yarn.ApplicationMaster: Application failed with exit code 1",
        "ERROR mapred.Task: no space left on device during shuffle",
    ]
    return [[f"2026-11-10 01:02:03 INFO mapreduce.Job: Running job application_100_{i:04}",
             f"2026-11-10 01:02:04 {event}"] for i, event in enumerate(events)]


def main():
    catalog = list_models()
    assert len(catalog) == 23 and all(item["available"] for item in catalog)
    hdfs_logs, hdfs_labels = hdfs_input()
    trace_names, trace_rows, trace_cases = trace_input()
    jobs = hadoop_jobs()
    results = {}
    with tempfile.TemporaryDirectory(prefix="all-models-eval-") as directory:
        sqlite_repo.SCIEZKA_BAZY = Path(directory) / "isolated.sqlite3"
        for model in catalog:
            mid = model["model_id"]
            if model["input_type"] == "hdfs_event_sequences":
                output = run_api("/api/v1/analyze", {"log_format": "hdfs", "model_id": mid,
                                                     "data_scope": "sample", "logs": hdfs_logs})
                inputs = {"logs": hdfs_logs, "intended_categories_by_block": hdfs_labels}
            elif model["input_type"] == "trace_features":
                output = run_api("/api/v1/analyze/model", {"model_id": mid, "feature_names": trace_names,
                    "feature_rows": trace_rows, "item_ids": [c["name"] for c in trace_cases]})
                inputs = {"cases": trace_cases, "features": len(trace_names),
                          "nonzero_feature_names": {str(i): trace_names[i] for case in trace_cases
                                                    for i in case["counts"]}}
            elif model["input_type"] == "hadoop_application":
                output = {"jobs": [run_api("/api/v1/analyze/model", {"model_id": mid, "logs": job})
                                   for job in jobs]}
                inputs = {"jobs": jobs, "interpretation": "first four routine; last four describe failure"}
            elif mid == "ssh_outlier":
                logs = make_logs(mid)
                output = run_api("/api/v1/analyze", {"log_format": "ssh", "model_id": mid, "logs": logs})
                response = CLIENT.post("/api/v1/model-predictions", json={"model_id": mid, "logs": logs})
                response.raise_for_status()
                output["line_predictions"] = response.json()["predictions"]
                inputs = {"logs": logs, "interpretation": "first four routine; last four describe a symptom"}
            else:
                logs = make_logs(mid)
                output = run_api("/api/v1/analyze/model", {"model_id": mid, "logs": logs})
                inputs = {"logs": logs, "interpretation": "first four routine; last four describe a symptom"}
            results[mid] = {"dataset": model["dataset"], "type": model["training_type"],
                            "input_type": model["input_type"], "input": inputs, "result": output}
            print(mid, "done", flush=True)
    OUTPUT.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    print("results:", OUTPUT, flush=True)


if __name__ == "__main__":
    main()
