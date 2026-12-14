"""Conservative model suggestions based on recognizable Loghub formats."""

from __future__ import annotations

import re

from log_analyzer.detection.model_registry import get_model_spec
from log_analyzer.parsing.headers import HDFS

_BGL = re.compile(
    r"^\S+\s+\d{9,}\s+\d{4}\.\d{2}\.\d{2}\s+\S+\s+"
    r"\d{4}-\d{2}-\d{2}-\d{2}\.\d{2}\.\d{2}(?:\.\d+)?\s+\S+\s+",
    re.M,
)
_THUNDERBIRD = re.compile(
    r"^(?:\S+\s+)?\d{9,}\s+\d{4}\.\d{2}\.\d{2}\s+\S+\s+"
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+",
    re.M,
)
_BGL_OR_THUNDERBIRD = re.compile(r"^(?:\S+\s+)?\d{9,}\s+\d{4}\.\d{2}\.\d{2}\s+", re.M)


def detect_model(logs: list[str], log_format: str = "raw") -> dict:
    sample = "\n".join(logs[:100])
    lower = sample.lower()
    selected: str | None = None
    reason = "Próbka nie zawiera wystarczająco charakterystycznego formatu. Wybierz model ręcznie."
    confidence = "unknown"

    if log_format == "hdfs":
        selected = "hdfs_v1_count_logreg"
        reason = "Wybrano model HDFS_v1, ponieważ źródło wskazano jako logi HDFS; wejście zostanie zgrupowane po BlockID."
        confidence = "high"
    elif log_format == "ssh":
        if re.search(r"sshd\[|sshd:|failed password|accepted (?:password|publickey)", lower):
            selected = "ssh_outlier"
            reason = "Rozpoznano wpisy uwierzytelniania SSH (sshd / Accepted / Failed password)."
            confidence = "high"
    elif lower.splitlines() and "taskid" in lower.splitlines()[0]:
        return {"model_id": None, "title": None, "confidence": "unknown",
                "reason": "Rozpoznano nagłówek TaskID, ale TraceBench wymaga CSV z uporządkowanymi cechami; wybierz model TraceBench i prześlij CSV.",
                "input_type": None}
    elif _BGL.search(sample) and _THUNDERBIRD.search(sample):
        reason = "Próbka zawiera różne formaty BGL i Thunderbird. Rozdziel logi i wybierz model ręcznie."
    elif _BGL.search(sample):
        selected, reason, confidence = "bgl_alert", "Rozpoznano typowy układ kolumn zbioru BGL.", "high"
    elif _THUNDERBIRD.search(sample):
        reason = (
            "Rozpoznano Thunderbird. Wybierz model ręcznie: starszy detektor był trenowany "
            "z etykietą, a wariant bez niej pominął 258 alertów w teście. "
            "Klasyfikatory alertów także mają ograniczenia opisane w katalogu."
        )
    elif _BGL_OR_THUNDERBIRD.search(sample):
        reason = "Nie można odróżnić BGL od Thunderbird na podstawie tej próbki. Wybierz model ręcznie."
    elif re.search(r"sshd\[|sshd:|failed password|accepted (?:password|publickey)", lower):
        selected, reason, confidence = "ssh_outlier", "Rozpoznano wpisy uwierzytelniania SSH.", "high"
    elif re.search(r"^\[(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) [A-Za-z]{3}\s+\d{1,2} \d{2}:\d{2}:\d{2} \d{4}\]\s+\[(?:notice|error|warn|info|debug|crit|alert|emerg)\]", sample, re.M | re.I):
        selected, reason, confidence = "apache_outlier", "Rozpoznano format dziennika błędów Apache, użyty do treningu modelu.", "medium"
    elif "healthapp" in lower:
        selected, reason, confidence = "healthapp_outlier", "Wpisy zawierają charakterystyczny identyfikator HealthApp.", "high"
    elif "proxifier" in lower:
        selected, reason, confidence = "proxifier_outlier", "Wpisy zawierają charakterystyczny identyfikator Proxifier.", "high"
    elif "quorumpeer" in lower or "nioservercnxn" in lower:
        selected, reason, confidence = "zookeeper_outlier", "Rozpoznano komponenty ZooKeeper.", "high"
    elif "org.apache.spark" in lower or "sparkcontext" in lower:
        selected, reason, confidence = "spark_outlier", "Rozpoznano komponenty Apache Spark.", "high"
    elif "hadoop-hdfs-datanode" in lower or "blockpool" in lower:
        selected, reason, confidence = "hdfs_v2_outlier", "Rozpoznano format HDFS_v2 / BlockPool.", "medium"
    elif "application_" in lower and ("mrappmaster" in lower or "org.apache.hadoop" in lower):
        selected, reason, confidence = "hadoop_application", "Rozpoznano logi aplikacji Hadoop z identyfikatorem application/job.", "high"
    elif "nova." in lower or "nova-" in lower or "openstack" in lower:
        selected, reason, confidence = "openstack_line", "Rozpoznano komponenty OpenStack Nova.", "medium"
    elif "androidruntime" in lower or "activitymanager" in lower or "system_server" in lower:
        selected, reason, confidence = "android_v1_outlier", "Rozpoznano charakterystyczne komponenty Android; wersja modelu v1 jest przybliżonym wyborem.", "medium"
    elif "microsoft-windows" in lower or re.search(r"\beventid\s*=", lower):
        selected, reason, confidence = "windows_outlier", "Rozpoznano wpisy zdarzeń Windows.", "medium"
    elif "com.apple." in lower or "launchd" in lower:
        selected, reason, confidence = "mac_outlier", "Rozpoznano komponenty macOS.", "medium"
    elif ("systemd" in lower or "kernel:" in lower or " crond" in lower or " cron[" in lower
          or re.search(r"^(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+"
                       r"\d{2}:\d{2}:\d{2}\s+\S+\s+(?:useradd|crontab|sudo|rsyslogd|syslogd|syslog-ng|init|service|rc)"
                       r"(?:\[\d+\])?:", sample, re.M)):
        selected, reason, confidence = "linux_outlier", "Rozpoznano typowe wpisy systemowe Linux.", "medium"
    elif ("hdfs" in lower or re.search(r"\bblk_-?\d+", lower)) and all(
        HDFS.fullmatch(line) for line in logs[:100]
    ):
        selected, reason, confidence = "hdfs_v1_count_logreg", "Rozpoznano nagłówki HDFS_v1 i identyfikatory BlockID/HDFS.", "medium"

    if selected is None:
        return {"model_id": None, "title": None, "confidence": confidence, "reason": reason, "input_type": None}
    spec = get_model_spec(selected)
    return {"model_id": selected, "title": spec["title"], "confidence": confidence,
            "reason": reason, "input_type": spec["input_type"]}
