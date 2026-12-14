"""Wspólne wzorce nagłówków bez zależności od parsera Drain3."""

import re


HDFS = re.compile(
    r"^(?P<date>\d{6}) (?P<time>\d{6})(?P<offset>Z|[+-]\d{2}:?\d{2})? (?P<pid>\d+) "
    r"(?P<level>[A-Z]+) (?P<component>[^:]+): (?P<message>.+)$"
)
SSH = re.compile(
    r"^(?P<date>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}|"
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?) "
    r"(?P<host>\S+) (?P<component>sshd)(?:\[(?P<pid>\d+)\])?: (?P<message>.+)$"
)
BGL = re.compile(
    r"^\S+\s+\d{9,}\s+\d{4}\.\d{2}\.\d{2}\s+(?P<host>\S+)\s+"
    r"(?P<time>\d{4}-\d{2}-\d{2}-\d{2}\.\d{2}\.\d{2}(?:\.\d+)?)\s+"
    r"\S+\s+(?P<facility>\S+)\s+(?P<component>\S+)\s+(?P<level>\S+)\s+(?P<message>.+)$"
)
