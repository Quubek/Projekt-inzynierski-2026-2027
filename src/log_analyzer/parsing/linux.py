"""Pola tradycyjnego syslogu i zapisanej komendy sudo, bez uruchamiania poleceń."""

import re


SYSLOG = re.compile(
    r"^(?P<time>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}|"
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?) "
    r"(?P<host>\S+) (?P<program>[\w./-]+)(?:\[\d+\])?:\s*(?P<message>.*)$"
)
SUDO_COMMAND = re.compile(r"^(?P<actor>\S+)\s*:\s*(?:.*?;\s*)?COMMAND=(?P<command>.+)$")


def linux_fields(raw: str) -> dict:
    match = SYSLOG.fullmatch(raw)
    if not match:
        return {}
    fields = match.groupdict()
    if fields["program"].casefold() == "sudo":
        command = SUDO_COMMAND.fullmatch(fields["message"])
        if command:
            fields.update(command.groupdict())
    return fields
