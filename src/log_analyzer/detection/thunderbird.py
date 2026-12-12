"""Extract message text from LogHub Thunderbird, with or without its label."""

import re

_LINE = re.compile(
    r"^(?:(?P<label>-|[A-Z][A-Z0-9_]*)\s+)?"
    r"(?P<epoch>\d{9,})\s+\d{4}\.\d{2}\.\d{2}\s+\S+\s+"
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
    r"\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+(?P<message>\S.*)$"
)


def parse_thunderbird_line(line: str) -> tuple[str | None, int, str] | None:
    match = _LINE.fullmatch(line.strip())
    if not match:
        return None
    return match.group("label"), int(match.group("epoch")), match.group("message")


def unlabeled_thunderbird_line(line: str) -> str | None:
    stripped = line.strip()
    parsed = parse_thunderbird_line(stripped)
    if parsed is None:
        return None
    return stripped.split(maxsplit=1)[1] if parsed[0] is not None else stripped
