"""Normalizacja naglowka, wydobycie pol i szablony Drain3."""

import re
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from drain3 import TemplateMiner
from drain3.masking import MaskingInstruction
from drain3.template_miner_config import TemplateMinerConfig

from log_analyzer.contracts import EventGroup, NormalizedEvent
from log_analyzer.parsing.addresses import ROLES, extract_addresses
from log_analyzer.parsing.headers import BGL, HDFS, SSH

BLOCK = re.compile(r"blk_-?\d+")
IP = r"(?:\d{1,3}\.){3}\d{1,3}"
HDFS_REPLICATION_TARGETS = re.compile(
    rf"^(BLOCK\* ask {IP}:\d+ to replicate blk_-?\d+ to datanode\(s\))"
    rf"(?:\s+{IP}:\d+)+$"
)
SSH_LOGIN = re.compile(
    r"^(?P<status>Failed|Accepted) (?P<method>password|publickey|keyboard-interactive|hostbased|gssapi-with-mic) "
    r"for (?:(?P<invalid>invalid user) )?(?P<user>\S+) from (?P<source_ip>\S+)"
    r"(?: port (?P<port>\d+))?"
)
SSH_INVALID_USER = re.compile(r"^Invalid user (?P<user>\S+) from (?P<source_ip>\S+)(?: port (?P<port>\d+))?")
SSH_PAM_FAILURE = re.compile(r"authentication failure;.*?rhost=(?P<source_ip>\S+).*?user=(?P<user>\S+)")
MONTHS = {name: index for index, name in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), start=1
)}


def event_details(message: str, log_format: str) -> tuple[str, dict[str, str]]:
    parameters = {}
    if log_format == "ssh":
        login = SSH_LOGIN.match(message)
        if login:
            values = {key: value for key, value in login.groupdict().items() if value is not None}
            if values.get("invalid"):
                return "login_invalid_user", values
            return ("login_failed" if values["status"] == "Failed" else "login_succeeded"), values
        invalid_user = SSH_INVALID_USER.match(message)
        if invalid_user:
            return "login_invalid_user", {key: value for key, value in invalid_user.groupdict().items() if value}
        pam_failure = SSH_PAM_FAILURE.search(message)
        if pam_failure:
            return "login_auth_failure", pam_failure.groupdict()
        return "other", parameters
    prefix = re.match(rf"(?P<node_ip>{IP}):(?P<node_port>\d+):?\s*(?:Got exception|Served block)", message)
    if prefix:
        parameters.update(prefix.groupdict())
    endpoints = re.search(
        rf"src: /(?P<source_ip>{IP}):(?P<source_port>\d+) dest: /(?P<destination_ip>{IP}):(?P<destination_port>\d+)",
        message,
    )
    if endpoints:
        parameters.update(endpoints.groupdict())
    peer = re.search(rf"(?:to|from) /(?P<peer_ip>{IP})(?::(?P<peer_port>\d+))?", message)
    if peer:
        parameters.update({key: value for key, value in peer.groupdict().items() if value is not None})
    request = re.match(rf"BLOCK\* ask (?P<target_ip>{IP}):(?P<target_port>\d+) to (?P<operation>delete|replicate)\b", message)
    if request:
        parameters.update(request.groupdict())
        return "block_delete_request" if request["operation"] == "delete" else "block_replicate_request", parameters
    integrity_message = re.sub(
        r"\bno\s+corruption\s+(?:detected|found)\b|\bchecksum error resolved successfully\b",
        "", message, flags=re.I,
    )
    integrity_error = (
        re.search(r"corrupt(?:ed|ion)?|verification failed|invalid block", integrity_message, re.I)
        or re.search(r"checksum.{0,40}(?:mismatch|failed|error|invalid)|(?:mismatch|failed|error).{0,40}checksum", integrity_message, re.I)
    )
    if integrity_error:
        return "block_integrity_failure", parameters
    explicit_failure = re.search(
        r"^(?:unexpected error trying to delete block|error (?:transferring|reading|writing|replicating) block|"
        r"connection refused while replicating block)\b", message, re.I,
    )
    if (explicit_failure or (
            re.search(r"\b(?:exception|failed|failure|timeout|timed out)\b", message, re.I)
            and re.search(r"\b(?:block|blk_-?\d+|transfer|replicat|packetresponder)\b", message, re.I)
            and not re.search(r"Got exception while serving", message, re.I))):
        return "block_operation_failure", parameters
    categories = [
        ("Got exception while serving", "block_serving_exception"), ("Served block", "block_served"),
        ("Receiving block", "block_receiving"), ("Received block", "block_received"),
        ("Deleting block", "block_deleted"), ("Verification succeeded", "block_verified"),
        ("NameSystem.addStoredBlock", "block_registered"), ("NameSystem.allocateBlock", "block_allocated"),
        ("NameSystem.delete:", "block_deletion_scheduled"), ("Starting thread to transfer block", "block_transfer"),
    ]
    for fragment, category in categories:
        if fragment in message:
            return category, parameters
    if message.startswith("PacketResponder ") and message.endswith(" terminating"):
        return "responder_finished", parameters
    return "other", parameters


def _localize(value: datetime, zone_name: str) -> tuple[datetime | None, str | None]:
    zone = ZoneInfo(zone_name)
    candidates = [value.replace(tzinfo=zone, fold=fold) for fold in (0, 1)]
    valid = [item for item in candidates if item.astimezone(timezone.utc).astimezone(zone).replace(tzinfo=None) == value]
    if not valid:
        return None, "nonexistent_local_time"
    if len({item.utcoffset() for item in valid}) > 1:
        return None, "ambiguous_local_time"
    return valid[0], None


def _parse_time(fields: dict, log_format: str, zone_name: str | None, year: int | None):
    if log_format == "hdfs":
        local = datetime.strptime(fields["date"] + fields["time"], "%y%m%d%H%M%S")
        raw_time = local.isoformat() + (fields.get("offset") or "")
        value = datetime.fromisoformat(raw_time)
    else:
        raw_time = fields["date"]
        if re.match(r"\d{4}-", raw_time):
            value = datetime.fromisoformat(raw_time)
        else:
            # Nagłówki syslog mają angielskie miesiące niezależnie od locale systemu.
            month, day, clock = raw_time.split()
            if month not in MONTHS:
                raise ValueError("Niepoprawny miesiąc syslog.")
            value = datetime(year or 2000, MONTHS[month], int(day), *map(int, clock.split(":")))
            if year is None:
                return raw_time, None, None, "configuration" if zone_name else "unknown", "missing_year"
    local_text = value.replace(tzinfo=None).isoformat()
    if value.tzinfo is not None:
        return raw_time, local_text, value.astimezone(timezone.utc).isoformat(), "log", None
    if zone_name:
        aware, issue = _localize(value, zone_name)
        return raw_time, local_text, aware.astimezone(timezone.utc).isoformat() if aware else None, "configuration", issue
    return raw_time, local_text, None, "unknown", "missing_timezone"


def _template_miner(similarity: float, *, bgl: bool = False):
    config = TemplateMinerConfig()
    config.profiling_enabled = False
    config.drain_sim_th = similarity
    config.masking_instructions = [
        MaskingInstruction(r"blk_-?\d+", "BLOCK"),
        MaskingInstruction(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "IP"),
        MaskingInstruction(r"\b\d+\b", "NUM"),
    ]
    if bgl:
        config.masking_instructions.insert(0, MaskingInstruction(
            r"(?i)(?:(?<=\biar\s)|(?<=\bdear\s)|(?<=\baddress:\s))(?:0x)?[0-9a-f]{6,16}\b",
            "ADDR",
        ))
    return TemplateMiner(config=config)


def parse_logs(
    lines: list[str], log_format: str, analysis_id: str, *,
    source_timezone: str | None = None, source_year: int | None = None,
    source_line_numbers: list[int] | None = None,
):
    miner = _template_miner(0.6 if log_format == "hdfs" else 0.7)
    parsed = []
    for index, raw in enumerate(lines, start=1):
        source_line = source_line_numbers[index - 1] if source_line_numbers is not None else index
        match = (HDFS if log_format == "hdfs" else SSH).fullmatch(raw)
        if match is None:
            raise ValueError(f"Wpis {source_line}: niepoprawny format {log_format}.")
        fields = match.groupdict()
        message = fields["message"]
        try:
            time_data = _parse_time(fields, log_format, source_timezone, source_year)
        except ValueError as error:
            raise ValueError(f"Wpis {source_line}: niepoprawna data lub czas.") from error
        template_input = HDFS_REPLICATION_TARGETS.sub(r"\1 <TARGETS>", message) if log_format == "hdfs" else message
        result = miner.add_log_message(template_input)
        parameters = {key: fields[key] for key in ("pid", "level") if fields.get(key) is not None}
        category, extracted = event_details(message, log_format)
        parameters.update(extracted)
        addresses = extract_addresses(message, category, parameters, fields.get("host"))
        for role in ROLES:
            if addresses[role]:
                parameters[role] = addresses[role]
            elif role in parameters:
                parameters[f"{role}_raw"] = parameters.pop(role)
        parsed.append((fields, raw, time_data, result["cluster_id"], parameters, category, addresses))

    events = []
    for index, (fields, raw, time_data, cluster_id, parameters, category, addresses) in enumerate(parsed, start=1):
        cluster = miner.drain.id_to_cluster[cluster_id]
        raw_time, local_time, utc_time, time_source, issue = time_data
        events.append(NormalizedEvent(
            event_id=f"{analysis_id}:{index}",
            source_line=source_line_numbers[index - 1] if source_line_numbers is not None else index, raw=raw,
            timestamp=utc_time, timestamp_raw=raw_time, timestamp_local=local_time,
            timezone_source=time_source, time_issue=issue,
            log_level=fields.get("level"), event_type=category,
            host=fields.get("host"), component=fields["component"], message=fields["message"],
            template=cluster.get_template(), template_id=cluster_id,
            block_ids=list(dict.fromkeys(BLOCK.findall(fields["message"]))), parameters=parameters,
            **addresses,
        ))
    return events


def parse_bgl_logs(lines: list[str], analysis_id: str) -> tuple[list[NormalizedEvent], int]:
    miner = _template_miner(0.7, bgl=True)
    parsed = []
    for index, raw in enumerate(lines, start=1):
        match = BGL.fullmatch(raw)
        if match is None:
            parsed.append((index, raw, None, None))
        else:
            fields = match.groupdict()
            cluster_id = miner.add_log_message(fields["message"])["cluster_id"]
            parsed.append((index, raw, fields, cluster_id))
    events = []
    for index, raw, fields, cluster_id in parsed:
        if fields is None:
            events.append(NormalizedEvent(
                event_id=f"{analysis_id}:{index}", source_line=index, raw=raw,
                component="BGL", message=raw, template=raw, template_id=-index,
            ))
            continue
        events.append(NormalizedEvent(
            event_id=f"{analysis_id}:{index}", source_line=index, raw=raw,
            timestamp_raw=fields["time"], host=fields["host"],
            component=f'{fields["facility"]} {fields["component"]}',
            log_level=fields["level"], message=fields["message"],
            template=miner.drain.id_to_cluster[cluster_id].get_template(), template_id=cluster_id,
        ))
    return events, sum(fields is None for _, _, fields, _ in parsed)


def group_events(events: list[NormalizedEvent], log_format: str) -> list[EventGroup]:
    groups: dict[str, list[str]] = {}
    for event in events:
        # HDFS: sekwencja po BlockID, nie po hoscie lub pojedynczej linii.
        keys = event.block_ids if log_format == "hdfs" else [event.host or "unknown"]
        for key in keys:
            groups.setdefault(key, []).append(event.event_id)
    return [EventGroup(group_id=key, event_ids=ids) for key, ids in groups.items()]
