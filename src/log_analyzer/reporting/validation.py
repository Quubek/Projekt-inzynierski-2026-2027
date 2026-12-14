"""Wybrane kontrole twierdzeń o źródłach; nie zastępują oceny całej treści."""

import re
from collections import Counter

from log_analyzer.reporting.facts import report_facts


_SUCCESS = r"\b(?:(?:udan\w*|pomyśln\w*|poprawn\w*)\s+(?:prób\w*\s+)?|sukces\w*\s+)(?:logowa\w*|uwierzytelni\w*|SSH\b)"
_DENIED_SUCCESS = re.compile(
    r"\b(?:brak(?:uje)?|bez|nie (?:ma|było|odnotowano|zarejestrowano|zaobserwowano|wystąpi\w*|stwierdzono|zawiera\w*))"
    r"(?:\s+(?:żadn\w*|zapis\w*|wpis\w*|o|informacj\w*|danych)){0,6}\s+"
    r"(?:" + _SUCCESS + r"|sukces\w*\s+(?:logowa\w*|uwierzytelni\w*))",
    re.I,
)
_ONLY_FAILURES = re.compile(
    r"\b(?:wszystkie|wyłącznie|tylko)\s+(?:zarejestrowane\s+)?(?:próby|logowania|uwierzytelnienia)"
    r"[^.!?\n]{0,60}\b(?:nieudane|nie powiodły|zakończyły się niepowodzeniem)", re.I,
)
_SUCCESS_COUNT = re.compile(r"\b(\d+)\s+(?:wpis\w*\s+(?:o\s+)?)?" + _SUCCESS, re.I)


def observation_conflict(observation: str, limitations: list[str], events: list[dict]) -> str | None:
    facts = report_facts(events)
    text = "\n".join([observation, *limitations])
    if all(re.match(r"^\d{4}-\d{2}-\d{2}\b", event.get("timestamp_raw") or "") for event in events):
        if re.search(r"\b(?:brak(?:uje)?|bez|nie (?:ma|podano|zawiera\w*))\s+(?:informacji o\s+)?roku\b", text, re.I):
            return "Każdy wyodrębniony czas źródłowy zawiera rok. Nie wymieniaj braku roku jako ograniczenia."
    sources = Counter(event["source_ip"] for event in events if event.get("source_ip"))
    for match in re.finditer(r"\b(\d{1,3}(?:\.\d{1,3}){3})\s*\((\d+)\s+wpis\w*\)", observation):
        ip, count = match.groups()
        if sources and int(count) != sources[ip]:
            return (f"Dla wyodrębnionego adresu źródłowego {ip} licznik wynosi {sources[ip]}, a nie {count}. "
                    "Nie przypisuj liczby wpisów konta do adresu IP. Użyj facts.source_ips_top_5 albo pomiń liczbę przy adresie.")
    if facts.get("source_family") and facts["entries_with_failed_word"]:
        if (re.search(r"\b(?:bez (?:żadnych )?(?:błędów|niepowodzeń)|nie (?:ma|odnotowano|zarejestrowano) (?:żadnych )?(?:błędów|niepowodzeń))\b", text, re.I)
                or re.search(r"\bINFO\b[^.!?\n]{0,60}(?:nie pozwala|uniemożliwia)[^.!?\n]{0,30}(?:wykry\w*|rozpozna\w*)[^.!?\n]{0,40}(?:błęd\w*|niepowodz\w*)", text, re.I)):
            return (f"W danych CBS/CSI jest {facts['entries_with_failed_word']} wpisów ze słowem Failed "
                    f"i {facts['entries_with_nonzero_hresult']} z niezerowym HRESULT. "
                    "Usuń z obserwacji i z ograniczenia_oceny zdania zaprzeczające tym niepowodzeniom. "
                    "W szczególności usuń błędny punkt 'INFO nie pozwala na wykrycie błędów'. "
                    "Nie zastępuj go podobnym zdaniem: poziom INFO nie ukrywa treści Failed/HRESULT. "
                    "Pozostaw tylko rzeczywiste ograniczenia, np. nieustaloną strefę czasową.")
        if not re.search(r"Failed|HRESULT|niepowodze\w*|nieudan\w*", observation, re.I):
            return "Obserwacja pomija obecne wpisy Failed i HRESULT. Uwzględnij ich liczniki oraz przykład z logu CBS/CSI."
    ssh = facts.get("ssh")
    if not ssh:
        return None
    successes = ssh["accepted_authentication_entries"]
    denied = bool(_DENIED_SUCCESS.search(text) or _ONLY_FAILURES.search(text))
    if successes and denied:
        return (f"W danych są {successes} wpisy Accepted potwierdzające udane uwierzytelnienie. "
                "Nie twierdź, że brak sukcesów lub że wszystkie próby się nie powiodły. "
                "Opisz sukces i podany przykład, bez potwierdzania legalności dostępu.")
    for match in _SUCCESS_COUNT.finditer(observation):
        if int(match[1]) != successes:
            return f"Liczba wpisów o udanym uwierzytelnieniu wynosi {successes}, a nie {match[1]}. Liczymy wpisy, nie incydenty."
    if successes and not re.search(_SUCCESS + r"|Accepted\s+(?:password|publickey)", observation, re.I):
        return (f"Obserwacja pomija {successes} wpisy Accepted. Uwzględnij udane uwierzytelnienie "
                "z przykładem z facts.ssh.accepted_examples.")
    if not successes and not denied and re.search(r"\b(?:zarejestrowano|odnotowano|nastąpiło|wystąpiło)\s+" + _SUCCESS, observation, re.I):
        return "W wybranych danych nie ma wpisu Accepted. Nie opisuj udanego uwierzytelnienia jako zaobserwowanego faktu."
    return None
