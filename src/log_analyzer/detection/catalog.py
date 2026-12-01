"""Wspólne nazwy i opisy reguł; zapis wykrycia zachowuje użyte opisy."""

from log_analyzer.contracts import Finding, RuleDefinition

RULES_VERSION = "log-rules-v2"
EXCEPTION_BURST_COUNT = 3
EXCEPTION_WINDOW_SECONDS = 300
LARGE_DELETE_BLOCKS = 50
SSH_FAILURE_BURST_COUNT = 5
SSH_SPRAY_USER_COUNT = 5
SSH_INVALID_USER_COUNT = 3
SSH_FAILURES_BEFORE_SUCCESS = 3
SSH_WINDOW_SECONDS = 300
SSH_ROOT_USER = "root"
HDFS_REPEATED_FAILURE_COUNT = 3

RULE_NAMES = {
    "HDFS-001": "Problem z udostępnianiem bloku",
    "HDFS-002": "Powtarzające się problemy węzła",
    "HDFS-003": "Żądanie usunięcia wielu bloków",
    "HDFS-006": "Błąd integralności bloku",
    "HDFS-007": "Powtarzające się błędy tego samego bloku",
    "HDFS-008": "Błąd operacji transferu lub replikacji bloku",
    "SSH-001": "Seria nieudanych logowań z jednego źródła",
    "SSH-002": "Próby logowania do wielu kont z jednego źródła",
    "SSH-003": "Próby logowania do nieistniejących użytkowników",
    "SSH-004": "Udane logowanie po serii niepowodzeń",
    "SSH-006": "Próba logowania na konto root",
    "LOG-001": "Wstępny sygnał tekstowy do sprawdzenia",
}


def rule_definition(rule_id: str, *, version: str = RULES_VERSION, details: dict | None = None) -> RuleDefinition:
    details = details or {}
    name = RULE_NAMES.get(rule_id, rule_id)
    if version != RULES_VERSION or rule_id not in RULE_NAMES:
        description = "Opis tej wersji reguły nie został zapisany. Warunki konkretnego wskazania sprawdź w jego uzasadnieniu."
    elif rule_id == "HDFS-001":
        description = (
            "Wskazuje komunikaty o wyjątkach podczas udostępniania bloków i łączy je według węzła. "
            "Sam wyjątek nie potwierdza awarii ani ataku."
        )
    elif rule_id == "HDFS-002":
        count = details.get("threshold", EXCEPTION_BURST_COUNT)
        seconds = int(details.get("window_seconds", EXCEPTION_WINDOW_SECONDS))
        window = f"{seconds // 60} min" if seconds % 60 == 0 else f"{seconds} s"
        description = (
            f"Wskazuje co najmniej {count} wyjątki udostępniania bloków dla jednego węzła w ciągu {window}. "
            "Próg jest demonstracyjny, a wskazanie wymaga sprawdzenia."
        )
    elif rule_id == "HDFS-003":
        count = details.get("threshold", LARGE_DELETE_BLOCKS)
        description = (
            f"Wskazuje pojedyncze żądanie usunięcia co najmniej {count} różnych bloków. "
            "Może to być prawidłowa operacja utrzymaniowa; żądanie nie oznacza potwierdzenia usunięcia."
        )
    elif rule_id == "HDFS-006":
        description = "Wskazuje jawne komunikaty o uszkodzeniu, niezgodności checksum lub nieudanej weryfikacji bloku. Wymaga sprawdzenia innych replik i logów źródłowych."
    elif rule_id == "HDFS-008":
        description = "Wskazuje jawny wyjątek, timeout lub błąd operacji transferu/replikacji bloku. Sam komunikat nie dowodzi utraty danych."
    elif rule_id == "HDFS-007":
        count = details.get("threshold", HDFS_REPEATED_FAILURE_COUNT)
        description = f"Wskazuje co najmniej {count} komunikaty o nieudanej operacji dotyczące tego samego BlockID w przekazanej paczce. Bez kompletnych logów nie oznacza to ciągłej awarii."
    elif rule_id == "SSH-001":
        count = details.get("threshold", SSH_FAILURE_BURST_COUNT)
        seconds = int(details.get("window_seconds", SSH_WINDOW_SECONDS))
        description = f"Wskazuje co najmniej {count} nieudanych prób z jednego adresu źródłowego w ciągu {seconds} sekund. Może to być błąd użytkownika lub automatyzacji."
    elif rule_id == "SSH-002":
        count = details.get("threshold", SSH_SPRAY_USER_COUNT)
        description = f"Wskazuje próby uwierzytelnienia z jednego adresu źródłowego do co najmniej {count} różnych kont w krótkim oknie. To sygnał do weryfikacji, nie rozstrzygnięcie password sprayingu."
    elif rule_id == "SSH-003":
        count = details.get("threshold", SSH_INVALID_USER_COUNT)
        description = f"Wskazuje co najmniej {count} próby dla nieistniejących nazw użytkownika z jednego adresu źródłowego w ciągu {SSH_WINDOW_SECONDS} sekund."
    elif rule_id == "SSH-004":
        count = details.get("threshold", SSH_FAILURES_BEFORE_SUCCESS)
        description = f"Wskazuje udane logowanie z tego samego źródła i na to samo konto po co najmniej {count} niepowodzeniach w oknie {SSH_WINDOW_SECONDS} sekund."
    elif rule_id == "LOG-001":
        description = (
            "Wskazuje wpisy zawierające słowa error, fatal, exception, fail, failed, failure, critical lub denied. "
            "To prosta, wstępna wskazówka tekstowa, nie predykcja modelu ani potwierdzenie awarii; "
            "może wskazywać również wpisy prawidłowe i pomijać inne błędy."
        )
    else:
        description = "Wskazuje próbę uwierzytelnienia jako root. Dostęp root może być dozwolony w niektórych środowiskach; sprawdź politykę i źródło."
    return RuleDefinition(rule_id=rule_id, version=version, name=name, description=description)


def finding_rules(finding: Finding) -> list[RuleDefinition]:
    saved = {rule.rule_id: rule for rule in finding.rule_definitions}
    return [saved.get(rule_id) or rule_definition(rule_id, version=finding.rules_version, details=finding.details)
            for rule_id in finding.rule_ids]


def finding_title(finding: Finding) -> str:
    if finding.source == "rules" and finding.rule_ids:
        definitions = {rule.rule_id: rule for rule in finding_rules(finding)}
        primary = "HDFS-002" if "HDFS-002" in definitions else finding.rule_ids[0]
        return definitions[primary].name
    return finding.title
