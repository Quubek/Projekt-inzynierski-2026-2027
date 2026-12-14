"""Wspólne nazwy i opisy reguł; zapis wykrycia zachowuje użyte opisy."""

from log_analyzer.contracts import Finding, RuleDefinition
from log_analyzer.detection.signature_rules import SIGNATURES
from log_analyzer.detection.sigma_rules import SIGMA_RULES
from log_analyzer.detection.soc_rules import SOC_RULES
from log_analyzer.detection.rule_metadata import rule_metadata

RULES_VERSION = "log-rules-v9"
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
    "HDFS-008": "Błąd operacji bloku",
    "SSH-001": "Seria nieudanych logowań z jednego źródła",
    "SSH-002": "Próby logowania do wielu kont z jednego źródła",
    "SSH-003": "Próby logowania do nieistniejących użytkowników",
    "SSH-004": "Udane logowanie po serii niepowodzeń",
    "SSH-006": "Uwierzytelnianie konta root",
    "LOG-001": "Wstępny sygnał tekstowy do sprawdzenia",
    "LOG-002": "Brak miejsca na urządzeniu",
    "APACHE-001": "Wysoki poziom komunikatu Apache",
    "APACHE-002": "Problem z kluczem TLS Apache",
    "WIN-001": "Problem z dyskiem lub pamięcią masową Windows",
    "WIN-002": "Nieudane uruchomienie usługi Windows",
    "ANDROID-001": "Wyjątek AndroidRuntime",
}
RULE_NAMES.update({rule_id: definition[0] for rule_id, definition in SIGNATURES.items()})
RULE_NAMES.update({rule_id: definition.name for rule_id, definition in SIGMA_RULES.items()})
RULE_NAMES.update({rule_id: definition["name"] for rule_id, definition in SOC_RULES.items()})


def rule_definition(rule_id: str, *, version: str = RULES_VERSION, details: dict | None = None) -> RuleDefinition:
    details = details or {}
    name = RULE_NAMES.get(rule_id, rule_id)
    metadata = rule_metadata(rule_id) if version == RULES_VERSION else {}
    if rule_id in SOC_RULES:
        description = SOC_RULES[rule_id]["description"] if version == RULES_VERSION else "Ta reguła została dodana w log-rules-v9; nie ma jej definicji dla wcześniejszej wersji."
        return RuleDefinition(rule_id=rule_id, version=version, name=name, description=description, **metadata)
    if rule_id == "SSH-006" and version != RULES_VERSION:
        name = "Próba logowania na konto root"
    if rule_id in SIGMA_RULES:
        description = (SIGMA_RULES[rule_id].full_description() if version in {"log-rules-v8", RULES_VERSION} else
                       "Reguła została dodana w log-rules-v8. Dla tej wcześniejszej wersji nie ma opisu.")
        return RuleDefinition(rule_id=rule_id, version=version, name=name, description=description, **metadata)
    if rule_id == "HDFS-008" and version in {"log-rules-v2", "log-rules-v3"}:
        name = "Błąd operacji transferu lub replikacji bloku"
    if rule_id in SIGNATURES:
        if version not in {"log-rules-v7", "log-rules-v8", RULES_VERSION}:
            description = "Opis tej wersji reguły nie został zapisany. Warunki konkretnego wskazania sprawdź w jego uzasadnieniu."
        else:
            _, pattern, sources = SIGNATURES[rule_id]
            description = (f"Sprawdza wzorzec wyrażenia regularnego `{pattern}` w źródłach: "
                           f"{', '.join(sources)}. Pomija bezpośrednie zaprzeczenie no/without i przyrostek -free; "
                           "to sygnał do weryfikacji, nie potwierdzenie awarii.")
        return RuleDefinition(rule_id=rule_id, version=version, name=name, description=description, **metadata)
    new_rules = {"LOG-002", "APACHE-001", "APACHE-002", "WIN-001", "WIN-002", "ANDROID-001"}
    if version not in {"log-rules-v2", "log-rules-v3", "log-rules-v4", "log-rules-v5", "log-rules-v6", "log-rules-v7", "log-rules-v8", RULES_VERSION} or rule_id not in RULE_NAMES or (version == "log-rules-v2" and rule_id in new_rules):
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
        description = ("Wskazuje jawny wyjątek, timeout lub błąd operacji transferu/replikacji"
                       + ("/usunięcia" if version in {"log-rules-v4", "log-rules-v5", "log-rules-v6", "log-rules-v7", "log-rules-v8", RULES_VERSION} else "")
                       + " bloku. Sam komunikat nie dowodzi utraty danych.")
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
        if version in {"log-rules-v3", "log-rules-v4", "log-rules-v5", "log-rules-v6", "log-rules-v7", "log-rules-v8", RULES_VERSION}:
            description += " Frazy no error/errors/failure/failures detected lub found nie są same w sobie wskazywane; inne słowa w tym samym wpisie nadal mogą pasować."
        if version in {"log-rules-v5", "log-rules-v6", "log-rules-v7", "log-rules-v8", RULES_VERSION}:
            description += " W rozpoznanych wpisach BGL i Thunderbird nie sprawdza etykiety zbioru."
        if version in {"log-rules-v6", "log-rules-v7", "log-rules-v8", RULES_VERSION}:
            description += " W BGL nie wskazuje samych statystyk z zerowymi licznikami critical input interrupts i czasu; pozostałe słowa w tym samym wpisie nadal mogą pasować."
    elif rule_id == "LOG-002":
        description = "Wskazuje komunikat 'no space left on device' w logach Apache, Windows, Linux lub Android. Może dotyczyć pojedynczej operacji; sprawdź system plików i wynik operacji."
    elif rule_id == "APACHE-001":
        description = "Wskazuje wpis Apache z poziomem emerg, alert lub crit w rozpoznanym nagłówku. Poziom logu nie jest potwierdzeniem awarii ani oceną jej wpływu."
    elif rule_id == "APACHE-002":
        description = "Wskazuje wpis Apache o nieudanym ładowaniu klucza TLS albo SSL. Sprawdź konfigurację i stan właściwego hosta wirtualnego."
    elif rule_id == "WIN-001":
        description = "Wskazuje wpis Windows o poziomie Error/Critical z komunikatem o błędzie odczytu dysku lub zapełnieniu pamięci masowej. Sprawdź urządzenie i kontekst."
    elif rule_id == "WIN-002":
        description = "Wskazuje wpis Windows o poziomie Error/Critical z komunikatem o nieudanym uruchomieniu usługi. Sprawdź nazwę i stan usługi."
    elif rule_id == "ANDROID-001":
        description = "Wskazuje wpis AndroidRuntime o poziomie E/F zawierający FATAL EXCEPTION. Sprawdź proces i dalsze wpisy; wyjątek nie musi oznaczać awarii całego urządzenia."
    else:
        description = "Wskazuje próbę uwierzytelnienia jako root. Dostęp root może być dozwolony w niektórych środowiskach; sprawdź politykę i źródło."
    if version == RULES_VERSION and rule_id == "LOG-001":
        description += " Informacja diagnostyczna: nie zatrzymuje dalszej oceny ML."
    if version == RULES_VERSION and rule_id.startswith("SSH-") and rule_id != "SSH-006":
        description += " Korelacja dotyczy jednego hosta; wpisy bez hosta nie są łączone w okno."
    if version == RULES_VERSION and rule_id == "SSH-006":
        description = "Wskazuje nieudane oraz udane uwierzytelnianie konta root. Wynik jest zapisany przy wskazaniu; dostęp może być dozwolony zgodnie z polityką środowiska."
    return RuleDefinition(rule_id=rule_id, version=version, name=name, description=description, **metadata)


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
