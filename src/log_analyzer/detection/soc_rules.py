"""Jawne adaptacje SOC. Definicje przyszłych źródeł nie są detektorami."""

import re
import shlex
from pathlib import PurePosixPath

from log_analyzer.parsing.linux import linux_fields


def _rule(name, sources, description, required, false_positives, origin, active=True):
    return dict(name=name, sources=sources, description=description, required=required,
                false_positives=false_positives, origin=origin, active=active)


SOC_RULES = {
    "SOC-LNX-001": _rule("Zmiana harmonogramu crontab", ["Linux"],
        "Komponent cron/crontab zapisuje komunikat (aktor) REPLACE (konto). Wykrywa zmianę harmonogramu, nie zawartość ani wykonanie zadania.",
        ["nagłówek syslog", "komponent cron/crontab", "komunikat REPLACE"], "Planowana zmiana harmonogramu, wdrożenie lub administracja.",
        "Adaptacja Sigma lnx_cron_crontab_file_modification.yml; af202fd3-7bff-4212-a25a-fb34606cfcbe; Pawel Mazur; DRL-1.1."),
    "SOC-LNX-002": _rule("Utworzenie nowego konta", ["Linux"],
        "Komunikat useradd new user: zawiera nazwę i numeryczne UID. Konto UID 0 wskazuje osobna reguła SIGMA-LNX-001, bez powielania ogólnego wskazania.",
        ["komponent useradd", "name", "UID"], "Legalne tworzenie kont przez administratora lub instalator.",
        "Własna adaptacja scenariusza UNX_011 z OneDrive_1_14.12.2026.zip; obsługuje potwierdzający komunikat useradd, nie samą komendę."),
    "SOC-LNX-003": _rule("Usuwanie lub opróżnianie logów", ["Linux"],
        "Zapisana komenda sudo usuwa plik/katalog pod /var/log, zeruje go przez truncate lub wybrane puste przekierowania. Nie potwierdza powodzenia operacji.",
        ["rozpoznany syslog sudo", "aktor", "COMMAND="], "Rotacja logów, naprawa systemu lub legalne czyszczenie.",
        "Adaptacja Sigma lnx_clear_syslog.yml (e09eb557-96d2-4de9-ba2d-30f712a5afd3; Max Altgelt; DRL-1.1) oraz scenariusza XML UNX_010."),
    "SOC-LNX-004": _rule("Manipulowanie historią poleceń", ["Linux"],
        "Zapisana komenda sudo czyści historię przez history -c, zeruje limity historii lub usuwa/zeruje plik historii. Sam odczyt i history -w nie wystarczają.",
        ["rozpoznany syslog sudo", "aktor", "COMMAND="], "Administracja kontami, ochrona prywatności lub przygotowanie obrazu systemu.",
        "Adaptacja Sigma lnx_shell_clear_cmd_history.yml (fdc88d25-96fb-4b7c-9633-c0e417fdbd4e; Patrick Bareiss; DRL-1.1) oraz scenariusza XML UNX_005."),
    "SOC-LNX-005": _rule("Podejrzane polecenie reverse shell", ["Linux"],
        "Zapisana komenda sudo łączy interaktywną powłokę z /dev/tcp lub /dev/udp albo uruchamia powłokę przez nc -e/--exec. Nie potwierdza wykonania ani nawiązania połączenia.",
        ["rozpoznany syslog sudo", "aktor", "COMMAND="], "Autoryzowane testy bezpieczeństwa i administracja.",
        "Zawężona adaptacja Sigma lnx_shell_susp_rev_shells.yml; 738d9bcf-6999-4fdb-b4ac-3033037db8ab; Florian Roth; DRL-1.1."),
    "SOC-LNX-006": _rule("Podejrzany dostęp do pliku haseł", ["Linux"],
        "Zapisana komenda sudo uruchamia wybrane narzędzie odczytu lub kopiowania z argumentem /etc/shadow. Sam tekst /etc/passwd, nazwa pliku w echo lub komentarzu nie wystarczają.",
        ["rozpoznany syslog sudo", "aktor", "COMMAND="], "Legalny audyt kont, kopia zapasowa lub administracja.",
        "Zawężona adaptacja scenariusza UNX_021 z OneDrive_1_14.12.2026.zip."),
    "SOC-WIN-001": _rule("Seria nieudanych logowań Windows", ["Windows Security"],
        "Planowana korelacja nieudanych logowań według dostawcy, hosta, konta/IP i okna czasu. Nie działa na tekstowym formacie Loghub Windows.",
        ["Provider", "Event ID 4625", "czas", "host", "konto", "IP źródłowe"], "Błędne hasło, nieaktualne poświadczenia usługi.", "Scenariusz XML WIN_006; progi i korelacja wymagają implementacji.", False),
    "SOC-WIN-002": _rule("Dodanie do grupy uprzywilejowanej Windows", ["Windows Security"],
        "Planowana ocena zdarzenia dodania konta do zdefiniowanej grupy uprzywilejowanej. Grupa powinna być identyfikowana przez SID/politykę, nie fragment nazwy.",
        ["Provider", "Event ID 4728", "host", "aktor", "konto docelowe", "SID grupy"], "Zatwierdzona zmiana uprawnień.", "Scenariusz XML WIN_001.", False),
    "SOC-WIN-003": _rule("Polecenie zatrzymania Defendera", ["Windows Security", "Sysmon"],
        "Planowana ocena procesu i komendy zatrzymującej WinDefend. Nie potwierdza zmiany stanu usługi.",
        ["Provider", "Event ID 4688 lub Sysmon 1", "proces", "komenda", "host", "czas"], "Serwisowanie systemu lub autoryzowany test.", "Scenariusz XML WIN_065.", False),
    "SOC-SYS-001": _rule("SQL Server uruchamia powłokę", ["Sysmon"],
        "Planowana ocena utworzenia cmd.exe lub powershell.exe przez sqlservr.exe.",
        ["Provider Sysmon", "Event ID 1", "proces", "proces nadrzędny", "host", "czas"], "Zatwierdzona automatyzacja administracyjna SQL Server.", "Scenariusz XML SYS_024.", False),
    "SOC-SYS-002": _rule("Usunięcie pliku dziennika EVTX", ["Sysmon"],
        "Planowana ocena zdarzenia usunięcia pliku .evtx. Nie jest równoważna potwierdzeniu wyczyszczenia całego dziennika.",
        ["Provider Sysmon", "Event ID 26", "ścieżka pliku", "proces", "host", "czas"], "Retencja lub administracyjne usuwanie archiwum.", "Scenariusz XML SYS_012.", False),
    "SOC-SYS-003": _rule("Podejrzany PowerShell w autostarcie", ["Sysmon"],
        "Planowana ocena wartości klucza Run zawierającej podejrzane polecenie PowerShell.",
        ["Provider Sysmon", "Event ID 13", "klucz rejestru", "wartość", "proces", "host", "czas"], "Zatwierdzony skrypt uruchamiany po logowaniu.", "Scenariusz XML SYS_022.", False),
    "SOC-NET-001": _rule("Podejrzenie skanowania portów", ["Ruch sieciowy"],
        "Planowana korelacja wielu różnych portów docelowych jednego hosta z jednego źródła w oknie czasu.",
        ["IP źródłowe", "IP docelowe", "port docelowy", "protokół", "czas"], "Skaner podatności i monitoring.", "Scenariusz XML NET_003; progi wymagają dopasowania do własnego środowiska.", False),
    "SOC-NET-002": _rule("Dozwolony ruch RDP z Internetu", ["Zapora sieciowa"],
        "Planowana ocena dozwolonego ruchu przychodzącego do RDP, z uwzględnieniem kierunku i adresacji sieci.",
        ["IP źródłowe", "IP docelowe", "port docelowy", "protokół", "decyzja zapory", "kierunek", "czas"], "Zatwierdzony zdalny dostęp.", "Scenariusz XML NET_020.", False),
    "SOC-NET-003": _rule("Dozwolony ruch z Internetu do bazy danych", ["Zapora sieciowa"],
        "Planowana ocena dozwolonego ruchu przychodzącego do portów baz danych. Numer portu sam nie identyfikuje usługi ani nie potwierdza otwarcia portu dla całego Internetu.",
        ["IP źródłowe", "IP docelowe", "port docelowy", "protokół", "decyzja zapory", "kierunek", "czas"], "Zatwierdzony dostęp aplikacyjny.", "Scenariusz XML NET_024.", False),
}


def _segments(command, depth=0):
    if depth > 2:
        return []
    lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|<>")
    lexer.whitespace_split = True
    lexer.commenters = "#"
    try:
        tokens = list(lexer)
    except ValueError:
        return []
    result, current = [], []
    for token in [*tokens, ";"]:
        if token in {";", "&&", "||", "|", "&"}:
            if current:
                result.append(current)
                if PurePosixPath(current[0]).name in {"sh", "bash", "dash", "zsh", "ksh"}:
                    for index, value in enumerate(current[1:], 1):
                        if value.startswith("-") and "c" in value and index + 1 < len(current):
                            result.extend(_segments(current[index + 1], depth + 1))
                            break
            current = []
        else:
            current.append(token)
    return result


def _history_path(value):
    return PurePosixPath(value).name in {".bash_history", ".zsh_history", ".sh_history"}


def _log_path(value):
    path = str(PurePosixPath(value))
    return value.startswith("/") and ".." not in PurePosixPath(value).parts and (path == "/var/log" or path.startswith("/var/log/"))


def _zero_size(args):
    return any(value in {"-s0", "--size=0"} or value in {"-s", "--size"} and args[index + 1:index + 2] == ["0"]
               for index, value in enumerate(args))


def match_soc_rules(source: str, raw: str) -> list[str]:
    if source.casefold() != "linux":
        return []
    fields = linux_fields(raw)
    if not fields:
        return []
    program, message = fields["program"].casefold(), fields["message"]
    if program in {"cron", "crond", "crontab"} and re.fullmatch(r"\([^)]+\) REPLACE \([^)]+\)", message):
        return ["SOC-LNX-001"]
    if program == "useradd" and message.startswith("new user:") and re.search(r"\bname=[\w.-]+(?:,|\s|$)", message):
        uid = re.search(r"(?:^|[,\s])UID=(\d+)(?=,|\s|$)", message)
        return ["SOC-LNX-002"] if uid and uid[1].strip("0") else []
    command = fields.get("command")
    if not command:
        return []
    matches = set()
    for segment in _segments(command):
        executable, args = PurePosixPath(segment[0]).name, segment[1:]
        if "--help" in args or "--version" in args:
            continue
        remove = executable in {"rm", "shred", "unlink"}
        zero = executable == "truncate" and _zero_size(args)
        if remove or zero:
            if any(_log_path(value) for value in args):
                matches.add("SOC-LNX-003")
            if any(_history_path(value) for value in args):
                matches.add("SOC-LNX-004")
        if ">" in args:
            position = args.index(">")
            before, after = args[:position], args[position + 1:]
            empty = executable in {":", "true"} or executable == "echo" and all(value in {"", "-n"} for value in before) or executable == "cat" and before == ["/dev/null"]
            if empty and after:
                if _log_path(after[0]):
                    matches.add("SOC-LNX-003")
                if _history_path(after[0]):
                    matches.add("SOC-LNX-004")
        assignments = args if executable == "export" else segment[:1]
        if executable == "history" and "-c" in args or any(value in {"HISTFILESIZE=0", "HISTSIZE=0", "HISTFILE=/dev/null"} for value in assignments):
            matches.add("SOC-LNX-004")
        shell = executable in {"bash", "sh", "dash", "zsh", "ksh"}
        interactive = any(value.startswith("-") and "i" in value and not value.startswith("--") for value in args)
        if shell and interactive and any(value.startswith(("/dev/tcp/", "/dev/udp/")) for value in args) and any(">" in value for value in args):
            matches.add("SOC-LNX-005")
        if executable in {"nc", "netcat", "ncat"} and any(args[index + 1:index + 2] and PurePosixPath(args[index + 1]).name in {"sh", "bash"} for index, value in enumerate(args) if value in {"-e", "--exec"}):
            matches.add("SOC-LNX-005")
        if executable in {"cat", "head", "tail", "more", "less", "nl", "tac", "cp"} and "/etc/shadow" in args:
            matches.add("SOC-LNX-006")
    return sorted(matches)
