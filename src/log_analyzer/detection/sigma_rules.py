"""Sześć jawnych adaptacji SigmaHQ; nie jest to interpreter dowolnych plików Sigma.

Reguły pochodne: DRL-1.1. Autorzy, identyfikatory i ograniczenia są zachowywane
w opisach zapisywanych razem z wykryciem. Zob. docs/reguly-sigma.md.
"""

import re
from dataclasses import dataclass

from log_analyzer.parsing.headers import SSH


SIGMA_COMMIT = "552f3fee420ef232a8e5790c4fae591847e32347"
LICENSE_URL = "https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md"


@dataclass(frozen=True)
class SigmaRule:
    name: str
    sigma_id: str
    path: str
    authors: str
    description: str

    def full_description(self) -> str:
        return (
            f"{self.description} Adaptacja SigmaHQ: {self.sigma_id}. "
            f"Autorzy oryginału: {self.authors}. "
            f"Źródło: https://github.com/SigmaHQ/sigma/blob/{SIGMA_COMMIT}/{self.path}. "
            f"Licencja DRL-1.1: {LICENSE_URL}."
        )


SIGMA_RULES = {
    "SIGMA-SSH-001": SigmaRule(
        "Nietypowy błąd protokołu SSH", "e76b413a-83d0-4b94-8e4c-85db4a5b8bdc",
        "rules/linux/builtin/sshd/lnx_sshd_susp_ssh.yml", "Florian Roth (Nextron Systems)",
        "Wskazuje wybrane błędy protokołu, podpisu, certyfikatu lub kryptografii w komunikacie sshd. "
        "Zachowuje listę fraz oryginału; wymaga rozpoznanego nagłówka sshd w źródle SSH lub Linux. "
        "Pomija bezpośrednie zaprzeczenie no/without i przyrostek -free; to nie jest pełna analiza znaczenia. "
        "Błąd klienta lub konfiguracji może dać taki sam komunikat; wskazanie nie potwierdza ataku.",
    ),
    "SIGMA-LNX-001": SigmaRule(
        "Utworzenie konta z UID 0", "0ac15ec3-d24f-4246-aa2a-3077bb1cf90e",
        "rules/linux/builtin/lnx_privileged_user_creation.yml", "Pawel Mazur",
        "Wskazuje komunikat useradd o nowym użytkowniku z UID=0. "
        "Zawęża oryginał: nie ocenia GID=0/10/27, ponieważ sama grupa nie określa uprawnień konta. "
        "Legalna administracja też może utworzyć takie konto; sprawdź nazwę i kontekst.",
    ),
    "SIGMA-LNX-002": SigmaRule(
        "Zatrzymanie zapory lub agenta bezpieczeństwa", "49f5dfc1-f92e-4d34-96fa-feba3f6acf36",
        "rules/linux/builtin/syslog/lnx_syslog_security_tools_disabling_syslog.yml",
        "Ömer Günal, Alejandro Ortuno, oscd.community",
        "Wskazuje komunikat systemd/init/service/rc rozpoczynający się od zatrzymywania iptables, "
        "ip6tables, firewalld, cbdaemon lub falcon-sensor. Zawęża oryginał do rozpoznanego komponentu "
        "i pełnej nazwy usługi. Zatrzymanie może wynikać z aktualizacji lub legalnej administracji.",
    ),
    "SIGMA-LNX-003": SigmaRule(
        "Utrata wpisów przez usługę logowania", "f64b6e9a-5d9d-48a5-8289-e1dd2b3876e1",
        "rules/linux/builtin/lnx_shell_susp_log_entries.yml", "Florian Roth (Nextron Systems)",
        "Wskazuje komunikat imuxsock begins to drop messages z rsyslogd/syslogd/syslog-ng. "
        "To zawężona adaptacja jednej gałęzi oryginału; pozostałych ogólnych fraz nie stosuje. "
        "Odrzucanie wiadomości ogranicza kompletność logów, ale samo nie potwierdza działania napastnika.",
    ),
    "SIGMA-LNX-004": SigmaRule(
        "Naruszenie ochrony stosu procesu", "18b042f0-2ecd-4b6e-9f8d-aa7a7e7de781",
        "rules/linux/builtin/lnx_buffer_overflows.yml", "Florian Roth (Nextron Systems)",
        "Wskazuje komunikat stack smashing detected lub komunikat jądra o próbie wykonania kodu na stosie. "
        "Zawęża oryginał: pomija długie ciągi A i historyczny wzorzec 0bin0sh1; wymaga nagłówka Linux "
        "i kontekstu komunikatu. Przyczyną może być błąd programu, niekoniecznie wykorzystanie podatności.",
    ),
    "SIGMA-APACHE-001": SigmaRule(
        "Błąd mechanizmu wątków Apache", "e9a2b582-3f6a-48ac-b4a1-6849cdc50b3c",
        "rules/web/product/apache/web_apache_threading_error.yml", "Florian Roth (Nextron Systems)",
        "Wskazuje charakterystyczną asercję __pthread_tpp_change_priority z oryginalnej reguły "
        "w rozpoznanym nagłówku dziennika błędów Apache. Samo słowo Assertion nie wystarcza. "
        "Przyczyną może być moduł Apache; nie jest to potwierdzenie wykorzystania podatności.",
    ),
}


_SYSLOG = re.compile(
    r"^(?:[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}|"
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?) "
    r"\S+ (?P<program>[\w./-]+)(?:\[\d+\])?:\s*(?P<message>.*)$"
)
_APACHE = re.compile(
    r"^\[[^\]\r\n]+\]\s+\[(?:[a-z_]+:)?(?:emerg|alert|crit|error|warn|notice|info|debug)\]"
    r"\s*(?P<message>.*)$", re.I,
)
_SSH_ERRORS = tuple(re.compile(re.escape(phrase), re.I) for phrase in (
    "unexpected internal error", "unknown or unsupported key type", "invalid certificate signing key",
    "invalid elliptic curve value", "incorrect signature", "error in libcrypto",
    "unexpected bytes remain after decoding", "fatal: buffer_get_string: bad string",
    "Local: crc32 compensation attack", "bad client public DH value", "Corrupted MAC on input",
))
_UID = re.compile(r"(?:^|[,\s])UID=([0-9]+)(?=,|\s|$)")
_STOPPING = re.compile(
    r"^stopping\s+(?:iptables|ip6tables|firewalld|cbdaemon|falcon-sensor)"
    r"(?:\.service)?(?=$|[\s:]|\.{3}|…)", re.I,
)
_DROPPING = re.compile(r"^(?:warning:\s*)?imuxsock begins to drop messages\b", re.I)
_STACK_SMASHING = re.compile(
    r"^(?:\*{3}\s*)?stack smashing detected(?:\s*\*{3})?(?:\s*:\s*.*)?$", re.I,
)
_EXEC_STACK = re.compile(r"^(?:\[[^\]\r\n]+\]\s*)?attempt to execute code on stack by\b", re.I)
_APACHE_THREAD = (
    "__pthread_tpp_change_priority: Assertion `new_prio == -1 || "
    "(new_prio >= fifo_min_prio && new_prio <= fifo_max_prio)"
).casefold()


def match_sigma_rules(source: str, raw: str) -> list[str]:
    source = source.casefold()
    if source == "apache":
        apache = _APACHE.fullmatch(raw)
        return ["SIGMA-APACHE-001"] if apache and _APACHE_THREAD in apache["message"].casefold() else []
    if source not in {"linux", "ssh"}:
        return []
    ssh = SSH.fullmatch(raw)
    if ssh:
        message = ssh["message"]
        for pattern in _SSH_ERRORS:
            for match in pattern.finditer(message):
                if re.search(r"\b(?:no|without)\s+(?:evidence of\s+)?$", message[:match.start()], re.I):
                    continue
                if not re.match(r"-free\b", message[match.end():], re.I):
                    return ["SIGMA-SSH-001"]
    if source != "linux":
        return []
    syslog = _SYSLOG.fullmatch(raw)
    if not syslog:
        return []
    program, message = syslog["program"].casefold(), syslog["message"]
    matches = []
    uid = _UID.search(message)
    if program == "useradd" and message.startswith("new user:") and uid and not uid[1].strip("0"):
        matches.append("SIGMA-LNX-001")
    if program in {"systemd", "init", "service", "rc"} and _STOPPING.match(message):
        matches.append("SIGMA-LNX-002")
    if program in {"rsyslogd", "syslogd", "syslog-ng"} and _DROPPING.match(message):
        matches.append("SIGMA-LNX-003")
    if _STACK_SMASHING.fullmatch(message) or program == "kernel" and _EXEC_STACK.match(message):
        matches.append("SIGMA-LNX-004")
    return matches
