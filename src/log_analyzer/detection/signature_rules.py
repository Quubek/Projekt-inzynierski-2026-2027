"""Source-scoped, explicit text signatures; a match is only a signal to review."""

import re
from collections import defaultdict


# The position of each entry is part of its persisted rule ID; never reorder it.
_SIGNATURES = {
    ("linux", "bgl", "thunderbird", "mac", "apache", "windows", "android v1", "android v2",
     "hadoop", "spark", "openstack", "zookeeper", "hpc", "hdfs", "hdfs_v1", "hdfs v2", "ssh", "healthapp", "proxifier"): [
        ("Panic jądra", r"\bkernel panic\b"),
        ("Krytyczny błąd jądra", r"\bkernel oops\b"),
        ("Proces zabity z braku pamięci", r"\bout of memory:\s*killed process\b"),
        ("Uruchomienie mechanizmu OOM", r"\binvoked oom-killer\b"),
        ("System plików tylko do odczytu", r"\bread-only file system\b"),
        ("Przekroczony limit miejsca", r"\bdisk quota exceeded\b"),
        ("Błąd wejścia-wyjścia", r"\binput/output error\b"),
        ("Błąd wejścia-wyjścia urządzenia", r"\bi/o error\b"),
        ("Niedostępny system plików", r"\bstale file handle\b"),
        ("Odrzucone połączenie", r"\bconnection refused\b"),
        ("Zresetowane połączenie", r"\bconnection reset by peer\b"),
        ("Niedostępna trasa sieciowa", r"\bno route to host\b"),
        ("Nieosiągalna sieć", r"\bnetwork is unreachable\b"),
        ("Nieosiągalny host", r"\bhost is unreachable\b"),
        ("Wyczerpane deskryptory", r"\btoo many open files\b"),
        ("Błąd magistrali", r"\bbus error\b"),
        ("Naruszenie ochrony pamięci", r"\bsegmentation fault\b"),
        ("Nielegalna instrukcja", r"\billegal instruction\b"),
        ("Przerwanie zrzutem pamięci", r"\bcore dumped\b"),
        ("Niespójność danych", r"\bchecksum mismatch\b"),
    ],
    ("bgl",): [
        ("BGL: nieskorygowany błąd ECC", r"\buncorrectable (?:memory )?ecc\b"),
        ("BGL: błąd machine check", r"\bmachine check interrupt\b"),
        ("BGL: awaria sieci torus", r"\btorus network failure\b"),
        ("BGL: utrata węzła obliczeniowego", r"\bcompute node stopped responding\b"),
        ("BGL: awaria pamięci DDR", r"\bddr: excessive soft failures\b"),
        ("BGL: brak modułu zasilania", r"\bpower module not detected\b"),
        ("BGL: przegrzanie węzła", r"\bnode temperature critical\b"),
        ("BGL: błąd ładowania programu", r"\bciod: error loading\b"),
        ("BGL: nieudane chdir", r"\bciod: login chdir\b.{0,200}\bfailed\b"),
        ("BGL: uszkodzenie pamięci", r"\bmemory parity error uncorrectable\b"),
        ("BGL: przekroczenie czasu komunikacji", r"\bcollective operation timed out\b"),
        ("BGL: utrata zasilania węzła", r"\bnode power supply failure\b"),
    ],
    ("thunderbird",): [
        ("Thunderbird: błąd systemu EXT", r"\bext[234]-fs error\b"),
        ("Thunderbird: przerwanie systemu EXT", r"\bext[234]-fs abort\b"),
        ("Thunderbird: błąd urządzenia SCSI", r"\bscsi error\b"),
        ("Thunderbird: reset magistrali SCSI", r"\bscsi bus reset\b"),
        ("Thunderbird: nieskorygowany ECC", r"\buncorrectable ecc error\b"),
        ("Thunderbird: wyjątek procesora", r"\bcpu machine check exception\b"),
        ("Thunderbird: odłączony dysk", r"\bdisk i/o error device offline\b"),
        ("Thunderbird: utrata łącza", r"\bnetwork link failure\b"),
        ("Thunderbird: uszkodzenie systemu plików", r"\bfilesystem corruption detected\b"),
        ("Thunderbird: błąd kontrolera MPT", r"\bmpt controller failure\b"),
    ],
    ("apache",): [
        ("Apache: brak gniazda nasłuchu", r"\bno listening sockets available\b"),
        ("Apache: brak powiązania adresu", r"\bmake_sock: could not bind to address\b"),
        ("Apache: niepoprawna konfiguracja", r"\bsyntax error on line\b"),
        ("Apache: niedostępny plik konfiguracji", r"\bcould not open configuration file\b"),
        ("Apache: niepoprawny certyfikat", r"\bcertificate verify failed\b"),
        ("Apache: wygasły certyfikat", r"\bcertificate has expired\b"),
        ("Apache: brak klucza certyfikatu", r"\bprivate key does not match\b"),
        ("Apache: wyczerpane procesy robocze", r"\bserver reached maxrequestworkers\b"),
        ("Apache: przekroczony limit klientów", r"\bserver reached maxclients\b"),
        ("Apache: przerwany proces potomny", r"\bchild process .{1,40} exited with status\b"),
        ("Apache: błąd serwera upstream", r"\bproxy: error reading status line from remote server\b"),
        ("Apache: timeout upstream", r"\bproxy: timeout\b"),
    ],
    ("windows",): [
        ("Windows: niedostępny wolumin", r"\bvolume is offline\b"),
        ("Windows: uszkodzony system NTFS", r"\bntfs file system corruption\b"),
        ("Windows: ponowiony odczyt dysku", r"\bthe io operation at logical block address .{1,80} was retried\b"),
        ("Windows: zresetowany kontroler", r"\breset to device .{1,80} was issued\b"),
        ("Windows: usługa zakończona nieoczekiwanie", r"\bservice terminated unexpectedly\b"),
        ("Windows: timeout usługi", r"\bservice did not respond to the start or control request\b"),
        ("Windows: nieoczekiwane zamknięcie", r"\bprevious system shutdown .{0,80} was unexpected\b"),
        ("Windows: niebieski ekran", r"\bcomputer has rebooted from a bugcheck\b"),
        ("Windows: nieudana aktualizacja", r"\bwindows update failed to install\b"),
        ("Windows: zablokowane konto", r"\buser account was locked out\b"),
        ("Windows: brak zaufania domeny", r"\btrust relationship .{0,80} failed\b"),
        ("Windows: błąd dziennika zdarzeń", r"\bevent log file is corrupt\b"),
    ],
    ("android v1", "android v2"): [
        ("Android: brak odpowiedzi aplikacji", r"\banr in\b"),
        ("Android: zawieszony system", r"\bsystem_server watchdog timeout\b"),
        ("Android: awaria procesu natywnego", r"\bfatal signal \d+ \([^)]+\)"),
        ("Android: błąd SQLite", r"\bdatabase disk image is malformed\b"),
        ("Android: pełna baza SQLite", r"\bsqlitefull(?:exception)?\b"),
        ("Android: błąd otwarcia bazy", r"\bsqlitecantopen(?:database)?exception\b"),
        ("Android: brak pozwolenia", r"\bpermission denial:"),
        ("Android: śmierć procesu systemowego", r"\bsystem server has died\b"),
        ("Android: utrata usługi Binder", r"\bbinder has died\b"),
        ("Android: błąd transakcji Binder", r"\btransaction failed on small parcel\b"),
        ("Android: nieprawidłowy pakiet", r"\bfailed to parse package\b"),
        ("Android: brak miejsca w pamięci", r"\bfailed to allocate a .{1,40} byte allocation\b"),
    ],
    ("linux",): [
        ("Linux: błąd systemu EXT", r"\bext[234]-fs error\b"),
        ("Linux: przerwanie EXT", r"\bext[234]-fs abort\b"),
        ("Linux: błąd systemu XFS", r"\bxfs .{0,80} metadata corruption\b"),
        ("Linux: błąd systemu Btrfs", r"\bbtrfs error\b"),
        ("Linux: awaria usługi systemd", r"\bfailed to start .{1,120}\.service\b"),
        ("Linux: wynik usługi systemd", r"\bservice: failed with result\b"),
        ("Linux: awaria jądra procesu", r"\bprocess .{1,80} segfault at\b"),
        ("Linux: błąd nośnika", r"\bmedium error, dev\b"),
        ("Linux: błąd bloku", r"\bblk_update_request: i/o error\b"),
        ("Linux: wyłączony interfejs", r"\blink is down\b"),
        ("Linux: odrzucone sudo", r"\bsudo: .{0,120} authentication failure\b"),
        ("Linux: brak możliwości montowania", r"\bmount: .{1,120} wrong fs type\b"),
    ],
    ("hadoop",): [
        ("Hadoop: utrata kontenera", r"\bcontainer killed by the applicationmaster\b"),
        ("Hadoop: nieudany kontener", r"\bcontainer exited with a non-zero exit code\b"),
        ("Hadoop: awaria zadania", r"\btask attempt .{1,100} failed\b"),
        ("Hadoop: zadanie wyczerpało próby", r"\btask failed \d+ times\b"),
        ("Hadoop: odrzucona aplikacja", r"\bapplication .{1,100} failed \d+ times\b"),
        ("Hadoop: brak NodeManagera", r"\bnodemanager is not reachable\b"),
        ("Hadoop: utrata NodeManagera", r"\bnodemanager lost\b"),
        ("Hadoop: błąd shuffle", r"\bshuffle error\b"),
        ("Hadoop: wyczerpana pamięć kontenera", r"\bcontainer is running beyond physical memory limits\b"),
        ("Hadoop: brak replik bloku", r"\bno live nodes contain (?:the )?block\b"),
        ("Hadoop: nieudany zapis HDFS", r"\bcould not be replicated to any nodes\b"),
        ("Hadoop: awaria ApplicationMaster", r"\bapplicationmaster exited with exitcode\b"),
    ],
    ("spark",): [
        ("Spark: utrata wykonawcy", r"\bexecutor lost\b"),
        ("Spark: utrata pulsu wykonawcy", r"\bexecutor heartbeat timed out\b"),
        ("Spark: wyczerpane próby zadania", r"\btask .{1,80} failed \d+ times\b"),
        ("Spark: przerwany etap", r"\bstage .{1,80} failed and was aborted\b"),
        ("Spark: anulowany job", r"\bjob aborted due to stage failure\b"),
        ("Spark: niedostępny blok shuffle", r"\bfailed to fetch shuffle block\b"),
        ("Spark: utrata pliku shuffle", r"\bmissing an output location for shuffle\b"),
        ("Spark: błąd pobierania danych", r"\bfetchfailedexception\b"),
        ("Spark: brak pamięci wykonawcy", r"\bexecutor ran out of memory\b"),
        ("Spark: problem serializacji", r"\btask not serializable\b"),
        ("Spark: awaria BlockManager", r"\bblockmanager .{0,80} failed\b"),
        ("Spark: utrata sterownika", r"\bdriver process exited\b"),
    ],
    ("openstack",): [
        ("OpenStack: brak hosta", r"\bno valid host was found\b"),
        ("OpenStack: nieudane uruchomienie VM", r"\binstance failed to spawn\b"),
        ("OpenStack: błąd komunikacji z hypervisorem", r"\bfailed to connect to the hypervisor\b"),
        ("OpenStack: nieudany wolumin", r"\bfailed to attach volume\b"),
        ("OpenStack: timeout zadania", r"\btimed out waiting for instance\b"),
        ("OpenStack: błąd migracji", r"\blive migration failed\b"),
        ("OpenStack: błąd sieci VM", r"\bfailed to allocate the network\b"),
        ("OpenStack: błąd obrazu", r"\bimage download failed\b"),
        ("OpenStack: niedostępne API", r"\bservice unavailable \(http 503\)"),
        ("OpenStack: nieudane uwierzytelnienie", r"\bauthentication failed for user\b"),
        ("OpenStack: brak zasobów", r"\binsufficient compute resources\b"),
        ("OpenStack: błąd bazy danych", r"\bdbconnectionerror\b"),
    ],
    ("zookeeper",): [
        ("ZooKeeper: utrata kworum", r"\bquorum lost\b"),
        ("ZooKeeper: wygasła sesja", r"\bsession expired\b"),
        ("ZooKeeper: brak lidera", r"\bunable to find a leader\b"),
        ("ZooKeeper: nieudana elekcja", r"\bleader election failed\b"),
        ("ZooKeeper: utrata obserwatora", r"\bfollower disconnected\b"),
        ("ZooKeeper: błąd snapshotu", r"\bfailed to load snapshot\b"),
        ("ZooKeeper: błąd dziennika transakcji", r"\btransaction log write failed\b"),
        ("ZooKeeper: odrzucone uwierzytelnienie", r"\bauthentication failed for session\b"),
        ("ZooKeeper: uszkodzony dziennik", r"\btransaction log is corrupt\b"),
        ("ZooKeeper: brak połączenia z peerem", r"\bcannot open channel to\b"),
    ],
    ("mac",): [
        ("macOS: panic jądra", r"\bpanic\(cpu \d+ caller\b"),
        ("macOS: nieudany backup", r"\bbackup failed with error\b"),
        ("macOS: brak montowania woluminu", r"\bfailed to mount volume\b"),
        ("macOS: nieudane uruchomienie usługi", r"\bservice exited with abnormal code\b"),
        ("macOS: błąd dysku", r"\bdisk i/o error\b"),
        ("macOS: odrzucona autoryzacja", r"\bauthorization denied\b"),
    ],
}


SIGNATURES = {}
_BY_SOURCE = defaultdict(list)
for group_number, (sources, definitions) in enumerate(_SIGNATURES.items(), 1):
    for number, (name, pattern) in enumerate(definitions, 1):
        rule_id = f"SIG-{group_number:02}-{number:02}"
        SIGNATURES[rule_id] = (name, pattern, sources)
        compiled = re.compile(pattern, re.I)
        for source in sources:
            _BY_SOURCE[source].append((rule_id, compiled))


def match_signatures(source: str, text: str) -> list[str]:
    matches = []
    for rule_id, pattern in _BY_SOURCE.get(source.casefold(), ()):
        for match in pattern.finditer(text):
            before, after = text[:match.start()], text[match.end():]
            if re.search(r"\b(?:no|without)\s+(?:evidence of\s+)?$", before, re.I):
                continue
            if re.match(r"-free\b", after, re.I):
                continue
            matches.append(rule_id)
            break
    return matches
