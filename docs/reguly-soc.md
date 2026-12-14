# Reguły SOC i eksport Markdown — log-rules-v9

Katalog zawiera 181 definicji: 172 aktywne dla odpowiednich źródeł i 9 wymagających
przyszłej obsługi źródła. Nie dodano importera Sysmon, Windows Security, EVTX,
XML zdarzeń ani danych sieciowych. Tekstowy Windows Loghub nadal jest osobnym wejściem.
Dotychczasowe ID i zapisane definicje historyczne zachowano. Baza nie jest przepisywana.

## Katalog i wyniki

Katalog ma kategorie **Bezpieczeństwo**, **Infrastruktura**, **Diagnostyka**, filtry
kategorii, źródła i dostępności oraz rozwijane warunki, wymagane pola, możliwe
legalne przyczyny i pochodzenie. Dostępność oznacza implementację dla wskazanego
źródła, nie gwarancję obecności wymaganych pól w każdym pliku.

Wykrycia i anomalie mają kolumnę i filtr kategorii reguły. Filtr jest wykonywany
przed zliczaniem i stronicowaniem. Predykcje ML bez dołączonych reguł nie mają ich
kategorii. Zapisana kategoria definicji ma pierwszeństwo; starsze wskazania
korzystają z klasyfikacji znanych identyfikatorów, bez zmieniania JSON w bazie.

`LOG-001` pozostaje diagnostyką i nie wyklucza linii z modelu. Pozostałe wskazania
nadal sterują kaskadą modeli liniowych. Modele HDFS/Hadoop zachowują pełny kontekst.
Źródło oceny modelowej jest niezależne od dodatkowego wskazania diagnostycznego.
Korelacje czasowe SSH uwzględniają host oraz IP, a sukces po niepowodzeniach także
konto. Nie łączą w okno wpisów bez hosta. Uwierzytelnianie root pokazuje wynik.

## Nowe aktywne reguły Linux

| ID | Nazwa | Wymagane dane |
|---|---|---|
| SOC-LNX-001 | Zmiana harmonogramu crontab | Nagłówek cron/crontab i komunikat `(aktor) REPLACE (konto)` |
| SOC-LNX-002 | Utworzenie nowego konta | Komunikat useradd `new user:`, nazwa i UID różne od zera |
| SOC-LNX-003 | Usuwanie lub opróżnianie logów | Rozpoznany wpis sudo z aktorem i `COMMAND=` |
| SOC-LNX-004 | Manipulowanie historią poleceń | Rozpoznany wpis sudo z aktorem i `COMMAND=` |
| SOC-LNX-005 | Podejrzane polecenie reverse shell | Rozpoznany wpis sudo z aktorem i `COMMAND=` |
| SOC-LNX-006 | Podejrzany dostęp do pliku haseł | Rozpoznany wpis sudo z aktorem i `COMMAND=` |

To zawężone wzorce, nie pełny interpreter powłoki ani zbieranie jej historii.
Polecenia nie są wykonywane. Brak `COMMAND=` nie pozwala ocenić zachowań poleceń.
Metadane zachowują aktora i komendę, a uwagi analizy podają zakres dostępności.
Przy UID 0 działa istniejąca `SIGMA-LNX-001`, bez drugiego ogólnego wskazania konta.
Priorytet nowych reguł pozostaje nieoceniony; legalna administracja też może pasować.

Źródła scenariuszy: sześć adaptacji korzysta z SigmaHQ oraz
`OneDrive_1_14.12.2026.zip` (197 definicji XML w przestrzeni nazw Esecure.Vilight).
Nie skopiowano wyjątków adresów, hostów, użytkowników ani progów obcego środowiska.
Nie jest to interpreter tych XML ani pełnego języka Sigma.

Adaptacje Sigma są objęte DRL-1.1. Oryginały, autorzy i UUID:

| Scenariusz | Oryginał Sigma | UUID i autor |
|---|---|---|
| crontab | `rules/linux/builtin/cron/lnx_cron_crontab_file_modification.yml` | af202fd3-7bff-4212-a25a-fb34606cfcbe — Pawel Mazur |
| syslog | `rules/linux/builtin/lnx_clear_syslog.yml` | e09eb557-96d2-4de9-ba2d-30f712a5afd3 — Max Altgelt |
| historia | `rules/linux/builtin/lnx_shell_clear_cmd_history.yml` | fdc88d25-96fb-4b7c-9633-c0e417fdbd4e — Patrick Bareiss |
| reverse shell | `rules/linux/builtin/lnx_shell_susp_rev_shells.yml` | 738d9bcf-6999-4fdb-b4ac-3033037db8ab — Florian Roth |

Archiwum wskazuje commit `552f3fee420ef232a8e5790c4fae591847e32347`.
[Repozytorium źródłowe](https://github.com/SigmaHQ/sigma/tree/552f3fee420ef232a8e5790c4fae591847e32347/rules/linux/builtin),
[licencja DRL-1.1](https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md).
Warunki i ograniczenia adaptacji zapisują się w `rule_definitions` razem z metadanymi pochodzenia.

## Definicje wymagające obsługi źródła

| ID | Scenariusz XML | Wymagana integracja |
|---|---|---|
| SOC-WIN-001 | WIN_006: seria nieudanych logowań | Windows Security i korelacja |
| SOC-WIN-002 | WIN_001: dodanie do grupy uprzywilejowanej | Windows Security i polityka grup |
| SOC-WIN-003 | WIN_065: polecenie zatrzymania Defendera | Windows Security / Sysmon |
| SOC-SYS-001 | SYS_024: SQL Server uruchamia powłokę | Sysmon |
| SOC-SYS-002 | SYS_012: usunięcie pliku EVTX | Sysmon |
| SOC-SYS-003 | SYS_022: PowerShell w kluczu autostartu | Sysmon |
| SOC-NET-001 | NET_003: podejrzenie skanowania portów | Telemetria sieciowa i korelacja |
| SOC-NET-002 | NET_020: dozwolony ruch RDP z Internetu | Logi zapory i kierunek ruchu |
| SOC-NET-003 | NET_024: dozwolony ruch do portów baz | Logi zapory i kierunek ruchu |

Te dziewięć pozycji ma tylko definicje opisowe. Nie ma implementacji detekcji
ani automatycznego uruchamiania na logach Loghub. Brak ich alertu nie jest wynikiem oceny.

## Sprawdzenie w dashboardzie

1. Przebuduj API i dashboard: `docker compose up --build -d api dashboard`.
2. W katalogu wybierz kategorię Bezpieczeństwo; następnie dostępność Wymaga obsługi źródła.
3. Prześlij `data/samples/soc_linux.log` jako Linux. To syntetyczne zapisy, nie skrypt.
   Pierwsze sześć linii wskazuje kolejno sześć nowych reguł; pozostałe są przypadkami kontrolnymi.
   Inne reguły/model mogą niezależnie ocenić te same wpisy.
4. W Wykryciach i anomaliach sprawdź kategorię i szczegóły reguły.
5. Przygotuj raport, otwórz szczegóły i pobierz Markdown. Z historii działa ten sam eksport.

## Eksport Markdown

Przycisk **Pobierz Markdown** jest obok JSON w szczegółach zapisanych raportów.
Eksport nie uruchamia Ollamy, modelu ani detekcji i nie zapisuje zmian do bazy.
Obsługuje bieżącą strukturę i starszy format podsumowania/rekomendacji.
Zawiera metadane, zakres, zapisany priorytet, treść, dołączone reguły/modele,
grupy, podgląd pierwszych 20 zachowanych źródeł i fakty o przygotowaniu raportu.
Licznik jawnie wskazuje zakres podglądu; pełne źródła pozostają w JSON.
Treść tekstowa jest escapowana, a ogrodzenia bloków kodu dopasowywane do logów.

Testy: `tests/test_soc_rules.py`, `tests/test_markdown_export.py` oraz pełny zestaw pytest.
Sprawdzają dopasowania, przypadki negatywne, brak wykonywania przyszłych reguł,
pochodzenie, kaskadę, korelację hostów, filtry i eksport. Nie są pomiarem jakości
detekcji na rzeczywistych incydentach.
