# Wybrane reguły SigmaHQ — adaptacje projektu

Wersja katalogu: `log-rules-v8`. Dodano sześć pozycji `SIGMA-*`; katalog zawiera
łącznie 166 reguł i sygnatur. Zachowano stare identyfikatory `SIG-*` i opisy v7.
Historyczne analizy nie są ponownie oceniane; nowe reguły działają po nowym imporcie.

## Pochodzenie

Źródłem jest przekazany plik `sigma_all_rules.zip` (3302 reguły). `version.txt`
podaje datę wydania 2026-07-09 i commit
`552f3fee420ef232a8e5790c4fae591847e32347`.
Nie dodano interpreterów YAML ani obsługi całego języka Sigma.
Implementacja w `detection/sigma_rules.py` zawiera sześć jawnych adaptacji.

Oryginalne reguły są objęte
[Detection Rule License (DRL) 1.1](https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md).
Autorzy, oryginalne UUID, odnośniki i informacja o adaptacji są zachowane
w opisach katalogu oraz `rule_definitions` zapisywanych ze wskazaniem i raportem.
Wszystkie sześć oryginałów ma w archiwum status `test`; nie jest to potwierdzenie
skuteczności na danych projektu. Priorytet nowych wskazań pozostaje `unassessed`.

## Zakres

| ID projektu | Nazwa | Oryginał Sigma i autorzy |
|---|---|---|
| `SIGMA-SSH-001` | Nietypowy błąd protokołu SSH | `e76b413a-83d0-4b94-8e4c-85db4a5b8bdc`; Florian Roth (Nextron Systems) |
| `SIGMA-LNX-001` | Utworzenie konta z UID 0 | `0ac15ec3-d24f-4246-aa2a-3077bb1cf90e`; Pawel Mazur |
| `SIGMA-LNX-002` | Zatrzymanie zapory lub agenta bezpieczeństwa | `49f5dfc1-f92e-4d34-96fa-feba3f6acf36`; Ömer Günal, Alejandro Ortuno, oscd.community |
| `SIGMA-LNX-003` | Utrata wpisów przez usługę logowania | `f64b6e9a-5d9d-48a5-8289-e1dd2b3876e1`; Florian Roth (Nextron Systems) |
| `SIGMA-LNX-004` | Naruszenie ochrony stosu procesu | `18b042f0-2ecd-4b6e-9f8d-aa7a7e7de781`; Florian Roth (Nextron Systems) |
| `SIGMA-APACHE-001` | Błąd mechanizmu wątków Apache | `e9a2b582-3f6a-48ac-b4a1-6849cdc50b3c`; Florian Roth (Nextron Systems) |

### Różnice względem oryginałów

- SSH: zachowano 11 fraz, ale wymagany jest nagłówek `sshd` w źródle SSH/Linux.
  Pomijane są bezpośrednie zaprzeczenia `no`/`without` i przyrostek `-free`.
- Konto: wymagany jest komunikat `useradd: new user:` z osobnym polem `UID=0`.
  Pominięto warunki `GID=0/10/27`; grupa sama nie określa uprawnień konta.
- Zatrzymanie ochrony: wymagany jest komponent systemd/init/service/rc,
  początek komunikatu `Stopping` oraz pełna nazwa jednej z pięciu usług oryginału.
  Nazwa `firewalld-backup` nie jest traktowana jak `firewalld`.
- Utrata logów: wybrano wyłącznie `imuxsock begins to drop messages`
  w komunikacie rsyslogd/syslogd/syslog-ng, opcjonalnie po `warning:`.
- Stos: wybrano komunikat `stack smashing detected` oraz jądra
  `attempt to execute code on stack by`. Pominięto ciągi `AAAA...` i `0bin0sh1`.
- Apache: zachowano charakterystyczną frazę asercji, ale wymagany jest nagłówek
  dziennika błędów Apache. Samo słowo `Assertion` nie wystarcza.

Reguły Linux wymagają nagłówka syslog z czasem, hostem i komponentem; przy ręcznym
imporcie wybierz **Linux**, a nie **SSH** dla wpisów useradd/systemd/rsyslogd/kernel.
Rozpoznawanie automatyczne i API trybu mieszanego uwzględniają useradd, systemd
i komponenty syslog w tradycyjnym nagłówku. Sam komponent kernel jest niejednoznaczny
w trybie mieszanym; w takim przypadku wybierz Linux ręcznie. Nie jest to obsługa
wszystkich formatów journald.

Kaskada pozostaje bez zmian: wskazane linie nie trafiają do modelu liniowego,
natomiast HDFS/Hadoop zachowują pełny kontekst grup. Wskazanie jest sygnałem do
weryfikacji, także przy legalnej administracji. Testy dopasowania nie mierzą
Precision/Recall/F1 na rzeczywistych, oznaczonych incydentach.

## Sprawdzenie w dashboardzie

Po przebudowie usług poleceniem `docker compose up --build api dashboard`:

1. W **Katalogu reguł** wyszukaj `SIGMA-` — powinno być sześć pozycji.
2. Zaimportuj `data/samples/sigma_ssh.log` jako SSH: reguła `SIGMA-SSH-001` dotyczy linii 1.
3. Zaimportuj `data/samples/sigma_linux.log` jako Linux: cztery reguły `SIGMA-LNX-*`
   dotyczą kolejno linii 1–4.
4. Zaimportuj `data/samples/sigma_apache.log` jako Apache: `SIGMA-APACHE-001` dotyczy linii 1.
5. Otwórz wskazanie i opis reguły; sprawdź źródło, autora i powiązany wpis.

Pliki są syntetycznymi przykładami komunikatów. Nie wykonują opisanych operacji.
Modele i inne reguły mogą dodatkowo wskazać pozostałe wpisy; oczekiwane powyżej
wyniki dotyczą wyłącznie nowych identyfikatorów `SIGMA-*`.

## Testy

```powershell
$env:PYTHONPATH = "$PWD\src"
.\.venv\Scripts\python.exe -m pytest tests/test_sigma_rules.py tests/test_rule_descriptions.py -q
.\.venv\Scripts\python.exe -m pytest -q
```

Testy sprawdzają warunki pozytywne i negatywne, źródło i komponent, brak
duplikowania przez `LOG-001`, rozpoznawanie źródła, filtrowanie wejścia modelu,
import plików, zapis/odczyt analizy i raportu, wyszukiwanie w dashboardzie
oraz zachowanie opisów historycznych. Bazy i odpowiedzi LLM są testowe.
Wspólne wzorce nagłówków znajdują się w `parsing/headers.py`, bez importowania
Drain3. Test `test_dashboard_dependencies.py` uruchamia dashboard i katalog reguł
z zablokowanym dostępem do bibliotek backendu, zgodnie z osobnymi zależnościami kontenerów.
