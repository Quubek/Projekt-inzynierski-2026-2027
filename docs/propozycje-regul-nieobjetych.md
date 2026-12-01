# Kandydaci na reguły niewystępujące w katalogu i nieegzekwowane przez modele

## Zakres i sposób interpretacji

Dokument porównuje aktualny kod katalogu i detektora reguł z adapterami oraz
rejestrem modeli w `src/log_analyzer/detection/`. To lista kandydatów do
walidacji; pozycje oznaczone **zaimplementowana** są aktywne w aplikacji.
Żaden opisany warunek sam w sobie nie oznacza ataku lub awarii.
Progi należy dobrać na właściwych danych, a każde wskazanie powinno zachować
zdarzenia źródłowe i uzasadnienie.

Warto rozróżnić trzy rzeczy:

1. **Brak w katalogu** oznacza brak jawnej definicji i identyfikatora reguły.
2. **Brak jako jawnego warunku modelu** oznacza, że model nie wykonuje opisanej
   logiki korelacyjnej. Model może mimo to uznać pojedynczy wiersz lub blok za
   nietypowy; nie jest to równoważne wdrożeniu reguły.
3. **Brak danych wejściowych** oznacza, że parser lub format modelu nie dostarcza
   obecnie potrzebnych pól. Taką regułę można wdrożyć dopiero po rozszerzeniu
   parsera, danych lub integracji.

Reguły proponowane poniżej nie są obecnie w katalogu. Nie są też zapisane w
modelach jako sprawdzalne, deterministyczne warunki. Modele nadzorowane uczą się
z etykiet na poziomie właściwym dla danego zbioru. Isolation Forest ocenia
odstępstwo pojedynczej linii od próbki treningowej. Żaden z tych faktów nie
dowodzi, że model zauważy określoną korelację, okno czasowe albo sekwencję.

## Co już istnieje

W `detection/catalog.py` jest obecnie 11 aktywnych reguł w wersji
`log-rules-v2`:

| ID | Obecny warunek | Istotne ograniczenie |
|---|---|---|
| `HDFS-001` | Wpis `Got exception while serving` jest zgłaszany jako problem udostępniania bloku. | To pojedynczy typ wyjątku; inne błędy transferu, weryfikacji, replikacji czy NameNode nie są objęte regułą. |
| `HDFS-002` | Co najmniej 3 takie wyjątki jednego węzła w oknie 300 sekund. | Liczone są wyłącznie wyjątki z HDFS-001; próg i okno są demonstracyjne. |
| `HDFS-003` | Jedno żądanie `BLOCK* ask ... to delete` zawiera co najmniej 50 różnych BlockID. | To liczba bloków w pojedynczym komunikacie, a nie nietypowa częstość lub potwierdzone usunięcie. |
| `HDFS-006` | Jawny komunikat o uszkodzeniu, błędzie checksum, nieprawidłowym bloku lub nieudanej weryfikacji. | Wskazanie pojedynczej linii; nie porównuje replik. |
| `HDFS-007` | Co najmniej 3 błędne operacje przypisane do tego samego BlockID w dostarczonej paczce. | Nie wymaga czasu i nie dowodzi ciągłości problemu; próbka może być niekompletna. |
| `HDFS-008` | Jawny wyjątek/timeout/błąd związany z transferem, replikacją lub operacją blokową. | Wzorzec tekstowy; nie łączy requestu z wynikiem operacji. |
| `SSH-001` | Co najmniej 5 nieudanych uwierzytelnień z jednego IP w 300 sekund. | Wymaga roku dla typowego syslog bez roku; mogą to być błędy użytkownika lub automatyzacji. |
| `SSH-002` | Co najmniej 5 różnych kont, do których próbowano logować się z jednego IP w 300 sekund. | Sygnał sprayingu, nie jego potwierdzenie. |
| `SSH-003` | Co najmniej 3 próby dla nieistniejących kont z jednego IP w 300 sekund. | Komunikat `Invalid user` lub wariant `Failed password for invalid user`. |
| `SSH-004` | Sukces po co najmniej 3 nieudanych próbach dla tego samego konta i IP w 300 sekund. | Zadziała tylko przy wiarygodnych czasach i korelowalnych nazwach kont. |
| `SSH-006` | Próba logowania jako `root`, udana lub nieudana. | Może być dozwolona przez lokalną politykę; wymaga weryfikacji. |

Parser rozpoznaje ponadto kilka rodzajów zdarzeń HDFS, m.in. transfer,
odebranie, weryfikację, rejestrację, alokację, zaplanowanie usunięcia,
replikację i zakończenie PacketRespondera. Samo rozpoznanie typu **nie oznacza**,
że istnieje reguła analizująca jego poprawność, kolejność, wynik lub częstotliwość.

## Modele dostępne obecnie i granica ich pokrycia

| Rodzina modeli | Co model dostaje i zwraca | Czego nie należy uznawać za pokryte |
|---|---|---|
| HDFS_v1 baseline oraz Count/TF-IDF + Logistic Regression i TF-IDF + LinearSVC | Surowe linie grupowane po BlockID albo dopasowane szablony E1–E29; wynik normal/anomalia dla bloku. | Jawna przyczyna, źródłowa operacja, kolejność pełnego cyklu, relacje między hostami, wolumen w oknie czasu, tożsamość użytkownika i dowód awarii. Warianty E1–E29 zależą od dopasowania szablonów; reprezentacja licznikowa nie modeluje kolejności. |
| HDFS_v3 TraceBench Logistic Regression / LinearSVC | Wiersze liczników cech TraceBench; etykieta śladu. | Konkretna reguła operacyjna ani wyjaśnienie, który węzeł lub komunikat spowodował wynik. To odrębny format wejściowy, nie surowy HDFS.log. |
| BGL alert classifier | Każda linia BGL osobno; alert / brak alertu. | Korelacja linii po węźle i czasie, sekwencja awarii, liczba restartów czy zależności między komponentami. |
| Hadoop application classifier | Wklejone logi jednej aplikacji/job złączone w jedną próbkę; klasyfikacja aplikacji. | Ocena poszczególnych zadań, root cause, liczba retry, kolejność faz, trend czasu i wskazanie konkretnej linii jako przyczyny. |
| OpenStack line classifier | Pojedyncza znormalizowana linia; klasyfikacja związana z etykietami instancji z treningu. | Zdarzenia z wielu linii skorelowane po tenant/VM, sekwencja lifecycle i jawna reguła API/uwierzytelniania. |
| Isolation Forest: Android v1/v2, Apache, HDFS v2, HPC, HealthApp, Linux, macOS, Proxifier, Spark, SSH, Thunderbird, Windows, ZooKeeper | Pojedyncza znormalizowana linia w formacie danego źródła; odstępstwo od treningowej próbki tekstu. | Gwarancja wykrycia konkretnego zdarzenia. Model jest nienadzorowany, wynik nie jest prawdopodobieństwem ani etykietą zweryfikowanego ataku; nie agreguje samodzielnie zdarzeń po użytkowniku, hoście, VM ani czasie. |

## Propozycje reguł HDFS

Poniższe identyfikatory są **robocze** i nie zostały dodane do aplikacji.

### HDFS-004 — nieudana lub niepotwierdzona replikacja bloku

- **Warunek do zbadania:** żądanie replikacji dla bloku nie ma odpowiadającego
  mu transferu, odbioru, weryfikacji i rejestracji w uzgodnionym czasie; albo
  w krótkim oknie następują powtarzające się próby replikacji tego samego bloku.
- **Dane potrzebne:** BlockID, źródłowy i docelowy DataNode, czas, korelacyjny
  identyfikator operacji oraz komplet logów ze wszystkich uczestniczących węzłów.
- **Czego brakuje:** parser rozpoznaje żądanie replikacji, ale nie wiąże całej
  transakcji ani jej terminalnego wyniku. Pojedyncze żądanie może być normalne.
- **Modele:** klasyfikator HDFS może oznaczyć blok jako anomalię, lecz nie
  potwierdza braku odpowiedzi ani nie rekonstruuje transakcji.

### HDFS-005 — niekompletny cykl utworzenia lub odbioru bloku

- **Warunek do zbadania:** po alokacji/rozpoczęciu transferu nie następuje
  odebranie, weryfikacja i rejestracja bloku w zadanym limicie czasu; wykryć
  także powtarzające się restartowanie tego samego etapu.
- **Dane potrzebne:** BlockID, typy zdarzeń, hosty, czasy, kompletność źródła
  i definicja prawidłowych przejść stanu.
- **Czego brakuje:** obecny wynik informuje o pojedynczych zdarzeniach, ale nie
  kontroluje maszyny stanów ani brakujących wpisów. Brak wpisu może oznaczać
  ucięty plik, a nie awarię.
- **Modele:** HDFS_v1 zliczający identyfikatory zdarzeń nie widzi wiarygodnie
  kolejności; TraceBench wymaga osobnego CSV cech.

### HDFS-006 — błąd integralności, checksum lub weryfikacji bloku — zaimplementowana

- **Warunek do zbadania:** wyraźny komunikat o checksum mismatch, uszkodzonych
  danych, nieudanej weryfikacji albo powtarzających się niezgodnościach tego
  samego BlockID na różnych DataNode.
- **Dane potrzebne:** wynik weryfikacji (sukces/porażka), BlockID, DataNode,
  repliki, czas, oczekiwany i otrzymany checksum, jeśli log go zawiera.
- **Czego brakuje:** parser rozpoznaje `Verification succeeded`, ale nie ma
  jawnej kategorii błędu weryfikacji ani porównania replik.
- **Modele:** anomalia bloku nie oznacza, że model wykrył uszkodzenie ani
  wskazał checksum jako przyczynę.

### HDFS-007 — powtarzające się nieudane operacje na tym samym bloku — zaimplementowana

- **Warunek do zbadania:** kilka błędów transferu/odczytu/usuwania/replikacji
  tego samego BlockID, niezależnie od tego, czy pochodzą z jednego węzła czy
  z wielu węzłów.
- **Dane potrzebne:** BlockID, typ i wynik operacji, node/peer, czasy,
  identyfikator żądania i znacznik powodzenia po ponowieniu.
- **Czego brakuje:** HDFS-001 grupuje tylko serving exception według węzła;
  inne typy błędów i grupowanie według bloku nie są objęte katalogiem.
- **Modele:** model bloku daje jedną klasyfikację, a nie liczbę prób, ich
  rozrzut między węzłami ani sukces po retry.

### HDFS-008 — transfer lub odbiór bloku zakończony błędem — zaimplementowana

- **Warunek do zbadania:** nieudany transfer, przerwany odbiór, socket timeout,
  reset połączenia albo powtarzane rozpoczęcie transferu bez zakończenia.
- **Dane potrzebne:** wyraźny typ błędu, źródło i cel transferu, BlockID, czasy,
  status terminalny oraz komplet danych z obu stron.
- **Czego brakuje:** `block_transfer`, `block_receiving` i `block_received`
  są rozpoznawane, ale sam parser nie ma reguły ich skuteczności. Zakończenie
  PacketRespondera nie jest samo w sobie błędem.
- **Modele:** Isolation Forest HDFS_v2 jest modelem pojedynczych linii, a
  HDFS_v1 jest klasyfikatorem bloku; żaden nie potwierdza timeoutu transferu.

### HDFS-009 — nietypowa seria żądań usuwania

- **Warunek do zbadania:** liczba żądań usuwania przekracza próg dla jednego
  węzła, bloku, procesu lub przedziału czasu; wykryć burst i odchylenie od
  harmonogramu, nie tylko duży pojedynczy request.
- **Dane potrzebne:** liczba i lista BlockID, host, inicjator/użytkownik,
  timestamp, źródło requestu, dozwolone okna utrzymaniowe.
- **Czego brakuje:** HDFS-003 liczy tylko bloki w pojedynczym komunikacie
  `BLOCK* ask ... to delete`. Nie agreguje wielu komunikatów i nie ma kontekstu
  planowanych prac.
- **Modele:** model nie egzekwuje progu usunięć, harmonogramu ani tożsamości
  inicjatora.

### HDFS-010 — rozbieżność między żądaniem a skutkiem usunięcia

- **Warunek do zbadania:** usunięcie jest potwierdzane bez wcześniejszego
  żądania, żądanie pozostaje bez wyniku albo komunikaty wskazują niezgodne
  BlockID lub host.
- **Dane potrzebne:** request, `NameSystem.delete`, `Deleting block`, stan
  rejestru NameNode, host i correlation ID.
- **Czego brakuje:** parser kategoryzuje żądanie i zaplanowanie/usuwanie, ale
  nie łączy ich w jedną operację ani nie rozróżnia skutecznego usunięcia od
  komunikatu opisującego etap.
- **Modele:** klasyfikacja anomalii bloku nie jest kontrolą zgodności requestu
  ze skutkiem.

### HDFS-011 — awaria lub przeciążenie węzła widoczne w wielu operacjach

- **Warunek do zbadania:** skok błędów/timeoutów dla jednego DataNode, korelacja
  z wieloma BlockID, restart procesu, utrata heartbeat albo pogorszenie
  opóźnień w określonym oknie.
- **Dane potrzebne:** host i rola, poziomy logów, typy błędów, heartbeaty,
  metryki obciążenia, czasy i kompletność danych z klastra.
- **Czego brakuje:** HDFS-002 liczy tylko jeden typ serving exception. Nie ma
  reguły korelującej różne sygnały lub alertu opartego na metrykach.
- **Modele:** HDFS_v1 klasyfikuje blok, więc wiele bloków na tym samym
  uszkodzonym węźle nie tworzy samoistnie diagnozy węzła.

### HDFS-012 — brak lub sprzeczność replik

- **Warunek do zbadania:** liczba dostępnych replik spada poniżej polityki,
  repliki zgłaszają sprzeczny stan albo ten sam BlockID jest stale przenoszony
  między węzłami.
- **Dane potrzebne:** oczekiwana liczba replik, raport NameNode, stan DataNode,
  topologia/rack, BlockID i czas.
- **Czego brakuje:** surowe linie bez stanu metadanych nie wystarczą do
  wiarygodnego stwierdzenia under-replication.
- **Modele:** żaden z artefaktów nie otrzymuje aktualnego stanu replik jako
  wejścia decyzyjnego.

### HDFS-013 — nietypowa operacja uprzywilejowana lub zmiana konfiguracji

- **Warunek do zbadania:** nietypowy użytkownik/proces zmienia konfigurację,
  politykę replikacji, uprawnienia, namespace albo wykonuje masowe operacje.
- **Dane potrzebne:** aktor, rola, źródło uwierzytelnienia, audit log NameNode,
  operacja, zasób i zatwierdzony baseline zmian.
- **Czego brakuje:** parser obecnie nie wydobywa wiarygodnej tożsamości aktora
  ani historii zmian.
- **Modele:** klasyfikatory bloków nie są modelem uprawnień ani audytu.

## Propozycje reguł SSH i uwierzytelniania

Obecny parser SSH obsługuje format `sshd[pid]`, metody password/publickey i
część komunikatów PAM, a także wydobywa użytkownika, IP i port. Model
`ssh_outlier` ocenia pojedynczą linię Isolation Forest bez etykiet. Nie
implementuje korelacji między wpisami.

### SSH-001 — seria nieudanych logowań z jednego źródła — zaimplementowana

- **Warunek do zbadania:** co najmniej N porażek z jednego IP w oknie T,
  z rozróżnieniem hosta docelowego i konta.
- **Dane:** IP źródłowe, host docelowy, użytkownik, czas, typ auth i wynik.
- **Braki:** obecny parser odczytuje część `Failed password`, ale nie agreguje
  po IP i czasie; Isolation Forest nie jest licznikiem prób.
- **Fałszywe alarmy:** NAT, skaner podatności, zapomniane hasło, automatyczne
  zadanie z nieaktualnym sekretem.

### SSH-002 — password spraying / wiele kont z jednego IP — zaimplementowana

- **Warunek do zbadania:** jedno źródło próbuje małej liczby haseł wobec wielu
  kont albo wykonuje próby na wielu kontach w dłuższym oknie.
- **Dane:** IP, znormalizowana liczba różnych kont, wynik, host i okno czasu.
- **Braki:** potrzebna korelacja wielu wpisów i liczenie kardynalności kont.
- **Fałszywe alarmy:** proxy firmowe, testy red-team, skanery zatwierdzone.

### SSH-003 — próby wielu nazw kont z jednego źródła — zaimplementowana

- **Warunek do zbadania:** dużo różnych lub nieistniejących nazw użytkowników
  z tego samego IP, także gdy liczba prób na każde konto jest mała.
- **Dane:** `Invalid user`/użytkownik, źródłowy IP, czas i host.
- **Status:** zaimplementowana jako SSH-003. Parser rozpoznaje osobny komunikat
  `Invalid user ...` i wariant `Failed password for invalid user ...`.
- **Fałszywe alarmy:** źle skonfigurowany klient lub migracja nazw kont.

### SSH-004 — sukces po serii niepowodzeń — zaimplementowana

- **Warunek do zbadania:** `Accepted` dla konta/IP/hosta po wcześniejszej serii
  `Failed` w krótkim oknie; wykrywać także sukces z innego IP po sprayingu.
- **Dane:** uporządkowane zdarzenia i spójne klucze konto, host, źródło.
- **Braki:** parser wydobywa `Accepted/Failed password`, ale brak reguły
  sekwencyjnej i okna korelacyjnego.
- **Fałszywe alarmy:** użytkownik poprawił hasło po pomyłkach; reguła powinna
  być sygnałem do weryfikacji, nie werdyktem.

### SSH-005 — udane logowanie z nowego lub rzadkiego źródła

- **Warunek do zbadania:** konto loguje się z IP, geolokalizacji, ASN, hosta
  lub pory nieobecnej w historycznym baseline.
- **Dane:** historia logowań, asset inventory, tożsamość, sieć i poprawny czas.
- **Braki:** jedna paczka analizy nie ma profilu historycznego, geolokalizacji
  ani źródła tożsamości.
- **Modele:** model linii nie zna użytkownikowego profilu poprzednich logowań.

### SSH-006 — próby logowania uprzywilejowanego — zaimplementowana

- **Warunek do zbadania:** próba lub sukces dla `root`, konta serwisowego albo
  konta z grupy administratorów poza dozwolonym źródłem/oknem.
- **Dane:** rola konta, wynik, IP, host, metoda uwierzytelnienia i polityka.
- **Braki:** parser ma nazwę użytkownika tylko dla wskazanych komunikatów;
  nie posiada mapy ról ani polityki dostępu.
- **Fałszywe alarmy:** zautomatyzowane zadania administracyjne i procedury
  awaryjne.

### SSH-007 — użycie klucza publicznego, MFA lub metody spoza polityki

- **Warunek do zbadania:** sukces przez niedozwoloną metodę, nowy fingerprint
  klucza, wyłączenie MFA albo downgrade metody.
- **Dane:** metoda, fingerprint klucza, decyzja MFA, konfiguracja sshd i konto.
- **Braki:** parser wydobywa metodę m.in. password/publickey, ale nie ma
  fingerprintów kluczy, informacji o MFA ani polityki dozwolonych metod.
- **Modele:** Isolation Forest z linii nie porównuje fingerprintu z allowlistą.

### SSH-008 — rozbieżne logowania jednego konta równocześnie

- **Warunek do zbadania:** ten sam użytkownik ma równoległe logowania z
  odległych lokalizacji lub zbyt wiele sesji/hostów w krótkim czasie.
- **Dane:** konto, IP/geolokalizacja, hosty, session start/end, strefy czasu.
- **Braki:** brak sesji końcowych, korelacji wielu hostów i geolokalizacji.
- **Fałszywe alarmy:** VPN, jump hosty, konta współdzielone.

## Propozycje reguł Linux i macOS

Modele Linux i macOS są detektorami odstających linii. Nie są jawnie uczone
warunków reguł poniżej i nie agregują zdarzeń między liniami.

### OS-001 — nieudana eskalacja uprawnień lub użycie sudo poza profilem

- **Warunek:** seria `sudo`/PAM failure, nieoczekiwany `sudo` przez konto lub
  proces, albo udana eskalacja bez zatwierdzonego zadania.
- **Dane:** aktor, komenda, wynik, TTY/terminal, host, grupa i allowlisty.
- **Brak:** parser Linux/macOS nie normalizuje tych pól; IF nie rozumie ról.

### OS-002 — dodanie konta lub zmiana grupy uprzywilejowanej

- **Warunek:** nowe konto, dodanie do sudoers/admin, zmiana SSH authorized_keys
  lub zmiana grupy poza procesem zarządzania konfiguracją.
- **Dane:** audit log, aktor, obiekt, wynik, host i inventory zmian.
- **Brak:** wymagany auditd/Unified Log/EDR albo źródło zarządzania hostami.

### OS-003 — trwałość przez usługę, cron lub LaunchAgent

- **Warunek:** utworzenie/zmiana usługi systemd, crona, LaunchDaemon/Agent
  albo nieoczekiwane uruchomienie z katalogu tymczasowego.
- **Dane:** ścieżka pliku, proces/rodzic, podpis, aktor i baseline konfiguracji.
- **Brak:** sam tekstowy syslog nie zawsze zawiera proces i zmianę pliku.

### OS-004 — wyłączenie zabezpieczeń lub logowania

- **Warunek:** zatrzymanie auditd, zmianę poziomu logowania, wyłączenie
  firewalla/EDR lub usunięcie/wyczyszczenie logów.
- **Dane:** audit trail, stan usługi, kto/co zmienił i monitoring integralności.
- **Brak:** potrzebna telemetria systemowa poza aktualnymi liniami Loghub.

### OS-005 — awaria hosta lub procesu systemowego

- **Warunek:** kernel panic/oops, OOM, powtarzające się restarty usługi,
  nieudane health checki albo utrata hosta.
- **Dane:** poziom/komponent, event ID, heartbeat, metryki zasobów i okno czasu.
- **Brak:** brak wspólnego korelatora logów i metryk; outlier jednej linii
  nie dowodzi niedostępności usługi.

## Propozycje reguł Windows

Model Windows jest Isolation Forest na pojedynczym tekście. Nie klasyfikuje
wiarygodnie semantycznych Event ID jako reguł bezpieczeństwa.

### WIN-001 — seria nieudanych logowań i sukces po niej

- **Warunek:** dużo zdarzeń nieudanego logowania dla konta/IP/hosta,
  szczególnie gdy potem następuje udane logowanie.
- **Dane:** Security Event ID, LogonType, TargetUser, SourceAddress, host,
  status/substatus i czas.
- **Brak:** parser Windows/Event Log nie mapuje obecnie tych pól; IF nie grupuje
  zdarzeń według użytkownika.

### WIN-002 — dodanie konta lub modyfikacja grupy administratorów

- **Warunek:** utworzenie konta, zmiana hasła, dodanie do lokalnej/domenowej
  grupy uprzywilejowanej poza zatwierdzonym change.
- **Dane:** Event ID, actor/target, SID, domena, host, ticket/change window.
- **Brak:** wymagane pełne Windows Security logs i katalog tożsamości.

### WIN-003 — eskalacja uprawnień lub użycie tokenu uprzywilejowanego

- **Warunek:** logowanie typu admin, specjalne uprawnienia, impersonation,
  nietypowy proces potomny albo nowe konto serwisowe.
- **Dane:** Event ID, token, proces/rodzic, użytkownik, host i EDR telemetry.
- **Brak:** pojedynczy tekst logu nie rekonstruuje drzewa procesów.

### WIN-004 — utrwalenie przez usługę, zadanie lub autostart

- **Warunek:** nowa/zmieniona usługa Windows, Scheduled Task, Run key albo
  nietypowy binarny plik wykonywalny.
- **Dane:** Sysmon/EDR, ścieżka, podpis, autor, proces i baseline.
- **Brak:** obecny model liniowy/outlier nie ma allowlisty konfiguracji.

### WIN-005 — wyczyszczenie dziennika lub wyłączenie ochrony

- **Warunek:** wyczyszczenie Security/System logu, zatrzymanie usługi ochronnej,
  zmiana audytu albo wyłączenie Defendera poza administracją.
- **Dane:** konkretne Windows Event ID, aktor, host i polityki.
- **Brak:** brak parsera semantycznego Event ID i reguł korelacji.

## Propozycje reguł Apache / HTTP

Apache ma model odstających linii. Logowa linia może zawierać status i ścieżkę,
ale obecny model nie wykonuje jawnej analizy HTTP ani agregacji ruchu.

### WEB-001 — burst odpowiedzi 5xx lub wzrost błędów upstream

- **Warunek:** udział 5xx albo ich tempo przekracza baseline per host/endpoint
  przez określone okno.
- **Dane:** status, vhost, endpoint, upstream, latency, czas i ruch bazowy.
- **Brak:** obecny klasyfikator nie agreguje statusów w oknach czasowych.

### WEB-002 — skanowanie ścieżek i enumeracja zasobów

- **Warunek:** jeden IP odpytuje wiele nieistniejących ścieżek, paneli,
  plików konfiguracyjnych lub endpointów administracyjnych.
- **Dane:** IP, metoda, ścieżka, status, User-Agent i rate.
- **Brak:** brak ekstrakcji i grupowania tych pól w aplikacji.

### WEB-003 — podejrzane wzorce wejścia

- **Warunek:** żądania zawierają wzorce traversal, SQL injection, XSS,
  command injection, nietypowe kodowanie lub payloady przekraczające politykę.
- **Dane:** surowy URI/parametry/header, normalizacja percent-encoding i
  kontekst WAF.
- **Brak:** Isolation Forest może widzieć rzadkie tokeny, ale nie stanowi
  walidowanego sygnaturowego WAF i może nie wykryć odmian.

### WEB-004 — brute force aplikacyjny / seria 401/403

- **Warunek:** wiele odrzuconych prób logowania do tego samego konta lub
  endpointu z jednego IP albo rozproszonych IP.
- **Dane:** identyfikator aplikacji/konta (bez przechowywania sekretu), IP,
  endpoint, status, wynik MFA i okno.
- **Brak:** linie dostępu nie zawsze zawierają konto; brak korelacji z logiem
  aplikacji uwierzytelniającej.

### WEB-005 — anomalia wolumenu, metod lub User-Agent

- **Warunek:** gwałtowny wzrost requestów/transferu, rzadkie metody, zmiana
  User-Agent lub nietypowy wolumen odpowiedzi per konto/IP/endpoint.
- **Dane:** request/response bytes, metoda, Agent, host, IP, status i baseline.
- **Brak:** model liniowy ocenia tekst, a nie metryki rate/bytes per podmiot.

## Propozycje reguł Hadoop, Spark i OpenStack

### DATA-001 — nieudane zadanie Hadoop/Spark i nadmierne ponowienia

- **Warunek:** job zakończył się niepowodzeniem, przekroczył liczbę retry,
  albo ten sam stage/task regularnie kończy się błędem.
- **Dane:** application/job/stage/task ID, attempt, status końcowy, wyjątek,
  host i czasy.
- **Brak:** model Hadoop przyjmuje logi jednej aplikacji jako jeden tekstowy
  przykład; nie wydaje listy reguł dla retry i etapów. Brakuje adaptera Spark
  innego niż detektor pojedynczej linii.

### DATA-002 — OOM, presja zasobów lub trwałe opóźnienie

- **Warunek:** OOM, kontener ubity przez YARN, długie GC, rosnące opóźnienie,
  przeciążony executor albo pogorszenie w wielu kolejnych oknach.
- **Dane:** CPU, RAM, GC, queue, executor, stage, czasy i telemetria YARN/Spark.
- **Brak:** same surowe logi nie gwarantują metryk zasobów; klasyfikator app
  nie wskazuje konkretnej metryki/root cause.

### DATA-003 — uprawnienia lub nieautoryzowany dostęp do danych

- **Warunek:** odmowy dostępu, nietypowy principal, odczyt/eksport poza
  zadaniem lub zmiana ACL poza zatwierdzonym oknem.
- **Dane:** principal/role, zasób, operacja, wynik, job ID i polityka dostępu.
- **Brak:** potrzeba logów audytowych HDFS/YARN/Spark i katalogu tożsamości.

### CLOUD-001 — nieudane lub nietypowe przejścia stanu VM

- **Warunek:** cykl tworzenia/uruchamiania/zatrzymywania OpenStack VM nie
  przechodzi oczekiwanych stanów albo pętli w retry.
- **Dane:** instance UUID, tenant, request ID, API, stany, host compute i czasy.
- **Brak:** OpenStack model ocenia linie, nie składa transakcji API w lifecycle.

### CLOUD-002 — zmiana bezpieczeństwa instancji lub sieci

- **Warunek:** zmiana Security Group, publicznego IP, klucza, obrazu,
  wolumenu lub reguły firewall poza zatwierdzonym change.
- **Dane:** audit API, aktor, tenant, UUID zasobu, stan przed/po i allowlista.
- **Brak:** model linii nie ma stanu poprzedniego ani kontekstu właściciela.

### CLOUD-003 — seria błędów API lub podejrzanych działań tenant

- **Warunek:** burst 401/403/429/5xx, enumeracja zasobów, masowe tworzenie/
  kasowanie instancji lub przekroczenie baseline tenant.
- **Dane:** request ID, tenant, aktor, API, kod, IP, quota i okno czasu.
- **Brak:** brak agregacji tenant/actor i jawnego modelu quota.

## Propozycje dla BGL, HPC i pozostałych zbiorów

### SYS-001 — krytyczna sekwencja awarii komponentu

- **Warunek:** kilka powiązanych ERROR/FATAL, restart, a następnie utrata
  heartbeatu lub kolejne błędy tego samego komponentu.
- **Dane:** severity, component, node, restart/heartbeat, czasy i kompletność.
- **Brak:** BGL classifier zwraca alert/no-alert dla pojedynczej linii; nie
  wyznacza sekwencji ani root cause.

### HPC-001 — awaria węzła/połączenia lub powtarzalny błąd zadania

- **Warunek:** utrata węzła, błędy MPI/komunikacji, sprzętowe ECC, powtarzane
  zakończenie tego samego joba lub korelacja wielu węzłów.
- **Dane:** job/partition/node, scheduler, exit code, interconnect i telemetria.
- **Brak:** HPC Isolation Forest ocenia linię; nie łączy scheduler eventów
  z wielu hostów.

### APP-001 — anomalia zdrowia użytkownika/urządzenia w czasie

- **Warunek:** niemożliwy skok pomiarów, długotrwały brak danych, powtarzalna
  wartość lub odchylenie od indywidualnego baseline.
- **Dane:** użytkownik/urządzenie, metryka, jednostka, kolejność próbek,
  częstotliwość i zakres fizjologiczny zatwierdzony przez domenę.
- **Brak:** HealthApp model jest detektorem linii, nie klinicznym systemem
  walidacji ani analizą szeregu czasowego.

### APP-002 — nadużycie proxy lub anomalia sesji pocztowej

- **Warunek:** nieoczekiwane połączenia, zmiany adresów/serwerów, wiele
  nieudanych prób, nietypowe wolumeny lub nietypowy łańcuch akcji.
- **Dane:** użytkownik, sesja, endpoint, protokół, wolumen i baseline.
- **Brak:** Proxifier/Thunderbird Isolation Forest ocenia każdą linię osobno.

### APP-003 — niezgodne przejścia stanu ZooKeeper

- **Warunek:** utrata quorum, częste zmiany leadera, błędy sesji klienta,
  timeouty lub anomalia liczby połączeń w oknie.
- **Dane:** ensemble, leader/follower, session ID, klient, event type i czas.
- **Brak:** ZooKeeper Isolation Forest nie utrzymuje modelu quorum ani stanu
  poprzedniego zdarzenia.

## Krótkie podsumowanie pokrycia

- **Jawne reguły w katalogu:** 11 — 6 HDFS i 5 SSH.
- Z 44 nowych propozycji opisanych w tym dokumencie zaimplementowano 8:
  HDFS-006/007/008 oraz SSH-001/002/003/004/006. Pozostałe 36 wymagają
  rozszerzenia parserów, danych lub logiki i nadal nie są aktywne.
- **Jawne reguły SSH:** serie nieudanych logowań, różne konta z jednego źródła,
  nieistniejący użytkownicy, sukces po niepowodzeniach i próby `root`.
- **Pozostałe platformy:** katalog reguł nie zawiera reguł Windows, Linux,
  macOS, Apache, Hadoop/Spark, OpenStack, BGL, HPC, HealthApp, Proxifier,
  Thunderbird ani ZooKeeper.
- **Modele nadzorowane:** uczą się określonej etykiety na określonym zbiorze
  i poziomie agregacji. Nie należy traktować ich wyniku jako dowodu, że wszystkie
  proponowane wyżej warunki zostały przetestowane.
- **Modele Isolation Forest:** 14 artefaktów ocenia tekstowe linie bez etykiet.
  Ich wskazanie jest odstępstwem od próbki, a nie konkretną regułą ani
  potwierdzoną anomalią.
- **Największe braki wspólne:** korelacja po czasie i podmiocie, sekwencje,
  brakujące zdarzenia, stan zasobów, tożsamość/role, baseline historyczny,
  dane z wielu hostów oraz jawne uzasadnienie oparte na semantyce protokołu.

## Zalecana kolejność dalszej pracy

1. Uzupełnić parser HDFS o wyniki błędów transferu/weryfikacji/replikacji oraz
   jawne identyfikatory operacji; następnie przygotować kompletne ślady z
   potwierdzoną kolejnością.
2. Rozszerzyć parser SSH o metody uwierzytelniania i komunikaty `Invalid user`,
   a następnie dodać agregację po IP, koncie, hoście i oknie czasu.
3. Zapisywać dla każdej reguły ID, wersję, warunek, próg, okno, źródłowe eventy,
   wartości obserwowane i powód wykluczenia danych niekompletnych.
4. Oceniać każdą regułę na danych z etykietami lub ręcznym przeglądzie:
   precision, recall, F1, liczbę alertów na jednostkę czasu oraz skutki zmiany
   progu. Nie stroić i nie raportować na końcowym zbiorze testowym.
5. Dla Windows, Linux/macOS, HTTP i platform cloud najpierw wdrożyć parsery
   źródeł i kontrakty pól. Nie uruchamiać tych reguł na tekście niezgodnym
   z formatem ani nie przenosić progów między zbiorami.

