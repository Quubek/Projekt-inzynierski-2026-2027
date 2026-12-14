# Integracja JB / JF / HD

Wersja `log-rules-v8` dodaje sześć [adaptacji SigmaHQ](reguly-sigma.md) dla SSH,
Linux i Apache. Opisy zawierają oryginalne ID, autorów, źródła i ograniczenia.
Stare identyfikatory i opisy v7 pozostają dostępne do odczytu historii.

## Działająca ścieżka API i raportowania

1. Dashboard wysyła logi tekstowe do `POST /api/v1/analyze`. Przy imporcie pliku
   przeglądarka wysyła surową treść do `POST /api/v1/analyze/file`: odbiór
   fragmentami, do 2 GiB i maksymalnie 10 000 wpisów. Formularz pobiera formaty
   i modele z katalogu API. HDFS/SSH tworzą `AnalyzeRequest`; pozostałe formaty
   są predykowane przez wybrany model. TraceBench przyjmuje CSV do 10 MB i 100 wierszy.
2. Parser JB normalizuje wpisy HDFS/SSH, wydobywa szablony Drain3 i tworzy grupy.
   Dla pozostałych formatów API tworzy zdarzenia z oryginalnych wierszy i wyników modelu.
3. API zapisuje wynik w tabeli `analizy` w `runtime/raporty.sqlite3`.
4. Użytkownik wybiera jedną lub kilka grup albo wskazanie reguły/modelu i uruchamia raport przez
   `POST /api/v1/analyses/{analysis_id}/reports`, wysyłając `group_ids` albo `finding_id`.
   Starsze wywołania z pojedynczym `group_id` nadal działają.
5. Serwis `reporting/service.py` odczytuje oryginalne zdarzenia grupy i wywołuje
   `generuj_raport` JF. Przeglądarka nie przekazuje własnych źródeł raportu.
6. Generator wywołuje lokalną Ollamę, waliduje odpowiedź i zachowuje oryginalne logi.
7. Raport trafia do SQLite; dashboard otwiera ten sam widok szczegółów co historia.

Raport zawiera `analysis_id`, `group_ids` i `generation_mode: "manual"`.
Przy jednej grupie zachowuje również `group_id`. Źródła wspólnych raportów są
deduplikowane po identyfikatorze wpisu i zachowują kolejność analizy.
Identyfikatory, host i czas pochodzą z danych, a nie z decyzji LLM.
Brak wyodrębnionego czasu lub hosta nie dowodzi ich braku w surowym logu. Pojedyncza grupa SSH dotyczy jednego hosta,
a parser HDFS nie wyznacza hosta. Wspólny raport może zawierać kilka hostów:
zachowuje ich nazwy w `hosts`, liczbę wpisów bez hosta w `liczba_zdarzen_bez_hosta`,
a pojedyncze `host` jest ustawiane wyłącznie, gdy wszystkie wpisy dotyczą tej samej wartości.

Reguły są sprawdzane przed modelem. Modele pojedynczych linii, w tym SSH,
otrzymują wyłącznie wpisy niewskazane przez reguły. Model HDFS nadal dostaje
pełne sekwencje bloków, a model Hadoop wszystkie linie aplikacji: usuwanie
pojedynczych wpisów zmieniałoby ich kontekst.
Automatyczny dobór wskazuje HDFS_v1 Count + Logistic Regression albo SSH
Isolation Forest. Można ręcznie wybrać inny dostępny model HDFS_v1.
Wskazanie reguły i modelu może dotyczyć tych samych wpisów.
Raport wygenerowany dla wskazania zapisuje również pozostałe wskazania dzielące
z nim wpisy (`related_findings`), z ich źródłami i identyfikatorami wspólnych
zdarzeń. Nie oznacza to jednego incydentu. Te dodatkowe wskazania są widoczne
w raporcie i JSON, lecz nie są przekazywane LLM; raport z ręcznego wyboru grup
nadal nie przekazuje wyników detekcji.
Dla `data_scope` równego `sample` lub `unknown` predykcje i wykrycia ML HDFS
są oznaczone jako eksperymentalne; także brak wskazania może być mylący.
`complete` jest deklaracją użytkownika, nie dowodem kompletności każdego bloku.
Bezpośredni endpoint predykcji przyjmuje `data_scope` i zwraca `evaluation_mode`;
w analizie odpowiada mu `ml_evaluation_mode` grupy i `evaluation_mode` w szczegółach wykrycia.

Pozostałe artefakty są dostępne przez katalog `GET /api/v1/models` i endpoint
`POST /api/v1/model-predictions`, wywoływany z tego samego formularza analizy.
`POST /api/v1/models/detect` sugeruje model na podstawie próbki; dashboard
informuje o wyborze i wymaga potwierdzenia przed analizą.

Niedostępny w formularzu tryb mieszany pozostaje dostępny bezpośrednio przez
`POST /api/v1/analyze/mixed` (`{"logs": ["..."]}`) oraz import
`POST /api/v1/analyze/file?source=mixed`. Rozpoznaje format osobno dla każdego wiersza, sprawdza reguły
tekstowe i wysyła tylko niewskazane wpisy do dostępnych modeli liniowych.
Wpisy nierozpoznane, dla których brakuje modelu lub cech, pozostają nieocenione;
przyczyna i numer oryginalnego wiersza znajdują się w `unscored_items`.
`decision_model_id` wskazuje model rzeczywiście oceniający wpis. Nieznany
format nie oznacza poprawnego logu. Rozpoznanie jest heurystyczne i nie
gwarantuje zgodności z treningiem ani wykrycia anomalii. Wyniki różnych modeli
nie są porównywalnymi prawdopodobieństwami.

Tryb mieszany obsługuje wybrane wzorce nagłówków m.in. SSH, Apache, Windows,
Android, Linux, BGL, Thunderbird, OpenStack i Spark. Dla Androida wybór v1 jest
przybliżony; model Thunderbird jest eksperymentalny. Wpisy bez jednoznacznego
formatu nie są zgadywane. HDFS i Hadoop wymagają kontekstu bloku/aplikacji:
ich wpisy mogą zostać wskazane przez reguły tekstowe, ale nie są przekazywane
do modeli grupowych w tym trybie. Nie są też wykonywane czasowe reguły korelacji
SSH ani parserowe reguły HDFS; do pełnej analizy użyj dedykowanego formatu.
Strefa, rok i deklaracja kompletności nie są w tym trybie stosowane.

Dla JSONL każdy wiersz obiektu jest osobnym wpisem. Jeśli zawiera niepuste,
jednowierszowe pole tekstowe `full_log`, tylko jego treść trafia do reguł i
modeli, a oryginalny JSON pozostaje wynikiem źródłowym. JSON bez takiego pola
pozostaje nieoceniony; metadane alertu, w tym reguły Wazuh, nie są interpretowane.
Nie jest to kompletna integracja z Wazuh ani walidacja jakości na jego danych.

Analiza surowych linii sprawdza niezależne od ML reguły `APACHE-001/002`
(poziomy emerg/alert/crit i określony błąd klucza TLS), `WIN-001/002`
(wybrane problemy z dyskiem i uruchomieniem usługi), `ANDROID-001`
(wyjątek AndroidRuntime) oraz `LOG-002` (komunikat o braku miejsca).
Zakresy i dokładne warunki znajdują się w katalogu reguł aplikacji.
Wersja `log-rules-v7` zawiera dodatkowe sygnatury tekstowe dla wielu źródeł;
są to heurystyczne wskazania do sprawdzenia, nie potwierdzone incydenty.
Bezpośrednie zaprzeczenie `no`/`without` i przyrostek `-free` są pomijane
przy dopasowaniu tych sygnatur; nie stanowi to pełnej analizy znaczenia zdania.
W pozostałych liniach tworzy sygnał `LOG-001` dla
słów `error`, `fatal`, `exception`, `fail`, `failed`, `failure`, `critical` i `denied`
(całe słowa, bez rozróżniania wielkości liter), z wyjątkiem samych fraz
`no error/errors/failure/failures detected/found`. Inne słowa w tej samej
linii nadal mogą dać wskazanie. Od wersji `log-rules-v6` dla BGL wykluczane
są również pełne statystyki przerwań o zerowej liczbie i zerowym czasie
`critical input interrupts`; niezerowe lub niepełne statystyki nadal mogą
wywołać wskazanie, podobnie jak inne słowa błędu w tym samym wpisie.
Surowy wpis pozostaje niezmieniony. Wpisy dopasowane do bardziej szczegółowych
reguł nie są powtarzane w `LOG-001`; gdy pasuje kilka szczegółowych reguł,
jedno wskazanie wymienia je wszystkie. Wskazania o takim samym zestawie reguł
są zbiorcze i zachowują wszystkie numery i identyfikatory linii; nie oznaczają,
że tworzą jeden incydent. Wskazania ML pozostają osobne: dla modeli grupowych
mogą odnosić się do tych samych linii, ale do innych jednostek analizy.
Pole `decision_source` każdego wpisu pokazuje `rules`, `model` lub `unscored`;
przy pełnym kontekście grupy reguła ma pierwszeństwo, nawet jeśli model także
wykorzystał tę linię jako część grupy. Stare analizy mogą nie zawierać tej
informacji. Reguły są wstępne, mogą
obejmować poprawne wpisy, także historyczne lub rozwiązane błędy, oraz pomijać
problemy; zmieniają wybór linii przekazywanych modelom pojedynczych wpisów,
ale nie zmieniają artefaktów ani progów ML. Są dostępne w analizie
model-only i imporcie, nie w samym `POST /api/v1/model-predictions` ani dla
liczników TraceBench. Wejścia
zależą od modelu: pojedyncze linie, logi jednej aplikacji Hadoop, grupy BlockID
albo wiersze cech TraceBench.
W analizie model-only aplikacja wyodrębnia rozpoznany nagłówek czasu dla
Android v1/v2, Windows, Linux i Apache oraz hosta z nagłówka syslog Linux.
Nie zgaduje roku ani strefy i nie przelicza tych czasów na UTC.
Utworzenie raportu nie oznacza wykrycia anomalii.
`reporting_status: "not_run"` opisuje etap automatycznego pipeline'u analizy;
raport jest obecnie uruchamiany osobnym żądaniem użytkownika.

Przeglądanie raportów działa bez Ollamy. Błąd Ollamy nie usuwa zapisanej analizy.
Wejście LLM ograniczono do 20 oryginalnych przykładów i 6000 bajtów JSON.
Przy większej liczbie danych generator tworzy agregaty wszystkich zdarzeń oraz dobiera
przykłady, jawnie zapisując `llm_input_mode`, `llm_event_ids` i `llm_omitted_events`.
Pełne oryginalne logi są w raporcie i bazie. LLM generuje obserwację,
listę ograniczeń i listę zaleceń. Powód wskazania tworzy kod: na podstawie
zapisanego uzasadnienia wykrycia lub informacji o ręcznym wyborze bez przekazanego
wyniku detekcji. Listę źródeł również tworzy Python.
Pojedynczy wpis, który nie mieści się w wejściu, nie jest przycinany.
Raport zawiera też `uwagi_weryfikacji`, tworzone na podstawie danych przez kod,
m.in. liczbę zdarzeń z czasem źródłowym i UTC oraz znaczenie ręcznego wyboru.
Nie są one walidacją wszystkich twierdzeń LLM; opis należy porównać ze źródłami.
Generator sprawdza również wybrane tekstowe sprzeczności z wyodrębnionymi
metadanymi czasu i hosta. Po ich wykryciu ponawia generowanie jeden raz;
jeśli sprzeczność pozostaje, zwraca błąd i nie zapisuje raportu. Ta kontrola
nie rozpoznaje wszystkich możliwych sformułowań ani innych halucynacji.

Wersja prompta `log-report-v6` zachowuje cztery sekcje i zasady ręcznego wyboru grup:
wybór nie dowodzi jednego incydentu ani związku przyczynowego. Kontekst LLM obejmuje
liczbę grup i podgląd do 10 identyfikatorów, aby metadane nie wyparły źródeł.
Pełna lista grup pozostaje w zapisanym raporcie.
Instrukcja systemowa i dane logów są oddzielnymi wiadomościami. Raport zapisuje wersję
prompta i model, a `tresc.schema_version` wynosi 2. Odczyt wspiera również dawny format
dwóch pól tekstowych, bez migracji istniejących zapisów w SQLite.

## Reguły HDFS i jakość danych

`NormalizedEvent` zawiera opcjonalne `source_ip`, `destination_ip`, `node_ip`, `target_ip`
oraz listę `other_ips`. Moduł `parsing/addresses.py` przypisuje role na podstawie
rozpoznanych komunikatów, walidując literały przez `ipaddress`. Drain3 nadal odpowiada
za szablony, a nie za ustalanie ról IP. Nieznana rola nie jest zgadywana.
Adresat polecenia HDFS nie jest utożsamiany z celem transmisji bloku.
Dashboard potrafi odtworzyć role starszych analiz z parametrów i źródłowej treści,
bez migracji zapisów. Definicje reguł w katalogu pochodzą z tego samego modułu
`detection/catalog.py` co detektor; katalog nie zmienia historycznych opisów reguł.

Reguły są w `src/log_analyzer/detection/rules.py`. To demonstracyjne warunki do walidacji:

- `HDFS-001`: wyjątki `Got exception while serving`, łączone według węzła.
- `HDFS-002`: co najmniej 3 takie wyjątki jednego węzła w oknie 300 sekund.
  Wyjątki objęte serią nie tworzą dodatkowego, powielonego wskazania HDFS-001.
- `HDFS-003`: pojedyncze żądanie usunięcia co najmniej 50 różnych bloków.
  Jedno polecenie tworzy jedno wskazanie, niezależnie od liczby BlockID.
- `HDFS-006`: jawny komunikat o uszkodzeniu/checksum/nieudanej weryfikacji bloku.
- `HDFS-007`: co najmniej 3 komunikaty o błędzie tej samej operacji BlockID
  w dostarczonej paczce.
- `HDFS-008`: jawny wyjątek, timeout lub błąd transferu/replikacji bloku.
- `SSH-001`: co najmniej 5 nieudanych uwierzytelnień z jednego źródła
  w oknie 300 sekund.
- `SSH-002`: próby z jednego źródła do co najmniej 5 różnych kont w oknie
  300 sekund.
- `SSH-003`: co najmniej 3 próby dla nieistniejących użytkowników z jednego
  źródła w oknie 300 sekund.
- `SSH-004`: udane logowanie po co najmniej 3 nieudanych próbach tego samego
  konta i źródła w oknie 300 sekund.
- `SSH-006`: próba uwierzytelnienia konta `root`.

Zliczanie SSH scala identyczne linie oraz potencjalną parę `Invalid user` /
`Failed ... invalid user` dla tego samego hosta, PID, użytkownika, źródła i czasu.
Różne PID lub porty nie są scalane. Przy niejednoznacznych portach para nie jest
scalana; identyczne linie mogą jednak oznaczać również odrębne, nierozróżnialne
próby, a sparowane komunikaty nie muszą oznaczać tej samej próby. Liczba nie
jest gwarantowaną liczbą sesji.

Priorytety są wstępne (niski dla HDFS-001/003, średni dla serii HDFS-002).
Żadne wskazanie nie jest potwierdzeniem ataku lub awarii. Zwykłe `Deleting block`
i `PacketResponder ... terminating` nie uruchamiają tych reguł.
Reguły HDFS i SSH są demonstracyjne i wymagają walidacji na odpowiednich
danych. Czasowe reguły SSH potrzebują roku dla wpisów syslog bez roku; bez niego
analiza zgłasza pominięcie tych korelacji. Kompletność sekwencji jest nieznana,
o ile nie zadeklarowano inaczej; reguły nie oceniają brakujących zakończeń
operacji HDFS.

Parser zachowuje czas lokalny w `timestamp_local`. `timestamp` zawiera UTC tylko po
odczytaniu jawnej strefy z logu lub zastosowaniu zadeklarowanej strefy źródła.
SSH bez roku wymaga `source_year`, aby wyznaczyć pełny czas. Nie zgaduje się roku.
Przy niejednoznaczności zmiany czasu UTC pozostaje puste z odpowiednią uwagą.

Nowe analizy i wskazania są zapisywane w jednej transakcji w SQLite. Lista wykryć
korzysta z filtrowania i stronicowania SQL. Brak tabeli wykryć w starszej bazie daje pustą listę.

Odczyt dostarczonego `HDFS_2k.log` bez podłączonego artefaktu ML dał 2000 wpisów, 80 WARN, 2200 BlockID i 66 wskazań
(64 połączone zbiory wyjątków oraz 2 żądania usunięcia po 100 bloków).
To wynik działania reguł na próbce, a nie pomiar Precision/Recall ani liczba potwierdzonych anomalii.

## Kolejne kroki

- Ocena predykcji na odpowiednich, kompletnych sekwencjach HDFS; fragmenty logów nie zastępują zbioru oceny jakości.
- Stronicowanie zdarzeń po stronie API oraz zadania importu w tle, jeśli będą potrzebne.
  Obecnie odbiór pliku jest strumieniowy, ale analiza obejmuje ograniczoną paczkę do 10 000 wpisów.
- Walidacja reguł, progów i jakości raportów na odpowiednich danych.

## Uruchomienie

Zainstaluj zależności API i dashboardu, następnie uruchom oba procesy zgodnie z
[instrukcją dashboardu](uruchomienie-dashboardu.md). Po aktualizacji kodu zrestartuj
API. Ollama ma działać z modelem `qwen3:4b-instruct`.

Przy Docker Desktop:

```powershell
docker compose up --build api dashboard
```

API ma ustawiony adres Ollamy `http://host.docker.internal:11434`.
Lokalnie domyślny adres to `http://localhost:11434`; można go zmienić przez `OLLAMA_URL`.

## Wyniki eksperymentów w API

Endpoint `GET /api/v1/evaluation` odczytuje najnowszy plik `reports/training_metrics_*.json`, plik
`runtime/evaluation/results.json` albo plik wskazany przez `EVALUATION_RESULTS_PATH`.
Macierz pomyłek ma kolejność klas `[0, 1]`: 0 — normalne, 1 — anomalie;
wiersze oznaczają klasy rzeczywiste, kolumny przewidziane.
Główny zestaw metryk dotyczy klasy 1.
Pole `data_source` pliku wyników (`synthetic` albo `loghub`) wskazuje pochodzenie
danych; brak wartości daje `unknown`. Etykieta nie jest
automatycznie weryfikowana — opisuje ją autor eksperymentu. Trening modeli opisuje
[trening-modelu/README.md](../trening-modelu/README.md).

API odczytuje zapisane wyniki, nie uruchamia treningu ani oceny.
W Compose katalog `reports/` jest montowany do API. Można też wskazać konkretny
plik przez `EVALUATION_RESULTS_PATH`.

Obsługiwany jest płaski JSON eksportowany przez trening Colaba oraz format
zbiorczy z polem `experiments`. Porównuj modele oceniane na tym samym podziale.

## Katalog dostępnych modeli

API udostępnia katalog pod `GET /api/v1/models`. Zawiera modele, których
artefakty znajdują się w `models/`, ich typ wejścia, opis i dostępne metryki z
`reports/model_metrics/`. Widok **Ocena modeli** pokazuje tylko dostępne modele.
Modele HDFS_v1 klasyfikują grupy BlockID po mapowaniu wpisów na szablony E1–E29;
pozostałe modele przyjmują wejścia opisane w katalogu.

Wynik zapisanej analizy zawiera identyfikator i nazwę wybranego modelu.
Predykcja HDFS ma status `partial`, także gdy nie rozpoznano części szablonów
lub BlockID, nawet jeśli pozostała część grupy została oceniona. Numery źródłowe
predykcji i wykrycia ML wskazują wpisy rzeczywiście użyte do utworzenia cech.
Wiersze TraceBench wymagają skończonych wartości oraz, o ile podano TaskID,
niepustych, unikalnych identyfikatorów; bez TaskID API nadaje identyfikatory
`trace 1`, `trace 2` itd. Dopasowanie modelu do źródła należy potwierdzić:
rozpoznany format Apache dotyczy logu błędów użytego w treningu, nie dowolnego
logu dostępu.

Starsze analizy Isolation Forest mogły mieć odwrócone etykiety i błędny typ
score. Nie są automatycznie przepisywane: należy ponowić analizę źródeł.

W analizie HDFS model otrzymuje pełną paczkę, w SSH tylko wpisy niewskazane
przez reguły. Dla pozostałych źródeł surowych logów modele pojedynczych linii
otrzymują wyłącznie wpisy niewskazane przez reguły; Hadoop zachowuje całą
aplikację. Artefakty i ograniczenia opisano w
[models/README.md](../models/README.md).

## Weryfikacja

Szczegóły endpointów, limitów, numeracji linii, kontraktu predykcji i scenariuszy
kontrolnych opisano w [instrukcji API JB](api-jb.md).

Artefakty są wczytywane na żądanie podczas predykcji. Ich metryki treningowe są
wyświetlane oddzielnie od wyniku bieżącej analizy; brak metryk dla modelu
nienadzorowanego nie oznacza braku samego modelu.

Wskazanie ML zapisuje `details.group_id` i identyfikatory wpisów rzeczywiście
użytych do predykcji. Wpis wymieniający kilka bloków pozostaje widoczny
w ich grupach, ale jego cechy są używane tylko dla pierwszego BlockID.

Testy obejmują parsowanie, zapis analizy, wybór grupy, wygenerowanie raportu,
zapis i odczyt z historii oraz przejście w dashboardzie. W testach odpowiedź Ollamy
jest kontrolowana, a wszystkie bazy są tymczasowe. Testy obejmują też niedostępną
Ollamę, timeout, błędny JSON, nieznaną grupę i niepoprawne metryki.
