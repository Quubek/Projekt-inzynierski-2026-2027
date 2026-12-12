# Panel projektu — dashboard Streamlit

Dashboard przyjmuje logi do parsowania, pozwala ręcznie wygenerować raport z grupy
zdarzeń oraz wyświetla raporty zapisane w `runtime/raporty.sqlite3`.
Pobiera dane przez FastAPI; nie otwiera bazy bezpośrednio.
Ollama nie jest potrzebna do przeglądania i pobierania istniejących raportów.

## Docker Compose — zalecane uruchomienie

Uruchom Docker Desktop z kontenerami Linux. Z głównego folderu projektu:

```powershell
docker compose up --build api dashboard
```

Otwórz dashboard: <http://localhost:8501>.
Dokumentacja API jest dostępna pod <http://localhost:8000/docs>.

API korzysta z podłączonego folderu `runtime`, dlatego widoczne są też
raporty wygenerowane wcześniej lokalnie lub przez usługę `reporting`.
Dashboard nie wymaga montowania bazy. Zakończenie usług nie usuwa raportów.
Polecenie `docker compose down` zatrzymuje i usuwa kontenery usług.

Do generowania raportu z dashboardu uruchom Ollamę na laptopie z modelem
`qwen3:4b-instruct`. API w kontenerze łączy się z nią przez `host.docker.internal`.
Ollama nie jest uruchamiana przez Compose.

Opcjonalny generator CLI nadal pozwala dodać raport na podstawie przykładowych zdarzeń:

```powershell
docker compose run --rm --build reporting
```

Następnie kliknij **Odśwież** w dashboardzie.

## Uruchomienie lokalne bez Dockera

Wymagany Python 3.12 i środowisko `.venv` w głównym folderze projektu.
Jeśli nie istnieje, utwórz je poleceniem `python -m venv .venv`.

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-api.txt -r requirements-dashboard.txt
```

Terminal 1 — API:

```powershell
.\.venv\Scripts\python.exe -m uvicorn log_analyzer.api.main:app --app-dir src --host 127.0.0.1 --port 8000
```

Terminal 2 — dashboard, również z głównego folderu projektu:

```powershell
$env:PYTHONPATH = "$PWD\src"
.\.venv\Scripts\python.exe -m streamlit run src/log_analyzer/dashboard/app.py
```

Domyślny adres API to `http://127.0.0.1:8000`. Można go zmienić przez
zmienną środowiskową `API_URL` w terminalu uruchamiającym Streamlit.
Motyw aplikacji znajduje się w `.streamlit/config.toml`.

## Obsługa

- Strona startowa prowadzi do widoków: Analiza logów, Wykrycia i anomalie,
  Historia raportów i Ocena modeli. Uruchamianie modeli Loghub znajduje się
  w **Analizie logów**, a katalog modeli w **Ocenie modeli**.
- Strona startowa ma tytuł **Analizator logów**, bez numerowania i etykiet dostępności kafelków.
  Obok kafelków sekcja **Jak działają reguły?** wyjaśnia ich rolę.
  Przycisk **Przeglądaj reguły** otwiera osobny **Katalog reguł**: ID, nazwę i pełny opis.
  Katalog umożliwia wyszukiwanie po tych polach, wyświetla do 25 reguł na stronie
  i ma przyciski poprzedniej oraz następnej strony nad listą i pod nią.
  Pogrubione nazwy reguł w szczegółach wykrycia i raporcie mają podpowiedź po najechaniu;
  kliknięcie rozwija pełny opis i identyfikator.
  Nowe wykrycia zapisują nazwę i opis użytej wersji reguły, aby historyczny raport zachował warunki analizy.
- Nawigacja odbywa się przez kafelki, bez lewego panelu. W pozostałych
  widokach przycisk **Powrót do startu** znajduje się w lewym górnym rogu.
- Menu techniczne Streamlit (w tym nagrywanie), przycisk wdrożenia oraz górny
  wskaźnik aktywności są ukryte. Operacje pokazują statyczne komunikaty zamiast
  kręcących ikon. Pasek faktycznego postępu przesyłania pliku pozostaje widoczny;
  po przesłaniu przyjmuje wartość 100%, bez animacji nieokreślonego postępu.
- Analiza logów umożliwia wklejenie tekstu lub przesłanie pliku UTF-8 `.log`/`.txt`/JSONL;
  oba formularze pobierają formaty z katalogu modeli, a TraceBench przyjmuje CSV cech.
  Nie ma osobnych wyborów formatu i modelu: jedno pole pozwala wybrać automatyczny
  dobór albo konkretny model. Przed uruchomieniem
  dashboard pokazuje wybrany model i wymaga potwierdzenia.
- Import pliku: wybierz **Prześlij plik** i w jednym polu wskaż automatyczny dobór
  albo konkretny model. Automatyczny dobór pokazuje rozpoznany model i prosi
  o potwierdzenie przed wysłaniem pliku. Po analizie wynik, wykrycia, grupy
  i podgląd wpisów pojawiają się pod formularzem na tej samej stronie.
  Postęp przesyłania jest pokazany osobno od późniejszego przetwarzania przez API.
- Automatyczna sugestia korzysta tylko z pierwszych 100 wpisów. Dla surowych
  danych dobór HDFS_v1 wymaga zgodności tej próbki z parserem HDFS; sam
  identyfikator bloku nie wystarcza. Pozostałe wpisy mogą mieć inny format,
  a sugestia nie gwarantuje zgodności modelu ani poprawności wykryć.
- Limit pliku wynosi **2 GiB (2 147 483 648 bajtów, w UI: 2 GB / 2048 MiB)**.
  Jednocześnie obowiązuje **10 000 niepustych wpisów** i **10 000 znaków na wpis**.
  Duży plik może więc zostać odrzucony wcześniej ze względu na liczbę lub długość wpisów.
  Puste wiersze są pomijane. Przekroczenie któregokolwiek limitu odrzuca całą paczkę;
  aplikacja nie obcina danych i nie zapisuje częściowej analizy.
- Plik trafia bezpośrednio z przeglądarki do `POST /api/v1/analyze/file`, bez
  `st.file_uploader` i bez kopiowania całego pliku do tekstu lub JSON w Streamlit.
  API czyta fragmentami, sprawdza rzeczywistą liczbę bajtów także bez `Content-Length`,
  dekoduje UTF-8 (również BOM, CRLF i CR) i przechowuje tylko ograniczoną listę wpisów.
  Cały zaakceptowany wynik jest nadal analizowany i przechowywany w pamięci przed zapisem.
  Nie jest to przetwarzanie nieograniczonego zbioru ani zadanie działające w tle.
- Reguły są sprawdzane jako pierwsze; model SSH otrzymuje niewskazane wpisy.
  Model HDFS otrzymuje również wpisy wskazane przez reguły, by nie usuwać
  kontekstu bloku. Model HDFS działa na zdarzeniach pogrupowanych po BlockID,
  ale nieznane szablony mogą sprawić, że sekwencja modelu będzie niepełna.
- BGL ma parser nagłówków i szablonów komunikatów. Nieznany nagłówek zostaje
  zachowany w oryginale i oznaczony ostrzeżeniem; identyfikatory szablonów
  Drain3 są lokalne dla paczki. Parser OpenSSH obsługuje nagłówek sshd z PID i bez PID.
- W szablonach BGL rozpoznane adresy szesnastkowe po `iar`, `dear` i
  `address:` są maskowane jako `<ADDR>`, aby różne wartości nie rozdzielały
  tego samego wzorca. Oryginalny wpis i komunikat nie są zmieniane.
- Reguły tekstowe dla rozpoznanych wpisów BGL i Thunderbird nie analizują
  kolumny etykiety zbioru. Oryginał pozostaje w wynikach. Dla nierozpoznanego
  nagłówka reguły sprawdzają pełny tekst i ostrzegają o możliwej etykiecie.
- Dla innych źródeł model pojedynczych linii otrzymuje tylko wpisy bez
  wskazania reguły; Hadoop nadal ocenia całą aplikację. Dostępne są
  BGL, TraceBench, Hadoop, OpenStack oraz detektory Isolation Forest dla
  pozostałych zbiorów. TraceBench przyjmuje CSV z nagłówkiem i maksymalnie
  100 wierszy w kolejności kolumn treningowych; identyfikatory TaskID muszą być
  niepuste i unikalne. Analiza i jej wykrycia są zapisywane.
- Wynik pokazuje wybrany model oraz ostrzega, gdy nie wszystkie dane zostały
  ocenione. Kolumna **Źródło oceny** wskazuje reguły, model albo brak oceny;
  przy modelu grupowym reguła ma pierwszeństwo mimo zachowania pełnego wejścia.
  Sekcja **Elementy nieocenione przez model** pokazuje ich identyfikatory,
  numery wpisów i powody, np. brak wymaganych cech lub szablonu HDFS. Dla HDFS
  osobno pokazuje pominięte linie oraz bloki bez predykcji; ocena bloku może
  dotyczyć jedynie pozostałych linii. Liczba elementów nie zawsze jest liczbą
  unikalnych logów: jeden wpis może być pokazany także jako część grupy.
  Pełne listy numerów znajdują się w odpowiedzi JSON. Reguły są oceniane osobno.
  Brak takiego ostrzeżenia nie oznacza, że model
  rozpoznaje wszystkie nowe formaty ani że predykcja jest pewna. Brak wskazania
  modelu nie dowodzi, że log jest prawidłowy.
- Model zwraca score i wstępny priorytet. Progi dotyczą surowego wyniku
  klasyfikatora, którego kalibracji nie potwierdzono; LinearSVC i Isolation
  Forest nie są interpretowane jak prawdopodobieństwa. Priorytet nie zastępuje
  oceny wpływu na usługę.
- **Ocena modeli** zawiera katalog modeli, ich wejść, dostępności i zapisanych metryk.
- Eksperymentalny `bgl_alert_loghub20_train_only` można wybrać ręcznie.
  Wagi klas wyliczono wyłącznie z treningu; test to późniejsze linie tego
  samego zbioru, a nie niezależny system. Model nie zastępuje automatycznego
  BGL. Starszy artefakt wykorzystywał proporcje klas całego zbioru, w tym testu.
- Eksperymentalny model `thunderbird_alert_loghub20_recall` jest dostępny do
  ręcznego wyboru. Dla Thunderbird automatyczny dobór nie uruchamia żadnego
  modelu: wybierz go samodzielnie po przeczytaniu ostrzeżeń. Wynik oparto na walidacji
  i teście z jednego zbioru; większość alertów testowych powtarzała tekst treningowy,
  a z sześciu pozostałych wykryto tylko jeden. Nieznane kategorie mogą być pomijane. Szczegóły:
  [trening i ograniczenia](../trening-modelu/README.md#loghub-20-model-nastawiony-na-recall).
- `thunderbird_clean_outlier` można wybrać ręcznie do badań. Usuwa etykietę
  zarówno podczas treningu, jak i predykcji, ale w wykonanym teście nie wskazał
  żadnego z 258 alertów, więc nie należy używać go jako detektora tych alertów.
  Stary, również wybierany ręcznie `thunderbird_outlier` może zależeć
  od etykiety obecnej w treningu i wejściu.
- Modele Isolation Forest są nienadzorowane. Ich score nie jest prawdopodobieństwem
  i nie stanowi potwierdzenia awarii. Model LinearSVC zwraca orientacyjny score,
  a nie kalibrowane prawdopodobieństwo.
- W **Informacjach o źródle** można podać strefę IANA, np. `Europe/Warsaw` albo `UTC`,
  oraz rok dla logów SSH bez roku. Nie uzupełnia się ich strefą laptopa ani bieżącym rokiem.
  Jawna strefa z logu ma pierwszeństwo. Nieistniejący lub niejednoznaczny czas lokalny
  podczas zmiany czasu nie jest automatycznie przeliczany na UTC.
- Można zadeklarować, czy dane są próbką, pełnym zapisem, czy nie wiadomo.
  Deklaracja nie stanowi automatycznej weryfikacji kompletności śladów.
- Filtry zdarzeń obejmują poziom logu, komponent, fragment treści/BlockID, datę źródłową
  oraz osobno IP źródłowe, docelowe i IP w dowolnej roli. Filtry łączą się warunkiem „i”.
  Można wybrać **Nie ustalono** dla brakującej roli lub **Brak adresów IP** dla całego wpisu.
  Tabela pokazuje IP źródłowe, docelowe i pozostałe; pełny komunikat znajduje się w szczegółach.
  Po wybraniu wiersza dostępne są oryginalny log, role adresów, parametry i powiązane bloki.
  Role wynikają z rozpoznanych komunikatów SSH/HDFS, a nie z decyzji LLM czy samego maskowania Drain3.
  Źródło i cel dotyczą transmisji opisanej w logu. Adresat polecenia HDFS oraz węzeł są osobnymi rolami.
  Nazwa hosta nie jest automatycznie zamieniana na IP; adresy o nieznanej roli pozostają pozostałymi IP.
  Brak roli nie oznacza braku połączenia. Starsze analizy korzystają z zachowanych parametrów i treści,
  bez przepisywania bazy. Parser obsługuje IPv4 HDFS i literały IPv4/IPv6 w rozpoznanych logowaniach SSH.
  Uwagi wynikają z braków danych; informacje o identyfikatorach Drain3 są w diagnostyce.
- Wynik ostatniego parsowania pozostaje w sesji przy przechodzeniu między widokami.
  Błąd kolejnej próby usuwa poprzedni wynik, aby nie pomylić paczek danych.
- Po parsowaniu w **Raporcie z wybranych grup zdarzeń** zaznacz jedną lub kilka
  pozycji z listy **Grupy do opisania**. Każda pozycja pokazuje liczbę zdarzeń.
  Pod listą widnieje liczba wybranych grup i unikalnych wpisów, jest też przycisk
  **Wyczyść wybór grup**. Kliknij **Generuj wspólny raport**, a następnie **Otwórz raport**.
  API sprawdza przynależność wszystkich grup do zapisanej analizy i pobiera ich
  źródła. Ten sam identyfikator wpisu jest uwzględniany tylko raz; identyczne teksty
  z różnych zdarzeń pozostają osobnymi wpisami. Kolejność źródeł odpowiada analizie.
  Wybór jest zachowywany przy powrocie do analizy. Zmiana kolejności wybranych grup
  nie powoduje ponownego generowania tej samej kombinacji w bieżącej sesji.
  Ręczny wybór nie jest wynikiem detekcji i nie potwierdza jednego incydentu.
- Wejście LLM obejmuje do 20 oryginalnych przykładów i 6000 bajtów JSON danych wejściowych.
  Nie powiela szablonu ani listy bloków z pełnego obiektu zdarzenia.
  Większe zestawy są agregowane, z jawną listą przykładów i liczbą pominiętych oryginałów.
  Raport nadal zachowuje wszystkie identyfikatory i pełne źródła. Tryb agregacji jest widoczny
  w podglądzie i JSON. Zbyt długi pojedynczy wpis jest odrzucany, bez cichego przycinania.
  Kontekst Ollamy wynosi 8192 tokeny, a czas oczekiwania generatora — 120 sekund.
- Brak połączenia z Ollamą lub błędna odpowiedź nie usuwa analizy ani nie zapisuje raportu.
  **Wykonane:** ręcznie sprawdzono komunikat po wyłączeniu Ollamy oraz ponowne generowanie
  i zapis po jej uruchomieniu. To sprawdzenie obsługi błędu, nie ocena jakości treści LLM.
- Predykcja ML HDFS korzysta z dostępnych modeli HDFS_v1 wyświetlonych w formularzu analizy.
- **Wykrycia i anomalie** pokazuje zapisane sygnały z filtrami po analizie, regule,
  priorytecie, nazwie/adresie węzła oraz dacie zapisania analizy. Daty graniczne
  obejmują całe dni w UTC; wykrycia bez daty analizy nie pasują do filtra dat.
  Wykrycia są pogrupowane według analizy;
  pierwsza kolumna pokazuje czas zapisania w UTC, a pod nim ID analizy. Domyślnie najnowsze
  analizy są pierwsze, a wykrycia w każdej analizie są sortowane według priorytetu.
  Na stronie jest maksymalnie 30 wykryć; jeśli analiza jest dzielona między strony,
  tabela pokazuje informację o kontynuacji.
  Przyciski poprzedniej i następnej strony znajdują się nad wynikami i pod nimi.
  Tabela pokazuje dane wykryć w osobnych kolumnach. Kliknięcie wiersza rozwija
  szczegóły w tym samym miejscu; ponowne kliknięcie je zwija. Wiersze można też
  obsługiwać klawiszami Enter i Spacja. Szczegóły rozsuwają się i zsuwają w tabeli;
  animacja jest wyłączona, gdy w systemie ograniczono ruch. Zdarzenia źródłowe
  w szczegółach są stronicowane po 50, a pełne źródła można pobrać jako JSON.
  Kliknięcie nagłówka sortuje wykrycia w obrębie analiz przed podziałem na strony,
  a kolejne odwraca kierunek. Nagłówek analizy sortuje same grupy według czasu.
  Brakujące wartości są na końcu. Numer
  loga oznacza pierwszy pokazany numer, a wyniki ML różnych typów mogą nie być porównywalne.
  Lista i szczegóły wykrycia pokazują numery wpisów źródłowych. Szczegóły zawierają
  uzasadnienie, wartości progów, oryginalne logi i pobieranie źródeł JSON.
  Można wygenerować raport wykrycia i wrócić do niego ze szczegółów raportu.
  Nie ma statusów ręcznego przeglądu typu „Nowe”/„Zamknięte”.
- **Ocena modeli** pokazuje dostępne artefakty z `models/`, ich wymagany format
  wejścia oraz dostępne metryki z `reports/model_metrics/`. Szczegóły w
  [instrukcji integracji](integracja-modulow.md).
- Historia jest uporządkowana od najnowszego raportu, po 25 wpisów na stronie.
  Przyciski poprzedniej i następnej strony znajdują się nad wynikami i pod nimi.
- Filtry są stale widoczne i obejmują host, brak danych o hoście, fragment ID oraz datę utworzenia.
- Obie graniczne daty w interfejsie obejmują całe wybrane dni w UTC.
- Liczniki dotyczą całego wyniku filtrowania, a nie tylko widocznej strony.
- Kliknij wiersz raportu, aby przejść do osobnego ekranu. Wiersz można też
  otworzyć klawiszem Enter lub Spacja. Sortowanie i wyszukiwanie w tabeli
  dotyczą bieżącej strony; CSV zawiera widoczne wiersze.
- Szczegóły mają zakładki: Podsumowanie, Zdarzenia źródłowe i Dane raportu.
- Metadane wspólnego raportu zawierają wszystkie `group_ids` oraz dostępne `hosts`.
  Przy wielu hostach `host` pozostaje pusty, a podgląd pokazuje „Wiele hostów”.
  Filtr historii odnajduje raport po każdym jego znanym hoście. Wpisy bez hosta
  są liczone osobno, bez przypisywania im nazwy innego źródła.
- W nowych raportach zakładka Podsumowanie ma stałe sekcje: Obserwacja,
  Powód wskazania, Ograniczenia oceny i Zalecane sprawdzenia. Zalecenia są numerowane przez UI.
  Starsze raporty zachowują oryginalne podsumowanie i rekomendację.
  W metadanych nowych raportów widnieją wersja prompta i model użyty do generowania.
- Przycisk **Wróć do historii** zachowuje filtry oraz wybraną stronę listy.
- Raport można też otworzyć przez adres `?view=report&report_id=IDENTYFIKATOR`.
  Ta sama ścieżka będzie wykorzystywana przez przyszły widok analizy.
- Przycisk **Pobierz JSON** pobiera pełny raport z zachowaniem polskich znaków.
- Brak bazy daje pustą historię. Sam odczyt nie tworzy bazy ani raportów.

Czas utworzenia raportu jest oddzielony od czasu zdarzeń. Brakujące dane
są oznaczane jako brak danych. Poziom logu, priorytet reguły i wynik ML są osobnymi informacjami.
Priorytety reguł i ML są wstępne; brak artefaktu lub brak zgodnych cech może
uniemożliwić ocenę ML.
Opisy i rekomendacje LLM wymagają oceny analityka.

## Endpoint historii

`GET /api/v1/reports` zwraca `reports`, `total`, `known_hosts`,
`known_host_count`, `latest_created_at`, `limit` i `offset`.

Parametry opcjonalne:

- `limit`: 1–100, domyślnie 25; `offset`: od 0.
- `host`: dokładna nazwa; `unknown_host=true`: raporty bez hosta.
- `report_id_query`: fragment identyfikatora, bez rozróżniania wielkości liter.
- `created_from`: początek włącznie; `created_before`: koniec wyłącznie.
  Daty API muszą zawierać strefę czasową.

Przykład: <http://localhost:8000/api/v1/reports?limit=25&offset=0>.
Odczyt szczegółów: `GET /api/v1/reports/{report_id}`.

## Endpointy integracji

- `POST /api/v1/analyze` — parsuje i zapisuje analizę.
- `POST /api/v1/analyze/file` — przyjmuje surowe bajty pliku w treści HTTP (bez multipart),
  `Content-Type: application/octet-stream`. Parametry query: `log_format`, `source_timezone`,
  `source_year`, `data_scope`, takie jak dla JSON. Zwraca małe potwierdzenie:
  `analysis_id`, `event_count`, `finding_count`; pełny wynik pobiera się osobnym GET.
  Przekroczenie rozmiaru: HTTP 413; błędne dane, kodowanie lub liczba wpisów: HTTP 422.
- `POST /api/v1/analyze/model` — analiza wybranym modelem ML (źródła bez parsera, np. TraceBench CSV);
  wynik jest zapisywany i zwraca ten sam `AnalysisResponse` z `analysis_id`.
- `GET /api/v1/analyses/{analysis_id}` — odczytuje zapisaną analizę.
- `GET /results/{analysis_id}` — wspólna strona HTML z wynikami (podsumowanie, wykrycia, grupy,
  wpisy, pobranie JSON i CSV); dane pobiera z `GET /api/v1/analyses/{analysis_id}`.
- `POST /api/v1/analyses/{analysis_id}/reports` — przyjmuje `{"group_ids": ["...", "..."]}`,
  starsze `{"group_id": "..."}` albo `{"finding_id": "UUID"}` (dokładnie jedno źródło).
  Lista grup musi być niepusta, bez powtórzonych identyfikatorów, do 10 000 pozycji.
  Nieznana grupa odrzuca całą operację przed wywołaniem Ollamy. Endpoint
  zwraca zapisany raport (HTTP 201). Wymaga Ollamy.
- `GET /api/v1/findings` — stronicowana lista, filtry: `analysis_id`, `priority`, `rule_id`, `query`.
- `GET /api/v1/findings/grouped` — lista pogrupowana według analizy; opcjonalne
  `analysis_date_from` i `analysis_date_to` określają włącznie dni UTC (`YYYY-MM-DD`).
- `GET /api/v1/findings/{finding_id}` — szczegóły zapisanego wskazania.
- `GET /api/v1/evaluation` — odczytuje wyniki eksperymentów HD.

Analizy i raporty znajdują się w tej samej bazie, w osobnych tabelach.
Tabele analiz i wykryć są tworzone automatycznie, bez usuwania wcześniejszych raportów.
Stare analizy nie są automatycznie przeliczane; prześlij logi ponownie, aby uruchomić reguły.

Formularz importu działa w przeglądarce, dlatego potrzebuje adresów dostępnych z laptopa.
Domyślnie `API_PUBLIC_URL=http://localhost:8000` (dashboard → formularz i strona wyników).
Oba formularze (import pliku i analiza z tekstu) odsyłają do wspólnej strony wyników
`/results/{analysis_id}`, otwieranej w nowej karcie. Compose ustawia ten adres, a
`API_URL=http://api:8000` pozostaje adresem wewnętrznym usług.
Przy dostępie zdalnym ustaw odpowiedni publiczny adres API; ta zmiana nie wystawia
automatycznie portów Dockera poza localhost.

## Weryfikacja

Pełny zestaw testów korzysta z bibliotek API i dashboardu (scikit-learn 1.6.1 wymaga
Pythona do 3.13):

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-api.txt -r requirements-dashboard.txt
$env:PYTHONPATH = "$PWD\src"
.\.venv\Scripts\python.exe -m pytest tests -q
```

Testy korzystają z tymczasowych baz i odpowiedzi testowych; nie wywołują
Ollamy ani nie zmieniają lokalnej historii raportów.
