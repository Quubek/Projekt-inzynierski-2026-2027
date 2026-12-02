# Panel projektu — dashboard Streamlit

Dashboard przyjmuje logi do analizy, pozwala przygotować raport ze wskazań reguł lub
modeli, grup albo pojedynczych wpisów oraz wyświetla raporty zapisane w `runtime/raporty.sqlite3`.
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

Strony importu i wyników API prowadzą do dashboardu przez `DASHBOARD_PUBLIC_URL`
(domyślnie `http://localhost:8501`). Przy innym adresie ustaw tę zmienną dla API;
w Compose można przekazać ją przez `.env`. `API_PUBLIC_URL` jest adresem API
widocznym dla przeglądarki, a `API_URL` adresem API używanym przez Streamlit.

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
  Katalog umożliwia wyszukiwanie po tych polach i wyświetla do 25 reguł na stronie.
  Pogrubione nazwy reguł w szczegółach wykrycia i raporcie mają podpowiedź po najechaniu;
  kliknięcie rozwija pełny opis i identyfikator.
  Nowe wykrycia zapisują nazwę i opis użytej wersji reguły, aby historyczny raport zachował warunki analizy.
- Nawigacja odbywa się przez kafelki, bez lewego panelu. W pozostałych
  widokach przycisk **Powrót do startu** znajduje się w lewym górnym rogu.
- Menu techniczne Streamlit (w tym nagrywanie), przycisk wdrożenia oraz górny
  wskaźnik aktywności są ukryte. Operacje pokazują statyczne komunikaty zamiast
  kręcących ikon. Pasek faktycznego postępu przesyłania pliku pozostaje widoczny;
  po przesłaniu przyjmuje wartość 100%, bez animacji nieokreślonego postępu.
- Analiza logów umożliwia wklejenie tekstu lub przesłanie pliku UTF-8 `.log`/`.txt`;
  oba formularze pobierają formaty z katalogu modeli, a TraceBench przyjmuje CSV cech.
  **Źródło danych** domyślnie ma wartość **Rozpoznaj automatycznie**. Można wybrać
  np. HDFS, SSH, Windows lub Linux. Lista obejmuje źródła z dostępnymi artefaktami.
  Dla źródła mającego kilka wariantów pojawia się **Format wejścia**, a następnie
  **Model** zawiera wyłącznie warianty zgodne z tym źródłem i formatem.
  HDFS rozdziela logi HDFS_v1, logi HDFS_v2 i tabelę cech TraceBench; Android rozdziela v1 i v2.
  Domyślnie wybierany jest dostępny model oznaczony jako proponowany, a jeśli go nie ma —
  pierwszy zgodny model. Przy jednym modelu pole jest nieaktywne i pokazuje jego nazwę.
  Zmiana źródła lub formatu resetuje model i wcześniejsze potwierdzenie analizy.
- **Szczegóły modelu** zawierają zbiór, zadanie, rodzaj uczenia i ograniczenia wyniku.
  Metryki pozostają w **Ocenie modeli**. Windows obsługuje tekstowy format Loghub,
  a Apache dziennik błędów; wybór źródła nie dodaje obsługi EVTX, XML ani access logów.
- Dla tekstu **Przygotuj analizę regułami i modelem** pokazuje propozycję źródła,
  formatu, modelu i uzasadnienie. Dopiero **Potwierdź i uruchom analizę** uruchamia
  przetwarzanie. **Zmień wybór źródła lub modelu** przenosi propozycję do ręcznego wyboru.
  Jeśli formatu nie rozpoznano, trzeba wskazać go ręcznie. TraceBench pokazuje
  pole CSV zamiast pola tekstowego. W trybie automatycznym CSV i tekst są alternatywami.
- Import pliku: wybierz **Prześlij plik** i wskaż źródło, ewentualny format oraz model
  albo pozostaw rozpoznawanie automatyczne. **Przygotuj analizę** czyta tylko ograniczoną
  próbkę do rozpoznania i pokazuje panel propozycji na stronie, bez wysyłania całego pliku.
  **Potwierdź i uruchom analizę** rozpoczyna przesyłanie. Zmiana pliku lub ustawień
  unieważnia propozycję. Wybór można poprawić przed uruchomieniem. Po analizie kliknij
  **Przejdź do wyników i przygotuj raport**. Otworzy się wspólny widok wyników
  w dashboardzie w nowej karcie, z możliwością wyboru danych i raportowania.
  Nowa karta pozwala wyjść z osadzonego formularza importu bez blokowanego
  przez zabezpieczenia iframe przekierowania całej strony.
  Postęp przesyłania jest pokazany osobno od późniejszego przetwarzania przez API.
- Limit pliku wynosi **2 GiB (2 147 483 648 bajtów, w UI: 2 GB / 2048 MiB)**.
  Jednocześnie obowiązuje **10 000 niepustych wpisów** i **10 000 znaków na wpis**.
  Duży plik może więc zostać odrzucony wcześniej ze względu na liczbę lub długość wpisów.
  Puste wiersze są pomijane. Przekroczenie któregokolwiek limitu odrzuca całą paczkę;
  aplikacja nie obcina danych i nie zapisuje częściowej analizy.
  W nowym imporcie `source_line` i numery źródeł wykrycia wskazują rzeczywiste
  linie pliku, również gdy pominięto puste wiersze. Identyfikator zdarzenia jest
  osobnym kluczem; jego końcówka nie musi być numerem linii pliku.
- Plik trafia bezpośrednio z przeglądarki do `POST /api/v1/analyze/file`, bez
  `st.file_uploader` i bez kopiowania całego pliku do tekstu lub JSON w Streamlit.
  API czyta fragmentami, sprawdza rzeczywistą liczbę bajtów także bez `Content-Length`,
  dekoduje UTF-8 (również BOM, CRLF i CR) i przechowuje tylko ograniczoną listę wpisów.
  Cały zaakceptowany wynik jest nadal analizowany i przechowywany w pamięci przed zapisem.
  Nie jest to przetwarzanie nieograniczonego zbioru ani zadanie działające w tle.
- Dla SSH reguły sprawdzają zdarzenia jako pierwsze; model dostaje tylko wpisy,
  których nie objęła żadna reguła. Jeśli reguły objęły wszystkie wpisy, model jest pomijany.
  Dla HDFS model dostaje wszystkie dostępne zdarzenia pogrupowane po BlockID,
  również te objęte regułami, aby zachować sekwencje.
- Dla innych rozpoznanych źródeł, które nie mają reguł parsera, wszystkie
  wpisy trafiają do wybranego lub automatycznie rozpoznanego modelu. Dostępne są
  BGL, TraceBench, Hadoop, OpenStack oraz detektory Isolation Forest dla
  pozostałych zbiorów. TraceBench przyjmuje CSV z nagłówkiem i maksymalnie
  100 wierszy w kolejności kolumn treningowych; identyfikatory TaskID muszą być
  niepuste i unikalne. Analiza i jej wykrycia są zapisywane.
  CSV wymaga jednego rekordu na linię; wieloliniowe pola są odrzucane.
- Wynik pokazuje wybrany model oraz ostrzega, gdy nie wszystkie dane zostały
  ocenione. Brak wskazania modelu nie dowodzi, że log jest prawidłowy.
- Wyniki w Streamlit i na osobnej stronie `/results/{analysis_id}` mają niezależne
  strony tabel zdarzeń, grup i wskazań. Domyślnie pokazują 50 wierszy, do wyboru są
  **25 / 50 / 100**, **Poprzednia**, **Następna** i numer strony. Wszystkie pozycje
  są dostępne, również dalsze niż pierwszych 500. Stronicowanie ogranicza podgląd
  tabeli; analiza nadal jest pobierana w całości.
- **Źródło wskazania** ma opcje **Wszystkie / Reguły / Model ML**. Wspólne wskazania
  **Reguły + model** należą do obu filtrów i zachowują swoją etykietę. Filtr dotyczy
  wskazań; nie ogranicza tabel zdarzeń i grup ani wyboru źródeł raportu.
- Liczniki **W całej analizie** obejmują całą paczkę. Pod tabelą sterowania widnieje
  **Pasuje do filtrów**, wyświetlany zakres i numer strony. Zmiana filtra lub liczby
  wierszy wraca do pierwszej strony tylko danej tabeli. Brak dopasowań pokazuje
  komunikat i pozostawia dostęp do przycisku wyczyszczenia filtrów.
- Na osobnej stronie przyciski **Pobierz JSON — pełna analiza** i
  **Pobierz CSV — pełna analiza (zdarzenia)** eksportują wszystkie dane odpowiedniego
  typu, niezależnie od filtrów i numeru strony. **Drukuj widok** drukuje aktualnie
  widoczne strony tabel.
- Model zwraca score i wstępny priorytet. Progi dotyczą surowego wyniku
  klasyfikatora, którego kalibracji nie potwierdzono; LinearSVC i Isolation
  Forest nie są interpretowane jak prawdopodobieństwa. Priorytet nie zastępuje
  oceny wpływu na usługę.
- **Ocena modeli** zawiera metryki eksperymentów oraz katalog modeli, ich wejść,
  dostępności i zapisanych metryk.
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
- W wynikach sekcja **Przygotuj raport** pozwala wybrać **Grupy zdarzeń**,
  **Wskazania reguł i modeli** albo **Pojedyncze logi**, a następnie kilka pozycji.
  Licznik pokazuje liczbę pozycji i unikalnych zdarzeń. **Wyczyść wybór** usuwa zaznaczenia.
  **Przygotuj raport** otwiera podgląd zakresu: hosty, dostępny czas, wybrane
  pozycje i oryginalne logi (strony po 50). Sam podgląd nie wywołuje Ollamy.
  **Wróć do wyboru** zachowuje zaznaczenia. **Generuj raport** dopiero teraz wywołuje
  Ollamę, waliduje i zapisuje wynik, po czym automatycznie otwiera szczegóły raportu.
  W razie błędu wybór pozostaje w podglądzie i można ponowić generowanie.
  API sprawdza przynależność wszystkich źródeł do zapisanej analizy. Ten sam
  identyfikator wpisu jest uwzględniany raz, w kolejności analizy; identyczne teksty
  z różnych zdarzeń pozostają osobnymi wpisami. Ręczny wybór grup lub logów nie
  przekazuje wyników detekcji. Raport ze wskazań zachowuje ich uzasadnienia w `findings`.
  Poprzednie pole `finding` nadal obsługuje pojedyncze wskazanie i starsze raporty.
  W bieżącej sesji ten sam zestaw pozycji pozwala otworzyć już wygenerowany raport.
  Ze szczegółów można wrócić do wyników z zachowanym wyborem lub przejść do historii.
  Przycisk **Przeprowadź nową analizę** otwiera formularz kolejnej paczki.
- Samodzielna strona `/results/{analysis_id}` zachowuje tabele i eksporty;
  **Wybierz dane i przygotuj raport** otwiera tę samą zapisaną analizę w dashboardzie w nowej karcie.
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
- **Wykrycia i anomalie** pokazuje zapisane sygnały z reguł i modeli, sortowane według priorytetu,
  z filtrami po analizie, źródle wskazania, regule, priorytecie i nazwie/adresie węzła.
  Lista oferuje strony po 25, 50 lub 100 pozycji, domyślnie 50. Licznik całego zakresu
  (analizy lub wszystkich analiz) jest oddzielony od liczby dopasowań. Powrót ze
  szczegółów zachowuje zakres analizy, filtry i stronę.
  Lista pokazuje **Priorytet wstępny**, pochodzenie analizy (data utworzenia UTC,
  format i skrócone ID), grupy oraz **Nr wpisów w analizie**. Numery są lokalne
  dla paczki po pominięciu pustych wierszy; nie są globalnymi numerami ani fizycznymi
  numerami linii pliku. Zaznaczenie wiersza pokazuje pełne ID analizy i grupy.
  Szczegóły zawierają
  uzasadnienie, wartości progów, oryginalne logi i pobieranie źródeł JSON.
  Można wygenerować raport wykrycia i wrócić do niego ze szczegółów raportu.
  Nie ma statusów ręcznego przeglądu typu „Nowe”/„Zamknięte”.
- Filtr **Analiza źródłowa** pozwala wybrać paczkę po dacie, formacie i ID.
  Sekcja **Wyszukaj analizę źródłową** szuka ID lub formatu; przy ponad 100 wynikach
  lista analiz jest stronicowana. Wejście z wyników konkretnej analizy ustawia jej zakres.
  Brak zachowanej daty, formatu lub grupy jest jawnie oznaczany, bez zgadywania.
- Szczegóły wykrycia pokazują analizę, grupy i lokalne numery wpisów, a przycisk
  **Otwórz analizę źródłową** prowadzi do zapisanych wyników. **Powiązane raporty**
  obejmują tylko raporty z jawnym odwołaniem do identyfikatora danego wskazania
  (`finding` albo `findings`). Wspólne logi lub grupa nie wystarczają do przypisania raportu.
  Listę można stronicować, otworzyć raport i wrócić do tego samego wykrycia.
- **Ocena modeli** pokazuje dostępne artefakty z `models/`, ich wymagany format
  wejścia oraz dostępne metryki z `reports/model_metrics/`. Jeśli są też osobne
  wyniki eksperymentów, widok pokazuje Precision, Recall, F1, Accuracy, ROC AUC/AP
  i macierz pomyłek. Szczegóły w
  [instrukcji integracji](integracja-modulow.md).
- Historia jest uporządkowana od najnowszego raportu, po 25 wpisów na stronie.
- Widoczne pole **Szukaj raportu — ID raportu lub identyfikator grupy** szuka
  dosłownego fragmentu ID raportu lub zapisanej grupy, np. `blk_123`, bez rozróżniania
  wielkości liter. Nie przeszukuje treści wygenerowanej przez LLM.
- **Filtry dodatkowe** obejmują rodzaj raportu, host, brak danych o hoście i datę
  utworzenia. Łączą się z wyszukiwaniem. **Wyczyść wyszukiwanie i filtry** resetuje cały wybór.
- Rodzaje raportów to **Ze wskazań**, **Z grup zdarzeń**, **Z pojedynczych logów**
  i **Starszy raport**. Starszy zapis z grupą lub wskazaniem jest rozpoznawany na
  podstawie istniejących metadanych. Gdy nie da się ustalić rodzaju, pozostaje
  oznaczony jako starszy; nie przepisujemy historycznych JSON-ów.
- Tabela pokazuje czas utworzenia UTC, host, rodzaj, liczbę zdarzeń, opis skrócony
  do 150 znaków i skrócone ID. Po zaznaczeniu wiersza widać pełne ID oraz liczbę
  i pierwsze trzy grupy źródłowe. Pełny opis i identyfikatory pozostają w szczegółach.
- **Priorytet wskazań** w historii oznacza najwyższy priorytet wskazań zapisanych
  w danym raporcie, z podpowiedzią wyjaśniającą zakres. Raport bez dołączonych wyników
  detekcji ma **Brak dołączonej oceny**, a dołączone wskazanie bez nadanego priorytetu
  ma **Nie oceniono**. Priorytet nie jest wyprowadzany z tekstu Ollamy, poziomu logu
  ani bieżącego wyniku modelu. Historia zachowuje ocenę ze swojego zapisu.
- Szczegóły raportu pokazują najwyższy priorytet wstępny i liczebności wskazań według
  priorytetów. Pole `finding` i lista `findings` są łączone bez podwójnego zliczania
  tego samego ID. Lista **Wskazania dołączone do raportu** jest stronicowana; zaznaczenie
  pozycji rozwija uzasadnienie, reguły i oryginalne logi zachowane w raporcie. Można
  przejść do pełnych szczegółów wskazania lub analizy źródłowej. Powtarzające się
  reguły w nagłówku raportu są prezentowane raz, z opisem swojej zapisanej wersji.
- Priorytety mają spójne etykiety, pogrubienie i kolory: szary — nie oceniono,
  niebieski — niski, żółty — średni, pomarańczowy — wysoki, czerwony — krytyczny.
  Są oceną wstępną pomocną w ustaleniu kolejności sprawdzania wskazań.
- Obie graniczne daty w interfejsie obejmują całe wybrane dni w UTC.
- Liczniki dotyczą całego wyniku filtrowania, a nie tylko widocznej strony.
- Zaznacz wiersz i kliknij **Otwórz raport**, aby przejść do osobnego ekranu.
- Szczegóły mają zakładki: Podsumowanie, Zdarzenia źródłowe i Dane raportu.
- Metadane wspólnego raportu zawierają wszystkie `group_ids` oraz dostępne `hosts`.
  Przy wielu hostach `host` pozostaje pusty, a podgląd pokazuje „Wiele hostów”.
  Filtr historii odnajduje raport po każdym jego znanym hoście. Wpisy bez hosta
  są liczone osobno, bez przypisywania im nazwy innego źródła.
- Nowe raporty analizy zapisują też `report_kind` oraz `source_group_ids` — grupy
  zawierające przynajmniej jedno zdarzenie raportu. Dzięki temu raport ze wskazań
  lub pojedynczych logów można odnaleźć po identyfikatorze grupy. `group_ids` nadal
  oznacza grupy wybrane ręcznie. Dla starszych raportów wyszukujemy zachowane
  identyfikatory grup i grupy zapisane w szczegółach wskazań; nie dopowiadamy braków.
- API historii przyjmuje `query` (ID raportu lub grupy) i `report_kind`
  (`groups`, `findings`, `events`, `legacy`). Dotychczasowy `report_id_query`
  nadal działa jako filtr wyłącznie po ID raportu.
  `finding_id` filtruje raporty jawnie zawierające dane wskazanie. Podsumowania
  historii zawierają `highest_priority` i `priority_counts`, wyliczone z zapisanych wskazań.
- W nowych raportach zakładka Podsumowanie ma stałe sekcje: Obserwacja,
  Powód wskazania, Ograniczenia oceny i Zalecane sprawdzenia. Zalecenia są numerowane przez UI.
  Starsze raporty zachowują oryginalne podsumowanie i rekomendację.
  W metadanych nowych raportów widnieją wersja prompta i model użyty do generowania.
- Nad treścią raportu jest jedna niebieska informacja o konieczności sprawdzenia
  treści AI ze źródłami. Żółte komunikaty dotyczą konkretnych ograniczeń: nieustalonego
  czasu UTC lub strefy, niepełnych danych o hostach i przekazania LLM agregatów z przykładami.
  Informacje o ręcznym wyborze i zakresie walidacji nie są wyświetlane jako ostrzeżenia.
- Domyślnie zwinięta sekcja **Jak przygotowano raport** zawiera informacje aplikacji:
  źródło wyboru, tabelę dostępności czasu źródłowego, UTC i hosta, deklarację kompletności
  oraz zakres kontroli. **Ograniczenia oceny** w podsumowaniu pozostają wypowiedzią Ollamy
  i są tak opisane. Te dwie warstwy nie są ze sobą mieszane.
- Nowe raporty przechowują liczniki i deklarację kompletności w `preparation`.
  Starsze zapisy korzystają z zachowanych metadanych i rozpoznanych uwag; przy braku
  dokładnej liczby widnieje **Nie zapisano liczby w tym raporcie**. Wyświetlenie nie
  przepisuje treści w bazie. Oryginalne `uwagi_weryfikacji` pozostają w JSON;
  nieznane rodzaje uwag zachowują widoczność jako ostrzeżenia.
- Przycisk **Wróć do historii** zachowuje filtry oraz wybraną stronę listy.
- Raport można też otworzyć przez adres `?view=report&report_id=IDENTYFIKATOR`.
  Ta sama ścieżka jest używana po generowaniu raportu z analizy.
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
- `GET /api/v1/analyses` — stronicowana lista metadanych analiz (`limit`, `offset`,
  `query` po ID lub formacie), bez przesyłania wszystkich logów.
- `GET /results/{analysis_id}` — wspólna strona HTML z wynikami (podsumowanie, wykrycia, grupy,
  wpisy, pobranie JSON i CSV); dane pobiera z `GET /api/v1/analyses/{analysis_id}`.
- `POST /api/v1/analyses/{analysis_id}/reports` — przyjmuje `{"group_ids": ["...", "..."]}`,
  starsze `{"group_id": "..."}` albo `{"finding_id": "UUID"}` (dokładnie jedno źródło).
  Lista grup musi być niepusta, bez powtórzonych identyfikatorów, do 10 000 pozycji.
  Nieznana grupa odrzuca całą operację przed wywołaniem Ollamy. Endpoint
  zwraca zapisany raport (HTTP 201). Wymaga Ollamy.
- `GET /api/v1/findings` — stronicowana lista, filtry: `analysis_id`, `priority`, `rule_id`, `query`,
  `source` (`rules` lub `ml`, oba uwzględniają `both`). Filtrowanie poprzedza zliczanie i stronicowanie.
  Pole `origins` dołącza metadane pochodzenia i grupy dla wskazań z aktualnej strony,
  bez przepisywania ich historycznych obiektów.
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
Konfiguracja `pytest.ini` ogranicza wyszukiwanie do `tests/` i udostępnia pakiet
z `src/`. Kontrakt API i scenariusze sprawdzenia opisano w [instrukcji JB](api-jb.md).
