# API i przetwarzanie logów — JB

## Uruchomienie

Z głównego folderu repozytorium, z działającym Docker Desktop:

```powershell
docker compose up --build api dashboard
```

Dashboard: <http://localhost:8501>, API: <http://localhost:8000>,
interaktywna dokumentacja kontraktów: <http://localhost:8000/docs>.
Uruchomienie bez Dockera opisano w [instrukcji dashboardu](uruchomienie-dashboardu.md).
Po zmianie kodu kontener API wymaga przebudowy; samo odświeżenie strony nie wczytuje nowego kodu.
Przy uruchomieniu lokalnym zatrzymaj poprzedni proces API i uruchom go ponownie.
Jednoczesny drugi proces na porcie 8000 powoduje błąd zajętego portu.

## Endpointy

| Endpoint | Znaczenie |
|---|---|
| `GET /health` | Stan procesu i obecność plików modeli. Nie ładuje modeli ani nie sprawdza Ollamy. |
| `GET /api/v1/models` | Katalog modeli, wejść i dostępnych metryk HD. |
| `POST /api/v1/models/detect` | Propozycja modelu na podstawie próbki, bez predykcji. |
| `POST /api/v1/analyze` | Paczka JSON z logami HDFS/SSH: parser, reguły, model, zapis analizy. |
| `POST /api/v1/analyze/file` | Surowy plik UTF-8 wysyłany jako `application/octet-stream`. Zwraca ID i liczniki; cały wynik pobiera się oddzielnie. |
| `POST /api/v1/analyze/model` | Analiza i zapis źródeł modelowych bez dedykowanego parsera. |
| `POST /api/v1/model-predictions` | Sama predykcja, bez zapisu analizy i bez raportu LLM. |
| `GET /api/v1/analyses` | Stronicowana lista zapisanych analiz. |
| `GET /api/v1/analyses/{id}` | Odczyt zapisanego wyniku ze zdarzeniami, grupami, wskazaniami i uwagami. |
| `GET /api/v1/findings` | Filtrowana lista wskazań z pochodzeniem. |
| `GET /api/v1/findings/{id}` | Wskazanie wraz z identyfikatorami zdarzeń źródłowych. |
| `POST /api/v1/analyses/{id}/reports` | Osobne, ręczne generowanie raportu JF z wybranych grup, wskazań albo zdarzeń. |

Przykład JSON do `/api/v1/analyze`:

```json
{
  "logs": ["2026-11-17T10:00:00+01:00 server01 sshd[1]: Failed password for admin from 192.0.2.1 port 1234 ssh2"],
  "log_format": "ssh",
  "model_id": "auto",
  "data_scope": "sample"
}
```

## Limity i odrzucanie danych

- Plik: do 2 GiB (2 147 483 648 bajtów); licznik sprawdza też strumień bez `Content-Length`.
- Jedna paczka tekstowa: do 10 000 niepustych wpisów, do 10 000 znaków na wpis.
- Wszystkie limity obowiązują równocześnie. Limit bajtów nie oznacza możliwości
  analizy 2 GiB niepustych komunikatów przy limicie liczby i długości wpisów.
- Obsługiwane kodowanie to UTF-8 z opcjonalnym BOM; zakończenia LF, CRLF i CR.
  Puste wiersze są pomijane, zewnętrzne białe znaki wpisu są usuwane.
- TraceBench: CSV do 10 MiB, do 100 rekordów, jeden rekord na linię, nagłówek
  `TaskID` oraz dokładnie kolumny cech w kolejności zgodnej z artefaktem HD.
- Błąd formatu, kodowania albo limitu odrzuca całą paczkę. Nie ma cichego przycinania
  ani zapisu częściowej analizy. Plik jest odbierany fragmentami; ograniczona lista
  zaakceptowanych wpisów i wynik analizy pozostają w pamięci. To nie jest import w tle.

HTTP: `422` — niepoprawne dane, konfiguracja lub limit wpisów; `413` — przekroczony
limit bajtów; `404` — brak zapisanej analizy/wskazania; `503` — np. błąd zapisu lub
niedostępny artefakt w samodzielnej predykcji. Parsowanie HDFS/SSH może zakończyć się
odpowiedzią `200` z `detection_status: not_configured`, gdy model jest niedostępny:
wyniki parsera i reguł pozostają wtedy dostępne. Status modelu należy zawsze odczytać.

## Normalizacja i pochodzenie

Parser dedykowany obsługuje nagłówki HDFS oraz SSH `sshd[PID]`, w tym syslog bez
roku i daty ISO z opcjonalną strefą. Dla pozostałych źródeł działa adapter modelowy;
wyodrębnienie kilku pól nagłówka nie jest pełnym parserem danego systemu.

`analysis_id` identyfikuje paczkę, `event_id` jest unikalnym kluczem zdarzenia.
W nowym imporcie pliku `source_line` wskazuje fizyczny numer linii (od 1), także
po pominięciu pustych wierszy. Przy JSON jest to pozycja w tablicy `logs`.
`finding.source_lines` wskazuje te same linie co powiązane `event_ids`.
Końcówka `event_id` jest numerem zdarzenia w paczce, a nie numerem linii pliku.
Historyczne analizy nie są przeliczane; aby uzyskać nową numerację, ponów import.

`raw` zachowuje zaakceptowaną treść wpisu. `timestamp_raw` przechowuje odczytany czas
źródłowy (dla HDFS w zapisie ISO), a `timestamp_local` czas lokalny z ustalonym rokiem.
`timestamp` zawiera UTC tylko po odczytaniu strefy z logu lub zastosowaniu
`source_timezone`, np. `Europe/Warsaw`. Strefa w logu ma pierwszeństwo.
SSH bez roku wymaga `source_year`; bieżący rok nie jest zgadywany.
Nieistniejący lub niejednoznaczny czas podczas zmiany czasu pozostawia UTC puste
i dodaje uwagę. Dla źródeł bez dedykowanego parsera konfiguracja roku/strefy nie jest
stosowana; import informuje o tym w uwagach.

Drain3 rozpoznaje szablony. Czas, host, kategorie oraz role IP odczytuje osobny kod.
HDFS nie dostarcza hosta źródłowego w obsługiwanym nagłówku; adres w treści nie jest
automatycznie hostem. Role `source_ip`, `destination_ip`, `node_ip`, `target_ip`
wynikają z jawnego kontekstu, pozostałe poprawne adresy trafiają do `other_ips`.
Niepoprawny literał lub nazwa DNS w polu IP pozostają w parametrach `*_ip_raw`,
nie są używane jako klucze korelacji po IP. API nie odpytuje DNS.

## Kontrakt z modułem HD

HDFS grupuje wpisy po BlockID. Model dostaje wszystkie dostępne wpisy, także objęte
regułami; używa stabilnej mapy szablonów E1–E29, a nie lokalnych identyfikatorów Drain3.
SSH grupuje po hoście, a model otrzymuje wpisy nieobjęte regułami.

`source_lines` w odpowiedzi samego modelu to pozycje w przekazanej mu tablicy,
od 1. API wiąże je z `event_id`, a dopiero później z numerami linii pliku.
Nie wolno używać indeksu po filtrowaniu jako numeru linii oryginalnego pliku.
Nieznane szablony i brakujące grupy oznaczają niepełną ocenę (`partial`), a nie
potwierdzenie poprawności pominiętych zdarzeń.

`data_scope: complete` jest deklaracją, nie dowodem kompletności sekwencji.
Przy `unknown` lub `sample` ocena HDFS jest eksperymentalna. Score Isolation Forest
nie jest prawdopodobieństwem, a wynik modelu nie potwierdza incydentu.

## Weryfikacja i odbiór

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

Zależności: `requirements-api.txt` i `requirements-dashboard.txt`. Testy korzystają
z tymczasowych baz, odpowiedzi kontrolowanych i dostarczonych artefaktów; nie generują
raportów w prawdziwej Ollamie. `tests/test_jb_integration.py` sprawdza m.in. numerację
linii, powiązanie dowodów ML, zapis i odczyt, strefy, role IP, uszkodzony artefakt,
błąd bazy, zachowanie wybranego modelu oraz kompletności danych przy imporcie.
Pozostałe testy obejmują 10 000 wpisów, przekroczenie limitów, błędne UTF-8,
niejednoznaczność DST, dashboard i raportowanie. Granica 2 GiB jest sprawdzana
licznikowo; nie jest to próba wysłania rzeczywistego pliku 2 GiB.

Do ręcznego odbioru z działającym Compose:

1. Zaimportuj próbkę HDFS i SSH; porównaj pola oraz numery linii z plikiem.
2. Sprawdź źródła wskazań reguł/ML i wybierz je do podglądu raportu.
3. Przy działającej Ollamie wygeneruj raport, przejdź do historii i odczytaj go ponownie.
4. Potwierdź zachowanie na docelowej maszynie zespołu oraz zbiorze ustalonym z HD.

Wyniki testów integracji nie zastępują pomiarów Precision/Recall/F1 ani walidacji
progów reguł. Te wymagają osobnego eksperymentu na odpowiednio oznaczonych danych.
