# Raport z testów analizatora logów

Data: 12.12.2026. Testowany był lokalny stan repozytorium wraz z istniejącymi
niezatwierdzonymi zmianami. Nie zmieniano kodu projektu.

## Metoda i zakres

- Przez rzeczywisty endpoint importu pliku `POST /api/v1/analyze/file` oraz
  odczyt zapisanej analizy przepuszczono łącznie **5112 wpisów**: 2000
  syntetycznych SSH, 2000 syntetycznych HDFS i 1112 z Loghub OpenStack.
  Sprawdzono liczbę i treść zachowanych zdarzeń. Użyto rzeczywistych modeli,
  a bazę SQLite odizolowano w katalogu tymczasowym.
- Przeprowadzono dodatkowe małe testy zachowania reguł. Uruchomiono istniejący
  zestaw testów: **224 przeszły**, jedno ostrzeżenie o deprecacji biblioteki.
- Testy nie obejmowały rzeczywistej Ollamy, oceny treści raportów LLM,
  ręcznej oceny dashboardu w przeglądarce ani niezależnego audytu produkcyjnego.
  TestClient uruchamia aplikację lokalnie w procesie, nie sprawdza działania sieci.
- Syntetyczne etykiety są założeniami scenariuszy, nie potwierdzonymi atakami
  ani awariami. Przykłady powtarzają kilka szablonów, więc liczba linii nie
  oznacza takiej samej liczby niezależnych przypadków. Reguły i scenariusze
  częściowo opisują te same wzorce: 100% na tej próbce nie dowodzi ogólnej
  skuteczności.
- Losowanie: seed `20261212`. Skrypty: [SSH i OpenStack](log_evaluation.py),
  [HDFS](hdfs_evaluation.py). Pełne wyniki: [SSH i OpenStack](log_evaluation_results.json),
  [HDFS](hdfs_evaluation_results.json). Skrypty odczytują modele i dane z
  lokalnego repozytorium; nie modyfikują bazy użytkownika. Ich ponowne
  uruchomienie nadpisuje odpowiednie pliki wyników JSON w tym katalogu.

TP — prawidłowe wskazania pozytywne, FP — wskazania wśród negatywnych,
FN — niewskazane pozytywne, TN — niewskazane negatywne. Accuracy = (TP+TN)/N,
precision = TP/(TP+FP), recall = TP/(TP+FN). Brak wskazania nie jest zawsze
predykcją „normalny”; szczególnie w HDFS należy oddzielić przypadki nieocenione.

## Wyniki

### SSH — dane syntetyczne

2000 wpisów: 500 z serii po 5 nieudanych logowań, 200 logowań root,
100 wpisów ze scenariuszy 3 nieudanych prób i późniejszego sukcesu — etykieta
„do sprawdzenia”; 1000 zwykłych logowań i 200 pojedynczych nieudanych prób —
etykieta negatywna na potrzeby testu. Próba logowania root nie jest automatycznie
atakiem, a pojedyncza nieudana próba nie musi być nieszkodliwa.

| Metoda | TP | FP | FN | TN | Accuracy | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|---:|
| Reguły | 800 | 0 | 0 | 1200 | 100% | 100% | 100% |
| Tylko SSH Isolation Forest | 0 | 0 | 800 | 1200 | 60% | nieokreślona | 0% |
| Reguły lub model | 800 | 0 | 0 | 1200 | 100% | 100% | 100% |

Model odstających pojedynczych linii nie wskazał tu żadnego wpisu. Wykrywanie
serii w założeniu wymaga korelacji między wpisami, której nie zastępuje
klasyfikacja pojedynczej linii. Model bez etykiet ocenia odstępstwo tekstu,
nie prawdopodobieństwo ataku. Import trwał ok. 27,93 s w tej konkretnej próbie;
nie jest to test wydajności produkcyjnej.

### HDFS — dane syntetyczne

2000 pojedynczych bloków z jednym wpisem każdy; 1000 wpisów prawidłowych,
1000 z jawnie opisanymi błędami. To **niepełne, sztuczne sekwencje**, więc
nie stanowią miarodajnej oceny wytrenowanego klasyfikatora sekwencji HDFS.

| Metoda | TP | FP | FN | TN | Accuracy | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|---:|
| Reguły | 1000 | 0 | 0 | 1000 | 100% | 100% | 100% |
| Model, tylko 1500 ocenionych bloków | 500 | 600 | 0 | 400 | 60% | 45,45% | 100% |
| Reguły lub wskazanie ML, wszystkie wpisy | 1000 | 600 | 0 | 400 | 70% | 62,5% | 100% |

Model nie ocenił 500 bloków: 250 z „Checksum mismatch” i 250 z „Verification
failed”, gdyż nie dopasowano ich do szablonów modelu. Reguły wskazały je
wszystkie. Model oznaczył jako anomalne wszystkie 200 przykładów poprawnego
zakończenia `PacketResponder`, 200 poprawnego `Deleting block` i 200
`Verification succeeded`. To obserwacja na niepełnych blokach, nie dowód, że
zachowa się tak dla pełnych sekwencji. Program poprawnie zgłosił status
`partial` i ostrzeżenie o niepełnej próbie. Import trwał ok. 0,56 s.

### OpenStack — dane Loghub, słabe etykiety

112 linii z pliku abnormal zawierających jeden z czterech identyfikatorów
anormalnych instancji oraz 1000 wylosowanych linii z plików normalnych.
Etykieta oznacza **powiązanie z instancją**, a nie pewność, że treść pojedynczej
linii jest błędem. Linia z pliku normalnego też może zawierać istotny komunikat.

| Metoda | TP | FP względem etykiety | FN | TN | Accuracy | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|---:|
| Model OpenStack | 112 | 0 | 0 | 1000 | 100% | 100% | 100% |
| Reguły lub model | 112 | 12 | 0 | 988 | 98,92% | 90,32% | 100% |

**To nie jest niezależny test.** Skrypt treningowy dopasowuje końcowy model
ponownie na wszystkich pozytywnych liniach tego samego archiwum oraz na próbce
negatywnych. Wartości są co najwyżej testem integracyjnym, nie estymatą
przyszłej skuteczności. Dodatkowych 12 wskazań pochodziło z ogólnych reguł
tekstowych, które realizują inne zadanie niż etykieta instancji; nie dowiedziono,
że są one rzeczywistymi fałszywymi alarmami.

## Potwierdzone problemy i możliwe naprawy — bez wdrażania

1. **Ponowne serie SSH z tego samego IP są pomijane.** Dwie serie po 5
   nieudanych prób, oddzielone 10 minutami: `SSH-001` wskazał tylko linie 1–5;
   linie 6–10 nie pojawiły się we wskazaniu. W [regułach](../../src/log_analyzer/detection/rules.py)
   zbiór `reported_sources` ogranicza wynik do jednego na IP w paczce.
   Propozycja: agregować nakładające się okna w odrębne serie, zamiast
   wyciszać wszystkie późniejsze okna danego źródła; dodać testy kolejnych
   serii i granic 300 sekund. Dotyczy też analogicznej konstrukcji SSH-002/003.
2. **Korelacja SSH-004 może łączyć różne hosty.** Trzy błędy na `serverA`
   i sukces na `serverB`, dla tego samego użytkownika i IP, utworzyły jedno
   wskazanie „sukces po błędach”. Przy różnej tożsamości kont na hostach może
   to sugerować związek bez podstaw. Propozycja: korelować po hoście i
   tożsamości lub jawnie oznaczać korelację między hostami jako oddzielny
   scenariusz; przechowywać i prezentować wszystkie hosty.
3. **Reguły HDFS pomijają sensowne warianty błędów.** `Error transferring block`,
   `Disk I/O error while reading block`, `Unable to read block` i `Connection
   refused while replicating block` sklasyfikowano jako `other`, bez wskazania
   reguł. W [parserze](../../src/log_analyzer/parsing/parser.py)
   rozpoznawany jest ograniczony zestaw słów. Propozycja: rozszerzać wzorce
   o potwierdzone komunikaty konkretnych wersji HDFS, z testami pozytywnymi
   i negatywnymi; nie opierać się wyłącznie na samym słowie `error`.
4. **Negacja i stan rozwiązany w HDFS.** `No corruption detected in block`
   oraz `checksum error resolved successfully` spowodowały `HDFS-006`.
   Propozycja: rozpoznawać kontekst negacji i status rozwiązania, traktując go
   oddzielnie od bieżącego błędu; nie usuwać dowodu bez zachowania kontekstu.
5. **Pokrycie ML HDFS i niepełne dane.** 500/2000 bloków nie zostało ocenionych;
   istnieje ostrzeżenie, ale użytkownik musi je uwzględnić. Propozycja: jawnie
   prezentować liczbę i odsetek nieocenionych bloków i powody; rozszerzać
   mapowanie tylko na zweryfikowane szablony. Ewaluować na kompletnych,
   oznaczonych sekwencjach, nie na pojedynczych liniach.
6. **Brak niezależnego benchmarku.** SSH/HDFS w tej próbie są syntetyczne,
   OpenStack zawiera dane użyte do treningu, a model SSH jest nienadzorowany.
   Propozycja: odłożyć niezależne incydenty/hosty/okresy przed treningiem,
   ręcznie je oznaczyć, raportować precision, recall, F1, macierz pomyłek
   i pokrycie osobno dla każdej rodziny oraz jednostki analizy.

## Dodatkowe obserwacje

- Pięć nieudanych logowań syslog bez roku nie wyzwoliło reguły czasowej;
  po podaniu `source_year=2026` wyzwoliło `SSH-001`. Program w pierwszym
  przypadku wyświetlił ostrzeżenie. To ograniczenie wejścia, nie cichy błąd;
  warto wymagać roku przed analizą czasową lub szczególnie wyraźnie oznaczać
  brak oceny.
- Test repozytorium potwierdził przyjęcie 10 000 linii, odczyt zapisanych źródeł
  i odrzucenie 10 001 linii. Test ten nie obciążał rzeczywistego modelu.
- Polecenie testów: `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src .venv/bin/python -m pytest -q -p no:cacheprovider`
  — **224 passed**, 1 ostrzeżenie, 15,86 s.
