# Kompleksowy test projektu — 12 grudnia 2026

## Zakres

- 292 testy automatyczne oraz 34 żądania API dla 27 modeli.
- Dwa modele BGL na 926 253 oznaczonych liniach; dwa modele Thunderbird
  i reguły na 4 601 745 oznaczonych liniach.
- Cztery modele HDFS na 4000 oznaczonych bloków; 13 modeli odstających na
  13 000 nieoznaczonych linii.
- Dobór modelu na 700 oknach po 100 linii z 14 zbiorów oraz parsery BGL,
  HDFS i OpenSSH na 6000 wierszy z adnotacjami.
- Nowa syntetyczna paczka BGL o 10 000 wpisach i ręczny test interfejsu
  importu oraz wyników w przeglądarce.

Większość rzeczywistych danych i wyniki z poprzedniego testu zostały ponownie
wykorzystane: powtórzenie nie jest nowym niezależnym testem. Etykieta alertu
nie dowodzi wystąpienia awarii, a próbki z różnych zbiorów mają różne
jednostki analizy. Nie ma podstaw do podania jednej skuteczności projektu.

**TP** — wykryte oznaczone alerty, **FN** — pominięte oznaczone alerty,
**FP** — wskazane wpisy bez etykiety alertu, **TN** — niewskazane wpisy bez
etykiety alertu. Recall = TP / (TP + FN), precision = TP / (TP + FP).

## Automatyzacja, API i interfejs

`PYTHONPATH=src .venv/bin/python -m pytest -q`: **292 testy przeszły**,
trzy ostrzeżenia bibliotek Starlette i scikit-learn/SciPy.

Wszystkie 27 modeli odpowiedziało HTTP 200 na syntetyczne żądania predykcji.
To jedynie test działania adapterów, a nie jakości wykrywania. Cztery modele
HDFS wskazały częściowy wynik z powodu dwóch niepasujących linii; oba modele
BGL oceniły po 7 z 8 linii, a niepoprawną linię jawnie pominęły.
[Szczegóły](model_metrics/api_kompleksowy_test_2026-12-12.json).

W przeglądarce zaimportowano trzy syntetyczne wpisy BGL do odizolowanej
bazy. Import i strona wyników pokazały 3 zdarzenia i jedno wskazanie
`LOG-001`: na linii 2, gdzie po zerowych statystykach dopisano `disk failure`.
Same zerowe statystyki nie spowodowały wskazania. Wyszukanie `disk failure`
pozostawiło widoczną jedną z trzech linii. Model oznaczył wszystkie trzy
jako brak alertu; reguła i ML są prezentowane osobno.

## BGL — dwie wersje modelu

Na liniach 3 705 009–4 631 261, z których wszystkie oceniono:

| Model | TP | FN | FP | TN | Recall | Precision |
|---|---:|---:|---:|---:|---:|---:|
| Wcześniejszy | 45 213 | 835 | 25 | 880 180 | 98,19% | 99,94% |
| Eksperymentalny, wagi z treningu | 45 162 | 886 | 115 | 880 090 | 98,08% | 99,75% |

Wyniki są identyczne z poprzednim testem i dotyczą tych samych linii. Starszy
model mógł widzieć dane testowe i jego historyczne wagi wykorzystywały
proporcje całego zbioru; nie jest to uczciwe porównanie generalizacji.
Nowszy model oceniono na późniejszej części tego samego systemu.
[Wyniki](model_metrics/bgl_kompleksowy_test_2026-12-12.json).

## Nowe syntetyczne logi BGL

Wygenerowano 10 000 wpisów: 5000 opisanych jako normalne i 5000 jako objawy
problemu. Jest to **10 ręcznie napisanych komunikatów powtórzonych po 1000
razy**, ze zmienianym hostem i czasem; nie jest to 10 000 niezależnych
scenariuszy. Nagłówek miał poziom INFO, a kolumna etykiety Loghub `-`;
oczekiwany wynik wynikał z ręcznie przypisanej intencji komunikatu, nie z
potwierdzenia rzeczywistej awarii. Kolejność potasowano z seedem 20261218.

Paczka przeszła przez rzeczywisty endpoint analizy z modelem
`bgl_alert_loghub20_train_only`. Zapisana analiza odpowiadała wynikowi API,
oryginalne wpisy zachowano i wszystkie oceniono. Model i reguły oceniono
osobno:

| Metoda | TP | FN | FP | TN | Recall | Precision |
|---|---:|---:|---:|---:|---:|---:|
| Model eksperymentalny | 0 | 5000 | 0 | 5000 | 0% | nieokreślona — brak wskazań |
| Reguły tekstowe v6 | 3000 | 2000 | 1000 | 4000 | 60% | 75% |

Model nie wskazał żadnego z pięciu szablonów objawów, w tym `I/O error`,
`kernel panic`, `compute node stopped responding` i zerowych statystyk z
dopisaną `disk failure`. Reguły wskazały trzy z pięciu szablonów objawów,
ale pominęły `kernel panic` i `compute node stopped responding`; wskazały
też normalny według scenariusza komunikat o rozwiązanym `disk failure`.
Zerowe statystyki bez dodatkowego błędu nie spowodowały wskazania.

Te wyniki pokazują słabości na **wybranych sztucznych przykładach**, nie
rzeczywisty recall ani częstość fałszywych alarmów w produkcji. Zmienna
kolumna poziomu lub inny kontekst mogą zmienić decyzję modelu.
[Wynik według scenariuszy](model_metrics/bgl_syntetyczny_kompleksowy_2026-12-12.json).

## Thunderbird

Na tych samych co poprzednio liniach 12 000 001–16 601 745, wszystkie ocenione:

| Metoda | TP | FN | FP | TN | Recall | Precision |
|---|---:|---:|---:|---:|---:|---:|
| Wcześniejszy model | 0 | 258 | 4 | 4 601 483 | 0% | 0% |
| Eksperymentalny model recall | 253 | 5 | 0 | 4 601 487 | 98,06% | 100% |
| Reguła tekstowa | 201 | 57 | 1 263 238 | 3 338 249 | 77,91% | 0,0159% |

Wyniki są identyczne z poprzednim przebiegiem. Wcześniejsza analiza wykazała,
że 252 z 258 alertów powtarzały tekst treningowy nowego modelu; z pozostałych
sześciu wykryto jeden. Zatem wynik 98,06% nie dowodzi wykrywania nowych
kategorii. Thunderbird wymaga ręcznego wyboru modelu.
[Wyniki](model_metrics/thunderbird_kompleksowy_test_2026-12-12.json).

## HDFS — 4000 bloków

Powtórzono poprzednią próbę: po 2000 normalnych i anomalnych bloków,
73 197 linii, bez nieocenionych bloków. To nie jest nowa próbka.

| Model | TP | FN | FP | TN | Recall |
|---|---:|---:|---:|---:|---:|
| TF-IDF + Logistic Regression | 1891 | 109 | 1 | 1999 | 94,55% |
| Zliczenia + Logistic Regression | 1735 | 265 | 0 | 2000 | 86,75% |
| TF-IDF + LinearSVC | 1627 | 373 | 1 | 1999 | 81,35% |
| Loghub 2.0, eksperymentalny | 1893 | 107 | 4 | 1996 | 94,65% |

Próbę zbalansowano, dlatego nie odzwierciedla rzeczywistego odsetka awarii.
Z wcześniejszych prób i podziału nowego modelu wykluczono te bloki przy jej
tworzeniu, ale nakładanie z treningiem starszych modeli pozostaje nieznane.
[Wyniki](model_metrics/hdfs_kompleksowy_test_2026-12-12.json).

## Modele odstające, dobór i parsery

Trzynaście modeli oceniło po 1000 nieoznaczonych linii. Przykładowo Mac
wskazał 24, Linux 12, SSH 3, Apache 11, Spark 0 i ZooKeeper 0. Wyniki
powtórzyły się względem poprzedniej próby. Bez etykiet nie można ustalić,
które wskazania były poprawne, ani obliczyć recall.
[Wyniki](model_metrics/outliers_kompleksowy_test_2026-12-12.json).

W 700 powtórzonych oknach automatyczny dobór zaproponował model zgodny z
przypisanym źródłem 381 razy, w 319 nie wybrał modelu, a innych propozycji
nie było. W tym brak wyboru dla rozpoznanego Thunderbird jest celowy.
Nie jest to miara wykrywania anomalii.
[Wyniki](model_metrics/dobor_modeli_kompleksowy_test_2026-12-12.json).

| Parser, próbka 2000 linii | Grouping accuracy | Grouping F1 | Dokładny tekst szablonu |
|---|---:|---:|---:|
| BGL | 98,45% | 93,16% | 85,10% |
| HDFS | 99,75% | 86,67% | 62,50% |
| OpenSSH | 92,65% | 88,00% | 67,60% |

Nie odrzucono wierszy; metryki są takie same jak poprzednio. Mierzą
parsowanie, nie wykrywanie awarii.
[Wyniki](model_metrics/parser_kompleksowy_test_2026-12-12.json).

## Wnioski i propozycje

1. Wyniki na powtórzonych danych są odtwarzalne, ale nie potwierdzają
   skuteczności na nowym systemie; potrzebne są niezależne, oznaczone
   incydenty i kontrolowany podział według czasu oraz incydentów.
2. Syntetyczny BGL ujawnił pominięcia zarówno ML, jak i ogólnej reguły.
   Warto zebrać różnorodne potwierdzone przykłady `panic`, utraty kontaktu
   i błędów dysku oraz ocenić ewentualne reguły na odłożonych danych przed
   ich wdrożeniem.
3. Reguła Thunderbird nadal daje bardzo wiele wskazań względem etykiet.
   Dalsze ograniczenie wymaga analizy kategorii i pomiaru potencjalnie
   pominiętych alertów, a nie usuwania ogólnych słów bez testu.
4. Modele odstające wymagają ręcznie zweryfikowanych danych; sama liczba
   wskazań nie mówi, czy wykryto faktyczny problem.

W tym zadaniu nie zmieniano modelu ani reguł działania aplikacji.
