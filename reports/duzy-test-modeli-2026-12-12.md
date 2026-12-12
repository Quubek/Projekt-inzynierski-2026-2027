# Duży test projektu — 12 grudnia 2026

## Zakres

- Pełny zestaw automatycznych testów projektu.
- Predykcje wszystkich 27 modeli przez publiczny endpoint API na sztucznych danych.
- BGL: dwa zapisane modele na 926 253 liniach z etykietami.
- Thunderbird: dwa zapisane modele i reguły na 4 601 745 liniach z etykietami.
- HDFS: cztery zapisane modele na nowej, zbalansowanej próbie 4000 bloków
  obejmujących 73 197 linii.
- Detektory odstających wpisów: 13 modeli, po 1000 rzeczywistych linii.
- Dobór modeli: 700 okien po 100 linii z 14 zbiorów oraz 320 paczek z 16 próbek 2k.
- Parsowanie: po 2000 linii BGL, HDFS i OpenSSH z poprawionymi adnotacjami.

Zbiory i wiele próbek były już wcześniej badane. Ponowne odtworzenie wyników
nie jest nowym niezależnym testem, a etykieta alertu nie jest potwierdzeniem
awarii ani ataku. Różne jednostki predykcji uniemożliwiają podanie jednej
wiarygodnej „skuteczności całego projektu”.

**TP** — wykryte alerty; **FN** — pominięte alerty; **FP** — wskazane
normalne wpisy; **TN** — niewskazane normalne wpisy, wszystkie względem
etykiet zbioru. **Recall** = TP / (TP + FN), **precision** = TP / (TP + FP).
Wartości procentowe obliczono wyłącznie dla ocenionych elementów.

## 1. Testy automatyczne i API

`PYTHONPATH=src .venv/bin/python -m pytest -q`: **286 testów przeszło**,
3 ostrzeżenia bibliotek: jedno o `httpx` w Starlette i dwa o opcji `iprint`
w scikit-learn/SciPy. W poprzednim pełnym przebiegu zapisano 284 testy;
nie jest to porównanie jakości detekcji.

Każdy z 27 modeli odpowiedział kodem HTTP 200 na testowe żądanie
`/api/v1/model-predictions` (34 żądania, w tym 8 osobnych aplikacji Hadoop).
To test działania interfejsu na niewielkich sztucznych przykładach, **nie**
pomiar skuteczności. Cztery modele HDFS zwróciły predykcję dla każdego z
8 bloków, ale po 2 linie nie pasowały do ich szablonów i wynik miał status
częściowy. Dwa modele BGL oceniły po 7 z 8 linii: jedna sztuczna linia nie
pasowała do wymaganego formatu i została jawnie pominięta.
Pozostałe modele oceniły wszystkie elementy w swoich żądaniach.
Przykłady nie muszą odzwierciedlać rzeczywistych incydentów.

[Wyniki API i sumy modeli](model_metrics/api_wszystkie_modele_duzy_test_2026-12-12.json).

## 2. BGL — dwie wersje modelu

Oba modele oceniono na tych samych liniach 3 705 009–4 631 261:
880 205 oznaczonych jako normalne i 46 048 alertów. Żaden wpis nie pozostał
bez oceny; zgodność wyniku wsadowego z adapterem sprawdzono na 20 liniach.

| Model | TP | FN | FP | TN | Recall | Precision |
|---|---:|---:|---:|---:|---:|---:|
| Wcześniejszy `bgl_alert` | 45 213 | 835 | 25 | 880 180 | 98,19% | 99,94% |
| Eksperymentalny `bgl_alert_loghub20_train_only` | 45 162 | 886 | 115 | 880 090 | 98,08% | 99,75% |

Wyniki, sumy modeli i źródła są identyczne z
[poprzednim przebiegiem](model_metrics/bgl_loghub20_temporal_comparison.json);
nie oznacza to nowego wzrostu jakości. Wagi nowego modelu liczono tylko na
treningu. Starszy model mógł widzieć dane testowe i jego historyczna waga
pochodziła z całego zbioru; nie jest to zatem uczciwe porównanie generalizacji.
Powtarzające się wzorce i ten sam system ograniczają obie oceny.

W [poprzednim teście nieznanych szablonów](model_metrics/bgl_temporal_unseen_saved_models.json),
niepowtarzanym w tym przebiegu, nowy model wykrył 30 938 z 31 760 alertów
(97,41%), przy 68 FP. Oba modele pominęły 816 APPOUT i 6 MONPOW. Istniejące
reguły mogą wskazać je niezależnie od modelu, lecz powodują również wiele
fałszywych wskazań. Eksperymentalny sygnał poziomu `FATAL`/`FAILURE` nie został
włączony: na odłożonych liniach dawał 37 082 FP.

[Ponowny wynik BGL](model_metrics/bgl_ponowny_test_2026-12-12.json) ·
[Badanie poziomów i reguł](model_metrics/bgl_severity_candidate_evaluation.json).

## 3. Thunderbird — klasyfikatory i reguły

Ten sam wcześniejszy fragment, linie 12 000 001–16 601 745: 4 601 487
normalnych i 258 alertów. Żaden wpis nie pozostał bez oceny.

| Metoda | TP | FN | FP | TN | Recall | Precision |
|---|---:|---:|---:|---:|---:|---:|
| Wcześniejszy klasyfikator | 0 | 258 | 4 | 4 601 483 | 0% | 0% |
| Eksperymentalny klasyfikator recall | 253 | 5 | 0 | 4 601 487 | 98,06% | 100% |
| Istniejąca reguła tekstowa | 201 | 57 | 1 263 238 | 3 338 249 | 77,91% | 0,0159% |

Wyniki są identyczne z [poprzednim pomiarem](model_metrics/thunderbird_rules_evaluation.json).
Nowy model pominął 4 alerty MPT i 1 EXT_FS. Wcześniej ustalono, że 252 z 258
alertów powtarzały tekst treningowy, a z sześciu pozostałych model wykrył
tylko jeden. Starszy model mógł mieć kontakt z testem. Nie wolno przenosić
tych wyników na inne systemy lub nieznane kategorie.

Reguła była oceniana na tekście bez etykiety, czasu i węzła; jej FP liczone
są względem etykiet Loghub. Model Thunderbird wybiera się obecnie ręcznie.
[Ponowny wynik](model_metrics/thunderbird_ponowny_test_2026-12-12.json).

## 4. HDFS — nowa próba bloków

Wylosowano po 2000 normalnych i anomalnych bloków z etykiet Loglizer,
seed `20261216`. Wykluczono 6000 bloków z podziału nowego modelu, wcześniejsze
300 oraz 2000 z poprzedniej próby. Wszystkie 73 197 linii wybranych przez
pierwszy BlockID zmapowano na znane zdarzenia; 20 bloków na model sprawdzono
przez adapter aplikacji. Żaden blok nie pozostał bez predykcji.

| Model | TP | FN | FP | TN | Recall teraz | Recall poprzednio |
|---|---:|---:|---:|---:|---:|---:|
| TF-IDF + Logistic Regression | 1891 | 109 | 1 | 1999 | 94,55% | 94,80% |
| Zliczenia + Logistic Regression | 1735 | 265 | 0 | 2000 | 86,75% | 87,30% |
| TF-IDF + LinearSVC | 1627 | 373 | 1 | 1999 | 81,35% | 80,70% |
| Loghub 2.0, eksperymentalny | 1893 | 107 | 4 | 1996 | 94,65% | 95,00% |

Poprzednia próba obejmowała 2000 **innych** bloków: różnice mogą wynikać z
doboru próby, nie dowodzą zmiany modelu. Obie próby są zbalansowane, więc
precision nie odzwierciedla częstości anomalii w całej populacji. Wykluczono
podział eksperymentalnego modelu, ale nakładanie z treningiem starszych modeli
pozostaje nieznane. Bloki, incydenty i szablony mogą być podobne.
[Obecne wyniki](model_metrics/hdfs_duzy_test_2026-12-12.json) ·
[Poprzednie wyniki](model_metrics/wczesniejsze-testy-rzeczywistych-danych.json).

## 5. Rzeczywiste logi bez odpowiednich etykiet

Po 1000 linii na model. Dla Androida v1 użyto pierwszych 1000 linii archiwum;
dla pozostałych — równomiernych pozycji bajtowych, które nie stanowią losowej
próby wierszy. Sprawdzono po 20 predykcji z adapterem. Wszystkie linie zostały
ocenione. Liczba wskazań **nie jest liczbą poprawnych wykryć**.

| Model | Wskazane jako odstające / 1000 |
|---|---:|
| Android v1 | 1 |
| Windows — próbka 2k | 0 |
| Mac | 24 |
| Linux | 12 |
| SSH | 3 |
| Apache | 11 |
| HPC | 5 |
| HealthApp | 7 |
| Proxifier | 12 |
| Spark | 0 |
| Thunderbird — stary | 21 |
| Thunderbird — bez etykiety | 3 |
| Zookeeper | 0 |

Wcześniejszy test obejmował 11 z tych modeli; dla nich liczby wskazań się
powtórzyły. Windows i eksperymentalny Thunderbird bez etykiety dodano w tej
próbie. Dane mogą pokrywać się z treningiem; brak zgodnych rzeczywistych
źródeł dla Androida v2 i HDFS v2. Stary Thunderbird był trenowany z etykietą
w tekście, co może wpływać na wynik. Zera nie dowodzą, że logi są prawidłowe.
Recall, precision i FP dla tych nieoznaczonych prób pozostają **ND**.
[Wyniki, sumy próbek i modeli](model_metrics/outliers_duzy_test_2026-12-12.json).

## 6. Automatyczny wybór modelu

Na tych samych 700 oknach Loghub 2.0 liczba sugestii zgodnych z nazwą źródła
wyniosła 381; w 319 oknach nie podano modelu, innych sugestii nie było.
Poprzednio było odpowiednio 431 i 269. Różnica dotyczy dokładnie 50 okien
Thunderbird: we wszystkich rozpoznano format, lecz obecnie celowo wymaga się
ręcznego wyboru modelu. Zapis `unrecognized` w pliku benchmarku oznacza tutaj
brak wybranego modelu, niekoniecznie brak rozpoznania formatu.

W 320 paczkach Loghub 1.0 było 164 sugestie zgodne z nazwą źródła, 155 bez
wybranego modelu i jedna inna: w paczce ze zbioru Hadoop zasugerowano
`hdfs_v2_outlier`. Tę samą sugestię odnotowano wcześniej; wymaga ostrożności
przy wyborze. Zgodność z nazwą źródła nie mierzy wykrywania anomalii ani
poprawności jednostki analizy, a okna nie są próbą losową.
[Pełne wyniki 2.0](model_metrics/loghub20_selection_ponowny_2026-12-12.json) ·
[Próbki 1.0](model_metrics/loghub1_ponowny_test_2026-12-12.json).

## 7. Parsowanie

| Zbiór | Linie | Grouping accuracy | Grouping F1 | Dokładny tekst szablonu |
|---|---:|---:|---:|---:|
| BGL | 2000 | 98,45% | 93,16% | 85,10% |
| HDFS | 2000 | 99,75% | 86,67% | 62,50% |
| OpenSSH | 2000 | 92,65% | 88,00% | 67,60% |

Metryki i sumy źródeł są identyczne z
[poprzednim przebiegiem](model_metrics/loghub2k_parser_benchmark_improved.json).
Nie odrzucono żadnej linii. Metryki dotyczą grupowania i tekstów szablonów w
pojedynczej paczce, a nie jakości wykrywania awarii.
[Ponowny wynik](model_metrics/loghub2k_ponowny_test_2026-12-12.json).

## Wnioski i następne kroki

1. Wyniki BGL i Thunderbird są odtwarzalne, ale ponowne użycie tych danych
   nie zwiększa pewności generalizacji. Potrzebny jest oznaczony zbiór z
   innego systemu lub niezależnych incydentów.
2. Na nowej próbie bloków HDFS model TF-IDF Logistic Regression i
   eksperymentalna regresja ze zliczeniami osiągnęły wyższy recall niż starszy
   domyślny model zliczeniowy, ale różnią się liczbą FP; starszy model może
   znać dane treningowe tych bloków.
3. Ogólne reguły potrafią wskazać pominięte alerty, lecz mogą generować bardzo
   dużo fałszywych alarmów. Nie zastępują ręcznej oceny kontekstu.
4. Należy zbadać dobór Hadoop/HDFS oraz poprawić ocenę nieznanych szablonów i
   kategorii bez dostrajania na danych przeznaczonych do końcowego testu.
5. Dla modeli bez etykiet potrzebne są ręcznie zweryfikowane przykłady;
   liczba wskazań nie zastępuje recall ani precision.
