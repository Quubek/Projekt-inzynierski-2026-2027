# Ocena modeli i reguł — 12 grudnia 2026

## Zakres i interpretacja

Zestawienie obejmuje 27 modeli z katalogu oraz eksperymenty na lokalnych danych
Loghub. Etykieta anomalii lub alertu nie jest potwierdzeniem ataku. Różne
zbiory mają różne jednostki predykcji, proporcje klas i ograniczenia, dlatego
nie wyliczono jednej skuteczności projektu.

**Recall** to udział wykrytych oznaczonych anomalii; **precision** to udział
oznaczonych anomalii wśród wskazań. FP oznacza fałszywe wskazania względem
etykiet. „ND” oznacza, że danej wartości nie zmierzono, a nie że wynosi zero.
Testy z tego samego zbioru nie dowodzą skuteczności na innym systemie.

Wszystkie modele Thunderbird wymagają obecnie ręcznego wyboru po zapoznaniu
się z ograniczeniami. Automatyczne rozpoznanie formatu nie oznacza wyboru modelu.
Poprzednie wyniki doboru modeli opisują zachowanie sprzed tej zmiany.

Zagregowane wyniki wcześniejszych testów z tej sesji zapisano
[tutaj](model_metrics/wczesniejsze-testy-rzeczywistych-danych.json).
Zawierają metryki, a nie oryginalne logi.

## Modele nadzorowane

| Model | Próba i jednostka | Recall | Precision | FP / normalne | Nieocenione | Zastrzeżenie |
|---|---|---:|---:|---:|---:|---|
| HDFS_v1 TF-IDF + Logistic Regression | 2000 bloków | 948/1000 (94,8%) | 99,89% | 1/1000 | 0 | Możliwe nakładanie z treningiem |
| HDFS_v1 zliczenia + Logistic Regression | 2000 bloków | 873/1000 (87,3%) | 99,89% | 1/1000 | 0 | Możliwe nakładanie z treningiem |
| HDFS_v1 TF-IDF + LinearSVC | 2000 bloków | 807/1000 (80,7%) | 99,88% | 1/1000 | 0 | Możliwe nakładanie z treningiem |
| HDFS_v1 Loghub 2.0, eksperymentalny | 2000 bloków | 950/1000 (95,0%) | 99,48% | 5/1000 | 0 | Inne bloki, ale ten sam zbiór i system |
| BGL — zapisany klasyfikator | 832 891 linii | 45 213/46 048 (98,19%) | 99,94% | 25/786 843 | ND | Nakładanie z treningiem nie jest wykluczone |
| BGL — Loghub 2.0, eksperymentalny | 926 253 linie | 45 162/46 048 (98,08%) | 99,75% | 115/880 205 | 0 | Późniejsze linie tego samego zbioru; wzorce mogą się powtarzać |
| Thunderbird — wcześniejszy klasyfikator | 4 601 745 linii | 0/258 (0%) | 0% | 4/4 601 487 | 0 | Późniejszy fragment tego samego zbioru; nakładanie z treningiem nieznane |
| Thunderbird Loghub 2.0 recall | 4 601 745 linii | 253/258 (98,06%) | 100% | 0/4 601 487 | 0 | 252 alerty miały tekst z próbki treningowej; z pozostałych 6 wykryto 1 |
| HDFS_v3 TraceBench Logistic Regression | 51 222 ślady | 5928/5930 (99,97%) | 99,97% | 2/45 292 | ND | Zapisane wcześniejsze metryki; brak danych do ponownego testu |
| HDFS_v3 TraceBench LinearSVC | 51 222 ślady | 5930/5930 (100%) | 99,97% | 2/45 292 | ND | Zapisane wcześniejsze metryki; brak danych do ponownego testu |
| Hadoop — TF-IDF Logistic Regression | 55 aplikacji, 5-fold CV | 41/44 (93,18%) | 85,42% | 7/11 | ND | Ocenia procedurę treningową, nie niezależnie zapisany artefakt |
| OpenStack — TF-IDF Logistic Regression | po 28 linii anomalnych i 10 000 normalnych na fold | 28/28 na każdym foldzie | 100% na każdym foldzie | 0/10 000 na każdym foldzie | ND | Cztery instancje; normalne próby powtarzane, a 26/28 linii powtarza się po normalizacji między instancjami |

Próba HDFS była celowo zbalansowana: po 1000 bloków każdej klasy. Precision
tej próby nie odzwierciedla częstości anomalii w całym zbiorze. Dla
eksperymentalnego modelu wykluczono bloki użyte w jego treningu, walidacji i
teście oraz wcześniejszej próbce; nie wykluczono ich jednak ze starszych modeli.
Hadoop oceniano na pełnych aplikacjach poza API; trzy przekraczają limit
10 000 linii wejścia aplikacji. Wynik OpenStack dotyczy linii powiązanych
z instancją, niekoniecznie linii opisujących awarię.

Wyniki TraceBench pochodzą z zapisanych metryk projektu, nie z nowego testu.
Nie należy ich interpretować jako potwierdzenia skuteczności na innym systemie.

**Uzupełnienie BGL:** waga klasy dodatniej zapisanego modelu dokładnie odpowiada
proporcji etykiet całego oryginalnego zbioru podanej w metrykach, w tym testu.
Historyczna procedura treningu wykorzystywała tę proporcję, zatem jej test nie
jest w pełni niezależny. Kod treningu poprawiono, ale artefaktu nie przetrenowano.

## Modele Isolation Forest

W 11 przypadkach wykonano wcześniejszy test działania po 1000 rzeczywistych
linii na model. W kolumnie wskazań podano liczbę tekstów uznanych przez model za
odstające, **nie liczbę poprawnie wykrytych anomalii**. Nie ma odpowiednich
etykiet pozwalających wyliczyć recall, precision ani FP dla tych prób.
Próbki mogą nakładać się z treningiem i nie były losowane równomiernie po liniach.

| Model | Ocenione | Wskazane jako odstające | Nieocenione | Recall / precision / FP |
|---|---:|---:|---:|---|
| Android v1 | 1000 | 1 | 0 | ND |
| Android v2 | brak próby | ND | ND | ND |
| Windows | brak próby | ND | ND | ND |
| Mac | 1000 | 24 | 0 | ND |
| Linux | 1000 | 12 | 0 | ND |
| SSH | 1000 | 3 | 0 | ND |
| Apache | 1000 | 11 | 0 | ND |
| HDFS v2 | brak próby | ND | ND | ND |
| HPC | 1000 | 5 | 0 | ND |
| HealthApp | 1000 | 7 | 0 | ND |
| Proxifier | 1000 | 12 | 0 | ND |
| Spark | 1000 | 0 | 0 | ND |
| Thunderbird | 1000 | 21 | 0 | ND |
| Thunderbird bez etykiety, eksperymentalny | 46 272 | 0 | 0 | 0/258 alertów, precision ND, FP 0/46 014 |
| Zookeeper | 1000 | 0 | 0 | ND |

Thunderbird Isolation Forest trenowano na tekście zawierającym kolumnę
etykiety. Jego wynik może od niej zależeć i nie jest klasyfikacją alertu.
Nowy model bez etykiety porównano dodatkowo z etykietami alertów Loghub,
chociaż jest detektorem odstających wpisów, a nie klasyfikatorem alertów.
Normalne wpisy w tej próbie wybrano systematycznie, nie losowo.

## BGL: test nieznanych szablonów i porównanie z regułą

### Ograniczenie fałszywych wskazań statystyk przerwań

Reguła `LOG-001` w wersji `log-rules-v6` nie traktuje samego pełnego
komunikatu statystyk BGL jako sygnału, jeśli liczba `critical input
interrupts` oraz łączny i maksymalny czas wynoszą zero. Inne słowa błędu
w tej samej linii, niezerowe wartości i niepełne komunikaty nadal mogą
wywołać wskazanie. Nie usuwa to oryginalnego tekstu ani nie zmienia działania
modelu ML. Dawne wersje opisów reguł pozostają dostępne.

Porównano rzeczywistą regułę v6 z odtworzoną regułą v5, bez kolumny
etykiety. Macierze odnoszą się do etykiet w zbiorze, nie do potwierdzonych
awarii; TP i FN dotyczą alertów, a FP i TN wpisów bez alertu.

| Fragment BGL | Wersja | TP | FN | FP | TN | Precision | Recall |
|---|---|---:|---:|---:|---:|---:|---:|
| Późniejsze linie | v5 | 46 048 | 0 | 243 240 | 636 961 | 15,92% | 100% |
| Późniejsze linie | v6 | 46 048 | 0 | 108 146 | 772 055 | 29,86% | 100% |
| Odłożone szablony | v5 i v6 | 15 852 | 0 | 112 244 | 578 573 | 12,38% | 100% |

Na późniejszych liniach zniknęły **135 094** wskazania na wpisach bez
etykiety alertu i żadne na wpisach oznaczonych alertem. Nadal pozostało
108 146 wskazań względem etykiet normalnych. Część rozwojowa według szablonu,
na której wybrano kandydata, obejmowała również późniejsze linie — wynik
czasowy nie jest więc niezależnym sprawdzianem tej zmiany.

W podziale według dokładnego tekstu adnotacji zastosowano seed 20261217:
254 szablony rozwojowe i 65 odłożonych, bez wspólnych tekstów. Odłożona
część liczyła 706 669 linii, ale **nie zawierała żadnego przykładu
wyciszonego wzorca**, więc nie mierzy skuteczności samej poprawki na nowym
szablonie. Cały korpus był już wcześniej badany, a szablony mogą dotyczyć
podobnych komunikatów i tych samych incydentów. Podział czasowy miał
180 wspólnych szablonów po obu stronach. Cztery niezgodności treści
adnotacji pominięto; zweryfikowano numerację i SHA-256 źródła. Konieczny
jest test na nowych, niezależnych danych i ocena, czy zerowe statystyki nie
mają znaczenia w danym środowisku.
[Wyniki](model_metrics/bgl_interrupt_rule_v6_evaluation.json). Odtworzenie
wymaga lokalnych plików BGL i nowej ścieżki wyjściowej:

```bash
PYTHONPATH=src python scripts/evaluate_bgl_rule_reduction.py \
  --logs loghub2-0/BGL/BGL_full.log \
  --structured loghub2-0/BGL/BGL_full.log_structured.csv \
  --training-metrics reports/model_metrics/bgl_loghub20_train_only_weights.json \
  --output /sciezka/nowe-metryki.json
```

### Dobór Hadoop i HDFS v2

Sam identyfikator `BP-` może pojawiać się w logu klienta Hadoop i nie jest już
wystarczający do wyboru HDFS v2; pozostałe przesłanki HDFS v2 zachowano.
W 320 paczkach Loghub 1.0 zbiorcze liczby zmieniły się tylko dla Hadoop:
jedna błędna sugestia HDFS v2 zmieniła się na brak sugestii. W całym teście
164 paczki otrzymały model zgodny z przypisanym źródłem, 156 nie otrzymało
modelu, a żadna nie otrzymała innego modelu. Brak wyboru obejmuje też
rozpoznany Thunderbird, który wymaga ręcznego wskazania modelu. To nie jest
test jakości wykrywania; dane mogły występować w treningu, a rzeczywistych
logów HDFS v2 do oceny wpływu na ich rozpoznawanie nie było.
[Wyniki](model_metrics/loghub1_selection_bp_guard.json).

### Zapisane modele na późniejszych szablonach nieobecnych w treningu

Zebrano dokładne teksty adnotacji z pierwszych 3 705 008 linii, na których
trenowano zapisany eksperymentalny model BGL (242 szablony). Z późniejszych
926 253 linii wybrano 419 314 z 77 szablonami nieobecnymi w tym zbiorze:
387 554 normalne oraz 31 760 alertów. Cztery linie pominięto z powodu różnicy
treści względem adnotacji; ich liczb nie dodano do wyników. Numeracja i liczba
linii oraz SHA-256 źródła odpowiadały metrykom treningu; wynik zawiera także
sumy adnotacji i obu artefaktów. Pozostałe poprawne linie miały szablon
występujący w treningu.

| Zapisany model | TP | FN | FP | TN | Recall | Precision | FPR | Nieocenione |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| BGL wcześniejszy | 30 938 | 822 | 8 | 387 546 | 97,41% | 99,97% | 0,0021% | 0 |
| BGL eksperymentalny | 30 938 | 822 | 68 | 387 486 | 97,41% | 99,78% | 0,0175% | 0 |

Oba modele pominęły wszystkie 816 badanych alertów APPOUT i 6 MONPOW.
Nieznany szablon oznacza jedynie inny **dokładny tekst adnotacji**, nie brak
podobnych wzorców, incydentów czy wspólnych cech. Adnotacje opracowano na
całym korpusie, a dane były już badane; nie jest to ślepy test na nowym
systemie. Dla wcześniejszego modelu jego zbiór treningowy nie jest znany
i mógł obejmować te linie, dlatego bezpośrednie porównanie nie jest uczciwym
testem generalizacji obu modeli. Progów nie dostrajano na tym teście.
Zgodność predykcji wsadowych z adapterem sprawdzono na 20 liniach.
[Pełny wynik i kategorie](model_metrics/bgl_temporal_unseen_saved_models.json).

### Badanie APPOUT i MONPOW oraz eksperymentalny sygnał poziomu

W pierwszych 3 705 008 liniach, na których trenowano nowy model, było
**0 wpisów APPOUT i 1 MONPOW**. Rzadkość tych przykładów jest możliwym
powodem słabej generalizacji, ale sama nie dowodzi przyczyny. W zbadanym
przykładzie rozwojowym APPOUT chodziło o nieudane `chdir` z błędem I/O;
przykład MONPOW dotyczył niewykrytego modułu zasilania.

Surowe wyniki klasyfikatora dla tych przykładów to odpowiednio 0,123 i 0,173,
poniżej standardowego progu 0,5. Nie są skalibrowanymi prawdopodobieństwami.
Obliczone wartości funkcji decyzyjnej wyniosły -1,965 i -1,566: wyraz wolny
wynosił -1,510, a sumaryczny wkład cech odpowiednio -0,455 i -0,056.
To wyjaśnia decyzje dla tych przykładów, nie dowodzi jednej przyczyny treningowej;
wektoryzator używa haszowania cech i możliwe są kolizje.

Sprawdzono kandydat: sygnalizowanie wpisu, gdy model wskazuje alert **lub**
poziom w nagłówku BGL to `FATAL` albo `FAILURE`. Nie wykorzystuje on kolumny
etykiety. Porównano również działające już ogólne reguły tekstowe: te same
logi analizowane są przez reguły niezależnie od modelu, a nie są przez niego
filtrowane.

Okna rozwojowe obejmowały linie 3 958 000–3 960 000 i 4 558 000–4 558 500.
Pozycje kategorii poznano przed wyborem okien; przed sprawdzeniem pozostałych
wyników ustalono kandydat oraz odłożono wszystkie pozostałe linie po treningu.
Zawierają one 877 926 normalnych i 45 825 alertów; nie wszystkie występują
chronologicznie po oknach rozwojowych.

| Sygnał na odłożonych liniach | TP | FN | FP | TN | Recall | Precision | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| Zapisany model | 45 162 | 663 | 115 | 877 811 | 98,55% | 99,75% | 0,013% |
| Model lub eksperymentalny poziom | 45 825 | 0 | 37 082 | 840 844 | 100% | 55,27% | 4,22% |
| Model lub istniejące reguły tekstowe | 45 825 | 0 | 242 404 | 635 522 | 100% | 15,90% | 27,61% |

Żaden poprawny wpis nie pozostał bez oceny. Wśród odłożonych danych model
pominął wszystkie 598 APPOUT i 4 MONPOW, ale zarówno kandydat, jak i istniejące
reguły wskazały je wszystkie. Wskazanie reguły nie potwierdza awarii.
W tym badaniu sam sygnał poziomu dał tę samą macierz co jego suma z modelem;
podobnie było dla istniejących reguł. Wynik nie oznacza zatem, że model został
przetrenowany ani że aplikacja zwraca jedną połączoną predykcję.

**Ograniczenia:** wszystkie te dane były już wcześniej badane; nie jest to
ślepy ani zewnętrzny test. Wszystkie 598 testowych APPOUT powtarzało dokładnie
tekst 218 wpisów z okna rozwojowego, a jeden testowy MONPOW powtarzał tekst
z okna rozwojowego. Może chodzić o wspólny incydent, więc nie dowodzi to
wykrywania nowych przypadków. Reguła poziomu daje znacznie więcej fałszywych
wskazań niż model, dlatego **nie została włączona do aplikacji** ani nie
zastępuje istniejących reguł. Względem istniejących reguł daje mniej wskazań
na tym zbiorze, co nie uzasadnia ich zastąpienia bez innych danych.
[Szczegółowy wynik](model_metrics/bgl_severity_candidate_evaluation.json).

### Wcześniejszy eksperyment z podziałem hash

Przydzielono całe teksty szablonów Loghub 2.0 deterministycznym hashem,
nie korzystając z etykiet: 245 szablonów znalazło się w treningu, 74 w teście,
a część wspólna była pusta. Pominięto cztery linie, których treść różniła się
od adnotacji. Test obejmował 737 304 linie: 731 695 normalnych i 5609 alertów.

Wytrenowano nową regresję logistyczną oraz, jako dodatkowe badanie, model SGD
tej samej rodziny co zapisany model BGL. Oba użyły tej samej próbki 87 556
wpisów z szablonów treningowych, z wagami klas wyliczonymi z tej próbki.
SGD jest przybliżonym odtworzeniem: uczono go jedną epokę na próbkowanych
danych, a nie oryginalną procedurą na całym wcześniejszym zbiorze. Żaden z
tych modeli nie jest zapisanym modelem BGL aplikacji. Próg 0,5 nie był
dostrajany na teście.
Porównano również zapisany model, ale **jego trening mógł obejmować szablony
testowe**. Reguła to istniejące dopasowanie słów błędu; otrzymywała ten sam
tekst co model, bez pierwszej kolumny z etykietą. Nie jest to pomiar reguły
uruchomionej bezpośrednio na oryginalnym wierszu zawierającym etykietę.
W poprzedniej wersji aplikacji reguły tekstowe analizowały oryginalny wpis,
więc etykieta zawierająca np. `failure` mogła wpłynąć na wskazanie. Od wersji
reguł `log-rules-v5` jest ona pomijana dla rozpoznanego nagłówka BGL lub
Thunderbird. Nierozpoznane nagłówki są analizowane w całości z ostrzeżeniem.
Wcześniejszych zapisanych analiz nie przeliczono.

| Metoda | TP | FN | FP | TN | Recall | Precision | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| Nowa regresja, rozłączne szablony | 1605 | 4004 | 35 046 | 696 649 | 28,61% | 4,38% | 4,79% |
| Nowy SGD, rozłączne szablony | 1611 | 3998 | 43 723 | 687 972 | 28,72% | 3,55% | 5,98% |
| Istniejący model BGL, możliwy kontakt z testem | 5593 | 16 | 0 | 731 695 | 99,71% | 100% | 0% |
| Prosta reguła, bez etykiety | 5609 | 0 | 352 760 | 378 935 | 100% | 1,57% | 48,21% |

Żadna z metod nie pozostawiła linii bez oceny. Przewidywania
zbiorcze starego modelu sprawdzono z adapterem aplikacji na 20 liniach.
Oba nowo wytrenowane modele pominęły wszystkie 3983 testowe alerty KERNRTSP.
Szablony mogą być podobne mimo różnego tekstu; adnotacje opracowano na całym
zbiorze, więc nie jest to niezależny system ani wcześniej nieoglądany zbiór.
Jest to pojedynczy podział: nie uogólniać tej liczby na inne podziały.
SGD dodano jako dodatkowe porównanie po pierwszym przebiegu, nie jako
niezależny, wcześniej niewidziany test. Wyniki:
[BGL — regresja](model_metrics/bgl_unseen_templates_evaluation.json),
[BGL — SGD](model_metrics/bgl_unseen_templates_sgd.json).

### Trzy kolejne podziały i próg z walidacji

W trzech kolejnych podziałach regresji przypisano całe szablony do treningu,
walidacji albo testu, odpowiednio według hash 3/5, 1/5, 1/5, bez użycia
etykiet przy podziale. Model i cechy były ustalone z góry; próg wybrano
wyłącznie na walidacji, maksymalizując recall przy FPR ≤ 5% na walidacji.
Nie jest to gwarancja takiego FPR na teście.

| Seed | Trening / walidacja / test: liczba szablonów | TP | FN | FP | TN | Recall testu | Precision testu | FPR testu |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| 20261213 | 194 / 60 / 65 | 7466 | 0 | 6018 | 233 188 | 100% | 55,37% | 2,52% |
| 20261214 | 191 / 68 / 60 | 5182 | 0 | 50 790 | 111 897 | 100% | 9,26% | 31,22% |
| 20261215 | 202 / 61 / 56 | 384 | 117 | 6699 | 675 524 | 76,65% | 5,42% | 0,98% |

W drugim podziale FPR wyniósł 0,37% na walidacji i 31,22% na teście.
Trzeci próg poprawił recall względem progu 0,5 z 75,45% do 76,65%, ale
zwiększył FPR z 0,84% do 0,98%. Żaden testowy wpis nie pozostał bez oceny;
w żadnym podziale szablony grup nie zachodziły na siebie. KERNRTSP nie
występował w części testowej tych trzech podziałów.

Podziały korzystają z jednego, wcześniej badanego zbioru; szablony i incydenty
mogą się powtarzać między różnymi podziałami. Nie są trzema niezależnymi
systemami ani ślepym zewnętrznym testem. Nie wybrano ich na podstawie wyników,
ale ogólna konstrukcja eksperymentu powstała po wcześniejszej analizie danych.
Wyniki: [20261213](model_metrics/bgl_grouped_validation_20261213.json),
[20261214](model_metrics/bgl_grouped_validation_20261214.json),
[20261215](model_metrics/bgl_grouped_validation_20261215.json).

### KERNRTSP: dodatkowy eksperyment na wcześniej badanym podziale

W podziale 20261212 żaden wpis KERNRTSP nie trafił do treningu ani walidacji,
a 3983 trafiły do testu. Na tym samym nowo wytrenowanym modelu porównano
próg 0,5 z progiem 0,706 wybranym wyłącznie na walidacji:

| Próg | KERNRTSP wykryte | TP | FN | FP | TN | Recall | Precision | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 0,5 | 3983/3983 | 5593 | 16 | 61 766 | 669 929 | 99,71% | 8,30% | 8,44% |
| Z walidacji | 0/3983 | 102 | 5507 | 37 984 | 693 711 | 1,82% | 0,27% | 5,19% |

Ograniczenie FPR do 5% na walidacji nie zostało dotrzymane na teście.
Próg dobrany na walidacji znacznie pogorszył wykrywanie nieznanej kategorii;
nie wprowadzono go do aplikacji. Pierwszy eksperyment z progiem 0,5 miał inną
próbkę treningową, ponieważ nie wydzielono w nim osobnej walidacji. Różnic
nie można przypisać samemu progowi ani uznać za udowodnione ulepszenie.
Ten fragment testu był już wcześniej analizowany, więc powtórzenie nie jest
ślepym sprawdzianem. [Szczegóły](model_metrics/bgl_grouped_validation_20261212.json).

## Thunderbird: porównanie modeli i reguły

Na wcześniej badanym fragmencie, linie 12 000 001–16 601 745, porównano
zapisane klasyfikatory i tę samą prostą regułę tekstową. Każda metoda oceniła
4 601 745 linii: 4 601 487 normalnych i 258 alertów. Dla uczciwego porównania
reguła otrzymała treść komunikatu po usunięciu etykiety, czasu i węzła.
W poprzedniej wersji aplikacji reguły mogły widzieć cały oryginalny wiersz; wynik poniżej
dotyczy reguły na treści bez etykiety. Aktualna wersja reguł także pomija
etykietę w rozpoznanym nagłówku Thunderbird; nierozpoznane wpisy wymagają uwagi.

| Metoda | TP | FN | FP | TN | Recall | Precision | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| Wcześniejszy klasyfikator | 0 | 258 | 4 | 4 601 483 | 0% | 0% | 0,000087% |
| Model Loghub 2.0 recall | 253 | 5 | 0 | 4 601 487 | 98,06% | 100% | 0% |
| Prosta reguła, bez etykiety | 201 | 57 | 1 263 238 | 3 338 249 | 77,91% | 0,0159% | 27,45% |

Żadna metoda nie pozostawiła linii bez oceny. Test nie jest nowym ślepym
testem: 252 z 258 alertów miały tekst obecny w próbce treningowej nowego modelu.
Z sześciu pozostałych model rozpoznał jeden. Reguła pominęła wszystkie alerty
SCSI (47), MPT (4) i CPU (6). Stary model mógł mieć kontakt z tymi danymi.
Predykcje zbiorcze obu modeli sprawdzono z adapterem aplikacji na 20 liniach.
Wyniki: [Thunderbird — porównanie](model_metrics/thunderbird_rules_evaluation.json),
[Thunderbird — trening i powtórzenia](model_metrics/thunderbird_alert_loghub20_recall.json).

### Thunderbird: wpływ etykiety na Isolation Forest

Starszy detektor trenowano z etykietą w tekście. Na 46 272 badanych wpisach
zmieniono wyłącznie wejściowy prefiks z braku etykiety na `SCSI`: jego score
zmienił się dla 46 168 wpisów, a decyzja dla 4038. To eksperyment ze sztucznie
podmienioną etykietą, nie miara skuteczności ani częstości rzeczywistych błędów.
Usunięcie etykiety tylko w czasie predykcji nie usuwa jej wpływu z treningu.

Osobny, ręcznie wybierany model wytrenowano bez etykiety na 60 000
systematycznie próbkowanych wpisów z pierwszych 12 mln linii. Na późniejszej
próbie 46 014 normalnych wpisów oraz wszystkich 258 alertów nie wskazał
żadnego odstępstwa. Jest to **niepowodzenie jako detektora tych alertów**,
nie dowód niezawodności. Żaden model Thunderbird nie jest wybierany automatycznie.
Test pochodzi z tego samego zbioru; powtórzeń tekstu nie wykluczono.
[Wyniki i sumy kontrolne](model_metrics/thunderbird_clean_outlier.json).

## Odtwarzanie nowych testów

Z katalogu głównego projektu, wskazując nieistniejące pliki wynikowe:

```bash
PYTHONPATH=src python scripts/evaluate_bgl_severity_candidate.py \
  --logs /sciezka/loghub2-0/BGL/BGL_full.log \
  --training-metrics reports/model_metrics/bgl_loghub20_train_only_weights.json \
  --model models/loghub_bgl_loghub20_train_only_weights.joblib \
  --output /sciezka/nowy-wynik-sygnalu-bgl.json

PYTHONPATH=src python scripts/compare_bgl_temporal_unseen.py \
  --logs /sciezka/loghub2-0/BGL/BGL_full.log \
  --structured /sciezka/loghub2-0/BGL/BGL_full.log_structured.csv \
  --training-metrics reports/model_metrics/bgl_loghub20_train_only_weights.json \
  --old-model models/loghub_bgl_hashing_sgd.joblib \
  --new-model models/loghub_bgl_loghub20_train_only_weights.joblib \
  --output /sciezka/nowy-wynik-zapisanych-bgl.json

PYTHONPATH=src python scripts/evaluate_bgl_unseen_templates.py \
  --logs /sciezka/loghub2-0/BGL/BGL_full.log \
  --structured /sciezka/loghub2-0/BGL/BGL_full.log_structured.csv \
  --baseline models/loghub_bgl_hashing_sgd.joblib \
  --algorithm logreg --output /sciezka/wynik-bgl.json

PYTHONPATH=src python scripts/evaluate_bgl_unseen_templates.py \
  --logs /sciezka/loghub2-0/BGL/BGL_full.log \
  --structured /sciezka/loghub2-0/BGL/BGL_full.log_structured.csv \
  --baseline models/loghub_bgl_hashing_sgd.joblib \
  --algorithm sgd --output /sciezka/wynik-bgl-sgd.json

PYTHONPATH=src python scripts/evaluate_bgl_unseen_templates.py \
  --logs /sciezka/loghub2-0/BGL/BGL_full.log \
  --structured /sciezka/loghub2-0/BGL/BGL_full.log_structured.csv \
  --baseline models/loghub_bgl_hashing_sgd.joblib \
  --algorithm logreg --seed 20261213 --validate-threshold \
  --output /sciezka/wynik-bgl-walidacja.json
# Powtórz z seed 20261214, 20261215 i 20261212 oraz nowymi plikami wyjściowymi.

PYTHONPATH=src python scripts/evaluate_thunderbird_rules.py \
  --logs /sciezka/loghub2-0/Thunderbird/Thunderbird_full.log \
  --start 12000001 --end 16601745 \
  --baseline models/loghub_thunderbird_alert_hashing_sgd.joblib \
  --candidate models/loghub_thunderbird_alert_loghub20_recall.joblib \
  --output /sciezka/wynik-thunderbird.json

PYTHONPATH=src python trening-modelu/train_thunderbird_clean_outlier.py \
  --logs /sciezka/loghub2-0/Thunderbird/Thunderbird_full.log \
  --baseline models/loghub_thunderbird_isolation_forest.joblib \
  --output-model /sciezka/model-thunderbird.joblib \
  --output-metrics /sciezka/wynik-thunderbird-outlier.json
```

Wyniki zawierają sumy SHA-256 źródeł lub przetworzonego prefiksu. Wynik może
się różnić przy innym pliku, podziale lub wersjach bibliotek.

## Zalecenia

1. Przy kolejnych testach pozyskać niezależne, oznaczone dane lub oddzielne
   incydenty; nie stroić progów na tych samych liniach, na których podaje się wynik.
2. W pierwszej kolejności zbadać pominięte przypadki BGL APPOUT i MONPOW,
   KERNRTSP z wcześniejszego eksperymentu oraz nieznane kategorie Thunderbird.
   Mała liczba unikalnych alertów nie pozwala obiecać skuteczności.
3. Traktować proste reguły jako sygnały pomocnicze. Ich wysokie recall może
   wiązać się z bardzo dużą liczbą fałszywych wskazań.
4. Dla modeli bez właściwych etykiet pozostawić precision, recall i FPR jako ND;
   odsetek wskazanych tekstów nie jest ich skutecznością.
