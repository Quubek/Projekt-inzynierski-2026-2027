# Trening modeli na danych Loghub

Skrypty i wyniki treningu są przechowywane w tym folderze. Archiwa źródłowe pozostają w `dane/`; skrypty czytają je bez rozpakowywania. Modele zapisują się w `wyniki/`; artefakty używane przez API są kopiowane do `../models/` pod nazwami `loghub_*.joblib` (zob. `src/log_analyzer/detection/model_registry.py`).

## Przygotowanie środowiska

W terminalu, z katalogu projektu:

```bash
cd trening-modelu
python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

## Uruchomienie

```bash
python train_hdfs.py
python train_bgl.py
python train_unlabeled.py
python train_remaining.py
```

## HDFS_v1

`train_hdfs.py` łączy `preprocessed/Event_traces.csv` z etykietami z `preprocessed/anomaly_label.csv` po `BlockId`. Uczy klasyfikatory anomalii bloku na sekwencji identyfikatorów zdarzeń: TF-IDF + regresja logistyczna, zliczenia + regresja logistyczna oraz TF-IDF + LinearSVC. Używa jednego stratyfikowanego podziału 80/20 z seedem 42.

Wyniki i artefakty znajdują się w `wyniki/hdfs/`. W tym eksperymencie zliczenia + regresja logistyczna miały najwyższe F1. Wyniki mogą być wysokie, ponieważ różne bloki mogą mieć takie same lub bardzo podobne sekwencje; ten losowy podział nie sprawdza generalizacji do zupełnie nowych wzorców. To punkt odniesienia, nie końcowy dowód jakości.

Model HDFS przyjmuje sekwencję identyfikatorów zdarzeń `E...` i przewiduje etykietę bloku. API mapuje surowe linie HDFS_v1 na te identyfikatory na podstawie szablonów z `models/hdfs_v1_event_templates.csv`, a artefakt jest używany po skopiowaniu do `models/`.

### Eksperymentalny model Loghub 2.0

`train_loghub20_hdfs.py` wybiera rozłączne bloki treningowe, walidacyjne i testowe,
wykluczając 300 bloków z wcześniejszej analizy projektu. Mapuje rzeczywiste wpisy
tym samym mechanizmem co API, porównuje modele zliczeń i TF-IDF, a próg wybiera
wyłącznie na walidacji. Katalog wyników nie może istnieć przed uruchomieniem:

```bash
PYTHONPATH=src python trening-modelu/train_loghub20_hdfs.py \
  --logs /sciezka/loghub2-0/HDFS/HDFS_full.log \
  --labels /sciezka/anomaly_label.csv \
  --output-dir /sciezka/nowe-wyniki
```

Etykiety bloków można pobrać z [Loglizer HDFS](https://github.com/logpai/loglizer/blob/master/data/HDFS/anomaly_label.csv).
Skrypt wymaga dokładnie tej wersji pliku (SHA-256
`78de297d3862e37295951484028c1749bee4e3f06c2d563242c9d1999ff1abb0`),
aby wykluczenie wcześniej badanych bloków było odtwarzalne także przy zmianie
kolejności etykiet.
Wykonany eksperyment używa po 2000 bloków każdej klasy do treningu i po 500
każdej klasy do walidacji i testu. Nowy model jest **opcjonalny**, nie zastępuje
domyślnego. Zbalansowany losowy podział po blokach nie mierzy skuteczności na
innym systemie; stare modele mogły mieć kontakt z blokami testowymi. Score nowego
modelu nie jest skalibrowanym prawdopodobieństwem.

W tym teście nowy model osiągnął recall 95,6% i precision 99,58% (478 TP,
22 FN, 2 FP). Dotychczasowy domyślny model na tych samych blokach miał recall
86,6%, a istniejący TF-IDF — 95,6% bez fałszywych wskazań. Porównanie ze
starymi modelami nie jest niezależne, ponieważ mogły widzieć te bloki podczas
treningu. Szczegóły: [metryki](../reports/model_metrics/hdfs_v1_loghub20_logreg.json).
Na 400 blokach z tego zestawu testowego (po 200 na klasę) reguły przed zmianą
wskazały 77 anomalii i 40 bloków normalnych, a po zmianie 122 anomalie i 40
bloków normalnych. Etykiety zbioru nie są potwierdzeniem faktycznej awarii.

Porównanie parserów ze szablonami Loghub 2.0, bez zapisu logów w repozytorium:

```bash
PYTHONPATH=src python scripts/evaluate_loghub20_parsers.py --data-dir /sciezka/loghub2-0
```

Skrypt porównuje 20 okien po 500 linii dla HDFS, OpenSSH i BGL; metryki par i
dokładnych grup odnoszą się do szablonów w obrębie każdego okna. Nie są miarą
wykrywania anomalii. Wyniki zależą od doboru okien i kolekcji danych.
Opcja `--sampling templates` wybiera maksymalnie osiem linii na szablon,
w tym rzadkie zdarzenia, i porównuje je w jednej paczce.
Na próbkach szablonów i ciągłych fragmentach dobrano progi podobieństwa Drain3:
HDFS 0,6, OpenSSH 0,7 i BGL 0,7. Mniejsze łączenie różnych komunikatów może
zwiększać liczbę rozdzielonych szablonów; wyniki wymagają oceny na innych danych.
W jednej próbce obejmującej rzadkie szablony odsetek linii należących do
dokładnie odtworzonej grupy wyniósł 91,24% dla HDFS (331 linii), 96,85% dla SSH
(254) i 86,55% dla BGL (2380). Cztery linie BGL odrzucono z porównania z powodu
różnicy treści względem adnotacji. Przed wprowadzeniem maski adresów w 20 ciągłych oknach BGL wynik wyniósł 94,96%;
przy domyślnym progu 0,4 wynosił 99,84%, ale gorzej rozdzielał rzadkie szablony.
Te próbki wykorzystano również do doboru progów, więc nie są niezależnym testem.

### Oficjalne metryki Loghub na próbkach 2k

`scripts/evaluate_loghub2k_parsers.py` czyta lokalny katalog
[Loghub-2.0](https://github.com/logpai/loghub-2.0), uruchamia parsery
projektu i wywołuje funkcje metryk z dostarczonego benchmarku. Nie kopiuje
jego kodu ani danych do wyników. Ten opcjonalny skrypt wymaga dostępnych
pakietów `pandas`, `tqdm`, `regex` i `natsort` oraz zależności projektu.

```bash
PYTHONPATH=src python scripts/evaluate_loghub2k_parsers.py \
  --loghub-root /sciezka/loghub-2.0-main \
  --output /sciezka/nowe-metryki.json
```

Domyślnie używa poprawionych adnotacji 2k i jednej paczki na zbiór;
`--reference original` wybiera pierwotne adnotacje. Sprawdza zgodność
numeracji oraz komunikatów, jawnie zlicza pominięte wpisy i podaje sumy
kontrolne wejść. Na potrzeby porównania tekstów zastępuje maski projektu
`<ADDR>`, `<BLOCK>`, `<IP>`, `<NUM>` i `<TARGETS>` znacznikiem `<*>`.
GA i FGA dotyczą grupowania, a PA i FTA — zgodności tekstów szablonów.
Porównania z publikowanymi wynikami wymagają tych samych danych, sposobu
przygotowania, konfiguracji i zasad wykluczania wpisów.

Na tych samych 2000 wpisach BGL maskowanie adresów szesnastkowych po `iar`,
`dear` i `address:` zmieniło GA z 86,55% na 98,45%, FGA z 74,39% na
93,16%, a PA z 76,70% na 85,10%. HDFS i OpenSSH pozostały bez zmian.
W dodatkowych 17 oknach BGL po 500 linii dokładne grupowanie wyniosło
100% przed zmianą i po niej. Próby pochodzą z tego samego zbioru; nie są
niezależnym testem innego systemu. Dane 2k posłużyły do wyboru poprawki.
Metryki dotyczą **parsowania**, nie skuteczności wykrywania anomalii:
[przed zmianą](../reports/model_metrics/loghub2k_parser_benchmark.json),
[po zmianie](../reports/model_metrics/loghub2k_parser_benchmark_improved.json),
[17 okien](../reports/model_metrics/bgl_address_mask_windows.json).

Korzystając z danych w pracy, należy uwzględnić warunki i cytowania z
[licencji Loghub-2.0](https://github.com/logpai/loghub-2.0/blob/main/LICENSE):
Jiang i in., [*A Large-scale Evaluation for Log Parsing Techniques: How Far
are We?*](https://arxiv.org/abs/2308.10828) (ISSTA 2024) oraz Zhu i in.,
[*Loghub: A Large Collection of System Log Datasets for AI-driven Log
Analytics*](https://arxiv.org/abs/2008.06448) (ISSRE 2023). Przy wykorzystaniu
kodu benchmarku autorzy proszą również o cytowanie Zhu i in.,
[*Tools and Benchmarks for Automated Log Parsing*](https://arxiv.org/abs/1811.03509)
(ICSE 2019).

### Sugestie modeli na pełnych danych Loghub 2.0

Lokalny katalog zawiera 14 zbiorów, każdy z logami, adnotacjami i tabelą
szablonów. Skrypt wybiera 50 równomiernie rozłożonych, rozłącznych okien po
100 linii z każdego zbioru, sprawdza liczbę linii względem tabeli szablonów i
zapisuje zagregowane sugestie oraz sumy SHA-256, bez surowych logów:

```bash
PYTHONPATH=src python scripts/evaluate_loghub20_selection.py \
  --data-dir /sciezka/loghub2-0 --output /sciezka/nowe-metryki.json
```

W historycznym przebiegu, przed wyłączeniem automatycznego wyboru modelu
Thunderbird, w 700 badanych oknach 431 sugestii odpowiadało nazwie źródła, a w 269 nie
rozpoznano modelu; nie było sugestii innego źródła. Sam dobór modelu nie
potwierdza zgodności jednostki analizy ani skuteczności detekcji. Okna nie są
losowe ani reprezentatywne dla wszystkich okresów; część danych była już
wcześniej używana w projekcie. Szczegóły: [wyniki](../reports/model_metrics/loghub20_selection_windows.json).

### Próbki Loghub 1.0: dobór modelu i alerty BGL

Lokalny katalog [Loghub](https://github.com/logpai/loghub) zawiera po 2000
wpisów dla 16 źródeł, wraz z adnotacjami szablonów; pełne archiwa są
udostępniane osobno. Adnotacja szablonu nie jest etykietą anomalii. W próbce
Thunderbird wszystkie 2000 wpisów ma etykietę braku alertu, więc nie da się
na niej zmierzyć recall alertów.

Poniższy skrypt porównuje sugestie modeli dla kolejnych paczek po 100 linii
oraz ocenia klasyfikator BGL względem etykiet w pierwszej kolumnie. Zapisuje
zagregowane wyniki i sumy kontrolne, nie zapisuje oryginalnych logów. Wymaga
artefaktu `models/loghub_bgl_hashing_sgd.joblib`; nie nadpisuje wyniku.
Opcjonalne porównanie Loghub 2.0 uwzględnia linie bez znaków końca wiersza:

```bash
PYTHONPATH=src python scripts/evaluate_loghub1_samples.py \
  --loghub-root /sciezka/loghub-master \
  --loghub2-samples /sciezka/loghub-2.0-main/2k_dataset \
  --output /sciezka/nowe-metryki.json
```

W porównaniu 14 wspólnych próbek wszystkie linie były identyczne i w tej
samej kolejności; w katalogu próbek Loghub 2.0 brakowało Android i Windows.
Nie jest to niezależny test. Na 320 paczkach sugestia zgodna z przypisanym
źródłem pozostała w 184, niezgodne sugestie spadły z 18 do 1, a nierozpoznane
wzrosły ze 118 do 135. Zmieniono wybór HDFS_v1: sam BlockID lub słowo HDFS
nie wystarcza, wszystkie badane linie muszą pasować do parsera HDFS. W jednej
paczce Hadoop nadal zasugerowano HDFS_v2. Brak sugestii wymaga ręcznego wyboru;
zgodność sugestii ze źródłem nie oznacza poprawnego wykrycia anomalii.

W późniejszym teście po wyłączeniu automatycznego wyboru Thunderbird i usunięciu
samego identyfikatora `BP-` jako przesłanki HDFS_v2 w 164 z 320 paczek
zasugerowano model przypisany źródłu, w 156 nie wybrano modelu, a w żadnej
nie wybrano innego modelu. Wśród paczek bez wyboru jest rozpoznany Thunderbird,
który wymaga ręcznego wskazania modelu. W problematycznej paczce Hadoop nie
ma już sugestii HDFS_v2; brak sugestii nie oznacza rozpoznania Hadoop.
Pozostałe źródła zachowały poprzednie zbiorcze liczby sugestii.
[Wyniki późniejszego testu](../reports/model_metrics/loghub1_selection_bp_guard.json).

Dla 2000 wpisów BGL model ocenił wszystkie: 142 TP, 1 FN, 2 FP i 1855 TN.
Recall wyniósł 99,30%, a precision 98,61% wobec etykiet zbioru. Próbka mogła
być użyta do treningu, a etykieta alertu nie jest potwierdzeniem awarii.
Wyniki odnoszą się do tej próbki, nie do nowych systemów ani całego projektu.
Porównania i ich ograniczenia:
[przed zmianą](../reports/model_metrics/loghub1_samples_before.json),
[po zmianie](../reports/model_metrics/loghub1_samples_after.json).
Korzystając z danych, należy stosować
[licencję Loghub](https://github.com/logpai/loghub/blob/master/LICENSE),
podając repozytorium i cytując artykuł
[*Loghub*](https://arxiv.org/abs/2008.06448), a także wskazane przez autorów
źródła poszczególnych zbiorów.

## BGL

`train_bgl.py` rozpoznaje etykietę zgodnie z opisem Loghub: `-` oznacza linię bez alertu, a każdy inny pierwszy token jest alertem. Pomija etykietę, znaczniki czasu i identyfikatory węzłów, a klasyfikuje treść komunikatu. Zbiór dzieli chronologicznie: pierwsze 80% służy do treningu, ostatnie 20% do testu. Wykorzystuje HashingVectorizer i przyrostowo trenowany SGDClassifier, więc przetwarza duży plik partiami.

Wagi klas są wyliczane wyłącznie z części treningowej; jeśli nie występują w
niej obie klasy, trening kończy się błędem. Wcześniejsza procedura korzystała
z liczebności całego zbioru, w tym testu. Waga istniejącego artefaktu
`bgl_alert` dokładnie odpowiada proporcji klas całego zbioru zapisanej w jego
metrykach, więc historyczny test nie jest w pełni niezależny. Poprawka
skryptu **nie zmienia starego modelu** ani jego wyników.

Na wcześniej używanym pełnym pliku Loghub 2.0 BGL (4 631 261 linii, bez
pominięć) stosunek liczby wpisów bez alertu do liczby alertów wyniósł około
12,940 dla całości i 11,947 dla pierwszych 80% poprawnych linii. Nie są to
wagi oryginalnego artefaktu, który trenowano na innym wariancie danych.
Identyczna suma SHA-256 tego pliku i wcześniejszego eksperymentu potwierdza,
że nie jest to nowy niezależny zbiór.

Na tych danych wytrenowano osobny model `bgl_alert_loghub20_train_only`,
dostępny w aplikacji wyłącznie do ręcznego wyboru. W jego teście
chronologicznym (926 253 linie) recall wyniósł 98,08% (45 162/46 048), a
precision 99,75% przy 115 FP. Starszy model na tych samych liniach wykrył
45 213 alertów i miał 25 FP, ale mógł mieć kontakt z tymi danymi w treningu,
więc porównanie nie jest równe. Modeli nie przełączono automatycznie.
Wpisy i wzorce mogą powtarzać się między okresem treningowym a testowym;
wyniki nie dowodzą skuteczności na nowych systemach lub nieznanych wzorcach.
Score nowego modelu nie jest skalibrowany.

Trening i odtwarzalne porównanie na tych samych danych, przy nowych ścieżkach:

```bash
PYTHONPATH=src python trening-modelu/train_bgl.py \
  --logs /sciezka/loghub2-0/BGL/BGL_full.log --output-dir /sciezka/nowy-model
PYTHONPATH=src python scripts/compare_bgl_temporal_models.py \
  --logs /sciezka/loghub2-0/BGL/BGL_full.log \
  --training-metrics /sciezka/nowy-model/bgl_metrics.json \
  --old-model models/loghub_bgl_hashing_sgd.joblib \
  --new-model /sciezka/nowy-model/bgl_hashing_sgd.joblib \
  --output /sciezka/nowe-porownanie.json
```

Wyniki: [trening i test](../reports/model_metrics/bgl_loghub20_train_only_weights.json),
[porównanie modeli](../reports/model_metrics/bgl_loghub20_temporal_comparison.json).

Wyniki i model znajdują się w `wyniki/bgl/`. Jest to oddzielne zadanie na
poziomie linii BGL, nie model HDFS; API obsługuje pełne wpisy BGL przez
osobny adapter.

## Thunderbird: eksperymentalny klasyfikator alertów

`train_thunderbird_alert.py` odczytuje ograniczoną liczbę pierwszych wierszy
archiwum strumieniowo w dwóch przebiegach. Cechą jest tylko treść po usunięciu
etykiety, znaczników czasu i węzła; etykieta służy wyłącznie jako cel. Linie z
nierozpoznanym formatem lub bez etykiety są zliczane jako pominięte. Podział
używa wartości epoch: trening `< cutoff`, test `>= cutoff`; model nie uczy się
na teście, nie oblicza na jego podstawie wag ani nie stroi progów.

Eksperyment projektu wykonano z katalogu głównego po weryfikacji MD5 archiwum
`0891b048df2919dc78c99c4428686b44`:

```bash
PYTHONPATH=src python trening-modelu/train_thunderbird_alert.py /sciezka/Thunderbird.tar.gz \
  --max-lines 2000000 --cutoff-epoch 1131696000 \
  --model models/loghub_thunderbird_alert_hashing_sgd.joblib \
  --metrics reports/model_metrics/thunderbird_alert.json
```

Skrypt nie nadpisuje istniejących wyjść; dla kolejnego eksperymentu wybierz nowe
ścieżki. Granicę ustalono przed treningiem po wstępnym sprawdzeniu zakresów i
obecności klas; wcześniejsza granica nie zapewniała dodatnich przykładów w
treningu. Trening: 1 420 682 linii, test: 579 318; bez pominięć.
Macierz testowa `[brak alertu, alert]` to `[[573846, 2], [4, 5466]]`.
Spośród 5470 alertów testowych 5466 to VAPI (wszystkie wykryte), dwa CPU i dwa
ECC (wszystkie pominięte). Precision 99,96% i recall 99,93% dotyczą tej próby,
nie wszystkich kategorii. To nie jest niezależne środowisko: komunikaty mogą się
powtarzać pomiędzy okresami. Potrzebne są dodatkowe okresy, hosty, incydenty i
oznaczone przykłady CPU/ECC przed oceną przydatności praktycznej.

### Loghub 2.0: model nastawiony na recall

`train_loghub20_thunderbird.py` tworzy osobny model regresji logistycznej.
Usuwa etykiety i metadane przed przygotowaniem cech, wybiera losową próbkę
normalnych wpisów i ograniczoną próbkę z każdej kategorii alertów. Próg
wybiera wyłącznie na walidacji: maksymalizuje recall przy FPR nie większym
niż 0,1% na tej walidacji. Score nie jest skalibrowany, a limit FPR nie jest
gwarantowany na innych danych. Model jest wybierany ręcznie i nie zastępuje
dotychczasowego.

Odtwarzanie z katalogu głównego, przy nieistniejących ścieżkach wynikowych:

```bash
PYTHONPATH=src python trening-modelu/train_loghub20_thunderbird.py \
  --logs /sciezka/loghub2-0/Thunderbird/Thunderbird_full.log \
  --train-end 10000000 --validation-end 12000000 --test-end 16601745 \
  --baseline models/loghub_thunderbird_alert_hashing_sgd.joblib \
  --model /sciezka/nowy-model.joblib --metrics /sciezka/nowe-metryki.json
```

Wiersze 1–10 mln służyły do próbkowania treningu, kolejne 2 mln do walidacji,
a pozostałe 4 601 745 do testu. Trening zawierał 50 000 normalnych wpisów i
164 alerty; próg wyniósł 0,905. W teście nowy model wskazał 253 z 258 alertów
(recall 98,06%) i 0 z 4 601 487 normalnych wpisów. Stary model na tych samych
liniach wskazał 0 z 258 alertów i błędnie wskazał cztery normalne wpisy.
Nowy model pominął wszystkie cztery testowe alerty MPT, których kategorii
nie było w treningu, oraz jeden EXT_FS.

To podział kolejnych linii jednego zbioru, nie test na niezależnym systemie.
Przed wyborem granic sprawdzono liczebności kategorii w segmentach zawierających
test. Co najmniej 1 883 833 teksty testowe powtarzały dokładnie tekst z próbki
treningowej. Dotyczy to 252 z 258 alertów: wszystkie 252 rozpoznano, natomiast
z sześciu alertów o innym tekście wykryto tylko jeden. To dodatkowa analiza po
teście, a nie osobny niezależny zbiór, i ważne ograniczenie wyniku 98,06%.
Dla starego artefaktu nie można potwierdzić braku nakładania się treningu i testu. Rzadkie kategorie mają małe
próby, a etykieta Loghub nie oznacza potwierdzonego incydentu. Pełne wyniki,
liczby według kategorii i identyfikatory danych znajdują się w
[metrykach eksperymentu](../reports/model_metrics/thunderbird_alert_loghub20_recall.json).

### Thunderbird: detektor odstających wpisów bez etykiety

`train_thunderbird_clean_outlier.py` tworzy osobny Isolation Forest; zarówno
trening, jak i predykcja usuwają etykietę z rozpoznanego nagłówka, pozostawiając
pozostały tekst i normalizując go jak starszy detektor. Jest to eksperyment
wybierany ręcznie. Obecnie żaden model Thunderbird nie jest wybierany automatycznie.

```bash
PYTHONPATH=src python trening-modelu/train_thunderbird_clean_outlier.py \
  --logs /sciezka/loghub2-0/Thunderbird/Thunderbird_full.log \
  --baseline models/loghub_thunderbird_isolation_forest.joblib \
  --output-model /sciezka/nowy-model.joblib \
  --output-metrics /sciezka/nowe-metryki.json
```

Wykorzystano 60 000 systematycznie próbkowanych wpisów z pierwszych 12 mln
wierszy. Test obejmuje wszystkie 258 alertów i 46 014 systematycznie
próbkowanych normalnych wpisów z linii 12 000 001–16 601 745. Nowy model
nie wskazał żadnego z tych wpisów, w tym żadnego alertu. Nie jest więc
odpowiednim detektorem alertów w tej próbie. Wynik może zależeć od metody
próbkowania i nie oznacza, że każdy alert jest odstający. Stary model był
trenowany z etykietą: jej usunięcie tylko przy predykcji nie usuwa wpływu
z treningu. Szczegóły: [metryki](../reports/model_metrics/thunderbird_clean_outlier.json).

## Interpretacja

Metryki z obu skryptów dotyczą innych zadań i nie należy ich bezpośrednio porównywać. Wyniki pochodzą z pojedynczego podziału danych. Przed wyborem modelu do wdrożenia należy powtórzyć eksperyment na kilku podziałach lub sprawdzić go na niezależnym zbiorze oraz dopasować format cech do aplikacji.

## Android, Windows, Mac, Linux i SSH

W tych archiwach nie ma etykiet `Normal`/`Anomaly`. `train_unlabeled.py` tworzy osobny model Isolation Forest dla Android_v1, Android_v2, Windows, Mac, Linux i SSH. Model uczy się typowych wzorców tekstowych z próbek linii po normalizacji znaczników czasu, liczb, adresów IP i UUID. Windows jest skanowany w całości (114,6 mln linii), a model uczy się na równomiernej próbce co 2500. Android_v2 używa pierwszych 1500 linii z każdego pliku issue; pozostałe zbiory są skanowane i próbkowane metodą reservoir.

Modele i informacje o próbkach znajdują się w `wyniki/unsupervised/`. Parametr `contamination=0.01` ustawia przybliżony udział odstających przykładów. Nie jest to etykieta prawdziwej awarii. Ponieważ zbiory nie mają ground truth, raporty nie zawierają precision/recall/F1 ani ROC AUC/AP. Wyniki tych detektorów są eksploracyjne i wymagają późniejszej walidacji przez człowieka lub na danych oznaczonych.

## Pozostałe archiwa Loghub

`train_remaining.py` przetwarza pozostałe zbiory: Apache, HDFS_v2, HDFS_v3 TraceBench, HPC, Hadoop, HealthApp, OpenStack, Proxifier, Spark, Thunderbird i Zookeeper. Dla nieoznaczonych zbiorów tworzy modele Isolation Forest na próbkach równomiernie wybranych z logów. Dla TraceBench używa etykiet `normal_trace.csv`/`failure_trace.csv`; dla Hadoop etykiet aplikacji z `abnormal_label.txt`; dla OpenStack etykiet czterech anormalnych UUID z `anomaly_labels.txt`.

Modele oraz raport porównawczy trafiają do `wyniki/pozostale/`, a kolejne detektory bez etykiet — do `wyniki/unsupervised/`. Modele Hadoop i TraceBench mają inne jednostki predykcji i cechy niż linie logów aplikacji. Wynik OpenStack jest szczególnie wstępny: walidacja dzieli linie losowo, a te same incydenty mogą wystąpić w treningu i teście.
