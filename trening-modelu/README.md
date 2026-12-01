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

## BGL

`train_bgl.py` rozpoznaje etykietę zgodnie z opisem Loghub: `-` oznacza linię bez alertu, a każdy inny pierwszy token jest alertem. Pomija etykietę, znaczniki czasu i identyfikatory węzłów, a klasyfikuje treść komunikatu. Zbiór dzieli chronologicznie: pierwsze 80% służy do treningu, ostatnie 20% do testu. Wykorzystuje HashingVectorizer i przyrostowo trenowany SGDClassifier, więc przetwarza duży plik partiami.

Wyniki i model znajdują się w `wyniki/bgl/`. Jest to oddzielne zadanie na poziomie linii logu, nie model HDFS ani model zgodny z wejściem API projektu.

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

## Interpretacja

Metryki z obu skryptów dotyczą innych zadań i nie należy ich bezpośrednio porównywać. Wyniki pochodzą z pojedynczego podziału danych. Przed wyborem modelu do wdrożenia należy powtórzyć eksperyment na kilku podziałach lub sprawdzić go na niezależnym zbiorze oraz dopasować format cech do aplikacji.

## Android, Windows, Mac, Linux i SSH

W tych archiwach nie ma etykiet `Normal`/`Anomaly`. `train_unlabeled.py` tworzy osobny model Isolation Forest dla Android_v1, Android_v2, Windows, Mac, Linux i SSH. Model uczy się typowych wzorców tekstowych z próbek linii po normalizacji znaczników czasu, liczb, adresów IP i UUID. Windows jest skanowany w całości (114,6 mln linii), a model uczy się na równomiernej próbce co 2500. Android_v2 używa pierwszych 1500 linii z każdego pliku issue; pozostałe zbiory są skanowane i próbkowane metodą reservoir.

Modele i informacje o próbkach znajdują się w `wyniki/unsupervised/`. Parametr `contamination=0.01` ustawia przybliżony udział odstających przykładów. Nie jest to etykieta prawdziwej awarii. Ponieważ zbiory nie mają ground truth, raporty nie zawierają precision/recall/F1 ani ROC AUC/AP. Wyniki tych detektorów są eksploracyjne i wymagają późniejszej walidacji przez człowieka lub na danych oznaczonych.

## Pozostałe archiwa Loghub

`train_remaining.py` przetwarza pozostałe zbiory: Apache, HDFS_v2, HDFS_v3 TraceBench, HPC, Hadoop, HealthApp, OpenStack, Proxifier, Spark, Thunderbird i Zookeeper. Dla nieoznaczonych zbiorów tworzy modele Isolation Forest na próbkach równomiernie wybranych z logów. Dla TraceBench używa etykiet `normal_trace.csv`/`failure_trace.csv`; dla Hadoop etykiet aplikacji z `abnormal_label.txt`; dla OpenStack etykiet czterech anormalnych UUID z `anomaly_labels.txt`.

Modele oraz raport porównawczy trafiają do `wyniki/pozostale/`, a kolejne detektory bez etykiet — do `wyniki/unsupervised/`. Modele Hadoop i TraceBench mają inne jednostki predykcji i cechy niż linie logów aplikacji. Wynik OpenStack jest szczególnie wstępny: walidacja dzieli linie losowo, a te same incydenty mogą wystąpić w treningu i teście.
