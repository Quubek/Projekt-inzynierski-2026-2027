# Podsumowanie treningu

## HDFS_v1: klasyfikacja bloków

575 061 bloków, etykiety `Normal`/`Anomaly` z Loghub, podział stratyfikowany 80/20, seed 42. Cechy pochodzą z sekwencji identyfikatorów zdarzeń `E...` w `Event_traces.csv`.

| Model | Precision | Recall | F1 | ROC AUC | AP |
|---|---:|---:|---:|---:|---:|
| TF-IDF + Logistic Regression | 94,90% | 99,97% | 97,37% | 99,998% | 99,94% |
| Zliczenia + Logistic Regression | 97,68% | 99,94% | **98,80%** | 99,996% | 99,77% |
| TF-IDF + LinearSVC | 97,48% | 99,97% | 98,71% | 99,997% | 99,85% |

Najwyższe F1 w tym pojedynczym podziale uzyskały zliczenia + regresja logistyczna: 80 fałszywych alarmów i 2 przeoczone anomalie na teście. To porównanie dotyczy sekwencji zdarzeń z gotowego pliku `Event_traces.csv`; nie jest bezpośrednio porównywalne z wcześniejszym treningiem na surowym tekście `HDFS.log`.

## BGL: klasyfikacja linii alert/non-alert

4 747 963 oznaczone linie; pierwsze 80% w kolejności logu do treningu, ostatnie 20% do testu. Użyto komunikatu logu, pomijając etykietę, znaczniki czasu i węzły.

| Precision | Recall | F1 | ROC AUC | AP |
|---:|---:|---:|---:|---:|
| 99,63% | 98,19% | 98,90% | 99,99% | 99,78% |

Model pomylił 170 linii normalnych z alertami i przeoczył 837 alertów w zbiorze testowym. To inne zadanie niż klasyfikacja bloków HDFS.

## Ograniczenia

- Każdy wynik pochodzi z jednego podziału danych.
- Losowy podział HDFS może umieszczać podobne lub identyczne sekwencje zdarzeń po obu stronach, więc nie potwierdza wykrywania nowych wzorców.
- Artefakty HDFS używają sekwencji `E...`, a aplikacja przyjmuje surowy tekst logów. Nie należy ich podłączać do API bez dopasowania wejścia i ponownej walidacji.
- Artefakt BGL jest modelem alertów na poziomie linii i nie jest zgodny z wejściem aplikacji HDFS.

## Android, Windows, Mac, Linux i SSH: detektory bez etykiet

Archiwa tych zbiorów nie zawierają oznaczeń `Normal`/`Anomaly`, dlatego wytrenowałem po jednym modelu Isolation Forest na każdym zbiorze (Android_v1 i Android_v2 osobno). To eksperymentalne detektory odstających linii, a nie nadzorowane klasyfikatory. Podany udział wykrytych odstających przykładów dotyczy wyłącznie próbki treningowej i nie jest miarą skuteczności.

| Zbiór | Linie użyte do treningu | Sposób próbkowania | Odstające w próbce |
|---|---:|---|---:|
| Android_v1 | 60 000 | próbka reservoir z 1 555 005 linii | 0,09% |
| Android_v2 | 37 500 | do 1 500 linii z każdego z 25 plików issue | 0,77% |
| Windows | 45 820 | co 2 500. linia z pełnego skanu 114 608 388 linii | 0,98% |
| Mac | 60 000 | próbka reservoir z 117 283 linii | 0,84% |
| Linux | 25 567 | wszystkie linie | 1,00% |
| SSH | 60 000 | próbka reservoir z 655 147 linii | 0,98% |

Nie raportuję dla tych modeli precision, recall ani F1, bo bez etykiet nie da się ich rzetelnie obliczyć. Parametr Isolation Forest `contamination=0.01` jest ustawieniem modelu, a nie potwierdzonym udziałem prawdziwych anomalii.

## Pozostałe archiwa Loghub

Przetworzyłem także Apache, HDFS_v2, HDFS_v3 TraceBench, HPC, Hadoop, HealthApp, OpenStack, Proxifier, Spark, Thunderbird i Zookeeper. Szczegóły próbek, parametrów i metryk są w `wyniki/pozostale/comparison.json`.

Nieoznaczone zbiory otrzymały oddzielne detektory Isolation Forest: Apache, HDFS_v2, HPC, HealthApp, Proxifier, Spark, Thunderbird i Zookeeper. Wszystkie pliki logów w archiwach zostały przeskanowane, a modele trenowano na próbkach ograniczonych do maksymalnie 60 tys. linii na zbiór. Dla Sparka przeskanowano 3 852 pliki i 33,2 mln linii; dla Thunderbirda 211,2 mln linii. W próbkach Sparka i Zookeepera model nie oznaczył żadnej linii jako odstającej — to sygnał, że ta konfiguracja nie rozróżniła tam wzorców, a nie dowód braku anomalii.

### Zbiory z etykietami

| Zbiór i zadanie | Metoda oceny | Precision | Recall | F1 | Uwaga |
|---|---|---:|---:|---:|---|
| HDFS_v3 TraceBench, trace/task | podział 80/20 po TaskID | 99,97% | 100,00% | 99,98% | LinearSVC; 2 fałszywe alarmy, 0 przeoczeń |
| Hadoop, aplikacja/job | stratyfikowane 5-fold CV | 85,42% | 93,18% | 89,13% | tylko 55 aplikacji; AUC 74,59% |
| OpenStack, linia powiązana z awarią VM | losowy podział 75/25 linii | 100% | 100% | 100% | słabe etykiety z 4 UUID; powtarzalne linie/incydenty mogą zawyżać wynik |

Metryki TraceBench i Hadoop dotyczą innych jednostek predykcji i nie są bezpośrednio porównywalne z klasyfikacją HDFS_v1 ani BGL. Wysoki wynik TraceBench wymaga sprawdzenia na innym scenariuszu awarii. Wyniku OpenStack nie należy interpretować jako potwierdzonej generalizacji na nieznane instancje.
