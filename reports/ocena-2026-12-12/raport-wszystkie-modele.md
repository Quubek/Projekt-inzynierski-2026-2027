# Test wszystkich modeli na własnych danych

Data: 12.12.2026. Wynik dotyczy bieżącego lokalnego stanu projektu wraz
z istniejącymi zmianami użytkownika. Nie wprowadzano napraw ani zmian w repozytorium.

## Metoda

W katalogu API znaleziono **23 modele**, wszystkie miały lokalny artefakt.
Każdy wywołano przez działające endpointy analizy FastAPI z rzeczywistym
artefaktem. Baza zapisu była odizolowana; dla każdej udanej analizy sprawdzono
odczyt zapisanego wyniku. Wszystkie żądania zwróciły HTTP 200.
Pozostałe 22 artefakty treningowe poza katalogiem modeli są identyczne
bajtowo z odpowiednimi przetestowanymi artefaktami API (porównanie SHA-256);
nie są dodatkowymi wariantami wymagającymi osobnej predykcji.

Przygotowano po 8 przypadków dla każdego modelu: **184 przypadki modelowe**.
Łącznie przesłano 236 syntetycznych linii logów oraz 16 sztucznie zbudowanych
wierszy liczników TraceBench. Różne jednostki oznaczają: pojedynczą linię,
blok HDFS z kilkoma liniami, kompletny żądaniem job Hadoop z dwiema liniami
albo wektor cech jednego śladu. Liczby linii sumują także powtórne użycie
tej samej próbki przez różne modele. Dla SSH dodatkowo sprawdzono bezpośrednio
predykcje pojedynczych linii.

W większości prób pierwsze 4 przypadki opisują zdarzenia rutynowe, a 4 kolejne
opisują potencjalny problem. To **moja ocena tekstu**, nie prawda referencyjna
ani dowód ataku. Sztuczne logi i krótkie sekwencje mogą różnić się od danych
treningowych. W szczególności model OpenStack przewiduje związek z anormalną
instancją VM, a nie ogólną obecność słowa „error”; Isolation Forest przewiduje
odstawanie od swoich danych, a nie awarię. Dlatego nie przedstawiam tych
wyników jako wiarygodnej dokładności lub recall w produkcji.

Wektor TraceBench nie jest surowym logiem: cztery próby zawierają liczniki
wybranych zdarzeń poprawnych, w tym jeden wektor zerowy, a cztery — liczniki
wybranych wyjątków. To syntetyczne, potencjalnie nierealistycznie rzadkie
kombinacje, bez potwierdzonych etykiet rzeczywistych śladów.

[Pełne wejścia i wyniki JSON](all_models_results.json) ·
[Skrypt odtwarzający test](all_models_evaluation.py) ·
[Wcześniejszy test większych paczek](raport-testow.md)

Uruchomienie z katalogu głównego projektu:

```bash
PYTHONPATH=src python reports/ocena-2026-12-12/all_models_evaluation.py
```

Skrypt nadpisuje plik `all_models_results.json` w katalogu raportu.

## Wyniki 23 modeli

W poniższych tabelach „rutynowe” i „symptomy” oznaczają wyłącznie mój zamiar
przy tworzeniu próby. Wartości wskazują liczbę **predykcji ML** oznaczonych
jako anomalne; reguły aplikacji są liczone osobno.

### Modele nadzorowane

| Model | Jednostka | Wskazane rutynowe | Wskazane symptomy | Obserwacja |
|---|---|---:|---:|---|
| `hdfs_v1_tfidf_logreg` | blok | 0/4 | 1/4 | Wskazał blok z nieudanym transferem. |
| `hdfs_v1_count_logreg` | blok | 0/4 | 0/4 | Wszystkie bloki jako normalne. |
| `hdfs_v1_tfidf_linearsvc` | blok | 0/4 | 0/4 | Wszystkie bloki jako normalne. |
| `bgl_alert` | linia | 0/4 | 1/4 | Wskazał machine check CPU. |
| `thunderbird_alert` | linia | 0/4 | 0/4 | Wszystkie linie jako brak alertu. |
| `hadoop_application` | job | 4/4 | 4/4 | Wszystkie dwuliniowe joby jako anomalne. |
| `openstack_line` | linia | 0/4 | 0/4 | Wszystkie linie jako normalne względem zadania modelu. |

Dla wszystkich modeli HDFS wynik miał status `partial`: 2 linie z 28 nie
pasowały do szablonów, mimo że każdy z 8 bloków otrzymał jakąś ocenę na
podstawie pozostałych linii. Reguły HDFS niezależnie wskazały wszystkie cztery
wymyślone symptomy. Program ostrzegł o niepełnej próbce i brakujących
szablonach. Krótkie sekwencje nie dowodzą zachowania na pełnych blokach.

Model Hadoop miał wyniki ok. 0,553–0,581 dla wszystkich 8 bardzo krótkich
syntetycznych jobów. Model jest przystosowany do logów całej aplikacji, więc
nie wolno z tego wyciągać wniosku o pełnych produkcyjnych jobach.

### TraceBench — dwa modele nadzorowane

| Model | Wektory sukcesów | Pusty wektor | 4 wektory z wyjątkami |
|---|---|---|---|
| `hdfs_v3_tracebench_logreg` | 1 z 3 wskazany | normalny | 0 wskazanych |
| `hdfs_v3_tracebench_linearsvc` | 1 z 3 wskazany | normalny | 0 wskazanych |

Wektor nazwany `success_3` zawierał wyłącznie liczniki wybranych zdarzeń
sukcesu. Wektory z wyjątkami zawierały odpowiednio wpisy dotyczące błędu
checksum, resetu połączenia, braku dostępnych węzłów i broken pipe. Przy
tak skąpych danych nie można ocenić faktycznego stanu całego zadania. Warto
jednak ostrzegać użytkownika o pustych lub podejrzanie niepełnych wektorach,
zamiast interpretować ich wynik jako potwierdzenie prawidłowej pracy.

### Nienadzorowane detektory odstających linii

Każdy z poniższych modeli wskazał **0 z 4** wymyślonych linii rutynowych
i **0 z 4** linii opisujących potencjalne problemy:

| Model | Model | Model |
|---|---|---|
| `android_v1_outlier` | `android_v2_outlier` | `windows_outlier` |
| `mac_outlier` | `linux_outlier` | `ssh_outlier` |
| `apache_outlier` | `hdfs_v2_outlier` | `hpc_outlier` |
| `healthapp_outlier` | `proxifier_outlier` | `spark_outlier` |
| `thunderbird_outlier` | `zookeeper_outlier` | |

Łącznie modele nie oznaczyły jako odstających żadnej z 112 przygotowanych
linii. To wynik na bardzo małej, sztucznej próbce; nie należy wnioskować, że
modele nigdy nie wykrywają odstępstw. Trening jest nienadzorowany i parametr
`contamination=0.01` nie gwarantuje wskazania 1% dowolnej nowej próbki.
W `thunderbird_outlier` trening obejmował także kolumnę etykiety, o czym
aplikacja ostrzega.

## Przykładowe wymyślone wpisy i reakcja

1. **Windows:** `ERROR Disk read failure on volume C:` — model
   `windows_outlier`: normalny; reguła `WIN-001`: wskazanie.
2. **Android:** `AndroidRuntime: FATAL EXCEPTION: main java.lang.NullPointerException`
   — oba modele Android: normalne; reguła `ANDROID-001`: wskazanie.
3. **Spark:** `ERROR TaskSetManager: Task failed 4 times; aborting job`
   — model `spark_outlier`: normalny; ogólna reguła `LOG-001`: wskazanie.
4. **SSH:** `Failed password for root from 198.51.100.10 port 5002 ssh2`
   — model `ssh_outlier`: normalny; reguła `SSH-006`: wskazanie. Wpisy
   przekazano przez parser SSH, a nie tylko przez ogólny tryb tekstowy.
5. **HDFS:** `Checksum mismatch for block blk_1006` — reguła `HDFS-006`:
   wskazanie; trzy modele HDFS dały wynik normalny dla pozostałej części
   bloku, ponieważ ta linia nie została dopasowana do cech modelu.
6. **BGL:** `FATAL kernel machine check exception on CPU` — model `bgl_alert`:
   alert; ogólna reguła tekstowa również dała wskazanie.
7. **Thunderbird:** `kernel: uncorrectable ECC memory error detected` — model
   `thunderbird_alert`: brak alertu; ogólna reguła tekstowa dała wskazanie.

Pełne nagłówki, wszystkie pozostałe wymyślone wpisy, wektory i wyniki są w
pliku JSON. Dla BGL i Thunderbird stosowano neutralny znacznik `-` w nagłówku;
etykiety w nagłówku nie służyły jako odpowiedź referencyjna.

## Interpretacja wcześniejszych metryk

Zapisane w projekcie wyniki są szersze od powyższego testu, ale dotyczą innych
zbiorów i jednostek:

- HDFS_v1: F1 około 97,37–98,80% na losowym podziale bloków. Podobne
  sekwencje mogą występować po obu stronach podziału.
- BGL: F1 98,90%, recall 98,19% na chronologicznym wycinku testowym.
- TraceBench: F1 99,97% i 99,98% dla testu dzielonego po TaskID.
- Hadoop: F1 89,13% w 5-fold CV dla zaledwie 55 aplikacji.
- OpenStack: F1 100% na losowym podziale linii; etykieta jest słaba i możliwe
  jest podobieństwo incydentów po obu stronach podziału.
- Thunderbird alert: recall 99,93% w zapisanym teście, ale 5466 z 5470 alertów
  należało do VAPI; wszystkie 4 przykłady CPU/ECC zostały pominięte.
- 14 modeli Isolation Forest nie ma zweryfikowanych metryk klasyfikacji anomalii
  dla oznaczonego zbioru.

Są to **historyczne metryki z repozytorium**, nie nowo wykonany niezależny test.
Nie należy ich porównywać bezpośrednio ani interpretować jako procentu
wykrywania wszystkich incydentów.

## Propozycje dalszej pracy, bez wprowadzania zmian

1. Przy wynikach ML stale wyświetlać jednostkę analizy, liczbę
   nierozpoznanych wpisów i ostrzeżenie, że wynik nie oznacza potwierdzenia
   incydentu; nie traktować nieznanych linii HDFS jako dowodu prawidłowości.
2. Dopasować mapowanie szablonów HDFS do zweryfikowanych wariantów logów,
   zachowując istniejące ostrzeżenia i oddzielne wskazania reguł.
3. W TraceBench walidować lub ostrzegać o pustych i bardzo niepełnych
   wektorach; wymaga to ustalenia, jakie kombinacje są rzeczywiście poprawne.
4. Uzupełnić zbiór testowy o niezależnie oznaczone zdarzenia z nowych hostów,
   okresów i incydentów. Dla modeli liniowych i blokowych mierzyć różne
   jednostki; dla nienadzorowanych osobno ocenić związek odstępstwa z awarią.
5. Sprawdzić rozbieżności dla syntetycznych wariantów CPU/ECC, krótkich jobów
   i linii SSH na realistycznych danych oraz kalibrować progi tylko na osobnym
   zbiorze walidacyjnym.
6. Nie polegać na samym ML. Utrzymać i rozwijać niezależne reguły, z testami
   negacji i przypadków brzegowych opisanymi we wcześniejszym raporcie.
