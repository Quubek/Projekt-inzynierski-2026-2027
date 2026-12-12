# Modele dostępne w projekcie

Ten katalog zawiera artefakty używane przez API. Widok **Ocena modeli** pokazuje
wyłącznie modele, których plik jest dostępny, wraz z obsługiwanym formatem
wejścia i zapisanymi metrykami. API wczytuje wybrany model dopiero podczas
predykcji.

- Modele `*_isolation_forest.joblib` oceniają pojedyncze linie dla danego źródła.
  Są nienadzorowane; ich score nie jest prawdopodobieństwem ani potwierdzeniem
  awarii. Model Apache trenowano na logu błędów Apache, nie na logu dostępu.
- Modele `hdfs_v1_*` klasyfikują grupy HDFS_v1 po mapowaniu wpisów na szablony
  zdarzeń z `hdfs_v1_event_templates.csv`. Dla próbek i nieznanej kompletności
  wyniki są eksperymentalne: pojedynczy wpis nie zastępuje pełnej sekwencji bloku.
  Deklaracja `complete` nie jest automatycznym potwierdzeniem kompletności.
- Modele BGL, OpenStack i Hadoop mają osobne formaty wejściowe opisane w
  katalogu modeli API.
- W zapisanym `bgl_alert` waga klasy dodatniej odpowiada proporcji etykiet
  całego oryginalnego zbioru, również części testowej. Poprawiono skrypt
  treningowy, ale nie przetrenowano artefaktu; jego historyczny test nie jest
  w pełni niezależny.
- `bgl_alert_loghub20_train_only` to osobny model eksperymentalny do ręcznego
  wyboru. Wagi klas wyznaczono z treningu, lecz test dotyczy późniejszych
  linii tego samego zbioru i może zawierać powtarzające się wzorce.
  Starego modelu nie zastąpiono. Szczegóły:
  [porównanie](../reports/model_metrics/bgl_loghub20_temporal_comparison.json).
- `thunderbird_alert` jest **osobnym, eksperymentalnym** klasyfikatorem etykiet
  zbioru LogHub Thunderbird (superkomputer), a nie klienta pocztowego.
  Akceptuje pełne linie tego formatu z etykietą lub bez niej. Usuwa etykietę,
  czas i węzeł przed oceną, a nierozpoznane linie pomija z ostrzeżeniem.
  Klasyfikacja etykiety alertu nie potwierdza incydentu; score nie jest skalibrowany.
  Nie zastępuje `thunderbird_outlier`, którego trening obejmował kolumnę
  etykiety w tekście, więc jego wynik może od niej zależeć.
  Automatyczny dobór rozpoznaje format Thunderbird, ale nie wybiera dla niego
  modelu. Wszystkie modele Thunderbird wymagają świadomego wyboru ręcznego.
- `thunderbird_alert_loghub20_recall` to drugi, ręcznie wybierany eksperymentalny
  klasyfikator Thunderbird, nastawiony na recall. Jego próg dobrano na walidacji;
  dane testowe pochodzą z tego samego zbioru. Aż 252 z 258 alertów testowych
  powtarzało tekst z treningu, a z sześciu pozostałych wykryto tylko jeden.
  Nieznane kategorie alertów nadal mogą być pomijane. Szczegóły i ograniczenia są w
  [instrukcji treningu](../trening-modelu/README.md#loghub-20-model-nastawiony-na-recall).
- `thunderbird_clean_outlier` jest ręcznie wybieranym eksperymentem bez etykiety
  w cechach treningowych i wejściowych. Nie wskazał żadnego z 258 alertów
  testowych i nie powinien służyć jako detektor tych alertów. Zastąpienie nim
  automatycznego modelu nie byłoby uzasadnione. Wyniki i ograniczenia:
  [metryki](../reports/model_metrics/thunderbird_clean_outlier.json).
- Modele `hdfs_v3_tracebench_*` przyjmują CSV liczników zdarzeń z nagłówkiem
  TraceBench, maksymalnie 100 wierszy na żądanie. Zachowaj kolejność kolumn
  używaną podczas treningu. TaskID muszą być niepuste i unikalne.

Metryki modeli są w `reports/model_metrics/`. Część modeli nie ma etykietowanych
wyników testowych; w takim przypadku widok pokazuje, że metryki nie są dostępne.
Artefakty przygotowano dla scikit-learn 1.6.1 i joblib 1.6.0.
Score klasy dodatniej klasyfikatorów nadzorowanych nie został potwierdzony jako
skalibrowany; priorytety są wyłącznie orientacyjne. Zapisane metryki dotyczą
konkretnych zbiorów i podziałów, nie gwarantują jakości na nowych logach.

Po zmianie kodu lub artefaktów przebuduj usługi:

```bash
docker compose up --build api dashboard
```
