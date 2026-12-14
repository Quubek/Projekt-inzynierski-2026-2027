"""Eksport zapisanej treści i metadanych. Bez LLM, odczytu bazy i ponownej detekcji."""

import re
from datetime import timezone

from log_analyzer.contracts import UstrukturyzowanaTrescRaportu
from log_analyzer.detection.catalog import finding_rules, finding_title
from log_analyzer.reporting.metadata import attached_findings, priority_summary
from log_analyzer.reporting.preparation import preparation_facts, report_source, report_limitations


PRIORITIES = {None: "Brak dołączonej oceny", "unassessed": "Nie oceniono", "low": "Niski", "medium": "Średni", "high": "Wysoki", "critical": "Krytyczny"}
SOURCE_LIMIT = 20


def _text(value):
    value = str(value).replace("\r\n", "\n").replace("\r", "\n")
    return re.sub(r"([\\`*_{}\[\]()#+.!|<>~\-])", r"\\\1", value)


def _cell(value):
    return _text(value).replace("\n", "<br>")


def _time(value):
    if value is None:
        return "Nie ustalono"
    if value.tzinfo is None:
        return value.isoformat() + " (bez strefy)"
    return value.astimezone(timezone.utc).isoformat() + " (UTC)"


def _code(value):
    longest = max((len(item) for item in re.findall(r"`+", value)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}text\n{value}\n{fence}"


def export_markdown(report):
    findings = attached_findings(report)
    summary = priority_summary(report)
    facts = preparation_facts(report)
    hosts = sorted(set(report.hosts) | ({report.host} if report.host else set()))
    lines = ["# Analizator logów — raport zdarzeń", "",
             "| Metadane | Wartość |", "|---|---|",
             f"| ID raportu | {_cell(report.report_id)} |",
             f"| Utworzono | {_cell(_time(report.created_at))} |",
             f"| ID analizy | {_cell(report.analysis_id or 'Nie zapisano')} |",
             f"| Źródło wyboru | {_cell(report_source(report))} |",
             f"| Hosty | {_cell(', '.join(hosts) if hosts else 'Nie ustalono')} |",
             f"| Liczba zdarzeń | {report.liczba_zdarzen} |",
             f"| Czas UTC od | {_cell(_time(report.czas_od))} |",
             f"| Czas UTC do | {_cell(_time(report.czas_do))} |",
             f"| Czas źródłowy od | {_cell(report.czas_zrodlowy_od or 'Nie zapisano zakresu')} |",
             f"| Czas źródłowy do | {_cell(report.czas_zrodlowy_do or 'Nie zapisano zakresu')} |", "",
             "## Priorytet wskazań", "", f"**{PRIORITIES[summary['highest_priority']]}**", "",
             "Priorytet pochodzi ze wskazań zapisanych w raporcie. Jest wstępny; nie stanowi oceny LLM ani potwierdzenia incydentu.", ""]
    if not findings:
        lines += ["Brak dołączonej oceny nie oznacza braku anomalii.", ""]
    for priority, count in summary["priority_counts"].items():
        lines += [f"- {PRIORITIES[priority]}: {count}"]
    lines += ["", "## Obserwacja", ""]
    if isinstance(report.tresc, UstrukturyzowanaTrescRaportu):
        lines += [_text(report.tresc.obserwacja), "", "## Powód wskazania", "", _text(report.tresc.powod_wskazania), "",
                  "## Ograniczenia oceny — treść LLM", ""]
        lines += ["- " + _text(value).replace("\n", "\n  ") for value in report.tresc.ograniczenia_oceny] or ["Model nie wskazał dodatkowych ograniczeń."]
        lines += ["", "## Zalecane sprawdzenia", ""]
        lines += [f"{index}. " + _text(value).replace("\n", "\n   ") for index, value in enumerate(report.tresc.zalecenia, 1)]
    else:
        lines += [_text(report.tresc.podsumowanie), "", "## Powód wskazania", "",
                  "Nie zapisano osobnej sekcji powodu wskazania w starszym formacie. Zachowane wyniki detekcji pokazano poniżej.", "",
                  "## Ograniczenia oceny — treść LLM", "", "Nie zapisano osobnej sekcji w starszym formacie.", "",
                  "## Zalecane sprawdzenia", "", _text(report.tresc.rekomendacja)]
    lines += ["", "## Dołączone wskazania, reguły i modele", ""]
    if not findings:
        lines += ["Nie zapisano wskazań detekcji. Ręczny wybór danych nie potwierdza obecności ani braku anomalii.", ""]
    rules = {}
    for finding in findings:
        lines += ["### " + _text(finding_title(finding)), "",
                  f"- ID: {_text(finding.finding_id)}",
                  f"- Źródło: {_text({'rules': 'Reguły', 'ml': 'Model ML', 'both': 'Reguły + model'}[finding.source])}",
                  f"- Priorytet wstępny: {PRIORITIES[finding.priority]}",
                  f"- Model: {_text(finding.model_version or 'Nie dotyczy / nie zapisano')}",
                  f"- Numery wpisów źródłowych: {_text(', '.join(map(str, finding.source_lines)) or 'Nie zapisano')}",
                  "", _text(finding.reason), ""]
        for rule in finding_rules(finding):
            rules.setdefault((rule.rule_id, rule.version, rule.name, rule.description), rule)
    for rule in rules.values():
        lines += [f"### {_text(rule.name)}", "", f"ID: {_text(rule.rule_id)} · Wersja: {_text(rule.version)}", "", _text(rule.description), ""]
        if rule.origin:
            lines += ["Pochodzenie: " + _text(rule.origin), ""]
    if report.related_findings:
        lines += ["### Inne wskazania dla wspólnych wpisów", "", "Nie były przekazane do LLM i nie są wliczane do priorytetu raportu. Wspólne źródła nie potwierdzają jednego incydentu.", ""]
        lines += [f"- {_text(item.title)} — {_text(item.finding_id)}" for item in report.related_findings]
    groups = list(dict.fromkeys([*report.group_ids, *report.source_group_ids, *([report.group_id] if report.group_id else [])]))
    if groups:
        lines += ["", "## Grupy źródłowe", "", *["- " + _text(value) for value in groups]]
    sources = report.tresc.kluczowe_zdarzenia
    lines += ["", "## Zdarzenia źródłowe", "",
              f"Zdarzenia objęte raportem: {report.liczba_zdarzen}. Zapisane pozycje źródłowe: {len(sources)}. Pokazano {min(SOURCE_LIMIT, len(sources))} z {len(sources)}.", ""]
    for source in sources[:SOURCE_LIMIT]:
        lines += [_code(source), ""]
    if len(sources) > SOURCE_LIMIT:
        lines += [f"Pominięto w tym podglądzie {len(sources) - SOURCE_LIMIT} pozycji. Pobierz JSON raportu, aby uzyskać wszystkie zachowane źródła i identyfikatory.", ""]
    lines += ["## Jak przygotowano raport", "", "Informacje aplikacji, oddzielone od wypowiedzi LLM.", "",
              "| Dane | Dostępność |", "|---|---|"]
    for label, key in [("Czas źródłowy", "events_with_source_time"), ("Czas UTC", "events_with_utc"), ("Host źródłowy", "events_with_host")]:
        value = facts[key]
        lines.append(f"| {label} | {str(value) + ' z ' + str(report.liczba_zdarzen) if value is not None else 'Nie zapisano liczby w tym raporcie'} |")
    scope = {"sample": "Próbka", "complete": "Zadeklarowany pełny zapis — deklaracja użytkownika", "unknown": "Nie ustalono"}
    lines += ["", "Kompletność danych: " + scope.get(facts["data_scope"], "Nie zapisano deklaracji w tym raporcie"), "",
              f"- Model Ollamy: {_text(report.llm_model or 'Nie zapisano')}",
              f"- Wersja prompta: {_text(report.prompt_version or 'Nie zapisano')}",
              "- Wejście LLM: " + ("agregaty i przykłady" if report.llm_input_mode == "aggregated" else "pełne wejście dla wybranego zakresu"), ""]
    if facts["validation_scope"] in ("selected_metadata_checks", "selected_fact_checks"):
        checked = "czasie, hoście, udanych uwierzytelnieniach SSH i niepowodzeniach CBS/CSI" if facts["validation_scope"] == "selected_fact_checks" else "czasie i hoście"
        lines += [f"Walidacja struktury i wybrane kontrole stwierdzeń o {checked} nie stanowią pełnej weryfikacji treści. Powód wskazania dodaje aplikacja.", ""]
    else:
        lines += ["Nie zapisano pełnego zakresu automatycznej weryfikacji tego starszego raportu.", ""]
    lines += ["Raport wygenerowany przez AI. Sprawdź treść z logami źródłowymi. Wspólny wybór danych nie potwierdza jednego incydentu.", ""]
    lines += ["- " + _text(value).replace("\n", "\n  ") for value in report_limitations(report, facts)]
    return "\n".join(lines).rstrip() + "\n"
