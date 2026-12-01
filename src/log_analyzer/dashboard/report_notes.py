"""Informacje aplikacji oddzielone od treści i ograniczeń generowanych przez LLM."""

import re

import streamlit as st

from log_analyzer.dashboard.presentation import REPORT_KINDS


_SOURCE_TIME_COUNT = re.compile(r"Czas źródłowy wyodrębniono do metadanych dla (\d+) z (\d+) zdarzeń; czas UTC ustalono dla (\d+)")
_INFORMATION_PREFIXES = (
    "Treść LLM nie została w pełni sprawdzona", "Automatycznie sprawdzono tylko wybrane sprzeczności",
    "Czas źródłowy wyodrębniono do metadanych", "Powód wskazania pochodzi z danych analizy",
    "Ręczny wybór grup nie przekazuje", "Ręczny wybór danych nie przekazuje",
    "Score modelu nie ma potwierdzonej kalibracji", "Kompletność danych źródłowych nie jest potwierdzona",
)


def preparation_facts(report):
    """Starsze zapisy odczytujemy zachowawczo, bez uzupełniania nieznanych liczników."""
    total = report.liczba_zdarzen
    if report.preparation:
        return report.preparation.model_dump()
    utc = max(0, total - report.liczba_zdarzen_bez_czasu)
    source = total if utc == total else None
    for note in report.uwagi_weryfikacji:
        match = _SOURCE_TIME_COUNT.search(note)
        if match:
            found_source, found_total, found_utc = map(int, match.groups())
            if found_total == total and found_utc == utc and utc <= found_source <= total:
                source = found_source
    if report.host:
        hosts = total
    elif report.hosts or report.liczba_zdarzen_bez_hosta:
        hosts = max(0, total - report.liczba_zdarzen_bez_hosta)
    else:
        hosts = None
    validation_known = report.prompt_version in {"log-report-v4", "log-report-v5", "log-report-v6"}
    return {"events_with_source_time": source, "events_with_utc": utc, "events_with_host": hosts,
            "events_without_timezone": None, "data_scope": None,
            "validation_scope": "selected_metadata_checks" if validation_known else None}


def report_source(report):
    if report.finding or report.findings:
        return "Wskazania reguł lub modeli"
    if report.group_ids or report.group_id:
        return "Ręcznie wybrane grupy"
    if report.report_kind == "events":
        return "Ręcznie wybrane logi"
    return "Nie zapisano rodzaju wyboru w tym raporcie"


def report_limitations(report, facts):
    total = report.liczba_zdarzen
    noun = "zdarzenia" if total == 1 else "zdarzeń"
    source, utc, hosts = (facts[key] for key in ("events_with_source_time", "events_with_utc", "events_with_host"))
    warnings = []
    if source == 0:
        warnings.append("Nie wyodrębniono czasu zdarzeń do metadanych. Sprawdź daty i godziny w oryginalnych logach; czas utworzenia raportu nie jest czasem zdarzeń.")
    elif utc < total:
        if source == total and facts["events_without_timezone"] == total:
            warnings.append("Nie ustalono strefy czasowej. Dostępne są czasy źródłowe, ale nie przeliczono ich na UTC.")
        else:
            warnings.append(f"Nie ustalono czasu UTC dla {total - utc} z {total} {noun}. Dostępne czasy źródłowe zachowano w danych; czas utworzenia raportu nie jest czasem zdarzeń.")
    if hosts is not None and hosts < total:
        warnings.append(f"Niepełne dane o hostach. Dla {total - hosts} z {total} {noun} nie wyodrębniono hosta. Sprawdź oryginalne logi.")
    if report.llm_input_mode == "aggregated":
        count = len(report.llm_event_ids)
        if count + report.llm_omitted_events == total:
            warnings.append(f"LLM otrzymał agregaty i przykłady. Zdarzenia objęte raportem: {total}. Oryginalne wpisy przekazane modelowi: {count}. Pełne źródła są dostępne w raporcie.")
        else:
            warnings.append(f"LLM otrzymał agregaty i wybrane przykłady dla {total} zdarzeń. Nie zapisano dokładnej liczby przykładów. Pełne źródła są dostępne w raporcie.")
    # Nieznane uwagi zachowują dotychczasową widoczność; nie ukrywamy nowych rodzajów ostrzeżeń.
    warnings.extend(note for note in report.uwagi_weryfikacji if not note.startswith(_INFORMATION_PREFIXES))
    return list(dict.fromkeys(warnings))


def render_report_notes(report):
    facts = preparation_facts(report)
    st.info("Raport wygenerowany przez AI. Przed wykorzystaniem sprawdź jego zgodność z logami źródłowymi.")
    st.caption("Źródło raportu: " + report_source(report))
    for warning in report_limitations(report, facts):
        st.warning(warning)
    with st.expander("Jak przygotowano raport", expanded=False):
        st.caption("Informacje ustalone przez aplikację.")
        st.text("Źródło raportu: " + report_source(report))
        if report.report_kind:
            st.text("Rodzaj raportu: " + REPORT_KINDS[report.report_kind])
        if not (report.finding or report.findings):
            if report.report_kind == "events" or report.group_ids or report.group_id:
                st.text("Ręczny wybór nie oznacza wykrycia anomalii. Wyników detekcji nie dołączono do tego raportu.")
            else:
                st.text("Nie zapisano wskazań detekcji. Nie pozwala to ocenić obecności lub braku anomalii.")
        else:
            st.text("Wskazania reguł lub modeli są sygnałami do sprawdzenia; nie potwierdzają incydentu.")
        st.text("Wspólny wybór kilku pozycji nie potwierdza ich związku ani jednego incydentu.")
        def availability(value):
            noun = "zdarzenia" if report.liczba_zdarzen == 1 else "zdarzeń"
            return f"{value} z {report.liczba_zdarzen} {noun}" if value is not None else "Nie zapisano liczby w tym raporcie"
        st.table([
            {"Dane źródłowe": label, "Dostępność": availability(facts[key])}
            for label, key in (("Czas źródłowy", "events_with_source_time"),
                               ("Czas UTC", "events_with_utc"), ("Host źródłowy", "events_with_host"))
        ])
        st.caption("Brak wyodrębnionego pola nie oznacza jego braku w surowym logu.")
        scope = {"sample": "Próbka danych", "unknown": "Nie ustalono", "complete": "Zadeklarowany pełny zapis — deklaracja użytkownika"}
        st.text("Kompletność danych: " + scope.get(facts["data_scope"], "Nie zapisano dokładnej deklaracji w tym raporcie"))
        if facts["validation_scope"] == "selected_metadata_checks":
            st.text("Zakres weryfikacji: walidacja struktury odpowiedzi oraz wybrane kontrole stwierdzeń dotyczących czasu i hosta. Pozostałe twierdzenia wymagają sprawdzenia ze źródłami.")
            st.text("Powód wskazania dodaje aplikacja na podstawie wyników analizy lub ręcznego wyboru.")
        else:
            st.text("W tym starszym raporcie nie zapisano pełnego zakresu automatycznej weryfikacji. Nie zakładamy wykonania obecnych kontroli.")
        selected = [*report.findings, *([report.finding] if report.finding else [])]
        if any(item.source in ("ml", "both") for item in selected) or any(note.startswith("Score modelu nie ma potwierdzonej kalibracji") for note in report.uwagi_weryfikacji):
            st.text("Score modelu nie ma potwierdzonej kalibracji i nie określa potwierdzonego ryzyka incydentu.")
