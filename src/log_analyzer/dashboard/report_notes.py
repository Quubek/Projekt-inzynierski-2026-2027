"""Informacje aplikacji oddzielone od treści i ograniczeń generowanych przez LLM."""

import streamlit as st

from log_analyzer.dashboard.presentation import REPORT_KINDS
from log_analyzer.reporting.preparation import preparation_facts, report_source, report_limitations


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
        if facts["validation_scope"] in ("selected_metadata_checks", "selected_fact_checks"):
            checked = "czasu, hosta, udanych uwierzytelnień SSH i niepowodzeń CBS/CSI" if facts["validation_scope"] == "selected_fact_checks" else "czasu i hosta"
            st.text(f"Zakres weryfikacji: walidacja struktury odpowiedzi oraz wybrane kontrole stwierdzeń dotyczących {checked}. Pozostałe twierdzenia wymagają sprawdzenia ze źródłami.")
            st.text("Powód wskazania dodaje aplikacja na podstawie wyników analizy lub ręcznego wyboru.")
        else:
            st.text("W tym starszym raporcie nie zapisano pełnego zakresu automatycznej weryfikacji. Nie zakładamy wykonania obecnych kontroli.")
        selected = [*report.findings, *([report.finding] if report.finding else [])]
        if any(item.source in ("ml", "both") for item in selected) or any(note.startswith("Score modelu nie ma potwierdzonej kalibracji") for note in report.uwagi_weryfikacji):
            st.text("Score modelu nie ma potwierdzonej kalibracji i nie określa potwierdzonego ryzyka incydentu.")
