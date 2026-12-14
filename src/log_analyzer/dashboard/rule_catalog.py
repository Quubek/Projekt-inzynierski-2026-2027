"""Przeszukiwalny katalog aktualnych definicji, wspólnych z detektorem."""

import math

import streamlit as st

from log_analyzer.dashboard.navigation import render_pagination
from log_analyzer.detection.catalog import RULE_NAMES, RULES_VERSION, rule_definition
from log_analyzer.detection.rule_metadata import CATEGORIES, AVAILABILITY


PAGE_SIZE = 25


def render_rule_catalog() -> None:
    st.title("Katalog reguł")
    st.write("Warunki wskazywania zachowań do sprawdzenia. Dopasowanie reguły nie potwierdza incydentu.")
    st.caption(f"Aktualna wersja: {RULES_VERSION}. Historyczne raporty zachowują opis użytej reguły.")
    rules = [rule_definition(rule_id) for rule_id in RULE_NAMES]
    st.caption(f"Definicje: {len(rules)} · Wymaga obsługi źródła: {sum(rule.availability == 'requires_source' for rule in rules)}. Sama obecność w katalogu nie oznacza wykonania reguły.")
    query = st.text_input("Szukaj po ID, nazwie lub opisie", key="rule_catalog_search").strip().casefold()
    category_col, source_col, availability_col = st.columns(3)
    category = category_col.selectbox("Kategoria", ["all", *CATEGORIES], format_func=lambda value: CATEGORIES.get(value, "Wszystkie"), key="rule_catalog_category")
    sources = sorted({source for rule in rules for source in rule.log_sources})
    source = source_col.selectbox("Źródło logów", ["all", *sources], format_func=lambda value: "Wszystkie" if value == "all" else value, key="rule_catalog_source")
    availability = availability_col.selectbox("Dostępność", ["all", *AVAILABILITY], format_func=lambda value: AVAILABILITY.get(value, "Wszystkie"), key="rule_catalog_availability")
    rules = [rule for rule in rules if not query or query in
             f"{rule.rule_id} {rule.name} {rule.description} {rule.origin or ''}".casefold()]
    rules = [rule for rule in rules if (category == "all" or rule.category == category)
             and (source == "all" or source in rule.log_sources)
             and (availability == "all" or rule.availability == availability)]
    filters = (query, category, source, availability)
    if st.session_state.get("rule_catalog_query") != filters:
        st.session_state["rule_catalog_page"] = 1
        st.session_state["rule_catalog_query"] = filters
    pages = max(1, math.ceil(len(rules) / PAGE_SIZE))
    if not 1 <= st.session_state.get("rule_catalog_page", 1) <= pages:
        st.session_state["rule_catalog_page"] = 1
    page = st.session_state.setdefault("rule_catalog_page", 1)
    render_pagination(page, pages, len(rules), "Znalezione reguły", "rule_catalog_page", "rule_catalog")
    if not rules:
        st.info("Brak reguł pasujących do wyszukiwania.")
        return
    for index, rule in enumerate(rules[(page - 1) * PAGE_SIZE:page * PAGE_SIZE]):
        if index == 0:
            identifier, name, category_column, source_column, description = st.columns([1.3, 2, 1.3, 1.3, 4])
            identifier.markdown("**ID reguły**")
            name.markdown("**Nazwa reguły**")
            category_column.markdown("**Kategoria**")
            source_column.markdown("**Źródło**")
            description.markdown("**Opis reguły**")
        with st.container(border=True):
            identifier, name, category_column, source_column, description = st.columns([1.3, 2, 1.3, 1.3, 4])
            identifier.text(rule.rule_id)
            name.markdown(f"**{rule.name}**")
            name.caption(AVAILABILITY.get(rule.availability, "Nie zapisano dostępności"))
            category_column.text(CATEGORIES.get(rule.category, "Nie zapisano"))
            source_column.text(", ".join(rule.log_sources) or "Nie zapisano")
            description.text(rule.description)
            with st.expander(f"Warunki i wymagane dane · {rule.rule_id}"):
                if rule.availability == "requires_source":
                    st.info("Definicja do przyszłej integracji. Reguła nie jest wykonywana; brak jej wskazania nie oznacza sprawdzenia tego zachowania.")
                st.text("Warunek: " + rule.description)
                st.text("Wymagane dane: " + (", ".join(rule.required_fields) or "Sprawdź opis"))
                st.text("Możliwe legalne przyczyny: " + (rule.false_positives or "Nie zapisano"))
                st.text("Pochodzenie: " + (rule.origin or "Nie zapisano"))
    render_pagination(page, pages, len(rules), "Znalezione reguły", "rule_catalog_page", "rule_catalog", "_bottom")
