"""Wybór analizy po dacie utworzenia, formacie i identyfikatorze."""

import streamlit as st

from log_analyzer.contracts import AnalysisSummary
from log_analyzer.dashboard.navigation import navigate
from log_analyzer.dashboard.pagination import page_controls
from log_analyzer.dashboard.presentation import analysis_label


def _choose_analysis():
    value = st.session_state["finding_analysis_id"]
    navigate("findings", analysis_id=None if value == "all" else value)


def render_analysis_filter(api, current_id):
    with st.expander("Wyszukaj analizę źródłową", expanded=False):
        if "analysis_search" not in st.session_state:
            st.session_state["analysis_search"] = st.session_state.get("saved_analysis_search", "")
        query = st.text_input("ID analizy lub format logów", key="analysis_search", max_chars=512).strip()
        st.session_state["saved_analysis_search"] = query
        history = api.analyses(limit=100, query=query or None)
        if history.total > 100:
            offset, size, _ = page_controls(history.total, "analysis_choices", query)
            history = api.analyses(limit=size, offset=offset, query=query or None)
        st.caption(f"Analizy pasujące do wyszukiwania: {history.total}. Data oznacza utworzenie analizy, w UTC.")
    choices = {item.analysis_id: item for item in history.analyses}
    if current_id and current_id not in choices:
        found = api.analyses(limit=1, query=current_id).analyses
        choices[current_id] = next((item for item in found if item.analysis_id == current_id), AnalysisSummary(analysis_id=current_id))
    value = current_id or "all"
    if st.session_state.get("finding_analysis_id") != value:
        st.session_state["finding_analysis_id"] = value
    st.selectbox("Analiza źródłowa", ["all", *choices], key="finding_analysis_id", on_change=_choose_analysis,
                 format_func=lambda key: "Wszystkie analizy" if key == "all" else analysis_label(choices[key]))
    if current_id:
        st.caption("Pełny identyfikator analizy: " + current_id)
