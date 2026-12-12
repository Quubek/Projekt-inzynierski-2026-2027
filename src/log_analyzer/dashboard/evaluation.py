"""Katalog dostępnych modeli projektu."""

import streamlit as st

from log_analyzer.dashboard.models import render_model_catalog


def render_evaluation() -> None:
    st.caption("ANALIZATOR LOGÓW / OCENA MODELI")
    st.title("Ocena modeli")
    render_model_catalog()
