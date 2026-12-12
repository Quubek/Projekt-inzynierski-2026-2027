"""Interaktywna tabela historii raportów."""

from pathlib import Path

import streamlit as st
import streamlit.components.v1 as components

from log_analyzer.dashboard.navigation import navigate


_report_table = components.declare_component("report_table", path=Path(__file__).parent / "report_table")


def _open_report() -> None:
    report_id = st.session_state.get("history_report_table")
    if report_id in st.session_state.get("visible_history_report_ids", []):
        navigate("report", report_id, "history")


def render_report_table(rows: list[dict]) -> None:
    st.session_state["visible_history_report_ids"] = [row["id"] for row in rows]
    _report_table(rows=rows, key="history_report_table", on_change=_open_report)
