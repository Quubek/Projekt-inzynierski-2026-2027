"""Osadzony formularz importu pliku otwierający wyniki w tej samej karcie."""

from pathlib import Path
from uuid import UUID

import streamlit as st
import streamlit.components.v1 as components

from log_analyzer.dashboard.navigation import navigate


_file_import = components.declare_component("file_import", path=Path(__file__).parent / "file_import")


def _on_import_complete() -> None:
    event = st.session_state.get("file_import_frame")
    if not isinstance(event, dict) or not event.get("analysis_id"):
        return
    try:
        canonical_id = str(UUID(str(event["analysis_id"])))
    except ValueError:
        return
    st.session_state.pop("analysis_input_mode", None)
    navigate("analysis", analysis_id=canonical_id)


def render_file_import(upload_url: str) -> None:
    _file_import(url=upload_url, key="file_import_frame", on_change=_on_import_complete)
