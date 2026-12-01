"""Lista sygnałów do sprawdzenia. Bez statusów ręcznego zamykania spraw."""

import json
import os
from uuid import UUID

import streamlit as st

from log_analyzer.dashboard import api_client
from log_analyzer.dashboard.api_client import ReportsApiError
from log_analyzer.dashboard.navigation import navigate
from log_analyzer.dashboard.presentation import EVENT_TYPES, PRIORITIES, FINDING_SOURCE_FILTERS, event_time, ml_score_text
from log_analyzer.dashboard.pagination import page_controls
from log_analyzer.dashboard.rule_help import render_finding_rules
from log_analyzer.dashboard.report_flow import prepare_report
from log_analyzer.detection.catalog import RULE_NAMES, finding_rules, finding_title


def _source_line_text(lines: list[int]) -> str:
    shown = ", ".join(map(str, lines[:30]))
    return shown + (f" … (+{len(lines) - 30})" if len(lines) > 30 else "") if lines else "—"


def _finding_score(item):
    score_type = item.details.get("score_type")
    if score_type == "outlier_score":
        value = item.details.get("score")
        try:
            score = float(value) if value is not None else None
        except (ValueError, TypeError):
            score = None
    else:
        score = item.score
    return ml_score_text(score_type, score) if item.source in ("ml", "both") else "Nie dotyczy"


def render_findings() -> None:
    st.caption("ANALIZATOR LOGÓW / WYKRYCIA")
    st.title("Wykrycia i anomalie")
    st.caption("Sygnały wymagające sprawdzenia. Dopasowanie reguły nie potwierdza awarii ani ataku.")
    st.button("Odśwież", key="refresh_findings")
    analysis_id = st.query_params.get("analysis_id")
    if analysis_id:
        try:
            analysis_id = str(UUID(analysis_id))
        except ValueError:
            st.error("Niepoprawny identyfikator analizy.")
            return
        st.caption(f"Wykrycia analizy: {analysis_id}")
        st.button("Pokaż wszystkie analizy", on_click=navigate, args=("findings",))
    defaults = {"finding_priority": "all", "finding_rule": "all", "finding_query": "", "finding_source": "all"}
    saved = st.session_state.get("saved_finding_filters", {})
    for key, default in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = saved.get(key, default)
    source = st.selectbox("Źródło wskazania", list(FINDING_SOURCE_FILTERS), key="finding_source",
                          format_func=FINDING_SOURCE_FILTERS.get)
    st.caption("Reguły + model należą do obu filtrów źródła wskazania.")
    with st.expander("Filtry wykryć"):
        priority_col, rule_col, search_col = st.columns([1, 1, 2])
        priority = priority_col.selectbox("Priorytet", ["all", *PRIORITIES], key="finding_priority",
                                           format_func=lambda value: "Wszystkie" if value == "all" else PRIORITIES[value])
        rule = rule_col.selectbox("Reguła", ["all", *RULE_NAMES], key="finding_rule",
                                  format_func=lambda value: "Wszystkie" if value == "all" else f"{RULE_NAMES[value]} ({value})")
        query = search_col.text_input("Nazwa lub adres węzła", key="finding_query", max_chars=150).strip()
    st.button("Wyczyść filtry wskazań", key="clear_finding_filters",
              on_click=lambda: st.session_state.update({**defaults, "saved_finding_filters": defaults.copy()}))
    st.session_state["saved_finding_filters"] = {key: st.session_state[key] for key in defaults}
    params = {}
    if priority != "all":
        params["priority"] = priority
    if rule != "all":
        params["rule_id"] = rule
    if query:
        params["query"] = query
    if source != "all":
        params["source"] = source
    if analysis_id:
        params["analysis_id"] = analysis_id
    fingerprint = json.dumps(params, sort_keys=True)
    try:
        with api_client.ReportsApi(os.getenv("API_URL", "http://127.0.0.1:8000")) as api:
            overview = api.findings(limit=1, **params)
            scope = {"analysis_id": analysis_id} if analysis_id else {}
            total = overview.total if params == scope else api.findings(limit=1, **scope).total
            st.caption(f"W całej analizie: {total} wskazań." if analysis_id else f"We wszystkich analizach: {total} wskazań.")
            offset, size, page = page_controls(overview.total, "finding", fingerprint)
            if not overview.total:
                st.info("Brak wyników dla wybranych filtrów. Brak wskazań nie potwierdza prawidłowego działania systemu.")
                return
            history = api.findings(limit=size, offset=offset, **params)
        st.caption(f"Znaleziono: {history.total}. Priorytety reguł są wstępne; predykcje ML są oznaczone źródłem Model ML.")
        table = st.dataframe([{
            "Priorytet": PRIORITIES[item.priority], "Wskazanie": finding_title(item),
            "Nr loga": _source_line_text(item.source_lines),
            "Węzeł": item.node or "Nie ustalono", "Zdarzenia": len(item.event_ids),
            "Reguły": ", ".join(rule.name for rule in finding_rules(item)), "Źródło": {"rules": "Reguły", "ml": "Model ML", "both": "Reguły + model"}[item.source],
            "Ocena ML": _finding_score(item),
        } for item in history.findings], hide_index=True, width="stretch", on_select="rerun", selection_mode="single-row",
            key=f"findings_table_{page}_{size}_{fingerprint}")
        rows = table.selection.rows
        selected = history.findings[rows[0]].finding_id if rows and rows[0] < len(history.findings) else None
        st.button("Otwórz wykrycie", key="open_finding", disabled=selected is None, type="primary",
                  on_click=navigate, args=("finding",), kwargs={"finding_id": selected, "analysis_id": analysis_id})
    except ReportsApiError as error:
        st.error(str(error))


def render_finding_page() -> None:
    st.title("Szczegóły wykrycia")
    try:
        finding_id = str(UUID(st.query_params.get("finding_id", "")))
    except ValueError:
        st.error("Niepoprawny identyfikator wykrycia.")
        return
    try:
        with api_client.ReportsApi(os.getenv("API_URL", "http://127.0.0.1:8000")) as api:
            finding = api.finding(finding_id)
            analysis = api.analysis(finding.analysis_id)
        st.subheader(finding_title(finding))
        st.write(f"Priorytet: {PRIORITIES[finding.priority]}")
        st.text(finding.reason)
        if finding.priority_is_provisional:
            st.warning("Priorytet jest wstępny. Reguły i progi wymagają walidacji; wskazanie nie potwierdza incydentu.")
        render_finding_rules(finding)
        if finding.source == "ml":
            st.caption(f"Wersja modelu: {finding.model_version or 'nieznana'} · Grupa: {finding.details.get('group_id', 'Nie zapisano')}")
            if (finding.model_version and finding.model_version.endswith("_outlier")
                    and finding.details.get("score_type") not in (None, "outlier_score")):
                st.warning("To starsze wskazanie może zawierać błędnie zinterpretowany wynik Isolation Forest. Przeprowadź analizę ponownie.")
        else:
            st.caption(f"Wersja reguł: {finding.rules_version} · Węzeł: {finding.node or 'Nie ustalono'}")
        st.caption(_finding_score(finding))
        if finding.time_from:
            st.text(f"Czas: {finding.time_from} → {finding.time_to}")
            st.caption("Czas źródłowy bez określonej strefy." if finding.time_basis == "source_local" else "Czas przeliczony na UTC.")
        labels = {"observed_count": "Liczba zdarzeń", "threshold": "Próg reguły",
                  "window_seconds": "Okno czasu (sekundy)", "block_count": "Liczba bloków", "group_id": "Grupa BlockID"}
        for key, value in finding.details.items():
            st.text(f"{labels.get(key, key)}: {value}")
        by_id = {event.event_id: event for event in analysis.events}
        events = [by_id[eid] for eid in finding.event_ids if eid in by_id]
        st.subheader(f"Zdarzenia źródłowe ({len(events)})")
        st.dataframe([{"Nr wpisu": event.source_line, "Czas": event_time(event),
                       "Poziom": event.log_level, "Operacja": EVENT_TYPES.get(event.event_type, event.event_type),
                       "Komunikat": event.message} for event in events], hide_index=True, width="stretch")
        with st.expander("Oryginalne logi"):
            st.code("\n\n".join(event.raw for event in events[:100]), language="text", wrap_lines=True)
            if len(events) > 100:
                st.caption(f"Podgląd pierwszych 100 z {len(events)} wpisów. Pełne źródła są dostępne do pobrania.")
        st.download_button("Pobierz źródła JSON", data=json.dumps([e.model_dump(mode="json") for e in events], ensure_ascii=False, indent=2),
                           file_name=f"zrodla-{finding_id}.json", mime="application/json", on_click="ignore")
        st.button("Przygotuj raport wykrycia", key="prepare_finding_report", type="primary",
                  on_click=prepare_report, args=(analysis.analysis_id, "findings", [finding_id], "finding", finding_id))
        st.button("Wybierz więcej danych w wynikach analizy", key="finding_analysis", on_click=navigate,
                  args=("analysis",), kwargs={"analysis_id": analysis.analysis_id})
    except ReportsApiError as error:
        st.error(str(error))
