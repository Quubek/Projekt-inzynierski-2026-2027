"""Lista sygnałów do sprawdzenia. Bez statusów ręcznego zamykania spraw."""

import json
import math
import os
from datetime import timezone
from pathlib import Path
from uuid import UUID

import streamlit as st
import streamlit.components.v1 as components

from log_analyzer.contracts import AnalysisResponse, Finding, FindingAnalysisGroup
from log_analyzer.dashboard import api_client
from log_analyzer.dashboard.api_client import ReportsApiError
from log_analyzer.dashboard.navigation import navigate, render_pagination
from log_analyzer.dashboard.presentation import EVENT_TYPES, PRIORITIES, event_time, ml_score_text
from log_analyzer.dashboard.rule_help import render_finding_rules
from log_analyzer.dashboard.feedback import working_message
from log_analyzer.detection.catalog import RULE_NAMES, finding_rules, finding_title
from log_analyzer.detection.finding_order import FINDING_SORT_FIELDS, finding_score_value


_finding_table = components.declare_component("finding_table", path=Path(__file__).parent / "finding_table")

def _source_line_text(lines: list[int]) -> str:
    shown = ", ".join(map(str, lines[:30]))
    return shown + (f" … (+{len(lines) - 30})" if len(lines) > 30 else "") if lines else "—"


def _finding_score(item):
    score_type = item.details.get("score_type")
    score = finding_score_value(item)
    return ml_score_text(score_type, score) if item.source == "ml" else "Nie dotyczy"


def _select_finding(key: str) -> None:
    event = st.session_state.get(key)
    if not isinstance(event, dict):
        return
    sort_by = event.get("sort_by")
    if isinstance(sort_by, str) and (sort_by in FINDING_SORT_FIELDS or sort_by == "analysis"):
        same = st.session_state.get("finding_sort_by") == sort_by
        st.session_state["finding_sort_order"] = "desc" if same and st.session_state.get("finding_sort_order") == "asc" else "asc"
        st.session_state["finding_sort_by"] = sort_by
        st.session_state["finding_page"] = 1
        st.session_state.pop("expanded_finding_id", None)
        return
    if event.get("id") not in st.session_state.get("visible_finding_ids", []):
        return
    finding_id = event["id"]
    action = event.get("action")
    if action == "select" and isinstance(event.get("expanded"), bool):
        st.session_state["expanded_finding_id"] = finding_id if event["expanded"] else None
    elif action == "generate" and st.session_state.get("expanded_finding_id") == finding_id:
        st.session_state["finding_report_request"] = finding_id
    elif action == "open_report" and st.session_state.get("expanded_finding_id") == finding_id:
        report_id = st.session_state.get("finding_reports", {}).get(finding_id)
        if report_id:
            navigate("report", report_id, "findings", finding_id=finding_id,
                     analysis_id=st.query_params.get("analysis_id"))


def _finding_table_row(item: Finding) -> dict:
    source = {"rules": "Reguły", "ml": "Model ML", "both": "Reguły + model"}[item.source]
    rules = ", ".join(rule.name for rule in finding_rules(item)) or "Brak"
    return {"id": item.finding_id, "values": [
        PRIORITIES[item.priority], finding_title(item), _source_line_text(item.source_lines),
        item.node or "Nie ustalono", str(len(item.event_ids)), rules, source, _finding_score(item),
    ]}


def _render_finding_table(groups: list[FindingAnalysisGroup], *, expanded_id: str | None,
                          details: dict | None) -> None:
    rows = []
    for group in groups:
        created = group.created_at
        if created and created.tzinfo:
            created_text = created.astimezone(timezone.utc).strftime("%d.%m.%Y %H:%M:%S UTC")
        elif created:
            created_text = created.strftime("%d.%m.%Y %H:%M:%S") + " (bez strefy)"
        else:
            created_text = "Data analizy niedostępna"
        metadata = {"id": group.analysis_id, "created": created_text,
                    "continued_from_previous": group.continued_from_previous,
                    "continues_on_next": group.continues_on_next}
        rows.extend({**_finding_table_row(item), "analysis": metadata} for item in group.findings)
    _finding_table(rows=rows,
                   expanded_id=expanded_id, sort_by=st.session_state.get("finding_sort_by"),
                   sort_order=st.session_state.get("finding_sort_order"), details=details,
                   key="finding_table", on_change=lambda: _select_finding("finding_table"))


def _finding_details_data(finding: Finding, analysis: AnalysisResponse) -> dict:
    by_id = {event.event_id: event for event in analysis.events}
    events = [by_id[eid] for eid in finding.event_ids if eid in by_id]
    labels = {"observed_count": "Liczba zdarzeń", "threshold": "Próg reguły",
              "window_seconds": "Okno czasu (sekundy)", "block_count": "Liczba bloków", "group_id": "Grupa BlockID"}
    warning = None
    if (finding.source == "ml" and finding.model_version and finding.model_version.endswith("_outlier")
            and finding.details.get("score_type") not in (None, "outlier_score")):
        warning = "To starsze wskazanie może zawierać błędnie zinterpretowany wynik Isolation Forest. Przeprowadź analizę ponownie."
    return {
        "id": finding.finding_id,
        "title": finding_title(finding),
        "priority": PRIORITIES[finding.priority],
        "reason": finding.reason,
        "provisional": finding.priority_is_provisional,
        "warning": warning,
        "rules": [rule.model_dump() for rule in finding_rules(finding)],
        "version": (f"Wersja modelu: {finding.model_version or 'nieznana'} · Grupa: {finding.details.get('group_id', 'Nie zapisano')}"
                    if finding.source == "ml" else f"Wersja reguł: {finding.rules_version} · Węzeł: {finding.node or 'Nie ustalono'}"),
        "score": _finding_score(finding),
        "time": (f"Czas: {finding.time_from} → {finding.time_to}" if finding.time_from else None),
        "time_basis": ("Czas źródłowy bez określonej strefy." if finding.time_basis == "source_local" else "Czas przeliczony na UTC."),
        "fields": [f"{labels.get(key, key)}: {value}" for key, value in finding.details.items()],
        "events": [{"line": event.source_line, "time": event_time(event), "level": event.log_level,
                    "operation": EVENT_TYPES.get(event.event_type, event.event_type), "message": event.message}
                   for event in events],
        "raw": "\n\n".join(event.raw for event in events[:100]),
        "download": json.dumps([event.model_dump(mode="json") for event in events], ensure_ascii=False, indent=2),
        "report_id": st.session_state.get("finding_reports", {}).get(finding.finding_id),
        "report_error": st.session_state.pop("finding_report_error", None),
    }


def render_findings() -> None:
    st.caption("ANALIZATOR LOGÓW / WYKRYCIA")
    st.title("Wykrycia i anomalie")
    st.caption("Sygnały wymagające sprawdzenia. Dopasowanie reguły nie potwierdza awarii ani ataku.")
    analysis_id = st.query_params.get("analysis_id")
    if analysis_id:
        try:
            analysis_id = str(UUID(analysis_id))
        except ValueError:
            st.error("Niepoprawny identyfikator analizy.")
            return
        st.caption(f"Wykrycia analizy: {analysis_id}")
        st.button("Pokaż wszystkie analizy", on_click=navigate, args=("findings",))
    priority_col, rule_col, search_col = st.columns([1, 1, 2])
    saved = st.session_state.get("saved_finding_filters", {})
    filter_defaults = (("finding_priority", "all"), ("finding_rule", "all"), ("finding_query", ""),
                       ("finding_date_from", None), ("finding_date_to", None))
    for key, default in filter_defaults:
        if key not in st.session_state:
            st.session_state[key] = saved.get(key, default)
    priority = priority_col.selectbox("Priorytet", ["all", *PRIORITIES], key="finding_priority",
                                      format_func=lambda value: "Wszystkie" if value == "all" else PRIORITIES[value])
    rule = rule_col.selectbox("Reguła", ["all", *RULE_NAMES], key="finding_rule",
                              format_func=lambda value: "Wszystkie" if value == "all" else f"{RULE_NAMES[value]} ({value})")
    query = search_col.text_input("Nazwa lub adres węzła", key="finding_query", max_chars=150).strip()
    date_from_col, date_to_col, _ = st.columns([1, 1, 2])
    date_from = date_from_col.date_input("Data analizy od (UTC)", value=None, key="finding_date_from", format="DD.MM.YYYY")
    date_to = date_to_col.date_input("Data analizy do (UTC)", value=None, key="finding_date_to", format="DD.MM.YYYY")
    st.button("Odśwież", key="refresh_findings", type="primary")
    st.session_state["saved_finding_filters"] = {key: st.session_state[key] for key, _ in filter_defaults}
    if date_from and date_to and date_from > date_to:
        st.warning("Data początkowa nie może być późniejsza od końcowej.")
        st.stop()
    params = {}
    if priority != "all":
        params["priority"] = priority
    if rule != "all":
        params["rule_id"] = rule
    if query:
        params["query"] = query
    if analysis_id:
        params["analysis_id"] = analysis_id
    if date_from:
        params["analysis_date_from"] = date_from.isoformat()
    if date_to:
        params["analysis_date_to"] = date_to.isoformat()
    fingerprint = json.dumps(params, sort_keys=True)
    if st.session_state.get("finding_filter_fingerprint") != fingerprint:
        st.session_state["finding_page"] = 1
        st.session_state.pop("expanded_finding_id", None)
        st.session_state["finding_filter_fingerprint"] = fingerprint
    if st.session_state.get("finding_sort_by"):
        params["sort_by"] = st.session_state["finding_sort_by"]
        params["sort_order"] = st.session_state["finding_sort_order"]
    try:
        with api_client.ReportsApi(os.getenv("API_URL", "http://127.0.0.1:8000")) as api:
            page = max(1, st.session_state.get("finding_page", 1))
            history = api.grouped_findings(limit=30, offset=(page - 1) * 30, **params)
            if not history.total:
                st.info("Brak wykryć pasujących do wyboru. Nie oznacza to potwierdzenia prawidłowego działania systemu.")
                return
            pages = math.ceil(history.total / 30)
            if page > pages:
                st.session_state["finding_page"] = 1
                page = 1
                history = api.grouped_findings(limit=30, **params)
            st.session_state["finding_page"] = page
            render_pagination(page, pages, history.total, "Znalezione wykrycia", "finding_page", "finding")
        st.caption(f"Znaleziono: {history.total}. Priorytety reguł są wstępne; predykcje ML są oznaczone źródłem Model ML.")
        st.caption("Kliknij nagłówek, aby posortować wykrycia w analizach, lub wiersz, aby rozwinąć szczegóły.")
        st.session_state["visible_finding_ids"] = [item.finding_id for group in history.groups for item in group.findings]
        expanded_id = st.session_state.get("expanded_finding_id")
        details = None
        report_request = st.session_state.pop("finding_report_request", None)
        if expanded_id in st.session_state["visible_finding_ids"]:
            try:
                with api_client.ReportsApi(os.getenv("API_URL", "http://127.0.0.1:8000")) as api:
                    finding = api.finding(expanded_id)
                    analysis = api.analysis(finding.analysis_id)
                    if report_request == expanded_id:
                        try:
                            reports = st.session_state.setdefault("finding_reports", {})
                            if expanded_id not in reports:
                                report = api.generate_report(finding.analysis_id, finding_id=expanded_id)
                                reports[expanded_id] = str(report.report_id)
                        except ReportsApiError as error:
                            st.session_state["finding_report_error"] = str(error)
                details = _finding_details_data(finding, analysis)
            except ReportsApiError as error:
                details = {"id": expanded_id, "error": str(error)}
        else:
            expanded_id = None
        _render_finding_table(history.groups, expanded_id=expanded_id, details=details)
        render_pagination(page, pages, history.total, "Znalezione wykrycia", "finding_page", "finding", "_bottom")
    except ReportsApiError as error:
        st.error(str(error))


def _render_finding_details(finding: Finding, analysis: AnalysisResponse, *,
                            inline: bool = False, analysis_filter: str | None = None) -> None:
    finding_id = finding.finding_id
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
    reports = st.session_state.setdefault("finding_reports", {})
    key_suffix = f"_{finding_id}" if inline else ""
    if st.button("Generuj raport wykrycia", key=f"generate_finding_report{key_suffix}", disabled=finding_id in reports):
        with working_message("Trwa generowanie i zapisywanie raportu…"):
            with api_client.ReportsApi(os.getenv("API_URL", "http://127.0.0.1:8000")) as api:
                report = api.generate_report(finding.analysis_id, finding_id=finding_id)
            reports[finding_id] = str(report.report_id)
    if finding_id in reports:
        st.success("Raport zapisano w historii.")
        st.button("Otwórz raport", key=f"open_finding_report{key_suffix}", on_click=navigate,
                  args=("report", reports[finding_id], "findings" if inline else "finding"),
                  kwargs={"finding_id": finding_id, "analysis_id": analysis_filter})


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
        _render_finding_details(finding, analysis)
    except ReportsApiError as error:
        st.error(str(error))
