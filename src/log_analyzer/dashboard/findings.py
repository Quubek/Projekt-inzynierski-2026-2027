"""Lista sygnałów do sprawdzenia. Bez statusów ręcznego zamykania spraw."""

import json
import hashlib
import os
from uuid import UUID

import streamlit as st

from log_analyzer.dashboard import api_client
from log_analyzer.dashboard.api_client import ReportsApiError
from log_analyzer.dashboard.navigation import navigate
from log_analyzer.dashboard.presentation import EVENT_TYPES, PRIORITIES, FINDING_SOURCE_FILTERS, event_time, ml_score_text
from log_analyzer.dashboard.pagination import page_controls
from log_analyzer.dashboard.analysis_filter import render_analysis_filter
from log_analyzer.dashboard.presentation import analysis_label, compact_ids, priority_table, priority_text, render_priority, report_host
from log_analyzer.reporting.metadata import event_group_index, finding_groups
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
            render_analysis_filter(api, analysis_id)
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
        table_rows = []
        for item in history.findings:
            origin = history.origins.get(item.finding_id)
            table_rows.append({
            "Priorytet wstępny": priority_text(item.priority),
            "Analiza": analysis_label(origin.analysis if origin else None, item.analysis_id),
            "Grupa": compact_ids(origin.group_ids if origin else finding_groups(item, {})),
            "Nr wpisów w analizie": _source_line_text(item.source_lines),
            "Wskazanie": finding_title(item),
            "Węzeł": item.node or "Nie ustalono", "Zdarzenia": len(item.event_ids),
            "Reguły": ", ".join(rule.name for rule in finding_rules(item)), "Źródło": {"rules": "Reguły", "ml": "Model ML", "both": "Reguły + model"}[item.source],
            "Ocena ML": _finding_score(item),
            })
        row_ids = hashlib.sha256("|".join(item.finding_id for item in history.findings).encode()).hexdigest()[:12]
        table = st.dataframe(priority_table(table_rows, "Priorytet wstępny"), hide_index=True, width="stretch", on_select="rerun", selection_mode="single-row",
            column_config={
                "Priorytet wstępny": st.column_config.TextColumn(width="medium", help="Priorytet wskazania służący ustaleniu kolejności sprawdzania; ocena wstępna."),
                "Analiza": st.column_config.TextColumn(width="medium", help="Data utworzenia analizy UTC, format i skrócone ID. Pełne pochodzenie znajduje się po zaznaczeniu wiersza."),
                "Grupa": st.column_config.TextColumn(width="medium"),
                "Nr wpisów w analizie": st.column_config.TextColumn(help="Numery wpisów w danej paczce. Nie są globalnymi numerami ani numerami linii pliku z pustymi wierszami."),
                "Wskazanie": st.column_config.TextColumn(width="large"),
            },
            key=f"findings_table_{page}_{size}_{fingerprint}_{row_ids}")
        rows = table.selection.rows
        selected = history.findings[rows[0]].finding_id if rows and rows[0] < len(history.findings) else None
        if selected:
            item = history.findings[rows[0]]
            st.text("Analiza źródłowa: " + item.analysis_id)
            origin = history.origins.get(item.finding_id)
            st.caption(analysis_label(origin.analysis if origin else None, item.analysis_id))
            st.text("Grupy: " + compact_ids(origin.group_ids if origin else finding_groups(item, {}), 10))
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
        render_priority(finding.priority)
        st.text("Analiza źródłowa: " + finding.analysis_id)
        group_ids = finding_groups(finding, event_group_index(analysis.groups))
        st.text("Grupy źródłowe: " + compact_ids(group_ids, 10))
        if len(group_ids) > 10:
            with st.expander(f"Wszystkie grupy źródłowe ({len(group_ids)})"):
                st.text("\n".join(group_ids))
        st.text("Nr wpisów w analizie: " + _source_line_text(finding.source_lines))
        st.caption("Numer wpisu jest lokalny dla wskazanej analizy. To numeracja wpisów po pominięciu pustych wierszy.")
        st.button("Otwórz analizę źródłową", key="finding_source_analysis", on_click=navigate,
                  args=("analysis",), kwargs={"analysis_id": finding.analysis_id})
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
        render_related_reports(finding)
    except ReportsApiError as error:
        st.error(str(error))


def render_related_reports(finding):
    st.markdown("### Powiązane raporty")
    st.caption("Raporty, które zawierają to wskazanie. Wspólne logi bez dołączonego wskazania nie tworzą tego powiązania.")
    try:
        with api_client.ReportsApi(os.getenv("API_URL", "http://127.0.0.1:8000")) as api:
            overview = api.history(limit=1, finding_id=finding.finding_id)
            if not overview.total:
                st.info("Nie utworzono raportu dla tego wskazania.")
                return
            offset, size, page = page_controls(overview.total, "related_reports_" + finding.finding_id)
            history = api.history(limit=size, offset=offset, finding_id=finding.finding_id)
        rows = [{"Utworzono (UTC)": item.created_at.isoformat(), "Host": report_host(item),
                 "Priorytet wskazań": priority_text(item.highest_priority), "ID raportu": str(item.report_id)} for item in history.reports]
        row_ids = hashlib.sha256("|".join(str(item.report_id) for item in history.reports).encode()).hexdigest()[:12]
        table = st.dataframe(priority_table(rows, "Priorytet wskazań"), hide_index=True, width="stretch",
                             on_select="rerun", selection_mode="single-row", key=f"related_reports_table_{finding.finding_id}_{page}_{size}_{row_ids}")
        selected = table.selection.rows
        report_id = str(history.reports[selected[0]].report_id) if selected and selected[0] < len(history.reports) else None
        st.button("Otwórz powiązany raport", key="open_related_report", disabled=report_id is None,
                  on_click=navigate, args=("report", report_id, "finding"),
                  kwargs={"finding_id": finding.finding_id, "analysis_id": finding.analysis_id})
    except ReportsApiError as error:
        st.error("Nie można odczytać powiązanych raportów. " + str(error))
