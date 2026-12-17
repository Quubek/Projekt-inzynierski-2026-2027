"""Wybór źródeł, potwierdzenie zakresu i przejście do zapisanego raportu."""

import hashlib
import json
import os

import streamlit as st

from log_analyzer.dashboard import api_client
from log_analyzer.dashboard.api_client import ReportsApiError
from log_analyzer.dashboard.feedback import working_message
from log_analyzer.dashboard.navigation import navigate
from log_analyzer.dashboard.presentation import event_time
from log_analyzer.detection.catalog import finding_title
from log_analyzer.reporting.selection import selected_events


KINDS = {"groups": "Grupy zdarzeń", "findings": "Wskazania reguł i modeli", "events": "Pojedyncze logi"}
SOURCES = {"rules": "Reguły", "ml": "Model ML", "both": "Reguły + model"}


def prepare_report(analysis_id, kind, selected, back="analysis", finding_id=None, *, analysis_scope=False):
    st.session_state["report_draft"] = {
        "analysis_id": analysis_id, "kind": kind, "selected": list(selected),
        "back": back, "finding_id": finding_id, "analysis_scope": analysis_scope,
        "back_analysis_id": st.query_params.get("analysis_id") if back == "findings" else analysis_id,
    }
    navigate("report_preview", analysis_id=analysis_id)


def selection_fingerprint(draft):
    return hashlib.sha256(json.dumps(
        [draft["analysis_id"], draft["kind"], sorted(draft["selected"])],
    ).encode()).hexdigest()


def render_report_selection(result):
    with st.container(border=True):
        st.subheader("Przygotuj raport")
        st.caption("Wybierz dane, sprawdź ich zakres i dopiero potem uruchom Ollamę.")
        choices = [kind for kind in KINDS if kind == "events" or getattr(result, kind)]
        mode_key = f"report_kind_{result.analysis_id}"
        saved_mode = f"saved_{mode_key}"
        if mode_key not in st.session_state:
            st.session_state[mode_key] = st.session_state.get(saved_mode, choices[0])
        kind = st.radio("Źródło raportu", choices, format_func=KINDS.get, horizontal=True, key=mode_key)
        st.session_state[saved_mode] = kind
        if kind == "groups":
            options = {item.group_id: f"{item.group_id} — zdarzenia: {len(item.event_ids)}" for item in result.groups}
        elif kind == "findings":
            options = {item.finding_id: f"{finding_title(item)} · {SOURCES[item.source]} · wpisy: {len(item.event_ids)} · {item.finding_id[:8]}"
                       for item in result.findings}
        else:
            options = {item.event_id: f"Wpis {item.source_line or item.event_id} · {item.raw[:130]}" for item in result.events}
        key = f"report_{kind}_{result.analysis_id}"
        saved = f"saved_{key}"
        if key not in st.session_state:
            st.session_state[key] = [item for item in st.session_state.get(saved, []) if item in options]
        selected = st.multiselect("Dane do opisania", list(options), key=key, format_func=options.get,
                                  placeholder="Wybierz jedną lub kilka pozycji")
        st.session_state[saved] = selected.copy()
        st.button("Wyczyść wybór", key="clear_report_selection", disabled=not selected,
                  on_click=lambda: st.session_state.update({key: [], saved: []}))
        events = selected_events(result, kind, selected) if selected else []
        st.caption(f"Wybrano pozycji: {len(selected)} · Unikalne zdarzenia: {len(events)}")
        st.caption("Ten sam log trafi do raportu tylko raz. Wspólny wybór nie potwierdza jednego incydentu.")
        if kind != "findings":
            st.caption("Wybór ręczny nie przekazuje wskazań detekcji i nie oznacza wykrycia anomalii.")
        st.button("Przygotuj raport", key="prepare_analysis_report", type="primary", disabled=not selected,
                  on_click=prepare_report, args=(result.analysis_id, kind, selected))


def render_report_preview():
    st.title("Podgląd zakresu raportu")
    draft = st.session_state.get("report_draft")
    if not draft or draft["analysis_id"] != st.query_params.get("analysis_id"):
        st.info("Wybierz dane do raportu w wynikach analizy.")
        st.button("Wróć do wyników analizy", on_click=navigate, args=("analysis",),
                  kwargs={"analysis_id": st.query_params.get("analysis_id")})
        return
    st.button("Wróć do wyboru", key="back_to_report_selection", on_click=navigate,
              args=(draft["back"],), kwargs={"analysis_id": draft.get("back_analysis_id", draft["analysis_id"]), "finding_id": draft["finding_id"]})
    try:
        with api_client.ReportsApi(os.getenv("API_URL", "http://127.0.0.1:8000")) as api:
            result = api.analysis(draft["analysis_id"])
        events = selected_events(result, draft["kind"], draft["selected"])
    except (ReportsApiError, ValueError) as error:
        st.error(str(error))
        st.button("Odśwież podgląd", key="retry_preview")
        return
    st.subheader("Zakres przekazywany do generatora")
    st.write(f"Źródło wyboru: {KINDS[draft['kind']]}")
    st.caption(f"Wybrano pozycji: {len(draft['selected'])} · Unikalne zdarzenia: {len(events)}")
    hosts = sorted({event.host for event in events if event.host})
    st.text("Hosty źródłowe: " + (", ".join(hosts) if hosts else "Nie ustalono"))
    missing_hosts = sum(not event.host for event in events)
    if missing_hosts:
        st.caption(f"Bez hosta wyodrębnionego do metadanych: {missing_hosts} z {len(events)} wpisów.")
    if all(event.timestamp for event in events):
        times = [event.timestamp for event in events]
        st.text(f"Zakres czasu UTC: {min(times)} — {max(times)}")
    else:
        local_times = [event.timestamp_local for event in events if event.timestamp_local]
        if len(local_times) == len(events) and all(event.timezone_source == "unknown" for event in events):
            st.text(f"Zakres czasu źródłowego bez strefy: {min(local_times)} — {max(local_times)}")
        else:
            st.caption("Nie ustalono wspólnego zakresu UTC dla wszystkich wpisów. Dostępne czasy pokazano przy logach.")
    with st.expander("Wybrane pozycje", expanded=True):
        if draft["kind"] == "findings":
            selected_ids = set(draft["selected"])
            for item in result.findings:
                if item.finding_id in selected_ids:
                    st.text(f"{finding_title(item)} · źródło: {SOURCES[item.source]}")
                    st.text(item.reason)
        else:
            st.text("\n".join(draft["selected"]))
    if draft["kind"] != "findings":
        st.info("Dane wybrano ręcznie. Do raportu nie przekazujemy wskazań reguł ani modeli.")
    st.caption("Wybór kilku pozycji nie potwierdza ich związku ani jednego incydentu.")
    with st.expander(f"Oryginalne logi ({len(events)})"):
        page_count = (len(events) + 49) // 50
        page = st.number_input("Strona podglądu (50 wpisów)", min_value=1, max_value=page_count,
                               step=1, key="report_preview_page_" + selection_fingerprint(draft))
        start = (page - 1) * 50
        for event in events[start:start + 50]:
            st.caption(f"Wpis {event.source_line or event.event_id} · {event_time(event)} · {event.host or 'Host nieustalony'}")
            st.code(event.raw, language="text", wrap_lines=True)
        st.caption(f"Wpisy {start + 1}–{min(start + 50, len(events))} z {len(events)}. Raport obejmie cały wybór.")
    # Podgląd źródeł nie wywołuje modelu. Duże wybory korzystają z jawnej agregacji.
    if len(events) > 20:
        st.info("Dla dużego wyboru LLM otrzyma agregaty i ograniczoną liczbę przykładów. Pełne źródła zostaną zapisane w raporcie.")
    cache = st.session_state.setdefault("selection_reports", {})
    fingerprint = selection_fingerprint(draft)
    if fingerprint in cache:
        st.success("Raport dla tego wyboru jest już zapisany w historii.")
        st.button("Otwórz zapisany raport", key="open_prepared_report", type="primary",
                  on_click=navigate, args=("report", cache[fingerprint], draft["back"]),
                  kwargs={"analysis_id": draft.get("back_analysis_id", result.analysis_id), "finding_id": draft["finding_id"]})
        return
    st.caption("Po kliknięciu raport zostanie wygenerowany, zwalidowany i zapisany w SQLite. Może to potrwać do dwóch minut.")
    error_key = "report_error_" + fingerprint
    error = st.session_state.pop(error_key, None)
    if error:
        st.error(error)
        st.caption("Wybór zachowano. Po usunięciu problemu kliknij ponownie „Generuj raport”.")
    action = st.empty()
    if action.button("Generuj raport", key="confirm_generate_report", type="primary"):
        action.button("Trwa generowanie raportu…", disabled=True, key="report_generation_in_progress")
        try:
            payload = {"groups": "group_ids", "findings": "finding_ids", "events": "event_ids"}
            with working_message("Trwa generowanie, walidacja i zapisywanie raportu…"):
                with api_client.ReportsApi(os.getenv("API_URL", "http://127.0.0.1:8000")) as api:
                    report = api.generate_report(result.analysis_id, **{payload[draft["kind"]]: draft["selected"]})
            cache[fingerprint] = str(report.report_id)
            if draft["kind"] == "findings" and len(draft["selected"]) == 1:
                st.session_state.setdefault("finding_reports", {})[draft["selected"][0]] = str(report.report_id)
            if draft.get("analysis_scope"):
                st.session_state.setdefault("analysis_reports", {})[result.analysis_id] = str(report.report_id)
        except ReportsApiError as error:
            st.session_state[error_key] = str(error)
            st.rerun()
        else:
            navigate("report", str(report.report_id), draft["back"], analysis_id=draft.get("back_analysis_id", result.analysis_id),
                     finding_id=draft["finding_id"])
            st.rerun()
