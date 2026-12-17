"""Analiza regułami i modelem oraz wybór źródeł do raportu."""

import os
import hashlib
import json
from collections import Counter
from datetime import datetime
from uuid import UUID

import streamlit as st
from pydantic import ValidationError

from log_analyzer.contracts import (
    MAX_LOG_LINES, AnalysisResponse, AnalyzeRequest, ModelDetectionRequest, ModelPredictionRequest,
)
from log_analyzer.dashboard.file_import import render_file_import
from log_analyzer.dashboard.models import _trace_rows
from log_analyzer.dashboard.model_picker import render_model_picker
from log_analyzer.detection.model_choices import choice_metadata, preferred_model
from log_analyzer.dashboard import api_client
from log_analyzer.dashboard.api_client import ReportsApiError
from log_analyzer.dashboard.navigation import navigate
from log_analyzer.dashboard.report_flow import render_report_selection
from log_analyzer.dashboard.presentation import EVENT_TYPES, PRIORITIES, FINDING_SOURCE_FILTERS, event_time, ml_group_text, finding_source_matches, priority_table, priority_text
from log_analyzer.dashboard.pagination import page_controls
from log_analyzer.dashboard.feedback import working_message
from log_analyzer.detection.rule_metadata import category_label
from log_analyzer.parsing.addresses import addresses_for_event, all_addresses


MAX_INPUT_BYTES = 2 * 1024 * 1024


def results_url(analysis_id: str) -> str:
    """Adres wspólnej strony wyników; otwierany w przeglądarce, więc używa publicznego adresu API."""
    return os.getenv("API_PUBLIC_URL", "http://localhost:8000").rstrip("/") + "/results/" + analysis_id


def prepare_request(text: str, log_format: str, **options) -> AnalyzeRequest:
    if len(text.encode("utf-8")) > MAX_INPUT_BYTES:
        raise ValueError("Wklejony tekst może mieć maksymalnie 2 MB. Większe dane prześlij jako plik (do 2 GB).")
    lines = [line for line in text.lstrip("\ufeff").splitlines() if line.strip()]
    if not lines:
        raise ValueError("Wklej logi lub wybierz plik zawierający zdarzenia.")
    if len(lines) > MAX_LOG_LINES:
        raise ValueError(f"Jedna paczka może zawierać maksymalnie {MAX_LOG_LINES} niepustych wpisów.")
    if any(len(line.strip()) > 10000 for line in lines):
        raise ValueError("Pojedynczy wpis może mieć maksymalnie 10 000 znaków.")
    try:
        return AnalyzeRequest.model_validate({"logs": lines, "log_format": log_format, **options})
    except ValidationError as error:
        raise ValueError("Sprawdź format logów (SSH/HDFS), strefę czasową i rok źródła.") from error


def render_analysis_result(result: AnalysisResponse) -> None:
    st.divider()
    st.subheader("Wynik przetwarzania")
    st.link_button("Otwórz wyniki w nowej karcie", results_url(result.analysis_id), type="primary",
                   help="Tabele wykryć, grup i wpisów oraz pobieranie JSON i CSV.")
    levels = Counter(event.log_level for event in result.events)
    st.caption(
        f"W całej analizie: zdarzenia: {len(result.events)} · WARN: {levels['WARN']} · Komponenty: "
        f"{len({event.component for event in result.events})} · Grupy: {len(result.groups)} · Wykrycia: {len(result.findings)}"
    )
    detection_text = {
        "not_configured": "Predykcja ML nie została wykonana.",
        "not_run": "Modelu nie uruchomiono: wpisy wskazały reguły.",
        "completed": "Ocena ML zakończona.",
        "partial": "Ocena ML objęła tylko część danych. Szczegóły znajdują się w uwagach do wyniku.",
    }[result.detection_status]
    st.info(
        "Przetwarzanie zakończono. " + detection_text + " "
        + ("Reguły zostały sprawdzone. " if result.rules_status == "completed" else "Reguły nie dotyczą tego formatu. ")
        + "Wynik nie rozstrzyga, czy doszło do awarii lub ataku."
    )
    st.caption(f"ID analizy: {result.analysis_id} · Strefa źródła: {result.source_timezone or 'nie określono'}")
    if result.selected_model_id:
        st.caption(f"Wybrany model: {result.selected_model_title or result.selected_model_id} ({result.selected_model_id})")
    if any(group.model_version and group.model_version.endswith("_outlier")
           and group.ml_score_type and group.ml_score_type != "outlier_score" for group in result.groups):
        st.warning("Ta starsza analiza może zawierać błędnie zinterpretowane wyniki Isolation Forest. Przeprowadź analizę ponownie.")
    if result.detection_status != "completed" and result.warnings:
        st.warning("Wynik ML może być niepełny lub niedostępny. Sprawdź uwagi do wyniku poniżej.")
    if result.unscored_items:
        st.subheader(f"Elementy nieocenione przez model ({len(result.unscored_items)})")
        st.warning(
            "Tych elementów nie sklasyfikowano jako normalnych ani anomalnych. "
            "Ocena grupy może dotyczyć tylko części jej wpisów. Reguły są sprawdzane osobno."
        )
        st.dataframe([{
            "Element": item.item_id,
            "Zakres": {"line": "Wpis", "group": "Grupa", "group_input": "Wpis w grupie"}[item.scope],
            "Numery wpisów": ", ".join(map(str, item.source_lines[:30]))
            + (f" … (+{len(item.source_lines) - 30})" if len(item.source_lines) > 30 else ""),
            "Powód": item.reason,
        } for item in result.unscored_items], hide_index=True, width="stretch")
        st.caption(
            "Numery odnoszą się do wpisów wejściowych. Jeden wpis może występować także jako część grupy; "
            "pełne listy numerów są w sekcji „Pełna odpowiedź analizy”."
        )
    if result.findings:
        st.button("Przejdź do wykryć tej analizy", key="analysis_findings", on_click=navigate,
                  args=("findings",), kwargs={"analysis_id": result.analysis_id})
    events, groups, findings = st.tabs(["Zdarzenia", "Grupy zdarzeń", "Wskazania reguł i modeli"])
    with events:
        filtered = filter_events(result)
        start, size, page = page_controls(len(filtered), f"events_{result.analysis_id}",
                                          st.session_state.get(f"saved_event_filters_{result.analysis_id}", {}))
        visible = filtered[start:start + size]
        if not filtered:
            st.info("Brak wyników dla wybranych filtrów.")
        st.caption("Zaznacz wiersz, aby zobaczyć oryginalny log i parametry. Stronicowanie dotyczy tylko podglądu.")
        table = st.dataframe([{
            "Nr wpisu": event.source_line,
            "Czas": event_time(event), "Poziom logu": event.log_level or "Nie podano",
            "Komponent": event.component,
            "Operacja": EVENT_TYPES.get(event.event_type, event.event_type),
            "Źródło oceny": {"rules": "Reguły", "model": "Model ML", "unscored": "Nie oceniono"}.get(event.decision_source, "Nie zapisano"),
            "Model": event.decision_model_id or "—",
            **event_address_columns(event),
        } for event in visible], hide_index=True, width="stretch", on_select="rerun", selection_mode="single-row",
            key=f"analysis_events_{result.analysis_id}_{page}_{size}_{hashlib.sha256('|'.join(e.event_id for e in filtered).encode()).hexdigest()[:12]}")
        if table.selection.rows and table.selection.rows[0] < len(visible):
            render_event_details(visible[table.selection.rows[0]])
        st.caption("Czasy z jawną strefą przeliczono na UTC. Pozostałe pozostają czasami źródłowymi.")
    with groups:
        start, size, _ = page_controls(len(result.groups), f"groups_{result.analysis_id}")
        if result.groups:
            by_id = {event.event_id: event for event in result.events}
            st.dataframe([{
                "Grupa": group.group_id, "Liczba zdarzeń": len(group.event_ids),
                "Pierwszy dostępny czas": group_time_bounds([by_id[eid] for eid in group.event_ids])[0],
                "Ostatni dostępny czas": group_time_bounds([by_id[eid] for eid in group.event_ids])[1],
                "Ocena ML": ml_group_text(group),
                "Priorytet ML (wstępny)": PRIORITIES.get(group.ml_priority, "—"),
                "Typ score": group.ml_score_type or "—",
                "Model": group.model_version or "—",
            } for group in result.groups[start:start + size]], hide_index=True, width="stretch")
        else:
            st.caption("Dla tych wpisów nie utworzono grup zdarzeń.")
    with findings:
        source_key = f"analysis_finding_source_{result.analysis_id}"
        if source_key not in st.session_state:
            st.session_state[source_key] = st.session_state.get("saved_" + source_key, "all")
        source = st.selectbox("Źródło wskazania", list(FINDING_SOURCE_FILTERS), key=source_key,
                              format_func=FINDING_SOURCE_FILTERS.get)
        st.session_state["saved_" + source_key] = source
        st.caption("Filtr dotyczy wskazań. Tabele zdarzeń i grup zachowują własny zakres. Reguły + model należą do obu filtrów.")
        st.button("Wyczyść filtr wskazań", key=f"clear_{source_key}",
                  on_click=lambda: st.session_state.update({source_key: "all", "saved_" + source_key: "all"}))
        matching = [item for item in result.findings if finding_source_matches(item, source)]
        start, size, _ = page_controls(len(matching), f"analysis_findings_{result.analysis_id}", source)
        if matching:
            from log_analyzer.detection.catalog import finding_title
            st.dataframe(priority_table([{"Priorytet wstępny": priority_text(item.priority), "Wskazanie": finding_title(item), "Źródło": {"rules": "Reguły", "ml": "Model ML", "both": "Reguły + model"}[item.source],
                           "Kategoria": category_label(item), "Zdarzenia": len(item.event_ids), "Uzasadnienie": item.reason} for item in matching[start:start + size]],
                         "Priorytet wstępny"),
                         hide_index=True, width="stretch")
        else:
            st.info("Brak wyników dla wybranych filtrów.")
    render_report_selection(result)
    with st.expander("Uwagi do wyniku"):
        if not result.warnings:
            st.caption("Brak dodatkowych uwag do tej analizy.")
        for warning in result.warnings:
            st.text(warning)
    with st.expander("Diagnostyka techniczna"):
        for diagnostic in result.diagnostics:
            st.text(diagnostic)
    with st.expander("Pełna odpowiedź analizy"):
        st.json(result.model_dump(mode="json"))
    st.caption("Analiza jest zapisana przez API. Historia raportów zawiera wygenerowane raporty.")


def filter_events(result):
    prefix = result.analysis_id
    defaults = event_filter_defaults(prefix)
    saved_key = f"saved_event_filters_{prefix}"
    for key, default in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = st.session_state.get(saved_key, {}).get(key, default)
    addresses = {event.event_id: addresses_for_event(event) for event in result.events}
    with st.expander("Filtry zdarzeń"):
        level_col, component_col, search_col = st.columns([1, 2, 2])
        level = level_col.selectbox("Poziom logu", ["Wszystkie", *sorted({e.log_level for e in result.events if e.log_level})], key=f"level_{prefix}")
        component = component_col.selectbox("Komponent", ["Wszystkie", *sorted({e.component for e in result.events})], key=f"component_{prefix}")
        query = search_col.text_input("IP, BlockID lub fragment komunikatu", key=f"search_{prefix}").strip().casefold()
        source_col, destination_col, any_col = st.columns(3)
        source = address_filter(source_col, "IP źródłowe", addresses, "source_ip", f"source_ip_{prefix}")
        destination = address_filter(destination_col, "IP docelowe", addresses, "destination_ip", f"destination_ip_{prefix}")
        any_ip = address_filter(any_col, "IP w dowolnej roli", addresses, None, f"any_ip_{prefix}")
        st.caption("Źródło i cel dotyczą opisanej transmisji. Adresat polecenia i węzeł są osobnymi rolami. Filtry łączą się ze sobą.")
        start_col, end_col = st.columns(2)
        start = start_col.date_input("Data źródłowa od", value=None, key=f"event_from_{prefix}")
        end = end_col.date_input("Data źródłowa do", value=None, key=f"event_to_{prefix}")
        st.caption("Filtr dat dotyczy lokalnej daty źródłowej, jeżeli jest dostępna.")
        st.button("Wyczyść filtry zdarzeń", key=f"clear_event_filters_{prefix}",
                  on_click=lambda: st.session_state.update({**defaults, saved_key: defaults.copy()}))
    st.session_state[saved_key] = {key: st.session_state[key] for key in defaults}
    if start and end and start > end:
        st.warning("Data początkowa nie może być późniejsza od końcowej.")
        return []
    filtered = []
    for event in result.events:
        ips = addresses[event.event_id]
        if not address_matches(ips, source, "source_ip") or not address_matches(ips, destination, "destination_ip"):
            continue
        if not address_matches(ips, any_ip):
            continue
        if level != "Wszystkie" and event.log_level != level:
            continue
        if component != "Wszystkie" and event.component != component:
            continue
        if query and query not in event.raw.casefold():
            continue
        local_date = datetime.fromisoformat(event.timestamp_local).date() if event.timestamp_local else None
        if (start or end) and local_date is None:
            continue
        if (start and local_date < start) or (end and local_date > end):
            continue
        filtered.append(event)
    return filtered


def event_filter_defaults(prefix):
    return {f"level_{prefix}": "Wszystkie", f"component_{prefix}": "Wszystkie", f"search_{prefix}": "",
            f"source_ip_{prefix}": "all", f"destination_ip_{prefix}": "all", f"any_ip_{prefix}": "all",
            f"event_from_{prefix}": None, f"event_to_{prefix}": None}


def address_filter(column, label, addresses, role, key):
    values = sorted({ip for item in addresses.values() for ip in address_values(item, role)})
    choices = ["all", "unknown", *values]
    return column.selectbox(label, choices, key=key, format_func=lambda value:
                            "Wszystkie" if value == "all" else
                            ("Nie ustalono" if role else "Brak adresów IP") if value == "unknown" else value)


def address_matches(addresses, selected, role=None):
    values = address_values(addresses, role)
    return selected == "all" or (not values if selected == "unknown" else selected in values)


def address_values(addresses, role=None):
    if role:
        return [addresses[role]] if addresses[role] else []
    return all_addresses(addresses)


def event_address_columns(event):
    addresses = addresses_for_event(event)
    endpoints = {addresses["source_ip"], addresses["destination_ip"]}
    remaining = [ip for ip in all_addresses(addresses) if ip not in endpoints]
    return {"IP źródłowe": addresses["source_ip"] or "Nie ustalono",
            "IP docelowe": addresses["destination_ip"] or "Nie ustalono",
            "Pozostałe IP": ", ".join(remaining) or "Nie ustalono"}


def group_time_bounds(events):
    if all(event.timestamp for event in events):
        times = [event.timestamp for event in events]
    elif all(event.timestamp_local and event.timezone_source == "unknown" for event in events):
        times = [event.timestamp_local for event in events]
    else:
        return "Nie ustalono wspólnego czasu", "Nie ustalono wspólnego czasu"
    return min(times), max(times)


def render_event_details(event):
    st.subheader(f"Szczegóły wpisu {event.source_line or event.event_id}")
    st.code(event.raw, language="text", wrap_lines=True)
    st.text(f"Host źródłowy: {event.host or 'Nie ustalono'}")
    addresses = addresses_for_event(event)
    for role, label in (("source_ip", "IP źródłowe"), ("destination_ip", "IP docelowe"),
                        ("node_ip", "IP węzła"), ("target_ip", "Adresat polecenia")):
        st.text(f"{label}: {addresses[role] or 'Nie ustalono'}")
    st.text("Pozostałe adresy o nieustalonej roli: " + (", ".join(addresses["other_ips"]) or "Nie ustalono"))
    st.text("Pochodzenie strefy: " + {"log": "z logu", "configuration": "z ustawień źródła", "unknown": "nie ustalono"}[event.timezone_source])
    st.json(event.parameters)
    if event.block_ids:
        with st.expander(f"Powiązane bloki ({len(event.block_ids)})"):
            st.code("\n".join(event.block_ids), language="text")
    with st.expander("Szablon i identyfikator zdarzenia"):
        st.code(event.template, language="text", wrap_lines=True)
        st.text(event.event_id)


def load_imported_analysis() -> None:
    analysis_id = st.query_params.get("analysis_id")
    if not analysis_id or st.session_state.get("loaded_import_id") == analysis_id:
        return
    st.session_state.pop("analysis_result", None)
    try:
        canonical_id = str(UUID(analysis_id))
    except ValueError:
        st.error("Niepoprawny identyfikator zaimportowanej analizy.")
        return
    try:
        with api_client.ReportsApi(os.getenv("API_URL", "http://127.0.0.1:8000")) as api:
            result = api.analysis(canonical_id)
        st.session_state["analysis_result"] = result.model_dump(mode="json")
        st.session_state.pop("analysis_result_fingerprint", None)
        st.session_state["loaded_import_id"] = analysis_id
    except ReportsApiError as error:
        st.error(str(error))


def render_saved_analysis() -> None:
    """Zapisana analiza pozostaje czytelna także wtedy, gdy formularz nowej analizy jest niedostępny."""
    if "analysis_result" not in st.session_state:
        return
    try:
        result = AnalysisResponse.model_validate(st.session_state["analysis_result"])
    except ValidationError:
        st.session_state.pop("analysis_result", None)
        st.info("Poprzedni wynik ma inny format danych. Prześlij logi ponownie.")
    else:
        render_analysis_result(result)


def _select_input_mode(mode: str) -> None:
    st.session_state["analysis_input_mode"] = mode


def render_analysis() -> None:
    st.caption("ANALIZATOR LOGÓW / ANALIZA")
    st.title("Analiza logów")
    st.caption("Priorytety ML są orientacyjne i nie określają skutków incydentu. Score modeli nie musi być skalibrowany; Isolation Forest i LinearSVC nie zwracają prawdopodobieństwa.")
    load_imported_analysis()
    if st.query_params.get("analysis_id"):
        st.button("Przeprowadź nową analizę", key="new_analysis", on_click=start_new_analysis)
        render_saved_analysis()
        return
    mode = st.session_state.get("analysis_input_mode")
    if mode not in ("text", "file"):
        mode = None
    text_col, file_col = st.columns(2)
    text_col.button(
        "Analiza z tekstu", key="mode_text", width="stretch",
        type="primary" if mode == "text" else "secondary",
        on_click=_select_input_mode, args=("text",),
    )
    file_col.button(
        "Analiza z pliku", key="mode_file", width="stretch",
        type="primary" if mode == "file" else "secondary",
        on_click=_select_input_mode, args=("file",),
    )
    if mode is None:
        render_saved_analysis()
        return
    if mode == "file":
        upload_url = os.getenv("API_PUBLIC_URL", "http://localhost:8000").rstrip("/") + "/import"
        render_file_import(upload_url)
        return
    api_url = os.getenv("API_URL", "http://127.0.0.1:8000")
    try:
        with api_client.ReportsApi(api_url) as api:
            available_models = [item.model_dump() for item in api.models().models if item.available]
    except ReportsApiError as error:
        st.error(str(error))
        render_saved_analysis()
        return
    if not available_models:
        st.warning("API nie znalazło dostępnych modeli.")
    model_by_id = {item["model_id"]: item for item in available_models}
    model_id, selected_model, source_id, input_format = render_model_picker(available_models)
    if "analysis_text" not in st.session_state:
        st.session_state["analysis_text"] = st.session_state.get("saved_analysis_text", "")
    is_trace = bool(selected_model and selected_model["input_type"] == "trace_features")
    with st.form("analysis_form"):
        trace_upload = None
        if is_trace:
            trace_upload = st.file_uploader("CSV TraceBench", type=["csv"], key="analysis_trace_csv")
        zone = st.text_input("Strefa czasowa źródła — opcjonalnie", placeholder="Europe/Warsaw lub UTC", key="source_timezone").strip()
        year_text = st.text_input("Rok źródła — tylko dla wpisów SSH bez roku", placeholder="np. 2026", max_chars=4, key="source_year").strip()
        scope = st.selectbox("Kompletność danych", ["unknown", "sample", "complete"],
                             format_func=lambda value: {"unknown": "Nie ustalono", "sample": "Próbka danych", "complete": "Deklaruję pełny zapis"}[value], key="source_scope")
        st.caption("Nie wpisuj strefy laptopa, jeśli nie znasz strefy zapisanej w źródle. Strefa jawna w logu ma pierwszeństwo.")
        text = ""
        if not is_trace:
            text = st.text_area(
                "Logi — jeden wpis w wierszu", height=220, key="analysis_text",
                max_chars=MAX_INPUT_BYTES, placeholder="Wklej logi zgodne z wybranym źródłem i formatem wejścia.",
            )
            st.caption("Wklejanie: do 2 MB tekstu. Większe dane prześlij jako plik (do 2 GB).")
            st.caption(f"Puste wiersze są pomijane. Maksymalnie {MAX_LOG_LINES} wpisów w jednej paczce.")
        else:
            st.caption("TraceBench wymaga CSV z kolumną TaskID i licznikami zdarzeń; do 10 MB i 100 wierszy danych.")
        submitted = st.form_submit_button("Przygotuj analizę regułami i modelem", key="submit_analysis", type="primary")

    if not is_trace:
        st.session_state["saved_analysis_text"] = text
    pending_fingerprint = hashlib.sha256(json.dumps(
        [text, source_id, input_format, model_id, zone, year_text, scope,
         hashlib.sha256(trace_upload.getvalue()).hexdigest() if trace_upload else None], ensure_ascii=False,
    ).encode()).hexdigest()
    pending_analysis = st.session_state.get("pending_analysis")
    if pending_analysis and (pending_analysis.get("kind") == "mixed"
                             or pending_analysis.get("fingerprint") != pending_fingerprint):
        st.session_state.pop("pending_analysis", None)
        pending_analysis = None
    if submitted:
        # Błąd nowej próby nie może pozostawić na ekranie wyniku wcześniejszej paczki.
        st.session_state.pop("analysis_result", None)
        st.session_state.pop("analysis_result_fingerprint", None)
        st.session_state.pop("loaded_import_id", None)
        st.query_params.pop("analysis_id", None)
        try:
            if year_text and not year_text.isdecimal():
                raise ValueError("Rok źródła musi być liczbą, np. 2026.")
            if len(text.encode("utf-8")) > MAX_INPUT_BYTES:
                raise ValueError("Wklejony tekst może mieć maksymalnie 2 MB.")
            logs = [line for line in text.lstrip("\ufeff").splitlines() if line.strip()]
            if len(logs) > MAX_LOG_LINES:
                raise ValueError(f"Jedna paczka może zawierać maksymalnie {MAX_LOG_LINES} wpisów.")
            if any(len(line.strip()) > 10_000 for line in logs):
                raise ValueError("Pojedynczy wpis może mieć maksymalnie 10 000 znaków.")
            selected_model = model_by_id.get(model_id)
            has_trace_csv = trace_upload is not None and trace_upload.size > 0
            if has_trace_csv and text.strip():
                raise ValueError("Wybierz jedno wejście: wklejone logi albo CSV TraceBench. Usuń drugie źródło danych.")
            if ((selected_model and selected_model["input_type"] == "trace_features")
                    or (model_id == "auto" and has_trace_csv)):
                if trace_upload is None:
                    raise ValueError("Wybrany model TraceBench wymaga pliku CSV z cechami.")
                feature_names, feature_rows, item_ids = _trace_rows(trace_upload)
                trace_models = [model for model in available_models if model["input_type"] == "trace_features"]
                model = preferred_model(trace_models) if trace_models else None
                if model_id != "auto":
                    model = model_by_id[model_id]
                if model is None:
                    raise ValueError("Brak dostępnego modelu TraceBench.")
                model_id = model["model_id"]
                model_title = model["title"]
                model_request = ModelPredictionRequest(model_id=model_id, feature_names=feature_names,
                                                      feature_rows=feature_rows, item_ids=item_ids, data_scope=scope)
                reason = "CSV ma nagłówek TraceBench; reguły tekstowe nie mają zastosowania do tabeli cech. TraceBench ocenia liczniki; reguły tekstowe nie mają zastosowania."
                request_kind = "prediction"
            else:
                if has_trace_csv:
                    raise ValueError("CSV można użyć tylko z formatem HDFS_v3 TraceBench.")
                if model_id == "auto":
                    if not logs:
                        raise ValueError("Wklej logi do analizy.")
                    with api_client.ReportsApi(api_url) as api:
                        detection = api.detect_model(ModelDetectionRequest(logs=logs[:100], log_format="raw"))
                    if not detection.model_id:
                        raise ValueError(detection.reason)
                    model_id = detection.model_id
                    reason = detection.reason
                else:
                    reason = "Źródło, format i model wybrano ręcznie."
                if model_id not in model_by_id:
                    raise ValueError("Automatycznie rozpoznano model, ale jego artefakt nie jest dostępny. Wybierz model ręcznie.")
                model = model_by_id[model_id]
                model_title = model["title"]
                parser_format = (
                    "hdfs" if model["input_type"] in {"hdfs_logs", "hdfs_event_sequences"} else
                    "ssh" if model_id == "ssh_outlier" else None
                )
                if parser_format is not None:
                    if not logs:
                        raise ValueError("Wklej logi w formacie SSH/HDFS.")
                    request = prepare_request(
                        text, parser_format, source_timezone=zone or None,
                        source_year=int(year_text) if year_text else None,
                        data_scope=scope, model_id=model_id,
                    )
                    model_request = request
                    request_kind = "analysis"
                    reason += (
                        " Reguły zostaną sprawdzone, a model otrzyma wszystkie wpisy dla zachowania sekwencji HDFS."
                        if parser_format == "hdfs"
                        else " Reguły zostaną sprawdzone przed modelem; model otrzyma tylko nieobjęte wpisy."
                    )
                else:
                    if not logs:
                        raise ValueError("Wklej co najmniej jeden wpis logu.")
                    model_request = ModelPredictionRequest(model_id=model_id, logs=logs, data_scope=scope)
                    request_kind = "prediction"
                    if model["input_type"] == "hadoop_application":
                        reason += " Reguły zostaną sprawdzone, a model zachowa pełny kontekst aplikacji."
                    else:
                        reason += " Reguły zostaną sprawdzone przed modelem; modele liniowe otrzymają niewskazane wpisy."
            st.session_state["pending_analysis"] = {
                "kind": request_kind, "request": model_request.model_dump(mode="json"),
                "title": model_title, "reason": reason,
                "source": choice_metadata(model)["source_title"],
                "input_format": choice_metadata(model)["input_format_title"],
                "fingerprint": pending_fingerprint,
            }
        except (ValueError, ValidationError, ReportsApiError) as error:
            st.error(str(error))

    pending_analysis = st.session_state.get("pending_analysis")
    if pending_analysis:
        suggested = model_by_id[pending_analysis["request"]["model_id"]]
        metadata = choice_metadata(suggested)
        summary_line = (
            f"Źródło danych: {pending_analysis['source']}. "
            f"Format wejścia: {pending_analysis['input_format']}. "
            f"Model: {pending_analysis['title']}."
        )
        reason_line = f"{pending_analysis['reason']} {metadata['source_description']} {metadata['input_description']}"
        st.info(f"{summary_line}\n\n{reason_line}")
        if source_id == "auto":
            edit_col, confirm_col, _ = st.columns([1.4, 1.4, 2.2])
            edit_col.button("Zmień wybór źródła lub modelu", key="edit_detected_model", width="stretch",
                            on_click=edit_detected_model, args=(suggested,))
            confirmed = confirm_col.button("Potwierdź i uruchom analizę", key="confirm_analysis",
                                           type="primary", width="stretch")
        else:
            confirm_col, _ = st.columns([1.4, 3.6])
            confirmed = confirm_col.button("Potwierdź i uruchom analizę", key="confirm_analysis",
                                           type="primary", width="stretch")
        st.caption("Sprawdź proponowany wybór powyżej. Dane nie zostały jeszcze przesłane do analizy.")
        if confirmed:
            try:
                with api_client.ReportsApi(api_url) as api:
                    if pending_analysis["kind"] == "analysis":
                        request = AnalyzeRequest.model_validate(pending_analysis["request"])
                        with working_message("Sprawdzam reguły i oceniam dostępne wpisy modelem…"):
                            result = api.analyze(request)
                    elif pending_analysis["kind"] == "prediction":
                        request = ModelPredictionRequest.model_validate(pending_analysis["request"])
                        with working_message("Model ocenia wpisy…"):
                            result = api.analyze_model(request)
                    else:
                        raise ValueError("Nieznany rodzaj przygotowanej analizy. Przygotuj analizę ponownie.")
                    st.session_state["analysis_result"] = result.model_dump(mode="json")
                    st.session_state["analysis_result_fingerprint"] = pending_fingerprint
                st.session_state.pop("pending_analysis", None)
                st.session_state["loaded_import_id"] = result.analysis_id
                navigate("analysis", analysis_id=result.analysis_id)
                st.rerun()
            except (ValueError, ValidationError, ReportsApiError) as error:
                st.error(str(error))

    if ("analysis_result" in st.session_state
            and st.session_state.get("analysis_result_fingerprint") in (None, pending_fingerprint)):
        try:
            result = AnalysisResponse.model_validate(st.session_state["analysis_result"])
        except ValidationError:
            st.session_state.pop("analysis_result", None)
            st.info("Poprzedni wynik ma inny format danych. Prześlij logi ponownie.")
        else:
            render_analysis_result(result)


def start_new_analysis():
    for key in ("analysis_result", "analysis_result_fingerprint", "loaded_import_id", "pending_analysis", "analysis_input_mode"):
        st.session_state.pop(key, None)
    navigate("analysis")


def edit_detected_model(model):
    metadata = choice_metadata(model)
    for key, value in (("analysis_source_id", metadata["source_id"]),
                       ("analysis_input_format", metadata["input_format"]), ("analysis_model_id", model["model_id"])):
        st.session_state[key] = value
        st.session_state["saved_" + key] = value
    st.session_state.pop("pending_analysis", None)
