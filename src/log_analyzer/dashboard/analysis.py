"""Jednolity przepływ analizy regułami i modelem."""

import os
import hashlib
import json
from collections import Counter
from datetime import datetime
from uuid import UUID

import streamlit as st
import streamlit.components.v1 as components
from pydantic import ValidationError

from log_analyzer.contracts import (
    MAX_LOG_LINES, AnalysisResponse, AnalyzeRequest, ModelDetectionRequest, ModelPredictionRequest,
)
from log_analyzer.dashboard.models import _trace_rows
from log_analyzer.dashboard import api_client
from log_analyzer.dashboard.api_client import ReportsApiError
from log_analyzer.dashboard.navigation import navigate
from log_analyzer.dashboard.presentation import EVENT_TYPES, PRIORITIES, event_time, ml_group_text
from log_analyzer.dashboard.feedback import working_message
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
        f"Zdarzenia: {len(result.events)} · WARN: {levels['WARN']} · Komponenty: "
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
    events, groups = st.tabs(["Zdarzenia", "Grupy zdarzeń"])
    with events:
        filtered = filter_events(result)
        st.caption(f"Wyświetlane wpisy: {len(filtered)} z {len(result.events)}. Wybierz wiersz, aby zobaczyć źródło i parametry.")
        table = st.dataframe([{
            "Nr wpisu": event.source_line,
            "Czas": event_time(event), "Poziom logu": event.log_level or "Nie podano",
            "Komponent": event.component,
            "Operacja": EVENT_TYPES.get(event.event_type, event.event_type),
            "Źródło oceny": {"rules": "Reguły", "model": "Model ML", "unscored": "Nie oceniono"}.get(event.decision_source, "Nie zapisano"),
            "Model": event.decision_model_id or "—",
            **event_address_columns(event),
        } for event in filtered], hide_index=True, width="stretch", on_select="rerun", selection_mode="single-row",
            key=f"analysis_events_{result.analysis_id}_{hashlib.sha256('|'.join(e.event_id for e in filtered).encode()).hexdigest()[:12]}")
        if table.selection.rows and table.selection.rows[0] < len(filtered):
            render_event_details(filtered[table.selection.rows[0]])
        st.caption("Czasy z jawną strefą przeliczono na UTC. Pozostałe pozostają czasami źródłowymi.")
    with groups:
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
            } for group in result.groups], hide_index=True, width="stretch")
        else:
            st.caption("Dla tych wpisów nie utworzono grup zdarzeń.")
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
    if result.groups:
        render_group_reporting(result)
    st.caption("Analiza jest zapisana przez API. Historia raportów zawiera wygenerowane raporty.")


def filter_events(result):
    prefix = result.analysis_id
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


def render_group_reporting(result: AnalysisResponse) -> None:
    with st.container(border=True):
        st.subheader("Raport z wybranych grup zdarzeń")
        st.caption(
            "Ręczny wybór grupy nie oznacza wykrycia anomalii. "
            "Generowanie wymaga uruchomionej Ollamy i może potrwać do dwóch minut."
        )
        choices = {group.group_id: group for group in result.groups}
        selection_key = f"report_groups_{result.analysis_id}"
        saved_key = f"saved_report_groups_{result.analysis_id}"
        if selection_key not in st.session_state:
            st.session_state[selection_key] = st.session_state.get(saved_key, list(choices)[:1])
        selected = st.multiselect(
            "Grupy do opisania", options=list(choices), key=selection_key,
            format_func=lambda group_id: f"{group_id} — zdarzenia: {len(choices[group_id].event_ids)}",
            placeholder="Wybierz jedną lub kilka grup",
        )
        st.session_state[saved_key] = selected.copy()
        st.button("Wyczyść wybór grup", key="clear_report_groups", disabled=not selected,
                  on_click=lambda: st.session_state.update({selection_key: [], saved_key: []}))
        event_ids = {event_id for group_id in selected for event_id in choices[group_id].event_ids}
        st.caption(f"Wybrano grupy: {len(selected)} · Unikalne zdarzenia: {len(event_ids)}")
        st.caption("Ten sam wpis należący do kilku grup trafi do raportu tylko raz. Wspólny wybór grup nie potwierdza jednego incydentu.")
        key = f"{result.analysis_id}:groups:" + hashlib.sha256(json.dumps(sorted(selected)).encode()).hexdigest()
        saved_reports = st.session_state.setdefault("analysis_reports", {})
        if st.button("Generuj wspólny raport", key="generate_group_report", disabled=not selected or key in saved_reports):
            try:
                with working_message("Trwa generowanie i zapisywanie wspólnego raportu…"):
                    with api_client.ReportsApi(os.getenv("API_URL", "http://127.0.0.1:8000")) as api:
                        report = api.generate_report(result.analysis_id, group_ids=selected)
                saved_reports[key] = str(report.report_id)
            except ReportsApiError as error:
                st.error(str(error))
        if key in saved_reports:
            st.success("Raport został zapisany. Jest również dostępny w historii.")
            st.button(
                "Otwórz raport", key="open_analysis_report", type="primary",
                on_click=navigate, args=("report", saved_reports[key], "analysis"),
            )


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


def render_analysis() -> None:
    st.caption("ANALIZATOR LOGÓW / ANALIZA")
    st.title("Analiza logów")
    st.caption("Priorytety ML są orientacyjne i nie określają skutków incydentu. Score modeli nie musi być skalibrowany; Isolation Forest i LinearSVC nie zwracają prawdopodobieństwa.")
    load_imported_analysis()
    mode = st.radio(
        "Źródło logów", ["Wklej tekst", "Prześlij plik"],
        horizontal=True, key="analysis_input_mode",
    )
    if mode == "Prześlij plik":
        upload_url = os.getenv("API_PUBLIC_URL", "http://localhost:8000").rstrip("/") + "/import"
        st.caption("Wybierz format lub model, prześlij plik i zobacz wynik poniżej — bez opuszczania tej strony.")
        components.iframe(upload_url, height=1000, scrolling=True)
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
    for key, default in (("analysis_text", ""), ("analysis_model_id", "auto")):
        if key not in st.session_state:
            st.session_state[key] = st.session_state.get("saved_" + key, default)
    st.session_state.pop("analysis_format", None)
    if st.session_state.get("analysis_model_id") not in {"auto", *model_by_id}:
        st.session_state["analysis_model_id"] = "auto"
    with st.form("analysis_form"):
        model_id = st.selectbox(
            "Format logów / model", ["auto", *model_by_id], key="analysis_model_id",
            format_func=lambda value: ("Automatyczny dobór formatu i modelu" if value == "auto" else
                                      model_by_id[value]["title"]),
        )
        selected_model = model_by_id.get(model_id)
        if selected_model:
            st.caption(f"Zbiór: {selected_model['dataset']} · Wejście: {selected_model['input_type']} · {selected_model['note']}")
        trace_upload = None
        if model_id == "auto" or (selected_model and selected_model["input_type"] == "trace_features"):
            trace_upload = st.file_uploader("Opcjonalny CSV TraceBench", type=["csv"], key="analysis_trace_csv")
        with st.expander("Informacje o źródle"):
            zone = st.text_input("Strefa czasowa źródła — opcjonalnie", placeholder="Europe/Warsaw lub UTC", key="source_timezone").strip()
            year_text = st.text_input("Rok źródła — tylko dla wpisów SSH bez roku", placeholder="np. 2026", max_chars=4, key="source_year").strip()
            scope = st.selectbox("Kompletność danych", ["unknown", "sample", "complete"],
                                 format_func=lambda value: {"unknown": "Nie ustalono", "sample": "Próbka danych", "complete": "Deklaruję pełny zapis"}[value], key="source_scope")
            st.caption("Nie wpisuj strefy laptopa, jeśli nie znasz strefy zapisanej w źródle. Strefa jawna w logu ma pierwszeństwo.")
        text = st.text_area(
            "Logi — jeden wpis w wierszu", height=220, key="analysis_text",
            max_chars=MAX_INPUT_BYTES,
            placeholder="Wklej logi zgodne z wybranym formatem; TraceBench przyjmuje CSV cech.",
        )
        st.caption("Wklejanie: do 2 MB tekstu. Większe dane prześlij jako plik (do 2 GB).")
        st.caption(f"Puste wiersze są pomijane. Maksymalnie {MAX_LOG_LINES} wpisów w jednej paczce.")
        submitted = st.form_submit_button("Przygotuj analizę regułami i modelem", key="submit_analysis", type="primary")

    st.session_state["saved_analysis_text"] = text
    pending_fingerprint = hashlib.sha256(json.dumps(
        [text, model_id, zone, year_text, scope,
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
            if ((selected_model and selected_model["input_type"] == "trace_features")
                    or (model_id == "auto" and has_trace_csv)):
                if trace_upload is None:
                    raise ValueError("Wybrany model TraceBench wymaga pliku CSV z cechami.")
                feature_names, feature_rows, item_ids = _trace_rows(trace_upload)
                model = model_by_id.get("hdfs_v3_tracebench_linearsvc")
                if model_id != "auto":
                    model = model_by_id[model_id]
                if model is None:
                    raise ValueError("Brak dostępnego modelu TraceBench.")
                model_id = model["model_id"]
                model_title = model["title"]
                model_request = ModelPredictionRequest(model_id=model_id, feature_names=feature_names,
                                                      feature_rows=feature_rows, item_ids=item_ids)
                reason = "CSV ma nagłówek TraceBench; reguły tekstowe nie mają zastosowania do tabeli cech."
                request_kind = "prediction"
            else:
                if has_trace_csv:
                    raise ValueError("CSV można użyć tylko z formatem HDFS_v3 TraceBench.")
                if model_id == "auto":
                    if not logs:
                        raise ValueError("Wklej logi albo dodaj CSV TraceBench.")
                    with api_client.ReportsApi(api_url) as api:
                        detection = api.detect_model(ModelDetectionRequest(logs=logs[:100], log_format="raw"))
                    if not detection.model_id:
                        raise ValueError(detection.reason)
                    model_id = detection.model_id
                    reason = detection.reason
                else:
                    reason = "Model wybrano ręcznie z katalogu dostępnych artefaktów."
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
                    reason += (" HDFS zachowuje kontekst bloku." if parser_format == "hdfs"
                               else " Model otrzyma wpisy niewskazane przez reguły.")
                else:
                    if not logs:
                        raise ValueError("Wklej co najmniej jeden wpis logu.")
                    model_request = ModelPredictionRequest(model_id=model_id, logs=logs)
                    request_kind = "prediction"
                    reason += " Reguły tekstowe zostaną sprawdzone przed modelem."
            st.session_state["pending_analysis"] = {
                "kind": request_kind, "request": model_request.model_dump(mode="json"),
                "title": model_title, "reason": reason,
                "fingerprint": pending_fingerprint,
            }
        except (ValueError, ValidationError, ReportsApiError) as error:
            st.error(str(error))

    pending_analysis = st.session_state.get("pending_analysis")
    if pending_analysis:
        st.info(f"Przed uruchomieniem: **{pending_analysis['title']}**. {pending_analysis['reason']}")
        if st.button("Potwierdź i uruchom analizę", key="confirm_analysis", type="primary"):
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
