"""Etykiety pól wynikające z kontraktów, bez ocen generowanych przez UI."""

from datetime import timezone
from html import escape

import pandas as pd
import streamlit as st

EVENT_TYPES = {
    "other": "Inne", "login_failed": "Nieudane logowanie", "login_succeeded": "Udane logowanie",
    "block_serving_exception": "Wyjątek udostępniania", "block_served": "Udostępnienie bloku",
    "block_receiving": "Odbieranie bloku", "block_received": "Odebranie bloku",
    "block_deleted": "Usunięcie bloku", "block_verified": "Poprawna weryfikacja",
    "block_registered": "Rejestracja bloku", "block_allocated": "Przydzielenie bloku",
    "block_deletion_scheduled": "Zaplanowane usunięcie", "block_transfer": "Transfer bloku",
    "block_delete_request": "Żądanie usunięcia", "block_replicate_request": "Żądanie replikacji",
    "responder_finished": "Zakończenie obsługi bloku",
}
PRIORITIES = {
    "unassessed": "⚪ Nie oceniono", "low": "🔵 Niski", "medium": "🟡 Średni",
    "high": "🟠 Wysoki", "critical": "🔴 Krytyczny",
}
REPORT_KINDS = {"findings": "Ze wskazań", "groups": "Z grup zdarzeń",
                "events": "Z pojedynczych logów", "legacy": "Starszy raport"}
FINDING_SOURCE_FILTERS = {"all": "Wszystkie", "rules": "Reguły", "ml": "Model ML"}
PRIORITY_NAMES = {"unassessed": "Nie oceniono", "low": "Niski", "medium": "Średni", "high": "Wysoki", "critical": "Krytyczny"}
PRIORITY_COLORS = {"unassessed": ("#334155", "#cbd5e1"), "low": ("#0c4a6e", "#bae6fd"),
                   "medium": ("#713f12", "#fef08a"), "high": ("#7c2d12", "#fed7aa"), "critical": ("#7f1d1d", "#fecaca")}


def priority_text(value):
    return PRIORITIES[value] if value in PRIORITIES else "Brak dołączonej oceny"


def priority_table(rows, column):
    styles = {priority_text(key): f"background-color: {colors[0]}; color: {colors[1]}; font-weight: bold;"
              for key, colors in PRIORITY_COLORS.items()}
    styles[priority_text(None)] = "background-color: #1e293b; color: #cbd5e1;"
    frame = pd.DataFrame(rows)
    if frame.empty or column not in frame:
        return frame
    return frame.style.apply(lambda values: [styles.get(value, "") for value in values], subset=[column])


def render_priority(value, label="Priorytet wstępny"):
    background, foreground = PRIORITY_COLORS.get(value, PRIORITY_COLORS["unassessed"])
    text = priority_text(value)
    provisional = " <small>Ocena wstępna</small>" if value in ("low", "medium", "high", "critical") else ""
    st.markdown(f'<p><strong>{escape(label)}:</strong> <span style="display:inline-block;padding:.35rem .7rem;'
                f'border-radius:.5rem;background:{background};color:{foreground};font-weight:700;font-size:1.05rem">'
                f'{escape(text)}</span>{provisional}</p>', unsafe_allow_html=True)


def short_id(value):
    return value[:8] + "…" + value[-4:] if len(value) > 16 else value


def analysis_label(summary, analysis_id=None):
    if summary is None:
        return "Brak danych o analizie · " + short_id(analysis_id or "")
    date = "Brak daty"
    if summary.created_at:
        date = (summary.created_at.astimezone(timezone.utc).strftime("%d.%m.%Y %H:%M UTC") if summary.created_at.tzinfo
                else summary.created_at.strftime("%d.%m.%Y %H:%M") + " (bez strefy)")
    return f"{date} · {summary.log_format or 'Nieustalony format'} · {short_id(summary.analysis_id)}"


def compact_ids(ids, limit=3):
    return ", ".join(map(str, ids[:limit])) + (f" … (+{len(ids) - limit})" if len(ids) > limit else "") if ids else "Nie zapisano"


def finding_source_matches(finding, source):
    return source == "all" or finding.source in (source, "both")


def short_report_description(text, limit=150):
    text = " ".join(text.split()) if text else "Brak opisu"
    return text if len(text) <= limit else text[:limit - 1].rstrip() + "…"


def event_time(event):
    return event.timestamp or event.timestamp_local or event.timestamp_raw or "Brak danych"


def ml_score_text(score_type, score):
    if score is None:
        return "Brak wyniku liczbowego"
    if score_type == "outlier_score":
        return f"Score odstępstwa: {score:.3f} (nie jest prawdopodobieństwem)"
    if score_type == "estimated_probability_from_margin":
        return f"Przekształcony margines: {score:.3f} (nie jest prawdopodobieństwem)"
    if score_type in {"probability", "anomaly_probability"}:
        return f"Score klasy dodatniej: {score:.3f} (nie musi być skalibrowany)"
    return f"Score: {score:.3f}"


def ml_group_text(group):
    if not group.ml_prediction:
        return "Nie oceniono"
    labels = {
        "alert": "Alert modelu", "no_alert": "Brak alertu modelu",
        "anomaly": "Wskazanie modelu: anomalia", "normal": "Bez wskazania modelu",
        "failure": "Wskazanie modelu: awaria",
    }
    label = labels.get(group.ml_label) or ("Wskazanie modelu" if group.ml_prediction == "anomaly" else "Bez wskazania modelu")
    if group.ml_evaluation_mode == "experimental":
        label += " (eksperymentalnie)"
    score = group.ml_outlier_score if group.ml_score_type == "outlier_score" else group.ml_score
    return f"{label} · {ml_score_text(group.ml_score_type, score)}"


def report_host(report):
    if report.host:
        return report.host
    if report.hosts:
        label = f"Wiele hostów ({len(report.hosts)})" if len(report.hosts) > 1 else report.hosts[0]
        if report.liczba_zdarzen_bez_hosta:
            label += " + wpisy bez hosta w metadanych"
        return label
    return "Brak danych"
