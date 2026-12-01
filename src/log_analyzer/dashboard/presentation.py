"""Etykiety pól wynikające z kontraktów, bez ocen generowanych przez UI."""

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
    label = "Wskazanie modelu" if group.ml_prediction == "anomaly" else "Bez wskazania modelu"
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
