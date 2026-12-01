"""Wybór źródeł z zapisanej analizy, wspólny dla podglądu i generatora."""

from log_analyzer.contracts import AnalysisResponse, NormalizedEvent


def selected_events(analysis: AnalysisResponse, kind: str, selected: list[str]) -> list[NormalizedEvent]:
    ids = set(selected)
    if not ids or len(ids) != len(selected):
        raise ValueError("Wybierz niepusty zestaw różnych elementów raportu.")
    if kind == "groups":
        available = {item.group_id: item.event_ids for item in analysis.groups}
    elif kind == "findings":
        available = {item.finding_id: item.event_ids for item in analysis.findings}
    elif kind == "events":
        available = {item.event_id: [item.event_id] for item in analysis.events}
    else:
        raise ValueError("Nieznany rodzaj wyboru raportu.")
    if not ids.issubset(available):
        raise ValueError("Wybrany element nie należy do tej analizy.")
    event_ids = {event_id for item_id in ids for event_id in available[item_id]}
    events = [event for event in analysis.events if event.event_id in event_ids]
    if not events or len(events) != len(event_ids):
        raise ValueError("Brak poprawnego zestawu zdarzeń źródłowych.")
    return events
