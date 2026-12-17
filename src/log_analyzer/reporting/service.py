"""Połączenie zapisanej analizy z generatorem JF; bez decyzji o anomalii."""

import sqlite3
from typing import Literal

from httpx import RequestError, TimeoutException
from ollama import ResponseError
from pydantic import ValidationError

from log_analyzer.contracts import MAX_AUTO_REPORTS, AnalysisResponse, Finding, RaportZdarzen, RelatedFinding
from log_analyzer.reporting.ollama_klient import ContradictoryModelOutputError, EmptyModelOutputError, generuj_raport
from log_analyzer.reporting.selection import selected_events
from log_analyzer.storage import sqlite_repo


_PRIORITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unassessed": 4}


def _report_error_message(error: Exception) -> str:
    if isinstance(error, TimeoutException):
        return "Przekroczono czas oczekiwania na Ollamę."
    if isinstance(error, (ConnectionError, RequestError, ResponseError)):
        return "Brak połączenia z Ollamą lub niedostępny model qwen3:4b-instruct."
    if isinstance(error, ContradictoryModelOutputError):
        return f"Ollama zwróciła raport sprzeczny z metadanymi ({error})."
    if isinstance(error, (ValidationError, EmptyModelOutputError)):
        return "Ollama zwróciła raport niezgodny ze schematem."
    if isinstance(error, sqlite3.Error):
        return "Nie można zapisać raportu w bazie SQLite."
    return str(error)


def generate_group_report(analysis: AnalysisResponse, group_id: str) -> RaportZdarzen:
    return generate_groups_report(analysis, [group_id])


def generate_groups_report(analysis: AnalysisResponse, group_ids: list[str]) -> RaportZdarzen:
    selected = set(group_ids)
    groups = [group for group in analysis.groups if group.group_id in selected]
    if not selected or len(groups) != len(selected):
        raise ValueError("Wybrana grupa nie należy do tej analizy.")
    event_ids = {event_id for group in groups for event_id in group.event_ids}
    # Jedno źródło tylko raz, w kolejności oryginalnej analizy.
    ordered_ids = [event.event_id for event in analysis.events if event.event_id in event_ids]
    if len(ordered_ids) != len(event_ids):
        raise ValueError("Brak poprawnego zestawu zdarzeń źródłowych.")
    return _generate(analysis, ordered_ids, group_ids=[group.group_id for group in groups])


def generate_finding_report(
    analysis: AnalysisResponse, finding_id: str, *,
    generation_mode: Literal["manual", "automatic"] = "manual",
) -> RaportZdarzen:
    finding = next((item for item in analysis.findings if item.finding_id == finding_id), None)
    if finding is None:
        raise ValueError("Wybrane wykrycie nie należy do tej analizy.")
    return _generate(analysis, finding.event_ids, finding=finding, generation_mode=generation_mode)


def generate_selection_report(
    analysis: AnalysisResponse, kind: str, selected: list[str], *,
    generation_mode: Literal["manual", "automatic"] = "manual",
) -> RaportZdarzen:
    events = selected_events(analysis, kind, selected)
    selected_ids = set(selected)
    findings = [item for item in analysis.findings if item.finding_id in selected_ids] if kind == "findings" else []
    return _generate(analysis, [event.event_id for event in events], findings=findings,
                     manual_events=kind == "events", generation_mode=generation_mode)


def generate_automatic_reports(
    analysis: AnalysisResponse, mode: Literal["per_finding", "combined"] = "per_finding",
) -> AnalysisResponse:
    if not analysis.findings:
        return analysis.model_copy(update={"reporting_status": "no_findings", "reports": []})
    warnings = list(analysis.warnings)
    if mode == "combined":
        try:
            report = generate_selection_report(
                analysis, "findings", [item.finding_id for item in analysis.findings],
                generation_mode="automatic",
            )
            return analysis.model_copy(update={"reporting_status": "completed", "reports": [report]})
        except (
            TimeoutException, ConnectionError, RequestError, ResponseError,
            ValidationError, EmptyModelOutputError, ContradictoryModelOutputError, ValueError, sqlite3.Error,
        ) as error:
            warnings.append(f"Nie udało się automatycznie wygenerować raportu LLM: {_report_error_message(error)}")
            return analysis.model_copy(update={"reporting_status": "failed", "reports": [], "warnings": warnings})

    ordered = sorted(analysis.findings, key=lambda item: _PRIORITY_ORDER.get(item.priority, 4))
    selected = ordered[:MAX_AUTO_REPORTS]
    reports: list[RaportZdarzen] = []
    failed = False
    for item in selected:
        try:
            reports.append(generate_finding_report(analysis, item.finding_id, generation_mode="automatic"))
        except (
            TimeoutException, ConnectionError, RequestError, ResponseError,
            ValidationError, EmptyModelOutputError, ContradictoryModelOutputError, ValueError, sqlite3.Error,
        ) as error:
            warnings.append(
                f"Nie udało się automatycznie wygenerować raportu dla wykrycia {item.finding_id}: {_report_error_message(error)}"
            )
            failed = True
            break
    if failed:
        status: Literal["partial", "failed"] = "partial" if reports else "failed"
        return analysis.model_copy(update={"reporting_status": status, "reports": reports, "warnings": warnings})
    if len(ordered) > MAX_AUTO_REPORTS:
        warnings.append(
            f"Automatycznie wygenerowano raporty dla {MAX_AUTO_REPORTS} z {len(ordered)} wykryć o najwyższym priorytecie. "
            f"Pozostałe wygeneruj przez POST /api/v1/analyses/{analysis.analysis_id}/reports lub z report_mode='combined'."
        )
        return analysis.model_copy(update={"reporting_status": "partial", "reports": reports, "warnings": warnings})
    return analysis.model_copy(update={"reporting_status": "completed", "reports": reports, "warnings": warnings})


def _generate(analysis, event_ids, *, group_ids=None, finding: Finding | None = None,
              findings=None, manual_events=False,
              generation_mode: Literal["manual", "automatic"] = "manual"):
    events = {event.event_id: event for event in analysis.events}
    if not event_ids or any(event_id not in events for event_id in event_ids):
        raise ValueError("Brak poprawnego zestawu zdarzeń źródłowych.")
    context = {"data_scope": analysis.data_scope, "source_timezone": analysis.source_timezone}
    if group_ids:
        context["manual_selection"] = {
            "group_count": len(group_ids), "group_ids_preview": group_ids[:10],
            "omitted_group_ids": max(0, len(group_ids) - 10),
            "related_incident_confirmed": False,
        }
    if finding:
        context["finding"] = finding.model_dump(mode="json", exclude={"event_ids", "source_lines", "finding_id", "analysis_id"})
        context["finding"]["rule_definitions"] = [
            rule.model_dump(include={"rule_id", "version", "name", "description"})
            for rule in finding.rule_definitions
        ]
        context["finding"]["source_lines_preview"] = finding.source_lines[:10]
        context["finding"]["omitted_source_lines"] = max(0, len(finding.source_lines) - 10)
    if findings:
        context["findings"] = [{"title": item.title[:160], "reason": item.reason[:300],
                                "source": item.source, "priority": item.priority} for item in findings[:5]]
        context["finding_count"] = len(findings)
        context["omitted_findings"] = max(0, len(findings) - 5)
    if manual_events:
        context["manual_selection"] = {"event_count": len(event_ids), "related_incident_confirmed": False}
    report = generuj_raport([events[event_id].model_dump(mode="json") for event_id in event_ids], context=context)
    report.analysis_id = analysis.analysis_id
    report.generation_mode = generation_mode
    report.group_ids = group_ids or []
    report.group_id = group_ids[0] if group_ids and len(group_ids) == 1 else None
    report.findings = findings or []
    report.finding = finding or (report.findings[0] if len(report.findings) == 1 else None)
    selected_findings = {item.finding_id for item in report.findings}
    if report.finding:
        selected_findings.add(report.finding.finding_id)
    if selected_findings:
        selected_ids = set(event_ids)
        for other in analysis.findings:
            if other.finding_id in selected_findings:
                continue
            shared = [event_id for event_id in other.event_ids if event_id in selected_ids]
            if shared:
                report.related_findings.append(RelatedFinding(
                    finding_id=other.finding_id, title=other.title, reason=other.reason,
                    source=other.source, rule_ids=other.rule_ids, model_version=other.model_version,
                    shared_event_ids=shared,
                    shared_source_lines=[events[event_id].source_line for event_id in shared
                                         if events[event_id].source_line is not None],
                ))
        if report.related_findings:
            report.uwagi_weryfikacji.append(
                "Powiązane wskazania dołączono na podstawie wspólnych wpisów, nie potwierdzonego incydentu. "
                "Nie przekazano ich do LLM; widoczne są w metadanych raportu."
            )
    report.report_kind = "findings" if finding or findings else "groups" if group_ids else "events"
    selected_ids = set(event_ids)
    report.source_group_ids = [group.group_id for group in analysis.groups if selected_ids.intersection(group.event_ids)]
    if findings:
        # Pełne uzasadnienia pochodzą z analizy; LLM widzi tylko ograniczony podgląd.
        report.tresc.powod_wskazania = (findings[0].reason if len(findings) == 1 else
                                       "\n\n".join(f"{item.title}: {item.reason}" for item in findings))
    sqlite_repo.inicjalizuj_baze()
    sqlite_repo.zapisz_raport(report.model_dump_json())
    return report
