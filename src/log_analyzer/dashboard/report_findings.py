"""Priorytet i źródła wskazań faktycznie zapisanych w raporcie."""

import streamlit as st

from log_analyzer.dashboard.navigation import navigate
from log_analyzer.dashboard.pagination import page_controls
from log_analyzer.dashboard.presentation import PRIORITY_NAMES, compact_ids, priority_table, priority_text, render_priority
from log_analyzer.dashboard.rule_help import render_finding_rules, render_rule
from log_analyzer.detection.catalog import finding_rules, finding_title
from log_analyzer.reporting.metadata import attached_findings, priority_summary


def render_report_priority(report):
    summary = priority_summary(report)
    render_priority(summary["highest_priority"], "Najwyższy priorytet wskazań")
    if summary["priority_counts"]:
        counts = " · ".join(f"{PRIORITY_NAMES[key]}: {count}" for key, count in summary["priority_counts"].items())
        st.caption(f"Dołączone wskazania: {sum(summary['priority_counts'].values())} · {counts}")
        st.caption("Najwyższy priorytet dołączonych wskazań pomaga ustalić kolejność sprawdzania. Ocena jest wstępna.")
    else:
        st.caption("W raporcie nie zapisano wskazań detekcji. Brak dołączonej oceny nie oznacza braku anomalii.")


def render_report_rules(report):
    rules = {}
    for finding in attached_findings(report):
        for rule in finding_rules(finding):
            rules.setdefault((rule.rule_id, rule.version, rule.name, rule.description), rule)
    if rules:
        st.caption("Reguły powiązane ze wskazaniami raportu — najedź na nazwę lub kliknij, aby przeczytać opis.")
        for rule in rules.values():
            render_rule(rule)


def render_report_findings(report):
    findings = attached_findings(report)
    if not findings:
        return
    st.markdown("### Wskazania dołączone do raportu")
    offset, size, page = page_controls(len(findings), "report_findings_" + str(report.report_id))
    visible = findings[offset:offset + size]
    rows = [{"Priorytet wstępny": priority_text(item.priority), "Wskazanie": finding_title(item),
             "Źródło": {"rules": "Reguły", "ml": "Model ML", "both": "Reguły + model"}[item.source],
             "Nr wpisów w analizie": compact_ids(item.source_lines, 10), "Zdarzenia": len(item.event_ids)} for item in visible]
    table = st.dataframe(priority_table(rows, "Priorytet wstępny"), hide_index=True, width="stretch",
                         on_select="rerun", selection_mode="single-row",
                         key=f"report_findings_table_{report.report_id}_{page}_{size}")
    st.caption("Zaznacz wskazanie, aby rozwinąć uzasadnienie i jego logi źródłowe.")
    selection = table.selection.rows
    if not selection or selection[0] >= len(visible):
        return
    finding = visible[selection[0]]
    with st.expander("Szczegóły wybranego wskazania", expanded=True):
        st.text(finding_title(finding))
        render_priority(finding.priority)
        st.text(finding.reason)
        render_finding_rules(finding)
        st.text("Analiza źródłowa: " + finding.analysis_id)
        st.text("Nr wpisów w analizie: " + compact_ids(finding.source_lines, 30))
        st.button("Otwórz szczegóły wskazania", key="report_open_finding", on_click=navigate,
                  args=("finding",), kwargs={"finding_id": finding.finding_id, "analysis_id": finding.analysis_id})
        source_map = {}
        for source in report.tresc.kluczowe_zdarzenia:
            event_id, separator, raw = source.partition(": ")
            if separator:
                source_map[event_id] = raw
        report_ids = set(report.event_ids)
        event_ids = [event_id for event_id in finding.event_ids if event_id in report_ids]
        if len(event_ids) < len(finding.event_ids):
            st.caption(f"Raport zawiera {len(event_ids)} z {len(finding.event_ids)} zdarzeń tego wskazania. Pełny kontekst znajduje się w analizie źródłowej.")
        start, length, _ = page_controls(len(event_ids), "report_finding_events_" + str(report.report_id) + "_" + finding.finding_id)
        for event_id in event_ids[start:start + length]:
            st.caption("Identyfikator wpisu: " + event_id)
            if event_id in source_map:
                st.code(source_map[event_id], language="text", wrap_lines=True)
            else:
                st.caption("Nie zapisano oryginalnego logu pod tym identyfikatorem w raporcie. Sprawdź analizę źródłową.")
