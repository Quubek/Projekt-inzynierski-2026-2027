"""Eksport zapisanych raportów, w tym starych i niezaufanej treści logów."""

from uuid import uuid4

from log_analyzer.contracts import Finding, RelatedFinding
from log_analyzer.detection.catalog import rule_definition
from log_analyzer.reporting.markdown_export import export_markdown
from test_report_history import make_report
from test_structured_reports import new_report


def test_export_has_sections_and_uses_saved_priorities_without_mutating_report():
    report = new_report()
    rule = rule_definition("SSH-001")
    rule.name = "Zapisana nazwa reguły"
    rule.description = "Historyczny warunek."
    finding = Finding(finding_id=str(uuid4()), analysis_id="a", rule_ids=["SSH-001"],
        rule_definitions=[rule], event_ids=report.event_ids, title="Test", reason="Zapisane uzasadnienie", priority="high")
    report.finding = finding
    report.findings = [finding]
    before = report.model_dump_json()
    result = export_markdown(report)
    for title in ["Obserwacja", "Powód wskazania", "Ograniczenia oceny", "Zalecane sprawdzenia", "Zdarzenia źródłowe", "Jak przygotowano raport"]:
        assert "## " + title in result
    assert "**Wysoki**" in result and "Wysoki: 1" in result
    assert "Zapisana nazwa reguły" in result and "Historyczny warunek" in result
    assert report.model_dump_json() == before
    result.encode("utf-8").decode("utf-8")


def test_old_report_keeps_its_text_and_does_not_invent_detection_or_validation():
    report = make_report(1, "2026-11-17T10:00:00Z", None)
    report.tresc.podsumowanie = "Opis mówi o krytycznym problemie."
    result = export_markdown(report)
    assert "Brak dołączonej oceny" in result
    assert "Opis mówi o krytycznym problemie" in result
    assert "starszym formacie" in result
    assert "Nie zapisano pełnego zakresu" in result
    assert "**Krytyczny**" not in result


def test_source_preview_is_bounded_and_embedded_fences_cannot_escape_code_block():
    report = new_report()
    report.liczba_zdarzen = 21
    report.event_ids = [f"e{i}" for i in range(21)]
    report.tresc.kluczowe_zdarzenia = [f"e{i}: źródło {i}" for i in range(21)]
    report.tresc.kluczowe_zdarzenia[0] = "e0: ```\n<img src=x>\n```"
    report.tresc.obserwacja = "<img src=x>\n# Fałszywy nagłówek"
    result = export_markdown(report)
    assert "Pokazano 20 z 21" in result
    assert "e19: źródło 19" in result and "e20: źródło 20" not in result
    assert "````text\ne0: ```\n<img src=x>\n```\n````" in result
    assert "\\<img src=x\\>" in result and "\\# Fałszywy" in result
    assert "Pobierz JSON" in result


def test_related_findings_are_not_counted_as_primary_evidence():
    report = new_report()
    report.related_findings = [RelatedFinding(finding_id="other", title="Inne wskazanie", reason="Test",
        source="rules", rule_ids=[], shared_event_ids=report.event_ids, shared_source_lines=[1])]
    result = export_markdown(report)
    assert "Brak dołączonej oceny" in result
    assert "Inne wskazanie" in result
    assert "nie są wliczane do priorytetu" in result
