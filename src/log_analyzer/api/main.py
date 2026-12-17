"""Uruchomienie:  python -m uvicorn log_analyzer.api.main:app --app-dir src."""

import json
import sqlite3
from datetime import date, datetime, timezone
from pathlib import Path
from uuid import UUID
from typing import Literal

from fastapi import FastAPI, HTTPException, Query
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from httpx import RequestError, TimeoutException
from ollama import ResponseError
from pydantic import ValidationError

from log_analyzer.contracts import (
    AnalysisHistory, AnalysisResponse, AnalyzeRequest, EvaluationResults, Finding, FindingHistory,
    GroupedFindingHistory, GenerateReportRequest, MixedAnalyzeRequest,
    ModelCatalogResponse, ModelDetectionRequest, ModelDetectionResponse, ModelPredictionRequest,
    ModelPredictionResponse, RaportZdarzen, ReportHistory,
)
from log_analyzer.evaluation import load_evaluation_results
from log_analyzer.detection.model_analysis import analyze_model_request
from log_analyzer.detection.mixed_analysis import analyze_mixed
from log_analyzer.detection.model_inference import catalog_response, predict_with_model
from log_analyzer.detection.model_registry import list_models
from log_analyzer.detection.model_selection import detect_model
from log_analyzer.detection.catalog import RULES_VERSION
from log_analyzer.detection.finding_order import FindingSortField
from log_analyzer.pipeline import analyze
from log_analyzer.reporting import service as reporting_service
from log_analyzer.reporting.ollama_klient import ContradictoryModelOutputError, EmptyModelOutputError
from log_analyzer.storage import sqlite_repo
from log_analyzer.api.file_import import build_file_import_router
from log_analyzer.api.pages import dashboard_page

app = FastAPI(title="Analiza logow - API JB", version="0.1.0")


@app.exception_handler(RequestValidationError)
async def validation_error_handler(request, error: RequestValidationError):
    errors = error.errors()
    for item in errors:
        if item.get("type") == "finite_number" and isinstance(item.get("input"), float):
            item["input"] = str(item["input"])
    return JSONResponse(status_code=422, content={"detail": jsonable_encoder(errors)})


@app.get("/health")
def health():
    detection = "configured" if any(item["available"] for item in list_models()) else "not_configured"
    return {
        "status": "ok", "detection": detection, "available_models": sum(item["available"] for item in list_models()),
        "rules": RULES_VERSION, "reporting": "manual",
    }


@app.get("/api/v1/models", response_model=ModelCatalogResponse)
def read_models():
    return catalog_response()


@app.post("/api/v1/models/detect", response_model=ModelDetectionResponse)
def detect_model_endpoint(request: ModelDetectionRequest):
    return detect_model(request.logs, request.log_format)


@app.post("/api/v1/model-predictions", response_model=ModelPredictionResponse)
def predict_model(request: ModelPredictionRequest):
    try:
        return predict_with_model(request)
    except FileNotFoundError as error:
        raise HTTPException(status_code=503, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    except (OSError, EOFError, ImportError, AttributeError) as error:
        raise HTTPException(
            status_code=503,
            detail="Nie można wczytać artefaktu. Sprawdź wersje scikit-learn/joblib i zgodność modelu.",
        ) from error


@app.get("/api/v1/evaluation", response_model=EvaluationResults)
def read_evaluation():
    try:
        return load_evaluation_results()
    except (OSError, ValueError) as error:
        raise HTTPException(
            status_code=503, detail="Nie można odczytać wyników eksperymentów. Sprawdź plik wyników HD.",
        ) from error


def _save_analysis(result: AnalysisResponse):
    try:
        sqlite_repo.zapisz_analize(result.model_dump_json())
    except (sqlite3.Error, OSError) as error:
        raise HTTPException(status_code=503, detail="Nie można zapisać analizy.") from error


def _attach_auto_reports(
    result: AnalysisResponse, generate_reports: bool, report_mode: Literal["per_finding", "combined"],
) -> AnalysisResponse:
    if not generate_reports:
        return result
    updated = reporting_service.generate_automatic_reports(result, report_mode)
    try:
        sqlite_repo.aktualizuj_analize(updated.analysis_id, updated.model_dump_json())
    except (sqlite3.Error, OSError):
        pass
    return updated


def _analyze_and_save(request: AnalyzeRequest, *, source_line_numbers: list[int] | None = None):
    try:
        result = analyze(request, source_line_numbers=source_line_numbers)
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    _save_analysis(result)
    return _attach_auto_reports(result, request.generate_reports, request.report_mode)


@app.post("/api/v1/analyze", response_model=AnalysisResponse)
def analyze_logs(request: AnalyzeRequest):
    return _analyze_and_save(request)


@app.post("/api/v1/analyze-and-report", response_model=AnalysisResponse)
def analyze_logs_and_report(request: AnalyzeRequest):
    """Przepływ end-to-end: przyjmuje logi, wykrywa anomalie i generuje raporty LLM."""
    return _analyze_and_save(request.model_copy(update={"generate_reports": True}))


@app.post("/api/v1/analyze/model", response_model=AnalysisResponse)
def analyze_with_model_only(request: ModelPredictionRequest):
    """Zapisuje analizę modelu w tym samym widoku wyników co reguły + model."""
    try:
        result = analyze_model_request(request, predict_model)
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    _save_analysis(result)
    return _attach_auto_reports(result, request.generate_reports, request.report_mode)


def _analyze_mixed_and_save(request: MixedAnalyzeRequest, *, source_line_numbers=None):
    try:
        result = analyze_mixed(request, predict_model, source_line_numbers=source_line_numbers)
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    _save_analysis(result)
    return _attach_auto_reports(result, request.generate_reports, request.report_mode)


@app.post("/api/v1/analyze/mixed", response_model=AnalysisResponse)
def analyze_mixed_logs(request: MixedAnalyzeRequest):
    return _analyze_mixed_and_save(request)


app.include_router(build_file_import_router(_analyze_and_save, _analyze_mixed_and_save, _save_analysis))


@app.get("/results/{analysis_id}", response_class=HTMLResponse, include_in_schema=False)
def results_page(analysis_id: UUID):
    """Wspólna strona wyników; dane pobiera z /api/v1/analyses/{id}."""
    return HTMLResponse(dashboard_page("results.html"))


@app.get("/api/v1/analyses/{analysis_id}", response_model=AnalysisResponse)
def read_analysis(analysis_id: UUID):
    try:
        saved = sqlite_repo.pobierz_analize(str(analysis_id))
        result = AnalysisResponse.model_validate_json(saved) if saved is not None else None
    except (sqlite3.Error, ValueError) as error:
        raise HTTPException(status_code=503, detail="Nie można odczytać analizy.") from error
    if result is None:
        raise HTTPException(status_code=404, detail="Nie znaleziono analizy. Prześlij logi ponownie.")
    return result


@app.get("/api/v1/analyses", response_model=AnalysisHistory)
def list_analyses(limit: int = Query(default=100, ge=1, le=100), offset: int = Query(default=0, ge=0),
                  query: str | None = Query(default=None, max_length=512)):
    try:
        return AnalysisHistory.model_validate(sqlite_repo.pobierz_liste_analiz(limit=limit, offset=offset, query=query.strip() if query else None))
    except (sqlite3.Error, ValueError) as error:
        raise HTTPException(status_code=503, detail="Nie można odczytać listy analiz.") from error


@app.get("/api/v1/findings", response_model=FindingHistory)
def list_findings(
    limit: int = Query(default=25, ge=1, le=100), offset: int = Query(default=0, ge=0),
    analysis_id: UUID | None = None,
    priority: Literal["unassessed", "low", "medium", "high", "critical"] | None = None,
    rule_id: str | None = Query(default=None, max_length=40),
    query: str | None = Query(default=None, max_length=150),
    sort_by: FindingSortField | None = None,
    sort_order: Literal["asc", "desc"] = "asc",
    source: Literal["rules", "ml"] | None = None,
    category: Literal["security", "infrastructure", "diagnostic"] | None = None,
):
    try:
        return FindingHistory.model_validate(sqlite_repo.pobierz_wykrycia(
            limit=limit, offset=offset, analysis_id=str(analysis_id) if analysis_id else None,
            priority=priority, rule_id=rule_id, query=query, sort_by=sort_by, sort_order=sort_order, source=source, category=category,
        ))
    except (sqlite3.Error, ValueError) as error:
        raise HTTPException(status_code=503, detail="Nie można odczytać wykryć.") from error


@app.get("/api/v1/findings/grouped", response_model=GroupedFindingHistory)
def list_grouped_findings(
    limit: int = Query(default=30, ge=1, le=100), offset: int = Query(default=0, ge=0),
    analysis_id: UUID | None = None,
    priority: Literal["unassessed", "low", "medium", "high", "critical"] | None = None,
    rule_id: str | None = Query(default=None, max_length=40),
    query: str | None = Query(default=None, max_length=150),
    analysis_date_from: date | None = None,
    analysis_date_to: date | None = None,
    sort_by: FindingSortField | Literal["analysis"] | None = None,
    sort_order: Literal["asc", "desc"] = "asc",
    source: Literal["rules", "ml"] | None = None,
    category: Literal["security", "infrastructure", "diagnostic"] | None = None,
):
    if analysis_date_from and analysis_date_to and analysis_date_from > analysis_date_to:
        raise HTTPException(status_code=422, detail="Data początkowa nie może być późniejsza od końcowej.")
    try:
        return GroupedFindingHistory.model_validate(sqlite_repo.pobierz_wykrycia(
            limit=limit, offset=offset, analysis_id=str(analysis_id) if analysis_id else None,
            priority=priority, rule_id=rule_id, query=query, sort_by=sort_by, sort_order=sort_order,
            analysis_date_from=analysis_date_from.isoformat() if analysis_date_from else None,
            analysis_date_to=analysis_date_to.isoformat() if analysis_date_to else None,
            grouped=True, source=source, category=category,
        ))
    except (sqlite3.Error, ValueError) as error:
        raise HTTPException(status_code=503, detail="Nie można odczytać wykryć.") from error


@app.get("/api/v1/findings/{finding_id}", response_model=Finding)
def read_finding(finding_id: UUID):
    try:
        saved = sqlite_repo.pobierz_wykrycie(str(finding_id))
        result = Finding.model_validate_json(saved) if saved is not None else None
    except (sqlite3.Error, ValueError) as error:
        raise HTTPException(status_code=503, detail="Nie można odczytać wykrycia.") from error
    if result is None:
        raise HTTPException(status_code=404, detail="Nie znaleziono wykrycia.")
    return result


@app.post(
    "/api/v1/analyses/{analysis_id}/reports", response_model=RaportZdarzen, status_code=201,
)
def generate_report(analysis_id: UUID, request: GenerateReportRequest):
    analysis = read_analysis(analysis_id)
    try:
        if request.finding_id:
            return reporting_service.generate_finding_report(analysis, str(request.finding_id))
        if request.finding_ids is not None:
            return reporting_service.generate_selection_report(analysis, "findings", [str(item) for item in request.finding_ids])
        if request.event_ids is not None:
            return reporting_service.generate_selection_report(analysis, "events", request.event_ids)
        if request.group_ids is not None:
            return reporting_service.generate_groups_report(analysis, request.group_ids)
        return reporting_service.generate_group_report(analysis, request.group_id)
    except TimeoutException as error:
        raise HTTPException(status_code=504, detail="Przekroczono czas oczekiwania na Ollamę.") from error
    except (ConnectionError, RequestError, ResponseError) as error:
        raise HTTPException(
            status_code=503,
            detail="Nie można wygenerować raportu. Sprawdź Ollamę i model qwen3:4b-instruct.",
        ) from error
    except (ValidationError, EmptyModelOutputError) as error:
        raise HTTPException(status_code=502, detail="Ollama zwróciła raport niezgodny ze schematem.") from error
    except ContradictoryModelOutputError as error:
        raise HTTPException(status_code=502, detail=f"Ollama zwróciła raport sprzeczny z metadanymi. Raportu nie zapisano. {error}") from error
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    except sqlite3.Error as error:
        raise HTTPException(status_code=503, detail="Nie można zapisać raportu.") from error


@app.get("/api/v1/reports", response_model=ReportHistory)
def list_reports(
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    host: str | None = Query(default=None, min_length=1, max_length=255),
    unknown_host: bool = False,
    report_id_query: str | None = Query(default=None, max_length=64),
    query: str | None = Query(default=None, max_length=512),
    report_kind: Literal["groups", "findings", "events", "legacy"] | None = None,
    finding_id: UUID | None = None,
    created_from: datetime | None = None,
    created_before: datetime | None = None,
):
    if host is not None and unknown_host:
        raise HTTPException(status_code=422, detail="Wybierz host lub filtr braku hosta.")
    if any(value is not None and value.tzinfo is None for value in (created_from, created_before)):
        raise HTTPException(status_code=422, detail="Daty muszą zawierać strefę czasową.")
    if created_from and created_before and created_from >= created_before:
        raise HTTPException(status_code=422, detail="Początek zakresu musi poprzedzać koniec.")
    try:
        return ReportHistory.model_validate(sqlite_repo.pobierz_historie_raportow(
            limit=limit, offset=offset, host=host, unknown_host=unknown_host,
            report_id_query=report_id_query.strip() if report_id_query else None,
            query=query.strip() if query else None, report_kind=report_kind,
            finding_id=str(finding_id) if finding_id else None,
            created_from=created_from.astimezone(timezone.utc).isoformat() if created_from else None,
            created_before=created_before.astimezone(timezone.utc).isoformat() if created_before else None,
        ))
    except (sqlite3.Error, ValueError, ValidationError) as error:
        raise HTTPException(status_code=503, detail="Nie można odczytać historii raportów.") from error


@app.get("/api/v1/reports/{report_id}")
def read_report(report_id: UUID):
    # Odczyt istniejących raportów przez moduł SQLite JF.
    if not sqlite_repo.SCIEZKA_BAZY.exists():
        raise HTTPException(status_code=404, detail="Nie znaleziono raportu.")
    try:
        report = sqlite_repo.pobierz_raport(str(report_id))
        data = json.loads(report) if report is not None else None
    except (sqlite3.Error, ValueError) as error:
        raise HTTPException(status_code=503, detail="Nie można odczytać raportu.") from error
    if report is None:
        raise HTTPException(status_code=404, detail="Nie znaleziono raportu.")
    return data
