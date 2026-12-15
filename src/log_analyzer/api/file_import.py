"""Import bez buforowania całego pliku w Streamlit ani request.body()."""

import csv
import io
from typing import Literal

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import HTMLResponse
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

from log_analyzer.contracts import (
    AnalysisImportResult, AnalysisSourceOptions, AnalyzeRequest, MAX_LOG_LINES,
    MixedAnalyzeRequest, ModelPredictionRequest,
)
from log_analyzer.detection.model_analysis import analyze_model_request, build_model_analysis
from log_analyzer.detection.model_inference import predict_with_model
from log_analyzer.detection.model_registry import list_models
from log_analyzer.detection.model_selection import detect_model
from log_analyzer.parsing.file_input import LogFileReader, LogImportError, MAX_FILE_BYTES
from log_analyzer.api.pages import dashboard_page


TRACE_CSV_MAX_BYTES = 10 * 1024 * 1024


def _trace_request(lines: list[str], model_id: str, bytes_received: int) -> ModelPredictionRequest:
    if bytes_received > TRACE_CSV_MAX_BYTES:
        raise ValueError("CSV TraceBench może mieć maksymalnie 10 MB.")
    reader = csv.reader(io.StringIO("\n".join(lines)), strict=True)
    header = next(reader, None)
    if not header or header[0] != "TaskID" or len(header) < 2:
        raise ValueError("CSV TraceBench musi zawierać nagłówek TaskID i kolumny cech.")
    rows, item_ids = [], []
    for row in reader:
        if reader.line_num != len(rows) + 2:
            raise ValueError("Każdy rekord CSV TraceBench musi mieścić się w jednej linii.")
        if len(row) != len(header):
            raise ValueError("Wiersz CSV ma inną liczbę kolumn niż nagłówek.")
        try:
            rows.append([float(value) if value.strip() else 0.0 for value in row[1:]])
        except ValueError as error:
            raise ValueError("CSV TraceBench zawiera wartość, która nie jest liczbą.") from error
        item_ids.append(row[0])
        if len(rows) > 100:
            raise ValueError("CSV TraceBench może zawierać maksymalnie 100 wierszy danych.")
    if not rows:
        raise ValueError("CSV TraceBench nie zawiera wierszy danych.")
    return ModelPredictionRequest(model_id=model_id, feature_names=header[1:],
                                  feature_rows=rows, item_ids=item_ids)


def _default_model(source: str, models: list[dict]) -> dict | None:
    compatible = [model for model in models if model["dataset"] == source and model["available"]]
    preferences = {
        "HDFS_v1": "hdfs_v1_count_logreg",
        "HDFS_v3 TraceBench": "hdfs_v3_tracebench_linearsvc",
    }
    preferred = preferences.get(source)
    return next((model for model in compatible if model["model_id"] == preferred),
                compatible[0] if compatible else None)


def build_file_import_router(analyze_and_save, analyze_mixed_and_save, save_analysis) -> APIRouter:
    router = APIRouter()

    @router.get("/import", response_class=HTMLResponse, include_in_schema=False)
    def import_page():
        page = dashboard_page("import.html")
        page = page.replace("__MAX_BYTES__", str(MAX_FILE_BYTES)).replace("__MAX_LINES__", str(MAX_LOG_LINES))
        return HTMLResponse(page)

    @router.get("/file-upload-component", response_class=HTMLResponse, include_in_schema=False)
    def file_upload_component_page():
        page = dashboard_page("file_upload_component.html")
        return HTMLResponse(page.replace("__MAX_BYTES__", str(MAX_FILE_BYTES)))

    @router.post("/api/v1/analyze/file", response_model=AnalysisImportResult, openapi_extra={
        "requestBody": {"required": True, "content": {"application/octet-stream": {
            "schema": {"type": "string", "format": "binary"}}}},
    })
    async def analyze_file(
        request: Request,
        source: str = Query(default="auto", max_length=100),
        log_format: Literal["hdfs", "ssh"] | None = None,
        model_id: str = Query(default="auto", max_length=100),
        source_timezone: str | None = Query(default=None, max_length=100),
        source_year: int | None = Query(default=None, ge=1900, le=2100),
        data_scope: Literal["unknown", "sample", "complete"] = "unknown",
    ):
        reader = LogFileReader()
        try:
            options = AnalysisSourceOptions(log_format=log_format or "hdfs", source_timezone=source_timezone,
                                            source_year=source_year, data_scope=data_scope)
            if declared_size := request.headers.get("content-length"):
                try:
                    size = int(declared_size)
                    if size < 0:
                        raise ValueError
                except ValueError as error:
                    raise HTTPException(422, "Niepoprawna długość przesyłanego pliku.") from error
                reader.check_size(size)
            async for chunk in request.stream():
                reader.feed(chunk)
            lines = reader.finish()
            if source == "mixed":
                if (model_id != "auto" or log_format is not None or source_timezone or source_year is not None
                        or data_scope != "unknown"):
                    raise ValueError("Tryb mieszany nie przyjmuje modelu, formatu, strefy, roku ani deklaracji kompletności.")
                result = await run_in_threadpool(analyze_mixed_and_save, MixedAnalyzeRequest(logs=lines),
                                                 source_line_numbers=reader.source_line_numbers)
                return AnalysisImportResult(analysis_id=result.analysis_id, event_count=len(result.events),
                                            finding_count=len(result.findings))
            if source == "auto" and log_format is not None:
                # Jawny format parsera działa także bez dostępnych artefaktów modeli.
                payload = AnalyzeRequest(logs=lines, model_id=model_id, **options.model_dump())
                result = await run_in_threadpool(analyze_and_save, payload,
                                                 source_line_numbers=reader.source_line_numbers)
                return AnalysisImportResult(analysis_id=result.analysis_id, event_count=len(result.events),
                                            finding_count=len(result.findings))
            available_models = [item for item in list_models() if item["available"]]
            if source == "auto":
                if model_id != "auto":
                    selected = next((item for item in available_models if item["model_id"] == model_id), None)
                elif lines[0].startswith("TaskID,") or lines[0] == "TaskID":
                    selected = _default_model("HDFS_v3 TraceBench", available_models)
                else:
                    detected = detect_model(lines[:100], "raw")
                    selected = next((item for item in available_models
                                     if item["model_id"] == detected.get("model_id")), None)
                    if not detected.get("model_id"):
                        raise ValueError(f"{detected['reason']} Wybierz format ręcznie.")
                if selected is None:
                    if model_id != "auto":
                        raise ValueError("Wybrany model jest nieznany lub jego artefakt jest niedostępny.")
                    raise ValueError("Nie rozpoznano dostępnego modelu dla tego pliku. Wybierz format ręcznie.")
            elif model_id == "auto":
                if source == "Thunderbird":
                    raise ValueError("Dla Thunderbird wybierz konkretny model ręcznie; modele mają różne ograniczenia.")
                selected = _default_model(source, available_models)
            else:
                selected = next((item for item in available_models
                                 if item["model_id"] == model_id and item["dataset"] == source), None)
            if selected is None:
                raise ValueError("Brak dostępnego modelu dla wskazanego formatu. Wybierz inny format.")

            selected_id = selected["model_id"]
            parser_format = "hdfs" if selected["input_type"] in {"hdfs_logs", "hdfs_event_sequences"} else (
                "ssh" if selected_id == "ssh_outlier" else None
            )
            if log_format is not None and log_format != parser_format:
                raise ValueError("Wybrany format parsera nie odpowiada wejściu wskazanego modelu.")
            if source == "auto":
                source = selected["dataset"]
            if parser_format:
                options = AnalysisSourceOptions(log_format=parser_format, source_timezone=source_timezone,
                                                source_year=source_year, data_scope=data_scope)
                payload = AnalyzeRequest(logs=lines, model_id=selected_id, **options.model_dump())
                result = await run_in_threadpool(analyze_and_save, payload,
                                                 source_line_numbers=reader.source_line_numbers)
            else:
                if selected["input_type"] == "trace_features":
                    prediction_request = _trace_request(lines, selected_id, reader.bytes_received)
                    prediction = await run_in_threadpool(predict_with_model, prediction_request)
                    result = build_model_analysis(source, lines[1:], prediction, prediction_request.item_ids,
                                                  data_scope, inspect_messages=False,
                                                  source_line_numbers=reader.source_line_numbers[1:])
                else:
                    prediction_request = ModelPredictionRequest(model_id=selected_id, logs=lines, data_scope=data_scope)
                    result = await run_in_threadpool(analyze_model_request, prediction_request, predict_with_model,
                                                     source_line_numbers=reader.source_line_numbers)
                if source_timezone is not None or source_year is not None:
                    result.warnings.append(
                        "Dla tego źródła nie zastosowano konfiguracji roku ani strefy czasowej. "
                        "Wyodrębniony czas źródłowy pozostaje bez przeliczenia na UTC."
                    )
                await run_in_threadpool(save_analysis, result)
        except csv.Error as error:
            raise HTTPException(422, "Niepoprawna składnia CSV TraceBench.") from error
        except LogImportError as error:
            raise HTTPException(error.status_code, str(error)) from error
        except ValidationError as error:
            raise HTTPException(422, "Sprawdź format, strefę czasową i rok źródła.") from error
        except ValueError as error:
            raise HTTPException(422, str(error)) from error
        except FileNotFoundError as error:
            raise HTTPException(503, "Artefakt wybranego modelu jest niedostępny.") from error
        except (OSError, EOFError, ImportError, AttributeError) as error:
            raise HTTPException(503, "Nie można wczytać artefaktu modelu. Sprawdź jego wersje bibliotek.") from error
        return AnalysisImportResult(analysis_id=result.analysis_id, event_count=len(result.events),
                                    finding_count=len(result.findings))

    return router
