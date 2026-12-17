"""Wspólne kontrakty API, raportowania i dashboardu."""

from datetime import date, datetime
from typing import Annotated, Literal
from uuid import UUID
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, ConfigDict, Field, FiniteFloat, StringConstraints, field_validator, model_validator

MAX_LOG_LINE_CHARS = 10000
MAX_LOG_LINES = 10000
MAX_AUTO_REPORTS = 10
LogLine = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=MAX_LOG_LINE_CHARS)]


class AnalysisSourceOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")

    log_format: Literal["hdfs", "ssh"] = "hdfs"
    source_timezone: str | None = Field(default=None, max_length=100)
    source_year: int | None = Field(default=None, ge=1900, le=2100)
    data_scope: Literal["unknown", "sample", "complete"] = "unknown"

    @field_validator("source_timezone")
    @classmethod
    def validate_timezone(cls, value):
        if value is not None:
            try:
                ZoneInfo(value)
            except (ZoneInfoNotFoundError, ValueError) as error:
                raise ValueError("Podaj poprawną strefę źródła, np. Europe/Warsaw lub UTC.") from error
        return value


class AnalyzeRequest(AnalysisSourceOptions):
    logs: list[LogLine] = Field(min_length=1, max_length=MAX_LOG_LINES)
    model_id: str = Field(default="auto", min_length=1, max_length=100)
    generate_reports: bool = False
    report_mode: Literal["per_finding", "combined"] = "per_finding"


class MixedAnalyzeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    logs: list[LogLine] = Field(min_length=1, max_length=MAX_LOG_LINES)
    generate_reports: bool = False
    report_mode: Literal["per_finding", "combined"] = "per_finding"


class ModelCatalogItem(BaseModel):
    model_id: str
    title: str
    dataset: str
    task: str
    input_type: str
    training_type: Literal["supervised", "unsupervised"]
    note: str
    available: bool
    metrics: dict | None = None
    source_id: str = ""
    source_title: str = ""
    source_description: str = ""
    input_format: str = ""
    input_format_title: str = ""
    input_description: str = ""
    preferred: bool = False


class ModelCatalogResponse(BaseModel):
    models: list[ModelCatalogItem]


class ModelDetectionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    logs: list[LogLine] = Field(min_length=1, max_length=100)
    log_format: Literal["hdfs", "ssh", "raw"] = "raw"


class ModelDetectionResponse(BaseModel):
    model_id: str | None = None
    title: str | None = None
    confidence: Literal["high", "medium", "unknown"]
    reason: str
    input_type: str | None = None


class ModelPredictionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    model_id: str = Field(min_length=1, max_length=100)
    data_scope: Literal["unknown", "sample", "complete"] = "unknown"
    logs: list[LogLine] | None = Field(default=None, min_length=1, max_length=MAX_LOG_LINES)
    feature_rows: list[list[FiniteFloat]] | None = Field(default=None, min_length=1, max_length=100)
    feature_names: list[str] | None = Field(default=None, min_length=1, max_length=3000)
    item_ids: list[str] | None = Field(default=None, max_length=100)
    generate_reports: bool = False
    report_mode: Literal["per_finding", "combined"] = "per_finding"

    @model_validator(mode="after")
    def require_one_input(self):
        if (self.logs is None) == (self.feature_rows is None):
            raise ValueError("Podaj dokładnie jedno wejście: logs albo feature_rows.")
        if self.feature_rows is not None and self.feature_names is None:
            raise ValueError("Wiersze TraceBench wymagają uporządkowanych nazw kolumn feature_names.")
        if self.feature_rows is None and (self.feature_names is not None or self.item_ids is not None):
            raise ValueError("Nazwy kolumn i identyfikatory wierszy dotyczą tylko wejścia TraceBench.")
        if self.item_ids is not None:
            if len(self.item_ids) != len(self.feature_rows or []):
                raise ValueError("Liczba TaskID nie zgadza się z liczbą wierszy TraceBench.")
            if any(not item_id.strip() for item_id in self.item_ids) or len(set(self.item_ids)) != len(self.item_ids):
                raise ValueError("Każdy TaskID musi być niepusty i unikalny.")
        return self


class ModelPredictionItem(BaseModel):
    item_id: str
    label: str
    priority: Literal["low", "medium", "high", "critical"] | None = None
    score: float | None = None
    score_type: str
    source_preview: str | None = None
    event_count: int | None = Field(default=None, ge=0)
    source_lines: list[int] | None = None


class ModelUnscoredItem(BaseModel):
    item_id: str
    scope: Literal["line", "group", "group_input"]
    reason: str
    source_lines: list[int] = Field(default_factory=list)


class ModelPredictionResponse(BaseModel):
    model_id: str
    title: str
    dataset: str
    task: str
    training_type: Literal["supervised", "unsupervised"]
    detection_status: Literal["completed", "partial"]
    input_count: int
    predicted_count: int
    anomaly_count: int
    predictions: list[ModelPredictionItem]
    note: str
    warnings: list[str] = Field(default_factory=list)
    unscored_items: list[ModelUnscoredItem] = Field(default_factory=list)
    evaluation_mode: Literal["standard", "experimental"] = "standard"


class AnalysisImportResult(BaseModel):
    analysis_id: str
    event_count: int
    finding_count: int


class NormalizedEvent(BaseModel):
    event_id: str
    raw: str
    timestamp: str | None = None
    timestamp_raw: str | None = None
    host: str | None = None
    component: str
    message: str
    template: str
    template_id: int
    block_ids: list[str] = Field(default_factory=list)
    parameters: dict[str, str] = Field(default_factory=dict)
    source_line: int | None = None
    log_level: str | None = None
    event_type: str = "other"
    timestamp_local: str | None = None
    timezone_source: Literal["log", "configuration", "unknown"] = "unknown"
    time_issue: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    node_ip: str | None = None
    target_ip: str | None = None
    other_ips: list[str] = Field(default_factory=list)
    decision_source: Literal["rules", "model", "unscored"] | None = None
    decision_model_id: str | None = None


class EventGroup(BaseModel):
    group_id: str
    event_ids: list[str]
    ml_prediction: Literal["normal", "anomaly"] | None = None
    ml_label: str | None = None
    ml_score: float | None = Field(default=None, ge=0, le=1)
    ml_outlier_score: float | None = None
    ml_priority: Literal["low", "medium", "high", "critical"] | None = None
    ml_score_type: str | None = None
    model_version: str | None = None
    ml_evaluation_mode: Literal["standard", "experimental"] | None = None


class RuleDefinition(BaseModel):
    rule_id: str
    version: str
    name: str
    description: str
    category: Literal["security", "infrastructure", "diagnostic"] | None = None
    log_sources: list[str] = Field(default_factory=list)
    availability: Literal["active", "requires_source"] | None = None
    required_fields: list[str] = Field(default_factory=list)
    false_positives: str | None = None
    origin: str | None = None


class Finding(BaseModel):
    finding_id: str
    analysis_id: str
    rule_ids: list[str]
    title: str
    reason: str
    source: Literal["rules", "ml", "both"] = "rules"
    priority: Literal["unassessed", "low", "medium", "high", "critical"] = "unassessed"
    priority_is_provisional: bool = True
    event_ids: list[str] = Field(min_length=1)
    source_lines: list[int] = Field(default_factory=list)
    node: str | None = None
    time_from: str | None = None
    time_to: str | None = None
    time_basis: Literal["utc", "source_local", "unknown"] = "unknown"
    score: float | None = Field(default=None, ge=0, le=1)
    model_version: str | None = None
    rules_version: str = "hdfs-rules-v1"
    details: dict[str, str | int] = Field(default_factory=dict)
    rule_definitions: list[RuleDefinition] = Field(default_factory=list)


class AnalysisSummary(BaseModel):
    analysis_id: str
    created_at: datetime | None = None
    log_format: str | None = None


class AnalysisHistory(BaseModel):
    analyses: list[AnalysisSummary]
    total: int = Field(ge=0)
    limit: int
    offset: int


class FindingOrigin(BaseModel):
    analysis: AnalysisSummary | None = None
    group_ids: list[str] = Field(default_factory=list)


class FindingHistory(BaseModel):
    findings: list[Finding]
    total: int
    limit: int
    offset: int
    origins: dict[str, FindingOrigin] = Field(default_factory=dict)


class FindingAnalysisGroup(BaseModel):
    analysis_id: str
    created_at: datetime | None
    findings: list[Finding]
    continued_from_previous: bool = False
    continues_on_next: bool = False


class GroupedFindingHistory(BaseModel):
    groups: list[FindingAnalysisGroup]
    total: int
    limit: int
    offset: int


class AnalysisResponse(BaseModel):
    analysis_id: str
    log_format: str = "hdfs"
    events: list[NormalizedEvent]
    groups: list[EventGroup]
    detection_status: Literal["not_configured", "not_run", "completed", "partial"] = "not_configured"
    reporting_status: Literal["not_run", "no_findings", "completed", "partial", "failed"] = "not_run"
    reports: list["RaportZdarzen"] = Field(default_factory=list)
    warnings: list[str]
    diagnostics: list[str] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    unscored_items: list[ModelUnscoredItem] = Field(default_factory=list)
    rules_status: Literal["completed", "unsupported", "not_run"] = "not_run"
    processing_status: Literal["completed"] = "completed"
    source_timezone: str | None = None
    source_year: int | None = None
    data_scope: Literal["unknown", "sample", "complete"] = "unknown"
    selected_model_id: str | None = None
    selected_model_title: str | None = None


class GenerateReportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    group_id: str | None = Field(default=None, min_length=1, max_length=512)
    group_ids: list[Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=512)]] | None = Field(default=None, min_length=1, max_length=10000)
    finding_id: UUID | None = None
    finding_ids: list[UUID] | None = Field(default=None, min_length=1, max_length=10000)
    event_ids: list[Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=512)]] | None = Field(default=None, min_length=1, max_length=10000)

    @model_validator(mode="after")
    def one_report_source(self):
        if sum(value is not None for value in (self.group_id, self.group_ids, self.finding_id, self.finding_ids, self.event_ids)) != 1:
            raise ValueError("Wybierz dokładnie jedno źródło raportu: grupy, wykrycia albo wpisy.")
        for values in (self.group_ids, self.finding_ids, self.event_ids):
            if values is not None and len(set(values)) != len(values):
                raise ValueError("Identyfikatory wybranych elementów nie mogą się powtarzać.")
        return self


ReportText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
EvidenceText = Annotated[str, StringConstraints(strip_whitespace=False, min_length=1)]


class OpisRaportu(BaseModel):
    """Pola generowane przez LLM; nagłówki i numerację zapewnia aplikacja."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    obserwacja: ReportText = Field(description="Najważniejsze fakty wynikające z przekazanych zdarzeń.")
    powod_wskazania: ReportText = Field(description="Wyjaśnienie przekazanego wykrycia albo informacja o ręcznym opisie bez detekcji.")
    ograniczenia_oceny: list[ReportText] = Field(max_length=5, description="Konkretne braki danych i granice wnioskowania; pusta lista, gdy nie stwierdzono dodatkowych ograniczeń.")
    zalecenia: list[ReportText] = Field(min_length=2, max_length=3, description="Dwa lub trzy konkretne zalecenia weryfikacyjne, bez numeracji w treści elementów.")


class UstrukturyzowanaTrescRaportu(OpisRaportu):
    schema_version: Literal[2] = 2
    kluczowe_zdarzenia: list[EvidenceText] = Field(min_length=1)


class TrescRaportu(BaseModel):
    """Starszy format zachowany do odczytu istniejących raportów."""
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    podsumowanie: str = Field(min_length=1)
    kluczowe_zdarzenia: list[str] = Field(min_length=1)
    rekomendacja: str = Field(min_length=1)


class RelatedFinding(BaseModel):
    finding_id: str
    title: str
    reason: str
    source: Literal["rules", "ml", "both"]
    rule_ids: list[str]
    model_version: str | None = None
    shared_event_ids: list[str]
    shared_source_lines: list[int]


class ReportPreparation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    events_with_source_time: int = Field(ge=0)
    events_with_utc: int = Field(ge=0)
    events_with_host: int = Field(ge=0)
    events_without_timezone: int = Field(ge=0)
    data_scope: Literal["unknown", "sample", "complete"] = "unknown"
    validation_scope: Literal["selected_metadata_checks", "selected_fact_checks"] = "selected_metadata_checks"


class RaportZdarzen(BaseModel):
    model_config = ConfigDict(extra="forbid")

    report_id: UUID
    created_at: datetime
    event_ids: list[str] = Field(min_length=1)
    host: str | None
    liczba_zdarzen: int = Field(ge=1)
    liczba_zdarzen_bez_czasu: int = Field(ge=0)
    czas_od: datetime | None
    czas_do: datetime | None
    tresc: UstrukturyzowanaTrescRaportu | TrescRaportu
    analysis_id: str | None = None
    group_id: str | None = None
    group_ids: list[str] = Field(default_factory=list)
    hosts: list[str] = Field(default_factory=list)
    liczba_zdarzen_bez_hosta: int = Field(default=0, ge=0)
    generation_mode: Literal["manual", "automatic"] = "manual"
    finding: Finding | None = None
    related_findings: list[RelatedFinding] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    report_kind: Literal["groups", "findings", "events"] | None = None
    source_group_ids: list[str] = Field(default_factory=list)
    czas_zrodlowy_od: str | None = None
    czas_zrodlowy_do: str | None = None
    llm_input_mode: Literal["full", "aggregated"] = "full"
    llm_event_ids: list[str] = Field(default_factory=list)
    llm_omitted_events: int = Field(default=0, ge=0)
    prompt_version: str | None = None
    llm_model: str | None = None
    uwagi_weryfikacji: list[str] = Field(default_factory=list)
    preparation: ReportPreparation | None = None

    @model_validator(mode="after")
    def preparation_matches_report(self):
        facts = self.preparation
        if facts is None:
            return self
        if any(value > self.liczba_zdarzen for value in (
            facts.events_with_source_time, facts.events_with_utc, facts.events_with_host, facts.events_without_timezone,
        )):
            raise ValueError("Liczniki przygotowania raportu nie mogą przekraczać liczby zdarzeń.")
        if facts.events_with_utc > facts.events_with_source_time or facts.events_without_timezone > facts.events_with_source_time - facts.events_with_utc:
            raise ValueError("Liczniki czasu źródłowego, UTC i nieustalonej strefy są sprzeczne.")
        if facts.events_with_utc != self.liczba_zdarzen - self.liczba_zdarzen_bez_czasu:
            raise ValueError("Licznik UTC jest niezgodny z metadanymi raportu.")
        if facts.events_with_host != self.liczba_zdarzen - self.liczba_zdarzen_bez_hosta:
            raise ValueError("Licznik hostów jest niezgodny z metadanymi raportu.")
        return self


AnalysisResponse.model_rebuild()


class ReportSummary(BaseModel):
    report_id: UUID
    created_at: datetime
    host: str | None
    hosts: list[str] = Field(default_factory=list)
    liczba_zdarzen_bez_hosta: int = Field(default=0, ge=0)
    # Starsze wpisy mogą zawierać tylko podstawowe metadane.
    liczba_zdarzen: int | None = Field(default=None, ge=1)
    podsumowanie: str = ""
    report_kind: Literal["groups", "findings", "events", "legacy"] = "legacy"
    group_ids: list[str] = Field(default_factory=list)
    highest_priority: Literal["unassessed", "low", "medium", "high", "critical"] | None = None
    priority_counts: dict[str, int] = Field(default_factory=dict)


class ReportHistory(BaseModel):
    reports: list[ReportSummary]
    total: int = Field(ge=0)
    known_hosts: list[str]
    known_host_count: int = Field(ge=0)
    latest_created_at: datetime | None
    limit: int
    offset: int


class DetectionMetrics(BaseModel):
    precision: float = Field(ge=0, le=1)
    recall: float = Field(ge=0, le=1)
    f1: float = Field(ge=0, le=1)
    accuracy: float | None = Field(default=None, ge=0, le=1)
    roc_auc: float | None = Field(default=None, ge=0, le=1)
    average_precision: float | None = Field(default=None, ge=0, le=1)
    per_class: dict[str, dict[str, float]] = Field(default_factory=dict)
    confusion_matrix: list[list[int]]
    n: int = Field(ge=1)

    @model_validator(mode="after")
    def validate_matrix(self):
        matrix = self.confusion_matrix
        if len(matrix) != 2 or any(len(row) != 2 for row in matrix):
            raise ValueError("Macierz pomyłek musi mieć rozmiar 2 × 2, w kolejności klas [0, 1].")
        if any(value < 0 for row in matrix for value in row):
            raise ValueError("Macierz pomyłek nie może zawierać ujemnych wartości.")
        if sum(sum(row) for row in matrix) != self.n:
            raise ValueError("Liczba przykładów nie zgadza się z macierzą pomyłek.")
        return self


class ExperimentSplit(BaseModel):
    train: int = Field(ge=1)
    val: int = Field(default=0, ge=0)
    test: int = Field(default=0, ge=0)


class ExperimentResult(BaseModel):
    model: str = Field(min_length=1)
    date: date
    dataset: str = Field(default="Nie podano", min_length=1)
    data_source: Literal["synthetic", "loghub", "unknown"] = "unknown"
    class_labels: list[int] = Field(default_factory=lambda: [0, 1])
    split: ExperimentSplit
    validation: DetectionMetrics | None = None
    test: DetectionMetrics | None = None

    @model_validator(mode="after")
    def validate_experiment(self):
        if self.class_labels != [0, 1]:
            raise ValueError("Oczekiwana kolejność klas: 0 — normalne, 1 — anomalie.")
        if self.validation is None and self.test is None:
            raise ValueError("Eksperyment musi zawierać metryki walidacyjne albo testowe.")
        if self.validation and self.validation.n != self.split.val:
            raise ValueError("Rozmiar walidacji nie zgadza się z podziałem danych.")
        if self.test and self.test.n != self.split.test:
            raise ValueError("Rozmiar ocenianej części nie zgadza się z podziałem danych.")
        return self


class EvaluationResults(BaseModel):
    experiments: list[ExperimentResult] = Field(default_factory=list)
