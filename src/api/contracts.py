"""Validated HTTP request and response contracts for the SentrySearch API."""

from __future__ import annotations

from datetime import datetime
import math
from typing import Any, Literal
import unicodedata

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, field_validator
from src.core.research_plan import Depth, Methodology
from src.domain.evidence import (
    EvidenceAdmissibility as EvidenceAdmissibility,
    EvidenceIndicatorObservation as EvidenceIndicatorObservation,
    EvidenceSourceObservation as EvidenceSourceObservation,
)

from src.domain.reports import (
    AnalystDisposition,
    ClaimAttributionStatus,
    ClassificationStatus,
    EvidenceAdmissibilityStatus,
    EvaluationStatus,
    EvaluationVerdict,
    GenerationErrorCode,
    GenerationStage,
    ReportStatus,
    ReviewStatus,
)
from src.domain.versioning import SOURCE_LEADS_SCHEMA_VERSION

ReportSortKey = Literal[
    "created_at", "quality_score", "evaluation_verdict", "tool_name", "processing_time_ms"
]
SortDirection = Literal["asc", "desc"]
AnalyticsTimeRange = Literal["7d", "30d", "90d"]


ExploitationSignalTierLiteral = Literal[
    "going_wild",
    "confirmed_exploited",
    "weaponization_watch",
    "observed_in_reporting",
]


class SiblingSeedExploitationSignalModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tier: ExploitationSignalTierLiteral
    cisa_kev_listed: StrictBool = False
    enisa_euvd_exploited: StrictBool = False
    epss_percentile: float | None = Field(default=None, ge=0.0, le=1.0, allow_inf_nan=False)
    pre_auth_network: StrictBool = False
    frontline_mdr_count: StrictInt = Field(default=0, ge=0, le=50)
    waf_or_emergency_mitigation_cue: StrictBool = False

    @field_validator("epss_percentile", mode="before")
    @classmethod
    def validate_epss_percentile(cls, value: object) -> object:
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("epss_percentile must be a finite number between 0.0 and 1.0")
        numeric = float(value)
        if not math.isfinite(numeric) or numeric < 0.0 or numeric > 1.0:
            raise ValueError("epss_percentile must be a finite number between 0.0 and 1.0")
        return numeric


class SiblingSeedItemRequest(BaseModel):
    source_app: str = Field(
        ...,
        min_length=1,
        max_length=64,
        description="Originating sibling application identifier",
    )
    url: str = Field(
        ...,
        min_length=1,
        max_length=2048,
        description="External source URL for candidate discovery orientation only",
    )
    title: str | None = Field(default=None, max_length=500)
    summary: str | None = Field(default=None, max_length=1000)
    reporting_fragment: str | None = Field(default=None, max_length=64)
    cves: list[str] = Field(default_factory=list, max_length=50)
    published_at: str | None = Field(default=None, max_length=64)
    referenced_urls: list[str] = Field(default_factory=list, max_length=20)
    exploitation_signal: SiblingSeedExploitationSignalModel | None = None


class ReportCreate(BaseModel):
    tool_name: str = Field(
        ...,
        min_length=1,
        max_length=255,
        description="Single-line target name for threat intelligence analysis",
    )
    analysis_type: Literal["comprehensive", "quick", "custom"] = Field(
        default="comprehensive", description="Legacy analysis label"
    )
    methodology: Methodology = "threat_profile"
    depth: Depth = "standard"
    seed_context: list[SiblingSeedItemRequest] | None = Field(
        default=None,
        max_length=25,
        description="Optional sibling-app orientation seeds validated fail-closed",
    )

    @field_validator("tool_name", mode="before")
    @classmethod
    def normalize_tool_name(cls, value: object) -> object:
        return value.strip() if isinstance(value, str) else value

    @field_validator("tool_name")
    @classmethod
    def validate_tool_name(cls, value: str) -> str:
        if any(unicodedata.category(char) in {"Cc", "Zl", "Zp"} for char in value):
            raise ValueError("Target names must be single-line text without control characters")
        return value


class ReportResponse(BaseModel):
    id: str
    tool_name: str
    category: str
    threat_type: str
    classification_status: ClassificationStatus = ClassificationStatus.UNRECORDED
    claim_attribution_status: ClaimAttributionStatus = ClaimAttributionStatus.LEGACY
    claim_attribution_version: str | None = None
    evidence_admissibility_status: EvidenceAdmissibilityStatus = (
        EvidenceAdmissibilityStatus.UNASSESSED
    )
    evidence_admissibility_version: str | None = None
    quality_score: float | None
    created_at: datetime
    processing_time_ms: int = 0
    status: ReportStatus = ReportStatus.COMPLETED
    generation_stage: GenerationStage = GenerationStage.COMPLETED
    generation_failure_stage: GenerationStage | None = None
    generation_error_code: GenerationErrorCode | None = None
    generation_retryable: bool | None = None
    generation_failure: dict[str, Any] | None = None
    evaluation_status: EvaluationStatus = EvaluationStatus.UNRECORDED
    evaluation_verdict: EvaluationVerdict = EvaluationVerdict.UNRECORDED
    evaluation_schema_version: int | None = None
    checks_passed: int | None = None
    checks_total: int | None = None
    blocking_failures: int | None = None
    advisory_failures: int | None = None
    evaluation_error_code: str | None = None
    evaluation_attempts: int = 0
    evaluated_at: datetime | None = None
    review_status: ReviewStatus = ReviewStatus.NEEDS_EVALUATION
    analyst_disposition: AnalystDisposition = AnalystDisposition.UNREVIEWED
    eligible_for_judgment: bool = False
    eligible_for_acceptance: bool = False
    eligible_for_handoff: bool = False
    content_preview: str | None = None


class ReportSource(BaseModel):
    source_id: str | None = None
    title: str
    url: str
    domain: str
    access_date: str
    relevance_score: str
    content_type: str
    key_findings: str
    evidence_purpose: Literal["operational", "context_only", "excluded_non_operational"] | None = (
        None
    )
    evidence_disposition: Literal["admitted", "context_required", "excluded", "rejected"] | None = (
        None
    )
    evidence_reason: str | None = None
    evidence_rule_id: str | None = None
    evidence_snapshot_status: Literal["captured", "unavailable"] | None = None
    evidence_snapshot_sha256: str | None = None
    evidence_snapshot_captured_at: str | None = None
    evidence_snapshot_final_url: str | None = None
    evidence_page_age: str | None = None


class ModelRouteProvenance(BaseModel):
    requested_models: list[str] = Field(default_factory=list)
    requested_providers: list[str] = Field(default_factory=list)
    selected_models: list[str] = Field(default_factory=list)
    actual_models: list[str] = Field(default_factory=list)
    providers: list[str] = Field(default_factory=list)
    used_fallback: bool = False
    request_count: int = Field(default=0, ge=0)
    attempts: list[dict[str, Any]] = Field(default_factory=list)


class ClaimAttributionEntry(BaseModel):
    claim_class: Literal[
        "threat_activity",
        "forensic_artifact",
        "detection_indicator",
        "mitigation_action",
    ]
    claim: str
    evidence_role: Literal["direct_evidence", "general_practice"] | None = None
    source_ids: list[str] = Field(default_factory=list)
    supporting_evidence: list[dict[str, str]] = Field(default_factory=list)


class AnalystDispositionEvent(BaseModel):
    id: str
    disposition: Literal["accepted", "needs_revision", "rejected"]
    note: str | None = None
    evaluation_attempt: int = Field(ge=0)
    created_at: datetime
    is_current: bool


class AnalystDispositionCreate(BaseModel):
    disposition: Literal["accepted", "needs_revision", "rejected"]
    note: str | None = Field(default=None, max_length=1000)

    @field_validator("note", mode="before")
    @classmethod
    def normalize_note(cls, value: object) -> object:
        if not isinstance(value, str):
            return value
        return value.strip() or None


class ReportDetail(ReportResponse):
    markdown_content: str | None = None
    threat_data: dict[str, Any] | None = None
    web_sources: list[ReportSource] = Field(default_factory=list)
    search_tags: list[str] = Field(default_factory=list)
    generation_route: ModelRouteProvenance | None = None
    research_route: ModelRouteProvenance | None = None
    synthesis_route: ModelRouteProvenance | None = None
    evaluation_route: ModelRouteProvenance | None = None
    quality_assessment: dict[str, Any] | None = None
    claim_attributions: list[ClaimAttributionEntry] = Field(default_factory=list)
    evidence_admissibility: EvidenceAdmissibility | None = None
    current_disposition: AnalystDispositionEvent | None = None
    disposition_history: list[AnalystDispositionEvent] = Field(default_factory=list)


class SourceLeadEntryResponse(BaseModel):
    url: str
    title: str
    domain: str
    access_date: str | None = None
    evidence_role: str | None = None


class FailedCheckRemediationResponse(BaseModel):
    check_id: str
    section: str
    severity: Literal["blocking", "advisory"]
    remediation_hint: str


class SourceLeadsResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    schema_name: str = Field(
        default="sentrysearch.source_leads",
        alias="schema",
        serialization_alias="schema",
    )
    schema_version: int = SOURCE_LEADS_SCHEMA_VERSION
    report_id: str
    target: str
    created_at: str
    evaluation_status: str
    evaluation_verdict: str | None = None
    review_status: str
    eligible_for_handoff: bool
    epistemic_notice: str
    failed_checks: list[FailedCheckRemediationResponse] = Field(default_factory=list)
    sources: list[SourceLeadEntryResponse] = Field(default_factory=list)


class ReportBatchRequest(BaseModel):
    report_ids: list[str] = Field(..., min_length=1, max_length=100)
    include_content: bool = True

    @field_validator("report_ids")
    @classmethod
    def normalize_report_ids(cls, value: list[str]) -> list[str]:
        normalized: list[str] = []
        for report_id in value:
            cleaned = report_id.strip()
            if not cleaned:
                raise ValueError("Report IDs must not be blank")
            normalized.append(cleaned)
        return normalized


class ReportBatchResponse(BaseModel):
    reports: list[ReportDetail]


class SearchFilters(BaseModel):
    query: str | None = Field(default=None, max_length=500)
    threat_types: list[str] = Field(default_factory=list, max_length=50)
    date_range_days: int | None = Field(default=None, ge=1, le=3650)
    min_quality_score: float | None = Field(default=None, ge=0, le=5)
    tags: list[str] = Field(default_factory=list, max_length=50)
    statuses: list[ReportStatus] = Field(default_factory=list, max_length=10)
    review_statuses: list[ReviewStatus] = Field(default_factory=list, max_length=10)
    evaluation_verdicts: list[EvaluationVerdict] = Field(default_factory=list, max_length=10)
    analyst_dispositions: list[AnalystDisposition] = Field(default_factory=list, max_length=10)
    requires_action: bool = False
    eligible_for_handoff: bool = False


class PaginationParams(BaseModel):
    page: int = Field(default=1, ge=1)
    limit: int = Field(default=20, ge=1, le=100)
    sort_by: ReportSortKey = "created_at"
    sort_order: SortDirection = "desc"


ConnectionBasisLiteral = Literal[
    "same_cve",
    "cites_prior_source",
    "shared_indicator",
    "inferred_30d_thread",
]


class SiblingSeedSummaryResponse(BaseModel):
    producer: Literal["sentrydigest", "sentryinsight", "grcinsight"]
    source_url: str
    match_key: str
    title: str | None = None
    summary: str | None = None
    reporting_fragment: str | None = None
    cve_ids: list[str] = Field(default_factory=list)
    published_at: str | None = None
    referenced_urls: list[str] = Field(default_factory=list)
    exploitation_signal: SiblingSeedExploitationSignalModel | None = None


class SiblingSeedConnectionEdgeResponse(BaseModel):
    newer_source_url: str
    newer_match_key: str
    newer_producer: Literal["sentrydigest", "sentryinsight", "grcinsight"]
    earlier_source_url: str
    earlier_match_key: str
    earlier_producer: Literal["sentrydigest", "sentryinsight", "grcinsight"]
    basis: ConnectionBasisLiteral
    epistemic_label: str
    days_apart: int = Field(ge=0)
    shared_terms: list[str] = Field(min_length=1)
    corroborating_terms: list[str] = Field(default_factory=list)


class SiblingSeedThreadResponse(BaseModel):
    thread_id: str
    days_span: int = Field(ge=0)
    earliest_published_at: str | None = None
    latest_published_at: str | None = None
    producers: list[Literal["sentrydigest", "sentryinsight", "grcinsight"]]
    bases: list[ConnectionBasisLiteral]
    shared_terms: list[str]
    seeds: list[SiblingSeedSummaryResponse] = Field(min_length=1)
    edges: list[SiblingSeedConnectionEdgeResponse]
    epistemic_disclosure: str
    orientation_only: Literal[True] = True
    admissible_as_direct_evidence: Literal[False] = False
    requires_live_snapshot_capture: Literal[True] = True


class SiblingSeedThreadReportResponse(BaseModel):
    window_days: int = Field(default=30, ge=1)
    epistemic_disclosure: str
    orientation_only: Literal[True] = True
    admissible_as_direct_evidence: Literal[False] = False
    requires_live_snapshot_capture: Literal[True] = True
    threads: list[SiblingSeedThreadResponse] = Field(default_factory=list)
    unclustered_seeds: list[SiblingSeedSummaryResponse] = Field(default_factory=list)


class FreshnessAdvisoryMatchResponse(BaseModel):
    seed: SiblingSeedSummaryResponse
    basis: ConnectionBasisLiteral
    matched_bases: list[ConnectionBasisLiteral] = Field(min_length=1)
    epistemic_label: str
    days_after_report: int = Field(ge=0)
    shared_terms: list[str] = Field(min_length=1)
    corroborating_terms: list[str] = Field(default_factory=list)
    reason: str


class DossierFreshnessAdvisoryResponse(BaseModel):
    report_id: str
    tool_name: str
    report_vintage_at: str
    status: Literal["current", "review_recommended"]
    review_recommended: bool
    window_days: int = Field(default=30, ge=1)
    summary: str
    epistemic_disclosure: str
    read_only: Literal[True] = True
    mutates_saved_report: Literal[False] = False
    orientation_only: Literal[True] = True
    admissible_as_direct_evidence: Literal[False] = False
    requires_live_snapshot_capture: Literal[True] = True
    preserved_report_status: str | None = None
    preserved_evaluation_verdict: str | None = None
    preserved_analyst_disposition: str | None = None
    matches: list[FreshnessAdvisoryMatchResponse] = Field(default_factory=list)
