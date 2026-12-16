"""SentrySearch FastAPI application."""

from contextlib import asynccontextmanager
from copy import deepcopy
from dataclasses import dataclass
from enum import StrEnum
import logging
import time
from unittest.mock import NonCallableMock
import uuid
from urllib.parse import urlsplit
from fastapi import FastAPI, HTTPException, Query, Depends, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from typing import Annotated, List, Optional, Dict, Any
from datetime import datetime, timedelta, timezone
import uvicorn
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

from src.storage.report_service import (
    EvaluationRetryOutcome,
    ReportStorageService,
    report_service,
)
from src.storage.database import db_manager
from src.storage.retained_content import retained_content_reader
from src.core.report_content_policy import (
    ARTIFACT_POLICY_ALLOWED,
    load_checked_report,
    public_report_content,
    reader_safe_threat_data,
)
from src.core.eval_calibration import build_judge_calibration, resolve_record_review_status
from src.core.sample_bounds import half_width
from src.core.threat_profile_generator import ThreatProfileGenerator
from src.core.report_evaluator import evaluate_saved_report
from src.core.markdown_generator import generate_markdown
from src.core.evidence_admissibility import (
    ContentPolicyExclusion,
    assert_no_virtual_event_promotions,
    contains_virtual_event_promotion,
    reader_evidence_admissibility,
)
from src.core.generation_failures import (
    PersistenceFailureError,
    ProfileOutputError,
    ReportGenerationExecutionError,
    build_generation_failure,
)
from src.core.source_leads import build_source_leads_package
from src.core.source_ledger import (
    CLAIM_ATTRIBUTION_SCHEMA_VERSION,
    SourceLedgerError,
    canonicalize_profile_sources,
)
from src.core.workspace_context import (
    PriorWorkspaceContext,
    SiblingSeedBundle,
    build_prior_workspace_context,
    serialize_sibling_seed_bundle,
    validate_sibling_seed_context,
)
from src.auth.supabase_auth import AuthenticatedUser, verify_jwt_token
from src.api.contracts import (
    AnalystDispositionCreate,
    AnalystDispositionEvent,
    ClaimAttributionEntry,
    EvidenceAdmissibility,
    PaginationParams,
    ReportBatchRequest,
    ReportBatchResponse,
    ReportCreate,
    ReportDetail,
    ReportResponse,
    ReportSource,
    ReportSortKey,
    SearchFilters,
    SiblingSeedItemRequest,
    SortDirection,
    SourceLeadsResponse,
)
from src.domain.model_routes import generation_fallback_state
from src.execution.config import ExecutionMode, execution_mode_from_environment
from src.domain.execution import GenerationLease, GenerationLeaseLost
from src.domain.report_access import ReportAccessScope
from src.domain.report_admission import ReportAdmissionLimitError
from src.domain.reports import (
    READER_STATE_VERSION,
    AnalystDisposition,
    ClaimAttributionStatus,
    ClassificationStatus,
    EvidenceAdmissibilityStatus,
    EvaluationStatus,
    EvaluationVerdict,
    GenerationErrorCode,
    GenerationProgress,
    GenerationRouteScope,
    GenerationStage,
    ReportAnalyticsRecord,
    ReportStatus,
    ReviewStatus,
    coerce_evaluation_status,
    derive_generation_route_scope,
    derive_review_status,
    extract_evaluation_summary_metrics,
    is_handoff_eligible,
    is_judgment_eligible,
    is_reuse_eligible,
)

logger = logging.getLogger(__name__)


class ServiceHealthState(StrEnum):
    """Explicit liveness states reported by /api/health."""

    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNHEALTHY = "unhealthy"


class ServiceReadinessState(StrEnum):
    """Explicit deployment-readiness states reported by /api/ready."""

    READY = "ready"
    UNREADY = "unready"


@dataclass(frozen=True, slots=True)
class ServiceProbeResult:
    """HTTP status and payload derived from a service health or readiness probe."""

    status_code: int
    payload: Dict[str, Any]

    def to_response(self) -> Dict[str, Any] | JSONResponse:
        if self.status_code == 200:
            return self.payload
        return JSONResponse(status_code=self.status_code, content=self.payload)


def derive_health_probe(
    *,
    database_connected: bool | None,
    timestamp: datetime | None = None,
) -> ServiceProbeResult:
    """Derive the /api/health response from the database connectivity check."""

    if database_connected is None:
        return ServiceProbeResult(
            status_code=503,
            payload={
                "status": ServiceHealthState.UNHEALTHY.value,
                "error": "Health check failed",
            },
        )
    state = ServiceHealthState.HEALTHY if database_connected else ServiceHealthState.DEGRADED
    probe_time = (timestamp or datetime.now(timezone.utc)).isoformat()
    return ServiceProbeResult(
        status_code=200,
        payload={
            "status": state.value,
            "database": "connected" if database_connected else "disconnected",
            "timestamp": probe_time,
        },
    )


def derive_readiness_probe(
    *,
    database_connected: bool | None,
    schema_compatible: bool | None = None,
) -> ServiceProbeResult:
    """Derive the /api/ready response from connectivity and schema compatibility checks."""

    if database_connected is None:
        return ServiceProbeResult(
            status_code=503,
            payload={
                "status": ServiceReadinessState.UNREADY.value,
                "error": "Readiness check failed",
            },
        )
    if not database_connected:
        return ServiceProbeResult(
            status_code=503,
            payload={
                "status": ServiceReadinessState.UNREADY.value,
                "database": "disconnected",
            },
        )
    if not schema_compatible:
        return ServiceProbeResult(
            status_code=503,
            payload={
                "status": ServiceReadinessState.UNREADY.value,
                "schema": "incompatible",
            },
        )
    return ServiceProbeResult(
        status_code=200,
        payload={
            "status": ServiceReadinessState.READY.value,
            "database": "connected",
            "schema": "compatible",
        },
    )


ACTIVE_GENERATION_STAGES: tuple[GenerationStage, ...] = (
    GenerationStage.QUEUED,
    GenerationStage.RESEARCHING,
    GenerationStage.SYNTHESIZING,
    GenerationStage.VALIDATING,
    GenerationStage.FINALIZING,
)
GENERATION_STAGE_RANK: dict[GenerationStage, int] = {
    stage: rank for rank, stage in enumerate(ACTIVE_GENERATION_STAGES)
}
TERMINAL_GENERATION_STAGES: frozenset[GenerationStage] = frozenset(
    {GenerationStage.COMPLETED, GenerationStage.FAILED}
)


def next_monotonic_generation_stage(
    current_stage: GenerationStage | None,
    candidate_stage: GenerationStage,
) -> GenerationStage | None:
    """Return ``candidate_stage`` only for a strictly forward non-terminal advance.

    Terminal stages (``completed``, ``failed``) and backward or duplicate active
    stages return ``None`` so progress callbacks never regress or finalize rows.
    """

    if candidate_stage in TERMINAL_GENERATION_STAGES:
        return None
    candidate_rank = GENERATION_STAGE_RANK.get(candidate_stage)
    if candidate_rank is None:
        return None
    if current_stage is None:
        return candidate_stage
    if current_stage in TERMINAL_GENERATION_STAGES:
        return None
    current_rank = GENERATION_STAGE_RANK.get(current_stage)
    if current_rank is not None and candidate_rank <= current_rank:
        return None
    return candidate_stage


class MonotonicStageProgressRecorder:
    """Persist strictly forward non-terminal generation stage updates."""

    def __init__(
        self,
        report_id: str,
        *,
        generation_lease: GenerationLease | None = None,
        initial_stage: GenerationStage = GenerationStage.QUEUED,
    ) -> None:
        self._report_id = report_id
        self._generation_lease = generation_lease
        self.current_stage: GenerationStage = initial_stage

    def record(self, update: GenerationProgress) -> bool:
        next_stage = next_monotonic_generation_stage(self.current_stage, update.stage)
        if next_stage is None:
            return False
        report_service.update_generation_stage(
            self._report_id,
            next_stage.value,
            generation_lease=self._generation_lease,
        )
        self.current_stage = next_stage
        return True

    def __call__(self, update: GenerationProgress) -> None:
        self.record(update)


def require_execution_admission() -> ExecutionMode:
    """Fail before reserving work; configuration errors never select legacy work."""

    try:
        mode = execution_mode_from_environment()
    except ValueError:
        logger.error("Execution admission configuration is invalid")
        raise HTTPException(status_code=503, detail="New work is unavailable") from None
    if mode == "paused":
        raise HTTPException(status_code=503, detail="New work is paused")
    return mode


@asynccontextmanager
async def lifespan(_app: FastAPI):
    from src.storage.config import is_deployed

    def _startup_checks() -> None:
        db_manager.require_schema()
        if is_deployed():
            report_service.s3_manager.require_available()

    await run_in_threadpool(_startup_checks)
    yield


# Initialize FastAPI app
app = FastAPI(
    title="SentrySearch API",
    description="Threat Intelligence Platform API",
    version="1.0.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    lifespan=lifespan,
)

# CORS middleware for frontend integration
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://localhost:3003",
        "https://sentry-search.vercel.app",
        "https://sentrysearch.ricomanifesto.com",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Helper functions
def get_pagination_params(
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    sort_by: ReportSortKey = Query("created_at"),
    sort_order: SortDirection = Query("desc"),
) -> PaginationParams:
    return PaginationParams(page=page, limit=limit, sort_by=sort_by, sort_order=sort_order)


def internal_server_error(message: str, exc: Exception) -> HTTPException:
    """Log internal errors while returning a stable client-safe message."""
    logger.exception("%s: %s", message, exc)
    return HTTPException(status_code=500, detail=message)


def get_report_user_id(user: AuthenticatedUser) -> str | None:
    """Return the user constraint for report reads, or none for admins."""
    if user.metadata.get("role") == "admin":
        return None
    return user.id


def get_report_access_scope(user: AuthenticatedUser) -> str | ReportAccessScope:
    """Translate verified admin authority explicitly for ID operations."""
    return ReportAccessScope.ALL if get_report_user_id(user) is None else user.id


def get_quality_score(report: Dict[str, Any]) -> float | None:
    score = report.get("quality_score")
    return float(score) if score is not None else None


def get_report_label(report: Dict[str, Any], field: str) -> str:
    return report.get(field) or "unknown"


def get_report_status(report: Dict[str, Any]) -> ReportStatus:
    return ReportStatus(report.get("status") or ReportStatus.COMPLETED.value)


def get_generation_stage(report: Dict[str, Any]) -> GenerationStage:
    raw_stage = report.get("generation_stage")
    if raw_stage:
        try:
            return GenerationStage(raw_stage)
        except ValueError:
            logger.warning("Unknown stored generation stage: %s", raw_stage)
    status = get_report_status(report)
    return (
        GenerationStage.QUEUED
        if status is ReportStatus.GENERATING
        else GenerationStage(status.value)
    )


def get_evaluation_status(report: Dict[str, Any]) -> EvaluationStatus:
    return coerce_evaluation_status(
        report.get("evaluation_status"),
        quality_score=get_quality_score(report),
        quality_assessment=get_quality_assessment(report),
    )


def get_quality_assessment(report: Dict[str, Any]) -> Dict[str, Any] | None:
    assessment = report.get("quality_assessment")
    if isinstance(assessment, dict):
        return assessment
    threat_data = report.get("threat_data")
    if isinstance(threat_data, dict) and isinstance(threat_data.get("_quality_assessment"), dict):
        return threat_data["_quality_assessment"]
    return None


def get_evidence_admissibility(report: Dict[str, Any]) -> Dict[str, Any] | None:
    """Return only an explicitly persisted or profile-owned safety assessment."""

    assessment = report.get("evidence_admissibility")
    if isinstance(assessment, dict):
        return assessment
    threat_data = report.get("threat_data")
    if isinstance(threat_data, dict) and isinstance(threat_data.get("evidenceAdmissibility"), dict):
        return threat_data["evidenceAdmissibility"]
    return None


def get_validated_evidence_admissibility(
    report: Dict[str, Any],
) -> EvidenceAdmissibility | None:
    """Validate the persisted safety record before publishing it on the API."""

    assessment = get_evidence_admissibility(report)
    if assessment is None:
        return None
    # reader_evidence_admissibility validates the full raw audit before filtering.
    return EvidenceAdmissibility.model_validate(reader_evidence_admissibility(assessment))


async def load_retained_contents(reports: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    keys = [
        report["_markdown_s3_key"]
        for report in reports
        if report.get("_markdown_s3_key") and report.get("markdown_content") is None
    ]
    if not keys:
        return [dict(report) for report in reports]
    bodies = await retained_content_reader.read_many(
        keys, report_service.s3_manager.download_content
    )
    return [
        (
            {**report, "markdown_content": bodies[report["_markdown_s3_key"]]}
            if report.get("_markdown_s3_key") in bodies and report.get("markdown_content") is None
            else dict(report)
        )
        for report in reports
    ]


def _needs_retained_markdown(report: Dict[str, Any]) -> bool:
    return bool(report.get("_markdown_s3_key") and report.get("markdown_content") is None)


def _validate_retained_markdown(snapshot: Dict[str, Any], public: Dict[str, Any]) -> None:
    markdown_content = snapshot.get("markdown_content")
    if markdown_content is None:
        raise RuntimeError("Retained report content has not been loaded")
    if contains_virtual_event_promotion(markdown_content):
        raise ContentPolicyExclusion("Report contains an excluded virtual-event promotion")
    public["markdown_content"] = markdown_content


async def _checked_report_projection(
    report: Dict[str, Any],
) -> tuple[Dict[str, Any], Dict[str, Any]]:
    """Validate and project a report once, loading retained Markdown only when needed."""

    public = await run_in_threadpool(public_report_content, report)
    if _needs_retained_markdown(report):
        [snapshot] = await load_retained_contents([report])
        await run_in_threadpool(_validate_retained_markdown, snapshot, public)
        return snapshot, public
    return dict(report), public


async def checked_report_snapshot(report: Dict[str, Any]) -> Dict[str, Any]:
    snapshot, _ = await _checked_report_projection(report)
    return snapshot


def markdown_policy_allows(report: Dict[str, Any]) -> bool:
    """The stored content-policy decision for the row's current Markdown artifact.

    A row with Markdown and no ``allowed`` decision (``excluded``, ``unknown``,
    or not yet reconciled) fails closed. No object is read.
    """

    if not report.get("_markdown_s3_key"):
        return True
    return report.get("_markdown_policy_status") == ARTIFACT_POLICY_ALLOWED


def stored_reader_state(report: Dict[str, Any]) -> Dict[str, Any] | None:
    """Reader state written by the writers, when it is at the current version."""

    if report.get("reader_state_version") != READER_STATE_VERSION:
        return None
    try:
        return {
            "review_status": ReviewStatus(report["review_status"]),
            "eligible_for_judgment": bool(report["eligible_for_judgment"]),
            "eligible_for_acceptance": bool(report["eligible_for_acceptance"]),
            "eligible_for_handoff": bool(report["eligible_for_handoff"]),
        }
    except (KeyError, TypeError, ValueError):
        return None


def _report_response_fields_from_checked(
    report: Dict[str, Any],
    *,
    sources: List[ReportSource] | None = None,
) -> Dict[str, Any]:
    """Project a policy-checked stored row through the shared lifecycle contract."""

    quality_score = get_quality_score(report)
    assessment = get_quality_assessment(report)
    evaluation_status = get_evaluation_status(report)
    eval_metrics = extract_evaluation_summary_metrics(
        evaluation_status=evaluation_status,
        quality_score=quality_score,
        quality_assessment=assessment,
    )
    report_status = get_report_status(report)
    evidence_admissibility = get_evidence_admissibility(report)
    try:
        evidence_status = EvidenceAdmissibilityStatus(
            report.get("evidence_admissibility_status")
            or (
                evidence_admissibility.get("status") if evidence_admissibility is not None else None
            )
            or EvidenceAdmissibilityStatus.UNASSESSED.value
        )
    except ValueError:
        evidence_status = EvidenceAdmissibilityStatus.BLOCKED
    attribution_version = str(report.get("claim_attribution_version") or "").strip() or None
    if (
        evidence_status is EvidenceAdmissibilityStatus.PASSED
        and attribution_version != CLAIM_ATTRIBUTION_SCHEMA_VERSION
    ):
        evidence_status = EvidenceAdmissibilityStatus.UNASSESSED
    analyst_disposition = AnalystDisposition(
        report.get("analyst_disposition") or AnalystDisposition.UNREVIEWED.value
    )
    # Writers store reader state in the writing transaction. Rows that have not
    # been reconciled to the current version (unreachable after a release)
    # derive it here from the same domain rules.
    reader_state = stored_reader_state(report)
    if reader_state is None:
        resolved_sources = sources if sources is not None else get_report_sources(report)
        reader_state = {
            "review_status": derive_review_status(
                report_status=report_status,
                evaluation_status=evaluation_status,
                quality_score=quality_score,
                quality_assessment=assessment,
                source_count=len(resolved_sources),
                evidence_admissibility_status=evidence_status,
            ),
            "eligible_for_judgment": is_judgment_eligible(
                report_status=report_status,
                evaluation_status=evaluation_status,
                quality_score=quality_score,
                quality_assessment=assessment,
            ),
            "eligible_for_acceptance": is_reuse_eligible(
                report_status=report_status,
                evaluation_status=evaluation_status,
                quality_score=quality_score,
                evidence_admissibility_status=evidence_status,
                quality_assessment=assessment,
            ),
            "eligible_for_handoff": is_handoff_eligible(
                report_status=report_status,
                evaluation_status=evaluation_status,
                quality_score=quality_score,
                evidence_admissibility_status=evidence_status,
                analyst_disposition=analyst_disposition,
                quality_assessment=assessment,
            ),
        }
    return {
        "id": report["id"],
        "tool_name": report["tool_name"],
        "category": get_report_label(report, "category"),
        "threat_type": get_report_label(report, "threat_type"),
        "classification_status": ClassificationStatus(
            report.get("classification_status") or ClassificationStatus.UNRECORDED.value
        ),
        "claim_attribution_status": ClaimAttributionStatus(
            report.get("claim_attribution_status") or ClaimAttributionStatus.LEGACY.value
        ),
        "claim_attribution_version": attribution_version,
        "evidence_admissibility_status": evidence_status,
        "evidence_admissibility_version": report.get("evidence_admissibility_version")
        or (
            evidence_admissibility.get("schemaVersion")
            if evidence_admissibility is not None
            else None
        ),
        "quality_score": quality_score,
        "created_at": report["created_at"],
        "processing_time_ms": report.get("processing_time_ms") or 0,
        "status": report_status,
        "generation_stage": get_generation_stage(report),
        "generation_failure_stage": report.get("generation_failure_stage"),
        "generation_error_code": report.get("generation_error_code"),
        "generation_retryable": report.get("generation_retryable"),
        "generation_failure": report.get("generation_failure"),
        "evaluation_status": evaluation_status,
        "evaluation_verdict": eval_metrics["evaluation_verdict"],
        "evaluation_schema_version": eval_metrics["evaluation_schema_version"],
        "checks_passed": eval_metrics["checks_passed"],
        "checks_total": eval_metrics["checks_total"],
        "blocking_failures": eval_metrics["blocking_failures"],
        "advisory_failures": eval_metrics["advisory_failures"],
        "evaluation_error_code": report.get("evaluation_error_code"),
        "evaluation_attempts": report.get("evaluation_attempts") or 0,
        "evaluated_at": report.get("evaluated_at"),
        "review_status": reader_state["review_status"],
        "analyst_disposition": analyst_disposition,
        "eligible_for_judgment": reader_state["eligible_for_judgment"],
        "eligible_for_acceptance": reader_state["eligible_for_acceptance"],
        "eligible_for_handoff": reader_state["eligible_for_handoff"],
        "content_preview": report.get("content_preview"),
    }


def report_response_fields(report: Dict[str, Any]) -> Dict[str, Any]:
    """Project one stored row through the same lifecycle contract on every surface."""

    public_report_content(report)
    return _report_response_fields_from_checked(report)


def _project_report_collection(
    reports: List[Dict[str, Any]],
) -> tuple[list[tuple[Dict[str, Any], Dict[str, Any]]], int]:
    """Synchronously project collection rows without reading retained objects."""

    projected = []
    excluded_count = 0
    for report in reports:
        if not markdown_policy_allows(report):
            excluded_count += 1
            continue
        try:
            fields = report_response_fields(report)
        except ContentPolicyExclusion:
            excluded_count += 1
            continue
        projected.append((report, fields))
    return projected, excluded_count


async def report_collection_fields(
    reports: List[Dict[str, Any]],
) -> tuple[list[tuple[Dict[str, Any], Dict[str, Any]]], int]:
    """Project each stored record, omitting only explicit content-policy exclusions.

    Collections never read report objects: the Markdown policy decision is
    stored on the artifact row when the artifact is written.
    """

    return await run_in_threadpool(_project_report_collection, reports)


RECENT_ACTIVITY_SCAN_LIMIT = 100


def _recent_report_fields_sync(
    *, limit: int, stored_total: int, user_id: Optional[str]
) -> tuple[list[tuple[Dict[str, Any], Dict[str, Any]]], int, bool]:
    """Fill a feed from at most 100 stored rows; disclose an incomplete scan."""
    visible: list[tuple[Dict[str, Any], Dict[str, Any]]] = []
    excluded_count = 0
    offset = 0
    scan_limit = min(stored_total, RECENT_ACTIVITY_SCAN_LIMIT)
    while len(visible) < limit and offset < scan_limit:
        remaining = min(limit - len(visible), scan_limit - offset)
        rows = report_service.list_reports(
            limit=remaining, offset=offset, sort_by="created_at", sort_order="desc", user_id=user_id
        )
        if not rows:
            return visible, excluded_count, False
        projected, excluded = _project_report_collection(rows)
        visible.extend(projected)
        excluded_count += excluded
        offset += len(rows)
        if len(rows) < remaining:
            return visible, excluded_count, False
    return visible, excluded_count, len(visible) < limit and offset < stored_total


async def recent_report_fields(
    *, limit: int, stored_total: int, user_id: Optional[str]
) -> tuple[list[tuple[Dict[str, Any], Dict[str, Any]]], int, bool]:
    """Fill a feed from at most 100 stored rows; disclose an incomplete scan."""
    return await run_in_threadpool(
        _recent_report_fields_sync,
        limit=limit,
        stored_total=stored_total,
        user_id=user_id,
    )


def _count_report_windows(
    *,
    user_id: Optional[str],
    windows: Dict[str, Dict[str, Any]],
) -> Dict[str, int]:
    """Batch window counts in one SQL call when ReportStorageService exposes count_report_windows."""

    batched_counter = getattr(report_service, "count_report_windows", None)
    if (
        type(report_service) is ReportStorageService
        and "count_reports" not in vars(report_service)
        and callable(batched_counter)
    ):
        counts = batched_counter(user_id=user_id, windows=windows)
        return {name: int(counts[name]) for name in windows}
    return {
        name: report_service.count_reports(user_id=user_id, **filters)
        for name, filters in windows.items()
    }


def _use_batched_report_fetch() -> bool:
    """Use ReportStorageService.get_reports_batch unless tests supply a minimal stub."""

    if isinstance(report_service, ReportStorageService):
        if "get_reports_batch" in vars(report_service):
            return callable(report_service.get_reports_batch)
        return "get_report" not in vars(report_service)
    if isinstance(report_service, NonCallableMock):
        children = getattr(report_service, "_mock_children", {})
        return "get_reports_batch" in vars(report_service) or "get_reports_batch" in children
    return callable(getattr(report_service, "get_reports_batch", None))


def _use_transactional_evaluation_retry() -> bool:
    """Use single-transaction prepare_evaluation_retry unless test doubles patch the 3-method seam."""

    return (
        type(report_service) is ReportStorageService
        and "get_report" not in vars(report_service)
        and "has_runtime_dispatch" not in vars(report_service)
        and "begin_report_evaluation" not in vars(report_service)
        and callable(getattr(report_service, "prepare_evaluation_retry", None))
    )


def _use_batched_search_filters() -> bool:
    """Use single-session get_search_filter_options unless individual filter methods are patched."""

    return (
        type(report_service) is ReportStorageService
        and "get_unique_threat_types" not in vars(report_service)
        and "get_unique_categories" not in vars(report_service)
        and "get_popular_tags" not in vars(report_service)
        and callable(getattr(report_service, "get_search_filter_options", None))
    )


def _use_batched_dashboard_aggregates() -> bool:
    """Use consolidated get_dashboard_aggregates unless aggregate methods are patched on the service."""

    if type(report_service) is not ReportStorageService:
        return False
    patched_methods = {
        "count_reports",
        "count_report_windows",
        "get_threat_type_stats",
        "get_quality_score_distribution",
        "list_analytics_records",
        "get_dashboard_review_counts",
    }
    if any(name in vars(report_service) for name in patched_methods):
        return False
    return callable(getattr(report_service, "get_dashboard_aggregates", None))


def _dashboard_review_counts(*, user_id: Optional[str]) -> Dict[str, Any]:
    """Compute dashboard scored, attention, and v2 verdict totals in SQL when available."""

    review_counter = getattr(report_service, "get_dashboard_review_counts", None)
    if (
        type(report_service) is ReportStorageService
        and "list_analytics_records" not in vars(report_service)
        and callable(review_counter)
    ):
        counts = review_counter(user_id=user_id)
        gate_passed = int(counts.get("gate_passed_reports", 0))
        gate_needs_enhancement = int(counts.get("gate_needs_enhancement_reports", 0))
        gate_failed = int(counts.get("gate_failed_reports", 0))
        evaluated_v2 = int(
            counts.get(
                "evaluated_v2_reports",
                gate_passed + gate_needs_enhancement + gate_failed,
            )
        )
        rubric_pass_rate = counts.get("rubric_pass_rate")
        if rubric_pass_rate is None and evaluated_v2 > 0:
            rubric_pass_rate = gate_passed / evaluated_v2
        return {
            "scored_reports": int(counts["scored_reports"]),
            "needs_attention_reports": int(counts["needs_attention_reports"]),
            "evaluated_v2_reports": evaluated_v2,
            "gate_passed_reports": gate_passed,
            "gate_needs_enhancement_reports": gate_needs_enhancement,
            "gate_failed_reports": gate_failed,
            "legacy_likert_reports": int(counts.get("legacy_likert_reports", 0)),
            "rubric_pass_rate": rubric_pass_rate,
        }

    records = report_service.list_analytics_records(
        created_after=datetime(1970, 1, 1, tzinfo=timezone.utc),
        user_id=user_id,
    )
    scored_reports = sum(record.quality_score is not None for record in records)
    needs_attention_reports = sum(
        analytics_review_status(record)
        in (ReviewStatus.NEEDS_ATTENTION, ReviewStatus.NEEDS_EVALUATION)
        for record in records
    )
    return {
        "scored_reports": scored_reports,
        "needs_attention_reports": needs_attention_reports,
        **_verdict_overview_counts(records),
    }


def _build_report_detail(
    report: Dict[str, Any],
    *,
    public_content: Dict[str, Any],
    include_content: bool,
) -> ReportDetail:
    """Assemble ReportDetail from an already-validated public projection without duplicate passes."""

    sources = get_report_sources(report)
    fields = _report_response_fields_from_checked(report, sources=sources)
    projected_audit = get_evidence_admissibility(public_content)
    validated_admissibility = (
        EvidenceAdmissibility.model_validate(projected_audit)
        if projected_audit is not None
        else None
    )
    quality_assessment = public_content.get("quality_assessment")
    if not isinstance(quality_assessment, dict):
        quality_assessment = None
    return ReportDetail(
        **fields,
        markdown_content=report.get("markdown_content") if include_content else None,
        threat_data=public_content.get("threat_data"),
        web_sources=sources,
        search_tags=report.get("search_tags", []),
        generation_route=report.get("generation_route"),
        research_route=report.get("research_route"),
        synthesis_route=report.get("synthesis_route"),
        evaluation_route=report.get("evaluation_route"),
        quality_assessment=quality_assessment,
        claim_attributions=get_claim_attributions(report),
        evidence_admissibility=validated_admissibility,
        current_disposition=report.get("current_disposition"),
        disposition_history=report.get("disposition_history", []),
    )


def analytics_review_status(record: ReportAnalyticsRecord) -> ReviewStatus:
    """The stored review state; records built without one derive it."""

    return resolve_record_review_status(record)


def _filter_reader_threat_distribution(raw_stats: Dict[str, int]) -> Dict[str, int]:
    """Keep prohibited free-text labels out of aggregate reader surfaces."""
    return {
        label: count
        for label, count in raw_stats.items()
        if not contains_virtual_event_promotion(label)
    }


def reader_threat_distribution(user_id: Optional[str] = None) -> Dict[str, int]:
    """Keep prohibited free-text labels out of aggregate reader surfaces."""
    return _filter_reader_threat_distribution(report_service.get_threat_type_stats(user_id=user_id))


def get_report_sources(report: Dict[str, Any]) -> List[ReportSource]:
    """Return a stable source-evidence contract, including for older report rows."""

    raw_sources = report.get("web_sources")
    if not isinstance(raw_sources, list) or not raw_sources:
        threat_data = report.get("threat_data")
        if isinstance(threat_data, dict):
            web_search_sources = threat_data.get("webSearchSources")
            if isinstance(web_search_sources, dict):
                raw_sources = web_search_sources.get("primarySources")

    if not isinstance(raw_sources, list):
        return []

    normalized: List[ReportSource] = []
    for source in raw_sources:
        if not isinstance(source, dict):
            continue
        url = str(source.get("url") or "").strip()
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            continue
        normalized.append(
            ReportSource(
                source_id=(
                    str(source.get("source_id") or source.get("sourceId") or "").strip() or None
                ),
                title=str(source.get("title") or parsed.netloc),
                url=url,
                domain=str(source.get("domain") or parsed.netloc),
                access_date=str(source.get("access_date") or source.get("accessDate") or "Unknown"),
                relevance_score=str(
                    source.get("relevance_score") or source.get("relevanceScore") or "Unknown"
                ),
                content_type=str(
                    source.get("content_type") or source.get("contentType") or "Unknown"
                ),
                key_findings=str(
                    source.get("key_findings")
                    or source.get("keyFindings")
                    or "No findings recorded"
                ),
                evidence_purpose=(source.get("evidence_purpose") or source.get("evidencePurpose")),
                evidence_disposition=(
                    source.get("evidence_disposition") or source.get("evidenceDisposition")
                ),
                evidence_reason=(source.get("evidence_reason") or source.get("evidenceReason")),
                evidence_rule_id=(source.get("evidence_rule_id") or source.get("evidenceRuleId")),
                evidence_snapshot_status=(
                    source.get("evidence_snapshot_status") or source.get("evidenceSnapshotStatus")
                ),
                evidence_snapshot_sha256=(
                    source.get("evidence_snapshot_sha256") or source.get("evidenceSnapshotSha256")
                ),
                evidence_snapshot_captured_at=(
                    source.get("evidence_snapshot_captured_at")
                    or source.get("evidenceSnapshotCapturedAt")
                ),
                evidence_snapshot_final_url=(
                    source.get("evidence_snapshot_final_url")
                    or source.get("evidenceSnapshotFinalUrl")
                ),
                evidence_page_age=(
                    source.get("evidence_page_age") or source.get("evidencePageAge")
                ),
            )
        )
    return normalized


def get_claim_attributions(report: Dict[str, Any]) -> List[ClaimAttributionEntry]:
    """Return only explicit versioned claim links; never infer them for legacy records."""

    if report.get("claim_attribution_status") != ClaimAttributionStatus.ATTRIBUTED.value:
        return []
    threat_data = report.get("threat_data")
    attribution = threat_data.get("claimAttribution") if isinstance(threat_data, dict) else None
    raw_claims = attribution.get("claims") if isinstance(attribution, dict) else None
    if not isinstance(raw_claims, list):
        return []
    normalized: List[ClaimAttributionEntry] = []
    for claim in raw_claims:
        if not isinstance(claim, dict):
            continue
        normalized.append(
            ClaimAttributionEntry(
                claim_class=claim.get("claimClass"),
                claim=str(claim.get("claim") or ""),
                evidence_role=claim.get("evidenceRole"),
                source_ids=[str(source_id) for source_id in claim.get("sourceIds") or []],
                supporting_evidence=[
                    {
                        "source_id": str(support.get("sourceId") or ""),
                        "excerpt": str(support.get("excerpt") or ""),
                        "snapshot_sha256": str(support.get("snapshotSha256") or ""),
                    }
                    for support in claim.get("supportingEvidence") or []
                    if isinstance(support, dict)
                ],
            )
        )
    return normalized


def build_analytics_trends(
    records: List[ReportAnalyticsRecord], *, start_date: datetime, days: int
) -> Dict[str, List[Dict[str, Any]]]:
    """Derive stable analytics series from persisted report observations."""

    dates = [(start_date + timedelta(days=offset)).date() for offset in range(days + 1)]
    daily_counts = {date: 0 for date in dates}
    processing_by_date: Dict[Any, List[int]] = {date: [] for date in dates}
    threat_counts: Dict[str, int] = {}
    quality_buckets = {
        "4.0-5.0": 0,
        "3.0-3.9": 0,
        "2.0-2.9": 0,
        "1.0-1.9": 0,
        "0.0-0.9": 0,
    }
    verdict_counts = {verdict.value: 0 for verdict in EvaluationVerdict}

    for record in records:
        report_date = record.created_at.date()
        if report_date in daily_counts:
            daily_counts[report_date] += 1
            if record.processing_time_ms is not None:
                processing_by_date[report_date].append(record.processing_time_ms)
        if record.threat_type and not contains_virtual_event_promotion(record.threat_type):
            threat_counts[record.threat_type] = threat_counts.get(record.threat_type, 0) + 1
        if record.quality_score is not None:
            score = record.quality_score
            if score >= 4:
                quality_buckets["4.0-5.0"] += 1
            elif score >= 3:
                quality_buckets["3.0-3.9"] += 1
            elif score >= 2:
                quality_buckets["2.0-2.9"] += 1
            elif score >= 1:
                quality_buckets["1.0-1.9"] += 1
            else:
                quality_buckets["0.0-0.9"] += 1
        verdict_counts[record.evaluation_verdict.value] += 1

    threat_total = sum(threat_counts.values())
    quality_total = sum(quality_buckets.values())
    verdict_total = sum(verdict_counts.values())
    return {
        "daily_reports": [
            {"date": date.isoformat(), "count": daily_counts[date]} for date in dates
        ],
        "threat_type_distribution": [
            {
                "threat_type": threat_type,
                "count": count,
                "percentage": (count / threat_total * 100) if threat_total else 0.0,
            }
            for threat_type, count in sorted(
                threat_counts.items(), key=lambda item: (-item[1], item[0])
            )[:10]
        ],
        "quality_score_distribution": [
            {
                "range": label,
                "count": count,
                "percentage": (count / quality_total * 100) if quality_total else 0.0,
            }
            for label, count in quality_buckets.items()
        ],
        "evaluation_verdict_distribution": [
            {
                "verdict": verdict,
                "count": count,
                "percentage": (count / verdict_total * 100) if verdict_total else 0.0,
            }
            for verdict, count in verdict_counts.items()
        ],
        "processing_time_trends": [
            {
                "date": date.isoformat(),
                "avg_time_ms": (
                    sum(processing_by_date[date]) / len(processing_by_date[date])
                    if processing_by_date[date]
                    else 0.0
                ),
            }
            for date in dates
        ],
    }


def _verdict_overview_counts(records: List[ReportAnalyticsRecord]) -> Dict[str, Any]:
    verdicts = [record.evaluation_verdict for record in records]
    gate_passed_reports = sum(v is EvaluationVerdict.PASS for v in verdicts)
    gate_needs_enhancement_reports = sum(v is EvaluationVerdict.NEEDS_ENHANCEMENT for v in verdicts)
    gate_failed_reports = sum(v is EvaluationVerdict.FAIL for v in verdicts)
    evaluated_v2_reports = (
        gate_passed_reports + gate_needs_enhancement_reports + gate_failed_reports
    )
    legacy_likert_reports = sum(v is EvaluationVerdict.LEGACY_LIKERT for v in verdicts)
    rubric_pass_rate = (
        gate_passed_reports / evaluated_v2_reports if evaluated_v2_reports > 0 else None
    )
    return {
        "evaluated_v2_reports": evaluated_v2_reports,
        "gate_passed_reports": gate_passed_reports,
        "gate_needs_enhancement_reports": gate_needs_enhancement_reports,
        "gate_failed_reports": gate_failed_reports,
        "legacy_likert_reports": legacy_likert_reports,
        "rubric_pass_rate": rubric_pass_rate,
    }


# Stored quality scores are the evaluator's weighted mean of 0-5 rubric scores.
QUALITY_SCORE_MIN = 0.0
QUALITY_SCORE_MAX = 5.0
# Two-sided 95% intervals for per-route mean quality.
ROUTE_QUALITY_DELTA = 0.05


def build_route_performance(records: List[ReportAnalyticsRecord]) -> List[Dict[str, Any]]:
    """Compare reader-visible quality and latency by recorded generation route.

    Each scored route carries a distribution-free (Hoeffding) 95% interval for
    its mean quality, and names the routes whose intervals do not overlap, so
    small samples are not read as a route ranking.
    """

    grouped: Dict[str, List[ReportAnalyticsRecord]] = {
        "primary": [],
        "fallback": [],
        "legacy_aggregate": [],
        "unrecorded": [],
    }
    for record in records:
        if record.status is not ReportStatus.COMPLETED:
            continue
        if record.generation_route_scope is GenerationRouteScope.LEGACY_AGGREGATE:
            route = "legacy_aggregate"
        elif record.generation_route_scope is GenerationRouteScope.SYNTHESIS:
            route = (
                "fallback"
                if record.generation_used_fallback is True
                else "primary" if record.generation_used_fallback is False else "unrecorded"
            )
        else:
            route = "unrecorded"
        grouped[route].append(record)

    intervals: Dict[str, tuple[float, float]] = {}
    pass_rate_intervals: Dict[str, tuple[float, float]] = {}
    results = []
    for route, route_records in grouped.items():
        quality_scores = [
            record.quality_score for record in route_records if record.quality_score is not None
        ]
        processing_times = [
            record.processing_time_ms
            for record in route_records
            if record.processing_time_ms is not None
        ]
        avg_quality: Optional[float] = None
        quality_half_width: Optional[float] = None
        if quality_scores:
            avg_quality = sum(quality_scores) / len(quality_scores)
            quality_half_width = half_width(len(quality_scores), ROUTE_QUALITY_DELTA) * (
                QUALITY_SCORE_MAX - QUALITY_SCORE_MIN
            )
            intervals[route] = (
                max(QUALITY_SCORE_MIN, avg_quality - quality_half_width),
                min(QUALITY_SCORE_MAX, avg_quality + quality_half_width),
            )
        v2_verdicts = [
            record.evaluation_verdict
            for record in route_records
            if record.evaluation_verdict
            in (
                EvaluationVerdict.PASS,
                EvaluationVerdict.NEEDS_ENHANCEMENT,
                EvaluationVerdict.FAIL,
            )
        ]
        evaluated_v2_count = len(v2_verdicts)
        gate_passed_count = sum(verdict is EvaluationVerdict.PASS for verdict in v2_verdicts)
        pass_rate: Optional[float] = None
        pass_rate_half_width: Optional[float] = None
        if evaluated_v2_count > 0:
            pass_rate = gate_passed_count / evaluated_v2_count
            pass_rate_half_width = half_width(evaluated_v2_count, ROUTE_QUALITY_DELTA)
            pass_rate_intervals[route] = (
                max(0.0, pass_rate - pass_rate_half_width),
                min(1.0, pass_rate + pass_rate_half_width),
            )
        results.append(
            {
                "route": route,
                "report_count": len(route_records),
                "scored_report_count": len(quality_scores),
                "runtime_recorded_count": len(processing_times),
                "avg_quality_score": avg_quality,
                "avg_processing_time_ms": (
                    sum(processing_times) / len(processing_times) if processing_times else None
                ),
                "quality_half_width": quality_half_width,
                "quality_interval": list(intervals[route]) if route in intervals else None,
                "distinguishable_from": [],
                "evaluated_v2_count": evaluated_v2_count,
                "gate_passed_count": gate_passed_count,
                "pass_rate": pass_rate,
                "pass_rate_half_width": pass_rate_half_width,
                "pass_rate_interval": (
                    list(pass_rate_intervals[route]) if route in pass_rate_intervals else None
                ),
                "pass_rate_distinguishable_from": [],
            }
        )

    for result in results:
        interval = intervals.get(result["route"])
        if interval is not None:
            result["distinguishable_from"] = [
                other
                for other, (other_low, other_high) in intervals.items()
                if other != result["route"]
                and (other_high < interval[0] or other_low > interval[1])
            ]
        pr_interval = pass_rate_intervals.get(result["route"])
        if pr_interval is not None:
            result["pass_rate_distinguishable_from"] = [
                other
                for other, (other_low, other_high) in pass_rate_intervals.items()
                if other != result["route"]
                and (other_high < pr_interval[0] or other_low > pr_interval[1])
            ]
    return results


def build_generation_failure_breakdown(
    records: List[ReportAnalyticsRecord],
) -> List[Dict[str, Any]]:
    """Expose falsifiable failure clusters by cause, stage, route, and UTC hour."""

    grouped: Dict[str, List[ReportAnalyticsRecord]] = {}
    for record in records:
        if record.status is not ReportStatus.FAILED:
            continue
        code = (
            record.generation_error_code.value
            if record.generation_error_code is not None
            else GenerationErrorCode.UNKNOWN.value
        )
        grouped.setdefault(code, []).append(record)

    breakdown: List[Dict[str, Any]] = []
    for code, failures in sorted(grouped.items(), key=lambda item: (-len(item[1]), item[0])):
        stages: Dict[str, int] = {}
        routes = {"primary": 0, "fallback": 0, "unrecorded": 0}
        utc_hours: Dict[str, int] = {}
        for failure in failures:
            stage = (
                failure.generation_failure_stage.value
                if failure.generation_failure_stage is not None
                else "unrecorded"
            )
            stages[stage] = stages.get(stage, 0) + 1
            route = (
                "fallback"
                if failure.generation_used_fallback is True
                else "primary" if failure.generation_used_fallback is False else "unrecorded"
            )
            routes[route] += 1
            hour = f"{failure.created_at.astimezone(timezone.utc).hour:02d}:00"
            utc_hours[hour] = utc_hours.get(hour, 0) + 1
        breakdown.append(
            {
                "error_code": code,
                "report_count": len(failures),
                "stages": stages,
                "routes": routes,
                "utc_hours": utc_hours,
            }
        )
    return breakdown


# API Routes


@app.get("/")
async def root():
    """Health check endpoint"""
    return {"message": "SentrySearch API", "status": "operational", "version": "1.0.0"}


def _probe_readiness_sync() -> tuple[bool, bool | None]:
    db_connected = bool(report_service.test_connection())
    if not db_connected:
        return False, None
    return True, bool(db_manager.check_schema())


@app.get("/api/health")
async def health_check():
    """Detailed health check for monitoring"""
    try:
        db_connected = bool(await run_in_threadpool(report_service.test_connection))
    except Exception:
        logger.warning("Health check failed")
        return derive_health_probe(database_connected=None).to_response()
    return derive_health_probe(database_connected=db_connected).to_response()


@app.get("/api/ready")
async def readiness_check():
    """Readiness check for deployment promotion."""
    try:
        db_connected, schema_compatible = await run_in_threadpool(_probe_readiness_sync)
    except Exception:
        logger.warning("Readiness check failed")
        return derive_readiness_probe(database_connected=None).to_response()
    return derive_readiness_probe(
        database_connected=db_connected,
        schema_compatible=schema_compatible,
    ).to_response()


# Report Management Endpoints


@app.get("/api/reports", response_model=Dict[str, Any])
async def list_reports(
    pagination: PaginationParams = Depends(get_pagination_params),
    user: AuthenticatedUser = Depends(verify_jwt_token),
    query: Optional[str] = Query(None, description="Search query"),
    threat_type: Optional[str] = Query(None, description="Filter by threat type"),
    min_quality: Optional[float] = Query(None, ge=0, le=5, description="Minimum quality score"),
    status: Optional[List[ReportStatus]] = Query(None, description="Filter by generation state"),
    review_status: Optional[List[ReviewStatus]] = Query(
        None, description="Filter by reader-facing review state"
    ),
    analyst_disposition: Optional[List[AnalystDisposition]] = Query(
        None, description="Filter by the latest judgment for the current evaluation"
    ),
    requires_action: bool = Query(False, description="Return unresolved analyst work"),
    eligible_for_handoff: bool = Query(False, description="Return records safe to hand off"),
    evaluation_verdict: Annotated[
        Optional[List[EvaluationVerdict]],
        Query(description="Filter by evaluation gate verdict"),
    ] = None,
):
    """List reports with pagination and filtering"""
    try:
        offset = (pagination.page - 1) * pagination.limit
        user_id = get_report_user_id(user)

        def _load_page() -> tuple[List[ReportResponse], int, int]:
            reports = report_service.list_reports(
                limit=pagination.limit,
                offset=offset,
                sort_by=pagination.sort_by,
                sort_order=pagination.sort_order,
                search_query=query,
                threat_type=threat_type,
                min_quality_score=min_quality,
                statuses=status,
                review_statuses=review_status,
                evaluation_verdicts=evaluation_verdict,
                analyst_dispositions=analyst_disposition,
                requires_action=requires_action,
                eligible_for_handoff=eligible_for_handoff,
                user_id=user_id,
            )
            total_count = report_service.count_reports(
                search_query=query,
                threat_type=threat_type,
                min_quality_score=min_quality,
                statuses=status,
                review_statuses=review_status,
                evaluation_verdicts=evaluation_verdict,
                analyst_dispositions=analyst_disposition,
                requires_action=requires_action,
                eligible_for_handoff=eligible_for_handoff,
                user_id=user_id,
            )
            projected, excluded_count = _project_report_collection(reports)
            return (
                [ReportResponse(**fields) for _, fields in projected],
                total_count,
                excluded_count,
            )

        report_responses, total_count, excluded_count = await run_in_threadpool(_load_page)

        return {
            "reports": report_responses,
            "pagination": {
                "page": pagination.page,
                "limit": pagination.limit,
                "total": total_count,
                "pages": (total_count + pagination.limit - 1) // pagination.limit,
                "excluded_on_page": excluded_count,
                "total_includes_excluded": True,
            },
            "filters": {
                "query": query,
                "threat_type": threat_type,
                "min_quality": min_quality,
                "status": status,
                "review_status": review_status,
                "evaluation_verdict": evaluation_verdict,
                "analyst_disposition": analyst_disposition,
                "requires_action": requires_action,
                "eligible_for_handoff": eligible_for_handoff,
            },
        }

    except Exception as e:
        raise internal_server_error("Failed to list reports", e)


@app.post("/api/reports/batch", response_model=ReportBatchResponse)
async def get_reports_batch(
    request: ReportBatchRequest,
    user: AuthenticatedUser = Depends(verify_jwt_token),
):
    """Fetch up to 100 reports in one authenticated, policy-checked batch."""
    try:
        requested_ids = list(dict.fromkeys(request.report_ids))
        access_scope = get_report_access_scope(user)
        restrict_owner = get_report_user_id(user) is not None

        def _fetch_and_prepare() -> tuple[
            dict[int, ReportDetail],
            list[tuple[int, Dict[str, Any], Dict[str, Any]]],
        ]:
            if _use_batched_report_fetch():
                raw_reports = list(
                    report_service.get_reports_batch(
                        requested_ids,
                        include_content=False,
                        owner_user_id=access_scope,
                    )
                )
            else:
                raw_reports = []
                for report_id in requested_ids:
                    row = report_service.get_report(
                        report_id,
                        include_content=False,
                        owner_user_id=access_scope,
                    )
                    if row:
                        raw_reports.append(row)

            by_id: dict[str, Dict[str, Any]] = {}
            by_lower_id: dict[str, Dict[str, Any]] = {}
            for report in raw_reports:
                if not report:
                    continue
                if restrict_owner and report.get("user_id") != user.id:
                    continue
                rid = str(report.get("id") or "")
                if rid and rid not in by_id:
                    by_id[rid] = report
                    by_lower_id.setdefault(rid.lower(), report)

            ordered_reports: list[Dict[str, Any]] = []
            seen_ids: set[str] = set()
            for rid in requested_ids:
                matched = by_id.get(rid) or by_lower_id.get(rid.lower())
                if matched is None:
                    continue
                canonical_id = str(matched.get("id") or rid)
                if canonical_id in seen_ids:
                    continue
                seen_ids.add(canonical_id)
                ordered_reports.append(matched)

            ready_details: dict[int, ReportDetail] = {}
            pending_s3: list[tuple[int, Dict[str, Any], Dict[str, Any]]] = []
            for index, report in enumerate(ordered_reports):
                try:
                    public = public_report_content(report)
                except ContentPolicyExclusion:
                    continue
                if _needs_retained_markdown(report):
                    pending_s3.append((index, report, public))
                else:
                    ready_details[index] = _build_report_detail(
                        dict(report),
                        public_content=public,
                        include_content=request.include_content,
                    )
            return ready_details, pending_s3

        ready_details, pending_s3 = await run_in_threadpool(_fetch_and_prepare)
        if pending_s3:
            snapshots = await load_retained_contents([report for _, report, _ in pending_s3])

            def _finalize_with_retained() -> list[ReportDetail]:
                for (index, _report, public), snapshot in zip(pending_s3, snapshots):
                    try:
                        _validate_retained_markdown(snapshot, public)
                    except ContentPolicyExclusion:
                        continue
                    ready_details[index] = _build_report_detail(
                        snapshot,
                        public_content=public,
                        include_content=request.include_content,
                    )
                return [ready_details[i] for i in sorted(ready_details)]

            details = await run_in_threadpool(_finalize_with_retained)
        else:
            details = [ready_details[i] for i in sorted(ready_details)]

        return ReportBatchResponse(reports=details)

    except HTTPException:
        raise
    except Exception as e:
        raise internal_server_error("Failed to get reports", e)


def _build_source_leads_response(
    report: Dict[str, Any],
    *,
    public_content: Dict[str, Any],
) -> SourceLeadsResponse:
    """Assemble a claims-free source-leads response from a policy-checked report."""

    sources = get_report_sources(report)
    fields = _report_response_fields_from_checked(report, sources=sources)
    projected_audit = get_evidence_admissibility(public_content)
    quality_assessment = public_content.get("quality_assessment")
    safe_report: Dict[str, Any] = {
        "id": fields["id"],
        "tool_name": fields["tool_name"],
        "created_at": fields["created_at"],
        "web_sources": [source.model_dump() for source in sources],
        "threat_data": public_content.get("threat_data"),
        "quality_assessment": quality_assessment if isinstance(quality_assessment, dict) else None,
        "evidence_admissibility": projected_audit,
        "evidence_admissibility_status": fields["evidence_admissibility_status"].value,
    }
    verdict = fields["evaluation_verdict"]
    package = build_source_leads_package(
        safe_report,
        evaluation_status=fields["evaluation_status"].value,
        evaluation_verdict=verdict.value if verdict is not None else None,
        review_status=fields["review_status"].value,
        eligible_for_handoff=bool(fields["eligible_for_handoff"]),
    )
    return SourceLeadsResponse.model_validate(package.to_dict())


@app.get("/api/reports/{report_id}", response_model=ReportDetail)
async def get_report(
    report_id: str,
    include_content: bool = Query(True),
    user: AuthenticatedUser = Depends(verify_jwt_token),
):
    """Get specific report by ID"""
    try:
        access_scope = get_report_access_scope(user)
        restrict_owner = get_report_user_id(user) is not None

        def _fetch_and_prepare() -> tuple[Dict[str, Any], Dict[str, Any], ReportDetail | None]:
            report = report_service.get_report(
                report_id,
                include_content=False,
                owner_user_id=access_scope,
            )
            if not report:
                raise HTTPException(status_code=404, detail="Report not found")
            if restrict_owner and report.get("user_id") != user.id:
                raise HTTPException(status_code=404, detail="Report not found")
            public = public_report_content(report)
            if _needs_retained_markdown(report):
                return report, public, None
            detail = _build_report_detail(
                dict(report),
                public_content=public,
                include_content=include_content,
            )
            return report, public, detail

        report, public_content, detail = await run_in_threadpool(_fetch_and_prepare)
        if detail is not None:
            return detail

        [snapshot] = await load_retained_contents([report])

        def _finalize_with_retained() -> ReportDetail:
            _validate_retained_markdown(snapshot, public_content)
            return _build_report_detail(
                snapshot,
                public_content=public_content,
                include_content=include_content,
            )

        return await run_in_threadpool(_finalize_with_retained)

    except ContentPolicyExclusion as error:
        raise HTTPException(
            status_code=404, detail="Report unavailable under content policy"
        ) from error
    except HTTPException:
        raise
    except Exception as e:
        raise internal_server_error("Failed to get report", e)


@app.get("/api/reports/{report_id}/source-leads", response_model=SourceLeadsResponse)
async def get_report_source_leads(
    report_id: str,
    user: AuthenticatedUser = Depends(verify_jwt_token),
):
    """Export claims-free canonical discovery URLs and deterministic remediation hints."""
    try:
        access_scope = get_report_access_scope(user)
        restrict_owner = get_report_user_id(user) is not None

        def _fetch_and_prepare() -> (
            tuple[Dict[str, Any], Dict[str, Any], SourceLeadsResponse | None]
        ):
            report = report_service.get_report(
                report_id,
                include_content=False,
                owner_user_id=access_scope,
            )
            if not report:
                raise HTTPException(status_code=404, detail="Report not found")
            if restrict_owner and report.get("user_id") != user.id:
                raise HTTPException(status_code=404, detail="Report not found")
            public = public_report_content(report)
            if _needs_retained_markdown(report):
                return report, public, None
            if get_report_status(report) is not ReportStatus.COMPLETED:
                raise HTTPException(
                    status_code=409,
                    detail="Source leads are only available for completed reports",
                )
            response = _build_source_leads_response(dict(report), public_content=public)
            return report, public, response

        report, public_content, leads_response = await run_in_threadpool(_fetch_and_prepare)
        if leads_response is not None:
            return leads_response

        [snapshot] = await load_retained_contents([report])

        def _finalize_with_retained() -> SourceLeadsResponse:
            _validate_retained_markdown(snapshot, public_content)
            if get_report_status(snapshot) is not ReportStatus.COMPLETED:
                raise HTTPException(
                    status_code=409,
                    detail="Source leads are only available for completed reports",
                )
            return _build_source_leads_response(snapshot, public_content=public_content)

        return await run_in_threadpool(_finalize_with_retained)

    except ContentPolicyExclusion as error:
        raise HTTPException(
            status_code=404, detail="Report unavailable under content policy"
        ) from error
    except HTTPException:
        raise
    except Exception as e:
        raise internal_server_error("Failed to build source leads package", e)


@app.post(
    "/api/reports/{report_id}/dispositions",
    response_model=AnalystDispositionEvent,
)
async def append_report_disposition(
    report_id: str,
    request: AnalystDispositionCreate,
    user: AuthenticatedUser = Depends(verify_jwt_token),
):
    """Append a judgment to the current evaluation vintage."""

    try:
        access_scope = get_report_access_scope(user)
        restrict_owner = get_report_user_id(user) is not None

        def _prepare_or_append() -> (
            tuple[Dict[str, Any], Dict[str, Any], AnalystDispositionEvent | None]
        ):
            report = report_service.get_report(
                report_id,
                include_content=False,
                owner_user_id=access_scope,
            )
            if report is None or (restrict_owner and report.get("user_id") != user.id):
                raise HTTPException(status_code=404, detail="Report not found")
            try:
                assert_no_virtual_event_promotions(request.note)
            except ContentPolicyExclusion as error:
                raise HTTPException(
                    status_code=422, detail="Disposition note contains excluded content"
                ) from error
            public = public_report_content(report)
            if _needs_retained_markdown(report):
                return report, public, None
            event = report_service.append_report_disposition(
                report_id,
                disposition=request.disposition,
                note=request.note,
                reviewer_user_id=user.id,
                owner_user_id=access_scope,
            )
            if event is None:
                raise HTTPException(status_code=404, detail="Report not found")
            return report, public, AnalystDispositionEvent(**event)

        report, public_content, result = await run_in_threadpool(_prepare_or_append)
        if result is not None:
            return result

        [snapshot] = await load_retained_contents([report])

        def _validate_and_append() -> AnalystDispositionEvent:
            _validate_retained_markdown(snapshot, public_content)
            event = report_service.append_report_disposition(
                report_id,
                disposition=request.disposition,
                note=request.note,
                reviewer_user_id=user.id,
                owner_user_id=access_scope,
            )
            if event is None:
                raise HTTPException(status_code=404, detail="Report not found")
            return AnalystDispositionEvent(**event)

        return await run_in_threadpool(_validate_and_append)
    except ContentPolicyExclusion as error:
        raise HTTPException(
            status_code=404, detail="Report unavailable under content policy"
        ) from error
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error
    except HTTPException:
        raise
    except Exception as e:
        raise internal_server_error("Failed to record analyst disposition", e)


@app.post("/api/reports/{report_id}/evaluation", response_model=Dict[str, str])
async def retry_report_evaluation(
    report_id: str,
    background_tasks: BackgroundTasks,
    user: AuthenticatedUser = Depends(verify_jwt_token),
):
    """Retry a failed or unrecorded evaluator without repeating report generation."""

    mode = require_execution_admission()
    try:
        access_scope = get_report_access_scope(user)
        restrict_owner = get_report_user_id(user) is not None

        if _use_transactional_evaluation_retry():
            retry_result = await run_in_threadpool(
                report_service.prepare_evaluation_retry,
                report_id,
                access_scope=access_scope,
                lease_id=None,
                execution_mode=mode,
            )
            if retry_result.needs_retained_markdown_check and retry_result.report is not None:
                [snapshot] = await load_retained_contents([retry_result.report])
                public_content = retry_result.public_content or {}
                await run_in_threadpool(_validate_retained_markdown, snapshot, public_content)
                retry_result = await run_in_threadpool(
                    report_service.prepare_evaluation_retry,
                    report_id,
                    access_scope=access_scope,
                    lease_id=None,
                    execution_mode=mode,
                    retained_markdown_verified=True,
                )

            if retry_result.outcome is EvaluationRetryOutcome.NOT_FOUND:
                raise HTTPException(status_code=404, detail="Report not found")
            if retry_result.requires_legacy_mode:
                raise HTTPException(
                    status_code=409, detail="This report requires legacy evaluation"
                )
            if retry_result.outcome in (
                EvaluationRetryOutcome.NOT_COMPLETED,
                EvaluationRetryOutcome.ALREADY_COMPLETED,
                EvaluationRetryOutcome.ALREADY_RUNNING,
            ):
                raise HTTPException(
                    status_code=409,
                    detail="This report is not available for evaluation retry",
                )
            owner_id = str(retry_result.owner_id or user.id)
            runtime_managed = retry_result.outcome is EvaluationRetryOutcome.ADMITTED_RUNTIME
        else:

            def _claim_evaluation_retry(owner_id: str) -> bool:
                runtime_managed = bool(report_service.has_runtime_dispatch(report_id))
                if not runtime_managed and mode != "legacy":
                    raise HTTPException(
                        status_code=409, detail="This report requires legacy evaluation"
                    )
                if not report_service.begin_report_evaluation(report_id, user_id=owner_id):
                    raise HTTPException(
                        status_code=409,
                        detail="This report is not available for evaluation retry",
                    )
                return runtime_managed

            def _prepare_or_claim() -> tuple[Dict[str, Any], Dict[str, Any], str, bool | None]:
                report = report_service.get_report(
                    report_id,
                    include_content=False,
                    owner_user_id=access_scope,
                )
                if report is None:
                    raise HTTPException(status_code=404, detail="Report not found")
                if restrict_owner and report.get("user_id") != user.id:
                    raise HTTPException(status_code=404, detail="Report not found")
                public = public_report_content(report)
                resolved_owner_id = str(report.get("user_id") or user.id)
                if _needs_retained_markdown(report):
                    return report, public, resolved_owner_id, None
                return report, public, resolved_owner_id, _claim_evaluation_retry(resolved_owner_id)

            report, public_content, owner_id, maybe_runtime = await run_in_threadpool(
                _prepare_or_claim
            )
            if maybe_runtime is None:
                [snapshot] = await load_retained_contents([report])

                def _validate_and_claim() -> bool:
                    _validate_retained_markdown(snapshot, public_content)
                    return _claim_evaluation_retry(owner_id)

                runtime_managed = await run_in_threadpool(_validate_and_claim)
            else:
                runtime_managed = maybe_runtime

        if not runtime_managed:
            # TODO(sentryruntime-cutover): Remove this evaluator after legacy reports
            # are migrated and deployed rollback is proven.
            background_tasks.add_task(run_report_evaluation, report_id, owner_id)
        return {
            "report_id": report_id,
            "evaluation_status": EvaluationStatus.PENDING.value,
            "message": "Evaluation retry queued",
        }
    except ContentPolicyExclusion as error:
        raise HTTPException(
            status_code=404, detail="Report unavailable under content policy"
        ) from error
    except HTTPException:
        raise
    except Exception as e:
        raise internal_server_error("Failed to retry report evaluation", e)


def _seed_request_to_raw(item: SiblingSeedItemRequest) -> Dict[str, Any]:
    """Translate validated HTTP seed request fields into workspace_context input shape."""

    payload: Dict[str, Any] = {
        "producer": item.source_app,
        "source_url": item.url,
        "title": item.title,
        "summary": item.summary,
        "reporting_fragment": item.reporting_fragment,
        "cve_ids": item.cves,
        "published_at": item.published_at,
    }
    if item.referenced_urls:
        payload["referenced_urls"] = item.referenced_urls
    if item.exploitation_signal is not None:
        payload["exploitation_signal"] = item.exploitation_signal.model_dump()
    return payload


def load_prior_workspace_context(tool_name: str, user_id: str) -> PriorWorkspaceContext:
    """Load bounded, orientation-only prior workspace reports; degrade gracefully on error."""

    empty = PriorWorkspaceContext(
        tool_name=tool_name,
        reports=(),
        considered_count=0,
        excluded_count=0,
    )
    if not user_id or not tool_name.strip():
        return empty
    try:
        rows = report_service.list_reports(
            limit=20,
            offset=0,
            search_query=tool_name,
            statuses=[ReportStatus.COMPLETED],
            eligible_for_handoff=True,
            sort_by="created_at",
            sort_order="desc",
            user_id=user_id,
        )
    except Exception as exc:
        logger.warning("Failed to load prior workspace context for %s: %s", tool_name, exc)
        return empty
    if not isinstance(rows, (list, tuple)):
        return empty
    return build_prior_workspace_context(tool_name, rows, expected_user_id=user_id)


def load_pending_seed_bundle(report_id: str, user_id: str) -> SiblingSeedBundle | None:
    """Read and re-validate any orientation-only sibling seeds persisted on a pending report."""

    try:
        pending_report = report_service.get_report(
            report_id,
            include_content=False,
            owner_user_id=user_id,
        )
    except Exception as exc:
        logger.warning("Failed to load pending sibling seed context for %s: %s", report_id, exc)
        return None
    if not isinstance(pending_report, dict):
        return None
    threat_data = pending_report.get("threat_data")
    if not isinstance(threat_data, dict):
        return None
    raw_seeds = threat_data.get("_seed_context")
    if not isinstance(raw_seeds, list) or not raw_seeds:
        return None
    bundle = validate_sibling_seed_context(raw_seeds)
    return bundle if bundle.admitted else None


def generate_report_artifact(
    report_id: str,
    tool_name: str,
    user_id: str,
    generation_lease: GenerationLease | None = None,
) -> None:
    """Generate and persist the product artifact, raising a sanitized failure."""
    assert_no_virtual_event_promotions(tool_name)
    # TODO(sentryruntime-cutover): Require generation_lease after the deployed
    # canary and rollback gates pass and in-process generation is removed.
    start = time.monotonic()
    generator: ThreatProfileGenerator | None = None
    progress_recorder = MonotonicStageProgressRecorder(report_id, generation_lease=generation_lease)
    try:
        prior_context = load_prior_workspace_context(tool_name, user_id)
        seed_bundle = load_pending_seed_bundle(report_id, user_id)

        generator = ThreatProfileGenerator()
        # The evidence-backed report is the core artifact. Persist it before the
        # optional judge runs so evaluator latency or failure cannot hold the
        # narrative and source ledger hostage.
        generator.enable_quality_control = False

        gen_kwargs: Dict[str, Any] = {
            "tool_name": tool_name,
            "progress_callback": progress_recorder,
        }
        if prior_context.reports:
            gen_kwargs["prior_workspace_context"] = prior_context
        if seed_bundle is not None and seed_bundle.admitted:
            gen_kwargs["sibling_seed_bundle"] = seed_bundle

        raw_profile = generator.get_threat_intelligence(**gen_kwargs)

        if not raw_profile or "error" in raw_profile:
            raise ProfileOutputError("Generation returned no usable result")

        profile, web_sources = canonicalize_profile_sources(raw_profile)

        # get_threat_intelligence returns the raw profile; map it onto the storage
        # schema (narrative, structured extraction, quality, tags) the way the record
        # view expects, rather than persisting the bare profile.
        quality_data: Dict[str, Any] = {}
        elapsed_ms = profile.get("_processing_time_ms") or int((time.monotonic() - start) * 1000)
        category, threat_type = report_service.categorize_tool(tool_name, profile)
        threat_data = {
            key: value
            for key, value in profile.items()
            if not key.startswith("_") and key != "comprehensiveWebSearchSources"
        }
        preview = str(threat_data.get("toolOverview", {}).get("description") or "").strip()
        preview = " ".join(preview.split())
        if len(preview) > 240:
            preview = f"{preview[:237].rstrip()}..."
        rendered_profile = dict(threat_data)
        rendered_profile["_quality_assessment"] = quality_data
        report_data = {
            "id": report_id,
            "tool_name": tool_name,
            "category": category,
            "threat_type": threat_type,
            "quality_score": quality_data.get("overall_score"),
            "processing_time_ms": elapsed_ms,
            "threat_data": threat_data,
            "quality_assessment": quality_data or None,
            "generation_route": profile.get("_generation_route"),
            "research_route": profile.get("_research_route"),
            "synthesis_route": profile.get("_synthesis_route"),
            "evaluation_route": None,
            "evaluation_status": EvaluationStatus.PENDING.value,
            "evaluation_error_code": None,
            "evaluation_attempts": 1,
            "evaluated_at": None,
            "web_sources": web_sources,
            "evidence_admissibility": profile.get("evidenceAdmissibility"),
            "markdown_content": generate_markdown(rendered_profile),
            "trace_data": profile.get("_trace_data"),
            "content_preview": preview or None,
            "search_tags": [tag for tag in [tool_name.lower(), category.lower()] if tag],
        }
        try:
            report_service.finalize_report(
                report_id, report_data, user_id=user_id, generation_lease=generation_lease
            )
        except (SourceLedgerError, GenerationLeaseLost):
            raise
        except Exception as error:
            raise PersistenceFailureError("Generated report could not be persisted") from error

    except GenerationLeaseLost:
        raise
    except Exception as error:
        last_stage = progress_recorder.current_stage
        summarize_route = (
            getattr(generator, "route_provenance_for_stage", None)
            if generator is not None
            else None
        )
        route = summarize_route(last_stage) if callable(summarize_route) else None
        failure = build_generation_failure(error, stage=last_stage, route=route)
        raise ReportGenerationExecutionError(failure) from error
    finally:
        if generator is not None:
            close_generator = getattr(generator, "close", None)
            if callable(close_generator):
                try:
                    close_generator()
                except Exception:
                    logger.debug(
                        "Ignoring error while closing threat profile generator", exc_info=True
                    )
            else:
                close_client = getattr(getattr(generator, "client", None), "close", None)
                if callable(close_client):
                    try:
                        close_client()
                    except Exception:
                        logger.debug("Ignoring error while closing model client", exc_info=True)


def run_report_generation(
    report_id: str,
    tool_name: str,
    user_id: str,
) -> None:
    """Preserve the in-process background behavior during the runtime transition."""

    try:
        generate_report_artifact(report_id, tool_name, user_id)
        run_report_evaluation(report_id, user_id)
    except ContentPolicyExclusion:
        logger.info("Report %s is unavailable for generation under content policy", report_id)
    except GenerationLeaseLost:
        logger.info("Background generation no longer owns report %s", report_id)
    except ReportGenerationExecutionError as error:
        logger.exception("Background generation failed for report %s", report_id)
        try:
            failure = error.generation_failure
            report_service.mark_report_failed(
                report_id,
                error_code=GenerationErrorCode(failure["error_code"]),
                retryable=bool(failure["retryable"]),
                failure=failure,
            )
        except Exception as mark_error:
            logger.exception("Could not mark report %s failed: %s", report_id, mark_error)


def run_report_evaluation(report_id: str, user_id: str) -> None:
    """Retry only the quality judge for an existing synthesized report."""

    report = report_service.get_report(report_id, include_content=False, owner_user_id=user_id)
    if report is None or report.get("user_id") != user_id:
        return
    try:
        report = load_checked_report(report, report_service.s3_manager.download_content)
    except ContentPolicyExclusion:
        logger.info("Report %s is unavailable for evaluation under content policy", report_id)
        # This job was already queued. Retire it through the existing lease so
        # an excluded oldest-first row cannot starve later pending evaluations.
        evaluation_lease = report_service.claim_report_evaluation(report_id, user_id=user_id)
        if evaluation_lease is not None:
            report_service.fail_report_evaluation(
                report_id, evaluation_lease=evaluation_lease, error_code="content_policy_excluded"
            )
        return
    except Exception:
        # Admission may already have queued a legacy job. Release it through the
        # fenced failure contract so a transient content outage remains retryable.
        logger.exception("Report content could not be checked for evaluation %s", report_id)
        evaluation_lease = report_service.claim_report_evaluation(report_id, user_id=user_id)
        if evaluation_lease is not None:
            report_service.fail_report_evaluation(
                report_id,
                evaluation_lease=evaluation_lease,
                error_code="report_content_unavailable",
            )
        return
    # Only policy-admitted content may reach the evaluator.
    evaluation_route: Dict[str, Any] | None = None
    assessment: Dict[str, Any] | None = None
    evaluation_lease = report_service.claim_report_evaluation(report_id, user_id=user_id)
    if evaluation_lease is None:
        return
    try:
        threat_data = reader_safe_threat_data(report)
        if not isinstance(threat_data, dict):
            report_service.fail_report_evaluation(
                report_id,
                evaluation_lease=evaluation_lease,
                error_code="missing_report_evidence",
            )
            return

        safe_profile, web_sources = canonicalize_profile_sources(threat_data)
        result = evaluate_saved_report(deepcopy(safe_profile))
        evaluation_route = result.evaluation_route
        assessment = result.quality_assessment
        if not result.succeeded:
            report_service.fail_report_evaluation(
                report_id,
                evaluation_lease=evaluation_lease,
                error_code="evaluator_unavailable",
                quality_assessment=assessment,
                evaluation_route=evaluation_route,
            )
            return

        persisted_profile = {
            key: value
            for key, value in result.profile.items()
            if not key.startswith("_") and key != "comprehensiveWebSearchSources"
        }
        if persisted_profile == safe_profile:
            persisted_profile = dict(safe_profile)
        else:
            persisted_profile, persisted_sources = canonicalize_profile_sources(persisted_profile)
            if [source.get("url") for source in persisted_sources] != [
                source.get("url") for source in web_sources
            ]:
                raise ValueError("Evaluator retry changed the source ledger")
        rendered_profile = dict(persisted_profile)
        rendered_profile["_quality_assessment"] = assessment
        private_audit = (report.get("threat_data") or {}).get("evidenceAdmissibility")
        if isinstance(private_audit, dict):
            persisted_profile["evidenceAdmissibility"] = private_audit
        report_service.complete_report_evaluation(
            report_id,
            evaluation_lease=evaluation_lease,
            quality_assessment=assessment,
            evaluation_route=evaluation_route,
            threat_data=persisted_profile,
            markdown_content=generate_markdown(rendered_profile),
        )
    except Exception as exc:
        logger.exception("Evaluator retry failed for report %s: %s", report_id, exc)
        report_service.fail_report_evaluation(
            report_id,
            evaluation_lease=evaluation_lease,
            error_code="evaluator_unavailable",
            quality_assessment=assessment,
            evaluation_route=evaluation_route,
        )


@app.post("/api/reports", response_model=Dict[str, str])
async def create_report(
    report_request: ReportCreate,
    background_tasks: BackgroundTasks,
    user: AuthenticatedUser = Depends(verify_jwt_token),
):
    """Schedule a threat intelligence report and return immediately.

    The response carries the new report id with status "generating" so the client
    can poll until the explicitly selected execution path completes.
    """
    try:
        await run_in_threadpool(assert_no_virtual_event_promotions, report_request.tool_name)
    except ContentPolicyExclusion as error:
        raise HTTPException(
            status_code=422, detail="Report target unavailable under content policy"
        ) from error

    seed_threat_data: Dict[str, Any] | None = None
    if report_request.seed_context:
        seed_bundle = await run_in_threadpool(
            validate_sibling_seed_context,
            [_seed_request_to_raw(item) for item in report_request.seed_context],
        )
        if not seed_bundle.admitted:
            raise HTTPException(
                status_code=422,
                detail="Seed context failed safety validation",
            )
        seed_threat_data = {"_seed_context": serialize_sibling_seed_bundle(seed_bundle)}

    mode = require_execution_admission()
    try:
        report_id = str(uuid.uuid4())
        pending_kwargs: Dict[str, Any] = {
            "report_id": report_id,
            "tool_name": report_request.tool_name,
            "user_id": user.id,
        }
        if mode == "runtime":
            pending_kwargs["runtime_dispatch"] = True
        if seed_threat_data is not None:
            pending_kwargs["initial_threat_data"] = seed_threat_data
        await run_in_threadpool(
            report_service.create_pending_report,
            **pending_kwargs,
        )
    except ReportAdmissionLimitError as error:
        raise HTTPException(
            status_code=429,
            detail="Report creation limit reached; try again later",
            headers={"Retry-After": str(error.retry_after)},
        ) from error
    except Exception as e:
        raise internal_server_error("Failed to start report generation", e)

    if mode == "legacy":
        # TODO(sentryruntime-cutover): Remove explicit legacy generation after an
        # authenticated runtime deployment and worker canary are both verified.
        background_tasks.add_task(
            run_report_generation,
            report_id,
            report_request.tool_name,
            user.id,
        )

    return {
        "report_id": report_id,
        "status": "generating",
        "message": f"Generating report for {report_request.tool_name}",
    }


@app.delete("/api/reports/{report_id}")
async def delete_report(report_id: str, user: AuthenticatedUser = Depends(verify_jwt_token)):
    """Delete specific report"""
    try:
        success = await run_in_threadpool(
            report_service.delete_report,
            report_id,
            owner_user_id=get_report_access_scope(user),
        )

        if not success:
            raise HTTPException(status_code=404, detail="Report not found")

        return {"message": "Report deleted successfully"}

    except HTTPException:
        raise
    except Exception as e:
        raise internal_server_error("Failed to delete report", e)


# Search Endpoints


@app.post("/api/search", response_model=Dict[str, Any])
async def search_reports(
    filters: SearchFilters,
    pagination: PaginationParams = Depends(get_pagination_params),
    user: AuthenticatedUser = Depends(verify_jwt_token),
):
    """Advanced search across reports"""
    try:
        search_params: Dict[str, Any] = {}

        if filters.query:
            search_params["search_query"] = filters.query
        if filters.threat_types:
            search_params["threat_types"] = filters.threat_types
        if filters.min_quality_score is not None:
            search_params["min_quality_score"] = filters.min_quality_score
        if filters.tags:
            search_params["tags"] = filters.tags
        if filters.statuses:
            search_params["statuses"] = filters.statuses
        if filters.review_statuses:
            search_params["review_statuses"] = filters.review_statuses
        if filters.evaluation_verdicts:
            search_params["evaluation_verdicts"] = filters.evaluation_verdicts
        if filters.analyst_dispositions:
            search_params["analyst_dispositions"] = filters.analyst_dispositions
        if filters.requires_action:
            search_params["requires_action"] = True
        if filters.eligible_for_handoff:
            search_params["eligible_for_handoff"] = True
        if filters.date_range_days:
            search_params["created_after"] = datetime.now(timezone.utc) - timedelta(
                days=filters.date_range_days
            )

        user_id = get_report_user_id(user)
        if user_id:
            search_params["user_id"] = user_id

        offset = (pagination.page - 1) * pagination.limit

        def _run_search() -> tuple[List[ReportResponse], int, int]:
            reports = report_service.search_reports(
                limit=pagination.limit,
                offset=offset,
                sort_by=pagination.sort_by,
                sort_order=pagination.sort_order,
                **search_params,
            )
            total_count = report_service.count_search_results(**search_params)
            projected, excluded_count = _project_report_collection(reports)
            return (
                [ReportResponse(**fields) for _, fields in projected],
                total_count,
                excluded_count,
            )

        report_responses, total_count, excluded_count = await run_in_threadpool(_run_search)

        return {
            "reports": report_responses,
            "pagination": {
                "page": pagination.page,
                "limit": pagination.limit,
                "total": total_count,
                "pages": (total_count + pagination.limit - 1) // pagination.limit,
                "excluded_on_page": excluded_count,
                "total_includes_excluded": True,
            },
            "search_params": search_params,
        }

    except Exception as e:
        raise internal_server_error("Search failed", e)


@app.get("/api/search/filters")
async def get_search_filters(user: AuthenticatedUser = Depends(verify_jwt_token)):
    """Get available filter options for search"""
    try:
        user_id = get_report_user_id(user)

        def _load_filters() -> Dict[str, Any]:
            if _use_batched_search_filters():
                options = report_service.get_search_filter_options(
                    user_id=user_id,
                    popular_tag_limit=50,
                )
                threat_types = options["threat_types"]
                categories = options["categories"]
                tags = options["tags"]
            else:
                threat_types = report_service.get_unique_threat_types(user_id=user_id)
                categories = report_service.get_unique_categories(user_id=user_id)
                tags = report_service.get_popular_tags(limit=50, user_id=user_id)
            return {
                "threat_types": [
                    value for value in threat_types if not contains_virtual_event_promotion(value)
                ],
                "categories": [
                    value for value in categories if not contains_virtual_event_promotion(value)
                ],
                "tags": [value for value in tags if not contains_virtual_event_promotion(value)],
                "quality_range": {"min": 0.0, "max": 5.0},
                "evaluation_verdict_options": [verdict.value for verdict in EvaluationVerdict],
                "date_range_options": [
                    {"label": "Last 7 days", "days": 7},
                    {"label": "Last 30 days", "days": 30},
                    {"label": "Last 90 days", "days": 90},
                    {"label": "Last year", "days": 365},
                ],
            }

        return await run_in_threadpool(_load_filters)

    except Exception as e:
        raise internal_server_error("Failed to get filters", e)


# Admin Endpoints


@app.post("/api/admin/update-categorizations")
async def update_categorizations(user: AuthenticatedUser = Depends(verify_jwt_token)):
    """Admin endpoint to update report categorizations"""
    if user.metadata.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin privileges required")

    try:

        def _update_categorizations_sync() -> tuple[int, Dict[str, int]]:
            updated_count = report_service.update_existing_categorizations()
            threat_stats = reader_threat_distribution()
            return updated_count, threat_stats

        updated_count, threat_stats = await run_in_threadpool(_update_categorizations_sync)

        return {
            "message": f"Successfully updated {updated_count} reports",
            "updated_count": updated_count,
            "new_distribution": threat_stats,
        }

    except Exception as e:
        raise internal_server_error("Failed to update categorizations", e)


# Analytics Endpoints


@app.get("/api/analytics")
async def get_analytics(
    time_range: str = "30d",
    user: AuthenticatedUser = Depends(verify_jwt_token),
):
    """Get comprehensive analytics data"""
    try:
        days_map = {"7d": 7, "30d": 30, "90d": 90}
        days = days_map.get(time_range, 30)
        now = datetime.now(timezone.utc)
        start_date = now - timedelta(days=days)
        yesterday = now - timedelta(days=1)
        week_ago = now - timedelta(days=7)
        user_id = get_report_user_id(user)

        def _build_analytics_sync() -> Dict[str, Any]:
            counts = _count_report_windows(
                user_id=user_id,
                windows={
                    "total_reports": {},
                    "reports_last_24h": {"created_after": yesterday},
                    "reports_last_7d": {"created_after": week_ago},
                    "reports_in_period": {"created_after": start_date},
                    "unresolved_reports": {
                        "created_after": start_date,
                        "requires_action": True,
                    },
                    "accepted_reports": {
                        "created_after": start_date,
                        "analyst_dispositions": [AnalystDisposition.ACCEPTED],
                    },
                },
            )
            total_reports = counts["total_reports"]

            records = report_service.list_analytics_records(
                created_after=start_date, user_id=user_id
            )
            quality_scores = [
                record.quality_score for record in records if record.quality_score is not None
            ]
            processing_times = [
                record.processing_time_ms
                for record in records
                if record.processing_time_ms is not None
            ]
            avg_quality = sum(quality_scores) / len(quality_scores) if quality_scores else None
            avg_processing_time = (
                sum(processing_times) / len(processing_times) if processing_times else None
            )
            trends = build_analytics_trends(records, start_date=start_date, days=days)
            threat_distribution = trends["threat_type_distribution"]
            most_common_threat = (
                threat_distribution[0]["threat_type"] if threat_distribution else "unknown"
            )
            terminal_records = [
                record
                for record in records
                if record.status in (ReportStatus.COMPLETED, ReportStatus.FAILED)
            ]
            generation_completion_rate = (
                sum(record.status is ReportStatus.COMPLETED for record in terminal_records)
                / len(terminal_records)
                if terminal_records
                else None
            )
            review_states = [analytics_review_status(record) for record in records]
            verdict_overview = _verdict_overview_counts(records)

            projected, excluded_count, scan_limited = _recent_report_fields_sync(
                limit=10, stored_total=total_reports, user_id=user_id
            )
            recent_activity = [
                {
                    "id": report["id"],
                    "tool_name": report["tool_name"],
                    "quality_score": report.get("quality_score"),
                    "processing_time_ms": report.get("processing_time_ms"),
                    "created_at": report["created_at"],
                    "threat_type": report.get("threat_type"),
                    "generation_used_fallback": generation_fallback_state(
                        report.get("synthesis_route") or report.get("generation_route")
                    ),
                    "generation_route_scope": derive_generation_route_scope(
                        synthesis_route=report.get("synthesis_route"),
                        generation_route=report.get("generation_route"),
                    ),
                    "evaluation_status": fields["evaluation_status"],
                    "evaluation_verdict": fields["evaluation_verdict"],
                    "checks_passed": fields["checks_passed"],
                    "checks_total": fields["checks_total"],
                    "blocking_failures": fields["blocking_failures"],
                    "review_status": fields["review_status"],
                    "analyst_disposition": fields["analyst_disposition"],
                    "eligible_for_judgment": fields["eligible_for_judgment"],
                    "status": fields["status"],
                }
                for report, fields in projected
            ]

            return {
                "overview": {
                    "total_reports": total_reports,
                    "reports_last_24h": counts["reports_last_24h"],
                    "reports_last_7d": counts["reports_last_7d"],
                    "reports_in_period": counts["reports_in_period"],
                    "avg_quality_score": avg_quality,
                    "avg_processing_time_ms": avg_processing_time,
                    "most_common_threat_type": most_common_threat,
                    "generation_completion_rate": generation_completion_rate,
                    "terminal_reports": len(terminal_records),
                    "scored_reports": len(quality_scores),
                    "unscored_reports": len(records) - len(quality_scores),
                    "evaluation_failed_reports": sum(
                        record.evaluation_status is EvaluationStatus.FAILED for record in records
                    ),
                    "generation_failed_reports": sum(
                        record.status is ReportStatus.FAILED for record in records
                    ),
                    "reviewable_reports": sum(
                        state is ReviewStatus.REVIEWABLE for state in review_states
                    ),
                    "needs_attention_reports": sum(
                        state in (ReviewStatus.NEEDS_ATTENTION, ReviewStatus.NEEDS_EVALUATION)
                        for state in review_states
                    ),
                    "unresolved_reports": counts["unresolved_reports"],
                    "accepted_reports": counts["accepted_reports"],
                    **verdict_overview,
                },
                "trends": {
                    "daily_reports": trends["daily_reports"],
                    "threat_type_distribution": threat_distribution,
                    "quality_score_distribution": trends["quality_score_distribution"],
                    "evaluation_verdict_distribution": trends["evaluation_verdict_distribution"],
                    "processing_time_trends": trends["processing_time_trends"],
                },
                "route_performance": build_route_performance(records),
                "judge_calibration": build_judge_calibration(records),
                "generation_failure_breakdown": build_generation_failure_breakdown(records),
                "recent_activity": recent_activity,
                "recent_activity_excluded_count": excluded_count,
                "recent_activity_scan_limited": scan_limited,
            }

        return await run_in_threadpool(_build_analytics_sync)

    except Exception as e:
        raise internal_server_error("Failed to get analytics", e)


@app.get("/api/analytics/dashboard")
async def get_dashboard_analytics(user: AuthenticatedUser = Depends(verify_jwt_token)):
    """Get dashboard analytics data"""
    try:
        user_id = get_report_user_id(user)
        week_start = datetime.now(timezone.utc) - timedelta(days=7)

        def _build_dashboard_analytics_sync() -> Dict[str, Any]:
            dashboard_windows = {
                "total_reports": {},
                "runs_this_week": {"created_after": week_start},
                "completed_reports_this_week": {
                    "created_after": week_start,
                    "statuses": [ReportStatus.COMPLETED],
                },
                "failed_reports_this_week": {
                    "created_after": week_start,
                    "statuses": [ReportStatus.FAILED],
                },
                "unresolved_reports": {"requires_action": True},
            }
            if _use_batched_dashboard_aggregates():
                aggregates = report_service.get_dashboard_aggregates(
                    user_id=user_id,
                    windows=dashboard_windows,
                )
                counts = aggregates["window_counts"]
                threat_stats = _filter_reader_threat_distribution(aggregates["threat_type_stats"])
                quality_stats = aggregates["quality_score_distribution"]
                review_counts = aggregates["review_counts"]
            else:
                counts = _count_report_windows(
                    user_id=user_id,
                    windows=dashboard_windows,
                )
                threat_stats = reader_threat_distribution(user_id=user_id)
                quality_stats = report_service.get_quality_score_distribution(user_id=user_id)
                review_counts = _dashboard_review_counts(user_id=user_id)
            total_reports = counts["total_reports"]

            projected, excluded_count, scan_limited = _recent_report_fields_sync(
                limit=5, stored_total=total_reports, user_id=user_id
            )

            return {
                "summary": {
                    "total_reports": total_reports,
                    "runs_this_week": counts["runs_this_week"],
                    "completed_reports_this_week": counts["completed_reports_this_week"],
                    "failed_reports_this_week": counts["failed_reports_this_week"],
                    "avg_quality_score": quality_stats.get("average"),
                    "unresolved_reports": counts["unresolved_reports"],
                    **review_counts,
                },
                "threat_distribution": threat_stats,
                "quality_distribution": quality_stats.get("distribution", []),
                "recent_activity": [
                    {
                        "id": r["id"],
                        "tool_name": r["tool_name"],
                        "created_at": r["created_at"],
                        "quality_score": r.get("quality_score"),
                        "evaluation_status": fields["evaluation_status"],
                        "evaluation_verdict": fields["evaluation_verdict"],
                        "checks_passed": fields["checks_passed"],
                        "checks_total": fields["checks_total"],
                        "blocking_failures": fields["blocking_failures"],
                        "review_status": fields["review_status"],
                        "analyst_disposition": fields["analyst_disposition"],
                        "eligible_for_judgment": fields["eligible_for_judgment"],
                        "status": fields["status"],
                    }
                    for r, fields in projected
                ],
                "recent_activity_excluded_count": excluded_count,
                "recent_activity_scan_limited": scan_limited,
            }

        return await run_in_threadpool(_build_dashboard_analytics_sync)

    except Exception as e:
        raise internal_server_error("Failed to get analytics", e)


# Development server
if __name__ == "__main__":
    # The development server supports access from other hosts on a trusted network.
    uvicorn.run("src.api.main:app", host="0.0.0.0", port=8000, reload=True)  # nosec B104
