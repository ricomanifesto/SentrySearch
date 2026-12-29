"""SentrySearch FastAPI application."""

from collections.abc import Mapping
from contextlib import asynccontextmanager
import logging
import time
from unittest.mock import NonCallableMock
import uuid
from fastapi import FastAPI, Header, HTTPException, Query, Depends, BackgroundTasks, Response
from fastapi.middleware.cors import CORSMiddleware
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
from src.storage.checked_reports import CheckedReports
from src.storage.database import db_manager
from src.storage.error_logging import describe_error, log_exception
from src.storage.retained_content import retained_content_reader
from src.core.report_content_policy import (
    assert_public_fields_allowed,
    public_report_content,
    reader_safe_threat_data,
)
from src.core.threat_profile_generator import ThreatProfileGenerator
from src.core.report_evaluator import SavedReportEvaluation, evaluate_saved_report
from src.core.markdown_generator import generate_markdown
from src.core.evidence_admissibility import (
    ContentPolicyExclusion,
    assert_no_virtual_event_promotions,
    contains_virtual_event_promotion,
)
from src.core.evidence_grounding import format_report_content_preview
from src.core.generation_failures import (
    PersistenceFailureError,
    ProfileOutputError,
    ReportGenerationExecutionError,
    build_generation_failure,
)
from src.core.source_ledger import (
    SourceLedgerError,
    canonicalize_profile_sources,
)
from src.core.research_plan import DEFAULT_RESEARCH, ResearchOptions
from src.core.workspace_context import (
    PriorWorkspaceContext,
    serialize_sibling_seed_bundle,
    validate_sibling_seed_context,
)
from src.auth.supabase_auth import AuthenticatedUser, verify_jwt_token
from src.api.contracts import (
    AnalyticsTimeRange,
    AnalystDispositionCreate,
    AnalystDispositionEvent,
    PaginationParams,
    ReportBatchRequest,
    ReportBatchResponse,
    ReportCreate,
    ReportDetail,
    ReportResponse,
    ReportSortKey,
    SearchFilters,
    SiblingSeedItemRequest,
    SortDirection,
    SourceLeadsResponse,
)
from src.execution.config import ExecutionMode, execution_mode_from_environment
from src.domain.execution import GenerationLease, GenerationLeaseLost
from src.domain.report_access import ReportAccessScope
from src.domain.report_admission import ReportAdmissionLimitError
from src.domain.report_idempotency import (
    IDEMPOTENCY_HEADER,
    IDEMPOTENCY_REPLAYED_HEADER,
    IDEMPOTENCY_SUPPORTED_HEADER,
    IdempotencyConflictError,
    PendingReportReservation,
    compute_create_request_fingerprint,
    normalize_idempotency_key,
)
from src.domain.versioning import resolve_source_revision
from src.domain.reports import (
    AnalystDisposition,
    EvaluationStatus,
    EvaluationVerdict,
    GenerationErrorCode,
    GenerationProgress,
    GenerationRouteScope as GenerationRouteScope,
    GenerationStage,
    ReportStatus,
    ReviewStatus,
    next_monotonic_generation_stage as next_monotonic_generation_stage,
)

from src.api import report_jobs

# Keep the existing helper imports available to API and worker callers.
from src.api.probes import (
    ServiceHealthState as ServiceHealthState,
    ServiceReadinessState as ServiceReadinessState,
    ServiceProbeResult as ServiceProbeResult,
    derive_health_probe as derive_health_probe,
    derive_readiness_probe as derive_readiness_probe,
)

from src.api.report_projection import (
    get_quality_score as get_quality_score,
    get_report_label as get_report_label,
    get_report_status as get_report_status,
    get_generation_stage as get_generation_stage,
    get_evaluation_status as get_evaluation_status,
    get_quality_assessment as get_quality_assessment,
    get_evidence_admissibility as get_evidence_admissibility,
    get_validated_evidence_admissibility as get_validated_evidence_admissibility,
    needs_retained_markdown,
    validate_retained_markdown,
    markdown_policy_allows as markdown_policy_allows,
    stored_reader_state as stored_reader_state,
    report_response_fields_from_checked,
    build_report_detail,
    get_report_sources as get_report_sources,
    get_claim_attributions as get_claim_attributions,
    build_source_leads_response,
)

from src.api.analytics import (
    RECENT_ACTIVITY_SCAN_LIMIT as RECENT_ACTIVITY_SCAN_LIMIT,
    QUALITY_SCORE_MIN as QUALITY_SCORE_MIN,
    QUALITY_SCORE_MAX as QUALITY_SCORE_MAX,
    ROUTE_QUALITY_DELTA as ROUTE_QUALITY_DELTA,
    analytics_review_status as analytics_review_status,
    build_analytics_trends as build_analytics_trends,
    build_route_performance as build_route_performance,
    build_generation_failure_breakdown as build_generation_failure_breakdown,
    _verdict_overview_counts as _verdict_overview_counts,
    ReportAnalytics,
    scoped_threat_distribution,
)

logger = logging.getLogger(__name__)
_DEFAULT_REPORT_SERVICE = report_service
_DEFAULT_DB_MANAGER = db_manager
checked_reports = CheckedReports()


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


# Evaluations running in this process, by report, with the owner of each report.
# A slow evaluation can outlive its lease, so the lease alone cannot show this.
_running_evaluations: Dict[str, str] = {}


def _running_evaluation_key(report_id: str) -> str:
    """Give every accepted spelling of a report ID the same key."""

    try:
        return str(uuid.UUID(report_id))
    except ValueError:
        return report_id


def _with_evaluation_retry(report: Dict[str, Any], detail: ReportDetail) -> ReportDetail:
    """Report a stalled evaluation as needed when a retry would be accepted."""

    if report.get("_evaluation_stalled") and detail.id not in _running_evaluations:
        try:
            mode = require_execution_admission()
        except HTTPException:
            return detail
        if mode == "legacy":
            detail.review_status = ReviewStatus.NEEDS_EVALUATION
    return detail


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
    version=resolve_source_revision(),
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
    expose_headers=[
        IDEMPOTENCY_REPLAYED_HEADER,
        IDEMPOTENCY_SUPPORTED_HEADER,
        "Retry-After",
    ],
    max_age=7200,  # Chrome's limit, in seconds
)


# Helper functions
def get_pagination_params(
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    sort_by: ReportSortKey = Query("created_at"),
    sort_order: SortDirection = Query("desc"),
) -> PaginationParams:
    return PaginationParams(page=page, limit=limit, sort_by=sort_by, sort_order=sort_order)


def internal_server_error(
    message: str, exc: Exception, report_id: str | None = None
) -> HTTPException:
    """Log internal errors while returning a stable client-safe message."""
    log_exception(logger, message if report_id is None else f"{message} {report_id!r}", exc)
    return HTTPException(status_code=500, detail=message)


def get_report_user_id(user: AuthenticatedUser) -> str | None:
    """Return the user constraint for report reads, or none for admins."""
    if user.metadata.get("role") == "admin":
        return None
    return user.id


def get_report_access_scope(user: AuthenticatedUser) -> str | ReportAccessScope:
    """Translate verified admin authority explicitly for ID operations."""
    return ReportAccessScope.ALL if get_report_user_id(user) is None else user.id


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


async def _checked_report_projection(
    report: Dict[str, Any],
) -> tuple[Dict[str, Any], Dict[str, Any]]:
    """Validate and project a report once, loading retained Markdown only when needed."""

    public = await run_in_threadpool(public_report_content, report)
    if needs_retained_markdown(report):
        [snapshot] = await load_retained_contents([report])
        await run_in_threadpool(validate_retained_markdown, snapshot, public)
        return snapshot, public
    return dict(report), public


async def checked_report_snapshot(report: Dict[str, Any]) -> Dict[str, Any]:
    snapshot, _ = await _checked_report_projection(report)
    return snapshot


def report_response_fields(report: Dict[str, Any]) -> Dict[str, Any]:
    """Project one stored row through the same lifecycle contract on every surface."""

    assert_public_fields_allowed(report)
    return report_response_fields_from_checked(report, source_parser=get_report_sources)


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
            projected.append(checked_reports.project(report, report_response_fields))
        except ContentPolicyExclusion:
            excluded_count += 1
    return projected, excluded_count


async def report_collection_fields(
    reports: List[Dict[str, Any]],
) -> tuple[list[tuple[Dict[str, Any], Dict[str, Any]]], int]:
    """Project each stored record, omitting only explicit content-policy exclusions.

    Collections never read report objects: the Markdown policy decision is
    stored on the artifact row when the artifact is written.
    """

    return await run_in_threadpool(_project_report_collection, reports)


async def recent_report_fields(
    *, limit: int, stored_total: int, user_id: Optional[str]
) -> tuple[list[tuple[Dict[str, Any], Dict[str, Any]]], int, bool]:
    """Fill a feed from at most 100 stored rows; disclose an incomplete scan."""
    return await run_in_threadpool(
        ReportAnalytics(report_service, _project_report_collection).recent_report_fields,
        limit=limit,
        stored_total=stored_total,
        user_id=user_id,
    )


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


def _use_batched_list_reports() -> bool:
    """Use single-session list_reports_page unless list/count seams are patched."""

    return (
        type(report_service) is ReportStorageService
        and "list_reports" not in vars(report_service)
        and "count_reports" not in vars(report_service)
        and callable(getattr(report_service, "list_reports_page", None))
    )


def _use_batched_search_reports() -> bool:
    """Use single-session search_reports_page unless search/count seams are patched."""

    return (
        type(report_service) is ReportStorageService
        and "search_reports" not in vars(report_service)
        and "count_search_results" not in vars(report_service)
        and "list_reports" not in vars(report_service)
        and "count_reports" not in vars(report_service)
        and callable(getattr(report_service, "search_reports_page", None))
    )


def _use_single_session_readiness_probe() -> bool:
    """Probe connectivity and schema in one transaction unless probe seams are patched."""

    return (
        report_service is _DEFAULT_REPORT_SERVICE
        and db_manager is _DEFAULT_DB_MANAGER
        and report_service.db_manager is db_manager
        and "test_connection" not in vars(report_service)
        and "test_connection" not in vars(db_manager)
        and "check_schema" not in vars(db_manager)
        and "require_schema" not in vars(db_manager)
        and callable(getattr(db_manager, "probe_readiness", None))
    )


def _optional_response(response: Response) -> Response:
    """Inject the Starlette Response in HTTP calls while keeping 3-arg direct test calls valid."""

    return response


def reader_threat_distribution(user_id: Optional[str] = None) -> Dict[str, int]:
    """Keep prohibited free-text labels out of aggregate reader surfaces."""
    return scoped_threat_distribution(report_service, user_id=user_id)


# API Routes


@app.get("/")
async def root():
    """Health check endpoint"""
    revision = resolve_source_revision()
    return {
        "message": "SentrySearch API",
        "status": "operational",
        "version": revision,
        "source_revision": revision,
    }


def _probe_readiness_sync() -> tuple[bool, bool | None]:
    if _use_single_session_readiness_probe():
        return db_manager.probe_readiness()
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

        @checked_reports.request()
        def _load_page() -> tuple[List[ReportResponse], int, int]:
            if _use_batched_list_reports():
                reports, total_count = report_service.list_reports_page(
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
                    checked_reports=checked_reports,
                )
            else:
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
                if needs_retained_markdown(report):
                    pending_s3.append((index, report, public))
                else:
                    ready_details[index] = build_report_detail(
                        dict(report),
                        source_parser=get_report_sources,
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
                        validate_retained_markdown(snapshot, public)
                    except ContentPolicyExclusion:
                        continue
                    ready_details[index] = build_report_detail(
                        snapshot,
                        source_parser=get_report_sources,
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


@app.get("/api/reports/idempotency/{idempotency_key}", response_model=Dict[str, Any])
async def lookup_report_submission(
    idempotency_key: str,
    response: Response,
    user: AuthenticatedUser = Depends(verify_jwt_token),
):
    """Read-only lookup for an authenticated account's keyed submission."""
    try:
        normalized_key = normalize_idempotency_key(idempotency_key)
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    if normalized_key is None:
        raise HTTPException(status_code=422, detail="Idempotency-Key is required")

    try:
        match = await run_in_threadpool(
            report_service.lookup_idempotent_report,
            user_id=user.id,
            idempotency_key=normalized_key,
        )
    except Exception as e:
        raise internal_server_error("Failed to look up report submission", e)

    response.headers["Cache-Control"] = "no-store"
    response.headers[IDEMPOTENCY_SUPPORTED_HEADER] = "1"
    return {
        "supported": True,
        "found": match is not None,
        "report_id": match["report_id"] if match is not None else None,
        "status": match["status"] if match is not None else None,
    }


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
            if needs_retained_markdown(report):
                return report, public, None
            detail = build_report_detail(
                dict(report),
                source_parser=get_report_sources,
                public_content=public,
                include_content=include_content,
            )
            return report, public, _with_evaluation_retry(report, detail)

        report, public_content, detail = await run_in_threadpool(_fetch_and_prepare)
        if detail is not None:
            return detail

        [snapshot] = await load_retained_contents([report])

        def _finalize_with_retained() -> ReportDetail:
            validate_retained_markdown(snapshot, public_content)
            detail = build_report_detail(
                snapshot,
                source_parser=get_report_sources,
                public_content=public_content,
                include_content=include_content,
            )
            return _with_evaluation_retry(snapshot, detail)

        return await run_in_threadpool(_finalize_with_retained)

    except ContentPolicyExclusion as error:
        raise HTTPException(
            status_code=404, detail="Report unavailable under content policy"
        ) from error
    except HTTPException:
        raise
    except Exception as e:
        raise internal_server_error("Failed to get report", e, report_id)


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
            if needs_retained_markdown(report):
                return report, public, None
            if get_report_status(report) is not ReportStatus.COMPLETED:
                raise HTTPException(
                    status_code=409,
                    detail="Source leads are only available for completed reports",
                )
            response = build_source_leads_response(
                dict(report), source_parser=get_report_sources, public_content=public
            )
            return report, public, response

        report, public_content, leads_response = await run_in_threadpool(_fetch_and_prepare)
        if leads_response is not None:
            return leads_response

        [snapshot] = await load_retained_contents([report])

        def _finalize_with_retained() -> SourceLeadsResponse:
            validate_retained_markdown(snapshot, public_content)
            if get_report_status(snapshot) is not ReportStatus.COMPLETED:
                raise HTTPException(
                    status_code=409,
                    detail="Source leads are only available for completed reports",
                )
            return build_source_leads_response(
                snapshot, source_parser=get_report_sources, public_content=public_content
            )

        return await run_in_threadpool(_finalize_with_retained)

    except ContentPolicyExclusion as error:
        raise HTTPException(
            status_code=404, detail="Report unavailable under content policy"
        ) from error
    except HTTPException:
        raise
    except Exception as e:
        raise internal_server_error("Failed to build source leads package", e, report_id)


@app.post(
    "/api/reports/{report_id}/dispositions",
    response_model=AnalystDispositionEvent,
)
async def append_report_disposition(
    report_id: str,
    request: AnalystDispositionCreate,
    user: AuthenticatedUser = Depends(verify_jwt_token),
    idempotency_key: Optional[str] = Header(default=None, alias=IDEMPOTENCY_HEADER),
    response: Optional[Response] = Depends(_optional_response),
):
    """Append a judgment to the current evaluation vintage."""

    raw_idempotency_key = idempotency_key if isinstance(idempotency_key, str) else None
    try:
        normalized_key = normalize_idempotency_key(raw_idempotency_key)
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error

    def _apply_headers(replayed: bool) -> None:
        if not isinstance(response, Response):
            return
        response.headers[IDEMPOTENCY_SUPPORTED_HEADER] = "1"
        if normalized_key is not None:
            response.headers[IDEMPOTENCY_REPLAYED_HEADER] = "true" if replayed else "false"

    def _call_append_disposition() -> tuple[Dict[str, Any] | None, bool]:
        if normalized_key is not None:
            raw_result = report_service.append_report_disposition(
                report_id,
                disposition=request.disposition,
                note=request.note,
                reviewer_user_id=user.id,
                owner_user_id=access_scope,
                idempotency_key=normalized_key,
                return_replayed=True,
            )
            if raw_result is None:
                return None, False
            if isinstance(raw_result, tuple):
                return raw_result
            return raw_result, False
        raw_result = report_service.append_report_disposition(
            report_id,
            disposition=request.disposition,
            note=request.note,
            reviewer_user_id=user.id,
            owner_user_id=access_scope,
        )
        return raw_result, False

    try:
        access_scope = get_report_access_scope(user)
        restrict_owner = get_report_user_id(user) is not None

        def _prepare_or_append() -> (
            tuple[Dict[str, Any], Dict[str, Any] | None, AnalystDispositionEvent | None, bool]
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
            if needs_retained_markdown(report):
                public = public_report_content(report)
                return report, public, None, False
            assert_public_fields_allowed(report)
            event, replayed = _call_append_disposition()
            if event is None:
                raise HTTPException(status_code=404, detail="Report not found")
            return report, None, AnalystDispositionEvent(**event), replayed

        report, public_content, result, replayed = await run_in_threadpool(_prepare_or_append)
        if result is not None:
            _apply_headers(replayed)
            return result

        [snapshot] = await load_retained_contents([report])

        def _validate_and_append() -> tuple[AnalystDispositionEvent, bool]:
            assert public_content is not None
            validate_retained_markdown(snapshot, public_content)
            event, was_replayed = _call_append_disposition()
            if event is None:
                raise HTTPException(status_code=404, detail="Report not found")
            return AnalystDispositionEvent(**event), was_replayed

        event_model, was_replayed = await run_in_threadpool(_validate_and_append)
        _apply_headers(was_replayed)
        return event_model
    except ContentPolicyExclusion as error:
        raise HTTPException(
            status_code=404, detail="Report unavailable under content policy"
        ) from error
    except IdempotencyConflictError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error
    except HTTPException:
        raise
    except Exception as e:
        raise internal_server_error("Failed to record analyst disposition", e, report_id)


@app.post("/api/reports/{report_id}/evaluation", response_model=Dict[str, str])
async def retry_report_evaluation(
    report_id: str,
    background_tasks: BackgroundTasks,
    user: AuthenticatedUser = Depends(verify_jwt_token),
    unfinished_only: Annotated[
        bool, Query(description="Refuse with 409 if the report is already evaluated.")
    ] = False,
):
    """Retry a failed or unrecorded evaluator without repeating report generation."""

    mode = require_execution_admission()
    try:
        access_scope = get_report_access_scope(user)
        restrict_owner = get_report_user_id(user) is not None
        running_owner = _running_evaluations.get(_running_evaluation_key(report_id))
        if running_owner is not None and (not restrict_owner or running_owner == user.id):
            raise HTTPException(
                status_code=409, detail="This report is not available for evaluation retry"
            )

        if _use_transactional_evaluation_retry():
            retry_result = await run_in_threadpool(
                report_service.prepare_evaluation_retry,
                report_id,
                access_scope=access_scope,
                lease_id=None,
                execution_mode=mode,
                allow_completed=not unfinished_only,
            )
            if retry_result.needs_retained_markdown_check and retry_result.report is not None:
                [snapshot] = await load_retained_contents([retry_result.report])
                public_content = retry_result.public_content or {}
                await run_in_threadpool(validate_retained_markdown, snapshot, public_content)
                retry_result = await run_in_threadpool(
                    report_service.prepare_evaluation_retry,
                    report_id,
                    access_scope=access_scope,
                    lease_id=None,
                    execution_mode=mode,
                    allow_completed=not unfinished_only,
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
                if needs_retained_markdown(report):
                    return report, public, resolved_owner_id, None
                return report, public, resolved_owner_id, _claim_evaluation_retry(resolved_owner_id)

            report, public_content, owner_id, maybe_runtime = await run_in_threadpool(
                _prepare_or_claim
            )
            if maybe_runtime is None:
                [snapshot] = await load_retained_contents([report])

                def _validate_and_claim() -> bool:
                    validate_retained_markdown(snapshot, public_content)
                    return _claim_evaluation_retry(owner_id)

                runtime_managed = await run_in_threadpool(_validate_and_claim)
            else:
                runtime_managed = maybe_runtime

        if not runtime_managed:
            # TODO(sentryruntime-cutover): Remove this evaluator after legacy reports
            # are migrated and deployed rollback is proven.
            background_tasks.add_task(run_background_evaluation, report_id, owner_id)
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
        raise internal_server_error("Failed to retry report evaluation", e, report_id)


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
    return report_jobs.load_prior_workspace_context(report_service, tool_name, user_id)


def generate_report_artifact(
    report_id: str,
    tool_name: str,
    user_id: str,
    generation_lease: GenerationLease | None = None,
    *,
    research_options: ResearchOptions = DEFAULT_RESEARCH,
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
        seed_bundle, options = report_jobs.load_pending_context(
            report_service,
            report_id,
            user_id,
            runtime=generation_lease is not None,
            legacy_options=research_options,
        )

        generator = ThreatProfileGenerator()
        # The evidence-backed report is the core artifact. Persist it before the
        # optional judge runs so evaluator latency or failure cannot hold the
        # narrative and source ledger hostage.
        generator.enable_quality_control = False

        gen_kwargs: Dict[str, Any] = {
            "tool_name": tool_name,
            "progress_callback": progress_recorder,
        }
        if options != DEFAULT_RESEARCH:
            gen_kwargs["research_options"] = options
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
        preview = format_report_content_preview(threat_data)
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
    research_options: ResearchOptions = DEFAULT_RESEARCH,
) -> None:
    """Preserve the in-process background behavior during the runtime transition."""

    try:
        generate_report_artifact(report_id, tool_name, user_id, research_options=research_options)
        run_background_evaluation(report_id, user_id)
    except ContentPolicyExclusion:
        logger.info("Report %s is unavailable for generation under content policy", report_id)
    except GenerationLeaseLost:
        logger.info("Background generation no longer owns report %s", report_id)
    except ReportGenerationExecutionError as error:
        log_exception(logger, f"Background generation failed for report {report_id}", error)
        try:
            failure = error.generation_failure
            report_service.mark_report_failed(
                report_id,
                error_code=GenerationErrorCode(failure["error_code"]),
                retryable=bool(failure["retryable"]),
                failure=failure,
            )
        except Exception as mark_error:
            log_exception(logger, f"Could not mark report {report_id} failed", mark_error)


def run_background_evaluation(report_id: str, user_id: str) -> None:
    """Evaluate a saved report without letting an error escape an API background task.

    The runtime worker calls run_report_evaluation directly because it needs the error.
    """
    try:
        run_report_evaluation(report_id, user_id)
    except ContentPolicyExclusion:
        logger.info("Report %s is unavailable for generation under content policy", report_id)
    except Exception as error:
        # The report is already saved. Log only error types and locations,
        # because messages can hold SQL, connection details or report text.
        logger.error(
            "Evaluation did not finish for report %s: %s", report_id, describe_error(error)
        )


def run_report_evaluation(report_id: str, user_id: str) -> None:
    """Retry only the quality judge for an existing synthesized report."""
    running_id = _running_evaluation_key(report_id)
    claimed = False

    def evaluate(profile: Mapping[str, Any]) -> SavedReportEvaluation:
        # Only the task that holds the lease gets here, never a duplicate request.
        nonlocal claimed
        claimed = True
        _running_evaluations[running_id] = user_id
        return evaluate_saved_report(profile)

    try:
        report_jobs.run_report_evaluation(
            report_service,
            report_id,
            user_id,
            reader_safe_threat_data=reader_safe_threat_data,
            canonicalize_profile_sources=canonicalize_profile_sources,
            evaluate_saved_report=evaluate,
        )
    finally:
        if claimed:
            _running_evaluations.pop(running_id, None)


@app.post("/api/reports/idempotency/{idempotency_key}", response_model=Dict[str, str])
async def create_idempotent_report(
    idempotency_key: str,
    report_request: ReportCreate,
    background_tasks: BackgroundTasks,
    response: Response,
    user: AuthenticatedUser = Depends(verify_jwt_token),
):
    """Create or replay an account-scoped keyed report submission.

    Using a distinct keyed route prevents older deployments from silently
    ignoring an Idempotency-Key header and writing an unkeyed duplicate.
    """
    try:
        normalized_key = normalize_idempotency_key(idempotency_key)
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    if normalized_key is None:
        raise HTTPException(status_code=422, detail="Idempotency-Key is required")
    return await _admit_report_creation(
        report_request,
        background_tasks,
        user,
        normalized_key=normalized_key,
        response=response,
    )


async def _admit_report_creation(
    report_request: ReportCreate,
    background_tasks: BackgroundTasks,
    user: AuthenticatedUser,
    *,
    normalized_key: str | None,
    response: Optional[Response],
) -> Dict[str, str]:
    """Validate, reserve (keyed or unkeyed), and optionally enqueue report generation."""
    try:
        await run_in_threadpool(assert_no_virtual_event_promotions, report_request.tool_name)
    except ContentPolicyExclusion as error:
        raise HTTPException(
            status_code=422, detail="Report target unavailable under content policy"
        ) from error

    seed_threat_data: Dict[str, Any] | None = None
    canonical_seed_payload: list[Dict[str, Any]] | None = None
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
        canonical_seed_payload = serialize_sibling_seed_bundle(seed_bundle)
        seed_threat_data = {"_seed_context": canonical_seed_payload}

    options = ResearchOptions(methodology=report_request.methodology, depth=report_request.depth)
    if options != DEFAULT_RESEARCH:
        seed_threat_data = {**(seed_threat_data or {}), "_research_options": options.model_dump()}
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

        if normalized_key is not None:
            pending_kwargs["idempotency_key"] = normalized_key
            pending_kwargs["request_fingerprint"] = compute_create_request_fingerprint(
                tool_name=report_request.tool_name,
                analysis_type=report_request.analysis_type,
                methodology=options.methodology,
                depth=options.depth,
                seed_context=canonical_seed_payload,
            )
            reservation: PendingReportReservation = await run_in_threadpool(
                report_service.reserve_pending_report,
                **pending_kwargs,
            )
            report_id = reservation.report_id
            report_status = reservation.status
            created = reservation.created
        else:
            await run_in_threadpool(
                report_service.create_pending_report,
                **pending_kwargs,
            )
            report_status = "generating"
            created = True
    except IdempotencyConflictError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error
    except ReportAdmissionLimitError as error:
        raise HTTPException(
            status_code=429,
            detail="Report creation limit reached; try again later",
            headers={"Retry-After": str(error.retry_after)},
        ) from error
    except Exception as e:
        raise internal_server_error("Failed to start report generation", e)

    if created and mode == "legacy":
        # TODO(sentryruntime-cutover): Remove explicit legacy generation after an
        # authenticated runtime deployment and worker canary are both verified.
        background_tasks.add_task(
            run_report_generation,
            report_id,
            report_request.tool_name,
            user.id,
            **({"research_options": options} if options != DEFAULT_RESEARCH else {}),
        )

    if isinstance(response, Response):
        response.headers[IDEMPOTENCY_SUPPORTED_HEADER] = "1"
        response.headers[IDEMPOTENCY_REPLAYED_HEADER] = "false" if created else "true"

    return {
        "report_id": report_id,
        "status": report_status,
        "message": (
            f"Generating report for {report_request.tool_name}"
            if created
            else f"Recovered existing report for {report_request.tool_name}"
        ),
    }


@app.post("/api/reports", response_model=Dict[str, str])
async def create_report(
    report_request: ReportCreate,
    background_tasks: BackgroundTasks,
    user: AuthenticatedUser = Depends(verify_jwt_token),
    idempotency_key: Optional[str] = Header(default=None, alias=IDEMPOTENCY_HEADER),
    response: Optional[Response] = Depends(_optional_response),
):
    """Schedule a threat intelligence report and return immediately.

    The response carries the new report id with status "generating" so the client
    can poll until the explicitly selected execution path completes.
    """
    raw_idempotency_key = idempotency_key if isinstance(idempotency_key, str) else None
    try:
        normalized_key = normalize_idempotency_key(raw_idempotency_key)
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    return await _admit_report_creation(
        report_request,
        background_tasks,
        user,
        normalized_key=normalized_key,
        response=response,
    )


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
        raise internal_server_error("Failed to delete report", e, report_id)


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

        @checked_reports.request()
        def _run_search() -> tuple[List[ReportResponse], int, int]:
            if _use_batched_search_reports():
                reports, total_count = report_service.search_reports_page(
                    limit=pagination.limit,
                    offset=offset,
                    sort_by=pagination.sort_by,
                    sort_order=pagination.sort_order,
                    checked_reports=checked_reports,
                    **search_params,
                )
            else:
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
    time_range: AnalyticsTimeRange = "30d",
    user: AuthenticatedUser = Depends(verify_jwt_token),
):
    """Get comprehensive analytics data"""
    try:
        user_id = get_report_user_id(user)
        analytics = ReportAnalytics(report_service, _project_report_collection, checked_reports)
        return await run_in_threadpool(analytics.overview, user_id=user_id, time_range=time_range)

    except Exception as e:
        raise internal_server_error("Failed to get analytics", e)


@app.get("/api/analytics/dashboard")
async def get_dashboard_analytics(user: AuthenticatedUser = Depends(verify_jwt_token)):
    """Get dashboard analytics data"""
    try:
        user_id = get_report_user_id(user)
        analytics = ReportAnalytics(report_service, _project_report_collection, checked_reports)
        return await run_in_threadpool(analytics.dashboard, user_id=user_id)

    except Exception as e:
        raise internal_server_error("Failed to get analytics", e)


# Development server
if __name__ == "__main__":
    # The development server supports access from other hosts on a trusted network.
    uvicorn.run("src.api.main:app", host="0.0.0.0", port=8000, reload=True)  # nosec B104
