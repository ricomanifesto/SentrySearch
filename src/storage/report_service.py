"""
Report storage service combining PostgreSQL and S3 for SentrySearch
"""

import logging
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Dict, Any, List, Optional, cast
from datetime import datetime, timedelta, timezone
import hashlib
import json
import uuid
import math
from sqlalchemy import delete, exists, func, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from src.domain.execution import (
    DispatchState,
    EVALUATION_LEASE_SECONDS,
    GenerationLease,
    GenerationLeaseLost,
    RuntimeDispatchSnapshot,
    begin_runtime_attempt_transition,
    reconcile_runtime_observation,
    record_dispatch_check_error,
    record_dispatch_failure,
    submit_runtime_dispatch,
    validate_generation_fence,
)
from src.domain.report_access import ReportAccessScope, require_report_owner
from src.domain.report_idempotency import (
    INTERNAL_IDEMPOTENCY_KEY,
    IdempotencyConflictError,
    PendingReportReservation,
    derive_idempotent_disposition_id,
    derive_idempotent_report_id,
    extract_stored_idempotency_fingerprint,
    normalize_idempotency_key,
    preserve_internal_idempotency_metadata,
)
from src.domain.report_admission import (
    ADMISSION_PRUNE_BATCH,
    LEGACY_GENERATION_STALE_SECONDS,
    MAX_GENERATING_REPORTS_PER_USER,
    REPORT_CREATIONS_PER_WINDOW,
    REPORT_CREATION_WINDOW_SECONDS,
    ReportAdmissionLimitError,
)

from src.domain.reports import (
    AnalystDisposition,
    ClaimAttributionStatus,
    ClassificationStatus,
    EvidenceAdmissibilityStatus,
    EvaluationStatus,
    GenerationErrorCode,
    GenerationLifecycleState,
    GenerationStage,
    ReportStatus,
    ReviewStatus,
    advance_generation_stage,
    coerce_evaluation_status,
    complete_generation,
    evaluation_conflict_count,
    fail_generation,
    has_completed_evaluation_payload,
    is_judgment_eligible,
    is_reuse_eligible,
)
from src.domain.state_machines import EvaluationLifecycleState
from src.core.generation_failures import build_generation_failure
from src.core.source_ledger import (
    assert_claim_attribution_consistent,
    assert_markdown_source_ledger_consistent,
    assert_source_ledger_consistent,
    claim_attribution_status,
)
from src.core.evidence_admissibility import (
    ContentPolicyExclusion,
    assert_no_virtual_event_promotions,
)
from src.core.report_content_policy import (
    ARTIFACT_POLICY_ALLOWED,
    ARTIFACT_POLICY_EXCLUDED,
    ArtifactPolicyState,
    effective_artifact_policy_status,
    public_report_content,
)

from .database import db_manager
from .error_logging import error_text
from .models import (
    Report,
    ReportCreationAdmission,
    ReportDispositionEvent,
    ReportRuntimeDispatch,
)
from .profile_rows import profile_rows
from .s3_manager import s3_manager
from .reader_state import ReaderStateMaintenance
from .report_queries import ReportQueries

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class DispositionTransitionPlan:
    """Validated analyst disposition event bound to the current evaluation vintage."""

    disposition: AnalystDisposition
    note: str | None
    evaluation_status: EvaluationStatus
    evaluation_attempt: int


def validate_disposition_input(
    disposition: AnalystDisposition | str,
    note: str | None,
) -> tuple[AnalystDisposition, str | None]:
    """Validate and normalize analyst disposition input before opening a DB session."""

    normalized = AnalystDisposition(disposition)
    if normalized is AnalystDisposition.UNREVIEWED:
        raise ValueError("Unreviewed is derived from the absence of a current judgment")
    clean_note = note.strip() if isinstance(note, str) and note.strip() else None
    if clean_note is not None and len(clean_note) > 1000:
        raise ValueError("Disposition notes must not exceed 1000 characters")
    assert_no_virtual_event_promotions(clean_note)
    if normalized is AnalystDisposition.NEEDS_REVISION and clean_note is None:
        raise ValueError("Needs revision requires a short note explaining what must change")
    return normalized, clean_note


def plan_disposition_recording(
    *,
    disposition: AnalystDisposition | str,
    note: str | None,
    report_status: ReportStatus | str | None,
    evaluation_status: EvaluationStatus | str | None,
    quality_score: float | None,
    evidence_admissibility_status: EvidenceAdmissibilityStatus | str | None,
    quality_assessment: Mapping[str, Any] | None,
    evaluation_attempts: int | None,
) -> DispositionTransitionPlan:
    """Pure transition planner for recording an analyst disposition on a report."""

    normalized, clean_note = validate_disposition_input(disposition, note)
    resolved_report_status = report_status or ReportStatus.COMPLETED.value
    resolved_evaluation_status = coerce_evaluation_status(
        evaluation_status,
        quality_score=quality_score,
        quality_assessment=quality_assessment,
    )
    if not is_judgment_eligible(
        report_status=resolved_report_status,
        evaluation_status=resolved_evaluation_status,
        quality_score=quality_score,
        quality_assessment=quality_assessment,
    ):
        raise ValueError("Report must complete evaluation before recording an analyst disposition")

    resolved_admissibility = (
        evidence_admissibility_status or EvidenceAdmissibilityStatus.UNASSESSED.value
    )
    if normalized is AnalystDisposition.ACCEPTED and not is_reuse_eligible(
        report_status=resolved_report_status,
        evaluation_status=resolved_evaluation_status,
        quality_score=quality_score,
        evidence_admissibility_status=resolved_admissibility,
        quality_assessment=quality_assessment,
    ):
        raise ValueError(
            "Only reports that passed evidence admissibility can be accepted for reuse"
        )
    if (
        normalized is AnalystDisposition.ACCEPTED
        and evaluation_conflict_count(quality_assessment) > 0
        and clean_note is None
    ):
        raise ValueError("Accepting a report with recorded conflicts requires an analyst note")

    return DispositionTransitionPlan(
        disposition=normalized,
        note=clean_note,
        evaluation_status=resolved_evaluation_status,
        evaluation_attempt=max(int(evaluation_attempts or 0), 0),
    )


class EvaluationRetryOutcome(StrEnum):
    """Explicit outcome states for gating and admitting an evaluation retry."""

    NOT_FOUND = "not_found"
    NOT_COMPLETED = "not_completed"
    ALREADY_COMPLETED = "already_completed"
    ALREADY_RUNNING = "already_running"
    ADMITTED_RUNTIME = "admitted_runtime"
    ADMITTED_BACKGROUND = "admitted_background"


@dataclass(frozen=True, slots=True)
class EvaluationRetryResult:
    """Result of a single-transaction evaluation retry gate check and transition."""

    outcome: EvaluationRetryOutcome
    owner_id: str | None = None
    evaluation_attempt: int | None = None
    lease_id: str | None = None
    report: Dict[str, Any] | None = None
    public_content: Dict[str, Any] | None = None
    requires_legacy_mode: bool = False
    needs_retained_markdown_check: bool = False


def plan_evaluation_retry(
    *,
    report_found: bool,
    lifecycle: EvaluationLifecycleState | None,
    has_runtime_dispatch: bool,
    now: datetime | None = None,
    allow_completed: bool = True,
) -> tuple[EvaluationRetryOutcome, EvaluationLifecycleState | None]:
    """Pure state-machine gate deciding whether an evaluation retry can be admitted."""

    if not report_found or lifecycle is None:
        return EvaluationRetryOutcome.NOT_FOUND, None
    if lifecycle.report_status is not ReportStatus.COMPLETED:
        return EvaluationRetryOutcome.NOT_COMPLETED, None
    if not allow_completed and lifecycle.evaluation_status is EvaluationStatus.COMPLETED:
        return EvaluationRetryOutcome.ALREADY_COMPLETED, None
    transition = lifecycle.begin(now=now)
    if not transition.applied:
        if transition.reason == "active_lease_conflict":
            return EvaluationRetryOutcome.ALREADY_RUNNING, None
        return EvaluationRetryOutcome.NOT_COMPLETED, None
    outcome = (
        EvaluationRetryOutcome.ADMITTED_RUNTIME
        if has_runtime_dispatch
        else EvaluationRetryOutcome.ADMITTED_BACKGROUND
    )
    return outcome, transition.state


class ReportStorageService(ReportQueries, ReaderStateMaintenance):
    """Manage report writes, dispatch and evaluation with shared read and projection support."""

    def __init__(self):
        self.db_manager = db_manager
        self.s3_manager = s3_manager

    def store_report(
        self,
        report_data: Dict[str, Any],
        api_key: Optional[str] = None,
        user_id: Optional[str] = None,
    ) -> str:
        """Store a complete report with metadata in PostgreSQL and content in S3"""
        assert_no_virtual_event_promotions(
            report_data.get("threat_data"),
            report_data.get("web_sources"),
            report_data.get("markdown_content"),
            report_data.get("tool_name"),
            report_data.get("quality_assessment"),
        )
        try:
            # Generate API key hash for user association
            api_key_hash = None
            if api_key:
                api_key_hash = hashlib.sha256(api_key.encode()).hexdigest()

            # Upload content to S3
            report_id = report_data.get("id") or report_data.get("report_id")
            if not report_id:
                raise ValueError("Report ID is required")

            tool_name = report_data.get("tool_name", "")
            category, threat_type, classification_status = self.resolve_classification(
                tool_name=tool_name,
                threat_data=report_data.get("threat_data"),
            )
            report_data["category"] = category
            report_data["threat_type"] = threat_type
            report_data["classification_status"] = classification_status.value
            attribution_status, attribution_version = claim_attribution_status(
                report_data.get("threat_data")
            )
            report_data["claim_attribution_status"] = attribution_status.value
            report_data["claim_attribution_version"] = attribution_version
            evidence, evidence_status, evidence_version = self._evidence_admissibility_fields(
                report_data.get("threat_data"),
                report_data.get("evidence_admissibility"),
            )
            report_data["evidence_admissibility"] = evidence
            report_data["evidence_admissibility_status"] = evidence_status.value
            report_data["evidence_admissibility_version"] = evidence_version
            assert_source_ledger_consistent(
                report_data.get("threat_data") or {},
                report_data.get("web_sources") or [],
            )
            assert_markdown_source_ledger_consistent(
                report_data.get("markdown_content") or "",
                report_data.get("web_sources") or [],
            )

            # Upload markdown content to S3
            markdown_s3_key = None
            if "markdown_content" in report_data:
                markdown_s3_key = self.s3_manager.upload_markdown_report(
                    report_id, report_data["markdown_content"]
                )

            # Upload trace data to S3 if available
            trace_s3_key = None
            if "trace_data" in report_data:
                trace_s3_key = self.s3_manager.upload_trace_data(
                    report_id, report_data["trace_data"]
                )

            # Create database record
            with self.db_manager.get_session() as session:
                report = Report(
                    id=report_id,
                    tool_name=report_data.get("tool_name", ""),
                    category=report_data.get("category", ""),
                    threat_type=report_data.get("threat_type", ""),
                    classification_status=report_data.get(
                        "classification_status", ClassificationStatus.UNRECORDED.value
                    ),
                    claim_attribution_status=report_data.get(
                        "claim_attribution_status", ClaimAttributionStatus.LEGACY.value
                    ),
                    claim_attribution_version=report_data.get("claim_attribution_version"),
                    evidence_admissibility_status=report_data.get(
                        "evidence_admissibility_status",
                        EvidenceAdmissibilityStatus.UNASSESSED.value,
                    ),
                    evidence_admissibility_version=report_data.get(
                        "evidence_admissibility_version"
                    ),
                    quality_score=report_data.get("quality_score"),
                    confidence_score=report_data.get("confidence_score"),
                    trust_score=report_data.get("trust_score"),
                    processing_time_ms=report_data.get("processing_time_ms"),
                    api_calls_count=report_data.get("api_calls_count"),
                    threat_data=report_data.get("threat_data"),
                    ml_techniques=report_data.get("ml_techniques"),
                    quality_assessment=report_data.get("quality_assessment"),
                    web_sources=report_data.get("web_sources"),
                    evidence_admissibility=report_data.get("evidence_admissibility"),
                    generation_route=report_data.get("generation_route"),
                    research_route=report_data.get("research_route"),
                    synthesis_route=report_data.get("synthesis_route"),
                    evaluation_route=report_data.get("evaluation_route"),
                    evaluation_status=report_data.get("evaluation_status"),
                    evaluation_error_code=report_data.get("evaluation_error_code"),
                    evaluation_attempts=report_data.get("evaluation_attempts", 1),
                    evaluated_at=report_data.get("evaluated_at"),
                    markdown_s3_key=markdown_s3_key,
                    trace_s3_key=trace_s3_key,
                    api_key_hash=api_key_hash,
                    user_id=user_id,
                    status=report_data.get("status", ReportStatus.COMPLETED.value),
                    generation_stage=report_data.get(
                        "generation_stage", GenerationStage.COMPLETED.value
                    ),
                    is_flagged=report_data.get("is_flagged", False),
                    version=report_data.get("version", "1.0"),
                    search_tags=report_data.get("search_tags", []),
                    content_preview=report_data.get("content_preview"),
                )

                self._refresh_review_status(report)
                self._write_profile_rows(
                    report,
                    profile_rows(
                        report_data.get("threat_data"),
                        report_data.get("web_sources"),
                        report_data.get("evidence_admissibility"),
                    ),
                )
                self._write_artifact(
                    report, "markdown", markdown_s3_key, report_data.get("markdown_content")
                )
                self._write_artifact(
                    report,
                    "trace",
                    trace_s3_key,
                    (
                        json.dumps(report_data["trace_data"], sort_keys=True, default=str)
                        if "trace_data" in report_data
                        else None
                    ),
                )
                self._write_tags(report, report.search_tags)

                session.add(report)
                session.commit()

                logger.info(f"Report stored successfully: {report_id}")
                return str(report.id)

        except Exception as e:
            logger.error(f"Error storing report {report_data.get('id')}: {error_text(e)}")
            raise

    @staticmethod
    def _preserve_internal_threat_data(
        existing_threat_data: Mapping[str, Any] | None,
        next_threat_data: Dict[str, Any] | None,
    ) -> Dict[str, Any] | None:
        """Preserve internal _idempotency metadata across storage rewrites."""

        return preserve_internal_idempotency_metadata(existing_threat_data, next_threat_data)

    def _lock_report_creation_admission(self, session: Session, user_id: str | None) -> Any:
        """Acquire the per-user READ COMMITTED row lock for report creation."""

        if not isinstance(user_id, str) or not user_id.strip():
            raise ValueError("Report creation requires an authenticated user")
        session.connection(execution_options={"isolation_level": "READ COMMITTED"})
        # Keep the no-op DO UPDATE so an existing expired row is locked immediately
        # and skipped by concurrent FOR UPDATE SKIP LOCKED pruners before .one().
        session.execute(
            insert(ReportCreationAdmission)
            .values(user_id=user_id, request_times=[])
            .on_conflict_do_update(
                index_elements=[ReportCreationAdmission.user_id], set_={"user_id": user_id}
            )
        )
        return cast(
            Any,
            (
                session.query(ReportCreationAdmission)
                .filter(ReportCreationAdmission.user_id == user_id)
                .with_for_update()
                .one()
            ),
        )

    def _enforce_report_creation_budget(
        self, session: Session, user_id: str, admission: Any
    ) -> None:
        """Enforce rolling rate and concurrency caps using the locked admission row."""

        # Read the database clock after acquiring the lock, never the start of a
        # transaction that may have waited for a different API process.
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        cutoff = now.timestamp() - REPORT_CREATION_WINDOW_SECONDS
        recent = sorted(float(value) for value in admission.request_times if float(value) > cutoff)
        if len(recent) >= REPORT_CREATIONS_PER_WINDOW:
            raise ReportAdmissionLimitError(
                retry_after=math.ceil(recent[0] + REPORT_CREATION_WINDOW_SECONDS - now.timestamp())
            )
        # Reconcile abandoned legacy-only generating rows older than the staleness bound
        # before enforcing the active-report cap. Runtime-dispatched rows remain exclusively
        # owned by the runtime reconciler, and admission.request_times is never relaxed.
        stale_cutoff = now - timedelta(seconds=LEGACY_GENERATION_STALE_SECONDS)
        stale_legacy_reports = (
            session.query(Report)
            .filter(
                Report.user_id == user_id,
                Report.status == ReportStatus.GENERATING.value,
                Report.created_at < stale_cutoff,
                ~exists().where(ReportRuntimeDispatch.report_id == Report.id),
            )
            .with_for_update(skip_locked=True)
            .all()
        )
        for stale_report in stale_legacy_reports:
            stale_model = cast(Any, stale_report)
            failed_lifecycle = fail_generation(
                GenerationLifecycleState.from_persisted(
                    status=getattr(stale_model, "status", None),
                    stage=getattr(stale_model, "generation_stage", None),
                    failure_stage=getattr(stale_model, "generation_failure_stage", None),
                )
            )
            failure_payload = build_generation_failure(
                RuntimeError("abandoned legacy generation reconciled"),
                stage=failed_lifecycle.failure_stage,
            )
            stale_model.generation_failure_stage = (
                failed_lifecycle.failure_stage.value
                if failed_lifecycle.failure_stage is not None
                else None
            )
            stale_model.status = failed_lifecycle.status.value
            stale_model.generation_stage = failed_lifecycle.stage.value
            stale_model.generation_error_code = GenerationErrorCode(
                failure_payload["error_code"]
            ).value
            stale_model.generation_retryable = bool(failure_payload["retryable"])
            stale_model.generation_failure = failure_payload
            self._refresh_review_status(stale_report)
        if stale_legacy_reports:
            session.flush()
        active = int(
            session.scalar(
                select(func.count(Report.id)).where(
                    Report.user_id == user_id,
                    Report.status == ReportStatus.GENERATING.value,
                )
            )
            or 0
        )
        if active >= MAX_GENERATING_REPORTS_PER_USER:
            raise ReportAdmissionLimitError(retry_after=60)
        admission.request_times = [*recent, now.timestamp()]
        admission.updated_at = now
        # Bound storage cleanup work. Skip locked rows so cleanup cannot form a
        # cycle with another user's reservation. No report row is locked here.
        expired_users = (
            select(ReportCreationAdmission.user_id)
            .where(
                ReportCreationAdmission.user_id != user_id,
                ReportCreationAdmission.updated_at
                < now - timedelta(seconds=REPORT_CREATION_WINDOW_SECONDS),
            )
            .order_by(ReportCreationAdmission.updated_at)
            .limit(ADMISSION_PRUNE_BATCH)
            .with_for_update(skip_locked=True)
        )
        session.execute(
            delete(ReportCreationAdmission).where(
                ReportCreationAdmission.user_id.in_(expired_users)
            )
        )

    def _reserve_report_creation(self, session: Session, user_id: str | None) -> None:
        """Reserve one creation in the same transaction as its report and outbox.

        READ COMMITTED gives the row-lock waiter a fresh snapshot after the
        preceding admission commits. The upsert also serializes a user's first
        two admissions without relying on an in-process lock or a missing row.
        """

        admission = self._lock_report_creation_admission(session, user_id)
        assert user_id is not None
        self._enforce_report_creation_budget(session, user_id, admission)

    def lookup_idempotent_report(
        self,
        *,
        user_id: str,
        idempotency_key: str,
    ) -> Dict[str, str] | None:
        """Read-only lookup of a retained report bound to an account and submission key."""

        normalized_key = normalize_idempotency_key(idempotency_key)
        if normalized_key is None:
            return None
        target_report_id = derive_idempotent_report_id(user_id, normalized_key)
        with self._read_session() as session:
            report = (
                session.query(Report)
                .filter(Report.id == target_report_id, Report.user_id == user_id)
                .first()
            )
            if report is None:
                return None
            return {
                "report_id": str(report.id),
                "status": str(report.status or ReportStatus.GENERATING.value),
            }

    def reserve_pending_report(
        self,
        report_id: str,
        tool_name: str,
        user_id: Optional[str] = None,
        *,
        runtime_dispatch: bool = False,
        initial_threat_data: Optional[Dict[str, Any]] = None,
        idempotency_key: str,
        request_fingerprint: str,
    ) -> PendingReportReservation:
        """Atomically create or replay a keyed pending report under the per-user lock."""
        try:
            normalized_key = normalize_idempotency_key(idempotency_key)
            if normalized_key is None or not request_fingerprint:
                raise ValueError("idempotency_key and request_fingerprint are required")
            category, threat_type, classification_status = self.resolve_classification(
                tool_name=tool_name,
                threat_data=None,
            )
            with self.db_manager.get_session() as session:
                admission = self._lock_report_creation_admission(session, user_id)
                assert user_id is not None
                target_report_id = derive_idempotent_report_id(user_id, normalized_key)
                existing = (
                    session.query(Report)
                    .filter(Report.id == target_report_id, Report.user_id == user_id)
                    .first()
                )
                if existing is not None:
                    stored_fingerprint = extract_stored_idempotency_fingerprint(
                        existing.threat_data
                    )
                    if stored_fingerprint != request_fingerprint:
                        raise IdempotencyConflictError(
                            "Idempotency-Key was already used with a different request payload"
                        )
                    return PendingReportReservation(
                        report_id=str(existing.id),
                        status=str(existing.status or ReportStatus.GENERATING.value),
                        created=False,
                    )
                self._enforce_report_creation_budget(session, user_id, admission)

                stored_threat_data = (
                    dict(initial_threat_data) if isinstance(initial_threat_data, dict) else {}
                )
                stored_threat_data[INTERNAL_IDEMPOTENCY_KEY] = {
                    "fingerprint": request_fingerprint,
                }

                initial_lifecycle = GenerationLifecycleState.initial()
                report = Report(
                    id=target_report_id,
                    tool_name=tool_name,
                    category=category,
                    threat_type=threat_type,
                    classification_status=classification_status.value,
                    status=initial_lifecycle.status.value,
                    generation_stage=initial_lifecycle.stage.value,
                    review_status=ReviewStatus.GENERATING.value,
                    user_id=user_id,
                    version="1.0",
                    search_tags=[],
                    threat_data=stored_threat_data,
                )
                session.add(report)
                if runtime_dispatch:
                    session.add(ReportRuntimeDispatch(report_id=target_report_id))
                session.commit()
                logger.info(f"Pending report created: {target_report_id}")
                return PendingReportReservation(
                    report_id=target_report_id,
                    status=initial_lifecycle.status.value,
                    created=True,
                )
        except Exception as e:
            logger.error(f"Error creating pending report: {error_text(e)}")
            raise

    def create_pending_report(
        self,
        report_id: str,
        tool_name: str,
        user_id: Optional[str] = None,
        *,
        runtime_dispatch: bool = False,
        initial_threat_data: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Create an unkeyed placeholder report row marked 'generating' for a background job.

        The row is pre-categorized from the tool name so the review queue shows a
        meaningful target while generation runs. The background job later calls
        ``finalize_report`` (on success) or ``mark_report_failed`` (on failure).
        """
        try:
            category, threat_type, classification_status = self.resolve_classification(
                tool_name=tool_name,
                threat_data=None,
            )
            with self.db_manager.get_session() as session:
                self._reserve_report_creation(session, user_id)
                initial_lifecycle = GenerationLifecycleState.initial()
                report = Report(
                    id=report_id,
                    tool_name=tool_name,
                    category=category,
                    threat_type=threat_type,
                    classification_status=classification_status.value,
                    status=initial_lifecycle.status.value,
                    generation_stage=initial_lifecycle.stage.value,
                    review_status=ReviewStatus.GENERATING.value,
                    user_id=user_id,
                    version="1.0",
                    search_tags=[],
                    threat_data=initial_threat_data,
                )
                session.add(report)
                if runtime_dispatch:
                    session.add(ReportRuntimeDispatch(report_id=report_id))
                saved_id = str(uuid.UUID(report_id))  # The form PostgreSQL stores.
                session.commit()
                logger.info(f"Pending report created: {report_id}")
                return saved_id
        except Exception as e:
            logger.error(f"Error creating pending report {report_id}: {error_text(e)}")
            raise

    def finalize_report(
        self,
        report_id: str,
        report_data: Dict[str, Any],
        user_id: Optional[str] = None,
        *,
        generation_lease: GenerationLease | None = None,
    ) -> str:
        """Populate an existing pending report with generated content and mark it complete.

        Check ownership before upload and again when publishing references.
        """
        assert_no_virtual_event_promotions(
            report_data.get("threat_data"),
            report_data.get("web_sources"),
            report_data.get("markdown_content"),
            report_data.get("tool_name"),
            report_data.get("quality_assessment"),
        )
        try:
            with self.db_manager.get_session() as session:
                self._generation_report(session, report_id, generation_lease)
            tool_name = report_data.get("tool_name", "")
            category, threat_type, classification_status = self.resolve_classification(
                tool_name=tool_name,
                threat_data=report_data.get("threat_data"),
            )
            report_data["category"] = category
            report_data["threat_type"] = threat_type
            report_data["classification_status"] = classification_status.value
            attribution_status, attribution_version = claim_attribution_status(
                report_data.get("threat_data")
            )
            assert_claim_attribution_consistent(report_data.get("threat_data") or {})
            report_data["claim_attribution_status"] = attribution_status.value
            report_data["claim_attribution_version"] = attribution_version
            evidence, evidence_status, evidence_version = self._evidence_admissibility_fields(
                report_data.get("threat_data"),
                report_data.get("evidence_admissibility"),
            )
            if evidence_status is not EvidenceAdmissibilityStatus.PASSED:
                raise ValueError("Generated report did not pass evidence admissibility")
            report_data["evidence_admissibility"] = evidence
            report_data["evidence_admissibility_status"] = evidence_status.value
            report_data["evidence_admissibility_version"] = evidence_version
            assert_source_ledger_consistent(
                report_data.get("threat_data") or {},
                report_data.get("web_sources") or [],
            )
            assert_markdown_source_ledger_consistent(
                report_data.get("markdown_content") or "",
                report_data.get("web_sources") or [],
            )

            # Artifact uploads must succeed before finalizing the database row so a
            # report is never marked completed with missing or partial artifact references.
            markdown_s3_key = None
            if report_data.get("markdown_content"):
                markdown_s3_key = self.s3_manager.upload_markdown_report(
                    report_id, report_data["markdown_content"]
                )

            trace_s3_key = None
            if report_data.get("trace_data"):
                trace_s3_key = self.s3_manager.upload_trace_data(
                    report_id, report_data["trace_data"]
                )

            with self.db_manager.get_session() as session:
                report = (
                    self._generation_report(
                        session,
                        report_id,
                        generation_lease,
                        load_write_collections=True,
                    )
                    if "_generation_report" not in vars(self)
                    else self._generation_report(session, report_id, generation_lease)
                )

                if report_data.get("tool_name"):
                    report.tool_name = report_data["tool_name"]
                report.category = report_data.get("category", report.category)
                report.threat_type = report_data.get("threat_type", report.threat_type)
                report.classification_status = report_data.get(
                    "classification_status", ClassificationStatus.UNRECORDED.value
                )
                report.claim_attribution_status = report_data.get(
                    "claim_attribution_status", ClaimAttributionStatus.LEGACY.value
                )
                report.claim_attribution_version = report_data.get("claim_attribution_version")
                report.evidence_admissibility_status = report_data.get(
                    "evidence_admissibility_status",
                    EvidenceAdmissibilityStatus.UNASSESSED.value,
                )
                report.evidence_admissibility_version = report_data.get(
                    "evidence_admissibility_version"
                )
                report.quality_score = report_data.get("quality_score")
                report.confidence_score = report_data.get("confidence_score")
                report.trust_score = report_data.get("trust_score")
                report.processing_time_ms = report_data.get("processing_time_ms")
                report.api_calls_count = report_data.get("api_calls_count")
                report.threat_data = self._preserve_internal_threat_data(
                    getattr(report, "threat_data", None),
                    report_data.get("threat_data"),
                )
                report.ml_techniques = report_data.get("ml_techniques")
                report.quality_assessment = report_data.get("quality_assessment")
                report.web_sources = report_data.get("web_sources")
                report.evidence_admissibility = report_data.get("evidence_admissibility")
                report.generation_route = report_data.get("generation_route")
                report.research_route = report_data.get("research_route")
                report.synthesis_route = report_data.get("synthesis_route")
                report.evaluation_route = report_data.get("evaluation_route")
                report.evaluation_status = report_data.get("evaluation_status")
                report.evaluation_error_code = report_data.get("evaluation_error_code")
                report.evaluation_attempts = report_data.get("evaluation_attempts", 1)
                report.evaluated_at = report_data.get("evaluated_at")
                report.content_preview = report_data.get("content_preview")
                if markdown_s3_key:
                    report.markdown_s3_key = markdown_s3_key
                if trace_s3_key:
                    report.trace_s3_key = trace_s3_key
                report.search_tags = report_data.get("search_tags", report.search_tags or [])
                if user_id and not report.user_id:
                    report.user_id = user_id
                completed_lifecycle = complete_generation(
                    GenerationLifecycleState.from_persisted(
                        status=getattr(report, "status", None),
                        stage=getattr(report, "generation_stage", None),
                        failure_stage=getattr(report, "generation_failure_stage", None),
                    )
                )
                report.status = completed_lifecycle.status.value
                report.generation_stage = completed_lifecycle.stage.value
                report.generation_failure_stage = None
                report.generation_error_code = None
                report.generation_retryable = None
                report.generation_failure = None
                self._refresh_review_status(report)
                self._write_profile_rows(
                    report,
                    profile_rows(
                        report_data.get("threat_data"),
                        report_data.get("web_sources"),
                        report_data.get("evidence_admissibility"),
                    ),
                )
                self._write_artifact(
                    report, "markdown", markdown_s3_key, report_data.get("markdown_content")
                )
                self._write_artifact(
                    report,
                    "trace",
                    trace_s3_key,
                    (
                        json.dumps(report_data["trace_data"], sort_keys=True, default=str)
                        if report_data.get("trace_data")
                        else None
                    ),
                )
                self._write_tags(report, report.search_tags)

                saved_id = str(report.id)
                session.commit()
                logger.info(f"Report finalized successfully: {report_id}")
                return saved_id

        except Exception as e:
            logger.error(f"Error finalizing report {report_id}: {error_text(e)}")
            raise

    @staticmethod
    def _locked_dispatch(session: Session, report_id: str) -> Any:
        return (
            session.query(ReportRuntimeDispatch)
            .filter(ReportRuntimeDispatch.report_id == report_id)
            .with_for_update()
            .first()
        )

    @staticmethod
    def _apply_dispatch_snapshot(dispatch: Any, snapshot: RuntimeDispatchSnapshot) -> None:
        dispatch.state = snapshot.state.value
        dispatch.runtime_run_id = (
            uuid.UUID(snapshot.runtime_run_id) if snapshot.runtime_run_id is not None else None
        )
        dispatch.lease_version = snapshot.lease_version
        dispatch.lease_owner = snapshot.lease_owner
        dispatch.dispatch_attempts = snapshot.dispatch_attempts
        dispatch.last_error_code = snapshot.last_error_code

    @staticmethod
    def _apply_evaluation_state(report: Any, state: EvaluationLifecycleState) -> None:
        report.evaluation_status = state.evaluation_status.value
        report.evaluation_error_code = state.evaluation_error_code
        report.evaluation_attempts = state.evaluation_attempts
        report.evaluation_recoveries = state.evaluation_recoveries
        report.evaluation_lease_id = (
            uuid.UUID(state.evaluation_lease_id) if state.evaluation_lease_id is not None else None
        )
        report.evaluation_lease_expires_at = state.evaluation_lease_expires_at
        report.evaluated_at = state.evaluated_at

    def _generation_report(
        self,
        session: Session,
        report_id: str,
        lease: GenerationLease | None,
        *,
        load_write_collections: bool = False,
    ) -> Any:
        # All product writers lock the report before the dispatch record. No
        # provider call or object upload runs while these locks are held.
        report = (
            self._locked_report(session, report_id, load_write_collections=True)
            if load_write_collections and "_locked_report" not in vars(self)
            else self._locked_report(session, report_id)
        )
        if report is None:
            raise GenerationLeaseLost("report is no longer generating")
        dispatch = self._locked_dispatch(session, report_id)
        # TODO(sentryruntime-cutover): Require a runtime intent and lease after the deployed
        # canary and rollback gates pass. Do not add new unfenced generation paths.
        validate_generation_fence(
            report_status=report.status,
            dispatch=(
                RuntimeDispatchSnapshot.from_persisted(dispatch) if dispatch is not None else None
            ),
            lease=lease,
        )
        return report

    def begin_runtime_attempt(self, report_id: str, lease: GenerationLease) -> bool:
        """Register the product-side fence before doing any generation work."""
        with self.db_manager.get_session() as session:
            report = self._locked_report(session, report_id)
            if report is None:
                return False
            dispatch = self._locked_dispatch(session, report_id)
            next_dispatch = begin_runtime_attempt_transition(
                report_status=report.status,
                dispatch=(
                    RuntimeDispatchSnapshot.from_persisted(dispatch)
                    if dispatch is not None
                    else None
                ),
                lease=lease,
            )
            if next_dispatch is None:
                return False
            self._apply_dispatch_snapshot(dispatch, next_dispatch)
            session.commit()
            return True

    def get_runtime_dispatch(self, report_id: str) -> RuntimeDispatchSnapshot | None:
        """Read the committed dispatch for the exact report key without loading its content."""
        try:
            key = uuid.UUID(report_id)
        except ValueError:
            return None
        if str(key) != report_id:
            return None
        with self._read_session() as session:
            dispatch = session.get(ReportRuntimeDispatch, key)
            return (
                RuntimeDispatchSnapshot.from_persisted(dispatch) if dispatch is not None else None
            )

    def get_pending_runtime_dispatches(self, *, limit: int = 20) -> List[str]:
        """Return durable runtime intents that have not been acknowledged."""

        with self.db_manager.get_session() as session:
            dispatches = (
                session.query(ReportRuntimeDispatch)
                .filter(ReportRuntimeDispatch.state == DispatchState.PENDING.value)
                .order_by(ReportRuntimeDispatch.created_at.asc())
                .limit(limit)
                .all()
            )
            return [str(dispatch.report_id) for dispatch in dispatches]

    def mark_runtime_dispatch_submitted(
        self,
        report_id: str,
        runtime_run_id: str,
    ) -> bool:
        """Record the idempotent runtime response for one dispatch intent."""

        with self.db_manager.get_session() as session:
            dispatch = (
                session.query(ReportRuntimeDispatch)
                .filter(ReportRuntimeDispatch.report_id == report_id)
                .with_for_update()
                .first()
            )
            if dispatch is None:
                return False
            next_dispatch = submit_runtime_dispatch(
                RuntimeDispatchSnapshot.from_persisted(dispatch),
                runtime_run_id,
            )
            self._apply_dispatch_snapshot(dispatch, next_dispatch)
            session.commit()
            return True

    def record_runtime_dispatch_failure(self, report_id: str, error_code: str) -> bool:
        """Keep an unavailable runtime intent pending while recording its attempt."""

        with self.db_manager.get_session() as session:
            dispatch = (
                session.query(ReportRuntimeDispatch)
                .filter(ReportRuntimeDispatch.report_id == report_id)
                .with_for_update()
                .first()
            )
            if dispatch is None:
                return False
            next_dispatch = record_dispatch_failure(
                RuntimeDispatchSnapshot.from_persisted(dispatch),
                error_code,
            )
            if next_dispatch is None:
                return False
            self._apply_dispatch_snapshot(dispatch, next_dispatch)
            session.commit()
            return True

    def get_runtime_reconciliation_batch(self, *, limit: int = 20) -> list[tuple[str, str]]:
        with self.db_manager.get_session() as session:
            rows = (
                session.query(ReportRuntimeDispatch)
                .filter(
                    ReportRuntimeDispatch.state == DispatchState.SUBMITTED.value,
                    ReportRuntimeDispatch.runtime_run_id.is_not(None),
                )
                .order_by(
                    ReportRuntimeDispatch.updated_at.asc(), ReportRuntimeDispatch.report_id.asc()
                )
                .limit(limit)
                .all()
            )
            return [(str(row.report_id), str(row.runtime_run_id)) for row in rows]

    def get_runtime_backlog(self) -> dict[str, int]:
        """Sample aggregate product state in one statement, without report payloads."""
        dispatches = select(func.count()).select_from(ReportRuntimeDispatch)
        evaluations = (
            select(func.count())
            .select_from(Report)
            .join(ReportRuntimeDispatch, ReportRuntimeDispatch.report_id == Report.id)
            .where(
                Report.status == ReportStatus.COMPLETED.value,
                Report.evaluation_status == EvaluationStatus.PENDING.value,
                Report.user_id.is_not(None),
            )
        )
        ready = or_(
            Report.evaluation_lease_expires_at.is_(None),
            Report.evaluation_lease_expires_at <= func.statement_timestamp(),
        )
        statement = select(
            dispatches.where(ReportRuntimeDispatch.state == DispatchState.PENDING.value)
            .scalar_subquery()
            .label("pending_dispatches"),
            dispatches.where(ReportRuntimeDispatch.state == DispatchState.SUBMITTED.value)
            .scalar_subquery()
            .label("submitted_dispatches"),
            evaluations.where(ready).scalar_subquery().label("ready_evaluations"),
            evaluations.where(Report.evaluation_lease_expires_at > func.statement_timestamp())
            .scalar_subquery()
            .label("active_evaluations"),
            dispatches.where(ReportRuntimeDispatch.last_error_code.is_not(None))
            .scalar_subquery()
            .label("dispatch_errors"),
        )
        with self.db_manager.get_session() as session:
            return {
                str(key): int(value)
                for key, value in session.execute(statement).mappings().one().items()
            }

    def has_runtime_dispatch(self, report_id: str) -> bool:
        """Execution ownership follows the durable intent, not the API environment."""
        with self.db_manager.get_session() as session:
            return (
                session.scalar(
                    select(ReportRuntimeDispatch.report_id).where(
                        ReportRuntimeDispatch.report_id == report_id
                    )
                )
                is not None
            )

    def record_runtime_check_error(self, report_id: str, code: str) -> None:
        with self.db_manager.get_session() as session:
            dispatch = self._locked_dispatch(session, report_id)
            if dispatch is None:
                return
            next_dispatch = record_dispatch_check_error(
                RuntimeDispatchSnapshot.from_persisted(dispatch),
                code,
            )
            if next_dispatch is not None:
                self._apply_dispatch_snapshot(dispatch, next_dispatch)
                dispatch.updated_at = func.clock_timestamp()

    def apply_runtime_observation(
        self, report_id: str, run_id: str, *, state: str, lease_version: int, error_code: str | None
    ) -> bool:
        """Reconcile a terminal run without inventing or downgrading artifacts."""
        with self.db_manager.get_session() as session:
            report = self._locked_report(session, report_id)
            dispatch = self._locked_dispatch(session, report_id)
            outcome = reconcile_runtime_observation(
                report_status=getattr(report, "status", None) if report is not None else None,
                report_stage=(
                    getattr(report, "generation_stage", None) if report is not None else None
                ),
                dispatch=(
                    RuntimeDispatchSnapshot.from_persisted(dispatch)
                    if dispatch is not None
                    else None
                ),
                run_id=run_id,
                observed_state=state,
                lease_version=lease_version,
                error_code=error_code,
            )
            if outcome.touch_updated_at and dispatch is not None:
                dispatch.updated_at = func.clock_timestamp()
            if outcome.dispatch is not None and dispatch is not None:
                self._apply_dispatch_snapshot(dispatch, outcome.dispatch)
            if outcome.report_failure is not None and report is not None:
                failure_state = outcome.report_failure
                report.status = failure_state.lifecycle.status.value
                report.generation_failure_stage = (
                    failure_state.lifecycle.failure_stage.value
                    if failure_state.lifecycle.failure_stage is not None
                    else None
                )
                report.generation_stage = failure_state.lifecycle.stage.value
                report.generation_retryable = failure_state.retryable
                report.generation_error_code = failure_state.error_code.value
                report.generation_failure = failure_state.failure_payload
                self._refresh_review_status(report)
            if not outcome.applied:
                return False
            session.commit()
            return True

    def begin_report_evaluation(self, report_id: str, *, user_id: str) -> bool:
        """Atomically claim one evaluator-only retry for a completed owned report."""

        with self.db_manager.get_session() as session:
            report = (
                session.query(Report)
                .filter(Report.id == report_id, Report.user_id == user_id)
                .with_for_update()
                .first()
            )
            if report is None:
                return False
            current_state = EvaluationLifecycleState.from_persisted(report)
            now = (
                session.scalar(select(func.clock_timestamp()))
                if current_state.needs_clock_for_begin()
                else None
            )
            transition = current_state.begin(now=now)
            if not transition.applied:
                return False
            self._apply_evaluation_state(report, transition.state)
            self._refresh_review_status(report)
            session.commit()
            return True

    def prepare_evaluation_retry(
        self,
        report_id: str,
        *,
        access_scope: str | ReportAccessScope,
        lease_id: str | None = None,
        execution_mode: str = "legacy",
        allow_completed: bool = True,
        retained_markdown_verified: bool = False,
    ) -> EvaluationRetryResult:
        """Lock report, verify access/policy/dispatch, and admit retry in one DB transaction."""

        owner = require_report_owner(access_scope)
        with self.db_manager.get_session() as session:
            query = session.query(Report).filter(Report.id == report_id)
            if owner is not None:
                query = query.filter(Report.user_id == owner)
            report = query.with_for_update().first()
            if report is None:
                return EvaluationRetryResult(outcome=EvaluationRetryOutcome.NOT_FOUND)

            snapshot = self._attach_disposition_state(session, [report])[0]
            public = public_report_content(snapshot)
            resolved_owner = (
                str(report.user_id)
                if getattr(report, "user_id", None)
                else (owner if owner is not None else None)
            )
            if snapshot.get("_markdown_s3_key") and snapshot.get("markdown_content") is None:
                markdown_policy = snapshot.get("_markdown_artifact_policy")
                policy_status = (
                    effective_artifact_policy_status(
                        markdown_policy,
                        expected_s3_key=str(snapshot["_markdown_s3_key"]),
                    )
                    if isinstance(markdown_policy, ArtifactPolicyState)
                    else snapshot.get("_markdown_policy_status")
                )
                if policy_status == ARTIFACT_POLICY_EXCLUDED:
                    raise ContentPolicyExclusion(
                        "Report contains an excluded virtual-event promotion"
                    )
                if policy_status != ARTIFACT_POLICY_ALLOWED and not retained_markdown_verified:
                    return EvaluationRetryResult(
                        outcome=EvaluationRetryOutcome.NOT_COMPLETED,
                        owner_id=resolved_owner,
                        report=snapshot,
                        public_content=public,
                        needs_retained_markdown_check=True,
                    )

            has_dispatch = (
                session.scalar(
                    select(ReportRuntimeDispatch.report_id).where(
                        ReportRuntimeDispatch.report_id == report.id
                    )
                )
                is not None
            )
            current_state = EvaluationLifecycleState.from_persisted(report)
            needs_clock = current_state.needs_clock_for_begin() or lease_id is not None
            now = session.scalar(select(func.clock_timestamp())) if needs_clock else None
            outcome, next_state = plan_evaluation_retry(
                report_found=True,
                lifecycle=current_state,
                has_runtime_dispatch=has_dispatch,
                now=now,
                allow_completed=allow_completed,
            )
            if (
                outcome
                not in (
                    EvaluationRetryOutcome.ADMITTED_RUNTIME,
                    EvaluationRetryOutcome.ADMITTED_BACKGROUND,
                )
                or next_state is None
            ):
                return EvaluationRetryResult(
                    outcome=outcome,
                    owner_id=resolved_owner,
                    report=snapshot,
                    public_content=public,
                )

            if outcome is EvaluationRetryOutcome.ADMITTED_BACKGROUND and execution_mode != "legacy":
                return EvaluationRetryResult(
                    outcome=outcome,
                    owner_id=resolved_owner,
                    report=snapshot,
                    public_content=public,
                    requires_legacy_mode=True,
                )

            applied_lease_id: str | None = None
            if lease_id is not None:
                claim_now = now or datetime.now(timezone.utc)
                claimed = next_state.claim(now=claim_now, lease_token=lease_id)
                if not claimed.mutated:
                    return EvaluationRetryResult(
                        outcome=EvaluationRetryOutcome.ALREADY_RUNNING,
                        owner_id=resolved_owner,
                        report=snapshot,
                        public_content=public,
                    )
                next_state = claimed.state
                applied_lease_id = claimed.lease_token

            self._apply_evaluation_state(report, next_state)
            self._refresh_review_status(report)
            session.commit()
            return EvaluationRetryResult(
                outcome=outcome,
                owner_id=resolved_owner,
                evaluation_attempt=next_state.evaluation_attempts,
                lease_id=applied_lease_id,
                report=snapshot,
                public_content=public,
            )

    def get_pending_runtime_evaluations(self, *, limit: int = 20) -> list[tuple[str, str]]:
        with self.db_manager.get_session() as session:
            rows = (
                session.query(Report)
                .join(ReportRuntimeDispatch, ReportRuntimeDispatch.report_id == Report.id)
                .filter(
                    Report.status == ReportStatus.COMPLETED.value,
                    Report.evaluation_status == EvaluationStatus.PENDING.value,
                    Report.user_id.is_not(None),
                    or_(
                        Report.evaluation_lease_expires_at.is_(None),
                        Report.evaluation_lease_expires_at <= func.clock_timestamp(),
                    ),
                )
                .order_by(
                    func.coalesce(Report.evaluation_lease_expires_at, Report.created_at), Report.id
                )
                .limit(limit)
                .all()
            )
            return [(str(report.id), str(report.user_id)) for report in rows]

    def claim_report_evaluation(
        self, report_id: str, *, user_id: str, lease_seconds: int = EVALUATION_LEASE_SECONDS
    ) -> str | None:
        """Claim queued or interrupted evaluation, with two automatic recoveries."""
        if not 1 <= lease_seconds <= 3600:
            raise ValueError("evaluation lease must be between 1 and 3600 seconds")
        with self.db_manager.get_session() as session:
            report = self._locked_report(session, report_id)
            if report is None or report.user_id != user_id:
                return None
            current_state = EvaluationLifecycleState.from_persisted(report)
            if (
                current_state.report_status is not ReportStatus.COMPLETED
                or current_state.evaluation_status is not EvaluationStatus.PENDING
            ):
                return None
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                return None
            transition = current_state.claim(
                now=now,
                lease_token=str(uuid.uuid4()),
                lease_seconds=lease_seconds,
            )
            if not transition.mutated:
                return None
            self._apply_evaluation_state(report, transition.state)
            self._refresh_review_status(report)
            session.commit()
            return transition.lease_token

    def _evaluation_report(
        self,
        session: Session,
        report_id: str,
        token: str,
        *,
        load_write_collections: bool = False,
    ) -> Any:
        report = (
            self._locked_report(session, report_id, load_write_collections=True)
            if load_write_collections and "_locked_report" not in vars(self)
            else self._locked_report(session, report_id)
        )
        if report is None:
            return None
        if not EvaluationLifecycleState.from_persisted(report).matches_lease(token):
            return None
        return report

    def complete_report_evaluation(
        self,
        report_id: str,
        *,
        evaluation_lease: str,
        quality_assessment: Dict[str, Any],
        evaluation_route: Dict[str, Any],
        threat_data: Dict[str, Any],
        markdown_content: str,
    ) -> bool:
        """Persist a successful evaluator retry without repeating research or synthesis."""

        assert_no_virtual_event_promotions(threat_data, markdown_content, quality_assessment)
        with self.db_manager.get_session() as session:
            locked = self._evaluation_report(session, report_id, evaluation_lease)
            if locked is None:
                return False
            canonical_report_id = str(locked.id)

        sources = (threat_data.get("webSearchSources") or {}).get("primarySources") or []
        assert_source_ledger_consistent(threat_data, sources)
        assert_markdown_source_ledger_consistent(markdown_content, sources)
        markdown_s3_key = self.s3_manager.upload_markdown_report(
            canonical_report_id, markdown_content
        )
        with self.db_manager.get_session() as session:
            report = (
                self._evaluation_report(
                    session,
                    report_id,
                    evaluation_lease,
                    load_write_collections=True,
                )
                if "_evaluation_report" not in vars(self)
                else self._evaluation_report(session, report_id, evaluation_lease)
            )
            if report is None:
                return False
            next_state = EvaluationLifecycleState.from_persisted(report).complete_leased(
                now=datetime.now(timezone.utc),
            )
            report.quality_assessment = quality_assessment
            report.quality_score = quality_assessment.get("overall_score")
            report.evaluation_route = evaluation_route
            self._apply_evaluation_state(report, next_state)
            report.threat_data = self._preserve_internal_threat_data(
                getattr(report, "threat_data", None),
                threat_data,
            )
            report.markdown_s3_key = markdown_s3_key
            self._refresh_review_status(report)
            self._write_profile_rows(
                report,
                profile_rows(threat_data, report.web_sources, report.evidence_admissibility),
            )
            self._write_artifact(report, "markdown", markdown_s3_key, markdown_content)
            session.commit()
            return True

    def fail_report_evaluation(
        self,
        report_id: str,
        *,
        evaluation_lease: str,
        error_code: str,
        quality_assessment: Optional[Dict[str, Any]] = None,
        evaluation_route: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """Keep the narrative and record a blame-free, retryable evaluator failure."""

        with self.db_manager.get_session() as session:
            report = self._evaluation_report(session, report_id, evaluation_lease)
            if report is None:
                return False
            next_state = EvaluationLifecycleState.from_persisted(report).fail_leased(
                error_code=error_code,
                now=datetime.now(timezone.utc),
            )
            self._apply_evaluation_state(report, next_state)
            # A preflight stop produced no new judgment to replace a retained one.
            retain_previous = (
                error_code == "evaluator_budget_exhausted"
                and has_completed_evaluation_payload(
                    quality_score=report.quality_score,
                    quality_assessment=self._quality_assessment(report),
                )
            )
            if not retain_previous:
                if quality_assessment is not None:
                    report.quality_assessment = quality_assessment
                if evaluation_route is not None:
                    report.evaluation_route = evaluation_route
            self._refresh_review_status(report)
            session.commit()
            return True

    def update_generation_stage(
        self,
        report_id: str,
        stage: GenerationStage | str,
        *,
        generation_lease: GenerationLease | None = None,
    ) -> bool:
        """Persist an observable background-generation stage without regressing it."""

        try:
            normalized_stage = GenerationStage(stage)
            with self.db_manager.get_session() as session:
                report = self._generation_report(session, report_id, generation_lease)
                current_lifecycle = GenerationLifecycleState.from_persisted(
                    status=getattr(report, "status", None),
                    stage=getattr(report, "generation_stage", None),
                    failure_stage=getattr(report, "generation_failure_stage", None),
                )
                transition = advance_generation_stage(current_lifecycle, normalized_stage)
                if not transition.applied:
                    logger.warning(
                        "Ignored invalid generation stage transition for report %s: %s -> %s (%s)",
                        report_id,
                        current_lifecycle.stage.value,
                        normalized_stage.value,
                        transition.reason,
                    )
                    return False
                if not transition.changed:
                    return True
                report.generation_stage = transition.state.stage.value
                self._refresh_review_status(report)
                session.commit()
                logger.info("Report %s generation stage: %s", report_id, normalized_stage.value)
                return True
        except GenerationLeaseLost:
            if generation_lease is not None:
                raise
            return False
        except (ValueError, TypeError):
            logger.warning("Ignored unknown generation stage for report %s: %s", report_id, stage)
            return False
        except Exception as e:
            logger.error(f"Error updating generation stage of report {report_id}: {error_text(e)}")
            return False

    def mark_report_failed(
        self,
        report_id: str,
        *,
        error_code: GenerationErrorCode | str = GenerationErrorCode.UNKNOWN,
        retryable: bool = False,
        failure: Optional[Dict[str, Any]] = None,
        generation_lease: GenerationLease | None = None,
    ) -> bool:
        """Mark a pending report as failed so the UI can surface a retry state."""
        try:
            writes_evidence = isinstance(failure, dict) and isinstance(
                failure.get("evidence_admissibility"), dict
            )
            with self.db_manager.get_session() as session:
                report = (
                    self._generation_report(
                        session,
                        report_id,
                        generation_lease,
                        load_write_collections=True,
                    )
                    if writes_evidence and "_generation_report" not in vars(self)
                    else self._generation_report(session, report_id, generation_lease)
                )
                failed_lifecycle = fail_generation(
                    GenerationLifecycleState.from_persisted(
                        status=getattr(report, "status", None),
                        stage=getattr(report, "generation_stage", None),
                        failure_stage=getattr(report, "generation_failure_stage", None),
                    )
                )
                report.generation_failure_stage = (
                    failed_lifecycle.failure_stage.value
                    if failed_lifecycle.failure_stage is not None
                    else None
                )
                report.status = failed_lifecycle.status.value
                report.generation_stage = failed_lifecycle.stage.value
                report.generation_error_code = GenerationErrorCode(error_code).value
                report.generation_retryable = retryable
                report.generation_failure = failure
                if isinstance(failure, dict) and isinstance(failure.get("route"), dict):
                    report.generation_route = failure["route"]
                if isinstance(failure, dict) and isinstance(
                    failure.get("evidence_admissibility"), dict
                ):
                    evidence, status, version = self._evidence_admissibility_fields(
                        None,
                        failure["evidence_admissibility"],
                    )
                    report.evidence_admissibility = evidence
                    report.evidence_admissibility_status = status.value
                    report.evidence_admissibility_version = version
                    self._write_profile_rows(report, profile_rows(None, None, evidence))
                self._refresh_review_status(report)
                session.commit()
                logger.info(f"Report marked failed: {report_id}")
                return True
        except GenerationLeaseLost:
            if generation_lease is not None:
                raise
            return False
        except Exception as e:
            logger.error(f"Error marking report {report_id} failed: {error_text(e)}")
            return False

    def append_report_disposition(
        self,
        report_id: str,
        *,
        disposition: AnalystDisposition | str,
        note: str | None,
        reviewer_user_id: str,
        owner_user_id: str | ReportAccessScope,
        idempotency_key: str | None = None,
        return_replayed: bool = False,
    ) -> Any:
        """Append an analyst judgment without overwriting earlier review history."""

        validate_disposition_input(disposition, note)
        normalized_key = normalize_idempotency_key(idempotency_key)

        with self.db_manager.get_session() as session:
            query = session.query(Report).filter(Report.id == report_id)
            owner = require_report_owner(owner_user_id)
            if owner is not None:
                query = query.filter(Report.user_id == owner)
            report = query.with_for_update().first()
            if report is None:
                return None
            quality_score = (
                float(report.quality_score) if report.quality_score is not None else None
            )
            quality_assessment = self._quality_assessment(report)
            plan = plan_disposition_recording(
                disposition=disposition,
                note=note,
                report_status=report.status or ReportStatus.COMPLETED.value,
                evaluation_status=report.evaluation_status,
                quality_score=quality_score,
                evidence_admissibility_status=(
                    report.evidence_admissibility_status
                    or EvidenceAdmissibilityStatus.UNASSESSED.value
                ),
                quality_assessment=quality_assessment,
                evaluation_attempts=report.evaluation_attempts,
            )

            event_id: uuid.UUID | None = None
            if normalized_key is not None:
                event_id = derive_idempotent_disposition_id(
                    str(report.id),
                    reviewer_user_id,
                    normalized_key,
                )
                existing = (
                    session.query(ReportDispositionEvent)
                    .filter(
                        ReportDispositionEvent.id == event_id,
                        ReportDispositionEvent.report_id == report.id,
                    )
                    .first()
                )
                if existing is not None:
                    if (
                        existing.disposition != plan.disposition.value
                        or existing.note != plan.note
                        or existing.reviewer_user_id != reviewer_user_id
                    ):
                        raise IdempotencyConflictError(
                            "Idempotency-Key was already used with a different disposition payload"
                        )
                    payload = existing.to_dict(current_evaluation_attempt=plan.evaluation_attempt)
                    return (payload, True) if return_replayed else payload

            event_kwargs: dict[str, Any] = {
                "report_id": report.id,
                "reviewer_user_id": reviewer_user_id,
                "disposition": plan.disposition.value,
                "note": plan.note,
                "evaluation_attempt": plan.evaluation_attempt,
            }
            if event_id is not None:
                event_kwargs["id"] = event_id
            event = ReportDispositionEvent(**event_kwargs)
            session.add(event)
            # The new judgment changes handoff eligibility in this transaction.
            self._refresh_review_status(report, analyst_disposition=plan.disposition)
            session.flush()
            session.refresh(event)
            payload = event.to_dict(current_evaluation_attempt=plan.evaluation_attempt)
            session.commit()
            return (payload, False) if return_replayed else payload

    def delete_report(self, report_id: str, *, owner_user_id: str | ReportAccessScope) -> bool:
        """Delete a report and its associated files without holding DB locks across S3 I/O."""
        try:
            owner = require_report_owner(owner_user_id)
            with self._read_session() as session:
                query = session.query(Report).filter(Report.id == report_id)
                if owner is not None:
                    query = query.filter(Report.user_id == owner)
                existing = query.first()
                if not existing:
                    return False
                canonical_report_id = str(existing.id)

            # Perform S3 cleanup outside any DB session or row lock; retain the DB
            # row on cleanup failure so an authorized owner can safely retry.
            self.s3_manager.delete_report_files(canonical_report_id)

            with self.db_manager.get_session() as session:
                query = session.query(Report).filter(Report.id == canonical_report_id)
                if owner is not None:
                    query = query.filter(Report.user_id == owner)
                report = query.with_for_update().first()
                if not report:
                    return False

                session.query(ReportDispositionEvent).filter(
                    ReportDispositionEvent.report_id == report.id
                ).delete(synchronize_session=False)
                session.delete(report)
                session.commit()

                logger.info("Report deleted successfully: %s", canonical_report_id)
                return True

        except Exception as e:
            logger.error(f"Error deleting report {report_id!r}: {error_text(e)}")
            raise


# Global report storage service instance
report_service = ReportStorageService()
