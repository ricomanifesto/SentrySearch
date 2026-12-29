"""Domain vocabulary for stored threat-intelligence reports."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Any, Iterable, Mapping

from src.domain.versioning import EVALUATION_SCHEMA_VERSION


class ReportStatus(StrEnum):
    """Lifecycle states persisted for a report."""

    GENERATING = "generating"
    COMPLETED = "completed"
    FAILED = "failed"


class EvaluationStatus(StrEnum):
    """Lifecycle states for the independently recoverable quality evaluation."""

    UNRECORDED = "unrecorded"
    PENDING = "pending"
    COMPLETED = "completed"
    FAILED = "failed"


class EvaluationVerdict(StrEnum):
    """Gate verdict derived from persisted v2 binary or retained v1 Likert evaluation."""

    PASS = "pass"
    NEEDS_ENHANCEMENT = "needs_enhancement"
    FAIL = "fail"
    LEGACY_LIKERT = "legacy_likert"
    UNRECORDED = "unrecorded"


V2_COMPLETED_VERDICTS: frozenset[str] = frozenset(
    {
        EvaluationVerdict.PASS.value,
        EvaluationVerdict.NEEDS_ENHANCEMENT.value,
        EvaluationVerdict.FAIL.value,
    }
)


class ReviewStatus(StrEnum):
    """Reader-facing readiness derived from generation, evaluation, and evidence."""

    GENERATING = "generating"
    GENERATION_FAILED = "generation_failed"
    EVALUATION_PENDING = "evaluation_pending"
    NEEDS_EVALUATION = "needs_evaluation"
    NEEDS_ATTENTION = "needs_attention"
    REVIEWABLE = "reviewable"


class AnalystDisposition(StrEnum):
    """Latest analyst judgment for one evaluation vintage."""

    UNREVIEWED = "unreviewed"
    ACCEPTED = "accepted"
    NEEDS_REVISION = "needs_revision"
    REJECTED = "rejected"


class ClassificationStatus(StrEnum):
    """Provenance of the reader-facing category and threat-family fields."""

    RECORDED = "recorded"
    RECONCILED = "reconciled"
    UNMAPPED = "unmapped"
    UNRECORDED = "unrecorded"


class ClaimAttributionStatus(StrEnum):
    """Whether claim-level source identity exists for a saved report."""

    ATTRIBUTED = "attributed"
    UNATTRIBUTED = "unattributed"
    LEGACY = "legacy"


class EvidenceAdmissibilityStatus(StrEnum):
    """Deterministic safety posture for operational evidence in a saved report."""

    UNASSESSED = "unassessed"
    PASSED = "passed"
    BLOCKED = "blocked"


class GenerationErrorCode(StrEnum):
    """Reader-safe, queryable reasons a generation run did not finish."""

    PROVIDER_RATE_LIMITED = "provider_rate_limited"
    PROVIDER_UNAVAILABLE = "provider_unavailable"
    PROVIDER_TIMEOUT = "provider_timeout"
    MODEL_REQUEST_REJECTED = "model_request_rejected"
    MODEL_OUTPUT_INVALID = "model_output_invalid"
    EVIDENCE_UNAVAILABLE = "evidence_unavailable"
    EVIDENCE_UNATTESTED = "evidence_unattested"
    EVIDENCE_INCOMPLETE = "evidence_incomplete"
    EVIDENCE_INADMISSIBLE = "evidence_inadmissible"
    PERSISTENCE_FAILED = "persistence_failed"
    UNKNOWN = "unknown"


class GenerationStage(StrEnum):
    """Reader-visible stages emitted by the generation pipeline."""

    QUEUED = "queued"
    RESEARCHING = "researching"
    SYNTHESIZING = "synthesizing"
    VALIDATING = "validating"
    FINALIZING = "finalizing"
    COMPLETED = "completed"
    FAILED = "failed"


class InvalidStateTransition(ValueError):
    """Raised when a domain state machine rejects an illegal transition."""


ACTIVE_GENERATION_STAGES: tuple[GenerationStage, ...] = (
    GenerationStage.QUEUED,
    GenerationStage.RESEARCHING,
    GenerationStage.SYNTHESIZING,
    GenerationStage.VALIDATING,
    GenerationStage.FINALIZING,
)

GENERATION_STAGE_ORDER: Mapping[GenerationStage, int] = {
    stage: index for index, stage in enumerate(ACTIVE_GENERATION_STAGES)
}


@dataclass(frozen=True, slots=True)
class GenerationLifecycleState:
    """Validated `(status, stage, failure_stage)` tuple for report generation."""

    status: ReportStatus
    stage: GenerationStage
    failure_stage: GenerationStage | None = None

    def __post_init__(self) -> None:
        status = ReportStatus(self.status)
        stage = GenerationStage(self.stage)
        failure_stage = (
            GenerationStage(self.failure_stage) if self.failure_stage is not None else None
        )
        object.__setattr__(self, "status", status)
        object.__setattr__(self, "stage", stage)
        object.__setattr__(self, "failure_stage", failure_stage)

        if status is ReportStatus.GENERATING:
            if stage not in GENERATION_STAGE_ORDER:
                raise ValueError(f"Generating report must be in an active stage, got {stage.value}")
            if failure_stage is not None:
                raise ValueError("Generating report cannot carry a generation_failure_stage")
        elif status is ReportStatus.COMPLETED:
            if stage is not GenerationStage.COMPLETED:
                raise ValueError(f"Completed report must have stage 'completed', got {stage.value}")
            if failure_stage is not None:
                raise ValueError("Completed report cannot carry a generation_failure_stage")
        elif status is ReportStatus.FAILED:
            if stage is not GenerationStage.FAILED:
                raise ValueError(f"Failed report must have stage 'failed', got {stage.value}")
            if failure_stage is not None and failure_stage not in GENERATION_STAGE_ORDER:
                raise ValueError(
                    f"Failed report failure_stage must be an active stage, got {failure_stage.value}"
                )

    @classmethod
    def initial(cls) -> "GenerationLifecycleState":
        return cls(
            status=ReportStatus.GENERATING,
            stage=GenerationStage.QUEUED,
            failure_stage=None,
        )

    @classmethod
    def from_persisted(
        cls,
        *,
        status: ReportStatus | str | None,
        stage: GenerationStage | str | None,
        failure_stage: GenerationStage | str | None = None,
    ) -> "GenerationLifecycleState":
        resolved_status = ReportStatus(status or ReportStatus.COMPLETED.value)
        if resolved_status is ReportStatus.GENERATING:
            try:
                resolved_stage = (
                    GenerationStage(stage) if stage is not None else GenerationStage.QUEUED
                )
            except ValueError:
                resolved_stage = GenerationStage.QUEUED
            if resolved_stage not in GENERATION_STAGE_ORDER:
                resolved_stage = GenerationStage.QUEUED
            return cls(status=resolved_status, stage=resolved_stage, failure_stage=None)
        if resolved_status is ReportStatus.COMPLETED:
            return cls(
                status=resolved_status,
                stage=GenerationStage.COMPLETED,
                failure_stage=None,
            )
        resolved_failure: GenerationStage | None = None
        if failure_stage is not None:
            try:
                candidate = GenerationStage(failure_stage)
            except ValueError:
                candidate = None
            if candidate in GENERATION_STAGE_ORDER:
                resolved_failure = candidate
        return cls(
            status=resolved_status,
            stage=GenerationStage.FAILED,
            failure_stage=resolved_failure,
        )


@dataclass(frozen=True, slots=True)
class GenerationStageTransition:
    """Result of attempting a monotonic generation stage progression."""

    state: GenerationLifecycleState
    applied: bool
    changed: bool
    reason: str | None = None


def advance_generation_stage(
    current: GenerationLifecycleState,
    target: GenerationStage | str,
) -> GenerationStageTransition:
    """Enforce monotonic active stage progression without regressing a report."""

    next_stage = GenerationStage(target)
    if current.status is not ReportStatus.GENERATING:
        return GenerationStageTransition(
            state=current,
            applied=False,
            changed=False,
            reason="report_not_generating",
        )
    if next_stage not in GENERATION_STAGE_ORDER:
        return GenerationStageTransition(
            state=current,
            applied=False,
            changed=False,
            reason="terminal_stage_not_allowed",
        )
    current_rank = GENERATION_STAGE_ORDER[current.stage]
    next_rank = GENERATION_STAGE_ORDER[next_stage]
    if next_rank < current_rank:
        return GenerationStageTransition(
            state=current,
            applied=False,
            changed=False,
            reason="backward_stage_transition",
        )
    if next_rank == current_rank:
        return GenerationStageTransition(
            state=current,
            applied=True,
            changed=False,
            reason="idempotent_stage",
        )
    return GenerationStageTransition(
        state=GenerationLifecycleState(
            status=ReportStatus.GENERATING,
            stage=next_stage,
            failure_stage=None,
        ),
        applied=True,
        changed=True,
    )


def next_monotonic_generation_stage(
    current_stage: GenerationStage | None,
    candidate_stage: GenerationStage,
) -> GenerationStage | None:
    """Return ``candidate_stage`` only for a strictly forward non-terminal advance.

    Terminal stages (``completed``, ``failed``) and backward or duplicate active
    stages return ``None`` so progress callbacks never regress or finalize rows.
    """

    candidate = GenerationStage(candidate_stage)
    if candidate not in GENERATION_STAGE_ORDER:
        return None
    if current_stage is None:
        return candidate
    current = GenerationStage(current_stage)
    if current not in GENERATION_STAGE_ORDER:
        return None
    transition = advance_generation_stage(
        GenerationLifecycleState(status=ReportStatus.GENERATING, stage=current),
        candidate,
    )
    return transition.state.stage if transition.changed else None


def complete_generation(current: GenerationLifecycleState) -> GenerationLifecycleState:
    """Transition a generating report to terminal completed state."""

    if current.status is not ReportStatus.GENERATING:
        raise InvalidStateTransition(
            f"Cannot complete report from terminal status '{current.status.value}'"
        )
    return GenerationLifecycleState(
        status=ReportStatus.COMPLETED,
        stage=GenerationStage.COMPLETED,
        failure_stage=None,
    )


def fail_generation(current: GenerationLifecycleState) -> GenerationLifecycleState:
    """Transition a generating report to terminal failed state, preserving last active stage."""

    if current.status is not ReportStatus.GENERATING:
        raise InvalidStateTransition(
            f"Cannot fail report from terminal status '{current.status.value}'"
        )
    return GenerationLifecycleState(
        status=ReportStatus.FAILED,
        stage=GenerationStage.FAILED,
        failure_stage=current.stage,
    )


class GenerationRouteScope(StrEnum):
    """Precision available for analytics attribution of the authoring route."""

    SYNTHESIS = "synthesis"
    LEGACY_AGGREGATE = "legacy_aggregate"
    UNRECORDED = "unrecorded"


@dataclass(frozen=True, slots=True)
class GenerationProgress:
    """Typed progress emitted by the report-generation pipeline."""

    progress: float
    stage: GenerationStage
    message: str

    def __post_init__(self) -> None:
        if not 0 <= self.progress <= 1:
            raise ValueError("Generation progress must be between 0 and 1")
        object.__setattr__(self, "stage", GenerationStage(self.stage))
        if not self.message.strip():
            raise ValueError("Generation progress must include reader-facing detail")


class ReportSortField(StrEnum):
    """Report fields exposed as stable sort keys."""

    CREATED_AT = "created_at"
    QUALITY_SCORE = "quality_score"
    EVALUATION_VERDICT = "evaluation_verdict"
    TOOL_NAME = "tool_name"
    PROCESSING_TIME = "processing_time_ms"


class SortOrder(StrEnum):
    """Supported report sort directions."""

    ASCENDING = "asc"
    DESCENDING = "desc"


def _as_tuple(values: Iterable[str] | None) -> tuple[str, ...]:
    return tuple(values or ())


@dataclass(frozen=True, slots=True)
class ReportFilters:
    """Immutable filter and ordering values for one report query."""

    category: str | None = None
    threat_type: str | None = None
    threat_types: tuple[str, ...] = ()
    min_quality_score: float | None = None
    search_query: str | None = None
    tags: tuple[str, ...] = ()
    statuses: tuple[ReportStatus, ...] = ()
    review_statuses: tuple[ReviewStatus, ...] = ()
    evaluation_verdicts: tuple[EvaluationVerdict, ...] = ()
    analyst_dispositions: tuple[AnalystDisposition, ...] = ()
    requires_action: bool = False
    eligible_for_handoff: bool = False
    created_after: datetime | None = None
    user_id: str | None = None
    sort_by: ReportSortField = ReportSortField.CREATED_AT
    sort_order: SortOrder = SortOrder.DESCENDING

    def __post_init__(self) -> None:
        object.__setattr__(self, "threat_types", _as_tuple(self.threat_types))
        object.__setattr__(self, "tags", _as_tuple(self.tags))
        object.__setattr__(
            self,
            "statuses",
            tuple(ReportStatus(value) for value in self.statuses),
        )
        object.__setattr__(
            self,
            "review_statuses",
            tuple(ReviewStatus(value) for value in self.review_statuses),
        )
        object.__setattr__(
            self,
            "evaluation_verdicts",
            tuple(EvaluationVerdict(value) for value in self.evaluation_verdicts),
        )
        object.__setattr__(
            self,
            "analyst_dispositions",
            tuple(AnalystDisposition(value) for value in self.analyst_dispositions),
        )
        object.__setattr__(self, "sort_by", ReportSortField(self.sort_by))
        object.__setattr__(self, "sort_order", SortOrder(self.sort_order))


@dataclass(frozen=True, slots=True)
class ReportAnalyticsRecord:
    """Minimal persisted fields needed to derive report analytics."""

    created_at: datetime
    quality_score: float | None
    processing_time_ms: int | None
    status: ReportStatus
    threat_type: str | None
    generation_used_fallback: bool | None = None
    generation_route_scope: GenerationRouteScope = GenerationRouteScope.UNRECORDED
    evaluation_status: EvaluationStatus = EvaluationStatus.UNRECORDED
    # Queries keep only the verdict and schema version when review_status is stored.
    quality_assessment: Mapping[str, Any] | None = None
    source_count: int = 0
    evidence_admissibility_status: EvidenceAdmissibilityStatus = (
        EvidenceAdmissibilityStatus.UNASSESSED
    )
    generation_error_code: GenerationErrorCode | None = None
    generation_failure_stage: GenerationStage | None = None
    # Stored at write time; analytics reads it instead of recomputing it.
    review_status: "ReviewStatus | None" = None
    analyst_disposition: AnalystDisposition = AnalystDisposition.UNREVIEWED

    @property
    def evaluation_verdict(self) -> EvaluationVerdict:
        return derive_evaluation_verdict(
            evaluation_status=self.evaluation_status,
            quality_score=self.quality_score,
            quality_assessment=self.quality_assessment,
        )


def derive_generation_route_scope(
    *, synthesis_route: object, generation_route: object
) -> GenerationRouteScope:
    """Name the most precise authoring-route provenance retained by a report."""

    if isinstance(synthesis_route, Mapping) and synthesis_route:
        return GenerationRouteScope.SYNTHESIS
    if isinstance(generation_route, Mapping) and generation_route:
        return GenerationRouteScope.LEGACY_AGGREGATE
    return GenerationRouteScope.UNRECORDED


def has_completed_v2_evaluation(quality_assessment: Mapping[str, Any] | None) -> bool:
    """Return whether ``quality_assessment`` carries a completed v2 binary gate verdict."""

    if not isinstance(quality_assessment, Mapping):
        return False
    version = quality_assessment.get("evaluation_schema_version")
    if isinstance(version, bool) or version != EVALUATION_SCHEMA_VERSION:
        return False
    return quality_assessment.get("verdict") in V2_COMPLETED_VERDICTS


def has_completed_evaluation_payload(
    *,
    quality_score: float | None = None,
    quality_assessment: Mapping[str, Any] | None = None,
) -> bool:
    """Return whether a report has either a retained v1 score or a completed v2 verdict."""

    return quality_score is not None or has_completed_v2_evaluation(quality_assessment)


def coerce_evaluation_status(
    value: str | EvaluationStatus | None,
    *,
    quality_score: float | None = None,
    quality_assessment: Mapping[str, Any] | None = None,
) -> EvaluationStatus:
    """Keep legacy scored and v2 evaluated reports useful while leaving unknown history explicit."""

    if value:
        try:
            return EvaluationStatus(value)
        except ValueError:
            pass
    return (
        EvaluationStatus.COMPLETED
        if has_completed_evaluation_payload(
            quality_score=quality_score,
            quality_assessment=quality_assessment,
        )
        else EvaluationStatus.UNRECORDED
    )


def _optional_metric_int(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def derive_evaluation_verdict(
    *,
    evaluation_status: EvaluationStatus | str | None,
    quality_score: float | None = None,
    quality_assessment: Mapping[str, Any] | None = None,
) -> EvaluationVerdict:
    """Derive a reader-safe evaluation verdict without fabricating v2 metrics for v1 rows."""

    coerced = coerce_evaluation_status(
        evaluation_status,
        quality_score=quality_score,
        quality_assessment=quality_assessment,
    )
    if coerced in (EvaluationStatus.PENDING, EvaluationStatus.FAILED):
        return EvaluationVerdict.UNRECORDED
    if coerced is EvaluationStatus.UNRECORDED and not has_completed_evaluation_payload(
        quality_score=quality_score,
        quality_assessment=quality_assessment,
    ):
        return EvaluationVerdict.UNRECORDED
    if has_completed_v2_evaluation(quality_assessment):
        assert quality_assessment is not None
        return EvaluationVerdict(str(quality_assessment["verdict"]))
    if quality_score is not None:
        return EvaluationVerdict.LEGACY_LIKERT
    return EvaluationVerdict.UNRECORDED


def extract_evaluation_summary_metrics(
    *,
    evaluation_status: EvaluationStatus | str | None,
    quality_score: float | None = None,
    quality_assessment: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Extract evaluation verdict, schema version, and honest binary check counts."""

    verdict = derive_evaluation_verdict(
        evaluation_status=evaluation_status,
        quality_score=quality_score,
        quality_assessment=quality_assessment,
    )
    if verdict in (
        EvaluationVerdict.PASS,
        EvaluationVerdict.NEEDS_ENHANCEMENT,
        EvaluationVerdict.FAIL,
    ):
        assessment = quality_assessment if isinstance(quality_assessment, Mapping) else {}
        summary = assessment.get("summary")
        summary_map = summary if isinstance(summary, Mapping) else {}

        def _metric(key: str) -> int | None:
            top = _optional_metric_int(assessment.get(key))
            if top is not None:
                return top
            return _optional_metric_int(summary_map.get(key))

        return {
            "evaluation_verdict": verdict,
            "evaluation_schema_version": EVALUATION_SCHEMA_VERSION,
            "checks_passed": _metric("checks_passed"),
            "checks_total": _metric("checks_total"),
            "blocking_failures": _metric("blocking_failures"),
            "advisory_failures": _metric("advisory_failures"),
        }
    if verdict is EvaluationVerdict.LEGACY_LIKERT:
        return {
            "evaluation_verdict": verdict,
            "evaluation_schema_version": 1,
            "checks_passed": None,
            "checks_total": None,
            "blocking_failures": None,
            "advisory_failures": None,
        }
    return {
        "evaluation_verdict": EvaluationVerdict.UNRECORDED,
        "evaluation_schema_version": None,
        "checks_passed": None,
        "checks_total": None,
        "blocking_failures": None,
        "advisory_failures": None,
    }


def is_judgment_eligible(
    *,
    report_status: ReportStatus | str,
    evaluation_status: EvaluationStatus | str | None,
    quality_score: float | None,
    quality_assessment: Mapping[str, Any] | None = None,
) -> bool:
    """Return whether the current evaluation vintage can receive analyst judgment."""

    status = ReportStatus(report_status)
    evaluator = coerce_evaluation_status(
        evaluation_status,
        quality_score=quality_score,
        quality_assessment=quality_assessment,
    )
    return (
        status is ReportStatus.COMPLETED
        and evaluator is EvaluationStatus.COMPLETED
        and has_completed_evaluation_payload(
            quality_score=quality_score,
            quality_assessment=quality_assessment,
        )
    )


def is_reuse_eligible(
    *,
    report_status: ReportStatus | str,
    evaluation_status: EvaluationStatus | str | None,
    quality_score: float | None,
    evidence_admissibility_status: EvidenceAdmissibilityStatus | str,
    quality_assessment: Mapping[str, Any] | None = None,
) -> bool:
    """Return whether an analyst may accept the current vintage for reuse."""

    return is_judgment_eligible(
        report_status=report_status,
        evaluation_status=evaluation_status,
        quality_score=quality_score,
        quality_assessment=quality_assessment,
    ) and (
        EvidenceAdmissibilityStatus(evidence_admissibility_status)
        is EvidenceAdmissibilityStatus.PASSED
    )


def is_handoff_eligible(
    *,
    report_status: ReportStatus | str,
    evaluation_status: EvaluationStatus | str | None,
    quality_score: float | None,
    evidence_admissibility_status: EvidenceAdmissibilityStatus | str,
    analyst_disposition: AnalystDisposition | str,
    quality_assessment: Mapping[str, Any] | None = None,
) -> bool:
    """Return whether the current accepted vintage may leave the workspace."""

    return (
        is_reuse_eligible(
            report_status=report_status,
            evaluation_status=evaluation_status,
            quality_score=quality_score,
            evidence_admissibility_status=evidence_admissibility_status,
            quality_assessment=quality_assessment,
        )
        and AnalystDisposition(analyst_disposition) is AnalystDisposition.ACCEPTED
    )


def evaluation_conflict_count(quality_assessment: Mapping[str, Any] | None) -> int:
    """Count explicit cross-section conflicts without inferring legacy evidence."""

    assessment = quality_assessment or {}
    consistency = assessment.get("consistency")
    if not isinstance(consistency, Mapping):
        return 0
    inconsistencies = consistency.get("inconsistencies")
    if not isinstance(inconsistencies, list):
        return 0
    return sum(isinstance(value, str) and bool(value.strip()) for value in inconsistencies)


def derive_review_status(
    *,
    report_status: ReportStatus | str,
    evaluation_status: EvaluationStatus | str | None,
    quality_score: float | None,
    quality_assessment: Mapping[str, Any] | None,
    source_count: int,
    evidence_admissibility_status: EvidenceAdmissibilityStatus | str = (
        EvidenceAdmissibilityStatus.UNASSESSED
    ),
) -> ReviewStatus:
    """Derive one honest review state without overloading generation completion."""

    status = ReportStatus(report_status)
    if status is ReportStatus.GENERATING:
        return ReviewStatus.GENERATING
    if status is ReportStatus.FAILED:
        return ReviewStatus.GENERATION_FAILED

    evaluator = coerce_evaluation_status(
        evaluation_status,
        quality_score=quality_score,
        quality_assessment=quality_assessment,
    )
    if evaluator is EvaluationStatus.PENDING:
        return ReviewStatus.EVALUATION_PENDING
    if evaluator is not EvaluationStatus.COMPLETED or not has_completed_evaluation_payload(
        quality_score=quality_score,
        quality_assessment=quality_assessment,
    ):
        return ReviewStatus.NEEDS_EVALUATION
    if source_count < 1:
        return ReviewStatus.NEEDS_ATTENTION
    if (
        EvidenceAdmissibilityStatus(evidence_admissibility_status)
        is not EvidenceAdmissibilityStatus.PASSED
    ):
        return ReviewStatus.NEEDS_ATTENTION

    assessment = quality_assessment or {}
    summary = assessment.get("summary")
    summary = summary if isinstance(summary, Mapping) else {}
    if has_completed_v2_evaluation(assessment):
        if assessment.get("verdict") != EvaluationVerdict.PASS.value:
            return ReviewStatus.NEEDS_ATTENTION
        if int(assessment.get("blocking_failures") or 0) > 0:
            return ReviewStatus.NEEDS_ATTENTION
        if int(assessment.get("advisory_failures") or 0) > 0:
            return ReviewStatus.NEEDS_ATTENTION
        if int(summary.get("blocking_failures") or 0) > 0:
            return ReviewStatus.NEEDS_ATTENTION
        if int(summary.get("advisory_failures") or 0) > 0:
            return ReviewStatus.NEEDS_ATTENTION
    if assessment.get("unverified_recommendations"):
        return ReviewStatus.NEEDS_ATTENTION
    if assessment.get("critical_issues") or assessment.get("needs_improvement") is True:
        return ReviewStatus.NEEDS_ATTENTION
    if int(summary.get("passed_sections") or 0) == 0:
        return ReviewStatus.NEEDS_ATTENTION
    if int(summary.get("failed_sections") or 0) > 0:
        return ReviewStatus.NEEDS_ATTENTION
    if int(summary.get("unavailable_sections") or 0) > 0:
        return ReviewStatus.NEEDS_ATTENTION

    consistency = assessment.get("consistency")
    if isinstance(consistency, Mapping):
        if consistency.get("passed") is False:
            return ReviewStatus.NEEDS_ATTENTION
        if consistency.get("inconsistencies"):
            return ReviewStatus.NEEDS_ATTENTION
    return ReviewStatus.REVIEWABLE


def analytics_review_status(record: ReportAnalyticsRecord) -> ReviewStatus:
    """Return the stored review state, deriving it when absent on unbackfilled rows."""

    if record.review_status is not None:
        return record.review_status
    return derive_review_status(
        report_status=record.status,
        evaluation_status=record.evaluation_status,
        quality_score=record.quality_score,
        quality_assessment=record.quality_assessment,
        source_count=record.source_count,
        evidence_admissibility_status=record.evidence_admissibility_status,
    )


# Bump when any rule that feeds the stored reader state changes; the release
# reconciliation recomputes every row whose stored version is older.
READER_STATE_VERSION = 1


@dataclass(frozen=True, slots=True)
class ReaderState:
    """Derived reader state stored on the report row at write time."""

    review_status: ReviewStatus
    eligible_for_judgment: bool
    eligible_for_acceptance: bool
    eligible_for_handoff: bool
    version: int = READER_STATE_VERSION


def derive_reader_state(
    *,
    report_status: ReportStatus | str,
    evaluation_status: EvaluationStatus | str | None,
    quality_score: float | None,
    quality_assessment: Mapping[str, Any] | None,
    source_count: int,
    evidence_admissibility_status: EvidenceAdmissibilityStatus | str,
    analyst_disposition: AnalystDisposition | str,
) -> ReaderState:
    """Compute every stored reader-state column from the same domain rules."""

    return ReaderState(
        review_status=derive_review_status(
            report_status=report_status,
            evaluation_status=evaluation_status,
            quality_score=quality_score,
            quality_assessment=quality_assessment,
            source_count=source_count,
            evidence_admissibility_status=evidence_admissibility_status,
        ),
        eligible_for_judgment=is_judgment_eligible(
            report_status=report_status,
            evaluation_status=evaluation_status,
            quality_score=quality_score,
            quality_assessment=quality_assessment,
        ),
        eligible_for_acceptance=is_reuse_eligible(
            report_status=report_status,
            evaluation_status=evaluation_status,
            quality_score=quality_score,
            evidence_admissibility_status=evidence_admissibility_status,
            quality_assessment=quality_assessment,
        ),
        eligible_for_handoff=is_handoff_eligible(
            report_status=report_status,
            evaluation_status=evaluation_status,
            quality_score=quality_score,
            evidence_admissibility_status=evidence_admissibility_status,
            analyst_disposition=analyst_disposition,
            quality_assessment=quality_assessment,
        ),
    )
