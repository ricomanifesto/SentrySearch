"""Explicit domain state machines for evaluation leases, vintages, and recovery."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any

from src.domain.execution import (
    EVALUATION_LEASE_SECONDS,
    DispatchErrorCode,
    DispatchState,
    GenerationLease,
    GenerationLeaseLost,
    RuntimeDispatchSnapshot,
    RuntimeRunState,
    RuntimeWorkerErrorCode,
    begin_runtime_attempt_transition,
    reconcile_runtime_observation,
    record_dispatch_check_error,
    record_dispatch_failure,
    submit_runtime_dispatch,
    validate_generation_fence,
)
from src.domain.reports import (
    ACTIVE_GENERATION_STAGES,
    GENERATION_STAGE_ORDER,
    EvaluationStatus,
    GenerationLifecycleState,
    GenerationStage,
    GenerationStageTransition,
    InvalidStateTransition,
    ReportStatus,
    advance_generation_stage,
    coerce_evaluation_status,
    complete_generation,
    fail_generation,
)

MAX_EVALUATION_RECOVERIES = 2
EVALUATION_RECOVERY_EXHAUSTED_CODE = "evaluation_recovery_exhausted"


class EvaluationLeasePhase(StrEnum):
    """Explicit coordination phase derived from persisted evaluation fields."""

    UNRECORDED = "unrecorded"
    QUEUED = "queued"
    LEASED = "leased"
    EXPIRED = "expired"
    COMPLETED = "completed"
    FAILED = "failed"


class EvaluationClaimStatus(StrEnum):
    """Outcome of attempting to claim or recover an evaluation lease."""

    NOT_ELIGIBLE = "not_eligible"
    CONFLICT = "conflict"
    CLAIMED = "claimed"
    RECOVERED = "recovered"
    EXHAUSTED = "exhausted"


@dataclass(frozen=True, slots=True)
class EvaluationTransition:
    """Result of an evaluation begin, complete, or fail transition."""

    state: "EvaluationLifecycleState"
    applied: bool
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class EvaluationClaimTransition:
    """Result of claiming or recovering an evaluation lease."""

    state: "EvaluationLifecycleState"
    status: EvaluationClaimStatus
    lease_token: str | None = None

    @property
    def mutated(self) -> bool:
        return self.status in {
            EvaluationClaimStatus.CLAIMED,
            EvaluationClaimStatus.RECOVERED,
            EvaluationClaimStatus.EXHAUSTED,
        }


@dataclass(frozen=True, slots=True)
class EvaluationLifecycleState:
    """Pure state machine for report evaluation leases, vintages, and recovery."""

    report_status: ReportStatus
    evaluation_status: EvaluationStatus
    evaluation_lease_id: str | None = None
    evaluation_lease_expires_at: datetime | None = None
    evaluation_attempts: int = 0
    evaluation_recoveries: int = 0
    evaluation_error_code: str | None = None
    evaluated_at: datetime | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "report_status", ReportStatus(self.report_status))
        object.__setattr__(self, "evaluation_status", EvaluationStatus(self.evaluation_status))
        if self.evaluation_lease_id is not None:
            object.__setattr__(self, "evaluation_lease_id", str(self.evaluation_lease_id))
        object.__setattr__(self, "evaluation_attempts", int(self.evaluation_attempts or 0))
        object.__setattr__(self, "evaluation_recoveries", int(self.evaluation_recoveries or 0))

    @classmethod
    def from_persisted(cls, report: Any) -> "EvaluationLifecycleState":
        quality_score = (
            float(report.quality_score)
            if getattr(report, "quality_score", None) is not None
            else None
        )
        quality_assessment = getattr(report, "quality_assessment", None)
        if not isinstance(quality_assessment, Mapping):
            threat_data = getattr(report, "threat_data", None)
            profile_assessment = (
                threat_data.get("_quality_assessment") if isinstance(threat_data, Mapping) else None
            )
            quality_assessment = (
                profile_assessment if isinstance(profile_assessment, Mapping) else None
            )
        return cls(
            report_status=ReportStatus(
                getattr(report, "status", None) or ReportStatus.COMPLETED.value
            ),
            evaluation_status=coerce_evaluation_status(
                getattr(report, "evaluation_status", None),
                quality_score=quality_score,
                quality_assessment=quality_assessment,
            ),
            evaluation_lease_id=(
                str(report.evaluation_lease_id)
                if getattr(report, "evaluation_lease_id", None) is not None
                else None
            ),
            evaluation_lease_expires_at=getattr(report, "evaluation_lease_expires_at", None),
            evaluation_attempts=int(getattr(report, "evaluation_attempts", None) or 0),
            evaluation_recoveries=int(getattr(report, "evaluation_recoveries", None) or 0),
            evaluation_error_code=getattr(report, "evaluation_error_code", None),
            evaluated_at=getattr(report, "evaluated_at", None),
        )

    def has_active_lease(self, now: datetime) -> bool:
        return (
            self.evaluation_status is EvaluationStatus.PENDING
            and self.evaluation_lease_id is not None
            and self.evaluation_lease_expires_at is not None
            and self.evaluation_lease_expires_at > now
        )

    def needs_clock_for_begin(self) -> bool:
        return (
            self.report_status is ReportStatus.COMPLETED
            and self.evaluation_status is EvaluationStatus.PENDING
            and self.evaluation_lease_id is not None
        )

    def phase(self, now: datetime | None = None) -> EvaluationLeasePhase:
        if self.evaluation_status is EvaluationStatus.UNRECORDED:
            return EvaluationLeasePhase.UNRECORDED
        if self.evaluation_status is EvaluationStatus.COMPLETED:
            return EvaluationLeasePhase.COMPLETED
        if self.evaluation_status is EvaluationStatus.FAILED:
            return EvaluationLeasePhase.FAILED
        if self.evaluation_lease_id is None:
            return EvaluationLeasePhase.QUEUED
        if now is not None and not self.has_active_lease(now):
            return EvaluationLeasePhase.EXPIRED
        return EvaluationLeasePhase.LEASED

    def begin(self, *, now: datetime | None = None) -> EvaluationTransition:
        """Start or manually retry evaluation, advancing the vintage and resetting recoveries."""

        if self.report_status is not ReportStatus.COMPLETED:
            return EvaluationTransition(state=self, applied=False, reason="report_not_completed")
        if (
            self.evaluation_status is EvaluationStatus.PENDING
            and self.evaluation_lease_id is not None
        ):
            if now is None:
                raise ValueError(
                    "current timestamp is required to check an existing evaluation lease"
                )
            if self.has_active_lease(now):
                return EvaluationTransition(
                    state=self, applied=False, reason="active_lease_conflict"
                )
        next_state = replace(
            self,
            evaluation_status=EvaluationStatus.PENDING,
            evaluation_error_code=None,
            evaluation_attempts=self.evaluation_attempts + 1,
            evaluation_lease_id=None,
            evaluation_lease_expires_at=None,
            evaluation_recoveries=0,
        )
        return EvaluationTransition(state=next_state, applied=True)

    def is_stalled(self, *, updated_at: datetime | None, now: datetime) -> bool:
        """Whether a pending evaluation has gone a full lease without anyone working on it.

        A retry must also be admissible, so readers and the retry share one rule.
        """

        if self.evaluation_status is not EvaluationStatus.PENDING:
            return False
        if not self.begin(now=now).applied:
            return False
        if self.evaluation_lease_id is not None:
            return True
        # Queued but never claimed. Allow normal startup before calling it stalled.
        return updated_at is not None and (
            updated_at + timedelta(seconds=EVALUATION_LEASE_SECONDS) <= now
        )

    def claim(
        self,
        *,
        now: datetime,
        lease_token: str,
        lease_seconds: int = EVALUATION_LEASE_SECONDS,
    ) -> EvaluationClaimTransition:
        """Claim a queued evaluation or recover an expired lease within the bounded budget."""

        if not 1 <= lease_seconds <= 3600:
            raise ValueError("evaluation lease must be between 1 and 3600 seconds")
        if (
            self.report_status is not ReportStatus.COMPLETED
            or self.evaluation_status is not EvaluationStatus.PENDING
        ):
            return EvaluationClaimTransition(state=self, status=EvaluationClaimStatus.NOT_ELIGIBLE)

        if self.evaluation_lease_id is not None:
            if self.has_active_lease(now):
                return EvaluationClaimTransition(state=self, status=EvaluationClaimStatus.CONFLICT)
            if self.evaluation_recoveries >= MAX_EVALUATION_RECOVERIES:
                exhausted_state = replace(
                    self,
                    evaluation_status=EvaluationStatus.FAILED,
                    evaluation_error_code=EVALUATION_RECOVERY_EXHAUSTED_CODE,
                    evaluated_at=now,
                    evaluation_lease_id=None,
                    evaluation_lease_expires_at=None,
                )
                return EvaluationClaimTransition(
                    state=exhausted_state,
                    status=EvaluationClaimStatus.EXHAUSTED,
                    lease_token=None,
                )
            recovered_state = replace(
                self,
                evaluation_recoveries=self.evaluation_recoveries + 1,
                evaluation_attempts=self.evaluation_attempts + 1,
                evaluation_lease_id=lease_token,
                evaluation_lease_expires_at=now + timedelta(seconds=lease_seconds),
                evaluation_error_code=None,
            )
            return EvaluationClaimTransition(
                state=recovered_state,
                status=EvaluationClaimStatus.RECOVERED,
                lease_token=lease_token,
            )

        claimed_state = replace(
            self,
            evaluation_attempts=max(1, self.evaluation_attempts),
            evaluation_lease_id=lease_token,
            evaluation_lease_expires_at=now + timedelta(seconds=lease_seconds),
            evaluation_error_code=None,
        )
        return EvaluationClaimTransition(
            state=claimed_state,
            status=EvaluationClaimStatus.CLAIMED,
            lease_token=lease_token,
        )

    def matches_lease(self, lease_token: str | None) -> bool:
        return (
            lease_token is not None
            and self.report_status is ReportStatus.COMPLETED
            and self.evaluation_status is EvaluationStatus.PENDING
            and self.evaluation_lease_id is not None
            and self.evaluation_lease_id == lease_token
        )

    def complete_leased(self, *, now: datetime) -> "EvaluationLifecycleState":
        """Transition an already-fenced evaluation row to completed."""

        return replace(
            self,
            evaluation_status=EvaluationStatus.COMPLETED,
            evaluation_error_code=None,
            evaluated_at=now,
            evaluation_lease_id=None,
            evaluation_lease_expires_at=None,
        )

    def complete(self, *, lease_token: str, now: datetime) -> EvaluationTransition:
        """Complete a leased evaluation if the caller still holds the active lease token."""

        if not self.matches_lease(lease_token):
            return EvaluationTransition(
                state=self, applied=False, reason="evaluation_lease_mismatch"
            )
        return EvaluationTransition(state=self.complete_leased(now=now), applied=True)

    def fail_leased(self, *, error_code: str, now: datetime) -> "EvaluationLifecycleState":
        """Transition an already-fenced evaluation row to failed."""

        return replace(
            self,
            evaluation_status=EvaluationStatus.FAILED,
            evaluation_error_code=error_code,
            evaluated_at=now,
            evaluation_lease_id=None,
            evaluation_lease_expires_at=None,
        )

    def fail(
        self,
        *,
        lease_token: str,
        error_code: str,
        now: datetime,
    ) -> EvaluationTransition:
        """Fail a leased evaluation if the caller still holds the active lease token."""

        if not self.matches_lease(lease_token):
            return EvaluationTransition(
                state=self, applied=False, reason="evaluation_lease_mismatch"
            )
        return EvaluationTransition(
            state=self.fail_leased(error_code=error_code, now=now), applied=True
        )


__all__ = [
    "ACTIVE_GENERATION_STAGES",
    "DispatchErrorCode",
    "DispatchState",
    "EVALUATION_LEASE_SECONDS",
    "EVALUATION_RECOVERY_EXHAUSTED_CODE",
    "EvaluationClaimStatus",
    "EvaluationClaimTransition",
    "EvaluationLeasePhase",
    "EvaluationLifecycleState",
    "EvaluationTransition",
    "GENERATION_STAGE_ORDER",
    "GenerationLease",
    "GenerationLeaseLost",
    "GenerationLifecycleState",
    "GenerationStage",
    "GenerationStageTransition",
    "InvalidStateTransition",
    "MAX_EVALUATION_RECOVERIES",
    "RuntimeDispatchSnapshot",
    "RuntimeRunState",
    "RuntimeWorkerErrorCode",
    "advance_generation_stage",
    "begin_runtime_attempt_transition",
    "complete_generation",
    "fail_generation",
    "reconcile_runtime_observation",
    "record_dispatch_check_error",
    "record_dispatch_failure",
    "submit_runtime_dispatch",
    "validate_generation_fence",
]
