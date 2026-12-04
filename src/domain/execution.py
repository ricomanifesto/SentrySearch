"""Product-side ownership, dispatch lifecycle, and fencing for runtime generation."""

from __future__ import annotations

from dataclasses import dataclass, replace
from enum import StrEnum
from typing import Any
import uuid

from src.domain.reports import (
    GenerationErrorCode,
    GenerationLifecycleState,
    GenerationStage,
    ReportStatus,
    fail_generation,
)

EVALUATION_LEASE_SECONDS = 900
MAX_DISPATCH_ERROR_CODE_LEN = 50


class GenerationLeaseLost(RuntimeError):
    """The report is terminal, deleted, or owned by a newer generation attempt."""


class DispatchState(StrEnum):
    """Lifecycle states persisted for a durable report runtime dispatch intent."""

    PENDING = "pending"
    SUBMITTED = "submitted"
    SUCCEEDED = "succeeded"
    FAILED = "failed"

    @property
    def is_terminal(self) -> bool:
        return self in {DispatchState.SUCCEEDED, DispatchState.FAILED}

    @property
    def is_active(self) -> bool:
        return self in {DispatchState.PENDING, DispatchState.SUBMITTED}


class RuntimeRunState(StrEnum):
    """External SentryRuntime run lifecycle states observed during reconciliation."""

    QUEUED = "queued"
    RUNNING = "running"
    RETRY_WAIT = "retry_wait"
    SUCCEEDED = "succeeded"
    FAILED = "failed"

    @property
    def is_terminal(self) -> bool:
        return self in {RuntimeRunState.SUCCEEDED, RuntimeRunState.FAILED}

    def to_dispatch_state(self) -> DispatchState:
        if self is RuntimeRunState.SUCCEEDED:
            return DispatchState.SUCCEEDED
        if self is RuntimeRunState.FAILED:
            return DispatchState.FAILED
        raise ValueError(
            f"Non-terminal runtime state '{self.value}' has no terminal dispatch state"
        )


class DispatchErrorCode(StrEnum):
    """Bounded operational error codes recorded on a runtime dispatch intent."""

    RUNTIME_UNAVAILABLE = "runtime_unavailable"
    RUNTIME_RUN_MISSING = "runtime_run_missing"
    RUNTIME_REFERENCE_MISMATCH = "runtime_reference_mismatch"
    STALE_RUNTIME_OBSERVATION = "stale_runtime_observation"
    RUNTIME_RESULT_MISSING = "runtime_result_missing"
    RUNTIME_FAILED_AFTER_PUBLICATION = "runtime_failed_after_publication"


class RuntimeWorkerErrorCode(StrEnum):
    """Retry-taxonomy error codes reported back to the external runtime."""

    INVALID_INPUT = "invalid_input"
    DEPENDENCY_UNAVAILABLE = "dependency_unavailable"
    DEPENDENCY_TIMEOUT = "dependency_timeout"
    INVALID_RESULT = "invalid_result"
    WORKER_ERROR = "worker_error"


@dataclass(frozen=True)
class GenerationLease:
    run_id: str
    owner: str
    version: int

    def __post_init__(self) -> None:
        uuid.UUID(self.run_id)
        if not self.owner.strip() or self.version < 1:
            raise ValueError("generation lease requires an owner and positive version")


@dataclass(frozen=True, slots=True)
class RuntimeDispatchSnapshot:
    """Immutable view of a persisted `ReportRuntimeDispatch` row."""

    state: DispatchState
    runtime_run_id: str | None = None
    lease_version: int = 0
    lease_owner: str | None = None
    dispatch_attempts: int = 0
    last_error_code: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "state", DispatchState(self.state))
        if self.runtime_run_id is not None:
            object.__setattr__(self, "runtime_run_id", str(self.runtime_run_id))
        object.__setattr__(self, "lease_version", int(self.lease_version or 0))
        object.__setattr__(self, "dispatch_attempts", int(self.dispatch_attempts or 0))

    @classmethod
    def from_persisted(cls, dispatch: Any) -> "RuntimeDispatchSnapshot":
        runtime_run_id = getattr(dispatch, "runtime_run_id", None)
        return cls(
            state=DispatchState(dispatch.state),
            runtime_run_id=str(runtime_run_id) if runtime_run_id is not None else None,
            lease_version=int(getattr(dispatch, "lease_version", None) or 0),
            lease_owner=getattr(dispatch, "lease_owner", None),
            dispatch_attempts=int(getattr(dispatch, "dispatch_attempts", None) or 0),
            last_error_code=getattr(dispatch, "last_error_code", None),
        )


@dataclass(frozen=True, slots=True)
class ReconciledReportFailure:
    """Product-side report failure derived from a terminal runtime observation."""

    lifecycle: GenerationLifecycleState
    error_code: GenerationErrorCode
    retryable: bool
    failure_payload: dict[str, Any]


@dataclass(frozen=True, slots=True)
class RuntimeObservationOutcome:
    """Pure result of applying one external runtime observation."""

    applied: bool
    touch_updated_at: bool
    dispatch: RuntimeDispatchSnapshot | None = None
    report_failure: ReconciledReportFailure | None = None


def submit_runtime_dispatch(
    dispatch: RuntimeDispatchSnapshot,
    runtime_run_id: str,
) -> RuntimeDispatchSnapshot:
    """Record idempotent submission of a dispatch intent without downgrading terminal state."""

    if dispatch.runtime_run_id is not None and dispatch.runtime_run_id != runtime_run_id:
        raise ValueError("runtime run does not match the report intent")
    # Validate UUID syntax before persisting.
    uuid.UUID(runtime_run_id)
    next_state = (
        DispatchState.SUBMITTED if dispatch.state is DispatchState.PENDING else dispatch.state
    )
    next_error = None if next_state is DispatchState.SUBMITTED else dispatch.last_error_code
    return replace(
        dispatch,
        state=next_state,
        runtime_run_id=runtime_run_id,
        dispatch_attempts=dispatch.dispatch_attempts + 1,
        last_error_code=next_error,
    )


def record_dispatch_failure(
    dispatch: RuntimeDispatchSnapshot,
    error_code: str,
) -> RuntimeDispatchSnapshot | None:
    """Record a retryable submission failure while keeping a pending intent replayable."""

    if dispatch.state is not DispatchState.PENDING:
        return None
    return replace(
        dispatch,
        dispatch_attempts=dispatch.dispatch_attempts + 1,
        last_error_code=error_code[:MAX_DISPATCH_ERROR_CODE_LEN],
    )


def record_dispatch_check_error(
    dispatch: RuntimeDispatchSnapshot,
    error_code: str,
) -> RuntimeDispatchSnapshot | None:
    """Record a reconciliation read error on a submitted dispatch intent."""

    if dispatch.state is not DispatchState.SUBMITTED:
        return None
    return replace(dispatch, last_error_code=error_code[:MAX_DISPATCH_ERROR_CODE_LEN])


def validate_generation_fence(
    *,
    report_status: ReportStatus | str | None,
    dispatch: RuntimeDispatchSnapshot | None,
    lease: GenerationLease | None,
) -> None:
    """Validate that a generation write owns the active fenced report attempt."""

    if report_status is None or ReportStatus(report_status) is not ReportStatus.GENERATING:
        raise GenerationLeaseLost("report is no longer generating")
    if dispatch is None:
        if lease is not None:
            raise GenerationLeaseLost("report has no runtime intent")
        return
    if lease is None:
        raise GenerationLeaseLost("generation attempt no longer owns the report")
    if dispatch.state is DispatchState.PENDING:
        raise GenerationLeaseLost("runtime dispatch has not been submitted")
    if dispatch.state.is_terminal:
        raise GenerationLeaseLost("runtime dispatch is already terminal")
    if dispatch.runtime_run_id != lease.run_id:
        raise GenerationLeaseLost("runtime run does not match the report intent")
    if dispatch.lease_version != lease.version or dispatch.lease_owner != lease.owner:
        raise GenerationLeaseLost("generation attempt no longer owns the report")


def begin_runtime_attempt_transition(
    *,
    report_status: ReportStatus | str | None,
    dispatch: RuntimeDispatchSnapshot | None,
    lease: GenerationLease,
) -> RuntimeDispatchSnapshot | None:
    """Register or advance the product-side generation fence before starting work.

    Returns ``None`` when the report is missing or already terminal so callers
    can exit cleanly without mutating finished work. Raises
    ``GenerationLeaseLost`` if the dispatch intent is missing, terminal, bound
    to a different run, or superseded by a newer/competing lease.
    """

    if report_status is None or ReportStatus(report_status) is not ReportStatus.GENERATING:
        return None
    if dispatch is None or not dispatch.state.is_active:
        raise GenerationLeaseLost("report has no active runtime intent")
    if dispatch.runtime_run_id is not None and dispatch.runtime_run_id != lease.run_id:
        raise GenerationLeaseLost("runtime run does not match the report intent")
    if lease.version < dispatch.lease_version or (
        lease.version == dispatch.lease_version and lease.owner != dispatch.lease_owner
    ):
        raise GenerationLeaseLost("generation attempt was superseded")
    return replace(
        dispatch,
        state=DispatchState.SUBMITTED,
        runtime_run_id=lease.run_id,
        lease_version=lease.version,
        lease_owner=lease.owner,
    )


def reconcile_runtime_observation(
    *,
    report_status: ReportStatus | str | None,
    report_stage: GenerationStage | str | None,
    dispatch: RuntimeDispatchSnapshot | None,
    run_id: str,
    observed_state: RuntimeRunState | str,
    lease_version: int,
    error_code: str | None,
) -> RuntimeObservationOutcome:
    """Reconcile an external runtime observation against product state."""

    try:
        state = RuntimeRunState(observed_state)
    except ValueError as exc:
        raise ValueError("unknown runtime state") from exc

    if (
        report_status is None
        or dispatch is None
        or dispatch.state is not DispatchState.SUBMITTED
        or dispatch.runtime_run_id != run_id
    ):
        return RuntimeObservationOutcome(applied=False, touch_updated_at=False)

    if lease_version < dispatch.lease_version:
        return RuntimeObservationOutcome(
            applied=False,
            touch_updated_at=True,
            dispatch=replace(
                dispatch, last_error_code=DispatchErrorCode.STALE_RUNTIME_OBSERVATION.value
            ),
        )

    cleared_dispatch = replace(dispatch, last_error_code=None)
    if not state.is_terminal:
        return RuntimeObservationOutcome(
            applied=False,
            touch_updated_at=True,
            dispatch=cleared_dispatch,
        )

    terminal_dispatch = replace(
        cleared_dispatch,
        state=state.to_dispatch_state(),
        lease_version=lease_version,
    )
    resolved_report_status = ReportStatus(report_status)
    report_failure: ReconciledReportFailure | None = None

    if resolved_report_status is ReportStatus.GENERATING:
        current_lifecycle = GenerationLifecycleState.from_persisted(
            status=resolved_report_status,
            stage=report_stage,
        )
        failed_lifecycle = fail_generation(current_lifecycle)
        generation_error_code = (
            GenerationErrorCode.PERSISTENCE_FAILED
            if state is RuntimeRunState.SUCCEEDED
            else GenerationErrorCode.UNKNOWN
        )
        report_failure = ReconciledReportFailure(
            lifecycle=failed_lifecycle,
            error_code=generation_error_code,
            retryable=False,
            failure_payload={
                "error_code": generation_error_code.value,
                "retryable": False,
                "runtime_state": state.value,
                "runtime_error_code": error_code,
            },
        )
        if state is RuntimeRunState.SUCCEEDED:
            terminal_dispatch = replace(
                terminal_dispatch,
                last_error_code=DispatchErrorCode.RUNTIME_RESULT_MISSING.value,
            )
    elif resolved_report_status is ReportStatus.COMPLETED and state is RuntimeRunState.FAILED:
        terminal_dispatch = replace(
            terminal_dispatch,
            last_error_code=DispatchErrorCode.RUNTIME_FAILED_AFTER_PUBLICATION.value,
        )

    return RuntimeObservationOutcome(
        applied=True,
        touch_updated_at=True,
        dispatch=terminal_dispatch,
        report_failure=report_failure,
    )
