"""Unit tests for explicit domain, storage, and worker supervisor state machines."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any, cast
import uuid

import pytest

from src.api import main as api_main
from src.api.report_projection import markdown_policy_allows
from src.core.report_content_policy import (
    ARTIFACT_POLICY_VERSION,
    ArtifactPolicyState,
    ArtifactPolicyStatus,
    InvalidArtifactPolicyTransition,
)
from src.domain.execution import (
    DispatchState,
    GenerationLease,
    GenerationLeaseLost,
    RuntimeDispatchSnapshot,
    RuntimeRunState,
    begin_runtime_attempt_transition,
    reconcile_runtime_observation,
    record_dispatch_check_error,
    record_dispatch_failure,
    submit_runtime_dispatch,
    validate_generation_fence,
)
from src.domain.reports import (
    ACTIVE_GENERATION_STAGES,
    EvaluationStatus,
    GenerationErrorCode,
    GenerationLifecycleState,
    GenerationStage,
    InvalidStateTransition,
    ReportStatus,
    advance_generation_stage,
    complete_generation,
    fail_generation,
)
from src.domain.state_machines import (
    EVALUATION_RECOVERY_EXHAUSTED_CODE,
    MAX_EVALUATION_RECOVERIES,
    EvaluationClaimStatus,
    EvaluationLeasePhase,
    EvaluationLifecycleState,
)
from src.execution.supervisor import (
    WorkerEventKind,
    WorkerHealthState,
    WorkerLifecycleState,
    WorkerPhase,
    WorkerReportedErrorCode,
    WorkerSettings,
)
from src.storage.models import Report, ReportArtifact
from src.storage.report_queries import ReportQueries
from src.storage.report_service import ReportStorageService

# ---------------------------------------------------------------------------
# 1. Report Generation Lifecycle & Stage Progression
# ---------------------------------------------------------------------------


def test_generation_lifecycle_monotonic_forward_progression():
    state = GenerationLifecycleState.initial()
    assert state.status is ReportStatus.GENERATING
    assert state.stage is GenerationStage.QUEUED
    assert state.failure_stage is None

    for next_stage in ACTIVE_GENERATION_STAGES[1:]:
        outcome = advance_generation_stage(state, next_stage)
        assert outcome.applied is True
        assert outcome.changed is True
        assert outcome.state.status is ReportStatus.GENERATING
        assert outcome.state.stage is next_stage
        assert outcome.state.failure_stage is None
        state = outcome.state


def test_generation_lifecycle_allows_forward_skip_and_idempotent_noop():
    state = GenerationLifecycleState(ReportStatus.GENERATING, GenerationStage.QUEUED)

    skipped = advance_generation_stage(state, GenerationStage.FINALIZING)
    assert skipped.applied is True
    assert skipped.changed is True
    assert skipped.state.stage is GenerationStage.FINALIZING

    noop = advance_generation_stage(skipped.state, GenerationStage.FINALIZING)
    assert noop.applied is True
    assert noop.changed is False
    assert noop.state == skipped.state


@pytest.mark.parametrize(
    "current_stage,target_stage",
    [
        (GenerationStage.RESEARCHING, GenerationStage.QUEUED),
    ],
)
def test_generation_lifecycle_rejects_backward_stage_regression(current_stage, target_stage):
    state = GenerationLifecycleState(ReportStatus.GENERATING, current_stage)
    outcome = advance_generation_stage(state, target_stage)
    assert outcome.applied is False
    assert outcome.changed is False
    assert outcome.state == state


@pytest.mark.parametrize("terminal_stage", [GenerationStage.COMPLETED, GenerationStage.FAILED])
def test_generation_lifecycle_rejects_terminal_stages_in_stage_update(terminal_stage):
    state = GenerationLifecycleState(ReportStatus.GENERATING, GenerationStage.RESEARCHING)
    outcome = advance_generation_stage(state, terminal_stage)
    assert outcome.applied is False
    assert outcome.changed is False
    assert outcome.state == state


def test_generation_lifecycle_complete_and_fail_preserve_invariants():
    generating = GenerationLifecycleState(ReportStatus.GENERATING, GenerationStage.VALIDATING)

    completed = complete_generation(generating)
    assert completed.status is ReportStatus.COMPLETED
    assert completed.stage is GenerationStage.COMPLETED
    assert completed.failure_stage is None

    failed = fail_generation(generating)
    assert failed.status is ReportStatus.FAILED
    assert failed.stage is GenerationStage.FAILED
    assert failed.failure_stage is GenerationStage.VALIDATING

    for terminal in (completed, failed):
        assert advance_generation_stage(terminal, GenerationStage.RESEARCHING).applied is False
        with pytest.raises(InvalidStateTransition):
            complete_generation(terminal)
        with pytest.raises(InvalidStateTransition):
            fail_generation(terminal)


@pytest.mark.parametrize(
    "status,stage,failure_stage",
    [
        (ReportStatus.GENERATING, GenerationStage.COMPLETED, None),
        (ReportStatus.GENERATING, GenerationStage.RESEARCHING, GenerationStage.QUEUED),
        (ReportStatus.COMPLETED, GenerationStage.FINALIZING, None),
        (ReportStatus.COMPLETED, GenerationStage.COMPLETED, GenerationStage.VALIDATING),
        (ReportStatus.FAILED, GenerationStage.RESEARCHING, None),
        (ReportStatus.FAILED, GenerationStage.FAILED, GenerationStage.COMPLETED),
    ],
)
def test_generation_lifecycle_rejects_illegal_state_combinations(status, stage, failure_stage):
    with pytest.raises(ValueError):
        GenerationLifecycleState(status=status, stage=stage, failure_stage=failure_stage)


def test_storage_update_generation_stage_enforces_monotonic_progression():
    report = Report(
        id="ad0a93e1-4d27-4388-83f0-c1c8fa688a2e",
        tool_name="Havoc",
        status=ReportStatus.GENERATING.value,
        generation_stage=GenerationStage.SYNTHESIZING.value,
    )
    commits = 0

    class FakeQuery:
        def __init__(self, model):
            self.model = model

        def filter(self, *_args):
            return self

        def with_for_update(self):
            return self

        def first(self):
            return report if self.model is Report else None

    class FakeSession:
        def query(self, model):
            return FakeQuery(model)

        def commit(self):
            nonlocal commits
            commits += 1

    class FakeDB:
        @contextmanager
        def get_session(self):
            yield FakeSession()

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, FakeDB())

    # Backward regression is rejected cleanly without mutating or committing.
    assert service.update_generation_stage(str(report.id), "researching") is False
    assert report.generation_stage == "synthesizing"
    assert commits == 0

    # Terminal stages cannot be injected via update_generation_stage.
    assert service.update_generation_stage(str(report.id), "completed") is False
    assert report.generation_stage == "synthesizing"
    assert commits == 0

    # Idempotent same-stage call succeeds without regressing.
    assert service.update_generation_stage(str(report.id), "synthesizing") is True
    assert report.generation_stage == "synthesizing"

    # Forward progression persists cleanly.
    assert service.update_generation_stage(str(report.id), "validating") is True
    assert report.generation_stage == "validating"
    assert commits == 1


# ---------------------------------------------------------------------------
# 2. Runtime Dispatch & Fencing Lifecycle
# ---------------------------------------------------------------------------


RUN_ID_1 = "11111111-1111-1111-1111-111111111111"
RUN_ID_2 = "22222222-2222-2222-2222-222222222222"


def test_dispatch_submit_and_failure_transitions():
    pending = RuntimeDispatchSnapshot(state=DispatchState.PENDING, last_error_code="previous")

    failed_attempt = record_dispatch_failure(pending, "runtime_unavailable")
    assert failed_attempt is not None
    assert failed_attempt.state is DispatchState.PENDING
    assert failed_attempt.dispatch_attempts == 1
    assert failed_attempt.last_error_code == "runtime_unavailable"

    submitted = submit_runtime_dispatch(failed_attempt, RUN_ID_1)
    assert submitted.state is DispatchState.SUBMITTED
    assert submitted.runtime_run_id == RUN_ID_1
    assert submitted.dispatch_attempts == 2
    assert submitted.last_error_code is None

    # Failure recording is ignored once submitted.
    assert record_dispatch_failure(submitted, "runtime_unavailable") is None

    # Check error is recorded only in submitted state.
    checked = record_dispatch_check_error(submitted, "runtime_run_missing")
    assert checked is not None
    assert checked.last_error_code == "runtime_run_missing"
    assert record_dispatch_check_error(pending, "runtime_run_missing") is None

    # Re-submitting with a different run ID raises ValueError("...does not match...").
    with pytest.raises(ValueError, match="does not match"):
        submit_runtime_dispatch(submitted, RUN_ID_2)

    # Terminal dispatch is never downgraded back to submitted.
    terminal = RuntimeDispatchSnapshot(
        state=DispatchState.FAILED,
        runtime_run_id=RUN_ID_1,
        dispatch_attempts=1,
        last_error_code="runtime_failed_after_publication",
    )
    replayed = submit_runtime_dispatch(terminal, RUN_ID_1)
    assert replayed.state is DispatchState.FAILED
    assert replayed.last_error_code == "runtime_failed_after_publication"
    assert replayed.dispatch_attempts == 2


def test_generation_fence_validation_enforces_all_invariants():
    lease = GenerationLease(RUN_ID_1, "worker-1", 2)
    submitted = RuntimeDispatchSnapshot(
        state=DispatchState.SUBMITTED,
        runtime_run_id=RUN_ID_1,
        lease_version=2,
        lease_owner="worker-1",
    )

    # Valid fenced write passes.
    validate_generation_fence(
        report_status=ReportStatus.GENERATING, dispatch=submitted, lease=lease
    )
    # Legacy unfenced write (no dispatch, no lease) passes.
    validate_generation_fence(report_status=ReportStatus.GENERATING, dispatch=None, lease=None)

    # Terminal report raises GenerationLeaseLost.
    for terminal_status in (ReportStatus.COMPLETED, ReportStatus.FAILED, None):
        with pytest.raises(GenerationLeaseLost):
            validate_generation_fence(
                report_status=terminal_status, dispatch=submitted, lease=lease
            )

    # Missing dispatch with lease raises GenerationLeaseLost.
    with pytest.raises(GenerationLeaseLost):
        validate_generation_fence(report_status=ReportStatus.GENERATING, dispatch=None, lease=lease)

    # Unsubmitted (pending) dispatch raises GenerationLeaseLost.
    pending = RuntimeDispatchSnapshot(state=DispatchState.PENDING)
    with pytest.raises(GenerationLeaseLost):
        validate_generation_fence(
            report_status=ReportStatus.GENERATING, dispatch=pending, lease=lease
        )

    # Terminal dispatch raises GenerationLeaseLost.
    for terminal_dispatch_state in (DispatchState.SUCCEEDED, DispatchState.FAILED):
        terminal_dispatch = RuntimeDispatchSnapshot(
            state=terminal_dispatch_state,
            runtime_run_id=RUN_ID_1,
            lease_version=2,
            lease_owner="worker-1",
        )
        with pytest.raises(GenerationLeaseLost):
            validate_generation_fence(
                report_status=ReportStatus.GENERATING, dispatch=terminal_dispatch, lease=lease
            )

    # Mismatched runtime_run_id raises GenerationLeaseLost with "does not match".
    with pytest.raises(GenerationLeaseLost, match="does not match"):
        validate_generation_fence(
            report_status=ReportStatus.GENERATING,
            dispatch=submitted,
            lease=GenerationLease(RUN_ID_2, "worker-1", 2),
        )

    # Stale lease_version or wrong owner raises GenerationLeaseLost.
    with pytest.raises(GenerationLeaseLost):
        validate_generation_fence(
            report_status=ReportStatus.GENERATING,
            dispatch=submitted,
            lease=GenerationLease(RUN_ID_1, "worker-1", 1),
        )
    with pytest.raises(GenerationLeaseLost):
        validate_generation_fence(
            report_status=ReportStatus.GENERATING,
            dispatch=submitted,
            lease=GenerationLease(RUN_ID_1, "other-worker", 2),
        )
    with pytest.raises(GenerationLeaseLost):
        validate_generation_fence(
            report_status=ReportStatus.GENERATING, dispatch=submitted, lease=None
        )


def test_begin_runtime_attempt_transition_rules():
    lease_v1 = GenerationLease(RUN_ID_1, "worker-a", 1)
    lease_v2 = GenerationLease(RUN_ID_1, "worker-b", 2)

    # Pending dispatch transitions to submitted with lease registered.
    pending = RuntimeDispatchSnapshot(state=DispatchState.PENDING)
    started = begin_runtime_attempt_transition(
        report_status=ReportStatus.GENERATING, dispatch=pending, lease=lease_v1
    )
    assert started is not None
    assert started.state is DispatchState.SUBMITTED
    assert started.runtime_run_id == RUN_ID_1
    assert started.lease_version == 1
    assert started.lease_owner == "worker-a"

    # Idempotent replay for same owner and version.
    same = begin_runtime_attempt_transition(
        report_status=ReportStatus.GENERATING, dispatch=started, lease=lease_v1
    )
    assert same == started

    # Newer lease version takes over.
    taken_over = begin_runtime_attempt_transition(
        report_status=ReportStatus.GENERATING, dispatch=started, lease=lease_v2
    )
    assert taken_over is not None
    assert taken_over.lease_version == 2
    assert taken_over.lease_owner == "worker-b"

    # Terminal or missing report returns None (storage returns False).
    assert (
        begin_runtime_attempt_transition(
            report_status=ReportStatus.COMPLETED, dispatch=taken_over, lease=lease_v2
        )
        is None
    )
    assert (
        begin_runtime_attempt_transition(
            report_status=ReportStatus.FAILED, dispatch=taken_over, lease=lease_v2
        )
        is None
    )

    # Terminal or missing dispatch raises GenerationLeaseLost.
    with pytest.raises(GenerationLeaseLost):
        begin_runtime_attempt_transition(
            report_status=ReportStatus.GENERATING, dispatch=None, lease=lease_v2
        )
    with pytest.raises(GenerationLeaseLost):
        begin_runtime_attempt_transition(
            report_status=ReportStatus.GENERATING,
            dispatch=RuntimeDispatchSnapshot(state=DispatchState.FAILED, runtime_run_id=RUN_ID_1),
            lease=lease_v2,
        )

    # Mismatched run ID raises GenerationLeaseLost with "does not match".
    with pytest.raises(GenerationLeaseLost, match="does not match"):
        begin_runtime_attempt_transition(
            report_status=ReportStatus.GENERATING,
            dispatch=taken_over,
            lease=GenerationLease(RUN_ID_2, "worker-b", 3),
        )

    # Stale lease_version or competing owner at same version raises GenerationLeaseLost.
    with pytest.raises(GenerationLeaseLost):
        begin_runtime_attempt_transition(
            report_status=ReportStatus.GENERATING, dispatch=taken_over, lease=lease_v1
        )
    with pytest.raises(GenerationLeaseLost):
        begin_runtime_attempt_transition(
            report_status=ReportStatus.GENERATING,
            dispatch=taken_over,
            lease=GenerationLease(RUN_ID_1, "other-worker", 2),
        )


def test_reconcile_runtime_observation_transitions():
    submitted = RuntimeDispatchSnapshot(
        state=DispatchState.SUBMITTED,
        runtime_run_id=RUN_ID_1,
        lease_version=2,
        lease_owner="worker-b",
        last_error_code="runtime_unavailable",
    )

    with pytest.raises(ValueError, match="unknown runtime state"):
        reconcile_runtime_observation(
            report_status=ReportStatus.GENERATING,
            report_stage=GenerationStage.RESEARCHING,
            dispatch=submitted,
            run_id=RUN_ID_1,
            observed_state="bogus",
            lease_version=2,
            error_code=None,
        )

    # Stale observation records error without transitioning dispatch or report.
    stale = reconcile_runtime_observation(
        report_status=ReportStatus.GENERATING,
        report_stage=GenerationStage.RESEARCHING,
        dispatch=submitted,
        run_id=RUN_ID_1,
        observed_state=RuntimeRunState.FAILED,
        lease_version=1,
        error_code="worker_lost",
    )
    assert stale.applied is False
    assert stale.touch_updated_at is True
    assert stale.dispatch is not None
    assert stale.dispatch.state is DispatchState.SUBMITTED
    assert stale.dispatch.last_error_code == "stale_runtime_observation"
    assert stale.report_failure is None

    # Non-terminal observation clears previous check error.
    running = reconcile_runtime_observation(
        report_status=ReportStatus.GENERATING,
        report_stage=GenerationStage.RESEARCHING,
        dispatch=submitted,
        run_id=RUN_ID_1,
        observed_state=RuntimeRunState.RUNNING,
        lease_version=2,
        error_code=None,
    )
    assert running.applied is False
    assert running.touch_updated_at is True
    assert running.dispatch is not None
    assert running.dispatch.last_error_code is None

    # Terminal succeeded while report is still generating -> persistence_failed + runtime_result_missing.
    missing_result = reconcile_runtime_observation(
        report_status=ReportStatus.GENERATING,
        report_stage=GenerationStage.VALIDATING,
        dispatch=submitted,
        run_id=RUN_ID_1,
        observed_state=RuntimeRunState.SUCCEEDED,
        lease_version=2,
        error_code=None,
    )
    assert missing_result.applied is True
    assert missing_result.dispatch is not None
    assert missing_result.dispatch.state is DispatchState.SUCCEEDED
    assert missing_result.dispatch.last_error_code == "runtime_result_missing"
    assert missing_result.report_failure is not None
    assert missing_result.report_failure.lifecycle.status is ReportStatus.FAILED
    assert missing_result.report_failure.lifecycle.stage is GenerationStage.FAILED
    assert missing_result.report_failure.lifecycle.failure_stage is GenerationStage.VALIDATING
    assert missing_result.report_failure.error_code is GenerationErrorCode.PERSISTENCE_FAILED

    # Terminal failed after report already completed -> preserves completed report.
    late_failure = reconcile_runtime_observation(
        report_status=ReportStatus.COMPLETED,
        report_stage=GenerationStage.COMPLETED,
        dispatch=submitted,
        run_id=RUN_ID_1,
        observed_state=RuntimeRunState.FAILED,
        lease_version=2,
        error_code="worker_lost",
    )
    assert late_failure.applied is True
    assert late_failure.dispatch is not None
    assert late_failure.dispatch.state is DispatchState.FAILED
    assert late_failure.dispatch.last_error_code == "runtime_failed_after_publication"
    assert late_failure.report_failure is None


# ---------------------------------------------------------------------------
# 3. Evaluation Lease, Vintage & Recovery Lifecycle
# ---------------------------------------------------------------------------


def test_evaluation_lifecycle_begin_claim_recover_exhaust_and_retry():
    t0 = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    state = EvaluationLifecycleState(
        report_status=ReportStatus.COMPLETED,
        evaluation_status=EvaluationStatus.UNRECORDED,
        evaluation_attempts=0,
        evaluation_recoveries=0,
    )
    assert state.phase(t0) is EvaluationLeasePhase.UNRECORDED

    # Begin advances vintage to 1 and queues evaluation.
    begun = state.begin(now=t0)
    assert begun.applied is True
    state = begun.state
    assert state.phase(t0) is EvaluationLeasePhase.QUEUED
    assert state.evaluation_attempts == 1
    assert state.evaluation_recoveries == 0

    # Claim transitions QUEUED -> LEASED.
    token_1 = str(uuid.uuid4())
    claim_1 = state.claim(now=t0, lease_token=token_1, lease_seconds=60)
    assert claim_1.status is EvaluationClaimStatus.CLAIMED
    assert claim_1.lease_token == token_1
    state = claim_1.state
    assert state.phase(t0 + timedelta(seconds=30)) is EvaluationLeasePhase.LEASED
    assert state.evaluation_attempts == 1
    assert state.evaluation_recoveries == 0

    # Active lease rejects both concurrent claim and manual begin.
    conflict_claim = state.claim(
        now=t0 + timedelta(seconds=30), lease_token=str(uuid.uuid4()), lease_seconds=60
    )
    assert conflict_claim.status is EvaluationClaimStatus.CONFLICT
    assert conflict_claim.lease_token is None
    assert state.begin(now=t0 + timedelta(seconds=30)).applied is False

    # Wrong lease token cannot complete or fail.
    assert (
        state.complete(lease_token=str(uuid.uuid4()), now=t0 + timedelta(seconds=30)).applied
        is False
    )
    assert (
        state.fail(
            lease_token=str(uuid.uuid4()),
            error_code="judge_error",
            now=t0 + timedelta(seconds=30),
        ).applied
        is False
    )

    # Expired lease recovers up to MAX_EVALUATION_RECOVERIES (2) times.
    t = t0 + timedelta(seconds=61)
    assert state.phase(t) is EvaluationLeasePhase.EXPIRED
    for expected_recovery in range(1, MAX_EVALUATION_RECOVERIES + 1):
        new_token = str(uuid.uuid4())
        recovered = state.claim(now=t, lease_token=new_token, lease_seconds=60)
        assert recovered.status is EvaluationClaimStatus.RECOVERED
        assert recovered.lease_token == new_token
        state = recovered.state
        assert state.evaluation_recoveries == expected_recovery
        assert state.evaluation_attempts == 1 + expected_recovery
        t = t + timedelta(seconds=61)

    # Next claim after budget exhaustion transitions to terminal FAILED.
    exhausted = state.claim(now=t, lease_token=str(uuid.uuid4()), lease_seconds=60)
    assert exhausted.status is EvaluationClaimStatus.EXHAUSTED
    assert exhausted.lease_token is None
    state = exhausted.state
    assert state.phase(t) is EvaluationLeasePhase.FAILED
    assert state.evaluation_status is EvaluationStatus.FAILED
    assert state.evaluation_error_code == EVALUATION_RECOVERY_EXHAUSTED_CODE
    assert state.evaluation_lease_id is None
    assert state.evaluated_at == t

    # Manual retry resets recovery budget and advances vintage again.
    retried = state.begin(now=t)
    assert retried.applied is True
    assert retried.state.evaluation_status is EvaluationStatus.PENDING
    assert retried.state.evaluation_recoveries == 0
    assert retried.state.evaluation_attempts == 2 + MAX_EVALUATION_RECOVERIES
    assert retried.state.evaluation_error_code is None

    # Claim then complete with matching lease succeeds.
    final_token = str(uuid.uuid4())
    claimed_again = retried.state.claim(now=t, lease_token=final_token, lease_seconds=60)
    assert claimed_again.status is EvaluationClaimStatus.CLAIMED
    completed = claimed_again.state.complete(lease_token=final_token, now=t + timedelta(seconds=5))
    assert completed.applied is True
    assert completed.state.evaluation_status is EvaluationStatus.COMPLETED
    assert completed.state.evaluation_lease_id is None
    assert completed.state.evaluated_at == t + timedelta(seconds=5)


def test_evaluation_lifecycle_rejects_non_completed_report_and_invalid_lease_duration():
    t0 = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    generating = EvaluationLifecycleState(
        report_status=ReportStatus.GENERATING,
        evaluation_status=EvaluationStatus.UNRECORDED,
    )
    assert generating.begin(now=t0).applied is False
    assert (
        generating.claim(now=t0, lease_token=str(uuid.uuid4()), lease_seconds=60).status
        is EvaluationClaimStatus.NOT_ELIGIBLE
    )

    completed_pending = EvaluationLifecycleState(
        report_status=ReportStatus.COMPLETED,
        evaluation_status=EvaluationStatus.PENDING,
    )
    for bad_seconds in (0, -1, 3601):
        with pytest.raises(ValueError, match="evaluation lease"):
            completed_pending.claim(
                now=t0, lease_token=str(uuid.uuid4()), lease_seconds=bad_seconds
            )


def test_storage_claim_report_evaluation_exhausts_recovery_and_commits():
    t0 = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    report = Report(
        id="ad0a93e1-4d27-4388-83f0-c1c8fa688a2e",
        tool_name="Havoc",
        user_id="owner",
        status=ReportStatus.COMPLETED.value,
        evaluation_status=EvaluationStatus.PENDING.value,
        evaluation_lease_id=uuid.uuid4(),
        evaluation_lease_expires_at=t0 - timedelta(seconds=5),
        evaluation_attempts=3,
        evaluation_recoveries=2,
    )
    commits = 0

    class FakeSession:
        def scalar(self, _stmt):
            return t0

        def commit(self):
            nonlocal commits
            commits += 1

    class FakeDB:
        @contextmanager
        def get_session(self):
            yield FakeSession()

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, FakeDB())
    service._locked_report = cast(Any, lambda _session, _report_id: report)

    assert service.claim_report_evaluation(str(report.id), user_id="owner") is None
    assert report.evaluation_status == EvaluationStatus.FAILED.value
    assert report.evaluation_error_code == EVALUATION_RECOVERY_EXHAUSTED_CODE
    assert report.evaluation_lease_id is None
    assert report.review_status == "needs_evaluation"
    assert commits == 1


def test_post_fence_evaluation_helpers_support_mocked_evaluation_report_seam():
    t0 = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    state = EvaluationLifecycleState(
        report_status=ReportStatus.COMPLETED,
        evaluation_status=EvaluationStatus.PENDING,
        evaluation_lease_id=str(uuid.uuid4()),
        evaluation_lease_expires_at=t0 + timedelta(seconds=60),
        evaluation_attempts=1,
    )
    completed = state.complete_leased(now=t0)
    assert completed.evaluation_status is EvaluationStatus.COMPLETED
    assert completed.evaluation_lease_id is None
    assert completed.evaluation_lease_expires_at is None
    assert completed.evaluation_error_code is None
    assert completed.evaluated_at == t0

    failed = state.fail_leased(error_code="judge_timeout", now=t0)
    assert failed.evaluation_status is EvaluationStatus.FAILED
    assert failed.evaluation_error_code == "judge_timeout"
    assert failed.evaluation_lease_id is None
    assert failed.evaluation_lease_expires_at is None
    assert failed.evaluated_at == t0

    # Mocking the internal `_evaluation_report` seam with an unleased Report still succeeds.
    commits = 0

    class FakeSession:
        def commit(self):
            nonlocal commits
            commits += 1

    class FakeDB:
        @contextmanager
        def get_session(self):
            yield FakeSession()

    report_complete: Any = Report(
        id="ad0a93e1-4d27-4388-83f0-c1c8fa688a2e",
        tool_name="Havoc",
        status=ReportStatus.GENERATING.value,
    )
    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, FakeDB())
    service.s3_manager = cast(Any, SimpleNamespace(upload_markdown_report=lambda *_: "r.md"))
    service._evaluation_report = cast(Any, lambda *_args: report_complete)

    source = {"sourceId": "S1", "url": "https://example.test/advisory", "title": "Advisory"}
    threat_data = {
        "webSearchSources": {"primarySources": [source]},
        "referencesAndIntelligenceSharing": {"sources": [source]},
    }
    markdown = (
        "### Primary Sources\n"
        "- [Advisory](https://example.test/advisory)\n"
        "### Sources\n"
        "- [Advisory](https://example.test/advisory)\n"
        "### Community Resources\n"
        "- [Advisory](https://example.test/advisory)\n"
    )
    assert (
        service.complete_report_evaluation(
            str(report_complete.id),
            evaluation_lease="mocked-lease",
            quality_assessment={"overall_score": 4.2},
            evaluation_route={"request_count": 1},
            threat_data=threat_data,
            markdown_content=markdown,
        )
        is True
    )
    assert report_complete.evaluation_status == EvaluationStatus.COMPLETED.value
    assert report_complete.evaluation_lease_id is None
    assert commits == 1

    report_fail: Any = Report(
        id="ad0a93e1-4d27-4388-83f0-c1c8fa688a2f",
        tool_name="Havoc",
        status=ReportStatus.GENERATING.value,
    )
    service._evaluation_report = cast(Any, lambda *_args: report_fail)
    assert (
        service.fail_report_evaluation(
            str(report_fail.id),
            evaluation_lease="mocked-lease",
            error_code="judge_unavailable",
        )
        is True
    )
    assert report_fail.evaluation_status == EvaluationStatus.FAILED.value
    assert report_fail.evaluation_error_code == "judge_unavailable"
    assert report_fail.evaluation_lease_id is None
    assert commits == 2

    # Without mocking `_evaluation_report`, mismatched leases are still rejected.
    unmocked = ReportStorageService.__new__(ReportStorageService)
    unmocked.db_manager = cast(Any, FakeDB())
    unmocked._locked_report = cast(
        Any,
        lambda *_: Report(
            id="ad0a93e1-4d27-4388-83f0-c1c8fa688a30",
            tool_name="Havoc",
            status=ReportStatus.COMPLETED.value,
            evaluation_status=EvaluationStatus.PENDING.value,
            evaluation_lease_id=uuid.uuid4(),
        ),
    )
    assert (
        unmocked.fail_report_evaluation(
            "ad0a93e1-4d27-4388-83f0-c1c8fa688a30",
            evaluation_lease=str(uuid.uuid4()),
            error_code="judge_unavailable",
        )
        is False
    )
    assert commits == 2


def test_evaluation_lifecycle_from_persisted_recognizes_v2_assessment_with_null_quality_score():
    v2_report = Report(
        id="ad0a93e1-4d27-4388-83f0-c1c8fa688a31",
        tool_name="Havoc",
        status=ReportStatus.COMPLETED.value,
        evaluation_status=None,
        quality_score=None,
        quality_assessment={
            "evaluation_schema_version": 2,
            "verdict": "pass",
            "overall_score": None,
            "checks_passed": 12,
            "checks_total": 12,
            "blocking_failures": 0,
            "advisory_failures": 0,
        },
        evaluation_attempts=1,
    )
    state = EvaluationLifecycleState.from_persisted(v2_report)
    assert state.evaluation_status is EvaluationStatus.COMPLETED
    assert state.phase() is EvaluationLeasePhase.COMPLETED

    unavailable_v2 = Report(
        id="ad0a93e1-4d27-4388-83f0-c1c8fa688a32",
        tool_name="Havoc",
        status=ReportStatus.COMPLETED.value,
        evaluation_status=None,
        quality_score=None,
        quality_assessment={
            "evaluation_schema_version": 2,
            "verdict": "unavailable",
            "overall_score": None,
        },
        evaluation_attempts=1,
    )
    unavail_state = EvaluationLifecycleState.from_persisted(unavailable_v2)
    assert unavail_state.evaluation_status is EvaluationStatus.UNRECORDED
    assert unavail_state.phase() is EvaluationLeasePhase.UNRECORDED


# ---------------------------------------------------------------------------
# 4. Worker Supervisor Lifecycle & Health Machine
# ---------------------------------------------------------------------------


def test_worker_supervisor_enums_and_lifecycle_transitions():
    assert WorkerPhase.STARTING == "starting"
    assert WorkerPhase.STOPPED == "stopped"
    assert WorkerEventKind.PHASE == "phase"
    assert WorkerReportedErrorCode.RUNTIME_UNAVAILABLE == "runtime_unavailable"

    settings = WorkerSettings(generation_seconds=10.0)
    state = WorkerLifecycleState.initial(now=100.0)
    assert state.health_state(settings, now=100.5) is WorkerHealthState.STOPPED

    state = state.set_alive(True)
    assert state.health_state(settings, now=100.5) is WorkerHealthState.STARTING

    state = state.apply_phase(WorkerPhase.MAINTENANCE, observed_at=101.0)
    assert state.health_state(settings, now=101.5) is WorkerHealthState.NOT_READY

    state = state.apply_ready(True)
    assert state.health_state(settings, now=101.5) is WorkerHealthState.READY
    assert state.snapshot(settings, now=101.5)["ready"] is True

    state = state.apply_phase(WorkerPhase.GENERATION, observed_at=102.0)
    # Within budget -> READY; past budget -> NOT_READY.
    assert state.health_state(settings, now=111.0) is WorkerHealthState.READY
    assert state.health_state(settings, now=112.1) is WorkerHealthState.NOT_READY

    # Error transitions to DEGRADED and clears readiness.
    state = state.apply_error(WorkerReportedErrorCode.RUNTIME_UNAVAILABLE)
    assert state.health_state(settings, now=103.0) is WorkerHealthState.DEGRADED
    assert state.snapshot(settings, now=103.0)["ready"] is False

    # Recovered clears error; explicit ready(True) restores READY.
    state = state.apply_recovered()
    assert state.health_state(settings, now=103.0) is WorkerHealthState.NOT_READY
    state = state.apply_ready(True)
    assert state.health_state(settings, now=103.0) is WorkerHealthState.READY

    # Drain transitions to DRAINING and drops readiness.
    state = state.request_drain(now=104.0)
    assert state.health_state(settings, now=104.5) is WorkerHealthState.DRAINING
    assert state.snapshot(settings, now=104.5)["ready"] is False

    # Stopped is terminal for phase transitions.
    stopped = state.apply_phase(WorkerPhase.STOPPED, observed_at=105.0)
    assert stopped.health_state(settings, now=105.5) is WorkerHealthState.STOPPED
    assert stopped.apply_phase(WorkerPhase.STOPPED, observed_at=105.5).phase is WorkerPhase.STOPPED


# ---------------------------------------------------------------------------
# 5. Artifact Policy State Machine Wiring & Fail-Closed Version Gates
# ---------------------------------------------------------------------------


def test_content_policy_sql_filter_requires_current_policy_version():
    from sqlalchemy.dialects import postgresql

    compiled = str(
        ReportQueries._content_policy_allows().compile(
            dialect=postgresql.dialect(),
            compile_kwargs={"literal_binds": True},
        )
    )
    assert "report_artifacts.policy_status = 'allowed'" in compiled
    assert f"report_artifacts.policy_version = {ARTIFACT_POLICY_VERSION}" in compiled


def test_attach_disposition_state_and_markdown_policy_allows_fail_closed_on_stale_version():
    class EmptyEventsQuery:
        def filter(self, *_args):
            return self

        def order_by(self, *_args):
            return self

        def all(self):
            return []

    class FakeSession:
        def query(self, _model):
            return EmptyEventsQuery()

    fresh_report = Report(
        id="11111111-1111-1111-1111-111111111111",
        tool_name="FreshTool",
        markdown_s3_key="reports/fresh.md",
        artifacts=[
            ReportArtifact(
                kind="markdown",
                s3_key="reports/fresh.md",
                policy_status="allowed",
                policy_version=ARTIFACT_POLICY_VERSION,
            )
        ],
    )
    stale_report = Report(
        id="22222222-2222-2222-2222-222222222222",
        tool_name="StaleTool",
        markdown_s3_key="reports/stale.md",
        artifacts=[
            ReportArtifact(
                kind="markdown",
                s3_key="reports/stale.md",
                policy_status="allowed",
                policy_version=ARTIFACT_POLICY_VERSION - 1,
            )
        ],
    )
    projected = ReportQueries._attach_disposition_state(FakeSession(), [fresh_report, stale_report])

    assert projected[0]["_markdown_artifact_policy"] == ArtifactPolicyState(
        s3_key="reports/fresh.md",
        status=ArtifactPolicyStatus.ALLOWED,
        policy_version=ARTIFACT_POLICY_VERSION,
    )
    assert projected[1]["_markdown_artifact_policy"] == ArtifactPolicyState(
        s3_key="reports/stale.md",
        status=ArtifactPolicyStatus.ALLOWED,
        policy_version=ARTIFACT_POLICY_VERSION - 1,
    )
    assert markdown_policy_allows(projected[0]) is True
    assert markdown_policy_allows(projected[1]) is False

    # Direct dict fixtures remain backward-compatible when version is omitted,
    # and fail closed whenever an explicit stale or null version is supplied.
    assert (
        markdown_policy_allows(
            {"_markdown_s3_key": "reports/legacy.md", "_markdown_policy_status": "allowed"}
        )
        is True
    )
    assert (
        markdown_policy_allows(
            {
                "_markdown_s3_key": "reports/stale.md",
                "_markdown_policy_status": "allowed",
                "_markdown_policy_version": ARTIFACT_POLICY_VERSION - 1,
            }
        )
        is False
    )
    assert (
        markdown_policy_allows(
            {
                "_markdown_s3_key": "reports/null-version.md",
                "_markdown_policy_status": "allowed",
                "_markdown_policy_version": None,
            }
        )
        is False
    )


def test_storage_write_artifact_and_reconciliation_enforce_policy_state_machine():
    service = ReportStorageService.__new__(ReportStorageService)
    report: Any = Report(
        id="33333333-3333-3333-3333-333333333333",
        tool_name="PolicyTool",
        markdown_s3_key="reports/v1.md",
        artifacts=[
            ReportArtifact(
                kind="markdown",
                s3_key="reports/v1.md",
                policy_status="unknown",
                policy_version=ARTIFACT_POLICY_VERSION,
            )
        ],
    )

    # UNKNOWN -> ALLOWED transitions cleanly within the same epoch.
    assert service._stale_artifact_kinds(report) == [("markdown", "reports/v1.md")]
    assert service._reconcile_artifacts(report, {"reports/v1.md": "allowed"}) == 1
    assert report.artifacts[0].policy_status == "allowed"
    assert service._stale_artifact_kinds(report) == []

    # Idempotent same-epoch write succeeds without error.
    service._write_artifact(report, "markdown", "reports/v1.md", None, policy_status="allowed")
    assert report.artifacts[0].policy_status == "allowed"

    # Same-epoch regressions and flips raise InvalidArtifactPolicyTransition.
    with pytest.raises(InvalidArtifactPolicyTransition):
        service._write_artifact(report, "markdown", "reports/v1.md", None, policy_status="unknown")
    with pytest.raises(InvalidArtifactPolicyTransition):
        service._write_artifact(report, "markdown", "reports/v1.md", None, policy_status="excluded")

    # Changing s3_key opens a new epoch and resets cleanly to EXCLUDED.
    report.markdown_s3_key = "reports/v2.md"
    assert service._stale_artifact_kinds(report) == [("markdown", "reports/v2.md")]
    assert service._reconcile_artifacts(report, {"reports/v2.md": "excluded"}) == 1
    assert report.artifacts[0].s3_key == "reports/v2.md"
    assert report.artifacts[0].policy_status == "excluded"

    # Same-epoch EXCLUDED -> ALLOWED raises InvalidArtifactPolicyTransition.
    with pytest.raises(InvalidArtifactPolicyTransition):
        service._write_artifact(report, "markdown", "reports/v2.md", None, policy_status="allowed")

    # Bumping policy_version (simulating older stored policy_version) resets cleanly.
    report.artifacts[0].policy_version = ARTIFACT_POLICY_VERSION - 1
    assert service._stale_artifact_kinds(report) == [("markdown", "reports/v2.md")]
    assert service._reconcile_artifacts(report, {"reports/v2.md": "allowed"}) == 1
    assert report.artifacts[0].policy_status == "allowed"
    assert report.artifacts[0].policy_version == ARTIFACT_POLICY_VERSION


def test_next_monotonic_generation_stage_is_delegated_to_domain_reports():
    from src.domain.reports import next_monotonic_generation_stage as domain_next_stage

    assert api_main.next_monotonic_generation_stage is domain_next_stage
    assert domain_next_stage(None, GenerationStage.QUEUED) is GenerationStage.QUEUED
    assert domain_next_stage(None, GenerationStage.COMPLETED) is None
    assert (
        domain_next_stage(GenerationStage.QUEUED, GenerationStage.RESEARCHING)
        is GenerationStage.RESEARCHING
    )
    assert domain_next_stage(GenerationStage.VALIDATING, GenerationStage.VALIDATING) is None
    assert domain_next_stage(GenerationStage.VALIDATING, GenerationStage.RESEARCHING) is None
    assert domain_next_stage(GenerationStage.FAILED, GenerationStage.RESEARCHING) is None
