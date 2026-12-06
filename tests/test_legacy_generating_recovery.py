"""Unit tests for stale legacy generating-row reconciliation during admission."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, cast
import uuid

import pytest
from sqlalchemy.dialects import postgresql
from sqlalchemy.sql import Delete, Insert, Select

from src.domain.report_admission import (
    LEGACY_GENERATION_STALE_SECONDS,
    MAX_GENERATING_REPORTS_PER_USER,
    REPORT_CREATIONS_PER_WINDOW,
    ReportAdmissionLimitError,
)
from src.domain.reports import (
    GenerationErrorCode,
    GenerationLifecycleState,
    GenerationStage,
    ReportStatus,
    ReviewStatus,
)
from src.storage.models import Report, ReportCreationAdmission, ReportRuntimeDispatch
from src.storage.report_service import ReportStorageService


def _compile_pg(statement: Any) -> tuple[str, dict[str, Any]]:
    compiled = statement.compile(dialect=postgresql.dialect())
    return str(compiled), dict(compiled.params)


def _make_report(
    *,
    user_id: str,
    created_at: datetime,
    status: str = ReportStatus.GENERATING.value,
    stage: str = GenerationStage.QUEUED.value,
    tool_name: str = "Synthetic Target",
) -> Report:
    return Report(
        id=uuid.uuid4(),
        tool_name=tool_name,
        category="malware",
        threat_type="backdoor",
        user_id=user_id,
        status=status,
        generation_stage=stage,
        review_status=ReviewStatus.GENERATING.value,
        created_at=created_at,
        search_tags=[],
    )


class _FakeAdmissionQuery:
    def __init__(self, session: "_FakeAdmissionSession", model: Any) -> None:
        self._session = session
        self._model = model
        self._criteria: list[Any] = []
        self._for_update = False
        self._skip_locked = False

    def filter(self, *criteria: Any) -> "_FakeAdmissionQuery":
        self._criteria.extend(criteria)
        return self

    def with_for_update(
        self, *, skip_locked: bool = False, **_kwargs: Any
    ) -> "_FakeAdmissionQuery":
        self._for_update = True
        self._skip_locked = skip_locked
        return self

    def one(self) -> Any:
        assert self._model is ReportCreationAdmission
        assert self._for_update is True
        return self._session.admissions[self._session.active_user_id]

    def all(self) -> list[Any]:
        assert self._model is Report
        assert self._for_update is True
        assert self._skip_locked is True

        # Compile the exact SQLAlchemy predicates against PostgreSQL to assert
        # query invariants and extract the bound parameters without hardcoding.
        from sqlalchemy import select as sa_select

        stmt = (
            sa_select(Report).where(*self._criteria).with_for_update(skip_locked=self._skip_locked)
        )
        sql, params = _compile_pg(stmt)
        self._session.stale_query_sql.append(sql)

        assert "FOR UPDATE SKIP LOCKED" in sql
        assert "NOT (EXISTS" in sql
        assert "report_runtime_dispatches.report_id = reports.id" in sql
        assert "reports.user_id =" in sql
        assert "reports.status =" in sql
        assert "reports.created_at <" in sql

        target_user = params["user_id_1"]
        target_status = params["status_1"]
        stale_cutoff = params["created_at_1"]

        matched = [
            report
            for report in self._session.reports
            if report.user_id == target_user
            and report.status == target_status
            and report.created_at is not None
            and report.created_at < stale_cutoff
            and report.id not in self._session.dispatched_report_ids
            and report.id not in self._session.locked_report_ids
        ]
        # Snapshot pre-flush statuses so session.scalar simulates autoflush=False.
        self._session.record_snapshot()
        return matched


class _FakeAdmissionSession:
    def __init__(
        self,
        *,
        now: datetime,
        reports: list[Report],
        dispatches: list[ReportRuntimeDispatch] | None = None,
        admissions: dict[str, ReportCreationAdmission] | None = None,
        locked_report_ids: set[uuid.UUID] | None = None,
    ) -> None:
        self.now = now
        self.reports = list(reports)
        self.dispatches = list(dispatches or [])
        self.dispatched_report_ids = {d.report_id for d in self.dispatches}
        self.admissions: dict[str, ReportCreationAdmission] = dict(admissions or {})
        self.locked_report_ids = set(locked_report_ids or ())
        self.active_user_id: str = ""
        self.isolation_levels: list[str] = []
        self.stale_query_sql: list[str] = []
        self.flushes = 0
        self.commits = 0
        self._flushed_statuses: dict[Any, str] = {r.id: str(r.status) for r in self.reports}

    def record_snapshot(self) -> None:
        self._flushed_statuses = {r.id: str(r.status) for r in self.reports}

    def connection(self, *, execution_options: dict[str, Any] | None = None) -> None:
        if execution_options and "isolation_level" in execution_options:
            self.isolation_levels.append(execution_options["isolation_level"])

    def query(self, model: Any) -> _FakeAdmissionQuery:
        return _FakeAdmissionQuery(self, model)

    def execute(self, statement: Any) -> Any:
        if isinstance(statement, Insert):
            sql, params = _compile_pg(statement)
            assert "report_creation_admissions" in sql
            user_id = params["user_id"]
            self.active_user_id = user_id
            if user_id not in self.admissions:
                self.admissions[user_id] = ReportCreationAdmission(
                    user_id=user_id,
                    request_times=[],
                    updated_at=self.now,
                )
            return None
        if isinstance(statement, Select):
            sql, _ = _compile_pg(statement)
            if "clock_timestamp()" in sql:
                return _ScalarResult(self.now)
            raise AssertionError(f"Unexpected select in execute: {sql}")
        if isinstance(statement, Delete):
            return None
        raise AssertionError(f"Unexpected statement in execute: {statement!r}")

    def scalar(self, statement: Any) -> int:
        sql, params = _compile_pg(statement)
        assert "count(reports.id)" in sql
        target_user = params["user_id_1"]
        target_status = params["status_1"]
        # Simulate autoflush=False: read only flushed status values.
        return sum(
            1
            for report in self.reports
            if report.user_id == target_user
            and self._flushed_statuses.get(report.id) == target_status
        )

    def flush(self) -> None:
        self.flushes += 1
        self._flushed_statuses = {r.id: str(r.status) for r in self.reports}

    def add(self, obj: Any) -> None:
        if isinstance(obj, Report):
            self.reports.append(obj)
            self._flushed_statuses[obj.id] = str(obj.status)
        elif isinstance(obj, ReportRuntimeDispatch):
            self.dispatches.append(obj)
            self.dispatched_report_ids.add(obj.report_id)

    def commit(self) -> None:
        self.flush()
        self.commits += 1


class _ScalarResult:
    def __init__(self, value: Any) -> None:
        self._value = value

    def scalar_one(self) -> Any:
        return self._value


def _service_for(session: _FakeAdmissionSession) -> ReportStorageService:
    @contextmanager
    def get_session():
        yield session

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, type("DB", (), {"get_session": staticmethod(get_session)})())
    return service


def test_two_stale_legacy_generating_rows_reconcile_to_failed_and_allow_new_report():
    assert LEGACY_GENERATION_STALE_SECONDS == 3600
    assert MAX_GENERATING_REPORTS_PER_USER == 2
    now = datetime(2026, 12, 5, 14, 0, 0, tzinfo=timezone.utc)
    stale_queued = _make_report(
        user_id="owner",
        created_at=now - timedelta(seconds=LEGACY_GENERATION_STALE_SECONDS + 1),
        stage=GenerationStage.QUEUED.value,
    )
    stale_researching = _make_report(
        user_id="owner",
        created_at=now - timedelta(hours=2),
        stage=GenerationStage.RESEARCHING.value,
    )
    existing_request_ts = (now - timedelta(minutes=20)).timestamp()
    admission = ReportCreationAdmission(
        user_id="owner",
        request_times=[existing_request_ts],
        updated_at=now - timedelta(minutes=20),
    )
    session = _FakeAdmissionSession(
        now=now,
        reports=[stale_queued, stale_researching],
        admissions={"owner": admission},
    )
    service = _service_for(session)

    new_report_id = str(uuid.uuid4())
    created_id = service.create_pending_report(new_report_id, "ShadowPad", user_id="owner")

    assert created_id == new_report_id
    assert session.commits == 1
    assert session.flushes >= 1
    assert session.isolation_levels == ["READ COMMITTED"]
    assert len(session.stale_query_sql) == 1

    for report, expected_failure_stage in (
        (stale_queued, GenerationStage.QUEUED),
        (stale_researching, GenerationStage.RESEARCHING),
    ):
        assert report.status == ReportStatus.FAILED.value
        assert report.generation_stage == GenerationStage.FAILED.value
        assert report.generation_failure_stage == expected_failure_stage.value
        assert report.generation_error_code == GenerationErrorCode.UNKNOWN.value
        assert report.generation_retryable is False
        assert report.review_status == ReviewStatus.GENERATION_FAILED.value
        assert report.eligible_for_judgment is False
        assert report.eligible_for_acceptance is False
        assert report.eligible_for_handoff is False

        lifecycle = GenerationLifecycleState.from_persisted(
            status=cast(Any, report).status,
            stage=cast(Any, report).generation_stage,
            failure_stage=cast(Any, report).generation_failure_stage,
        )
        assert lifecycle == GenerationLifecycleState(
            status=ReportStatus.FAILED,
            stage=GenerationStage.FAILED,
            failure_stage=expected_failure_stage,
        )
        failure = cast(dict[str, Any], report.generation_failure)
        assert failure["schema_version"] == 1
        assert failure["error_code"] == GenerationErrorCode.UNKNOWN.value
        assert failure["retryable"] is False
        assert failure["stage"] == expected_failure_stage.value

    # Prior rolling admission history is preserved alongside the new reservation.
    assert admission.request_times == [existing_request_ts, now.timestamp()]


def test_fresh_legacy_generating_rows_still_enforce_max_generating_limit():
    now = datetime(2026, 12, 5, 14, 0, 0, tzinfo=timezone.utc)
    # One row exactly at the boundary (not strictly older than 3600s) and one recent row.
    boundary_row = _make_report(
        user_id="owner",
        created_at=now - timedelta(seconds=LEGACY_GENERATION_STALE_SECONDS),
        stage=GenerationStage.SYNTHESIZING.value,
    )
    fresh_row = _make_report(
        user_id="owner",
        created_at=now - timedelta(minutes=5),
        stage=GenerationStage.RESEARCHING.value,
    )
    session = _FakeAdmissionSession(now=now, reports=[boundary_row, fresh_row])
    service = _service_for(session)

    with pytest.raises(ReportAdmissionLimitError) as exc_info:
        service.create_pending_report(str(uuid.uuid4()), "Cobalt Strike", user_id="owner")

    assert exc_info.value.retry_after == 60
    assert session.commits == 0
    assert boundary_row.status == ReportStatus.GENERATING.value
    assert boundary_row.generation_stage == GenerationStage.SYNTHESIZING.value
    assert fresh_row.status == ReportStatus.GENERATING.value
    assert fresh_row.generation_stage == GenerationStage.RESEARCHING.value


def test_stale_runtime_dispatched_generating_rows_are_never_touched_and_still_count():
    now = datetime(2026, 12, 5, 14, 0, 0, tzinfo=timezone.utc)
    runtime_report_1 = _make_report(
        user_id="owner",
        created_at=now - timedelta(hours=3),
        stage=GenerationStage.RESEARCHING.value,
    )
    runtime_report_2 = _make_report(
        user_id="owner",
        created_at=now - timedelta(hours=4),
        stage=GenerationStage.VALIDATING.value,
    )
    dispatches = [
        ReportRuntimeDispatch(report_id=runtime_report_1.id, state="submitted"),
        ReportRuntimeDispatch(report_id=runtime_report_2.id, state="pending"),
    ]
    session = _FakeAdmissionSession(
        now=now,
        reports=[runtime_report_1, runtime_report_2],
        dispatches=dispatches,
    )
    service = _service_for(session)

    with pytest.raises(ReportAdmissionLimitError) as exc_info:
        service.create_pending_report(
            str(uuid.uuid4()), "StealC", user_id="owner", runtime_dispatch=True
        )

    assert exc_info.value.retry_after == 60
    assert session.commits == 0
    for report, stage in (
        (runtime_report_1, GenerationStage.RESEARCHING.value),
        (runtime_report_2, GenerationStage.VALIDATING.value),
    ):
        assert report.status == ReportStatus.GENERATING.value
        assert report.generation_stage == stage
        assert report.review_status == ReviewStatus.GENERATING.value
        assert report.generation_failure is None


def test_stale_reconciliation_is_scoped_to_user_and_preserves_rolling_window_budget():
    now = datetime(2026, 12, 5, 14, 0, 0, tzinfo=timezone.utc)
    other_user_stale = _make_report(
        user_id="other-owner",
        created_at=now - timedelta(hours=5),
        stage=GenerationStage.QUEUED.value,
    )
    own_stale = _make_report(
        user_id="owner",
        created_at=now - timedelta(hours=2),
        stage=GenerationStage.QUEUED.value,
    )
    # Six recent timestamps exhaust the rolling hourly budget even though own_stale is old.
    six_recent = [
        (now - timedelta(minutes=50 - i * 5)).timestamp()
        for i in range(REPORT_CREATIONS_PER_WINDOW)
    ]
    admission = ReportCreationAdmission(
        user_id="owner",
        request_times=list(six_recent),
        updated_at=now - timedelta(minutes=5),
    )
    session = _FakeAdmissionSession(
        now=now,
        reports=[other_user_stale, own_stale],
        admissions={"owner": admission},
    )
    service = _service_for(session)

    with pytest.raises(ReportAdmissionLimitError) as exc_info:
        service.create_pending_report(str(uuid.uuid4()), "BumbleBee", user_id="owner")

    assert 1 <= exc_info.value.retry_after <= 3600
    assert admission.request_times == six_recent
    assert other_user_stale.status == ReportStatus.GENERATING.value
    assert session.commits == 0

    # Now free one rolling slot and verify only owner's stale row is reconciled.
    admission_row = cast(Any, admission)
    admission_row.request_times = six_recent[1:]
    new_id = str(uuid.uuid4())
    service.create_pending_report(new_id, "BumbleBee", user_id="owner")
    assert own_stale.status == ReportStatus.FAILED.value
    assert own_stale.review_status == ReviewStatus.GENERATION_FAILED.value
    assert other_user_stale.status == ReportStatus.GENERATING.value
    assert other_user_stale.review_status == ReviewStatus.GENERATING.value
    assert len(admission_row.request_times) == REPORT_CREATIONS_PER_WINDOW
