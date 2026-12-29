"""A report whose evaluation stalled offers its owner one safe manual retry."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Generator, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import io
from typing import Any, cast
import uuid

from fastapi import BackgroundTasks, HTTPException
from httpx import ASGITransport, AsyncClient
import pytest
from sqlalchemy import Uuid, create_engine, event, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from src.api import main as api
from src.auth.supabase_auth import AuthenticatedUser
from src.core.markdown_generator import generate_markdown
from src.core.report_evaluator import SavedReportEvaluation
from src.core.source_ledger import canonicalize_profile_sources
from src.domain.execution import EVALUATION_LEASE_SECONDS
from src.domain.reports import EvaluationStatus, ReportStatus
from src.domain.state_machines import EvaluationLifecycleState
from src.storage.models import Base, Report, ReportRuntimeDispatch
from src.storage.report_service import ReportStorageService
from src.storage.s3_manager import S3StorageManager

OWNER = AuthenticatedUser(user_id="owner", email="owner@example.com", metadata={"role": "analyst"})
NOW = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
LEASE = timedelta(seconds=EVALUATION_LEASE_SECONDS)
TICK = timedelta(seconds=1)


class ClockSession(Session):
    """SQLite has no clock_timestamp(), so answer it here."""

    def scalar(self, statement: Any, *args: Any, **kwargs: Any) -> Any:
        if "clock_timestamp" in str(statement):
            return datetime.now(timezone.utc).replace(tzinfo=None)
        return super().scalar(statement, *args, **kwargs)


@dataclass
class Workspace:
    """One saved report, a database that can go away, and a fake evaluator."""

    engine: Engine
    artifact: dict[str, Any]
    report_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    database_up: bool = True
    evaluations: int = 0
    during_evaluation: Callable[[], None] = lambda: None

    @contextmanager
    def get_session(self) -> Generator[Session, None, None]:
        if not self.database_up:
            raise OperationalError("SELECT 1", {}, Exception("server closed the connection"))
        with ClockSession(self.engine, expire_on_commit=False) as session:
            yield session

    get_read_session = get_session

    def stop_database(self) -> None:
        self.database_up = False

    def evaluate(self, profile: Any) -> SavedReportEvaluation:
        self.evaluations += 1
        self.during_evaluation()
        return SavedReportEvaluation(
            profile=dict(profile),
            quality_assessment={"overall_score": 4.25},
            evaluation_route={"request_count": 1},
        )

    def generate(self) -> None:
        api.run_report_generation(self.report_id, "Example", "owner")

    def press(self, tasks: BackgroundTasks) -> None:
        asyncio.run(api.retry_report_evaluation(self.report_id, tasks, OWNER))

    def page(self) -> tuple[str, str]:
        """The evaluation and review state that the report page receives."""

        detail = asyncio.run(api.get_report(self.report_id, include_content=True, user=OWNER))
        return detail.evaluation_status.value, detail.review_status.value

    def wait(self, seconds: float) -> None:
        """Move the report's clocks back instead of sleeping."""

        with self.get_session() as session:
            report = session.query(Report).one()
            cast(Any, report).updated_at -= timedelta(seconds=seconds)
            if report.evaluation_lease_expires_at is not None:
                cast(Any, report).evaluation_lease_expires_at -= timedelta(seconds=seconds)
            session.commit()


LIVE = ("pending", "evaluation_pending")
STALLED = ("pending", "needs_evaluation")


@pytest.fixture
def workspace(
    threat_profile_data: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> Iterator[Workspace]:
    profile, sources = canonicalize_profile_sources(threat_profile_data)
    # PostgreSQL accepts report IDs as text; make SQLite do the same.
    monkeypatch.setattr(
        Uuid,
        "bind_processor",
        lambda _type, _dialect: lambda value: value and uuid.UUID(str(value)).hex,
    )
    engine = create_engine(
        "sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False}
    )
    with engine.begin() as conn:
        for table in Base.metadata.sorted_tables:
            columns = ", ".join(f'"{column.name}"' for column in table.columns)
            conn.execute(text(f'CREATE TABLE "{table.name}" ({columns})'))
    artifact = {
        "tool_name": "Example",
        "threat_data": profile,
        "web_sources": sources,
        "evidence_admissibility": {"schemaVersion": "1", "status": "passed"},
        "markdown_content": generate_markdown(profile),
        "evaluation_status": "pending",
        "evaluation_attempts": 1,
    }
    workspace = Workspace(engine, artifact)
    with workspace.get_session() as session:
        session.add(
            Report(
                id=uuid.UUID(workspace.report_id),
                tool_name="Example",
                user_id="owner",
                status="generating",
                created_at=datetime.now(timezone.utc) - timedelta(minutes=5),
            )
        )
        session.commit()

    objects: dict[str, bytes] = {}

    class Objects:
        def put_object(self, **kwargs: Any) -> None:
            objects[kwargs["Key"]] = kwargs["Body"]

        def get_object(self, **kwargs: Any) -> dict[str, Any]:
            return {"Body": io.BytesIO(objects[kwargs["Key"]])}

    store = S3StorageManager()
    store._initialized = True
    store.s3_client = cast(Any, Objects())
    service = ReportStorageService()
    service.db_manager = cast(Any, workspace)
    service.s3_manager = store
    monkeypatch.setattr(api, "report_service", service)
    monkeypatch.setattr(api, "evaluate_saved_report", workspace.evaluate)
    monkeypatch.setattr(
        api,
        "generate_report_artifact",
        lambda report_id, *_args, **_kwargs: service.finalize_report(
            report_id, artifact, user_id="owner"
        ),
    )
    monkeypatch.setenv("SENTRYSEARCH_EXECUTION_MODE", "legacy")
    yield workspace
    engine.dispose()


def outage_before_the_claim(workspace: Workspace, monkeypatch: pytest.MonkeyPatch) -> None:
    finish = api.generate_report_artifact

    def finish_then_lose_database(*args: Any, **kwargs: Any) -> None:
        finish(*args, **kwargs)
        workspace.stop_database()

    monkeypatch.setattr(api, "generate_report_artifact", finish_then_lose_database)
    workspace.generate()


def outage_after_the_claim(workspace: Workspace, _monkeypatch: pytest.MonkeyPatch) -> None:
    workspace.during_evaluation = workspace.stop_database
    workspace.generate()


def restart_before_the_claim(workspace: Workspace, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(api, "run_report_evaluation", lambda *_args: None)
    workspace.generate()
    monkeypatch.undo()


def restart_during_the_evaluation(workspace: Workspace, _monkeypatch: pytest.MonkeyPatch) -> None:
    def stop_process() -> None:
        raise SystemExit

    workspace.during_evaluation = stop_process
    with pytest.raises(SystemExit):
        workspace.generate()


def restart_after_a_queued_retry(workspace: Workspace, _monkeypatch: pytest.MonkeyPatch) -> None:
    workspace.generate()
    workspace.press(BackgroundTasks())


@pytest.mark.parametrize(
    "interrupt",
    [
        outage_before_the_claim,
        outage_after_the_claim,
        restart_before_the_claim,
        restart_during_the_evaluation,
        restart_after_a_queued_retry,
    ],
    ids=lambda interrupt: interrupt.__name__,
)
def test_interrupted_evaluation_offers_a_retry_and_a_double_press_runs_it_once(
    workspace: Workspace,
    interrupt: Callable[[Workspace, pytest.MonkeyPatch], None],
) -> None:
    with pytest.MonkeyPatch.context() as interruption:
        interrupt(workspace, interruption)
    workspace.database_up = True
    workspace.during_evaluation = lambda: None
    workspace.evaluations = 0

    assert workspace.page() == LIVE
    workspace.wait(EVALUATION_LEASE_SECONDS - 60)
    assert workspace.page() == LIVE
    workspace.wait(120)
    assert workspace.page() == STALLED

    tasks = BackgroundTasks()
    workspace.press(tasks)
    assert workspace.page() == LIVE
    workspace.press(tasks)
    asyncio.run(tasks())

    assert workspace.evaluations == 1
    assert workspace.page()[0] == "completed"


def test_live_evaluation_offers_no_retry_even_after_its_lease_expires(
    workspace: Workspace,
) -> None:
    seen: list[tuple[str, str]] = []
    refused: list[int] = []

    def reader_looks_and_presses() -> None:
        seen.append(workspace.page())
        workspace.wait(EVALUATION_LEASE_SECONDS + 60)
        seen.append(workspace.page())
        with pytest.raises(HTTPException) as error:
            workspace.press(BackgroundTasks())
        refused.append(error.value.status_code)

    workspace.during_evaluation = reader_looks_and_presses
    workspace.generate()

    assert seen == [LIVE, LIVE]
    assert refused == [409]
    assert workspace.evaluations == 1
    assert workspace.page()[0] == "completed"
    assert api._running_evaluations == {}


def send_retry(report_id: str, **params: Any) -> int:
    """Send a retry over HTTP and finish the background work it starts."""

    async def send() -> int:
        async with AsyncClient(
            transport=ASGITransport(app=api.app), base_url="http://testserver"
        ) as client:
            response = await client.post(f"/api/reports/{report_id}/evaluation", params=params)
            return response.status_code

    api.app.dependency_overrides[api.verify_jwt_token] = lambda: OWNER
    try:
        return asyncio.run(send())
    finally:
        del api.app.dependency_overrides[api.verify_jwt_token]


def test_outdated_page_cannot_buy_a_second_evaluation(workspace: Workspace) -> None:
    restart_during_the_evaluation(workspace, pytest.MonkeyPatch())
    workspace.during_evaluation = lambda: None
    workspace.evaluations = 0
    workspace.wait(EVALUATION_LEASE_SECONDS + 60)
    # Two pages now show the retry button.
    assert workspace.page() == STALLED

    assert send_retry(workspace.report_id, unfinished_only=True) == 200
    assert workspace.page()[0] == "completed"
    assert send_retry(workspace.report_id, unfinished_only=True) == 409
    assert workspace.evaluations == 1

    # Re-running a finished evaluation is a separate, deliberate request.
    assert send_retry(workspace.report_id) == 200
    assert workspace.evaluations == 2


@pytest.mark.parametrize("spelling", ["plain", "upper", "braces"])
def test_running_evaluation_is_recognised_in_every_report_id_spelling(
    workspace: Workspace, spelling: str
) -> None:
    report_id = {
        "plain": workspace.report_id.replace("-", ""),
        "upper": workspace.report_id.upper(),
        "braces": f"{{{workspace.report_id}}}",
    }[spelling]
    refused: list[int] = []

    def press_after_the_lease_expires() -> None:
        workspace.during_evaluation = lambda: None
        workspace.wait(EVALUATION_LEASE_SECONDS + 60)
        refused.append(send_retry(report_id))

    workspace.during_evaluation = press_after_the_lease_expires
    workspace.generate()

    assert refused == [409]
    assert workspace.evaluations == 1


def test_other_accounts_cannot_learn_that_an_evaluation_is_running(workspace: Workspace) -> None:
    stranger = AuthenticatedUser(user_id="stranger", email="s@example.com", metadata={})
    refused: list[int] = []

    def stranger_presses() -> None:
        with pytest.raises(HTTPException) as error:
            asyncio.run(
                api.retry_report_evaluation(workspace.report_id, BackgroundTasks(), stranger)
            )
        refused.append(error.value.status_code)

    workspace.during_evaluation = stranger_presses
    workspace.generate()

    assert refused == [404]


@pytest.mark.parametrize("mode", ["paused", "runtime"])
def test_retry_stays_hidden_when_the_server_would_refuse_it(
    workspace: Workspace, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    restart_after_a_queued_retry(workspace, monkeypatch)
    workspace.wait(EVALUATION_LEASE_SECONDS + 60)
    assert workspace.page() == STALLED

    monkeypatch.setenv("SENTRYSEARCH_EXECUTION_MODE", mode)
    monkeypatch.setenv("SENTRYRUNTIME_LOCAL_URL", "http://127.0.0.1:9")
    assert workspace.page() == LIVE
    with pytest.raises(HTTPException):
        workspace.press(BackgroundTasks())


def test_worker_recovers_runtime_reports_so_the_page_offers_no_retry(workspace: Workspace) -> None:
    restart_after_a_queued_retry(workspace, pytest.MonkeyPatch())
    workspace.wait(EVALUATION_LEASE_SECONDS + 60)
    assert workspace.page() == STALLED
    with workspace.get_session() as session:
        session.add(ReportRuntimeDispatch(report_id=uuid.UUID(workspace.report_id)))
        session.commit()

    assert workspace.page() == LIVE


def test_stalled_state_adds_no_statement_to_the_report_read(workspace: Workspace) -> None:
    restart_after_a_queued_retry(workspace, pytest.MonkeyPatch())
    workspace.wait(EVALUATION_LEASE_SECONDS + 60)
    executed: list[str] = []
    event.listen(
        workspace.engine,
        "before_cursor_execute",
        lambda _conn, _cursor, statement, *_rest: executed.append(statement),
    )

    assert workspace.page() == STALLED
    assert len(executed) == 1


@pytest.mark.parametrize(
    ("changes", "updated_at", "stalled"),
    [
        ({}, NOW - LEASE, True),
        ({}, NOW - LEASE + TICK, False),
        ({}, None, False),
        ({"evaluation_lease_id": "a", "evaluation_lease_expires_at": NOW}, NOW, True),
        ({"evaluation_lease_id": "a", "evaluation_lease_expires_at": NOW + TICK}, None, False),
        ({"evaluation_status": EvaluationStatus.FAILED}, NOW - LEASE, False),
        ({"evaluation_status": EvaluationStatus.COMPLETED}, NOW - LEASE, False),
        ({"evaluation_status": EvaluationStatus.UNRECORDED}, NOW - LEASE, False),
        ({"report_status": ReportStatus.GENERATING}, NOW - LEASE, False),
    ],
)
def test_stalled_rule_boundaries(
    changes: dict[str, Any], updated_at: datetime | None, stalled: bool
) -> None:
    fields: dict[str, Any] = {
        "report_status": ReportStatus.COMPLETED,
        "evaluation_status": EvaluationStatus.PENDING,
        **changes,
    }
    assert EvaluationLifecycleState(**fields).is_stalled(updated_at=updated_at, now=NOW) is stalled
