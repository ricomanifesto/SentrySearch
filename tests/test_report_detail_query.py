"""One statement reads a report, its Markdown decision, and whether it has judgments."""

from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, Iterator, cast
import uuid

import pytest
from sqlalchemy import create_engine, event, insert, text
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.orm import Session

from src.api.report_projection import markdown_policy_allows
from src.core.report_content_policy import (
    ARTIFACT_POLICY_VERSION,
    ContentPolicyExclusion,
    public_report_content,
)
from src.domain.report_access import ReportAccessScope
from src.storage.models import (
    Report,
    ReportArtifact,
    ReportDispositionEvent,
    ReportRuntimeDispatch,
)
from src.storage.report_service import ReportStorageService

CREATED_AT = datetime(2026, 12, 1, tzinfo=timezone.utc)
CURRENT = "the report's own Markdown key"

# Stored rows as (kind, key, policy status), then the only Markdown decision a read may return.
ARTIFACTS: dict[str, tuple[list[tuple[str, str, str]], str | None]] = {
    "no-rows": ([], None),
    "markdown": ([("markdown", CURRENT, "allowed")], "allowed"),
    "several-kinds": (
        [
            ("Markdown", CURRENT, "excluded"),
            ("aaa", CURRENT, "excluded"),
            ("markdown", CURRENT, "allowed"),
            ("trace", "trace.json", "unknown"),
        ],
        "allowed",
    ),
    "trace-only": ([("trace", CURRENT, "allowed")], None),
    "replaced-key": ([("markdown", "replaced.md", "allowed")], None),
    "unknown": ([("markdown", CURRENT, "unknown")], "unknown"),
    "excluded": ([("markdown", CURRENT, "excluded"), ("trace", CURRENT, "allowed")], "excluded"),
}
# Two judgments share a timestamp, so the ID decides their order.
JUDGMENTS = [
    (2, "accepted", 2, CREATED_AT),
    (1, "needs_revision", 2, CREATED_AT),
    (3, "rejected", 1, CREATED_AT.replace(year=2025)),
]
JUDGMENTS_IN_ORDER = ["rejected", "needs_revision", "accepted"]


def insert_detail_reports(conn: Connection) -> dict[tuple[str, bool], uuid.UUID]:
    """Add every artifact case, once without judgments and once with them."""

    ids: dict[tuple[str, bool], uuid.UUID] = {}
    for case, judged in [(case, judged) for case in ARTIFACTS for judged in (False, True)]:
        report_id = ids[case, judged] = uuid.uuid4()
        markdown_key = f"reports/{report_id}/report.md"
        conn.execute(
            insert(Report).values(
                id=report_id,
                tool_name=case,
                user_id="owner",
                status="completed",
                evaluation_attempts=2,
                markdown_s3_key=markdown_key,
                created_at=CREATED_AT,
            )
        )
        for kind, key, policy_status in ARTIFACTS[case][0]:
            conn.execute(
                insert(ReportArtifact).values(
                    report_id=report_id,
                    kind=kind,
                    s3_key=markdown_key if key == CURRENT else key,
                    policy_status=policy_status,
                    policy_version=ARTIFACT_POLICY_VERSION,
                )
            )
        for rank, disposition, attempt, created_at in JUDGMENTS if judged else []:
            conn.execute(
                insert(ReportDispositionEvent).values(
                    id=uuid.UUID(int=report_id.int // 16 * 16 + rank),
                    report_id=report_id,
                    reviewer_user_id="owner",
                    disposition=disposition,
                    evaluation_attempt=attempt,
                    created_at=created_at,
                )
            )
    return ids


def assert_detail_read(
    service: ReportStorageService,
    engine: Engine,
    report_id: Any,
    scope: str | ReportAccessScope,
    case: str,
    judged: bool,
) -> None:
    """Compare a detail read with the same report read one table at a time."""

    executed: list[str] = []

    def record(_conn, _cursor, statement, _parameters, _context, _executemany):
        executed.append(statement)

    event.listen(engine, "before_cursor_execute", record)
    try:
        report = service.get_report(report_id, owner_user_id=scope)
    finally:
        event.remove(engine, "before_cursor_execute", record)

    if scope == "stranger":
        assert report is None
        assert len(executed) == 1
        return
    assert report is not None
    assert len(executed) == (2 if judged else 1)
    with Session(engine) as session:
        separate = session.query(Report).filter(Report.id == report_id).one()
        assert [report] == service._attach_disposition_state(session, [separate])

    decision = ARTIFACTS[case][1]
    assert report["_markdown_policy_status"] == decision
    assert markdown_policy_allows(report) is (decision == "allowed")
    history = [judgment["disposition"] for judgment in report["disposition_history"]]
    assert history == (JUDGMENTS_IN_ORDER if judged else [])
    assert report["analyst_disposition"] == ("accepted" if judged else "unreviewed")


@pytest.fixture
def engine() -> Iterator[Engine]:
    engine = create_engine("sqlite://")
    with engine.begin() as conn:
        for model in (Report, ReportArtifact, ReportDispositionEvent, ReportRuntimeDispatch):
            table = model.__table__
            columns = ", ".join(f'"{column.name}"' for column in table.columns)
            conn.execute(text(f'CREATE TABLE "{table.name}" ({columns})'))
    yield engine
    engine.dispose()


@pytest.fixture
def service(engine: Engine) -> ReportStorageService:
    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, SimpleNamespace(get_read_session=lambda: Session(engine)))
    return service


@pytest.mark.parametrize("scope", ["owner", ReportAccessScope.ALL, "stranger"])
@pytest.mark.parametrize("judged", [False, True], ids=["unjudged", "judged"])
@pytest.mark.parametrize("case", ARTIFACTS)
def test_detail_reads_side_rows_with_the_report(
    engine: Engine,
    service: ReportStorageService,
    case: str,
    judged: bool,
    scope: str | ReportAccessScope,
) -> None:
    with engine.begin() as conn:
        ids = insert_detail_reports(conn)

    assert_detail_read(service, engine, ids[case, judged], scope, case, judged)


def test_excluded_judgment_note_still_withholds_the_report(
    engine: Engine, service: ReportStorageService
) -> None:
    with engine.begin() as conn:
        report_id = insert_detail_reports(conn)["markdown", True]
        conn.execute(
            text("UPDATE report_disposition_events SET note = '[Virtual Event] Register now'")
        )

    report = service.get_report(cast(Any, report_id), owner_user_id="owner")

    assert report is not None
    with pytest.raises(ContentPolicyExclusion):
        public_report_content(report)
