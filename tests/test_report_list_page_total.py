"""A report page returns the exact total and counts only when the page cannot show it."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any, Iterator, cast
import uuid

import pytest
from sqlalchemy import create_engine, event, insert, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from src.api.main import get_report_user_id
from src.auth.supabase_auth import AuthenticatedUser
from src.core.report_content_policy import ARTIFACT_POLICY_VERSION
from src.storage.models import Report, ReportArtifact, ReportDispositionEvent
from src.storage.report_service import ReportStorageService

ANALYST = AuthenticatedUser(user_id="analyst", email="analyst@example.com", metadata={})
ADMIN = AuthenticatedUser(
    user_id="administrator", email="admin@example.com", metadata={"role": "admin"}
)
NEWCOMER = AuthenticatedUser(user_id="newcomer", email="new@example.com", metadata={})

# The analyst owns 6 readable reports, 2 of them failed. Another user owns 3 more.
REPORTS = (
    [("analyst", "completed")] * 4 + [("analyst", "failed")] * 2 + [("other", "completed")] * 3
)


@pytest.fixture
def engine() -> Iterator[Engine]:
    engine = create_engine("sqlite://")
    created_at = datetime(2026, 12, 1, tzinfo=timezone.utc)
    with engine.begin() as conn:
        for model in (Report, ReportArtifact, ReportDispositionEvent):
            table = model.__table__
            columns = ", ".join(f'"{column.name}"' for column in table.columns)
            conn.execute(text(f'CREATE TABLE "{table.name}" ({columns})'))
        # One analyst report is withheld by content policy, so SQL must drop it from
        # the page and from the total alike.
        for index, (owner, status) in enumerate([*REPORTS, ("analyst", "completed")]):
            report_id = uuid.uuid4()
            markdown_key = f"reports/{report_id}/report.md"
            withheld = index == len(REPORTS)
            conn.execute(
                insert(Report).values(
                    id=report_id,
                    tool_name=f"Tool {index}",
                    user_id=owner,
                    status=status,
                    markdown_s3_key=markdown_key,
                    created_at=created_at + timedelta(hours=index),
                )
            )
            conn.execute(
                insert(ReportArtifact).values(
                    report_id=report_id,
                    kind="markdown",
                    s3_key=markdown_key,
                    policy_status="excluded" if withheld else "allowed",
                    policy_version=ARTIFACT_POLICY_VERSION,
                )
            )
    yield engine
    engine.dispose()


@pytest.mark.parametrize("method", ["list_reports_page", "search_reports_page"])
@pytest.mark.parametrize(
    ("user", "filters", "limit", "offset", "rows", "total", "statements"),
    [
        # Each non-empty page reads its rows, their artifacts, and their judgments.
        pytest.param(ANALYST, {}, 4, 0, 4, 6, 4, id="full-page"),
        pytest.param(ANALYST, {}, 3, 3, 3, 6, 4, id="exactly-full-last-page"),
        pytest.param(ANALYST, {}, 4, 4, 2, 6, 3, id="short-last-page"),
        pytest.param(ANALYST, {}, 20, 0, 6, 6, 3, id="short-first-page"),
        pytest.param(NEWCOMER, {}, 4, 0, 0, 0, 1, id="empty-first-page"),
        pytest.param(ANALYST, {}, 3, 6, 0, 6, 2, id="first-page-past-the-end"),
        pytest.param(ANALYST, {}, 4, 40, 0, 6, 2, id="far-past-the-end"),
        pytest.param(ANALYST, {"statuses": ["failed"]}, 2, 0, 2, 2, 4, id="filtered-full-page"),
        pytest.param(ANALYST, {"statuses": ["failed"]}, 4, 0, 2, 2, 3, id="filtered-short-page"),
        pytest.param(ANALYST, {"search_query": "none"}, 4, 0, 0, 0, 1, id="filtered-empty-page"),
        pytest.param(ADMIN, {}, 4, 0, 4, 9, 4, id="admin-full-page"),
        pytest.param(ADMIN, {}, 4, 8, 1, 9, 3, id="admin-short-last-page"),
        pytest.param(ADMIN, {}, 4, 12, 0, 9, 2, id="admin-past-the-end"),
        pytest.param(ADMIN, {"search_query": "tool"}, 20, 0, 9, 9, 3, id="admin-filtered-short"),
    ],
)
def test_page_total_and_statement_count(
    engine: Engine,
    method: str,
    user: AuthenticatedUser,
    filters: dict[str, Any],
    limit: int,
    offset: int,
    rows: int,
    total: int,
    statements: int,
) -> None:
    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, SimpleNamespace(get_read_session=lambda: Session(engine)))
    executed: list[str] = []

    @event.listens_for(engine, "before_cursor_execute")
    def record(_conn, _cursor, statement, _parameters, _context, _executemany):
        executed.append(statement)

    page, page_total = getattr(service, method)(
        limit=limit, offset=offset, user_id=get_report_user_id(user), **filters
    )

    assert (len(page), page_total, len(executed)) == (rows, total, statements)
    counted = any(statement.startswith("SELECT count(") for statement in executed)
    assert counted is (rows == limit or (rows == 0 and offset > 0))
