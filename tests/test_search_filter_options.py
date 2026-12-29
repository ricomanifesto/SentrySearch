"""The search filters offer only values from the reader's own reports, read in one statement."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, Iterator, cast
import uuid

import pytest
from sqlalchemy import create_engine, event, insert, text
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.orm import Session

from src.core.report_content_policy import ARTIFACT_POLICY_VERSION
from src.storage.models import Report, ReportArtifact, ReportTag
from src.storage.report_service import ReportStorageService

# Owner, threat type, category, tags, stored Markdown decision.
REPORTS = [
    ("analyst", "worm", "network", ["smb", "lateral"], "allowed"),
    ("analyst", "botnet", "network", ["smb", "ddos"], "allowed"),
    ("analyst", "worm", "endpoint", [], "allowed"),
    ("analyst", "", None, [], "allowed"),
    ("analyst", None, "", [], "allowed"),
    ("analyst", "rootkit", "firmware", ["bootkit", "lateral", "lateral-2"], "excluded"),
    ("other", "wiper", "destructive", ["mbr", "smb"], "allowed"),
]
# Only tags leave out reports withheld by content policy. Tags start with the most used one.
ANALYST = {
    "threat_types": ["botnet", "rootkit", "worm"],
    "categories": ["endpoint", "firmware", "network"],
    "tags": ["smb", "ddos", "lateral"],
}
OTHER = {"threat_types": ["wiper"], "categories": ["destructive"], "tags": ["mbr", "smb"]}
EVERYONE = {
    "threat_types": ["botnet", "rootkit", "wiper", "worm"],
    "categories": ["destructive", "endpoint", "firmware", "network"],
    "tags": ["smb", "ddos", "lateral", "mbr"],
}
NOTHING: dict[str, list[str]] = {"threat_types": [], "categories": [], "tags": []}


def insert_labelled_reports(conn: Connection) -> None:
    for owner, threat_type, category, tags, policy_status in REPORTS:
        report_id = uuid.uuid4()
        conn.execute(
            insert(Report).values(
                id=report_id,
                tool_name="Synthetic",
                user_id=owner,
                threat_type=threat_type,
                category=category,
                markdown_s3_key=f"reports/{report_id}/report.md",
            )
        )
        conn.execute(
            insert(ReportArtifact).values(
                report_id=report_id,
                kind="markdown",
                s3_key=f"reports/{report_id}/report.md",
                policy_status=policy_status,
                policy_version=ARTIFACT_POLICY_VERSION,
            )
        )
        for tag in tags:
            conn.execute(insert(ReportTag).values(id=uuid.uuid4(), report_id=report_id, tag=tag))


def assert_filter_options(
    service: ReportStorageService,
    engine: Engine,
    user_id: str | None,
    limit: int,
    expected: dict[str, list[str]],
) -> None:
    executed: list[str] = []

    def record(_conn, _cursor, statement, _parameters, _context, _executemany):
        executed.append(statement)

    event.listen(engine, "before_cursor_execute", record)
    options = service.get_search_filter_options(user_id=user_id, popular_tag_limit=limit)
    event.remove(engine, "before_cursor_execute", record)

    assert options == expected
    assert len(executed) == 1
    # The same rows as each filter read alone.
    assert sorted(service.get_unique_threat_types(user_id=user_id)) == expected["threat_types"]
    assert sorted(service.get_unique_categories(user_id=user_id)) == expected["categories"]
    assert service.get_popular_tags(limit=limit, user_id=user_id) == expected["tags"]


CASES: dict[str, tuple[str | None, int, dict[str, list[str]]]] = {
    "user": ("analyst", 50, ANALYST),
    "tag-limit": ("analyst", 2, {**ANALYST, "tags": ["smb", "ddos"]}),
    "other-user": ("other", 50, OTHER),
    "admin": (None, 50, EVERYONE),
    "no-reports": ("newcomer", 50, NOTHING),
}


@pytest.fixture
def engine() -> Iterator[Engine]:
    engine = create_engine("sqlite://")
    with engine.begin() as conn:
        for model in (Report, ReportArtifact, ReportTag):
            table = model.__table__
            columns = ", ".join(f'"{column.name}"' for column in table.columns)
            conn.execute(text(f'CREATE TABLE "{table.name}" ({columns})'))
        insert_labelled_reports(conn)
    yield engine
    engine.dispose()


@pytest.mark.parametrize(("user_id", "limit", "expected"), CASES.values(), ids=CASES)
def test_filter_options_take_one_statement_and_stay_with_their_owner(
    engine: Engine, user_id: str | None, limit: int, expected: dict[str, list[str]]
) -> None:
    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, SimpleNamespace(get_read_session=lambda: Session(engine)))

    assert_filter_options(service, engine, user_id, limit, expected)
