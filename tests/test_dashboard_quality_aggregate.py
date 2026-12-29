"""Dashboard quality scores come from the main totals query whenever both cover the same rows."""

from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, Iterator, cast
import uuid

import pytest
from sqlalchemy import create_engine, event, insert, text
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.orm import Session

from src.core.report_content_policy import ARTIFACT_POLICY_VERSION
from src.domain.reports import READER_STATE_VERSION
from src.storage.models import Report, ReportArtifact, ReportDispositionEvent
from src.storage.report_service import ReportStorageService
from tests.test_analytics_assessment_fields import add_jsonb_functions

# Unscored reports, both edges of every bucket, and one score on each side of the range.
OWNER_SCORES = [
    *(None, None, -1, 0, 0.99, 1, 1.5, 1.99, 2, 2.5, 2.5, 2.99),
    *(3, 3.5, 3.5, 3.5, 3.99, 4, 4.5, 4.5, 4.99, 5, 7.5),
]
OTHER_SCORES = [None, 0.5]
WITHHELD_SCORE = 3.5


def quality(average: float | None, counts: list[int], total: int) -> dict[str, Any]:
    labels = ["0.0-1.0", "1.0-2.0", "2.0-3.0", "3.0-4.0", "4.0-5.0"]
    return {
        "average": None if average is None else pytest.approx(average),
        "distribution": dict(zip(labels, counts, strict=True)),
        "total_scored": total,
    }


# A score below 0 counts in the total and the average but in no bucket. One above 5 joins 4.0-5.0.
OWNER_QUALITY = quality(62.45 / 21, [2, 3, 4, 5, 6], 21)
EVERYONE_QUALITY = quality(62.95 / 22, [3, 3, 4, 5, 6], 22)
NO_QUALITY = quality(None, [0, 0, 0, 0, 0], 0)


def insert_scored_reports(conn: Connection) -> None:
    """Add both users' reports and one owner report withheld by content policy."""

    rows = [
        *(("owner", score, "allowed") for score in OWNER_SCORES),
        *(("other", score, "allowed") for score in OTHER_SCORES),
        ("owner", WITHHELD_SCORE, "excluded"),
    ]
    for owner, score, policy_status in rows:
        report_id = uuid.uuid4()
        markdown_key = f"reports/{report_id}/report.md"
        conn.execute(
            insert(Report).values(
                id=report_id,
                tool_name="Synthetic",
                threat_type="loader",
                user_id=owner,
                status="completed",
                quality_score=score,
                reader_state_version=READER_STATE_VERSION,
                markdown_s3_key=markdown_key,
                created_at=datetime(2026, 12, 1, tzinfo=timezone.utc),
            )
        )
        conn.execute(
            insert(ReportArtifact).values(
                report_id=report_id,
                kind="markdown",
                s3_key=markdown_key,
                policy_status=policy_status,
                policy_version=ARTIFACT_POLICY_VERSION,
            )
        )


def _width_bucket(value: float | None, low: float, high: float, count: int) -> int | None:
    """PostgreSQL's width_bucket, which SQLite lacks."""

    if value is None:
        return None
    if value < low:
        return 0
    if value >= high:
        return count + 1
    return int((value - low) * count / (high - low)) + 1


@pytest.fixture
def engine() -> Iterator[Engine]:
    engine = create_engine("sqlite://")
    event.listen(
        engine,
        "connect",
        lambda connection, _record: connection.create_function("width_bucket", 4, _width_bucket),
    )
    event.listen(engine, "connect", add_jsonb_functions)
    with engine.begin() as conn:
        for model in (Report, ReportArtifact, ReportDispositionEvent):
            table = model.__table__
            columns = ", ".join(f'"{column.name}"' for column in table.columns)
            conn.execute(text(f'CREATE TABLE "{table.name}" ({columns})'))
        insert_scored_reports(conn)
    yield engine
    engine.dispose()


@pytest.mark.parametrize(
    ("user_id", "window_owner", "expected", "totals", "shared"),
    [
        pytest.param("owner", None, OWNER_QUALITY, (23, 23), True, id="user"),
        pytest.param(None, None, EVERYONE_QUALITY, (25, 25), True, id="admin"),
        pytest.param("newcomer", None, NO_QUALITY, (0, 0), True, id="no-reports"),
        pytest.param("owner", "other", OWNER_QUALITY, (23, 2), False, id="user-mixed-windows"),
        pytest.param(None, "other", EVERYONE_QUALITY, (25, 2), True, id="admin-mixed-windows"),
    ],
)
def test_quality_scores_share_the_totals_query_when_both_cover_the_same_rows(
    engine: Engine,
    user_id: str | None,
    window_owner: str | None,
    expected: dict[str, Any],
    totals: tuple[int, int],
    shared: bool,
) -> None:
    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, SimpleNamespace(get_read_session=lambda: Session(engine)))
    executed: list[str] = []

    @event.listens_for(engine, "before_cursor_execute")
    def record(_conn, _cursor, statement, _parameters, _context, _executemany):
        executed.append(statement)

    aggregates = service.get_dashboard_aggregates(
        user_id=user_id,
        windows={"all": {}, "scoped": {"user_id": window_owner} if window_owner else {}},
    )

    assert aggregates["quality_score_distribution"] == expected
    assert aggregates["review_counts"]["scored_reports"] == expected["total_scored"]
    assert tuple(aggregates["window_counts"].values()) == totals
    # The totals and the threat types, plus the quality scores when they need their own rows.
    assert ["width_bucket(" in statement for statement in executed] == (
        [True] if shared else [False, True]
    )
    assert service.get_quality_score_distribution(user_id=user_id) == expected


@pytest.mark.parametrize(
    ("user_id", "expected", "total"),
    [
        # Like the standalone count, this one includes the report withheld by content policy.
        pytest.param("owner", {"botnet": 1, "loader": 24, "worm": 2}, 28, id="user"),
        pytest.param("other", {"loader": 2, "wiper": 1}, 3, id="other-user"),
        pytest.param(None, {"botnet": 1, "loader": 26, "wiper": 1, "worm": 2}, 31, id="admin"),
        pytest.param("newcomer", {}, 0, id="no-reports"),
    ],
)
def test_threat_types_come_with_the_totals_in_name_order(
    engine: Engine, user_id: str | None, expected: dict[str, int], total: int
) -> None:
    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, SimpleNamespace(get_read_session=lambda: Session(engine)))
    types = [
        *(("owner", name) for name in ("worm", "botnet", "worm", "", None)),
        ("other", "wiper"),
    ]
    with engine.begin() as conn:
        for owner, threat_type in types:
            conn.execute(
                insert(Report).values(
                    id=uuid.uuid4(),
                    tool_name="Synthetic",
                    threat_type=threat_type,
                    user_id=owner,
                    status="completed",
                    reader_state_version=READER_STATE_VERSION,
                )
            )

    executed: list[str] = []

    @event.listens_for(engine, "before_cursor_execute")
    def record(_conn, _cursor, statement, _parameters, _context, _executemany):
        executed.append(statement)

    aggregates = service.get_dashboard_aggregates(user_id=user_id, windows={"all": {}})

    # SQLite groups in name order anyway; PostgreSQL needs the query to ask for it.
    [statement] = executed
    assert statement.rstrip().endswith("ORDER BY threat_types.threat_type")
    assert list(aggregates["threat_type_stats"].items()) == list(expected.items())
    assert aggregates["threat_type_stats"] == service.get_threat_type_stats(user_id=user_id)
    # Threat types add rows to the result, never to the totals.
    assert aggregates["window_counts"] == {"all": total}
