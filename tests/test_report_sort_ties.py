"""Reports that tie on the chosen sort keep one fixed order, so pages never repeat or skip any."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any, Iterator, cast
import uuid

import pytest
from sqlalchemy import create_engine, event, insert, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from src.domain.reports import ReportSortField, SortOrder
from src.storage.models import Report, ReportArtifact, ReportDispositionEvent
from src.storage.report_service import ReportStorageService
from tests.test_analytics_assessment_fields import add_jsonb_functions

PAGE_SIZE = 7
OLDEST = datetime(2026, 12, 1, tzinfo=timezone.utc)
VERDICT_RANK = {"pass": 4, "needs_enhancement": 3, "fail": 2, None: None}


def tied_reports() -> list[dict[str, Any]]:
    """Return 120 reports with a few values, or none, in every sortable field."""
    reports = []
    for index in range(120):
        verdict = ["pass", "needs_enhancement", "fail", None][index % 4]
        reports.append(
            {
                "id": uuid.uuid5(uuid.NAMESPACE_URL, f"report-{index}"),
                "tool_name": f"Tool {index % 3}",
                "user_id": "analyst",
                "status": "completed",
                "created_at": None if index % 5 == 4 else OLDEST + timedelta(days=index % 5),
                "quality_score": [4.5, 3.0, None, None][index % 4],
                "processing_time_ms": [None, 100, 200][index % 3],
                "evaluation_status": "completed",
                "quality_assessment": {"evaluation_schema_version": "2", "verdict": verdict},
            }
        )
    return reports


def expected_order(
    reports: list[dict[str, Any]], field: ReportSortField, direction: SortOrder
) -> list[str]:
    """Sort by the chosen field, then newest first, then by ID. Missing values go last."""

    def sort_key(report: dict[str, Any]) -> tuple[Any, ...]:
        created_at = report["created_at"]
        newest_first = (created_at is None, -created_at.timestamp() if created_at else 0)
        return (*newest_first, str(report["id"]))

    def value(report: dict[str, Any]) -> Any:
        if field is ReportSortField.EVALUATION_VERDICT:
            return VERDICT_RANK[report["quality_assessment"]["verdict"]]
        return report[field.value]

    ordered = sorted(reports, key=sort_key)
    present = [report for report in ordered if value(report) is not None]
    missing = [report for report in ordered if value(report) is None]
    # sorted() keeps tied reports in place, also with reverse=True.
    present.sort(key=value, reverse=direction is SortOrder.DESCENDING)
    return [str(report["id"]) for report in [*present, *missing]]


def paged_ids(
    service: ReportStorageService, field: ReportSortField, direction: SortOrder, total: int
) -> list[str]:
    ids: list[str] = []
    for offset in range(0, total, PAGE_SIZE):
        page, page_total = service.list_reports_page(
            limit=PAGE_SIZE,
            offset=offset,
            sort_by=field.value,
            sort_order=direction.value,
            user_id="analyst",
        )
        assert page_total == total
        ids.extend(report["id"] for report in page)
    return ids


@pytest.fixture
def engine() -> Iterator[Engine]:
    engine = create_engine("sqlite://")
    event.listen(engine, "connect", add_jsonb_functions)
    with engine.begin() as conn:
        for model in (Report, ReportArtifact, ReportDispositionEvent):
            table = model.__table__
            columns = ", ".join(f'"{column.name}"' for column in table.columns)
            conn.execute(text(f'CREATE TABLE "{table.name}" ({columns})'))
        conn.execute(insert(Report), tied_reports())
    yield engine
    engine.dispose()


@pytest.fixture
def service(engine: Engine) -> ReportStorageService:
    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, SimpleNamespace(get_read_session=lambda: Session(engine)))
    return service


@pytest.mark.parametrize("direction", list(SortOrder))
@pytest.mark.parametrize("field", list(ReportSortField))
def test_paging_shows_each_tied_report_once(
    engine: Engine, service: ReportStorageService, field: ReportSortField, direction: SortOrder
) -> None:
    executed: list[str] = []

    @event.listens_for(engine, "before_cursor_execute")
    def record(_conn, _cursor, statement, _parameters, _context, _executemany):
        executed.append(statement)

    reports = tied_reports()
    ids = paged_ids(service, field, direction, len(reports))

    assert len(set(ids)) == len(ids) == len(reports)
    assert ids == expected_order(reports, field, direction)
    # SQLite happens to keep tied rows in insertion order. PostgreSQL does not, so check
    # that the query itself ends with a unique key.
    ordering = executed[0].rpartition("ORDER BY")[2].rpartition("LIMIT")[0]
    assert ordering.rstrip().endswith("reports.created_at DESC NULLS LAST, reports.id")


def test_threat_types_with_equal_counts_are_read_in_name_order(
    engine: Engine, service: ReportStorageService
) -> None:
    executed: list[str] = []

    @event.listens_for(engine, "before_cursor_execute")
    def record(_conn, _cursor, statement, _parameters, _context, _executemany):
        executed.append(statement)

    service.get_threat_type_stats(user_id="analyst")

    # SQLite groups in name order anyway; PostgreSQL needs the query to ask for it.
    assert executed[0].rstrip().endswith("ORDER BY reports.threat_type")
