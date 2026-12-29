"""A repeated report list reads and checks only the report versions it has not seen."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from datetime import datetime, timedelta, timezone
from threading import Barrier, Event
from types import SimpleNamespace
from typing import Any, cast
import uuid

from httpx import ASGITransport, AsyncClient
import pytest
from sqlalchemy import create_engine, event, insert, text, update
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from src.api import main as api
from src.auth.supabase_auth import AuthenticatedUser
from src.core.evidence_admissibility import ContentPolicyExclusion
from src.core.report_content_policy import ARTIFACT_POLICY_VERSION
from src.domain.reports import READER_STATE_VERSION
from src.storage import checked_reports, report_queries
from src.storage.checked_reports import CheckedReports, ReportVersion
from src.storage.models import Report, ReportArtifact, ReportDispositionEvent
from src.storage.report_service import ReportStorageService
from tests.conftest import build_threat_profile_data
from tests.test_analytics_assessment_fields import add_jsonb_functions

ANALYST = AuthenticatedUser(user_id="analyst", email="analyst@example.com", metadata={})
OTHER = AuthenticatedUser(user_id="other", email="other@example.com", metadata={})
NEWCOMER = AuthenticatedUser(user_id="newcomer", email="new@example.com", metadata={})
ADMIN = AuthenticatedUser(user_id="admin", email="admin@example.com", metadata={"role": "admin"})
PROMOTION = "[Virtual Event] Register now"
FULL_RECORD_COLUMNS = ("reports.threat_data", "reports.web_sources")


def add_report(conn: Connection, name: str, owner: str = "analyst", **columns: Any) -> uuid.UUID:
    """Store one evaluated report, with an allowed decision for its Markdown if it has any."""

    report_id = uuid.uuid4()
    markdown_key = f"reports/{report_id}/report.md"
    values: dict[str, Any] = {
        "id": report_id,
        "tool_name": name,
        "threat_type": "backdoor",
        "user_id": owner,
        "status": "completed",
        "created_at": datetime.now(timezone.utc) - timedelta(minutes=5),
        "threat_data": build_threat_profile_data(),
        "web_sources": [{"title": "Vendor report", "url": "https://example.com/report"}],
        "evidence_admissibility": {"schemaVersion": "1", "status": "passed"},
        "quality_score": 4.5,
        "quality_assessment": {
            "evaluation_schema_version": 2,
            "verdict": "pass",
            "summary": {"checks_passed": 9, "checks_total": 9, "blocking_failures": 0},
        },
        "evaluation_status": "completed",
        "evaluation_attempts": 1,
        "synthesis_route": {"provider": "openrouter", "model": "example", "used_fallback": False},
        "content_preview": f"{name} preview",
        "review_status": "reviewable",
        "reader_state_version": READER_STATE_VERSION,
        "eligible_for_judgment": True,
        "eligible_for_acceptance": True,
        "eligible_for_handoff": False,
        "markdown_s3_key": markdown_key,
    }
    values |= columns
    conn.execute(insert(Report).values(**values))
    if values["markdown_s3_key"]:
        conn.execute(
            insert(ReportArtifact).values(
                report_id=report_id,
                kind="markdown",
                s3_key=markdown_key,
                policy_status="allowed",
                policy_version=ARTIFACT_POLICY_VERSION,
            )
        )
    return report_id


def add_judgment(
    conn: Connection,
    report_id: uuid.UUID,
    disposition: str,
    note: str = "Checked.",
    attempt: int = 1,
) -> None:
    conn.execute(
        insert(ReportDispositionEvent).values(
            id=uuid.uuid4(),
            report_id=report_id,
            reviewer_user_id="analyst",
            disposition=disposition,
            note=note,
            evaluation_attempt=attempt,
            created_at=datetime.now(timezone.utc),
        )
    )


class ListReader:
    """Call the API as a signed-in user; record the SQL sent and the records checked."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, manager: Any, engine: Engine):
        self.service = ReportStorageService.__new__(ReportStorageService)
        self.service.db_manager = manager
        self.statements: list[str] = []
        self.checks = 0
        check = api.assert_public_fields_allowed

        def count_check(report: dict[str, Any]) -> None:
            self.checks += 1
            check(report)

        monkeypatch.setattr(api, "report_service", self.service)
        monkeypatch.setattr(api, "assert_public_fields_allowed", count_check)
        monkeypatch.setitem(api.app.dependency_overrides, api.verify_jwt_token, lambda: self.user)
        self.user = ANALYST

        @event.listens_for(engine, "before_cursor_execute")
        def record(_conn, _cursor, statement, _parameters, _context, _executemany):
            self.statements.append(statement)

    def call(
        self,
        path: str,
        user: AuthenticatedUser = ANALYST,
        *,
        method: str = "GET",
        status: int = 200,
    ) -> dict[str, Any]:
        async def send():
            transport = ASGITransport(app=api.app)
            async with AsyncClient(transport=transport, base_url="http://test") as client:
                return await client.request(method, path, json={} if method == "POST" else None)

        self.user = user
        self.statements.clear()
        self.checks = 0
        response = asyncio.run(send())
        assert response.status_code == status, response.text
        return response.json()

    def call_uncached(self, path: str, user: AuthenticatedUser = ANALYST) -> dict[str, Any]:
        """Answer from full records only, as databases without row versions do."""

        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(report_queries, "_has_row_versions", lambda _: False)
            return self.call(path, user)

    def warm(self, path: str = "/api/reports", user: AuthenticatedUser = ANALYST) -> dict[str, Any]:
        """Repeat a request until it needs no full record."""

        first = self.call(path, user)
        assert self.call(path, user) == first
        assert (self.full_record_reads, self.checks) == (0, 0)
        return first

    def listed(self, user: AuthenticatedUser = ANALYST) -> list[str]:
        return sorted(row["tool_name"] for row in self.call("/api/reports", user)["reports"])

    @property
    def full_record_reads(self) -> int:
        return sum(
            any(column in statement for column in FULL_RECORD_COLUMNS)
            for statement in self.statements
        )


@pytest.fixture
def engine() -> Iterator[Engine]:
    """SQLite has no row versions, so a trigger maintains the column PostgreSQL provides."""

    # Requests run in worker threads, which must share the one in-memory database.
    engine = create_engine(
        "sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False}
    )
    event.listen(engine, "connect", add_jsonb_functions)
    with engine.begin() as conn:
        for model in (Report, ReportArtifact, ReportDispositionEvent):
            table = model.__table__
            columns = [f'"{column.name}"' for column in table.columns]
            if model is Report:
                columns.append("xmin DEFAULT 1")
            conn.execute(text(f'CREATE TABLE "{table.name}" ({", ".join(columns)})'))
        conn.execute(
            text(
                "CREATE TRIGGER new_version AFTER UPDATE ON reports "
                "BEGIN UPDATE reports SET xmin = OLD.xmin + 1 WHERE id = NEW.id; END"
            )
        )
    yield engine
    engine.dispose()


@pytest.fixture
def reader(monkeypatch: pytest.MonkeyPatch, engine: Engine) -> ListReader:
    monkeypatch.setattr(report_queries, "_has_row_versions", lambda _session: True)
    manager = SimpleNamespace(get_read_session=lambda: Session(engine))
    return ListReader(monkeypatch, cast(Any, manager), engine)


@pytest.mark.parametrize(("path", "method"), [("/api/reports", "GET"), ("/api/search", "POST")])
def test_repeated_list_reads_and_checks_no_full_record(
    engine: Engine, reader: ListReader, path: str, method: str
) -> None:
    with engine.begin() as conn:
        add_report(conn, "Clean")
        add_report(conn, "Promotion", threat_data={"toolOverview": {"description": PROMOTION}})
    first = reader.call(path, method=method)
    assert (reader.full_record_reads, reader.checks) == (1, 2)

    second = reader.call(path, method=method)

    assert second == first
    assert [row["tool_name"] for row in second["reports"]] == ["Clean"]
    assert second["pagination"]["excluded_on_page"] == 1
    assert (reader.full_record_reads, reader.checks) == (0, 0)


def add_reports_to_page(conn: Connection) -> None:
    """Three readable reports of the analyst, a withheld one, and two of another user.

    The analyst's last report has no Markdown, so no decision either, and still counts.
    """

    # Judged in reverse, so the order of the judgments cannot pass for that of the list.
    reports: dict[str, dict[str, Any]] = {"C": {"markdown_s3_key": None}, "B": {}, "A": {}}
    for name, columns in reports.items():
        add_judgment(conn, add_report(conn, name, **columns), "accepted")
    for name in "XY":
        add_judgment(conn, add_report(conn, name, owner="other"), "rejected")
    withheld = add_report(conn, "AA")
    conn.execute(
        update(ReportArtifact)
        .where(ReportArtifact.report_id == withheld)
        .values(policy_status="excluded")
    )


# User, page, listed reports, total, statements of the first and of a repeated request.
PAGES: dict[str, tuple[AuthenticatedUser, str, list[str], int, tuple[int, int]]] = {
    "full-page": (ANALYST, "limit=2", ["A", "B"], 3, (2, 1)),
    "full-last-page": (ANALYST, "limit=1&page=3", ["C"], 3, (2, 1)),
    "short-last-page": (ANALYST, "limit=2&page=2", ["C"], 3, (2, 1)),
    "past-the-end": (ANALYST, "limit=2&page=3", [], 3, (2, 2)),
    "other-user": (OTHER, "limit=1", ["X"], 2, (2, 1)),
    "admin": (ADMIN, "limit=4", ["A", "B", "C", "X"], 5, (2, 1)),
    "no-reports": (NEWCOMER, "limit=2", [], 0, (1, 1)),
}


@pytest.mark.parametrize("path", ["/api/reports", "/api/search"])
@pytest.mark.parametrize(
    ("user", "page", "names", "total", "statements"), PAGES.values(), ids=PAGES
)
def test_page_judgments_and_total_take_one_statement(
    engine: Engine,
    reader: ListReader,
    path: str,
    user: AuthenticatedUser,
    page: str,
    names: list[str],
    total: int,
    statements: tuple[int, int],
) -> None:
    """Full records take one more. Only a page past the end needs a separate count."""

    with engine.begin() as conn:
        add_reports_to_page(conn)
    method = "POST" if path == "/api/search" else "GET"
    for expected_statements in statements:
        listed = reader.call(f"{path}?{page}&sort_by=tool_name&sort_order=asc", user, method=method)
        assert [row["tool_name"] for row in listed["reports"]] == names
        assert listed["pagination"]["total"] == total
        assert len(reader.statements) == expected_statements


def test_judgments_of_reports_off_the_page_are_not_read(engine: Engine, reader: ListReader) -> None:
    with engine.begin() as conn:
        add_report(conn, "A")
        add_judgment(conn, add_report(conn, "B"), "rejected", PROMOTION)
        add_judgment(conn, add_report(conn, "A", owner="other"), "rejected", PROMOTION)

    [row] = reader.call("/api/reports?limit=1&sort_by=tool_name&sort_order=asc")["reports"]

    assert (row["tool_name"], row["analyst_disposition"]) == ("A", "unreviewed")


def add_reports_with_histories(conn: Connection) -> None:
    """Two reports with three judgments each, stored newest first."""

    judged_at = datetime(2026, 12, 1, tzinfo=timezone.utc)
    # The last two were saved at the same moment, so their IDs decide.
    history = [(1, 9, "accepted"), (2, 1, "needs_revision"), (2, 2, "rejected")]
    for index, name in enumerate("AB"):
        report_id = add_report(conn, name)
        for day, number, disposition in reversed(history):
            conn.execute(
                insert(ReportDispositionEvent).values(
                    id=uuid.UUID(int=10 * index + number),
                    report_id=report_id,
                    reviewer_user_id="analyst",
                    disposition=disposition,
                    evaluation_attempt=1,
                    created_at=judged_at + timedelta(days=day),
                )
            )


def assert_histories_are_oldest_first(service: ReportStorageService) -> None:
    for _ in range(2):
        reports, total = service.list_reports_page(
            limit=2, sort_by="tool_name", sort_order="asc", checked_reports=api.checked_reports
        )
        assert (len(reports), total) == (2, 2)
        for report in reports:
            assert report["analyst_disposition"] == "rejected"
            assert [event["disposition"] for event in report["disposition_history"]] == [
                "accepted",
                "needs_revision",
                "rejected",
            ]
        assert len(api._project_report_collection(reports)[0]) == 2


def test_judgments_are_read_oldest_first_without_repeating_their_report(
    engine: Engine, reader: ListReader
) -> None:
    with engine.begin() as conn:
        add_reports_with_histories(conn)

    assert_histories_are_oldest_first(reader.service)
    assert reader.full_record_reads == 1


@pytest.mark.parametrize(
    "change",
    [
        pytest.param("UPDATE reports SET user_id = 'other' WHERE tool_name = 'A'", id="owner"),
        pytest.param(
            "UPDATE report_artifacts SET policy_status = 'excluded' "
            "WHERE report_id = (SELECT id FROM reports WHERE tool_name = 'A')",
            id="content-policy",
        ),
    ],
)
def test_full_records_are_read_under_the_same_filters_as_their_page(
    engine: Engine, reader: ListReader, change: str
) -> None:
    with engine.begin() as conn:
        for name in "AB":
            add_report(conn, name)
        # Without new row versions, only the filters can notice the change.
        conn.execute(text("DROP TRIGGER new_version"))
    pending = [change]

    @event.listens_for(engine, "before_cursor_execute")
    def change_before_records(conn, _cursor, statement, _parameters, _context, _executemany):
        if any(column in statement for column in FULL_RECORD_COLUMNS) and pending:
            conn.connection.cursor().execute(pending.pop())

    listed = reader.call("/api/reports")

    assert not pending
    assert [row["tool_name"] for row in listed["reports"]] == ["B"]
    # The report left the page itself; it was not withheld from it afterwards.
    assert (listed["pagination"]["total"], listed["pagination"]["excluded_on_page"]) == (1, 0)


def test_request_that_waited_starts_over_with_what_was_checked_meanwhile(
    monkeypatch: pytest.MonkeyPatch, engine: Engine, reader: ListReader
) -> None:
    with engine.begin() as conn:
        add_report(conn, "Shown")
        hidden = add_report(conn, "Hidden")
        add_judgment(conn, hidden, "accepted")
    waits = []

    def wait(before_waiting: Callable[[], object]) -> bool:
        waits.append(len(waits))
        if waits != [0]:
            return False
        before_waiting()
        rows = reader.service.list_reports(checked_reports=api.checked_reports)
        assert len(api._project_report_collection(rows)[0]) == 2
        with engine.begin() as conn:
            conn.execute(ReportDispositionEvent.__table__.update().values(note=PROMOTION))
        reader.statements.clear()
        return True

    monkeypatch.setattr(api.checked_reports, "wait_to_load", wait)

    assert reader.listed() == ["Shown"]
    assert reader.full_record_reads == 0


def test_only_a_changed_report_is_read_again(engine: Engine, reader: ListReader) -> None:
    with engine.begin() as conn:
        changed = add_report(conn, "Changed")
        add_report(conn, "Same")
    reader.call("/api/reports")
    with engine.begin() as conn:
        conn.execute(
            Report.__table__.update()
            .where(Report.__table__.c.id == changed)
            .values(threat_data={"toolOverview": {"description": PROMOTION}})
        )

    assert reader.listed() == ["Same"]
    assert (reader.full_record_reads, reader.checks) == (1, 1)


def test_judgment_of_a_later_evaluation_attempt_is_listed_at_once(
    engine: Engine, reader: ListReader
) -> None:
    """A judgment need not change the report row, so its version alone cannot show it."""

    with engine.begin() as conn:
        report_id = add_report(conn, "Judged", evaluation_attempts=2)
        add_judgment(conn, report_id, "accepted", attempt=1)
    [before] = reader.warm()["reports"]
    with engine.begin() as conn:
        add_judgment(conn, report_id, "rejected", attempt=2)

    [after] = reader.call("/api/reports")["reports"]

    assert (before["analyst_disposition"], after["analyst_disposition"]) == (
        "unreviewed",
        "rejected",
    )


def test_tied_reports_keep_their_fixed_order(engine: Engine, reader: ListReader) -> None:
    newest = datetime.now(timezone.utc)
    with engine.begin() as conn:
        for age, name in ((3, "Oldest"), (1, "Newest"), (2, "Middle")):
            add_report(conn, name, created_at=newest - timedelta(days=age))
    path = "/api/reports?sort_by=quality_score&sort_order=asc"

    for listed in (reader.call(path), reader.warm(path)):
        assert [row["tool_name"] for row in listed["reports"]] == ["Newest", "Middle", "Oldest"]
    # Once to choose the page, and again to number the reports on it.
    [page] = reader.statements
    for rows in ("matching", "page_rows"):
        assert f"{rows}.created_at DESC NULLS LAST, {rows}.id" in page


def test_page_statement_keeps_wide_columns_out_of_its_sorts(
    engine: Engine, reader: ListReader
) -> None:
    """Evaluations can take kilobytes, so sorting rows that hold them would spill to disk."""

    with engine.begin() as conn:
        add_report(conn, "A")
    reader.warm("/api/reports?limit=1&sort_by=evaluation_verdict")

    [page] = reader.statements
    sort_key, filtered_and_sorted = page.split("FROM reports", 1)
    assert "quality_assessment" in sort_key
    assert "quality_assessment" not in filtered_and_sorted


def test_only_a_page_with_a_total_counts_its_reports(engine: Engine, reader: ListReader) -> None:
    with engine.begin() as conn:
        for name in "AB":
            add_report(conn, name)
    reader.warm("/api/reports?limit=1")
    assert "count(" in reader.statements[0]
    reader.statements.clear()

    assert len(reader.service.list_reports(limit=1, checked_reports=api.checked_reports)) == 1

    assert "count(" not in reader.statements[0]


def test_database_without_row_versions_reads_every_record_again(
    monkeypatch: pytest.MonkeyPatch, engine: Engine
) -> None:
    manager = SimpleNamespace(get_read_session=lambda: Session(engine))
    reader = ListReader(monkeypatch, cast(Any, manager), engine)
    with engine.begin() as conn:
        add_report(conn, "Clean")
    for _ in range(2):
        assert reader.listed() == ["Clean"]
        assert (reader.full_record_reads, reader.checks) == (1, 1)


def version_of(number: int, xmin: str = "1") -> ReportVersion:
    return ReportVersion(uuid.UUID(int=number), xmin, "unreviewed")


def record_of(number: int, **values: Any) -> dict[str, Any]:
    """A stored record as storage returns it for a version that was not checked."""

    return {
        **dict.fromkeys(("quality_score", "processing_time_ms", "created_at", "threat_type")),
        "id": str(uuid.UUID(int=number)),
        "tool_name": f"Report {number}",
        "synthesis_route": {"model": "example"},
        "generation_route": None,
        "disposition_history": [],
        "_report_version": version_of(number),
        **values,
    }


def list_fields(record: dict[str, Any]) -> dict[str, Any]:
    return {"id": record["id"], "generation_failure": {"checks": [{"code": record["tool_name"]}]}}


def refuse(_record: dict[str, Any]) -> dict[str, Any]:
    raise AssertionError("checked again")


def test_least_recently_listed_reports_are_dropped_at_the_limit() -> None:
    checked = CheckedReports(max_reports=2)
    for number in (1, 2):
        checked.project(record_of(number), list_fields)
    checked.find([version_of(1)])
    checked.project(record_of(3), list_fields)

    found = checked.find(version_of(number) for number in (1, 2, 3))

    assert sorted(report_id.int for report_id in found) == [1, 3]


def test_callers_cannot_change_a_kept_result() -> None:
    checked = CheckedReports()

    def listed() -> tuple[dict[str, Any], dict[str, Any]]:
        [entry] = checked.find([version_of(1)]).values()
        return checked.project({"_checked_report": entry, "disposition_history": []}, refuse)

    returned = [checked.project(record_of(1), list_fields)]
    expected = repr(returned[0])
    for _ in range(2):
        columns, fields = returned[-1]
        columns["synthesis_route"]["model"] = fields["id"] = "changed"
        fields["generation_failure"]["checks"][0]["code"] = "changed"
        returned.append(listed())
        assert repr(returned[-1]) == expected


def test_failures_and_oversized_results_are_not_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    checked = CheckedReports()

    def fail(_record: dict[str, Any]) -> dict[str, Any]:
        raise ValueError("malformed")

    def exclude(_record: dict[str, Any]) -> dict[str, Any]:
        raise ContentPolicyExclusion("excluded")

    with pytest.raises(ValueError, match="malformed"):
        checked.project(record_of(1), fail)
    with pytest.raises(ContentPolicyExclusion):
        checked.project(record_of(2, disposition_history=[{"note": PROMOTION}]), exclude)
    monkeypatch.setattr(checked_reports, "MAX_CHECKED_REPORT_CHARS", 500)
    checked.project(record_of(3, tool_name="x" * 500), list_fields)
    checked.project(record_of(4), lambda _record: {"content_preview": "x" * 500})
    assert checked.find(version_of(number) for number in (1, 2, 3, 4)) == {}

    with pytest.raises(ContentPolicyExclusion):
        checked.project(record_of(5), exclude)
    [entry] = checked.find([version_of(5)]).values()
    with pytest.raises(ContentPolicyExclusion):
        checked.project({"_checked_report": entry, "disposition_history": []}, refuse)


def nothing() -> None:
    pass


def test_only_a_few_requests_load_records_at_once(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(checked_reports, "MAX_LOADING_REQUESTS", 2)
    checked = CheckedReports()
    both_loading = Barrier(3)
    finish = Event()

    def load(fail: bool) -> bool:
        with checked.request():
            waited = checked.wait_to_load(nothing)
            assert checked.wait_to_load(nothing) is False  # One request takes one slot.
            both_loading.wait(5)
            finish.wait(5)
            if fail:
                raise ValueError("malformed")
        return waited

    def load_later() -> bool:
        with checked.request():
            return checked.wait_to_load(nothing)

    with ThreadPoolExecutor(max_workers=3) as pool:
        first = [pool.submit(load, fail) for fail in (False, True)]
        both_loading.wait(5)
        later = pool.submit(load_later)
        with pytest.raises(TimeoutError):
            later.result(0.05)
        # Work outside a list request has no slot to give back, so it never takes one.
        assert checked.wait_to_load(nothing) is False
        finish.set()
        assert later.result(5) is True
        assert first[0].result(5) is False
        with pytest.raises(ValueError, match="malformed"):
            first[1].result(5)
    # The failed request gave its slot back too.
    with checked.request():
        assert checked.wait_to_load(nothing) is False
        assert another_can_load(checked)


def test_eight_requests_load_at_once_and_the_ninth_waits(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(checked_reports, "MAX_LOADING_WAIT_SECONDS", 0.01)
    checked = CheckedReports()
    all_loading = Barrier(9)
    finish = Event()

    def load() -> bool:
        with checked.request():
            waited = checked.wait_to_load(nothing)
            all_loading.wait(5)
            finish.wait(5)
        return waited

    with ThreadPoolExecutor(max_workers=8) as pool:
        loading = [pool.submit(load) for _ in range(8)]
        all_loading.wait(5)
        assert another_can_load(checked) is False
        finish.set()
        assert [request.result(5) for request in loading] == [False] * 8


def test_stuck_requests_delay_others_only_for_a_limited_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(checked_reports, "MAX_LOADING_REQUESTS", 1)
    monkeypatch.setattr(checked_reports, "MAX_LOADING_WAIT_SECONDS", 0.01)
    checked = CheckedReports()
    with checked.request():
        assert checked.wait_to_load(nothing) is False
        with ThreadPoolExecutor(max_workers=1) as pool:

            def load_past_the_stuck_one() -> tuple[bool, bool]:
                with checked.request():
                    return checked.wait_to_load(nothing), checked.wait_to_load(nothing)

            # It waits once, then loads without a slot and has none to give back.
            assert pool.submit(load_past_the_stuck_one).result(5) == (True, False)
        assert another_can_load(checked) is False
    assert another_can_load(checked) is True


def another_can_load(checked: CheckedReports) -> bool:
    """Whether another request can still load without waiting."""

    def load() -> bool:
        with checked.request():
            return not checked.wait_to_load(nothing)

    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(load).result(5)


def test_concurrent_requests_get_their_own_reports() -> None:
    checked = CheckedReports(max_reports=8)

    def request(step: int) -> bool:
        number = step % 24
        entry = checked.find([version_of(number)]).get(uuid.UUID(int=number))
        record = record_of(number) if entry is None else {"_checked_report": entry}
        columns, fields = checked.project(record, list_fields)
        return columns["id"] == fields["id"] == str(uuid.UUID(int=number))

    with ThreadPoolExecutor(max_workers=16) as pool:
        assert all(pool.map(request, range(2_000)))
    assert len(checked.find(version_of(number) for number in range(24))) == 8
