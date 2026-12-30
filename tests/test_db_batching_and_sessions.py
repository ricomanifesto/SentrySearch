"""Regression tests for schema batching, read sessions, S3 boundaries, and lock scoping."""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, cast
import uuid

from httpx import ASGITransport, AsyncClient
import pytest
from sqlalchemy import create_engine, event, text
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from src.api import main as api_main
from src.auth.supabase_auth import AuthenticatedUser
from src.core.markdown_generator import generate_markdown
from src.core.report_content_policy import ARTIFACT_POLICY_VERSION
from src.core.source_ledger import canonicalize_profile_sources
from src.domain.report_idempotency import derive_idempotent_report_id
from src.storage import schema
from src.storage.database import DatabaseManager
from src.storage.models import Base, Report, ReportArtifact, ReportDispositionEvent
from src.storage.report_service import ReportStorageService
from tests.test_analytics_assessment_fields import add_jsonb_functions

ANALYST = AuthenticatedUser(
    user_id="analyst-batch",
    email="analyst@example.com",
    metadata={"role": "analyst"},
)


# ---------------------------------------------------------------------------
# 1. Schema Check & Readiness Probe Consolidation
# ---------------------------------------------------------------------------


def test_require_schema_batches_set_config_and_all_table_column_checks_into_four_statements():
    executed_sql: list[str] = []
    expected_revisions = [(rev.version, rev.checksum) for rev in schema.REVISIONS]

    class FakeConnection:
        invalidated = False

        def execute(self, statement: Any):
            sql = str(statement.compile(dialect=postgresql.dialect()))
            executed_sql.append(sql)
            if "sentrysearch_schema_migrations" in sql:
                return SimpleNamespace(all=lambda: list(expected_revisions))
            return SimpleNamespace(all=lambda: [])

    class FakeEngine:
        @contextmanager
        def begin(self):
            yield FakeConnection()

    schema.require_schema(cast(Any, FakeEngine()))

    assert len(executed_sql) == 4
    assert executed_sql[0] == "SET TRANSACTION READ ONLY"
    assert "set_config('search_path', 'public', true)" in executed_sql[1]
    assert "set_config('statement_timeout', '2s', true)" in executed_sql[1]
    assert "set_config('lock_timeout', '250ms', true)" in executed_sql[1]
    assert "FROM sentrysearch_schema_migrations" in executed_sql[2]

    combined_column_sql = executed_sql[3]
    for table in Base.metadata.sorted_tables:
        assert f"FROM {table.name}" in combined_column_sql
        for column in table.columns:
            assert f"{table.name}.{column.name}" in combined_column_sql
    assert combined_column_sql.count("LIMIT") == len(Base.metadata.sorted_tables)

    # Tampered migration checksum fails closed.
    class TamperedConnection(FakeConnection):
        def execute(self, statement: Any):
            sql = str(statement.compile(dialect=postgresql.dialect()))
            if "sentrysearch_schema_migrations" in sql:
                tampered = [(rev.version, "bad-checksum") for rev in schema.REVISIONS]
                return SimpleNamespace(all=lambda: tampered)
            return SimpleNamespace(all=lambda: [])

    class TamperedEngine:
        @contextmanager
        def begin(self):
            yield TamperedConnection()

    with pytest.raises(RuntimeError, match="Storage schema unavailable or incompatible"):
        schema.require_schema(cast(Any, TamperedEngine()))


def test_check_columns_executes_single_statement_on_sqlite_and_fails_on_missing_column_or_table():
    engine = create_engine("sqlite:///:memory:")
    try:
        with engine.begin() as conn:
            for table in Base.metadata.sorted_tables:
                cols = ", ".join(f'"{col.name}" TEXT' for col in table.columns)
                conn.execute(text(f'CREATE TABLE "{table.name}" ({cols})'))

        executed: list[str] = []

        def record_sql(_conn, _cursor, statement, _parameters, _context, _executemany):
            executed.append(statement)

        event.listen(engine, "before_cursor_execute", record_sql)
        try:
            with engine.connect() as conn:
                schema._check_columns(conn)
            assert len(executed) == 1

            # Drop one mapped column by recreating report_claims without `value`.
            with engine.begin() as conn:
                claims_table = Base.metadata.tables["report_claims"]
                remaining_cols = ", ".join(
                    f'"{col.name}" TEXT' for col in claims_table.columns if col.name != "value"
                )
                conn.execute(text('DROP TABLE "report_claims"'))
                conn.execute(text(f'CREATE TABLE "report_claims" ({remaining_cols})'))

            with engine.connect() as conn:
                with pytest.raises(OperationalError):
                    schema._check_columns(conn)

            # Restore report_claims and drop report_artifacts to prove missing tables fail closed.
            with engine.begin() as conn:
                claims_table = Base.metadata.tables["report_claims"]
                all_cols = ", ".join(f'"{col.name}" TEXT' for col in claims_table.columns)
                conn.execute(text('DROP TABLE "report_claims"'))
                conn.execute(text(f'CREATE TABLE "report_claims" ({all_cols})'))
                conn.execute(text('DROP TABLE "report_artifacts"'))

            with engine.connect() as conn:
                with pytest.raises(OperationalError):
                    schema._check_columns(conn)
        finally:
            event.remove(engine, "before_cursor_execute", record_sql)
    finally:
        engine.dispose()


def test_probe_schema_and_readiness_endpoint_distinguish_connectivity_from_schema(monkeypatch):
    expected_revisions = [(rev.version, rev.checksum) for rev in schema.REVISIONS]

    # 1. Connection failure -> (False, None).
    class DisconnectedEngine:
        @contextmanager
        def begin(self):
            raise RuntimeError("connection refused")
            yield  # pragma: no cover

    assert schema.probe_schema(cast(Any, DisconnectedEngine())) == (False, None)

    # 2. Connected but schema incompatible -> (True, False).
    class IncompatibleConnection:
        invalidated = False

        def execute(self, statement: Any):
            sql = str(statement.compile(dialect=postgresql.dialect()))
            if "sentrysearch_schema_migrations" in sql:
                return SimpleNamespace(all=lambda: [])
            return SimpleNamespace(all=lambda: [])

    class IncompatibleEngine:
        @contextmanager
        def begin(self):
            yield IncompatibleConnection()

    assert schema.probe_schema(cast(Any, IncompatibleEngine())) == (True, False)

    # 3. Connection dropped mid-check -> (False, None).
    class DroppedConnection:
        invalidated = True

        def execute(self, _statement: Any):
            raise RuntimeError("server closed the connection unexpectedly")

    class DroppedEngine:
        @contextmanager
        def begin(self):
            yield DroppedConnection()

    assert schema.probe_schema(cast(Any, DroppedEngine())) == (False, None)

    # 4. Connected and compatible -> (True, True).
    class HealthyConnection:
        invalidated = False

        def execute(self, statement: Any):
            sql = str(statement.compile(dialect=postgresql.dialect()))
            if "sentrysearch_schema_migrations" in sql:
                return SimpleNamespace(all=lambda: list(expected_revisions))
            return SimpleNamespace(all=lambda: [])

    class HealthyEngine:
        @contextmanager
        def begin(self):
            yield HealthyConnection()

    assert schema.probe_schema(cast(Any, HealthyEngine())) == (True, True)

    # 5. Unpatched default API readiness uses probe_readiness() without calling test_connection().
    for target, attr in (
        (api_main.report_service, "test_connection"),
        (api_main.db_manager, "test_connection"),
        (api_main.db_manager, "check_schema"),
        (api_main.db_manager, "require_schema"),
    ):
        if attr in vars(target):
            monkeypatch.delitem(vars(target), attr)
    monkeypatch.setattr(
        DatabaseManager,
        "test_connection",
        lambda self: (_ for _ in ()).throw(
            AssertionError("test_connection must not run on single-session readiness probe")
        ),
    )
    monkeypatch.setattr(DatabaseManager, "probe_readiness", lambda self: (True, True))

    assert api_main._probe_readiness_sync() == (True, True)
    response = asyncio.run(api_main.readiness_check())
    assert response == {"status": "ready", "database": "connected", "schema": "compatible"}


# ---------------------------------------------------------------------------
# 2. Read-Only Session Lifecycle & S3 Download Boundary
# ---------------------------------------------------------------------------


def test_database_manager_get_read_session_uses_autocommit_and_closes_without_commit():
    events: list[Any] = []
    autocommit_engine = object()

    class TrackingEngine:
        def execution_options(self, **options: Any) -> object:
            events.append(options)
            return autocommit_engine

    class TrackingSession:
        def __init__(self, *, bind: Any) -> None:
            assert bind is autocommit_engine
            events.append("open")

        def commit(self) -> None:
            events.append("commit")

        def rollback(self) -> None:
            events.append("rollback")

        def close(self) -> None:
            events.append("close")

    manager = DatabaseManager.__new__(DatabaseManager)
    manager.engine = cast(Any, TrackingEngine())
    manager.SessionLocal = cast(Any, TrackingSession)
    # Local cleanup still runs, but an autocommit connection sends no ROLLBACK for it.
    lifecycle = [{"isolation_level": "AUTOCOMMIT"}, "open", "rollback", "close"]

    with manager.get_read_session() as session:
        assert isinstance(session, TrackingSession)
    assert events == lifecycle

    events.clear()
    with pytest.raises(ValueError, match="boom"):
        with manager.get_read_session():
            raise ValueError("boom")
    assert events == lifecycle


@pytest.fixture
def sqlite_manager():
    """A real engine and sessions over one shared connection, holding every mapped table."""
    engine = create_engine(
        "sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False}
    )
    engine.dialect.supports_native_uuid = True  # Keep report IDs as the strings routes pass.

    @event.listens_for(engine, "connect")
    def add_width_bucket(connection: Any, _record: Any) -> None:
        connection.create_function(
            "width_bucket",
            4,
            lambda value, low, high, count: int((value - low) / (high - low) * count) + 1,
        )

    event.listen(engine, "connect", add_jsonb_functions)
    with engine.begin() as conn:
        for table in Base.metadata.sorted_tables:
            columns = ", ".join(f'"{column.name}"' for column in table.columns)
            conn.execute(text(f'CREATE TABLE "{table.name}" ({columns})'))
    manager = DatabaseManager.__new__(DatabaseManager)
    manager.engine = engine
    manager.SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    try:
        yield manager
    finally:
        engine.dispose()


def test_write_session_after_autocommit_read_is_transactional_on_the_same_connection(
    sqlite_manager,
):
    def driver_connection(session: Session) -> Any:
        return session.connection().connection.driver_connection

    with sqlite_manager.get_read_session() as session:
        reader = driver_connection(session)
        assert reader.isolation_level is None  # sqlite3's autocommit mode

    insert = text("INSERT INTO report_tags (tag) VALUES ('kept only if committed')")
    with pytest.raises(ValueError, match="abandon"):
        with sqlite_manager.get_session() as session:
            assert driver_connection(session) is reader
            assert reader.isolation_level is not None
            session.execute(insert)
            raise ValueError("abandon the write")

    with sqlite_manager.get_read_session() as session:
        assert session.scalar(text("SELECT count(*) FROM report_tags")) == 0


@pytest.mark.parametrize(
    "path", ["reserve_pending_report", "create_pending_report", "finalize_report"]
)
def test_report_saves_return_the_id_without_a_statement_after_the_commit(
    sqlite_manager, threat_profile_data, monkeypatch, path
):
    """SQLAlchemy expires a saved row, so reading even its ID would load the row again."""
    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = sqlite_manager
    service.s3_manager = cast(
        Any, SimpleNamespace(upload_markdown_report=lambda report_id, _content: f"{report_id}.md")
    )
    # SQLite has no row locks or READ COMMITTED; tests/storage_postgres.py runs admission.
    monkeypatch.setattr(service, "_lock_report_creation_admission", lambda *_: None)
    monkeypatch.setattr(service, "_enforce_report_creation_budget", lambda *_: None)
    report_id = str(uuid.uuid4())
    if path == "finalize_report":
        service.create_pending_report(report_id, "Example", ANALYST.id)

    log: list[str] = []
    event.listen(sqlite_manager.engine, "begin", lambda _conn: log.append("BEGIN"))
    event.listen(sqlite_manager.engine, "commit", lambda _conn: log.append("COMMIT"))
    event.listen(sqlite_manager.engine, "before_cursor_execute", lambda *args: log.append(args[2]))
    if path == "reserve_pending_report":
        key = "submission-key-0001"
        report_id = derive_idempotent_report_id(ANALYST.id, key)
        returned = service.reserve_pending_report(
            str(uuid.uuid4()),
            "Example",
            ANALYST.id,
            idempotency_key=key,
            request_fingerprint="fixture",
        ).report_id
    elif path == "create_pending_report":
        returned = service.create_pending_report(report_id, "Example", ANALYST.id)
    else:
        profile, sources = canonicalize_profile_sources(threat_profile_data)
        profile["evidenceAdmissibility"] = {"schemaVersion": "1", "status": "passed"}
        returned = service.finalize_report(
            report_id,
            {
                "tool_name": "Example",
                "threat_data": profile,
                "web_sources": sources,
                "markdown_content": generate_markdown(profile),
            },
        )

    assert returned == report_id
    last_write = max(i for i, sql in enumerate(log) if sql.startswith(("INSERT", "UPDATE")))
    assert log[last_write + 1 :] == ["COMMIT"]


def test_database_engine_disables_automatic_prepared_statements():
    class StopConnecting(Exception):
        pass

    manager = DatabaseManager()
    arguments: dict[str, Any] = {}

    @event.listens_for(manager.engine, "do_connect")
    def capture(_dialect: Any, _record: Any, _args: Any, cparams: dict[str, Any]) -> None:
        arguments.update(cparams)
        raise StopConnecting

    with pytest.raises(StopConnecting):
        manager.engine.connect()
    # Psycopg prepares after five runs by default; only an explicit None turns that off.
    assert arguments.get("prepare_threshold", "driver default") is None


def test_read_routes_issue_only_select_statements(sqlite_manager, monkeypatch):
    """Read sessions autocommit, so a stray write in one would be saved, not discarded."""
    report_id = str(uuid.uuid4())
    submission_key = "submission-key-0001"
    with sqlite_manager.get_session() as session:
        for key in (report_id, derive_idempotent_report_id(ANALYST.id, submission_key)):
            session.add(
                Report(
                    id=key,
                    tool_name="Synthetic loader",
                    category="malware",
                    threat_type="loader",
                    user_id=ANALYST.id,
                    status="completed",
                    quality_score=4.5,
                    created_at=datetime.now(timezone.utc),
                )
            )

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = sqlite_manager
    service.s3_manager = cast(Any, SimpleNamespace(delete_report_files=lambda _report_id: None))
    monkeypatch.setattr(api_main, "report_service", service)
    monkeypatch.setitem(
        api_main.app.dependency_overrides, api_main.verify_jwt_token, lambda: ANALYST
    )

    statements: list[tuple[bool, str]] = []

    @event.listens_for(sqlite_manager.engine, "before_cursor_execute")
    def record(conn: Any, _cursor: Any, statement: str, *_args: Any) -> None:
        in_read_session = conn.get_execution_options().get("isolation_level") == "AUTOCOMMIT"
        statements.append((in_read_session, statement.split()[0]))

    async def request(method: str, path: str, **kwargs: Any) -> None:
        async with AsyncClient(
            transport=ASGITransport(app=api_main.app), base_url="http://testserver"
        ) as client:
            response = await client.request(method, path, **kwargs)
        assert response.status_code == 200, f"{method} {path}: {response.text}"

    def assert_only_selects(source: str) -> None:
        assert statements, f"{source} ran no SQL"
        assert set(statements) == {(True, "SELECT")}, source
        statements.clear()

    for method, path, kwargs in (
        ("GET", "/api/reports", {}),
        ("GET", "/api/reports", {"params": {"query": "loader", "requires_action": True}}),
        ("POST", "/api/reports/batch", {"json": {"report_ids": [report_id]}}),
        ("GET", f"/api/reports/{report_id}", {}),
        ("GET", f"/api/reports/{report_id}/source-leads", {}),
        ("GET", f"/api/reports/idempotency/{submission_key}", {}),
        ("POST", "/api/search", {"json": {"query": "loader"}}),
        ("GET", "/api/search/filters", {}),
        ("GET", "/api/analytics", {}),
        ("GET", "/api/analytics/dashboard", {}),
    ):
        asyncio.run(request(method, path, **kwargs))
        assert_only_selects(f"{method} {path}")

    service.get_report_stats()
    assert_only_selects("get_report_stats")
    service.get_download_url(report_id, "trace", owner_user_id=ANALYST.id)
    assert_only_selects("get_download_url")
    service._discover_reconcile_targets(read_artifacts=True)
    assert_only_selects("_discover_reconcile_targets")

    # Deletion looks the report up in a read session, then deletes in a write session.
    asyncio.run(request("DELETE", f"/api/reports/{report_id}"))
    assert {verb for in_read_session, verb in statements if in_read_session} == {"SELECT"}
    assert (False, "DELETE") in statements


def test_get_report_and_get_reports_batch_close_read_session_before_s3_downloads():
    report_1 = Report(
        id="r-1",
        tool_name="Tool One",
        user_id="owner",
        status="completed",
        markdown_s3_key="r-1.md",
        trace_s3_key="r-1.json",
    )
    report_2 = Report(
        id="r-2",
        tool_name="Tool Two",
        user_id="owner",
        status="completed",
        markdown_s3_key="r-2.md",
        trace_s3_key="r-2.json",
    )
    state = {"session_open": False, "read_sessions": 0}
    s3_observations: list[tuple[str, bool]] = []

    class FakeQuery:
        def __init__(self, model: Any):
            self.model = model

        def filter(self, *_args: Any):
            return self

        def order_by(self, *_args: Any):
            return self

        def first(self):
            return report_1 if self.model is Report else None

        def all(self):
            if self.model is Report:
                return [report_1, report_2]
            return []

    class FakeSession:
        def query(self, model: Any):
            return FakeQuery(model)

    class FakeDB:
        def get_session(self):
            raise AssertionError("read methods must use get_read_session")

        @contextmanager
        def get_read_session(self):
            state["read_sessions"] += 1
            state["session_open"] = True
            try:
                yield FakeSession()
            finally:
                state["session_open"] = False

    def download_content(key: str) -> str:
        s3_observations.append((key, bool(state["session_open"])))
        if key.endswith(".json"):
            return f'{{"key": "{key}"}}'
        return f"# Content for {key}"

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, FakeDB())
    service.s3_manager = cast(Any, SimpleNamespace(download_content=download_content))

    single = service.get_report("r-1", include_content=True, owner_user_id="owner")
    assert single is not None
    assert single["markdown_content"] == "# Content for r-1.md"
    assert single["trace_data"] == {"key": "r-1.json"}
    assert state["read_sessions"] == 1
    assert s3_observations == [("r-1.md", False), ("r-1.json", False)]

    s3_observations.clear()
    batch = service.get_reports_batch(["r-2", "r-1"], include_content=True, owner_user_id="owner")
    assert [row["id"] for row in batch] == ["r-2", "r-1"]
    assert batch[0]["markdown_content"] == "# Content for r-2.md"
    assert batch[0]["trace_data"] == {"key": "r-2.json"}
    assert batch[1]["markdown_content"] == "# Content for r-1.md"
    assert batch[1]["trace_data"] == {"key": "r-1.json"}
    assert state["read_sessions"] == 2
    assert s3_observations == [
        ("r-2.md", False),
        ("r-2.json", False),
        ("r-1.md", False),
        ("r-1.json", False),
    ]


# ---------------------------------------------------------------------------
# 3. Single-Session Pagination & Analytics Endpoints
# ---------------------------------------------------------------------------


def test_list_search_analytics_and_dashboard_each_use_single_read_session(monkeypatch):
    now = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
    sample_report = Report(
        id="ad0a93e1-4d27-4388-83f0-c1c8fa688a50",
        tool_name="Cobalt Strike",
        category="malware",
        threat_type="post_exploitation_framework",
        created_at=now,
        quality_score=4.5,
        processing_time_ms=1200,
        status="completed",
        evaluation_status="completed",
        review_status="reviewable",
        evidence_admissibility_status="passed",
        claim_attribution_version="5",
        user_id=ANALYST.id,
        web_sources=[{"url": "https://example.test/advisory"}],
    )
    analytics_row = SimpleNamespace(
        created_at=now,
        quality_score=4.5,
        processing_time_ms=1200,
        status="completed",
        threat_type="post_exploitation_framework",
        generation_route=None,
        synthesis_route={"used_fallback": False},
        evaluation_status="completed",
        quality_assessment={"overall_score": 4.5, "summary": {"passed_sections": 4}},
        review_status="reviewable",
        evidence_admissibility_status="passed",
        generation_error_code=None,
        generation_failure_stage=None,
        analyst_disposition="accepted",
    )
    session_counts = {"read": 0}

    class FakeQuery:
        def __init__(self, columns: tuple[Any, ...]):
            self.columns = columns

        def filter(self, *_args: Any):
            return self

        def order_by(self, *_args: Any):
            return self

        def offset(self, *_args: Any):
            return self

        def limit(self, *_args: Any):
            return self

        def all(self):
            if len(self.columns) == 1 and self.columns[0] is Report:
                return [sample_report]
            if len(self.columns) == 1 and self.columns[0] is ReportDispositionEvent:
                return []
            return [analytics_row]

    class FakeSession:
        def query(self, *columns: Any):
            return FakeQuery(columns)

        def scalar(self, _statement: Any):
            return 1

        def execute(self, statement: Any):
            compiled = str(statement.compile(dialect=postgresql.dialect()))
            if "win_total_reports" in compiled:
                assert "width_bucket(" in compiled
                return SimpleNamespace(
                    mappings=lambda: SimpleNamespace(
                        all=lambda: [
                            {
                                "win_total_reports": 1,
                                "win_runs_this_week": 1,
                                "win_completed_reports_this_week": 1,
                                "win_failed_reports_this_week": 0,
                                "win_unresolved_reports": 0,
                                "rev_scored_reports": 1,
                                "rev_reconciled_attention": 0,
                                "rev_unreconciled_count": 0,
                                "rev_gate_passed_reports": 0,
                                "rev_gate_needs_enhancement_reports": 0,
                                "rev_gate_failed_reports": 0,
                                "rev_legacy_likert_reports": 1,
                                "qual_average": 4.5,
                                "qual_b0": 0,
                                "qual_b1": 0,
                                "qual_b2": 0,
                                "qual_b3": 0,
                                "qual_b4": 1,
                                "qual_total": 1,
                                "threat_type": "post_exploitation_framework",
                                "threat_type_count": 1,
                            }
                        ]
                    )
                )
            return SimpleNamespace(
                mappings=lambda: SimpleNamespace(
                    one=lambda: {
                        "total_reports": 1,
                        "reports_last_24h": 1,
                        "reports_last_7d": 1,
                        "reports_in_period": 1,
                        "unresolved_reports": 0,
                        "accepted_reports": 1,
                    }
                )
            )

    class FakeDB:
        def get_session(self):
            raise AssertionError("read endpoints must use get_read_session")

        @contextmanager
        def get_read_session(self):
            session_counts["read"] += 1
            yield FakeSession()

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, FakeDB())
    monkeypatch.setattr(api_main, "report_service", service)

    async def exercise_routes() -> (
        tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]
    ):
        api_main.app.dependency_overrides[api_main.verify_jwt_token] = lambda: ANALYST
        try:
            async with AsyncClient(
                transport=ASGITransport(app=api_main.app), base_url="http://testserver"
            ) as client:
                # 1. GET /api/reports -> 1 shared read session.
                session_counts["read"] = 0
                list_resp = await client.get("/api/reports")
                assert list_resp.status_code == 200
                assert session_counts["read"] == 1

                # 2. POST /api/search -> 1 shared read session.
                session_counts["read"] = 0
                search_resp = await client.post("/api/search", json={"query": "Cobalt"})
                assert search_resp.status_code == 200
                assert session_counts["read"] == 1

                # 3. GET /api/analytics -> 1 shared read session.
                session_counts["read"] = 0
                analytics_resp = await client.get("/api/analytics", params={"time_range": "30d"})
                assert analytics_resp.status_code == 200
                assert session_counts["read"] == 1

                # 4. GET /api/analytics/dashboard -> 1 shared read session.
                session_counts["read"] = 0
                dashboard_resp = await client.get("/api/analytics/dashboard")
                assert dashboard_resp.status_code == 200
                assert session_counts["read"] == 1

                return (
                    list_resp.json(),
                    search_resp.json(),
                    analytics_resp.json(),
                    dashboard_resp.json(),
                )
        finally:
            api_main.app.dependency_overrides.clear()

    list_result, search_result, analytics_result, dashboard_result = asyncio.run(exercise_routes())
    assert list_result["pagination"]["total"] == 1
    assert len(list_result["reports"]) == 1
    assert search_result["pagination"]["total"] == 1
    assert len(search_result["reports"]) == 1
    assert analytics_result["overview"]["total_reports"] == 1
    assert len(analytics_result["recent_activity"]) == 1
    assert dashboard_result["summary"]["total_reports"] == 1
    assert len(dashboard_result["recent_activity"]) == 1


# ---------------------------------------------------------------------------
# 4. Row-Lock Eager Loading, Batched Reconciliation Discovery & Admission Upsert
# ---------------------------------------------------------------------------


def test_locked_report_attaches_selectinload_for_all_seven_write_collections():
    captured_options: list[Any] = []
    for_update_called = False

    class FakeQuery:
        def options(self, *opts: Any):
            captured_options.extend(opts)
            return self

        def filter(self, *_args: Any):
            return self

        def with_for_update(self):
            nonlocal for_update_called
            for_update_called = True
            return self

        def first(self):
            return "locked-report"

    class FakeSession:
        def query(self, model: Any):
            assert model is Report
            return FakeQuery()

    result = ReportStorageService._locked_report(
        cast(Any, FakeSession()), "report-1", load_write_collections=True
    )
    assert result == "locked-report"
    assert for_update_called is True
    assert len(captured_options) == 7

    loaded_attrs = {opt.path[1].key for opt in captured_options}
    assert loaded_attrs == {
        "profile_sources",
        "profile_claims",
        "claim_support",
        "indicator_observations",
        "source_observations",
        "findings",
        "tags",
    }
    assert all(opt.context[-1].strategy == (("lazy", "selectin"),) for opt in captured_options)

    # Confirm the primary query compiles on PostgreSQL with FOR UPDATE and no LEFT OUTER JOIN.
    real_session = Session()
    try:
        query = (
            real_session.query(Report)
            .options(*captured_options)
            .filter(Report.id == uuid.uuid4())
            .with_for_update()
        )
        compiled = str(query.statement.compile(dialect=postgresql.dialect()))
        assert "FOR UPDATE" in compiled
        assert "LEFT OUTER JOIN" not in compiled
    finally:
        real_session.close()


def test_reconcile_online_step1_discovers_stale_artifacts_in_one_read_session():
    id_1 = uuid.UUID("11111111-1111-1111-1111-111111111111")
    id_2 = uuid.UUID("22222222-2222-2222-2222-222222222222")
    id_3 = uuid.UUID("33333333-3333-3333-3333-333333333333")

    reports_by_id = {
        str(id_1): Report(
            id=id_1,
            tool_name="Tool 1",
            status="completed",
            markdown_s3_key="r1.md",
            artifacts=[
                ReportArtifact(
                    kind="markdown",
                    s3_key="r1.md",
                    policy_status="unknown",
                    policy_version=ARTIFACT_POLICY_VERSION,
                )
            ],
        ),
        str(id_2): Report(
            id=id_2,
            tool_name="Tool 2",
            status="completed",
            markdown_s3_key="r2.md",
            trace_s3_key="r2.json",
            artifacts=[
                ReportArtifact(
                    kind="markdown",
                    s3_key="r2.md",
                    policy_status="allowed",
                    policy_version=ARTIFACT_POLICY_VERSION,
                )
            ],
        ),
        str(id_3): Report(
            id=id_3,
            tool_name="Tool 3",
            status="completed",
            markdown_s3_key="r3.md",
            artifacts=[
                ReportArtifact(
                    kind="markdown",
                    s3_key="r3.md",
                    policy_status="allowed",
                    policy_version=ARTIFACT_POLICY_VERSION,
                )
            ],
        ),
    }

    state = {"read_sessions": 0, "write_sessions": 0, "session_open": False, "commits": 0}
    s3_downloads: list[tuple[str, bool]] = []
    lock_option_counts: list[int] = []

    class FakeReadSession:
        def get(self, *_args: Any, **_kwargs: Any):
            raise AssertionError("Step 1 must not call session.get per report")

        def execute(self, statement: Any):
            sql = str(statement.compile(dialect=postgresql.dialect()))
            if "FROM report_artifacts" in sql:
                return SimpleNamespace(
                    all=lambda: [
                        SimpleNamespace(
                            report_id=id_1,
                            kind="markdown",
                            s3_key="r1.md",
                            policy_status="unknown",
                            policy_version=ARTIFACT_POLICY_VERSION,
                        ),
                        SimpleNamespace(
                            report_id=id_2,
                            kind="markdown",
                            s3_key="r2.md",
                            policy_status="allowed",
                            policy_version=ARTIFACT_POLICY_VERSION,
                        ),
                        SimpleNamespace(
                            report_id=id_3,
                            kind="markdown",
                            s3_key="r3.md",
                            policy_status="allowed",
                            policy_version=ARTIFACT_POLICY_VERSION,
                        ),
                    ]
                )
            return SimpleNamespace(
                all=lambda: [
                    SimpleNamespace(id=id_1, markdown_s3_key="r1.md", trace_s3_key=None),
                    SimpleNamespace(id=id_2, markdown_s3_key="r2.md", trace_s3_key="r2.json"),
                    SimpleNamespace(id=id_3, markdown_s3_key="r3.md", trace_s3_key=None),
                ]
            )

    class FakeWriteQuery:
        def __init__(self, target_id: str):
            self.target_id = target_id
            self.options_count = 0

        def options(self, *opts: Any):
            self.options_count += len(opts)
            return self

        def filter(self, *_args: Any):
            return self

        def with_for_update(self):
            return self

        def first(self):
            lock_option_counts.append(self.options_count)
            return reports_by_id[self.target_id]

    write_order = [str(id_1), str(id_2), str(id_3)]

    class FakeWriteSession:
        def __init__(self, target_id: str):
            self.target_id = target_id

        def query(self, model: Any):
            assert model is Report
            return FakeWriteQuery(self.target_id)

        def commit(self):
            state["commits"] += 1

    class FakeDB:
        @contextmanager
        def get_read_session(self):
            state["read_sessions"] += 1
            state["session_open"] = True
            try:
                yield FakeReadSession()
            finally:
                state["session_open"] = False

        @contextmanager
        def get_session(self):
            idx = state["write_sessions"]
            state["write_sessions"] += 1
            state["session_open"] = True
            try:
                yield FakeWriteSession(write_order[idx])
            finally:
                state["session_open"] = False

    def download_content(key: str) -> str:
        s3_downloads.append((key, bool(state["session_open"])))
        return "Legitimate security report."

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, FakeDB())
    service.s3_manager = cast(Any, SimpleNamespace(download_content=download_content))

    summary = service.reconcile_reader_state(read_artifacts=True)

    # Step 1 ran in 1 batched read session; Step 2 kept 3 isolated per-report write transactions.
    assert state["read_sessions"] == 1
    assert state["write_sessions"] == 3
    assert state["commits"] == 3
    assert lock_option_counts == [7, 7, 7]
    # Only the 2 stale artifacts were fetched from S3, both with NO DB session open.
    assert s3_downloads == [("r1.md", False), ("r2.json", False)]
    assert summary["artifact_policy_updates"] == 2


def test_reserve_report_creation_locks_via_do_update_before_for_update_and_clock():
    now = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
    admission = SimpleNamespace(user_id="owner-1", request_times=[], updated_at=now)
    trace: list[str] = []

    class FakeQuery:
        def filter(self, *_args: Any):
            return self

        def with_for_update(self, **_kwargs: Any):
            trace.append("with_for_update")
            return self

        def one(self):
            return admission

        def all(self):
            return []

    class FakeSession:
        def connection(self, **_kwargs: Any):
            return None

        def execute(self, statement: Any):
            compiled = str(statement.compile(dialect=postgresql.dialect()))
            trace.append(compiled)
            if "clock_timestamp()" in compiled:
                return SimpleNamespace(scalar_one=lambda: now)
            return SimpleNamespace()

        def scalar(self, _statement: Any):
            return 0

        def query(self, _model: Any):
            return FakeQuery()

    service = ReportStorageService.__new__(ReportStorageService)
    service._reserve_report_creation(cast(Any, FakeSession()), "owner-1")

    assert trace[0].startswith("INSERT INTO report_creation_admissions")
    assert "ON CONFLICT (user_id) DO UPDATE SET user_id =" in trace[0]
    assert "DO NOTHING" not in trace[0]
    assert trace[1] == "with_for_update"
    assert "clock_timestamp()" in trace[2]


def test_release_backfill_reads_reports_together_and_writes_them_in_small_groups(
    sqlite_manager, threat_profile_data
):
    """Writers are stopped during a release, so each extra trip per report is downtime."""
    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = sqlite_manager
    profile, sources = canonicalize_profile_sources(threat_profile_data)

    def backfill(new_reports: int) -> tuple[int, int, dict[str, int]]:
        with sqlite_manager.get_session() as session:
            for _ in range(new_reports):
                report = Report(
                    id=str(uuid.uuid4()),
                    tool_name="Example",
                    category="malware",
                    threat_type="loader",
                    status="completed",
                    evaluation_attempts=1,
                    threat_data=profile,
                    web_sources=sources,
                    created_at=datetime.now(timezone.utc),
                )
                report.disposition_events.append(
                    ReportDispositionEvent(
                        id=str(uuid.uuid4()),
                        evaluation_attempt=1,
                        disposition="accepted",
                        reviewer_user_id=ANALYST.id,
                        created_at=datetime.now(timezone.utc),
                    )
                )
                session.add(report)
        reads: list[str] = []
        saved_together: list[int] = []

        def record(*args: Any) -> None:
            _connection, _cursor, sql, parameters, _context, many = args
            if sql.lstrip().startswith("SELECT"):
                reads.append(sql)
            elif sql.startswith("UPDATE reports"):
                saved_together.append(len(parameters) if many else 1)

        event.listen(sqlite_manager.engine, "before_cursor_execute", record)
        try:
            with sqlite_manager.get_session() as session:
                summary = service.reconcile_reader_state(session=session, read_artifacts=False)
        finally:
            event.remove(sqlite_manager.engine, "before_cursor_execute", record)
        return len(reads), max(saved_together), summary

    few, _, first = backfill(2)
    many, largest_write, second = backfill(25)

    assert first["profile_row_updates"] == 2
    assert second["profile_row_updates"] == 25
    assert many == few
    assert largest_write <= 10  # One flush of many large rows can take minutes to send.
