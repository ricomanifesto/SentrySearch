"""Disposable PostgreSQL release proofs; invoked by check_runtime_consistency."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from functools import partial
import os
import random
import uuid
import subprocess
import sys
from threading import Event
from typing import Any

import pytest
from sqlalchemy import create_engine, event, insert, text
from sqlalchemy.engine import Connection, Engine, make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import sessionmaker

from src.domain.report_idempotency import derive_idempotent_report_id
from src.domain.reports import EvaluationVerdict, ReportSortField, SortOrder
from src.storage.database import DatabaseManager
from src.storage.models import Report
from src.storage.report_service import ReportStorageService
from tests.test_analytics_assessment_fields import assert_stored_verdicts, insert_evaluated_reports
from tests.test_report_sort_ties import expected_order, paged_ids, tied_reports

# The restricted application role's grants; docs/storage-release.md lists them.
APP_TABLES = (
    "reports, report_runtime_dispatches, report_disposition_events, report_searches, "
    "report_tags, report_sources, report_claims, report_claim_support, "
    "report_indicator_observations, report_source_observations, report_findings, "
    "report_artifacts, report_creation_admissions"
)


@pytest.fixture
def database():
    url = make_url(os.environ["SENTRYSEARCH_TEST_DATABASE_URL"])
    name = "release_test_" + uuid.uuid4().hex
    admin = create_engine(url, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{name}"'))
    manager = DatabaseManager.__new__(DatabaseManager)
    manager.engine = create_engine(url.set(database=name), hide_parameters=True)
    manager.SessionLocal = sessionmaker(bind=manager.engine)
    try:
        yield manager
    finally:
        manager.engine.dispose()
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE "{name}" WITH (FORCE)'))
        admin.dispose()


def test_empty_database_is_unready_then_migrated_once(database, monkeypatch):
    assert database.check_schema() is False
    with pytest.raises(RuntimeError):
        database.require_schema()
    database.migrate_schema()
    assert database.check_schema() is True
    with database.engine.begin() as conn:
        assert conn.execute(
            text("SELECT version FROM sentrysearch_schema_migrations")
        ).scalars().all() == [1, 2, 3]
    monkeypatch.setattr(
        ReportStorageService,
        "reconcile_reader_state",
        lambda *args, **kwargs: pytest.fail("repeat backfill"),
    )
    database.migrate_schema()


def test_failed_backfill_rolls_back_schema_and_version(database, monkeypatch, caplog):
    def fail(*args, **kwargs):
        raise RuntimeError("private report data must not reach release output")

    monkeypatch.setattr(ReportStorageService, "reconcile_reader_state", fail)
    with pytest.raises(RuntimeError, match="Storage migration failed") as error:
        database.migrate_schema()
    assert "private report" not in str(error.value) + caplog.text
    with database.engine.connect() as conn:
        assert conn.execute(text("SELECT to_regclass('public.reports')")).scalar() is None
        assert (
            conn.execute(
                text("SELECT to_regclass('public.sentrysearch_schema_migrations')")
            ).scalar()
            is None
        )


@pytest.mark.parametrize(
    "drift",
    [
        "DELETE FROM sentrysearch_schema_migrations",
        "DELETE FROM sentrysearch_schema_migrations WHERE version=2",
        "UPDATE sentrysearch_schema_migrations SET version=4 WHERE version=3",
        "INSERT INTO sentrysearch_schema_migrations(version, checksum) VALUES (4, 'future')",
        "UPDATE sentrysearch_schema_migrations SET checksum='changed'",
        "UPDATE sentrysearch_schema_migrations SET checksum='changed' WHERE version=2",
        "ALTER TABLE reports DROP COLUMN content_preview",
        "ALTER TABLE reports DROP COLUMN eligible_for_handoff",
        "ALTER TABLE report_claims DROP COLUMN value",
        "DROP TABLE report_artifacts",
    ],
)
def test_missing_future_or_drifted_schema_is_unready_without_repair(database, drift):
    database.migrate_schema()
    with database.engine.begin() as conn:
        conn.execute(text(drift))
    assert database.check_schema() is False


def test_backfill_spans_batches_and_failed_release_preserves_existing_rows(database, monkeypatch):
    database.migrate_schema()
    with database.engine.begin() as conn:
        conn.execute(text("DELETE FROM sentrysearch_schema_migrations"))
        conn.execute(
            text(
                "INSERT INTO reports(id, tool_name, status) VALUES (:id, 'Synthetic', 'completed')"
            ),
            [{"id": uuid.uuid4()} for _ in range(301)],
        )
    original = ReportStorageService.reconcile_reader_state

    def fail_after_backfill(self, **kwargs):
        original(self, **kwargs)
        raise RuntimeError("fixture failure after flush")

    with monkeypatch.context() as scoped:
        scoped.setattr(ReportStorageService, "reconcile_reader_state", fail_after_backfill)
        with pytest.raises(RuntimeError):
            database.migrate_schema()
    with database.engine.connect() as conn:
        assert (
            conn.execute(text("SELECT count(*) FROM reports WHERE review_status IS NULL")).scalar()
            == 301
        )
        assert (
            conn.execute(text("SELECT count(*) FROM sentrysearch_schema_migrations")).scalar() == 0
        )
    database.migrate_schema()
    with database.engine.connect() as conn:
        assert (
            conn.execute(text("SELECT count(*) FROM reports WHERE review_status IS NULL")).scalar()
            == 0
        )
    assert database.check_schema() is True


def test_future_schema_migration_refused(database):
    database.migrate_schema()
    with database.engine.begin() as conn:
        conn.execute(text("UPDATE sentrysearch_schema_migrations SET version=4 WHERE version=3"))
    with pytest.raises(RuntimeError):
        database.migrate_schema()
    with database.engine.connect() as conn:
        assert conn.execute(
            text("SELECT version FROM sentrysearch_schema_migrations ORDER BY version")
        ).scalars().all() == [1, 2, 4]


def test_concurrent_release_lock_fails_without_waiting(database):
    from src.storage.schema import MIGRATION_LOCK

    with database.engine.begin() as conn:
        conn.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": MIGRATION_LOCK})
        with pytest.raises(RuntimeError):
            database.migrate_schema()
        assert conn.execute(text("SELECT to_regclass('public.reports')")).scalar() is None
    database.migrate_schema()


def test_application_role_can_check_and_write_but_not_migrate(database):
    database.migrate_schema()
    role = "release_app_" + uuid.uuid4().hex
    with database.engine.begin() as conn:
        conn.execute(text(f'CREATE ROLE "{role}" LOGIN'))
        conn.execute(text(f'GRANT USAGE ON SCHEMA public TO "{role}"'))
        conn.execute(text(f'GRANT SELECT, INSERT, UPDATE, DELETE ON {APP_TABLES} TO "{role}"'))
        conn.execute(text(f'GRANT SELECT ON sentrysearch_schema_migrations TO "{role}"'))
    app = DatabaseManager.__new__(DatabaseManager)
    app.engine = create_engine(database.engine.url.set(username=role))
    app.SessionLocal = sessionmaker(bind=app.engine)
    try:
        assert app.check_schema() is True
        with app.get_session() as session:
            session.add(Report(tool_name="Synthetic application-role proof"))
        # Report lists read the xmin system column, which needs no grant of its own.
        with app.engine.connect() as conn:
            assert conn.scalar(text("SELECT CAST(reports.xmin AS text) FROM reports"))
        with app.engine.connect() as conn:
            with pytest.raises(Exception):
                conn.execute(text("CREATE TABLE forbidden(id int)"))
        with app.engine.connect() as conn:
            with pytest.raises(Exception):
                conn.execute(text("DELETE FROM sentrysearch_schema_migrations"))
    finally:
        app.engine.dispose()
        with database.engine.begin() as conn:
            conn.execute(text(f'DROP OWNED BY "{role}"'))
            conn.execute(text(f'DROP ROLE "{role}"'))


def test_release_command_and_read_only_check(database, monkeypatch, capsys):
    from dev.migrate_storage import main
    from src.storage import database as module

    monkeypatch.setattr(module, "db_manager", database)
    assert main(["--check"]) == 1
    assert main([]) == 0
    assert main(["--check"]) == 0
    assert "Storage schema ready" in capsys.readouterr().out


def test_release_cli_in_separate_process(database):
    env = dict(os.environ)
    env.update(
        {
            "PYTHON_DOTENV_DISABLED": "1",
            "ENVIRONMENT": "test",
            "DB_HOST": str(database.engine.url.query["host"]),
            "DB_NAME": str(database.engine.url.database),
            "DB_USER": "postgres",
            "DB_PASSWORD": "",
            "DB_PORT": "5432",
            "DB_SSLMODE": "disable",
            "DB_SSLROOTCERT": "",
        }
    )
    command = [sys.executable, "-m", "dev.migrate_storage"]
    failed = subprocess.run(
        [*command, "--check"], env=env, text=True, capture_output=True, timeout=15
    )
    assert failed.returncode == 1
    assert "Traceback" not in failed.stderr
    assert subprocess.run(command, env=env, capture_output=True, timeout=15).returncode == 0
    assert (
        subprocess.run([*command, "--check"], env=env, capture_output=True, timeout=15).returncode
        == 0
    )


def test_configured_engine_autocommits_reads_and_keeps_no_prepared_statements(
    database, monkeypatch
):
    database.migrate_schema()
    for key, value in {
        "ENVIRONMENT": "test",
        "DB_HOST": str(database.engine.url.query["host"]),
        "DB_NAME": str(database.engine.url.database),
        "DB_USER": "postgres",
        "DB_PASSWORD": "",
        "DB_PORT": "5432",
        "DB_SSLMODE": "disable",
        "DB_SSLROOTCERT": "",
    }.items():
        monkeypatch.setenv(key, value)
    served = DatabaseManager()
    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = served
    prepared = text("SELECT count(*) FROM pg_prepared_statements")
    backend = text("SELECT pg_backend_pid()")

    def autocommits(session) -> bool:
        return session.connection().connection.driver_connection.autocommit

    try:
        # Psycopg would prepare each of these statements on its sixth run.
        for _ in range(12):
            service.list_reports_page(limit=5, user_id="owner")
        with served.get_read_session() as session:
            assert autocommits(session) is True
            assert session.scalar(prepared) == 0
            reader = session.scalar(backend)
        with served.get_session() as session:
            assert session.scalar(backend) == reader
            assert autocommits(session) is False
            assert session.scalar(text("SHOW transaction_isolation")) == "read committed"
        for _ in range(12):
            with served.get_session() as session:
                session.query(Report).filter(Report.tool_name == "Synthetic").count()
        with served.get_read_session() as session:
            assert session.scalar(prepared) == 0

        # A kept statement would fail here: "cached plan must not change result type".
        with database.engine.begin() as conn:
            conn.execute(text("ALTER TABLE reports ALTER COLUMN tool_name TYPE text"))
        assert service.list_reports_page(limit=5, user_id="owner") == ([], 0)
    finally:
        served.engine.dispose()


def _apply_revision_one_only(database) -> None:
    from src.storage.schema import REVISIONS

    baseline = REVISIONS[0]
    with database.engine.begin() as conn:
        for statement in baseline.statements():
            conn.execute(text(statement))
        conn.execute(
            text(
                "CREATE TABLE sentrysearch_schema_migrations (version INTEGER PRIMARY KEY, "
                "checksum VARCHAR(64) NOT NULL, applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW())"
            )
        )
        conn.execute(
            text("INSERT INTO sentrysearch_schema_migrations(version, checksum) VALUES (1, :c)"),
            {"c": baseline.checksum},
        )


def test_revision_one_database_upgrades_and_backfills_rows_from_jsonb(database):
    import json

    from tests.conftest import build_threat_profile_data

    _apply_revision_one_only(database)
    assert database.check_schema() is False
    profile = build_threat_profile_data("https://research.vendor-security.com/report")
    profile["evidenceAdmissibility"] = {
        "schemaVersion": "1",
        "status": "blocked",
        "sourceObservations": [{"sourceId": "S1", "purpose": "operational"}],
        "indicatorObservations": [
            {
                "claimField": "filenames",
                "claimIndex": 0,
                "value": "example.exe",
                "disposition": "admitted",
                "ruleId": "indicator.source-coverage-only",
            }
        ],
        "blockingFindings": ["Unsafe finding.", "Coverage finding."],
        "summary": {"safetyFindings": 1, "coverageFindings": 1},
    }
    report_id = uuid.uuid4()
    with database.engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO reports(id, tool_name, status, threat_data, web_sources, "
                "evidence_admissibility, markdown_s3_key, evaluation_status, quality_score) "
                "VALUES (:id, 'Retained', 'completed', CAST(:td AS JSONB), CAST(:ws AS JSONB), "
                "CAST(:ea AS JSONB), :key, 'completed', 4.0)"
            ),
            {
                "id": report_id,
                "td": json.dumps(profile),
                "ws": json.dumps(profile["webSearchSources"]["primarySources"]),
                "ea": json.dumps(profile["evidenceAdmissibility"]),
                "key": f"reports/{report_id}/artifacts/{'b' * 64}.md",
            },
        )

    database.migrate_schema()

    assert database.check_schema() is True
    with database.engine.connect() as conn:
        assert conn.execute(
            text("SELECT version FROM sentrysearch_schema_migrations ORDER BY version")
        ).scalars().all() == [1, 2, 3]
        claims = conn.execute(
            text(
                "SELECT claim_field, ordinal, value, evidence_role FROM report_claims "
                "WHERE report_id=:id ORDER BY position"
            ),
            {"id": report_id},
        ).all()
        assert len(claims) == 10
        assert claims[0] == ("riskFactors", 0, "Remote access", "direct_evidence")
        assert conn.execute(
            text(
                "SELECT source_ids FROM report_claims WHERE report_id=:id "
                "AND evidence_role='direct_evidence' ORDER BY position LIMIT 1"
            ),
            {"id": report_id},
        ).scalar() == ["S1"]
        assert (
            conn.execute(
                text("SELECT count(*) FROM report_claim_support WHERE report_id=:id AND verified"),
                {"id": report_id},
            ).scalar()
            == 8
        )
        assert conn.execute(
            text("SELECT kind FROM report_findings WHERE report_id=:id ORDER BY position"),
            {"id": report_id},
        ).scalars().all() == ["safety", "coverage"]
        assert (
            conn.execute(
                text(
                    "SELECT claim_id IS NOT NULL FROM report_indicator_observations "
                    "WHERE report_id=:id"
                ),
                {"id": report_id},
            ).scalar()
            is True
        )
        # No artifact client in the release process: unknown, never a failed release.
        assert conn.execute(
            text(
                "SELECT sha256, policy_status, policy_version FROM report_artifacts "
                "WHERE report_id=:id AND kind='markdown'"
            ),
            {"id": report_id},
        ).one() == ("b" * 64, "unknown", 1)
        assert conn.execute(
            text(
                "SELECT reader_state_version, eligible_for_judgment, eligible_for_acceptance, "
                "eligible_for_handoff FROM reports WHERE id=:id"
            ),
            {"id": report_id},
        ).one() == (1, True, False, False)


def test_writers_dual_write_rows_and_reader_state_in_their_transactions(database):
    from typing import Any, cast

    from src.core.markdown_generator import generate_markdown
    from src.core.source_ledger import canonicalize_profile_sources
    from src.storage.s3_manager import S3StorageManager
    from tests.conftest import build_threat_profile_data

    database.migrate_schema()
    service = ReportStorageService()
    service.db_manager = database

    class Client:
        def put_object(self, **kwargs):
            return None

    store = S3StorageManager()
    store._initialized = True
    store.s3_client = cast(Any, Client())
    service.s3_manager = store

    profile, sources = canonicalize_profile_sources(
        build_threat_profile_data("https://research.vendor-security.com/report")
    )
    profile["evidenceAdmissibility"] = {"schemaVersion": "1", "status": "passed"}
    report_id = str(uuid.uuid4())
    report_data = {
        "id": report_id,
        "tool_name": "Example",
        "threat_data": profile,
        "web_sources": sources,
        "markdown_content": generate_markdown(profile),
        "evaluation_status": "completed",
        "quality_score": 4.5,
        "quality_assessment": {
            "overall_score": 4.5,
            "summary": {"passed_sections": 3, "failed_sections": 0},
        },
    }
    service.store_report(report_data, user_id="owner")
    service.store_report(dict(report_data, id=str(uuid.uuid4())), user_id="owner")

    def state():
        with database.engine.connect() as conn:
            return conn.execute(
                text(
                    "SELECT review_status, eligible_for_acceptance, eligible_for_handoff, "
                    "(SELECT count(*) FROM report_claims c WHERE c.report_id=r.id), "
                    "(SELECT policy_status FROM report_artifacts a "
                    " WHERE a.report_id=r.id AND kind='markdown') "
                    "FROM reports r WHERE id=:id"
                ),
                {"id": report_id},
            ).one()

    assert state() == ("reviewable", True, False, 10, "allowed")
    service.append_report_disposition(
        report_id,
        disposition="accepted",
        note=None,
        reviewer_user_id="owner",
        owner_user_id="owner",
    )
    assert state() == ("reviewable", True, True, 10, "allowed")
    assert service.begin_report_evaluation(report_id, user_id="owner") is True
    # A new evaluation vintage has no judgment: handoff is withdrawn atomically.
    assert state()[2] is False


def test_collections_filter_policy_in_sql_and_never_read_artifacts(database):
    from typing import Any, cast
    from unittest.mock import Mock

    from src.core.markdown_generator import generate_markdown
    from src.core.source_ledger import canonicalize_profile_sources
    from src.storage.s3_manager import S3StorageManager
    from tests.conftest import build_threat_profile_data

    database.migrate_schema()
    service = ReportStorageService()
    service.db_manager = database

    class Client:
        def put_object(self, **kwargs):
            return None

    store = S3StorageManager()
    store._initialized = True
    store.s3_client = cast(Any, Client())
    service.s3_manager = store

    profile, sources = canonicalize_profile_sources(
        build_threat_profile_data("https://research.vendor-security.com/report")
    )
    ids = {}
    for name, score, tags in (
        ("clean", 5.0, ["rat", "loader"]),
        ("second", 2.5, ["rat"]),
        ("hidden", 4.6, ["rat", "hidden-tag"]),
    ):
        ids[name] = str(uuid.uuid4())
        service.store_report(
            {
                "id": ids[name],
                "tool_name": name,
                "threat_data": profile,
                "web_sources": sources,
                "markdown_content": generate_markdown(profile),
                "quality_score": score,
                "search_tags": tags,
            },
            user_id="owner",
        )
    with database.engine.begin() as conn:
        conn.execute(
            text("UPDATE report_artifacts SET policy_status='excluded' WHERE report_id=:id"),
            {"id": ids["hidden"]},
        )
    # Any artifact read from a collection path is a failure.
    artifact_reads = Mock(side_effect=AssertionError("artifact read"))
    cast(Any, service.s3_manager).download_content = artifact_reads

    listed = service.list_reports(user_id="owner")
    searched = service.search_reports(user_id="owner", search_query="e")

    assert {row["tool_name"] for row in listed} == {"clean", "second"}
    assert all(row["_markdown_policy_status"] == "allowed" for row in listed)
    assert {row["tool_name"] for row in searched} == {"clean", "second"}
    assert service.count_reports(user_id="owner") == 2
    assert service.get_popular_tags(user_id="owner") == ["rat", "loader"]
    distribution = service.get_quality_score_distribution(user_id="owner")
    assert distribution["distribution"] == {
        "0.0-1.0": 0,
        "1.0-2.0": 0,
        "2.0-3.0": 1,
        "3.0-4.0": 0,
        "4.0-5.0": 1,
    }
    assert distribution["total_scored"] == 2
    records = service.list_analytics_records(created_after=datetime_epoch(), user_id="owner")
    assert {record.review_status.value for record in records if record.review_status} <= {
        "needs_evaluation",
        "needs_attention",
        "reviewable",
    }
    artifact_reads.assert_not_called()


def test_dashboard_quality_scores_match_the_standalone_query(database):
    from tests.test_dashboard_quality_aggregate import (
        EVERYONE_QUALITY,
        NO_QUALITY,
        OWNER_QUALITY,
        insert_scored_reports,
    )

    database.migrate_schema()
    with database.engine.begin() as conn:
        insert_scored_reports(conn)
    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = database

    for user_id, windows, expected in (
        ("owner", {"all": {}}, OWNER_QUALITY),
        ("owner", {"all": {}, "other": {"user_id": "other"}}, OWNER_QUALITY),
        (None, {"all": {}}, EVERYONE_QUALITY),
        ("newcomer", {"all": {}}, NO_QUALITY),
    ):
        aggregates = service.get_dashboard_aggregates(user_id=user_id, windows=windows)
        assert aggregates["quality_score_distribution"] == expected
        assert service.get_quality_score_distribution(user_id=user_id) == expected
        threat_types = aggregates["threat_type_stats"]
        assert threat_types == service.get_threat_type_stats(user_id=user_id)
        assert list(threat_types) == sorted(threat_types)


def test_analytics_reads_two_evaluation_fields_unless_status_is_derived(database):
    from tests.test_analytics_assessment_fields import (
        assert_analytics_answer,
        assert_evaluations_read,
        insert_evaluated_reports,
    )

    database.migrate_schema()
    with database.engine.begin() as conn:
        insert_evaluated_reports(conn)
    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = database

    assert_analytics_answer(service)
    assert_evaluations_read(service)


def assert_large_evaluation_is_read_once(service: ReportStorageService, engine: Engine) -> None:
    """Compare the pages each statement touches with one plain read of the same evaluation."""

    # Random text does not compress, so the evaluation fills many pages of its own.
    detail = random.Random(1).randbytes(300_000).hex()
    with engine.begin() as conn:
        conn.execute(
            insert(Report).values(
                tool_name="large",
                threat_type="large",
                user_id="large",
                status="completed",
                evaluation_status="completed",
                quality_assessment={
                    "evaluation_schema_version": 2,
                    "verdict": "fail",
                    "detail": detail,
                },
                review_status="needs_attention",
                reader_state_version=1,
            )
        )
        conn.execute(text("ANALYZE reports"))

    def pages(conn: Connection, statement: str, parameters: Any) -> int:
        plan = conn.exec_driver_sql(
            "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) " + statement, parameters
        ).scalar_one()[0]["Plan"]
        return plan["Shared Hit Blocks"] + plan["Shared Read Blocks"]

    seen: list[tuple[str, Any]] = []

    def record(_conn: Any, _cursor: Any, statement: str, parameters: Any, *_: Any) -> None:
        if "quality_assessment" in statement:
            seen.append((statement, parameters))

    requests = {
        "review counts": lambda: service.get_dashboard_review_counts(user_id="large"),
        "dashboard": lambda: service.get_dashboard_aggregates(user_id="large", windows={"all": {}}),
        "filter": lambda: service.count_reports(
            user_id="large",
            evaluation_verdicts=[EvaluationVerdict.PASS, EvaluationVerdict.FAIL],
        ),
        "legacy filter": lambda: service.count_reports(
            user_id="large", evaluation_verdicts=[EvaluationVerdict.LEGACY_LIKERT]
        ),
    }
    statements = {}
    event.listen(engine, "before_cursor_execute", record)
    try:
        for name, request in requests.items():
            seen.clear()
            request()
            [statements[name]] = seen
    finally:
        event.remove(engine, "before_cursor_execute", record)
    with engine.connect() as conn:
        once = pages(
            conn, "SELECT quality_assessment ->> 'verdict' FROM reports WHERE user_id = 'large'", ()
        )
        assert once > 50
        for name, statement in statements.items():
            # An unscored report cannot be a legacy one, so its evaluation stays unread.
            limit = 0.5 if name == "legacy filter" else 1.8
            assert pages(conn, *statement) < limit * once, name


def test_verdicts_match_malformed_evaluations_and_read_each_one_once(database):
    database.migrate_schema()
    with database.engine.begin() as conn:
        insert_evaluated_reports(conn)
    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = database

    assert_stored_verdicts(service)
    assert_large_evaluation_is_read_once(service, database.engine)


def test_filter_options_take_one_statement_and_stay_with_their_owner(database):
    from tests.test_search_filter_options import (
        CASES,
        assert_filter_options,
        insert_labelled_reports,
    )

    database.migrate_schema()
    with database.engine.begin() as conn:
        insert_labelled_reports(conn)
    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = database

    for user_id, limit, expected in CASES.values():
        assert_filter_options(service, database.engine, user_id, limit, expected)


def test_detail_reads_side_rows_with_the_report(database):
    from src.domain.report_access import ReportAccessScope
    from tests.test_report_detail_query import assert_detail_read, insert_detail_reports

    database.migrate_schema()
    with database.engine.begin() as conn:
        ids = insert_detail_reports(conn)
    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = database

    for (case, judged), report_id in ids.items():
        for scope in ("owner", ReportAccessScope.ALL, "stranger"):
            assert_detail_read(service, database.engine, str(report_id), scope, case, judged)

    # An evaluation retry locks the report, so it reads the judgments separately.
    report_id = str(ids["several-kinds", True])
    report = service.get_report(report_id, owner_user_id="owner")
    assert service.prepare_evaluation_retry(report_id, access_scope="owner").report == report


def datetime_epoch():
    from datetime import datetime, timezone

    return datetime(1970, 1, 1, tzinfo=timezone.utc)


class _ObjectStore:
    """In-memory artifact client: what is put can be read back."""

    def __init__(self):
        self.objects: dict[str, bytes] = {}

    def put_object(self, **kwargs):
        self.objects[kwargs["Key"]] = kwargs["Body"]

    def get_object(self, **kwargs):
        import io

        return {"Body": io.BytesIO(self.objects[kwargs["Key"]])}


def _service_with_store(database):
    from typing import Any, cast

    from src.storage.s3_manager import S3StorageManager

    service = ReportStorageService()
    service.db_manager = database
    store = S3StorageManager()
    store._initialized = True
    store.s3_client = cast(Any, _ObjectStore())
    service.s3_manager = store
    return service


def _finalized_report_data(report_id: str) -> dict:
    from src.core.markdown_generator import generate_markdown
    from src.core.source_ledger import canonicalize_profile_sources
    from tests.conftest import build_threat_profile_data

    profile, sources = canonicalize_profile_sources(
        build_threat_profile_data("https://research.vendor-security.com/report")
    )
    profile["evidenceAdmissibility"] = {"schemaVersion": "1", "status": "passed"}
    return {
        "id": report_id,
        "tool_name": "Example",
        "threat_data": profile,
        "web_sources": sources,
        "markdown_content": generate_markdown(profile),
        "evaluation_status": "completed",
        "quality_score": 4.5,
        "quality_assessment": {
            "overall_score": 4.5,
            "summary": {"passed_sections": 3, "failed_sections": 0},
        },
    }


def _evidence_state(database, report_id: str):
    with database.engine.connect() as conn:
        return conn.execute(
            text(
                "SELECT status, review_status, eligible_for_acceptance, "
                "(SELECT count(*) FROM report_claims c WHERE c.report_id=r.id), "
                "(SELECT count(*) FROM report_sources s WHERE s.report_id=r.id), "
                "(SELECT s3_key = r.markdown_s3_key FROM report_artifacts a "
                " WHERE a.report_id=r.id AND kind='markdown'), "
                "(SELECT policy_status FROM report_artifacts a "
                " WHERE a.report_id=r.id AND kind='markdown') "
                "FROM reports r WHERE id=:id"
            ),
            {"id": report_id},
        ).one()


def _wait_for_lock_waiter(database, timeout: float = 10.0) -> bool:
    import time

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with database.engine.connect() as conn:
            waiting = conn.execute(
                text(
                    "SELECT count(*) FROM pg_stat_activity "
                    "WHERE datname = current_database() AND wait_event_type = 'Lock'"
                )
            ).scalar()
        if waiting:
            return True
        time.sleep(0.05)
    return False


def test_online_reconciliation_waits_for_finalization_and_keeps_its_rows(database, monkeypatch):
    """The admin reconciliation must not replace a concurrently finalized report's rows."""

    import threading

    database.migrate_schema()
    service = _service_with_store(database)
    report_id = str(uuid.uuid4())
    service.create_pending_report(report_id, "Example", user_id="owner")

    holding_lock, release_writer = threading.Event(), threading.Event()
    original_write_artifact = ReportStorageService._write_artifact

    def pause_before_commit(report, kind, *args, **kwargs):
        original_write_artifact(report, kind, *args, **kwargs)
        if kind == "trace":
            # The writer holds the report lock with its rows staged.
            holding_lock.set()
            assert release_writer.wait(timeout=30)

    monkeypatch.setattr(ReportStorageService, "_write_artifact", staticmethod(pause_before_commit))
    errors: list[BaseException] = []

    def run(target):
        try:
            target()
        except BaseException as exc:  # surfaced by the assertion below
            errors.append(exc)

    writer = threading.Thread(
        target=run,
        args=(lambda: service.finalize_report(report_id, _finalized_report_data(report_id)),),
    )
    writer.start()
    assert holding_lock.wait(timeout=30)

    reconciler = threading.Thread(target=run, args=(service.update_existing_categorizations,))
    reconciler.start()
    # The reconciler queues behind the writer's lock (or, unfixed, behind its own update).
    _wait_for_lock_waiter(database)
    release_writer.set()
    writer.join(timeout=30)
    reconciler.join(timeout=30)

    assert not writer.is_alive() and not reconciler.is_alive()
    assert errors == []
    assert _evidence_state(database, report_id) == (
        "completed",
        "reviewable",
        True,
        10,
        1,
        True,
        "allowed",
    )


def test_online_reconciliation_never_applies_a_stale_artifact_read(database, monkeypatch):
    """A policy read for one object must not be recorded for a newer object."""

    database.migrate_schema()
    service = _service_with_store(database)
    report_id = str(uuid.uuid4())
    data = _finalized_report_data(report_id)
    service.store_report(dict(data), user_id="owner")
    with database.engine.begin() as conn:
        # As left by a release that ran without an artifact client.
        conn.execute(
            text("UPDATE report_artifacts SET policy_status='unknown' WHERE report_id=:id"),
            {"id": report_id},
        )
    assert service.begin_report_evaluation(report_id, user_id="owner") is True
    lease = service.claim_report_evaluation(report_id, user_id="owner")
    assert lease is not None

    original_download = service.s3_manager.download_content
    replaced: list[str] = []

    def download_then_replace(key):
        content = original_download(key)
        if not replaced:
            # An evaluator publishes new Markdown while no reconciliation lock is held.
            assert service.complete_report_evaluation(
                report_id,
                evaluation_lease=lease,
                quality_assessment=data["quality_assessment"],
                evaluation_route={"requested_model": "fixture"},
                threat_data=data["threat_data"],
                markdown_content=data["markdown_content"] + "\nRevised.\n",
            )
            replaced.append(key)
        return content

    monkeypatch.setattr(service.s3_manager, "download_content", download_then_replace)
    service.update_existing_categorizations()

    assert replaced, "the reconciliation did not read the retained artifact"
    state = _evidence_state(database, report_id)
    assert state[5] is True  # the artifact row describes the current object
    assert state[6] == "allowed"
    with database.engine.connect() as conn:
        assert (
            conn.execute(
                text("SELECT markdown_s3_key FROM reports WHERE id=:id"), {"id": report_id}
            ).scalar()
            != replaced[0]
        )


def test_online_reconciliation_resolves_unknown_artifacts_and_backfills_rows(database):
    database.migrate_schema()
    service = _service_with_store(database)
    report_id = str(uuid.uuid4())
    service.store_report(_finalized_report_data(report_id), user_id="owner")
    with database.engine.begin() as conn:
        conn.execute(
            text("UPDATE report_artifacts SET policy_status='unknown' WHERE report_id=:id"),
            {"id": report_id},
        )
        conn.execute(text("DELETE FROM report_claims WHERE report_id=:id"), {"id": report_id})

    service.update_existing_categorizations()

    assert _evidence_state(database, report_id)[3:] == (10, 1, True, "allowed")


def test_online_reconciliation_skips_a_report_locked_past_the_wait_limit(database):
    database.migrate_schema()
    service = _service_with_store(database)
    locked_id, free_id = str(uuid.uuid4()), str(uuid.uuid4())
    for report_id in (locked_id, free_id):
        service.store_report(_finalized_report_data(report_id), user_id="owner")
    with database.engine.begin() as conn:
        conn.execute(text("DELETE FROM report_claims"))

    impatient = DatabaseManager.__new__(DatabaseManager)
    impatient.engine = create_engine(
        database.engine.url,
        hide_parameters=True,
        connect_args={"options": "-c lock_timeout=200"},
    )
    impatient.SessionLocal = sessionmaker(bind=impatient.engine)
    service.db_manager = impatient
    try:
        with database.engine.connect() as holder:
            transaction = holder.begin()
            holder.execute(
                text("SELECT id FROM reports WHERE id=:id FOR UPDATE"), {"id": locked_id}
            )
            summary = service.reconcile_reader_state()
            transaction.rollback()
    finally:
        impatient.engine.dispose()

    assert summary["locked_report_skips"] == 1
    assert _evidence_state(database, locked_id)[3] == 0
    assert _evidence_state(database, free_id)[3] == 10


SAVE_PATHS = ("reserve_pending_report", "create_pending_report", "finalize_report")
SUBMISSION_KEY = "storage-proof-submission-0001"


def _prepare_save(service, path: str):
    """Return the ID one save path must report and the call that saves the report."""

    report_id = str(uuid.uuid4())
    if path == "reserve_pending_report":
        saved_id = derive_idempotent_report_id("owner", SUBMISSION_KEY)
        return saved_id, lambda: _submit(service).report_id
    if path == "create_pending_report":
        # The stored form comes back, not the caller's spelling.
        return report_id, lambda: service.create_pending_report(
            report_id.upper(), "Example", "owner", runtime_dispatch=True
        )
    service.create_pending_report(report_id, "Example", "owner")
    return report_id, lambda: service.finalize_report(report_id, _finalized_report_data(report_id))


def _submit(service):
    return service.reserve_pending_report(
        str(uuid.uuid4()),
        "Example",
        "owner",
        runtime_dispatch=True,
        idempotency_key=SUBMISSION_KEY,
        request_fingerprint="fixture",
    )


def _saved_state(database):
    with database.engine.connect() as conn:
        return (
            conn.execute(text("SELECT id::text, status FROM reports")).all(),
            conn.execute(text("SELECT count(*) FROM report_runtime_dispatches")).scalar(),
            conn.execute(
                text(
                    "SELECT sum(jsonb_array_length(request_times)) FROM report_creation_admissions"
                )
            ).scalar(),
        )


@pytest.mark.parametrize("path", SAVE_PATHS)
def test_saving_a_report_returns_its_id_without_a_statement_after_the_commit(database, path):
    """The fixture keeps SQLAlchemy's defaults, so reading a saved row would reload it."""

    database.migrate_schema()
    saved_id, save = _prepare_save(_service_with_store(database), path)
    log: list[str] = []
    event.listen(database.engine, "begin", lambda _conn: log.append("BEGIN"))
    event.listen(database.engine, "commit", lambda _conn: log.append("COMMIT"))
    event.listen(
        database.engine, "before_cursor_execute", lambda _c, _cur, sql, *_: log.append(sql)
    )

    returned = save()

    last_write = max(i for i, sql in enumerate(log) if sql.startswith(("INSERT", "UPDATE")))
    assert log[last_write + 1 :] == ["COMMIT"]
    assert returned == saved_id
    assert [row.id for row in _saved_state(database)[0]] == [saved_id]


@pytest.mark.parametrize("path", SAVE_PATHS)
def test_refused_commit_raises_and_saves_nothing(database, path):
    database.migrate_schema()
    _, save = _prepare_save(_service_with_store(database), path)
    before = _saved_state(database)
    with database.engine.begin() as conn:
        # A deferred trigger lets every statement succeed and fails the COMMIT itself.
        conn.execute(
            text(
                "CREATE FUNCTION refuse_commit() RETURNS trigger LANGUAGE plpgsql AS "
                "$$ BEGIN RAISE EXCEPTION 'commit refused'; END $$"
            )
        )
        conn.execute(
            text(
                "CREATE CONSTRAINT TRIGGER refuse_commit AFTER INSERT OR UPDATE ON reports "
                "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION refuse_commit()"
            )
        )

    with pytest.raises(DBAPIError, match="commit refused"):
        save()

    assert _saved_state(database) == before


def test_submission_saved_just_before_an_outage_returns_its_id_and_is_not_repeated(database):
    database.migrate_schema()
    service = _service_with_store(database)
    saved_id = derive_idempotent_report_id("owner", SUBMISSION_KEY)
    name = database.engine.url.database
    admin = create_engine(
        os.environ["SENTRYSEARCH_TEST_DATABASE_URL"], isolation_level="AUTOCOMMIT"
    )

    def start_outage(_session):
        # Reconnecting fails too, so a pool that checks its connections cannot recover.
        with admin.connect() as conn:
            conn.execute(text(f'ALTER DATABASE "{name}" ALLOW_CONNECTIONS false'))
            conn.execute(
                text("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=:name"),
                {"name": name},
            )

    event.listen(database.SessionLocal, "after_commit", start_outage, once=True)
    try:
        first = _submit(service)
    finally:
        with admin.connect() as conn:
            conn.execute(text(f'ALTER DATABASE "{name}" ALLOW_CONNECTIONS true'))
        admin.dispose()
        database.engine.dispose()
    assert (first.report_id, first.created) == (saved_id, True)
    saved = _saved_state(database)
    assert saved == ([(saved_id, "generating")], 1, 1)

    retry = _submit(service)

    assert (retry.report_id, retry.created) == (saved_id, False)
    assert _saved_state(database) == saved


DATA_API_ROLES = ("anon", "authenticated")
NEW_TABLES = (
    "report_sources",
    "report_claims",
    "report_claim_support",
    "report_indicator_observations",
    "report_source_observations",
    "report_findings",
    "report_artifacts",
    "report_creation_admissions",
)


def _supabase_style_defaults(database, *, public: bool = True) -> None:
    """Create the Data API roles and grant them every new table, as Supabase does."""

    with database.engine.begin() as conn:
        existing = set(
            conn.execute(
                text("SELECT rolname FROM pg_roles WHERE rolname = ANY(:roles)"),
                {"roles": list(DATA_API_ROLES)},
            ).scalars()
        )
        for role in DATA_API_ROLES:
            if role not in existing:
                conn.execute(text(f'CREATE ROLE "{role}" NOLOGIN'))
        conn.execute(
            text(
                "ALTER DEFAULT PRIVILEGES IN SCHEMA public "
                "GRANT ALL ON TABLES TO anon, authenticated"
            )
        )
        if public:
            conn.execute(
                text("ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO PUBLIC")
            )


def _exposed_tables(database, tables) -> list[tuple[str, str]]:
    with database.engine.connect() as conn:
        rows = conn.execute(
            text(
                "SELECT c.relname, r.rolname FROM pg_class c "
                "JOIN pg_roles r ON r.rolname = ANY(:roles) "
                "WHERE c.relnamespace = 'public'::regnamespace AND c.relname = ANY(:tables) "
                "AND has_table_privilege(r.oid, c.oid, 'SELECT, INSERT, UPDATE, DELETE') "
                "UNION ALL "
                "SELECT c.relname, 'PUBLIC' FROM pg_class c, "
                "LATERAL aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) a "
                "WHERE c.relnamespace = 'public'::regnamespace AND c.relname = ANY(:tables) "
                "AND a.grantee = 0"
            ),
            {"roles": list(DATA_API_ROLES), "tables": list(tables)},
        ).all()
    return sorted((str(table), str(role)) for table, role in rows)


def _retained_report(database) -> None:
    import json

    from tests.conftest import build_threat_profile_data

    profile = build_threat_profile_data("https://research.vendor-security.com/report")
    with database.engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO reports(id, tool_name, status, threat_data, web_sources) "
                "VALUES (:id, 'Retained', 'completed', CAST(:td AS JSONB), CAST(:ws AS JSONB))"
            ),
            {
                "id": uuid.uuid4(),
                "td": json.dumps(profile),
                "ws": json.dumps(profile["webSearchSources"]["primarySources"]),
            },
        )


def test_release_commits_new_tables_without_data_api_access(database):
    from psycopg.errors import InsufficientPrivilege
    from sqlalchemy.exc import ProgrammingError

    _apply_revision_one_only(database)
    _supabase_style_defaults(database)
    _retained_report(database)

    database.migrate_schema()

    # Nothing is readable by the Data API roles or PUBLIC at the moment of commit.
    assert _exposed_tables(database, NEW_TABLES) == []
    with database.engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM report_claims")).scalar() == 10
        conn.execute(text("SET ROLE anon"))
        with pytest.raises(ProgrammingError) as denied:
            conn.execute(text("SELECT count(*) FROM report_claims"))
        assert isinstance(denied.value.orig, InsufficientPrivilege)
    # Repeating the release changes nothing and keeps the tables withheld.
    database.migrate_schema()
    assert _exposed_tables(database, NEW_TABLES) == []


def test_release_keeps_explicit_application_role_access(database):
    _supabase_style_defaults(database)
    database.migrate_schema()
    role = "app_" + uuid.uuid4().hex[:12]
    with database.engine.begin() as conn:
        conn.execute(text(f'CREATE ROLE "{role}" NOLOGIN'))
        conn.execute(text(f'GRANT USAGE ON SCHEMA public TO "{role}"'))
        conn.execute(text(f'GRANT SELECT, INSERT, UPDATE, DELETE ON {APP_TABLES} TO "{role}"'))
    try:
        with database.engine.connect() as conn:
            conn.execute(text(f'SET ROLE "{role}"'))
            assert conn.execute(text("SELECT count(*) FROM report_claims")).scalar() == 0
    finally:
        with database.engine.begin() as conn:
            conn.execute(text(f'DROP OWNED BY "{role}"'))
            conn.execute(text(f'DROP ROLE "{role}"'))


def test_release_refuses_tables_still_reachable_through_an_inherited_grant(database):
    leaky = "leaky_" + uuid.uuid4().hex[:12]
    _apply_revision_one_only(database)
    _supabase_style_defaults(database, public=False)
    with database.engine.begin() as conn:
        conn.execute(text(f'CREATE ROLE "{leaky}" NOLOGIN'))
        conn.execute(
            text(f'ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO "{leaky}"')
        )
        conn.execute(text(f'GRANT "{leaky}" TO anon'))
    try:
        with pytest.raises(RuntimeError, match="Storage migration failed"):
            database.migrate_schema()
        with database.engine.connect() as conn:
            assert conn.execute(text("SELECT to_regclass('public.report_claims')")).scalar() is None
            assert (
                conn.execute(
                    text("SELECT max(version) FROM sentrysearch_schema_migrations")
                ).scalar()
                == 1
            )
    finally:
        with database.engine.begin() as conn:
            conn.execute(text(f'REVOKE "{leaky}" FROM anon'))
            conn.execute(
                text(
                    f'ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE SELECT ON TABLES FROM "{leaky}"'
                )
            )


def test_failed_release_leaves_no_withheld_or_exposed_tables(database, monkeypatch):
    _apply_revision_one_only(database)
    _supabase_style_defaults(database)

    def fail(*args, **kwargs):
        raise RuntimeError("backfill failed")

    with monkeypatch.context() as scoped:
        scoped.setattr(ReportStorageService, "reconcile_reader_state", fail)
        with pytest.raises(RuntimeError, match="Storage migration failed"):
            database.migrate_schema()
    with database.engine.connect() as conn:
        assert conn.execute(text("SELECT to_regclass('public.report_claims')")).scalar() is None
    database.migrate_schema()
    assert _exposed_tables(database, NEW_TABLES) == []


def test_paging_shows_each_tied_report_once_for_every_sort(database):
    database.migrate_schema()
    reports = tied_reports()
    with database.engine.begin() as conn:
        conn.execute(insert(Report), reports)
    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = database
    for field in ReportSortField:
        for direction in SortOrder:
            ids = paged_ids(service, field, direction, len(reports))
            assert ids == expected_order(reports, field, direction), (field, direction)


@pytest.fixture
def lists(database, monkeypatch):
    """A migrated database read through the API, and an engine for writes from outside it."""

    from tests.test_report_list_reuse import ListReader

    database.migrate_schema()
    outside = create_engine(database.engine.url)
    try:
        yield ListReader(monkeypatch, database, database.engine), outside
    finally:
        outside.dispose()


LIST_SURFACES = (
    "/api/reports",
    "/api/reports?limit=2&page=2&sort_by=tool_name",
    "/api/reports?query=e&evaluation_verdict=pass",
    "/api/reports?requires_action=true",
    "/api/analytics/dashboard",
    "/api/analytics?time_range=30d",
)


def _add_varied_reports(conn) -> dict[str, uuid.UUID]:
    """Current rows, rows that predate stored reader state, and rows withheld for each reason."""

    from tests.conftest import build_threat_profile_data
    from tests.test_report_list_reuse import PROMOTION, add_judgment, add_report

    profile = build_threat_profile_data()
    old_state: dict[str, Any] = {
        "reader_state_version": None,
        "review_status": None,
        "eligible_for_handoff": None,
    }
    rows: dict[str, dict[str, Any]] = {
        "current": {},
        "failed": {"status": "failed", "generation_failure": {"checks": [{"code": "x"}]}},
        "pending evaluation": {"evaluation_status": "pending"},
        "old state": old_state,
        "old state judged": old_state,
        "old preview": {"content_preview": None},
        "old route": {"synthesis_route": None, "generation_route": {"used_fallback": True}},
        "promotion in profile": {"threat_data": {**profile, "notes": [PROMOTION]}},
        "promotion in sources": {"web_sources": [{"title": PROMOTION}]},
        "promotion in tags": {"search_tags": [PROMOTION]},
        "promotion in note": {},
        "excluded Markdown": {},
    }
    ids = {name: add_report(conn, name, **columns) for name, columns in rows.items()}
    add_report(conn, "another user's", owner="other")
    add_judgment(conn, ids["old state judged"], "accepted")
    add_judgment(conn, ids["promotion in note"], "accepted", PROMOTION)
    conn.execute(
        text("UPDATE report_artifacts SET policy_status='excluded' WHERE report_id=:id"),
        {"id": ids["excluded Markdown"]},
    )
    return ids


@pytest.mark.parametrize("path", LIST_SURFACES)
def test_repeated_lists_match_the_full_record_answer_without_reading_records(lists, path):
    from tests.test_report_list_reuse import ADMIN, ANALYST, OTHER

    reader, outside = lists
    with outside.begin() as conn:
        _add_varied_reports(conn)
    for user in (ANALYST, OTHER, ADMIN):
        expected = reader.call_uncached(path, user)
        assert reader.call(path, user) == expected
        assert reader.call(path, user) == expected
        # Only the report withheld for its judgment note is checked again.
        assert reader.full_record_reads == reader.checks <= 1


def test_page_judgments_and_total_take_one_statement(lists, monkeypatch):
    from src.api import main as api
    from src.storage.checked_reports import CheckedReports
    from tests.test_report_list_reuse import PAGES, add_reports_to_page

    reader, outside = lists
    with outside.begin() as conn:
        add_reports_to_page(conn)
    for case, (user, page, names, total, statements) in PAGES.items():
        monkeypatch.setattr(api, "checked_reports", CheckedReports())
        for expected_statements in statements:
            listed = reader.call(f"/api/reports?{page}&sort_by=tool_name&sort_order=asc", user)
            assert [row["tool_name"] for row in listed["reports"]] == names, case
            assert listed["pagination"]["total"] == total, case
            assert len(reader.statements) == expected_statements, case


def test_judgments_are_read_oldest_first_without_repeating_their_report(lists):
    from tests.test_report_list_reuse import (
        add_reports_with_histories,
        assert_histories_are_oldest_first,
    )

    reader, outside = lists
    with outside.begin() as conn:
        add_reports_with_histories(conn)

    assert_histories_are_oldest_first(reader.service)


def test_outside_sql_edit_is_seen_although_updated_at_is_unchanged(lists):
    from tests.test_report_list_reuse import PROMOTION, add_report

    reader, outside = lists
    with outside.begin() as conn:
        report_id = add_report(conn, "Edited")
        add_report(conn, "Same")
    reader.warm()
    stamp = text("SELECT updated_at FROM reports WHERE id=:id")
    with outside.begin() as conn:
        before = conn.scalar(stamp, {"id": report_id})
        conn.execute(
            text(
                "UPDATE reports SET threat_data = jsonb_build_object('a', CAST(:t AS text))"
                " WHERE id=:id"
            ),
            {"id": report_id, "t": PROMOTION},
        )
        assert conn.scalar(stamp, {"id": report_id}) == before

    assert reader.listed() == ["Same"]
    assert reader.checks == 1
    reader.warm()
    with outside.begin() as conn:
        conn.execute(text("UPDATE reports SET threat_data='{}' WHERE id=:id"), {"id": report_id})
    assert reader.listed() == ["Edited", "Same"]


def test_judgments_and_markdown_decisions_apply_to_checked_reports(lists):
    from tests.test_report_list_reuse import PROMOTION, add_judgment, add_report

    reader, outside = lists
    with outside.begin() as conn:
        report_id = add_report(conn, "Judged", reader_state_version=None)

    def row():
        [listed] = reader.call("/api/reports")["reports"]
        return listed["analyst_disposition"], listed["eligible_for_handoff"]

    def decide(status: str) -> None:
        with outside.begin() as conn:
            conn.execute(text("UPDATE report_artifacts SET policy_status=:s"), {"s": status})

    reader.warm()
    before = row()
    with outside.begin() as conn:
        add_judgment(conn, report_id, "accepted")
    after = row()
    assert (before[0], after[0]) == ("unreviewed", "accepted")
    assert (
        after
        == row()
        == (
            "accepted",
            reader.call_uncached("/api/reports")["reports"][0]["eligible_for_handoff"],
        )
    )

    reader.warm()
    decide("excluded")
    assert reader.call("/api/reports")["pagination"]["total"] == 0
    decide("allowed")
    assert row() == after

    with outside.begin() as conn:
        # The same judgment again, so only the note differs from what was checked.
        add_judgment(conn, report_id, "accepted", PROMOTION)
    hidden = reader.call("/api/reports")
    assert (hidden["reports"], hidden["pagination"]["excluded_on_page"]) == ([], 1)
    with outside.begin() as conn:
        conn.execute(
            text("DELETE FROM report_disposition_events WHERE note=:note"), {"note": PROMOTION}
        )
    assert row() == after


def test_checked_reports_stay_scoped_to_their_owner(lists):
    from tests.test_report_list_reuse import ADMIN, OTHER, add_report

    reader, outside = lists
    with outside.begin() as conn:
        report_id = add_report(conn, "Private")
    reader.warm()
    assert reader.listed(OTHER) == []
    assert reader.listed(ADMIN) == ["Private"]
    with outside.begin() as conn:
        conn.execute(text("UPDATE reports SET user_id='other' WHERE id=:id"), {"id": report_id})
    assert reader.listed() == []
    assert reader.listed(OTHER) == ["Private"]
    with outside.begin() as conn:
        conn.execute(text("DELETE FROM reports WHERE id=:id"), {"id": report_id})
    assert reader.listed(OTHER) == reader.listed(ADMIN) == []


def test_malformed_record_fails_every_time_until_it_is_repaired(lists):
    from tests.test_report_list_reuse import add_report

    reader, outside = lists
    with outside.begin() as conn:
        report_id = add_report(conn, "Broken")
    reader.warm()
    assess = text("UPDATE reports SET evidence_admissibility=CAST(:value AS jsonb) WHERE id=:id")
    with outside.begin() as conn:
        conn.execute(assess, {"id": report_id, "value": '{"status": "bogus"}'})
    for _ in range(2):
        reader.call("/api/reports", status=500)
    with outside.begin() as conn:
        conn.execute(assess, {"id": report_id, "value": None})
    assert reader.listed() == ["Broken"]


def _between_list_statements(database, action) -> None:
    """Run ``action`` once, after a page is chosen and before its records are read."""

    pending = [action]

    @event.listens_for(database.engine, "after_cursor_execute")
    def run(_conn, _cursor, statement, *_):
        if "reports.xmin" in statement and pending:
            pending.pop()()


@pytest.mark.parametrize("change", ["edit", "rename", "delete", "withhold"])
def test_report_changed_while_its_page_is_read_leaves_a_full_page(lists, change):
    """The page has one more match behind it, so a dropped row would also spoil the total."""

    from tests.test_report_list_reuse import PROMOTION, add_report

    reader, outside = lists
    with outside.begin() as conn:
        ids = {name: add_report(conn, name) for name in ("a", "b", "c")}
    path = "/api/reports?limit=2&sort_by=tool_name&sort_order=asc"
    statement = {
        "edit": "UPDATE reports SET web_sources=jsonb_build_array(CAST(:text AS text)) WHERE id=:id",
        "rename": "UPDATE reports SET tool_name='z' "
        "WHERE id=:id AND CAST(:text AS text) IS NOT NULL",
        "delete": "DELETE FROM reports WHERE id=:id AND CAST(:text AS text) IS NOT NULL",
        "withhold": "UPDATE report_artifacts SET policy_status='excluded' "
        "WHERE report_id=:id AND CAST(:text AS text) IS NOT NULL",
    }[change]

    def apply() -> None:
        with outside.begin() as conn:
            conn.execute(text(statement), {"id": ids["a"], "text": PROMOTION})

    _between_list_statements(reader.service.db_manager, apply)
    during = reader.call(path)

    assert during == reader.call_uncached(path) == reader.warm(path)
    assert [row["tool_name"] for row in during["reports"]] == (
        ["b"] if change == "edit" else ["b", "c"]
    )


def test_lost_connection_while_reading_records_keeps_nothing(lists):
    from tests.test_report_list_reuse import add_report

    reader, outside = lists
    with outside.begin() as conn:
        add_report(conn, "Kept")

    def disconnect() -> None:
        with outside.begin() as conn:
            conn.execute(
                text(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    "WHERE datname = current_database() AND pid <> pg_backend_pid()"
                )
            )

    _between_list_statements(reader.service.db_manager, disconnect)
    reader.call("/api/reports", status=500)
    reader.service.db_manager.engine.dispose()

    assert reader.listed() == ["Kept"]
    assert reader.checks == 1


def test_record_already_loaded_in_the_session_is_not_kept_under_its_new_version(lists):
    from src.api import main as api
    from tests.test_report_list_reuse import PROMOTION, add_report

    reader, outside = lists
    with outside.begin() as conn:
        report_id = add_report(conn, "Loaded")
    with reader.service.read_session() as session:
        loaded = session.get(Report, report_id)
        with outside.begin() as conn:
            conn.execute(text("UPDATE reports SET tool_name=:name"), {"name": PROMOTION})
        rows = reader.service.list_reports(session=session, checked_reports=api.checked_reports)
        assert api._project_report_collection(rows) == ([], 1)
        assert loaded is not None
    assert reader.listed() == []


def test_checked_reports_keep_the_fixed_order_of_ties(database):
    from src.storage.checked_reports import CheckedReports

    database.migrate_schema()
    reports = tied_reports()
    with database.engine.begin() as conn:
        conn.execute(insert(Report), reports)
    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = database
    service.list_reports_page = partial(service.list_reports_page, checked_reports=CheckedReports())
    for field in ReportSortField:
        for direction in SortOrder:
            ids = paged_ids(service, field, direction, len(reports))
            assert ids == expected_order(reports, field, direction), (field, direction)


@pytest.mark.parametrize(("method", "path"), [("GET", "/api/reports"), ("POST", "/api/search")])
def test_simultaneous_first_requests_share_what_the_first_ones_check(lists, method, path):
    from httpx import ASGITransport, AsyncClient

    from src.api import main as api
    from src.storage.checked_reports import MAX_LOADING_REQUESTS
    from tests.test_report_list_reuse import add_report

    reader, outside = lists
    with outside.begin() as conn:
        for number in range(5):
            add_report(conn, f"Report {number}")

    async def send_together():
        async with AsyncClient(
            transport=ASGITransport(app=api.app), base_url="http://test"
        ) as client:
            json = {} if method == "POST" else None
            return await asyncio.gather(
                *(client.request(method, path, json=json) for _ in range(12))
            )

    responses = asyncio.run(send_together())

    assert [response.status_code for response in responses] == [200] * 12
    assert len({response.text for response in responses}) == 1
    assert 1 <= reader.full_record_reads <= MAX_LOADING_REQUESTS


def test_request_waiting_to_load_records_holds_no_connection(lists, monkeypatch):
    from src.api import main as api
    from src.storage import checked_reports
    from tests.test_report_list_reuse import add_report

    reader, outside = lists
    with outside.begin() as conn:
        add_report(conn, "Listed")
    monkeypatch.setattr(checked_reports, "MAX_LOADING_REQUESTS", 1)
    monkeypatch.setattr(checked_reports, "MAX_LOADING_WAIT_SECONDS", 30.0)
    checked = checked_reports.CheckedReports()
    monkeypatch.setattr(api, "checked_reports", checked)
    pool = reader.service.db_manager.engine.pool
    waiting = Event()
    wait_to_load = checked.wait_to_load

    def wait(before_waiting) -> bool:
        def release() -> None:
            assert pool.checkedout() == 1
            before_waiting()
            waiting.set()

        return wait_to_load(release)

    with ThreadPoolExecutor(max_workers=1) as executor:
        with checked.request():
            assert checked.wait_to_load(lambda: None) is False
            monkeypatch.setattr(checked, "wait_to_load", wait)
            listed = executor.submit(reader.listed)
            assert waiting.wait(10)
            assert pool.checkedout() == 0
        assert listed.result(10) == ["Listed"]
