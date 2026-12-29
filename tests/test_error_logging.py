"""Database errors are logged by type and location, never by their text."""

import asyncio
import logging
import re
from contextlib import contextmanager
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import Mock

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.exc import OperationalError

from src.api import main as api
from src.api import report_jobs
from src.auth.supabase_auth import AuthenticatedUser
from src.core.markdown_generator import generate_markdown
from src.core.research_plan import DEFAULT_RESEARCH
from src.core.source_ledger import canonicalize_profile_sources
from src.storage.error_logging import describe_error, error_text, log_exception
from src.storage.report_service import ReportStorageService
from tests.conftest import build_threat_profile_data

REPORT_ID = "7d0f3b52-6a53-4f0e-9d0c-2f1f5f6f0a11"
LOCATION = r"OperationalError at src/[a-z/_]+\.py:\d+"


def database_error() -> OperationalError:
    return OperationalError(
        "SELECT marker_statement",
        {"id": "marker_parameter"},
        Exception('connection to server at "marker_host", port 5432 failed'),
    )


def failing_service() -> ReportStorageService:
    @contextmanager
    def session():
        raise database_error()
        yield

    service = ReportStorageService()
    service.s3_manager = Mock()
    service.db_manager = cast(Any, SimpleNamespace(get_session=session, get_read_session=session))
    return service


def assert_safe_record(caplog, logger_name: str, *expected: str) -> None:
    [record] = [item for item in caplog.records if item.name == logger_name]
    assert re.search(LOCATION, record.getMessage())
    assert all(text in record.getMessage() for text in expected)
    assert "marker" not in caplog.text
    assert "Traceback" not in caplog.text


NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
OWNER = {"owner_user_id": "owner"}
KEYED = {"idempotency_key": "submission-key-1", "request_fingerprint": "fingerprint"}
READS = {
    "get_report": ((REPORT_ID,), OWNER),
    "get_reports_batch": (([REPORT_ID],), OWNER),
    "get_download_url": ((REPORT_ID,), OWNER),
    "list_reports": ((), {}),
    "list_reports_page": ((), {}),
    "count_reports": ((), {}),
    "count_report_windows": ((), {"windows": {"all": {}}}),
    "get_report_stats": ((), {}),
    "get_dashboard_review_counts": ((), {}),
    "get_dashboard_aggregates": ((), {"windows": {"all": {}}}),
    "list_analytics_records": ((), {"created_after": NOW}),
    "get_search_filter_options": ((), {}),
    "get_unique_threat_types": ((), {}),
    "get_unique_categories": ((), {}),
    "get_popular_tags": ((), {}),
    "get_threat_type_stats": ((), {}),
    "get_quality_score_distribution": ((), {}),
}
PROFILE, SOURCES = canonicalize_profile_sources(build_threat_profile_data())
STORED = {
    "id": REPORT_ID,
    "threat_data": PROFILE,
    "web_sources": SOURCES,
    "markdown_content": generate_markdown(PROFILE),
}
WRITES = {
    "store_report": ((STORED,), {}),
    "create_pending_report": ((REPORT_ID, "Example", "owner"), {}),
    "reserve_pending_report": ((REPORT_ID, "Example", "owner"), KEYED),
    "finalize_report": ((REPORT_ID, {"tool_name": "Example"}), {}),
    "delete_report": ((REPORT_ID,), OWNER),
}
UNNAMED = {"get_reports_batch", "reserve_pending_report"}


@pytest.mark.parametrize("operation", [*READS, *WRITES])
def test_storage_logs_a_database_error_by_type_and_location(operation, caplog):
    args, kwargs = {**READS, **WRITES}[operation]
    with pytest.raises(OperationalError, match="marker_host"):
        getattr(failing_service(), operation)(*args, **kwargs)

    module = "report_queries" if operation in READS else "report_service"
    named = REPORT_ID in str(args) and operation not in UNNAMED
    assert_safe_record(caplog, f"src.storage.{module}", *([REPORT_ID] if named else []))


@pytest.mark.parametrize(
    ("operation", "args"),
    [("update_generation_stage", (REPORT_ID, "researching")), ("mark_report_failed", (REPORT_ID,))],
)
def test_storage_still_returns_false_when_a_status_write_fails(operation, args, caplog):
    assert getattr(failing_service(), operation)(*args) is False
    assert_safe_record(caplog, "src.storage.report_service", REPORT_ID)


def _get(path: str, monkeypatch, error: Exception):
    monkeypatch.setattr(api, "report_service", Mock(get_report=Mock(side_effect=error)))
    user = AuthenticatedUser("owner", "owner@example.com", {})
    monkeypatch.setitem(api.app.dependency_overrides, api.verify_jwt_token, lambda: user)

    async def request():
        transport = ASGITransport(app=api.app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            return await client.get(path)

    return asyncio.run(request())


def test_request_failure_logs_a_database_error_by_type_and_location(monkeypatch, caplog):
    response = _get(f"/api/reports/{REPORT_ID}", monkeypatch, database_error())

    assert (response.status_code, response.json()) == (500, {"detail": "Failed to get report"})
    assert_safe_record(caplog, "src.api.main", "Failed to get report", REPORT_ID)


def test_request_failure_keeps_the_traceback_of_another_error(monkeypatch, caplog):
    response = _get(f"/api/reports/{REPORT_ID}", monkeypatch, KeyError("missing-field"))

    assert response.status_code == 500
    [record] = [item for item in caplog.records if item.name == "src.api.main"]
    assert record.exc_info and "missing-field" in record.getMessage()
    assert "Traceback" in caplog.text


def test_request_failure_cannot_add_log_lines_through_the_report_id(monkeypatch, caplog):
    _get("/api/reports/x%0AERROR:forged", monkeypatch, database_error())

    [record] = [item for item in caplog.records if item.name == "src.api.main"]
    assert "\n" not in record.getMessage()


def test_generation_failures_hide_a_wrapped_database_error(monkeypatch, caplog):
    def generate(*_args, **_kwargs):
        try:
            raise database_error()
        except OperationalError as error:
            failure = {"error_code": "persistence_failed", "retryable": True}
            raise api.ReportGenerationExecutionError(failure) from error

    # This second error is not a database error, but its traceback prints the first one.
    reports = Mock(mark_report_failed=Mock(side_effect=RuntimeError("no connection")))
    monkeypatch.setattr(api, "generate_report_artifact", generate)
    monkeypatch.setattr(api, "report_service", reports)
    api.run_report_generation(REPORT_ID, "Example", "owner")

    reports.mark_report_failed.assert_called_once()
    generation, marking = [item for item in caplog.records if item.name == "src.api.main"]
    assert "Background generation failed" in generation.getMessage()
    assert "Could not mark" in marking.getMessage()
    for record in (generation, marking):
        assert REPORT_ID in record.getMessage()
        assert re.search("ReportGenerationExecutionError at src/api/main.py", record.getMessage())
        assert "OperationalError" in record.getMessage()
    assert "marker" not in caplog.text and "Traceback" not in caplog.text


def _evaluate(error: Exception) -> Mock:
    report = {"id": REPORT_ID, "user_id": "owner", "threat_data": {}}
    reports = Mock(get_report=Mock(return_value=report))
    reports.claim_report_evaluation.return_value = "lease"
    report_jobs.run_report_evaluation(
        reports,
        REPORT_ID,
        "owner",
        reader_safe_threat_data=lambda _report: {},
        canonicalize_profile_sources=lambda _profile: ({}, []),
        evaluate_saved_report=Mock(side_effect=error),
    )
    return reports


@pytest.mark.parametrize("error", [database_error(), KeyError("missing-field")])
def test_evaluation_keeps_the_traceback_only_without_a_database_error(error, caplog):
    reports = _evaluate(error)

    failure = reports.fail_report_evaluation.call_args.kwargs
    assert failure["error_code"] == "evaluator_unavailable"
    if isinstance(error, OperationalError):
        assert_safe_record(caplog, "src.api.report_jobs", REPORT_ID)
    else:
        assert "missing-field" in caplog.text and "Traceback" in caplog.text


def test_background_evaluation_locates_a_programming_error_without_its_text(monkeypatch, caplog):
    reports = Mock(get_report=Mock(return_value=["private-report-text"]))
    monkeypatch.setattr(api, "report_service", reports)
    api.run_background_evaluation(REPORT_ID, "owner")

    [record] = [item for item in caplog.records if item.name == "src.api.main"]
    assert re.search(r"AttributeError at src/api/report_jobs\.py:\d+$", record.getMessage())
    assert REPORT_ID in record.getMessage() and "private" not in caplog.text


def test_context_loaders_log_a_database_error_by_type_and_location(caplog):
    service = Mock(
        list_reports=Mock(side_effect=database_error()),
        get_report=Mock(side_effect=database_error()),
    )
    assert not report_jobs.load_prior_workspace_context(service, "Example", "owner").reports
    context = report_jobs.load_pending_context(
        service, REPORT_ID, "owner", runtime=False, legacy_options=DEFAULT_RESEARCH
    )

    assert context == (None, DEFAULT_RESEARCH)
    assert len(re.findall(LOCATION, caplog.text)) == 2
    assert "marker" not in caplog.text


def test_error_text_follows_what_a_traceback_would_print():
    try:
        try:
            raise database_error()
        except OperationalError:
            raise ValueError("connection settings rejected") from None
    except ValueError as error:
        suppressed = error

    # The traceback of this error does not include the database error.
    assert error_text(suppressed) == "connection settings rejected"
    assert describe_error(suppressed) == "ValueError"
    suppressed.__suppress_context__ = False
    assert error_text(suppressed) == "ValueError from OperationalError"


def test_log_exception_reports_its_caller(caplog):
    log_exception(logging.getLogger("example"), "Example failed", ValueError("detail"))

    [record] = caplog.records
    assert record.funcName == "test_log_exception_reports_its_caller"
    assert record.getMessage() == "Example failed: detail"
