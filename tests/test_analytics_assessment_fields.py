"""Analytics reads two fields of an evaluation, or all of it when no review status is stored."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from types import SimpleNamespace
from typing import Any, Iterator, cast
import uuid

import pytest
from sqlalchemy import create_engine, event, insert, null, text
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from src.api.analytics import ReportAnalytics, analytics_review_status
from src.core.report_content_policy import ARTIFACT_POLICY_VERSION
from src.domain.reports import EvaluationVerdict, ReportAnalyticsRecord
from src.storage.models import Report, ReportArtifact, ReportDispositionEvent
from src.storage.report_service import ReportStorageService

SQL_NULL = object()
DETAIL = "Evaluation detail that analytics never shows. " * 40


def evaluation(version: Any = 2, verdict: Any = "pass") -> dict[str, Any]:
    return {
        "evaluation_schema_version": version,
        "verdict": verdict,
        "section_validations": {"overview": DETAIL},
    }


def fields(version: Any, verdict: Any) -> dict[str, Any]:
    return {"evaluation_schema_version": version, "verdict": verdict}


# (review status, evaluation status, score, stored evaluation), then what analytics must see:
# (evaluation, evaluation status, verdict, review status).
CASES: dict[str, tuple[tuple[Any, ...], tuple[Any, ...]]] = {
    "pass": (
        ("reviewable", "completed", None, evaluation()),
        (fields(2, "pass"), "completed", "pass", "reviewable"),
    ),
    "enhance": (
        ("needs_attention", "completed", None, evaluation(verdict="needs_enhancement")),
        (
            fields(2, "needs_enhancement"),
            "completed",
            "needs_enhancement",
            "needs_attention",
        ),
    ),
    "status-from-verdict": (
        ("reviewable", None, None, evaluation(verdict="fail")),
        (fields(2, "fail"), "completed", "fail", "reviewable"),
    ),
    "unknown-evaluation-status": (
        ("reviewable", "retired", None, evaluation()),
        (fields(2, "pass"), "completed", "pass", "reviewable"),
    ),
    "evaluation-failed": (
        ("needs_evaluation", "failed", None, evaluation(verdict="unavailable")),
        (fields(2, "unavailable"), "failed", "unrecorded", "needs_evaluation"),
    ),
    "scored-before-verdicts": (
        ("reviewable", None, 4.5, {"overall_score": 4.5, "summary": DETAIL}),
        (fields(None, None), "completed", "legacy_likert", "reviewable"),
    ),
    "unknown-verdict": (
        ("reviewable", None, None, evaluation(verdict="excellent")),
        (fields(2, "excellent"), "unrecorded", "unrecorded", "reviewable"),
    ),
    "verdict-null": (
        ("reviewable", None, None, evaluation(verdict=None)),
        (fields(2, None), "unrecorded", "unrecorded", "reviewable"),
    ),
    "version-text": (
        ("reviewable", None, None, evaluation(version="2")),
        (fields("2", "pass"), "unrecorded", "unrecorded", "reviewable"),
    ),
    "version-float": (
        ("reviewable", None, None, evaluation(version=2.0)),
        (fields(2.0, "pass"), "completed", "pass", "reviewable"),
    ),
    "version-true": (
        ("reviewable", None, None, evaluation(version=True)),
        (fields(True, "pass"), "unrecorded", "unrecorded", "reviewable"),
    ),
    "list": (
        ("reviewable", None, 3.0, [2, "pass", DETAIL]),
        (fields(None, None), "completed", "legacy_likert", "reviewable"),
    ),
    "text": (
        ("reviewable", None, None, "pass"),
        (fields(None, None), "unrecorded", "unrecorded", "reviewable"),
    ),
    "json-null": (
        ("needs_evaluation", None, None, None),
        (fields(None, None), "unrecorded", "unrecorded", "needs_evaluation"),
    ),
    "not-evaluated": (
        ("evaluation_pending", "pending", None, SQL_NULL),
        (fields(None, None), "pending", "unrecorded", "evaluation_pending"),
    ),
    "no-review-status": (
        (None, "completed", None, evaluation()),
        (evaluation(), "completed", "pass", "needs_attention"),
    ),
    "empty-review-status": (
        ("", None, None, evaluation(verdict="fail")),
        (evaluation(verdict="fail"), "completed", "fail", "needs_attention"),
    ),
    "no-review-status-list": (
        (None, None, None, [2, "pass"]),
        (None, "unrecorded", "unrecorded", "needs_evaluation"),
    ),
    "no-review-status-not-evaluated": (
        (None, None, None, SQL_NULL),
        (None, "unrecorded", "unrecorded", "needs_evaluation"),
    ),
}
# The overview of every case above, counted by hand.
OVERVIEW = {
    "reports_in_period": 19,
    "scored_reports": 2,
    "evaluation_failed_reports": 1,
    "reviewable_reports": 11,
    "needs_attention_reports": 7,
    "evaluated_v2_reports": 7,
    "gate_passed_reports": 4,
    "gate_needs_enhancement_reports": 1,
    "gate_failed_reports": 2,
    "legacy_likert_reports": 2,
}


def insert_evaluated_reports(conn: Connection) -> None:
    """Add one report for each case, named by its threat type."""

    created_at = datetime.now(timezone.utc) - timedelta(days=1)
    for case, ((review_status, evaluation_status, score, assessment), _seen) in CASES.items():
        report_id = uuid.uuid4()
        markdown_key = f"reports/{report_id}/report.md"
        conn.execute(
            insert(Report).values(
                id=report_id,
                tool_name=case,
                threat_type=case,
                user_id="owner",
                status="completed",
                quality_score=score,
                evaluation_status=evaluation_status,
                quality_assessment=null() if assessment is SQL_NULL else assessment,
                review_status=review_status,
                markdown_s3_key=markdown_key,
                created_at=created_at,
            )
        )
        conn.execute(
            insert(ReportArtifact).values(
                report_id=report_id,
                kind="markdown",
                s3_key=markdown_key,
                policy_status="allowed",
                policy_version=ARTIFACT_POLICY_VERSION,
            )
        )


def _records(service: ReportStorageService) -> dict[str, ReportAnalyticsRecord]:
    since = datetime.now(timezone.utc) - timedelta(days=7)
    records = service.list_analytics_records(created_after=since, user_id="owner")
    return {str(record.threat_type): record for record in records}


def assert_evaluations_read(service: ReportStorageService, *, leave_out: str = "") -> None:
    """Check how much of each evaluation the database returns."""

    # Compare JSON text, because 2 == 2.0 and 1 == True in Python.
    read = {
        case: json.dumps(record.quality_assessment, sort_keys=True)
        for case, record in _records(service).items()
        if case != leave_out
    }
    assert read == {
        case: json.dumps(expected[0], sort_keys=True)
        for case, (_stored, expected) in CASES.items()
        if case != leave_out
    }


def assert_analytics_answer(service: ReportStorageService) -> None:
    """Check each report's derived state, then both pages that count it."""

    assert {
        case: (
            record.evaluation_status.value,
            record.evaluation_verdict.value,
            analytics_review_status(record).value,
        )
        for case, record in _records(service).items()
    } == {case: expected[1:] for case, (_stored, expected) in CASES.items()}

    # Recent activity reads whole reports another way, so leave it out.
    analytics = ReportAnalytics(service, project_collection=lambda _rows: ([], 0))
    overview = analytics.overview(user_id="owner", time_range="7d")["overview"]
    assert {name: overview[name] for name in OVERVIEW} == OVERVIEW
    dashboard = service.get_dashboard_review_counts(user_id="owner")
    assert dashboard["needs_attention_reports"] == OVERVIEW["needs_attention_reports"]


# PostgreSQL compares both fields as text and trusts only a finished evaluation, so its answer
# differs from the one worked out in Python for a few malformed records. Every case not named
# here is unrecorded.
STORED_VERDICTS = {
    "pass": "pass",
    "enhance": "needs_enhancement",
    "status-from-verdict": "fail",
    "scored-before-verdicts": "legacy_likert",
    "version-text": "pass",
    "list": "legacy_likert",
    "no-review-status": "pass",
    "empty-review-status": "fail",
}
SORT_ORDER = ("pass", "needs_enhancement", "fail", "legacy_likert", "unrecorded")


def _cases(verdict: str) -> set[str]:
    return {case for case in CASES if STORED_VERDICTS.get(case, "unrecorded") == verdict}


def assert_stored_verdicts(service: ReportStorageService) -> None:
    """Check the counts, every filter and both sort directions against ``STORED_VERDICTS``."""

    expected = {
        "gate_passed_reports": len(_cases("pass")),
        "gate_needs_enhancement_reports": len(_cases("needs_enhancement")),
        "gate_failed_reports": len(_cases("fail")),
        "legacy_likert_reports": len(_cases("legacy_likert")),
    }
    for counts in (
        service.get_dashboard_review_counts(user_id="owner"),
        service.get_dashboard_aggregates(user_id="owner", windows={"all": {}})["review_counts"],
        service.get_dashboard_aggregates(
            user_id="owner", windows={"all": {}, "other": {"user_id": "other"}}
        )["review_counts"],
        service.get_dashboard_aggregates(user_id=None, windows={"all": {}})["review_counts"],
    ):
        assert {name: counts[name] for name in expected} == expected

    def listed(**search: Any) -> list[str]:
        rows = service.list_reports(limit=100, user_id="owner", **search)
        return [str(row["tool_name"]) for row in rows]

    for verdict in EvaluationVerdict:
        assert set(listed(evaluation_verdicts=[verdict])) == _cases(verdict.value)
        assert service.count_reports(user_id="owner", evaluation_verdicts=[verdict]) == len(
            _cases(verdict.value)
        )
    either = [EvaluationVerdict.FAIL, EvaluationVerdict.UNRECORDED]
    assert set(listed(evaluation_verdicts=either)) == _cases("fail") | _cases("unrecorded")

    for direction, ranks in (("desc", SORT_ORDER), ("asc", (*SORT_ORDER[3::-1], "unrecorded"))):
        rows = listed(sort_by="evaluation_verdict", sort_order=direction)
        shown = [STORED_VERDICTS.get(case, "unrecorded") for case in rows]
        assert len(shown) == len(CASES)
        assert shown == sorted(shown, key=ranks.index)


def add_jsonb_functions(connection: Any, _record: Any) -> None:
    """Give SQLite the PostgreSQL functions analytics uses. JSON values arrive as text."""

    def build(*parts: Any) -> str:
        pairs = zip(parts[::2], parts[1::2], strict=True)
        return json.dumps({key: json.loads(value or "null") for key, value in pairs})

    connection.create_function("jsonb_build_object", -1, build)
    # The path is always "$", the value itself.
    connection.create_function("jsonb_path_query_first", 2, lambda value, _path: value)


@pytest.fixture
def service() -> Iterator[ReportStorageService]:
    engine: Engine = create_engine("sqlite://", poolclass=StaticPool)
    event.listen(engine, "connect", add_jsonb_functions)
    with engine.begin() as conn:
        for model in (Report, ReportArtifact, ReportDispositionEvent):
            table = model.__table__
            columns = ", ".join(f'"{column.name}"' for column in table.columns)
            conn.execute(text(f'CREATE TABLE "{table.name}" ({columns})'))
        insert_evaluated_reports(conn)
    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, SimpleNamespace(get_read_session=lambda: Session(engine)))
    yield service
    engine.dispose()


def test_analytics_reads_two_fields_unless_the_review_status_must_be_derived(
    service: ReportStorageService,
) -> None:
    # SQLite extracts true as 1; tests/storage_postgres.py covers that case.
    assert_evaluations_read(service, leave_out="version-true")


def test_analytics_answer_covers_current_old_malformed_and_unscored_reports(
    service: ReportStorageService,
) -> None:
    assert_analytics_answer(service)


def test_counts_filters_and_sorting_agree_on_every_stored_verdict(
    service: ReportStorageService,
) -> None:
    def with_text_values(value: str | None, _path: str) -> str | None:
        """PostgreSQL's ->> reads 2 as text, but SQLite's reads it as a number."""

        evaluation = json.loads(value or "null")
        if not isinstance(evaluation, dict):
            return value
        texts = {k: v if isinstance(v, str) else json.dumps(v) for k, v in evaluation.items()}
        return json.dumps(texts)

    with service.db_manager.get_read_session() as session:
        connection = session.connection().connection
        connection.create_function("jsonb_path_query_first", 2, with_text_values)
        # The dashboard statement also asks for score buckets, which this test does not check.
        connection.create_function("width_bucket", 4, lambda *_: 0)

    assert_stored_verdicts(service)


def test_unexpected_review_status_still_fails_the_read(service: ReportStorageService) -> None:
    with service.db_manager.get_read_session() as session:
        session.execute(
            text("UPDATE reports SET review_status = 'retired' WHERE tool_name = 'pass'")
        )
        session.commit()

    with pytest.raises(ValueError, match="'retired' is not a valid ReviewStatus"):
        _records(service)
