from datetime import datetime, timezone
from contextlib import contextmanager
from types import SimpleNamespace
from typing import Any, cast
import uuid

import pytest
from pydantic import ValidationError
from sqlalchemy.dialects import postgresql

from src.api.contracts import ModelRouteProvenance, PaginationParams, ReportDetail, SearchFilters
from src.domain.execution import DispatchState, RuntimeDispatchSnapshot
from src.domain.model_routes import generation_fallback_state
from src.domain.reports import (
    AnalystDisposition,
    ClassificationStatus,
    EvaluationVerdict,
    ReportFilters,
    ReportStatus,
    ReviewStatus,
)
from src.storage.report_service import ReportStorageService
from src.core.report_content_policy import ARTIFACT_POLICY_VERSION
from src.storage.models import (
    Report,
    ReportArtifact,
    ReportDispositionEvent,
    ReportRuntimeDispatch,
)


def compile_sort(sort_by: str, sort_order: str) -> str:
    expression = ReportStorageService._report_sort_expression(sort_by, sort_order)
    return str(expression.compile(dialect=postgresql.dialect()))


def test_metric_sort_orders_null_values_last():
    assert compile_sort("quality_score", "desc") == "reports.quality_score DESC NULLS LAST"
    assert compile_sort("processing_time_ms", "desc") == (
        "reports.processing_time_ms DESC NULLS LAST"
    )


def test_unknown_sort_field_falls_back_to_created_at_with_nulls_last():
    assert compile_sort("unsupported_field", "desc") == "reports.created_at DESC NULLS LAST"


def test_report_contracts_reject_unknown_sort_fields():
    with pytest.raises(ValidationError):
        PaginationParams(sort_by=cast(Any, "unsupported_field"))


def test_report_contract_collection_defaults_are_isolated():
    first_filters = SearchFilters()
    second_filters = SearchFilters()
    first_filters.tags.append("reviewed")

    first_report = ReportDetail(
        id="one",
        tool_name="Example",
        category="malware",
        threat_type="trojan",
        quality_score=4.0,
        created_at=datetime(2026, 8, 12, 12, tzinfo=timezone.utc),
    )
    second_report = ReportDetail(
        id="two",
        tool_name="Another",
        category="malware",
        threat_type="trojan",
        quality_score=4.0,
        created_at=datetime(2026, 8, 12, 12, tzinfo=timezone.utc),
    )
    first_report.search_tags.append("reviewed")

    assert second_filters.tags == []
    assert second_report.search_tags == []


def test_report_schema_and_contract_preserve_route_provenance():
    assert "generation_route" in Report.__table__.c
    assert "research_route" in Report.__table__.c
    assert "synthesis_route" in Report.__table__.c
    assert "evaluation_route" in Report.__table__.c

    route = ModelRouteProvenance(
        requested_models=["google/gemma-4-26b-a4b-it:free"],
        requested_providers=["google-ai-studio"],
        selected_models=["google/gemma-4-26b-a4b-it"],
        actual_models=["google/gemma-4-26b-a4b-it"],
        providers=["Google AI Studio"],
        used_fallback=True,
        request_count=4,
    )

    assert route.used_fallback is True
    assert generation_fallback_state(route.model_dump()) is True
    assert generation_fallback_state(None) is None


def test_additive_migration_creates_model_route_columns():
    from src.storage.schema import MIGRATION_SQL

    statements = [statement.strip() for statement in MIGRATION_SQL.read_text().split(";")]

    assert "ALTER TABLE reports ADD COLUMN IF NOT EXISTS generation_route JSONB" in statements
    assert "ALTER TABLE reports ADD COLUMN IF NOT EXISTS research_route JSONB" in statements
    assert "ALTER TABLE reports ADD COLUMN IF NOT EXISTS synthesis_route JSONB" in statements
    assert "ALTER TABLE reports ADD COLUMN IF NOT EXISTS evaluation_route JSONB" in statements
    assert (
        "ALTER TABLE reports ADD COLUMN IF NOT EXISTS evaluation_status VARCHAR(20)" in statements
    )
    assert (
        "ALTER TABLE reports ADD COLUMN IF NOT EXISTS evaluation_error_code VARCHAR(50)"
        in statements
    )
    assert (
        "ALTER TABLE reports ADD COLUMN IF NOT EXISTS evaluation_attempts INTEGER DEFAULT 0"
        in statements
    )
    assert "ALTER TABLE reports ADD COLUMN IF NOT EXISTS evaluated_at TIMESTAMPTZ" in statements
    assert "ALTER TABLE reports ADD COLUMN IF NOT EXISTS content_preview TEXT" in statements
    assert (
        "ALTER TABLE reports ADD COLUMN IF NOT EXISTS evidence_admissibility_status "
        "VARCHAR(30) DEFAULT 'unassessed'" in statements
    )
    assert "ALTER TABLE reports ADD COLUMN IF NOT EXISTS evidence_admissibility JSONB" in statements
    assert "ALTER TABLE reports ADD COLUMN IF NOT EXISTS review_status VARCHAR(30)" in statements
    assert (
        "ALTER TABLE reports ADD COLUMN IF NOT EXISTS classification_status VARCHAR(30)"
        in statements
    )
    assert (
        "ALTER TABLE reports ADD COLUMN IF NOT EXISTS generation_failure_stage VARCHAR(20)"
        in statements
    )
    assert any(
        "CREATE TABLE IF NOT EXISTS report_disposition_events" in item for item in statements
    )
    assert any(
        "CREATE TABLE IF NOT EXISTS report_runtime_dispatches" in item for item in statements
    )


def test_pending_report_and_runtime_dispatch_are_added_before_one_commit(monkeypatch):
    added: list[Any] = []
    commits = 0

    class FakeSession:
        def add(self, value: Any) -> None:
            added.append(value)

        def commit(self) -> None:
            nonlocal commits
            commits += 1

    class FakeDatabaseManager:
        @contextmanager
        def get_session(self):
            yield FakeSession()

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, FakeDatabaseManager())
    monkeypatch.setattr(service, "_reserve_report_creation", lambda *_: None)

    service.create_pending_report(
        "ad0a93e1-4d27-4388-83f0-c1c8fa688a2e",
        "Cobalt Strike",
        user_id="analyst-user",
        runtime_dispatch=True,
    )

    assert len(added) == 2
    assert isinstance(added[0], Report)
    assert isinstance(added[1], ReportRuntimeDispatch)
    assert added[1].report_id == added[0].id
    assert commits == 1


def test_runtime_dispatch_read_uses_exact_report_key_and_returns_a_snapshot():
    report_id = uuid.uuid4()
    run_id = uuid.uuid4()
    row = ReportRuntimeDispatch(report_id=report_id, runtime_run_id=run_id, state="submitted")

    class FakeSession:
        def get(self, model, key):
            assert model is ReportRuntimeDispatch
            return row if key == report_id else None

    class FakeDatabaseManager:
        @contextmanager
        def get_read_session(self):
            yield FakeSession()

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, FakeDatabaseManager())
    assert service.get_runtime_dispatch(str(report_id)) == RuntimeDispatchSnapshot(
        DispatchState.SUBMITTED, str(run_id)
    )
    assert service.get_runtime_dispatch(str(uuid.uuid4())) is None
    assert service.get_runtime_dispatch(report_id.hex) is None
    assert service.get_runtime_dispatch("invalid") is None


def test_runtime_dispatch_acknowledgement_records_run_id_and_attempt():
    dispatch = ReportRuntimeDispatch(
        report_id=uuid.UUID("ad0a93e1-4d27-4388-83f0-c1c8fa688a2e"),
        state="pending",
        dispatch_attempts=0,
    )
    commits = 0

    class FakeQuery:
        def filter(self, *_args):
            return self

        def with_for_update(self):
            return self

        def first(self):
            return dispatch

    class FakeSession:
        def query(self, model):
            assert model is ReportRuntimeDispatch
            return FakeQuery()

        def commit(self):
            nonlocal commits
            commits += 1

    class FakeDatabaseManager:
        @contextmanager
        def get_session(self):
            yield FakeSession()

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, FakeDatabaseManager())

    assert service.mark_runtime_dispatch_submitted(
        str(dispatch.report_id),
        "11111111-1111-1111-1111-111111111111",
    )
    assert dispatch.state == "submitted"
    assert str(dispatch.runtime_run_id) == "11111111-1111-1111-1111-111111111111"
    assert dispatch.dispatch_attempts == 1
    assert commits == 1


def test_runtime_dispatch_failure_remains_pending_for_replay():
    dispatch = ReportRuntimeDispatch(
        report_id=uuid.UUID("ad0a93e1-4d27-4388-83f0-c1c8fa688a2e"),
        state="pending",
        dispatch_attempts=0,
    )

    class FakeQuery:
        def filter(self, *_args):
            return self

        def with_for_update(self):
            return self

        def first(self):
            return dispatch

    class FakeSession:
        def query(self, model):
            assert model is ReportRuntimeDispatch
            return FakeQuery()

        def commit(self):
            return None

    class FakeDatabaseManager:
        @contextmanager
        def get_session(self):
            yield FakeSession()

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, FakeDatabaseManager())

    assert service.record_runtime_dispatch_failure(
        str(dispatch.report_id),
        "runtime_unavailable",
    )
    assert dispatch.state == "pending"
    assert dispatch.dispatch_attempts == 1
    assert dispatch.last_error_code == "runtime_unavailable"


def test_search_filter_expression_has_each_advertised_text_field_once():
    filters = ReportFilters(search_query="example")

    expressions = ReportStorageService._report_filter_expressions(filters)
    compiled = " ".join(
        str(expression.compile(dialect=postgresql.dialect())) for expression in expressions
    )

    assert compiled.count("reports.tool_name ILIKE") == 1
    assert compiled.count("reports.category ILIKE") == 1
    assert compiled.count("reports.threat_type ILIKE") == 1


def test_review_and_generation_statuses_are_queryable_contract_fields():
    filters = ReportFilters(
        statuses=(ReportStatus.COMPLETED,),
        review_statuses=(ReviewStatus.REVIEWABLE, ReviewStatus.NEEDS_ATTENTION),
    )
    compiled = " ".join(
        str(
            expression.compile(
                dialect=postgresql.dialect(),
                compile_kwargs={"literal_binds": True},
            )
        )
        for expression in ReportStorageService._report_filter_expressions(filters)
    )

    assert "reports.status IN" in compiled
    assert "reports.review_status IN" in compiled


def test_actionable_filter_uses_current_evaluation_disposition_without_backfill():
    filters = ReportFilters(requires_action=True)
    compiled = " ".join(
        str(
            expression.compile(
                dialect=postgresql.dialect(),
                compile_kwargs={"literal_binds": True},
            )
        )
        for expression in ReportStorageService._report_filter_expressions(filters)
    )

    assert (
        "report_disposition_events.evaluation_attempt = coalesce(reports.evaluation_attempts"
        in compiled
    )
    assert "needs_revision" in compiled
    assert "reviewable" in compiled


def test_handoff_filter_requires_current_acceptance_and_passed_evidence():
    filters = ReportFilters(eligible_for_handoff=True)
    compiled = " ".join(
        str(
            expression.compile(
                dialect=postgresql.dialect(),
                compile_kwargs={"literal_binds": True},
            )
        )
        for expression in ReportStorageService._report_filter_expressions(filters)
    )

    # Completion, scoring, passed evidence, and current acceptance are stored in
    # eligible_for_handoff at write time by the domain rules; the filter reads it.
    assert "reports.eligible_for_handoff IS true" in compiled
    assert "report_artifacts.policy_status = 'allowed'" in compiled
    assert "reports.evidence_admissibility_status" not in compiled


def test_fresh_evaluation_vintage_returns_to_unreviewed_without_deleting_history():
    report = Report(
        id="ad0a93e1-4d27-4388-83f0-c1c8fa688a2e",
        tool_name="Havoc",
        status="completed",
        evaluation_status="completed",
        evaluation_attempts=2,
        quality_score=4.0,
    )
    event = ReportDispositionEvent(
        id="bd0a93e1-4d27-4388-83f0-c1c8fa688a2e",
        report_id=report.id,
        reviewer_user_id="analyst-user",
        disposition=AnalystDisposition.ACCEPTED.value,
        evaluation_attempt=1,
        created_at=datetime(2026, 8, 14, 12, tzinfo=timezone.utc),
    )

    class FakeQuery:
        def filter(self, *args):
            return self

        def order_by(self, *args):
            return self

        def all(self):
            return [event]

    class FakeSession:
        def query(self, *args):
            return FakeQuery()

    projected = ReportStorageService._attach_disposition_state(FakeSession(), [report])[0]

    assert projected["analyst_disposition"] == AnalystDisposition.UNREVIEWED.value
    assert projected["current_disposition"] is None
    assert len(projected["disposition_history"]) == 1
    assert projected["disposition_history"][0]["is_current"] is False


def test_re_evaluation_advances_the_vintage_without_touching_disposition_events():
    report = Report(
        id="ad0a93e1-4d27-4388-83f0-c1c8fa688a2e",
        tool_name="Havoc",
        status="completed",
        evaluation_status="completed",
        evaluation_attempts=1,
        quality_score=4.0,
        web_sources=[{"url": "https://example.com"}],
        quality_assessment={"summary": {"passed_sections": 1}},
    )

    class FakeQuery:
        def filter(self, *args):
            return self

        def with_for_update(self):
            return self

        def first(self):
            return report

    class FakeSession:
        def query(self, *args):
            assert args == (Report,)
            return FakeQuery()

        def commit(self):
            return None

    class FakeDatabaseManager:
        @contextmanager
        def get_session(self):
            yield FakeSession()

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, FakeDatabaseManager())

    assert service.begin_report_evaluation(str(report.id), user_id="analyst-user") is True
    assert report.evaluation_attempts == 2
    assert report.evaluation_status == "pending"
    assert report.review_status == "evaluation_pending"


def test_disposition_append_records_the_current_evaluation_vintage():
    report = Report(
        id="ad0a93e1-4d27-4388-83f0-c1c8fa688a2e",
        tool_name="Havoc",
        status="completed",
        evaluation_status="completed",
        evaluation_attempts=3,
        quality_score=4.0,
    )
    added: list[ReportDispositionEvent] = []

    class FakeQuery:
        def filter(self, *args):
            return self

        def with_for_update(self):
            return self

        def first(self):
            return report

    class FakeSession:
        def query(self, *args):
            assert args == (Report,)
            return FakeQuery()

        def add(self, event):
            added.append(event)

        def flush(self):
            event = cast(Any, added[0])
            event.id = uuid.UUID("bd0a93e1-4d27-4388-83f0-c1c8fa688a2e")
            event.created_at = datetime(2026, 8, 14, 12, tzinfo=timezone.utc)

        def refresh(self, event):
            return None

        def commit(self):
            return None

    class FakeDatabaseManager:
        @contextmanager
        def get_session(self):
            yield FakeSession()

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, FakeDatabaseManager())

    result = service.append_report_disposition(
        str(report.id),
        disposition=AnalystDisposition.NEEDS_REVISION,
        note="  Reconcile the timeline.  ",
        reviewer_user_id="analyst-user",
        owner_user_id="analyst-user",
    )

    assert len(added) == 1
    assert added[0].evaluation_attempt == 3
    assert added[0].reviewer_user_id == "analyst-user"
    assert result is not None
    assert result["disposition"] == "needs_revision"
    assert result["note"] == "Reconcile the timeline."
    assert result["is_current"] is True


def test_accepting_recorded_conflicts_requires_an_analyst_note():
    report = Report(
        id="ad0a93e1-4d27-4388-83f0-c1c8fa688a2e",
        tool_name="Havoc",
        status="completed",
        evaluation_status="completed",
        evaluation_attempts=3,
        quality_score=4.0,
        evidence_admissibility_status="passed",
        quality_assessment={
            "consistency": {"inconsistencies": ["Timeline conflicts with metadata."]}
        },
    )

    class FakeQuery:
        def filter(self, *args):
            return self

        def with_for_update(self):
            return self

        def first(self):
            return report

    class FakeSession:
        def query(self, *args):
            return FakeQuery()

    class FakeDatabaseManager:
        @contextmanager
        def get_session(self):
            yield FakeSession()

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, FakeDatabaseManager())

    with pytest.raises(ValueError, match="recorded conflicts requires an analyst note"):
        service.append_report_disposition(
            str(report.id),
            disposition=AnalystDisposition.ACCEPTED,
            note=None,
            reviewer_user_id="analyst-user",
            owner_user_id="analyst-user",
        )


def test_unassessed_report_cannot_be_accepted_for_reuse():
    report = Report(
        id="ad0a93e1-4d27-4388-83f0-c1c8fa688a2e",
        tool_name="Legacy report",
        status="completed",
        evaluation_status="completed",
        evaluation_attempts=1,
        quality_score=4.0,
        evidence_admissibility_status="unassessed",
    )

    class FakeQuery:
        def filter(self, *args):
            return self

        def with_for_update(self):
            return self

        def first(self):
            return report

    class FakeSession:
        def query(self, *args):
            return FakeQuery()

    class FakeDatabaseManager:
        @contextmanager
        def get_session(self):
            yield FakeSession()

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, FakeDatabaseManager())

    with pytest.raises(ValueError, match="passed evidence admissibility"):
        service.append_report_disposition(
            str(report.id),
            disposition=AnalystDisposition.ACCEPTED,
            note="Legacy review.",
            reviewer_user_id="analyst-user",
            owner_user_id="analyst-user",
        )


def test_legacy_classification_reconciliation_keeps_unknown_reasons_distinct():
    service = ReportStorageService.__new__(ReportStorageService)

    reconciled = service.resolve_classification(
        tool_name="Havoc",
        threat_data={"coreMetadata": {"category": "Post-exploitation C2 framework"}},
        stored_category="unknown",
        stored_threat_type="unknown",
        legacy=True,
    )
    unmapped = service.resolve_classification(
        tool_name="Example",
        threat_data={"coreMetadata": {"category": "Bespoke research artifact"}},
        stored_category="unknown",
        stored_threat_type="unknown",
        legacy=True,
    )
    unrecorded = service.resolve_classification(
        tool_name="Example",
        threat_data={},
        stored_category="unknown",
        stored_threat_type="unknown",
        legacy=True,
    )
    already_reconciled = service.resolve_classification(
        tool_name="Havoc",
        threat_data={"coreMetadata": {"category": "Post-exploitation C2 framework"}},
        stored_category="malware",
        stored_threat_type="post_exploitation_framework",
        stored_status="reconciled",
        legacy=True,
    )

    assert reconciled == (
        "malware",
        "post_exploitation_framework",
        ClassificationStatus.RECONCILED,
    )
    assert unmapped[2] is ClassificationStatus.UNMAPPED
    assert unrecorded[2] is ClassificationStatus.UNRECORDED
    assert already_reconciled[2] is ClassificationStatus.RECONCILED


def test_failed_generation_preserves_the_last_observed_stage_for_recovery():
    report = Report(
        id="ad0a93e1-4d27-4388-83f0-c1c8fa688a2e",
        tool_name="Havoc",
        status="generating",
        generation_stage="validating",
    )

    class FakeQuery:
        def __init__(self, model):
            self.model = model

        def filter(self, *args):
            return self

        def with_for_update(self):
            return self

        def first(self):
            return report if self.model is Report else None

    class FakeSession:
        def query(self, model):
            return FakeQuery(model)

        def commit(self):
            return None

    class FakeDatabaseManager:
        @contextmanager
        def get_session(self):
            yield FakeSession()

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, FakeDatabaseManager())

    assert service.mark_report_failed(str(report.id)) is True
    assert report.generation_failure_stage == "validating"
    assert report.status == "failed"
    assert report.review_status == "generation_failed"


def test_failed_evidence_gate_persists_its_named_audit_record():
    report = Report(
        id="ad0a93e1-4d27-4388-83f0-c1c8fa688a2f",
        tool_name="Noodle RAT",
        status="generating",
        generation_stage="validating",
    )
    assessment = {
        "schemaVersion": "1",
        "status": "blocked",
        "sourceObservations": [],
        "indicatorObservations": [],
        "blockingFindings": ["TEST-NET-2 address was rejected."],
        "summary": {"rejectedIndicators": 1},
    }

    class FakeQuery:
        def __init__(self, model):
            self.model = model

        def filter(self, *args):
            return self

        def with_for_update(self):
            return self

        def first(self):
            return report if self.model is Report else None

    class FakeSession:
        def query(self, model):
            return FakeQuery(model)

        def commit(self):
            return None

    class FakeDatabaseManager:
        @contextmanager
        def get_session(self):
            yield FakeSession()

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, FakeDatabaseManager())

    assert (
        service.mark_report_failed(
            str(report.id),
            error_code="evidence_inadmissible",
            failure={"evidence_admissibility": assessment},
        )
        is True
    )
    assert report.evidence_admissibility_status == "blocked"
    assert report.evidence_admissibility_version == "1"
    assert report.evidence_admissibility == assessment


def test_empty_quality_distribution_has_no_average_score():
    statements: list[str] = []

    class FakeResult:
        def one_or_none(self):
            return (None, 0, 0, 0, 0, 0, 0)

    class FakeSession:
        def execute(self, statement):
            statements.append(str(statement.compile(dialect=postgresql.dialect())))
            return FakeResult()

    class FakeDatabaseManager:
        @contextmanager
        def get_session(self):
            yield FakeSession()

    service = ReportStorageService()
    service.db_manager = cast(Any, FakeDatabaseManager())

    result = service.get_quality_score_distribution(user_id="new-workspace")

    assert len(statements) == 1
    assert "avg(reports.quality_score)" in statements[0]
    assert "width_bucket(" in statements[0]
    assert result["average"] is None
    assert result["total_scored"] == 0
    assert result["distribution"] == {
        "0.0-1.0": 0,
        "1.0-2.0": 0,
        "2.0-3.0": 0,
        "3.0-4.0": 0,
        "4.0-5.0": 0,
    }


def test_quality_distribution_computes_average_and_buckets_in_one_statement():
    statements: list[str] = []

    class FakeResult:
        def one_or_none(self):
            return (3.75, 1, 2, 3, 4, 5, 15)

    class FakeSession:
        def execute(self, statement):
            statements.append(str(statement.compile(dialect=postgresql.dialect())))
            return FakeResult()

    class FakeDatabaseManager:
        @contextmanager
        def get_session(self):
            yield FakeSession()

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, FakeDatabaseManager())

    result = service.get_quality_score_distribution(user_id="analyst-user")

    assert len(statements) == 1
    assert result == {
        "average": 3.75,
        "distribution": {
            "0.0-1.0": 1,
            "1.0-2.0": 2,
            "2.0-3.0": 3,
            "3.0-4.0": 4,
            "4.0-5.0": 5,
        },
        "total_scored": 15,
    }


def test_count_reports_emits_lean_count_without_entity_subquery():
    statements: list[str] = []

    class FakeSession:
        def scalar(self, statement):
            statements.append(str(statement.compile(dialect=postgresql.dialect())))
            return 7

    class FakeDatabaseManager:
        @contextmanager
        def get_session(self):
            yield FakeSession()

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, FakeDatabaseManager())

    assert service.count_reports(user_id="analyst-user", statuses=[ReportStatus.COMPLETED]) == 7
    assert service.count_search_results(user_id="analyst-user", search_query="havoc") == 7
    assert len(statements) == 2
    for sql in statements:
        assert "SELECT count(reports.id)" in sql
        assert "FROM (SELECT" not in sql


def test_count_report_windows_batches_multiple_filters_into_one_query():
    statements: list[str] = []
    cutoff = datetime(2026, 12, 1, tzinfo=timezone.utc)

    class FakeSession:
        def execute(self, statement):
            statements.append(str(statement.compile(dialect=postgresql.dialect())))
            return SimpleNamespace(
                mappings=lambda: SimpleNamespace(
                    one=lambda: {"total": 12, "recent": 4, "failed": 2, "actionable": 5}
                )
            )

    class FakeDatabaseManager:
        @contextmanager
        def get_session(self):
            yield FakeSession()

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, FakeDatabaseManager())

    assert service.count_report_windows(user_id="analyst-user", windows={}) == {}
    assert statements == []

    counts = service.count_report_windows(
        user_id="analyst-user",
        windows={
            "total": {},
            "recent": {"created_after": cutoff},
            "failed": ReportFilters(statuses=(ReportStatus.FAILED,)),
            "actionable": {"requires_action": True},
        },
    )

    assert counts == {"total": 12, "recent": 4, "failed": 2, "actionable": 5}
    assert len(statements) == 1
    assert "FILTER (WHERE" in statements[0]
    assert "FROM (SELECT" not in statements[0]


def test_reconcile_report_skips_unchanged_child_collections_and_updates_changed_ones():
    from src.storage.profile_rows import profile_rows

    service = ReportStorageService.__new__(ReportStorageService)
    threat_data = {
        "coreMetadata": {"name": "Example", "category": "Post-exploitation C2 framework"},
        "webSearchSources": {
            "primarySources": [
                {"sourceId": "S1", "url": "https://example.com/1", "title": "Source 1"}
            ]
        },
        "evidenceAdmissibility": {
            "schemaVersion": "1",
            "status": "passed",
            "sourceObservations": [],
            "indicatorObservations": [],
            "blockingFindings": [],
            "summary": {"safetyFindings": 0},
        },
    }
    report: Any = Report(
        id="ad0a93e1-4d27-4388-83f0-c1c8fa688a2e",
        tool_name="Example",
        category="malware",
        threat_type="post_exploitation_framework",
        classification_status="recorded",
        claim_attribution_status="legacy",
        evidence_admissibility_status="unassessed",
        status="completed",
        threat_data=threat_data,
        web_sources=threat_data["webSearchSources"]["primarySources"],
        evidence_admissibility=threat_data["evidenceAdmissibility"],
        search_tags=["c2"],
    )
    rows = profile_rows(report.threat_data, report.web_sources, report.evidence_admissibility)
    service._write_profile_rows(report, rows)
    service._write_tags(report, report.search_tags)

    collection_names = {
        "profile_sources",
        "profile_claims",
        "claim_support",
        "indicator_observations",
        "source_observations",
        "findings",
    }
    written: list[str] = []

    class TrackingProxy:
        def __init__(self, target: Any):
            object.__setattr__(self, "_target", target)

        def __getattr__(self, name: str) -> Any:
            return getattr(object.__getattribute__(self, "_target"), name)

        def __setattr__(self, name: str, value: Any) -> None:
            if name in collection_names:
                written.append(name)
            setattr(object.__getattribute__(self, "_target"), name, value)

    summary = {
        "review_updates": 0,
        "classification_updates": 0,
        "claim_attribution_updates": 0,
        "evidence_contract_updates": 0,
        "profile_row_updates": 0,
        "artifact_policy_updates": 0,
    }
    service._reconcile_report(TrackingProxy(report), summary)
    assert written == []
    assert summary["profile_row_updates"] == 0

    # Changing one source updates only profile_sources.
    report.web_sources = [
        {"sourceId": "S1", "url": "https://example.com/updated", "title": "Updated"}
    ]
    service._reconcile_report(TrackingProxy(report), summary)
    assert written == ["profile_sources"]
    assert summary["profile_row_updates"] == 1


def test_reserve_report_creation_uses_bulk_delete_for_expired_admissions():
    now = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    admission = SimpleNamespace(user_id="owner-1", request_times=[], updated_at=now)
    executed: list[str] = []
    deleted_rows: list[Any] = []

    class FakeQuery:
        def filter(self, *_args):
            return self

        def with_for_update(self, **_kwargs):
            return self

        def one(self):
            return admission

        def all(self):
            return []

    class FakeSession:
        def connection(self, **_kwargs):
            return None

        def execute(self, statement):
            compiled = str(statement.compile(dialect=postgresql.dialect()))
            executed.append(compiled)
            if "clock_timestamp()" in compiled:
                return SimpleNamespace(scalar_one=lambda: now)
            return SimpleNamespace()

        def scalar(self, statement):
            executed.append(str(statement.compile(dialect=postgresql.dialect())))
            return 0

        def query(self, _model):
            return FakeQuery()

        def delete(self, row):
            deleted_rows.append(row)

    service = ReportStorageService.__new__(ReportStorageService)
    service._reserve_report_creation(cast(Any, FakeSession()), "owner-1")

    assert deleted_rows == []
    delete_statements = [sql for sql in executed if sql.startswith("DELETE FROM")]
    assert len(delete_statements) == 1
    assert "report_creation_admissions" in delete_statements[0]
    assert "FOR UPDATE SKIP LOCKED" in delete_statements[0]


def test_runtime_backlog_uses_a_single_statement_and_stable_clock():
    from types import SimpleNamespace

    statements = []

    class Session:
        def execute(self, statement):
            statements.append(str(statement))
            return SimpleNamespace(
                mappings=lambda: SimpleNamespace(one=lambda: {"pending_dispatches": 0})
            )

    class Database:
        @contextmanager
        def get_session(self):
            yield Session()

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, Database())
    assert service.get_runtime_backlog() == {"pending_dispatches": 0}
    assert len(statements) == 1
    assert "statement_timestamp()" in statements[0]
    assert "clock_timestamp()" not in statements[0]


def _report_with_unknown_trace() -> Report:
    return Report(
        id="r1",
        markdown_s3_key="r1.md",
        trace_s3_key="r1.json",
        artifacts=[
            ReportArtifact(
                kind="markdown",
                s3_key="r1.md",
                policy_status="allowed",
                policy_version=ARTIFACT_POLICY_VERSION,
            ),
            ReportArtifact(
                kind="trace",
                s3_key="r1.json",
                policy_status="unknown",
                policy_version=ARTIFACT_POLICY_VERSION,
            ),
        ],
    )


def test_reconciliation_resolves_an_unknown_trace_artifact():
    service = ReportStorageService.__new__(ReportStorageService)
    report = cast(Any, _report_with_unknown_trace())
    service.s3_manager = SimpleNamespace(download_content=lambda key: '{"steps": []}')

    policy = service._read_artifact_policy(report, read_artifacts=True)

    assert policy == {"r1.json": "allowed"}
    assert service._reconcile_artifacts(report, policy) == 1
    assert [artifact.policy_status for artifact in report.artifacts] == ["allowed", "allowed"]
    assert service._reconcile_artifacts(report, {}) == 0


def test_reconciliation_does_not_rewrite_an_unresolved_unknown_artifact():
    service = ReportStorageService.__new__(ReportStorageService)
    report = cast(Any, _report_with_unknown_trace())

    assert service._reconcile_artifacts(report, {}) == 0
    assert report.artifacts[1].policy_status == "unknown"


def test_evaluation_verdict_sort_expression_ranks_verdicts_with_nulls_last():
    compiled_desc = compile_sort("evaluation_verdict", "desc")
    compiled_asc = compile_sort("evaluation_verdict", "asc")

    assert "CASE" in compiled_desc
    assert "reports.quality_assessment ->>" in compiled_desc
    assert "DESC NULLS LAST" in compiled_desc
    assert "ASC NULLS LAST" in compiled_asc
    assert PaginationParams(sort_by="evaluation_verdict").sort_by == "evaluation_verdict"


def test_evaluation_verdict_filter_expressions_cover_v2_legacy_and_unrecorded():
    for verdicts, expected_tokens in [
        ((EvaluationVerdict.PASS,), ["evaluation_schema_version", "verdict", "'pass'"]),
        (
            (EvaluationVerdict.NEEDS_ENHANCEMENT, EvaluationVerdict.FAIL),
            ["needs_enhancement", "'fail'"],
        ),
        ((EvaluationVerdict.LEGACY_LIKERT,), ["reports.quality_score IS NOT NULL"]),
        ((EvaluationVerdict.UNRECORDED,), ["reports.quality_score IS NOT NULL", "NOT"]),
    ]:
        filters = ReportFilters(evaluation_verdicts=verdicts)
        compiled = " ".join(
            str(
                expr.compile(
                    dialect=postgresql.dialect(),
                    compile_kwargs={"literal_binds": True},
                )
            )
            for expr in ReportStorageService._report_filter_expressions(filters)
        )
        for token in expected_tokens:
            assert token in compiled


def test_append_report_disposition_accepts_v2_binary_evaluated_report_with_null_quality_score():
    report = Report(
        id="ad0a93e1-4d27-4388-83f0-c1c8fa688a35",
        tool_name="Havoc",
        status="completed",
        evaluation_status="completed",
        evaluation_attempts=2,
        quality_score=None,
        evidence_admissibility_status="passed",
        claim_attribution_version="5",
        web_sources=[{"url": "https://example.test/advisory"}],
        quality_assessment={
            "evaluation_schema_version": 2,
            "verdict": "pass",
            "overall_score": None,
            "checks_passed": 12,
            "checks_total": 12,
            "blocking_failures": 0,
            "advisory_failures": 0,
            "summary": {"passed_sections": 4, "failed_sections": 0, "unavailable_sections": 0},
        },
    )
    added: list[ReportDispositionEvent] = []

    class FakeQuery:
        def filter(self, *args):
            return self

        def with_for_update(self):
            return self

        def first(self):
            return report

    class FakeSession:
        def query(self, *args):
            assert args == (Report,)
            return FakeQuery()

        def add(self, event):
            added.append(event)

        def flush(self):
            event = cast(Any, added[0])
            event.id = uuid.UUID("bd0a93e1-4d27-4388-83f0-c1c8fa688a35")
            event.created_at = datetime(2026, 11, 22, 12, tzinfo=timezone.utc)

        def refresh(self, _event):
            return None

        def commit(self):
            return None

    class FakeDatabaseManager:
        @contextmanager
        def get_session(self):
            yield FakeSession()

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, FakeDatabaseManager())

    result = service.append_report_disposition(
        str(report.id),
        disposition=AnalystDisposition.ACCEPTED,
        note="Verified v2 checks.",
        reviewer_user_id="analyst-user",
        owner_user_id="analyst-user",
    )

    assert result is not None
    assert result["disposition"] == "accepted"
    assert report.eligible_for_judgment is True
    assert report.eligible_for_acceptance is True
    assert report.eligible_for_handoff is True


def test_list_analytics_records_loads_quality_assessment_and_latest_disposition_in_one_query():
    now = datetime(2026, 11, 22, 12, tzinfo=timezone.utc)
    captured_columns: list[Any] = []
    v2_payload = {
        "evaluation_schema_version": 2,
        "verdict": "pass",
        "overall_score": None,
        "checks_passed": 10,
        "checks_total": 10,
        "blocking_failures": 0,
        "advisory_failures": 0,
    }
    row = SimpleNamespace(
        created_at=now,
        quality_score=None,
        processing_time_ms=1400,
        status="completed",
        threat_type="remote_access_trojan",
        generation_route=None,
        synthesis_route={"used_fallback": False},
        evaluation_status=None,
        quality_assessment=v2_payload,
        review_status="reviewable",
        evidence_admissibility_status="passed",
        generation_error_code=None,
        generation_failure_stage=None,
        analyst_disposition="accepted",
    )

    class FakeQuery:
        def filter(self, *_args):
            return self

        def all(self):
            return [row]

    class FakeSession:
        def query(self, *columns):
            captured_columns.extend(columns)
            return FakeQuery()

    class FakeDatabaseManager:
        @contextmanager
        def get_session(self):
            yield FakeSession()

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, FakeDatabaseManager())

    records = service.list_analytics_records(created_after=now, user_id="analyst-user")

    assert len(records) == 1
    assert Report.quality_assessment in captured_columns
    assert any(getattr(col, "name", None) == "analyst_disposition" for col in captured_columns)
    assert records[0].quality_assessment == v2_payload
    assert records[0].evaluation_status.value == "completed"
    assert records[0].evaluation_verdict is EvaluationVerdict.PASS
    assert records[0].analyst_disposition is AnalystDisposition.ACCEPTED


def test_get_reports_batch_deduplicates_preserves_order_and_batches_dispositions():
    v2_assessment = {
        "evaluation_schema_version": 2,
        "verdict": "pass",
        "overall_score": None,
        "checks_passed": 12,
        "checks_total": 12,
        "blocking_failures": 0,
        "advisory_failures": 0,
    }
    report_a = Report(
        id="report-a",
        tool_name="Tool A",
        status="completed",
        evaluation_status="completed",
        evaluation_attempts=1,
        quality_score=4.2,
        user_id="owner-1",
    )
    report_b = Report(
        id="report-b",
        tool_name="Tool B",
        status="completed",
        evaluation_status="completed",
        evaluation_attempts=1,
        quality_score=None,
        quality_assessment=v2_assessment,
        user_id="owner-1",
    )
    event_b = ReportDispositionEvent(
        id="event-b",
        report_id="report-b",
        reviewer_user_id="owner-1",
        disposition=AnalystDisposition.ACCEPTED.value,
        evaluation_attempt=1,
        created_at=datetime(2026, 8, 15, 12, tzinfo=timezone.utc),
    )
    queried_models: list[Any] = []
    report_filters: list[str] = []
    disposition_filters: list[str] = []

    class FakeQuery:
        def __init__(self, model: Any):
            self.model = model

        def filter(self, *expressions: Any):
            compiled = [str(expr.compile(dialect=postgresql.dialect())) for expr in expressions]
            if self.model is Report:
                report_filters.extend(compiled)
            elif self.model is ReportDispositionEvent:
                disposition_filters.extend(compiled)
            return self

        def order_by(self, *_args: Any):
            return self

        def all(self):
            if self.model is Report:
                # Deliberately return rows out of caller order.
                return [report_a, report_b]
            if self.model is ReportDispositionEvent:
                return [event_b]
            return []

    class FakeSession:
        def query(self, model: Any):
            queried_models.append(model)
            return FakeQuery(model)

    session_opens = 0

    class FakeDatabaseManager:
        @contextmanager
        def get_session(self):
            nonlocal session_opens
            session_opens += 1
            yield FakeSession()

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, FakeDatabaseManager())

    assert service.get_reports_batch([], owner_user_id="owner-1") == []
    assert session_opens == 0

    results = service.get_reports_batch(
        ["report-b", "report-a", "report-b", "report-missing"],
        include_content=False,
        owner_user_id="owner-1",
    )

    assert session_opens == 1
    assert queried_models == [Report, ReportDispositionEvent]
    assert any("reports.id IN" in expr for expr in report_filters)
    assert any("reports.user_id =" in expr for expr in report_filters)
    assert any("report_disposition_events.report_id IN" in expr for expr in disposition_filters)
    assert [row["id"] for row in results] == ["report-b", "report-a"]
    assert results[0]["analyst_disposition"] == AnalystDisposition.ACCEPTED.value
    assert results[0]["quality_assessment"] == v2_assessment
    assert results[1]["analyst_disposition"] == AnalystDisposition.UNREVIEWED.value


def test_get_dashboard_review_counts_aggregates_in_one_query_when_reconciled():
    statements: list[str] = []

    class FakeSession:
        def execute(self, statement: Any):
            statements.append(str(statement.compile(dialect=postgresql.dialect())))
            return SimpleNamespace(
                mappings=lambda: SimpleNamespace(
                    one=lambda: {
                        "scored_reports": 11,
                        "reconciled_attention": 4,
                        "unreconciled_count": 0,
                        "gate_passed_reports": 6,
                        "gate_needs_enhancement_reports": 2,
                        "gate_failed_reports": 2,
                        "legacy_likert_reports": 11,
                    }
                )
            )

        def query(self, *_args: Any):
            raise AssertionError("Reconciled rows must not trigger a fallback row query")

    class FakeDatabaseManager:
        @contextmanager
        def get_session(self):
            yield FakeSession()

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, FakeDatabaseManager())

    counts = service.get_dashboard_review_counts(user_id="analyst-user")

    assert counts == {
        "scored_reports": 11,
        "needs_attention_reports": 4,
        "evaluated_v2_reports": 10,
        "gate_passed_reports": 6,
        "gate_needs_enhancement_reports": 2,
        "gate_failed_reports": 2,
        "legacy_likert_reports": 11,
        "rubric_pass_rate": 0.6,
    }
    assert len(statements) == 1
    assert "FILTER (WHERE" in statements[0]
    assert "reports.quality_score IS NOT NULL" in statements[0]
    assert "reports.reader_state_version IS DISTINCT FROM" in statements[0]
    assert "reports.user_id =" in statements[0]
    assert "report_artifacts.policy_status" in statements[0]
    assert "reports.quality_assessment ->>" in statements[0]


def test_get_dashboard_review_counts_matches_analytics_review_and_verdict_overview_with_unreconciled_rows():
    from src.api import main as api_main
    from src.domain.reports import READER_STATE_VERSION

    v2_pass = {
        "evaluation_schema_version": 2,
        "verdict": "pass",
        "overall_score": None,
        "checks_passed": 12,
        "checks_total": 12,
        "blocking_failures": 0,
        "advisory_failures": 0,
        "summary": {"passed_sections": 4, "failed_sections": 0, "unavailable_sections": 0},
    }
    v2_enhance = {
        "evaluation_schema_version": 2,
        "verdict": "needs_enhancement",
        "overall_score": None,
        "checks_passed": 10,
        "checks_total": 12,
        "blocking_failures": 0,
        "advisory_failures": 2,
        "summary": {"passed_sections": 3, "failed_sections": 1, "unavailable_sections": 0},
    }
    v2_fail = {
        "evaluation_schema_version": 2,
        "verdict": "fail",
        "overall_score": None,
        "checks_passed": 6,
        "checks_total": 12,
        "blocking_failures": 2,
        "advisory_failures": 4,
        "summary": {"passed_sections": 1, "failed_sections": 3, "unavailable_sections": 0},
    }

    reconciled_rows = [
        # Reconciled v2 pass -> reviewable
        SimpleNamespace(
            created_at=datetime(2026, 8, 15, tzinfo=timezone.utc),
            quality_score=None,
            processing_time_ms=100,
            status="completed",
            threat_type="malware",
            generation_route=None,
            synthesis_route=None,
            evaluation_status="completed",
            quality_assessment=v2_pass,
            review_status=ReviewStatus.REVIEWABLE.value,
            evidence_admissibility_status="passed",
            generation_error_code=None,
            generation_failure_stage=None,
            analyst_disposition=None,
            reader_state_version=READER_STATE_VERSION,
        ),
        # Reconciled v2 needs_enhancement -> needs_attention
        SimpleNamespace(
            created_at=datetime(2026, 8, 15, tzinfo=timezone.utc),
            quality_score=None,
            processing_time_ms=100,
            status="completed",
            threat_type="malware",
            generation_route=None,
            synthesis_route=None,
            evaluation_status="completed",
            quality_assessment=v2_enhance,
            review_status=ReviewStatus.NEEDS_ATTENTION.value,
            evidence_admissibility_status="passed",
            generation_error_code=None,
            generation_failure_stage=None,
            analyst_disposition=None,
            reader_state_version=READER_STATE_VERSION,
        ),
        # Reconciled legacy Likert scored -> needs_attention
        SimpleNamespace(
            created_at=datetime(2026, 8, 15, tzinfo=timezone.utc),
            quality_score=2.5,
            processing_time_ms=100,
            status="completed",
            threat_type="malware",
            generation_route=None,
            synthesis_route=None,
            evaluation_status="completed",
            quality_assessment=None,
            review_status=ReviewStatus.NEEDS_ATTENTION.value,
            evidence_admissibility_status="blocked",
            generation_error_code=None,
            generation_failure_stage=None,
            analyst_disposition=None,
            reader_state_version=READER_STATE_VERSION,
        ),
    ]
    unreconciled_rows = [
        # Unreconciled v2 fail with null review_status -> derives needs_attention
        SimpleNamespace(
            created_at=datetime(2026, 8, 15, tzinfo=timezone.utc),
            quality_score=None,
            processing_time_ms=100,
            status="completed",
            threat_type="malware",
            generation_route=None,
            synthesis_route=None,
            evaluation_status="completed",
            quality_assessment=v2_fail,
            review_status=None,
            evidence_admissibility_status="passed",
            generation_error_code=None,
            generation_failure_stage=None,
            analyst_disposition=None,
            reader_state_version=None,
        ),
        # Unreconciled failed evaluator -> unrecorded verdict, derives needs_evaluation
        SimpleNamespace(
            created_at=datetime(2026, 8, 15, tzinfo=timezone.utc),
            quality_score=None,
            processing_time_ms=100,
            status="completed",
            threat_type="malware",
            generation_route=None,
            synthesis_route=None,
            evaluation_status="failed",
            quality_assessment=None,
            review_status=None,
            evidence_admissibility_status="unassessed",
            generation_error_code=None,
            generation_failure_stage=None,
            analyst_disposition=None,
            reader_state_version=None,
        ),
        # Unreconciled legacy Likert scored -> legacy_likert verdict, derives needs_attention
        SimpleNamespace(
            created_at=datetime(2026, 8, 15, tzinfo=timezone.utc),
            quality_score=4.0,
            processing_time_ms=100,
            status="completed",
            threat_type="malware",
            generation_route=None,
            synthesis_route=None,
            evaluation_status=None,
            quality_assessment=None,
            review_status=None,
            evidence_admissibility_status="unassessed",
            generation_error_code=None,
            generation_failure_stage=None,
            analyst_disposition=None,
            reader_state_version=0,
        ),
        # Unreconciled failed generation -> unrecorded verdict, derives generation_failed
        SimpleNamespace(
            created_at=datetime(2026, 8, 15, tzinfo=timezone.utc),
            quality_score=None,
            processing_time_ms=100,
            status="failed",
            threat_type="malware",
            generation_route=None,
            synthesis_route=None,
            evaluation_status="unrecorded",
            quality_assessment=None,
            review_status=None,
            evidence_admissibility_status="unassessed",
            generation_error_code="unknown",
            generation_failure_stage="researching",
            analyst_disposition=None,
            reader_state_version=None,
        ),
    ]

    all_rows = reconciled_rows + unreconciled_rows
    expected_records = [ReportStorageService._analytics_record_from_row(row) for row in all_rows]
    expected_scored = sum(r.quality_score is not None for r in expected_records)
    expected_attention = sum(
        api_main.analytics_review_status(r)
        in (ReviewStatus.NEEDS_ATTENTION, ReviewStatus.NEEDS_EVALUATION)
        for r in expected_records
    )
    expected_verdict_overview = api_main._verdict_overview_counts(expected_records)

    fallback_filters: list[str] = []

    class FakeQuery:
        def filter(self, *expressions: Any):
            fallback_filters.extend(
                str(expr.compile(dialect=postgresql.dialect())) for expr in expressions
            )
            return self

        def all(self):
            return unreconciled_rows

    class FakeSession:
        def execute(self, _statement: Any):
            return SimpleNamespace(
                mappings=lambda: SimpleNamespace(
                    one=lambda: {
                        "scored_reports": expected_scored,
                        "reconciled_attention": 2,
                        "unreconciled_count": len(unreconciled_rows),
                        "gate_passed_reports": expected_verdict_overview["gate_passed_reports"],
                        "gate_needs_enhancement_reports": expected_verdict_overview[
                            "gate_needs_enhancement_reports"
                        ],
                        "gate_failed_reports": expected_verdict_overview["gate_failed_reports"],
                        "legacy_likert_reports": expected_verdict_overview["legacy_likert_reports"],
                    }
                )
            )

        def query(self, *_args: Any):
            return FakeQuery()

    class FakeDatabaseManager:
        @contextmanager
        def get_session(self):
            yield FakeSession()

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, FakeDatabaseManager())

    counts = service.get_dashboard_review_counts(user_id="analyst-user")

    assert counts == {
        "scored_reports": expected_scored,
        "needs_attention_reports": expected_attention,
        **expected_verdict_overview,
    }
    assert any("reports.reader_state_version IS DISTINCT FROM" in expr for expr in fallback_filters)


@pytest.mark.parametrize(
    "prior_score,prior_assessment",
    [
        (None, None),
        (4.0, {"overall_score": 4.0}),
        (None, {"evaluation_schema_version": 2, "verdict": "pass"}),
    ],
)
def test_budget_stop_preserves_previous_evaluation_without_granting_reuse(
    prior_score, prior_assessment
):
    from src.api.report_projection import build_report_detail, get_report_sources
    from src.core.report_content_policy import public_report_content

    lease = uuid.uuid4()
    prior_route = {"request_count": 3} if prior_assessment else None
    report = Report(
        id=uuid.uuid4(),
        user_id="owner",
        tool_name="Example",
        created_at=datetime.now(timezone.utc),
        status="completed",
        evaluation_status="pending",
        evaluation_lease_id=lease,
        quality_score=prior_score,
        quality_assessment=prior_assessment,
        evaluation_route=prior_route,
        web_sources=[{"url": "https://example.test"}],
    )

    @contextmanager
    def session():
        yield SimpleNamespace(commit=lambda: None)

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, SimpleNamespace(get_session=session))
    service._locked_report = cast(Any, lambda *_: report)
    unavailable = {"evaluation_schema_version": 2, "verdict": "unavailable", "overall_score": None}
    empty_route = {"request_count": 0, "attempts": []}
    assert service.fail_report_evaluation(
        str(report.id),
        evaluation_lease=str(lease),
        error_code="evaluator_budget_exhausted",
        quality_assessment=unavailable,
        evaluation_route=empty_route,
    )
    assert report.evaluation_status == "failed"
    assert report.evaluation_error_code == "evaluator_budget_exhausted"
    assert report.evaluation_lease_id is None
    assert report.review_status == "needs_evaluation"
    assert not report.eligible_for_handoff
    assert report.quality_score == prior_score
    assert report.quality_assessment == (prior_assessment or unavailable)
    assert report.evaluation_route == (prior_route or empty_route)
    assert report.user_id == "owner"
    assert report.web_sources == [{"url": "https://example.test"}]

    row = report.to_dict()
    detail = build_report_detail(
        row,
        source_parser=get_report_sources,
        public_content=public_report_content(row),
        include_content=True,
    )
    assert detail.evaluation_status == "failed"
    assert detail.evaluation_verdict == EvaluationVerdict.UNRECORDED
    assert detail.checks_passed is detail.checks_total is detail.quality_score is None
    assert not detail.eligible_for_acceptance and not detail.eligible_for_handoff
    assert not detail.quality_assessment or detail.quality_assessment["verdict"] == "unavailable"
    assert not detail.evaluation_route or detail.evaluation_route.request_count == 0


@pytest.mark.parametrize(
    "assessment",
    [
        {"overall_score": 4.0},
        {
            "evaluation_schema_version": 2,
            "verdict": "pass",
            "checks_passed": 42,
            "checks_total": 42,
        },
    ],
)
@pytest.mark.parametrize("status", ["failed", "pending", "completed"])
@pytest.mark.parametrize("with_sources", [False, True])
def test_retained_markdown_and_structured_results_follow_current_evaluation(
    assessment, status, with_sources
):
    from src.api.report_projection import build_report_detail, get_report_sources
    from src.core.markdown_generator import generate_markdown
    from src.core.report_content_policy import public_report_content

    profile = {
        "coreMetadata": {"name": "Sample profile"},
        "comprehensiveWebSearchSources": {
            "enabled": with_sources,
            "comprehensiveSourceAnalysis": {
                "overview": {"description": "Retained source evidence."}
            },
        },
    }
    note = (
        "## Analyst notes\n\n**Quality Score**: quoted text\n\n"
        "## Quality Assessment Report\n\nAnalyst commentary only.\n\n"
        "```markdown\n## Quality Assessment Report\nExample\n```\n\n"
    )

    def render(data):
        text = generate_markdown(data).replace("## Profile Metadata", note + "## Profile Metadata")
        return text if with_sources else text.replace("\n", "\r\n")

    markdown = render({**profile, "_quality_assessment": assessment})
    assert "## Quality Assessment Report\n\n### Summary" in markdown.replace("\r\n", "\n")
    assert ("Retained source evidence." in markdown) == with_sources
    row = {
        "id": "saved",
        "tool_name": "Sample profile",
        "status": "completed",
        "created_at": datetime.now(timezone.utc),
        "evaluation_status": status,
        "evaluation_error_code": "evaluator_budget_exhausted" if status == "failed" else None,
        "quality_assessment": assessment,
        "quality_score": assessment.get("overall_score"),
        "evaluation_route": {"request_count": 3},
        "markdown_content": markdown,
    }
    detail = build_report_detail(
        row,
        source_parser=get_report_sources,
        public_content=public_report_content(row),
        include_content=True,
    )
    assert row["markdown_content"] == markdown
    assert detail.evaluation_status == status
    if status == "completed":
        assert detail.markdown_content == markdown
        assert detail.quality_assessment == assessment
        assert detail.evaluation_route and detail.evaluation_route.request_count == 3
        assert detail.quality_score == assessment.get("overall_score")
        assert detail.evaluation_verdict in (
            EvaluationVerdict.PASS,
            EvaluationVerdict.LEGACY_LIKERT,
        )
    else:
        assert detail.quality_score is detail.quality_assessment is detail.evaluation_route is None
        assert detail.evaluation_verdict == EvaluationVerdict.UNRECORDED
        assert not detail.eligible_for_acceptance and not detail.eligible_for_handoff
        assert detail.markdown_content == render(profile)
