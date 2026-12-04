"""Concurrency, redundant-work elimination, and explicit API state guard tests."""

from __future__ import annotations

import asyncio
from copy import deepcopy
from datetime import datetime, timezone
import threading
import time
from typing import Any
from unittest.mock import Mock
import uuid

from fastapi import BackgroundTasks, HTTPException
from httpx import ASGITransport, AsyncClient
import pytest

from src.api import main as api_main
from src.api.contracts import EvidenceAdmissibility
from src.auth.supabase_auth import AuthenticatedUser
from src.core import report_content_policy
from src.domain.execution import GenerationLease, GenerationLeaseLost
from src.domain.report_access import ReportAccessScope
from src.domain.reports import (
    AnalystDisposition,
    GenerationProgress,
    GenerationStage,
    READER_STATE_VERSION,
    ReportStatus,
)
from src.storage.report_service import ReportStorageService
from tests.conftest import build_threat_profile_data
from tests.test_read_rows import ASSESSMENT

ANALYST = AuthenticatedUser(
    user_id="analyst-perf",
    email="analyst@example.com",
    metadata={"role": "analyst"},
)
ADMIN = AuthenticatedUser(
    user_id="admin-perf",
    email="admin@example.com",
    metadata={"role": "admin"},
)


def _sample_report(*, with_s3: bool = False) -> dict[str, Any]:
    profile = build_threat_profile_data("https://research.vendor-security.com/report")
    profile["evidenceAdmissibility"] = deepcopy(ASSESSMENT)
    report: dict[str, Any] = {
        "id": "report-perf-1",
        "tool_name": "Perf Threat",
        "category": "malware",
        "threat_type": "remote_access_trojan",
        "created_at": datetime(2026, 8, 15, 12, 0, tzinfo=timezone.utc),
        "quality_score": 4.3,
        "processing_time_ms": 1250,
        "user_id": ANALYST.id,
        "status": "completed",
        "evaluation_status": "completed",
        "threat_data": profile,
        "web_sources": profile["webSearchSources"]["primarySources"],
        "evidence_admissibility": deepcopy(ASSESSMENT),
        "evidence_admissibility_status": "passed",
        "claim_attribution_status": "attributed",
        "claim_attribution_version": "5",
    }
    if with_s3:
        report["_markdown_s3_key"] = "perf.md"
        report["markdown_content"] = None
    else:
        report["markdown_content"] = "# Perf Threat\n\nLegitimate security analysis."
    return report


@pytest.mark.parametrize(
    "endpoint",
    [
        "health_check",
        "readiness_check",
        "list_reports",
        "get_report",
        "append_report_disposition",
        "retry_report_evaluation",
        "delete_report",
        "search_reports",
        "get_search_filters",
        "update_categorizations",
        "get_analytics",
        "get_dashboard_analytics",
    ],
)
def test_async_routes_offload_blocking_storage_work_concurrently(monkeypatch, endpoint):
    """5 concurrent blocking storage calls must overlap on worker threads off the event loop."""

    delay_seconds = 0.06
    concurrency = 5
    worker_threads: list[int] = []
    active = 0
    peak_concurrent = 0
    state_lock = threading.Lock()
    barrier = threading.Barrier(concurrency, timeout=2.0)

    def record_blocking_sleep(result: Any) -> Any:
        nonlocal active, peak_concurrent
        with state_lock:
            worker_threads.append(threading.get_ident())
            active += 1
            peak_concurrent = max(peak_concurrent, active)
        try:
            # All 5 concurrent requests must arrive together; event-loop blocking times out here.
            barrier.wait()
            time.sleep(delay_seconds)
            return result
        finally:
            with state_lock:
                active -= 1

    class _BlockingService:
        def test_connection(self) -> bool:
            return record_blocking_sleep(True)

        def list_reports(self, **_kwargs: Any) -> list[dict[str, Any]]:
            return record_blocking_sleep([])

        def count_reports(self, **_kwargs: Any) -> int:
            return 0

        def get_report(self, *_args: Any, **_kwargs: Any) -> dict[str, Any]:
            return record_blocking_sleep(
                {
                    "id": "report-1",
                    "tool_name": "Concurrent Tool",
                    "created_at": datetime(2026, 8, 15, 12, 0, tzinfo=timezone.utc),
                    "user_id": ANALYST.id,
                    "status": "completed",
                }
            )

        def append_report_disposition(self, *_args: Any, **_kwargs: Any) -> dict[str, Any]:
            return {
                "id": "event-1",
                "disposition": "accepted",
                "note": "Checked.",
                "evaluation_attempt": 1,
                "created_at": datetime(2026, 8, 15, 12, 0, tzinfo=timezone.utc),
                "is_current": True,
            }

        def has_runtime_dispatch(self, _report_id: str) -> bool:
            return False

        def begin_report_evaluation(self, *_args: Any, **_kwargs: Any) -> bool:
            return True

        def delete_report(self, *_args: Any, **_kwargs: Any) -> bool:
            return record_blocking_sleep(True)

        def search_reports(self, **_kwargs: Any) -> list[dict[str, Any]]:
            return record_blocking_sleep([])

        def count_search_results(self, **_kwargs: Any) -> int:
            return 0

        def get_unique_threat_types(self, **_kwargs: Any) -> list[str]:
            return record_blocking_sleep(["malware"])

        def get_unique_categories(self, **_kwargs: Any) -> list[str]:
            return ["malware"]

        def get_popular_tags(self, **_kwargs: Any) -> list[str]:
            return ["apt"]

        def update_existing_categorizations(self) -> int:
            return record_blocking_sleep(2)

        def get_threat_type_stats(self, **_kwargs: Any) -> dict[str, int]:
            return {"malware": 2}

        def get_quality_score_distribution(self, **_kwargs: Any) -> dict[str, Any]:
            return {"average": None, "distribution": []}

        def list_analytics_records(self, **_kwargs: Any) -> list[Any]:
            return record_blocking_sleep([])

    monkeypatch.setattr(api_main, "report_service", _BlockingService())
    monkeypatch.setattr(api_main.db_manager, "check_schema", lambda: True)
    monkeypatch.setattr(api_main, "require_execution_admission", lambda: "legacy")

    def make_coro():
        if endpoint == "health_check":
            return api_main.health_check()
        if endpoint == "readiness_check":
            return api_main.readiness_check()
        if endpoint == "list_reports":
            return api_main.list_reports(api_main.PaginationParams(), ANALYST)
        if endpoint == "get_report":
            return api_main.get_report("report-1", False, ANALYST)
        if endpoint == "append_report_disposition":
            return api_main.append_report_disposition(
                "report-1",
                api_main.AnalystDispositionCreate(disposition="accepted", note="Checked."),
                ANALYST,
            )
        if endpoint == "retry_report_evaluation":
            return api_main.retry_report_evaluation("report-1", BackgroundTasks(), ANALYST)
        if endpoint == "delete_report":
            return api_main.delete_report("report-1", ANALYST)
        if endpoint == "search_reports":
            return api_main.search_reports(
                api_main.SearchFilters(), api_main.PaginationParams(), ANALYST
            )
        if endpoint == "get_search_filters":
            return api_main.get_search_filters(ANALYST)
        if endpoint == "update_categorizations":
            return api_main.update_categorizations(ADMIN)
        if endpoint == "get_analytics":
            return api_main.get_analytics("30d", ANALYST)
        return api_main.get_dashboard_analytics(ANALYST)

    async def run_batch() -> tuple[float, int]:
        loop_thread = threading.get_ident()
        start = time.perf_counter()
        await asyncio.gather(*(make_coro() for _ in range(concurrency)))
        return time.perf_counter() - start, loop_thread

    elapsed, loop_thread = asyncio.run(run_batch())

    assert (
        peak_concurrent == concurrency
    ), f"{endpoint} did not overlap all {concurrency} blocking calls: peak={peak_concurrent}"
    assert len(worker_threads) == concurrency
    assert all(tid != loop_thread for tid in worker_threads)
    assert (
        elapsed < delay_seconds * concurrency
    ), f"{endpoint} took longer than serial baseline: elapsed={elapsed:.3f}s"


def test_collection_and_recent_report_helpers_offload_off_event_loop(monkeypatch):
    threads: list[int] = []

    def list_reports(**_kwargs: Any) -> list[dict[str, Any]]:
        threads.append(threading.get_ident())
        return [
            {
                "id": "r-1",
                "tool_name": "Clean Tool",
                "created_at": datetime(2026, 8, 15, 12, 0, tzinfo=timezone.utc),
                "status": "completed",
            }
        ]

    monkeypatch.setattr(api_main.report_service, "list_reports", list_reports)

    async def scenario() -> int:
        loop_thread = threading.get_ident()
        projected, excluded, scan_limited = await api_main.recent_report_fields(
            limit=5, stored_total=1, user_id=ANALYST.id
        )
        assert len(projected) == 1
        assert excluded == 0
        assert scan_limited is False
        return loop_thread

    loop_thread = asyncio.run(scenario())
    assert len(threads) == 1
    assert threads[0] != loop_thread


@pytest.mark.parametrize("slow_path", ["/api/reports", "/api/analytics"])
def test_health_endpoint_responds_immediately_while_slow_query_runs(monkeypatch, slow_path):
    """Health checks must not wait behind a slow synchronous storage call on another route."""

    entered = threading.Event()

    def slow_storage(**_kwargs):
        entered.set()
        time.sleep(0.15)
        return []

    service = Mock()
    service.test_connection.return_value = True
    service.list_reports.side_effect = slow_storage
    service.count_reports.return_value = 0
    service.list_analytics_records.side_effect = slow_storage
    monkeypatch.setattr(api_main, "report_service", service)

    async def fake_user() -> AuthenticatedUser:
        return ANALYST

    async def scenario() -> tuple[float, bool]:
        api_main.app.dependency_overrides[api_main.verify_jwt_token] = fake_user
        try:
            async with AsyncClient(
                transport=ASGITransport(app=api_main.app), base_url="http://testserver"
            ) as client:
                slow_task = asyncio.create_task(client.get(slow_path))
                while not entered.is_set():
                    await asyncio.sleep(0.002)
                start = time.perf_counter()
                health_response = await client.get("/api/health")
                health_elapsed = time.perf_counter() - start
                slow_already_done = slow_task.done()
                slow_response = await slow_task
                assert health_response.status_code == 200
                assert health_response.json()["status"] == "healthy"
                assert slow_response.status_code == 200
                return health_elapsed, slow_already_done
        finally:
            api_main.app.dependency_overrides.clear()

    health_elapsed, slow_already_done = asyncio.run(scenario())

    assert slow_already_done is False
    assert health_elapsed < 0.08


def test_delete_report_uses_single_storage_call_without_get_report_precheck(monkeypatch):
    """DELETE /api/reports/{id} relies on delete_report's owner check without a pre-read."""

    service = Mock()
    service.get_report.side_effect = AssertionError(
        "delete_report must not pre-read via get_report"
    )
    service.delete_report.return_value = True
    monkeypatch.setattr(api_main, "report_service", service)

    response = asyncio.run(api_main.delete_report("report-1", ANALYST))

    assert response == {"message": "Report deleted successfully"}
    service.get_report.assert_not_called()
    service.delete_report.assert_called_once_with("report-1", owner_user_id=ANALYST.id)


def test_delete_report_admin_uses_all_scope_without_get_report_precheck(monkeypatch):
    service = Mock()
    service.get_report.side_effect = AssertionError(
        "delete_report must not pre-read via get_report"
    )
    service.delete_report.return_value = True
    monkeypatch.setattr(api_main, "report_service", service)

    response = asyncio.run(api_main.delete_report("report-1", ADMIN))

    assert response == {"message": "Report deleted successfully"}
    service.get_report.assert_not_called()
    service.delete_report.assert_called_once_with("report-1", owner_user_id=ReportAccessScope.ALL)


def test_delete_report_preserves_404_and_500_contracts_without_precheck(monkeypatch):
    service = Mock()
    service.get_report.side_effect = AssertionError(
        "delete_report must not pre-read via get_report"
    )
    service.delete_report.return_value = False
    monkeypatch.setattr(api_main, "report_service", service)

    with pytest.raises(HTTPException) as not_found:
        asyncio.run(api_main.delete_report("missing-report", ANALYST))
    assert not_found.value.status_code == 404
    assert not_found.value.detail == "Report not found"
    service.get_report.assert_not_called()

    service.delete_report.side_effect = RuntimeError("cleanup interrupted")
    with pytest.raises(HTTPException) as failed:
        asyncio.run(api_main.delete_report("report-1", ANALYST))
    assert failed.value.status_code == 500
    assert failed.value.detail == "Failed to delete report"
    service.get_report.assert_not_called()


@pytest.mark.parametrize("with_s3", [False, True])
def test_get_report_avoids_redundant_projection_and_validation_passes(monkeypatch, with_s3):
    """get_report validates/projects once and never re-runs reader_safe_threat_data afterward."""

    report = _sample_report(with_s3=with_s3)
    original = deepcopy(report)
    counts = {
        "public_report_content": 0,
        "policy_reader_safe_threat_data": 0,
        "api_reader_safe_threat_data": 0,
        "get_report_sources": 0,
        "evidence_model_validate": 0,
    }

    orig_public = report_content_policy.public_report_content
    orig_reader_safe = report_content_policy.reader_safe_threat_data
    orig_sources = api_main.get_report_sources
    orig_validate = EvidenceAdmissibility.model_validate

    def spy_public(record):
        counts["public_report_content"] += 1
        return orig_public(record)

    def spy_policy_reader_safe(record):
        counts["policy_reader_safe_threat_data"] += 1
        return orig_reader_safe(record)

    def spy_api_reader_safe(record):
        counts["api_reader_safe_threat_data"] += 1
        return spy_policy_reader_safe(record)

    def spy_sources(record):
        counts["get_report_sources"] += 1
        return orig_sources(record)

    def spy_validate(cls, obj, *args, **kwargs):
        counts["evidence_model_validate"] += 1
        return orig_validate(obj, *args, **kwargs)

    monkeypatch.setattr(api_main, "public_report_content", spy_public)
    monkeypatch.setattr(report_content_policy, "public_report_content", spy_public)
    monkeypatch.setattr(report_content_policy, "reader_safe_threat_data", spy_policy_reader_safe)
    monkeypatch.setattr(api_main, "reader_safe_threat_data", spy_api_reader_safe)
    monkeypatch.setattr(api_main, "get_report_sources", spy_sources)
    monkeypatch.setattr(EvidenceAdmissibility, "model_validate", classmethod(spy_validate))

    service = Mock()
    service.get_report.return_value = report
    service.s3_manager.download_content.return_value = "# Retained\n\nLegitimate security analysis."
    monkeypatch.setattr(api_main, "report_service", service)

    detail = asyncio.run(api_main.get_report("report-perf-1", True, ANALYST))

    assert detail.id == "report-perf-1"
    assert detail.threat_data is not None
    assert detail.evidence_admissibility is not None
    assert len(detail.web_sources) == 1
    assert report == original
    assert counts["public_report_content"] == 1
    assert counts["policy_reader_safe_threat_data"] == 1
    assert counts["api_reader_safe_threat_data"] == 0
    assert counts["get_report_sources"] == 1
    assert counts["evidence_model_validate"] <= 3


def test_report_response_fields_skips_source_parsing_when_reader_state_is_stored(monkeypatch):
    report = {
        "id": "reconciled-1",
        "tool_name": "Example",
        "created_at": datetime(2026, 8, 15, 12, 0, tzinfo=timezone.utc),
        "status": "completed",
        "reader_state_version": READER_STATE_VERSION,
        "review_status": "reviewable",
        "eligible_for_judgment": True,
        "eligible_for_acceptance": True,
        "eligible_for_handoff": False,
        "web_sources": [{"url": "https://example.com/report"}],
    }
    monkeypatch.setattr(
        api_main,
        "get_report_sources",
        lambda _r: (_ for _ in ()).throw(AssertionError("stored reader state should skip sources")),
    )

    fields = api_main.report_response_fields(report)

    assert fields["review_status"].value == "reviewable"
    assert fields["eligible_for_acceptance"] is True


def test_analytics_uses_count_report_windows_on_unpatched_storage_service(monkeypatch):
    service = ReportStorageService.__new__(ReportStorageService)
    window_calls: list[tuple[str | None, dict[str, dict[str, Any]]]] = []
    expected_counts = {
        "total_reports": 42,
        "reports_last_24h": 3,
        "reports_last_7d": 11,
        "reports_in_period": 25,
        "unresolved_reports": 7,
        "accepted_reports": 9,
    }

    def fake_count_report_windows(self, *, user_id=None, windows=None):
        window_calls.append((user_id, dict(windows or {})))
        return {name: expected_counts[name] for name in (windows or {})}

    monkeypatch.setattr(
        ReportStorageService, "count_report_windows", fake_count_report_windows, raising=False
    )
    monkeypatch.setattr(
        ReportStorageService,
        "count_reports",
        lambda self, **kwargs: (_ for _ in ()).throw(
            AssertionError("count_reports must not run when count_report_windows is available")
        ),
    )
    service.list_analytics_records = lambda **_: []  # type: ignore[method-assign]
    service.list_reports = lambda **_: []  # type: ignore[method-assign]
    monkeypatch.setattr(api_main, "report_service", service)

    result = asyncio.run(api_main.get_analytics("30d", ANALYST))

    assert len(window_calls) == 1
    captured_user_id, captured_windows = window_calls[0]
    assert captured_user_id == ANALYST.id
    assert set(captured_windows) == set(expected_counts)
    assert captured_windows["unresolved_reports"]["requires_action"] is True
    assert captured_windows["accepted_reports"]["analyst_dispositions"] == [
        AnalystDisposition.ACCEPTED
    ]
    for key, value in expected_counts.items():
        assert result["overview"][key] == value


def test_dashboard_uses_count_report_windows_on_unpatched_storage_service(monkeypatch):
    service = ReportStorageService.__new__(ReportStorageService)
    window_calls: list[tuple[str | None, dict[str, dict[str, Any]]]] = []
    expected_counts = {
        "total_reports": 19,
        "runs_this_week": 6,
        "completed_reports_this_week": 4,
        "failed_reports_this_week": 2,
        "unresolved_reports": 5,
    }

    def fake_count_report_windows(self, *, user_id=None, windows=None):
        window_calls.append((user_id, dict(windows or {})))
        return {name: expected_counts[name] for name in (windows or {})}

    monkeypatch.setattr(
        ReportStorageService, "count_report_windows", fake_count_report_windows, raising=False
    )
    monkeypatch.setattr(
        ReportStorageService,
        "count_reports",
        lambda self, **kwargs: (_ for _ in ()).throw(
            AssertionError("count_reports must not run when count_report_windows is available")
        ),
    )
    service.get_threat_type_stats = lambda **_: {}  # type: ignore[method-assign]
    service.get_quality_score_distribution = lambda **_: {  # type: ignore[method-assign]
        "average": None,
        "distribution": [],
    }
    service.list_analytics_records = lambda **_: []  # type: ignore[method-assign]
    service.list_reports = lambda **_: []  # type: ignore[method-assign]
    monkeypatch.setattr(api_main, "report_service", service)

    result = asyncio.run(api_main.get_dashboard_analytics(ANALYST))

    assert len(window_calls) == 1
    captured_user_id, captured_windows = window_calls[0]
    assert captured_user_id == ANALYST.id
    assert set(captured_windows) == set(expected_counts)
    assert captured_windows["completed_reports_this_week"]["statuses"] == [ReportStatus.COMPLETED]
    assert captured_windows["failed_reports_this_week"]["statuses"] == [ReportStatus.FAILED]
    assert captured_windows["unresolved_reports"] == {"requires_action": True}
    for key, value in expected_counts.items():
        assert result["summary"][key] == value


@pytest.mark.parametrize("dashboard", [False, True])
def test_analytics_falls_back_to_count_reports_when_monkeypatched_on_instance(
    monkeypatch, dashboard
):
    service = ReportStorageService.__new__(ReportStorageService)
    monkeypatch.setattr(
        ReportStorageService,
        "count_report_windows",
        lambda self, **kwargs: (_ for _ in ()).throw(
            AssertionError("batched counter must not run when count_reports is patched on instance")
        ),
        raising=False,
    )
    count_calls: list[dict[str, Any]] = []
    monkeypatch.setattr(
        service,
        "count_reports",
        lambda **kwargs: count_calls.append(kwargs) or 3,
    )
    service.get_threat_type_stats = lambda **_: {}  # type: ignore[method-assign]
    service.get_quality_score_distribution = lambda **_: {  # type: ignore[method-assign]
        "average": None,
        "distribution": [],
    }
    service.list_analytics_records = lambda **_: []  # type: ignore[method-assign]
    service.list_reports = lambda **_: []  # type: ignore[method-assign]
    monkeypatch.setattr(api_main, "report_service", service)

    result = asyncio.run(
        api_main.get_dashboard_analytics(ANALYST)
        if dashboard
        else api_main.get_analytics("30d", ANALYST)
    )

    assert len(count_calls) == (5 if dashboard else 6)
    section = "summary" if dashboard else "overview"
    assert result[section]["total_reports"] == 3


def test_monotonic_generation_stage_helper_rejects_backward_and_terminal_updates(monkeypatch):
    assert (
        api_main.next_monotonic_generation_stage(
            GenerationStage.QUEUED, GenerationStage.RESEARCHING
        )
        is GenerationStage.RESEARCHING
    )
    assert (
        api_main.next_monotonic_generation_stage(
            GenerationStage.RESEARCHING, GenerationStage.VALIDATING
        )
        is GenerationStage.VALIDATING
    )
    assert (
        api_main.next_monotonic_generation_stage(
            GenerationStage.VALIDATING, GenerationStage.VALIDATING
        )
        is None
    )
    assert (
        api_main.next_monotonic_generation_stage(
            GenerationStage.VALIDATING, GenerationStage.RESEARCHING
        )
        is None
    )
    assert (
        api_main.next_monotonic_generation_stage(GenerationStage.FINALIZING, GenerationStage.QUEUED)
        is None
    )
    assert (
        api_main.next_monotonic_generation_stage(
            GenerationStage.FINALIZING, GenerationStage.COMPLETED
        )
        is None
    )
    assert (
        api_main.next_monotonic_generation_stage(
            GenerationStage.RESEARCHING, GenerationStage.FAILED
        )
        is None
    )
    assert (
        api_main.next_monotonic_generation_stage(
            GenerationStage.COMPLETED, GenerationStage.FINALIZING
        )
        is None
    )

    persisted: list[tuple[str, str, GenerationLease | None]] = []
    lease = GenerationLease(run_id=str(uuid.uuid4()), owner="worker-1", version=2)
    monkeypatch.setattr(
        api_main.report_service,
        "update_generation_stage",
        lambda report_id, stage, *, generation_lease=None: persisted.append(
            (report_id, stage, generation_lease)
        ),
        raising=False,
    )

    recorder = api_main.MonotonicStageProgressRecorder("report-7", generation_lease=lease)
    assert (
        recorder.record(GenerationProgress(0.2, GenerationStage.RESEARCHING, "Researching")) is True
    )
    assert (
        recorder.record(GenerationProgress(0.3, GenerationStage.RESEARCHING, "Duplicate")) is False
    )
    assert recorder.record(GenerationProgress(0.1, GenerationStage.QUEUED, "Backward")) is False
    assert (
        recorder.record(GenerationProgress(0.7, GenerationStage.VALIDATING, "Validating")) is True
    )
    assert (
        recorder.record(GenerationProgress(0.5, GenerationStage.SYNTHESIZING, "Backward")) is False
    )
    assert recorder.record(GenerationProgress(1.0, GenerationStage.COMPLETED, "Terminal")) is False
    assert recorder.record(GenerationProgress(1.0, GenerationStage.FAILED, "Terminal")) is False
    recorder(GenerationProgress(0.9, GenerationStage.FINALIZING, "Finalizing"))

    assert recorder.current_stage is GenerationStage.FINALIZING
    assert persisted == [
        ("report-7", "researching", lease),
        ("report-7", "validating", lease),
        ("report-7", "finalizing", lease),
    ]


def test_monotonic_stage_recorder_does_not_advance_on_lease_loss(monkeypatch):
    def lose_lease(*_args, **_kwargs):
        raise GenerationLeaseLost("lease lost")

    monkeypatch.setattr(
        api_main.report_service, "update_generation_stage", lose_lease, raising=False
    )
    recorder = api_main.MonotonicStageProgressRecorder("report-8")

    with pytest.raises(GenerationLeaseLost):
        recorder(GenerationProgress(0.2, GenerationStage.RESEARCHING, "Researching"))

    assert recorder.current_stage is GenerationStage.QUEUED


def test_health_and_readiness_probe_state_helpers():
    fixed_ts = datetime(2026, 8, 15, 12, 0, tzinfo=timezone.utc)

    healthy = api_main.derive_health_probe(database_connected=True, timestamp=fixed_ts)
    assert healthy.status_code == 200
    assert healthy.to_response() == {
        "status": "healthy",
        "database": "connected",
        "timestamp": "2026-08-15T12:00:00+00:00",
    }

    degraded = api_main.derive_health_probe(database_connected=False, timestamp=fixed_ts)
    assert degraded.status_code == 200
    assert degraded.to_response() == {
        "status": "degraded",
        "database": "disconnected",
        "timestamp": "2026-08-15T12:00:00+00:00",
    }

    unhealthy = api_main.derive_health_probe(database_connected=None, timestamp=fixed_ts)
    assert unhealthy.status_code == 503
    unhealthy_resp = unhealthy.to_response()
    assert not isinstance(unhealthy_resp, dict)
    assert unhealthy_resp.status_code == 503
    assert unhealthy_resp.body == b'{"status":"unhealthy","error":"Health check failed"}'

    ready = api_main.derive_readiness_probe(database_connected=True, schema_compatible=True)
    assert ready.status_code == 200
    assert ready.to_response() == {
        "status": "ready",
        "database": "connected",
        "schema": "compatible",
    }

    disconnected = api_main.derive_readiness_probe(database_connected=False, schema_compatible=None)
    assert disconnected.status_code == 503
    disconnected_resp = disconnected.to_response()
    assert not isinstance(disconnected_resp, dict)
    assert disconnected_resp.body == b'{"status":"unready","database":"disconnected"}'

    incompatible = api_main.derive_readiness_probe(database_connected=True, schema_compatible=False)
    assert incompatible.status_code == 503
    incompatible_resp = incompatible.to_response()
    assert not isinstance(incompatible_resp, dict)
    assert incompatible_resp.body == b'{"status":"unready","schema":"incompatible"}'

    errored = api_main.derive_readiness_probe(database_connected=None, schema_compatible=None)
    assert errored.status_code == 503
    errored_resp = errored.to_response()
    assert not isinstance(errored_resp, dict)
    assert errored_resp.body == b'{"status":"unready","error":"Readiness check failed"}'
