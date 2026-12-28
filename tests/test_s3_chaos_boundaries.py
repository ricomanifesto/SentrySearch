"""Deterministic S3 fault-injection tests for artifact upload, download, and cleanup boundaries."""

from __future__ import annotations

from contextlib import contextmanager
from copy import deepcopy
import io
from typing import Any, cast
from unittest.mock import Mock
import uuid

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError, IncompleteReadError, ReadTimeoutError
from botocore.response import StreamingBody
from botocore.stub import ANY, Stubber
import pytest

from src.domain.reports import GenerationStage, ReportStatus, ReviewStatus
from src.storage.models import Report
from src.storage.report_service import ReportStorageService
from src.storage.s3_manager import S3StorageManager
from tests.conftest import build_threat_profile_data

UPLOAD_FAULTS = [
    pytest.param(503, "SlowDown", "Please reduce your request rate.", id="503-slowdown"),
    pytest.param(500, "InternalError", "We encountered an internal error.", id="500-internal"),
    pytest.param(400, "ExpiredToken", "The provided token has expired.", id="400-expired-token"),
]


def _stubbed_storage(bucket: str = "sentrysearch-test-bucket") -> tuple[S3StorageManager, Stubber]:
    client = boto3.client(
        "s3",
        region_name="us-east-1",
        aws_access_key_id="synthetic-key",
        aws_secret_access_key="synthetic-secret",
        config=Config(retries={"max_attempts": 1}),
    )
    stubber = Stubber(client)
    store = S3StorageManager()
    store.bucket_name = bucket
    store.s3_client = client
    store._initialized = True
    return store, stubber


def _valid_finalize_payload(report_id: str) -> dict[str, Any]:
    source_url = "https://research.vendor-security.com/advisory"
    profile = build_threat_profile_data(source_url)
    assessment = {
        "schemaVersion": "1",
        "status": "passed",
        "sourceObservations": [
            {
                "sourceId": "S1",
                "title": "Example report",
                "url": source_url,
                "domain": "research.vendor-security.com",
                "purpose": "operational",
                "disposition": "admitted",
                "reason": "Captured source content passed deterministic checks.",
                "ruleId": "source.captured-operational-content",
                "snapshotStatus": "captured",
                "snapshotSha256": "a" * 64,
                "snapshotCapturedAt": "2026-08-15T12:00:00+00:00",
            }
        ],
        "indicatorObservations": [],
        "blockingFindings": [],
        "summary": {"operationalSources": 1, "excludedSources": 0, "safetyFindings": 0},
    }
    profile["evidenceAdmissibility"] = deepcopy(assessment)
    markdown = (
        "# Example Threat\n\n"
        "### Primary Sources\n"
        f"- [Example report]({source_url})\n\n"
        "### Sources\n"
        f"- [Example report]({source_url})\n\n"
        "### Community Resources\n"
        f"- [Example report]({source_url})\n"
    )
    return {
        "id": report_id,
        "tool_name": "Example Threat",
        "threat_data": profile,
        "web_sources": profile["webSearchSources"]["primarySources"],
        "evidence_admissibility": deepcopy(assessment),
        "markdown_content": markdown,
        "trace_data": {"stages": ["research", "synthesis", "validation"]},
        "search_tags": ["example threat", "malware"],
    }


def _pending_report(report_id: str) -> Report:
    return Report(
        id=uuid.UUID(report_id),
        tool_name="Example Threat",
        category="malware",
        threat_type="backdoor",
        user_id="owner",
        status=ReportStatus.GENERATING.value,
        generation_stage=GenerationStage.FINALIZING.value,
        review_status=ReviewStatus.GENERATING.value,
        search_tags=[],
    )


def _service_with_generating_report(
    report: Report, store: S3StorageManager
) -> tuple[ReportStorageService, list[Mock]]:
    sessions: list[Mock] = []

    @contextmanager
    def get_session():
        session = Mock()
        sessions.append(session)
        yield session

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, type("DB", (), {"get_session": staticmethod(get_session)})())
    service.s3_manager = store
    cast(Any, service)._generation_report = lambda _session, _report_id, _lease: report
    return service, sessions


@pytest.mark.parametrize("failing_artifact", ["markdown", "trace"])
@pytest.mark.parametrize(("http_status", "error_code", "error_message"), UPLOAD_FAULTS)
def test_finalize_report_never_completes_when_artifact_upload_fails(
    failing_artifact: str, http_status: int, error_code: str, error_message: str
):
    report_id = str(uuid.uuid4())
    report = _pending_report(report_id)
    store, stubber = _stubbed_storage()
    service, sessions = _service_with_generating_report(report, store)
    payload = _valid_finalize_payload(report_id)

    with stubber:
        if failing_artifact == "markdown":
            stubber.add_client_error(
                "put_object",
                service_error_code=error_code,
                service_message=error_message,
                http_status_code=http_status,
                expected_params={
                    "Bucket": store.bucket_name,
                    "Key": ANY,
                    "Body": ANY,
                    "ContentType": "text/markdown",
                    "Metadata": ANY,
                },
            )
        else:
            stubber.add_response(
                "put_object",
                {"ETag": '"md-etag"'},
                expected_params={
                    "Bucket": store.bucket_name,
                    "Key": ANY,
                    "Body": ANY,
                    "ContentType": "text/markdown",
                    "Metadata": ANY,
                },
            )
            stubber.add_client_error(
                "put_object",
                service_error_code=error_code,
                service_message=error_message,
                http_status_code=http_status,
                expected_params={
                    "Bucket": store.bucket_name,
                    "Key": ANY,
                    "Body": ANY,
                    "ContentType": "application/json",
                    "Metadata": ANY,
                },
            )
        with pytest.raises(ClientError) as exc_info:
            service.finalize_report(report_id, payload, user_id="owner")
        stubber.assert_no_pending_responses()

    assert exc_info.value.response["Error"]["Code"] == error_code
    assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == http_status
    assert report.status == ReportStatus.GENERATING.value
    assert report.generation_stage == GenerationStage.FINALIZING.value
    assert report.review_status == ReviewStatus.GENERATING.value
    assert report.markdown_s3_key is None
    assert report.trace_s3_key is None
    assert list(report.artifacts) == []
    # Only the pre-upload ownership-check session ran; the publish transaction never started.
    assert len(sessions) == 1
    sessions[0].commit.assert_not_called()


def test_download_content_surfaces_no_such_key_incomplete_read_and_read_timeout():
    store, stubber = _stubbed_storage()

    class _TimeoutStreamingBody:
        def read(self) -> bytes:
            raise ReadTimeoutError(endpoint_url="https://s3.us-east-1.amazonaws.com")

    with stubber:
        stubber.add_client_error(
            "get_object",
            service_error_code="NoSuchKey",
            service_message="The specified key does not exist.",
            http_status_code=404,
            expected_params={"Bucket": store.bucket_name, "Key": "reports/r1/missing.md"},
        )
        with pytest.raises(ClientError) as missing_exc:
            store.download_content("reports/r1/missing.md")
        assert missing_exc.value.response["Error"]["Code"] == "NoSuchKey"

        truncated_stream = StreamingBody(io.BytesIO(b"# Partial report"), content_length=128)
        stubber.add_response(
            "get_object",
            {"Body": truncated_stream},
            expected_params={"Bucket": store.bucket_name, "Key": "reports/r1/truncated.md"},
        )
        with pytest.raises(IncompleteReadError):
            store.download_content("reports/r1/truncated.md")

        stubber.add_response(
            "get_object",
            {"Body": _TimeoutStreamingBody()},
            expected_params={"Bucket": store.bucket_name, "Key": "reports/r1/timeout.md"},
        )
        with pytest.raises(ReadTimeoutError):
            store.download_content("reports/r1/timeout.md")

        stubber.assert_no_pending_responses()


def _delete_service(store: S3StorageManager, report: Report) -> tuple[ReportStorageService, Mock]:
    session = Mock()
    report_query = Mock()
    report_query.filter.return_value = report_query
    report_query.with_for_update.return_value = report_query
    report_query.first.return_value = report

    disposition_query = Mock()
    disposition_query.filter.return_value = disposition_query

    def query_side_effect(model: Any) -> Mock:
        if model is Report:
            return report_query
        return disposition_query

    session.query.side_effect = query_side_effect

    @contextmanager
    def get_session():
        yield session

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, type("DB", (), {"get_session": staticmethod(get_session)})())
    service.s3_manager = store
    return service, session


def test_delete_report_files_batches_across_multiple_paginator_pages():
    store, stubber = _stubbed_storage()
    report_id = "report-multi-page"
    page1_keys = [f"reports/{report_id}/artifacts/{index:04d}.md" for index in range(1000)]
    page2_keys = [f"reports/{report_id}/artifacts/{index:04d}.md" for index in range(1000, 1025)]

    with stubber:
        stubber.add_response(
            "list_objects_v2",
            {
                "IsTruncated": True,
                "NextContinuationToken": "page-2-token",
                "Contents": [{"Key": key} for key in page1_keys],
            },
            expected_params={"Bucket": store.bucket_name, "Prefix": f"reports/{report_id}/"},
        )
        stubber.add_response(
            "delete_objects",
            {"Deleted": [{"Key": key} for key in page1_keys]},
            expected_params={
                "Bucket": store.bucket_name,
                "Delete": {"Objects": [{"Key": key} for key in page1_keys]},
            },
        )
        stubber.add_response(
            "list_objects_v2",
            {
                "IsTruncated": False,
                "Contents": [{"Key": key} for key in page2_keys],
            },
            expected_params={
                "Bucket": store.bucket_name,
                "Prefix": f"reports/{report_id}/",
                "ContinuationToken": "page-2-token",
            },
        )
        stubber.add_response(
            "delete_objects",
            {"Deleted": [{"Key": key} for key in page2_keys]},
            expected_params={
                "Bucket": store.bucket_name,
                "Delete": {"Objects": [{"Key": key} for key in page2_keys]},
            },
        )
        store.delete_report_files(report_id)
        stubber.assert_no_pending_responses()


@pytest.mark.parametrize("page2_failure_mode", ["partial_errors", "client_error", "list_error"])
def test_delete_report_fails_closed_on_page_2_fault_and_preserves_row_until_retry(
    page2_failure_mode: str,
):
    store, stubber = _stubbed_storage()
    report_id = str(uuid.uuid4())
    report = _pending_report(report_id)
    service, session = _delete_service(store, report)

    page1_keys = [f"reports/{report_id}/artifacts/{index:04d}.md" for index in range(1000)]
    page2_keys = [f"reports/{report_id}/artifacts/{index:04d}.md" for index in range(1000, 1005)]

    with stubber:
        # Attempt 1: page 1 deletes cleanly, page 2 fails mid-cleanup.
        stubber.add_response(
            "list_objects_v2",
            {
                "IsTruncated": True,
                "NextContinuationToken": "page-2-token",
                "Contents": [{"Key": key} for key in page1_keys],
            },
            expected_params={"Bucket": store.bucket_name, "Prefix": f"reports/{report_id}/"},
        )
        stubber.add_response(
            "delete_objects",
            {"Deleted": [{"Key": key} for key in page1_keys]},
            expected_params={
                "Bucket": store.bucket_name,
                "Delete": {"Objects": [{"Key": key} for key in page1_keys]},
            },
        )
        next_page = {
            "Bucket": store.bucket_name,
            "Prefix": f"reports/{report_id}/",
            "ContinuationToken": "page-2-token",
        }
        if page2_failure_mode == "list_error":
            stubber.add_client_error(
                "list_objects_v2",
                service_error_code="SlowDown",
                http_status_code=503,
                expected_params=next_page,
            )
        else:
            stubber.add_response(
                "list_objects_v2",
                {"IsTruncated": False, "Contents": [{"Key": key} for key in page2_keys]},
                expected_params=next_page,
            )

        if page2_failure_mode == "partial_errors":
            stubber.add_response(
                "delete_objects",
                {
                    "Deleted": [{"Key": key} for key in page2_keys[:-1]],
                    "Errors": [
                        {
                            "Key": page2_keys[-1],
                            "Code": "AccessDenied",
                            "Message": "Access Denied",
                        }
                    ],
                },
                expected_params={
                    "Bucket": store.bucket_name,
                    "Delete": {"Objects": [{"Key": key} for key in page2_keys]},
                },
            )
            with pytest.raises(RuntimeError, match="cleanup incomplete"):
                service.delete_report(report_id, owner_user_id="owner")
        elif page2_failure_mode == "client_error":
            stubber.add_client_error(
                "delete_objects",
                service_error_code="SlowDown",
                service_message="Please reduce your request rate.",
                http_status_code=503,
                expected_params={
                    "Bucket": store.bucket_name,
                    "Delete": {"Objects": [{"Key": key} for key in page2_keys]},
                },
            )
        if page2_failure_mode != "partial_errors":
            with pytest.raises(ClientError) as exc_info:
                service.delete_report(report_id, owner_user_id="owner")
            assert exc_info.value.response["Error"]["Code"] == "SlowDown"

        # PostgreSQL row is preserved on failed cleanup so an authorized retry can finish.
        session.delete.assert_not_called()
        session.commit.assert_not_called()

        # Attempt 2: authorized retry deletes the remaining objects and removes the DB row.
        remaining_keys = [page2_keys[-1]] if page2_failure_mode == "partial_errors" else page2_keys
        stubber.add_response(
            "list_objects_v2",
            {
                "IsTruncated": False,
                "Contents": [{"Key": key} for key in remaining_keys],
            },
            expected_params={"Bucket": store.bucket_name, "Prefix": f"reports/{report_id}/"},
        )
        stubber.add_response(
            "delete_objects",
            {"Deleted": [{"Key": key} for key in remaining_keys]},
            expected_params={
                "Bucket": store.bucket_name,
                "Delete": {"Objects": [{"Key": key} for key in remaining_keys]},
            },
        )

        assert service.delete_report(report_id, owner_user_id="owner") is True
        session.delete.assert_called_once_with(report)
        session.commit.assert_called_once()
        stubber.assert_no_pending_responses()


def test_delete_report_releases_db_session_before_s3_cleanup_and_canonicalizes_uuid():
    import threading
    from concurrent.futures import ThreadPoolExecutor

    report_id = str(uuid.uuid4())
    report = _pending_report(report_id)
    active_sessions = 0
    sessions_lock = threading.Lock()
    s3_entered = threading.Event()
    s3_release = threading.Event()
    observed_active_during_s3: list[int] = []
    deleted_prefixes: list[str] = []

    class TrackingQuery:
        def filter(self, *_args: Any):
            return self

        def with_for_update(self):
            return self

        def first(self):
            return report

        def delete(self, **_kwargs: Any):
            return 0

    @contextmanager
    def tracked_session():
        nonlocal active_sessions
        with sessions_lock:
            active_sessions += 1
        try:
            yield Mock(
                query=Mock(return_value=TrackingQuery()),
                delete=Mock(),
                commit=Mock(),
            )
        finally:
            with sessions_lock:
                active_sessions -= 1

    def blocking_s3_delete(rid: str) -> None:
        deleted_prefixes.append(rid)
        with sessions_lock:
            observed_active_during_s3.append(active_sessions)
        s3_entered.set()
        assert s3_release.wait(timeout=5.0)

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(
        Any,
        type(
            "DB",
            (),
            {
                "get_session": staticmethod(tracked_session),
                "get_read_session": staticmethod(tracked_session),
            },
        )(),
    )
    service.s3_manager = cast(
        Any, type("S3", (), {"delete_report_files": staticmethod(blocking_s3_delete)})()
    )

    with ThreadPoolExecutor(max_workers=2) as pool:
        future = pool.submit(service.delete_report, report_id.upper(), owner_user_id="owner")
        assert s3_entered.wait(timeout=5.0)
        assert observed_active_during_s3 == [0]
        # Concurrent DB work proceeds immediately while S3 cleanup is paused.
        with tracked_session():
            assert active_sessions == 1
        s3_release.set()
        assert future.result(timeout=5.0) is True

    assert deleted_prefixes == [report_id]


def test_complete_report_evaluation_uploads_markdown_under_canonical_uuid():
    from datetime import datetime, timedelta, timezone

    report_id = str(uuid.uuid4())
    report = _pending_report(report_id)
    cast(Any, report).evaluation_lease_id = uuid.uuid4()
    cast(Any, report).evaluation_lease_expires_at = datetime.now(timezone.utc) + timedelta(
        minutes=5
    )
    uploaded_ids: list[str] = []

    @contextmanager
    def get_session():
        session = Mock()
        yield session

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, type("DB", (), {"get_session": staticmethod(get_session)})())
    service.s3_manager = cast(
        Any,
        type(
            "S3",
            (),
            {
                "upload_markdown_report": staticmethod(
                    lambda rid, _content: uploaded_ids.append(rid) or f"reports/{rid}/report.md"
                )
            },
        )(),
    )
    cast(Any, service)._evaluation_report = lambda _session, _rid, _lease, **_kw: report
    cast(Any, service)._refresh_review_status = lambda _report: None
    cast(Any, service)._write_profile_rows = lambda _report, _rows: None
    cast(Any, service)._record_artifact_policy = lambda *_args, **_kwargs: None

    payload = _valid_finalize_payload(report_id)
    assert (
        service.complete_report_evaluation(
            report_id.upper(),
            evaluation_lease=str(report.evaluation_lease_id),
            quality_assessment={"overall_score": 4.2},
            evaluation_route={"requested_models": ["m"]},
            threat_data=payload["threat_data"],
            markdown_content=payload["markdown_content"],
        )
        is True
    )
    assert uploaded_ids == [report_id]


def test_retained_content_reader_coalesces_singleflight_sheds_load_and_bounds_s3_body():
    import asyncio
    import threading
    import time
    from src.storage.retained_content import RetainedContentReader, RetainedContentUnavailable

    reader = RetainedContentReader(max_workers=2, timeout_seconds=5.0, max_waiters=2)
    started = threading.Event()
    release = threading.Event()
    calls = 0
    calls_lock = threading.Lock()

    class BoundLoader:
        def load(self, key: str) -> str:
            nonlocal calls
            with calls_lock:
                calls += 1
            started.set()
            assert release.wait(timeout=5.0)
            return f"body:{key}"

    loader = BoundLoader()

    async def run_coalesce() -> list[dict[str, str]]:
        # Pass fresh bound method lookups to verify cross-request coalescing works on bound methods.
        tasks = [
            asyncio.create_task(reader.read_many(["reports/r1/artifacts/abc.md"], loader.load))
            for _ in range(5)
        ]
        await asyncio.to_thread(started.wait, 5.0)
        await asyncio.sleep(0.05)
        release.set()
        return await asyncio.gather(*tasks)

    try:
        results = asyncio.run(run_coalesce())
        assert calls == 1
        assert results == [{"reports/r1/artifacts/abc.md": "body:reports/r1/artifacts/abc.md"}] * 5

        # Failures must evict from _inflight so retries are never poisoned.
        fail_calls = 0

        def flaky(key: str) -> str:
            nonlocal fail_calls
            fail_calls += 1
            if fail_calls == 1:
                raise RuntimeError("transient read failure")
            return f"recovered:{key}"

        with pytest.raises(RuntimeError, match="transient read failure"):
            asyncio.run(reader.read_many(["reports/r2/artifacts/def.md"], flaky))
        recovered = asyncio.run(reader.read_many(["reports/r2/artifacts/def.md"], flaky))
        assert recovered == {"reports/r2/artifacts/def.md": "recovered:reports/r2/artifacts/def.md"}
        assert fail_calls == 2
    finally:
        reader.close()

    # Fast-fail load shedding when waiter queue reaches max_waiters.
    shed_reader = RetainedContentReader(max_workers=1, max_waiters=1, timeout_seconds=5.0)
    gate_started = threading.Event()
    gate_release = threading.Event()

    def slow_load(key: str) -> str:
        gate_started.set()
        gate_release.wait(timeout=5.0)
        return key

    async def run_shed() -> float:
        t1 = asyncio.create_task(shed_reader.read_many(["k1"], slow_load))
        await asyncio.to_thread(gate_started.wait, 5.0)
        t2 = asyncio.create_task(shed_reader.read_many(["k2"], slow_load))
        await asyncio.sleep(0.05)
        t0 = time.monotonic()
        with pytest.raises(RetainedContentUnavailable):
            await shed_reader.read_many(["k3"], slow_load)
        elapsed = time.monotonic() - t0
        gate_release.set()
        await asyncio.gather(t1, t2)
        return elapsed

    try:
        shed_elapsed = asyncio.run(run_shed())
        assert shed_elapsed < 0.5
    finally:
        shed_reader.close()

    # Bounded S3 download rejects oversized objects and closes the stream.
    store, stubber = _stubbed_storage()
    closed = False
    bytes_read = 0

    class TrackingOversizedBody:
        def read(self, amt: int | None = None) -> bytes:
            nonlocal bytes_read
            chunk = b"a" * (amt if amt is not None else 4096)
            bytes_read += len(chunk)
            return chunk

        def close(self) -> None:
            nonlocal closed
            closed = True

    with stubber:
        stubber.add_response(
            "get_object",
            {"Body": TrackingOversizedBody()},
            expected_params={"Bucket": store.bucket_name, "Key": "reports/r1/huge.md"},
        )
        with pytest.raises(ValueError, match="exceeded maximum retained size"):
            store.download_content("reports/r1/huge.md", max_bytes=1024)
    assert closed is True
    assert bytes_read <= 2048
