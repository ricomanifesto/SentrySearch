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
