from src.domain.report_access import ReportAccessScope
import asyncio
from concurrent.futures import ThreadPoolExecutor
from collections.abc import Callable
from copy import deepcopy
from threading import Event, Lock, Thread
from importlib import import_module
from time import monotonic, sleep
from typing import Any
from unittest.mock import MagicMock, Mock

import pytest
from fastapi import HTTPException

from dev import run_runtime_worker as runner
from src.api import main as api
from src.auth.supabase_auth import AuthenticatedUser
from src.core.evidence_admissibility import ContentPolicyExclusion
from src.domain.execution import DispatchState, RuntimeDispatchSnapshot
from src.execution.runtime_client import RuntimeRun
from src.execution.supervisor import WorkerSettings
from src.execution.worker import DurableGenerationWorker
from src.storage.models import Report, ReportDispositionEvent
from src.storage.report_service import ReportStorageService
from tests.test_virtual_event_promotions import MARKERS, collection_report


@pytest.mark.parametrize("field", ["blockingFindings", "value", "reason", "claimField"])
def test_every_public_audit_field_is_checked_without_mutating_private_original(field):
    audit = {
        "schemaVersion": "1",
        "status": "passed",
        "sourceObservations": [],
        "indicatorObservations": [],
        "blockingFindings": [],
        "summary": {},
    }
    if field == "blockingFindings":
        audit[field] = ["[Virtual Event] Register now"]
    else:
        observation = {
            "claimField": "indicators",
            "claimIndex": 0,
            "value": "192.0.2.1",
            "disposition": "excluded",
            "reason": "Context",
            "ruleId": "indicator.context",
        }
        observation[field] = "[Virtual Event] Register now"
        audit["indicatorObservations"] = [observation]
    report = {**collection_report("retained"), "evidence_admissibility": audit}
    original = deepcopy(report)
    with pytest.raises(ContentPolicyExclusion):
        api.report_response_fields(report)
    assert report == original


@pytest.mark.parametrize("blocked", [True, False])
@pytest.mark.parametrize("field", ["tool_name", "search_tags"])
def test_retained_download_checks_stored_policy_fields_before_signing(blocked, field):
    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = MagicMock()
    session = service.db_manager.get_session.return_value.__enter__.return_value
    report = Report(id="retained", tool_name="Security events", markdown_s3_key="retained.md")
    value = "[Virtual Event] Briefing" if blocked else "Security events"
    setattr(report, field, [value] if field == "search_tags" else value)
    session.query.return_value.filter.return_value.first.return_value = report
    service.s3_manager = Mock()
    service.s3_manager.download_content.return_value = "Security analysis"
    if blocked:
        with pytest.raises(ContentPolicyExclusion):
            service.get_download_url("retained", owner_user_id=ReportAccessScope.ALL)
        service.s3_manager.get_presigned_url.assert_not_called()
    else:
        service.get_download_url("retained", owner_user_id=ReportAccessScope.ALL)
        service.s3_manager.get_presigned_url.assert_called_once()
    session.commit.assert_not_called()


@pytest.mark.parametrize("blocked", [True, False])
def test_durable_replay_rejects_policy_before_product_transition_or_generator(blocked):
    run = RuntimeRun(
        run_id="11111111-1111-1111-1111-111111111111",
        state="running",
        attempt=1,
        lease_owner="worker",
        lease_version=1,
        input_ref={"report_id": "retained"},
    )
    runtime = Mock()
    runtime.claim.return_value = run
    reports = Mock()
    reports.get_runtime_dispatch.return_value = RuntimeDispatchSnapshot(
        DispatchState.SUBMITTED, run.run_id
    )
    row = {
        "id": "retained",
        "user_id": "owner",
        "status": "generating",
        "tool_name": "[Virtual Event] Briefing" if blocked else "Security events",
    }
    original = deepcopy(row)
    reports.get_report.return_value = row
    reports.begin_runtime_attempt.return_value = True
    generate = Mock(side_effect=lambda *_: row.update(status="completed"))
    worker = DurableGenerationWorker(
        runtime=runtime, reports=reports, generate=generate, worker_id="worker", lease_seconds=60
    )
    worker.run_once()
    if blocked:
        generate.assert_not_called()
        reports.begin_runtime_attempt.assert_not_called()
        reports.mark_report_failed.assert_not_called()
        assert runtime.fail.call_args.kwargs["error_code"] == "invalid_input"
        assert row == original
    else:
        generate.assert_called_once()
        runtime.complete.assert_called_once()


class SkippingLoop(asyncio.SelectorEventLoop):
    """A clock that the test moves, so a slow machine cannot use up a read's deadline."""

    skipped = 0.0

    def time(self) -> float:
        return super().time() + self.skipped

    def skip(self, seconds: float) -> None:
        self.skipped += seconds

    async def until(self, ready: Callable[[], object]) -> None:
        give_up = monotonic() + 30
        while not ready():
            assert monotonic() < give_up, "the expected state was never reached"
            await asyncio.sleep(0.001)


def run_with_skips(scenario: Callable[[SkippingLoop], Any]) -> None:
    async def run() -> None:
        loop = asyncio.get_running_loop()
        assert isinstance(loop, SkippingLoop)
        await scenario(loop)

    with asyncio.Runner(loop_factory=SkippingLoop) as runner:
        runner.run(run())


def test_object_reader_deadline_does_not_release_running_capacity():
    from src.storage.retained_content import RetainedContentReader, RetainedContentUnavailable

    release = Event()
    entered = Event()
    calls = []

    def load(key):
        calls.append(key)
        entered.set()
        release.wait(60)
        return "Security analysis"

    reader = RetainedContentReader(max_workers=1, timeout_seconds=60)

    async def scenario(loop):
        running = asyncio.create_task(reader.read_many(["one"], load))
        await loop.until(entered.is_set)
        loop.skip(61)
        with pytest.raises(RetainedContentUnavailable):
            await running
        waiting = asyncio.create_task(reader.read_many(["two"], load))
        await loop.until(lambda: reader._waiters or len(calls) > 1)
        loop.skip(61)
        with pytest.raises(RetainedContentUnavailable):
            await waiting
        assert calls == ["one"]
        release.set()
        assert await reader.read_many(["three", "three"], load) == {"three": "Security analysis"}

    try:
        run_with_skips(scenario)
    finally:
        release.set()
        reader.close()


def test_object_reader_is_concurrent_global_and_nonblocking():
    from src.storage.retained_content import RetainedContentReader

    active = peak = 0
    lock = Lock()
    release = Event()
    reader = RetainedContentReader(max_workers=3, timeout_seconds=60)

    def load(key):
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        release.wait(60)
        with lock:
            active -= 1
        return key

    async def scenario(loop):
        jobs = [
            asyncio.create_task(reader.read_many([str(i) for i in range(10)], load))
            for _ in range(2)
        ]
        await loop.until(lambda: peak >= 3)
        await asyncio.sleep(0.03)  # Leaves a fourth read the time to start.
        release.set()
        results = await asyncio.gather(*jobs)
        assert all(list(result) == [str(i) for i in range(10)] for result in results)
        assert peak == 3

    try:
        run_with_skips(scenario)
    finally:
        release.set()
        reader.close()


def test_maximum_page_of_healthy_retained_reads_completes():
    from src.storage.retained_content import MAX_CONTENT_READS, RetainedContentReader

    reader = RetainedContentReader()
    keys = [f"{index}.md" for index in range(100)]
    active = peak = 0
    lock = Lock()

    def load(key):
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        try:
            sleep(0.25)
            return f"content:{key}"
        finally:
            with lock:
                active -= 1

    try:
        result = asyncio.run(reader.read_many(keys + keys, load))
        assert list(result.items()) == [(key, f"content:{key}") for key in keys]
        assert peak == MAX_CONTENT_READS
    finally:
        reader.close()


def test_a_hundred_readers_at_once_all_get_their_report():
    from src.storage.retained_content import MAX_CONTENT_READS, RetainedContentReader

    reader = RetainedContentReader()
    active = peak = 0
    lock = Lock()

    def load(key):
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        sleep(0.02)
        with lock:
            active -= 1
        return f"content:{key}"

    async def scenario():
        return await asyncio.gather(
            *(reader.read_many([f"{index}.md"], load) for index in range(100))
        )

    try:
        assert asyncio.run(scenario()) == [
            {f"{index}.md": f"content:{index}.md"} for index in range(100)
        ]
        assert peak <= MAX_CONTENT_READS
    finally:
        reader.close()


def test_each_content_read_keeps_its_own_storage_connection(monkeypatch):
    from botocore.credentials import Credentials
    from src.storage.retained_content import MAX_CONTENT_READS
    from src.storage.s3_manager import S3StorageManager

    monkeypatch.setenv("AWS_S3_BUCKET", "reports")
    monkeypatch.setattr(
        "botocore.session.Session.get_credentials", lambda _self: Credentials("id", "secret")
    )
    manager = S3StorageManager()
    manager.require_available()

    assert manager.s3_client is not None
    assert manager.s3_client.meta.config.max_pool_connections >= MAX_CONTENT_READS


@pytest.mark.parametrize("occupied", [False, True])
def test_large_batch_keeps_individual_read_and_admission_timeouts(occupied):
    from src.storage.retained_content import RetainedContentReader, RetainedContentUnavailable

    reader = RetainedContentReader(max_workers=1, timeout_seconds=60)
    release = Event()
    entered = Event()
    calls = []

    def load(key):
        calls.append(key)
        entered.set()
        release.wait(60)
        return key

    async def scenario(loop):
        if occupied:
            running = asyncio.create_task(reader.read_many(["occupied"], load))
            await loop.until(entered.is_set)
            loop.skip(61)
            with pytest.raises(RetainedContentUnavailable):
                await running
        batch = asyncio.create_task(reader.read_many([str(i) for i in range(100)], load))
        await loop.until(lambda: reader._waiters if occupied else entered.is_set())
        # A larger page must not grant a stalled read or saturated admission
        # the entire multi-wave batch budget.
        loop.skip(61)
        await loop.until(batch.done)
        with pytest.raises(RetainedContentUnavailable):
            await batch
        assert calls == (["occupied"] if occupied else ["0"])

    try:
        run_with_skips(scenario)
    finally:
        release.set()
        reader.close()


def test_private_trace_access_preserves_the_original_audit():
    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = MagicMock()
    session = service.db_manager.get_session.return_value.__enter__.return_value
    report = Report(
        id="retained",
        tool_name="[Virtual Event] Briefing",
        markdown_s3_key="report.md",
        trace_s3_key="private.json",
        threat_data={"evidenceAdmissibility": {"private": "[Virtual Event] audit"}},
    )
    session.query.return_value.filter.return_value.first.return_value = report
    service.s3_manager = Mock()
    original = deepcopy(report.to_dict())
    service.get_download_url("retained", "trace", owner_user_id=ReportAccessScope.ALL)
    service.s3_manager.get_presigned_url.assert_called_once_with("private.json")
    service.s3_manager.download_content.assert_not_called()
    assert report.to_dict() == original


def test_expired_request_never_submits_even_when_capacity_is_free(monkeypatch):
    from src.storage.retained_content import RetainedContentReader, RetainedContentUnavailable

    reader = RetainedContentReader(max_workers=1, timeout_seconds=0.01)
    submit = Mock(wraps=reader._executor.submit)
    monkeypatch.setattr(reader._executor, "submit", submit)

    async def scenario():
        task = asyncio.create_task(reader.read_many(["expired"], lambda key: key))
        # The parent establishes its deadline, then the child runs after it.
        await asyncio.sleep(0)
        sleep(0.02)
        with pytest.raises(RetainedContentUnavailable):
            await task
        submit.assert_not_called()

    try:
        asyncio.run(scenario())
    finally:
        reader.close()


def test_collection_projection_reads_no_objects_and_keeps_order(monkeypatch):
    service = Mock()
    # Two rows share the excluded object; its decision was stored at write time.
    rows = [
        {
            **collection_report(str(i)),
            "_markdown_s3_key": f"{i // 2}.md",
            "_markdown_policy_status": "excluded" if i // 2 == 2 else "allowed",
        }
        for i in range(100)
    ]
    service.s3_manager.download_content.side_effect = AssertionError("no object reads")
    monkeypatch.setattr(api, "report_service", service)
    original = deepcopy(rows)

    projected, excluded = api._project_report_collection(rows)

    assert excluded == 2
    assert [fields["id"] for _, fields in projected] == [
        str(i) for i in range(100) if i not in {4, 5}
    ]
    service.s3_manager.download_content.assert_not_called()
    assert rows == original


@pytest.mark.parametrize("failure", ["missing", "audit", "profile_audit"])
@pytest.mark.parametrize("status", ["generating", "completed"])
def test_invalid_retained_job_does_not_terminate_worker_loop(monkeypatch, failure, status):
    stop = Event()
    runtime = Mock()
    reports = Mock()
    rows: dict[str, dict[str, Any]] = {
        key: {
            "id": key,
            "user_id": "owner",
            "status": "generating",
            "tool_name": "Security analysis",
            "_markdown_s3_key": f"{key}.md",
        }
        for key in ("unreadable", "ordinary")
    }
    rows["unreadable"]["status"] = status
    if failure == "audit":
        rows["unreadable"]["evidence_admissibility"] = {"schemaVersion": "legacy"}
    elif failure == "profile_audit":
        rows["unreadable"]["threat_data"] = {"evidenceAdmissibility": {"status": "invalid"}}
    original = deepcopy(rows["unreadable"])
    runs = [
        RuntimeRun(
            run_id=f"11111111-1111-1111-1111-11111111111{i}",
            state="running",
            attempt=1,
            lease_owner="worker",
            lease_version=1,
            input_ref={"report_id": key},
        )
        for i, key in enumerate(rows)
    ]
    runtime.claim.side_effect = runs
    reports.get_runtime_dispatch.side_effect = [
        RuntimeDispatchSnapshot(DispatchState.SUBMITTED, run.run_id) for run in runs
    ]
    reports.get_report.side_effect = lambda report_id, **_: rows[report_id]
    if failure == "missing":
        reports.download_report_content.side_effect = [
            FileNotFoundError("missing object"),
            "Ordinary security analysis",
        ]
    else:
        reports.download_report_content.return_value = "Ordinary security analysis"
    reports.begin_runtime_attempt.return_value = True
    reports.get_pending_runtime_evaluations.return_value = []

    def generate(report_id, *_):
        rows[report_id]["status"] = "completed"
        stop.set()

    generator = Mock(side_effect=generate)
    producer = Mock()
    monkeypatch.setattr(runner, "load_jobs", lambda: (reports, generator, Mock()))
    monkeypatch.setattr(runner, "runtime_clients_from_environment", lambda: (producer, runtime))
    monkeypatch.setattr(runner, "reconcile_runtime_reports", lambda *_: 0)
    monkeypatch.setattr(runner, "dispatch_pending_reports", lambda *_, **__: 0)
    assert runner.run_worker_loop(WorkerSettings(), stop, Mock()) == 0
    assert runtime.claim.call_count == 2
    runtime.fail.assert_called_once_with(
        runs[0].run_id,
        "worker",
        1,
        error_code="dependency_unavailable" if failure == "missing" else "invalid_input",
        error_summary=(
            "retained report content is unavailable"
            if failure == "missing"
            else "retained report policy contract is invalid"
        ),
    )
    assert reports.begin_runtime_attempt.call_count == 1
    assert reports.begin_runtime_attempt.call_args.args[0] == "ordinary"
    assert generator.call_args.args[0] == "ordinary"
    reports.mark_report_failed.assert_not_called()
    assert rows["unreadable"] == original
    runtime.complete.assert_called_once()
    runtime.close.assert_called_once()
    producer.close.assert_called_once()


@pytest.mark.parametrize(
    "note",
    [
        "[Virtual Event]",
        "Security events need review.",
        None,
    ],
)
def test_disposition_note_admission_preserves_clean_report(monkeypatch, note):
    service = Mock()
    row = {**collection_report("retained"), "user_id": "reader"}
    original = deepcopy(row)
    service.get_report.return_value = row
    service.append_report_disposition.return_value = (
        {
            "id": "event",
            "disposition": "needs_revision",
            "note": note,
            "evaluation_attempt": 1,
            "created_at": "2026-09-09T00:00:00Z",
            "is_current": True,
        },
        False,
    )
    monkeypatch.setattr(api, "report_service", service)
    user = AuthenticatedUser(user_id="reader", email="reader@example.com", metadata={})
    request = api.AnalystDispositionCreate(disposition="needs_revision", note=note)
    if note in MARKERS:
        with pytest.raises(HTTPException) as error:
            asyncio.run(api.append_report_disposition("retained", request, user))
        assert error.value.status_code == 422
        service.append_report_disposition.assert_not_called()
        service.s3_manager.download_content.assert_not_called()
    else:
        event = asyncio.run(api.append_report_disposition("retained", request, user))
        assert event.note == note
        service.append_report_disposition.assert_called_once()
    assert row == original


def test_disposition_storage_rejects_prohibited_note_before_transaction():
    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = Mock()
    service.db_manager.get_session.side_effect = AssertionError(
        "Prohibited note reached a transaction"
    )
    with pytest.raises(ContentPolicyExclusion):
        service.append_report_disposition(
            "retained",
            disposition="needs_revision",
            note="[Virtual Event]",
            reviewer_user_id="reader",
            owner_user_id="reader",
        )
    service.db_manager.get_session.assert_not_called()


def test_disposition_note_check_preserves_owner_boundary(monkeypatch):
    service = Mock()
    service.get_report.return_value = {"user_id": "other-owner"}
    monkeypatch.setattr(api, "report_service", service)
    user = AuthenticatedUser(user_id="reader", email="reader@example.com", metadata={})
    with pytest.raises(HTTPException) as error:
        asyncio.run(
            api.append_report_disposition(
                "retained",
                api.AnalystDispositionCreate(disposition="needs_revision", note=MARKERS[0]),
                user,
            )
        )
    assert error.value.status_code == 404
    service.append_report_disposition.assert_not_called()


def test_markdown_download_checks_historical_dispositions_before_signing(monkeypatch):
    from tests.test_virtual_event_promotions import retained_storage

    service, session, reports = retained_storage(monkeypatch)
    reports[1].evaluation_attempts = 2
    service.s3_manager.download_content.side_effect = None
    service.s3_manager.download_content.return_value = "Security analysis"
    event = ReportDispositionEvent(
        id="historical",
        report_id="blocked",
        evaluation_attempt=1,
        disposition="needs_revision",
        note="[Virtual Event] Register now",
    )
    session.query(
        ReportDispositionEvent
    ).filter.return_value.order_by.return_value.all.return_value = [event]
    with pytest.raises(ContentPolicyExclusion):
        service.get_download_url("blocked", owner_user_id=ReportAccessScope.ALL)
    service.s3_manager.get_presigned_url.assert_not_called()
    session.commit.assert_not_called()


def test_waiting_request_gets_next_slot_before_a_large_batch_continues():
    from src.storage.retained_content import RetainedContentReader

    reader = RetainedContentReader(max_workers=1, timeout_seconds=1)
    release = Event()
    entered = Event()
    order = []

    def load(key):
        order.append(key)
        if key == "large-0":
            entered.set()
            release.wait(2)
        else:
            sleep(0.02)
        return key

    async def check():
        large = asyncio.create_task(reader.read_many([f"large-{i}" for i in range(20)], load))
        while not entered.is_set():
            await asyncio.sleep(0.001)
        small = asyncio.create_task(reader.read_many(["detail"], load))
        await asyncio.sleep(0.01)
        release.set()
        large_result, small_result = await asyncio.gather(large, small)
        assert order[:2] == ["large-0", "detail"]
        assert list(large_result) == [f"large-{i}" for i in range(20)]
        assert small_result == {"detail": "detail"}

    try:
        asyncio.run(check())
    finally:
        release.set()
        reader.close()


@pytest.mark.parametrize("cancel", [False, True])
def test_expired_or_cancelled_waiter_cannot_block_later_requests(cancel):
    from src.storage.retained_content import RetainedContentReader, RetainedContentUnavailable

    reader = RetainedContentReader(max_workers=1, timeout_seconds=60)
    release = Event()
    entered = Event()
    calls = []

    def load(key):
        calls.append(key)
        if key == "holding":
            entered.set()
            release.wait(60)
        return key

    async def check(loop):
        holder = asyncio.create_task(reader.read_many(["holding"], load))
        await loop.until(entered.is_set)
        holder.cancel()
        with pytest.raises(asyncio.CancelledError):
            await holder
        obsolete = asyncio.create_task(reader.read_many(["obsolete"], load))
        await loop.until(lambda: reader._waiters)
        if cancel:
            obsolete.cancel()
            with pytest.raises(asyncio.CancelledError):
                await obsolete
        else:
            loop.skip(61)
            with pytest.raises(RetainedContentUnavailable):
                await obsolete
        assert calls == ["holding"]
        release.set()
        assert await reader.read_many(["later"], load) == {"later": "later"}
        assert calls == ["holding", "later"]

    try:
        run_with_skips(check)
    finally:
        release.set()
        reader.close()


def test_event_driven_slot_wakeup_avoids_polling_and_preserves_fifo(monkeypatch):
    from src.storage.retained_content import RetainedContentReader

    reader = RetainedContentReader(max_workers=1, timeout_seconds=2.0)
    sleep_calls = 0
    real_sleep = asyncio.sleep

    async def counting_sleep(delay: float, *args: Any, **kwargs: Any) -> Any:
        nonlocal sleep_calls
        if delay == 0.005:
            sleep_calls += 1
        return await real_sleep(delay, *args, **kwargs)

    monkeypatch.setattr(asyncio, "sleep", counting_sleep)

    async def check():
        for _ in range(15):
            entered = Event()
            release = Event()

            def load(key: str) -> str:
                if key == "holder":
                    entered.set()
                    release.wait(2.0)
                    return key
                return key

            holder = asyncio.create_task(reader.read_many(["holder"], load))
            while not entered.is_set():
                await real_sleep(0.0005)
            waiter = asyncio.create_task(reader.read_many(["waiter"], load))
            await real_sleep(0.001)
            release.set()
            await asyncio.gather(holder, waiter)

        assert sleep_calls == 0

        # Strict FIFO across multiple queued waiters, even if the first waiter cancels.
        entered = Event()
        release = Event()
        order: list[str] = []

        def ordered_load(key: str) -> str:
            order.append(key)
            if key == "first":
                entered.set()
                release.wait(2.0)
            return key

        first = asyncio.create_task(reader.read_many(["first"], ordered_load))
        while not entered.is_set():
            await real_sleep(0.0005)
        cancelled_waiter = asyncio.create_task(reader.read_many(["cancelled"], ordered_load))
        second = asyncio.create_task(reader.read_many(["second"], ordered_load))
        third = asyncio.create_task(reader.read_many(["third"], ordered_load))
        await real_sleep(0.002)
        cancelled_waiter.cancel()
        with pytest.raises(asyncio.CancelledError):
            await cancelled_waiter
        release.set()
        await asyncio.gather(first, second, third)
        assert order == ["first", "second", "third"]

    try:
        asyncio.run(check())
    finally:
        reader.close()


class FakeReportFiles:
    """Storage client whose files all wait at their first byte until released."""

    def __init__(self, size):
        self.size, self.reading, self.lock, self.release = size, 0, Lock(), Event()

    def get_object(self, **_request):
        files, sent = self, Event()

        class Body:
            def read(self, _amount):
                if sent.is_set():
                    return b""
                sent.set()
                with files.lock:
                    files.reading += 1
                files.release.wait(5)
                return b"# Report"

            def close(self):
                pass

        return {"Body": Body(), "ContentLength": self.size}

    def reading_after(self, expected):
        """Wait for the expected number of reads, then give any extra ones time to start."""
        deadline = monotonic() + 4
        while self.reading < expected and monotonic() < deadline:
            sleep(0.01)
        sleep(0.1)
        return self.reading


@pytest.mark.parametrize(
    ("size", "at_once"), [(250_000, 16), (2_500_000, 16), (10 * 1024 * 1024, 4)]
)
def test_large_files_take_turns_and_ordinary_ones_do_not(monkeypatch, size, at_once):
    s3_manager = import_module("src.storage.s3_manager")
    # A long wait shows that finished reads wake the ones waiting for them.
    monkeypatch.setattr(s3_manager, "_read_budget", s3_manager.ReadBudget(max_wait=30))
    manager = s3_manager.S3StorageManager()
    manager.s3_client, manager._initialized = FakeReportFiles(size), True
    with ThreadPoolExecutor(16) as pool:
        reads = [pool.submit(manager.download_content, f"{index}.md") for index in range(16)]
        try:
            assert manager.s3_client.reading_after(at_once) == at_once
        finally:
            manager.s3_client.release.set()
        assert [read.result(timeout=10) for read in reads] == ["# Report"] * 16
    assert s3_manager._read_budget.free == s3_manager.MAX_BYTES_BEING_READ


@pytest.mark.parametrize(("size", "max_wait"), [(250_000, 60), (10 * 1024 * 1024, 0.05)])
def test_stalled_large_files_do_not_block_other_reads(size, max_wait):
    from src.storage.s3_manager import MAX_BYTES_BEING_READ, ReadBudget

    budget = ReadBudget(max_wait=max_wait)
    started = Event()

    def read():
        with budget.reserve(size):
            started.set()

    with budget.reserve(MAX_BYTES_BEING_READ):
        reader = Thread(target=read, daemon=True)
        reader.start()
        assert started.wait(10)
        reader.join(10)
    assert budget.free == MAX_BYTES_BEING_READ
