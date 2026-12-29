"""TDD suite for bearer auth caching, disposition/retry state machines, and SQL consolidation."""

from __future__ import annotations

import asyncio
import base64
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import json
import logging
import threading
from types import SimpleNamespace
from typing import Any, cast
import uuid

from fastapi import BackgroundTasks, HTTPException
import pytest
from sqlalchemy.dialects import postgresql

from src.api import main as api_main
from src.auth import supabase_auth
from src.auth.supabase_auth import AuthenticatedUser
from src.core.evidence_admissibility import ContentPolicyExclusion
from src.domain.report_access import ReportAccessScope
from src.domain.reports import (
    AnalystDisposition,
    EvaluationStatus,
    EvidenceAdmissibilityStatus,
    ReportStatus,
)
from src.storage.models import Report, ReportRuntimeDispatch
from src.storage.report_service import ReportStorageService

ANALYST = AuthenticatedUser(
    user_id="analyst-user",
    email="analyst@example.com",
    metadata={"role": "analyst"},
)
ADMIN = AuthenticatedUser(
    user_id="admin-user",
    email="admin@example.com",
    metadata={"role": "admin"},
)


def _make_jwt(payload: dict[str, Any]) -> str:
    header = (
        base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8"))
        .rstrip(b"=")
        .decode("ascii")
    )
    body = (
        base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).rstrip(b"=").decode("ascii")
    )
    return f"{header}.{body}.signature"


def _make_supabase_client(
    *,
    user_id: str = "user-1",
    email: str = "user@example.com",
    app_metadata: dict[str, Any] | None = None,
    get_user_impl: Any = None,
) -> tuple[Any, list[str]]:
    calls: list[str] = []

    def default_get_user(token: str) -> Any:
        calls.append(token)
        return SimpleNamespace(
            user=SimpleNamespace(
                id=user_id,
                email=email,
                app_metadata=dict(app_metadata or {"role": "analyst"}),
            )
        )

    client = SimpleNamespace(auth=SimpleNamespace(get_user=get_user_impl or default_get_user))
    return client, calls


# ---------------------------------------------------------------------------
# 1. Bearer Token Verification State Machine & Bounded Coalesced Cache
# ---------------------------------------------------------------------------


def test_auth_header_state_machine_parses_headers_and_maps_http_errors(monkeypatch):
    assert supabase_auth.AuthHeaderState.SERVICE_UNAVAILABLE == "service_unavailable"
    assert supabase_auth.AuthHeaderState.MISSING_OR_MALFORMED == "missing_or_malformed"
    assert supabase_auth.AuthHeaderState.EMPTY_TOKEN == "empty_token"
    assert supabase_auth.AuthHeaderState.EXTRACTED == "extracted"

    assert supabase_auth.TokenVerificationOutcome.CACHE_HIT == "cache_hit"
    assert supabase_auth.TokenVerificationOutcome.VERIFIED_REMOTE == "verified_remote"
    assert supabase_auth.TokenVerificationOutcome.EXPIRED_TOKEN == "expired_token"
    assert supabase_auth.TokenVerificationOutcome.REJECTED_REMOTE == "rejected_remote"

    assert (
        supabase_auth.parse_bearer_authorization(None).state
        is supabase_auth.AuthHeaderState.MISSING_OR_MALFORMED
    )
    assert (
        supabase_auth.parse_bearer_authorization("").state
        is supabase_auth.AuthHeaderState.MISSING_OR_MALFORMED
    )
    assert (
        supabase_auth.parse_bearer_authorization("Basic abc123").state
        is supabase_auth.AuthHeaderState.MISSING_OR_MALFORMED
    )
    assert (
        supabase_auth.parse_bearer_authorization("Bearer").state
        is supabase_auth.AuthHeaderState.MISSING_OR_MALFORMED
    )
    assert (
        supabase_auth.parse_bearer_authorization("Bearer tok extra").state
        is supabase_auth.AuthHeaderState.MISSING_OR_MALFORMED
    )
    assert (
        supabase_auth.parse_bearer_authorization("Bearer ").state
        is supabase_auth.AuthHeaderState.EMPTY_TOKEN
    )
    assert (
        supabase_auth.parse_bearer_authorization("Bearer    ").state
        is supabase_auth.AuthHeaderState.EMPTY_TOKEN
    )
    extracted = supabase_auth.parse_bearer_authorization("Bearer opaque-tok")
    assert extracted.state is supabase_auth.AuthHeaderState.EXTRACTED
    assert extracted.token == "opaque-tok"

    monkeypatch.setattr(supabase_auth, "supabase", None)
    with pytest.raises(HTTPException) as unavail_exc:
        asyncio.run(supabase_auth.verify_jwt_token("Bearer opaque-tok"))
    assert unavail_exc.value.status_code == 503
    assert unavail_exc.value.detail == "Authentication service not configured"

    client, calls = _make_supabase_client()
    monkeypatch.setattr(supabase_auth, "supabase", client)
    for bad_header in (None, "", "Token abc", "Bearer", "Bearer ", "Bearer a b"):
        with pytest.raises(HTTPException) as bad_exc:
            asyncio.run(supabase_auth.verify_jwt_token(bad_header))
        assert bad_exc.value.status_code == 401
        assert bad_exc.value.detail == "Invalid authorization header format"
    assert calls == []


def test_bearer_token_cache_hits_hashes_keys_isolates_clients_and_clones_metadata(monkeypatch):
    supabase_auth.clear_verified_token_cache()
    client_a, calls_a = _make_supabase_client(
        user_id="user-a",
        app_metadata={"role": "analyst", "scopes": ["read"]},
    )
    monkeypatch.setattr(supabase_auth, "supabase", client_a)

    raw_token = "super-secret-token-value"
    user_1 = asyncio.run(supabase_auth.verify_jwt_token(f"Bearer {raw_token}"))
    user_1.metadata["role"] = "admin"
    user_1.metadata["scopes"].append("write")

    user_2 = asyncio.run(supabase_auth.verify_jwt_token(f"Bearer {raw_token}"))
    assert len(calls_a) == 1
    assert user_2.id == "user-a"
    assert user_2.metadata == {"role": "analyst", "scopes": ["read"]}

    # Plaintext token must never appear in cache keys or entries.
    for key in list(supabase_auth._verified_token_cache):
        assert raw_token not in repr(key)
        assert raw_token.encode("utf-8") not in repr(key).encode("utf-8")

    # Swapping the Supabase client instance must miss prior cache entries cleanly.
    client_b, calls_b = _make_supabase_client(
        user_id="user-b",
        app_metadata={"role": "admin"},
    )
    monkeypatch.setattr(supabase_auth, "supabase", client_b)
    user_3 = asyncio.run(supabase_auth.verify_jwt_token(f"Bearer {raw_token}"))
    assert len(calls_b) == 1
    assert user_3.id == "user-b"
    assert user_3.metadata == {"role": "admin"}

    # clear_verified_token_cache forces a fresh remote check.
    supabase_auth.clear_verified_token_cache()
    user_4 = asyncio.run(supabase_auth.verify_jwt_token(f"Bearer {raw_token}"))
    assert len(calls_b) == 2
    assert user_4.id == "user-b"


def test_bearer_token_cache_coalesces_concurrent_inflight_requests(monkeypatch):
    supabase_auth.clear_verified_token_cache()
    calls = 0
    calls_lock = threading.Lock()
    entered = threading.Event()
    release = threading.Event()

    def slow_get_user(token: str) -> Any:
        nonlocal calls
        with calls_lock:
            calls += 1
        entered.set()
        release.wait(timeout=2.0)
        return SimpleNamespace(
            user=SimpleNamespace(
                id="coalesced-user",
                email="coalesced@example.com",
                app_metadata={"role": "analyst"},
            )
        )

    client = SimpleNamespace(auth=SimpleNamespace(get_user=slow_get_user))
    monkeypatch.setattr(supabase_auth, "supabase", client)

    async def scenario() -> list[AuthenticatedUser]:
        tasks = [
            asyncio.create_task(supabase_auth.verify_jwt_token("Bearer same-concurrent-token"))
            for _ in range(4)
        ]
        while not entered.is_set():
            await asyncio.sleep(0.002)
        await asyncio.sleep(0.02)
        release.set()
        return await asyncio.gather(*tasks)

    users = asyncio.run(scenario())
    assert calls == 1
    assert [u.id for u in users] == ["coalesced-user"] * 4
    # Returned AuthenticatedUser instances must be independent copies.
    users[0].metadata["role"] = "tampered"
    assert users[1].metadata["role"] == "analyst"


def test_bearer_token_cache_respects_jwt_exp_and_never_negatively_caches(monkeypatch, caplog):
    supabase_auth.clear_verified_token_cache()
    fake_wall = [1_800_000_000.0]
    fake_mono = [1000.0]
    monkeypatch.setattr(supabase_auth.time, "time", lambda: fake_wall[0])
    monkeypatch.setattr(supabase_auth.time, "monotonic", lambda: fake_mono[0])

    client, calls = _make_supabase_client(user_id="jwt-user")
    monkeypatch.setattr(supabase_auth, "supabase", client)

    # Already-expired JWT must reject immediately without calling Supabase.
    expired_jwt = _make_jwt({"sub": "jwt-user", "exp": fake_wall[0] - 5})
    with pytest.raises(HTTPException) as exp_exc:
        asyncio.run(supabase_auth.verify_jwt_token(f"Bearer {expired_jwt}"))
    assert exp_exc.value.status_code == 401
    assert exp_exc.value.detail == "Invalid or expired token"
    assert calls == []

    # Short-lived JWT expiring in 5s (< 30s TTL) must be cached only until exp.
    short_jwt = _make_jwt({"sub": "jwt-user", "exp": fake_wall[0] + 5})
    u1 = asyncio.run(supabase_auth.verify_jwt_token(f"Bearer {short_jwt}"))
    assert u1.id == "jwt-user"
    assert len(calls) == 1

    fake_wall[0] += 3.0
    fake_mono[0] += 3.0
    u2 = asyncio.run(supabase_auth.verify_jwt_token(f"Bearer {short_jwt}"))
    assert u2.id == "jwt-user"
    assert len(calls) == 1

    # Advancing past exp must never serve from cache and must reject as expired.
    fake_wall[0] += 3.0
    fake_mono[0] += 3.0
    with pytest.raises(HTTPException) as after_exp_exc:
        asyncio.run(supabase_auth.verify_jwt_token(f"Bearer {short_jwt}"))
    assert after_exp_exc.value.status_code == 401
    assert after_exp_exc.value.detail == "Invalid or expired token"
    assert len(calls) == 1

    # Negative results (rejected remote / exception) must never be cached or leak token.
    attempts = 0

    def flaky_get_user(token: str) -> Any:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise RuntimeError(f"upstream failed for {token}")
        return SimpleNamespace(
            user=SimpleNamespace(
                id="recovered-user",
                email="recovered@example.com",
                app_metadata={"role": "analyst"},
            )
        )

    monkeypatch.setattr(
        supabase_auth,
        "supabase",
        SimpleNamespace(auth=SimpleNamespace(get_user=flaky_get_user)),
    )
    with caplog.at_level(logging.WARNING):
        with pytest.raises(HTTPException) as fail_exc:
            asyncio.run(supabase_auth.verify_jwt_token("Bearer flaky-secret-token"))
    assert fail_exc.value.status_code == 401
    assert fail_exc.value.detail == "Invalid or expired token"
    assert "flaky-secret-token" not in caplog.text

    recovered = asyncio.run(supabase_auth.verify_jwt_token("Bearer flaky-secret-token"))
    assert recovered.id == "recovered-user"
    assert attempts == 2


def test_bearer_token_cache_is_bounded_with_lru_eviction(monkeypatch):
    supabase_auth.clear_verified_token_cache()
    assert supabase_auth.MAX_VERIFIED_TOKEN_CACHE_SIZE == 256
    assert supabase_auth.VERIFIED_TOKEN_TTL_SECONDS == 30.0

    client, calls = _make_supabase_client(user_id="lru-user")
    monkeypatch.setattr(supabase_auth, "supabase", client)

    async def fill_cache() -> None:
        for index in range(supabase_auth.MAX_VERIFIED_TOKEN_CACHE_SIZE):
            await supabase_auth.verify_jwt_token(f"Bearer token-{index}")
        # Touch token-0 so it becomes most recently used; token-1 becomes LRU.
        await supabase_auth.verify_jwt_token("Bearer token-0")
        # Inserting one more token must evict token-1 while keeping token-0 cached.
        await supabase_auth.verify_jwt_token("Bearer token-overflow")

    asyncio.run(fill_cache())
    assert len(supabase_auth._verified_token_cache) == supabase_auth.MAX_VERIFIED_TOKEN_CACHE_SIZE
    assert len(calls) == supabase_auth.MAX_VERIFIED_TOKEN_CACHE_SIZE + 1

    # token-0 is still cached (no new call), token-1 was evicted (triggers new call).
    asyncio.run(supabase_auth.verify_jwt_token("Bearer token-0"))
    assert len(calls) == supabase_auth.MAX_VERIFIED_TOKEN_CACHE_SIZE + 1
    asyncio.run(supabase_auth.verify_jwt_token("Bearer token-1"))
    assert len(calls) == supabase_auth.MAX_VERIFIED_TOKEN_CACHE_SIZE + 2


# ---------------------------------------------------------------------------
# 2. Analyst Disposition Recording Transition Machine
# ---------------------------------------------------------------------------


def test_plan_disposition_recording_validates_all_transition_rules():
    from src.storage.report_service import DispositionTransitionPlan, plan_disposition_recording

    # Unreviewed cannot be recorded directly.
    with pytest.raises(ValueError, match="Unreviewed"):
        plan_disposition_recording(
            disposition=AnalystDisposition.UNREVIEWED,
            note="note",
            report_status=ReportStatus.COMPLETED,
            evaluation_status=EvaluationStatus.COMPLETED,
            quality_score=4.2,
            evidence_admissibility_status=EvidenceAdmissibilityStatus.PASSED,
            quality_assessment=None,
            evaluation_attempts=2,
        )

    # Needs revision requires a non-empty note.
    for empty_note in (None, "", "   "):
        with pytest.raises(
            ValueError,
            match="Needs revision requires a short note explaining what must change",
        ):
            plan_disposition_recording(
                disposition=AnalystDisposition.NEEDS_REVISION,
                note=empty_note,
                report_status=ReportStatus.COMPLETED,
                evaluation_status=EvaluationStatus.COMPLETED,
                quality_score=4.2,
                evidence_admissibility_status=EvidenceAdmissibilityStatus.PASSED,
                quality_assessment=None,
                evaluation_attempts=2,
            )

    # Note > 1000 chars rejected.
    with pytest.raises(ValueError, match="1000 characters"):
        plan_disposition_recording(
            disposition=AnalystDisposition.NEEDS_REVISION,
            note="x" * 1001,
            report_status=ReportStatus.COMPLETED,
            evaluation_status=EvaluationStatus.COMPLETED,
            quality_score=4.2,
            evidence_admissibility_status=EvidenceAdmissibilityStatus.PASSED,
            quality_assessment=None,
            evaluation_attempts=2,
        )

    # Prohibited content marker rejected.
    with pytest.raises(ContentPolicyExclusion):
        plan_disposition_recording(
            disposition=AnalystDisposition.NEEDS_REVISION,
            note="[Virtual Event] Register now",
            report_status=ReportStatus.COMPLETED,
            evaluation_status=EvaluationStatus.COMPLETED,
            quality_score=4.2,
            evidence_admissibility_status=EvidenceAdmissibilityStatus.PASSED,
            quality_assessment=None,
            evaluation_attempts=2,
        )

    # Report must complete evaluation before recording any analyst disposition.
    with pytest.raises(
        ValueError,
        match="Report must complete evaluation before recording an analyst disposition",
    ):
        plan_disposition_recording(
            disposition=AnalystDisposition.REJECTED,
            note="Incomplete",
            report_status=ReportStatus.COMPLETED,
            evaluation_status=EvaluationStatus.PENDING,
            quality_score=None,
            evidence_admissibility_status=EvidenceAdmissibilityStatus.PASSED,
            quality_assessment=None,
            evaluation_attempts=1,
        )

    # Accepted requires passing evidence admissibility.
    with pytest.raises(ValueError, match="passed evidence admissibility"):
        plan_disposition_recording(
            disposition=AnalystDisposition.ACCEPTED,
            note="Looks okay",
            report_status=ReportStatus.COMPLETED,
            evaluation_status=EvaluationStatus.COMPLETED,
            quality_score=4.4,
            evidence_admissibility_status=EvidenceAdmissibilityStatus.BLOCKED,
            quality_assessment=None,
            evaluation_attempts=1,
        )

    # Accepted with conflicts requires a note.
    with pytest.raises(ValueError, match="recorded conflicts requires an analyst note"):
        plan_disposition_recording(
            disposition=AnalystDisposition.ACCEPTED,
            note="   ",
            report_status=ReportStatus.COMPLETED,
            evaluation_status=EvaluationStatus.COMPLETED,
            quality_score=4.4,
            evidence_admissibility_status=EvidenceAdmissibilityStatus.PASSED,
            quality_assessment={"consistency": {"inconsistencies": ["Mismatch"]}},
            evaluation_attempts=2,
        )

    # Valid transition normalizes note and clamps negative/None vintage to >= 0.
    plan = plan_disposition_recording(
        disposition="needs_revision",
        note="  Fix IOC formatting.  ",
        report_status="completed",
        evaluation_status="completed",
        quality_score=4.0,
        evidence_admissibility_status="unassessed",
        quality_assessment=None,
        evaluation_attempts=-3,
    )
    assert isinstance(plan, DispositionTransitionPlan)
    assert plan.disposition is AnalystDisposition.NEEDS_REVISION
    assert plan.note == "Fix IOC formatting."
    assert plan.evaluation_status is EvaluationStatus.COMPLETED
    assert plan.evaluation_attempt == 0


def test_append_report_disposition_rejects_empty_needs_revision_note_before_db():
    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(
        Any,
        SimpleNamespace(
            get_session=lambda: (_ for _ in ()).throw(
                AssertionError("DB session must not open for invalid disposition input")
            )
        ),
    )

    with pytest.raises(
        ValueError,
        match="Needs revision requires a short note explaining what must change",
    ):
        service.append_report_disposition(
            "report-1",
            disposition=AnalystDisposition.NEEDS_REVISION,
            note="   ",
            reviewer_user_id="analyst-user",
            owner_user_id="analyst-user",
        )


# ---------------------------------------------------------------------------
# 3. Evaluation Retry Gate State Machine & Single-Transaction Consolidation
# ---------------------------------------------------------------------------


def test_prepare_evaluation_retry_state_machine_and_single_transaction():
    from src.storage.report_service import EvaluationRetryOutcome

    assert EvaluationRetryOutcome.NOT_FOUND == "not_found"
    assert EvaluationRetryOutcome.NOT_COMPLETED == "not_completed"
    assert EvaluationRetryOutcome.ALREADY_COMPLETED == "already_completed"
    assert EvaluationRetryOutcome.ALREADY_RUNNING == "already_running"
    assert EvaluationRetryOutcome.ADMITTED_RUNTIME == "admitted_runtime"
    assert EvaluationRetryOutcome.ADMITTED_BACKGROUND == "admitted_background"

    t0 = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)

    def make_service(report: Report | None, *, has_dispatch: bool) -> tuple[Any, dict[str, int]]:
        stats = {"sessions": 0, "commits": 0, "locks": 0}

        class FakeQuery:
            def __init__(self, model: Any):
                self.model = model

            def filter(self, *_args: Any):
                return self

            def with_for_update(self):
                stats["locks"] += 1
                return self

            def order_by(self, *_args: Any):
                return self

            def first(self):
                if self.model is Report:
                    return report
                return None

            def all(self):
                return []

        class FakeSession:
            def query(self, model: Any):
                return FakeQuery(model)

            def scalar(self, statement: Any):
                compiled = str(statement.compile(dialect=postgresql.dialect()))
                if "clock_timestamp()" in compiled:
                    return t0
                if ReportRuntimeDispatch.__tablename__ in compiled:
                    return report.id if (report is not None and has_dispatch) else None
                return None

            def commit(self):
                stats["commits"] += 1

        class FakeDB:
            @contextmanager
            def get_session(self):
                stats["sessions"] += 1
                yield FakeSession()

        service = ReportStorageService.__new__(ReportStorageService)
        service.db_manager = cast(Any, FakeDB())
        return service, stats

    # Missing report -> NOT_FOUND, no commit.
    svc_missing, stats_missing = make_service(None, has_dispatch=False)
    res_missing = svc_missing.prepare_evaluation_retry(
        "missing-id", access_scope="owner", lease_id=None
    )
    assert res_missing.outcome is EvaluationRetryOutcome.NOT_FOUND
    assert stats_missing == {"sessions": 1, "commits": 0, "locks": 1}

    # Generating report -> NOT_COMPLETED, no commit.
    generating_report = Report(
        id=uuid.uuid4(),
        tool_name="Havoc",
        user_id="owner",
        status=ReportStatus.GENERATING.value,
        generation_stage="researching",
    )
    svc_gen, stats_gen = make_service(generating_report, has_dispatch=False)
    res_gen = svc_gen.prepare_evaluation_retry(
        str(generating_report.id), access_scope="owner", lease_id=None
    )
    assert res_gen.outcome is EvaluationRetryOutcome.NOT_COMPLETED
    assert stats_gen == {"sessions": 1, "commits": 0, "locks": 1}

    # Completed evaluation with allow_completed=False -> ALREADY_COMPLETED.
    done_report = Report(
        id=uuid.uuid4(),
        tool_name="Havoc",
        user_id="owner",
        status=ReportStatus.COMPLETED.value,
        evaluation_status=EvaluationStatus.COMPLETED.value,
        quality_score=4.2,
        evaluation_attempts=1,
    )
    svc_done, stats_done = make_service(done_report, has_dispatch=False)
    res_done = svc_done.prepare_evaluation_retry(
        str(done_report.id), access_scope="owner", lease_id=None, allow_completed=False
    )
    assert res_done.outcome is EvaluationRetryOutcome.ALREADY_COMPLETED
    assert stats_done == {"sessions": 1, "commits": 0, "locks": 1}

    # Active lease conflict -> ALREADY_RUNNING.
    running_report = Report(
        id=uuid.uuid4(),
        tool_name="Havoc",
        user_id="owner",
        status=ReportStatus.COMPLETED.value,
        evaluation_status=EvaluationStatus.PENDING.value,
        evaluation_lease_id=uuid.uuid4(),
        evaluation_lease_expires_at=t0 + timedelta(seconds=60),
        evaluation_attempts=1,
    )
    svc_running, stats_running = make_service(running_report, has_dispatch=True)
    res_running = svc_running.prepare_evaluation_retry(
        str(running_report.id), access_scope="owner", lease_id=None
    )
    assert res_running.outcome is EvaluationRetryOutcome.ALREADY_RUNNING
    assert stats_running == {"sessions": 1, "commits": 0, "locks": 1}

    # Runtime-managed report -> ADMITTED_RUNTIME in ONE session + commit.
    runtime_report = Report(
        id=uuid.uuid4(),
        tool_name="Havoc",
        user_id="owner",
        status=ReportStatus.COMPLETED.value,
        evaluation_status=EvaluationStatus.FAILED.value,
        evaluation_attempts=1,
    )
    svc_rt, stats_rt = make_service(runtime_report, has_dispatch=True)
    res_rt = svc_rt.prepare_evaluation_retry(
        str(runtime_report.id), access_scope=ReportAccessScope.ALL, lease_id=None
    )
    assert res_rt.outcome is EvaluationRetryOutcome.ADMITTED_RUNTIME
    assert runtime_report.evaluation_status == EvaluationStatus.PENDING.value
    assert runtime_report.evaluation_attempts == 2
    assert stats_rt == {"sessions": 1, "commits": 1, "locks": 1}

    # Background report -> ADMITTED_BACKGROUND in ONE session + commit.
    bg_report = Report(
        id=uuid.uuid4(),
        tool_name="Havoc",
        user_id="owner",
        status=ReportStatus.COMPLETED.value,
        evaluation_status=EvaluationStatus.FAILED.value,
        evaluation_attempts=2,
    )
    svc_bg, stats_bg = make_service(bg_report, has_dispatch=False)
    res_bg = svc_bg.prepare_evaluation_retry(str(bg_report.id), access_scope="owner", lease_id=None)
    assert res_bg.outcome is EvaluationRetryOutcome.ADMITTED_BACKGROUND
    assert bg_report.evaluation_status == EvaluationStatus.PENDING.value
    assert bg_report.evaluation_attempts == 3
    assert stats_bg == {"sessions": 1, "commits": 1, "locks": 1}


def test_retry_report_evaluation_uses_transactional_gate_and_respects_monkeypatch_fallback(
    monkeypatch,
):
    from src.storage.report_service import EvaluationRetryOutcome, EvaluationRetryResult

    monkeypatch.setattr(api_main, "require_execution_admission", lambda: "legacy")

    # 1. Unpatched ReportStorageService uses prepare_evaluation_retry without calling 3 methods.
    service = ReportStorageService.__new__(ReportStorageService)
    prepared_calls: list[tuple[str, Any]] = []

    def fake_prepare(self, report_id: str, *, access_scope: Any, lease_id: Any = None, **_kw: Any):
        prepared_calls.append((report_id, access_scope))
        return EvaluationRetryResult(
            outcome=EvaluationRetryOutcome.ADMITTED_BACKGROUND,
            owner_id="analyst-user",
            evaluation_attempt=2,
            lease_id=lease_id,
        )

    monkeypatch.setattr(
        ReportStorageService, "prepare_evaluation_retry", fake_prepare, raising=False
    )
    monkeypatch.setattr(
        ReportStorageService,
        "get_report",
        lambda self, *a, **kw: (_ for _ in ()).throw(
            AssertionError("get_report must not run on transactional path")
        ),
    )
    monkeypatch.setattr(api_main, "report_service", service)

    bg = BackgroundTasks()
    resp = asyncio.run(api_main.retry_report_evaluation("report-42", bg, ANALYST))
    assert resp["evaluation_status"] == "pending"
    assert prepared_calls == [("report-42", "analyst-user")]
    assert len(bg.tasks) == 1

    # 2. Monkeypatching get_report on the instance falls back cleanly to the 3-method path.
    service_patched = ReportStorageService.__new__(ReportStorageService)
    monkeypatch.setattr(
        ReportStorageService,
        "prepare_evaluation_retry",
        lambda self, *a, **kw: (_ for _ in ()).throw(
            AssertionError("prepare_evaluation_retry must not run when instance is monkeypatched")
        ),
        raising=False,
    )
    fallback_calls: list[str] = []
    service_patched.get_report = lambda rid, **_: (  # type: ignore[method-assign]
        fallback_calls.append("get_report")
        or {"id": rid, "user_id": "analyst-user", "tool_name": "Havoc"}
    )
    service_patched.has_runtime_dispatch = lambda _rid: (  # type: ignore[method-assign]
        fallback_calls.append("has_runtime_dispatch") or True
    )
    service_patched.begin_report_evaluation = lambda _rid, **_kw: (  # type: ignore[method-assign]
        fallback_calls.append("begin_report_evaluation") or True
    )
    monkeypatch.setattr(api_main, "report_service", service_patched)

    bg2 = BackgroundTasks()
    resp2 = asyncio.run(api_main.retry_report_evaluation("report-42", bg2, ANALYST))
    assert resp2["evaluation_status"] == "pending"
    assert fallback_calls == ["get_report", "has_runtime_dispatch", "begin_report_evaluation"]
    assert len(bg2.tasks) == 0


# ---------------------------------------------------------------------------
# 4. SQL Roundtrip Consolidation: Search Filters & Dashboard Aggregates
# ---------------------------------------------------------------------------


def test_get_search_filter_options_uses_single_db_session_and_api_fallback(monkeypatch):
    sessions = 0
    queries_seen: list[str] = []

    class FakeQuery:
        def __init__(self, columns: tuple[Any, ...]):
            self.columns = columns

        def distinct(self):
            return self

        def join(self, *_args: Any, **_kwargs: Any):
            return self

        def filter(self, *_args: Any):
            return self

        def group_by(self, *_args: Any):
            return self

        def order_by(self, *_args: Any):
            return self

        def limit(self, *_args: Any):
            return self

        def all(self):
            first = str(self.columns[0])
            queries_seen.append(first)
            if "threat_type" in first:
                return [("rat",), ("loader",)]
            if "category" in first:
                return [("malware",)]
            return [("apt", 5), ("c2", 3)]

    class FakeSession:
        def query(self, *columns: Any):
            return FakeQuery(columns)

    class FakeDB:
        @contextmanager
        def get_session(self):
            nonlocal sessions
            sessions += 1
            yield FakeSession()

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, FakeDB())

    options = service.get_search_filter_options(user_id="analyst-user", popular_tag_limit=25)
    assert sessions == 1
    assert len(queries_seen) == 3
    assert options == {
        "threat_types": ["rat", "loader"],
        "categories": ["malware"],
        "tags": ["apt", "c2"],
    }

    # Unpatched ReportStorageService in API uses get_search_filter_options and filters promotions.
    api_service = ReportStorageService.__new__(ReportStorageService)
    batched_calls: list[tuple[str | None, int]] = []
    monkeypatch.setattr(
        ReportStorageService,
        "get_search_filter_options",
        lambda self, *, user_id=None, popular_tag_limit=50: (
            batched_calls.append((user_id, popular_tag_limit))
            or {
                "threat_types": ["rat", "[Virtual Event]"],
                "categories": ["malware"],
                "tags": ["apt", "[**Virtual** Event]"],
            }
        ),
        raising=False,
    )
    monkeypatch.setattr(
        ReportStorageService,
        "get_unique_threat_types",
        lambda self, **_: (_ for _ in ()).throw(AssertionError("should use batched filters")),
    )
    monkeypatch.setattr(api_main, "report_service", api_service)

    api_result = asyncio.run(api_main.get_search_filters(ANALYST))
    assert batched_calls == [(ANALYST.id, 50)]
    assert api_result["threat_types"] == ["rat"]
    assert api_result["categories"] == ["malware"]
    assert api_result["tags"] == ["apt"]


def test_get_dashboard_aggregates_merges_counts_and_shares_single_session(monkeypatch):
    sessions = 0
    executed_sql: list[str] = []
    week_start = datetime(2026, 11, 28, tzinfo=timezone.utc)

    class FakeQuery:
        def __init__(self, columns: tuple[Any, ...]):
            self.columns = columns

        def group_by(self, *_args: Any):
            return self

        def filter(self, *_args: Any):
            return self

        def order_by(self, *_args: Any):
            return self

        def all(self):
            return [("remote_access_trojan", 5), ("malware", 3)]

    class FakeSession:
        def execute(self, statement: Any):
            compiled = str(statement.compile(dialect=postgresql.dialect()))
            executed_sql.append(compiled)
            row = {
                "win_total_reports": 12,
                "win_runs_this_week": 5,
                "win_completed_reports_this_week": 4,
                "win_failed_reports_this_week": 1,
                "win_unresolved_reports": 3,
                "rev_scored_reports": 8,
                "rev_reconciled_attention": 2,
                "rev_unreconciled_count": 0,
                "rev_gate_passed_reports": 4,
                "rev_gate_needs_enhancement_reports": 1,
                "rev_gate_failed_reports": 1,
                "rev_legacy_likert_reports": 6,
                "qual_average": 4.2,
                "qual_b0": 0,
                "qual_b1": 0,
                "qual_b2": 1,
                "qual_b3": 2,
                "qual_b4": 5,
                "qual_total": 8,
            }
            # The row holds exactly the columns the statement selects.
            assert [column.name for column in statement.selected_columns] == list(row)
            return SimpleNamespace(mappings=lambda: SimpleNamespace(one=lambda: row))

        def query(self, *columns: Any):
            return FakeQuery(columns)

    class FakeDB:
        @contextmanager
        def get_session(self):
            nonlocal sessions
            sessions += 1
            yield FakeSession()

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, FakeDB())

    aggregates = service.get_dashboard_aggregates(
        user_id="analyst-user",
        windows={
            "total_reports": {},
            "runs_this_week": {"created_after": week_start},
            "completed_reports_this_week": {
                "created_after": week_start,
                "statuses": [ReportStatus.COMPLETED],
            },
            "failed_reports_this_week": {
                "created_after": week_start,
                "statuses": [ReportStatus.FAILED],
            },
            "unresolved_reports": {"requires_action": True},
        },
    )

    assert sessions == 1
    # One merged query returns the window counts, review counts, and quality buckets.
    assert len(executed_sql) == 1
    assert "FILTER (WHERE" in executed_sql[0]
    assert "reports.reader_state_version IS DISTINCT FROM" in executed_sql[0]
    assert "reports.quality_assessment ->>" in executed_sql[0]
    assert "width_bucket(" in executed_sql[0]

    assert aggregates["window_counts"] == {
        "total_reports": 12,
        "runs_this_week": 5,
        "completed_reports_this_week": 4,
        "failed_reports_this_week": 1,
        "unresolved_reports": 3,
    }
    assert aggregates["review_counts"] == {
        "scored_reports": 8,
        "needs_attention_reports": 2,
        "evaluated_v2_reports": 6,
        "gate_passed_reports": 4,
        "gate_needs_enhancement_reports": 1,
        "gate_failed_reports": 1,
        "legacy_likert_reports": 6,
        "rubric_pass_rate": pytest.approx(4 / 6),
    }
    assert aggregates["threat_type_stats"] == {"remote_access_trojan": 5, "malware": 3}
    assert aggregates["quality_score_distribution"] == {
        "average": 4.2,
        "distribution": {
            "0.0-1.0": 0,
            "1.0-2.0": 0,
            "2.0-3.0": 1,
            "3.0-4.0": 2,
            "4.0-5.0": 5,
        },
        "total_scored": 8,
    }

    # API route uses get_dashboard_aggregates on unpatched ReportStorageService.
    api_service = ReportStorageService.__new__(ReportStorageService)
    agg_calls: list[str | None] = []
    monkeypatch.setattr(
        ReportStorageService,
        "get_dashboard_aggregates",
        lambda self, *, user_id=None, windows=None: (
            agg_calls.append(user_id)
            or {
                "window_counts": {name: 0 for name in (windows or {})},
                "review_counts": {
                    "scored_reports": 0,
                    "needs_attention_reports": 0,
                    "evaluated_v2_reports": 0,
                    "gate_passed_reports": 0,
                    "gate_needs_enhancement_reports": 0,
                    "gate_failed_reports": 0,
                    "legacy_likert_reports": 0,
                    "rubric_pass_rate": None,
                },
                "threat_type_stats": {"malware": 2, "[Virtual Event]": 9},
                "quality_score_distribution": {
                    "average": None,
                    "distribution": {},
                    "total_scored": 0,
                },
            }
        ),
        raising=False,
    )
    monkeypatch.setattr(
        ReportStorageService,
        "count_report_windows",
        lambda self, **_: (_ for _ in ()).throw(AssertionError("should use dashboard aggregates")),
    )
    api_service.list_reports = lambda **_: []  # type: ignore[method-assign]
    monkeypatch.setattr(api_main, "report_service", api_service)

    dashboard = asyncio.run(api_main.get_dashboard_analytics(ANALYST))
    assert agg_calls == [ANALYST.id]
    assert dashboard["threat_distribution"] == {"malware": 2}


# ---------------------------------------------------------------------------
# 5. Profile Projection Deduplication & Generator Resource Cleanup
# ---------------------------------------------------------------------------


def test_run_report_evaluation_deduplicates_canonicalization_and_isolates_mutation(monkeypatch):
    profile = {
        "coreMetadata": {"name": "Example", "category": "Backdoor"},
        "webSearchSources": {
            "primarySources": [
                {
                    "title": "Primary report",
                    "url": "https://example.com/report",
                    "accessDate": "2026-08-14",
                    "relevanceScore": "High",
                    "contentType": "Report",
                    "keyFindings": "Observed behavior.",
                }
            ]
        },
    }
    monkeypatch.setattr(
        api_main.report_service, "claim_report_evaluation", lambda *_a, **_kw: "lease-1"
    )
    monkeypatch.setattr(
        api_main.report_service,
        "get_report",
        lambda report_id, **_kw: {
            "id": report_id,
            "user_id": "analyst-user",
            "threat_data": profile,
        },
    )

    canonical_calls = 0
    orig_canonicalize = api_main.canonicalize_profile_sources

    def spy_canonicalize(raw: dict[str, Any]):
        nonlocal canonical_calls
        canonical_calls += 1
        return orig_canonicalize(raw)

    monkeypatch.setattr(api_main, "canonicalize_profile_sources", spy_canonicalize)
    monkeypatch.setattr(
        api_main,
        "evaluate_saved_report",
        lambda saved: SimpleNamespace(
            succeeded=True,
            profile=saved,
            quality_assessment={"overall_score": 4.25},
            evaluation_route={"used_fallback": False},
        ),
    )
    completed: dict[str, Any] = {}
    monkeypatch.setattr(
        api_main.report_service,
        "complete_report_evaluation",
        lambda report_id, **kwargs: completed.update(report_id=report_id, **kwargs) or True,
    )
    monkeypatch.setattr(
        api_main.report_service,
        "fail_report_evaluation",
        lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("should not fail")),
    )

    api_main.run_report_evaluation("report-dedup", "analyst-user")
    assert canonical_calls == 1
    assert completed["quality_assessment"]["overall_score"] == 4.25

    # If evaluator mutates the sources in place, isolation catches the tampering and fails safely.
    failed: dict[str, Any] = {}
    monkeypatch.setattr(
        api_main,
        "evaluate_saved_report",
        lambda saved: (
            saved["webSearchSources"]["primarySources"].append(
                {"title": "Injected", "url": "https://evil.example/injected"}
            )
            or SimpleNamespace(
                succeeded=True,
                profile=saved,
                quality_assessment={"overall_score": 4.5},
                evaluation_route={"used_fallback": False},
            )
        ),
    )
    monkeypatch.setattr(
        api_main.report_service,
        "fail_report_evaluation",
        lambda report_id, **kwargs: failed.update(report_id=report_id, **kwargs) or True,
    )

    api_main.run_report_evaluation("report-tampered", "analyst-user")
    assert failed["report_id"] == "report-tampered"
    assert failed["error_code"] == "evaluator_unavailable"


@pytest.mark.parametrize("should_fail", [False, True])
def test_generate_report_artifact_closes_generator_on_exit(monkeypatch, should_fail):
    closed = []

    class ClosingGenerator:
        enable_quality_control = True

        def get_threat_intelligence(self, tool_name: str, progress_callback=None):
            if should_fail:
                return {"error": "synthetic failure"}
            return {
                "coreMetadata": {"name": tool_name, "category": "Backdoor"},
                "toolOverview": {"description": "Clean summary."},
                "webSearchSources": {
                    "primarySources": [
                        {
                            "title": "Primary",
                            "url": "https://example.com/report",
                            "accessDate": "2026-08-14",
                            "relevanceScore": "High",
                            "contentType": "Report",
                            "keyFindings": "Observed behavior.",
                        }
                    ]
                },
            }

        def close(self) -> None:
            closed.append(True)

    monkeypatch.setattr(api_main, "ThreatProfileGenerator", ClosingGenerator)
    monkeypatch.setattr(api_main.report_service, "finalize_report", lambda *_a, **_kw: "report-1")
    monkeypatch.setattr(
        api_main.report_service, "categorize_tool", lambda *_a, **_kw: ("malware", "backdoor")
    )

    if should_fail:
        with pytest.raises(api_main.ReportGenerationExecutionError):
            api_main.generate_report_artifact("report-1", "Havoc", "analyst-user")
    else:
        api_main.generate_report_artifact("report-1", "Havoc", "analyst-user")

    assert closed == [True]


def test_bearer_token_verification_outcomes_shielded_cancellation_and_optional_user(monkeypatch):
    supabase_auth.clear_verified_token_cache()
    entered = threading.Event()
    release = threading.Event()
    calls = 0

    def slow_get_user(_token: str) -> Any:
        nonlocal calls
        calls += 1
        entered.set()
        release.wait(timeout=2.0)
        return SimpleNamespace(
            user=SimpleNamespace(
                id="shield-user",
                email="shield@example.com",
                app_metadata={"role": "analyst"},
            )
        )

    monkeypatch.setattr(
        supabase_auth,
        "supabase",
        SimpleNamespace(auth=SimpleNamespace(get_user=slow_get_user)),
    )

    async def scenario() -> tuple[Any, Any]:
        leader = asyncio.create_task(
            supabase_auth.verify_jwt_token_with_outcome("Bearer shield-tok")
        )
        while not entered.is_set():
            await asyncio.sleep(0.002)
        follower_cancelled = asyncio.create_task(
            supabase_auth.verify_jwt_token_with_outcome("Bearer shield-tok")
        )
        follower_kept = asyncio.create_task(
            supabase_auth.verify_jwt_token_with_outcome("Bearer shield-tok")
        )
        await asyncio.sleep(0.01)
        follower_cancelled.cancel()
        with pytest.raises(asyncio.CancelledError):
            await follower_cancelled
        release.set()
        return await leader, await follower_kept

    (leader_user, leader_outcome), (kept_user, kept_outcome) = asyncio.run(scenario())
    assert calls == 1
    assert leader_user.id == "shield-user"
    assert leader_outcome is supabase_auth.TokenVerificationOutcome.VERIFIED_REMOTE
    assert kept_user.id == "shield-user"
    assert kept_outcome is supabase_auth.TokenVerificationOutcome.CACHE_HIT

    # Optional user returns None on bad header and cached user on valid header.
    assert asyncio.run(supabase_auth.get_optional_user(None)) is None
    assert asyncio.run(supabase_auth.get_optional_user("Bearer ")) is None
    opt_user = asyncio.run(supabase_auth.get_optional_user("Bearer shield-tok"))
    assert opt_user is not None and opt_user.id == "shield-user"
    assert calls == 1


def test_bearer_token_cache_thread_safe_under_parallel_loops(monkeypatch):
    supabase_auth.clear_verified_token_cache()
    client, _calls = _make_supabase_client(user_id="threaded-user")
    monkeypatch.setattr(supabase_auth, "supabase", client)

    errors: list[BaseException] = []

    def worker(worker_idx: int) -> None:
        try:

            async def run_many() -> None:
                for i in range(90):
                    user = await supabase_auth.verify_jwt_token(
                        f"Bearer thread-{worker_idx}-tok-{i}"
                    )
                    assert user.id == "threaded-user"

            asyncio.run(run_many())
        except BaseException as exc:  # pragma: no cover - asserted empty below
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(idx,)) for idx in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10.0)

    assert errors == []
    assert len(supabase_auth._verified_token_cache) <= supabase_auth.MAX_VERIFIED_TOKEN_CACHE_SIZE


def test_prepare_evaluation_retry_legacy_mode_guard_and_explicit_lease_id():
    from src.storage.report_service import EvaluationRetryOutcome

    t0 = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    report = Report(
        id=uuid.uuid4(),
        tool_name="Havoc",
        user_id="owner",
        status=ReportStatus.COMPLETED.value,
        evaluation_status=EvaluationStatus.FAILED.value,
        evaluation_attempts=1,
    )
    commits = 0

    class FakeQuery:
        def __init__(self, model: Any):
            self.model = model

        def filter(self, *_args: Any):
            return self

        def with_for_update(self):
            return self

        def order_by(self, *_args: Any):
            return self

        def first(self):
            return report if self.model is Report else None

        def all(self):
            return []

    class FakeSession:
        def query(self, model: Any):
            return FakeQuery(model)

        def scalar(self, statement: Any):
            compiled = str(statement.compile(dialect=postgresql.dialect()))
            if "clock_timestamp()" in compiled:
                return t0
            return None

        def commit(self):
            nonlocal commits
            commits += 1

    class FakeDB:
        @contextmanager
        def get_session(self):
            yield FakeSession()

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, FakeDB())

    # Runtime-only mode rejects a background-only report without mutating or committing.
    rejected = service.prepare_evaluation_retry(
        str(report.id), access_scope="owner", execution_mode="runtime"
    )
    assert rejected.requires_legacy_mode is True
    assert commits == 0
    assert report.evaluation_status == EvaluationStatus.FAILED.value

    # Explicit lease_id acquires the lease atomically in the same transaction.
    explicit_lease = str(uuid.uuid4())
    admitted = service.prepare_evaluation_retry(
        str(report.id),
        access_scope="owner",
        lease_id=explicit_lease,
        execution_mode="legacy",
    )
    assert admitted.outcome is EvaluationRetryOutcome.ADMITTED_BACKGROUND
    assert admitted.lease_id == explicit_lease
    assert str(report.evaluation_lease_id) == explicit_lease
    assert report.evaluation_lease_expires_at is not None
    assert commits == 1


def test_generate_report_artifact_closes_underlying_client_when_generator_lacks_close(monkeypatch):
    client_closed = []

    class ClientOnlyGenerator:
        enable_quality_control = True

        def __init__(self) -> None:
            self.client = SimpleNamespace(close=lambda: client_closed.append(True))

        def get_threat_intelligence(self, tool_name: str, progress_callback=None):
            return {"error": f"failed for {tool_name}"}

    monkeypatch.setattr(api_main, "ThreatProfileGenerator", ClientOnlyGenerator)
    with pytest.raises(api_main.ReportGenerationExecutionError):
        api_main.generate_report_artifact("report-2", "Havoc", "analyst-user")

    assert client_closed == [True]
