"""Offline TDD contract tests for account-scoped keyed report idempotency."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import threading
from typing import Any, cast
import uuid

from httpx import ASGITransport, AsyncClient
import pytest

from src.api import main as api_main
from src.auth.supabase_auth import AuthenticatedUser, verify_jwt_token
from src.core.report_content_policy import public_report_content, reader_safe_threat_data
from src.domain.report_idempotency import (
    IdempotencyConflictError,
    compute_create_request_fingerprint,
    derive_idempotent_report_id,
    normalize_idempotency_key,
)
from src.storage.report_service import ReportStorageService
from tests.offline_report_store import OfflineAdmissionDB, build_offline_report_service


class _WrappedReportService:
    """Thin decorator/wrapper around ReportStorageService to verify no type() inspection."""

    def __init__(self, inner: ReportStorageService) -> None:
        self._inner = inner
        self.reserve_calls = 0
        self.create_calls = 0

    def create_pending_report(self, *args, **kwargs):
        self.create_calls += 1
        return self._inner.create_pending_report(*args, **kwargs)

    def reserve_pending_report(self, *args, **kwargs):
        self.reserve_calls += 1
        return self._inner.reserve_pending_report(*args, **kwargs)

    def lookup_idempotent_report(self, *args, **kwargs):
        return self._inner.lookup_idempotent_report(*args, **kwargs)


def test_idempotency_key_validation_and_account_scoped_derivation():
    assert normalize_idempotency_key(None) is None
    assert normalize_idempotency_key("   ") is None
    key = normalize_idempotency_key("  sub_2026-12-18-abcdef123456  ")
    assert key == "sub_2026-12-18-abcdef123456"

    for bad in ("short", "bad key with spaces", "bad/slash/key/123456", "x" * 129):
        with pytest.raises(ValueError):
            normalize_idempotency_key(bad)

    id_a = derive_idempotent_report_id("user-a", key)
    id_b = derive_idempotent_report_id("user-b", key)
    assert id_a != id_b
    assert str(uuid.UUID(id_a)) == id_a
    assert derive_idempotent_report_id("user-a", key) == id_a

    fp1 = compute_create_request_fingerprint(
        tool_name="  Fictional ERP  ",
        analysis_type="comprehensive",
        seed_context=None,
    )
    fp2 = compute_create_request_fingerprint(
        tool_name="Fictional ERP",
        analysis_type="comprehensive",
        seed_context=[],
    )
    fp3 = compute_create_request_fingerprint(
        tool_name="Other Target",
        analysis_type="comprehensive",
        seed_context=None,
    )
    assert fp1 == fp2
    assert fp1 != fp3


def test_concurrent_keyed_reservations_create_one_report_one_dispatch_and_one_quota_charge():
    db = OfflineAdmissionDB()
    service = build_offline_report_service(db)
    key = "submit-concurrent-000000000001"
    fp = compute_create_request_fingerprint(
        tool_name="Fictional ERP",
        analysis_type="comprehensive",
        seed_context=None,
    )
    barrier = threading.Barrier(6)

    def attempt(_index: int):
        barrier.wait(timeout=5)
        return service.reserve_pending_report(
            str(uuid.uuid4()),
            "Fictional ERP",
            user_id="user-a",
            runtime_dispatch=True,
            idempotency_key=key,
            request_fingerprint=fp,
        )

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(attempt, range(6)))

    report_ids = {res.report_id for res in results}
    assert len(report_ids) == 1
    assert sum(1 for res in results if res.created) == 1
    assert sum(1 for res in results if not res.created) == 5
    assert len(db.reports) == 1
    assert len(db.dispatches) == 1
    assert len(cast(Any, db.admissions["user-a"]).request_times) == 1

    # Different user with identical key gets an independent report row.
    other = service.reserve_pending_report(
        str(uuid.uuid4()),
        "Fictional ERP",
        user_id="user-b",
        runtime_dispatch=True,
        idempotency_key=key,
        request_fingerprint=fp,
    )
    assert other.created is True
    assert other.report_id not in report_ids
    assert len(db.reports) == 2


def test_keyed_replay_rejects_payload_mismatch_and_survives_finalize_and_evaluation(
    threat_profile_data,
):
    db = OfflineAdmissionDB()
    service = build_offline_report_service(db)
    key = "submit-replay-lifecycle-000001"
    fp = compute_create_request_fingerprint(
        tool_name="Fictional ERP",
        analysis_type="comprehensive",
        seed_context=None,
    )
    other_fp = compute_create_request_fingerprint(
        tool_name="Cobalt Strike",
        analysis_type="comprehensive",
        seed_context=None,
    )

    first = service.reserve_pending_report(
        str(uuid.uuid4()),
        "Fictional ERP",
        user_id="user-a",
        idempotency_key=key,
        request_fingerprint=fp,
    )
    assert first.created is True

    with pytest.raises(IdempotencyConflictError):
        service.reserve_pending_report(
            str(uuid.uuid4()),
            "Cobalt Strike",
            user_id="user-a",
            idempotency_key=key,
            request_fingerprint=other_fp,
        )

    stored: Any = db.reports[first.report_id]
    assert stored.threat_data.get("_idempotency", {}).get("fingerprint") == fp

    preserved = ReportStorageService._preserve_internal_threat_data(
        stored.threat_data, dict(threat_profile_data)
    )
    assert preserved is not None
    assert preserved.get("_idempotency", {}).get("fingerprint") == fp
    stored.threat_data = preserved
    stored.status = "completed"

    public_td = reader_safe_threat_data({"threat_data": stored.threat_data})
    assert public_td is not None
    assert "_idempotency" not in public_td
    public_doc = public_report_content(stored.to_dict())
    assert "_idempotency" not in (public_doc.get("threat_data") or {})

    replayed = service.reserve_pending_report(
        str(uuid.uuid4()),
        "Fictional ERP",
        user_id="user-a",
        idempotency_key=key,
        request_fingerprint=fp,
    )
    assert replayed.created is False
    assert replayed.report_id == first.report_id
    assert replayed.status == "completed"

    with pytest.raises(IdempotencyConflictError):
        service.reserve_pending_report(
            str(uuid.uuid4()),
            "Cobalt Strike",
            user_id="user-a",
            idempotency_key=key,
            request_fingerprint=other_fp,
        )


def test_wrapped_service_routes_keyed_to_reserve_and_unkeyed_to_create_without_type_checks(
    monkeypatch,
):
    db = OfflineAdmissionDB()
    wrapped = _WrappedReportService(build_offline_report_service(db))
    scheduled_jobs: list[tuple[str, str, str]] = []
    current_user = AuthenticatedUser("user-a", "a@example.com")

    monkeypatch.setattr(api_main, "report_service", wrapped)
    monkeypatch.setattr(api_main, "require_execution_admission", lambda: "legacy")
    monkeypatch.setattr(
        api_main,
        "run_report_generation",
        lambda rid, tool, uid: scheduled_jobs.append((rid, tool, uid)),
    )
    api_main.app.dependency_overrides[verify_jwt_token] = lambda: current_user

    async def exercise():
        async with AsyncClient(
            transport=ASGITransport(app=api_main.app), base_url="http://test"
        ) as client:
            key = "wrapped-service-key-0000000001"

            # Dedicated keyed POST route must call reserve_pending_report even on a wrapped service
            first = await client.post(
                f"/api/reports/idempotency/{key}",
                json={"tool_name": "Fictional ERP", "analysis_type": "comprehensive"},
            )
            assert first.status_code == 200
            assert first.headers.get("x-idempotency-supported") == "1"
            assert first.headers.get("idempotency-replayed") == "false"
            assert wrapped.reserve_calls == 1
            assert wrapped.create_calls == 0
            assert len(scheduled_jobs) == 1

            # Replay on dedicated keyed POST route returns same ID & replay=true, 0 extra jobs
            replay = await client.post(
                f"/api/reports/idempotency/{key}",
                json={"tool_name": "Fictional ERP", "analysis_type": "comprehensive"},
            )
            assert replay.status_code == 200
            assert replay.headers.get("idempotency-replayed") == "true"
            assert replay.json()["report_id"] == first.json()["report_id"]
            assert wrapped.reserve_calls == 2
            assert len(scheduled_jobs) == 1

            # Payload mismatch on dedicated keyed POST route returns 409
            conflict = await client.post(
                f"/api/reports/idempotency/{key}",
                json={"tool_name": "Different Target", "analysis_type": "comprehensive"},
            )
            assert conflict.status_code == 409
            assert len(scheduled_jobs) == 1

            for choice, status in [
                ({"methodology": "threat_profile", "depth": "standard"}, 200),
                ({"methodology": "dfir"}, 409),
                ({"depth": "deep"}, 409),
                ({"depth": "max"}, 422),
                ({"methodology": "custom"}, 422),
            ]:
                changed = await client.post(
                    f"/api/reports/idempotency/{key}", json={"tool_name": "Fictional ERP", **choice}
                )
                assert changed.status_code == status
            assert len(scheduled_jobs) == 1

            # Invalid key on dedicated keyed POST route returns 422
            bad = await client.post(
                "/api/reports/idempotency/short",
                json={"tool_name": "Fictional ERP", "analysis_type": "comprehensive"},
            )
            assert bad.status_code == 422

            # Unkeyed POST /api/reports calls existing create_pending_report directly
            unkeyed = await client.post(
                "/api/reports",
                json={"tool_name": "Fictional ERP", "analysis_type": "comprehensive"},
            )
            assert unkeyed.status_code == 200
            assert wrapped.create_calls == 1
            assert unkeyed.json()["report_id"] != first.json()["report_id"]

    try:
        asyncio.run(exercise())
    finally:
        api_main.app.dependency_overrides.pop(verify_jwt_token, None)


def test_http_create_and_lookup_support_keyed_replay_conflict_and_unkeyed_compatibility(
    monkeypatch,
):
    db = OfflineAdmissionDB()
    service = build_offline_report_service(db)
    scheduled_jobs: list[tuple[str, str, str]] = []
    current_user = AuthenticatedUser("user-a", "a@example.com")

    monkeypatch.setattr(api_main, "report_service", service)
    monkeypatch.setattr(api_main, "require_execution_admission", lambda: "legacy")
    monkeypatch.setattr(
        api_main,
        "run_report_generation",
        lambda rid, tool, uid: scheduled_jobs.append((rid, tool, uid)),
    )
    api_main.app.dependency_overrides[verify_jwt_token] = lambda: current_user

    async def exercise():
        async with AsyncClient(
            transport=ASGITransport(app=api_main.app), base_url="http://test"
        ) as client:
            key = "submit-http-e2e-key-0000000001"

            pre = await client.get(f"/api/reports/idempotency/{key}")
            assert pre.status_code == 200
            assert pre.headers.get("cache-control") == "no-store"
            assert pre.headers.get("x-idempotency-supported") == "1"
            assert pre.json() == {
                "supported": True,
                "found": False,
                "report_id": None,
                "status": None,
            }

            bad_lookup = await client.get("/api/reports/idempotency/short")
            assert bad_lookup.status_code == 422
            bad_post = await client.post(
                "/api/reports",
                json={"tool_name": "Fictional ERP", "analysis_type": "comprehensive"},
                headers={"Idempotency-Key": "short"},
            )
            assert bad_post.status_code == 422

            # Optional header on POST /api/reports remains supported for API clients
            first = await client.post(
                "/api/reports",
                json={"tool_name": "Fictional ERP", "analysis_type": "comprehensive"},
                headers={"Idempotency-Key": key},
            )
            assert first.status_code == 200
            assert first.headers.get("x-idempotency-supported") == "1"
            assert first.headers.get("idempotency-replayed") == "false"
            first_id = first.json()["report_id"]
            assert len(scheduled_jobs) == 1

            found = await client.get(f"/api/reports/idempotency/{key}")
            assert found.status_code == 200
            assert found.json() == {
                "supported": True,
                "found": True,
                "report_id": first_id,
                "status": "generating",
            }

            replay = await client.post(
                "/api/reports",
                json={"tool_name": "Fictional ERP", "analysis_type": "comprehensive"},
                headers={"Idempotency-Key": key},
            )
            assert replay.status_code == 200
            assert replay.headers.get("idempotency-replayed") == "true"
            assert replay.json()["report_id"] == first_id
            assert len(scheduled_jobs) == 1

            conflict = await client.post(
                "/api/reports",
                json={"tool_name": "Different Target", "analysis_type": "comprehensive"},
                headers={"Idempotency-Key": key},
            )
            assert conflict.status_code == 409
            assert len(scheduled_jobs) == 1

            nonlocal current_user
            current_user = AuthenticatedUser("user-b", "b@example.com")
            other_lookup = await client.get(f"/api/reports/idempotency/{key}")
            assert other_lookup.status_code == 200
            assert other_lookup.json()["found"] is False

            unkeyed_1 = await client.post(
                "/api/reports",
                json={"tool_name": "Fictional ERP", "analysis_type": "comprehensive"},
            )
            unkeyed_2 = await client.post(
                "/api/reports",
                json={"tool_name": "Fictional ERP", "analysis_type": "comprehensive"},
            )
            assert unkeyed_1.status_code == 200
            assert unkeyed_2.status_code == 200
            assert unkeyed_1.json()["report_id"] != unkeyed_2.json()["report_id"]

    try:
        asyncio.run(exercise())
    finally:
        api_main.app.dependency_overrides.pop(verify_jwt_token, None)


def test_disposition_idempotency_key_replays_identical_payload_and_rejects_mismatch(
    monkeypatch,
):
    from contextlib import contextmanager
    from datetime import datetime, timezone
    import uuid
    import httpx
    from src.domain.report_idempotency import (
        IdempotencyConflictError,
        derive_idempotent_disposition_id,
    )
    from src.storage.models import Report, ReportDispositionEvent
    from src.storage.report_service import ReportStorageService

    rid = str(uuid.uuid4())
    key = "disp-idem-key-0123456789"
    assert derive_idempotent_disposition_id(rid, "analyst-1", key) == (
        derive_idempotent_disposition_id(rid.upper(), "analyst-1", key)
    )
    assert derive_idempotent_disposition_id(rid, "analyst-1", key) != (
        derive_idempotent_disposition_id(rid, "analyst-2", key)
    )
    # The report page works out the same ID to recognize a saved judgment. Its test checks this value.
    assert derive_idempotent_disposition_id(
        "0b9f6a1e-54c2-4b7d-9e35-7f1a2c3d4e5f", "3f0c7a52-6c1e-4a53-9a0e-0d3a4f1b2c55", key
    ) == uuid.UUID("94d33512-a8a6-5426-8b5c-9c38db7eb77d")

    stored_events: dict[uuid.UUID, ReportDispositionEvent] = {}
    report_row = Report(
        id=uuid.UUID(rid),
        tool_name="Example Tool",
        category="malware",
        threat_type="rat",
        user_id="analyst-1",
        status="completed",
        evaluation_status="completed",
        evaluation_attempts=1,
        quality_score=4.5,
        evidence_admissibility_status="passed",
        review_status="reviewable",
        search_tags=[],
    )

    class _FakeQuery:
        def __init__(self, model):
            self.model = model
            self._event_id = None

        def filter(self, *expressions):
            for expr in expressions:
                right = getattr(expr, "right", None)
                left = getattr(expr, "left", None)
                right_value = getattr(right, "value", None)
                if getattr(left, "name", None) == "id" and isinstance(right_value, uuid.UUID):
                    self._event_id = right_value
            return self

        def with_for_update(self):
            return self

        def first(self):
            if self.model is Report:
                return report_row
            if self.model is ReportDispositionEvent and self._event_id is not None:
                return stored_events.get(self._event_id)
            return None

    class _FakeSession:
        def query(self, model):
            return _FakeQuery(model)

        def add(self, obj):
            if isinstance(obj, ReportDispositionEvent):
                if obj.created_at is None:
                    obj.created_at = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)
                stored_events[obj.id] = obj

        def flush(self):
            pass

        def refresh(self, _obj):
            pass

        def commit(self):
            pass

    @contextmanager
    def fake_session():
        yield _FakeSession()

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, type("DB", (), {"get_session": staticmethod(fake_session)})())
    cast(Any, service)._quality_assessment = lambda _r: None
    cast(Any, service)._refresh_review_status = lambda _r, **_kw: None

    first_event, replayed_1 = service.append_report_disposition(
        rid,
        disposition="accepted",
        note="verified",
        reviewer_user_id="analyst-1",
        owner_user_id="analyst-1",
        idempotency_key=key,
        return_replayed=True,
    )
    second_event, replayed_2 = service.append_report_disposition(
        rid,
        disposition="accepted",
        note="verified",
        reviewer_user_id="analyst-1",
        owner_user_id="analyst-1",
        idempotency_key=key,
        return_replayed=True,
    )
    assert replayed_1 is False
    assert replayed_2 is True
    assert first_event["id"] == second_event["id"]
    assert len(stored_events) == 1

    with pytest.raises(IdempotencyConflictError):
        service.append_report_disposition(
            rid,
            disposition="rejected",
            note="changed",
            reviewer_user_id="analyst-1",
            owner_user_id="analyst-1",
            idempotency_key=key,
            return_replayed=True,
        )
    assert len(stored_events) == 1

    # A later judgment and a new evaluation leave the first key bound to the first event.
    service.append_report_disposition(
        rid,
        disposition="rejected",
        note="changed",
        reviewer_user_id="analyst-1",
        owner_user_id="analyst-1",
        idempotency_key="disp-later-key-0123456789",
    )
    monkeypatch.setattr(report_row, "evaluation_attempts", 2)
    late_event, late_replayed = service.append_report_disposition(
        rid,
        disposition="accepted",
        note="verified",
        reviewer_user_id="analyst-1",
        owner_user_id="analyst-1",
        idempotency_key=key,
        return_replayed=True,
    )
    assert late_replayed is True
    assert late_event == {**first_event, "is_current": False}
    assert len(stored_events) == 2

    # Also exercise HTTP route headers & status codes through ASGI.
    stored_events.clear()
    user = AuthenticatedUser("analyst-1", "a@example.com")
    api_main.app.dependency_overrides[verify_jwt_token] = lambda: user
    monkeypatch.setattr(
        api_main.report_service,
        "get_report",
        lambda *_a, **_kw: {
            "id": rid,
            "user_id": "analyst-1",
            "tool_name": "Example Tool",
            "status": "completed",
            "threat_data": {},
        },
    )
    monkeypatch.setattr(
        api_main.report_service,
        "append_report_disposition",
        service.append_report_disposition,
    )

    async def exercise_http():
        transport = httpx.ASGITransport(app=api_main.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            r1 = await client.post(
                f"/api/reports/{rid}/dispositions",
                json={"disposition": "accepted", "note": "verified"},
                headers={"Idempotency-Key": key},
            )
            assert r1.status_code == 200
            assert r1.headers.get("x-idempotency-supported") == "1"
            assert r1.headers.get("idempotency-replayed") == "false"

            r2 = await client.post(
                f"/api/reports/{rid}/dispositions",
                json={"disposition": "accepted", "note": "verified"},
                headers={"Idempotency-Key": key},
            )
            assert r2.status_code == 200
            assert r2.headers.get("idempotency-replayed") == "true"
            assert r2.json()["id"] == r1.json()["id"]
            assert len(stored_events) == 1

            r3 = await client.post(
                f"/api/reports/{rid}/dispositions",
                json={"disposition": "rejected", "note": "changed"},
                headers={"Idempotency-Key": key},
            )
            assert r3.status_code == 409
            assert len(stored_events) == 1

    try:
        asyncio.run(exercise_http())
    finally:
        api_main.app.dependency_overrides.pop(verify_jwt_token, None)
