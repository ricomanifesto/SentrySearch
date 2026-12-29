"""Minimal loopback FastAPI server runner for real-browser offline E2E tests."""

from __future__ import annotations

import asyncio
import sys
import time
from typing import Any, cast

from fastapi import Header, HTTPException
import uvicorn

from src.api import main as api_main
from src.auth.supabase_auth import AuthenticatedUser, verify_jwt_token
from tests.offline_report_store import OfflineAdmissionDB, build_offline_report_service

SETTLE_LIMIT_SECONDS = 10


class ReportRequestTracker:
    """Count open report requests, including the background work each one starts.

    An ASGI call returns only after its background tasks finish, so a count of
    zero means every job from the requests received so far has been recorded.
    """

    def __init__(self, app: Any) -> None:
        self.app = app
        self.open_requests = 0
        self.changed = asyncio.Condition()

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http" or not scope["path"].startswith("/api/reports"):
            await self.app(scope, receive, send)
            return
        self.open_requests += 1
        try:
            await self.app(scope, receive, send)
        finally:
            self.open_requests -= 1
            async with self.changed:
                self.changed.notify_all()

    async def wait_until_settled(self) -> None:
        async with asyncio.timeout(SETTLE_LIMIT_SECONDS), self.changed:
            await self.changed.wait_for(lambda: self.open_requests == 0)


def run_server(port: int, ui_origin: str) -> None:
    db = OfflineAdmissionDB()
    service = build_offline_report_service(db)
    scheduled_jobs: list[dict[str, str]] = []
    tracker = ReportRequestTracker(api_main.app)

    setattr(api_main.db_manager, "require_schema", lambda: None)
    api_main.report_service = service
    setattr(api_main, "require_execution_admission", lambda: "legacy")

    def _record_job(report_id: str, tool_name: str, user_id: str) -> None:
        scheduled_jobs.append({"report_id": report_id, "tool_name": tool_name, "user_id": user_id})

    setattr(api_main, "run_report_generation", _record_job)

    def _offline_auth(authorization: str | None = Header(default=None)) -> AuthenticatedUser:
        if authorization == "Bearer token-a":
            return AuthenticatedUser("user-a", "a@example.com")
        if authorization == "Bearer token-b":
            return AuthenticatedUser("user-b", "b@example.com")
        raise HTTPException(status_code=401, detail="Unauthorized")

    api_main.app.dependency_overrides[verify_jwt_token] = _offline_auth

    @api_main.app.middleware("http")
    async def _optional_delay(request: Any, call_next: Any) -> Any:
        if request.method == "POST" and request.url.path.startswith("/api/reports"):
            delay_ms = int(request.headers.get("x-test-delay-ms", "0") or "0")
            if delay_ms > 0:
                time.sleep(min(delay_ms, 1500) / 1000.0)
        return await call_next(request)

    @api_main.app.get("/_test/state")
    async def _test_state() -> dict[str, Any]:
        await tracker.wait_until_settled()
        return {
            "report_ids": list(db.reports.keys()),
            "reports_by_user": {
                uid: [str(r.id) for r in db.reports.values() if r.user_id == uid]
                for uid in sorted({str(r.user_id) for r in db.reports.values() if r.user_id})
            },
            "scheduled_jobs": scheduled_jobs,
        }

    @api_main.app.post("/_test/reset")
    async def _test_reset() -> dict[str, bool]:
        await tracker.wait_until_settled()
        db.reset()
        scheduled_jobs.clear()
        return {"ok": True}

    for middleware in api_main.app.user_middleware:
        if getattr(middleware.cls, "__name__", "") == "CORSMiddleware":
            mw_kwargs = cast(dict[str, Any], middleware.kwargs)
            existing = list(mw_kwargs.get("allow_origins", []))
            mw_kwargs["allow_origins"] = [*existing, ui_origin]
    api_main.app.middleware_stack = api_main.app.build_middleware_stack()

    uvicorn.run(tracker, host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    run_server(int(sys.argv[1]), sys.argv[2])
