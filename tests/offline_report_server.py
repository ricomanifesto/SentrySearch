"""Minimal loopback FastAPI server runner for real-browser offline E2E tests."""

from __future__ import annotations

import sys
import time
from typing import Any, cast

from fastapi import Header, HTTPException
import uvicorn

from src.api import main as api_main
from src.auth.supabase_auth import AuthenticatedUser, verify_jwt_token
from tests.offline_report_store import OfflineAdmissionDB, build_offline_report_service


def run_server(port: int, ui_origin: str) -> None:
    db = OfflineAdmissionDB()
    service = build_offline_report_service(db)
    scheduled_jobs: list[dict[str, str]] = []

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
        db.reset()
        scheduled_jobs.clear()
        return {"ok": True}

    for middleware in api_main.app.user_middleware:
        if getattr(middleware.cls, "__name__", "") == "CORSMiddleware":
            mw_kwargs = cast(dict[str, Any], middleware.kwargs)
            existing = list(mw_kwargs.get("allow_origins", []))
            mw_kwargs["allow_origins"] = [*existing, ui_origin]
    api_main.app.middleware_stack = api_main.app.build_middleware_stack()

    uvicorn.run(api_main.app, host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    run_server(int(sys.argv[1]), sys.argv[2])
