"""Critical-path HTTP responses must not block on hanging background or metrics sinks."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import threading
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

from httpx import ASGITransport, AsyncClient
import pytest

from src.api import main as api_main
from src.auth.supabase_auth import AuthenticatedUser
from src.core.performance_metrics import APIMetrics, PerformanceTracker

ANALYST = AuthenticatedUser(
    user_id="analyst-nonblocking",
    email="analyst@example.com",
    metadata={"role": "analyst"},
)


class GatedBlockingSink:
    """Test double that signals entry and blocks until explicitly released."""

    def __init__(self, *, timeout: float = 5.0) -> None:
        self.entered = threading.Event()
        self.release = threading.Event()
        self.completed = threading.Event()
        self.calls: list[tuple[Any, ...]] = []
        self._timeout = timeout

    def __call__(self, *args: Any, **_kwargs: Any) -> None:
        self.calls.append(args)
        self.entered.set()
        released = self.release.wait(timeout=self._timeout)
        assert released, "Gated sink was never released before timeout"
        self.completed.set()


async def _dispatch_asgi_request(
    app: Any,
    *,
    method: str,
    path: str,
    body: bytes = b"",
) -> tuple[asyncio.Task[None], asyncio.Event, dict[str, Any]]:
    """Run an ASGI request task and resolve response_complete as soon as the HTTP body finishes."""
    response_complete = asyncio.Event()
    captured: dict[str, Any] = {"status": None, "chunks": []}
    body_sent = False

    async def receive() -> dict[str, Any]:
        nonlocal body_sent
        if not body_sent:
            body_sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        if message["type"] == "http.response.start":
            captured["status"] = message["status"]
        elif message["type"] == "http.response.body":
            captured["chunks"].append(message.get("body", b""))
            if not message.get("more_body", False):
                response_complete.set()

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": [(b"content-type", b"application/json")],
        "client": ("127.0.0.1", 12345),
        "server": ("testserver", 80),
    }
    task = asyncio.create_task(app(scope, receive, send))
    return task, response_complete, captured


def test_create_report_returns_http_response_while_background_sink_is_blocked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sink = GatedBlockingSink()
    service = Mock()
    service.test_connection.return_value = True
    service.create_pending_report.return_value = None

    monkeypatch.setattr(api_main, "report_service", service)
    monkeypatch.setattr(api_main.db_manager, "check_schema", lambda: True)
    monkeypatch.setattr(api_main, "require_execution_admission", lambda: "legacy")
    monkeypatch.setattr(api_main, "run_report_generation", sink)

    async def fake_user() -> AuthenticatedUser:
        return ANALYST

    async def scenario() -> None:
        api_main.app.dependency_overrides[api_main.verify_jwt_token] = fake_user
        try:
            task, response_complete, captured = await _dispatch_asgi_request(
                api_main.app,
                method="POST",
                path="/api/reports",
                body=json.dumps({"tool_name": "Cobalt Strike"}).encode("utf-8"),
            )
            try:
                await asyncio.wait_for(response_complete.wait(), timeout=2.0)
                assert captured["status"] == 200
                payload = json.loads(b"".join(captured["chunks"]).decode("utf-8"))
                assert payload["status"] == "generating"
                assert payload["report_id"]

                # Wait for Starlette's background task to enter the gated sink.
                entered = await asyncio.to_thread(sink.entered.wait, 2.0)
                assert entered is True
                assert sink.completed.is_set() is False

                # While the gated background sink is still blocked, health and readiness respond immediately.
                async with AsyncClient(
                    transport=ASGITransport(app=api_main.app), base_url="http://testserver"
                ) as client:
                    health = await asyncio.wait_for(client.get("/api/health"), timeout=1.0)
                    ready = await asyncio.wait_for(client.get("/api/ready"), timeout=1.0)
                assert health.status_code == 200
                assert health.json()["status"] == "healthy"
                assert ready.status_code == 200
                assert ready.json()["status"] == "ready"
                assert sink.completed.is_set() is False
            finally:
                sink.release.set()
            await asyncio.wait_for(task, timeout=2.0)
            assert sink.completed.is_set() is True
            assert len(sink.calls) == 1
        finally:
            api_main.app.dependency_overrides.clear()

    asyncio.run(scenario())


def test_health_and_readiness_stay_nonblocking_while_performance_metrics_sink_hangs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sink_entered = threading.Event()
    sink_release = threading.Event()
    sink_done = threading.Event()

    class _GatedPerformanceTracker(PerformanceTracker):
        def _save_metrics(self, metrics: APIMetrics) -> None:
            sink_entered.set()
            assert sink_release.wait(timeout=5.0), "Gated metrics sink was never released"
            super()._save_metrics(metrics)
            sink_done.set()

    metrics_file = tmp_path / "metrics.jsonl"
    tracker = _GatedPerformanceTracker(str(metrics_file))
    tracker.start_request("Example Threat", model="google/gemini-3.5-flash-lite")
    tracker.record_api_response(
        SimpleNamespace(
            usage=SimpleNamespace(
                input_tokens=100,
                output_tokens=50,
                cached_tokens=0,
                cache_write_tokens=0,
                reasoning_tokens=0,
                total_tokens=150,
                web_search_calls=0,
            ),
            tool_events=[],
            web_search_sources=[],
        )
    )
    active_metrics = tracker.current_metrics
    assert active_metrics is not None

    service = Mock()
    service.test_connection.return_value = True
    monkeypatch.setattr(api_main, "report_service", service)
    monkeypatch.setattr(api_main.db_manager, "check_schema", lambda: True)

    worker_errors: list[BaseException] = []

    def _run_metrics_sink() -> None:
        try:
            tracker.write(active_metrics)
        except BaseException as exc:  # pragma: no cover - surfaced in assertion below
            worker_errors.append(exc)

    worker = threading.Thread(target=_run_metrics_sink, daemon=True)
    worker.start()

    async def scenario() -> None:
        try:
            assert await asyncio.to_thread(sink_entered.wait, 2.0) is True
            assert sink_done.is_set() is False

            async with AsyncClient(
                transport=ASGITransport(app=api_main.app), base_url="http://testserver"
            ) as client:
                root_resp = await asyncio.wait_for(client.get("/"), timeout=1.0)
                health_resp = await asyncio.wait_for(client.get("/api/health"), timeout=1.0)
                ready_resp = await asyncio.wait_for(client.get("/api/ready"), timeout=1.0)

            assert root_resp.status_code == 200
            assert health_resp.status_code == 200
            assert ready_resp.status_code == 200
            assert sink_done.is_set() is False
        finally:
            sink_release.set()

    asyncio.run(scenario())
    worker.join(timeout=2.0)
    assert not worker.is_alive()
    assert worker_errors == []
    assert sink_done.is_set() is True
    assert len(tracker.load_metrics()) == 1
