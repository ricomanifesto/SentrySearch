"""Cold-start signal and drain race tests for WorkerSupervisor."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import threading
import time
from typing import Any
from unittest.mock import patch

import httpx
import pytest

from src.execution.supervisor import (
    SupervisorErrorCode,
    WorkerHealthState,
    WorkerLifecycleState,
    WorkerPhase,
    WorkerSettings,
    WorkerSupervisor,
)


def _fixture_cooperative_worker(settings: WorkerSettings, stop: threading.Event, emit: Any) -> int:
    print(json.dumps({"worker_pid": os.getpid()}), flush=True)
    # Delay startup so drain races land firmly inside STARTING before READY.
    if stop.wait(0.25):
        return 0
    # Even if startup finishes right as drain is requested, late READY must not flip /readyz.
    emit({"event": "phase", "phase": WorkerPhase.GENERATION.value})
    emit({"event": "ready", "value": True})
    stop.wait(10)
    return 0


def _fixture_uncooperative_worker(
    settings: WorkerSettings, stop: threading.Event, emit: Any
) -> int:
    print(json.dumps({"worker_pid": os.getpid()}), flush=True)
    # Intentionally ignore stop/b"drain" while still in STARTING (never emits READY).
    time.sleep(30)
    return 0


class _AnnouncingSupervisor(WorkerSupervisor):
    def _health_server(self):
        server = super()._health_server()
        print(json.dumps({"health_url": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        return server


def _pid_state(pid: int) -> str:
    result = subprocess.run(
        ["ps", "-p", str(pid), "-o", "stat="],
        capture_output=True,
        text=True,
        check=False,
    )
    return result.stdout.strip()


def _probe_readyz_never_200(
    base_url: str, stop_probing: threading.Event, observed_codes: list[int]
) -> None:
    with httpx.Client(base_url=base_url, trust_env=False, timeout=0.5) as client:
        while not stop_probing.is_set():
            try:
                response = client.get("/readyz")
                observed_codes.append(response.status_code)
            except httpx.HTTPError:
                break
            time.sleep(0.01)


def _collect_receipt(process: subprocess.Popen[bytes], receipt: dict[str, Any]) -> None:
    if process.stdout is None:
        return
    for line in process.stdout.read().decode("utf-8", errors="replace").splitlines():
        if line.startswith("{"):
            try:
                receipt.update(json.loads(line))
            except json.JSONDecodeError:
                pass


@contextmanager
def _cold_start_process(mode: str, *, drain_seconds: float = 5.0):
    repo = Path(__file__).resolve().parents[1]
    script = Path(__file__).resolve()
    process = subprocess.Popen(
        [sys.executable, str(script), mode, "--drain-seconds", str(drain_seconds)],
        cwd=repo,
        env={**os.environ, "PYTHONPATH": str(repo)},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
    )
    receipt: dict[str, Any] = {}
    try:
        assert process.stdout is not None
        assert select.select([process.stdout], [], [], 8)[0], "cold-start fixture did not bind"
        receipt.update(json.loads(process.stdout.readline()))
        # Wait until the supervisor has installed signal handlers, started the child,
        # and entered STARTING (healthz=200, readyz=503) before applying signal jitter.
        with httpx.Client(base_url=receipt["health_url"], trust_env=False, timeout=1.0) as client:
            for _ in range(200):
                try:
                    health = client.get("/healthz")
                    if health.status_code == 200:
                        status = client.get("/status").json()
                        assert status["phase"] == WorkerPhase.STARTING.value
                        assert status["ready"] is False
                        break
                except httpx.HTTPError:
                    pass
                time.sleep(0.005)
            else:
                raise AssertionError("cold-start fixture did not enter STARTING")
        yield process, receipt
    finally:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)
        _collect_receipt(process, receipt)
        pid = receipt.get("worker_pid")
        if isinstance(pid, int):
            for _ in range(100):
                if not _pid_state(pid):
                    break
                time.sleep(0.02)
            else:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                raise AssertionError(
                    f"child pid {pid} survived or remained zombie: {_pid_state(pid)}"
                )
        process.communicate(timeout=5)


def test_lifecycle_state_never_becomes_ready_after_cold_start_drain():
    state = WorkerLifecycleState.initial(now=100.0).set_alive(True)
    settings = WorkerSettings(drain_seconds=2.0)

    assert state.health_state(settings, now=100.01) is WorkerHealthState.STARTING
    assert state.snapshot(settings, now=100.01)["ready"] is False

    draining = state.request_drain(now=100.02)
    late_ready = draining.apply_phase(WorkerPhase.GENERATION, observed_at=100.03).apply_ready(True)

    assert late_ready.health_state(settings, now=100.04) is WorkerHealthState.DRAINING
    snapshot = late_ready.snapshot(settings, now=100.04)
    assert snapshot["ready"] is False
    assert snapshot["draining"] is True


@pytest.mark.skipif(os.name != "posix", reason="POSIX signal proof")
@pytest.mark.parametrize("delay_ms", [0, 15, 75])
def test_posix_sigterm_cold_start_jitter_drains_cleanly_without_zombies(delay_ms: int):
    with _cold_start_process("cooperative", drain_seconds=5.0) as (process, receipt):
        if delay_ms > 0:
            time.sleep(delay_ms / 1000.0)

        observed_codes: list[int] = []
        stop_probing = threading.Event()
        process.send_signal(signal.SIGTERM)
        probe_thread = threading.Thread(
            target=_probe_readyz_never_200,
            args=(receipt["health_url"], stop_probing, observed_codes),
            daemon=True,
        )
        probe_thread.start()
        try:
            exit_code = process.wait(timeout=10)
        finally:
            stop_probing.set()
            probe_thread.join(timeout=2)

        _collect_receipt(process, receipt)
        assert exit_code == 0
        assert 200 not in observed_codes
        final_snapshot = receipt["final_snapshot"]
        assert final_snapshot["alive"] is False
        assert final_snapshot["ready"] is False
        assert final_snapshot["draining"] is True


@pytest.mark.skipif(os.name != "posix", reason="POSIX signal proof")
def test_posix_sigterm_during_starting_kills_and_reaps_uncooperative_child():
    with _cold_start_process("uncooperative", drain_seconds=0.2) as (process, receipt):
        time.sleep(0.015)
        observed_codes: list[int] = []
        stop_probing = threading.Event()
        process.send_signal(signal.SIGTERM)
        probe_thread = threading.Thread(
            target=_probe_readyz_never_200,
            args=(receipt["health_url"], stop_probing, observed_codes),
            daemon=True,
        )
        probe_thread.start()
        try:
            exit_code = process.wait(timeout=8)
        finally:
            stop_probing.set()
            probe_thread.join(timeout=2)

        _collect_receipt(process, receipt)
        assert exit_code == 124
        assert 200 not in observed_codes
        final_snapshot = receipt["final_snapshot"]
        assert final_snapshot["alive"] is False
        assert final_snapshot["ready"] is False
        assert final_snapshot["draining"] is True
        assert final_snapshot["error_code"] == SupervisorErrorCode.DRAIN_DEADLINE_EXCEEDED.value


@pytest.mark.skipif(os.name != "posix", reason="POSIX signal proof")
def test_posix_sigterm_while_status_lock_held_during_starting_never_deadlocks():
    with _cold_start_process("locked-starting-sigterm", drain_seconds=5.0) as (process, receipt):
        observed_codes: list[int] = []
        stop_probing = threading.Event()
        probe_thread = threading.Thread(
            target=_probe_readyz_never_200,
            args=(receipt["health_url"], stop_probing, observed_codes),
            daemon=True,
        )
        probe_thread.start()
        try:
            exit_code = process.wait(timeout=10)
        finally:
            stop_probing.set()
            probe_thread.join(timeout=2)

        _collect_receipt(process, receipt)
        assert exit_code == 0
        assert 200 not in observed_codes
        final_snapshot = receipt["final_snapshot"]
        assert final_snapshot["alive"] is False
        assert final_snapshot["ready"] is False
        assert final_snapshot["draining"] is True


def _main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "mode",
        choices=("cooperative", "uncooperative", "locked-starting-sigterm"),
    )
    parser.add_argument("--drain-seconds", type=float, default=5.0)
    args = parser.parse_args()

    target = (
        _fixture_uncooperative_worker
        if args.mode == "uncooperative"
        else _fixture_cooperative_worker
    )
    supervisor = _AnnouncingSupervisor(
        WorkerSettings(drain_seconds=args.drain_seconds, startup_seconds=10.0),
        target,
    )
    if args.mode == "locked-starting-sigterm":
        original_snapshot = supervisor.status.snapshot
        signaled = False

        def sigterm_while_locked() -> dict[str, Any]:
            nonlocal signaled
            if not signaled:
                signaled = True
                with supervisor.status._lock:
                    os.kill(os.getpid(), signal.SIGTERM)
            return original_snapshot()

        with patch.object(supervisor.status, "snapshot", sigterm_while_locked):
            exit_code = supervisor.run()
    else:
        exit_code = supervisor.run()

    print(json.dumps({"final_snapshot": supervisor.status.snapshot()}), flush=True)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(_main())
