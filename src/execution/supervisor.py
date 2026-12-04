"""Local process lifetime, cached health, and bounded worker drain."""

from collections.abc import Callable
from dataclasses import dataclass, replace
from enum import StrEnum
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import math
import multiprocessing
from multiprocessing.connection import Connection
import os
import signal
import threading
import time
from typing import Any

from src.domain.execution import EVALUATION_LEASE_SECONDS

logger = logging.getLogger(__name__)


class WorkerPhase(StrEnum):
    """Explicit lifecycle phases reported by the supervised worker child."""

    STARTING = "starting"
    MAINTENANCE = "maintenance"
    GENERATION = "generation"
    EVALUATION = "evaluation"
    IDLE = "idle"
    STOPPED = "stopped"


class WorkerEventKind(StrEnum):
    """Typed IPC events emitted by the supervised worker child."""

    PHASE = "phase"
    READY = "ready"
    BACKLOG = "backlog"
    ERROR = "error"
    RECOVERED = "recovered"


class WorkerReportedErrorCode(StrEnum):
    """Bounded error codes permitted over the child-to-supervisor event pipe."""

    RUNTIME_UNAVAILABLE = "runtime_unavailable"
    RUNTIME_ACCESS_DENIED = "runtime_access_denied"
    WORKER_ERROR = "worker_error"


class SupervisorErrorCode(StrEnum):
    """Supervisor-synthesized failure codes for protocol, exit, and deadline faults."""

    WORKER_PROTOCOL_ERROR = "worker_protocol_error"
    WORKER_EXITED = "worker_exited"
    DRAIN_DEADLINE_EXCEEDED = "drain_deadline_exceeded"


class WorkerHealthState(StrEnum):
    """Explicit readiness/health state derived from the supervisor state machine."""

    STARTING = "starting"
    NOT_READY = "not_ready"
    READY = "ready"
    DRAINING = "draining"
    DEGRADED = "degraded"
    STOPPED = "stopped"


ALLOWED_WORKER_PHASE_TRANSITIONS: dict[WorkerPhase, frozenset[WorkerPhase]] = {
    WorkerPhase.STARTING: frozenset(WorkerPhase),
    WorkerPhase.MAINTENANCE: frozenset(
        {
            WorkerPhase.MAINTENANCE,
            WorkerPhase.GENERATION,
            WorkerPhase.EVALUATION,
            WorkerPhase.IDLE,
            WorkerPhase.STOPPED,
        }
    ),
    WorkerPhase.GENERATION: frozenset(
        {
            WorkerPhase.MAINTENANCE,
            WorkerPhase.GENERATION,
            WorkerPhase.EVALUATION,
            WorkerPhase.IDLE,
            WorkerPhase.STOPPED,
        }
    ),
    WorkerPhase.EVALUATION: frozenset(
        {
            WorkerPhase.MAINTENANCE,
            WorkerPhase.GENERATION,
            WorkerPhase.EVALUATION,
            WorkerPhase.IDLE,
            WorkerPhase.STOPPED,
        }
    ),
    WorkerPhase.IDLE: frozenset(
        {
            WorkerPhase.MAINTENANCE,
            WorkerPhase.GENERATION,
            WorkerPhase.EVALUATION,
            WorkerPhase.IDLE,
            WorkerPhase.STOPPED,
        }
    ),
    WorkerPhase.STOPPED: frozenset({WorkerPhase.STOPPED}),
}

PHASES = {phase.value for phase in WorkerPhase}
BACKLOG_FIELDS = {
    "pending_dispatches",
    "submitted_dispatches",
    "ready_evaluations",
    "active_evaluations",
    "dispatch_errors",
}
Emit = Callable[[dict[str, Any]], None]
WorkerTarget = Callable[["WorkerSettings", threading.Event, Emit], int]


@dataclass(frozen=True)
class WorkerSettings:
    once: bool = False
    poll_seconds: float = 2.0
    lease_seconds: int = 60
    health_port: int = 0
    startup_seconds: float = 60.0
    maintenance_seconds: float = 120.0
    generation_seconds: float = 1800.0
    evaluation_seconds: float = 600.0
    drain_seconds: float = 30.0

    def __post_init__(self) -> None:
        for value in (
            self.poll_seconds,
            self.startup_seconds,
            self.maintenance_seconds,
            self.generation_seconds,
            self.evaluation_seconds,
        ):
            if not math.isfinite(value) or not 0 < value <= 86400:
                raise ValueError("worker time budgets must be finite, positive, and at most a day")
        if self.poll_seconds > 60 or not 3 <= self.lease_seconds <= 3600:
            raise ValueError(
                "poll interval must be at most 60 seconds; lease must be 3-3600 seconds"
            )
        # Leave publication/termination margin before product evaluation takeover.
        if self.evaluation_seconds > EVALUATION_LEASE_SECONDS - 60:
            raise ValueError(
                "evaluation deadline must leave 60 seconds before the 900-second lease"
            )
        if not math.isfinite(self.drain_seconds) or not 0 <= self.drain_seconds <= 3600:
            raise ValueError("drain budget must be finite and between 0 and 3600 seconds")
        if not 0 <= self.health_port <= 65535:
            raise ValueError("health port must be between 0 and 65535")

    def budget(self, phase: WorkerPhase | str) -> float:
        resolved = WorkerPhase(phase)
        return {
            WorkerPhase.STARTING: self.startup_seconds,
            WorkerPhase.MAINTENANCE: self.maintenance_seconds,
            WorkerPhase.GENERATION: self.generation_seconds,
            WorkerPhase.EVALUATION: self.evaluation_seconds,
            WorkerPhase.IDLE: self.poll_seconds + self.startup_seconds,
            WorkerPhase.STOPPED: self.startup_seconds,
        }[resolved]


@dataclass(frozen=True, slots=True)
class WorkerLifecycleState:
    """Pure, validated supervisor state machine for worker phase and readiness."""

    phase: WorkerPhase
    phase_at: float
    alive: bool = False
    worker_ready: bool = False
    draining_at: float | None = None
    error: str | None = None
    backlog: dict[str, int] | None = None
    backlog_at: float = 0.0

    @classmethod
    def initial(cls, *, now: float) -> "WorkerLifecycleState":
        return cls(phase=WorkerPhase.STARTING, phase_at=now)

    def set_alive(self, alive: bool) -> "WorkerLifecycleState":
        return replace(self, alive=alive)

    def request_drain(self, *, now: float) -> "WorkerLifecycleState":
        if self.draining_at is not None:
            return self
        return replace(self, draining_at=now)

    def record_failure(self, code: str) -> "WorkerLifecycleState":
        return replace(self, error=code, worker_ready=False)

    def apply_phase(
        self,
        next_phase: WorkerPhase | str,
        *,
        observed_at: float,
    ) -> "WorkerLifecycleState":
        try:
            resolved = WorkerPhase(next_phase)
        except ValueError as exc:
            raise ValueError("unknown worker phase") from exc
        if resolved not in ALLOWED_WORKER_PHASE_TRANSITIONS[self.phase]:
            raise ValueError(
                f"invalid worker phase transition from '{self.phase.value}' to '{resolved.value}'"
            )
        return replace(self, phase=resolved, phase_at=observed_at)

    def apply_ready(self, ready: Any) -> "WorkerLifecycleState":
        if type(ready) is not bool:
            raise ValueError("invalid readiness value")
        return replace(self, worker_ready=ready)

    def apply_backlog(
        self,
        counts: Any,
        *,
        observed_at: float,
    ) -> "WorkerLifecycleState":
        if not isinstance(counts, dict) or not counts.keys() <= BACKLOG_FIELDS:
            raise ValueError("invalid backlog fields")
        if any(type(value) is not int or value < 0 for value in counts.values()):
            raise ValueError("invalid backlog counts")
        return replace(self, backlog=dict(counts), backlog_at=observed_at)

    def apply_error(self, code: Any) -> "WorkerLifecycleState":
        try:
            resolved = WorkerReportedErrorCode(code)
        except ValueError as exc:
            raise ValueError("invalid worker error code") from exc
        return replace(self, error=resolved.value, worker_ready=False)

    def apply_recovered(self) -> "WorkerLifecycleState":
        return replace(self, error=None)

    def health_state(self, settings: WorkerSettings, *, now: float) -> WorkerHealthState:
        if not self.alive or self.phase is WorkerPhase.STOPPED:
            return WorkerHealthState.STOPPED
        if self.error is not None:
            return WorkerHealthState.DEGRADED
        if self.draining_at is not None:
            return WorkerHealthState.DRAINING
        if self.phase is WorkerPhase.STARTING:
            return WorkerHealthState.STARTING
        elapsed = now - self.phase_at
        if self.worker_ready and elapsed < settings.budget(self.phase):
            return WorkerHealthState.READY
        return WorkerHealthState.NOT_READY

    def snapshot(self, settings: WorkerSettings, *, now: float) -> dict[str, Any]:
        elapsed = now - self.phase_at
        budget = settings.budget(self.phase)
        health = self.health_state(settings, now=now)
        return {
            "alive": self.alive,
            "ready": health is WorkerHealthState.READY,
            "draining": self.draining_at is not None,
            "drain_elapsed_seconds": (
                now - self.draining_at if self.draining_at is not None else 0.0
            ),
            "phase": self.phase.value,
            "phase_elapsed_seconds": elapsed,
            "phase_budget_seconds": budget,
            "error_code": self.error,
            "backlog": (
                {"counts": dict(self.backlog), "age_seconds": now - self.backlog_at}
                if self.backlog is not None
                else None
            ),
        }


class WorkerStatus:
    """Supervisor-owned state; probe threads never call product dependencies."""

    def __init__(self, settings: WorkerSettings) -> None:
        self.settings = settings
        self._lock = threading.Lock()
        self._state = WorkerLifecycleState.initial(now=time.monotonic())

    def set_alive(self, alive: bool) -> None:
        with self._lock:
            self._state = self._state.set_alive(alive)

    def drain(self) -> None:
        with self._lock:
            self._state = self._state.request_drain(now=time.monotonic())

    def fail(self, code: str) -> None:
        with self._lock:
            self._state = self._state.record_failure(code)

    def observe(self, event: dict[str, Any]) -> None:
        if not isinstance(event, dict) or "event" not in event:
            raise ValueError("unknown worker event")
        now = time.monotonic()
        observed_at = event.get("at", now)
        if (
            type(observed_at) not in {int, float}
            or not math.isfinite(observed_at)
            or not 0 <= observed_at <= now
        ):
            raise ValueError("invalid worker event timestamp")
        try:
            kind = WorkerEventKind(event["event"])
        except ValueError as exc:
            raise ValueError("unknown worker event") from exc

        with self._lock:
            if kind is WorkerEventKind.PHASE:
                if "phase" not in event:
                    raise ValueError("unknown worker phase")
                self._state = self._state.apply_phase(event["phase"], observed_at=observed_at)
            elif kind is WorkerEventKind.READY:
                if "value" not in event:
                    raise ValueError("invalid readiness value")
                self._state = self._state.apply_ready(event["value"])
            elif kind is WorkerEventKind.BACKLOG:
                if "counts" not in event:
                    raise ValueError("invalid backlog fields")
                self._state = self._state.apply_backlog(event["counts"], observed_at=observed_at)
            elif kind is WorkerEventKind.ERROR:
                if "code" not in event:
                    raise ValueError("invalid worker error code")
                self._state = self._state.apply_error(event["code"])
            elif kind is WorkerEventKind.RECOVERED:
                self._state = self._state.apply_recovered()

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return self._state.snapshot(self.settings, now=time.monotonic())


def _run_child(
    target: WorkerTarget, settings: WorkerSettings, control: Connection, events: Connection
) -> None:
    # All application clients, DB pools, and work threads are created here, never
    # forked from a parent that may already hold network clients or locks.
    stop = threading.Event()
    # The supervisor owns signals and sends drain over the control pipe. Calling
    # Event.set from a signal handler could reenter a lock held by this thread.
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)

    def watch_supervisor() -> None:
        while True:
            try:
                message = control.recv_bytes()
            except (EOFError, OSError):
                # The supervisor disappeared. Do not leave unowned execution or
                # provider threads alive. Durable leases recover interrupted work.
                os._exit(1)
            if message == b"drain":
                stop.set()

    threading.Thread(target=watch_supervisor, name="supervisor-control", daemon=True).start()

    def emit(event: dict[str, Any]) -> None:
        event = {"at": time.monotonic(), **event}
        if len(json.dumps(event)) > 2048:
            raise ValueError("worker event exceeds its bounded schema")
        events.send(event)

    try:
        result = target(settings, stop, emit)
        emit({"event": WorkerEventKind.PHASE.value, "phase": WorkerPhase.STOPPED.value})
    except Exception:
        # The supervisor channel must not carry provider responses, SQL, URLs,
        # tokens, or report contents through exception messages.
        emit(
            {
                "event": WorkerEventKind.ERROR.value,
                "code": WorkerReportedErrorCode.WORKER_ERROR.value,
            }
        )
        result = 1
    finally:
        events.close()
    raise SystemExit(result)


class WorkerSupervisor:
    def __init__(self, settings: WorkerSettings, target: WorkerTarget) -> None:
        self.settings = settings
        self.target = target
        self.status = WorkerStatus(settings)
        self.health_address: str | None = None
        self._drain = threading.Event()
        self._signal_drain = False

    def request_drain(self) -> None:
        self.status.drain()
        self._drain.set()

    def _health_server(self) -> ThreadingHTTPServer:
        status = self.status

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path not in {"/healthz", "/readyz", "/status"}:
                    self.send_error(404)
                    return
                snapshot = status.snapshot()
                healthy = snapshot["ready"] if self.path == "/readyz" else snapshot["alive"]
                code = 200 if self.path == "/status" or healthy else 503
                payload = json.dumps(snapshot).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_POST(self) -> None:
                self.send_error(405)

            def log_message(self, format: str, *args: Any) -> None:
                pass

        # This deliberately is not a remotely exposed production HTTP service.
        return ThreadingHTTPServer(("127.0.0.1", self.settings.health_port), Handler)

    def run(self) -> int:
        context = multiprocessing.get_context("spawn")
        receive, send = context.Pipe(duplex=False)
        control_receive, control_send = context.Pipe(duplex=False)
        process = context.Process(
            target=_run_child, args=(self.target, self.settings, control_receive, send), daemon=True
        )
        server = self._health_server()
        self.health_address = f"http://127.0.0.1:{server.server_port}"
        server_thread = threading.Thread(
            target=lambda: server.serve_forever(poll_interval=0.05), daemon=True
        )
        old_handlers = {}
        if threading.current_thread() is threading.main_thread():

            def signal_drain(*_args: Any) -> None:
                # A signal can interrupt observe/snapshot while their lock is
                # held. Only set a flag here; perform drain on the main loop.
                self._signal_drain = True

            for signum in (signal.SIGINT, signal.SIGTERM):
                old_handlers[signum] = signal.signal(signum, signal_drain)
        result = 1
        started = False
        try:
            process.start()
            started = True
            send.close()
            control_receive.close()
            self.status.set_alive(True)
            server_thread.start()
            logger.info("Worker health available at %s", self.health_address)
            drain_sent = False
            channel_open = True
            while True:
                if self._signal_drain and not self._drain.is_set():
                    self.request_drain()
                if self._drain.is_set() and not drain_sent:
                    try:
                        control_send.send_bytes(b"drain")
                    except (BrokenPipeError, OSError):
                        pass
                    drain_sent = True
                if channel_open and receive.poll(0.05):
                    try:
                        self.status.observe(receive.recv())
                    except EOFError:
                        channel_open = False
                    except Exception:
                        self.status.fail(SupervisorErrorCode.WORKER_PROTOCOL_ERROR.value)
                        break
                elif not channel_open:
                    time.sleep(0.05)
                if not process.is_alive():
                    # Consume final error/status messages before reporting exit.
                    while channel_open and receive.poll():
                        try:
                            self.status.observe(receive.recv())
                        except EOFError:
                            channel_open = False
                        except Exception:
                            self.status.fail(SupervisorErrorCode.WORKER_PROTOCOL_ERROR.value)
                            break
                    result = (
                        0
                        if process.exitcode == 0 and self.status.snapshot()["error_code"] is None
                        else 1
                    )
                    if result and self.status.snapshot()["error_code"] is None:
                        self.status.fail(SupervisorErrorCode.WORKER_EXITED.value)
                    break
                snapshot = self.status.snapshot()
                if (
                    snapshot["draining"]
                    and snapshot["drain_elapsed_seconds"] >= self.settings.drain_seconds
                ):
                    self.status.fail(SupervisorErrorCode.DRAIN_DEADLINE_EXCEEDED.value)
                    result = 124
                    break
                if snapshot["phase_elapsed_seconds"] >= snapshot["phase_budget_seconds"]:
                    self.status.fail(snapshot["phase"] + "_deadline_exceeded")
                    result = 124
                    break
        finally:
            if started:
                if process.is_alive():
                    # No application cleanup or shared lock is required in the
                    # child. PostgreSQL rolls back open transactions on disconnect.
                    process.kill()
                process.join(timeout=5)
                if process.is_alive():
                    raise RuntimeError("worker could not be reaped")
                process.close()
            self.status.set_alive(False)
            for connection in (receive, send, control_receive, control_send):
                connection.close()
            if server_thread.is_alive():
                server.shutdown()
                server_thread.join(timeout=2)
            server.server_close()
            for signum, handler in old_handlers.items():
                signal.signal(signum, handler)
            logger.info("Worker supervisor stopped: %s", json.dumps(self.status.snapshot()))
        return result
