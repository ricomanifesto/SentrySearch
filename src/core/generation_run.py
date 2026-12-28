"""Plain facts recorded while one report generation runs.

The generator fills one ``GenerationRun`` as a local value: stage timestamps,
prompt and source counts, the final profile facts, and any error. Performance
metrics and trace files are projections of this record plus the run's
``list[ModelCall]``, computed once after the run ends.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
import time
from typing import Any
import uuid

TRACE_STAGES = ("initialization", "web_search", "quality_validation", "completion")


class RunLifecyclePhase(StrEnum):
    """Explicit lifecycle phase of one report generation run."""

    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


@dataclass
class StageSpan:
    started_at: datetime | None = None
    ended_at: datetime | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    started_mono: float | None = None
    ended_mono: float | None = None

    @property
    def is_open(self) -> bool:
        return self.started_at is not None and self.ended_at is None

    def close(self, ended_at: datetime, ended_mono: float | None = None) -> None:
        if self.ended_at is None:
            self.ended_at = ended_at
        if self.ended_mono is None and ended_mono is not None:
            self.ended_mono = ended_mono

    def duration_ms(self) -> int | None:
        if self.started_mono is not None and self.ended_mono is not None:
            return max(0, int((self.ended_mono - self.started_mono) * 1000))
        if self.started_at is None or self.ended_at is None:
            return None
        return max(0, int((self.ended_at - self.started_at).total_seconds() * 1000))


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class GenerationRun:
    """One generation's observable facts and explicit stage lifecycle transitions."""

    tool_name: str
    model: str
    prompt_type: str = "threat_intel_main"
    cache_enabled: bool = True
    run_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    metrics_request_id: str = ""
    started_at: datetime | None = None
    metrics_timestamp: str = ""
    metrics_started_clock: float = 0.0
    stages: dict[str, StageSpan] = field(default_factory=dict)
    api_started_clock: float | None = None
    api_ended_clock: float | None = None
    prompt_size_chars: int = 0
    source_count: int = 0
    tool_events: list[Any] = field(default_factory=list)
    contract_valid: bool = False
    quality_metrics: dict[str, Any] | None = None
    core_metadata: dict[str, Any] | None = None
    final_guidance: str = ""
    validator_sources: list[Any] = field(default_factory=list)
    error: str | None = None
    error_at: datetime | None = None
    error_clock: float | None = None
    completed_at: datetime | None = None
    completed_clock: float | None = None
    completed_profile: bool = False
    phase: RunLifecyclePhase = RunLifecyclePhase.RUNNING
    started_mono: float | None = None
    completed_mono: float | None = None
    error_mono: float | None = None
    wall_clock: Callable[[], datetime] = field(default=_utc_now, repr=False)
    monotonic_clock: Callable[[], float] = field(default=time.monotonic, repr=False)

    def __post_init__(self) -> None:
        if self.started_at is None:
            self.started_at = self.wall_clock()
        if not self.metrics_request_id:
            self.metrics_request_id = f"{self.prompt_type}_{uuid.uuid4().hex}"
        if not self.stages:
            if self.started_mono is None:
                self.started_mono = self.monotonic_clock()
            self.stages["initialization"] = StageSpan(
                started_at=self.started_at,
                started_mono=self.started_mono,
            )
        else:
            self.stages.setdefault(
                "initialization",
                StageSpan(started_at=self.started_at, started_mono=self.started_mono),
            )

    def _require_running(self, action: str) -> None:
        if self.phase is not RunLifecyclePhase.RUNNING:
            raise ValueError(
                f"Cannot {action} when generation run is in terminal phase {self.phase.value!r}"
            )

    def _close_open_stages(
        self,
        ended_at: datetime,
        ended_mono: float | None = None,
        *,
        exclude: str | None = None,
    ) -> None:
        for stage_name, span in self.stages.items():
            if stage_name != exclude and span.is_open:
                span.close(ended_at, ended_mono)

    def start_metrics(self) -> None:
        self.metrics_timestamp = self.wall_clock().isoformat()
        self.metrics_started_clock = self.monotonic_clock()

    def start_stage(self, name: str) -> None:
        self._require_running(f"start stage {name!r}")
        now = self.wall_clock()
        mono = self.monotonic_clock()
        self._close_open_stages(now, mono, exclude=name)
        span = self.stages.setdefault(name, StageSpan())
        span.started_at = now
        span.ended_at = None
        span.started_mono = mono
        span.ended_mono = None

    def end_stage(self, name: str, **metadata: Any) -> None:
        self._require_running(f"end stage {name!r}")
        span = self.stages.setdefault(name, StageSpan())
        span.close(self.wall_clock(), self.monotonic_clock())
        span.metadata.update(metadata)

    def fail(self, error: BaseException) -> None:
        self._require_running("fail run")
        now = self.wall_clock()
        clock = self.monotonic_clock()
        self._close_open_stages(now, clock)
        self.error = str(error)
        self.error_at = now
        self.error_clock = clock
        self.error_mono = clock
        self.completed_at = now
        self.completed_clock = clock
        self.completed_mono = clock
        self.completed_profile = False
        self.phase = RunLifecyclePhase.FAILED

    def complete(self, *, profile: bool) -> None:
        self._require_running("complete run")
        now = self.wall_clock()
        clock = self.monotonic_clock()
        self._close_open_stages(now, clock)
        self.completed_at = now
        self.completed_clock = clock
        self.completed_mono = clock
        self.completed_profile = profile
        self.phase = RunLifecyclePhase.COMPLETED

    def to_trace(self, api_calls: Sequence[Any] = ()) -> dict[str, Any]:
        """Return a serializable trace snapshot of this run and its stage spans."""

        end_ts = self.completed_at or self.error_at
        end_mono = self.completed_mono if self.completed_mono is not None else self.error_mono
        if self.started_mono is not None and end_mono is not None:
            wall_clock_ms: int | None = max(0, int((end_mono - self.started_mono) * 1000))
        elif end_ts is not None and self.started_at is not None:
            wall_clock_ms = max(0, int((end_ts - self.started_at).total_seconds() * 1000))
        else:
            wall_clock_ms = None
        return {
            "tool_name": self.tool_name,
            "phase": self.phase.value,
            "started_at": self.started_at.isoformat() if self.started_at is not None else None,
            "completed_at": (
                self.completed_at.isoformat() if self.completed_at is not None else None
            ),
            "failed_at": self.error_at.isoformat() if self.error_at is not None else None,
            "stages": {
                name: {
                    "started_at": (
                        span.started_at.isoformat() if span.started_at is not None else None
                    ),
                    "ended_at": span.ended_at.isoformat() if span.ended_at is not None else None,
                    "duration_ms": span.duration_ms(),
                    "metadata": dict(span.metadata),
                }
                for name, span in self.stages.items()
            },
            "api_calls": list(api_calls),
            "contract_valid": self.contract_valid,
            "error": self.error,
            "wall_clock_ms": wall_clock_ms,
        }
