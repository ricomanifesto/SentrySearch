"""Transactional-outbox dispatcher for report-generation runs."""

from __future__ import annotations

from typing import Protocol
from collections.abc import Callable

from src.domain.execution import DispatchErrorCode
from src.execution.runtime_client import RuntimeRun, RuntimeUnavailable


class RuntimeSubmitPort(Protocol):
    def submit_report(self, report_id: str) -> RuntimeRun: ...


class DispatchStorePort(Protocol):
    def get_pending_runtime_dispatches(self, *, limit: int) -> list[str]: ...

    def mark_runtime_dispatch_submitted(
        self,
        report_id: str,
        runtime_run_id: str,
    ) -> bool: ...

    def record_runtime_dispatch_failure(self, report_id: str, error_code: str) -> bool: ...


def dispatch_pending_reports(
    runtime: RuntimeSubmitPort,
    reports: DispatchStorePort,
    *,
    limit: int = 20,
    should_stop: Callable[[], bool] | None = None,
) -> int:
    """Submit pending intents, leaving failed attempts available for replay."""

    submitted = 0
    for report_id in reports.get_pending_runtime_dispatches(limit=limit):
        if should_stop is not None and should_stop():
            break
        try:
            run = runtime.submit_report(report_id)
        except RuntimeUnavailable:
            reports.record_runtime_dispatch_failure(
                report_id, DispatchErrorCode.RUNTIME_UNAVAILABLE.value
            )
            continue
        if run.input_ref.get("report_id") != report_id:
            reports.record_runtime_dispatch_failure(
                report_id, DispatchErrorCode.RUNTIME_REFERENCE_MISMATCH.value
            )
            continue
        if reports.mark_runtime_dispatch_submitted(report_id, run.run_id):
            submitted += 1
    return submitted
