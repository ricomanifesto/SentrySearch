"""Shared thread-safe in-memory DB double for offline idempotency and browser E2E tests."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import threading
from types import SimpleNamespace
from typing import Any, cast

from src.storage.models import Report, ReportCreationAdmission, ReportRuntimeDispatch
from src.storage.report_service import ReportStorageService


class OfflineAdmissionDB:
    """Thread-safe minimal DB double modeling per-user ReportCreationAdmission row locks."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.admissions: dict[str, ReportCreationAdmission] = {}
        self.reports: dict[str, Report] = {}
        self.dispatches: dict[str, ReportRuntimeDispatch] = {}

    def reset(self) -> None:
        with self._lock:
            self.admissions.clear()
            self.reports.clear()
            self.dispatches.clear()

    @contextmanager
    def get_session(self):
        with self._lock:
            yield _OfflineSession(self)


class _OfflineQuery:
    def __init__(self, db: OfflineAdmissionDB, model: type) -> None:
        self._db = db
        self._model = model
        self._filters: list[Any] = []

    def filter(self, *criteria: Any) -> "_OfflineQuery":
        self._filters.extend(criteria)
        return self

    def with_for_update(self, **_kwargs: Any) -> "_OfflineQuery":
        return self

    def _matches(self, row: object) -> bool:
        for criterion in self._filters:
            left = getattr(criterion, "left", None)
            right = getattr(criterion, "right", None)
            if left is None or right is None:
                continue
            col_name = getattr(left, "name", None)
            expected = getattr(right, "value", None)
            if col_name is None:
                continue
            if str(getattr(row, col_name, None)) != str(expected):
                return False
        return True

    def first(self) -> Any:
        if self._model is Report:
            return next((r for r in self._db.reports.values() if self._matches(r)), None)
        if self._model is ReportCreationAdmission:
            return next((r for r in self._db.admissions.values() if self._matches(r)), None)
        if self._model is ReportRuntimeDispatch:
            return next((r for r in self._db.dispatches.values() if self._matches(r)), None)
        return None

    def one(self) -> Any:
        row = self.first()
        if row is None:
            raise LookupError("No matching row found")
        return row

    def all(self) -> list[Any]:
        if self._model is Report:
            return [r for r in self._db.reports.values() if self._matches(r)]
        return []


class _OfflineSession:
    def __init__(self, db: OfflineAdmissionDB) -> None:
        self._db = db
        self._staged_reports: list[Report] = []
        self._staged_dispatches: list[ReportRuntimeDispatch] = []

    def connection(self, **_kwargs: Any) -> None:
        return None

    def query(self, model: type) -> _OfflineQuery:
        return _OfflineQuery(self._db, model)

    def execute(self, statement: Any) -> SimpleNamespace:
        text = str(statement)
        if "clock_timestamp" in text:
            return SimpleNamespace(scalar_one=lambda: datetime.now(timezone.utc))
        if "INSERT INTO report_creation_admissions" in text:
            uid = statement.compile().params["user_id"]
            if uid not in self._db.admissions:
                self._db.admissions[uid] = ReportCreationAdmission(
                    user_id=uid,
                    request_times=[],
                    updated_at=datetime.now(timezone.utc),
                )
        return SimpleNamespace(scalar_one=lambda: datetime.now(timezone.utc))

    def scalar(self, statement: Any) -> int:
        if "count(reports.id)" in str(statement):
            uid = statement.compile().params.get("user_id_1")
            return sum(
                1
                for r in self._db.reports.values()
                if r.user_id == uid and r.status == "generating"
            )
        return 0

    def add(self, obj: Any) -> None:
        if isinstance(obj, Report):
            self._staged_reports.append(obj)
        elif isinstance(obj, ReportRuntimeDispatch):
            self._staged_dispatches.append(obj)

    def flush(self) -> None:
        return None

    def commit(self) -> None:
        for report in self._staged_reports:
            key = str(report.id)
            if key in self._db.reports:
                raise RuntimeError("duplicate primary key")
            self._db.reports[key] = report
        for dispatch in self._staged_dispatches:
            self._db.dispatches[str(dispatch.report_id)] = dispatch
        self._staged_reports.clear()
        self._staged_dispatches.clear()


def build_offline_report_service(db: OfflineAdmissionDB) -> ReportStorageService:
    """Create a ReportStorageService backed by the offline in-memory DB double."""

    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = cast(Any, db)
    service.s3_manager = cast(
        Any,
        SimpleNamespace(
            require_available=lambda: None,
            upload_markdown_report=lambda rid, _md: f"reports/{rid}.md",
            upload_trace_data=lambda rid, _trace: f"traces/{rid}.json",
        ),
    )
    return service
