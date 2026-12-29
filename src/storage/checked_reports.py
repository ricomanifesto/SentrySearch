"""Remember the list fields of report versions that already passed the content check.

A list shows about 1 KB per report, but checking one reads its whole stored record.
The result can only change when the row or its current judgment does, so each process
keeps it for that exact pair. Who may see a report is never decided here: every request
still selects its rows in SQL.
"""

from collections import OrderedDict
from collections.abc import Callable, Generator, Iterable
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import dataclass
from threading import BoundedSemaphore, Lock, local
from typing import Any
from uuid import UUID

from src.core.evidence_admissibility import (
    ContentPolicyExclusion,
    contains_virtual_event_promotion,
)

MAX_CHECKED_REPORTS = 2_000
# Titles and previews come from stored text, so the entry count alone would not bound memory.
MAX_CHECKED_REPORT_CHARS = 5_000
# Requests that may hold full records at once; the others wait and usually find them checked.
MAX_LOADING_REQUESTS = 8
# After this wait a request loads anyway, so stuck reads cannot block every other list.
MAX_LOADING_WAIT_SECONDS = 4.0

# Stored columns that recent-activity feeds show next to the list fields.
_FEED_COLUMNS = (
    "id",
    "tool_name",
    "quality_score",
    "processing_time_ms",
    "created_at",
    "threat_type",
    "synthesis_route",
    "generation_route",
)

ReportFields = dict[str, Any]


@dataclass(frozen=True, slots=True)
class ReportVersion:
    """One committed version of a report row, with the judgment it is listed under.

    PostgreSQL stamps every row version with the transaction that wrote it (``xmin``).
    ``updated_at`` would miss SQL that runs outside the application.
    """

    report_id: UUID
    xmin: str
    disposition: str


@dataclass(frozen=True, slots=True, repr=False)
class CheckedReport:
    """The columns and list fields of an admitted version; ``None`` for an excluded one."""

    admitted: tuple[ReportFields, ReportFields] | None


def _detached(fields: ReportFields) -> ReportFields:
    return {
        name: deepcopy(value) if isinstance(value, (dict, list)) else value
        for name, value in fields.items()
    }


class CheckedReports:
    """A bounded, thread-safe, least-recently-used record of checked report versions."""

    def __init__(self, max_reports: int = MAX_CHECKED_REPORTS):
        self._max_reports = max_reports
        self._reports: OrderedDict[ReportVersion, CheckedReport] = OrderedDict()
        self._lock = Lock()
        self._loading = BoundedSemaphore(MAX_LOADING_REQUESTS)
        self._request = local()

    @contextmanager
    def request(self) -> Generator[None, None, None]:
        """Wrap one list request, so a loading slot is free again when its records are gone."""

        self._request.has_slot = None
        try:
            yield
        finally:
            # ``wait_to_load`` may have taken a slot while the request ran.
            if vars(self._request).pop("has_slot"):
                self._loading.release()

    def wait_to_load(self, before_waiting: Callable[[], object]) -> bool:
        """Take a loading slot. Returns whether it had to wait, so more may be checked now.

        ``before_waiting`` must give back what other requests need, such as a connection.
        """

        if getattr(self._request, "has_slot", False) is not None:
            return False
        if self._loading.acquire(blocking=False):
            self._request.has_slot = True
            return False
        before_waiting()
        self._request.has_slot = self._loading.acquire(timeout=MAX_LOADING_WAIT_SECONDS)
        return True

    def find(self, versions: Iterable[ReportVersion]) -> dict[UUID, CheckedReport]:
        found = {}
        with self._lock:
            for version in versions:
                checked = self._reports.get(version)
                if checked is not None:
                    self._reports.move_to_end(version)
                    found[version.report_id] = checked
        return found

    def project(
        self, report: ReportFields, check_and_project: Callable[[ReportFields], ReportFields]
    ) -> tuple[ReportFields, ReportFields]:
        """Return a report's columns and list fields, or raise ``ContentPolicyExclusion``.

        Reports read without a version are checked every time and returned whole.
        """

        judgments = report.get("disposition_history")
        checked = report.get("_checked_report")
        if checked is not None:
            if checked.admitted is None or contains_virtual_event_promotion(judgments):
                raise ContentPolicyExclusion("Report contains an excluded virtual-event promotion")
            columns, fields = checked.admitted
            return _detached(columns), _detached(fields)

        version = report.get("_report_version")
        if version is None:
            return report, check_and_project(report)
        try:
            fields = check_and_project(report)
        except ContentPolicyExclusion:
            # The cause may be a judgment note, which can change while the row does not.
            if not contains_virtual_event_promotion(judgments):
                self._keep(version, CheckedReport(None))
            raise
        columns = {name: report[name] for name in _FEED_COLUMNS}
        if len(repr(columns)) + len(repr(fields)) <= MAX_CHECKED_REPORT_CHARS:
            self._keep(version, CheckedReport((_detached(columns), _detached(fields))))
        return columns, fields

    def _keep(self, version: ReportVersion, checked: CheckedReport) -> None:
        with self._lock:
            self._reports[version] = checked
            self._reports.move_to_end(version)
            while len(self._reports) > self._max_reports:
                self._reports.popitem(last=False)
