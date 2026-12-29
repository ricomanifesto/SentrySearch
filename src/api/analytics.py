"""Compute report aggregates, time series and recent activity."""

from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from src.core.eval_calibration import build_judge_calibration, resolve_record_review_status
from src.core.evidence_admissibility import (
    contains_virtual_event_promotion,
)
from src.core.sample_bounds import half_width
from src.domain.model_routes import generation_fallback_state
from src.domain.reports import (
    AnalystDisposition,
    EvaluationStatus,
    EvaluationVerdict,
    GenerationErrorCode,
    GenerationRouteScope,
    ReportAnalyticsRecord,
    ReportStatus,
    ReviewStatus,
    derive_generation_route_scope,
)
from src.storage.checked_reports import CheckedReports
from src.storage.report_service import (
    ReportStorageService,
)


def analytics_review_status(record: ReportAnalyticsRecord) -> ReviewStatus:
    """The stored review state; records built without one derive it."""

    return resolve_record_review_status(record)


def _filter_reader_threat_distribution(raw_stats: Dict[str, int]) -> Dict[str, int]:
    """Keep prohibited free-text labels out of aggregate reader surfaces."""
    return {
        label: count
        for label, count in raw_stats.items()
        if not contains_virtual_event_promotion(label)
    }


def scoped_threat_distribution(
    report_service: ReportStorageService, user_id: Optional[str] = None
) -> Dict[str, int]:
    """Keep prohibited free-text labels out of aggregate reader surfaces."""
    return _filter_reader_threat_distribution(report_service.get_threat_type_stats(user_id=user_id))


def build_analytics_trends(
    records: List[ReportAnalyticsRecord], *, start_date: datetime, days: int
) -> Dict[str, List[Dict[str, Any]]]:
    """Derive stable analytics series from persisted report observations."""

    dates = [(start_date + timedelta(days=offset)).date() for offset in range(days + 1)]
    daily_counts = {date: 0 for date in dates}
    processing_by_date: Dict[Any, List[int]] = {date: [] for date in dates}
    threat_counts: Dict[str, int] = {}
    quality_buckets = {
        "4.0-5.0": 0,
        "3.0-3.9": 0,
        "2.0-2.9": 0,
        "1.0-1.9": 0,
        "0.0-0.9": 0,
    }
    verdict_counts = {verdict.value: 0 for verdict in EvaluationVerdict}

    for record in records:
        report_date = record.created_at.date()
        if report_date in daily_counts:
            daily_counts[report_date] += 1
            if record.processing_time_ms is not None:
                processing_by_date[report_date].append(record.processing_time_ms)
        if record.threat_type and not contains_virtual_event_promotion(record.threat_type):
            threat_counts[record.threat_type] = threat_counts.get(record.threat_type, 0) + 1
        if record.quality_score is not None:
            score = record.quality_score
            if score >= 4:
                quality_buckets["4.0-5.0"] += 1
            elif score >= 3:
                quality_buckets["3.0-3.9"] += 1
            elif score >= 2:
                quality_buckets["2.0-2.9"] += 1
            elif score >= 1:
                quality_buckets["1.0-1.9"] += 1
            else:
                quality_buckets["0.0-0.9"] += 1
        verdict_counts[record.evaluation_verdict.value] += 1

    threat_total = sum(threat_counts.values())
    quality_total = sum(quality_buckets.values())
    verdict_total = sum(verdict_counts.values())
    return {
        "daily_reports": [
            {"date": date.isoformat(), "count": daily_counts[date]} for date in dates
        ],
        "threat_type_distribution": [
            {
                "threat_type": threat_type,
                "count": count,
                "percentage": (count / threat_total * 100) if threat_total else 0.0,
            }
            for threat_type, count in sorted(
                threat_counts.items(), key=lambda item: (-item[1], item[0])
            )[:10]
        ],
        "quality_score_distribution": [
            {
                "range": label,
                "count": count,
                "percentage": (count / quality_total * 100) if quality_total else 0.0,
            }
            for label, count in quality_buckets.items()
        ],
        "evaluation_verdict_distribution": [
            {
                "verdict": verdict,
                "count": count,
                "percentage": (count / verdict_total * 100) if verdict_total else 0.0,
            }
            for verdict, count in verdict_counts.items()
        ],
        "processing_time_trends": [
            {
                "date": date.isoformat(),
                "avg_time_ms": (
                    sum(processing_by_date[date]) / len(processing_by_date[date])
                    if processing_by_date[date]
                    else 0.0
                ),
            }
            for date in dates
        ],
    }


def _verdict_overview_counts(records: List[ReportAnalyticsRecord]) -> Dict[str, Any]:
    verdicts = [record.evaluation_verdict for record in records]
    gate_passed_reports = sum(v is EvaluationVerdict.PASS for v in verdicts)
    gate_needs_enhancement_reports = sum(v is EvaluationVerdict.NEEDS_ENHANCEMENT for v in verdicts)
    gate_failed_reports = sum(v is EvaluationVerdict.FAIL for v in verdicts)
    evaluated_v2_reports = (
        gate_passed_reports + gate_needs_enhancement_reports + gate_failed_reports
    )
    legacy_likert_reports = sum(v is EvaluationVerdict.LEGACY_LIKERT for v in verdicts)
    rubric_pass_rate = (
        gate_passed_reports / evaluated_v2_reports if evaluated_v2_reports > 0 else None
    )
    return {
        "evaluated_v2_reports": evaluated_v2_reports,
        "gate_passed_reports": gate_passed_reports,
        "gate_needs_enhancement_reports": gate_needs_enhancement_reports,
        "gate_failed_reports": gate_failed_reports,
        "legacy_likert_reports": legacy_likert_reports,
        "rubric_pass_rate": rubric_pass_rate,
    }


# Stored quality scores are the evaluator's weighted mean of 0-5 rubric scores.
QUALITY_SCORE_MIN = 0.0
QUALITY_SCORE_MAX = 5.0
# Two-sided 95% intervals for per-route mean quality.
ROUTE_QUALITY_DELTA = 0.05


def build_route_performance(records: List[ReportAnalyticsRecord]) -> List[Dict[str, Any]]:
    """Compare reader-visible quality and latency by recorded generation route.

    Each scored route carries a distribution-free (Hoeffding) 95% interval for
    its mean quality, and names the routes whose intervals do not overlap, so
    small samples are not read as a route ranking.
    """

    grouped: Dict[str, List[ReportAnalyticsRecord]] = {
        "primary": [],
        "fallback": [],
        "legacy_aggregate": [],
        "unrecorded": [],
    }
    for record in records:
        if record.status is not ReportStatus.COMPLETED:
            continue
        if record.generation_route_scope is GenerationRouteScope.LEGACY_AGGREGATE:
            route = "legacy_aggregate"
        elif record.generation_route_scope is GenerationRouteScope.SYNTHESIS:
            route = (
                "fallback"
                if record.generation_used_fallback is True
                else "primary" if record.generation_used_fallback is False else "unrecorded"
            )
        else:
            route = "unrecorded"
        grouped[route].append(record)

    intervals: Dict[str, tuple[float, float]] = {}
    pass_rate_intervals: Dict[str, tuple[float, float]] = {}
    results = []
    for route, route_records in grouped.items():
        quality_scores = [
            record.quality_score for record in route_records if record.quality_score is not None
        ]
        processing_times = [
            record.processing_time_ms
            for record in route_records
            if record.processing_time_ms is not None
        ]
        avg_quality: Optional[float] = None
        quality_half_width: Optional[float] = None
        if quality_scores:
            avg_quality = sum(quality_scores) / len(quality_scores)
            quality_half_width = half_width(len(quality_scores), ROUTE_QUALITY_DELTA) * (
                QUALITY_SCORE_MAX - QUALITY_SCORE_MIN
            )
            intervals[route] = (
                max(QUALITY_SCORE_MIN, avg_quality - quality_half_width),
                min(QUALITY_SCORE_MAX, avg_quality + quality_half_width),
            )
        v2_verdicts = [
            record.evaluation_verdict
            for record in route_records
            if record.evaluation_verdict
            in (
                EvaluationVerdict.PASS,
                EvaluationVerdict.NEEDS_ENHANCEMENT,
                EvaluationVerdict.FAIL,
            )
        ]
        evaluated_v2_count = len(v2_verdicts)
        gate_passed_count = sum(verdict is EvaluationVerdict.PASS for verdict in v2_verdicts)
        pass_rate: Optional[float] = None
        pass_rate_half_width: Optional[float] = None
        if evaluated_v2_count > 0:
            pass_rate = gate_passed_count / evaluated_v2_count
            pass_rate_half_width = half_width(evaluated_v2_count, ROUTE_QUALITY_DELTA)
            pass_rate_intervals[route] = (
                max(0.0, pass_rate - pass_rate_half_width),
                min(1.0, pass_rate + pass_rate_half_width),
            )
        results.append(
            {
                "route": route,
                "report_count": len(route_records),
                "scored_report_count": len(quality_scores),
                "runtime_recorded_count": len(processing_times),
                "avg_quality_score": avg_quality,
                "avg_processing_time_ms": (
                    sum(processing_times) / len(processing_times) if processing_times else None
                ),
                "quality_half_width": quality_half_width,
                "quality_interval": list(intervals[route]) if route in intervals else None,
                "distinguishable_from": [],
                "evaluated_v2_count": evaluated_v2_count,
                "gate_passed_count": gate_passed_count,
                "pass_rate": pass_rate,
                "pass_rate_half_width": pass_rate_half_width,
                "pass_rate_interval": (
                    list(pass_rate_intervals[route]) if route in pass_rate_intervals else None
                ),
                "pass_rate_distinguishable_from": [],
            }
        )

    for result in results:
        interval = intervals.get(result["route"])
        if interval is not None:
            result["distinguishable_from"] = [
                other
                for other, (other_low, other_high) in intervals.items()
                if other != result["route"]
                and (other_high < interval[0] or other_low > interval[1])
            ]
        pr_interval = pass_rate_intervals.get(result["route"])
        if pr_interval is not None:
            result["pass_rate_distinguishable_from"] = [
                other
                for other, (other_low, other_high) in pass_rate_intervals.items()
                if other != result["route"]
                and (other_high < pr_interval[0] or other_low > pr_interval[1])
            ]
    return results


def build_generation_failure_breakdown(
    records: List[ReportAnalyticsRecord],
) -> List[Dict[str, Any]]:
    """Expose falsifiable failure clusters by cause, stage, route, and UTC hour."""

    grouped: Dict[str, List[ReportAnalyticsRecord]] = {}
    for record in records:
        if record.status is not ReportStatus.FAILED:
            continue
        code = (
            record.generation_error_code.value
            if record.generation_error_code is not None
            else GenerationErrorCode.UNKNOWN.value
        )
        grouped.setdefault(code, []).append(record)

    breakdown: List[Dict[str, Any]] = []
    for code, failures in sorted(grouped.items(), key=lambda item: (-len(item[1]), item[0])):
        stages: Dict[str, int] = {}
        routes = {"primary": 0, "fallback": 0, "unrecorded": 0}
        utc_hours: Dict[str, int] = {}
        for failure in failures:
            stage = (
                failure.generation_failure_stage.value
                if failure.generation_failure_stage is not None
                else "unrecorded"
            )
            stages[stage] = stages.get(stage, 0) + 1
            route = (
                "fallback"
                if failure.generation_used_fallback is True
                else "primary" if failure.generation_used_fallback is False else "unrecorded"
            )
            routes[route] += 1
            hour = f"{failure.created_at.astimezone(timezone.utc).hour:02d}:00"
            utc_hours[hour] = utc_hours.get(hour, 0) + 1
        breakdown.append(
            {
                "error_code": code,
                "report_count": len(failures),
                "stages": stages,
                "routes": routes,
                "utc_hours": utc_hours,
            }
        )
    return breakdown


RECENT_ACTIVITY_SCAN_LIMIT = 100


ReportRow = dict[str, Any]
ProjectCollection = Callable[[list[ReportRow]], tuple[list[tuple[ReportRow, ReportRow]], int]]


class ReportAnalytics:
    """Build analytics and recent activity from the same scoped storage service."""

    def __init__(
        self,
        reports: ReportStorageService,
        project_collection: ProjectCollection,
        checked_reports: CheckedReports | None = None,
    ):
        self.reports = reports
        self.project_collection = project_collection
        self.checked_reports = checked_reports

    def recent_report_fields(
        self,
        *,
        limit: int,
        stored_total: int,
        user_id: Optional[str],
        session: Any = None,
    ) -> tuple[list[tuple[Dict[str, Any], Dict[str, Any]]], int, bool]:
        """Fill a feed from at most 100 stored rows; disclose an incomplete scan."""
        visible: list[tuple[Dict[str, Any], Dict[str, Any]]] = []
        excluded_count = 0
        offset = 0
        scan_limit = min(stored_total, RECENT_ACTIVITY_SCAN_LIMIT)
        while len(visible) < limit and offset < scan_limit:
            remaining = min(limit - len(visible), scan_limit - offset)
            list_kwargs: Dict[str, Any] = {
                "limit": remaining,
                "offset": offset,
                "sort_by": "created_at",
                "sort_order": "desc",
                "user_id": user_id,
            }
            if session is not None:
                list_kwargs["session"] = session
                list_kwargs["checked_reports"] = self.checked_reports
            rows = self.reports.list_reports(**list_kwargs)
            if not rows:
                return visible, excluded_count, False
            projected, excluded = self.project_collection(rows)
            visible.extend(projected)
            excluded_count += excluded
            offset += len(rows)
            if len(rows) < remaining:
                return visible, excluded_count, False
        return visible, excluded_count, len(visible) < limit and offset < stored_total

    def _count_report_windows(
        self,
        *,
        user_id: Optional[str],
        windows: Dict[str, Dict[str, Any]],
    ) -> Dict[str, int]:
        """Batch window counts in one SQL call when ReportStorageService exposes count_report_windows."""

        batched_counter = getattr(self.reports, "count_report_windows", None)
        if (
            type(self.reports) is ReportStorageService
            and "count_reports" not in vars(self.reports)
            and callable(batched_counter)
        ):
            counts = batched_counter(user_id=user_id, windows=windows)
            return {name: int(counts[name]) for name in windows}
        return {
            name: self.reports.count_reports(user_id=user_id, **filters)
            for name, filters in windows.items()
        }

    def _use_batched_dashboard_aggregates(self) -> bool:
        """Use consolidated get_dashboard_aggregates unless aggregate methods are patched on the service."""

        if type(self.reports) is not ReportStorageService:
            return False
        patched_methods = {
            "count_reports",
            "count_report_windows",
            "get_threat_type_stats",
            "get_quality_score_distribution",
            "list_analytics_records",
            "get_dashboard_review_counts",
        }
        if any(name in vars(self.reports) for name in patched_methods):
            return False
        return callable(getattr(self.reports, "get_dashboard_aggregates", None))

    def _use_shared_dashboard_session(self) -> bool:
        """Share one read session across dashboard aggregates and recent activity when unpatched."""

        return (
            self._use_batched_dashboard_aggregates()
            and "list_reports" not in vars(self.reports)
            and "get_dashboard_aggregates" not in vars(self.reports)
            and getattr(self.reports, "db_manager", None) is not None
            and callable(getattr(self.reports, "read_session", None))
        )

    def _use_shared_overview_session(self) -> bool:
        """Share one read session across overview windows, analytics records, and recent activity."""

        if type(self.reports) is not ReportStorageService:
            return False
        patched_methods = {
            "count_reports",
            "count_report_windows",
            "list_analytics_records",
            "list_reports",
        }
        if any(name in vars(self.reports) for name in patched_methods):
            return False
        return (
            getattr(self.reports, "db_manager", None) is not None
            and callable(getattr(self.reports, "read_session", None))
            and callable(getattr(self.reports, "count_report_windows", None))
        )

    def _dashboard_review_counts(self, *, user_id: Optional[str]) -> Dict[str, Any]:
        """Compute dashboard scored, attention, and v2 verdict totals in SQL when available."""

        review_counter = getattr(self.reports, "get_dashboard_review_counts", None)
        if (
            type(self.reports) is ReportStorageService
            and "list_analytics_records" not in vars(self.reports)
            and callable(review_counter)
        ):
            counts = review_counter(user_id=user_id)
            gate_passed = int(counts.get("gate_passed_reports", 0))
            gate_needs_enhancement = int(counts.get("gate_needs_enhancement_reports", 0))
            gate_failed = int(counts.get("gate_failed_reports", 0))
            evaluated_v2 = int(
                counts.get(
                    "evaluated_v2_reports",
                    gate_passed + gate_needs_enhancement + gate_failed,
                )
            )
            rubric_pass_rate = counts.get("rubric_pass_rate")
            if rubric_pass_rate is None and evaluated_v2 > 0:
                rubric_pass_rate = gate_passed / evaluated_v2
            return {
                "scored_reports": int(counts["scored_reports"]),
                "needs_attention_reports": int(counts["needs_attention_reports"]),
                "evaluated_v2_reports": evaluated_v2,
                "gate_passed_reports": gate_passed,
                "gate_needs_enhancement_reports": gate_needs_enhancement,
                "gate_failed_reports": gate_failed,
                "legacy_likert_reports": int(counts.get("legacy_likert_reports", 0)),
                "rubric_pass_rate": rubric_pass_rate,
            }

        records = self.reports.list_analytics_records(
            created_after=datetime(1970, 1, 1, tzinfo=timezone.utc),
            user_id=user_id,
        )
        scored_reports = sum(record.quality_score is not None for record in records)
        needs_attention_reports = sum(
            analytics_review_status(record)
            in (ReviewStatus.NEEDS_ATTENTION, ReviewStatus.NEEDS_EVALUATION)
            for record in records
        )
        return {
            "scored_reports": scored_reports,
            "needs_attention_reports": needs_attention_reports,
            **_verdict_overview_counts(records),
        }

    def overview(self, *, user_id: str | None, time_range: str) -> Dict[str, Any]:
        days_map = {"7d": 7, "30d": 30, "90d": 90}
        if time_range not in days_map:
            raise ValueError(f"Unsupported analytics time_range: {time_range!r}")
        days = days_map[time_range]
        now = datetime.now(timezone.utc)
        start_date = now - timedelta(days=days)
        yesterday = now - timedelta(days=1)
        week_ago = now - timedelta(days=7)
        overview_windows: Dict[str, Dict[str, Any]] = {
            "total_reports": {},
            "reports_last_24h": {"created_after": yesterday},
            "reports_last_7d": {"created_after": week_ago},
            "reports_in_period": {"created_after": start_date},
            "unresolved_reports": {
                "created_after": start_date,
                "requires_action": True,
            },
            "accepted_reports": {
                "created_after": start_date,
                "analyst_dispositions": [AnalystDisposition.ACCEPTED],
            },
        }
        if self._use_shared_overview_session():
            with self.reports.read_session() as session:
                raw_counts = self.reports.count_report_windows(
                    user_id=user_id,
                    windows=overview_windows,
                    session=session,
                )
                counts = {name: int(raw_counts[name]) for name in overview_windows}
                total_reports = counts["total_reports"]
                records = self.reports.list_analytics_records(
                    created_after=start_date,
                    user_id=user_id,
                    session=session,
                )
                projected, excluded_count, scan_limited = self.recent_report_fields(
                    limit=10,
                    stored_total=total_reports,
                    user_id=user_id,
                    session=session,
                )
        else:
            counts = self._count_report_windows(
                user_id=user_id,
                windows=overview_windows,
            )
            total_reports = counts["total_reports"]
            records = self.reports.list_analytics_records(created_after=start_date, user_id=user_id)
            projected, excluded_count, scan_limited = self.recent_report_fields(
                limit=10, stored_total=total_reports, user_id=user_id
            )

        quality_scores = [
            record.quality_score for record in records if record.quality_score is not None
        ]
        processing_times = [
            record.processing_time_ms for record in records if record.processing_time_ms is not None
        ]
        avg_quality = sum(quality_scores) / len(quality_scores) if quality_scores else None
        avg_processing_time = (
            sum(processing_times) / len(processing_times) if processing_times else None
        )
        trends = build_analytics_trends(records, start_date=start_date, days=days)
        threat_distribution = trends["threat_type_distribution"]
        most_common_threat = (
            threat_distribution[0]["threat_type"] if threat_distribution else "unknown"
        )
        terminal_records = [
            record
            for record in records
            if record.status in (ReportStatus.COMPLETED, ReportStatus.FAILED)
        ]
        generation_completion_rate = (
            sum(record.status is ReportStatus.COMPLETED for record in terminal_records)
            / len(terminal_records)
            if terminal_records
            else None
        )
        review_states = [analytics_review_status(record) for record in records]
        verdict_overview = _verdict_overview_counts(records)

        recent_activity = [
            {
                "id": report["id"],
                "tool_name": report["tool_name"],
                "quality_score": report.get("quality_score"),
                "processing_time_ms": report.get("processing_time_ms"),
                "created_at": report["created_at"],
                "threat_type": report.get("threat_type"),
                "generation_used_fallback": generation_fallback_state(
                    report.get("synthesis_route") or report.get("generation_route")
                ),
                "generation_route_scope": derive_generation_route_scope(
                    synthesis_route=report.get("synthesis_route"),
                    generation_route=report.get("generation_route"),
                ),
                "evaluation_status": fields["evaluation_status"],
                "evaluation_verdict": fields["evaluation_verdict"],
                "checks_passed": fields["checks_passed"],
                "checks_total": fields["checks_total"],
                "blocking_failures": fields["blocking_failures"],
                "review_status": fields["review_status"],
                "analyst_disposition": fields["analyst_disposition"],
                "eligible_for_judgment": fields["eligible_for_judgment"],
                "status": fields["status"],
            }
            for report, fields in projected
        ]

        return {
            "overview": {
                "total_reports": total_reports,
                "reports_last_24h": counts["reports_last_24h"],
                "reports_last_7d": counts["reports_last_7d"],
                "reports_in_period": counts["reports_in_period"],
                "avg_quality_score": avg_quality,
                "avg_processing_time_ms": avg_processing_time,
                "most_common_threat_type": most_common_threat,
                "generation_completion_rate": generation_completion_rate,
                "terminal_reports": len(terminal_records),
                "scored_reports": len(quality_scores),
                "unscored_reports": len(records) - len(quality_scores),
                "evaluation_failed_reports": sum(
                    record.evaluation_status is EvaluationStatus.FAILED for record in records
                ),
                "generation_failed_reports": sum(
                    record.status is ReportStatus.FAILED for record in records
                ),
                "reviewable_reports": sum(
                    state is ReviewStatus.REVIEWABLE for state in review_states
                ),
                "needs_attention_reports": sum(
                    state in (ReviewStatus.NEEDS_ATTENTION, ReviewStatus.NEEDS_EVALUATION)
                    for state in review_states
                ),
                "unresolved_reports": counts["unresolved_reports"],
                "accepted_reports": counts["accepted_reports"],
                **verdict_overview,
            },
            "trends": {
                "daily_reports": trends["daily_reports"],
                "threat_type_distribution": threat_distribution,
                "quality_score_distribution": trends["quality_score_distribution"],
                "evaluation_verdict_distribution": trends["evaluation_verdict_distribution"],
                "processing_time_trends": trends["processing_time_trends"],
            },
            "route_performance": build_route_performance(records),
            "judge_calibration": build_judge_calibration(records),
            "generation_failure_breakdown": build_generation_failure_breakdown(records),
            "recent_activity": recent_activity,
            "recent_activity_excluded_count": excluded_count,
            "recent_activity_scan_limited": scan_limited,
        }

    def dashboard(self, *, user_id: str | None) -> Dict[str, Any]:
        week_start = datetime.now(timezone.utc) - timedelta(days=7)
        dashboard_windows = {
            "total_reports": {},
            "runs_this_week": {"created_after": week_start},
            "completed_reports_this_week": {
                "created_after": week_start,
                "statuses": [ReportStatus.COMPLETED],
            },
            "failed_reports_this_week": {
                "created_after": week_start,
                "statuses": [ReportStatus.FAILED],
            },
            "unresolved_reports": {"requires_action": True},
        }
        if self._use_shared_dashboard_session():
            with self.reports.read_session() as session:
                aggregates = self.reports.get_dashboard_aggregates(
                    user_id=user_id,
                    windows=dashboard_windows,
                    session=session,
                )
                counts = aggregates["window_counts"]
                threat_stats = _filter_reader_threat_distribution(aggregates["threat_type_stats"])
                quality_stats = aggregates["quality_score_distribution"]
                review_counts = aggregates["review_counts"]
                total_reports = counts["total_reports"]
                projected, excluded_count, scan_limited = self.recent_report_fields(
                    limit=5,
                    stored_total=total_reports,
                    user_id=user_id,
                    session=session,
                )
        elif self._use_batched_dashboard_aggregates():
            aggregates = self.reports.get_dashboard_aggregates(
                user_id=user_id,
                windows=dashboard_windows,
            )
            counts = aggregates["window_counts"]
            threat_stats = _filter_reader_threat_distribution(aggregates["threat_type_stats"])
            quality_stats = aggregates["quality_score_distribution"]
            review_counts = aggregates["review_counts"]
            total_reports = counts["total_reports"]
            projected, excluded_count, scan_limited = self.recent_report_fields(
                limit=5, stored_total=total_reports, user_id=user_id
            )
        else:
            counts = self._count_report_windows(
                user_id=user_id,
                windows=dashboard_windows,
            )
            threat_stats = scoped_threat_distribution(self.reports, user_id=user_id)
            quality_stats = self.reports.get_quality_score_distribution(user_id=user_id)
            review_counts = self._dashboard_review_counts(user_id=user_id)
            total_reports = counts["total_reports"]
            projected, excluded_count, scan_limited = self.recent_report_fields(
                limit=5, stored_total=total_reports, user_id=user_id
            )

        return {
            "summary": {
                "total_reports": total_reports,
                "runs_this_week": counts["runs_this_week"],
                "completed_reports_this_week": counts["completed_reports_this_week"],
                "failed_reports_this_week": counts["failed_reports_this_week"],
                "avg_quality_score": quality_stats.get("average"),
                "unresolved_reports": counts["unresolved_reports"],
                **review_counts,
            },
            "threat_distribution": threat_stats,
            "quality_distribution": quality_stats.get("distribution", []),
            "recent_activity": [
                {
                    "id": r["id"],
                    "tool_name": r["tool_name"],
                    "created_at": r["created_at"],
                    "quality_score": r.get("quality_score"),
                    "evaluation_status": fields["evaluation_status"],
                    "evaluation_verdict": fields["evaluation_verdict"],
                    "checks_passed": fields["checks_passed"],
                    "checks_total": fields["checks_total"],
                    "blocking_failures": fields["blocking_failures"],
                    "review_status": fields["review_status"],
                    "analyst_disposition": fields["analyst_disposition"],
                    "eligible_for_judgment": fields["eligible_for_judgment"],
                    "status": fields["status"],
                }
                for r, fields in projected
            ],
            "recent_activity_excluded_count": excluded_count,
            "recent_activity_scan_limited": scan_limited,
        }
