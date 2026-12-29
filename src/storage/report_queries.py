"""Read reports, filter options and analytics from the same scoped query model."""

import json
import logging
from collections.abc import Callable, Mapping
from contextlib import contextmanager, nullcontext
from dataclasses import replace
from datetime import datetime
from typing import Any, Dict, List, Optional, Sequence, cast

from sqlalchemy import (
    Select,
    Text,
    and_,
    asc,
    case,
    cast as sql_cast,
    desc,
    func,
    literal,
    literal_column,
    null,
    or_,
    select,
    true,
    union_all,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Query as ORMQuery, Session, contains_eager, defer, with_expression

from src.core.report_content_policy import (
    ARTIFACT_POLICY_ALLOWED,
    ARTIFACT_POLICY_VERSION,
    ArtifactPolicyState,
    ArtifactPolicyStatus,
    load_checked_report,
)
from src.domain.model_routes import generation_fallback_state
from src.domain.report_access import ReportAccessScope, require_report_owner
from src.domain.reports import (
    READER_STATE_VERSION,
    AnalystDisposition,
    EvaluationStatus,
    EvaluationVerdict,
    EvidenceAdmissibilityStatus,
    GenerationErrorCode,
    GenerationStage,
    ReportAnalyticsRecord,
    ReportFilters,
    ReportSortField,
    ReportStatus,
    ReviewStatus,
    SortOrder,
    analytics_review_status,
    coerce_evaluation_status,
    derive_generation_route_scope,
)
from src.domain.state_machines import EvaluationLifecycleState

from .checked_reports import CheckedReports, ReportVersion
from .database import DatabaseManager, open_read_session
from .error_logging import error_text
from .models import (
    Report,
    ReportArtifact,
    ReportDispositionEvent,
    ReportRuntimeDispatch,
    ReportTag,
)
from .s3_manager import S3StorageManager

logger = logging.getLogger(__name__)

_ROW_XMIN = sql_cast(literal_column("reports.xmin"), Text)


def _has_row_versions(session: Any) -> bool:
    return isinstance(session, Session) and session.get_bind().dialect.name == "postgresql"


class ReportQueries:
    """Read operations using the storage service's database and artifact clients."""

    db_manager: DatabaseManager
    s3_manager: S3StorageManager

    def _read_session(self):
        return open_read_session(self.db_manager)

    @contextmanager
    def read_session(self):
        """Open one read-only session to share across multiple read queries."""
        with self._read_session() as session:
            yield session

    @staticmethod
    def _latest_disposition_expression():
        """Return the latest judgment for the report's current evaluation attempt."""

        return (
            select(ReportDispositionEvent.disposition)
            .where(
                ReportDispositionEvent.report_id == Report.id,
                ReportDispositionEvent.evaluation_attempt
                == func.coalesce(Report.evaluation_attempts, 0),
            )
            .order_by(
                ReportDispositionEvent.created_at.desc(),
                ReportDispositionEvent.id.desc(),
            )
            .limit(1)
            .correlate(Report)
            .scalar_subquery()
        )

    @staticmethod
    def _with_markdown_artifact(query: Any) -> Any:
        """Read each report's Markdown decision in the same statement.

        ``Report.artifacts`` then holds only the Markdown row, so never write
        through these reports. PostgreSQL also refuses a row lock on this join.
        """

        # (report_id, kind) is the primary key, so the join never repeats a report.
        return query.outerjoin(
            ReportArtifact,
            and_(ReportArtifact.report_id == Report.id, ReportArtifact.kind == "markdown"),
        ).options(contains_eager(Report.artifacts))

    @staticmethod
    def _with_detail_state(query: Any) -> Any:
        """Read a report with its Markdown decision and whether it has judgments."""

        if not isinstance(query, ORMQuery):
            return query
        has_dispositions = (
            select(ReportDispositionEvent.id)
            .where(ReportDispositionEvent.report_id == Report.id)
            .correlate(Report)
            .exists()
        )
        has_runtime_dispatch = (
            select(ReportRuntimeDispatch.report_id)
            .where(ReportRuntimeDispatch.report_id == Report.id)
            .correlate(Report)
            .exists()
        )
        return ReportQueries._with_markdown_artifact(query).options(
            with_expression(Report.has_dispositions, has_dispositions),
            with_expression(Report.has_runtime_dispatch, has_runtime_dispatch),
            with_expression(Report.read_at, func.now()),
        )

    @staticmethod
    def _evaluation_stalled(report: Any) -> bool:
        """Whether only a manual retry can finish this report's pending evaluation."""

        read_at = getattr(report, "read_at", None)
        # The worker already recovers reports that have a runtime dispatch.
        if read_at is None or report.has_runtime_dispatch is not False:
            return False
        return EvaluationLifecycleState.from_persisted(report).is_stalled(
            updated_at=report.updated_at or report.created_at, now=read_at
        )

    @staticmethod
    def _disposition_histories(
        session: Any, report_ids: Sequence[Any]
    ) -> dict[str, list[ReportDispositionEvent]]:
        """Read every judgment of the given reports, oldest first."""

        # Historical notes remain reader-visible in detail responses, so every
        # collection and export must inspect the same history before admission.
        query = session.query(ReportDispositionEvent).filter(
            ReportDispositionEvent.report_id.in_(report_ids)
        )
        events = query.order_by(
            ReportDispositionEvent.created_at.asc(),
            ReportDispositionEvent.id.asc(),
        ).all()
        by_report: dict[str, list[ReportDispositionEvent]] = {}
        for event in events:
            by_report.setdefault(str(event.report_id), []).append(event)
        return by_report

    @staticmethod
    def _disposition_state(
        history: Sequence[ReportDispositionEvent], evaluation_attempts: int | None
    ) -> Dict[str, Any]:
        """Describe a report's judgments relative to its current evaluation attempt."""

        current_attempt = int(evaluation_attempts or 0)
        current_events = [event for event in history if event.evaluation_attempt == current_attempt]
        current_event = current_events[-1] if current_events else None
        return {
            "analyst_disposition": (
                current_event.disposition
                if current_event is not None
                else AnalystDisposition.UNREVIEWED.value
            ),
            "current_disposition": (
                current_event.to_dict(current_evaluation_attempt=current_attempt)
                if current_event is not None
                else None
            ),
            "disposition_history": [
                event.to_dict(current_evaluation_attempt=current_attempt) for event in history
            ],
        }

    @staticmethod
    def _attach_disposition_state(
        session: Any,
        reports: Sequence[Report],
        histories: Mapping[str, Sequence[ReportDispositionEvent]] | None = None,
    ) -> list[Dict[str, Any]]:
        """Build a complete policy snapshot without mutating stored rows or judgments."""

        if not reports:
            return []
        if histories is None:
            judged_ids = [
                report.id
                for report in reports
                if getattr(report, "has_dispositions", None) is not False
            ]
            histories = (
                ReportQueries._disposition_histories(session, judged_ids) if judged_ids else {}
            )

        projected: list[Dict[str, Any]] = []
        for report in reports:
            report_dict = report.to_dict()
            # Detail and download still read the object; collections use the
            # stored artifact policy decision instead.
            markdown_artifact = next(
                (
                    artifact
                    for artifact in (getattr(report, "artifacts", None) or [])
                    if artifact.kind == "markdown" and artifact.s3_key == report.markdown_s3_key
                ),
                None,
            )
            markdown_policy_state: ArtifactPolicyState | None = None
            if markdown_artifact is not None and markdown_artifact.s3_key:
                try:
                    parsed_status = ArtifactPolicyStatus(markdown_artifact.policy_status)
                except ValueError:
                    parsed_status = ArtifactPolicyStatus.UNKNOWN
                markdown_policy_state = ArtifactPolicyState(
                    s3_key=markdown_artifact.s3_key,
                    status=parsed_status,
                    policy_version=int(markdown_artifact.policy_version or 0),
                )
            report_dict["_markdown_s3_key"] = report.markdown_s3_key
            report_dict["_markdown_policy_status"] = (
                markdown_artifact.policy_status if markdown_artifact is not None else None
            )
            report_dict["_markdown_policy_version"] = (
                int(markdown_artifact.policy_version or 0)
                if markdown_artifact is not None
                else None
            )
            report_dict["_markdown_artifact_policy"] = markdown_policy_state
            report_dict["_evaluation_stalled"] = ReportQueries._evaluation_stalled(report)
            report_dict.update(
                ReportQueries._disposition_state(
                    histories.get(str(report.id), []), cast(Any, report).evaluation_attempts
                )
            )
            projected.append(report_dict)
        return projected

    @staticmethod
    def _from_evaluation(read: Callable[[Any], Any]) -> Any:
        """Build one value from several fields of the evaluation while decoding it once.

        PostgreSQL decompresses a stored evaluation again for each ``->`` or ``->>``. Here
        they read a decoded copy, and the OFFSET stops the planner from inlining it.
        """

        copy = func.jsonb_path_query_first(
            Report.quality_assessment, literal_column("'$'"), type_=JSONB
        )
        decoded = select(copy.label("evaluation")).correlate(Report).offset(0).subquery()
        return select(read(decoded.c.evaluation)).scalar_subquery()

    @classmethod
    def _evaluation_verdict_sql(cls) -> Any:
        """Name each report's verdict. Use it once per row: each use decodes the evaluation."""

        def recorded(evaluation: Any) -> Any:
            verdict = evaluation["verdict"].astext
            gate_verdicts = [
                EvaluationVerdict.PASS.value,
                EvaluationVerdict.NEEDS_ENHANCEMENT.value,
                EvaluationVerdict.FAIL.value,
            ]
            is_v2 = evaluation["evaluation_schema_version"].astext == "2"
            return case((and_(is_v2, verdict.in_(gate_verdicts)), verdict))

        without_gate_verdict = case(
            (Report.quality_score.is_not(None), EvaluationVerdict.LEGACY_LIKERT.value),
            else_=EvaluationVerdict.UNRECORDED.value,
        )
        finished = or_(
            Report.evaluation_status.is_(None),
            Report.evaluation_status == EvaluationStatus.COMPLETED.value,
        )
        return case(
            (finished, func.coalesce(cls._from_evaluation(recorded), without_gate_verdict)),
            else_=EvaluationVerdict.UNRECORDED.value,
        )

    @classmethod
    def _report_sort_key(cls, sort_by: str) -> Any:
        try:
            sort_field = ReportSortField(sort_by)
        except ValueError:
            sort_field = ReportSortField.CREATED_AT

        if sort_field is ReportSortField.EVALUATION_VERDICT:
            return case(
                {
                    EvaluationVerdict.PASS.value: 4,
                    EvaluationVerdict.NEEDS_ENHANCEMENT.value: 3,
                    EvaluationVerdict.FAIL.value: 2,
                    EvaluationVerdict.LEGACY_LIKERT.value: 1,
                },
                value=cls._evaluation_verdict_sql(),
                else_=None,
            )
        return getattr(Report, sort_field.value)

    @staticmethod
    def _in_sort_order(sort_key: Any, sort_order: str) -> Any:
        try:
            direction = SortOrder(sort_order.lower())
        except ValueError:
            direction = SortOrder.DESCENDING

        if direction is SortOrder.ASCENDING:
            return asc(sort_key).nulls_last()

        return desc(sort_key).nulls_last()

    @classmethod
    def _report_sort_expression(cls, sort_by: str, sort_order: str) -> Any:
        return cls._in_sort_order(cls._report_sort_key(sort_by), sort_order)

    @classmethod
    def _report_ordering(cls, filters: ReportFilters, rows: Any = None) -> tuple[Any, ...]:
        """Order ties newest first, then by ID, so pages never repeat or skip a report.

        ``rows`` are the columns of a subquery that already holds each ``sort_key``.
        """

        if rows is None:
            sort_key, rows = cls._report_sort_key(filters.sort_by), Report
        else:
            sort_key = rows.sort_key
        return (
            cls._in_sort_order(sort_key, filters.sort_order),
            rows.created_at.desc().nulls_last(),
            rows.id,
        )

    @classmethod
    def _report_filter_expressions(
        cls,
        filters: ReportFilters,
        *,
        include_content_policy: bool = True,
        include_user_id: bool = True,
    ) -> tuple:
        """Build the shared SQL predicates used by list and count queries."""

        expressions = []
        if include_user_id and filters.user_id:
            expressions.append(Report.user_id == filters.user_id)
        if filters.category:
            expressions.append(Report.category == filters.category)
        if filters.threat_type:
            expressions.append(Report.threat_type == filters.threat_type)
        if filters.threat_types:
            expressions.append(Report.threat_type.in_(filters.threat_types))
        if filters.min_quality_score is not None:
            expressions.append(Report.quality_score >= filters.min_quality_score)
        if filters.search_query:
            pattern = f"%{filters.search_query}%"
            expressions.append(
                or_(
                    Report.tool_name.ilike(pattern),
                    Report.category.ilike(pattern),
                    Report.threat_type.ilike(pattern),
                )
            )
        if filters.tags:
            expressions.append(Report.search_tags.contains(list(filters.tags)))
        if filters.statuses:
            expressions.append(Report.status.in_([status.value for status in filters.statuses]))
        if filters.review_statuses:
            expressions.append(
                Report.review_status.in_([status.value for status in filters.review_statuses])
            )
        if filters.evaluation_verdicts:
            requested_verdicts = dict.fromkeys(filters.evaluation_verdicts)
            if set(requested_verdicts) == {EvaluationVerdict.LEGACY_LIKERT}:
                # Only scored reports qualify, so skip the others without decoding them.
                expressions.append(Report.quality_score.is_not(None))
            expressions.append(
                cls._evaluation_verdict_sql().in_([verdict.value for verdict in requested_verdicts])
            )
        latest_disposition = cls._latest_disposition_expression()
        if filters.analyst_dispositions:
            requested = set(filters.analyst_dispositions)
            stored = [
                disposition.value
                for disposition in requested
                if disposition is not AnalystDisposition.UNREVIEWED
            ]
            includes_unreviewed = AnalystDisposition.UNREVIEWED in requested
            if includes_unreviewed and stored:
                expressions.append(
                    or_(latest_disposition.is_(None), latest_disposition.in_(stored))
                )
            elif includes_unreviewed:
                expressions.append(latest_disposition.is_(None))
            else:
                expressions.append(latest_disposition.in_(stored))
        if filters.requires_action:
            expressions.append(
                or_(
                    Report.review_status.in_(
                        [
                            ReviewStatus.GENERATION_FAILED.value,
                            ReviewStatus.NEEDS_EVALUATION.value,
                        ]
                    ),
                    and_(
                        Report.review_status.in_(
                            [
                                ReviewStatus.NEEDS_ATTENTION.value,
                                ReviewStatus.REVIEWABLE.value,
                            ]
                        ),
                        or_(
                            latest_disposition.is_(None),
                            latest_disposition == AnalystDisposition.NEEDS_REVISION.value,
                        ),
                    ),
                )
            )
        if filters.eligible_for_handoff:
            # Stored at write time by the domain rules; never re-encoded here.
            expressions.append(Report.eligible_for_handoff.is_(True))
        if include_content_policy:
            # The stored content-policy decision replaces per-read object downloads.
            expressions.append(cls._content_policy_allows())
        if filters.created_after:
            expressions.append(Report.created_at >= filters.created_after)
        return tuple(expressions)

    @staticmethod
    def _content_policy_allows():
        """Withhold rows whose current Markdown has no ``allowed`` policy decision.

        ``excluded``, ``unknown`` (unreadable at reconciliation), and a missing
        decision for the current key all fail closed; reconciliation re-reads
        ``unknown`` artifacts.
        """

        return or_(
            Report.markdown_s3_key.is_(None),
            select(ReportArtifact.report_id)
            .where(
                ReportArtifact.report_id == Report.id,
                ReportArtifact.kind == "markdown",
                ReportArtifact.s3_key == Report.markdown_s3_key,
                ReportArtifact.policy_status == ARTIFACT_POLICY_ALLOWED.value,
                ReportArtifact.policy_version == ARTIFACT_POLICY_VERSION,
            )
            .correlate(Report)
            .exists(),
        )

    @staticmethod
    def _coerce_report_filters(
        *,
        category: Optional[str] = None,
        threat_type: Optional[str] = None,
        threat_types: Optional[List[str]] = None,
        min_quality_score: Optional[float] = None,
        search_query: Optional[str] = None,
        tags: Optional[List[str]] = None,
        statuses: Optional[Sequence[ReportStatus | str]] = None,
        review_statuses: Optional[Sequence[ReviewStatus | str]] = None,
        evaluation_verdicts: Optional[Sequence[EvaluationVerdict | str]] = None,
        analyst_dispositions: Optional[Sequence[AnalystDisposition | str]] = None,
        requires_action: bool = False,
        eligible_for_handoff: bool = False,
        created_after: Optional[datetime] = None,
        user_id: Optional[str] = None,
        sort_by: str = "created_at",
        sort_order: str = "desc",
    ) -> ReportFilters:
        """Normalize the legacy keyword surface into one immutable query value."""

        try:
            sort_field = ReportSortField(sort_by)
        except ValueError:
            sort_field = ReportSortField.CREATED_AT
        try:
            direction = SortOrder(sort_order.lower())
        except ValueError:
            direction = SortOrder.DESCENDING

        return ReportFilters(
            category=category,
            threat_type=threat_type,
            threat_types=tuple(threat_types or ()),
            min_quality_score=min_quality_score,
            search_query=search_query,
            tags=tuple(tags or ()),
            statuses=tuple(ReportStatus(value) for value in statuses or ()),
            review_statuses=tuple(ReviewStatus(value) for value in review_statuses or ()),
            evaluation_verdicts=tuple(
                EvaluationVerdict(value) for value in evaluation_verdicts or ()
            ),
            analyst_dispositions=tuple(
                AnalystDisposition(value) for value in analyst_dispositions or ()
            ),
            requires_action=requires_action,
            eligible_for_handoff=eligible_for_handoff,
            created_after=created_after,
            user_id=user_id,
            sort_by=sort_field,
            sort_order=direction,
        )

    def get_report(
        self,
        report_id: str,
        include_content: bool = False,
        *,
        owner_user_id: str | ReportAccessScope,
    ) -> Optional[Dict[str, Any]]:
        """Get report by ID with optional content loading"""
        try:
            with self._read_session() as session:
                query = session.query(Report).filter(Report.id == report_id)
                owner = require_report_owner(owner_user_id)
                if owner is not None:
                    query = query.filter(Report.user_id == owner)
                report = self._with_detail_state(query).first()

                if not report:
                    return None

                report_dict = self._attach_disposition_state(session, [report])[0]
                markdown_key = cast(str | None, report.markdown_s3_key)
                trace_key = cast(str | None, report.trace_s3_key)

            # Load content from S3 after closing the database session.
            if include_content:
                if markdown_key:
                    try:
                        report_dict["markdown_content"] = self.s3_manager.download_content(
                            markdown_key
                        )
                    except Exception as e:
                        logger.warning(f"Could not load markdown content: {e}")

                if trace_key:
                    try:
                        trace_content = self.s3_manager.download_content(trace_key)
                        report_dict["trace_data"] = json.loads(trace_content)
                    except Exception as e:
                        logger.warning(f"Could not load trace data: {e}")

            return report_dict

        except Exception as e:
            logger.error(f"Error getting report {report_id!r}: {error_text(e)}")
            raise

    def get_reports_batch(
        self,
        report_ids: Sequence[str],
        include_content: bool = False,
        *,
        owner_user_id: str | ReportAccessScope,
    ) -> List[Dict[str, Any]]:
        """Fetch multiple reports in requested order using batched SQL queries."""
        owner = require_report_owner(owner_user_id)
        unique_ids = list(dict.fromkeys(report_ids))
        if not unique_ids:
            return []
        try:
            with self._read_session() as session:
                query = session.query(Report).filter(Report.id.in_(unique_ids))
                if owner is not None:
                    query = query.filter(Report.user_id == owner)
                rows = query.all()
                if not rows:
                    return []

                reports_by_id = {str(report.id): report for report in rows}
                reports_by_lower_id = {rid.lower(): report for rid, report in reports_by_id.items()}
                ordered_reports: list[Report] = []
                seen_ids: set[str] = set()
                for report_id in unique_ids:
                    matched = reports_by_id.get(report_id) or reports_by_lower_id.get(
                        report_id.lower()
                    )
                    if matched is None:
                        continue
                    canonical_id = str(matched.id)
                    if canonical_id in seen_ids:
                        continue
                    seen_ids.add(canonical_id)
                    ordered_reports.append(matched)

                if not ordered_reports:
                    return []

                projected = self._attach_disposition_state(session, ordered_reports)
                content_keys = [
                    (
                        cast(str | None, report.markdown_s3_key),
                        cast(str | None, report.trace_s3_key),
                    )
                    for report in ordered_reports
                ]

            # Load content from S3 after closing the database session.
            if include_content:
                for (markdown_key, trace_key), report_dict in zip(content_keys, projected):
                    if markdown_key:
                        try:
                            report_dict["markdown_content"] = self.s3_manager.download_content(
                                markdown_key
                            )
                        except Exception as e:
                            logger.warning(f"Could not load markdown content: {e}")

                    if trace_key:
                        try:
                            trace_content = self.s3_manager.download_content(trace_key)
                            report_dict["trace_data"] = json.loads(trace_content)
                        except Exception as e:
                            logger.warning(f"Could not load trace data: {e}")

            return projected

        except Exception as e:
            logger.error(f"Error getting reports batch: {error_text(e)}")
            raise

    def _query_reports(
        self,
        session: Session,
        filters: ReportFilters,
        *,
        limit: int,
        offset: int,
        checked_reports: CheckedReports | None = None,
        with_total: bool = False,
    ) -> tuple[List[Dict[str, Any]], int | None]:
        """Read one page, and with ``with_total`` the total if the page statement has it."""

        if checked_reports is not None and _has_row_versions(session):
            page = self._query_reports_by_version(
                session,
                filters,
                checked_reports,
                limit=limit,
                offset=offset,
                with_total=with_total,
            )
            if page is not None:
                return page

        query = session.query(Report)
        if isinstance(query, ORMQuery):
            query = query.options(defer(cast(Any, Report.ml_techniques)))
        query = query.filter(*self._report_filter_expressions(filters))

        query = query.order_by(*self._report_ordering(filters))

        # Apply pagination
        query = query.offset(offset).limit(limit)

        reports = query.all()
        return self._attach_disposition_state(session, reports), None

    def _query_reports_by_version(
        self,
        session: Session,
        filters: ReportFilters,
        checked_reports: CheckedReports,
        *,
        limit: int,
        offset: int,
        with_total: bool,
    ) -> tuple[List[Dict[str, Any]], int | None] | None:
        """Read a page, loading full records only for versions not checked before.

        One statement returns the page, its judgments and the total. The total is ``None``
        when it was not asked for, or when the page has no report to carry it.

        A checked report carries its judgments and ``_checked_report``. Its Markdown
        decision is current because the page statement filters on it. Returns ``None``
        when a report changed between the statements; one statement must then read the page.
        """

        expressions = self._report_filter_expressions(filters)
        # The page and the total read the same filtered rows, so PostgreSQL stores those rows
        # once. They hold only what orders them: with a wide column such as
        # quality_assessment, a large account would not fit in memory.
        matching = (
            select(
                Report.id,
                Report.created_at,
                self._report_sort_key(filters.sort_by).label("sort_key"),
            )
            .where(*expressions)
            .cte("matching")
        )
        page_rows = (
            select(matching)
            .order_by(*self._report_ordering(filters, matching.c))
            .offset(offset)
            .limit(limit)
            .subquery("page_rows")
        )
        total = select(func.count()).select_from(matching).scalar_subquery()
        # Judgments are sorted by this position, which is cheaper than by the three columns
        # behind it.
        page = select(
            page_rows.c.id,
            func.row_number()
            .over(order_by=self._report_ordering(filters, page_rows.c))
            .label("position"),
            (total if with_total else null()).label("total"),
        ).subquery("page")
        # Joining the finished page keeps judgments of any other report out of reach.
        rows = session.execute(
            select(
                Report.id,
                Report.evaluation_attempts,
                _ROW_XMIN.label("xmin"),
                page.c.total,
                ReportDispositionEvent,
            )
            .join(page, page.c.id == Report.id)
            .outerjoin(ReportDispositionEvent, ReportDispositionEvent.report_id == page.c.id)
            .order_by(
                page.c.position,
                ReportDispositionEvent.created_at.asc(),
                ReportDispositionEvent.id.asc(),
            )
        ).all()
        if not rows:
            return [], None

        # A report with several judgments has several rows, so take its columns once.
        listed = {row.id: row for row in rows}
        histories: dict[str, list[ReportDispositionEvent]] = {}
        for row in rows:
            if row.ReportDispositionEvent is not None:
                histories.setdefault(str(row.id), []).append(row.ReportDispositionEvent)
        judgments = {
            report_id: self._disposition_state(
                histories.get(str(report_id), []), row.evaluation_attempts
            )
            for report_id, row in listed.items()
        }
        versions = {
            report_id: ReportVersion(
                report_id, row.xmin, judgments[report_id]["analyst_disposition"]
            )
            for report_id, row in listed.items()
        }
        checked = checked_reports.find(versions.values())
        reports: dict[Any, Dict[str, Any]] = {
            report_id: {**judgments[report_id], "_checked_report": entry}
            for report_id, entry in checked.items()
        }

        unchecked = {
            report_id: version.xmin
            for report_id, version in versions.items()
            if report_id not in checked
        }
        # The rollback returns the connection to the pool and expires what was read, so a
        # request that waited starts over with current rows and judgments.
        if unchecked and checked_reports.wait_to_load(session.rollback):
            return self._query_reports_by_version(
                session,
                filters,
                checked_reports,
                limit=limit,
                offset=offset,
                with_total=with_total,
            )
        if unchecked:
            # A report already loaded in this session would otherwise keep its old
            # columns next to the new version.
            loaded = (
                self._with_markdown_artifact(session.query(Report, _ROW_XMIN))
                .options(defer(cast(Any, Report.ml_techniques)))
                .populate_existing()
                .filter(*expressions, Report.id.in_(unchecked))
                .all()
            )
            if {report.id: xmin for report, xmin in loaded} != unchecked:
                return None
            records = self._attach_disposition_state(
                session, [report for report, _ in loaded], histories
            )
            for (report, _), record in zip(loaded, records):
                record["_report_version"] = versions[report.id]
                reports[report.id] = record
        return [reports[report_id] for report_id in versions], rows[0].total

    def _query_report_count(self, session: Session, filters: ReportFilters) -> int:
        statement = select(func.count(Report.id)).where(*self._report_filter_expressions(filters))
        return int(session.scalar(statement) or 0)

    def list_reports(
        self,
        limit: int = 20,
        offset: int = 0,
        category: Optional[str] = None,
        threat_type: Optional[str] = None,
        threat_types: Optional[List[str]] = None,
        min_quality_score: Optional[float] = None,
        search_query: Optional[str] = None,
        tags: Optional[List[str]] = None,
        statuses: Optional[Sequence[ReportStatus | str]] = None,
        review_statuses: Optional[Sequence[ReviewStatus | str]] = None,
        evaluation_verdicts: Optional[Sequence[EvaluationVerdict | str]] = None,
        analyst_dispositions: Optional[Sequence[AnalystDisposition | str]] = None,
        requires_action: bool = False,
        eligible_for_handoff: bool = False,
        created_after: Optional[datetime] = None,
        sort_by: str = "created_at",
        sort_order: str = "desc",
        user_id: Optional[str] = None,
        *,
        session: Optional[Session] = None,
        checked_reports: CheckedReports | None = None,
    ) -> List[Dict[str, Any]]:
        """List reports with filtering and pagination.

        ``checked_reports`` is for callers that only show list fields: it replaces the
        full record of a report version they already checked.
        """
        try:
            filters = self._coerce_report_filters(
                category=category,
                threat_type=threat_type,
                threat_types=threat_types,
                min_quality_score=min_quality_score,
                search_query=search_query,
                tags=tags,
                statuses=statuses,
                review_statuses=review_statuses,
                evaluation_verdicts=evaluation_verdicts,
                analyst_dispositions=analyst_dispositions,
                requires_action=requires_action,
                eligible_for_handoff=eligible_for_handoff,
                created_after=created_after,
                user_id=user_id,
                sort_by=sort_by,
                sort_order=sort_order,
            )
            session_ctx = nullcontext(session) if session is not None else self._read_session()
            with session_ctx as active_session:
                reports, _total = self._query_reports(
                    active_session,
                    filters,
                    limit=limit,
                    offset=offset,
                    checked_reports=checked_reports,
                )
                return reports

        except Exception as e:
            logger.error(f"Error listing reports: {error_text(e)}")
            raise

    def list_reports_page(
        self,
        limit: int = 20,
        offset: int = 0,
        category: Optional[str] = None,
        threat_type: Optional[str] = None,
        threat_types: Optional[List[str]] = None,
        min_quality_score: Optional[float] = None,
        search_query: Optional[str] = None,
        tags: Optional[List[str]] = None,
        statuses: Optional[Sequence[ReportStatus | str]] = None,
        review_statuses: Optional[Sequence[ReviewStatus | str]] = None,
        evaluation_verdicts: Optional[Sequence[EvaluationVerdict | str]] = None,
        analyst_dispositions: Optional[Sequence[AnalystDisposition | str]] = None,
        requires_action: bool = False,
        eligible_for_handoff: bool = False,
        created_after: Optional[datetime] = None,
        sort_by: str = "created_at",
        sort_order: str = "desc",
        user_id: Optional[str] = None,
        *,
        checked_reports: CheckedReports | None = None,
    ) -> tuple[List[Dict[str, Any]], int]:
        """List one page of reports and its total count in a single read session."""
        try:
            filters = self._coerce_report_filters(
                category=category,
                threat_type=threat_type,
                threat_types=threat_types,
                min_quality_score=min_quality_score,
                search_query=search_query,
                tags=tags,
                statuses=statuses,
                review_statuses=review_statuses,
                evaluation_verdicts=evaluation_verdicts,
                analyst_dispositions=analyst_dispositions,
                requires_action=requires_action,
                eligible_for_handoff=eligible_for_handoff,
                created_after=created_after,
                user_id=user_id,
                sort_by=sort_by,
                sort_order=sort_order,
            )
            with self._read_session() as session:
                reports, total = self._query_reports(
                    session,
                    filters,
                    limit=limit,
                    offset=offset,
                    checked_reports=checked_reports,
                    with_total=True,
                )
                # A short page is the last one, so its total is already known. An empty
                # page past the end still needs the count.
                if len(reports) < limit and (reports or offset == 0):
                    return reports, offset + len(reports)
                if total is None:
                    total = self._query_report_count(session, filters)
                return reports, total

        except Exception as e:
            logger.error(f"Error listing reports page: {error_text(e)}")
            raise

    def get_report_stats(self) -> Dict[str, Any]:
        """Get basic statistics about stored reports"""
        try:
            with self._read_session() as session:
                from sqlalchemy import func

                total_reports = session.query(Report).count()

                # Count by category
                category_counts = (
                    session.query(Report.category, func.count(Report.id))
                    .group_by(Report.category)
                    .filter(Report.category.isnot(None))
                    .all()
                )

                # Average quality score
                avg_quality = (
                    session.query(func.avg(Report.quality_score))
                    .filter(Report.quality_score.isnot(None))
                    .scalar()
                )

                return {
                    "total_reports": total_reports,
                    "category_counts": dict(category_counts) if category_counts else {},
                    "average_quality_score": float(avg_quality) if avg_quality else None,
                }

        except Exception as e:
            logger.error(f"Error getting report stats: {error_text(e)}")
            raise

    def download_report_content(self, key: str) -> str:
        return self.s3_manager.download_content(key)

    def get_download_url(
        self,
        report_id: str,
        content_type: str = "markdown",
        *,
        owner_user_id: str | ReportAccessScope,
    ) -> Optional[str]:
        """Get presigned URL for downloading report content"""
        try:
            with self._read_session() as session:
                query = session.query(Report).filter(Report.id == report_id)
                owner = require_report_owner(owner_user_id)
                if owner is not None:
                    query = query.filter(Report.user_id == owner)
                report = query.first()

                if not report:
                    return None
                snapshot = self._attach_disposition_state(session, [report])[0]
                s3_key = (
                    report.markdown_s3_key
                    if content_type == "markdown"
                    else (report.trace_s3_key if content_type == "trace" else None)
                )
            if not s3_key:
                return None
            # Trace downloads are private audit access, not public Markdown exports.
            if content_type == "markdown":
                load_checked_report(snapshot, self.download_report_content)
            return self.s3_manager.get_presigned_url(s3_key)

        except Exception as e:
            logger.error(f"Error getting download URL for report {report_id!r}: {error_text(e)}")
            raise

    def test_connection(self) -> bool:
        """Test database connection for health checks"""
        return self.db_manager.test_connection()

    def count_reports(self, **filters) -> int:
        """Count total reports with optional filters using a lean count(id) query."""
        try:
            report_filters = self._coerce_report_filters(
                category=filters.get("category"),
                threat_type=filters.get("threat_type"),
                threat_types=filters.get("threat_types"),
                min_quality_score=filters.get("min_quality_score"),
                search_query=filters.get("search_query"),
                tags=filters.get("tags"),
                statuses=filters.get("statuses"),
                review_statuses=filters.get("review_statuses"),
                evaluation_verdicts=filters.get("evaluation_verdicts"),
                analyst_dispositions=filters.get("analyst_dispositions"),
                requires_action=bool(filters.get("requires_action", False)),
                eligible_for_handoff=bool(filters.get("eligible_for_handoff", False)),
                created_after=filters.get("created_after"),
                user_id=filters.get("user_id"),
            )
            with self._read_session() as session:
                return self._query_report_count(session, report_filters)
        except Exception as e:
            logger.error(f"Error counting reports: {error_text(e)}")
            raise

    def _normalize_window_filters(
        self,
        windows: Mapping[str, ReportFilters | Mapping[str, Any]],
        *,
        user_id: str | None = None,
    ) -> dict[str, ReportFilters]:
        normalized: dict[str, ReportFilters] = {}
        for label, spec in windows.items():
            if isinstance(spec, ReportFilters):
                wf = (
                    replace(spec, user_id=user_id)
                    if user_id is not None and spec.user_id is None
                    else spec
                )
            else:
                wf = self._coerce_report_filters(
                    category=spec.get("category"),
                    threat_type=spec.get("threat_type"),
                    threat_types=spec.get("threat_types"),
                    min_quality_score=spec.get("min_quality_score"),
                    search_query=spec.get("search_query"),
                    tags=spec.get("tags"),
                    statuses=spec.get("statuses"),
                    review_statuses=spec.get("review_statuses"),
                    evaluation_verdicts=spec.get("evaluation_verdicts"),
                    analyst_dispositions=spec.get("analyst_dispositions"),
                    requires_action=bool(spec.get("requires_action", False)),
                    eligible_for_handoff=bool(spec.get("eligible_for_handoff", False)),
                    created_after=spec.get("created_after"),
                    user_id=spec.get("user_id", user_id),
                )
            normalized[label] = wf
        return normalized

    def _window_count_columns(
        self,
        normalized: Mapping[str, ReportFilters],
        *,
        hoist_user: bool,
        label_prefix: str = "",
    ) -> list[Any]:
        columns: list[Any] = []
        for label, wf in normalized.items():
            predicates = self._report_filter_expressions(
                wf,
                include_content_policy=False,
                include_user_id=not hoist_user,
            )
            col_label = f"{label_prefix}{label}"
            if predicates:
                condition = and_(*predicates) if len(predicates) > 1 else predicates[0]
                expr = func.count(Report.id).filter(condition).label(col_label)
            else:
                expr = func.count(Report.id).label(col_label)
            columns.append(expr)
        return columns

    def _review_count_columns(
        self,
        verdict: Any,
        *,
        label_prefix: str = "",
        extra_filter: Any = None,
    ) -> tuple[list[Any], Any]:
        unreconciled_predicate = Report.reader_state_version.is_distinct_from(READER_STATE_VERSION)

        def _filtered(predicate: Any) -> Any:
            if extra_filter is not None:
                return and_(extra_filter, predicate)
            return predicate

        columns = [
            func.count(Report.id)
            .filter(_filtered(Report.quality_score.is_not(None)))
            .label(f"{label_prefix}scored_reports"),
            func.count(Report.id)
            .filter(
                _filtered(
                    and_(
                        Report.reader_state_version == READER_STATE_VERSION,
                        Report.review_status.in_(
                            [
                                ReviewStatus.NEEDS_ATTENTION.value,
                                ReviewStatus.NEEDS_EVALUATION.value,
                            ]
                        ),
                    )
                )
            )
            .label(f"{label_prefix}reconciled_attention"),
            func.count(Report.id)
            .filter(_filtered(unreconciled_predicate))
            .label(f"{label_prefix}unreconciled_count"),
            func.count(Report.id)
            .filter(_filtered(verdict == EvaluationVerdict.PASS.value))
            .label(f"{label_prefix}gate_passed_reports"),
            func.count(Report.id)
            .filter(_filtered(verdict == EvaluationVerdict.NEEDS_ENHANCEMENT.value))
            .label(f"{label_prefix}gate_needs_enhancement_reports"),
            func.count(Report.id)
            .filter(_filtered(verdict == EvaluationVerdict.FAIL.value))
            .label(f"{label_prefix}gate_failed_reports"),
            func.count(Report.id)
            .filter(_filtered(verdict == EvaluationVerdict.LEGACY_LIKERT.value))
            .label(f"{label_prefix}legacy_likert_reports"),
        ]
        return columns, unreconciled_predicate

    def _finalize_dashboard_review_counts(
        self,
        session: Session,
        counts: Mapping[Any, Any],
        *,
        where_clauses: Sequence[Any],
        unreconciled_predicate: Any,
        label_prefix: str = "",
    ) -> dict[str, Any]:
        scored_reports = int(counts[f"{label_prefix}scored_reports"] or 0)
        reconciled_attention = int(counts[f"{label_prefix}reconciled_attention"] or 0)
        unreconciled_count = int(counts[f"{label_prefix}unreconciled_count"] or 0)
        gate_passed_reports = int(counts[f"{label_prefix}gate_passed_reports"] or 0)
        gate_needs_enhancement_reports = int(
            counts[f"{label_prefix}gate_needs_enhancement_reports"] or 0
        )
        gate_failed_reports = int(counts[f"{label_prefix}gate_failed_reports"] or 0)
        legacy_likert_reports = int(counts[f"{label_prefix}legacy_likert_reports"] or 0)
        unreconciled_attention = 0
        if unreconciled_count > 0:
            unreconciled_rows = (
                session.query(*self._analytics_columns())
                .filter(*where_clauses, unreconciled_predicate)
                .all()
            )
            unreconciled_records = [
                self._analytics_record_from_row(row) for row in unreconciled_rows
            ]
            unreconciled_attention = sum(
                analytics_review_status(record)
                in (ReviewStatus.NEEDS_ATTENTION, ReviewStatus.NEEDS_EVALUATION)
                for record in unreconciled_records
            )
        evaluated_v2_reports = (
            gate_passed_reports + gate_needs_enhancement_reports + gate_failed_reports
        )
        rubric_pass_rate = (
            gate_passed_reports / evaluated_v2_reports if evaluated_v2_reports > 0 else None
        )
        return {
            "scored_reports": scored_reports,
            "needs_attention_reports": reconciled_attention + unreconciled_attention,
            "evaluated_v2_reports": evaluated_v2_reports,
            "gate_passed_reports": gate_passed_reports,
            "gate_needs_enhancement_reports": gate_needs_enhancement_reports,
            "gate_failed_reports": gate_failed_reports,
            "legacy_likert_reports": legacy_likert_reports,
            "rubric_pass_rate": rubric_pass_rate,
        }

    def count_report_windows(
        self,
        *,
        user_id: str | None = None,
        windows: Mapping[str, ReportFilters | Mapping[str, Any]],
        session: Optional[Session] = None,
    ) -> dict[str, int]:
        """Compute multiple filtered report counts in a single SQL roundtrip."""
        if not windows:
            return {}
        try:
            normalized = self._normalize_window_filters(windows, user_id=user_id)
            where_clauses: list[Any] = [self._content_policy_allows()]
            hoist_user = user_id is not None and all(
                wf.user_id == user_id for wf in normalized.values()
            )
            if hoist_user:
                where_clauses.append(Report.user_id == user_id)

            columns = self._window_count_columns(normalized, hoist_user=hoist_user)
            statement = select(*columns).select_from(Report).where(*where_clauses)
            session_ctx = nullcontext(session) if session is not None else self._read_session()
            with session_ctx as active_session:
                row = active_session.execute(statement).mappings().one()
                return {label: int(row[label] or 0) for label in normalized}
        except Exception as e:
            logger.error(f"Error counting report windows: {error_text(e)}")
            raise

    @classmethod
    def _analytics_columns(cls) -> tuple[Any, ...]:
        verdict_fields = cls._from_evaluation(
            lambda evaluation: func.jsonb_build_object(
                "evaluation_schema_version",
                evaluation["evaluation_schema_version"],
                "verdict",
                evaluation["verdict"],
                type_=JSONB,
            )
        )
        # An evaluation is large, and a stored review status leaves only these two fields to read.
        # A missing or empty one is derived from the whole evaluation.
        needed_evaluation = case(
            (Report.review_status != "", verdict_fields), else_=Report.quality_assessment
        )
        return (
            Report.created_at,
            Report.quality_score,
            Report.processing_time_ms,
            Report.status,
            Report.threat_type,
            Report.generation_route,
            Report.synthesis_route,
            Report.evaluation_status,
            needed_evaluation.label("quality_assessment"),
            Report.review_status,
            Report.evidence_admissibility_status,
            Report.generation_error_code,
            Report.generation_failure_stage,
            cls._latest_disposition_expression().label("analyst_disposition"),
        )

    @staticmethod
    def _analytics_record_from_row(row: Any) -> ReportAnalyticsRecord:
        quality_score = float(row.quality_score) if row.quality_score is not None else None
        raw_assessment = getattr(row, "quality_assessment", None)
        quality_assessment = raw_assessment if isinstance(raw_assessment, dict) else None
        raw_disposition = getattr(row, "analyst_disposition", None)
        return ReportAnalyticsRecord(
            created_at=row.created_at,
            quality_score=quality_score,
            processing_time_ms=row.processing_time_ms,
            status=ReportStatus(row.status or ReportStatus.COMPLETED.value),
            threat_type=row.threat_type,
            generation_used_fallback=generation_fallback_state(
                row.synthesis_route or row.generation_route
            ),
            generation_route_scope=derive_generation_route_scope(
                synthesis_route=row.synthesis_route,
                generation_route=row.generation_route,
            ),
            evaluation_status=coerce_evaluation_status(
                row.evaluation_status,
                quality_score=quality_score,
                quality_assessment=quality_assessment,
            ),
            quality_assessment=quality_assessment,
            review_status=ReviewStatus(row.review_status) if row.review_status else None,
            evidence_admissibility_status=EvidenceAdmissibilityStatus(
                row.evidence_admissibility_status or EvidenceAdmissibilityStatus.UNASSESSED.value
            ),
            generation_error_code=(
                GenerationErrorCode(row.generation_error_code)
                if row.generation_error_code
                else None
            ),
            generation_failure_stage=(
                GenerationStage(row.generation_failure_stage)
                if row.generation_failure_stage
                else None
            ),
            analyst_disposition=(
                AnalystDisposition(raw_disposition)
                if raw_disposition
                else AnalystDisposition.UNREVIEWED
            ),
        )

    @classmethod
    def _verdicts(cls, where_clauses: Sequence[Any]) -> Any:
        """List the matching reports' IDs and verdicts, so several counts share one read."""

        return (
            select(Report.id, cls._evaluation_verdict_sql().label("verdict"))
            .where(*where_clauses)
            .offset(0)
            .subquery("verdicts")
        )

    def get_dashboard_review_counts(self, *, user_id: str | None = None) -> dict[str, Any]:
        """Compute dashboard scored, attention, and v2 verdict totals via SQL aggregation."""

        where_clauses: list[Any] = [self._content_policy_allows()]
        if user_id:
            where_clauses.append(Report.user_id == user_id)

        verdicts = self._verdicts(where_clauses)
        review_columns, unreconciled_predicate = self._review_count_columns(verdicts.c.verdict)
        statement = select(*review_columns).join_from(Report, verdicts, verdicts.c.id == Report.id)
        try:
            with self._read_session() as session:
                counts = session.execute(statement).mappings().one()
                return self._finalize_dashboard_review_counts(
                    session,
                    counts,
                    where_clauses=where_clauses,
                    unreconciled_predicate=unreconciled_predicate,
                )
        except Exception as e:
            logger.error(f"Error getting dashboard review counts: {error_text(e)}")
            raise

    def get_dashboard_aggregates(
        self,
        *,
        user_id: str | None = None,
        windows: Mapping[str, ReportFilters | Mapping[str, Any]],
        session: Optional[Session] = None,
    ) -> dict[str, Any]:
        """Fetch dashboard window counts, review counts, threat stats, and quality buckets in one DB session."""

        normalized = self._normalize_window_filters(windows, user_id=user_id)
        where_clauses: list[Any] = [self._content_policy_allows()]
        hoist_user = user_id is not None and all(
            wf.user_id == user_id for wf in normalized.values()
        )
        if hoist_user:
            where_clauses.append(Report.user_id == user_id)

        window_columns = self._window_count_columns(
            normalized,
            hoist_user=hoist_user,
            label_prefix="win_",
        )
        review_extra_filter = (
            Report.user_id == user_id if (user_id is not None and not hoist_user) else None
        )
        # The verdicts list only the allowed reports, and the join by ID keeps to those.
        verdicts = self._verdicts(where_clauses)
        review_columns, unreconciled_predicate = self._review_count_columns(
            verdicts.c.verdict,
            label_prefix="rev_",
            extra_filter=review_extra_filter,
        )
        # Quality scores join this scan only when both cover the same user's rows.
        share_quality = hoist_user == bool(user_id)
        quality_columns = self._quality_score_columns(label_prefix="qual_") if share_quality else []
        totals = (
            select(*window_columns, *review_columns, *quality_columns)
            .join_from(Report, verdicts, verdicts.c.id == Report.id)
            .subquery("totals")
        )
        # The totals are one row, repeated for each threat type and kept when there is none.
        threat_types = self._threat_type_counts(user_id=user_id).subquery("threat_types")
        combined_statement = (
            select(totals, threat_types)
            .outerjoin_from(totals, threat_types, true())
            .order_by(threat_types.c.threat_type)
        )
        unreconciled_where: list[Any] = [self._content_policy_allows()]
        if user_id:
            unreconciled_where.append(Report.user_id == user_id)

        try:
            session_ctx = nullcontext(session) if session is not None else self._read_session()
            with session_ctx as active_session:
                rows = active_session.execute(combined_statement).mappings().all()
                merged_row = rows[0]
                window_counts = {
                    label: int(merged_row[f"win_{label}"] or 0) for label in normalized
                }
                review_counts = self._finalize_dashboard_review_counts(
                    active_session,
                    merged_row,
                    where_clauses=unreconciled_where,
                    unreconciled_predicate=unreconciled_predicate,
                    label_prefix="rev_",
                )
                threat_type_stats = {
                    row["threat_type"]: row["threat_type_count"]
                    for row in rows
                    if row["threat_type"] is not None
                }
                quality_score_distribution = (
                    self._quality_score_distribution(
                        [merged_row[column.name] for column in quality_columns]
                    )
                    if share_quality
                    else self._query_quality_score_distribution(active_session, user_id=user_id)
                )
                return {
                    "window_counts": window_counts,
                    "review_counts": review_counts,
                    "threat_type_stats": threat_type_stats,
                    "quality_score_distribution": quality_score_distribution,
                }
        except Exception as e:
            logger.error(f"Error getting dashboard aggregates: {error_text(e)}")
            raise

    def list_analytics_records(
        self,
        *,
        created_after: datetime,
        user_id: Optional[str] = None,
        session: Optional[Session] = None,
    ) -> List[ReportAnalyticsRecord]:
        """Return only the persisted fields required by the analytics endpoint."""

        filters = ReportFilters(created_after=created_after, user_id=user_id)
        try:
            session_ctx = nullcontext(session) if session is not None else self._read_session()
            with session_ctx as active_session:
                rows = (
                    active_session.query(*self._analytics_columns())
                    .filter(*self._report_filter_expressions(filters))
                    .all()
                )
                return [self._analytics_record_from_row(row) for row in rows]
        except Exception as e:
            logger.error(f"Error listing analytics records: {error_text(e)}")
            raise

    def search_reports(self, **kwargs) -> List[Dict[str, Any]]:
        """Advanced search - currently uses same logic as list_reports"""
        return self.list_reports(**kwargs)

    def search_reports_page(self, **kwargs) -> tuple[List[Dict[str, Any]], int]:
        """Search reports and count matching results in a single read session."""
        return self.list_reports_page(**kwargs)

    def count_search_results(self, **filters) -> int:
        """Count search results - currently uses same logic as count_reports"""
        return self.count_reports(**filters)

    @staticmethod
    def _distinct_labels(column: Any, *, user_id: Optional[str] = None) -> Select[Any]:
        statement = select(column).distinct().where(column.isnot(None), column != "")
        return statement.where(Report.user_id == user_id) if user_id else statement

    @classmethod
    def _popular_tags(cls, *, limit: int = 50, user_id: Optional[str] = None) -> Select[Any, int]:
        frequency = func.count(ReportTag.id)
        statement = (
            select(ReportTag.tag, frequency.label("frequency"))
            .join(Report, Report.id == ReportTag.report_id)
            .where(cls._content_policy_allows())
            .group_by(ReportTag.tag)
            .order_by(frequency.desc(), ReportTag.tag.asc())
            .limit(limit)
        )
        return statement.where(Report.user_id == user_id) if user_id else statement

    def get_search_filter_options(
        self,
        *,
        user_id: Optional[str] = None,
        popular_tag_limit: int = 50,
    ) -> Dict[str, List[str]]:
        """Fetch unique threat types, categories, and popular tags in one statement."""

        threat_types = self._distinct_labels(Report.threat_type, user_id=user_id).subquery()
        categories = self._distinct_labels(Report.category, user_id=user_id).subquery()
        tags = self._popular_tags(limit=popular_tag_limit, user_id=user_id).subquery()
        labels = union_all(
            select(
                literal("threat_types").label("kind"),
                threat_types.c.threat_type.label("label"),
                literal(0).label("frequency"),
            ),
            select(literal("categories"), categories.c.category, literal(0)),
            select(literal("tags"), tags.c.tag, tags.c.frequency),
        ).subquery()
        # Tags start with the most used one; the others are in name order.
        statement = select(labels.c.kind, labels.c.label).order_by(
            labels.c.frequency.desc(), labels.c.label
        )
        options: Dict[str, List[str]] = {"threat_types": [], "categories": [], "tags": []}
        try:
            with self._read_session() as session:
                for kind, label in session.execute(statement):
                    options[kind].append(label)
                return options
        except Exception as e:
            logger.error(f"Error getting search filter options: {error_text(e)}")
            raise

    def get_unique_threat_types(self, user_id: Optional[str] = None) -> List[str]:
        """Get list of unique threat types"""
        try:
            with self._read_session() as session:
                statement = self._distinct_labels(Report.threat_type, user_id=user_id)
                return list(session.scalars(statement))
        except Exception as e:
            logger.error(f"Error getting threat types: {error_text(e)}")
            raise

    def get_unique_categories(self, user_id: Optional[str] = None) -> List[str]:
        """Get list of unique categories"""
        try:
            with self._read_session() as session:
                statement = self._distinct_labels(Report.category, user_id=user_id)
                return list(session.scalars(statement))
        except Exception as e:
            logger.error(f"Error getting categories: {error_text(e)}")
            raise

    def get_popular_tags(self, limit: int = 50, user_id: Optional[str] = None) -> List[str]:
        """Most frequent tags, counted in SQL over ``report_tags``."""
        try:
            with self._read_session() as session:
                return list(session.scalars(self._popular_tags(limit=limit, user_id=user_id)))

        except Exception as e:
            logger.error(f"Error getting popular tags: {error_text(e)}")
            raise

    @staticmethod
    def _threat_type_counts(*, user_id: Optional[str] = None) -> Select[Any, int]:
        statement = (
            select(Report.threat_type, func.count(Report.id).label("threat_type_count"))
            .where(Report.threat_type.isnot(None), Report.threat_type != "")
            .group_by(Report.threat_type)
        )
        return statement.where(Report.user_id == user_id) if user_id else statement

    def get_threat_type_stats(self, user_id: Optional[str] = None) -> Dict[str, int]:
        """Get threat type distribution"""
        try:
            with self._read_session() as session:
                # The dashboard keeps this order for equal counts when it picks the top types.
                statement = self._threat_type_counts(user_id=user_id).order_by(Report.threat_type)
                return {threat_type: count for threat_type, count in session.execute(statement)}
        except Exception as e:
            logger.error(f"Error getting threat type stats: {error_text(e)}")
            raise

    @staticmethod
    def _quality_score_columns(*, label_prefix: str = "") -> list[Any]:
        """Aggregate the average, five score buckets, and scored total; null scores count in none."""

        # width_bucket assigns 0-5 scores to five unit buckets; 5.00 falls in the
        # overflow bucket and joins 4-5.
        bucket = func.width_bucket(Report.quality_score, 0, 5, 5)
        return [
            func.avg(Report.quality_score).label(f"{label_prefix}average"),
            func.count().filter(bucket == 1).label(f"{label_prefix}b0"),
            func.count().filter(bucket == 2).label(f"{label_prefix}b1"),
            func.count().filter(bucket == 3).label(f"{label_prefix}b2"),
            func.count().filter(bucket == 4).label(f"{label_prefix}b3"),
            func.count().filter(bucket.in_([5, 6])).label(f"{label_prefix}b4"),
            func.count(Report.quality_score).label(f"{label_prefix}total"),
        ]

    @staticmethod
    def _quality_score_distribution(row: Sequence[Any]) -> Dict[str, Any]:
        """Shape one row of ``_quality_score_columns`` values, in column order."""

        avg_quality = row[0]
        values = [int(value or 0) for value in row[1:7]]
        buckets = {
            "0.0-1.0": values[0],
            "1.0-2.0": values[1],
            "2.0-3.0": values[2],
            "3.0-4.0": values[3],
            "4.0-5.0": values[4],
        }
        total_scored = values[5]

        return {
            "average": float(avg_quality) if avg_quality is not None else None,
            "distribution": buckets,
            "total_scored": total_scored,
        }

    def _query_quality_score_distribution(
        self, session: Session, *, user_id: Optional[str] = None
    ) -> Dict[str, Any]:
        quality_filter = [Report.quality_score.isnot(None), self._content_policy_allows()]
        if user_id:
            quality_filter.append(Report.user_id == user_id)

        statement = select(*self._quality_score_columns()).where(*quality_filter)
        row = session.execute(statement).one_or_none()
        return self._quality_score_distribution(row if row is not None else (None, *[0] * 6))

    def get_quality_score_distribution(self, user_id: Optional[str] = None) -> Dict[str, Any]:
        """Get quality score statistics and distribution in a single SQL query."""
        try:
            with self._read_session() as session:
                return self._query_quality_score_distribution(session, user_id=user_id)

        except Exception as e:
            logger.error(f"Error getting quality score distribution: {error_text(e)}")
            raise
