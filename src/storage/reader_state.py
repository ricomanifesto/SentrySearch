"""Maintain report reader state, classifications and artifact policy snapshots."""

import hashlib
import logging
from collections.abc import Mapping
from typing import Any, Dict, List, Optional, Sequence, cast
from urllib.parse import urlsplit

from psycopg.errors import LockNotAvailable
from sqlalchemy import select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, selectinload

from src.core.report_content_policy import (
    ARTIFACT_POLICY_UNKNOWN,
    ArtifactPolicyState,
    ArtifactPolicyStatus,
    artifact_policy_status,
    needs_artifact_policy_reconciliation,
    reconcile_artifact_policy,
)
from src.core.source_ledger import (
    CLAIM_ATTRIBUTION_SCHEMA_VERSION,
    claim_attribution_status,
)
from src.domain.reports import (
    AnalystDisposition,
    ClassificationStatus,
    EvidenceAdmissibilityStatus,
    ReportStatus,
    ReviewStatus,
    coerce_evaluation_status,
    derive_reader_state,
)
from src.domain.threat_classification import classify_category_text, classify_tool_name

from .database import DatabaseManager, open_read_session
from .models import (
    Report,
    ReportArtifact,
    ReportClaimRow,
    ReportClaimSupportRow,
    ReportFindingRow,
    ReportIndicatorObservationRow,
    ReportSourceObservationRow,
    ReportSourceRow,
    ReportTag,
)
from .profile_rows import ProfileRows, content_address, profile_rows
from .s3_manager import S3StorageManager

logger = logging.getLogger(__name__)

# Every collection a repair can rewrite. Artifacts already load this way by default.
_WRITE_COLLECTIONS = (
    selectinload(Report.profile_sources),
    selectinload(Report.profile_claims),
    selectinload(Report.claim_support),
    selectinload(Report.indicator_observations),
    selectinload(Report.source_observations),
    selectinload(Report.findings),
    selectinload(Report.tags),
)


class ReaderStateMaintenance:
    """Refresh projections on their writer transaction or reconcile existing reports."""

    db_manager: DatabaseManager
    s3_manager: S3StorageManager

    def _read_session(self):
        return open_read_session(self.db_manager)

    @staticmethod
    def _evidence_admissibility_fields(
        threat_data: Any,
        explicit: Any = None,
    ) -> tuple[dict[str, Any] | None, EvidenceAdmissibilityStatus, str | None]:
        assessment = explicit
        if assessment is None and isinstance(threat_data, dict):
            assessment = threat_data.get("evidenceAdmissibility")
        if not isinstance(assessment, dict):
            return None, EvidenceAdmissibilityStatus.UNASSESSED, None
        try:
            status = EvidenceAdmissibilityStatus(assessment.get("status"))
        except (TypeError, ValueError):
            status = EvidenceAdmissibilityStatus.BLOCKED
        version = str(assessment.get("schemaVersion") or "").strip() or None
        attribution = threat_data.get("claimAttribution") if isinstance(threat_data, dict) else None
        attribution_version = (
            str(attribution.get("schemaVersion") or "").strip()
            if isinstance(attribution, dict)
            else None
        )
        if (
            status is EvidenceAdmissibilityStatus.PASSED
            and attribution_version != CLAIM_ATTRIBUTION_SCHEMA_VERSION
        ):
            status = EvidenceAdmissibilityStatus.UNASSESSED
        return assessment, status, version

    @staticmethod
    def _source_count_from_values(web_sources: Any, threat_data: Any) -> int:
        """Count the sources a reader can open, as the API's source rail does."""

        sources = web_sources
        if not isinstance(sources, list) or not sources:
            source_block = (
                threat_data.get("webSearchSources") if isinstance(threat_data, dict) else None
            )
            sources = source_block.get("primarySources") if isinstance(source_block, dict) else None
        if not isinstance(sources, list):
            return 0
        count = 0
        for source in sources:
            if not isinstance(source, dict):
                continue
            parsed = urlsplit(str(source.get("url") or "").strip())
            if parsed.scheme in {"http", "https"} and parsed.netloc:
                count += 1
        return count

    @classmethod
    def _source_count(cls, report: Report) -> int:
        return cls._source_count_from_values(report.web_sources, report.threat_data)

    # Retained records keep some reader-state inputs inside the profile. The
    # stored state uses the same fallbacks as the API's read projection.

    @staticmethod
    def _profile_dict(report: Report, key: str) -> Dict[str, Any] | None:
        threat_data = cast(Any, report).threat_data
        value = threat_data.get(key) if isinstance(threat_data, dict) else None
        return value if isinstance(value, dict) else None

    @classmethod
    def _quality_assessment(cls, report: Report) -> Dict[str, Any] | None:
        assessment = cast(Any, report).quality_assessment
        if isinstance(assessment, dict):
            return assessment
        return cls._profile_dict(report, "_quality_assessment")

    @classmethod
    def _evidence_status(cls, report: Report) -> EvidenceAdmissibilityStatus:
        model = cast(Any, report)
        evidence = model.evidence_admissibility
        if not isinstance(evidence, dict):
            evidence = cls._profile_dict(report, "evidenceAdmissibility")
        try:
            status = EvidenceAdmissibilityStatus(
                model.evidence_admissibility_status
                or (evidence.get("status") if evidence is not None else None)
                or EvidenceAdmissibilityStatus.UNASSESSED.value
            )
        except ValueError:
            return EvidenceAdmissibilityStatus.BLOCKED
        version = str(model.claim_attribution_version or "").strip() or None
        if (
            status is EvidenceAdmissibilityStatus.PASSED
            and version != CLAIM_ATTRIBUTION_SCHEMA_VERSION
        ):
            return EvidenceAdmissibilityStatus.UNASSESSED
        return status

    @staticmethod
    def _current_disposition(report: Report) -> AnalystDisposition:
        """The latest judgment on the report's current evaluation vintage."""

        model = cast(Any, report)
        current_attempt = int(model.evaluation_attempts or 0)
        events = [
            event
            for event in (getattr(report, "disposition_events", None) or [])
            if event.evaluation_attempt == current_attempt
        ]
        return (
            AnalystDisposition(events[-1].disposition) if events else AnalystDisposition.UNREVIEWED
        )

    @classmethod
    def _refresh_review_status(
        cls,
        report: Report,
        *,
        analyst_disposition: AnalystDisposition | None = None,
    ) -> ReviewStatus:
        """Recompute every stored reader-state column inside the writing transaction."""

        model = cast(Any, report)
        quality_score = float(model.quality_score) if model.quality_score is not None else None
        quality_assessment = cls._quality_assessment(report)
        state = derive_reader_state(
            report_status=model.status or ReportStatus.COMPLETED.value,
            evaluation_status=coerce_evaluation_status(
                model.evaluation_status,
                quality_score=quality_score,
                quality_assessment=quality_assessment,
            ),
            quality_score=quality_score,
            quality_assessment=quality_assessment,
            source_count=cls._source_count(report),
            evidence_admissibility_status=cls._evidence_status(report),
            analyst_disposition=analyst_disposition or cls._current_disposition(report),
        )
        model.review_status = state.review_status.value
        model.eligible_for_judgment = state.eligible_for_judgment
        model.eligible_for_acceptance = state.eligible_for_acceptance
        model.eligible_for_handoff = state.eligible_for_handoff
        model.reader_state_version = state.version
        return state.review_status

    _PROFILE_ROW_SPECS: tuple[tuple[str, type[Any], tuple[str, ...], tuple[str, ...]], ...] = (
        (
            "profile_sources",
            ReportSourceRow,
            (
                "source_id",
                "position",
                "url",
                "domain",
                "title",
                "access_date",
                "relevance_score",
                "content_type",
                "key_findings",
                "snapshot_status",
                "snapshot_sha256",
                "snapshot_captured_at",
                "snapshot_final_url",
                "page_age",
                "purpose",
                "disposition",
                "rule_id",
                "reason",
            ),
            ("position", "source_id"),
        ),
        (
            "profile_claims",
            ReportClaimRow,
            (
                "claim_id",
                "position",
                "claim_class",
                "claim_field",
                "ordinal",
                "value",
                "evidence_role",
                "source_ids",
            ),
            ("position", "claim_id"),
        ),
        (
            "claim_support",
            ReportClaimSupportRow,
            (
                "claim_id",
                "position",
                "source_id",
                "excerpt",
                "verified",
                "anchor_ok",
                "snapshot_sha256",
            ),
            ("claim_id", "position"),
        ),
        (
            "indicator_observations",
            ReportIndicatorObservationRow,
            (
                "position",
                "claim_id",
                "field",
                "ordinal",
                "value",
                "disposition",
                "rule_id",
                "reason",
            ),
            ("position",),
        ),
        (
            "source_observations",
            ReportSourceObservationRow,
            (
                "position",
                "source_id",
                "title",
                "url",
                "domain",
                "purpose",
                "disposition",
                "rule_id",
                "reason",
                "snapshot_status",
                "snapshot_sha256",
                "snapshot_captured_at",
                "snapshot_final_url",
                "page_age",
            ),
            ("position",),
        ),
        (
            "findings",
            ReportFindingRow,
            ("position", "kind", "rule_id", "selector", "message"),
            ("position",),
        ),
    )

    @staticmethod
    def _profile_collection_matches(
        existing: Sequence[Any],
        wanted: Sequence[Mapping[str, Any]],
        fields: tuple[str, ...],
        order_keys: tuple[str, ...],
    ) -> bool:
        if len(existing) != len(wanted):
            return False
        if not existing:
            return True
        current_sorted = sorted(
            existing, key=lambda row: tuple(getattr(row, key, None) for key in order_keys)
        )
        wanted_sorted = sorted(wanted, key=lambda row: tuple(row.get(key) for key in order_keys))
        for current_row, wanted_row in zip(current_sorted, wanted_sorted):
            for field in fields:
                current_val = getattr(current_row, field, None)
                wanted_val = wanted_row.get(field)
                if field == "source_ids":
                    if list(current_val or []) != list(wanted_val or []):
                        return False
                elif current_val != wanted_val:
                    return False
        return True

    @classmethod
    def _write_profile_rows(cls, report: Report, rows: ProfileRows) -> bool:
        """Replace only changed flat evidence collections; the caller holds the row lock."""

        model = cast(Any, report)
        wanted_by_attr: dict[str, Sequence[Mapping[str, Any]]] = {
            "profile_sources": rows.sources,
            "profile_claims": rows.claims,
            "claim_support": rows.claim_support,
            "indicator_observations": rows.indicator_observations,
            "source_observations": rows.source_observations,
            "findings": rows.findings,
        }
        changed = False
        for attr_name, row_cls, fields, order_keys in cls._PROFILE_ROW_SPECS:
            wanted = wanted_by_attr[attr_name]
            existing = getattr(model, attr_name, None) or []
            if cls._profile_collection_matches(existing, wanted, fields, order_keys):
                continue
            setattr(model, attr_name, [row_cls(**row) for row in wanted])
            changed = True
        return changed

    @staticmethod
    def _write_tags(report: Report, search_tags: Any) -> None:
        """Keep ``report_tags`` equal to the search tags it can hold exactly.

        Popular tags are offered as filters that match ``search_tags`` exactly,
        so a value is stored unchanged or not at all: non-string, blank, and
        over-length tags are left out rather than rewritten.
        """

        model = cast(Any, report)
        wanted = list(
            dict.fromkeys(
                tag
                for tag in (search_tags if isinstance(search_tags, list) else [])
                if isinstance(tag, str) and tag.strip() and len(tag) <= 100
            )
        )
        current = {tag.tag: tag for tag in (model.tags or [])}
        if list(current) == wanted:
            return
        model.tags = [current.get(tag) or ReportTag(tag=tag) for tag in wanted]

    @staticmethod
    def _artifact_policy_state(artifact: Any) -> ArtifactPolicyState | None:
        if artifact is None or not getattr(artifact, "s3_key", None):
            return None
        try:
            status = ArtifactPolicyStatus(artifact.policy_status)
        except ValueError:
            status = ArtifactPolicyStatus.UNKNOWN
        return ArtifactPolicyState(
            s3_key=str(artifact.s3_key),
            status=status,
            policy_version=int(artifact.policy_version or 0),
        )

    @staticmethod
    def _write_artifact(
        report: Report,
        kind: str,
        s3_key: str | None,
        content: str | None,
        *,
        policy_status: str | None = None,
    ) -> None:
        """Record the current object of one kind with its content-policy decision."""

        if not s3_key:
            return
        model = cast(Any, report)
        sha256 = content_address(s3_key) or (
            hashlib.sha256(content.encode("utf-8")).hexdigest() if content is not None else None
        )
        evaluated_status = (
            ArtifactPolicyStatus(policy_status)
            if policy_status is not None
            else artifact_policy_status(content)
        )
        existing = next(
            (artifact for artifact in (model.artifacts or []) if artifact.kind == kind), None
        )
        reconciliation = reconcile_artifact_policy(
            ReaderStateMaintenance._artifact_policy_state(existing),
            expected_s3_key=s3_key,
            evaluated_status=evaluated_status,
        )
        next_state = reconciliation.next_state
        if existing is None:
            model.artifacts.append(
                ReportArtifact(
                    kind=kind,
                    s3_key=next_state.s3_key,
                    sha256=sha256,
                    policy_status=next_state.status.value,
                    policy_version=next_state.policy_version,
                )
            )
            return
        existing.s3_key = next_state.s3_key
        existing.sha256 = sha256
        existing.policy_status = next_state.status.value
        existing.policy_version = next_state.policy_version

    @staticmethod
    def _structured_category_value(threat_data: Optional[Dict[str, Any]]) -> str | None:
        if not isinstance(threat_data, dict):
            return None
        core_metadata = threat_data.get("coreMetadata")
        if not isinstance(core_metadata, dict):
            return None
        value = core_metadata.get("category")
        return value.strip() if isinstance(value, str) and value.strip() else None

    @classmethod
    def _categorize_structured_threat_data(
        cls, threat_data: Optional[Dict[str, Any]]
    ) -> tuple[str, str] | None:
        raw_category = cls._structured_category_value(threat_data)
        if raw_category is None:
            return None
        return classify_category_text(raw_category)

    def resolve_classification(
        self,
        *,
        tool_name: str,
        threat_data: Optional[Dict[str, Any]],
        stored_category: str | None = None,
        stored_threat_type: str | None = None,
        stored_status: str | None = None,
        legacy: bool = False,
    ) -> tuple[str, str, ClassificationStatus]:
        """Resolve classification while retaining why a value is known or unknown."""

        raw_category = self._structured_category_value(threat_data)
        structured = self._categorize_structured_threat_data(threat_data)
        current = (
            stored_category or "unknown",
            stored_threat_type or "unknown",
        )
        has_current = all(value not in {"", "unknown"} for value in current)
        if structured is not None:
            status = (
                ClassificationStatus.RECONCILED
                if stored_status == ClassificationStatus.RECONCILED.value
                or legacy
                and (not has_current or current != structured)
                else ClassificationStatus.RECORDED
            )
            return (*structured, status)
        if raw_category is not None:
            return (*current, ClassificationStatus.UNMAPPED)
        if has_current:
            return (*current, ClassificationStatus.UNRECORDED)
        inferred_category, inferred_threat_type = self.categorize_tool(tool_name)
        return (
            inferred_category,
            inferred_threat_type,
            ClassificationStatus.UNRECORDED,
        )

    def categorize_tool(
        self, tool_name: str, threat_data: Optional[Dict[str, Any]] = None
    ) -> tuple[str, str]:
        """
        Categorize a tool/threat into category and threat_type based on tool name and metadata.

        Args:
            tool_name: Name of the tool/threat to categorize
            threat_data: Optional threat intelligence data for more accurate categorization

        Returns:
            tuple: (category, threat_type) where:
                - category: 'malware', 'threat_group', 'legitimate_software', or 'unknown'
                - threat_type: more specific classification
        """
        if not tool_name:
            return ("unknown", "unknown")

        structured_classification = self._categorize_structured_threat_data(threat_data)
        if structured_classification is not None:
            return structured_classification

        # A structured category that no rule maps cannot match on a second
        # pass either, so the tool name is the only remaining signal.
        return classify_tool_name(tool_name) or ("unknown", "unknown")

    def _artifact_policy_from_storage(self, s3_key: str) -> str:
        """Read one stored object for the content policy; never fail the caller."""

        try:
            return artifact_policy_status(self.s3_manager.download_content(s3_key))
        except Exception:
            # An unavailable artifact client must not fail a release. ``unknown``
            # stays excluded from handoff and is retried by the next reconciliation.
            return ARTIFACT_POLICY_UNKNOWN

    @staticmethod
    def _stale_artifact_kinds_from_values(
        *,
        markdown_s3_key: str | None,
        trace_s3_key: str | None,
        artifacts: Sequence[Any],
    ) -> List[tuple[str, str]]:
        """Artifact kinds whose row is missing, outdated, or ``unknown`` for the current key."""

        current = {artifact.kind: artifact for artifact in artifacts}
        stale = []
        for kind, key in (("markdown", markdown_s3_key), ("trace", trace_s3_key)):
            if not key:
                continue
            state = ReaderStateMaintenance._artifact_policy_state(current.get(kind))
            if not needs_artifact_policy_reconciliation(state, expected_s3_key=key):
                continue
            stale.append((kind, key))
        return stale

    @classmethod
    def _stale_artifact_kinds(cls, report: Any) -> List[tuple[str, str]]:
        """Artifact kinds whose row is missing, outdated, or ``unknown`` for the current key."""

        return cls._stale_artifact_kinds_from_values(
            markdown_s3_key=report.markdown_s3_key,
            trace_s3_key=report.trace_s3_key,
            artifacts=report.artifacts or (),
        )

    def _reconcile_artifacts(self, report: Any, artifact_policy: Dict[str, str]) -> int:
        """Bring artifact rows to the current policy version; returns rows changed.

        ``artifact_policy`` maps an object key to the policy read for it. A key
        without an entry, such as one published after the read, records
        ``unknown`` and is retried by the next reconciliation.
        """

        changed = 0
        for kind, key in self._stale_artifact_kinds(report):
            status = artifact_policy.get(key, ARTIFACT_POLICY_UNKNOWN)
            current = next(
                (artifact for artifact in (report.artifacts or []) if artifact.kind == kind),
                None,
            )
            reconciliation = reconcile_artifact_policy(
                self._artifact_policy_state(current),
                expected_s3_key=key,
                evaluated_status=status,
            )
            if not reconciliation.should_persist:
                continue
            self._write_artifact(
                report,
                kind,
                key,
                None,
                policy_status=reconciliation.next_state.status.value,
            )
            changed += 1
        return changed

    def _read_artifact_policy(self, report: Any, *, read_artifacts: bool) -> Dict[str, str]:
        """Read every stale artifact object for its content policy."""

        if not read_artifacts:
            return {}
        return {
            key: self._artifact_policy_from_storage(key)
            for _, key in self._stale_artifact_kinds(report)
        }

    def _reconcile_report(self, report: Any, summary: Dict[str, int]) -> None:
        """Recompute one report's derived columns and evidence rows from its stored JSONB."""

        old_classification = (
            report.category,
            report.threat_type,
            report.classification_status,
        )
        category, threat_type, classification_status = self.resolve_classification(
            tool_name=report.tool_name,
            threat_data=report.threat_data,
            stored_category=report.category,
            stored_threat_type=report.threat_type,
            stored_status=report.classification_status,
            legacy=True,
        )
        report.category = category
        report.threat_type = threat_type
        report.classification_status = classification_status.value
        if old_classification != (
            report.category,
            report.threat_type,
            report.classification_status,
        ):
            summary["classification_updates"] += 1

        old_attribution = (
            report.claim_attribution_status,
            report.claim_attribution_version,
        )
        attribution_status, attribution_version = claim_attribution_status(report.threat_data)
        report.claim_attribution_status = attribution_status.value
        report.claim_attribution_version = attribution_version
        if old_attribution != (
            report.claim_attribution_status,
            report.claim_attribution_version,
        ):
            summary["claim_attribution_updates"] += 1

        if (
            report.evidence_admissibility_status == EvidenceAdmissibilityStatus.PASSED.value
            and attribution_version != CLAIM_ATTRIBUTION_SCHEMA_VERSION
        ):
            report.evidence_admissibility_status = EvidenceAdmissibilityStatus.UNASSESSED.value
            summary["evidence_contract_updates"] += 1

        previous_review_status = report.review_status
        self._refresh_review_status(report)
        if previous_review_status != report.review_status:
            summary["review_updates"] += 1

        rows = profile_rows(report.threat_data, report.web_sources, report.evidence_admissibility)
        if self._write_profile_rows(report, rows):
            summary["profile_row_updates"] += 1
        self._write_tags(report, report.search_tags)

    def reconcile_reader_state(
        self,
        *,
        session: Session | None = None,
        read_artifacts: bool = True,
    ) -> Dict[str, int]:
        """Backfill reader state, classification, flat evidence rows, and artifact policy.

        With ``session``, this is the release backfill: it runs inside the release
        transaction, takes no row locks, and relies on writers being drained.

        Without ``session``, this is the online reconciliation used by the admin
        endpoint while writers may be active. Each report is reread under its row
        lock and committed on its own, so a concurrent writer is either finished
        before the reread or waits for the reconciliation. A report still locked
        after the lock-wait limit is skipped and counted in ``locked_report_skips``.

        Artifact reads for the content policy never run while a row lock is held,
        and an unavailable artifact client records ``unknown`` instead of failing.
        """

        summary = {
            "review_updates": 0,
            "classification_updates": 0,
            "claim_attribution_updates": 0,
            "evidence_contract_updates": 0,
            "profile_row_updates": 0,
            "artifact_policy_updates": 0,
        }
        try:
            if session is None:
                summary["locked_report_skips"] = 0
                self._reconcile_online(summary, read_artifacts=read_artifacts)
            else:
                self._reconcile_drained(session, summary, read_artifacts=read_artifacts)
            logger.info("Reader-state reconciliation complete: %s", summary)
            return summary
        except Exception:
            logger.error("Reader-state reconciliation failed")
            raise

    def _reconcile_drained(
        self, session: Session, summary: Dict[str, int], *, read_artifacts: bool
    ) -> None:
        # The release transaction owns backfill and version publication.
        # Load each batch's collections together: writers wait for every trip here.
        reports = (
            session.query(Report)
            .options(*_WRITE_COLLECTIONS, selectinload(Report.disposition_events))
            .yield_per(250)
        )
        for row_number, row in enumerate(reports, start=1):
            # Legacy declarative models expose Column types to static
            # checkers; ORM instances carry the corresponding values.
            report = cast(Any, row)
            self._reconcile_report(report, summary)
            summary["artifact_policy_updates"] += self._reconcile_artifacts(
                report, self._read_artifact_policy(report, read_artifacts=read_artifacts)
            )
            # Small flushes: one with many large rows takes the driver minutes to send.
            if row_number % 10 == 0:
                session.flush()
        session.flush()

    def _discover_reconcile_targets(
        self, *, read_artifacts: bool
    ) -> tuple[list[Any], dict[Any, list[str]]]:
        """Discover report IDs and stale artifact keys in one unlocked read session."""

        with self._read_session() as session:
            if not read_artifacts:
                report_ids = list(session.scalars(select(Report.id).order_by(Report.id)).all())
                return report_ids, {}

            rows = session.execute(
                select(Report.id, Report.markdown_s3_key, Report.trace_s3_key).order_by(Report.id)
            ).all()
            report_ids = [row.id for row in rows]
            if not report_ids:
                return [], {}

            ids_with_keys = [row.id for row in rows if row.markdown_s3_key or row.trace_s3_key]
            artifacts_by_report: dict[Any, list[Any]] = {}
            if ids_with_keys:
                artifact_rows = session.execute(
                    select(
                        ReportArtifact.report_id,
                        ReportArtifact.kind,
                        ReportArtifact.s3_key,
                        ReportArtifact.policy_status,
                        ReportArtifact.policy_version,
                    ).where(ReportArtifact.report_id.in_(ids_with_keys))
                ).all()
                for artifact in artifact_rows:
                    artifacts_by_report.setdefault(artifact.report_id, []).append(artifact)

            stale_keys_by_report: dict[Any, list[str]] = {}
            for row in rows:
                stale = self._stale_artifact_kinds_from_values(
                    markdown_s3_key=row.markdown_s3_key,
                    trace_s3_key=row.trace_s3_key,
                    artifacts=artifacts_by_report.get(row.id, ()),
                )
                if stale:
                    stale_keys_by_report[row.id] = [key for _, key in stale]
            return report_ids, stale_keys_by_report

    def _reconcile_online(self, summary: Dict[str, int], *, read_artifacts: bool) -> None:
        # 1. Discover report IDs and stale artifact keys in one unlocked read session.
        report_ids, stale_keys_by_report = self._discover_reconcile_targets(
            read_artifacts=read_artifacts
        )

        for report_id in report_ids:
            # Read stale artifact objects with no database session open.
            stale_keys = stale_keys_by_report.get(report_id, [])
            artifact_policy = {key: self._artifact_policy_from_storage(key) for key in stale_keys}

            # 2. Under the row lock: reread and recompute from committed data.
            try:
                with self.db_manager.get_session() as session:
                    report = (
                        self._locked_report(session, str(report_id), load_write_collections=True)
                        if "_locked_report" not in vars(self)
                        else self._locked_report(session, str(report_id))
                    )
                    if report is None:
                        continue
                    self._reconcile_report(report, summary)
                    summary["artifact_policy_updates"] += self._reconcile_artifacts(
                        report, artifact_policy
                    )
                    session.commit()
            except OperationalError as exc:
                if not isinstance(exc.orig, LockNotAvailable):
                    raise
                summary["locked_report_skips"] += 1
                logger.warning("Reconciliation skipped a report held by another writer")

    def update_existing_categorizations(self) -> int:
        """Compatibility wrapper for the admin categorization endpoint."""

        return self.reconcile_reader_state()["classification_updates"]

    @staticmethod
    def _locked_report(
        session: Session,
        report_id: str,
        *,
        load_write_collections: bool = False,
    ) -> Any:
        # Legacy Column-based models are dynamically typed at the ORM boundary.
        query = session.query(Report)
        if load_write_collections and callable(getattr(query, "options", None)):
            query = query.options(*_WRITE_COLLECTIONS)
        return query.filter(Report.id == report_id).with_for_update().first()
