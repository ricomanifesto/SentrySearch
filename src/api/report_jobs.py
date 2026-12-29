"""Load scoped generation context and retry evaluation for existing report jobs."""

import logging
from collections.abc import Callable, Mapping
from copy import deepcopy
from typing import Any, Dict

from src.core.evidence_admissibility import ContentPolicyExclusion
from src.core.evidence_grounding import (
    _expand_tokens,
    rewrite_introduces_unattested_claims,
)
from src.core.markdown_generator import generate_markdown
from src.core.research_plan import ResearchOptions
from src.core.report_content_policy import load_checked_report
from src.core.report_evaluator import SavedReportEvaluation
from src.core.workspace_context import (
    PriorWorkspaceContext,
    SiblingSeedBundle,
    build_prior_workspace_context,
    validate_sibling_seed_context,
)
from src.domain.reports import ReportStatus
from src.storage.error_logging import error_text, log_exception
from src.storage.report_service import ReportStorageService

logger = logging.getLogger(__name__)


def load_prior_workspace_context(
    report_service: ReportStorageService, tool_name: str, user_id: str
) -> PriorWorkspaceContext:
    """Load bounded, orientation-only prior workspace reports; degrade gracefully on error."""

    empty = PriorWorkspaceContext(
        tool_name=tool_name,
        reports=(),
        considered_count=0,
        excluded_count=0,
    )
    if not user_id or not tool_name.strip():
        return empty
    try:
        rows = report_service.list_reports(
            limit=20,
            offset=0,
            search_query=tool_name,
            statuses=[ReportStatus.COMPLETED],
            eligible_for_handoff=True,
            sort_by="created_at",
            sort_order="desc",
            user_id=user_id,
        )
    except Exception as exc:
        logger.warning(
            "Failed to load prior workspace context for %s: %s", tool_name, error_text(exc)
        )
        return empty
    if not isinstance(rows, (list, tuple)):
        return empty
    return build_prior_workspace_context(tool_name, rows, expected_user_id=user_id)


def load_pending_context(
    report_service: ReportStorageService,
    report_id: str,
    user_id: str,
    *,
    runtime: bool,
    legacy_options: ResearchOptions,
) -> tuple[SiblingSeedBundle | None, ResearchOptions]:
    """Runtime workers require the owner-scoped request. Legacy jobs already have it."""
    try:
        pending = report_service.get_report(report_id, include_content=False, owner_user_id=user_id)
    except Exception as exc:
        if runtime:
            raise
        logger.warning(
            "Failed to load pending sibling seed context for %s: %s", report_id, error_text(exc)
        )
        return None, legacy_options
    if runtime and (not isinstance(pending, dict) or pending.get("user_id") != user_id):
        raise ValueError("Pending report unavailable for generation")
    data = pending.get("threat_data") if isinstance(pending, dict) else None
    if not isinstance(data, dict):
        return None, legacy_options
    options = (
        ResearchOptions.model_validate(data.get("_research_options", {}))
        if runtime
        else legacy_options
    )
    raw_seeds = data.get("_seed_context")
    if not isinstance(raw_seeds, list) or not raw_seeds:
        return None, options
    bundle = validate_sibling_seed_context(raw_seeds)
    return (bundle if bundle.admitted else None), options


def run_report_evaluation(
    report_service: ReportStorageService,
    report_id: str,
    user_id: str,
    *,
    reader_safe_threat_data: Callable[[dict[str, Any]], dict[str, Any] | None],
    canonicalize_profile_sources: Callable[[Mapping[str, Any]], tuple[dict[str, Any], list[dict]]],
    evaluate_saved_report: Callable[[Mapping[str, Any]], SavedReportEvaluation],
) -> None:
    """Retry only the quality judge for an existing synthesized report."""

    report = report_service.get_report(report_id, include_content=False, owner_user_id=user_id)
    if report is None or report.get("user_id") != user_id:
        return
    try:
        report = load_checked_report(report, report_service.s3_manager.download_content)
    except ContentPolicyExclusion:
        logger.info("Report %s is unavailable for evaluation under content policy", report_id)
        # This job was already queued. Retire it through the existing lease so
        # an excluded oldest-first row cannot starve later pending evaluations.
        evaluation_lease = report_service.claim_report_evaluation(report_id, user_id=user_id)
        if evaluation_lease is not None:
            report_service.fail_report_evaluation(
                report_id, evaluation_lease=evaluation_lease, error_code="content_policy_excluded"
            )
        return
    except Exception:
        # Admission may already have queued a legacy job. Release it through the
        # fenced failure contract so a transient content outage remains retryable.
        logger.exception("Report content could not be checked for evaluation %s", report_id)
        evaluation_lease = report_service.claim_report_evaluation(report_id, user_id=user_id)
        if evaluation_lease is not None:
            report_service.fail_report_evaluation(
                report_id,
                evaluation_lease=evaluation_lease,
                error_code="report_content_unavailable",
            )
        return
    # Only policy-admitted content may reach the evaluator.
    evaluation_route: Dict[str, Any] | None = None
    assessment: Dict[str, Any] | None = None
    evaluation_lease = report_service.claim_report_evaluation(report_id, user_id=user_id)
    if evaluation_lease is None:
        return
    try:
        threat_data = reader_safe_threat_data(report)
        if not isinstance(threat_data, dict):
            report_service.fail_report_evaluation(
                report_id,
                evaluation_lease=evaluation_lease,
                error_code="missing_report_evidence",
            )
            return

        safe_profile, web_sources = canonicalize_profile_sources(threat_data)
        result = evaluate_saved_report(deepcopy(safe_profile))
        evaluation_route = result.evaluation_route
        assessment = result.quality_assessment
        if not result.succeeded:
            report_service.fail_report_evaluation(
                report_id,
                evaluation_lease=evaluation_lease,
                error_code=result.failure_code or "evaluator_unavailable",
                quality_assessment=assessment,
                evaluation_route=evaluation_route,
            )
            return

        persisted_profile = {
            key: value
            for key, value in result.profile.items()
            if not key.startswith("_") and key != "comprehensiveWebSearchSources"
        }
        if persisted_profile == safe_profile:
            persisted_profile = dict(safe_profile)
        else:
            persisted_profile, persisted_sources = canonicalize_profile_sources(persisted_profile)
            if [source.get("url") for source in persisted_sources] != [
                source.get("url") for source in web_sources
            ]:
                raise ValueError("Evaluator retry changed the source ledger")
            core = persisted_profile.get("coreMetadata")
            target_name = core.get("name") if isinstance(core, Mapping) else None
            target_tokens = (
                frozenset(_expand_tokens(target_name))
                if isinstance(target_name, str) and target_name.strip()
                else frozenset()
            )
            excerpt_lines: list[str] = []
            attribution = safe_profile.get("claimAttribution")
            if isinstance(attribution, Mapping) and isinstance(attribution.get("claims"), list):
                for claim in attribution["claims"]:
                    if isinstance(claim, Mapping) and isinstance(
                        claim.get("supportingEvidence"), list
                    ):
                        for entry in claim["supportingEvidence"]:
                            if isinstance(entry, Mapping) and entry.get("excerpt"):
                                excerpt_lines.append(str(entry["excerpt"]))
            attested_text = "\n".join(excerpt_lines)
            for guarded_section in ("technicalDetails", "toolOverview"):
                orig_sec = safe_profile.get(guarded_section)
                new_sec = persisted_profile.get(guarded_section)
                if (
                    isinstance(orig_sec, Mapping)
                    and isinstance(new_sec, Mapping)
                    and orig_sec != new_sec
                ):
                    unattested = rewrite_introduces_unattested_claims(
                        guarded_section,
                        orig_sec,
                        new_sec,
                        evidence_text=attested_text,
                        target_tokens=target_tokens,
                    )
                    if unattested:
                        raise ValueError(
                            f"Evaluator rewrite introduced unattested claims in {guarded_section}"
                        )
        rendered_profile = dict(persisted_profile)
        rendered_profile["_quality_assessment"] = assessment
        private_audit = (report.get("threat_data") or {}).get("evidenceAdmissibility")
        if isinstance(private_audit, dict):
            persisted_profile["evidenceAdmissibility"] = private_audit
        report_service.complete_report_evaluation(
            report_id,
            evaluation_lease=evaluation_lease,
            quality_assessment=assessment,
            evaluation_route=evaluation_route,
            threat_data=persisted_profile,
            markdown_content=generate_markdown(rendered_profile),
        )
    except Exception as exc:
        log_exception(logger, f"Evaluator retry failed for report {report_id}", exc)
        report_service.fail_report_evaluation(
            report_id,
            evaluation_lease=evaluation_lease,
            error_code="evaluator_unavailable",
            quality_assessment=assessment,
            evaluation_route=evaluation_route,
        )
