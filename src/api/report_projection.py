"""Project checked report rows into reader, detail and source-lead responses."""

import logging
from collections.abc import Callable
from typing import Any, Dict, List
from urllib.parse import urlsplit

from src.api.contracts import (
    ClaimAttributionEntry,
    EvidenceAdmissibility,
    ReportDetail,
    ReportSource,
    SourceLeadsResponse,
)
from src.core.evidence_admissibility import (
    ContentPolicyExclusion,
    contains_virtual_event_promotion,
    reader_evidence_admissibility,
)
from src.core.markdown_generator import findings_first_markdown, without_evaluation_markdown
from src.core.report_content_policy import (
    ARTIFACT_POLICY_VERSION,
    ArtifactPolicyState,
    ArtifactPolicyStatus,
    artifact_policy_allows_reader,
)
from src.core.source_leads import build_source_leads_package
from src.core.source_ledger import (
    CLAIM_ATTRIBUTION_SCHEMA_VERSION,
)
from src.domain.reports import (
    READER_STATE_VERSION,
    AnalystDisposition,
    ClaimAttributionStatus,
    ClassificationStatus,
    EvaluationStatus,
    EvidenceAdmissibilityStatus,
    GenerationStage,
    ReportStatus,
    ReviewStatus,
    coerce_evaluation_status,
    derive_review_status,
    extract_evaluation_summary_metrics,
    has_completed_evaluation_payload,
    is_handoff_eligible,
    is_judgment_eligible,
    is_reuse_eligible,
)

logger = logging.getLogger(__name__)


def get_quality_score(report: Dict[str, Any]) -> float | None:
    score = report.get("quality_score")
    return float(score) if score is not None else None


def get_report_label(report: Dict[str, Any], field: str) -> str:
    return report.get(field) or "unknown"


def get_report_status(report: Dict[str, Any]) -> ReportStatus:
    return ReportStatus(report.get("status") or ReportStatus.COMPLETED.value)


def get_generation_stage(report: Dict[str, Any]) -> GenerationStage:
    raw_stage = report.get("generation_stage")
    if raw_stage:
        try:
            return GenerationStage(raw_stage)
        except ValueError:
            logger.warning("Unknown stored generation stage: %s", raw_stage)
    status = get_report_status(report)
    return (
        GenerationStage.QUEUED
        if status is ReportStatus.GENERATING
        else GenerationStage(status.value)
    )


def get_evaluation_status(report: Dict[str, Any]) -> EvaluationStatus:
    return coerce_evaluation_status(
        report.get("evaluation_status"),
        quality_score=get_quality_score(report),
        quality_assessment=get_quality_assessment(report),
    )


def get_quality_assessment(report: Dict[str, Any]) -> Dict[str, Any] | None:
    assessment = report.get("quality_assessment")
    if isinstance(assessment, dict):
        return assessment
    threat_data = report.get("threat_data")
    if isinstance(threat_data, dict) and isinstance(threat_data.get("_quality_assessment"), dict):
        return threat_data["_quality_assessment"]
    return None


def get_evidence_admissibility(report: Dict[str, Any]) -> Dict[str, Any] | None:
    """Return only an explicitly persisted or profile-owned safety assessment."""

    assessment = report.get("evidence_admissibility")
    if isinstance(assessment, dict):
        return assessment
    threat_data = report.get("threat_data")
    if isinstance(threat_data, dict) and isinstance(threat_data.get("evidenceAdmissibility"), dict):
        return threat_data["evidenceAdmissibility"]
    return None


def get_validated_evidence_admissibility(
    report: Dict[str, Any],
) -> EvidenceAdmissibility | None:
    """Validate the persisted safety record before publishing it on the API."""

    assessment = get_evidence_admissibility(report)
    if assessment is None:
        return None
    # reader_evidence_admissibility validates the full raw audit before filtering.
    return EvidenceAdmissibility.model_validate(reader_evidence_admissibility(assessment))


def needs_retained_markdown(report: Dict[str, Any]) -> bool:
    return bool(report.get("_markdown_s3_key") and report.get("markdown_content") is None)


def validate_retained_markdown(snapshot: Dict[str, Any], public: Dict[str, Any]) -> None:
    markdown_content = snapshot.get("markdown_content")
    if markdown_content is None:
        raise RuntimeError("Retained report content has not been loaded")
    if contains_virtual_event_promotion(markdown_content):
        raise ContentPolicyExclusion("Report contains an excluded virtual-event promotion")
    public["markdown_content"] = markdown_content


def markdown_policy_allows(report: Dict[str, Any]) -> bool:
    """The stored content-policy decision for the row's current Markdown artifact.

    A row with Markdown and no current-version ``allowed`` decision (``excluded``,
    ``unknown``, stale policy version, or not yet reconciled) fails closed. No
    object is read.
    """

    expected_key = report.get("_markdown_s3_key")
    if not expected_key:
        return artifact_policy_allows_reader(None, expected_s3_key=None)

    policy_state = report.get("_markdown_artifact_policy")
    if isinstance(policy_state, ArtifactPolicyState):
        return artifact_policy_allows_reader(policy_state, expected_s3_key=str(expected_key))

    raw_status = report.get("_markdown_policy_status")
    if raw_status is None:
        return False
    try:
        status = ArtifactPolicyStatus(raw_status)
    except ValueError:
        return False

    if "_markdown_policy_version" in report:
        raw_version = report.get("_markdown_policy_version")
        if raw_version is None or isinstance(raw_version, bool):
            return False
        try:
            policy_version = int(raw_version)
        except (TypeError, ValueError):
            return False
    else:
        policy_version = ARTIFACT_POLICY_VERSION

    state = ArtifactPolicyState(
        s3_key=str(expected_key),
        status=status,
        policy_version=policy_version,
    )
    return artifact_policy_allows_reader(state, expected_s3_key=str(expected_key))


def stored_reader_state(report: Dict[str, Any]) -> Dict[str, Any] | None:
    """Reader state written by the writers, when it is at the current version."""

    if report.get("reader_state_version") != READER_STATE_VERSION:
        return None
    try:
        return {
            "review_status": ReviewStatus(report["review_status"]),
            "eligible_for_judgment": bool(report["eligible_for_judgment"]),
            "eligible_for_acceptance": bool(report["eligible_for_acceptance"]),
            "eligible_for_handoff": bool(report["eligible_for_handoff"]),
        }
    except (KeyError, TypeError, ValueError):
        return None


def report_response_fields_from_checked(
    report: Dict[str, Any],
    *,
    source_parser: Callable[[dict[str, Any]], list[ReportSource]],
    sources: List[ReportSource] | None = None,
) -> Dict[str, Any]:
    """Project a policy-checked stored row through the shared lifecycle contract."""

    quality_score = get_quality_score(report)
    assessment = get_quality_assessment(report)
    evaluation_status = get_evaluation_status(report)
    eval_metrics = extract_evaluation_summary_metrics(
        evaluation_status=evaluation_status,
        quality_score=quality_score,
        quality_assessment=assessment,
    )
    report_status = get_report_status(report)
    evidence_admissibility = get_evidence_admissibility(report)
    try:
        evidence_status = EvidenceAdmissibilityStatus(
            report.get("evidence_admissibility_status")
            or (
                evidence_admissibility.get("status") if evidence_admissibility is not None else None
            )
            or EvidenceAdmissibilityStatus.UNASSESSED.value
        )
    except ValueError:
        evidence_status = EvidenceAdmissibilityStatus.BLOCKED
    attribution_version = str(report.get("claim_attribution_version") or "").strip() or None
    if (
        evidence_status is EvidenceAdmissibilityStatus.PASSED
        and attribution_version != CLAIM_ATTRIBUTION_SCHEMA_VERSION
    ):
        evidence_status = EvidenceAdmissibilityStatus.UNASSESSED
    analyst_disposition = AnalystDisposition(
        report.get("analyst_disposition") or AnalystDisposition.UNREVIEWED.value
    )
    # Writers store reader state in the writing transaction. Rows that have not
    # been reconciled to the current version (unreachable after a release)
    # derive it here from the same domain rules.
    reader_state = stored_reader_state(report)
    if reader_state is None:
        resolved_sources = sources if sources is not None else source_parser(report)
        reader_state = {
            "review_status": derive_review_status(
                report_status=report_status,
                evaluation_status=evaluation_status,
                quality_score=quality_score,
                quality_assessment=assessment,
                source_count=len(resolved_sources),
                evidence_admissibility_status=evidence_status,
            ),
            "eligible_for_judgment": is_judgment_eligible(
                report_status=report_status,
                evaluation_status=evaluation_status,
                quality_score=quality_score,
                quality_assessment=assessment,
            ),
            "eligible_for_acceptance": is_reuse_eligible(
                report_status=report_status,
                evaluation_status=evaluation_status,
                quality_score=quality_score,
                evidence_admissibility_status=evidence_status,
                quality_assessment=assessment,
            ),
            "eligible_for_handoff": is_handoff_eligible(
                report_status=report_status,
                evaluation_status=evaluation_status,
                quality_score=quality_score,
                evidence_admissibility_status=evidence_status,
                analyst_disposition=analyst_disposition,
                quality_assessment=assessment,
            ),
        }
    return {
        "id": report["id"],
        "tool_name": report["tool_name"],
        "category": get_report_label(report, "category"),
        "threat_type": get_report_label(report, "threat_type"),
        "classification_status": ClassificationStatus(
            report.get("classification_status") or ClassificationStatus.UNRECORDED.value
        ),
        "claim_attribution_status": ClaimAttributionStatus(
            report.get("claim_attribution_status") or ClaimAttributionStatus.LEGACY.value
        ),
        "claim_attribution_version": attribution_version,
        "evidence_admissibility_status": evidence_status,
        "evidence_admissibility_version": report.get("evidence_admissibility_version")
        or (
            evidence_admissibility.get("schemaVersion")
            if evidence_admissibility is not None
            else None
        ),
        "quality_score": (
            None
            if evaluation_status in (EvaluationStatus.FAILED, EvaluationStatus.PENDING)
            else quality_score
        ),
        "created_at": report["created_at"],
        "processing_time_ms": report.get("processing_time_ms") or 0,
        "status": report_status,
        "generation_stage": get_generation_stage(report),
        "generation_failure_stage": report.get("generation_failure_stage"),
        "generation_error_code": report.get("generation_error_code"),
        "generation_retryable": report.get("generation_retryable"),
        "generation_failure": report.get("generation_failure"),
        "evaluation_status": evaluation_status,
        "evaluation_verdict": eval_metrics["evaluation_verdict"],
        "evaluation_schema_version": eval_metrics["evaluation_schema_version"],
        "checks_passed": eval_metrics["checks_passed"],
        "checks_total": eval_metrics["checks_total"],
        "blocking_failures": eval_metrics["blocking_failures"],
        "advisory_failures": eval_metrics["advisory_failures"],
        "evaluation_error_code": report.get("evaluation_error_code"),
        "evaluation_attempts": report.get("evaluation_attempts") or 0,
        "evaluated_at": report.get("evaluated_at"),
        "review_status": reader_state["review_status"],
        "analyst_disposition": analyst_disposition,
        "eligible_for_judgment": reader_state["eligible_for_judgment"],
        "eligible_for_acceptance": reader_state["eligible_for_acceptance"],
        "eligible_for_handoff": reader_state["eligible_for_handoff"],
        "content_preview": report.get("content_preview"),
    }


def _has_historical_evaluation(report: Dict[str, Any], status: EvaluationStatus) -> bool:
    """A queued retry clears the error code before replacing the previous result."""
    return status in (
        EvaluationStatus.FAILED,
        EvaluationStatus.PENDING,
    ) and has_completed_evaluation_payload(
        quality_score=get_quality_score(report),
        quality_assessment=get_quality_assessment(report),
    )


def build_report_detail(
    report: Dict[str, Any],
    *,
    source_parser: Callable[[dict[str, Any]], list[ReportSource]],
    public_content: Dict[str, Any],
    include_content: bool,
) -> ReportDetail:
    """Assemble ReportDetail from an already-validated public projection without duplicate passes."""

    sources = source_parser(report)
    fields = report_response_fields_from_checked(
        report, source_parser=source_parser, sources=sources
    )
    projected_audit = get_evidence_admissibility(public_content)
    validated_admissibility = (
        EvidenceAdmissibility.model_validate(projected_audit)
        if projected_audit is not None
        else None
    )
    quality_assessment = public_content.get("quality_assessment")
    if not isinstance(quality_assessment, dict):
        quality_assessment = None
    evaluation_route = report.get("evaluation_route")
    if _has_historical_evaluation(report, fields["evaluation_status"]):
        quality_assessment = None
        evaluation_route = None
    markdown = report.get("markdown_content") if include_content else None
    if markdown and fields["evaluation_status"] in (
        EvaluationStatus.FAILED,
        EvaluationStatus.PENDING,
    ):
        markdown = without_evaluation_markdown(markdown)
    return ReportDetail(
        **fields,
        markdown_content=findings_first_markdown(markdown) if markdown else markdown,
        threat_data=public_content.get("threat_data"),
        web_sources=sources,
        search_tags=report.get("search_tags", []),
        generation_route=report.get("generation_route"),
        research_route=report.get("research_route"),
        synthesis_route=report.get("synthesis_route"),
        evaluation_route=evaluation_route,
        quality_assessment=quality_assessment,
        claim_attributions=get_claim_attributions(report),
        evidence_admissibility=validated_admissibility,
        current_disposition=report.get("current_disposition"),
        disposition_history=report.get("disposition_history", []),
    )


def get_report_sources(report: Dict[str, Any]) -> List[ReportSource]:
    """Return a stable source-evidence contract, including for older report rows."""

    raw_sources = report.get("web_sources")
    if not isinstance(raw_sources, list) or not raw_sources:
        threat_data = report.get("threat_data")
        if isinstance(threat_data, dict):
            web_search_sources = threat_data.get("webSearchSources")
            if isinstance(web_search_sources, dict):
                raw_sources = web_search_sources.get("primarySources")

    if not isinstance(raw_sources, list):
        return []

    normalized: List[ReportSource] = []
    for source in raw_sources:
        if not isinstance(source, dict):
            continue
        url = str(source.get("url") or "").strip()
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            continue
        normalized.append(
            ReportSource(
                source_id=(
                    str(source.get("source_id") or source.get("sourceId") or "").strip() or None
                ),
                title=str(source.get("title") or parsed.netloc),
                url=url,
                domain=str(source.get("domain") or parsed.netloc),
                access_date=str(source.get("access_date") or source.get("accessDate") or "Unknown"),
                relevance_score=str(
                    source.get("relevance_score") or source.get("relevanceScore") or "Unknown"
                ),
                content_type=str(
                    source.get("content_type") or source.get("contentType") or "Unknown"
                ),
                key_findings=str(
                    source.get("key_findings")
                    or source.get("keyFindings")
                    or "No findings recorded"
                ),
                evidence_purpose=(source.get("evidence_purpose") or source.get("evidencePurpose")),
                evidence_disposition=(
                    source.get("evidence_disposition") or source.get("evidenceDisposition")
                ),
                evidence_reason=(source.get("evidence_reason") or source.get("evidenceReason")),
                evidence_rule_id=(source.get("evidence_rule_id") or source.get("evidenceRuleId")),
                evidence_snapshot_status=(
                    source.get("evidence_snapshot_status") or source.get("evidenceSnapshotStatus")
                ),
                evidence_snapshot_sha256=(
                    source.get("evidence_snapshot_sha256") or source.get("evidenceSnapshotSha256")
                ),
                evidence_snapshot_captured_at=(
                    source.get("evidence_snapshot_captured_at")
                    or source.get("evidenceSnapshotCapturedAt")
                ),
                evidence_snapshot_final_url=(
                    source.get("evidence_snapshot_final_url")
                    or source.get("evidenceSnapshotFinalUrl")
                ),
                evidence_page_age=(
                    source.get("evidence_page_age") or source.get("evidencePageAge")
                ),
            )
        )
    return normalized


def get_claim_attributions(report: Dict[str, Any]) -> List[ClaimAttributionEntry]:
    """Return only explicit versioned claim links; never infer them for legacy records."""

    if report.get("claim_attribution_status") != ClaimAttributionStatus.ATTRIBUTED.value:
        return []
    threat_data = report.get("threat_data")
    attribution = threat_data.get("claimAttribution") if isinstance(threat_data, dict) else None
    raw_claims = attribution.get("claims") if isinstance(attribution, dict) else None
    if not isinstance(raw_claims, list):
        return []
    normalized: List[ClaimAttributionEntry] = []
    for claim in raw_claims:
        if not isinstance(claim, dict):
            continue
        normalized.append(
            ClaimAttributionEntry(
                claim_class=claim.get("claimClass"),
                claim=str(claim.get("claim") or ""),
                evidence_role=claim.get("evidenceRole"),
                source_ids=[str(source_id) for source_id in claim.get("sourceIds") or []],
                supporting_evidence=[
                    {
                        "source_id": str(support.get("sourceId") or ""),
                        "excerpt": str(support.get("excerpt") or ""),
                        "snapshot_sha256": str(support.get("snapshotSha256") or ""),
                    }
                    for support in claim.get("supportingEvidence") or []
                    if isinstance(support, dict)
                ],
            )
        )
    return normalized


def build_source_leads_response(
    report: Dict[str, Any],
    *,
    source_parser: Callable[[dict[str, Any]], list[ReportSource]],
    public_content: Dict[str, Any],
) -> SourceLeadsResponse:
    """Assemble a claims-free source-leads response from a policy-checked report."""

    sources = source_parser(report)
    fields = report_response_fields_from_checked(
        report, source_parser=source_parser, sources=sources
    )
    projected_audit = get_evidence_admissibility(public_content)
    quality_assessment = public_content.get("quality_assessment")
    if _has_historical_evaluation(report, fields["evaluation_status"]):
        quality_assessment = None
    safe_report: Dict[str, Any] = {
        "id": fields["id"],
        "tool_name": fields["tool_name"],
        "created_at": fields["created_at"],
        "web_sources": [source.model_dump() for source in sources],
        "threat_data": public_content.get("threat_data"),
        "quality_assessment": quality_assessment if isinstance(quality_assessment, dict) else None,
        "evidence_admissibility": projected_audit,
        "evidence_admissibility_status": fields["evidence_admissibility_status"].value,
    }
    verdict = fields["evaluation_verdict"]
    package = build_source_leads_package(
        safe_report,
        evaluation_status=fields["evaluation_status"].value,
        evaluation_verdict=verdict.value if verdict is not None else None,
        review_status=fields["review_status"].value,
        eligible_for_handoff=bool(fields["eligible_for_handoff"]),
    )
    return SourceLeadsResponse.model_validate(package.to_dict())
