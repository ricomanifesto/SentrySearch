"""Claims-free source leads export and deterministic gate-remediation guidance."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
import re
from typing import Any, Literal
from urllib.parse import urlunsplit

from src.core.source_urls import bracketed_link_target, split_url
from src.domain.versioning import SOURCE_LEADS_SCHEMA_VERSION

SCHEMA_NAME = "sentrysearch.source_leads"
SCHEMA_VERSION = SOURCE_LEADS_SCHEMA_VERSION

EPISTEMIC_NOTICE = (
    "Claims-free discovery package: contains canonical source URLs and deterministic "
    "gate-remediation guidance only. Unverified model narrative and extracted claims "
    "are intentionally omitted."
)

FALLBACK_REMEDIATION_HINT = (
    "Verify this section directly against the primary vendor advisory and independent "
    "telemetry sources listed below before operational use."
)

RemediationSeverity = Literal["blocking", "advisory"]

_MAX_TITLE_LENGTH = 200
_MAX_ACCESS_DATE_LENGTH = 64
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")

_CANONICAL_EVIDENCE_ROLES: frozenset[str] = frozenset(
    {
        "operational",
        "context_only",
        "excluded_non_operational",
        "direct_evidence",
        "general_practice",
        "primary",
        "secondary",
        "supporting",
        "reference",
    }
)

_EXACT_REMEDIATION_HINTS: dict[str, str] = {
    # webSearchSources
    "authoritative_sources": (
        "Confirm findings directly against primary vendor advisories, NVD/CISA records, "
        "or firsthand incident reports from the discovery links below."
    ),
    "evidence_boundaries": (
        "Exclude non-operational, tabletop, or reserved-documentation sources and corroborate "
        "any operational claim using an admitted primary source."
    ),
    "query_specificity": (
        "Broaden target investigation queries across vendor advisories, affected-version notes, "
        "telemetry observables, and defensive guidance."
    ),
    "source_recency_diversity": (
        "Cross-check publication dates and corroborate single-source reporting with independent "
        "vendor and defender telemetry advisories."
    ),
    # technicalDetails
    "technical_specificity": (
        "Verify exact execution architecture, affected product versions, and technical root cause "
        "directly in the primary vendor advisory or technical analysis."
    ),
    "factual_grounding": (
        "Audit technical claims line-by-line against primary source snapshots before reusing "
        "them in briefings or engineering tickets."
    ),
    "environment_precision": (
        "Confirm exact affected software versions, operating systems, patches, and prerequisite "
        "configurations directly from vendor release notes."
    ),
    "operational_utility": (
        "Extract concrete configuration, patch, and telemetry requirements directly from primary "
        "advisories before operational handoff."
    ),
    # commandAndControl
    "protocol_specificity": (
        "Validate transport protocols, ports, and request/response structures from packet "
        "captures or firsthand technical write-ups rather than narrative summaries."
    ),
    "observable_accuracy": (
        "Verify protocol observables and distinguish confirmed verbatim telemetry from inferred "
        "or summarized behavior before writing network rules."
    ),
    "beaconing_detail": (
        "Confirm traffic cadence, jitter, or ordinary communication baselines from primary "
        "telemetry reports before setting anomaly thresholds."
    ),
    "c2_detection_guidance": (
        "Validate network monitoring logic against benign enterprise baselines and primary "
        "protocol references before deploying alerting."
    ),
    # detectionAndMitigation
    "ioc_validity": (
        "Strip documentation-only, private, or malformed indicators and confirm any operational "
        "IOC verbatim against an admitted primary source."
    ),
    "behavioral_specificity": (
        "Anchor behavioral detection rules to exact parent-child process trees, verbatim command "
        "patterns, and benign-corpus false-positive tests."
    ),
    "indicator_context": (
        "Document the operational role, collection surface, and expected benign collisions for "
        "each candidate indicator before deployment."
    ),
    "detection_actionability": (
        "Validate detection predicates locally against realistic benign enterprise logs before "
        "promoting rules to production monitoring."
    ),
    "detection.direct_source_citation": (
        "Confirm every detection claim against an admitted primary source link before promoting "
        "it into hunting queries or alerting."
    ),
    # threatIntelligence
    "attribution_discipline": (
        "Treat actor and campaign links as unverified until corroborated by independent primary "
        "reporting with explicit confidence calibration."
    ),
    "risk_justification": (
        "Verify exploitation status, exposure scope, and operational impact directly against "
        "authoritative advisories such as vendor bulletins and KEV/EPSS feeds."
    ),
    "campaign_timeframes": (
        "Confirm first-observed, disclosure, and active-exploitation dates directly from primary "
        "advisory timelines."
    ),
    "ttp_linkage": (
        "Map techniques only from directly observed telemetry documented in primary incident "
        "reports rather than extrapolated playbooks."
    ),
    # forensicArtifacts
    "artifact_specificity": (
        "Confirm exact file paths, registry keys, and event log IDs verbatim in firsthand "
        "forensic analyses before building collection scripts."
    ),
    "artifact_context": (
        "Verify what each host or network artifact proves versus benign administrative activity "
        "before drawing incident conclusions."
    ),
    "artifact_breadth": (
        "Review host, log, and network evidence surfaces in primary incident reports to ensure "
        "collection covers the full attack path."
    ),
    # mitigationAndResponse
    "actionable_mitigations": (
        "Verify vendor patches, workarounds, and hardening steps directly in the official "
        "security bulletin before issuing change guidance."
    ),
    "ir_soundness": (
        "Review containment and eradication steps against environment-specific change controls "
        "and primary vendor remediation guidance."
    ),
    "prioritization": (
        "Sequence remediation actions using verified exposure, patch availability, and confirmed "
        "exploitation evidence from primary sources."
    ),
    "procedural_and_technical_balance": (
        "Pair verified technical mitigations with documented containment, verification, and "
        "rollback procedures before execution."
    ),
    # Evidence admissibility & deterministic rules
    "evidence.no_documentation_ip": (
        "Remove RFC 5737 / RFC 3849 documentation-only IP indicators and verify any network "
        "observables against admitted operational telemetry."
    ),
    "evidence.operational_source_purpose": (
        "Replace excluded training, tabletop, or non-operational sources with admitted primary "
        "threat intelligence advisories before operational use."
    ),
    "evidence.admissibility_blocked": (
        "Resolve deterministic evidence-admissibility blockers by excluding non-operational "
        "sources and invalid indicators, then verify directly against primary advisories."
    ),
    "evidence.admissibility_unassessed": (
        "Re-generate or audit this record through deterministic evidence-admissibility checks "
        "before trusting extracted claims or indicators."
    ),
    "source.training-scenario": (
        "Discard training, tabletop, or fictional scenario sources and pivot to admitted primary "
        "vendor or incident-response advisories."
    ),
    "source.reserved-example-host": (
        "Discard reserved example domains (such as example.com or localhost) and locate "
        "authoritative operational sources for the target."
    ),
    "source.special-use-reference": (
        "Treat special-use address RFCs and registries as background reference only, not "
        "threat-specific operational evidence."
    ),
    "source.intent-unverified": (
        "Open and inspect the canonical source URL directly because snapshot content could not "
        "be captured for automated verification."
    ),
    "indicator.ip-documentation": (
        "Remove documentation-only IP ranges (TEST-NET / 2001:db8::/32) from indicator lists; "
        "never block documentation addresses in production controls."
    ),
    "indicator.ip-private-context": (
        "Remove RFC 1918 / ULA private network addresses from external blocklists unless scoped "
        "to internal incident-specific telemetry."
    ),
    "indicator.ip-special-use": (
        "Remove IANA special-use network addresses from indicator exports and verify external "
        "infrastructure directly in primary telemetry."
    ),
    "indicator.ip-invalid": (
        "Discard malformed indicator values and extract exact observables directly from primary "
        "advisories or local telemetry."
    ),
    # Consistency & evaluation lifecycle
    "consistency.timeline": (
        "Reconcile conflicting disclosure, publication, and observed-activity dates directly "
        "against the primary vendor advisory timeline."
    ),
    "consistency.technical_claims": (
        "Resolve contradictory technical details across sections by verifying exact product "
        "behavior in primary documentation."
    ),
    "consistency.terminology": (
        "Standardize conflicting software names, CVE identifiers, and technical terms against "
        "authoritative vendor and NVD records."
    ),
    "consistency.evidence_boundaries": (
        "Audit cross-section claims to ensure non-operational or unverified context is not "
        "presented as direct operational evidence."
    ),
    "consistency.cross_section_conflict": (
        "Resolve recorded cross-section conflicts directly against primary sources before "
        "recording an analyst acceptance disposition."
    ),
    "evaluation.legacy_likert": (
        "Re-run binary criterion evaluation (without repeating web research) to upgrade this "
        "legacy 0-5 scored record to deterministic gate checks."
    ),
    "evaluation.failed": (
        "Retry quality evaluation to obtain binary criterion gate results before relying on "
        "narrative findings."
    ),
    "evaluation.unrecorded": (
        "Run binary criterion evaluation on this completed record before assessing operational "
        "reuse eligibility."
    ),
    "evaluation.pending": (
        "Wait for the active binary criterion evaluation run to finish before evaluating "
        "handoff eligibility."
    ),
    "section_evaluation_unavailable": (
        "Re-run evaluation or manually verify this unevaluated section directly against the "
        "canonical discovery sources listed below."
    ),
}

_CATEGORY_REMEDIATION_RULES: tuple[tuple[tuple[str, ...], str], ...] = (
    (
        ("citation", "attribution", "source_id", "unattributed"),
        "Verify claim-to-source attribution directly against the canonical discovery URLs "
        "below before operational reuse.",
    ),
    (
        ("version", "scope", "environment", "dependency", "os_"),
        "Confirm exact affected versions, platforms, and prerequisite scope directly in the "
        "primary vendor advisory.",
    ),
    (
        ("ioc", "indicator", "observable", "detect", "sigma", "kql", "yara", "artifact"),
        "Verify detection observables verbatim in primary sources and test candidate logic "
        "locally against benign enterprise baselines.",
    ),
    (
        ("conflict", "consisten", "timeline", "contradict"),
        "Reconcile cross-section timeline and technical conflicts directly against primary "
        "advisory records before operational use.",
    ),
    (
        ("admissib", "documentation", "training", "reserved", "domain_safety", "evidence"),
        "Audit source admissibility and exclude non-operational or reserved-range material "
        "before trusting downstream findings.",
    ),
    (
        ("legacy", "likert", "evaluat", "unrecorded", "unavailable"),
        "Run or retry binary criterion evaluation to obtain complete gate checks before "
        "operational handoff.",
    ),
)


@dataclass(frozen=True, slots=True)
class SourceLeadEntry:
    """Single canonical, claims-free discovery URL entry."""

    url: str
    title: str
    domain: str
    access_date: str | None = None
    evidence_role: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "title": self.title,
            "domain": self.domain,
            "access_date": self.access_date,
            "evidence_role": self.evidence_role,
        }


@dataclass(frozen=True, slots=True)
class FailedCheckRemediation:
    """Deterministic application-owned remediation guidance for one failed gate check."""

    check_id: str
    section: str
    severity: RemediationSeverity
    remediation_hint: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "check_id": self.check_id,
            "section": self.section,
            "severity": self.severity,
            "remediation_hint": self.remediation_hint,
        }


@dataclass(frozen=True, slots=True)
class SourceLeadsPackage:
    """Claims-free source leads export package for analyst pivoting and remediation."""

    report_id: str
    target: str
    created_at: str
    evaluation_status: str
    evaluation_verdict: str | None
    review_status: str
    eligible_for_handoff: bool
    failed_checks: list[FailedCheckRemediation]
    sources: list[SourceLeadEntry]
    schema: str = SCHEMA_NAME
    schema_version: int = SCHEMA_VERSION
    epistemic_notice: str = EPISTEMIC_NOTICE

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "schema_version": self.schema_version,
            "report_id": self.report_id,
            "target": self.target,
            "created_at": self.created_at,
            "evaluation_status": self.evaluation_status,
            "evaluation_verdict": self.evaluation_verdict,
            "review_status": self.review_status,
            "eligible_for_handoff": self.eligible_for_handoff,
            "epistemic_notice": self.epistemic_notice,
            "failed_checks": [item.to_dict() for item in self.failed_checks],
            "sources": [source.to_dict() for source in self.sources],
        }


def _clean_plain_text(value: object, *, max_length: int) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = _CONTROL_CHARS_RE.sub(" ", value)
    cleaned = " ".join(cleaned.split()).strip()
    if len(cleaned) > max_length:
        return f"{cleaned[: max_length - 3].rstrip()}..."
    return cleaned


def _canonical_http_url_and_host(raw_url: object) -> tuple[str, str] | None:
    if not isinstance(raw_url, str):
        return None
    candidate = raw_url.strip()
    if not candidate:
        return None
    parts = split_url(candidate)
    if parts is None:
        return None
    scheme = parts.scheme.lower()
    hostname = (parts.hostname or "").strip().strip(".").lower()
    if scheme not in {"http", "https"} or not parts.netloc or not hostname:
        return None
    canonical = urlunsplit((scheme, parts.netloc.lower(), parts.path or "", parts.query, ""))
    return canonical, hostname


def _sanitize_domain(raw_domain: object, fallback_host: str) -> str:
    if isinstance(raw_domain, str):
        candidate = raw_domain.strip().strip(".").lower()
        if (
            candidate
            and "://" not in candidate
            and "/" not in candidate
            and not any(ch.isspace() for ch in candidate)
        ):
            return candidate
    return fallback_host


def _sanitize_evidence_role(source: Mapping[str, Any]) -> str | None:
    for key in ("evidence_role", "evidenceRole", "evidence_purpose", "evidencePurpose"):
        raw = source.get(key)
        if isinstance(raw, str):
            normalized = raw.strip().lower()
            if normalized in _CANONICAL_EVIDENCE_ROLES:
                return normalized
    return None


def _source_as_mapping(item: object) -> dict[str, Any] | None:
    if isinstance(item, Mapping):
        return {str(key): value for key, value in item.items()}
    model_dump = getattr(item, "model_dump", None)
    if callable(model_dump):
        dumped = model_dump()
        if isinstance(dumped, Mapping):
            return {str(key): value for key, value in dumped.items()}
    return None


def _extract_raw_sources_list(report: Mapping[str, Any]) -> Sequence[Any]:
    direct = report.get("web_sources")
    if isinstance(direct, Sequence) and not isinstance(direct, (str, bytes)) and len(direct) > 0:
        return direct

    threat_data = report.get("threat_data")
    if not isinstance(threat_data, Mapping):
        return ()

    web_search_sources = threat_data.get("webSearchSources")
    if isinstance(web_search_sources, Mapping):
        primary = web_search_sources.get("primarySources")
        if isinstance(primary, Sequence) and not isinstance(primary, (str, bytes)) and primary:
            return primary

    for key in ("webSources", "web_sources"):
        candidate = threat_data.get(key)
        if (
            isinstance(candidate, Sequence)
            and not isinstance(candidate, (str, bytes))
            and candidate
        ):
            return candidate
        if isinstance(candidate, Mapping):
            nested = candidate.get("primarySources")
            if isinstance(nested, Sequence) and not isinstance(nested, (str, bytes)) and nested:
                return nested

    return ()


def extract_claims_free_sources(report: Mapping[str, Any]) -> list[SourceLeadEntry]:
    """Extract canonical discovery URLs while dropping all narrative and claim fields."""

    raw_sources = _extract_raw_sources_list(report)
    entries: list[SourceLeadEntry] = []
    seen_urls: set[str] = set()

    for raw_item in raw_sources:
        source = _source_as_mapping(raw_item)
        if source is None:
            continue
        parsed = _canonical_http_url_and_host(source.get("url"))
        if parsed is None:
            continue
        canonical_url, hostname = parsed
        if canonical_url in seen_urls:
            continue
        seen_urls.add(canonical_url)

        domain = _sanitize_domain(source.get("domain"), hostname)
        title = _clean_plain_text(source.get("title"), max_length=_MAX_TITLE_LENGTH) or domain
        raw_access_date = source.get("access_date") or source.get("accessDate")
        access_date = _clean_plain_text(raw_access_date, max_length=_MAX_ACCESS_DATE_LENGTH) or None
        evidence_role = _sanitize_evidence_role(source)

        entries.append(
            SourceLeadEntry(
                url=canonical_url,
                title=title,
                domain=domain,
                access_date=access_date,
                evidence_role=evidence_role,
            )
        )

    return entries


def get_remediation_hint(check_id: str) -> str:
    """Return deterministic, application-owned remediation prose for a check identifier."""

    normalized = _clean_plain_text(check_id, max_length=120).lower()
    if not normalized:
        return FALLBACK_REMEDIATION_HINT

    # An address needs the same advice whether it stands alone or is a URL's host.
    normalized = normalized.replace("indicator.url-host-ip-", "indicator.ip-")
    exact = _EXACT_REMEDIATION_HINTS.get(normalized)
    if exact is not None:
        return exact

    if "." in normalized:
        suffix = normalized.rsplit(".", 1)[-1]
        suffix_match = _EXACT_REMEDIATION_HINTS.get(suffix)
        if suffix_match is not None:
            return suffix_match

    for keywords, hint in _CATEGORY_REMEDIATION_RULES:
        if any(keyword in normalized for keyword in keywords):
            return hint

    return FALLBACK_REMEDIATION_HINT


def _normalize_severity(raw_severity: object) -> RemediationSeverity:
    if isinstance(raw_severity, str) and raw_severity.strip().lower() == "blocking":
        return "blocking"
    return "advisory"


def _normalize_check_id(raw_id: object, fallback: str = "unknown_check") -> str:
    cleaned = _clean_plain_text(raw_id, max_length=80)
    return cleaned or fallback


def _extract_quality_assessment(report: Mapping[str, Any]) -> Mapping[str, Any] | None:
    assessment = report.get("quality_assessment")
    if isinstance(assessment, Mapping):
        return assessment
    threat_data = report.get("threat_data")
    if isinstance(threat_data, Mapping):
        nested = threat_data.get("_quality_assessment")
        if isinstance(nested, Mapping):
            return nested
    return None


def _extract_evidence_admissibility(report: Mapping[str, Any]) -> Mapping[str, Any] | None:
    admissibility = report.get("evidence_admissibility")
    if isinstance(admissibility, Mapping):
        return admissibility
    model_dump = getattr(admissibility, "model_dump", None)
    if callable(model_dump):
        dumped = model_dump()
        if isinstance(dumped, Mapping):
            return dumped
    threat_data = report.get("threat_data")
    if isinstance(threat_data, Mapping):
        nested = threat_data.get("evidenceAdmissibility")
        if isinstance(nested, Mapping):
            return nested
    return None


def build_failed_check_remediations(  # noqa: C901 - existing per-check remedies
    report: Mapping[str, Any],
    *,
    evaluation_status: str | None = None,
    evaluation_verdict: str | None = None,
) -> list[FailedCheckRemediation]:
    """Build deterministic remediation guidance from failed evaluation and evidence checks."""

    remediations: list[FailedCheckRemediation] = []
    seen_keys: set[tuple[str, str]] = set()

    def _add(check_id: str, section: str, severity: RemediationSeverity) -> None:
        normalized_id = _normalize_check_id(check_id)
        normalized_section = _clean_plain_text(section, max_length=64) or "general"
        key = (normalized_id.lower(), normalized_section.lower())
        if key in seen_keys:
            return
        seen_keys.add(key)
        remediations.append(
            FailedCheckRemediation(
                check_id=normalized_id,
                section=normalized_section,
                severity=severity,
                remediation_hint=get_remediation_hint(normalized_id),
            )
        )

    assessment = _extract_quality_assessment(report)
    if assessment is not None:
        section_validations = assessment.get("section_validations")
        if isinstance(section_validations, Mapping):
            for section_key, raw_validation in section_validations.items():
                if not isinstance(raw_validation, Mapping):
                    continue
                section_name = str(raw_validation.get("section") or section_key)
                if (
                    raw_validation.get("was_evaluated") is False
                    or raw_validation.get("verdict") == "unavailable"
                ):
                    _add("section_evaluation_unavailable", section_name, "advisory")
                checks = raw_validation.get("checks")
                if not isinstance(checks, Sequence) or isinstance(checks, (str, bytes)):
                    continue
                for check in checks:
                    if not isinstance(check, Mapping) or check.get("passed") is not False:
                        continue
                    check_id = _normalize_check_id(
                        check.get("check_id") or check.get("id") or check.get("label")
                    )
                    _add(check_id, section_name, _normalize_severity(check.get("severity")))

        for top_key in ("criterion_checks", "checks"):
            flat_checks = assessment.get(top_key)
            if isinstance(flat_checks, Sequence) and not isinstance(flat_checks, (str, bytes)):
                for check in flat_checks:
                    if not isinstance(check, Mapping) or check.get("passed") is not False:
                        continue
                    check_id = _normalize_check_id(
                        check.get("check_id") or check.get("id") or check.get("label")
                    )
                    section_name = str(check.get("section") or "evaluation")
                    _add(check_id, section_name, _normalize_severity(check.get("severity")))

        consistency = assessment.get("consistency")
        if isinstance(consistency, Mapping):
            consistency_flags = (
                ("timeline_consistent", "consistency.timeline"),
                ("technical_claims_consistent", "consistency.technical_claims"),
                ("terminology_consistent", "consistency.terminology"),
                ("evidence_boundaries_respected", "consistency.evidence_boundaries"),
            )
            added_consistency = False
            for field_name, check_id in consistency_flags:
                if consistency.get(field_name) is False:
                    _add(check_id, "consistency", "blocking")
                    added_consistency = True
            raw_inconsistencies = consistency.get("inconsistencies")
            has_inconsistencies = (
                isinstance(raw_inconsistencies, Sequence)
                and not isinstance(raw_inconsistencies, (str, bytes))
                and any(isinstance(item, str) and item.strip() for item in raw_inconsistencies)
            )
            if not added_consistency and (
                consistency.get("passed") is False or has_inconsistencies
            ):
                _add("consistency.cross_section_conflict", "consistency", "blocking")

    admissibility = _extract_evidence_admissibility(report)
    raw_evidence_status = (
        report.get("evidence_admissibility_status")
        or (admissibility.get("status") if admissibility is not None else None)
        or ""
    )
    evidence_status = str(raw_evidence_status).strip().lower()
    if evidence_status == "blocked":
        added_admissibility_rule = False
        if admissibility is not None:
            for obs_key in (
                "source_observations",
                "sourceObservations",
                "indicator_observations",
                "indicatorObservations",
            ):
                observations = admissibility.get(obs_key)
                if not isinstance(observations, Sequence) or isinstance(observations, (str, bytes)):
                    continue
                for obs in observations:
                    if not isinstance(obs, Mapping):
                        continue
                    disposition = str(obs.get("disposition") or "").strip().lower()
                    if disposition not in {"excluded", "rejected"}:
                        continue
                    rule_id = _clean_plain_text(
                        obs.get("rule_id") or obs.get("ruleId"),
                        max_length=80,
                    )
                    if rule_id:
                        _add(rule_id, "evidenceAdmissibility", "blocking")
                        added_admissibility_rule = True
        if not added_admissibility_rule:
            _add("evidence.admissibility_blocked", "evidenceAdmissibility", "blocking")
    elif evidence_status == "unassessed":
        _add("evidence.admissibility_unassessed", "evidenceAdmissibility", "blocking")

    resolved_eval_status = (
        str(evaluation_status or report.get("evaluation_status") or "").strip().lower()
    )
    resolved_verdict = (
        str(evaluation_verdict or report.get("evaluation_verdict") or "").strip().lower()
    )
    if resolved_verdict == "legacy_likert":
        _add("evaluation.legacy_likert", "evaluation", "advisory")
    elif resolved_eval_status in {"failed", "unrecorded", "pending"}:
        _add(f"evaluation.{resolved_eval_status}", "evaluation", "blocking")

    blocking = [item for item in remediations if item.severity == "blocking"]
    advisory = [item for item in remediations if item.severity != "blocking"]
    return [*blocking, *advisory]


def _format_created_at(value: object) -> str:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, str) and value.strip():
        return value.strip()
    return ""


def build_source_leads_package(
    report: Mapping[str, Any],
    *,
    evaluation_status: str | None = None,
    evaluation_verdict: str | None = None,
    review_status: str | None = None,
    eligible_for_handoff: bool | None = None,
) -> SourceLeadsPackage:
    """Assemble a canonical claims-free source-leads package for a completed report."""

    resolved_eval_status = str(
        evaluation_status
        if evaluation_status is not None
        else (report.get("evaluation_status") or "unrecorded")
    )
    resolved_verdict_raw = (
        evaluation_verdict if evaluation_verdict is not None else report.get("evaluation_verdict")
    )
    resolved_verdict = (
        str(resolved_verdict_raw).strip()
        if resolved_verdict_raw is not None and str(resolved_verdict_raw).strip()
        else None
    )
    resolved_review_status = str(
        review_status
        if review_status is not None
        else (report.get("review_status") or "needs_evaluation")
    )
    resolved_handoff = (
        bool(eligible_for_handoff)
        if eligible_for_handoff is not None
        else bool(report.get("eligible_for_handoff", False))
    )

    sources = extract_claims_free_sources(report)
    failed_checks = build_failed_check_remediations(
        report,
        evaluation_status=resolved_eval_status,
        evaluation_verdict=resolved_verdict,
    )

    return SourceLeadsPackage(
        schema=SCHEMA_NAME,
        schema_version=SCHEMA_VERSION,
        report_id=str(report.get("id") or ""),
        target=_clean_plain_text(
            report.get("tool_name") or report.get("target") or "Unknown target",
            max_length=255,
        )
        or "Unknown target",
        created_at=_format_created_at(report.get("created_at")),
        evaluation_status=resolved_eval_status,
        evaluation_verdict=resolved_verdict,
        review_status=resolved_review_status,
        eligible_for_handoff=resolved_handoff,
        epistemic_notice=EPISTEMIC_NOTICE,
        failed_checks=failed_checks,
        sources=sources,
    )


def _escape_markdown_link_text(text: str) -> str:
    return text.replace("\\", "\\\\").replace("[", "\\[").replace("]", "\\]")


def render_source_leads_markdown(package: SourceLeadsPackage) -> str:
    """Render a deterministic, claims-free Markdown discovery package."""

    lines: list[str] = [
        f"# Source Leads: {package.target}",
        "",
        f"> **Epistemic notice:** {package.epistemic_notice}",
        "",
        "## Record Metadata",
        "",
        f"- **Schema:** `{package.schema}` (v{package.schema_version})",
        f"- **Report ID:** `{package.report_id}`",
        f"- **Target:** {package.target}",
        f"- **Created at:** {package.created_at or 'Unknown'}",
        f"- **Evaluation status:** {package.evaluation_status}",
        f"- **Evaluation verdict:** {package.evaluation_verdict or 'unrecorded'}",
        f"- **Review status:** {package.review_status}",
        f"- **Eligible for handoff:** {'Yes' if package.eligible_for_handoff else 'No'}",
        "",
        "## Gate Remediation Guidance",
        "",
    ]

    if package.failed_checks:
        for item in package.failed_checks:
            badge = "BLOCKING" if item.severity == "blocking" else "ADVISORY"
            lines.append(
                f"- **[{badge}] `{item.section}` / `{item.check_id}`:** {item.remediation_hint}"
            )
    else:
        lines.append("No failed gate checks recorded.")

    lines.extend(["", "## Canonical Discovery Sources", ""])

    if package.sources:
        for index, source in enumerate(package.sources, start=1):
            label = _escape_markdown_link_text(source.title)
            meta_parts: list[str] = [source.domain]
            if source.access_date:
                meta_parts.append(f"accessed {source.access_date}")
            if source.evidence_role:
                meta_parts.append(f"role: {source.evidence_role}")
            meta = " | ".join(meta_parts)
            lines.append(f"{index}. [{label}]({bracketed_link_target(source.url)}) — {meta}")
    else:
        lines.append("No canonical discovery sources recorded.")

    return "\n".join(lines) + "\n"
