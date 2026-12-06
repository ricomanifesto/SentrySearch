"""Deterministic checks for evaluator recommendations that assert source content."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from ipaddress import ip_address
import re
from typing import Any

_IP = re.compile(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9.])")
_HASH = re.compile(
    r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})(?![0-9a-fA-F])"
)
_URL = re.compile(r"https?://[^\s<>()\[\]{}]+", re.IGNORECASE)
_DOMAIN = re.compile(
    r"(?<![A-Za-z0-9-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}"
)
_IOC_FIELD_PATTERNS = {
    "ips": re.compile(r"\b(?:ips?|ip addresses?)\b", re.IGNORECASE),
    "domains": re.compile(r"\bdomains?\b", re.IGNORECASE),
    "urls": re.compile(r"\burls?\b", re.IGNORECASE),
    "hashes": re.compile(r"\b(?:hashes?|sha-?256|sha-?1|md5)\b", re.IGNORECASE),
}


class RecommendationVerificationOutcome(StrEnum):
    """Deterministic outcome for one evaluator recommendation check."""

    NO_IOC_ASSERTION = "no_ioc_assertion"
    VERIFIED_GROUNDED = "verified_grounded"
    UNVERIFIED_UNGROUNDED = "unverified_ungrounded"


class PostVerificationGateAction(StrEnum):
    """Assessment gate transition triggered after recommendation verification."""

    PRESERVE = "preserve"
    FLAG_NEEDS_IMPROVEMENT = "flag_needs_improvement"
    DOWNGRADE_PASS_TO_ENHANCEMENT = "downgrade_pass_to_enhancement"


@dataclass(frozen=True, slots=True)
class RecommendationVerificationResult:
    """Outcome and grounded evidence for a single recommendation string."""

    recommendation: str
    outcome: RecommendationVerificationOutcome
    candidate_values: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    reason: str | None = None


def resolve_post_verification_gate_action(
    *,
    current_verdict: Any,
    has_unverified: bool,
) -> PostVerificationGateAction:
    """Determine the post-verification assessment gate transition."""

    if not has_unverified:
        return PostVerificationGateAction.PRESERVE
    if current_verdict == "pass":
        return PostVerificationGateAction.DOWNGRADE_PASS_TO_ENHANCEMENT
    return PostVerificationGateAction.FLAG_NEEDS_IMPROVEMENT


def _operational_snapshot_text(
    sources: Iterable[Mapping[str, Any]],
    profile: Mapping[str, Any] | None,
) -> str:
    parts: list[str] = []
    for source in sources:
        if source.get("evidencePurpose") != "operational":
            continue
        snapshot = source.get("contentSnapshot")
        if not isinstance(snapshot, Mapping) or snapshot.get("status") != "captured":
            continue
        text = str(snapshot.get("text") or "").strip()
        if text:
            parts.append(text)
    if isinstance(profile, Mapping):
        source_block = profile.get("webSearchSources")
        primary_sources = (
            source_block.get("primarySources") if isinstance(source_block, Mapping) else []
        )
        admitted_ids = {
            str(source.get("sourceId") or "")
            for source in primary_sources or []
            if isinstance(source, Mapping)
            and source.get("evidencePurpose") == "operational"
            and source.get("evidenceSnapshotStatus") == "captured"
        }
        attribution = profile.get("claimAttribution")
        claims = attribution.get("claims") if isinstance(attribution, Mapping) else []
        for claim in claims or []:
            if not isinstance(claim, Mapping):
                continue
            for support in claim.get("supportingEvidence") or []:
                if not isinstance(support, Mapping):
                    continue
                if str(support.get("sourceId") or "") not in admitted_ids:
                    continue
                excerpt = str(support.get("excerpt") or "").strip()
                if excerpt:
                    parts.append(excerpt)
    return "\n".join(parts)


def _candidate_values(field: str, text: str) -> list[str]:
    if field == "ips":
        candidates: list[str] = []
        for value in _IP.findall(text):
            try:
                if ip_address(value).is_global:
                    candidates.append(value)
            except ValueError:
                continue
        return list(dict.fromkeys(candidates))
    if field == "domains":
        return list(dict.fromkeys(_DOMAIN.findall(text)))
    if field == "urls":
        return list(dict.fromkeys(value.rstrip(".,;") for value in _URL.findall(text)))
    if field == "hashes":
        return list(dict.fromkeys(_HASH.findall(text)))
    return []


def _requested_ioc_fields(recommendation: str) -> list[str]:
    return [
        field for field, pattern in _IOC_FIELD_PATTERNS.items() if pattern.search(recommendation)
    ]


def _verify_recommendation(
    recommendation: str,
    *,
    get_snapshot_candidates: Callable[[str], frozenset[str]],
) -> RecommendationVerificationResult:
    requested_fields = _requested_ioc_fields(recommendation)
    if not requested_fields:
        return RecommendationVerificationResult(
            recommendation=recommendation,
            outcome=RecommendationVerificationOutcome.NO_IOC_ASSERTION,
        )

    candidates: dict[str, tuple[str, ...]] = {}
    missing: list[str] = []
    for ioc_field in requested_fields:
        allowed_values = get_snapshot_candidates(ioc_field)
        matched = tuple(
            value
            for value in _candidate_values(ioc_field, recommendation)
            if value in allowed_values
        )
        candidates[ioc_field] = matched
        if not matched:
            missing.append(ioc_field)

    if missing:
        reason = (
            "The suggestion does not name a concrete admitted source-backed "
            + ", ".join(missing)
            + " value."
        )
        return RecommendationVerificationResult(
            recommendation=recommendation,
            outcome=RecommendationVerificationOutcome.UNVERIFIED_UNGROUNDED,
            reason=reason,
        )

    return RecommendationVerificationResult(
        recommendation=recommendation,
        outcome=RecommendationVerificationOutcome.VERIFIED_GROUNDED,
        candidate_values=candidates,
    )


def validate_quality_recommendations(
    assessment: dict[str, Any],
    research_sources: Iterable[Mapping[str, Any]],
    profile: Mapping[str, Any] | None = None,
) -> None:
    """Separate source-checkable IOC advice from unsupported evaluator prose."""

    snapshot_text: str | None = None
    snapshot_candidate_sets: dict[str, frozenset[str]] = {}

    def _get_snapshot_candidates(ioc_field: str) -> frozenset[str]:
        nonlocal snapshot_text
        cached = snapshot_candidate_sets.get(ioc_field)
        if cached is not None:
            return cached
        if snapshot_text is None:
            snapshot_text = _operational_snapshot_text(research_sources, profile)
        computed = frozenset(_candidate_values(ioc_field, snapshot_text))
        snapshot_candidate_sets[ioc_field] = computed
        return computed

    unverified: list[dict[str, str]] = []
    seen_unverified: set[tuple[str, str]] = set()
    evidence: list[dict[str, Any]] = []
    seen_evidence: set[str] = set()
    recommendation_targets: list[tuple[dict[str, Any], str]] = [(assessment, "recommendations")]
    consistency = assessment.get("consistency")
    if isinstance(consistency, dict):
        recommendation_targets.append((consistency, "recommendations"))
    section_validations = assessment.get("section_validations")
    if isinstance(section_validations, dict):
        for validation in section_validations.values():
            if isinstance(validation, dict):
                recommendation_targets.append((validation, "improvement_suggestions"))

    for container, key in recommendation_targets:
        recommendations = container.get(key)
        if not isinstance(recommendations, list):
            continue
        verified: list[str] = []
        for raw_recommendation in recommendations:
            recommendation = str(raw_recommendation or "").strip()
            if not recommendation:
                continue
            result = _verify_recommendation(
                recommendation,
                get_snapshot_candidates=_get_snapshot_candidates,
            )
            if result.outcome is RecommendationVerificationOutcome.NO_IOC_ASSERTION:
                verified.append(recommendation)
                continue
            if result.outcome is RecommendationVerificationOutcome.UNVERIFIED_UNGROUNDED:
                reason = result.reason or ""
                dedupe_key = (recommendation, reason)
                if dedupe_key not in seen_unverified:
                    seen_unverified.add(dedupe_key)
                    unverified.append({"recommendation": recommendation, "reason": reason})
                continue
            verified.append(recommendation)
            if recommendation not in seen_evidence:
                seen_evidence.add(recommendation)
                evidence.append(
                    {
                        "recommendation": recommendation,
                        "candidateValues": {
                            ioc_field: list(values[:5])
                            for ioc_field, values in result.candidate_values.items()
                        },
                    }
                )
        container[key] = verified

    assessment["recommendation_evidence"] = evidence
    assessment["unverified_recommendations"] = unverified
    gate_action = resolve_post_verification_gate_action(
        current_verdict=assessment.get("verdict"),
        has_unverified=bool(unverified),
    )
    if gate_action is PostVerificationGateAction.FLAG_NEEDS_IMPROVEMENT:
        assessment["needs_improvement"] = True
    elif gate_action is PostVerificationGateAction.DOWNGRADE_PASS_TO_ENHANCEMENT:
        assessment["needs_improvement"] = True
        assessment["verdict"] = "needs_enhancement"
