"""Binary evaluation rubrics and structured output contracts for threat profile sections."""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Annotated, Any, Literal, Mapping, Sequence

from pydantic import BaseModel, ConfigDict, Field, StrictBool, model_validator

from src.domain.versioning import EVALUATION_SCHEMA_VERSION as EVALUATION_SCHEMA_VERSION

CheckSeverity = Literal["blocking", "advisory"]
CheckSource = Literal["deterministic", "judge"]
SectionVerdict = Literal["pass", "needs_enhancement", "fail", "unavailable"]
ReportVerdict = Literal["pass", "needs_enhancement", "fail", "unavailable"]


class StrictEvaluationModel(BaseModel):
    """Keep model-generated evaluation payloads closed and finite."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


class EvaluationRecommendation(StrEnum):
    """Actions the evaluation pipeline can take for a section."""

    PASS = "PASS"
    ENHANCE = "ENHANCE"
    RETRY = "RETRY"
    UNAVAILABLE = "UNAVAILABLE"


EvaluationNote = Annotated[str, Field(min_length=1, max_length=240)]


class JudgeCriterionCheck(StrictEvaluationModel):
    """One binary criterion judgment returned by the section evaluator."""

    check_id: str = Field(min_length=1, max_length=64)
    passed: StrictBool
    finding: str | None = Field(default=None, max_length=240)

    @model_validator(mode="after")
    def _normalize_finding(self) -> JudgeCriterionCheck:
        cleaned = self.finding.strip() if isinstance(self.finding, str) else None
        if not cleaned:
            cleaned = None
        if not self.passed and cleaned is None:
            cleaned = f"Criterion '{self.check_id}' failed without a detailed finding."
        self.finding = cleaned
        return self


class SectionValidationResult(StrictEvaluationModel):
    """Validated binary-criterion output returned by the section evaluator."""

    checks: list[JudgeCriterionCheck] = Field(max_length=12)
    strengths: list[EvaluationNote] = Field(default_factory=list, max_length=3)
    weaknesses: list[EvaluationNote] = Field(default_factory=list, max_length=3)
    missing_elements: list[EvaluationNote] = Field(default_factory=list, max_length=3)
    improvement_suggestions: list[EvaluationNote] = Field(default_factory=list, max_length=3)


class ConsistencyEvaluation(StrictEvaluationModel):
    """Validated binary consistency output returned across profile sections."""

    timeline_consistent: StrictBool
    technical_claims_consistent: StrictBool
    terminology_consistent: StrictBool
    evidence_boundaries_respected: StrictBool
    inconsistencies: list[EvaluationNote] = Field(default_factory=list, max_length=5)
    recommendations: list[EvaluationNote] = Field(default_factory=list, max_length=3)


@dataclass(frozen=True)
class CriterionSpec:
    """One concrete, falsifiable binary criterion for a profile section."""

    check_id: str
    label: str
    question: str
    severity: CheckSeverity


@dataclass(frozen=True)
class SectionCriteria:
    """Static binary rubric configuration for one eligible profile section."""

    required_fields: tuple[str, ...]
    criteria: tuple[CriterionSpec, ...]
    is_critical: bool

    @property
    def quality_checks(self) -> tuple[str, ...]:
        """Human-readable criterion questions for prompts and enhancement helpers."""

        return tuple(f"{spec.label}: {spec.question}" for spec in self.criteria)


SECTION_CRITERIA: Mapping[str, SectionCriteria] = MappingProxyType(
    {
        "webSearchSources": SectionCriteria(
            required_fields=("searchQueriesUsed", "primarySources", "searchStrategy"),
            criteria=(
                CriterionSpec(
                    check_id="authoritative_sources",
                    label="Authoritative primary sources",
                    question=(
                        "Do primary sources come from credible, verifiable security or vendor "
                        "domains with concrete URLs, titles, and key findings?"
                    ),
                    severity="blocking",
                ),
                CriterionSpec(
                    check_id="evidence_boundaries",
                    label="Evidence admissibility respected",
                    question=(
                        "Are operational sources compliant with deterministic evidence "
                        "admissibility without relying on excluded or rejected sources?"
                    ),
                    severity="blocking",
                ),
                CriterionSpec(
                    check_id="query_specificity",
                    label="Specific and varied queries",
                    question=(
                        "Are search queries specific to the target and varied across technical, "
                        "behavioral, and mitigation angles?"
                    ),
                    severity="advisory",
                ),
                CriterionSpec(
                    check_id="source_recency_diversity",
                    label="Recent and diverse source coverage",
                    question=(
                        "Do sources include current access or publication context and cover "
                        "multiple source types where available?"
                    ),
                    severity="advisory",
                ),
            ),
            is_critical=True,
        ),
        "technicalDetails": SectionCriteria(
            required_fields=("architecture", "operatingSystems", "capabilities", "dependencies"),
            criteria=(
                CriterionSpec(
                    check_id="technical_specificity",
                    label="Specific technical architecture",
                    question=(
                        "Does the section describe concrete architecture, execution mechanisms, "
                        "and capabilities rather than generic filler?"
                    ),
                    severity="blocking",
                ),
                CriterionSpec(
                    check_id="factual_grounding",
                    label="Claims supported by evidence",
                    question=(
                        "Are technical claims—including any stated technology stack, operating "
                        "systems, languages, frameworks, databases, or dependencies—explicitly "
                        "supported by the attested profile source context without unsupported "
                        "inference or fabrication?"
                    ),
                    severity="blocking",
                ),
                CriterionSpec(
                    check_id="environment_precision",
                    label="OS and dependency precision",
                    question=(
                        "Are operating system versions and dependency details specified when "
                        "known in the attested sources?"
                    ),
                    severity="advisory",
                ),
                CriterionSpec(
                    check_id="operational_utility",
                    label="Analyst-usable implementation detail",
                    question=(
                        "Do implementation details support the technical claims in a way an "
                        "analyst can use during investigation?"
                    ),
                    severity="advisory",
                ),
            ),
            is_critical=True,
        ),
        "commandAndControl": SectionCriteria(
            required_fields=("communicationMethods",),
            criteria=(
                CriterionSpec(
                    check_id="protocol_specificity",
                    label="Concrete communication protocols",
                    question=(
                        "Do communication methods specify concrete protocols, ports, or transport "
                        "details rather than vague placeholders, or give an evidence-grounded "
                        "description of ordinary communications when no C2 behavior is observed?"
                    ),
                    severity="blocking",
                ),
                CriterionSpec(
                    check_id="observable_accuracy",
                    label="Grounded protocol and observable details",
                    question=(
                        "Are protocol and observable communication details supported by the "
                        "attested sources, including evidence-grounded limits for non-C2 subjects? "
                        "An empty commonCommands compatibility array is expected and is not a defect."
                    ),
                    severity="blocking",
                ),
                CriterionSpec(
                    check_id="beaconing_detail",
                    label="Beaconing timing and patterns",
                    question=(
                        "Are beaconing intervals, jitter, or observable traffic patterns "
                        "documented when observed, or is their absence explained using attested "
                        "subject behavior without inventing beaconing?"
                    ),
                    severity="advisory",
                ),
                CriterionSpec(
                    check_id="c2_detection_guidance",
                    label="C2 traffic detection guidance",
                    question=(
                        "Does the section include actionable guidance for detecting "
                        "observed command-and-control traffic, or appropriate defensive monitoring "
                        "for the attested communications when C2 does not apply?"
                    ),
                    severity="advisory",
                ),
            ),
            is_critical=True,
        ),
        "detectionAndMitigation": SectionCriteria(
            required_fields=("iocs", "behavioralIndicators"),
            criteria=(
                CriterionSpec(
                    check_id="ioc_validity",
                    label="Well-formed and admissible IOCs",
                    question=(
                        "Are indicators of compromise properly formatted, operationally valid, "
                        "and free of rejected or excluded evidence?"
                    ),
                    severity="blocking",
                ),
                CriterionSpec(
                    check_id="behavioral_specificity",
                    label="Specific behavioral indicators",
                    question=(
                        "Are behavioral indicators concrete and specific to the threat rather "
                        "than generic security advice?"
                    ),
                    severity="blocking",
                ),
                CriterionSpec(
                    check_id="indicator_context",
                    label="Indicator relevance context",
                    question=(
                        "Do indicators explain their operational relevance and cover both host "
                        "and network surfaces when available?"
                    ),
                    severity="advisory",
                ),
                CriterionSpec(
                    check_id="detection_actionability",
                    label="Actionable detection guidance",
                    question=(
                        "Can a security team directly operationalize the detection rules or "
                        "indicators?"
                    ),
                    severity="advisory",
                ),
            ),
            is_critical=True,
        ),
        "threatIntelligence": SectionCriteria(
            required_fields=("entities", "riskAssessment"),
            criteria=(
                CriterionSpec(
                    check_id="attribution_discipline",
                    label="Calibrated attribution and evidence",
                    question=(
                        "Are threat actor attributions and campaign claims supported by attested "
                        "sources with calibrated confidence rather than speculation?"
                    ),
                    severity="blocking",
                ),
                CriterionSpec(
                    check_id="risk_justification",
                    label="Supported risk assessment",
                    question=(
                        "Do risk ratings include concrete supporting reasons tied to observed "
                        "capabilities or operational impact?"
                    ),
                    severity="blocking",
                ),
                CriterionSpec(
                    check_id="campaign_timeframes",
                    label="Campaign timeframes documented",
                    question=(
                        "Do reported campaigns include clear timeframes or activity windows "
                        "when known?"
                    ),
                    severity="advisory",
                ),
                CriterionSpec(
                    check_id="ttp_linkage",
                    label="Tactics and techniques linked",
                    question=(
                        "Are known tactics, techniques, or targeting patterns linked clearly to "
                        "the threat?"
                    ),
                    severity="advisory",
                ),
            ),
            is_critical=False,
        ),
        "forensicArtifacts": SectionCriteria(
            required_fields=("fileSystemArtifacts", "registryArtifacts", "networkArtifacts"),
            criteria=(
                CriterionSpec(
                    check_id="artifact_specificity",
                    label="Concrete forensic artifacts",
                    question=(
                        "Do forensic artifacts cite specific file paths, registry keys, network "
                        "values, or log events supported by attested evidence?"
                    ),
                    severity="blocking",
                ),
                CriterionSpec(
                    check_id="evidence_boundaries",
                    label="Admissible artifact sourcing",
                    question=(
                        "Are all forensic artifacts consistent with deterministic evidence "
                        "admissibility without rejected indicators?"
                    ),
                    severity="blocking",
                ),
                CriterionSpec(
                    check_id="artifact_context",
                    label="Investigative meaning explained",
                    question=(
                        "Does each artifact category clarify what its presence reveals during "
                        "incident investigation?"
                    ),
                    severity="advisory",
                ),
                CriterionSpec(
                    check_id="artifact_breadth",
                    label="Multi-surface artifact coverage",
                    question=(
                        "Does the section cover multiple relevant forensic surfaces (host, "
                        "registry, network, memory, or logs) when supported?"
                    ),
                    severity="advisory",
                ),
            ),
            is_critical=False,
        ),
        "mitigationAndResponse": SectionCriteria(
            required_fields=("preventiveMeasures", "detectionMethods", "responseActions"),
            criteria=(
                CriterionSpec(
                    check_id="actionable_mitigations",
                    label="Specific and actionable measures",
                    question=(
                        "Are preventive measures, detection methods, and response actions "
                        "concrete and tailored to the threat rather than generic boilerplate?"
                    ),
                    severity="blocking",
                ),
                CriterionSpec(
                    check_id="ir_soundness",
                    label="Sound incident-response guidance",
                    question=(
                        "Are response actions technically sound, safe to execute, and consistent "
                        "with attested threat behavior?"
                    ),
                    severity="blocking",
                ),
                CriterionSpec(
                    check_id="prioritization",
                    label="Prioritized effectiveness",
                    question=(
                        "Are mitigations prioritized or framed by operational effectiveness and "
                        "practical containment impact?"
                    ),
                    severity="advisory",
                ),
                CriterionSpec(
                    check_id="procedural_and_technical_balance",
                    label="Technical and procedural coverage",
                    question=(
                        "Does the section combine technical controls with procedural containment "
                        "and recovery guidance?"
                    ),
                    severity="advisory",
                ),
            ),
            is_critical=True,
        ),
    }
)

PROFILE_METADATA_FIELDS = frozenset(
    {"coreMetadata", "evidenceAdmissibility", "_quality_assessment"}
)


SECTION_EVALUATION_PROMPT = """You are a cybersecurity expert evaluating one section of a threat intelligence profile against binary pass/fail criteria.

Current UTC date: {current_date}
Treat dates on or before this date as historical or current, never as future dates.

Section name: {section_name}
Section content:
{content}

Required fields:
- {required_fields}

Binary evaluation criteria (you MUST return one check entry for EVERY check_id listed below):
{criteria_lines}

Attested profile source context:
{source_context}

Use this profile-level source context when checking whether section claims are supported. The deterministicEvidenceAdmissibility block is application-owned ground truth: do not override an exclusion or rejected indicator. Any rejected evidence that survives in operational content MUST fail the relevant blocking criterion. Do not assume that lack of inline citations inside this isolated section means the profile lacks sources.

Rules for your response:
1. Evaluate EVERY listed check_id strictly as passed=true or passed=false.
2. Whenever passed=false, provide a concrete, falsifiable one-sentence finding naming the exact defect.
3. Keep strengths, weaknesses, missing_elements, and improvement_suggestions to at most 3 concise one-sentence items each.
4. Do NOT emit numeric scores, verdicts, or recommendations; the application computes section verdicts deterministically from binary checks.

Return one structured object matching the provided response schema."""


CONSISTENCY_PROMPT = """Evaluate cross-section consistency across these threat profile sections using four explicit binary checks.

Current UTC date: {current_date}
Treat dates on or before this date as historical or current, never as future dates.

{sections}

Evaluate each binary check strictly as true or false:
- timeline_consistent: dates, campaign windows, and first-seen/last-updated claims agree across sections.
- technical_claims_consistent: architecture, capabilities, protocols, artifacts, and detections do not contradict one another.
- terminology_consistent: threat names, aliases, indicator labels, and classifications are used consistently.
- evidence_boundaries_respected: evidenceAdmissibility is treated as application-owned ground truth and no rejected indicator or excluded source survives into operational sections.

Return at most 5 concise inconsistencies and 3 concise recommendations. Whenever any check is false, explain the concrete contradiction in inconsistencies. Do not emit numeric scores. Return one consistency evaluation matching the provided response schema."""


def build_section_evaluation_prompt(
    section_name: str,
    content: Mapping[str, Any],
    criteria: SectionCriteria,
    *,
    current_date: str,
    source_context: Mapping[str, Any] | None = None,
) -> str:
    """Render the binary evaluation prompt from one explicit section rubric."""

    if not current_date.strip():
        raise ValueError("Evaluation prompts require the host-owned current UTC date")

    criteria_lines = "\n".join(
        f"- {spec.check_id} [{spec.severity.upper()}] ({spec.label}): {spec.question}"
        for spec in criteria.criteria
    )

    return SECTION_EVALUATION_PROMPT.format(
        section_name=section_name,
        content=json.dumps(content, indent=2),
        required_fields="\n- ".join(criteria.required_fields),
        criteria_lines=criteria_lines,
        source_context=json.dumps(source_context or {}, indent=2),
        current_date=current_date,
    )


def select_profile_sections(
    profile: Mapping[str, Any],
) -> tuple[dict[str, Any], list[str]]:
    """Split a profile into rubric-backed sections and transparent skips."""

    selected = {name: content for name, content in profile.items() if name in SECTION_CRITERIA}
    skipped = [
        name
        for name in profile
        if name not in SECTION_CRITERIA and name not in PROFILE_METADATA_FIELDS
    ]
    return selected, skipped


def compute_section_verdict(
    *,
    was_evaluated: bool,
    is_critical: bool,
    blocking_failures: int,
    advisory_failures: int,
) -> tuple[SectionVerdict, EvaluationRecommendation]:
    """Derive section verdict and action deterministically from check counts."""

    if not was_evaluated:
        return "unavailable", EvaluationRecommendation.UNAVAILABLE
    if blocking_failures > 0:
        recommendation = (
            EvaluationRecommendation.RETRY if is_critical else EvaluationRecommendation.ENHANCE
        )
        return "fail", recommendation
    if advisory_failures > 0:
        return "needs_enhancement", EvaluationRecommendation.ENHANCE
    return "pass", EvaluationRecommendation.PASS


def parse_section_evaluation_response(
    response: Any,
    *,
    criteria: SectionCriteria,
    section_name: str,
    deterministic_checks: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Return a validated binary section evaluation with application-owned verdict logic."""

    parsed = getattr(response, "parsed", None)
    if parsed is None:
        raise ValueError("Model response did not include a parsed section evaluation")

    evaluation = (
        parsed
        if isinstance(parsed, SectionValidationResult)
        else SectionValidationResult.model_validate(parsed)
    )

    returned_by_id: dict[str, JudgeCriterionCheck] = {}
    for check in evaluation.checks:
        existing = returned_by_id.get(check.check_id)
        if existing is None or (existing.passed and not check.passed):
            returned_by_id[check.check_id] = check

    judge_checks: list[dict[str, Any]] = []
    for spec in criteria.criteria:
        returned = returned_by_id.get(spec.check_id)
        if returned is None:
            judge_checks.append(
                {
                    "check_id": spec.check_id,
                    "label": spec.label,
                    "severity": spec.severity,
                    "source": "judge",
                    "passed": False,
                    "finding": (
                        f"Evaluator omitted required criterion '{spec.label}' "
                        f"({spec.check_id}); failed closed."
                    ),
                }
            )
            continue

        finding = returned.finding
        if not returned.passed and not (finding and finding.strip()):
            finding = (
                f"Criterion '{spec.label}' ({spec.check_id}) failed without a detailed finding."
            )
        judge_checks.append(
            {
                "check_id": spec.check_id,
                "label": spec.label,
                "severity": spec.severity,
                "source": "judge",
                "passed": returned.passed,
                "finding": finding if not returned.passed else None,
            }
        )

    combined_checks = [dict(check) for check in deterministic_checks] + judge_checks
    checks_total = len(combined_checks)
    checks_passed = sum(1 for check in combined_checks if check["passed"])
    blocking_failures = sum(
        1 for check in combined_checks if not check["passed"] and check["severity"] == "blocking"
    )
    advisory_failures = sum(
        1 for check in combined_checks if not check["passed"] and check["severity"] == "advisory"
    )
    verdict, recommendation = compute_section_verdict(
        was_evaluated=True,
        is_critical=criteria.is_critical,
        blocking_failures=blocking_failures,
        advisory_failures=advisory_failures,
    )

    return {
        "section": section_name,
        "is_critical": criteria.is_critical,
        "was_evaluated": True,
        "verdict": verdict,
        "recommendation": recommendation.value,
        "checks_passed": checks_passed,
        "checks_total": checks_total,
        "blocking_failures": blocking_failures,
        "advisory_failures": advisory_failures,
        "checks": combined_checks,
        # Keep omission findings, but never compare a repaired or ambiguous rubric.
        "judge_checks_complete": (
            len(evaluation.checks) == len(criteria.criteria)
            and returned_by_id.keys() == {spec.check_id for spec in criteria.criteria}
        ),
        "strengths": list(evaluation.strengths),
        "weaknesses": list(evaluation.weaknesses),
        "missing_elements": list(evaluation.missing_elements),
        "improvement_suggestions": list(evaluation.improvement_suggestions),
    }


def _verified_blockers(
    evaluation: Mapping[str, Any], section_name: str, expected: Mapping[str, tuple[str, str]]
) -> set[str] | None:
    """Validate a full section rubric and return its failed blocking check IDs."""

    checks = evaluation.get("checks")
    if (
        evaluation.get("section") != section_name
        or evaluation.get("was_evaluated") is not True
        or evaluation.get("is_critical") is not SECTION_CRITERIA[section_name].is_critical
        or evaluation.get("judge_checks_complete") is not True
        or not isinstance(checks, list)
        or len(checks) != len(expected)
    ):
        return None

    seen: set[str] = set()
    blockers: set[str] = set()
    passed = 0
    for check in checks:
        if not isinstance(check, Mapping):
            return None
        key = check.get("check_id")
        if (
            not isinstance(key, str)
            or key in seen
            or expected.get(key) != (check.get("source"), check.get("severity"))
            or not isinstance(check.get("passed"), bool)
        ):
            return None
        seen.add(key)
        if check["passed"]:
            passed += 1
        elif check["severity"] == "blocking":
            blockers.add(key)

    metrics = {
        "checks_total": len(checks),
        "checks_passed": passed,
        "blocking_failures": len(blockers),
        "advisory_failures": len(checks) - passed - len(blockers),
    }
    if any(type(evaluation.get(k)) is not int or evaluation[k] != v for k, v in metrics.items()):
        return None
    verdict, _ = compute_section_verdict(
        was_evaluated=True,
        is_critical=SECTION_CRITERIA[section_name].is_critical,
        blocking_failures=metrics["blocking_failures"],
        advisory_failures=metrics["advisory_failures"],
    )
    return blockers if evaluation.get("verdict") == verdict else None


def should_accept_section_enhancement(
    initial: Mapping[str, Any],
    revalidation: Mapping[str, Any],
    *,
    section_name: str | None = None,
    require_admissibility: bool = False,
) -> bool:
    """Require a strict gain on the same rubric without any newly failed blocker."""

    if section_name is None:
        section_name = initial.get("section")
    if not isinstance(section_name, str) or section_name not in SECTION_CRITERIA:
        return False
    criteria = SECTION_CRITERIA[section_name]
    step_severity = "blocking" if criteria.is_critical else "advisory"
    expected = {
        "required_fields_populated": ("deterministic", step_severity),
        "no_placeholder_filler": ("deterministic", step_severity),
        **{spec.check_id: ("judge", spec.severity) for spec in criteria.criteria},
    }
    if section_name == "webSearchSources" and require_admissibility:
        expected["evidence_admissibility_gate"] = ("deterministic", "blocking")
    old_blockers = _verified_blockers(initial, section_name, expected)
    new_blockers = _verified_blockers(revalidation, section_name, expected)
    return (
        old_blockers is not None
        and new_blockers is not None
        and new_blockers <= old_blockers
        and revalidation["checks_passed"] > initial["checks_passed"]
    )


def parse_consistency_evaluation_response(response: Any) -> dict[str, Any]:
    """Return a validated binary consistency evaluation from structured model output."""

    parsed = getattr(response, "parsed", None)
    if parsed is None:
        raise ValueError("Model response did not include a parsed consistency evaluation")

    evaluation = (
        parsed
        if isinstance(parsed, ConsistencyEvaluation)
        else ConsistencyEvaluation.model_validate(parsed)
    )

    inconsistencies = [item.strip() for item in evaluation.inconsistencies if item.strip()]
    recommendations = [item.strip() for item in evaluation.recommendations if item.strip()]

    timeline_consistent = evaluation.timeline_consistent
    technical_claims_consistent = evaluation.technical_claims_consistent
    terminology_consistent = evaluation.terminology_consistent
    evidence_boundaries_respected = evaluation.evidence_boundaries_respected

    if inconsistencies and all(
        (
            timeline_consistent,
            technical_claims_consistent,
            terminology_consistent,
            evidence_boundaries_respected,
        )
    ):
        technical_claims_consistent = False

    flags = (
        timeline_consistent,
        technical_claims_consistent,
        terminology_consistent,
        evidence_boundaries_respected,
    )
    checks_total = 4
    checks_passed = sum(1 for flag in flags if flag)
    passed = all(flags) and len(inconsistencies) == 0

    return {
        "was_evaluated": True,
        "passed": passed,
        "checks_passed": checks_passed,
        "checks_total": checks_total,
        "timeline_consistent": timeline_consistent,
        "technical_claims_consistent": technical_claims_consistent,
        "terminology_consistent": terminology_consistent,
        "evidence_boundaries_respected": evidence_boundaries_respected,
        "inconsistencies": inconsistencies,
        "recommendations": recommendations,
    }


def is_consistency_evaluation_complete(result: object) -> bool:
    """Require all four binary decisions and matching aggregate fields."""

    if not isinstance(result, Mapping) or result.get("was_evaluated") is not True:
        return False
    flags = (
        result.get("timeline_consistent"),
        result.get("technical_claims_consistent"),
        result.get("terminology_consistent"),
        result.get("evidence_boundaries_respected"),
    )
    if not all(isinstance(flag, bool) for flag in flags):
        return False
    for field in ("inconsistencies", "recommendations"):
        notes = result.get(field, [])
        if not isinstance(notes, list) or not all(isinstance(note, str) for note in notes):
            return False
    return (
        type(result.get("checks_total")) is int
        and result.get("checks_total") == len(flags)
        and type(result.get("checks_passed")) is int
        and result.get("checks_passed") == flags.count(True)
        and result.get("passed") is all(flags)
        and not (all(flags) and result.get("inconsistencies"))
    )
