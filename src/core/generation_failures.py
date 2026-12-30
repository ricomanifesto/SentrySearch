"""Typed, reader-safe generation failure classification."""

from __future__ import annotations

import re
from typing import Any, Mapping

from src.core.profile_tables import CLAIM_FIELD_CLASS
from src.domain.reports import GenerationErrorCode, GenerationStage
from src.domain.versioning import (
    EVIDENCE_ADMISSIBILITY_SCHEMA_VERSION_INT,
    GENERATION_FAILURE_SCHEMA_VERSION,
)


class EvidenceUnavailableError(RuntimeError):
    """Raised when research cannot produce the minimum attested evidence set."""

    generation_error_code = GenerationErrorCode.EVIDENCE_UNAVAILABLE
    retryable = False

    def __init__(self, message: str, *, assessment: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.assessment = dict(assessment or {})


class EvidenceAttestationError(RuntimeError):
    """Raised when generated claims or sources fail the evidence contract."""

    generation_error_code = GenerationErrorCode.EVIDENCE_UNATTESTED
    retryable = False


class EvidenceGateError(RuntimeError):
    """Base error retaining application-owned evidence-gate findings."""

    def __init__(
        self,
        message: str,
        *,
        findings: list[str] | None = None,
        assessment: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.findings = tuple(findings or ())
        self.assessment = dict(assessment or {})


class EvidenceCoverageError(EvidenceGateError):
    """Raised when generated high-risk claims lack complete source coverage."""

    generation_error_code = GenerationErrorCode.EVIDENCE_INCOMPLETE
    retryable = True

    def __init__(
        self,
        message: str,
        *,
        rejected_claims: Mapping[str, str] | None = None,
        missing_classes: tuple[str, ...] = (),
        **kwargs: Any,
    ) -> None:
        super().__init__(message, **kwargs)
        self.rejected_claims = dict(rejected_claims or {})
        self.missing_classes = missing_classes


class EvidenceAdmissibilityError(EvidenceGateError):
    """Raised when attested evidence is unsafe for operational use."""

    generation_error_code = GenerationErrorCode.EVIDENCE_INADMISSIBLE
    retryable = False


def _safety_reasons(assessment: Mapping[str, Any]) -> list[str]:
    """Retain rule meanings without promoting indicator values, paths or source text."""
    descriptions = {
        "indicator.ip-documentation": "an address reserved for documentation",
        "indicator.ip-invalid": "an invalid address",
        "indicator.ip-special-use": "a special-use address",
        "indicator.ip-non-global": "a non-global address",
    }
    reasons = {
        descriptions.get(
            # A URL whose host is an address is rejected for that address's reason.
            str(item.get("ruleId")).replace("indicator.url-host-ip-", "indicator.ip-"),
            "an unsafe indicator",
        )
        for item in assessment.get("indicatorObservations", [])
        if item.get("disposition") == "rejected"
    }
    # A context-only source can be present without causing a safety finding.
    # Match the gate's own finding templates and emit only fixed descriptions.
    for finding in assessment.get("blockingFindings", []):
        if finding.endswith(" contains an excluded virtual-event promotion."):
            reasons.add("an excluded event promotion")
        elif re.fullmatch(
            r"Primary source S[0-9]+ is not operational evidence\."
            r"|Operational claim cites S[0-9]+, which is (?:context_only|excluded_non_operational)\.",
            finding,
        ):
            reasons.add("a source unsuitable for operational use")
    return [f"Final safety checks rejected {reason}." for reason in sorted(reasons)] or [
        "Final safety checks blocked the corrected evidence."
    ]


def _replacement_reason(reason: str) -> str:
    """Never project exception text, model values or source identifiers."""
    if reason == "quarantined":
        return "indicator validation rejected the value"
    if "lexical claim anchor" in reason:
        return "the selected passage had no matching substantive term"
    if "material detail" in reason or "qualifier" in reason:
        return "a material detail or qualification changed"
    return "the selected passage did not verify the claim"


def _initial_review(rejected: int, missing: int) -> tuple[dict[str, int], str]:
    summary = {
        "initialFailedItems": rejected,
        "initialMissingClasses": missing,
        "failedItems": rejected,
        "safetyFindings": 0,
    }
    finding = (
        f"Initial review rejected {rejected} claim{'s' if rejected != 1 else ''} and found "
        f"{missing} missing claim class{'es' if missing != 1 else ''}."
    )
    return summary, finding


def _rejection_counts(rejected: Mapping[str, str]) -> tuple[int, int, int]:
    """Count only complete ledger templates. Unrecognized findings stay unclassified."""
    unanchored = changed = 0
    for reason in rejected.values():
        match = re.fullmatch(r"([A-Za-z]+)\[[0-9]+\] (.+)", reason)
        if not match or match[1] not in CLAIM_FIELD_CLASS:
            continue
        detail = match[2]
        if re.fullmatch(r"support excerpt in S[0-9]+ has no lexical claim anchor\.", detail):
            unanchored += 1
        elif (
            detail == "changes a material detail or qualifier in the cited passages."
            or re.fullmatch(
                r"support excerpt in S[0-9]+ lacks unambiguous source context \(dropped_qualifier\)\.",
                detail,
            )
        ):
            changed += 1
    return unanchored, changed, len(rejected) - unanchored - changed


def correction_limit_failure(
    initial: EvidenceCoverageError, *, required: int, limit: int
) -> EvidenceCoverageError:
    """Explain an unattempted correction without copying rejection text into storage."""
    missing = tuple(dict.fromkeys(initial.missing_classes))
    summary, review = _initial_review(len(initial.rejected_claims), len(missing))
    unanchored, changed, other = _rejection_counts(initial.rejected_claims)
    findings = [
        f"Correction skipped because {required} targets exceed the limit of {limit}.",
        review,
        f"Of the rejected claims, {unanchored} lacked a matching term, "
        f"{changed} changed a detail or qualifier, and {other} failed for other reasons.",
    ]
    return EvidenceCoverageError(
        "Targeted evidence correction skipped",
        missing_classes=missing,
        findings=findings,
        assessment={
            "schemaVersion": str(EVIDENCE_ADMISSIBILITY_SCHEMA_VERSION_INT),
            "status": "unassessed",
            "sourceObservations": [],
            "indicatorObservations": [],
            "blockingFindings": findings,
            "summary": {
                **summary,
                "coverageFindings": len(findings),
                "requiredRepairTargets": required,
                "repairTargetLimit": limit,
                "unanchoredClaims": unanchored,
                "changedDetailClaims": changed,
                "otherRejectedClaims": other,
            },
        },
    )


def correction_failure(
    initial: EvidenceCoverageError,
    *,
    destinations: set[tuple[str, int]],
    dropped: dict[tuple[str, int], str] | None = None,
    remaining: EvidenceCoverageError | EvidenceAdmissibilityError | None = None,
) -> EvidenceCoverageError | EvidenceAdmissibilityError:
    """Project a failed correction into the existing reader audit, with separate counts."""
    missing_classes = (
        remaining.missing_classes if isinstance(remaining, EvidenceCoverageError) else ()
    )
    summary, review = _initial_review(len(initial.rejected_claims), len(initial.missing_classes))
    findings = [review]
    if dropped is None:
        findings.append("Correction was invalid. No replacements were applied or assessed.")
    else:
        lost = destinations.intersection(dropped)
        other = len(dropped) - len(lost)
        summary.update(
            failedItems=len(lost),
            droppedReplacements=len(lost),
            requestedReplacements=len(destinations),
            otherDroppedItems=other,
            remainingMissingClasses=len(missing_classes),
        )
        findings.append(
            f"Correction discarded {len(lost)} of {len(destinations)} requested "
            f"replacement{'s' if len(destinations) != 1 else ''} and {other} other claim{'s' if other != 1 else ''}."
        )
        if isinstance(remaining, EvidenceAdmissibilityError):
            findings.extend(_safety_reasons(remaining.assessment))
        elif missing_classes:
            names = ", ".join(
                name for name in missing_classes if name in CLAIM_FIELD_CLASS.values()
            )
            findings.append(f"Verified evidence is still missing for {names}.")
        elif lost:
            findings.append("All required classes were covered, but every replacement must pass.")
        else:
            findings.append("Corrected evidence failed the final coverage check.")
        for field, index in sorted(lost):
            if field in CLAIM_FIELD_CLASS:
                findings.append(
                    f"{field}[{index}] was discarded because {_replacement_reason(dropped[field, index])}."
                )
    blocked = isinstance(remaining, EvidenceAdmissibilityError)
    assessment = {
        "schemaVersion": str(EVIDENCE_ADMISSIBILITY_SCHEMA_VERSION_INT),
        "status": "blocked" if blocked else "unassessed",
        "sourceObservations": [],
        "indicatorObservations": [],
        "blockingFindings": findings,
        "summary": summary,
    }
    if isinstance(remaining, EvidenceAdmissibilityError):
        counts = remaining.assessment.get("summary", {})
        for key in (
            "safetyFindings",
            "coverageFindings",
            "operationalSources",
            "contextSources",
            "excludedSources",
            "admittedIndicators",
            "contextIndicators",
            "rejectedIndicators",
            "excludedIndicators",
            "coveredOperationalClaims",
        ):
            if isinstance(counts.get(key), int):
                summary[key] = counts[key]
        return EvidenceAdmissibilityError(
            "Corrected evidence failed the safety check",
            findings=findings,
            assessment=assessment,
        )
    summary["coverageFindings"] = len(findings)
    return EvidenceCoverageError(
        "Targeted evidence correction failed",
        missing_classes=missing_classes,
        findings=findings,
        assessment=assessment,
    )


class ProfileOutputError(RuntimeError):
    """Raised when synthesis output cannot satisfy the structured profile contract."""

    generation_error_code = GenerationErrorCode.MODEL_OUTPUT_INVALID
    retryable = True


class PersistenceFailureError(RuntimeError):
    """Raised when a valid analysis cannot be committed as a review record."""

    generation_error_code = GenerationErrorCode.PERSISTENCE_FAILED
    retryable = True


class ReportGenerationExecutionError(RuntimeError):
    """Carry a sanitized generation failure from the artifact boundary."""

    def __init__(self, failure: Mapping[str, Any]) -> None:
        super().__init__("report generation failed")
        self.generation_failure = dict(failure)


def build_generation_failure(
    error: BaseException,
    *,
    stage: GenerationStage | str | None,
    route: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Project an internal exception into a stable record without leaking its message."""

    raw_code = getattr(error, "generation_error_code", GenerationErrorCode.UNKNOWN)
    try:
        code = GenerationErrorCode(raw_code)
    except (TypeError, ValueError):
        code = GenerationErrorCode.UNKNOWN
    try:
        normalized_stage = GenerationStage(stage) if stage is not None else None
    except (TypeError, ValueError):
        normalized_stage = None
    attempts = route.get("attempts") if isinstance(route, Mapping) else None
    failure = {
        "schema_version": GENERATION_FAILURE_SCHEMA_VERSION,
        "error_code": code.value,
        "retryable": bool(getattr(error, "retryable", False)),
        "stage": normalized_stage.value if normalized_stage is not None else None,
        "route_attempts": list(attempts) if isinstance(attempts, list) else [],
        "route": dict(route) if isinstance(route, Mapping) else None,
    }
    evidence_assessment = getattr(error, "assessment", None)
    if isinstance(evidence_assessment, Mapping):
        failure["evidence_admissibility"] = dict(evidence_assessment)
    return failure
