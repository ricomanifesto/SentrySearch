"""Pure whole-record eligibility, artifact policy state machine, and reader-safe projections."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from datetime import date, datetime
from decimal import Decimal
from enum import StrEnum
from typing import Any, Callable, Mapping
from uuid import UUID

from src.core.evidence_admissibility import (
    ContentPolicyExclusion,
    contains_virtual_event_promotion,
    reader_evidence_admissibility,
)
from src.core.promotion_content import has_promotion_marker

PUBLIC_FIELDS = frozenset(
    {
        "id",
        "tool_name",
        "category",
        "threat_type",
        "classification_status",
        "claim_attribution_status",
        "claim_attribution_version",
        "claim_attributions",
        "evidence_admissibility_status",
        "evidence_admissibility_version",
        "evidence_admissibility",
        "quality_score",
        "created_at",
        "processing_time_ms",
        "status",
        "generation_stage",
        "generation_failure_stage",
        "generation_error_code",
        "generation_retryable",
        "generation_failure",
        "evaluation_status",
        "evaluation_error_code",
        "evaluation_attempts",
        "evaluated_at",
        "review_status",
        "analyst_disposition",
        "content_preview",
        "markdown_content",
        "threat_data",
        "web_sources",
        "search_tags",
        "generation_route",
        "research_route",
        "synthesis_route",
        "evaluation_route",
        "quality_assessment",
        "current_disposition",
        "disposition_history",
    }
)


# Bump when the artifact content rule changes. Stored artifacts with an older
# version are recomputed by the reader-state reconciliation command.
ARTIFACT_POLICY_VERSION = 1


class ArtifactPolicyStatus(StrEnum):
    """Explicit content-policy state for a versioned report artifact."""

    ALLOWED = "allowed"
    EXCLUDED = "excluded"
    UNKNOWN = "unknown"

    @property
    def is_resolved(self) -> bool:
        """True once the artifact content was read and classified."""

        return self is not ArtifactPolicyStatus.UNKNOWN

    @property
    def allows_reader(self) -> bool:
        """Fail closed: only an explicit ``allowed`` decision admits reader surfaces."""

        return self is ArtifactPolicyStatus.ALLOWED


ARTIFACT_POLICY_ALLOWED: ArtifactPolicyStatus = ArtifactPolicyStatus.ALLOWED
ARTIFACT_POLICY_EXCLUDED: ArtifactPolicyStatus = ArtifactPolicyStatus.EXCLUDED
ARTIFACT_POLICY_UNKNOWN: ArtifactPolicyStatus = ArtifactPolicyStatus.UNKNOWN
ARTIFACT_POLICY_STATUSES: frozenset[ArtifactPolicyStatus] = frozenset(ArtifactPolicyStatus)

_ALLOWED_EPOCH_TRANSITIONS: Mapping[ArtifactPolicyStatus, frozenset[ArtifactPolicyStatus]] = {
    ArtifactPolicyStatus.UNKNOWN: frozenset(
        {
            ArtifactPolicyStatus.UNKNOWN,
            ArtifactPolicyStatus.ALLOWED,
            ArtifactPolicyStatus.EXCLUDED,
        }
    ),
    ArtifactPolicyStatus.ALLOWED: frozenset({ArtifactPolicyStatus.ALLOWED}),
    ArtifactPolicyStatus.EXCLUDED: frozenset({ArtifactPolicyStatus.EXCLUDED}),
}

_IMMUTABLE_NON_STR_SCALARS = (int, float, bool, type(None), datetime, date, Decimal, UUID)


class InvalidArtifactPolicyTransition(ValueError):
    """Raised when an artifact policy status transition violates state-machine invariants."""


@dataclass(frozen=True)
class ArtifactPolicyState:
    """Stored content-policy decision bound to one object key and policy version."""

    s3_key: str
    status: ArtifactPolicyStatus
    policy_version: int = ARTIFACT_POLICY_VERSION


@dataclass(frozen=True)
class ArtifactPolicyReconciliation:
    """Pure reconciliation outcome for one artifact row."""

    next_state: ArtifactPolicyState
    should_persist: bool
    reset_from_stale: bool


def artifact_policy_status(content: str | None) -> ArtifactPolicyStatus:
    """Evaluate the content policy once, when an artifact is written or read back."""

    if content is None:
        return ArtifactPolicyStatus.UNKNOWN
    if contains_virtual_event_promotion(content):
        return ArtifactPolicyStatus.EXCLUDED
    return ArtifactPolicyStatus.ALLOWED


def is_artifact_policy_stale(
    state: ArtifactPolicyState | None,
    *,
    expected_s3_key: str,
    policy_version: int = ARTIFACT_POLICY_VERSION,
) -> bool:
    """True when the stored decision is missing or bound to an older key or policy version."""

    return (
        state is None or state.s3_key != expected_s3_key or state.policy_version != policy_version
    )


def effective_artifact_policy_status(
    state: ArtifactPolicyState | None,
    *,
    expected_s3_key: str,
    policy_version: int = ARTIFACT_POLICY_VERSION,
) -> ArtifactPolicyStatus:
    """Return the effective status for ``expected_s3_key``, resetting stale rows to ``unknown``."""

    if is_artifact_policy_stale(
        state, expected_s3_key=expected_s3_key, policy_version=policy_version
    ):
        return ArtifactPolicyStatus.UNKNOWN
    assert state is not None
    return ArtifactPolicyStatus(state.status)


def artifact_policy_allows_reader(
    state: ArtifactPolicyState | None,
    *,
    expected_s3_key: str | None,
    policy_version: int = ARTIFACT_POLICY_VERSION,
) -> bool:
    """Fail-closed reader eligibility for an optional stored artifact."""

    if not expected_s3_key:
        return True
    return effective_artifact_policy_status(
        state, expected_s3_key=expected_s3_key, policy_version=policy_version
    ).allows_reader


def needs_artifact_policy_reconciliation(
    state: ArtifactPolicyState | None,
    *,
    expected_s3_key: str,
    policy_version: int = ARTIFACT_POLICY_VERSION,
) -> bool:
    """True when the artifact row is missing, stale by key/version, or still ``unknown``."""

    return not effective_artifact_policy_status(
        state, expected_s3_key=expected_s3_key, policy_version=policy_version
    ).is_resolved


def transition_artifact_policy_status(
    current: ArtifactPolicyStatus | str,
    target: ArtifactPolicyStatus | str,
) -> ArtifactPolicyStatus:
    """Validate an explicit state transition within the same (s3_key, policy_version) epoch."""

    current_status = ArtifactPolicyStatus(current)
    target_status = ArtifactPolicyStatus(target)
    if target_status not in _ALLOWED_EPOCH_TRANSITIONS[current_status]:
        raise InvalidArtifactPolicyTransition(
            f"Cannot transition artifact policy status from {current_status.value!r} "
            f"to {target_status.value!r} within the same artifact key and policy version"
        )
    return target_status


def reconcile_artifact_policy(
    current: ArtifactPolicyState | None,
    *,
    expected_s3_key: str,
    evaluated_status: ArtifactPolicyStatus | str | None,
    policy_version: int = ARTIFACT_POLICY_VERSION,
) -> ArtifactPolicyReconciliation:
    """Compute the next artifact policy state and whether storage must write a row update.

    Rules:
    - Missing, key-mismatched, or version-mismatched rows reset to ``unknown`` before
      applying ``evaluated_status`` and always persist the new key/version row.
    - Within the same key and policy version, unresolved ``unknown`` does not overwrite
      an existing ``unknown`` row (``should_persist=False``).
    - Within the same key and policy version, ``unknown`` -> ``allowed`` | ``excluded``
      transitions cleanly and persists; regressing a resolved decision raises
      ``InvalidArtifactPolicyTransition``.
    """

    target_status = (
        ArtifactPolicyStatus.UNKNOWN
        if evaluated_status is None
        else ArtifactPolicyStatus(evaluated_status)
    )
    stale = is_artifact_policy_stale(
        current, expected_s3_key=expected_s3_key, policy_version=policy_version
    )
    if stale:
        next_status = transition_artifact_policy_status(ArtifactPolicyStatus.UNKNOWN, target_status)
        return ArtifactPolicyReconciliation(
            next_state=ArtifactPolicyState(
                s3_key=expected_s3_key,
                status=next_status,
                policy_version=policy_version,
            ),
            should_persist=True,
            reset_from_stale=current is not None,
        )

    assert current is not None
    current_status = ArtifactPolicyStatus(current.status)
    next_status = transition_artifact_policy_status(current_status, target_status)
    should_persist = current_status is ArtifactPolicyStatus.UNKNOWN and next_status.is_resolved
    return ArtifactPolicyReconciliation(
        next_state=ArtifactPolicyState(
            s3_key=expected_s3_key,
            status=next_status,
            policy_version=policy_version,
        ),
        should_persist=should_persist,
        reset_from_stale=False,
    )


def _clone_and_check(value: Any, error_message: str) -> Any:
    """Deep-copy JSON-shaped data while scanning every string leaf in a single pass."""

    value_type = type(value)
    if value_type is str:
        if has_promotion_marker(value):
            raise ContentPolicyExclusion(error_message)
        return value
    if value_type in _IMMUTABLE_NON_STR_SCALARS:
        return value
    if value_type is dict:
        return {k: _clone_and_check(v, error_message) for k, v in value.items()}
    if value_type is list:
        return [_clone_and_check(item, error_message) for item in value]
    if value_type is tuple:
        return tuple(_clone_and_check(item, error_message) for item in value)
    copied = deepcopy(value)
    if contains_virtual_event_promotion(copied):
        raise ContentPolicyExclusion(error_message)
    return copied


def _assert_threat_data_allowed(report: dict[str, Any]) -> None:
    """Read-only validation matching ``reader_safe_threat_data`` without copying."""

    profile = report.get("threat_data")
    if not isinstance(profile, dict):
        return
    audit = profile.get("evidenceAdmissibility")
    if isinstance(audit, dict):
        reader_evidence_admissibility(audit)
    for key, value in profile.items():
        if key.startswith("_") or key == "comprehensiveWebSearchSources":
            continue
        if key == "evidenceAdmissibility" and isinstance(value, dict):
            continue
        if contains_virtual_event_promotion(value):
            raise ContentPolicyExclusion(
                "Report profile contains an excluded virtual-event promotion"
            )


def assert_public_fields_allowed(report: dict[str, Any]) -> None:
    """Read-only validation matching ``public_report_content`` without copying."""

    _assert_threat_data_allowed(report)
    audit = report.get("evidence_admissibility")
    if isinstance(audit, dict):
        reader_evidence_admissibility(audit)

    profile = report.get("threat_data")
    use_profile_quality = not isinstance(report.get("quality_assessment"), dict) and isinstance(
        profile, dict
    )
    if use_profile_quality:
        assert isinstance(profile, dict)
        if contains_virtual_event_promotion(profile.get("_quality_assessment")):
            raise ContentPolicyExclusion("Report contains an excluded virtual-event promotion")

    for key, value in report.items():
        if key not in PUBLIC_FIELDS or key == "threat_data":
            continue
        if key == "evidence_admissibility" and isinstance(value, dict):
            continue
        if key == "quality_assessment" and use_profile_quality:
            continue
        if contains_virtual_event_promotion(value):
            raise ContentPolicyExclusion("Report contains an excluded virtual-event promotion")


_assert_public_fields_allowed = assert_public_fields_allowed


def reader_safe_threat_data(report: dict[str, Any]) -> dict[str, Any] | None:
    profile = report.get("threat_data")
    if not isinstance(profile, dict):
        return None
    error_message = "Report profile contains an excluded virtual-event promotion"
    audit = profile.get("evidenceAdmissibility")
    validated_audit = reader_evidence_admissibility(audit) if isinstance(audit, dict) else None

    public: dict[str, Any] = {}
    for key, value in profile.items():
        if key.startswith("_") or key == "comprehensiveWebSearchSources":
            continue
        if key == "evidenceAdmissibility" and validated_audit is not None:
            public[key] = validated_audit
            continue
        public[key] = _clone_and_check(value, error_message)
    return public


def public_report_content(report: dict[str, Any]) -> dict[str, Any]:
    error_message = "Report contains an excluded virtual-event promotion"
    safe_threat_data = reader_safe_threat_data(report)
    audit = report.get("evidence_admissibility")
    validated_audit = reader_evidence_admissibility(audit) if isinstance(audit, dict) else None

    profile = report.get("threat_data")
    use_profile_quality = not isinstance(report.get("quality_assessment"), dict) and isinstance(
        profile, dict
    )

    public: dict[str, Any] = {}
    for key, value in report.items():
        if key not in PUBLIC_FIELDS:
            continue
        if key == "threat_data":
            continue
        if key == "evidence_admissibility" and validated_audit is not None:
            public[key] = validated_audit
            continue
        if key == "quality_assessment" and use_profile_quality:
            continue
        public[key] = _clone_and_check(value, error_message)

    public["threat_data"] = safe_threat_data
    if validated_audit is not None and "evidence_admissibility" not in public:
        public["evidence_admissibility"] = validated_audit
    if use_profile_quality:
        assert isinstance(profile, dict)
        public["quality_assessment"] = _clone_and_check(
            profile.get("_quality_assessment"), error_message
        )
    return public


def assert_report_content_allowed(report: dict[str, Any]) -> None:
    _assert_public_fields_allowed(report)
    if report.get("_markdown_s3_key") and report.get("markdown_content") is None:
        raise RuntimeError("Retained report content has not been loaded")


def load_checked_report(report: dict[str, Any], load: Callable[[str], str]) -> dict[str, Any]:
    """Load a snapshot outside locks; retain originals separately from projection."""

    _assert_public_fields_allowed(report)
    snapshot = dict(report)
    key = snapshot.get("_markdown_s3_key")
    if snapshot.get("markdown_content") is None and key:
        loaded_markdown = load(key)
        snapshot["markdown_content"] = loaded_markdown
        if loaded_markdown is None:
            raise RuntimeError("Retained report content has not been loaded")
        if contains_virtual_event_promotion(loaded_markdown):
            raise ContentPolicyExclusion("Report contains an excluded virtual-event promotion")
    elif key and snapshot.get("markdown_content") is None:
        raise RuntimeError("Retained report content has not been loaded")
    return snapshot
