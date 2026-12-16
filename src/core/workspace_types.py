"""Orientation-only workspace records and valid sibling seed transitions."""

from __future__ import annotations

import math
from dataclasses import dataclass
from enum import StrEnum
from typing import Mapping

MAX_FRONTLINE_MDR_COUNT = 50


class SiblingProducer(StrEnum):
    """Authorized sibling apps that may submit orientation seeds."""

    SENTRYDIGEST = "sentrydigest"
    SENTRYINSIGHT = "sentryinsight"
    GRCINSIGHT = "grcinsight"


class ExploitationSignalTier(StrEnum):
    """Active-exploitation orientation tiers aligned with exploitation-signals-v1."""

    GOING_WILD = "going_wild"
    CONFIRMED_EXPLOITED = "confirmed_exploited"
    WEAPONIZATION_WATCH = "weaponization_watch"
    OBSERVED_IN_REPORTING = "observed_in_reporting"


class SeedRejectionReason(StrEnum):
    """Deterministic rejection reasons for sibling briefing seeds."""

    INVALID_RECORD = "invalid_record"
    UNSUPPORTED_PRODUCER = "unsupported_producer"
    INVALID_URL = "invalid_url"
    CREDENTIALED_URL = "credentialed_url"
    UNSAFE_HOST = "unsafe_host"
    PROMOTION_MARKER = "promotion_marker"
    TRAINING_OR_NON_OPERATIONAL = "training_or_non_operational"
    INVALID_REPORTING_FRAGMENT = "invalid_reporting_fragment"
    INVALID_CVE_ID = "invalid_cve_id"
    INVALID_PUBLISHED_AT = "invalid_published_at"
    INVALID_EXPLOITATION_SIGNAL = "invalid_exploitation_signal"
    DUPLICATE_SOURCE = "duplicate_source"


class SeedPipelineStage(StrEnum):
    """Explicit lifecycle stages for sibling seed validation and budget gating."""

    RAW = "raw"
    NORMALIZED = "normalized"
    SAFETY_VERIFIED = "safety_verified"
    DEDUPLICATED = "deduplicated"
    ADMITTED = "admitted"
    TRUNCATED = "truncated"
    REJECTED = "rejected"


SEED_PIPELINE_TRANSITIONS: Mapping[SeedPipelineStage, frozenset[SeedPipelineStage]] = {
    SeedPipelineStage.RAW: frozenset({SeedPipelineStage.NORMALIZED, SeedPipelineStage.REJECTED}),
    SeedPipelineStage.NORMALIZED: frozenset(
        {SeedPipelineStage.SAFETY_VERIFIED, SeedPipelineStage.REJECTED}
    ),
    SeedPipelineStage.SAFETY_VERIFIED: frozenset(
        {SeedPipelineStage.DEDUPLICATED, SeedPipelineStage.REJECTED}
    ),
    SeedPipelineStage.DEDUPLICATED: frozenset(
        {SeedPipelineStage.ADMITTED, SeedPipelineStage.TRUNCATED}
    ),
    SeedPipelineStage.ADMITTED: frozenset(),
    SeedPipelineStage.TRUNCATED: frozenset(),
    SeedPipelineStage.REJECTED: frozenset(),
}


def can_transition_seed_stage(
    current: SeedPipelineStage,
    target: SeedPipelineStage,
) -> bool:
    """Return whether a sibling seed may transition from ``current`` to ``target``."""

    return target in SEED_PIPELINE_TRANSITIONS[current]


class PriorReportIneligibilityReason(StrEnum):
    """Explicit reasons a candidate workspace report is excluded from prior context."""

    NOT_MAPPING = "not_mapping"
    TOOL_MISMATCH = "tool_mismatch"
    WRONG_WORKSPACE_USER = "wrong_workspace_user"
    UNSAFE_PROMOTION_CONTENT = "unsafe_promotion_content"
    NOT_COMPLETED = "not_completed"
    EVALUATION_NOT_COMPLETED = "evaluation_not_completed"
    DISALLOWED_EVALUATION_VERDICT = "disallowed_evaluation_verdict"
    EVALUATION_FAILURES_PRESENT = "evaluation_failures_present"
    EVIDENCE_ADMISSIBILITY_NOT_PASSED = "evidence_admissibility_not_passed"
    DISPOSITION_NOT_ACCEPTED = "disposition_not_accepted"
    UNATTRIBUTED_CLAIMS = "unattributed_claims"
    LEGACY_CLAIM_SCHEMA = "legacy_claim_schema"
    EXPLICITLY_INELIGIBLE_FOR_HANDOFF = "explicitly_ineligible_for_handoff"
    INVALID_QUALITY_ASSESSMENT = "invalid_quality_assessment"
    INVALID_QUALITY_SCORE = "invalid_quality_score"
    HANDOFF_GATE_FAILED = "handoff_gate_failed"


@dataclass(frozen=True, slots=True)
class PriorReportEligibilityDecision:
    """Pure eligibility decision for one candidate prior workspace report."""

    eligible: bool
    reason: PriorReportIneligibilityReason | None = None

    def __post_init__(self) -> None:
        if self.eligible and self.reason is not None:
            raise ValueError(
                "An eligible prior report decision cannot carry an ineligibility reason."
            )
        if not self.eligible and self.reason is None:
            raise ValueError("An ineligible prior report decision must specify a reason.")


@dataclass(frozen=True, slots=True)
class SeedExploitationSignal:
    """Fail-closed orientation-only exploitation signal metadata on a sibling seed."""

    tier: ExploitationSignalTier
    cisa_kev_listed: bool = False
    enisa_euvd_exploited: bool = False
    epss_percentile: float | None = None
    pre_auth_network: bool = False
    frontline_mdr_count: int = 0
    waf_or_emergency_mitigation_cue: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.tier, ExploitationSignalTier):
            raise ValueError("tier must be an ExploitationSignalTier enum member.")
        for field_name in (
            "cisa_kev_listed",
            "enisa_euvd_exploited",
            "pre_auth_network",
            "waf_or_emergency_mitigation_cue",
        ):
            if not isinstance(getattr(self, field_name), bool):
                raise ValueError(f"{field_name} must be a boolean.")
        if self.epss_percentile is not None:
            if isinstance(self.epss_percentile, bool) or not isinstance(
                self.epss_percentile, (int, float)
            ):
                raise ValueError("epss_percentile must be a finite float in [0.0, 1.0].")
            numeric_epss = float(self.epss_percentile)
            if not math.isfinite(numeric_epss) or numeric_epss < 0.0 or numeric_epss > 1.0:
                raise ValueError("epss_percentile must be a finite float in [0.0, 1.0].")
            if type(self.epss_percentile) is not float:
                object.__setattr__(self, "epss_percentile", numeric_epss)
        if (
            isinstance(self.frontline_mdr_count, bool)
            or not isinstance(self.frontline_mdr_count, int)
            or self.frontline_mdr_count < 0
            or self.frontline_mdr_count > MAX_FRONTLINE_MDR_COUNT
        ):
            raise ValueError(
                f"frontline_mdr_count must be an integer in [0, {MAX_FRONTLINE_MDR_COUNT}]."
            )


@dataclass(frozen=True, slots=True)
class SiblingSeed:
    """One validated, bounded sibling-app seed for candidate discovery only."""

    producer: SiblingProducer
    source_url: str
    match_key: str
    title: str | None = None
    summary: str | None = None
    reporting_fragment: str | None = None
    cve_ids: tuple[str, ...] = ()
    published_at: str | None = None
    referenced_urls: tuple[str, ...] = ()
    exploitation_signal: SeedExploitationSignal | None = None


@dataclass(frozen=True, slots=True)
class RejectedSiblingSeed:
    """Deterministic rejection record for a filtered sibling seed item."""

    index: int
    producer: str | None
    source_url: str | None
    reason: SeedRejectionReason
    detail: str


@dataclass(frozen=True, slots=True)
class SiblingSeedBundle:
    """Validated sibling-seed output with enforced non-admissibility invariants."""

    seeds: tuple[SiblingSeed, ...]
    rejected: tuple[RejectedSiblingSeed, ...]
    truncated_count: int = 0
    requires_live_snapshot_capture: bool = True
    admissible_as_direct_evidence: bool = False
    usage_boundary: str = "orientation_and_candidate_seeding_only"

    def __post_init__(self) -> None:
        if not self.requires_live_snapshot_capture:
            raise ValueError("Sibling seeds always require live snapshot capture.")
        if self.admissible_as_direct_evidence:
            raise ValueError("Sibling seeds are never admissible as direct evidence.")
        if self.truncated_count < 0:
            raise ValueError("truncated_count must be non-negative.")

    @property
    def admitted(self) -> tuple[SiblingSeed, ...]:
        """Alias for admitted sibling seeds after fail-closed validation and capping."""

        return self.seeds


@dataclass(frozen=True, slots=True)
class PriorWorkspaceReport:
    """Compact summary of one prior accepted workspace report for the same target."""

    report_id: str
    tool_name: str
    category: str | None
    created_at: str
    verified_source_urls: tuple[str, ...]
    analyst_disposition_note: str | None = None
    cve_ids: tuple[str, ...] = ()
    operational_indicators: tuple[str, ...] = ()
    evaluated_at: str | None = None


@dataclass(frozen=True, slots=True)
class PriorWorkspaceContext:
    """Bounded prior-workspace memory strictly scoped to orientation use."""

    tool_name: str
    reports: tuple[PriorWorkspaceReport, ...]
    considered_count: int
    excluded_count: int
    orientation_only: bool = True
    admissible_as_direct_evidence: bool = False

    def __post_init__(self) -> None:
        if not self.orientation_only:
            raise ValueError("Prior workspace context must remain orientation_only=True.")
        if self.admissible_as_direct_evidence:
            raise ValueError("Prior workspace context is never admissible as direct evidence.")
