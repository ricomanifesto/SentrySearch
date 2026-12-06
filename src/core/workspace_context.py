"""Fail-closed cross-app sibling briefing seed validation and prior-workspace memory.

Both surfaces are strictly **orientation only**:
- Sibling briefing seeds (`SentryDigest`, `SentryInsight`, `GRCInsight`) may
  guide query generation and candidate URL discovery, but require live snapshot
  capture and operational admissibility checks before any claim may cite them.
- Prior accepted workspace reports provide analyst-verified continuity for the
  same target tool, but are never admissible as direct evidence or direct
  indicator/IOC support unless re-verified against a captured operational
  source in the current run.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
from ipaddress import ip_address
import math
import re
from typing import Any, Iterable, Mapping, TypeVar
from urllib.parse import unquote

from src.core.evidence_admissibility import (
    EvidenceDisposition,
    SourcePurpose,
    _classify_ip,
    classify_sources,
    contains_virtual_event_promotion,
)
from src.core.promotion_content import has_promotion_marker
from src.core.source_urls import (
    attestation_match_key,
    canonical_source_url,
    parse_http_url,
)
from src.domain.reports import (
    AnalystDisposition,
    ClaimAttributionStatus,
    EvaluationStatus,
    EvaluationVerdict,
    EvidenceAdmissibilityStatus,
    GenerationStage,
    ReportStatus,
    has_completed_v2_evaluation,
    is_handoff_eligible,
)

DEFAULT_MAX_SEEDS = 10
DEFAULT_MAX_PRIOR_REPORTS = 3
DEFAULT_MAX_SOURCES_PER_REPORT = 8
MAX_TITLE_CHARS = 240
MAX_SUMMARY_CHARS = 500
MAX_NOTE_CHARS = 400
MAX_CVES_PER_SEED = 20

_REPORTING_FRAGMENT_RE = re.compile(r"^reporting-[0-9a-f]{12}$")
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_VALID_TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")
_CONTROL_OR_WHITESPACE_RE = re.compile(r"[\x00-\x1f\x7f\s]")
_UNSAFE_HOST_SUFFIXES = frozenset(
    {
        "home.arpa",
        "internal",
        "local",
        "localdomain",
        "localhost",
    }
)
_EXCLUDED_SOURCE_RULE_IDS = frozenset(
    {
        "source.virtual-event-promotion",
        "source.reserved-example-host",
        "source.training-scenario",
        "source.special-use-reference",
    }
)
_DISALLOWED_EVALUATION_VERDICTS = frozenset(
    {
        EvaluationVerdict.NEEDS_ENHANCEMENT,
        EvaluationVerdict.FAIL,
        EvaluationVerdict.UNRECORDED,
    }
)

_EnumT = TypeVar("_EnumT", bound=StrEnum)


class SiblingProducer(StrEnum):
    """Authorized sibling apps that may submit orientation seeds."""

    SENTRYDIGEST = "sentrydigest"
    SENTRYINSIGHT = "sentryinsight"
    GRCINSIGHT = "grcinsight"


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


@dataclass(frozen=True, slots=True)
class RejectedSiblingSeed:
    """Deterministic rejection record for a filtered sibling seed item."""

    index: int
    producer: str | None
    source_url: str | None
    reason: str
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


@dataclass(frozen=True, slots=True)
class PriorWorkspaceReport:
    """Compact summary of one prior accepted workspace report for the same target."""

    report_id: str
    tool_name: str
    category: str | None
    created_at: str
    verified_source_urls: tuple[str, ...]
    analyst_disposition_note: str | None = None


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


def _parse_enum(enum_cls: type[_EnumT], value: Any) -> _EnumT | None:
    if isinstance(value, enum_cls):
        return value
    if not isinstance(value, str):
        return None
    normalized = value.strip().casefold()
    if not normalized:
        return None
    try:
        return enum_cls(normalized)
    except ValueError:
        return None


def _normalize_text(value: Any, *, max_length: int) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        return None
    cleaned = " ".join(value.split()).strip()
    if not cleaned:
        return None
    if len(cleaned) > max_length:
        return cleaned[: max_length - 3].rstrip() + "..."
    return cleaned


def _normalize_tool_name(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    return " ".join(value.split()).strip().casefold()


def _parse_iso_timestamp(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if not isinstance(value, str):
        return None
    candidate = value.strip()
    if not candidate:
        return None
    if candidate.endswith(("Z", "z")):
        candidate = f"{candidate[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _has_unsafe_host_suffix(hostname: str) -> bool:
    host = hostname.strip().strip(".").casefold()
    return any(host == suffix or host.endswith(f".{suffix}") for suffix in _UNSAFE_HOST_SUFFIXES)


def _validate_public_http_url(raw_url: Any) -> tuple[str, str] | tuple[None, str]:
    """Validate an external HTTP(S) URL and return (canonical_url, match_key) or (None, reason)."""

    if not isinstance(raw_url, str):
        return None, "invalid_url"
    candidate = raw_url.strip()
    if not candidate or _CONTROL_OR_WHITESPACE_RE.search(candidate):
        return None, "invalid_url"

    parts = parse_http_url(candidate)
    if parts is None:
        return None, "invalid_url"

    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        return None, "credentialed_url"

    try:
        _ = parts.port
    except ValueError:
        return None, "invalid_url"

    hostname = (parts.hostname or "").strip().casefold()
    if not hostname or "%" in hostname:
        return None, "unsafe_host"

    if _has_unsafe_host_suffix(hostname):
        return None, "unsafe_host"

    is_ip_literal = False
    try:
        ip_address(hostname)
        is_ip_literal = True
    except ValueError:
        is_ip_literal = False

    if is_ip_literal:
        disposition, _, _ = _classify_ip(hostname)
        if disposition is not EvidenceDisposition.ADMITTED:
            return None, "unsafe_host"
    else:
        if "[" in parts.netloc or "]" in parts.netloc:
            return None, "unsafe_host"
        host_stripped = hostname.rstrip(".")
        if "." not in host_stripped:
            return None, "unsafe_host"
        tld = host_stripped.rsplit(".", 1)[-1]
        if not _VALID_TLD_RE.fullmatch(tld):
            return None, "unsafe_host"

    canonical = canonical_source_url(candidate)
    match_key = attestation_match_key(candidate)
    if not canonical or not match_key:
        return None, "invalid_url"
    return canonical, match_key


def _check_url_and_text_safety(
    *,
    raw_url: str,
    canonical_url: str,
    title: str | None,
    summary: str | None,
) -> tuple[str, str] | None:
    """Return (reason_code, detail) when promotion, training, or reserved markers match."""

    for field_name, text in (
        ("source_url", raw_url),
        ("source_url", unquote(raw_url)),
        ("title", title or ""),
        ("summary", summary or ""),
    ):
        if text and has_promotion_marker(text):
            return (
                "promotion_marker",
                f"{field_name} contains an excluded virtual-event promotion marker.",
            )

    classified = classify_sources(
        [
            {
                "sourceId": "SEED",
                "url": canonical_url,
                "title": title or "",
                "contentSnapshot": {
                    "status": "unavailable",
                    "text": summary or "",
                },
            }
        ]
    )
    if classified:
        row = classified[0]
        if row.purpose == SourcePurpose.EXCLUDED_NON_OPERATIONAL.value:
            if row.rule_id == "source.virtual-event-promotion":
                return (
                    "promotion_marker",
                    row.reason or "Virtual-event promotions are excluded.",
                )
            if row.rule_id == "source.reserved-example-host":
                return (
                    "unsafe_host",
                    row.reason or "Reserved example infrastructure is excluded.",
                )
            return (
                "training_or_non_operational",
                row.reason or "Training, tabletop, or non-operational material is excluded.",
            )
    return None


def _validate_cve_ids(raw_cves: Any) -> tuple[tuple[str, ...] | None, str | None]:
    if raw_cves is None:
        return (), None
    if isinstance(raw_cves, (str, bytes)) or not isinstance(raw_cves, Iterable):
        return None, "cve_ids must be an iterable of CVE identifier strings."
    validated: set[str] = set()
    for item in raw_cves:
        if not isinstance(item, str):
            return None, "Each CVE identifier must be a string."
        candidate = item.strip()
        if not _CVE_ID_RE.fullmatch(candidate):
            return None, f"Invalid CVE identifier: {candidate!r}."
        validated.add(candidate)
    ordered = tuple(sorted(validated))[:MAX_CVES_PER_SEED]
    return ordered, None


def validate_sibling_seed_context(
    raw_seeds: Iterable[Any],
    *,
    max_seeds: int = DEFAULT_MAX_SEEDS,
) -> SiblingSeedBundle:
    """Validate, filter, deduplicate, and deterministically order sibling-app seeds."""

    if max_seeds < 0:
        raise ValueError("max_seeds must be non-negative.")

    rejected: list[RejectedSiblingSeed] = []
    candidates: list[tuple[int, SiblingSeed, datetime | None]] = []

    for index, raw_item in enumerate(raw_seeds):
        if not isinstance(raw_item, Mapping):
            rejected.append(
                RejectedSiblingSeed(
                    index=index,
                    producer=None,
                    source_url=None,
                    reason="invalid_record",
                    detail="Seed item must be a mapping.",
                )
            )
            continue

        raw_producer = raw_item.get("producer")
        producer_label = raw_producer.strip() if isinstance(raw_producer, str) else None
        raw_url = raw_item.get("source_url")
        url_label = raw_url.strip() if isinstance(raw_url, str) else None

        producer = _parse_enum(SiblingProducer, raw_producer)
        if producer is None:
            rejected.append(
                RejectedSiblingSeed(
                    index=index,
                    producer=producer_label,
                    source_url=url_label,
                    reason="unsupported_producer",
                    detail="Producer must be one of sentrydigest, sentryinsight, or grcinsight.",
                )
            )
            continue

        canonical_url, url_result = _validate_public_http_url(raw_url)
        if canonical_url is None:
            rejected.append(
                RejectedSiblingSeed(
                    index=index,
                    producer=producer.value,
                    source_url=url_label,
                    reason=url_result,
                    detail="Seed source_url failed public HTTP(S) safety validation.",
                )
            )
            continue
        match_key = url_result

        raw_title = raw_item.get("title")
        if raw_title is not None and not isinstance(raw_title, str):
            rejected.append(
                RejectedSiblingSeed(
                    index=index,
                    producer=producer.value,
                    source_url=canonical_url,
                    reason="invalid_record",
                    detail="Seed title must be a string when provided.",
                )
            )
            continue
        title = _normalize_text(raw_title, max_length=MAX_TITLE_CHARS)

        raw_summary = raw_item.get("summary")
        if raw_summary is not None and not isinstance(raw_summary, str):
            rejected.append(
                RejectedSiblingSeed(
                    index=index,
                    producer=producer.value,
                    source_url=canonical_url,
                    reason="invalid_record",
                    detail="Seed summary must be a string when provided.",
                )
            )
            continue
        summary = _normalize_text(raw_summary, max_length=MAX_SUMMARY_CHARS)

        safety_failure = _check_url_and_text_safety(
            raw_url=str(raw_url),
            canonical_url=canonical_url,
            title=title,
            summary=summary,
        )
        if safety_failure is not None:
            reason_code, detail = safety_failure
            rejected.append(
                RejectedSiblingSeed(
                    index=index,
                    producer=producer.value,
                    source_url=canonical_url,
                    reason=reason_code,
                    detail=detail,
                )
            )
            continue

        raw_fragment = raw_item.get("reporting_fragment")
        reporting_fragment: str | None = None
        if raw_fragment is not None and raw_fragment != "":
            if not isinstance(raw_fragment, str) or not _REPORTING_FRAGMENT_RE.fullmatch(
                raw_fragment.strip()
            ):
                rejected.append(
                    RejectedSiblingSeed(
                        index=index,
                        producer=producer.value,
                        source_url=canonical_url,
                        reason="invalid_reporting_fragment",
                        detail="reporting_fragment must match ^reporting-[0-9a-f]{12}$.",
                    )
                )
                continue
            reporting_fragment = raw_fragment.strip()

        cve_ids, cve_error = _validate_cve_ids(raw_item.get("cve_ids"))
        if cve_ids is None:
            rejected.append(
                RejectedSiblingSeed(
                    index=index,
                    producer=producer.value,
                    source_url=canonical_url,
                    reason="invalid_cve_id",
                    detail=cve_error or "Invalid cve_ids field.",
                )
            )
            continue

        raw_published = raw_item.get("published_at")
        published_dt: datetime | None = None
        published_iso: str | None = None
        if raw_published is not None and raw_published != "":
            published_dt = _parse_iso_timestamp(raw_published)
            if published_dt is None:
                rejected.append(
                    RejectedSiblingSeed(
                        index=index,
                        producer=producer.value,
                        source_url=canonical_url,
                        reason="invalid_published_at",
                        detail="published_at must be a valid ISO-8601 timestamp.",
                    )
                )
                continue
            published_iso = published_dt.isoformat()

        candidates.append(
            (
                index,
                SiblingSeed(
                    producer=producer,
                    source_url=canonical_url,
                    match_key=match_key,
                    title=title,
                    summary=summary,
                    reporting_fragment=reporting_fragment,
                    cve_ids=cve_ids,
                    published_at=published_iso,
                ),
                published_dt,
            )
        )

    def _dedupe_priority(
        entry: tuple[int, SiblingSeed, datetime | None],
    ) -> tuple[str, int, int, float, str, str, str]:
        _, seed, published_dt = entry
        scheme_rank = 0 if seed.source_url.startswith("https://") else 1
        has_date_rank = 0 if published_dt is not None else 1
        date_rank = -published_dt.timestamp() if published_dt is not None else 0.0
        return (
            seed.match_key,
            scheme_rank,
            has_date_rank,
            date_rank,
            seed.producer.value,
            seed.source_url,
            seed.reporting_fragment or "",
        )

    deduped: list[tuple[SiblingSeed, datetime | None]] = []
    seen_keys: set[str] = set()
    for index, seed, published_dt in sorted(candidates, key=_dedupe_priority):
        if seed.match_key in seen_keys:
            rejected.append(
                RejectedSiblingSeed(
                    index=index,
                    producer=seed.producer.value,
                    source_url=seed.source_url,
                    reason="duplicate_source",
                    detail=f"Duplicate seed matching {seed.match_key}.",
                )
            )
            continue
        seen_keys.add(seed.match_key)
        deduped.append((seed, published_dt))

    def _output_sort_key(
        entry: tuple[SiblingSeed, datetime | None],
    ) -> tuple[int, float, str, str, str]:
        seed, published_dt = entry
        has_date_rank = 0 if published_dt is not None else 1
        date_rank = -published_dt.timestamp() if published_dt is not None else 0.0
        return (
            has_date_rank,
            date_rank,
            seed.producer.value,
            seed.source_url,
            seed.reporting_fragment or "",
        )

    ordered = [seed for seed, _ in sorted(deduped, key=_output_sort_key)]
    kept = tuple(ordered[:max_seeds])
    truncated_count = max(0, len(ordered) - len(kept))

    rejected.sort(key=lambda item: (item.index, item.reason, item.source_url or ""))

    return SiblingSeedBundle(
        seeds=kept,
        rejected=tuple(rejected),
        truncated_count=truncated_count,
        requires_live_snapshot_capture=True,
        admissible_as_direct_evidence=False,
    )


def _nested_admissibility_dicts(record: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    assessments: list[Mapping[str, Any]] = []
    top = record.get("evidence_admissibility")
    if isinstance(top, Mapping):
        assessments.append(top)
    threat_data = record.get("threat_data")
    if isinstance(threat_data, Mapping):
        nested = threat_data.get("evidenceAdmissibility")
        if isinstance(nested, Mapping):
            assessments.append(nested)
    return assessments


def _extract_quality_assessment(
    record: Mapping[str, Any],
) -> tuple[Mapping[str, Any] | None, bool]:
    """Return (quality_assessment_mapping, is_valid_type) from top-level or threat_data."""

    if "quality_assessment" in record and record.get("quality_assessment") is not None:
        top = record.get("quality_assessment")
        if not isinstance(top, Mapping):
            return None, False
        return top, True
    threat_data = record.get("threat_data")
    if isinstance(threat_data, Mapping) and "qualityAssessment" in threat_data:
        nested = threat_data.get("qualityAssessment")
        if nested is not None:
            if not isinstance(nested, Mapping):
                return None, False
            return nested, True
    return None, True


def _has_nonzero_failure_count(mapping: Mapping[str, Any], key: str) -> bool:
    value = mapping.get(key)
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _is_prior_report_eligible(record: Mapping[str, Any], normalized_target: str) -> bool:
    """Fail-closed eligibility check tolerant of legacy numeric and v2 binary rubric reports."""

    if not normalized_target:
        return False

    report_tool = record.get("tool_name")
    if _normalize_tool_name(report_tool) != normalized_target:
        return False

    if contains_virtual_event_promotion(report_tool):
        return False
    category = record.get("category")
    if category is not None and contains_virtual_event_promotion(category):
        return False

    status = _parse_enum(ReportStatus, record.get("status") or record.get("report_status"))
    if status is not ReportStatus.COMPLETED:
        return False

    raw_stage = record.get("generation_stage")
    if raw_stage is not None:
        stage = _parse_enum(GenerationStage, raw_stage)
        if stage is not GenerationStage.COMPLETED:
            return False

    evaluation_status = _parse_enum(EvaluationStatus, record.get("evaluation_status"))
    if evaluation_status is not EvaluationStatus.COMPLETED:
        return False

    if "evaluation_verdict" in record and record.get("evaluation_verdict") is not None:
        verdict = _parse_enum(EvaluationVerdict, record.get("evaluation_verdict"))
        if verdict is None or verdict in _DISALLOWED_EVALUATION_VERDICTS:
            return False

    if _has_nonzero_failure_count(record, "blocking_failures") or _has_nonzero_failure_count(
        record, "advisory_failures"
    ):
        return False

    admissibility_status = _parse_enum(
        EvidenceAdmissibilityStatus, record.get("evidence_admissibility_status")
    )
    if admissibility_status is not EvidenceAdmissibilityStatus.PASSED:
        return False

    disposition = _parse_enum(AnalystDisposition, record.get("analyst_disposition"))
    if disposition is not AnalystDisposition.ACCEPTED:
        return False

    if "claim_attribution_status" in record and record.get("claim_attribution_status") is not None:
        attribution_status = _parse_enum(
            ClaimAttributionStatus, record.get("claim_attribution_status")
        )
        if attribution_status is not ClaimAttributionStatus.ATTRIBUTED:
            return False

    if "eligible_for_handoff" in record and record["eligible_for_handoff"] is not True:
        return False

    quality_assessment, assessment_valid = _extract_quality_assessment(record)
    if not assessment_valid:
        return False

    if quality_assessment is not None:
        schema_version = quality_assessment.get("evaluation_schema_version")
        if not isinstance(schema_version, bool) and schema_version == 2:
            if not has_completed_v2_evaluation(quality_assessment):
                return False
            if quality_assessment.get("verdict") != EvaluationVerdict.PASS.value:
                return False
            if _has_nonzero_failure_count(
                quality_assessment, "blocking_failures"
            ) or _has_nonzero_failure_count(quality_assessment, "advisory_failures"):
                return False
            summary = quality_assessment.get("summary")
            if isinstance(summary, Mapping) and (
                _has_nonzero_failure_count(summary, "blocking_failures")
                or _has_nonzero_failure_count(summary, "advisory_failures")
            ):
                return False

    raw_score = record.get("quality_score")
    score: float | None = None
    if raw_score is not None:
        if isinstance(raw_score, bool) or not isinstance(raw_score, (int, float)):
            return False
        score = float(raw_score)
        if not math.isfinite(score):
            return False

    if score is not None or quality_assessment is not None:
        if not is_handoff_eligible(
            report_status=status,
            evaluation_status=evaluation_status,
            quality_score=score,
            evidence_admissibility_status=admissibility_status,
            analyst_disposition=disposition,
            quality_assessment=quality_assessment,
        ):
            return False

    for assessment in _nested_admissibility_dicts(record):
        nested_status = assessment.get("status")
        if nested_status is not None:
            if (
                _parse_enum(EvidenceAdmissibilityStatus, nested_status)
                is not EvidenceAdmissibilityStatus.PASSED
            ):
                return False

    current_disposition = record.get("current_disposition")
    if isinstance(current_disposition, Mapping):
        current_value = current_disposition.get("disposition")
        if (
            current_value is not None
            and _parse_enum(AnalystDisposition, current_value) is not AnalystDisposition.ACCEPTED
        ):
            return False

    return True


def _source_observation_index(
    record: Mapping[str, Any],
) -> tuple[dict[str, Mapping[str, Any]], dict[str, Mapping[str, Any]]]:
    by_id: dict[str, Mapping[str, Any]] = {}
    by_match_key: dict[str, Mapping[str, Any]] = {}
    for assessment in _nested_admissibility_dicts(record):
        observations = (
            assessment.get("source_observations") or assessment.get("sourceObservations") or []
        )
        if not isinstance(observations, list):
            continue
        for item in observations:
            if not isinstance(item, Mapping):
                continue
            source_id = str(item.get("source_id") or item.get("sourceId") or "").strip()
            if source_id and source_id not in by_id:
                by_id[source_id] = item
            key = attestation_match_key(item.get("url"))
            if key and key not in by_match_key:
                by_match_key[key] = item
    return by_id, by_match_key


def _iter_report_source_records(record: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    collected: list[Mapping[str, Any]] = []
    web_sources = record.get("web_sources")
    if isinstance(web_sources, list):
        collected.extend(item for item in web_sources if isinstance(item, Mapping))

    for container in (record, record.get("threat_data")):
        if not isinstance(container, Mapping):
            continue
        web_search = container.get("webSearchSources")
        if isinstance(web_search, Mapping):
            primary_sources = web_search.get("primarySources")
            if isinstance(primary_sources, list):
                collected.extend(item for item in primary_sources if isinstance(item, Mapping))
    return collected


def _extract_verified_operational_source_urls(
    record: Mapping[str, Any],
    *,
    max_sources: int = DEFAULT_MAX_SOURCES_PER_REPORT,
) -> tuple[str, ...]:
    obs_by_id, obs_by_key = _source_observation_index(record)
    urls: list[str] = []
    seen_keys: set[str] = set()

    for source in _iter_report_source_records(record):
        raw_url = source.get("url")
        canonical_url, url_result = _validate_public_http_url(raw_url)
        if canonical_url is None:
            continue
        match_key = url_result
        if match_key in seen_keys:
            continue

        title = _normalize_text(source.get("title"), max_length=MAX_TITLE_CHARS)
        findings = _normalize_text(
            source.get("key_findings") or source.get("keyFindings"),
            max_length=MAX_SUMMARY_CHARS,
        )
        if (
            _check_url_and_text_safety(
                raw_url=str(raw_url),
                canonical_url=canonical_url,
                title=title,
                summary=findings,
            )
            is not None
        ):
            continue

        # Also classify via evidence_admissibility to reject special-use references (e.g. RFC 5737).
        classified = classify_sources(
            [
                {
                    "sourceId": str(source.get("source_id") or source.get("sourceId") or "S"),
                    "url": canonical_url,
                    "title": title or "",
                    "contentSnapshot": {"status": "unavailable", "text": findings or ""},
                }
            ]
        )
        if classified and classified[0].rule_id in _EXCLUDED_SOURCE_RULE_IDS:
            continue

        source_id = str(source.get("source_id") or source.get("sourceId") or "").strip()
        observation = obs_by_id.get(source_id) or obs_by_key.get(match_key)

        purpose = (
            source.get("evidence_purpose")
            or source.get("evidencePurpose")
            or (observation.get("purpose") if observation is not None else None)
        )
        if purpose is not None and str(purpose).strip().casefold() != SourcePurpose.OPERATIONAL:
            continue

        disposition = (
            source.get("evidence_disposition")
            or source.get("evidenceDisposition")
            or (observation.get("disposition") if observation is not None else None)
        )
        if (
            disposition is not None
            and str(disposition).strip().casefold() != EvidenceDisposition.ADMITTED
        ):
            continue

        rule_id = (
            source.get("evidence_rule_id")
            or source.get("evidenceRuleId")
            or (observation.get("rule_id") or observation.get("ruleId") if observation else None)
        )
        if rule_id is not None and str(rule_id).strip() in _EXCLUDED_SOURCE_RULE_IDS:
            continue

        snapshot = source.get("contentSnapshot")
        snapshot_status = (
            source.get("evidence_snapshot_status")
            or source.get("evidenceSnapshotStatus")
            or (snapshot.get("status") if isinstance(snapshot, Mapping) else None)
            or (
                observation.get("snapshot_status") or observation.get("snapshotStatus")
                if observation
                else None
            )
        )
        if (
            purpose is None
            and snapshot_status is not None
            and str(snapshot_status).strip().casefold() != "captured"
        ):
            continue

        seen_keys.add(match_key)
        urls.append(canonical_url)
        if len(urls) >= max_sources:
            break

    return tuple(urls)


def _extract_latest_disposition_note(record: Mapping[str, Any]) -> str | None:
    candidates: list[tuple[int, float, str]] = []

    current = record.get("current_disposition")
    if isinstance(current, Mapping):
        if _parse_enum(AnalystDisposition, current.get("disposition")) in {
            None,
            AnalystDisposition.ACCEPTED,
        }:
            note = _normalize_text(current.get("note"), max_length=MAX_NOTE_CHARS)
            if note and not has_promotion_marker(note):
                return note

    history = record.get("disposition_history")
    if isinstance(history, list):
        for event in history:
            if not isinstance(event, Mapping):
                continue
            if (
                _parse_enum(AnalystDisposition, event.get("disposition"))
                is not AnalystDisposition.ACCEPTED
            ):
                continue
            note = _normalize_text(event.get("note"), max_length=MAX_NOTE_CHARS)
            if not note or has_promotion_marker(note):
                continue
            is_current = 0 if event.get("is_current") is True else 1
            ts = _parse_iso_timestamp(event.get("created_at"))
            ts_rank = -ts.timestamp() if ts is not None else 0.0
            candidates.append((is_current, ts_rank, note))

    if candidates:
        candidates.sort(key=lambda item: (item[0], item[1], item[2]))
        return candidates[0][2]

    fallback = _normalize_text(
        record.get("analyst_disposition_note") or record.get("disposition_note"),
        max_length=MAX_NOTE_CHARS,
    )
    if fallback and not has_promotion_marker(fallback):
        return fallback
    return None


def build_prior_workspace_context(
    tool_name: str,
    reports: Iterable[Any],
    *,
    max_reports: int = DEFAULT_MAX_PRIOR_REPORTS,
    max_sources_per_report: int = DEFAULT_MAX_SOURCES_PER_REPORT,
) -> PriorWorkspaceContext:
    """Build bounded, orientation-only prior workspace memory for one target tool."""

    if max_reports < 0:
        raise ValueError("max_reports must be non-negative.")
    if max_sources_per_report < 0:
        raise ValueError("max_sources_per_report must be non-negative.")

    display_tool = _normalize_text(tool_name, max_length=MAX_TITLE_CHARS) or ""
    normalized_target = _normalize_tool_name(display_tool)

    considered_count = 0
    excluded_count = 0
    eligible: list[tuple[datetime, PriorWorkspaceReport]] = []

    for record in reports:
        considered_count += 1
        if not isinstance(record, Mapping):
            excluded_count += 1
            continue
        if not _is_prior_report_eligible(record, normalized_target):
            excluded_count += 1
            continue

        report_id = _normalize_text(record.get("id") or record.get("report_id"), max_length=128)
        created_dt = _parse_iso_timestamp(record.get("created_at"))
        if not report_id or created_dt is None:
            excluded_count += 1
            continue

        record_tool = (
            _normalize_text(record.get("tool_name"), max_length=MAX_TITLE_CHARS) or display_tool
        )
        category = _normalize_text(record.get("category"), max_length=80)
        verified_urls = _extract_verified_operational_source_urls(
            record, max_sources=max_sources_per_report
        )
        disposition_note = _extract_latest_disposition_note(record)

        eligible.append(
            (
                created_dt,
                PriorWorkspaceReport(
                    report_id=report_id,
                    tool_name=record_tool,
                    category=category,
                    created_at=created_dt.isoformat(),
                    verified_source_urls=verified_urls,
                    analyst_disposition_note=disposition_note,
                ),
            )
        )

    eligible.sort(key=lambda item: (-item[0].timestamp(), item[1].report_id))

    deduped_reports: list[PriorWorkspaceReport] = []
    seen_ids: set[str] = set()
    for _, summary in eligible:
        if summary.report_id in seen_ids:
            continue
        seen_ids.add(summary.report_id)
        deduped_reports.append(summary)
        if len(deduped_reports) >= max_reports:
            break

    return PriorWorkspaceContext(
        tool_name=display_tool,
        reports=tuple(deduped_reports),
        considered_count=considered_count,
        excluded_count=excluded_count,
        orientation_only=True,
        admissible_as_direct_evidence=False,
    )


def render_prior_workspace_prompt_block(context: PriorWorkspaceContext) -> str:
    """Render compact orientation-only prompt context from prior accepted reports."""

    if not context.reports:
        return ""

    lines: list[str] = [
        f"PRIOR ACCEPTED WORKSPACE CONTEXT FOR {context.tool_name} (ORIENTATION ONLY):",
        "Boundary: Prior workspace reports are for orientation and research continuity only.",
        "They are never admissible as direct evidence or direct indicator/IOC support unless",
        "each fact is re-verified against a captured operational source in the current run.",
        "",
    ]

    for index, report in enumerate(context.reports, start=1):
        category_part = f" | category={report.category}" if report.category else ""
        lines.append(
            f"{index}. report_id={report.report_id} | tool={report.tool_name}"
            f"{category_part} | created_at={report.created_at}"
        )
        if report.verified_source_urls:
            lines.append("   verified_operational_sources:")
            for url in report.verified_source_urls:
                lines.append(f"   - {url}")
        else:
            lines.append("   verified_operational_sources: none retained")
        if report.analyst_disposition_note:
            lines.append(f"   analyst_disposition_note: {report.analyst_disposition_note}")

    return "\n".join(lines)
