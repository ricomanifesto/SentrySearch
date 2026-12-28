"""Account-scoped keyed idempotency helpers for report creation."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import re
from typing import Any, Mapping
import uuid

IDEMPOTENCY_NAMESPACE = uuid.UUID("c4b7f8d2-9c31-5e6a-a7b2-1f4e8d9c0a3b")
DISPOSITION_IDEMPOTENCY_NAMESPACE = uuid.UUID("7f3e2c1a-4b8d-59e0-9a1c-6d2f8e0b5c4a")
IDEMPOTENCY_HEADER = "Idempotency-Key"
IDEMPOTENCY_REPLAYED_HEADER = "Idempotency-Replayed"
IDEMPOTENCY_SUPPORTED_HEADER = "X-Idempotency-Supported"
INTERNAL_IDEMPOTENCY_KEY = "_idempotency"

_IDEMPOTENCY_KEY_RE = re.compile(r"^[A-Za-z0-9._:-]{16,128}$")


class IdempotencyConflictError(ValueError):
    """Raised when an existing Idempotency-Key is reused with a different payload."""


@dataclass(frozen=True, slots=True)
class PendingReportReservation:
    """Result of atomically creating or replaying a keyed pending report."""

    report_id: str
    status: str
    created: bool


def normalize_idempotency_key(raw: str | None) -> str | None:
    """Validate and normalize an optional Idempotency-Key value."""

    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    if not _IDEMPOTENCY_KEY_RE.fullmatch(cleaned):
        raise ValueError(
            "Idempotency-Key must be 16 to 128 characters using letters, digits, '.', '_', ':', or '-'"
        )
    return cleaned


def derive_idempotent_report_id(user_id: str, idempotency_key: str) -> str:
    """Derive a deterministic, account-scoped UUIDv5 report ID for a submission key."""

    normalized_user = user_id.strip() if isinstance(user_id, str) else ""
    if not normalized_user:
        raise ValueError("Report creation requires an authenticated user")
    normalized_key = normalize_idempotency_key(idempotency_key)
    if normalized_key is None:
        raise ValueError("Idempotency-Key is required to derive a submission report ID")
    return str(uuid.uuid5(IDEMPOTENCY_NAMESPACE, f"{normalized_user}\0{normalized_key}"))


def derive_idempotent_disposition_id(
    report_id: str,
    reviewer_user_id: str,
    idempotency_key: str,
) -> uuid.UUID:
    """Derive a deterministic UUIDv5 disposition event ID bound to report, reviewer, and key."""

    raw_report = report_id.strip() if isinstance(report_id, str) else ""
    if not raw_report:
        raise ValueError("Disposition recording requires a report ID")
    try:
        canonical_report = str(uuid.UUID(raw_report))
    except ValueError:
        canonical_report = raw_report
    normalized_reviewer = reviewer_user_id.strip() if isinstance(reviewer_user_id, str) else ""
    if not normalized_reviewer:
        raise ValueError("Disposition recording requires an authenticated reviewer")
    normalized_key = normalize_idempotency_key(idempotency_key)
    if normalized_key is None:
        raise ValueError("Idempotency-Key is required to derive a disposition event ID")
    return uuid.uuid5(
        DISPOSITION_IDEMPOTENCY_NAMESPACE,
        f"{canonical_report}\0{normalized_reviewer}\0{normalized_key}",
    )


def compute_create_request_fingerprint(
    *,
    tool_name: str,
    analysis_type: str,
    seed_context: list[dict[str, Any]] | None,
    methodology: str = "threat_profile",
    depth: str = "standard",
) -> str:
    """Compute a deterministic SHA-256 digest of the canonical create-report payload."""

    canonical_payload = {
        "tool_name": tool_name.strip(),
        "analysis_type": analysis_type.strip(),
        "seed_context": seed_context or [],
    }
    # Keep existing keys replayable for default submissions.
    if methodology != "threat_profile":
        canonical_payload["methodology"] = methodology
    if depth != "standard":
        canonical_payload["depth"] = depth
    serialized = json.dumps(canonical_payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def extract_stored_idempotency_fingerprint(threat_data: Mapping[str, Any] | None) -> str | None:
    """Read the internal idempotency payload fingerprint from stored threat_data."""

    if not isinstance(threat_data, Mapping):
        return None
    metadata = threat_data.get(INTERNAL_IDEMPOTENCY_KEY)
    if not isinstance(metadata, Mapping):
        return None
    fingerprint = metadata.get("fingerprint")
    return fingerprint if isinstance(fingerprint, str) and fingerprint.strip() else None


def preserve_internal_idempotency_metadata(
    existing_threat_data: Mapping[str, Any] | None,
    next_threat_data: dict[str, Any] | None,
) -> dict[str, Any] | None:
    """Keep internal _idempotency metadata across finalize/evaluation rewrites."""

    if not isinstance(existing_threat_data, Mapping):
        return next_threat_data
    metadata = existing_threat_data.get(INTERNAL_IDEMPOTENCY_KEY)
    if not isinstance(metadata, Mapping):
        return next_threat_data
    if next_threat_data is None:
        return {INTERNAL_IDEMPOTENCY_KEY: dict(metadata)}
    merged = dict(next_threat_data)
    merged[INTERNAL_IDEMPOTENCY_KEY] = dict(metadata)
    return merged
