"""Canonical backend schema versions and commit-provenance resolution."""

from __future__ import annotations

from collections.abc import Mapping
import os
import re
from typing import Final

TRACE_SCHEMA_VERSION: Final[int] = 1
GENERATION_FAILURE_SCHEMA_VERSION: Final[int] = 1
EVALUATION_SCHEMA_VERSION: Final[int] = 2
SOURCE_LEADS_SCHEMA_VERSION: Final[int] = 1
CLAIM_ATTRIBUTION_SCHEMA_VERSION_INT: Final[int] = 5
EVIDENCE_ADMISSIBILITY_SCHEMA_VERSION_INT: Final[int] = 1

SOURCE_REVISION_ENV_VARS: Final[tuple[str, ...]] = (
    "SENTRYSEARCH_SOURCE_REVISION",
    "RAILWAY_GIT_COMMIT_SHA",
    "VERCEL_GIT_COMMIT_SHA",
    "GITHUB_SHA",
)
UNKNOWN_SOURCE_REVISION: Final[str] = "unknown"
_SOURCE_REVISION_RE: Final[re.Pattern[str]] = re.compile(r"\A[0-9a-f]{7,40}\Z")


def resolve_source_revision(env: Mapping[str, str] | None = None) -> str:
    """Resolve the active deployment commit SHA from trusted environment variables."""

    source = os.environ if env is None else env
    for key in SOURCE_REVISION_ENV_VARS:
        raw = source.get(key)
        if not isinstance(raw, str):
            continue
        candidate = raw.strip().lower()
        if _SOURCE_REVISION_RE.fullmatch(candidate):
            return candidate
    return UNKNOWN_SOURCE_REVISION
