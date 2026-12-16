"""Contract tests for canonical backend schema versions and commit provenance."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from httpx import ASGITransport, AsyncClient
import pytest

from src.api import main as api_main
from src.core import evidence_admissibility, source_leads, source_ledger, validation_criteria
from src.core.generation_failures import ProfileOutputError, build_generation_failure
from src.core.generation_run import GenerationRun
from src.core.trace_exporter import new_trace, project_trace
from src.domain.reports import GenerationStage
from src.domain.versioning import (
    CLAIM_ATTRIBUTION_SCHEMA_VERSION_INT,
    EVALUATION_SCHEMA_VERSION,
    EVIDENCE_ADMISSIBILITY_SCHEMA_VERSION_INT,
    GENERATION_FAILURE_SCHEMA_VERSION,
    SOURCE_LEADS_SCHEMA_VERSION,
    SOURCE_REVISION_ENV_VARS,
    TRACE_SCHEMA_VERSION,
    resolve_source_revision,
)


def _clear_source_revision_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for env_var in SOURCE_REVISION_ENV_VARS:
        monkeypatch.delenv(env_var, raising=False)


def test_canonical_schema_version_constants_and_wire_derivations():
    assert TRACE_SCHEMA_VERSION == 1 and type(TRACE_SCHEMA_VERSION) is int
    assert GENERATION_FAILURE_SCHEMA_VERSION == 1 and type(GENERATION_FAILURE_SCHEMA_VERSION) is int
    assert EVALUATION_SCHEMA_VERSION == 2 and type(EVALUATION_SCHEMA_VERSION) is int
    assert SOURCE_LEADS_SCHEMA_VERSION == 1 and type(SOURCE_LEADS_SCHEMA_VERSION) is int
    assert (
        CLAIM_ATTRIBUTION_SCHEMA_VERSION_INT == 5
        and type(CLAIM_ATTRIBUTION_SCHEMA_VERSION_INT) is int
    )
    assert (
        EVIDENCE_ADMISSIBILITY_SCHEMA_VERSION_INT == 1
        and type(EVIDENCE_ADMISSIBILITY_SCHEMA_VERSION_INT) is int
    )

    assert source_ledger.CLAIM_ATTRIBUTION_SCHEMA_VERSION == str(
        CLAIM_ATTRIBUTION_SCHEMA_VERSION_INT
    )
    assert evidence_admissibility.EVIDENCE_ADMISSIBILITY_SCHEMA_VERSION == str(
        EVIDENCE_ADMISSIBILITY_SCHEMA_VERSION_INT
    )
    assert validation_criteria.EVALUATION_SCHEMA_VERSION == EVALUATION_SCHEMA_VERSION
    assert source_leads.SCHEMA_VERSION == SOURCE_LEADS_SCHEMA_VERSION

    failure = build_generation_failure(
        ProfileOutputError("invalid"),
        stage=GenerationStage.VALIDATING,
    )
    assert failure["schema_version"] == GENERATION_FAILURE_SCHEMA_VERSION
    assert type(failure["schema_version"]) is int


def test_resolve_source_revision_precedence_and_normalization():
    env = {
        "SENTRYSEARCH_SOURCE_REVISION": "  ABCDEF1234  ",
        "RAILWAY_GIT_COMMIT_SHA": "1111111",
        "VERCEL_GIT_COMMIT_SHA": "2222222",
        "GITHUB_SHA": "3333333",
    }
    assert resolve_source_revision(env) == "abcdef1234"

    env.pop("SENTRYSEARCH_SOURCE_REVISION")
    assert resolve_source_revision(env) == "1111111"

    env.pop("RAILWAY_GIT_COMMIT_SHA")
    assert resolve_source_revision(env) == "2222222"

    env.pop("VERCEL_GIT_COMMIT_SHA")
    assert resolve_source_revision(env) == "3333333"

    # Malformed higher-precedence candidate falls through to the next valid SHA.
    assert (
        resolve_source_revision(
            {
                "SENTRYSEARCH_SOURCE_REVISION": "1.0.0",
                "RAILWAY_GIT_COMMIT_SHA": "A" * 40,
            }
        )
        == "a" * 40
    )


@pytest.mark.parametrize(
    "raw_value",
    [
        "",
        "   ",
        "1.0.0",
        "abc123",
        "a" * 41,
        "zzzzzzz",
        "abcdef1\ninjected",
        "$(whoami)",
        "abcdef1;rm -rf /",
        "../etc/passwd",
        "deadbeef deadbeef",
    ],
)
def test_resolve_source_revision_rejects_malformed_and_injection_values(raw_value: str):
    assert resolve_source_revision({"SENTRYSEARCH_SOURCE_REVISION": raw_value}) == "unknown"


def test_resolve_source_revision_defaults_to_unknown_when_unset(monkeypatch: pytest.MonkeyPatch):
    _clear_source_revision_env(monkeypatch)
    assert resolve_source_revision({}) == "unknown"
    assert resolve_source_revision() == "unknown"

    monkeypatch.setenv("SENTRYSEARCH_SOURCE_REVISION", "  DEADBEE  ")
    assert resolve_source_revision() == "deadbee"


def test_root_endpoint_reports_injected_source_revision_and_never_semver(
    monkeypatch: pytest.MonkeyPatch,
):
    _clear_source_revision_env(monkeypatch)

    async def fetch_root() -> dict[str, object]:
        async with AsyncClient(
            transport=ASGITransport(app=api_main.app),
            base_url="http://testserver",
        ) as client:
            response = await client.get("/")
            assert response.status_code == 200
            return response.json()

    unknown_payload = asyncio.run(fetch_root())
    assert unknown_payload == {
        "message": "SentrySearch API",
        "status": "operational",
        "version": "unknown",
        "source_revision": "unknown",
    }
    assert unknown_payload["version"] != "1.0.0"

    monkeypatch.setenv("RAILWAY_GIT_COMMIT_SHA", "A1B2C3D4E5F6")
    railway_payload = asyncio.run(fetch_root())
    assert railway_payload["version"] == "a1b2c3d4e5f6"
    assert railway_payload["source_revision"] == "a1b2c3d4e5f6"

    monkeypatch.setenv("SENTRYSEARCH_SOURCE_REVISION", "  0123456789ABCDEF  ")
    override_payload = asyncio.run(fetch_root())
    assert override_payload["version"] == "0123456789abcdef"
    assert override_payload["source_revision"] == "0123456789abcdef"
    assert override_payload["version"] != "1.0.0"


def test_new_trace_and_project_trace_stamp_schema_versions_and_revision(
    monkeypatch: pytest.MonkeyPatch,
):
    _clear_source_revision_env(monkeypatch)
    monkeypatch.setenv("SENTRYSEARCH_SOURCE_REVISION", "CAFEBABE1234")

    started_at = datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc)
    trace = new_trace("trace-version-check", "Cobalt Strike", started_at)
    assert trace["schema_version"] == TRACE_SCHEMA_VERSION
    assert type(trace["schema_version"]) is int
    assert trace["source_revision"] == "cafebabe1234"
    assert trace["claim_attribution_schema_version"] == CLAIM_ATTRIBUTION_SCHEMA_VERSION_INT
    assert type(trace["claim_attribution_schema_version"]) is int
    assert (
        trace["evidence_admissibility_schema_version"] == EVIDENCE_ADMISSIBILITY_SCHEMA_VERSION_INT
    )
    assert type(trace["evidence_admissibility_schema_version"]) is int
    assert "pipeline_version" not in trace
    assert "knowledge_base_version" not in trace

    run = GenerationRun(tool_name="Cobalt Strike", model="google/gemini-2.5-flash")
    run.complete(profile=True)
    projected = project_trace(run)
    assert projected["schema_version"] == 1
    assert projected["source_revision"] == "cafebabe1234"
    assert projected["claim_attribution_schema_version"] == 5
    assert projected["evidence_admissibility_schema_version"] == 1
    assert "pipeline_version" not in projected
    assert "knowledge_base_version" not in projected
