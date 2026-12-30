"""The detail response projects the same evidence from rows as from the record."""

from copy import deepcopy

import pytest

from src.api import main as api_main
from src.api.report_projection import (
    get_claim_attributions,
    get_validated_evidence_admissibility,
)
from src.storage.profile_rows import profile_rows
from src.storage.report_service import ReportStorageService
from tests.conftest import build_threat_profile_data

ASSESSMENT = {
    "schemaVersion": "1",
    "status": "passed",
    "sourceObservations": [
        {
            "sourceId": "S1",
            "title": "Example report",
            "url": "https://research.vendor-security.com/report",
            "domain": "research.vendor-security.com",
            "purpose": "operational",
            "disposition": "admitted",
            "reason": "Captured source content passed deterministic checks.",
            "ruleId": "source.captured-operational-content",
            "snapshotStatus": "captured",
            "snapshotSha256": "a" * 64,
            "snapshotCapturedAt": "2026-08-15T12:00:00+00:00",
            "pageAge": "2026-08-14",
        },
        {
            "sourceId": "S2",
            "title": "Tabletop scenario",
            "url": "https://training.example.org/tabletop/",
            "domain": "training.example.org",
            "purpose": "excluded_non_operational",
            "disposition": "excluded",
            "reason": "Training material is not operational evidence.",
            "ruleId": "source.training-scenario",
            "snapshotStatus": "unavailable",
        },
    ],
    "indicatorObservations": [
        {
            "claimField": "filenames",
            "claimIndex": 0,
            "value": "example.exe",
            "disposition": "admitted",
            "reason": "Indicator type has no deterministic reserved-value rule.",
            "ruleId": "indicator.source-coverage-only",
        }
    ],
    "blockingFindings": [],
    "summary": {"operationalSources": 1, "excludedSources": 1, "safetyFindings": 0},
}


def _report_with_rows() -> dict:
    profile = build_threat_profile_data("https://research.vendor-security.com/report")
    profile["evidenceAdmissibility"] = deepcopy(ASSESSMENT)
    rows = profile_rows(profile, profile["webSearchSources"]["primarySources"], ASSESSMENT)
    report = {
        "id": "report",
        "tool_name": "Example",
        "created_at": "2026-08-15T12:00:00+00:00",
        "threat_data": profile,
        "web_sources": profile["webSearchSources"]["primarySources"],
        "evidence_admissibility": deepcopy(ASSESSMENT),
        "claim_attribution_status": "attributed",
        "claim_attribution_version": "5",
    }
    rows_view = {
        "sources": list(rows.sources),
        "claims": list(rows.claims),
        "claim_support": list(rows.claim_support),
        "indicator_observations": list(rows.indicator_observations),
        "source_observations": list(rows.source_observations),
        "findings": list(rows.findings),
    }
    return {**report, "_rows": rows_view}


def _detail(report: dict, monkeypatch):
    """Call the report detail endpoint for one stored report."""

    import asyncio

    from src.auth import supabase_auth

    stored = {**report, "user_id": "analyst-user", "created_at": "2026-08-15T12:00:00+00:00"}
    monkeypatch.setattr(api_main.report_service, "get_report", lambda *args, **kwargs: stored)
    user = supabase_auth.AuthenticatedUser(
        user_id="analyst-user", email="analyst@example.com", metadata={"role": "analyst"}
    )
    return asyncio.run(api_main.get_report("report", False, user))


def test_report_detail_reads_evidence_from_the_validated_record(monkeypatch):
    report = _report_with_rows()

    detail = _detail(report, monkeypatch)

    assert detail.web_sources == api_main.get_report_sources(report)
    assert detail.claim_attributions == get_claim_attributions(report)
    assert len(detail.claim_attributions) == 10
    assert detail.evidence_admissibility == get_validated_evidence_admissibility(report)


def test_report_detail_keeps_a_source_without_an_id(monkeypatch):
    report = _report_with_rows()
    sources = report["threat_data"]["webSearchSources"]["primarySources"]
    unkeyed = {key: value for key, value in deepcopy(sources[0]).items() if key != "sourceId"}
    unkeyed["url"] = "https://second.vendor-security.com/analysis"
    sources.append(unkeyed)
    report["web_sources"] = sources

    detail = _detail(report, monkeypatch)

    assert [source.source_id for source in detail.web_sources] == ["S1", None]


@pytest.mark.parametrize("schema_version", ["2", "4"])
def test_report_detail_keeps_retained_source_links_without_excerpts(schema_version, monkeypatch):
    report = _report_with_rows()
    attribution = report["threat_data"]["claimAttribution"]
    attribution["schemaVersion"] = schema_version
    for record in attribution["claims"]:
        record.pop("supportingEvidence", None)
        if schema_version == "2":
            record.pop("claimField", None)
            record.pop("claimIndex", None)
    report["claim_attribution_version"] = schema_version

    detail = _detail(report, monkeypatch)

    assert detail.claim_attributions == get_claim_attributions(report)
    assert any(entry.source_ids == ["S1"] for entry in detail.claim_attributions)


def test_report_detail_accepts_empty_required_observation_text(monkeypatch):
    report = _report_with_rows()
    observation = report["evidence_admissibility"]["sourceObservations"][1]
    observation.update({"title": "", "domain": ""})
    report["threat_data"]["evidenceAdmissibility"] = deepcopy(report["evidence_admissibility"])

    detail = _detail(report, monkeypatch)

    assert detail.evidence_admissibility is not None
    assert detail.evidence_admissibility == get_validated_evidence_admissibility(report)


def test_stored_reader_state_is_read_instead_of_recomputed():
    report = {
        "id": "report",
        "tool_name": "Example",
        "created_at": "2026-08-15T12:00:00+00:00",
        "status": "completed",
        "reader_state_version": 1,
        # Deliberately unlike what the inputs would derive: the stored value wins.
        "review_status": "needs_attention",
        "eligible_for_judgment": True,
        "eligible_for_acceptance": True,
        "eligible_for_handoff": True,
    }

    fields = api_main.report_response_fields(report)

    assert fields["review_status"] == "needs_attention"
    assert fields["eligible_for_handoff"] is True


def test_collection_policy_withholds_markdown_without_an_allowed_decision():
    allowed = {"_markdown_s3_key": "a.md", "_markdown_policy_status": "allowed"}

    assert api_main.markdown_policy_allows({}) is True
    assert api_main.markdown_policy_allows(allowed) is True
    for status in ("excluded", "unknown", None):
        assert api_main.markdown_policy_allows({**allowed, "_markdown_policy_status": status}) is (
            False
        )


def test_tags_mirror_search_tags_without_duplicates():
    from src.storage.models import Report

    report = Report(id="r", tool_name="t")

    ReportStorageService._write_tags(
        report, ["Cobalt Strike", " ", "cobalt strike", "Cobalt Strike"]
    )

    assert [tag.tag for tag in report.tags] == ["Cobalt Strike", "cobalt strike"]


def test_tags_are_stored_only_as_exact_search_tag_values():
    """An advertised tag must match its report through the search-tag filter."""

    from src.storage.models import Report

    report = Report(id="r", tool_name="t")
    long_tag = "x" * 101

    ReportStorageService._write_tags(report, ["  padded tool ", long_tag, "ok", 7])

    assert [tag.tag for tag in report.tags] == ["  padded tool ", "ok"]


def test_markdown_renderer_places_each_claim_citation_beside_its_claim():
    from src.core.markdown_generator import generate_markdown

    markdown = generate_markdown(build_threat_profile_data())

    assert "- Remote access [S1](#source-S1)" in markdown
    assert "- `example.exe` [S1](#source-S1)" in markdown
    assert "- Application control **General practice**" in markdown
    assert markdown.count("](#source-S1)") == 8


def test_markdown_renderer_never_cites_an_inconsistent_or_legacy_ledger():
    from src.core.markdown_generator import generate_markdown

    legacy = build_threat_profile_data()
    legacy.pop("claimAttribution")
    tampered = build_threat_profile_data()
    tampered["claimAttribution"]["claims"][0]["claim"] = "Different text"

    for profile in (legacy, tampered):
        markdown = generate_markdown(profile)
        assert "#source-" not in markdown
        assert "General practice" not in markdown


@pytest.mark.parametrize(
    "methodology,first_finding",
    [
        ("threat_profile", "Technical Details"),
        ("dfir", "Forensic Artifacts"),
        ("actor_dossier", "Threat Intelligence"),
        ("detection_coverage", "Detection and Mitigation"),
        ("technology_risk", "Mitigation and Response"),
    ],
)
def test_generated_report_starts_with_overview_then_priority_findings(methodology, first_finding):
    from src.core.markdown_generator import generate_markdown
    from src.core.source_ledger import assert_markdown_source_ledger_consistent

    profile = build_threat_profile_data()
    profile["researchPlan"] = {"methodology": methodology, "depth": "brief"}
    profile["evidenceAdmissibility"] = ASSESSMENT
    profile["_quality_assessment"] = {"evaluation_schema_version": 2, "verdict": "fail"}
    markdown = generate_markdown(profile)
    header, *sections = markdown.split("\n## ")
    assert "**Operational Evidence Safety**" in header
    assert "**Quality Gate**: FAIL" in header
    assert [section.splitlines()[0] for section in sections[:2]] == ["Tool Overview", first_finding]
    findings, supporting = markdown.split("## Profile Metadata")
    assert "Confirm indicators in local telemetry" in findings
    assert "- Remote access [S1](#source-S1)" in findings
    assert "https://" not in findings
    for marker in (
        "**Evidence Contract**",
        "brief depth",
        "### Primary Sources",
        "**Data Freshness**",
        "## References and Intelligence Sharing",
        "### Community Resources",
        "## Quality Assessment Report",
    ):
        assert marker in supporting
    assert supporting.index("**CVE References**") < supporting.index("### Sources\n")
    assert_markdown_source_ledger_consistent(
        markdown, profile["webSearchSources"]["primarySources"]
    )


@pytest.mark.parametrize("status", ["completed", "pending", "failed"])
def test_saved_profile_displays_findings_first_without_rewriting_evidence(monkeypatch, status):
    import asyncio

    from src.auth.supabase_auth import AuthenticatedUser

    title = "# Threat Intelligence Profile: Sample\n\n**Operational Evidence Safety**: Blocked\n"
    contract = "**Evidence Contract**: Schema 1\n"
    score = "**Quality Score**: 4.0/5.0 (Good)\n\n"
    metadata = "## Profile Metadata\n\n| Field | Value |\n|-------|-------|\n| Name | Sample |\n\n"
    research = (
        "## Evidence Coverage and Gaps\n\n- Limited coverage\n\n"
        "## Web Search Sources & Research Methodology\n\n**Data Freshness**: Recent\n\n"
    )
    findings = (
        "## Tool Overview\n\n**Description**: Summary [S1](#source-S1)\n\n"
        "## Forensic Artifacts\n\n~~~text\n## Tool Overview\n~~~\n\n"
        "> ## Profile Metadata\n\n    ## Technical Details\n\n"
    )
    references = "## References and Intelligence Sharing\n\n### Sources\n\n- Original link\n\n"
    operations = "## Operational Guidance\n\n### Validation Criteria\n\n- Check evidence\n\n"
    quality = "## Quality Assessment Report\n\n### Summary\n\n- Prior evaluation\n\n"
    appendix = "## Comprehensive Web Search Sources Analysis\n\nRetained evidence."
    original = (
        f"{title}{contract}\n{score}---\n\n{metadata}{research}{findings}"
        f"{references}{operations}{quality}{appendix}"
    ).replace("\n", "\r\n")
    row = {
        "id": "saved",
        "tool_name": "Sample",
        "user_id": "owner",
        "created_at": "2026-08-15T12:00:00+00:00",
        "markdown_content": original,
        "evaluation_status": status,
        "quality_score": 4.0,
        "quality_assessment": {"overall_score": 4.0},
    }
    monkeypatch.setattr(api_main.report_service, "get_report", lambda *args, **kwargs: row)
    monkeypatch.setattr(api_main.report_service, "get_reports_batch", lambda *args, **kwargs: [row])
    user = AuthenticatedUser(user_id="owner", email="owner@example.com", metadata={})
    single = asyncio.run(api_main.get_report("saved", True, user))
    batch = api_main.ReportBatchRequest(report_ids=["saved"], include_content=True)
    [bulk] = asyncio.run(api_main.get_reports_batch(batch, user)).reports
    if status != "completed":
        quality = score = ""
    expected = (
        f"{title}\n{score}---\n\n{findings}{operations}{metadata}"
        f"{contract}\n{research}{references}{quality}{appendix}"
    ).replace("\n", "\r\n")
    assert single.markdown_content == bulk.markdown_content == expected
    assert row["markdown_content"] == original
    assert asyncio.run(api_main.get_report("saved", False, user)).markdown_content is None


@pytest.mark.parametrize(
    "body",
    [
        "~~~\n## Tool Overview\n~~~",
        "> ## Tool Overview",
        "    ## Tool Overview",
        "- ## Tool Overview",
        "## Tool Overview\n\n## Analyst notes",
        "## Tool Overview\n\n## Tool Overview",
        "## Tool Overview\n\n# Other profile",
        "## Tool Overview\n\n```text\nunfinished example",
        "## References and Intelligence Sharing\n\n## Tool Overview",
        "## Tool Overview\n\n## Quality Assessment Report\n\n## References and Intelligence Sharing",
    ],
)
def test_ambiguous_saved_sections_are_left_in_place(body):
    from src.api.report_projection import build_report_detail, get_report_sources

    markdown = "# Threat Intelligence Profile: Example\n\n---\n\n## Profile Metadata\n\n" + body
    row = {
        "id": "saved",
        "tool_name": "Example",
        "created_at": "2026-08-15T12:00:00+00:00",
        "markdown_content": markdown,
    }
    detail = build_report_detail(
        row, source_parser=get_report_sources, public_content={}, include_content=True
    )
    assert detail.markdown_content == markdown


@pytest.mark.parametrize("ending", ["", "\n", "\r\n"])
def test_sparse_saved_profile_keeps_last_finding_separate_from_metadata(ending):
    from src.core.markdown_generator import findings_first_markdown

    header = "# Threat Intelligence Profile: Sample\n\n---\n\n"
    metadata = "## Profile Metadata\n\nOriginal metadata.\n\n"
    overview = "## Tool Overview\n\nNo other findings."
    projected = findings_first_markdown(header + metadata + overview + ending)
    assert projected.startswith(header + overview + (ending or "\n"))
    assert projected.endswith(metadata)
    assert findings_first_markdown(projected) == projected
