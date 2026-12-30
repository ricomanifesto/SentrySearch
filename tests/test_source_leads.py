"""Unit and HTTP contract tests for claims-free source-leads export and remediation."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient

from src.api import main as api_main
from src.auth import supabase_auth
from src.auth.supabase_auth import AuthenticatedUser, verify_jwt_token
from src.core.evidence_admissibility import _classify_indicator
from src.core.source_leads import (
    EPISTEMIC_NOTICE,
    FALLBACK_REMEDIATION_HINT,
    SCHEMA_NAME,
    SCHEMA_VERSION,
    build_failed_check_remediations,
    build_source_leads_package,
    extract_claims_free_sources,
    get_remediation_hint,
    render_source_leads_markdown,
)
from src.core.source_urls import markdown_link_urls
from src.domain.reports import (
    AnalystDisposition,
    ClaimAttributionStatus,
    ClassificationStatus,
    EvaluationStatus,
    EvidenceAdmissibilityStatus,
    ReportStatus,
)


def _sample_failed_gate_report(
    *,
    report_id: str = "rep-failed-gate-1",
    user_id: str = "analyst-1",
    status: str = ReportStatus.COMPLETED.value,
    markdown_content: str = "# Unverified Report\n\nUNVERIFIED_NARRATIVE_MARKER 198.51.100.87",
    extra_threat_data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    threat_data: dict[str, Any] = {
        "toolOverview": {"description": "UNVERIFIED_OVERVIEW_PROSE"},
        "detectionAndMitigation": {
            "iocs": {"ips": ["198.51.100.87"], "domains": ["evil-unverified.example"]},
            "behavioralIndicators": ["UNVERIFIED_BEHAVIORAL_CLAIM"],
        },
        "evidenceAdmissibility": {
            "schemaVersion": "1",
            "status": "blocked",
            "sourceObservations": [
                {
                    "sourceId": "S1",
                    "title": "Training scenario",
                    "url": "https://malwareandmonsters.com/scenario-cards/demo",
                    "domain": "malwareandmonsters.com",
                    "purpose": "excluded_non_operational",
                    "disposition": "excluded",
                    "reason": "Training material is not operational evidence.",
                    "ruleId": "source.training-scenario",
                }
            ],
            "indicatorObservations": [
                {
                    "claimField": "ips",
                    "claimIndex": 0,
                    "value": "198.51.100.87",
                    "disposition": "rejected",
                    "reason": "Documentation-only address space cannot be promoted.",
                    "ruleId": "indicator.ip-documentation",
                }
            ],
            "blockingFindings": ["ips[0] was rejected as TEST-NET-2 documentation space."],
            "summary": {"rejectedIndicators": 1, "excludedSources": 1},
        },
    }
    if extra_threat_data:
        threat_data.update(extra_threat_data)

    return {
        "id": report_id,
        "user_id": user_id,
        "tool_name": "Example RCE Target",
        "category": "vulnerability",
        "threat_type": "remote_code_execution",
        "classification_status": ClassificationStatus.RECORDED.value,
        "claim_attribution_status": ClaimAttributionStatus.ATTRIBUTED.value,
        "claim_attribution_version": "5",
        "evidence_admissibility_status": EvidenceAdmissibilityStatus.BLOCKED.value,
        "evidence_admissibility_version": "1",
        "quality_score": None,
        "created_at": datetime(2026, 8, 20, 14, 30, 0, tzinfo=timezone.utc),
        "processing_time_ms": 1200,
        "status": status,
        "generation_stage": status,
        "evaluation_status": EvaluationStatus.COMPLETED.value,
        "evaluation_attempts": 1,
        "analyst_disposition": AnalystDisposition.UNREVIEWED.value,
        "markdown_content": markdown_content,
        "threat_data": threat_data,
        "web_sources": [
            {
                "source_id": "S1",
                "title": "Vendor Advisory: CVE-2026-0001\n  Extra Spaces",
                "url": "HTTPS://Vendor.Example.Org/advisories/cve-2026-0001#details",
                "domain": "",
                "access_date": "2026-08-20",
                "relevance_score": "0.95",
                "content_type": "Advisory",
                "key_findings": "SECRET_KEY_FINDING_MUST_NOT_LEAK",
                "snippet": "SECRET_SNIPPET_MUST_NOT_LEAK",
                "quote": "SECRET_QUOTE_MUST_NOT_LEAK",
                "claims": ["SECRET_CLAIM_MUST_NOT_LEAK"],
                "summary": "SECRET_SUMMARY_MUST_NOT_LEAK",
                "evidence_purpose": "operational",
            },
            {
                "source_id": "S2",
                "title": "Duplicate with different fragment",
                "url": "https://vendor.example.org/advisories/cve-2026-0001#other-anchor",
                "domain": "vendor.example.org",
                "access_date": "2026-08-20",
                "relevance_score": "0.90",
                "content_type": "Advisory",
                "key_findings": "DUPLICATE_SHOULD_BE_DROPPED",
            },
            {
                "source_id": "S3",
                "title": "   ",
                "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                "domain": "www.cisa.gov",
                "access_date": "2026-08-20",
                "relevance_score": "0.92",
                "content_type": "Catalog",
                "key_findings": "ANOTHER_SECRET_FINDING",
                "evidence_role": "direct_evidence",
            },
            {
                "source_id": "S4",
                "title": "Unsafe javascript URI",
                "url": "javascript:alert(1)",
                "domain": "evil",
                "access_date": "2026-08-20",
                "relevance_score": "0.1",
                "content_type": "Invalid",
                "key_findings": "MUST_BE_REJECTED",
            },
        ],
        "quality_assessment": {
            "evaluation_schema_version": 2,
            "verdict": "fail",
            "overall_score": None,
            "checks_passed": 20,
            "checks_total": 28,
            "blocking_failures": 2,
            "advisory_failures": 1,
            "section_validations": {
                "detectionAndMitigation": {
                    "section": "detectionAndMitigation",
                    "was_evaluated": True,
                    "verdict": "fail",
                    "checks": [
                        {
                            "check_id": "ioc_validity",
                            "label": "Well-formed and admissible IOCs",
                            "severity": "blocking",
                            "source": "deterministic",
                            "passed": False,
                            "finding": "UNVERIFIED_JUDGE_PROSE_MUST_NOT_ECHO",
                        },
                        {
                            "check_id": "unrecognized_custom_check_xyz",
                            "label": "Custom Check",
                            "severity": "advisory",
                            "source": "judge",
                            "passed": False,
                            "finding": "ANOTHER_RAW_FINDING_MUST_NOT_ECHO",
                        },
                    ],
                },
            },
            "consistency": {
                "was_evaluated": True,
                "passed": False,
                "timeline_consistent": False,
                "technical_claims_consistent": True,
                "terminology_consistent": True,
                "evidence_boundaries_respected": False,
                "inconsistencies": ["RAW_INCONSISTENCY_PROSE_MUST_NOT_ECHO"],
            },
            "summary": {
                "total_sections": 7,
                "evaluated_sections": 7,
                "passed_sections": 6,
                "enhance_sections": 0,
                "failed_sections": 1,
                "unavailable_sections": 0,
                "checks_passed": 20,
                "checks_total": 28,
                "blocking_failures": 2,
                "advisory_failures": 1,
            },
        },
    }


def test_extract_claims_free_sources_deduplicates_strips_fragments_and_drops_claims():
    report = _sample_failed_gate_report()
    sources = extract_claims_free_sources(report)

    assert len(sources) == 2
    assert sources[0].url == "https://vendor.example.org/advisories/cve-2026-0001"
    assert sources[0].domain == "vendor.example.org"
    assert sources[0].title == "Vendor Advisory: CVE-2026-0001 Extra Spaces"
    assert sources[0].access_date == "2026-08-20"
    assert sources[0].evidence_role == "operational"

    assert sources[1].url == "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
    assert sources[1].domain == "www.cisa.gov"
    assert sources[1].title == "www.cisa.gov"
    assert sources[1].evidence_role == "direct_evidence"

    serialized = str([entry.to_dict() for entry in sources])
    for forbidden in (
        "SECRET_KEY_FINDING",
        "SECRET_SNIPPET",
        "SECRET_QUOTE",
        "SECRET_CLAIM",
        "SECRET_SUMMARY",
        "javascript:",
    ):
        assert forbidden not in serialized


def test_extract_claims_free_sources_reads_threat_data_fallbacks():
    report = {
        "threat_data": {
            "webSources": [
                {
                    "url": "https://advisories.example.org/item#top",
                    "title": "Fallback Advisory",
                    "accessDate": "2026-08-19",
                    "keyFindings": "DROP_THIS_FINDING",
                }
            ]
        }
    }
    sources = extract_claims_free_sources(report)
    assert len(sources) == 1
    assert sources[0].url == "https://advisories.example.org/item"
    assert sources[0].domain == "advisories.example.org"
    assert sources[0].access_date == "2026-08-19"
    assert "DROP_THIS_FINDING" not in str(sources[0].to_dict())


def test_failed_check_remediations_are_deterministic_and_never_echo_raw_prose():
    report = _sample_failed_gate_report()
    remediations = build_failed_check_remediations(
        report,
        evaluation_status="completed",
        evaluation_verdict="fail",
    )

    check_ids = [item.check_id for item in remediations]
    assert "ioc_validity" in check_ids
    assert "consistency.timeline" in check_ids
    assert "consistency.evidence_boundaries" in check_ids
    assert "source.training-scenario" in check_ids
    assert "indicator.ip-documentation" in check_ids
    assert "unrecognized_custom_check_xyz" in check_ids

    # Blocking checks precede advisory checks.
    severities = [item.severity for item in remediations]
    assert severities.index("advisory") > max(
        idx for idx, sev in enumerate(severities) if sev == "blocking"
    )

    unknown_item = next(
        item for item in remediations if item.check_id == "unrecognized_custom_check_xyz"
    )
    assert unknown_item.remediation_hint == FALLBACK_REMEDIATION_HINT
    assert get_remediation_hint("totally_unknown_identifier") == FALLBACK_REMEDIATION_HINT

    serialized = str([item.to_dict() for item in remediations])
    for forbidden in (
        "UNVERIFIED_JUDGE_PROSE_MUST_NOT_ECHO",
        "ANOTHER_RAW_FINDING_MUST_NOT_ECHO",
        "RAW_INCONSISTENCY_PROSE_MUST_NOT_ECHO",
        "198.51.100.87",
    ):
        assert forbidden not in serialized


def test_build_and_render_source_leads_markdown_omits_claims_and_narrative():
    report = _sample_failed_gate_report()
    package = build_source_leads_package(
        report,
        evaluation_status="completed",
        evaluation_verdict="fail",
        review_status="needs_attention",
        eligible_for_handoff=False,
    )

    assert package.schema == SCHEMA_NAME
    assert package.schema_version == SCHEMA_VERSION
    assert package.epistemic_notice == EPISTEMIC_NOTICE
    assert package.eligible_for_handoff is False

    markdown = render_source_leads_markdown(package)
    assert "# Source Leads: Example RCE Target" in markdown
    assert EPISTEMIC_NOTICE in markdown
    assert "https://vendor.example.org/advisories/cve-2026-0001" in markdown
    assert "## Gate Remediation Guidance" in markdown
    assert "## Canonical Discovery Sources" in markdown

    for forbidden in (
        "SECRET_KEY_FINDING_MUST_NOT_LEAK",
        "UNVERIFIED_NARRATIVE_MARKER",
        "UNVERIFIED_BEHAVIORAL_CLAIM",
        "UNVERIFIED_OVERVIEW_PROSE",
        "198.51.100.87",
        "evil-unverified.example",
    ):
        assert forbidden not in markdown


def test_source_leads_links_open_the_exact_source_url():
    urls = ["https://vendor.com/wiki/Loader_(malware)", "https://vendor.com/a>b)c"]
    package = build_source_leads_package(
        {"web_sources": [{"url": url, "title": "Advisory"} for url in urls]},
        evaluation_status="completed",
        evaluation_verdict="pass",
        review_status="ready",
        eligible_for_handoff=True,
    )

    markdown = render_source_leads_markdown(package)

    assert [url for line in markdown.splitlines() for url in markdown_link_urls(line)] == urls


def _run_request(
    method: str,
    path: str,
    *,
    user: AuthenticatedUser | None = None,
    json_body: dict[str, Any] | None = None,
):
    async def _call():
        if user is not None:
            api_main.app.dependency_overrides[verify_jwt_token] = lambda: user
        else:
            api_main.app.dependency_overrides.pop(verify_jwt_token, None)
        try:
            async with AsyncClient(
                transport=ASGITransport(app=api_main.app), base_url="http://test"
            ) as client:
                return await client.request(method, path, json=json_body)
        finally:
            api_main.app.dependency_overrides.pop(verify_jwt_token, None)

    return asyncio.run(_call())


def test_source_leads_endpoint_serves_failed_gate_report_without_weakening_handoff(monkeypatch):
    owner = AuthenticatedUser(user_id="analyst-1", email="analyst@example.org", metadata={})
    report = _sample_failed_gate_report(report_id="rep-failed-1", user_id="analyst-1")

    monkeypatch.setattr(
        api_main.report_service,
        "get_report",
        lambda rid, include_content=False, owner_user_id=None: (
            report if rid == "rep-failed-1" else None
        ),
    )

    response = _run_request("GET", "/api/reports/rep-failed-1/source-leads", user=owner)
    assert response.status_code == 200
    payload = response.json()

    assert payload["schema"] == SCHEMA_NAME
    assert payload["schema_version"] == SCHEMA_VERSION
    assert payload["report_id"] == "rep-failed-1"
    assert payload["target"] == "Example RCE Target"
    assert payload["evaluation_verdict"] == "fail"
    assert payload["eligible_for_handoff"] is False
    assert payload["epistemic_notice"] == EPISTEMIC_NOTICE
    assert len(payload["sources"]) == 2
    assert payload["sources"][0]["url"] == "https://vendor.example.org/advisories/cve-2026-0001"
    assert len(payload["failed_checks"]) >= 3

    serialized = str(payload)
    for forbidden in (
        "SECRET_KEY_FINDING_MUST_NOT_LEAK",
        "UNVERIFIED_NARRATIVE_MARKER",
        "UNVERIFIED_BEHAVIORAL_CLAIM",
        "UNVERIFIED_JUDGE_PROSE_MUST_NOT_ECHO",
        "198.51.100.87",
    ):
        assert forbidden not in serialized

    # Confirm the full report detail still blocks operational handoff.
    detail_response = _run_request("GET", "/api/reports/rep-failed-1", user=owner)
    assert detail_response.status_code == 200
    assert detail_response.json()["eligible_for_handoff"] is False


@pytest.mark.parametrize("status", ["failed", "pending"])
def test_source_leads_retains_evidence_issues_without_prior_evaluator_checks(monkeypatch, status):
    owner = AuthenticatedUser(user_id="analyst-1", email="analyst@example.org", metadata={})
    report = _sample_failed_gate_report()
    report["evaluation_status"] = status
    report["evaluation_error_code"] = "evaluator_budget_exhausted" if status == "failed" else None
    monkeypatch.setattr(api_main.report_service, "get_report", lambda *args, **kwargs: report)

    url = f"/api/reports/{report['id']}"
    response = _run_request("GET", f"{url}/source-leads", user=owner)
    assert response.status_code == 200
    leads = response.json()
    assert leads["evaluation_status"] == status
    assert leads["evaluation_verdict"] == "unrecorded"
    assert not leads["eligible_for_handoff"]
    assert len(leads["sources"]) == 2
    assert {item["check_id"] for item in leads["failed_checks"]} == {
        "source.training-scenario",
        "indicator.ip-documentation",
        f"evaluation.{status}",
    }
    detail = _run_request("GET", url, user=owner).json()
    assert detail["quality_assessment"] is None
    assert detail["evaluation_verdict"] == leads["evaluation_verdict"]
    assert report["quality_assessment"]["verdict"] == "fail"


def test_source_leads_endpoint_enforces_auth_ownership_status_and_content_policy(monkeypatch):
    owner = AuthenticatedUser(user_id="analyst-1", email="analyst1@example.org", metadata={})
    other_user = AuthenticatedUser(user_id="analyst-2", email="analyst2@example.org", metadata={})

    completed_report = _sample_failed_gate_report(report_id="rep-owned", user_id="analyst-1")
    generating_report = _sample_failed_gate_report(
        report_id="rep-generating",
        user_id="analyst-1",
        status=ReportStatus.GENERATING.value,
    )
    failed_report = _sample_failed_gate_report(
        report_id="rep-failed-gen",
        user_id="analyst-1",
        status=ReportStatus.FAILED.value,
    )
    excluded_report = _sample_failed_gate_report(
        report_id="rep-excluded",
        user_id="analyst-1",
        markdown_content="# Report\n\nRegister for our [Virtual Event] now!",
    )

    records = {
        "rep-owned": completed_report,
        "rep-generating": generating_report,
        "rep-failed-gen": failed_report,
        "rep-excluded": excluded_report,
    }
    monkeypatch.setattr(
        api_main.report_service,
        "get_report",
        lambda rid, include_content=False, owner_user_id=None: records.get(rid),
    )

    monkeypatch.setattr(
        supabase_auth,
        "supabase",
        SimpleNamespace(auth=SimpleNamespace(get_user=lambda _token: None)),
    )

    # Unauthenticated request rejected.
    unauth = _run_request("GET", "/api/reports/rep-owned/source-leads", user=None)
    assert unauth.status_code in {401, 403}

    # Another user cannot read owner's report.
    cross_owner = _run_request("GET", "/api/reports/rep-owned/source-leads", user=other_user)
    assert cross_owner.status_code == 404
    assert cross_owner.json()["detail"] == "Report not found"

    # Generating and failed reports return 409.
    gen_resp = _run_request("GET", "/api/reports/rep-generating/source-leads", user=owner)
    assert gen_resp.status_code == 409
    assert gen_resp.json()["detail"] == "Source leads are only available for completed reports"

    fail_resp = _run_request("GET", "/api/reports/rep-failed-gen/source-leads", user=owner)
    assert fail_resp.status_code == 409
    assert fail_resp.json()["detail"] == "Source leads are only available for completed reports"

    # Content-policy-excluded report returns 404.
    policy_resp = _run_request("GET", "/api/reports/rep-excluded/source-leads", user=owner)
    assert policy_resp.status_code == 404
    assert policy_resp.json()["detail"] == "Report unavailable under content policy"


@pytest.mark.parametrize(
    ("value", "advice"),
    [
        ("10.0.0.1", "private network addresses"),
        ("192.0.2.1", "documentation-only IP ranges"),
        ("127.0.0.1", "special-use network addresses"),
    ],
)
def test_an_address_gets_its_own_advice_alone_or_as_a_url_host(value, advice):
    for kind, indicator in (("ips", value), ("urls", f"http://{value}/x")):
        rule_id = _classify_indicator(kind, indicator)[2]
        assert advice in get_remediation_hint(rule_id), rule_id
