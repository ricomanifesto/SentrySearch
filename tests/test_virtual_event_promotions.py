from src.domain.report_access import ReportAccessScope
from copy import deepcopy
from hashlib import sha256
import asyncio
from datetime import datetime, timezone
import json
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import MagicMock, Mock

import pytest
from pydantic import ValidationError
from fastapi import BackgroundTasks, HTTPException

from src.api import main as api_main
from src.auth.supabase_auth import AuthenticatedUser
from src.api.main import get_validated_evidence_admissibility, reader_safe_threat_data
from src.core.evidence_admissibility import assess_profile_evidence, classify_research_sources
from src.core.generation_failures import EvidenceAdmissibilityError, EvidenceUnavailableError
from src.core.markdown_generator import generate_markdown
from src.core.threat_profile_generator import ThreatProfileGenerator
from src.core.threat_profile_schema import attest_profile_sources
from src.core.source_ledger import canonicalize_profile_sources
from src.storage.models import ReportArtifact, Report, ReportDispositionEvent
from src.storage.report_service import ReportStorageService
from tests.test_evidence_admissibility import OPERATIONAL_SOURCE as EVIDENCE_SOURCE

OPERATIONAL_SOURCE = cast(dict[str, Any], EVIDENCE_SOURCE)

MARKERS = [
    "[Virtual Event]",
    "[ vIrTuAl \n\t EvEnT ]",
    "&#91;Virtual&nbsp;Event&#93;",
    "&lbrack;Virtual&NewLine;Event&rbrack;",
    r"\[Virtual Event\]",
    r"\&#91;Virtual&#160;Event\&#93;",
    "[<strong>Virtual</strong> <em>Event</em>]",
]


@pytest.mark.parametrize("marker", ["[Virtual Event]", r"\&#91;Virtual&#160;Event\&#93;"])
@pytest.mark.parametrize("field", ["title", "snippet", "snapshot"])
def test_tagged_source_is_excluded_as_a_whole(marker, field):
    source = deepcopy(OPERATIONAL_SOURCE)
    promotion = f"{marker} Join our threat detection briefing"
    if field == "snapshot":
        source["contentSnapshot"]["text"] += f" {promotion}"
    else:
        source[field] = promotion

    [classified] = classify_research_sources([source])

    assert classified["evidencePurpose"] == "excluded_non_operational"
    assert classified["evidenceDisposition"] == "excluded"
    assert classified["evidenceRuleId"] == "source.virtual-event-promotion"
    assert classified["title"] == source["title"]
    assert classified["contentSnapshot"] == source["contentSnapshot"]


@pytest.mark.parametrize(
    "text",
    [
        "Security events reveal malware activity.",
        "A virtual event discussed threat detection.",
        "[Event] Incident response and threat analysis",
        "[Virtual Events] Threat detection notes",
    ],
)
def test_generic_security_event_articles_remain_operational(text):
    source = deepcopy(OPERATIONAL_SOURCE)
    source["title"] = text
    assert classify_research_sources([source])[0]["evidencePurpose"] == "operational"


@pytest.mark.parametrize("surface", ["narrative", "primary", "reference"])
@pytest.mark.parametrize("marker", ["[Virtual Event]", r"\&#91;Virtual&#160;Event\&#93;"])
def test_profile_gate_blocks_tagged_reader_content(threat_profile_data, surface, marker):
    if surface == "narrative":
        threat_profile_data["toolOverview"]["description"] = f"{marker} Join the briefing"
    elif surface == "primary":
        threat_profile_data["webSearchSources"]["primarySources"][0]["title"] = marker
    else:
        threat_profile_data["referencesAndIntelligenceSharing"]["sources"][0]["title"] = marker

    with pytest.raises(EvidenceAdmissibilityError) as error:
        assess_profile_evidence(threat_profile_data, [OPERATIONAL_SOURCE])
    assert error.value.assessment["status"] == "blocked"
    assert any("virtual-event promotion" in finding for finding in error.value.findings)


class SynthesisReached(Exception):
    pass


@pytest.mark.parametrize("tag_location", ["title", "snapshot", "dossier"])
def test_synthesis_never_receives_promotion_or_its_untagged_prose(monkeypatch, tag_location):
    generator = ThreatProfileGenerator.__new__(ThreatProfileGenerator)
    generator.enable_metrics = generator.enable_tracing = False
    safe = deepcopy(OPERATIONAL_SOURCE)
    promotion = deepcopy(OPERATIONAL_SOURCE)
    promotion.update(sourceId="S2", url="https://research.vendor-security.com/briefing")
    promotion["title"] = "Threat detection briefing"
    if tag_location == "title":
        promotion["title"] += " [Virtual Event]"
    if tag_location == "snapshot":
        promotion["contentSnapshot"]["text"] += " [Virtual Event] Register now"
    dossier = "Exclusive giveaway: register now to win a ticket."
    if tag_location == "dossier":
        dossier += r" \[Virtual Event\]"
    sources = [safe] if tag_location == "dossier" else [safe, promotion]
    for source in sources:
        snapshot = source["contentSnapshot"]
        snapshot["sha256"] = sha256(snapshot["text"].encode()).hexdigest()
    generator._research_evidence = lambda _: SimpleNamespace(
        content=[SimpleNamespace(type="text", text=dossier)], web_search_sources=sources
    )
    captured = []

    def capture(items):
        captured.extend(items)
        return items

    def synthesis(**kwargs):
        prompt = str(kwargs["messages"])
        assert "Exclusive giveaway" not in prompt
        assert "register now" not in prompt
        assert promotion["url"] not in prompt
        assert safe["contentSnapshot"]["text"] in prompt
        raise SynthesisReached

    monkeypatch.setattr("src.core.threat_profile_generator.capture_source_snapshots", capture)
    generator._request_model = synthesis
    with pytest.raises(SynthesisReached):
        generator.get_threat_intelligence("Example Threat")
    if tag_location == "title":
        assert [item["url"] for item in captured] == [safe["url"]]


def test_only_promotions_stop_before_capture_and_synthesis(monkeypatch):
    generator = ThreatProfileGenerator.__new__(ThreatProfileGenerator)
    generator.enable_metrics = generator.enable_tracing = False
    generator._research_evidence = lambda _: SimpleNamespace(
        content=[SimpleNamespace(type="text", text="Register for the threat detection briefing")],
        web_search_sources=[{**OPERATIONAL_SOURCE, "title": "[Virtual Event] Threat detection"}],
    )
    capture = Mock(return_value=[])
    request = Mock(side_effect=AssertionError("Synthesis must not run"))
    monkeypatch.setattr("src.core.threat_profile_generator.capture_source_snapshots", capture)
    generator._request_model = request
    with pytest.raises(EvidenceUnavailableError):
        generator.get_threat_intelligence("Example Threat")
    assert not capture.called or capture.call_args.args == ([],)
    request.assert_not_called()


def test_duplicate_source_cannot_hide_a_promotion_tag(monkeypatch):
    generator = ThreatProfileGenerator.__new__(ThreatProfileGenerator)
    generator.enable_metrics = generator.enable_tracing = False
    generator._research_evidence = lambda _: SimpleNamespace(
        content=[SimpleNamespace(type="text", text="Join the threat detection briefing")],
        web_search_sources=[
            deepcopy(OPERATIONAL_SOURCE),
            {
                **OPERATIONAL_SOURCE,
                "url": OPERATIONAL_SOURCE["url"] + "/",
                "title": "[Virtual Event] Threat detection",
            },
        ],
    )
    capture = Mock(side_effect=lambda sources: sources)
    monkeypatch.setattr("src.core.threat_profile_generator.capture_source_snapshots", capture)
    generator._request_model = Mock(side_effect=AssertionError("Synthesis must not run"))
    with pytest.raises(EvidenceUnavailableError):
        generator.get_threat_intelligence("Example Threat")
    assert not capture.called or capture.call_args.args == ([],)


@pytest.mark.parametrize("surface", ["primary", "reference", "community"])
def test_attestation_rejects_relabelled_promotion_links(threat_profile_data, surface):
    source = {**OPERATIONAL_SOURCE, "url": "https://example.com/report"}
    promotion = {
        **OPERATIONAL_SOURCE,
        "sourceId": "S2",
        "url": "https://research.vendor-security.com/briefing",
        "title": "[Virtual Event] Threat detection",
    }
    if surface == "primary":
        target = threat_profile_data["webSearchSources"]["primarySources"][0]
        target["domain"] = "research.vendor-security.com"
        for claim in threat_profile_data["claimAttribution"]["claims"]:
            if claim["sourceIds"]:
                claim["sourceIds"] = ["S2"]
    elif surface == "reference":
        target = threat_profile_data["referencesAndIntelligenceSharing"]["sources"][0]
    else:
        target = threat_profile_data["operationalGuidance"]["communityResources"][0]
    target["url"] = promotion["url"]
    with pytest.raises(ValueError, match="excluded virtual-event promotion"):
        attest_profile_sources(threat_profile_data, [source, promotion])


def test_excluded_promotion_does_not_reappear_in_reader_audit_or_markdown(threat_profile_data):
    promotion = {
        **OPERATIONAL_SOURCE,
        "sourceId": "S2",
        "url": "https://research.vendor-security.com/briefing",
        "title": "[Virtual Event] Threat detection",
    }
    assessment = assess_profile_evidence(threat_profile_data, [OPERATIONAL_SOURCE, promotion])
    assert assessment["status"] == "passed"
    assert assessment["summary"]["excludedSources"] == 1
    assert [source["sourceId"] for source in assessment["sourceObservations"]] == ["S1", "S2"]
    private_before = deepcopy(threat_profile_data)
    public = get_validated_evidence_admissibility({"threat_data": threat_profile_data})
    assert public is not None
    assert [source.source_id for source in public.source_observations] == ["S1"]
    assert "[Virtual Event]" not in json.dumps(
        reader_safe_threat_data({"threat_data": threat_profile_data})
    )
    assert threat_profile_data == private_before
    markdown = generate_markdown(threat_profile_data)
    assert promotion["url"] not in markdown
    assert promotion["title"] not in markdown


def test_public_projection_validates_excluded_records_before_filtering():
    malformed = {
        "schemaVersion": "1",
        "status": "passed",
        "sourceObservations": [
            {"title": "[Virtual Event] Invalid audit", "ruleId": "source.virtual-event-promotion"}
        ],
    }
    with pytest.raises(ValidationError):
        get_validated_evidence_admissibility({"evidence_admissibility": malformed})


@pytest.mark.parametrize(
    "method", ["store_report", "finalize_report", "complete_report_evaluation"]
)
def test_mixed_sources_persist_without_exposing_private_promotion_audit(
    threat_profile_data, method
):
    threat_profile_data["webSearchSources"]["primarySources"][0]["url"] = OPERATIONAL_SOURCE["url"]
    profile, sources = canonicalize_profile_sources(threat_profile_data)
    promotion = {
        **OPERATIONAL_SOURCE,
        "sourceId": "S2",
        "title": "[Virtual Event] Register now",
        "url": "https://research.vendor-security.com/briefing",
    }
    assessment = assess_profile_evidence(profile, [OPERATIONAL_SOURCE, promotion])
    markdown = generate_markdown(profile)
    data = {
        "id": "test",
        "tool_name": "Example Threat",
        "threat_data": profile,
        "web_sources": sources,
        "markdown_content": markdown,
        "evidence_admissibility": assessment,
    }
    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = MagicMock()
    session = service.db_manager.get_session.return_value.__enter__.return_value
    service.s3_manager = Mock()
    service.s3_manager.upload_markdown_report.return_value = "private-test-key"
    report = Report(
        id="test",
        status="generating",
        evidence_admissibility=assessment,
        evidence_admissibility_status="passed",
        web_sources=sources,
    )
    service._generation_report = Mock(return_value=report)
    service._evaluation_report = Mock(return_value=report)
    if method == "store_report":
        assert service.store_report(data) == "test"
        report = session.add.call_args.args[0]
    elif method == "finalize_report":
        assert service.finalize_report("test", data) == "test"
    else:
        assert service.complete_report_evaluation(
            "test",
            evaluation_lease="lease",
            quality_assessment={},
            evaluation_route={},
            threat_data=profile,
            markdown_content=markdown,
        )
    session.commit.assert_called_once()
    service.s3_manager.upload_markdown_report.assert_called_once_with("test", markdown)
    assert promotion["title"] not in markdown
    assert promotion["url"] not in markdown
    assert [source["sourceId"] for source in report.web_sources] == ["S1"]
    assert report.threat_data["evidenceAdmissibility"] == assessment
    stored_assessment = report.evidence_admissibility
    assert isinstance(stored_assessment, dict)
    stored_observations = stored_assessment["sourceObservations"]
    assert isinstance(stored_observations, list)
    assert len(stored_observations) == 2
    public = get_validated_evidence_admissibility({"evidence_admissibility": stored_assessment})
    assert public is not None
    assert [source.source_id for source in public.source_observations] == ["S1"]


@pytest.mark.parametrize(
    "method", ["store_report", "finalize_report", "complete_report_evaluation"]
)
@pytest.mark.parametrize("surface", ["markdown", "narrative", "primary"])
def test_persistence_refuses_tagged_content_before_any_io(threat_profile_data, method, surface):
    profile = deepcopy(threat_profile_data)
    profile["evidenceAdmissibility"] = {"schemaVersion": "1", "status": "passed"}
    markdown = "Legitimate threat analysis"
    marker = r"\[Virtual&#160;Event\]"
    if surface == "markdown":
        markdown = f"{marker} Register for a briefing"
    elif surface == "narrative":
        profile["toolOverview"]["description"] = marker
    else:
        profile["webSearchSources"]["primarySources"][0]["title"] = marker
    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = Mock()
    service.db_manager.get_session.side_effect = AssertionError("No database access expected")
    service.s3_manager = Mock()
    data = {"id": "test", "threat_data": profile, "markdown_content": markdown}
    with pytest.raises(ValueError, match="virtual-event promotion"):
        if method == "complete_report_evaluation":
            service.complete_report_evaluation(
                "test",
                evaluation_lease="lease",
                quality_assessment={},
                evaluation_route={},
                threat_data=profile,
                markdown_content=markdown,
            )
        elif method == "finalize_report":
            service.finalize_report("test", data)
        else:
            service.store_report(data)
    service.db_manager.get_session.assert_not_called()
    assert not service.s3_manager.mock_calls


@pytest.mark.parametrize("surface", ["markdown", "title", "narrative", "primary", "preview"])
@pytest.mark.parametrize("marker", ["[Virtual Event]", r"\&#91;Virtual&#160;Event\&#93;"])
def test_retained_report_read_rejects_prohibited_content_without_mutation(
    monkeypatch, threat_profile_data, surface, marker
):
    report = {
        "id": "retained",
        "tool_name": "Example Threat",
        "user_id": "reader",
        "created_at": datetime.now(timezone.utc),
        "threat_data": threat_profile_data,
        "markdown_content": "Legitimate security analysis",
        "content_preview": "Security events",
    }
    if surface == "markdown":
        report["markdown_content"] = f"{marker} Register now"
    elif surface == "title":
        report["tool_name"] = marker
    elif surface == "preview":
        report["content_preview"] = marker
    elif surface == "narrative":
        threat_profile_data["toolOverview"]["description"] = marker
    else:
        threat_profile_data["webSearchSources"]["primarySources"][0]["title"] = marker
    original = deepcopy(report)
    monkeypatch.setattr(api_main.report_service, "get_report", lambda *args, **kwargs: report)
    user = AuthenticatedUser(user_id="reader", email="reader@example.com", metadata={})
    with pytest.raises(HTTPException) as error:
        asyncio.run(api_main.get_report("retained", True, user))
    assert error.value.status_code == 404
    assert error.value.detail == "Report unavailable under content policy"
    assert report == original
    if surface != "markdown":
        with pytest.raises(ValueError, match="virtual-event promotion"):
            api_main.report_response_fields(report)


def test_reader_safe_profile_rejects_retained_narrative(threat_profile_data):
    threat_profile_data["toolOverview"]["description"] = "[Virtual Event] Register now"
    with pytest.raises(ValueError, match="virtual-event promotion"):
        reader_safe_threat_data({"threat_data": threat_profile_data})


def test_retained_clean_report_with_private_audit_remains_readable(
    monkeypatch, threat_profile_data
):
    promotion = {**OPERATIONAL_SOURCE, "sourceId": "S2", "title": "[Virtual Event] Register now"}
    assess_profile_evidence(threat_profile_data, [OPERATIONAL_SOURCE, promotion])
    report = {
        "id": "retained",
        "tool_name": "Example Threat",
        "user_id": "reader",
        "created_at": datetime.now(timezone.utc),
        "threat_data": threat_profile_data,
        "markdown_content": generate_markdown(threat_profile_data),
    }
    original = deepcopy(report)
    monkeypatch.setattr(api_main.report_service, "get_report", lambda *args, **kwargs: report)
    user = AuthenticatedUser(user_id="reader", email="reader@example.com", metadata={})
    response = asyncio.run(api_main.get_report("retained", True, user))
    assert "[Virtual Event]" not in response.model_dump_json()
    assert report == original


@pytest.mark.parametrize("surface", ["markdown", "narrative"])
def test_retained_markdown_cannot_bypass_guard_through_presigned_export(
    threat_profile_data, surface
):
    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = MagicMock()
    service.s3_manager = Mock()
    report = Report(id="retained", markdown_s3_key="private-key", threat_data=threat_profile_data)
    session = service.db_manager.get_session.return_value.__enter__.return_value
    session.query.return_value.filter.return_value.first.return_value = report
    service.s3_manager.download_content.return_value = (
        r"\[Virtual&#160;Event\] Register now" if surface == "markdown" else "Legitimate analysis"
    )
    if surface == "narrative":
        threat_profile_data["toolOverview"]["description"] = "[Virtual Event] Register now"
    with pytest.raises(ValueError, match="virtual-event promotion"):
        service.get_download_url("retained", owner_user_id=ReportAccessScope.ALL)
    service.s3_manager.get_presigned_url.assert_not_called()
    session.commit.assert_not_called()


def test_content_policy_rejection_has_a_distinct_exception():
    from src.core.evidence_admissibility import assert_no_virtual_event_promotions

    with pytest.raises(ValueError) as error:
        assert_no_virtual_event_promotions("[Virtual Event] Register now")
    assert type(error.value).__name__ == "ContentPolicyExclusion"


def collection_report(report_id, *, blocked=False):
    return {
        "id": report_id,
        "tool_name": "[Virtual Event] Register now" if blocked else "Security event analysis",
        "user_id": "reader",
        "created_at": datetime.now(timezone.utc),
        "status": "completed",
    }


@pytest.mark.parametrize("endpoint", ["list", "search"])
@pytest.mark.parametrize(
    "blocked_flags", [(False, True, False), (True, True, True), (False, False, False)]
)
def test_collection_policy_exclusion_preserves_clean_rows_and_stored_pagination(
    monkeypatch, endpoint, blocked_flags
):
    rows = [
        collection_report(str(index), blocked=blocked)
        for index, blocked in enumerate(blocked_flags)
    ]
    original = deepcopy(rows)
    read = Mock(return_value=rows)
    count = Mock(return_value=11)
    monkeypatch.setattr(
        api_main.report_service,
        f"{endpoint}_reports" if endpoint == "list" else "search_reports",
        read,
    )
    monkeypatch.setattr(
        api_main.report_service,
        "count_reports" if endpoint == "list" else "count_search_results",
        count,
    )
    user = AuthenticatedUser(user_id="reader", email="reader@example.com", metadata={})
    pagination = api_main.PaginationParams(page=2, limit=3)
    if endpoint == "list":
        result = asyncio.run(api_main.list_reports(pagination, user))
    else:
        result = asyncio.run(api_main.search_reports(api_main.SearchFilters(), pagination, user))
    assert [report.id for report in result["reports"]] == [
        str(i) for i, blocked in enumerate(blocked_flags) if not blocked
    ]
    assert all(report.status == "completed" for report in result["reports"])
    assert result["pagination"] == {
        "page": 2,
        "limit": 3,
        "total": 11,
        "pages": 4,
        "excluded_on_page": sum(blocked_flags),
        "total_includes_excluded": True,
    }
    assert read.call_count == count.call_count == 1
    assert read.call_args.kwargs["offset"] == 3
    assert read.call_args.kwargs["limit"] == 3
    assert rows == original


@pytest.mark.parametrize("endpoint", ["list", "search"])
def test_collection_policy_does_not_swallow_unrelated_validation_errors(monkeypatch, endpoint):
    rows = [
        collection_report("clean"),
        {**collection_report("invalid"), "quality_score": "invalid"},
    ]
    monkeypatch.setattr(
        api_main.report_service,
        "list_reports" if endpoint == "list" else "search_reports",
        lambda **_: rows,
    )
    monkeypatch.setattr(
        api_main.report_service,
        "count_reports" if endpoint == "list" else "count_search_results",
        lambda **_: 2,
    )
    user = AuthenticatedUser(user_id="reader", email="reader@example.com", metadata={})
    with pytest.raises(HTTPException) as error:
        if endpoint == "list":
            asyncio.run(api_main.list_reports(api_main.PaginationParams(), user))
        else:
            asyncio.run(
                api_main.search_reports(api_main.SearchFilters(), api_main.PaginationParams(), user)
            )
    assert error.value.status_code == 500


@pytest.mark.parametrize("dashboard", [False, True])
def test_analytics_policy_exclusion_keeps_clean_activity_and_original_counts(
    monkeypatch, dashboard
):
    rows = [collection_report("clean"), collection_report("blocked", blocked=True)]
    original = deepcopy(rows)
    monkeypatch.setattr(api_main.report_service, "list_reports", lambda **_: rows)
    monkeypatch.setattr(api_main.report_service, "count_reports", lambda **_: 11)
    monkeypatch.setattr(api_main.report_service, "list_analytics_records", lambda **_: [])
    monkeypatch.setattr(api_main.report_service, "get_threat_type_stats", lambda **_: {})
    monkeypatch.setattr(api_main.report_service, "get_quality_score_distribution", lambda **_: {})
    user = AuthenticatedUser(user_id="reader", email="reader@example.com", metadata={})
    result = asyncio.run(
        api_main.get_dashboard_analytics(user) if dashboard else api_main.get_analytics("30d", user)
    )
    assert [report["id"] for report in result["recent_activity"]] == ["clean"]
    assert result["recent_activity"][0]["status"] == "completed"
    assert result["recent_activity_excluded_count"] == 1
    assert result["summary" if dashboard else "overview"]["total_reports"] == 11
    assert rows == original


def retained_storage(monkeypatch):
    reports = [
        Report(
            id=report_id,
            tool_name="Security analysis",
            created_at=datetime.now(timezone.utc),
            user_id="reader",
            status="completed",
            markdown_s3_key=f"{report_id}.md",
            # The policy decision recorded when each artifact was written.
            artifacts=[
                ReportArtifact(
                    kind="markdown",
                    s3_key=f"{report_id}.md",
                    policy_status="allowed",
                    policy_version=1,
                )
            ],
        )
        for report_id in ["clean", "blocked"]
    ]
    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = MagicMock()
    session = service.db_manager.get_session.return_value.__enter__.return_value
    report_query = MagicMock()
    for method in ["filter", "order_by", "offset", "limit"]:
        getattr(report_query, method).return_value = report_query
    report_query.all.return_value = reports
    report_query.first.return_value = reports[1]
    disposition_query = MagicMock()
    disposition_query.filter.return_value.order_by.return_value.all.return_value = []
    session.query.side_effect = lambda model: report_query if model is Report else disposition_query
    service.s3_manager = Mock()
    service.s3_manager.download_content.side_effect = {
        "clean.md": "Legitimate security event analysis",
        "blocked.md": r"\[Virtual&#160;Event\] Register now",
    }.__getitem__
    monkeypatch.setattr(api_main, "report_service", service)
    monkeypatch.setattr(service, "count_reports", Mock(return_value=2))
    monkeypatch.setattr(service, "count_search_results", Mock(return_value=2))
    monkeypatch.setattr(service, "list_analytics_records", lambda **_: [])
    monkeypatch.setattr(service, "get_threat_type_stats", lambda **_: {})
    monkeypatch.setattr(service, "get_quality_score_distribution", lambda **_: {})
    return service, session, reports


@pytest.mark.parametrize("endpoint", ["list", "search", "analytics", "dashboard"])
@pytest.mark.parametrize("marker_field", ["markdown", "search_tags", "historical_disposition"])
def test_stored_policy_markers_are_excluded_from_collections(monkeypatch, endpoint, marker_field):
    service, session, reports = retained_storage(monkeypatch)
    if marker_field == "markdown":
        reports[1].artifacts[0].policy_status = "excluded"
    else:
        service.s3_manager.download_content.side_effect = None
        service.s3_manager.download_content.return_value = "Security analysis"
        if marker_field == "search_tags":
            reports[1].search_tags = ["[**Virtual** Event]"]
        else:
            reports[1].evaluation_attempts = 2
            event = ReportDispositionEvent(
                id="event",
                report_id="blocked",
                evaluation_attempt=1,
                disposition="needs_revision",
                note="[Virtual Event] Register now",
            )
            session.query(
                ReportDispositionEvent
            ).filter.return_value.order_by.return_value.all.return_value = [event]
    original = [deepcopy(report.to_dict()) for report in reports]
    user = AuthenticatedUser(user_id="reader", email="reader@example.com", metadata={})
    if endpoint == "list":
        response = asyncio.run(
            api_main.list_reports(
                api_main.PaginationParams(),
                user,
                query=None,
                threat_type=None,
                min_quality=None,
                status=None,
                review_status=None,
                analyst_disposition=None,
                requires_action=False,
                eligible_for_handoff=False,
            )
        )
    elif endpoint == "search":
        response = asyncio.run(
            api_main.search_reports(api_main.SearchFilters(), api_main.PaginationParams(), user)
        )
    elif endpoint == "analytics":
        response = asyncio.run(api_main.get_analytics("30d", user))
    else:
        response = asyncio.run(api_main.get_dashboard_analytics(user))
    if endpoint in {"list", "search"}:
        assert [report.id for report in response["reports"]] == ["clean"]
        assert response["pagination"]["total"] == 2
        assert response["pagination"]["excluded_on_page"] == 1
        assert response["pagination"]["total_includes_excluded"] is True
    else:
        assert [report["id"] for report in response["recent_activity"]] == ["clean"]
        assert response["recent_activity_excluded_count"] == 1
    serialized = json.dumps(response, default=lambda value: value.model_dump(mode="json"))
    assert "markdown_content" not in serialized
    assert "clean.md" not in serialized
    assert "blocked.md" not in serialized
    # Collections use the stored artifact decision and never read objects.
    service.s3_manager.download_content.assert_not_called()
    assert [report.to_dict() for report in reports] == original
    session.commit.assert_not_called()


@pytest.mark.parametrize("include_content", [False, True])
def test_retained_s3_only_marker_is_checked_by_detail_without_duplicate_download(
    monkeypatch, include_content
):
    service, session, _ = retained_storage(monkeypatch)
    user = AuthenticatedUser(user_id="reader", email="reader@example.com", metadata={})
    with pytest.raises(HTTPException) as error:
        asyncio.run(api_main.get_report("blocked", include_content, user))
    assert error.value.status_code == 404
    service.s3_manager.download_content.assert_called_once_with("blocked.md")
    session.commit.assert_not_called()


def test_retained_s3_failure_never_counts_as_policy_admission(monkeypatch):
    service, session, reports = retained_storage(monkeypatch)
    # Reconciliation could not read this artifact, so its decision is unknown.
    reports[1].artifacts[0].policy_status = "unknown"
    service.s3_manager.download_content.side_effect = RuntimeError("Object unavailable")
    user = AuthenticatedUser(user_id="reader", email="reader@example.com", metadata={})
    response = asyncio.run(
        api_main.search_reports(api_main.SearchFilters(), api_main.PaginationParams(), user)
    )
    assert [report.id for report in response["reports"]] == ["clean"]
    assert response["pagination"]["excluded_on_page"] == 1
    service.s3_manager.download_content.assert_not_called()
    session.commit.assert_not_called()


@pytest.mark.parametrize("mode", ["legacy"])
@pytest.mark.parametrize("marker", ["[Virtual Event]", r"\&#91;Virtual&#160;Event\&#93;"])
def test_tagged_tool_name_is_rejected_before_execution_admission(monkeypatch, mode, marker):
    admission = Mock(return_value=mode)
    pending = Mock()
    monkeypatch.setattr(api_main, "require_execution_admission", admission)
    monkeypatch.setattr(api_main.report_service, "create_pending_report", pending)
    user = AuthenticatedUser(user_id="reader", email="reader@example.com", metadata={})
    background_tasks = BackgroundTasks()
    with pytest.raises(HTTPException) as error:
        asyncio.run(
            api_main.create_report(
                api_main.ReportCreate(tool_name=f"{marker} Security briefing"),
                background_tasks,
                user,
            )
        )
    assert error.value.status_code == 422
    admission.assert_not_called()
    pending.assert_not_called()
    assert background_tasks.tasks == []


def retained_admission_service(monkeypatch, surface):
    report: dict[str, Any] = {
        "id": "retained",
        "user_id": "reader",
        "tool_name": "Security event analysis",
        "threat_data": {"toolOverview": {"description": "Ordinary security event analysis"}},
    }
    marker = r"\[Virtual&#160;Event\] Register now"
    if surface == "title":
        report["tool_name"] = marker
    elif surface == "source":
        report["web_sources"] = [{"title": marker}]
    elif surface == "narrative":
        report["threat_data"] = {"toolOverview": {"description": marker}}
    elif surface in {"s3", "s3_error"}:
        report["_markdown_s3_key"] = "retained.md"
    service = Mock()
    service.get_report.return_value = report
    service.s3_manager.download_content.return_value = marker
    if surface == "s3_error":
        service.s3_manager.download_content.side_effect = RuntimeError("Object unavailable")
    service.has_runtime_dispatch.return_value = False
    service.begin_report_evaluation.return_value = True
    monkeypatch.setattr(api_main, "report_service", service)
    monkeypatch.setattr(api_main, "require_execution_admission", lambda: "legacy")
    evaluator = Mock()
    monkeypatch.setattr(api_main, "evaluate_saved_report", evaluator)
    return service, report, evaluator


def invoke_retained_admission(endpoint, background, user):
    if endpoint == "worker":
        return api_main.run_report_evaluation("retained", user.id)
    if endpoint == "evaluation":
        return asyncio.run(api_main.retry_report_evaluation("retained", background, user))
    return asyncio.run(
        api_main.append_report_disposition(
            "retained",
            api_main.AnalystDispositionCreate(disposition="needs_revision", note="Review"),
            user,
        )
    )


@pytest.mark.parametrize("endpoint", ["evaluation", "worker", "disposition"])
@pytest.mark.parametrize("surface", ["title", "source", "narrative", "s3"])
def test_retained_policy_blocks_new_admission_and_retires_already_pending_work(
    monkeypatch, endpoint, surface
):
    service, report, evaluator = retained_admission_service(monkeypatch, surface)
    original = deepcopy(report)
    user = AuthenticatedUser(user_id="reader", email="reader@example.com", metadata={})
    background = BackgroundTasks()
    if endpoint == "worker":
        invoke_retained_admission(endpoint, background, user)
    else:
        with pytest.raises(HTTPException) as error:
            invoke_retained_admission(endpoint, background, user)
        assert error.value.status_code == 404
        assert error.value.detail == "Report unavailable under content policy"
    for name in [
        "has_runtime_dispatch",
        "begin_report_evaluation",
        "complete_report_evaluation",
        "append_report_disposition",
    ]:
        getattr(service, name).assert_not_called()
    if endpoint == "worker":
        service.claim_report_evaluation.assert_called_once_with("retained", user_id="reader")
        service.fail_report_evaluation.assert_called_once_with(
            "retained",
            evaluation_lease=service.claim_report_evaluation.return_value,
            error_code="content_policy_excluded",
        )
    else:
        service.claim_report_evaluation.assert_not_called()
        service.fail_report_evaluation.assert_not_called()
    evaluator.assert_not_called()
    assert background.tasks == []
    assert report == original


@pytest.mark.parametrize("endpoint", ["evaluation", "worker", "disposition"])
def test_retained_admission_checks_owner_before_policy_object_read(monkeypatch, endpoint):
    service, report, evaluator = retained_admission_service(monkeypatch, "s3")
    report["user_id"] = "other-owner"
    user = AuthenticatedUser(user_id="reader", email="reader@example.com", metadata={})
    background = BackgroundTasks()
    if endpoint == "worker":
        invoke_retained_admission(endpoint, background, user)
    else:
        with pytest.raises(HTTPException) as error:
            invoke_retained_admission(endpoint, background, user)
        assert error.value.status_code == 404
        assert error.value.detail == "Report not found"
    service.s3_manager.download_content.assert_not_called()
    service.begin_report_evaluation.assert_not_called()
    service.claim_report_evaluation.assert_not_called()
    service.append_report_disposition.assert_not_called()
    service.fail_report_evaluation.assert_not_called()
    evaluator.assert_not_called()
    assert background.tasks == []


@pytest.mark.parametrize("endpoint", ["evaluation", "disposition"])
def test_retained_admission_preserves_object_errors_without_transition(monkeypatch, endpoint):
    service, _, evaluator = retained_admission_service(monkeypatch, "s3_error")
    user = AuthenticatedUser(user_id="reader", email="reader@example.com", metadata={})
    background = BackgroundTasks()
    with pytest.raises(HTTPException) as error:
        invoke_retained_admission(endpoint, background, user)
    assert error.value.status_code == 500
    service.begin_report_evaluation.assert_not_called()
    service.claim_report_evaluation.assert_not_called()
    service.append_report_disposition.assert_not_called()
    service.fail_report_evaluation.assert_not_called()
    evaluator.assert_not_called()
    assert background.tasks == []


def test_accepted_legacy_retry_read_failure_is_recoverable_without_evaluator_blame(monkeypatch):
    service, report, evaluator = retained_admission_service(monkeypatch, "s3")
    report["evaluation_status"] = "failed"
    service.s3_manager.download_content.side_effect = [
        "Security event analysis",
        RuntimeError("Object unavailable"),
        "Security event analysis",
    ]

    def begin(*_, **__):
        report.update(evaluation_status="pending", evaluation_error_code=None)
        return True

    def fail(*_, **kwargs):
        assert kwargs["evaluation_lease"] == "lease-1"
        report.update(evaluation_status="failed", evaluation_error_code=kwargs["error_code"])
        return True

    service.begin_report_evaluation.side_effect = begin
    service.claim_report_evaluation.return_value = "lease-1"
    service.fail_report_evaluation.side_effect = fail
    user = AuthenticatedUser(user_id="reader", email="reader@example.com", metadata={})
    background = BackgroundTasks()
    invoke_retained_admission("evaluation", background, user)
    assert report["evaluation_status"] == "pending"
    asyncio.run(background())
    assert report["evaluation_status"] == "failed"
    assert report["evaluation_error_code"] == "report_content_unavailable"
    evaluator.assert_not_called()
    service.complete_report_evaluation.assert_not_called()
    retry = BackgroundTasks()
    invoke_retained_admission("evaluation", retry, user)
    assert report["evaluation_status"] == "pending"
    assert len(retry.tasks) == 1


@pytest.mark.parametrize("runtime_managed", [False, True])
def test_ordinary_retained_retry_still_queues_for_its_execution_owner(monkeypatch, runtime_managed):
    service, report, evaluator = retained_admission_service(monkeypatch, "clean")
    service.has_runtime_dispatch.return_value = runtime_managed
    original = deepcopy(report)
    user = AuthenticatedUser(user_id="reader", email="reader@example.com", metadata={})
    background = BackgroundTasks()
    result = invoke_retained_admission("evaluation", background, user)
    assert result["evaluation_status"] == "pending"
    service.begin_report_evaluation.assert_called_once_with("retained", user_id="reader")
    assert len(background.tasks) == (0 if runtime_managed else 1)
    evaluator.assert_not_called()
    assert report == original


def test_owned_excluded_report_can_still_be_deleted(monkeypatch):
    service, _, _ = retained_admission_service(monkeypatch, "s3")
    service.delete_report.return_value = True
    user = AuthenticatedUser(user_id="reader", email="reader@example.com", metadata={})
    asyncio.run(api_main.delete_report("retained", user))
    service.delete_report.assert_called_once_with("retained", owner_user_id="reader")
    service.s3_manager.download_content.assert_not_called()


def test_excluded_pending_evaluation_releases_queue_for_next_report(
    monkeypatch, threat_profile_data
):
    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = MagicMock()
    service.s3_manager = Mock()
    session = service.db_manager.get_session.return_value.__enter__.return_value
    session.scalar.return_value = datetime.now(timezone.utc)
    rows = {
        key: Report(
            id=key,
            user_id="reader",
            status="completed",
            evaluation_status="pending",
            tool_name="[Virtual Event] Briefing" if key == "blocked" else "Security analysis",
            threat_data=deepcopy(threat_profile_data),
        )
        for key in ["blocked", "clean"]
    }
    query = session.query.return_value
    for name in ["join", "filter", "order_by", "limit"]:
        getattr(query, name).return_value = query
    query.all.side_effect = lambda: [
        row for row in rows.values() if row.evaluation_status == "pending"
    ][:1]
    monkeypatch.setattr(service, "_locked_report", lambda _, report_id: rows[report_id])
    monkeypatch.setattr(service, "get_report", lambda report_id, **_: rows[report_id].to_dict())
    monkeypatch.setattr(api_main, "report_service", service)
    evaluator = Mock(side_effect=RuntimeError("test evaluator unavailable"))
    monkeypatch.setattr(api_main, "evaluate_saved_report", evaluator)
    original_profile = deepcopy(rows["blocked"].threat_data)
    for _ in range(2):
        for report_id, user_id in service.get_pending_runtime_evaluations(limit=1):
            api_main.run_report_evaluation(report_id, user_id)
    assert rows["blocked"].evaluation_error_code == "content_policy_excluded"
    assert rows["blocked"].evaluation_status == "failed"
    assert rows["blocked"].evaluation_lease_id is None
    assert rows["blocked"].threat_data == original_profile
    assert rows["clean"].evaluation_error_code == "evaluator_unavailable"
    evaluator.assert_called_once()
    assert service.get_pending_runtime_evaluations(limit=1) == []


def test_excluded_pending_evaluation_cannot_retire_another_workers_lease(monkeypatch):
    service, report, evaluator = retained_admission_service(monkeypatch, "title")
    service.claim_report_evaluation.return_value = None
    original = deepcopy(report)
    api_main.run_report_evaluation("retained", "reader")
    service.claim_report_evaluation.assert_called_once_with("retained", user_id="reader")
    service.fail_report_evaluation.assert_not_called()
    evaluator.assert_not_called()
    assert report == original
