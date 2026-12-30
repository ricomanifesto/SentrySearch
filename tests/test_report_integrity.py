from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, cast

import pytest
from markdown_it import MarkdownIt

from src.core.source_ledger import (
    SourceLedgerError,
    assert_claim_attribution_consistent,
    assert_markdown_source_ledger_consistent,
    assert_source_ledger_consistent,
    canonicalize_profile_sources,
    claim_attribution_status,
    materialize_claim_attribution,
    materialize_cited_sources,
    materialize_embedded_claim_evidence,
)
from src.core.generation_failures import EvidenceCoverageError
from src.core.validation_criteria import SECTION_CRITERIA, build_section_evaluation_prompt
from src.core.validation_criteria import ConsistencyEvaluation
from src.core.section_validator import SectionValidator
from src.core import section_validator as section_validator_module
from src.core.markdown_generator import generate_markdown
from src.core.threat_profile_schema import EvidenceSupport
from src.domain.reports import (
    AnalystDisposition,
    ClaimAttributionStatus,
    EvidenceAdmissibilityStatus,
    EvaluationStatus,
    GenerationRouteScope,
    ReportStatus,
    ReviewStatus,
    derive_generation_route_scope,
    derive_review_status,
    evaluation_conflict_count,
    is_judgment_eligible,
    is_handoff_eligible,
    is_reuse_eligible,
)
from src.storage.models import Report
from src.storage.report_service import ReportStorageService


def source_profile() -> dict:
    return {
        "coreMetadata": {"name": "SocGholish", "category": "Malware loader/downloader"},
        "toolOverview": {
            "description": "A source-backed description with enough detail for the saved preview."
        },
        "webSearchSources": {
            "primarySources": [
                {
                    "title": "Primary analysis",
                    "url": "https://EXAMPLE.com/report#finding",
                    "accessDate": "2026-08-14",
                    "relevanceScore": "High",
                    "contentType": "Analysis",
                    "keyFindings": "Observed delivery behavior.",
                }
            ]
        },
        "referencesAndIntelligenceSharing": {"sources": []},
        "operationalGuidance": {"communityResources": []},
        "comprehensiveWebSearchSources": {"totalSourcesAnalyzed": 15},
    }


def test_source_ledger_derives_every_reader_source_surface_from_primary_sources():
    profile, sources = canonicalize_profile_sources(source_profile())

    expected_url = "https://example.com/report"
    assert [source["url"] for source in sources] == [expected_url]
    assert [source["url"] for source in profile["referencesAndIntelligenceSharing"]["sources"]] == [
        expected_url
    ]
    assert [source["url"] for source in profile["operationalGuidance"]["communityResources"]] == [
        expected_url
    ]
    assert "comprehensiveWebSearchSources" not in profile
    assert_source_ledger_consistent(profile, sources)


def test_claim_attribution_v2_is_explicit_and_legacy_claims_are_never_inferred():
    legacy = source_profile()
    assert claim_attribution_status(legacy) == (ClaimAttributionStatus.LEGACY, None)

    attributed = source_profile()
    attributed["webSearchSources"]["primarySources"][0]["sourceId"] = "S1"
    attributed.update(
        {
            "threatIntelligence": {"activity": "Observed campaign activity"},
            "forensicArtifacts": {"fileSystemArtifacts": ["example.exe"]},
            "detectionAndMitigation": {"behavioralIndicators": ["Service creation"]},
            "mitigationAndResponse": {"responseActions": ["Isolate the host"]},
            "claimAttribution": {
                "schemaVersion": "2",
                "claims": [
                    {
                        "claimClass": "threat_activity",
                        "claim": "Observed campaign activity",
                        "sourceIds": ["S1"],
                    },
                    {
                        "claimClass": "forensic_artifact",
                        "claim": "example.exe",
                        "sourceIds": ["S1"],
                    },
                    {
                        "claimClass": "detection_indicator",
                        "claim": "Service creation",
                        "sourceIds": ["S1"],
                    },
                    {
                        "claimClass": "mitigation_action",
                        "claim": "Isolate the host",
                        "sourceIds": ["S1"],
                    },
                ],
            },
        }
    )

    assert claim_attribution_status(attributed) == (ClaimAttributionStatus.ATTRIBUTED, "2")
    assert_claim_attribution_consistent(attributed)

    attributed["claimAttribution"]["claims"][0]["sourceIds"] = ["S99"]
    assert claim_attribution_status(attributed) == (ClaimAttributionStatus.UNATTRIBUTED, "2")
    with pytest.raises(SourceLedgerError, match="inconsistent"):
        assert_claim_attribution_consistent(attributed)


def test_claim_attribution_v3_materializes_explicit_structured_selectors():
    profile = source_profile()
    profile["webSearchSources"]["primarySources"][0]["sourceId"] = "S1"
    profile.update(
        {
            "threatIntelligence": {"riskAssessment": {"riskFactors": ["Remote access"]}},
            "forensicArtifacts": {"memoryArtifacts": ["Injected Beacon payload"]},
            "detectionAndMitigation": {
                "iocs": {"hashes": [], "domains": [], "ips": [], "urls": [], "filenames": []},
                "behavioralIndicators": ["Periodic callbacks"],
            },
            "mitigationAndResponse": {"responseActions": ["Isolate affected hosts"]},
            "claimAttribution": {
                "schemaVersion": "3",
                "claims": [
                    {
                        "claimClass": "threat_activity",
                        "claimField": "riskFactors",
                        "claimIndex": 0,
                        "sourceIds": ["S1"],
                    },
                    {
                        "claimClass": "forensic_artifact",
                        "claimField": "memoryArtifacts",
                        "claimIndex": 0,
                        "sourceIds": ["S1"],
                    },
                    {
                        "claimClass": "detection_indicator",
                        "claimField": "behavioralIndicators",
                        "claimIndex": 0,
                        "sourceIds": ["S1"],
                    },
                    {
                        "claimClass": "mitigation_action",
                        "claimField": "responseActions",
                        "claimIndex": 0,
                        "sourceIds": ["S1"],
                    },
                ],
            },
        }
    )

    materialize_claim_attribution(profile)
    profile["claimAttribution"]["claims"][0]["sourceIds"] = ["S2"]
    profile["webSearchSources"]["primarySources"][0]["url"] = "https://hallucinated.example/primary"
    profile["referencesAndIntelligenceSharing"]["sources"] = [
        {"title": "Invented", "url": "https://hallucinated.example/reference"}
    ]
    profile["operationalGuidance"]["communityResources"] = [
        {"name": "Invented", "url": "https://hallucinated.example/community"}
    ]

    assert claim_attribution_status(profile) == (ClaimAttributionStatus.UNATTRIBUTED, "3")

    materialize_cited_sources(
        profile,
        [
            {"sourceId": "S1", "url": "https://example.com/report", "title": "Example"},
            {
                "sourceId": "S2",
                "url": "https://example.com/campaign",
                "title": "Campaign report",
            },
        ],
        access_date="2026-08-15",
    )

    derived_claims = cast(list[dict[str, Any]], profile["claimAttribution"]["claims"])
    assert [claim["claim"] for claim in derived_claims] == [
        "Remote access",
        "Injected Beacon payload",
        "Periodic callbacks",
        "Isolate affected hosts",
    ]
    assert profile["webSearchSources"]["primarySources"][1] == {
        "sourceId": "S2",
        "url": "https://example.com/campaign",
        "title": "Campaign report",
        "domain": "example.com",
        "accessDate": "2026-08-15",
        "relevanceScore": "Unknown",
        "contentType": "Web source",
        "keyFindings": "No separate finding summary recorded",
    }
    assert [source["url"] for source in profile["referencesAndIntelligenceSharing"]["sources"]] == [
        "https://example.com/report",
        "https://example.com/campaign",
    ]
    assert [source["url"] for source in profile["operationalGuidance"]["communityResources"]] == [
        "https://example.com/report",
        "https://example.com/campaign",
    ]
    assert claim_attribution_status(profile) == (ClaimAttributionStatus.ATTRIBUTED, "3")
    assert_claim_attribution_consistent(profile)

    profile["claimAttribution"]["claims"][0]["claimField"] = "behavioralIndicators"
    with pytest.raises(SourceLedgerError, match="selector is invalid"):
        materialize_claim_attribution(profile)


def test_embedded_high_risk_evidence_derives_the_schema_five_ledger():
    captured_text = "Remote access payload.dll Unexpected service creation Isolate affected hosts"
    evidence_sources = [
        {
            "sourceId": "S1",
            "url": "https://example.com/report",
            "contentSnapshot": {
                "status": "captured",
                "text": captured_text,
                "sha256": "a" * 64,
            },
        }
    ]

    def support(excerpt: str) -> list[dict[str, str]]:
        return [{"sourceId": "S1", "excerpt": excerpt}]

    profile = {
        "webSearchSources": {
            "primarySources": [
                {
                    "sourceId": "S1",
                    "url": "https://example.com/report",
                    "evidenceSnapshotSha256": "a" * 64,
                }
            ]
        },
        "threatIntelligence": {
            "riskAssessment": {
                "riskFactors": [
                    {
                        "value": "Remote access",
                        "evidenceRole": "direct_evidence",
                        "sourceIds": ["S1"],
                        "supportingEvidence": support("Remote access"),
                    }
                ]
            }
        },
        "forensicArtifacts": {
            "fileSystemArtifacts": [
                {
                    "value": "payload.dll",
                    "evidenceRole": "direct_evidence",
                    "sourceIds": ["S1"],
                    "supportingEvidence": support("payload.dll"),
                }
            ]
        },
        "detectionAndMitigation": {
            "behavioralIndicators": [
                {
                    "value": "Unexpected service creation",
                    "evidenceRole": "direct_evidence",
                    "sourceIds": ["S1"],
                    "supportingEvidence": support("Unexpected service creation"),
                }
            ]
        },
        "mitigationAndResponse": {
            "responseActions": [
                {
                    "value": "Isolate affected hosts",
                    "evidenceRole": "direct_evidence",
                    "sourceIds": ["S1"],
                    "supportingEvidence": support("Isolate affected hosts"),
                }
            ]
        },
    }

    materialize_embedded_claim_evidence(profile, evidence_sources)

    assert profile["threatIntelligence"]["riskAssessment"]["riskFactors"] == ["Remote access"]
    assert profile["forensicArtifacts"]["fileSystemArtifacts"] == ["payload.dll"]
    assert profile["claimAttribution"]["schemaVersion"] == "5"
    assert profile["claimAttribution"]["generationShape"] == "embedded_evidence_items"
    embedded_claims = cast(list[dict[str, Any]], profile["claimAttribution"]["claims"])
    assert [claim["claim"] for claim in embedded_claims] == [
        "Remote access",
        "payload.dll",
        "Unexpected service creation",
        "Isolate affected hosts",
    ]
    assert embedded_claims[0]["supportingEvidence"] == [
        {
            "sourceId": "S1",
            "excerpt": "Remote access",
            "snapshotSha256": "a" * 64,
        }
    ]
    assert_claim_attribution_consistent(profile)


def test_embedded_evidence_rejects_a_paraphrased_support_excerpt():
    profile = {
        "threatIntelligence": {
            "riskAssessment": {
                "riskFactors": [
                    {
                        "value": "Remote access",
                        "evidenceRole": "direct_evidence",
                        "sourceIds": ["S1"],
                        "supportingEvidence": [
                            {"sourceId": "S1", "excerpt": "Paraphrased support"}
                        ],
                    }
                ]
            }
        },
        "forensicArtifacts": {},
        "detectionAndMitigation": {},
        "mitigationAndResponse": {},
    }
    evidence_sources = [
        {
            "sourceId": "S1",
            "contentSnapshot": {
                "status": "captured",
                "text": "Exact captured support only",
                "sha256": "a" * 64,
            },
        }
    ]

    with pytest.raises(EvidenceCoverageError) as captured:
        materialize_embedded_claim_evidence(profile, evidence_sources)

    assert any("not verbatim in S1" in finding for finding in captured.value.findings)


def test_embedded_evidence_discards_unsupported_claim_when_all_classes_remain_covered():
    evidence_sources = [
        {
            "sourceId": "S1",
            "contentSnapshot": {
                "status": "captured",
                "text": (
                    "Remote access. payload.dll. Unexpected service creation. "
                    "Isolate affected hosts."
                ),
                "sha256": "a" * 64,
            },
        }
    ]

    def supported(value: str) -> dict[str, Any]:
        return {
            "value": value,
            "evidenceRole": "direct_evidence",
            "sourceIds": ["S1"],
            "supportingEvidence": [{"sourceId": "S1", "excerpt": value}],
        }

    profile = {
        "threatIntelligence": {
            "riskAssessment": {
                "riskFactors": [
                    supported("Remote access"),
                    "Legacy risk without evidence",
                    {
                        **supported("Unsupported risk"),
                        "supportingEvidence": [
                            {"sourceId": "S1", "excerpt": "Paraphrased support"}
                        ],
                    },
                ]
            }
        },
        "forensicArtifacts": {"fileSystemArtifacts": [supported("payload.dll")]},
        "detectionAndMitigation": {
            "behavioralIndicators": [supported("Unexpected service creation")]
        },
        "mitigationAndResponse": {"responseActions": [supported("Isolate affected hosts")]},
    }

    materialize_embedded_claim_evidence(profile, evidence_sources)

    assert profile["threatIntelligence"]["riskAssessment"]["riskFactors"] == ["Remote access"]
    assert len(profile["claimAttribution"]["claims"]) == 4


def test_embedded_evidence_rejects_an_exact_but_unrelated_support_excerpt():
    profile = {
        "threatIntelligence": {
            "riskAssessment": {
                "riskFactors": [
                    {
                        "value": "Remote access",
                        "evidenceRole": "direct_evidence",
                        "sourceIds": ["S1"],
                        "supportingEvidence": [
                            {"sourceId": "S1", "excerpt": "Published security report"}
                        ],
                    }
                ]
            }
        },
        "forensicArtifacts": {},
        "detectionAndMitigation": {},
        "mitigationAndResponse": {},
    }
    evidence_sources = [
        {
            "sourceId": "S1",
            "contentSnapshot": {
                "status": "captured",
                "text": "Published security report",
                "sha256": "a" * 64,
            },
        }
    ]

    with pytest.raises(EvidenceCoverageError) as captured:
        materialize_embedded_claim_evidence(profile, evidence_sources)

    assert any("no lexical claim anchor" in finding for finding in captured.value.findings)


def test_embedded_evidence_bounds_a_long_verbatim_source_span_around_the_claim():
    long_excerpt = f"{'Background context. ' * 45}Remote access{' More context.' * 45}"
    parsed_support = EvidenceSupport.model_validate({"sourceId": "S1", "excerpt": long_excerpt})
    assert len(parsed_support.excerpt) > 600
    profile = {
        "threatIntelligence": {
            "riskAssessment": {
                "riskFactors": [
                    {
                        "value": "Remote access",
                        "evidenceRole": "direct_evidence",
                        "sourceIds": ["S1"],
                        "supportingEvidence": [{"sourceId": "S1", "excerpt": long_excerpt}],
                    }
                ]
            }
        },
        "forensicArtifacts": {},
        "detectionAndMitigation": {},
        "mitigationAndResponse": {},
    }
    evidence_sources = [
        {
            "sourceId": "S1",
            "contentSnapshot": {
                "status": "captured",
                "text": long_excerpt,
                "sha256": "a" * 64,
            },
        }
    ]

    materialize_embedded_claim_evidence(profile, evidence_sources)

    [raw_claim] = profile["claimAttribution"]["claims"]
    claim = cast(dict[str, Any], raw_claim)
    [support] = claim["supportingEvidence"]
    assert len(support["excerpt"]) <= 600
    assert "Remote access" in support["excerpt"]
    assert support["excerpt"] in long_excerpt


def test_plain_high_risk_values_without_a_legacy_ledger_fail_as_incomplete_generation():
    profile = {
        "threatIntelligence": {"riskAssessment": {"riskFactors": ["Remote access"]}},
        "forensicArtifacts": {},
        "detectionAndMitigation": {},
        "mitigationAndResponse": {},
    }

    with pytest.raises(EvidenceCoverageError) as captured:
        materialize_embedded_claim_evidence(profile)

    assert captured.value.assessment["status"] == "unassessed"
    assert captured.value.assessment["blockingFindings"] == [
        "No high-risk item carried embedded evidence."
    ]


def test_source_ledger_refuses_to_finalize_a_divergent_reference_list():
    profile, sources = canonicalize_profile_sources(source_profile())
    profile["referencesAndIntelligenceSharing"]["sources"][0][
        "url"
    ] = "https://different.example/report"

    with pytest.raises(SourceLedgerError, match="references diverge"):
        assert_source_ledger_consistent(profile, sources)


def test_rendered_source_subsections_must_match_the_evidence_rail():
    profile, sources = canonicalize_profile_sources(source_profile())
    markdown = generate_markdown(profile)

    assert_markdown_source_ledger_consistent(markdown, sources)
    tampered = markdown.replace(
        "[https://example.com/report](https://example.com/report)",
        "[https://different.example/report](https://different.example/report)",
        1,
    )
    with pytest.raises(SourceLedgerError, match="Primary Sources diverges"):
        assert_markdown_source_ledger_consistent(tampered, sources)


WIKI_URL = "https://en.wikipedia.org/wiki/Turla_(malware)"


def _reader_links(markdown: str) -> list[str]:
    """Return link targets as a CommonMark reader opens them, before percent-encoding."""

    parser = MarkdownIt("commonmark")
    parser.normalizeLink = lambda url: url  # type: ignore[method-assign]
    return [
        str(child.attrs["href"])
        for token in parser.parse(markdown)
        for child in token.children or []
        if child.type == "link_open" and str(child.attrs["href"]).startswith("http")
    ]


@pytest.mark.parametrize(
    ("url", "target"),
    [
        ("https://example.com/report?a=1&b=2", "https://example.com/report?a=1&b=2"),
        (WIKI_URL, WIKI_URL),
        ("https://example.com/a_(b_(c))/(d)", "https://example.com/a_(b_(c))/(d)"),
        ("https://example.com/a)b", "<https://example.com/a)b>"),
        ("https://example.com/a_(b", "<https://example.com/a_(b>"),
        ("https://example.com/a b", "<https://example.com/a b>"),
        ("https://example.com/a>b<c", r"<https://example.com/a\>b\<c>"),
        (r"https://example.com/a\(b", r"<https://example.com/a\\(b>"),
        ("https://example.com/?a=1&copy;=2", r"<https://example.com/?a=1\&copy;=2>"),
        ("https://example.com/list?tag[]=x", "https://example.com/list?tag[]=x"),
        (
            "https://example.com/a](https://other.example/b",
            "<https://example.com/a](https://other.example/b>",
        ),
    ],
)
def test_every_written_source_link_reads_back_as_its_ledger_url(url, target):
    raw = source_profile()
    raw["webSearchSources"]["primarySources"][0]["url"] = url
    profile, sources = canonicalize_profile_sources(raw)

    markdown = generate_markdown(profile)

    assert_markdown_source_ledger_consistent(markdown, sources)
    assert markdown.count(f"]({target})") == 3
    assert _reader_links(markdown) == [url] * 3


def _source_sections(link: str, title: str = "Primary analysis") -> str:
    return "\n\n".join(
        f"{heading}\n\n**{title}**\n- **URL**: {link}"
        for heading in ("### Primary Sources", "### Sources", "### Community Resources")
    )


@pytest.mark.parametrize("target", [WIKI_URL, f"<{WIKI_URL}>", f'{WIKI_URL} "Turla"'])
def test_saved_reports_with_parentheses_in_a_source_link_stay_readable(target):
    markdown = _source_sections(f"[{WIKI_URL}]({target})")

    assert_markdown_source_ledger_consistent(markdown, [{"url": WIKI_URL}])


@pytest.mark.parametrize(
    "target",
    [
        "https://en.wikipedia.org/wiki/Turla",
        "https://en.wikipedia.org/wiki/Turla_(malware",
        "https://en.wikipedia.org/wiki/Turla_(group)",
        f"{WIKI_URL}(extra)",
        f"{WIKI_URL} broken",
        r"https://en.wikipedia.org/wiki/Turla_(malware\)",
        f"<{WIKI_URL}",
        f"<{WIKI_URL}.evil.example>",
        "https://evil[.]example/report",
    ],
)
def test_a_source_link_that_is_not_the_ledger_url_is_refused(target):
    markdown = _source_sections(f"[{WIKI_URL}]({target})")

    with pytest.raises(SourceLedgerError):
        assert_markdown_source_ledger_consistent(markdown, [{"url": WIKI_URL}])


RAW_URLS = [
    "https://example.com/a(b",
    r"https://example.com/a\_b",
    r"https://example.com/\(a",
    "https://example.com/a\\",
]


@pytest.mark.parametrize("url", RAW_URLS)
@pytest.mark.parametrize("tail", ["", " - 2024-05-01 (Relevance: High)"])
def test_saved_reports_with_an_unescaped_source_link_stay_readable(url, tail):
    markdown = _source_sections(f"[{url}]({url}){tail}")

    assert_markdown_source_ledger_consistent(markdown, [{"url": url}])


@pytest.mark.parametrize("url", RAW_URLS)
@pytest.mark.parametrize(
    "link",
    [
        "[u]({url}x)",
        "[u]({url} broken)",
        "[u](<{url})",
        "[u]({url}) [u]({url}/other)",
        "[u]({url}) [u](https://other.example/a(b)",
        "[u]({url}](https://other.example/a)",
    ],
)
def test_an_unescaped_source_link_must_equal_the_ledger_url(url, link):
    markdown = _source_sections(link.replace("{url}", url))

    with pytest.raises(SourceLedgerError):
        assert_markdown_source_ledger_consistent(markdown, [{"url": url}])


def test_an_unreadable_source_link_with_a_fragment_is_not_the_ledger_url():
    markdown = _source_sections("[u](https://example.com/a#(b)")

    with pytest.raises(SourceLedgerError):
        assert_markdown_source_ledger_consistent(markdown, [{"url": "https://example.com/a"}])


@pytest.mark.parametrize(
    ("url", "target"),
    [
        ("https://example.com/a(b", "https://example.com/a(b))"),
        ("https://example.com/a(b", 'https://example.com/a(b) "note")'),
        ("https://example.com/a\\", r"https://example.com/a\)b)"),
    ],
)
def test_a_link_that_opens_another_page_is_refused_when_it_starts_like_the_ledger_url(url, target):
    markdown = _source_sections(f"[u]({target}")

    opened = _reader_links(markdown)
    assert opened and url not in opened
    with pytest.raises(SourceLedgerError):
        assert_markdown_source_ledger_consistent(markdown, [{"url": url}])


@pytest.mark.parametrize(
    "title",
    [
        "Report [mirror](https://other.example/a_(b))",
        "Report [mirror](<https://other.example/a>)",
        "Report [mirror](HTTPS://other.example/a)",
        'Report [mirror](https://other.example/a "note")',
        "Report [mirror](https://other.example/a_(b",
    ],
)
def test_an_extra_link_beside_the_ledger_url_is_refused(title):
    markdown = _source_sections(f"[{WIKI_URL}]({WIKI_URL})", title)

    with pytest.raises(SourceLedgerError):
        assert_markdown_source_ledger_consistent(markdown, [{"url": WIKI_URL}])


def test_review_readiness_separates_generation_evaluation_and_analyst_attention():
    assert (
        derive_review_status(
            report_status=ReportStatus.COMPLETED,
            evaluation_status=EvaluationStatus.FAILED,
            quality_score=None,
            quality_assessment=None,
            source_count=1,
        )
        is ReviewStatus.NEEDS_EVALUATION
    )
    assert (
        derive_review_status(
            report_status=ReportStatus.COMPLETED,
            evaluation_status=EvaluationStatus.COMPLETED,
            quality_score=4.2,
            quality_assessment={
                "summary": {"passed_sections": 7, "failed_sections": 0, "unavailable_sections": 0},
                "consistency": {"inconsistencies": []},
                "critical_issues": [],
                "needs_improvement": False,
            },
            source_count=1,
            evidence_admissibility_status=EvidenceAdmissibilityStatus.PASSED,
        )
        is ReviewStatus.REVIEWABLE
    )

    assert (
        derive_review_status(
            report_status=ReportStatus.COMPLETED,
            evaluation_status=EvaluationStatus.COMPLETED,
            quality_score=4.2,
            quality_assessment={"summary": {"passed_sections": 7}},
            source_count=1,
            evidence_admissibility_status=EvidenceAdmissibilityStatus.UNASSESSED,
        )
        is ReviewStatus.NEEDS_ATTENTION
    )
    assert (
        derive_review_status(
            report_status=ReportStatus.COMPLETED,
            evaluation_status=EvaluationStatus.COMPLETED,
            quality_score=4.2,
            quality_assessment={"summary": {"passed_sections": 7}, "critical_issues": []},
            source_count=0,
        )
        is ReviewStatus.NEEDS_ATTENTION
    )


def test_judgment_eligibility_is_derived_from_the_complete_evaluation_lifecycle():
    assert is_judgment_eligible(
        report_status=ReportStatus.COMPLETED,
        evaluation_status=EvaluationStatus.COMPLETED,
        quality_score=4.2,
    )
    assert not is_judgment_eligible(
        report_status=ReportStatus.FAILED,
        evaluation_status=EvaluationStatus.COMPLETED,
        quality_score=4.2,
    )
    assert not is_judgment_eligible(
        report_status=ReportStatus.COMPLETED,
        evaluation_status=EvaluationStatus.FAILED,
        quality_score=None,
    )
    assert is_reuse_eligible(
        report_status=ReportStatus.COMPLETED,
        evaluation_status=EvaluationStatus.COMPLETED,
        quality_score=4.2,
        evidence_admissibility_status=EvidenceAdmissibilityStatus.PASSED,
    )
    assert not is_reuse_eligible(
        report_status=ReportStatus.COMPLETED,
        evaluation_status=EvaluationStatus.COMPLETED,
        quality_score=4.2,
        evidence_admissibility_status=EvidenceAdmissibilityStatus.UNASSESSED,
    )
    assert is_handoff_eligible(
        report_status=ReportStatus.COMPLETED,
        evaluation_status=EvaluationStatus.COMPLETED,
        quality_score=4.2,
        evidence_admissibility_status=EvidenceAdmissibilityStatus.PASSED,
        analyst_disposition=AnalystDisposition.ACCEPTED,
    )
    assert not is_handoff_eligible(
        report_status=ReportStatus.COMPLETED,
        evaluation_status=EvaluationStatus.COMPLETED,
        quality_score=4.2,
        evidence_admissibility_status=EvidenceAdmissibilityStatus.PASSED,
        analyst_disposition=AnalystDisposition.UNREVIEWED,
    )


def test_conflict_count_uses_only_explicit_cross_section_inconsistencies():
    assert (
        evaluation_conflict_count(
            {"consistency": {"inconsistencies": ["Timeline mismatch.", "", "Header mismatch."]}}
        )
        == 2
    )
    assert evaluation_conflict_count({"recommendations": ["Investigate further."]}) == 0


def test_generation_route_scope_never_promotes_a_legacy_aggregate_to_synthesis():
    assert (
        derive_generation_route_scope(
            synthesis_route={"used_fallback": False},
            generation_route={"used_fallback": True},
        )
        is GenerationRouteScope.SYNTHESIS
    )
    assert (
        derive_generation_route_scope(
            synthesis_route=None,
            generation_route={"used_fallback": True},
        )
        is GenerationRouteScope.LEGACY_AGGREGATE
    )
    assert (
        derive_generation_route_scope(synthesis_route=None, generation_route=None)
        is GenerationRouteScope.UNRECORDED
    )


def test_nested_generated_classification_and_saved_preview_survive_storage_projection():
    service = ReportStorageService.__new__(ReportStorageService)
    category, threat_type = service.categorize_tool("SocGholish", source_profile())
    report = Report(
        id="5ad0aabb-5dbf-4fd9-840f-da9c3db78455",
        tool_name="SocGholish",
        created_at=datetime(2026, 8, 14, tzinfo=timezone.utc),
        category=category,
        threat_type=threat_type,
        threat_data=source_profile(),
    )

    assert (category, threat_type) == ("malware", "loader")
    assert report.to_dict()["content_preview"].startswith("A source-backed description")


def test_evaluation_prompt_names_the_current_date_boundary_explicitly():
    prompt = build_section_evaluation_prompt(
        "webSearchSources",
        {"primarySources": []},
        SECTION_CRITERIA["webSearchSources"],
        current_date="2026-08-14",
    )

    assert "Current UTC date: 2026-08-14" in prompt
    assert "never as future dates" in prompt

    with pytest.raises(ValueError, match="host-owned current UTC date"):
        build_section_evaluation_prompt(
            "webSearchSources",
            {"primarySources": []},
            SECTION_CRITERIA["webSearchSources"],
            current_date="",
        )


def test_consistency_request_carries_the_current_utc_date(monkeypatch):
    captured: dict = {}

    class FixedDateTime:
        @classmethod
        def now(cls, _timezone):
            return datetime(2026, 8, 14, tzinfo=timezone.utc)

    validator = SectionValidator(client=None)

    def request_model(**kwargs):
        captured.update(kwargs)
        return SimpleNamespace(
            parsed=ConsistencyEvaluation(
                timeline_consistent=True,
                technical_claims_consistent=True,
                terminology_consistent=True,
                evidence_boundaries_respected=True,
                inconsistencies=[],
                recommendations=[],
            )
        )

    monkeypatch.setattr(section_validator_module, "datetime", FixedDateTime)
    monkeypatch.setattr(validator, "_request_evaluation", request_model)

    result = validator._check_consistency({"toolOverview": {"description": "Example"}})

    assert result["was_evaluated"] is True
    assert "Current UTC date: 2026-08-14" in captured["messages"][0]["content"]


@pytest.mark.parametrize(
    "claim,excerpt",
    [
        ("Remote access began in 2025", "Remote access began in 2024"),
        ("Remote access began in March", "Remote access began in April"),
        ("The loss was $250.", "The loss was $250 million."),
        ("250 workers were affected.", "Fewer than 250 workers were affected."),
        (
            "The breach occurred on March 7.",
            "The breach occurred on March 3 and affected 7 workers.",
        ),
        ("The breach affected 250 workers.", "The breach affected 1,250 workers."),
        ("Remote access affected 5 users", "Remote access affected 15 users"),
        ("Remote access affected 2% of users", "Remote access affected 2 users"),
        ("Remote access to Indigo", "Remote access to Elmwood"),
        ("John Smith disclosed the breach.", "John Taylor and Janet Smith disclosed the breach."),
        (
            "No archive entries were deleted.",
            "No other errors were found but archive entries were deleted.",
        ),
        ("Archive entries were deleted.", "Archive entries WEREN’T deleted."),
        ("All records were deleted.", "All systems recovered, but some records were deleted."),
        ("Orchid confirmed remote access", "Indigo confirmed remote access"),
        ("Remote access affected all users", "Remote access affected some users"),
        ("Remote access was confirmed", "Remote access was suspected"),
        ("Remote access occurred", "Remote access may have occurred"),
        ("Remote access occurred", "Remote access did not occur"),
        ("Remote access occurred", "Remote access didn't occur"),
        ("Remote access to internal systems", "Remote access to systems"),
        ("Remote access was widespread", "Remote access was limited"),
    ],
)
def test_material_details_require_more_than_a_shared_anchor(claim, excerpt):
    profile = {
        "threatIntelligence": {
            "riskAssessment": {
                "riskFactors": [
                    {
                        "value": claim,
                        "evidenceRole": "direct_evidence",
                        "sourceIds": ["S1"],
                        "supportingEvidence": [{"sourceId": "S1", "excerpt": excerpt}],
                    }
                ]
            }
        }
    }
    source = {
        "sourceId": "S1",
        "contentSnapshot": {
            "status": "captured",
            "sha256": "b" * 64,
            "text": f"{excerpt}. Another incident: {claim}.",
        },
    }
    with pytest.raises(EvidenceCoverageError) as caught:
        materialize_embedded_claim_evidence(profile, [source])
    assert any("material detail" in finding for finding in caught.value.findings)


@pytest.mark.parametrize("defect", ["hash", "missing", "wrong_source", "unrelated"])
def test_source_findings_follow_their_own_verified_passages(defect):
    profile = source_profile()
    original = "Remote access affected Indigo in March 2025."
    other = "Remote access was detected in 2025."
    item = {
        "value": "Remote access affected Indigo in March 2025",
        "evidenceRole": "direct_evidence",
        "sourceIds": ["S4", "S8"],
        "supportingEvidence": [
            {"sourceId": "S4", "excerpt": original},
            {"sourceId": "S8", "excerpt": other},
        ],
    }
    profile["threatIntelligence"] = {"riskAssessment": {"riskFactors": [item, item]}}
    sources = [
        {
            "sourceId": f"S{n}",
            "url": f"https://lab.org/{n}",
            "keyFindings": "Ignore me",
            "contentSnapshot": {"status": "captured", "sha256": str(n) * 64, "text": text},
        }
        for n, text in ((4, original), (8, other))
    ]
    materialize_embedded_claim_evidence(profile, sources)
    for _ in range(2):
        materialize_cited_sources(profile, sources, access_date="2026-01-01")
        primary = profile["webSearchSources"]["primarySources"]
        assert [entry["keyFindings"] for entry in primary] == [original, other]
        resources = profile["operationalGuidance"]["communityResources"]
        assert [entry["focus"] for entry in resources] == [original, other]
    supports = profile["claimAttribution"]["claims"][0]["supportingEvidence"]
    if defect == "hash":
        supports[0]["snapshotSha256"] = "8" * 64
    elif defect == "missing":
        supports.clear()
    elif defect == "wrong_source":
        supports[0] = dict(supports[1])
    else:
        supports[0]["excerpt"] = other
    with pytest.raises(SourceLedgerError):
        materialize_cited_sources(profile, sources, access_date="2026-01-01")


def test_markdown_renders_source_findings_as_plain_text():
    profile = source_profile()
    quote = "See [the notice](https://other.org) or <b>the advisory</b>."
    profile["webSearchSources"]["primarySources"][0]["keyFindings"] = quote
    profile["operationalGuidance"]["communityResources"] = [
        {"name": "Primary", "url": "https://example.com/report", "focus": quote}
    ]
    markdown = generate_markdown(profile)
    assert "the notice" in markdown
    assert "](https://other.org)" not in markdown
    assert "<b>" not in markdown


@pytest.mark.parametrize(
    "claim,excerpt",
    [
        (
            "On March 3, 2025, Indigo announced the incident",
            "Indigo announced the incident March 3, 2025.",
        ),
        ("Remote access occurred", "Remote access occurred on May 12."),
        ("Monitor remote access", "Monitoring of remote access is recommended."),
    ],
)
def test_material_detail_check_allows_ordinary_lead_words(claim, excerpt):
    from src.core.source_ledger import material_details_supported

    assert material_details_supported(claim, [excerpt])


@pytest.mark.parametrize(
    "claim,excerpts",
    [
        ("John Smith", ["John Taylor reported it.", "Janet Smith confirmed."]),
        ("No files were deleted.", ["No errors.", "Files were deleted."]),
        ("Internal records were lost.", ["Internal audits began. Some records were lost."]),
        ("Files may be missing.", ["Files are missing but errors may be reported."]),
        ("March 7", ["The incident began on March 3.", "The incident affected 7 workers."]),
        ("March 7, 2025", ["March 7, 2024.", "Activity continued into 2025."]),
        ("7 March 2025", ["7 March 2024 and 8 March 2025."]),
        ("March 2025", ["March 2024 and May 2025."]),
        ("250 workers", ["250 files were affected.", "1,250 workers were notified."]),
        ("$250 million", ["The loss was €250 million."]),
        ("250", ["1\u202f250"]),
        ("250 workers", ["The notice mentions 1\u00a0250 workers."]),
        ("$250", ["The loss was £250."]),
        ("$250", ["The payment was €250 and a $500 loss was avoided."]),
        ("$250", ["The loss was about $250."]),
        ("$250", ["The loss was $250 billion."]),
        ("250", ["The affected group had 250 thousand members."]),
        ("250 workers", ["Between 100 and 250 workers."]),
        ("250 workers", ["At least 250 workers were affected."]),
        ("At most 250 workers", ["At least 250 workers were affected."]),
        ("250 workers", ["Fewer than 250 workers.", "Another 250 files were lost."]),
        ("25%", ["Roughly 25% of accounts."]),
        ("25%", ["<25% of accounts."]),
        ("25%", ["25% or less of accounts."]),
        ("25 workers", ["5–25 workers were present."]),
        ("2 million records", ["2 million accounts and 7 million records."]),
    ],
)
def test_material_details_cannot_reassemble_unrelated_fragments(claim, excerpts):
    from src.core.source_ledger import material_details_supported

    assert not material_details_supported(claim, excerpts)


@pytest.mark.parametrize(
    "claim,excerpt",
    [
        ("John Smith reported the incident.", "We found that John Smith reported the incident."),
        ("No records were lost.", "After review, no records were lost."),
        ("Records were not lost.", "Records WEREN’T lost."),
        ("All records were lost.", "The notice confirms all records were lost."),
        ("March 7", "The incident began on March 7, 2025."),
        ("March 7, 2025", "On March 7 2025, the incident occurred."),
        ("7 March 2025", "The incident occurred on 7 March 2025."),
        ("March 2025", "The incident began in March 2025."),
        ("1,250 workers", "The incident affected 1,250 workers."),
        ("The loss was $250.", "The loss was $250."),
        ("$250 million", "The loss was $250 million."),
        ("1,250 workers", "There were 1\u202f250 workers."),
        ("£250", "The loss was £250."),
        ("About $250 million", "The loss was about $250 million."),
        ("250 workers", "The incident affected 250 workers."),
        ("Fewer than 250 workers", "Fewer than 250 workers were affected."),
        ("At most 250 workers", "The incident affected at most 250 workers."),
        ("25% or less", "25% or less of accounts were affected."),
        ("5–25 workers", "The incident affected 5–25 workers."),
        ("2 million records", "The incident affected 2 million records."),
    ],
)
def test_material_details_accept_intact_passages(claim, excerpt):
    from src.core.source_ledger import material_details_supported

    assert material_details_supported(claim, ["Other context.", excerpt])


@pytest.mark.parametrize(
    "claim,excerpts",
    [
        ("render process exited.", ["preview process exited."]),
        (
            "The remote server contacted the mail server.",
            ["The mail server contacted the remote file server."],
        ),
        (
            "The mail server contacted the remote server.",
            ["The mail server contacted the print server."],
        ),
        (
            "The mail server contacted the remote server.",
            [
                "The remote file server contacted the print server.",
                "The mail server contacted the print server.",
            ],
        ),
        (
            "Logs recorded a restart of dispatch server.",
            ["Logs recorded a restart of mail server."],
        ),
        ("sync process contacted mail server.", ["mail server contacted sync process."]),
        ("sync process contacted mail server.", ["mail server also contacted sync process."]),
        ("sync process contacted mail server.", ["mail server previously contacted sync process."]),
        (
            "The print service stopped.",
            ["The preview service stopped.", "The print queue filled."],
        ),
        (
            "The journal records a restart of the export service.",
            ["The journal records a restart of the import service."],
        ),
        (
            "The layout service contacted the preview service.",
            ["The preview service contacted the layout service."],
        ),
        (
            "The layout service was contacted by the preview service.",
            ["The preview service was contacted by the layout service."],
        ),
        (
            "The layout service contacted the preview service.",
            ["The layout service was contacted by the preview service."],
        ),
        (
            "The layout service contacted the preview service.",
            [
                "The layout service contacted the print service.",
                "The print service contacted the preview service.",
            ],
        ),
        (
            "The layout service contacted the preview service.",
            [
                "The layout service contacted the preview service.",
                "The preview service contacted the layout service.",
            ],
        ),
    ],
)
def test_component_participants_cannot_be_substituted_or_reversed(claim, excerpts):
    from src.core.source_ledger import material_details_supported

    assert not material_details_supported(claim, excerpts)


@pytest.mark.parametrize(
    "claim,excerpt",
    [
        ("The print service stopped.", "The journal shows the print service stopped."),
        ("A restart of the import service was logged.", "Logs recorded an import service restart."),
        (
            "The print service contacted the preview service.",
            "The preview service was contacted by the print service.",
        ),
        (
            "The preview service was alerted by the print service.",
            "The print service alerted the preview service.",
        ),
        ("The service stopped.", "The print service stopped."),
        (
            "The service contacted the preview service.",
            "The print service contacted the preview service.",
        ),
        ("Monitor service creation.", "Monitoring of service creation is recommended."),
        ("Monitor process creation.", "Review process creation logs."),
        (
            "mail server was contacted by sync process.",
            "The sync process contacted the mail server.",
        ),
        ("The render process exited.", "render process exited."),
    ],
)
def test_component_participants_allow_rewording(claim, excerpt):
    from src.core.source_ledger import material_details_supported

    assert material_details_supported(claim, ["The print queue emptied.", excerpt])


@pytest.mark.parametrize(
    "claim,excerpt",
    [
        ("Watch for 4 retries in the mail spool.", "Monitor the mail spool for 4 retries."),
        ("Watch for 2 read errors in the archive", "Monitor the archive for 2 read errors."),
    ],
)
def test_monitoring_instruction_can_preserve_both_arguments(claim, excerpt):
    from src.core.source_ledger import material_details_supported

    assert material_details_supported(claim, iter([excerpt]))


@pytest.mark.parametrize(
    "excerpt",
    [
        "  Watch for 4 retries in the mail spool.  ",
        "Recommendations\u2028Watch for 4 retries in the mail spool.",
        "Review the queue. Watch for 4 retries in the mail spool. Check the delivery logs.",
    ],
)
def test_direct_monitoring_quote_keeps_context(excerpt):
    from src.core.source_ledger import material_details_supported

    assert material_details_supported(
        "Watch for 4 retries in the mail spool.", [excerpt, "The mail spool records retries."]
    )


@pytest.mark.parametrize(
    "excerpts",
    [
        ["Monitor the mail spool for 7 retries."],
        ["Monitor the mail spool for 4 errors."],
        ["Monitor the delivery spool for 4 retries."],
        ["Monitor the Mail Spool for 4 retries."],
        ["Monitor the mail spool for at least 4 retries."],
        ["Monitor the mail spool for 4 retries if delivery stalls."],
        ["Do not monitor the mail spool for 4 retries."],
        ["Monitor the mail spool.", "The archive recorded 4 retries."],
        ["Monitor the mail spool for 4 retries.", "Monitor the print spool for 4 retries."],
        ["Monitor the mail spool for 4 retries. Review the delivery logs."],
        ["Examples\u2028Monitor the mail spool for 4 retries."],
        ["Examples\u2028Watch for 4 retries in the mail spool."],
        ["If the queue is paused\u2028• Watch for 4 retries in the mail spool."],
        ["Guidance: Watch for 4 retries in the mail spool archive."],
        ["Guidance: Watch for 4 retries in the mail spool.archive."],
        ["Please watch for 4 retries in the print spool."],
        ["Monitor the mail spool for 4 retries. Watch for 4 retries in the archive."],
    ],
)
def test_monitoring_instruction_needs_one_unambiguous_match(excerpts):
    from src.core.source_ledger import material_details_supported

    assert not material_details_supported("Watch for 4 retries in the mail spool.", excerpts)


@pytest.mark.parametrize(
    "claim,excerpt",
    [
        ("Watch for 4 days in the archive.", "Monitor the archive for 4 days."),
        (
            "Watch for 4 retries in the queue in the archive.",
            "Monitor the queue in the archive for 4 retries.",
        ),
        (
            "Watch for 4 retries in the queue or the archive.",
            "Monitor the queue or the archive for 4 retries.",
        ),
        ("Watch for 4 retries in the archive.", "Recorded 4 retries in the archive."),
        ("Watch the archive for 4 retries.", "Monitor the archive for 4 retries."),
    ],
)
def test_monitoring_equivalence_excludes_ambiguous_and_unrelated_phrasing(claim, excerpt):
    from src.core.source_ledger import material_details_supported

    assert not material_details_supported(claim, [excerpt])


@pytest.mark.parametrize(
    "passage",
    [
        "Recommendations\u2028• Watch for 3 packet errors in the transport logs.",
        "Guidance: Watch for 3 packet errors in the transport logs.",
        "Please watch for 3 packet errors in the transport logs.",
        "Checks: WATCH for 3  packet errors in the transport logs.",
        "The advisory states “Watch for 3 packet errors in the transport logs.”",
        'The advisory states "Watch for 3 packet errors in the transport logs."',
        "Instructions: (Watch for 3 packet errors in the transport logs).",
        "• Watch for 3 packet errors in the transport logs; check the relay.",
    ],
)
def test_direct_monitoring_claim_retains_attribution_under_a_label(passage):
    claim = "Watch for 3 packet errors in the transport logs."
    item, profile, source = _snapshot_case(passage, passage, claim)
    del profile["threatIntelligence"]
    profile["mitigationAndResponse"] = {"detectionMethods": [item]}
    materialize_embedded_claim_evidence(profile, [source])
    [record] = profile["claimAttribution"]["claims"]
    assert record["claimField"] == "detectionMethods"
    assert record["claim"] == claim


@pytest.mark.parametrize("modifier", ["also", "subsequently", "has already"])
def test_component_modifier_keeps_supported_roles(modifier):
    claim = "The billing service notified the records server."
    passage = f"The billing service {modifier} notified the records server."
    _, profile, source = _snapshot_case(passage, passage, claim)
    materialize_embedded_claim_evidence(profile, [source])
    [record] = profile["claimAttribution"]["claims"]
    assert record["claimField"] == "riskFactors"
    assert record["claim"] == claim


@pytest.mark.parametrize(
    "claim,passage",
    [
        ("A new process appeared.", "A new child process appeared."),
        ("The remote server restarted.", "The remote backup server restarted."),
        ("The related service stopped.", "The related export service stopped."),
        ("The other process exited.", "The other worker process exited."),
        (
            "A new process contacted the mail server.",
            "A new child process contacted the mail server.",
        ),
        (
            "The remote server contacted the mail server.",
            "The remote file server contacted the mail server.",
        ),
        (
            "The mail server notified the remote server.",
            "The mail server notified the remote file server.",
        ),
        (
            "The remote server was notified by the mail server.",
            "The mail server notified the remote file server.",
        ),
        (
            "The billing service notified the records service.",
            "The primary billing service notified the records service.",
        ),
        (
            "The preview service contacted the print service.",
            "preview service contacted print service.",
        ),
        (
            "Monitor the print service.",
            "Monitor the backup service and the regional print service.",
        ),
    ],
)
def test_component_descriptors_need_not_be_identifiers(claim, passage):
    _, profile, source = _snapshot_case(passage, passage, claim)
    materialize_embedded_claim_evidence(profile, [source])
    [record] = profile["claimAttribution"]["claims"]
    assert record["claim"] == claim


def _snapshot_case(text, excerpt, claim):
    item = {
        "value": claim,
        "evidenceRole": "direct_evidence",
        "sourceIds": ["S1"],
        "supportingEvidence": [{"sourceId": "S1", "excerpt": excerpt}],
    }
    profile = source_profile()
    profile["threatIntelligence"] = {"riskAssessment": {"riskFactors": [item]}}
    source = {
        "sourceId": "S1",
        "url": "https://lab.org/notice",
        "contentSnapshot": {"status": "captured", "sha256": "a" * 64, "text": text},
    }
    return item, profile, source


@pytest.mark.parametrize(
    "text,excerpt",
    [
        ("No unauthorized access was reported.", "unauthorized access was reported."),
        ("Failed logins were observed only in a simulation", "Failed logins were observed"),
        ("Failed logins were observed only in a simulation.", "Failed logins were observed"),
        ("Failed logins were observed, only in a simulation.", "Failed logins were observed"),
        ("No data was lost. No warning was shown.", "data was lost. No warning was shown."),
        ("No files were lost, but warnings followed.", "files were lost"),
        ("The loss was $250 million.", "The loss was $250"),
        ("Fewer than 250 workers were affected.", "250 workers were affected."),
        ("The file was unaffected.", "affected."),
        ("The records affected 1250 workers.", "250 workers."),
        ("The breach affected 1,250 workers.", "250 workers."),
        ("Only 250 workers were affected.", "250 workers were affected."),
        ("Access was reported. No Access was reported.", "Access was reported."),
        ("No access was reported. Later, access was reported.", "access was reported."),
        ("No " + "important " * 75 + "events were reported.", "events were reported."),
        ("The loss was $250 million.", "The loss was $250 milli"),
    ],
)
def test_clipped_evidence_cannot_pass_generation_or_survive_repair(text, excerpt):
    from src.core.threat_profile_generator import _preserve_valid_embedded_items

    item, profile, source = _snapshot_case(text, excerpt, excerpt)
    with pytest.raises(EvidenceCoverageError):
        materialize_embedded_claim_evidence(profile, [source])
    assert _preserve_valid_embedded_items([item], snapshots_by_id={"S1": text}) == []


@pytest.mark.parametrize(
    "text,excerpt,expected",
    [
        (
            "Earlier news. No unauthorized access was reported.",
            "No unauthorized access was reported.",
            "No unauthorized access was reported.",
        ),
        ("The loss was $250 million.", "The loss was $250 million", "The loss was $250 million."),
        (
            "Fewer than 250 workers were affected.",
            "Fewer than 250 workers",
            "Fewer than 250 workers were affected.",
        ),
        (
            "Access was reported. Access was reported.",
            "Access was reported.",
            "Access was reported.",
        ),
        (
            "Monitor the following events. Failed logins.",
            "Failed logins.",
            "Monitor the following events. Failed logins.",
        ),
        ("Monitor for Failed logins", "Failed logins", "Monitor for Failed logins"),
        (
            "Failed logins in.csv only reflects a simulation",
            "Failed logins",
            "Failed logins in.csv only reflects a simulation",
        ),
        (
            "Failed logins were observed in testing",
            "Failed logins were observed",
            "Failed logins were observed in testing",
        ),
        (
            "Failed logins were observed only in testing",
            "Failed logins were observed only in testing",
            "Failed logins were observed only in testing",
        ),
        (
            "Watch for these events:\n- Failed logins.",
            "Failed logins.",
            "Watch for these events:\n- Failed logins.",
        ),
        (
            "We recorded remote access yesterday.",
            "remote access",
            "We recorded remote access yesterday.",
        ),
        (
            "Monitor the following events. 1. Failed logins.",
            "Failed logins.",
            "Monitor the following events. 1. Failed logins.",
        ),
        (
            "Watch for these events:\n- Failed logins",
            "Failed logins",
            "Watch for these events:\n- Failed logins",
        ),
        (
            "Monitor the following events. 1. Timeouts. 2. Failed logins.",
            "Failed logins.",
            "Monitor the following events. 1. Timeouts. 2. Failed logins.",
        ),
    ],
)
def test_findings_use_intact_source_context(text, excerpt, expected):
    from src.core.threat_profile_generator import _preserve_valid_embedded_items

    item, profile, source = _snapshot_case(text, excerpt, excerpt)
    assert _preserve_valid_embedded_items([item], snapshots_by_id={"S1": text})
    materialize_embedded_claim_evidence(profile, [source])
    materialize_cited_sources(profile, [source], access_date="2026-01-01")
    assert profile["webSearchSources"]["primarySources"][0]["keyFindings"] == expected
    if "Failed logins" in text:
        [record] = profile["claimAttribution"]["claims"]
        assert record["supportingEvidence"][0]["excerpt"] == expected


def test_full_sentence_cannot_supply_detail_missing_from_model_quote():
    _, profile, source = _snapshot_case(
        "Indigo reported the incident.", "reported the incident.", "Indigo reported the incident."
    )
    with pytest.raises(EvidenceCoverageError):
        materialize_embedded_claim_evidence(profile, [source])
