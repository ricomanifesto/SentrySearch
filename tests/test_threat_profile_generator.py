from copy import deepcopy
from hashlib import sha256
import json
from threading import Barrier
from types import SimpleNamespace

import httpx
import pytest
from pydantic import ValidationError

from src.core.openrouter_client import ModelClient
from src.core.section_validator import SectionValidator
from src.core.parallel_section_validator import ParallelSectionValidator
from src.core.markdown_generator import generate_markdown
from src.core.threat_profile_generator import (
    ThreatProfileGenerator,
    _operational_synthesis_sources,
)
from src.domain.reports import GenerationProgress, GenerationStage
from src.core.threat_profile_schema import (
    EmbeddedEvidenceCorrection,
    ThreatProfile,
    attest_profile_sources,
    parse_embedded_evidence_correction,
    parse_threat_profile_response,
)
from src.core.source_ledger import CLAIM_CLASS_SELECTORS
from tests.test_llm_evaluation import evaluated_section


def generated_embedded_profile(profile: dict) -> dict:
    """Convert the retained profile fixture into the current model-output shape."""

    generated = deepcopy(profile)
    attribution = generated.pop("claimAttribution")
    for claim in attribution["claims"]:
        selected = generated
        for field_name in CLAIM_CLASS_SELECTORS[claim["claimClass"]][claim["claimField"]]:
            selected = selected[field_name]
        claim_index = claim["claimIndex"]
        value = selected[claim_index]
        source_ids = list(claim["sourceIds"])
        selected[claim_index] = {
            "value": value,
            "evidenceRole": claim["evidenceRole"],
            "sourceIds": source_ids,
            "supportingEvidence": [
                {"sourceId": source_id, "excerpt": value} for source_id in source_ids
            ],
        }
    return generated


def generated_evidence_correction(profile: dict) -> dict:
    """Project the fixture's embedded arrays into the bounded correction shape."""

    def without_source_ids(item: dict) -> dict:
        projected = deepcopy(item)
        projected.pop("sourceIds")
        return projected

    def first_item(fields: dict, names: tuple[str, ...]) -> tuple[str, dict]:
        for name in names:
            if fields[name]:
                return name, without_source_ids(fields[name][0])
        raise AssertionError("Fixture must include every required evidence class")

    forensic_field, forensic_item = first_item(
        profile["forensicArtifacts"],
        (
            "fileSystemArtifacts",
            "registryArtifacts",
            "networkArtifacts",
            "memoryArtifacts",
            "logArtifacts",
        ),
    )
    indicators = {
        **profile["detectionAndMitigation"]["iocs"],
        "behavioralIndicators": profile["detectionAndMitigation"]["behavioralIndicators"],
    }
    indicator_field, indicator_item = first_item(
        indicators,
        ("hashes", "domains", "ips", "urls", "filenames", "behavioralIndicators"),
    )
    mitigation_field, mitigation_item = first_item(
        profile["mitigationAndResponse"],
        ("preventiveMeasures", "detectionMethods", "responseActions", "recoveryGuidance"),
    )
    return {
        "riskFactor": without_source_ids(
            profile["threatIntelligence"]["riskAssessment"]["riskFactors"][0]
        ),
        "forensicArtifact": {"claimField": forensic_field, **forensic_item},
        "detectionIndicator": {"claimField": indicator_field, **indicator_item},
        "mitigationAction": {"claimField": mitigation_field, **mitigation_item},
    }


def test_evidence_correction_schema_requires_each_claim_class():
    schema = EmbeddedEvidenceCorrection.model_json_schema()

    assert schema["required"] == [
        "riskFactor",
        "forensicArtifact",
        "detectionIndicator",
        "mitigationAction",
    ]
    assert '"sourceIds"' not in json.dumps(schema)
    assert '"supportingEvidence"' in json.dumps(schema)
    assert '"maxLength": 600' in json.dumps(schema)
    assert '"maxLength": 1000' in json.dumps(schema)
    assert '"maxItems": 1' in json.dumps(schema)


@pytest.mark.parametrize(
    ("item", "field", "value", "error_type"),
    [
        ("riskFactor", "evidenceRole", "direct", "literal_error"),
        ("riskFactor", "claimField", "risk", "extra_forbidden"),
        ("forensicArtifact", "claimField", "name", "literal_error"),
        ("detectionIndicator", "claimField", "description", "literal_error"),
        ("mitigationAction", "claimField", "remediation", "literal_error"),
    ],
)
def test_evidence_correction_rejects_invented_labels(
    threat_profile_data, item, field, value, error_type
):
    correction = generated_evidence_correction(generated_embedded_profile(threat_profile_data))
    correction[item][field] = value
    response = SimpleNamespace(content=[SimpleNamespace(type="text", text=json.dumps(correction))])

    with pytest.raises(ValidationError) as exc:
        parse_embedded_evidence_correction(response)

    assert [(error["loc"], error["type"]) for error in exc.value.errors()] == [
        ((item, field), error_type)
    ]


def test_structured_profile_defaults_absent_optional_references(threat_profile_data):
    profile = generated_embedded_profile(threat_profile_data)
    profile["referencesAndIntelligenceSharing"].pop("additionalReferences")

    parsed = ThreatProfile.model_validate(profile)

    assert parsed.references_and_intelligence_sharing.additional_references == []


def test_structured_synthesis_catalog_exposes_only_captured_operational_sources():
    sources = [
        {
            "sourceId": "S1",
            "evidencePurpose": "operational",
            "contentSnapshot": {
                "status": "captured",
                "text": "Operational report",
                "sha256": "a" * 64,
            },
        },
        {
            "sourceId": "S2",
            "evidencePurpose": "context_only",
            "contentSnapshot": {
                "status": "captured",
                "text": "Context document",
                "sha256": "b" * 64,
            },
        },
        {
            "sourceId": "S3",
            "evidencePurpose": "operational",
            "contentSnapshot": {
                "status": "unavailable",
                "text": None,
                "sha256": None,
            },
        },
    ]

    eligible = _operational_synthesis_sources(sources)

    assert [source["sourceId"] for source in eligible] == ["S1"]


@pytest.fixture(autouse=True)
def captured_research_sources(monkeypatch):
    """Keep generator tests deterministic at the new source-capture boundary."""

    text = (
        "Remote access. example.exe. HTTPS callbacks. Process creation. "
        "Unexpected service creation. Application control. Monitor service creation. "
        "Isolate affected host. Rebuild compromised systems. "
        "Example Threat malware analysis and mitigation. No unauthorized access was reported."
    )
    digest = sha256(text.encode()).hexdigest()

    def capture(sources):
        return [
            {
                **dict(source),
                "contentSnapshot": {
                    "status": "captured",
                    "capturedAt": "2026-08-15T12:00:00+00:00",
                    "finalUrl": source["url"],
                    "contentType": "text/plain",
                    "sha256": digest,
                    "text": text,
                    "pageAge": source.get("page_age"),
                },
            }
            for source in sources
        ]

    monkeypatch.setattr(
        "src.core.threat_profile_generator.capture_source_snapshots",
        capture,
    )
    monkeypatch.setattr(
        "src.core.threat_profile_generator.classify_research_sources",
        lambda sources: [
            {
                **dict(source),
                "evidencePurpose": "operational",
                "evidenceDisposition": "admitted",
                "evidenceReason": "Captured test source.",
                "evidenceRuleId": "source.captured-operational-content",
            }
            for source in sources
        ],
    )
    monkeypatch.setattr(
        "src.core.threat_profile_generator.research_source_observations",
        lambda sources: [
            {
                "sourceId": source.get("sourceId"),
                "title": source.get("title", "Example report"),
                "url": source.get("url"),
                "domain": "example.com",
                "purpose": "operational",
                "disposition": "admitted",
                "reason": "Captured test source.",
                "ruleId": "source.captured-operational-content",
                "snapshotStatus": "captured",
                "snapshotSha256": source["contentSnapshot"]["sha256"],
                "snapshotCapturedAt": "2026-08-15T12:00:00+00:00",
                "snapshotFinalUrl": source.get("url"),
                "pageAge": source.get("page_age"),
            }
            for source in sources
        ],
    )


def test_generated_markdown_contains_each_primary_source_as_a_link(threat_profile_data):
    markdown = generate_markdown(threat_profile_data)

    assert "## Web Search Sources & Research Methodology" in markdown
    for source in threat_profile_data["webSearchSources"]["primarySources"]:
        url = source["url"]
        assert f"[{url}]({url})" in markdown


def test_threat_profile_schema_requires_source_backed_sections(threat_profile_data):
    invalid = deepcopy(threat_profile_data)
    invalid["webSearchSources"]["primarySources"] = []

    with pytest.raises(ValidationError):
        ThreatProfile.model_validate(invalid)


def test_parse_threat_profile_response_accepts_parsed_or_deferred_json(threat_profile_data):
    response = SimpleNamespace(parsed=ThreatProfile.model_validate(threat_profile_data))

    assert parse_threat_profile_response(response) == threat_profile_data

    deferred = SimpleNamespace(
        parsed=None,
        content=[SimpleNamespace(type="text", text=json.dumps(threat_profile_data))],
    )
    assert parse_threat_profile_response(deferred) == threat_profile_data

    incomplete = deepcopy(threat_profile_data)
    incomplete["threatIntelligence"]["riskAssessment"]["riskFactors"].append(
        {
            "value": "Unsupported model claim",
            "evidenceRole": "direct_evidence",
            "sourceIds": ["S1"],
            "supportingEvidence": [],
        }
    )
    filtered = parse_threat_profile_response(
        SimpleNamespace(
            parsed=None,
            content=[SimpleNamespace(type="text", text=json.dumps(incomplete))],
        )
    )
    assert all(
        item != "Unsupported model claim"
        and not (isinstance(item, dict) and item.get("value") == "Unsupported model claim")
        for item in filtered["threatIntelligence"]["riskAssessment"]["riskFactors"]
    )

    wrapped_plain_values = deepcopy(threat_profile_data)
    wrapped_plain_values["technicalDetails"]["persistence"] = [
        {
            "value": "Service",
            "evidenceRole": "direct_evidence",
            "sourceIds": ["S1"],
            "supportingEvidence": [{"sourceId": "S1", "excerpt": "Unexpected service creation"}],
        }
    ]
    wrapped_plain_values["commandAndControl"]["beaconingPatterns"][0]["indicators"] = [
        {
            "value": "Repeated outbound HTTPS",
            "evidenceRole": "direct_evidence",
            "sourceIds": ["S1"],
            "supportingEvidence": [{"sourceId": "S1", "excerpt": "HTTPS callbacks"}],
        }
    ]
    normalized = parse_threat_profile_response(
        SimpleNamespace(
            parsed=None,
            content=[SimpleNamespace(type="text", text=json.dumps(wrapped_plain_values))],
        )
    )
    assert normalized["technicalDetails"]["persistence"] == ["Service"]
    assert normalized["commandAndControl"]["beaconingPatterns"][0]["indicators"] == [
        "Repeated outbound HTTPS"
    ]

    invalid_escape = json.dumps(threat_profile_data).replace(
        '"Service"', '"C:' + chr(92) + 'Windows"', 1
    )
    repaired = parse_threat_profile_response(
        SimpleNamespace(
            parsed=None,
            content=[SimpleNamespace(type="text", text=invalid_escape)],
        )
    )
    assert repaired["technicalDetails"]["persistence"] == [r"C:\Windows"]

    missing_comma = json.dumps(threat_profile_data).replace(', "toolOverview"', ' "toolOverview"')
    repaired_missing_comma = parse_threat_profile_response(
        SimpleNamespace(
            parsed=None,
            content=[SimpleNamespace(type="text", text=missing_comma)],
        )
    )
    assert repaired_missing_comma == threat_profile_data

    incomplete_campaign = deepcopy(threat_profile_data)
    incomplete_campaign["threatIntelligence"]["entities"]["campaigns"].append(
        {"name": "Unfinished model record", "timeframe": "Unknown"}
    )
    without_incomplete_campaign = parse_threat_profile_response(
        SimpleNamespace(
            parsed=None,
            content=[SimpleNamespace(type="text", text=json.dumps(incomplete_campaign))],
        )
    )
    assert all(
        campaign["name"] != "Unfinished model record"
        for campaign in without_incomplete_campaign["threatIntelligence"]["entities"]["campaigns"]
    )

    parsed_incomplete_campaign = deepcopy(incomplete_campaign)
    without_parsed_incomplete_campaign = parse_threat_profile_response(
        SimpleNamespace(parsed=parsed_incomplete_campaign, content=[])
    )
    assert all(
        campaign["name"] != "Unfinished model record"
        for campaign in without_parsed_incomplete_campaign["threatIntelligence"]["entities"][
            "campaigns"
        ]
    )
    assert parsed_incomplete_campaign == incomplete_campaign

    with pytest.raises(ValueError, match="threat profile JSON"):
        parse_threat_profile_response(SimpleNamespace(parsed=None, content=[]))


def test_attest_profile_sources_accepts_only_hosted_search_evidence(threat_profile_data):
    attest_profile_sources(
        threat_profile_data,
        [{"sourceId": "S1", "url": "https://example.com/report", "title": "Example report"}],
    )

    invalid = deepcopy(threat_profile_data)
    invalid["referencesAndIntelligenceSharing"]["sources"][0][
        "url"
    ] = "https://unverified.example/report"

    with pytest.raises(ValueError, match="not returned by OpenRouter web search"):
        attest_profile_sources(
            invalid,
            [{"sourceId": "S1", "url": "https://example.com/report", "title": "Example report"}],
        )

    mismatched_id = deepcopy(threat_profile_data)
    mismatched_id["webSearchSources"]["primarySources"][0]["sourceId"] = "S9"
    attest_profile_sources(
        mismatched_id,
        [{"sourceId": "S1", "url": "https://example.com/report", "title": "Example report"}],
    )
    assert mismatched_id["webSearchSources"]["primarySources"][0]["sourceId"] == "S1"

    wrong_domain = deepcopy(threat_profile_data)
    wrong_domain["webSearchSources"]["primarySources"][0]["domain"] = "other.example"
    with pytest.raises(ValueError, match="domain does not match"):
        attest_profile_sources(
            wrong_domain,
            [{"sourceId": "S1", "url": "https://example.com/report", "title": "Example report"}],
        )

    unverified_resource = deepcopy(threat_profile_data)
    unverified_resource["operationalGuidance"]["communityResources"][0][
        "url"
    ] = "https://community.example/resource"
    with pytest.raises(ValueError, match="not returned by OpenRouter web search"):
        attest_profile_sources(
            unverified_resource,
            [{"sourceId": "S1", "url": "https://example.com/report?utm_source=search"}],
        )


def test_source_attestation_prunes_explicit_unavailable_optional_urls(
    threat_profile_data,
):
    unavailable = deepcopy(threat_profile_data)
    unavailable["operationalGuidance"]["communityResources"][0][
        "url"
    ] = "No verified information found in the attested research"

    attest_profile_sources(
        unavailable,
        [{"sourceId": "S1", "url": "https://example.com/report", "title": "Example report"}],
    )

    assert unavailable["operationalGuidance"]["communityResources"] == []


def test_source_attestation_does_not_prune_required_source_placeholders(
    threat_profile_data,
):
    unavailable = deepcopy(threat_profile_data)
    unavailable["webSearchSources"]["primarySources"][0][
        "url"
    ] = "No verified information found in the attested research"

    with pytest.raises(ValueError, match="requires at least one attested primary source"):
        attest_profile_sources(
            unavailable,
            [{"sourceId": "S1", "url": "https://example.com/report", "title": "Example report"}],
        )


def test_source_attestation_accepts_declared_parent_domain(threat_profile_data):
    subdomain_source = deepcopy(threat_profile_data)
    subdomain_source["webSearchSources"]["primarySources"][0][
        "url"
    ] = "https://blog.example.com/report"

    attest_profile_sources(
        subdomain_source,
        [
            {"sourceId": "S1", "url": "https://blog.example.com/report", "title": "Example report"},
            {"sourceId": "S2", "url": "https://example.com/report", "title": "Example root report"},
        ],
    )

    lookalike_source = deepcopy(subdomain_source)
    lookalike_source["webSearchSources"]["primarySources"][0][
        "url"
    ] = "https://notexample.com/report"
    with pytest.raises(ValueError, match="domain does not match"):
        attest_profile_sources(
            lookalike_source,
            [
                {
                    "sourceId": "S1",
                    "url": "https://notexample.com/report",
                    "title": "Lookalike report",
                },
                {
                    "sourceId": "S2",
                    "url": "https://example.com/report",
                    "title": "Example root report",
                },
            ],
        )


def test_source_attestation_ignores_scheme_and_query_variants(threat_profile_data):
    attest_profile_sources(
        threat_profile_data,
        [{"sourceId": "S1", "url": "http://example.com/report?utm_source=search"}],
    )

    with pytest.raises(ValueError, match="not returned by OpenRouter web search"):
        attest_profile_sources(
            threat_profile_data,
            [{"sourceId": "S1", "url": "https://example.com/report?id=other"}],
        )


PAGE_SPELLINGS = pytest.mark.parametrize(
    "variant",
    [
        "https://example.com/report/",
        "http://example.com/report",
        "https://example.com/report?utm_source=search",
    ],
    ids=["trailing-slash", "scheme", "tracking-parameter"],
)


def _primary_ids(profile):
    return [source["sourceId"] for source in profile["webSearchSources"]["primarySources"]]


@PAGE_SPELLINGS
@pytest.mark.parametrize("cited_first", [True, False])
def test_source_attestation_keeps_the_cited_id_of_a_page_listed_twice(
    threat_profile_data, variant, cited_first
):
    cited = {"sourceId": "S1", "url": "https://example.com/report"}
    other = {"sourceId": "S2", "url": variant}

    attest_profile_sources(threat_profile_data, [cited, other] if cited_first else [other, cited])

    assert _primary_ids(threat_profile_data) == ["S1"]


@PAGE_SPELLINGS
def test_source_attestation_keeps_both_ids_when_both_spellings_are_cited(
    threat_profile_data, variant
):
    primary = threat_profile_data["webSearchSources"]["primarySources"]
    primary.append({**primary[0], "sourceId": "S2", "url": variant})

    attest_profile_sources(
        threat_profile_data,
        [
            {"sourceId": "S1", "url": "https://example.com/report"},
            {"sourceId": "S2", "url": variant},
        ],
    )

    assert _primary_ids(threat_profile_data) == ["S1", "S2"]


@PAGE_SPELLINGS
def test_source_attestation_never_keeps_the_id_of_a_different_page(threat_profile_data, variant):
    threat_profile_data["webSearchSources"]["primarySources"][0].update(sourceId="S2", url=variant)

    attest_profile_sources(
        threat_profile_data,
        [
            {"sourceId": "S1", "url": "https://example.com/report"},
            {"sourceId": "S2", "url": "https://example.com/other"},
        ],
    )

    assert _primary_ids(threat_profile_data) == ["S1"]


def test_source_attestation_resolves_one_unambiguous_parent_url(threat_profile_data):
    shortened = deepcopy(threat_profile_data)
    shortened["referencesAndIntelligenceSharing"]["sources"][0][
        "url"
    ] = "https://example.com/reports"

    attest_profile_sources(
        shortened,
        [
            {"sourceId": "S1", "url": "https://example.com/report"},
            {"sourceId": "S2", "url": "https://example.com/reports/vendor-analysis"},
        ],
    )

    assert shortened["referencesAndIntelligenceSharing"]["sources"][0]["url"] == (
        "https://example.com/reports/vendor-analysis"
    )


def test_source_attestation_rejects_an_ambiguous_parent_url(threat_profile_data):
    shortened = deepcopy(threat_profile_data)
    shortened["webSearchSources"]["primarySources"][0]["url"] = "https://example.com/reports"
    shortened["referencesAndIntelligenceSharing"]["sources"][0][
        "url"
    ] = "https://example.com/reports"

    with pytest.raises(ValueError, match="not returned by OpenRouter web search"):
        attest_profile_sources(
            shortened,
            [
                {"sourceId": "S1", "url": "https://example.com/report"},
                {"sourceId": "S2", "url": "https://example.com/reports/one"},
                {"sourceId": "S3", "url": "https://example.com/reports/two"},
            ],
        )


def test_section_validator_consumes_normalized_sdk_sources():
    validator = SectionValidator(client=None)
    response = SimpleNamespace(
        web_search_sources=[
            {
                "url": "https://example.com/report",
                "title": "Example report",
                "page_age": "2026-08-10",
                "origin": "url_citation",
            }
        ]
    )

    sources = validator._extract_web_search_sources_from_response(
        response, "initial_research", "Example Threat"
    )

    assert sources[0]["url"] == "https://example.com/report"
    assert sources[0]["publishedDate"] == "2026-08-10"
    assert sources[0]["evidenceOrigin"] == "url_citation"


def test_threat_profile_generator_uses_bounded_parallel_quality_validation(monkeypatch):
    monkeypatch.setattr(
        "src.core.threat_profile_generator.create_model_client",
        lambda: SimpleNamespace(messages=SimpleNamespace()),
    )

    generator = ThreatProfileGenerator(enable_tracing=False, enable_metrics=False)

    assert isinstance(generator.validator, ParallelSectionValidator)


@pytest.mark.parametrize("quality_enhancement", [False, True])
def test_generation_separates_web_research_from_structured_synthesis(
    monkeypatch, threat_profile_data, quality_enhancement
):
    monkeypatch.setattr(
        "src.core.threat_profile_generator.assess_profile_evidence",
        lambda _profile, _sources, **_kwargs: {},
    )

    class Messages:
        def __init__(self):
            self.requests: list[dict] = []
            self.responses: list[SimpleNamespace] = []
            self.research_barrier = Barrier(3)

        def create(self, **kwargs):
            self.requests.append(kwargs)
            if kwargs.get("tools"):
                self.research_barrier.wait(timeout=1)
                response = SimpleNamespace(
                    content=[
                        SimpleNamespace(
                            type="text",
                            text=(
                                "Example Threat uses remote access capabilities. "
                                "Source: https://example.com/report"
                            ),
                        )
                    ],
                    parsed=None,
                    web_search_sources=[
                        {
                            "url": "https://example.com/report",
                            "title": "Example report",
                            "page_age": "2026-08-11",
                            "origin": "url_citation",
                        }
                    ],
                    tool_events=[
                        {
                            "type": "web_search_call",
                            "id": "",
                            "status": "completed",
                            "action_type": "openrouter:web_search",
                            "source_count": 1,
                        }
                    ],
                    response_id="research-response",
                    model="google/gemini-3.5-flash-lite",
                    provider="TestProvider",
                    usage=SimpleNamespace(
                        input_tokens=10,
                        output_tokens=20,
                        cached_tokens=0,
                        cache_write_tokens=0,
                        reasoning_tokens=0,
                        web_search_calls=1,
                        total_tokens=30,
                    ),
                )

            else:
                generated_profile = generated_embedded_profile(threat_profile_data)
                response = SimpleNamespace(
                    content=[SimpleNamespace(type="text", text=json.dumps(generated_profile))],
                    parsed=ThreatProfile.model_validate(generated_profile),
                    web_search_sources=[],
                    tool_events=[],
                    response_id="synthesis-response",
                    model="google/gemini-3.5-flash-lite",
                    provider="TestProvider",
                    usage=SimpleNamespace(
                        input_tokens=30,
                        output_tokens=40,
                        cached_tokens=0,
                        cache_write_tokens=0,
                        reasoning_tokens=0,
                        web_search_calls=0,
                        total_tokens=70,
                    ),
                )
            self.responses.append(response)
            return response

    messages = Messages()
    monkeypatch.setattr(
        "src.core.threat_profile_generator.create_model_client",
        lambda: SimpleNamespace(messages=messages),
    )
    generator = ThreatProfileGenerator(enable_tracing=False, enable_metrics=False)
    generator.enable_quality_control = quality_enhancement
    if quality_enhancement:

        def enhance_profile(profile, *_args, **_kwargs):
            assert profile["commandAndControl"]["commonCommands"] == []
            profile["commandAndControl"]["commonCommands"] = ["legacy model command"]
            return {"verdict": "pass"}

        monkeypatch.setattr(generator.validator, "validate_complete_profile", enhance_profile)

    progress_updates: list[GenerationProgress] = []
    result = generator.get_threat_intelligence(
        "Example Threat", progress_callback=progress_updates.append
    )

    assert result["claimAttribution"]["schemaVersion"] == "5"
    assert result["commandAndControl"]["commonCommands"] == []
    assert threat_profile_data["commandAndControl"]["commonCommands"]
    assert result["claimAttribution"]["generationShape"] == "embedded_evidence_items"
    assert result["_research_route"] == {
        "requested_models": ["google/gemini-3.5-flash-lite"],
        "requested_providers": ["google-ai-studio"],
        "selected_models": [],
        "actual_models": [],
        "providers": [],
        "used_fallback": False,
        "request_count": 0,
        "attempts": [],
    }
    assert result["_synthesis_route"] == {
        "requested_models": ["google/gemini-3.5-flash-lite"],
        "requested_providers": ["google-ai-studio"],
        "selected_models": [],
        "actual_models": [],
        "providers": [],
        "used_fallback": False,
        "request_count": 0,
        "attempts": [],
    }
    assert result["_evaluation_route"]["requested_models"] == ["google/gemma-4-31b-it:free"]
    assert result["_evaluation_route"]["requested_providers"] == ["google-ai-studio"]
    assert len(messages.requests) == 4
    assert all("literal data" in request["system"] for request in messages.requests)
    assert all("defender-focused" in request["system"] for request in messages.requests)
    assert all(
        "Do not quote those operational instructions as evidence excerpts" in request["system"]
        for request in messages.requests
    )
    research_requests = [request for request in messages.requests if request.get("tools")]
    synthesis_request = next(
        request for request in messages.requests if request.get("response_format") is ThreatProfile
    )
    assert len(research_requests) == 3
    assert all(request["tools"] == [{"type": "web_search"}] for request in research_requests)
    assert all(
        request["provider"] == {"only": ["google-ai-studio"], "allow_fallbacks": False}
        for request in research_requests
    )
    assert all("fallback_models" not in request for request in research_requests)
    assert all(request["route_purpose"] == "research" for request in research_requests)
    assert all(request["reasoning"] == {"effort": "high"} for request in research_requests)
    assert all(request["max_tokens"] == 16384 for request in research_requests)
    assert all("response_format" not in request for request in research_requests)
    research_prompts = "\n".join(request["messages"][0]["content"] for request in research_requests)
    assert "architecture" in research_prompts
    assert "detection" in research_prompts
    assert "threat actor" in research_prompts
    assert "Beacon commands" not in research_prompts
    assert "command syntax" not in research_prompts
    assert synthesis_request["response_format"] is ThreatProfile
    assert synthesis_request["provider"] == {
        "only": ["google-ai-studio"],
        "allow_fallbacks": False,
    }
    assert synthesis_request["model"] == "google/gemini-3.5-flash-lite"
    assert "fallback_models" not in synthesis_request
    assert synthesis_request["route_purpose"] == "synthesis"
    assert synthesis_request["max_tokens"] == 65536
    assert synthesis_request["reasoning"] == {"effort": "high"}
    assert synthesis_request["session_id"].startswith("sentrysearch-synthesis-")
    assert synthesis_request["strict_response_schema"] is False
    assert "tools" not in synthesis_request
    synthesis_content = synthesis_request["messages"][0]["content"]
    assert synthesis_content[0]["cache_control"] == {"type": "ephemeral"}
    synthesis_prompt = "".join(block["text"] for block in synthesis_content)
    assert "https://example.com/report" in synthesis_prompt
    assert "Example Threat uses remote access capabilities" in synthesis_prompt
    assert '"sourceId": "S1"' in synthesis_prompt
    assert '"claimAttribution"' not in synthesis_prompt
    assert '"evidenceRole": "direct_evidence"' in synthesis_prompt
    assert '"riskFactors": []' in synthesis_prompt
    assert '"fileSystemArtifacts": []' in synthesis_prompt
    assert '"hashes": []' in synthesis_prompt
    assert '"detectionMethods": []' in synthesis_prompt
    assert "omit the item instead of returning a partially populated object" in synthesis_prompt
    assert "technicalDetails.persistence" in synthesis_prompt
    assert "commandAndControl.beaconingPatterns.indicators" in synthesis_prompt
    assert '"commonCommands": []' in synthesis_prompt
    assert synthesis_prompt.count('"Exact supporting sourceId"') == 0
    assert "the application derives schema-5 claim selectors" in synthesis_prompt
    assert "reuse at least one exact nontrivial token" in synthesis_prompt
    assert "at least one verified item in each high-risk claim class" in synthesis_prompt
    assert "BEGIN ATTESTED OPERATIONAL SOURCE CATALOG" in synthesis_prompt
    synthesis_response = next(response for response in messages.responses if response.parsed)
    assert synthesis_response.usage.input_tokens == 60
    assert synthesis_response.usage.output_tokens == 100
    assert synthesis_response.usage.web_search_calls == 3
    assert synthesis_response.usage.total_tokens == 160
    assert all(isinstance(update, GenerationProgress) for update in progress_updates)
    assert [update.stage for update in progress_updates] == [
        GenerationStage.QUEUED,
        GenerationStage.RESEARCHING,
        GenerationStage.SYNTHESIZING,
        GenerationStage.VALIDATING,
        *([GenerationStage.VALIDATING] if quality_enhancement else []),
        GenerationStage.FINALIZING,
    ]


def _repeat_captured_passages(monkeypatch):
    """Supply valid snapshots that cannot offer a unique passage."""
    from src.core import threat_profile_generator as generator_module

    capture = generator_module.capture_source_snapshots

    def capture_repeated(sources):
        records = capture(sources)
        for record in records:
            snapshot = record["contentSnapshot"]
            snapshot["text"] += " " + snapshot["text"]
            snapshot["sha256"] = sha256(snapshot["text"].encode()).hexdigest()
        return records

    monkeypatch.setattr(generator_module, "capture_source_snapshots", capture_repeated)


@pytest.mark.parametrize(
    "invalid_evidence",
    [
        "unknown_source",
        "nonverbatim_excerpt",
        "material_detail",
        "clipped_context",
        "passage_selection",
        "parallel_map",
        "schema_shape",
    ],
)
def test_generation_retries_one_invalid_embedded_item_without_weakening_attestation(
    monkeypatch, threat_profile_data, invalid_evidence
):
    monkeypatch.setattr(
        "src.core.threat_profile_generator.assess_profile_evidence",
        lambda _profile, _sources, **_kwargs: {},
    )
    monkeypatch.setattr(
        "src.core.threat_profile_generator.create_model_client",
        lambda: SimpleNamespace(),
    )
    generator = ThreatProfileGenerator(enable_tracing=False, enable_metrics=False)
    generator.enable_quality_control = False

    research_response = SimpleNamespace(
        content=[
            SimpleNamespace(
                type="text",
                text="Example evidence from https://example.com/report",
            )
        ],
        web_search_sources=[
            {
                "url": "https://example.com/report",
                "title": "Example report",
            }
        ],
        tool_events=[],
        response_id="research-response",
        usage=SimpleNamespace(
            input_tokens=3,
            output_tokens=4,
            cached_tokens=0,
            cache_write_tokens=0,
            reasoning_tokens=0,
            web_search_calls=1,
            total_tokens=7,
        ),
    )
    monkeypatch.setattr(generator, "_research_evidence", lambda _tool_name: research_response)

    valid_profile = generated_embedded_profile(threat_profile_data)
    targeted = invalid_evidence not in {"parallel_map", "schema_shape"}
    if invalid_evidence == "parallel_map":
        invalid_profile = deepcopy(threat_profile_data)
    elif invalid_evidence == "schema_shape":
        invalid_profile = deepcopy(valid_profile)
        del invalid_profile["coreMetadata"]["name"]
    else:
        invalid_profile = deepcopy(valid_profile)
        first_item = invalid_profile["threatIntelligence"]["riskAssessment"]["riskFactors"][0]
        if invalid_evidence == "unknown_source":
            first_item["sourceIds"] = ["S99"]
            first_item["supportingEvidence"][0]["sourceId"] = "S99"
        elif invalid_evidence == "material_detail":
            first_item["value"] += " was confirmed in 2034"
        elif invalid_evidence == "clipped_context":
            first_item["value"] = "unauthorized access was reported."
            first_item["supportingEvidence"][0]["excerpt"] = first_item["value"]
        else:
            first_item["supportingEvidence"][0]["excerpt"] = "Not present in captured content"
    profiles = [invalid_profile, valid_profile]
    offered = []
    requests: list[dict] = []
    synthesis_responses: list[SimpleNamespace] = []
    profile_request_count = 0

    def request_model(**kwargs):
        nonlocal profile_request_count
        requests.append(kwargs)
        is_evidence_correction = kwargs["response_format"] is not ThreatProfile
        if is_evidence_correction:
            payload = generated_evidence_correction(valid_profile)
            parsed = EmbeddedEvidenceCorrection.model_validate(payload)
        else:
            profile = profiles[min(profile_request_count, len(profiles) - 1)]
            profile_request_count += 1
            payload = profile
            parsed = (
                None
                if invalid_evidence == "schema_shape" and profile_request_count == 1
                else ThreatProfile.model_validate(profile)
            )
        if targeted:
            prompt = kwargs["messages"][0]["content"][0]["text"]
            assert "passageId" in prompt
            catalog = prompt.split("BEGIN ATTESTED OPERATIONAL SOURCE CATALOG")[1].split(
                "END ATTESTED OPERATIONAL SOURCE CATALOG"
            )[0]
            passages = json.loads(catalog)[0]["passages"]
            offered.append(passages)
            pid = next(key for key, text in passages.items() if text == "Remote access.")
            support = [{"sourceId": "S1", "passageId": pid}]
            if is_evidence_correction:
                [target] = json.loads(
                    prompt.split("BEGIN REPAIR TARGETS")[1].split("END REPAIR TARGETS")[0]
                )
                assert target["allowedFields"] == ["riskFactors"]
                if invalid_evidence in {"passage_selection", "material_detail"}:
                    assert "material detail" in target["reason"]
                payload = {
                    "patches": [
                        {
                            **payload["riskFactor"],
                            "supportingEvidence": support,
                            "targetId": target["targetId"],
                            "claimField": "riskFactors",
                        }
                    ]
                }
            elif invalid_evidence == "passage_selection":
                risk = payload["threatIntelligence"]["riskAssessment"]["riskFactors"][0]
                risk["supportingEvidence"] = support
                risk["value"] += " was confirmed in 2034"
            parsed = None
        response = SimpleNamespace(
            content=[SimpleNamespace(type="text", text=json.dumps(payload))],
            parsed=parsed,
            web_search_sources=[],
            tool_events=[],
            response_id=f"synthesis-{len(requests)}",
            model="google/gemini-3.5-flash-lite",
            provider="TestProvider",
            usage=SimpleNamespace(
                input_tokens=10,
                output_tokens=20,
                cached_tokens=0,
                cache_write_tokens=0,
                reasoning_tokens=0,
                web_search_calls=0,
                total_tokens=30,
            ),
        )
        synthesis_responses.append(response)
        return response

    monkeypatch.setattr(generator, "_request_model", request_model)
    progress_updates: list[GenerationProgress] = []

    result = generator.get_threat_intelligence(
        "Example Threat", progress_callback=progress_updates.append
    )

    assert result["claimAttribution"]["schemaVersion"] == "5"
    assert result["claimAttribution"]["generationShape"] == "embedded_evidence_items"
    assert len(requests) == 2
    assert "2034" not in result["threatIntelligence"]["riskAssessment"]["riskFactors"][0]
    if targeted:
        assert len(offered) == 2 and offered[0] == offered[1]
        assert "passageId" not in json.dumps(result)
        assert (
            result["claimAttribution"]["claims"][0]["supportingEvidence"][0]["excerpt"]
            == "Remote access."
        )
    if invalid_evidence == "clipped_context":
        assert result["threatIntelligence"]["riskAssessment"]["riskFactors"] == ["Remote access"]
        assert (
            "unauthorized access"
            not in result["webSearchSources"]["primarySources"][0]["keyFindings"]
        )
    initial_content = requests[0]["messages"][0]["content"]
    correction_content = requests[1]["messages"][0]["content"]
    assert correction_content[0]["cache_control"] == {"type": "ephemeral"}
    if invalid_evidence == "schema_shape":
        assert correction_content[0] == initial_content[0]
        correction_text = correction_content[1]["text"]
        assert "CORRECTION ATTEMPT AFTER A FAILED STRUCTURED OUTPUT CONTRACT" in correction_text
        assert "coreMetadata.name" in correction_text
        assert "embedded evidence object" in correction_text
    else:
        correction_text = correction_content[0]["text"]
        normalized_correction_text = " ".join(correction_text.split())
        assert "CORRECTION ATTEMPT AFTER A FAILED EVIDENCE GATE" in correction_text
        assert "copy one short verbatim excerpt" in correction_text
        assert "supportingEvidence" in correction_text
        assert "reuse at least one exact nontrivial token" in normalized_correction_text
        if targeted:
            assert "one detection indicator" not in correction_text
        else:
            assert "one detection indicator" in correction_text
    assert requests[1]["provider"] == requests[0]["provider"]
    assert "fallback_models" not in requests[0]
    assert "fallback_models" not in requests[1]
    assert requests[0]["model"] == "google/gemini-3.5-flash-lite"
    assert requests[1]["model"] == "google/gemini-3.5-flash-lite"
    assert requests[0]["session_id"] == requests[1]["session_id"]
    assert requests[0]["session_id"].startswith("sentrysearch-synthesis-")
    assert requests[0]["strict_response_schema"] is False
    assert requests[1]["strict_response_schema"] is False
    assert requests[0]["reasoning"] == {"effort": "high"}
    if invalid_evidence != "schema_shape":
        assert requests[1]["reasoning"] == {"effort": "minimal"}
        assert "temperature" not in requests[1]
    else:
        assert requests[1]["reasoning"] == {"effort": "high"}
    expected_correction_message = (
        "Repairing the structured report contract..."
        if invalid_evidence == "schema_shape"
        else "Completing high-risk evidence identity..."
    )
    assert any(update.message == expected_correction_message for update in progress_updates)
    assert progress_updates[-1].stage is GenerationStage.FINALIZING
    assert requests[0]["response_format"] is ThreatProfile
    if targeted:
        assert requests[1]["response_format"].__name__ == "TargetedEvidenceCorrection"
    else:
        assert requests[1]["response_format"] is (
            ThreatProfile if invalid_evidence == "schema_shape" else EmbeddedEvidenceCorrection
        )
    assert requests[1]["max_tokens"] == (65536 if invalid_evidence == "schema_shape" else 8192)
    if targeted:
        assert "exactly four" not in correction_text
    elif invalid_evidence != "schema_shape":
        assert "exactly four" in correction_text
        assert "claimField chosen from the schema enum" in correction_text
    assert requests[0]["retry_policy"].max_attempts == 1
    assert requests[1]["retry_policy"].max_attempts == 1
    aggregate_response = (
        synthesis_responses[-1] if invalid_evidence == "schema_shape" else synthesis_responses[0]
    )
    assert aggregate_response.usage.input_tokens == 23
    assert aggregate_response.usage.output_tokens == 44
    assert aggregate_response.usage.web_search_calls == 1
    assert aggregate_response.usage.total_tokens == 67


@pytest.mark.parametrize(
    ("synthesis_model", "recover"),
    [
        (None, False),
        (None, True),
        ("google/gemini-3.5-flash-lite", False),
        ("google/gemini-helium", False),
        ("google/gemini-helium", True),
        ("google/gemini-2.5-flash", False),
        ("example/author", False),
    ],
)
def test_generation_sends_canonical_evidence_correction_schema_in_json_mode(
    monkeypatch, threat_profile_data, synthesis_model, recover
):
    if recover:
        monkeypatch.setenv("SENTRYSEARCH_SYNTHESIS_FALLBACK_MODEL", "z-ai/glm-5.3:free")
    if synthesis_model is None:
        monkeypatch.delenv("SENTRYSEARCH_SYNTHESIS_MODEL", raising=False)
    else:
        monkeypatch.setenv("SENTRYSEARCH_SYNTHESIS_MODEL", synthesis_model)
    source_url = "https://research.vendor-security.com/report"
    profile = generated_embedded_profile(threat_profile_data)
    profile["webSearchSources"]["primarySources"][0].update(
        {"url": source_url, "domain": "research.vendor-security.com"}
    )
    profile["referencesAndIntelligenceSharing"]["sources"][0]["url"] = source_url
    profile["operationalGuidance"]["communityResources"][0]["url"] = source_url
    correction = generated_evidence_correction(profile)
    # A parallel map triggers the canonical legacy correction with a usable catalog.
    profile["claimAttribution"] = deepcopy(threat_profile_data["claimAttribution"])
    profile["threatIntelligence"]["riskAssessment"]["riskFactors"][0]["supportingEvidence"] = []

    payloads = iter((profile, correction))
    requests = []

    def respond(request: httpx.Request) -> httpx.Response:
        requests.append(json.loads(request.content))
        if recover and len(requests) == 2:
            return httpx.Response(503, json={"error": {"code": 503}})
        return httpx.Response(
            200,
            json={
                "model": requests[-1]["model"],
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {"content": json.dumps(next(payloads))},
                    }
                ],
            },
        )

    client = ModelClient(api_key="test-key", transport=httpx.MockTransport(respond))
    monkeypatch.setattr("src.core.threat_profile_generator.create_model_client", lambda: client)
    generator = ThreatProfileGenerator(enable_tracing=False, enable_metrics=False)
    generator.enable_quality_control = False
    research_response = SimpleNamespace(
        content=[SimpleNamespace(type="text", text="Attested threat research")],
        web_search_sources=[{"url": source_url, "title": "Vendor report"}],
        usage=SimpleNamespace(),
    )
    monkeypatch.setattr(generator, "_research_evidence", lambda _tool_name: research_response)

    result = generator.get_threat_intelligence("Example Threat")

    assert result["evidenceAdmissibility"]["status"] == "passed"
    assert result["threatIntelligence"]["riskAssessment"]["riskFactors"] == ["Remote access"]
    assert len(requests) == (3 if recover else 2)
    if recover:
        assert requests[2]["model"] == "z-ai/glm-5.3:free"
        assert requests[2]["reasoning"] == {"effort": "low"}
        assert requests[2]["max_tokens"] == 8192
        assert requests[2]["messages"] == requests[1]["messages"]
    correction_request = requests[1]
    expected_model = synthesis_model or "google/gemini-3.5-flash-lite"
    assert requests[0]["model"] == correction_request["model"] == expected_model
    assert correction_request["provider"] == requests[0]["provider"]
    assert requests[0]["temperature"] == 0.3
    assert requests[0]["max_tokens"] == 65536
    assert correction_request["max_tokens"] == 8192
    if expected_model in ("google/gemini-3.5-flash-lite", "google/gemini-helium"):
        assert requests[0]["provider"]["only"] == ["google-ai-studio"]
        assert requests[0]["provider"]["allow_fallbacks"] is False
        assert requests[0]["reasoning"] == {"effort": "high"}
        assert correction_request["reasoning"] == {"effort": "minimal"}
        assert "temperature" not in correction_request
    else:
        assert "reasoning" not in requests[0]
        assert correction_request["reasoning"] == {"max_tokens": 0}
        assert correction_request["temperature"] == 0
    assert correction_request["response_format"] == {"type": "json_object"}
    assert correction_request["messages"][0]["role"] == "system"
    assert "literal data" in correction_request["messages"][0]["content"]
    correction_message = next(
        message for message in correction_request["messages"] if message["role"] == "user"
    )
    correction_text = correction_message["content"][0]["text"]
    _, marker, schema_and_catalog = correction_text.partition(
        "\nBEGIN EVIDENCE CORRECTION JSON SCHEMA\n"
    )
    assert marker, "JSON mode must send the canonical correction schema in the model prompt"
    schema_text, end_marker, _ = schema_and_catalog.partition(
        "\nEND EVIDENCE CORRECTION JSON SCHEMA\n"
    )
    assert end_marker
    assert json.loads(schema_text) == EmbeddedEvidenceCorrection.model_json_schema()


def test_generation_discards_legacy_claim_when_embedded_class_coverage_remains(
    monkeypatch, threat_profile_data
):
    monkeypatch.setattr(
        "src.core.threat_profile_generator.create_model_client",
        lambda: SimpleNamespace(),
    )
    generator = ThreatProfileGenerator(enable_tracing=False, enable_metrics=False)
    generator.enable_quality_control = False

    source_url = "https://research.vendor-security.com/report"
    valid_profile = generated_embedded_profile(threat_profile_data)
    valid_profile["webSearchSources"]["primarySources"][0].update(
        {"url": source_url, "domain": "research.vendor-security.com"}
    )
    valid_profile["referencesAndIntelligenceSharing"]["sources"][0]["url"] = source_url
    valid_profile["operationalGuidance"]["communityResources"][0]["url"] = source_url

    invalid_profile = deepcopy(valid_profile)
    invalid_profile["threatIntelligence"]["riskAssessment"]["riskFactors"].append(
        "Unattributed extra risk"
    )
    invalid_profile["detectionAndMitigation"]["iocs"]["ips"].append(
        {
            "value": "See vendor report for current infrastructure",
            "evidenceRole": "direct_evidence",
            "sourceIds": ["S1"],
            "supportingEvidence": [{"sourceId": "S1", "excerpt": "Remote access"}],
        }
    )
    requests: list[dict] = []

    research_response = SimpleNamespace(
        content=[SimpleNamespace(type="text", text=f"Attested evidence from {source_url}")],
        web_search_sources=[{"url": source_url, "title": "Vendor report"}],
        tool_events=[],
        response_id="research-response",
        usage=SimpleNamespace(
            input_tokens=3,
            output_tokens=4,
            cached_tokens=0,
            cache_write_tokens=0,
            reasoning_tokens=0,
            web_search_calls=1,
            total_tokens=7,
        ),
    )
    monkeypatch.setattr(generator, "_research_evidence", lambda _tool_name: research_response)

    def request_model(**kwargs):
        requests.append(kwargs)
        return SimpleNamespace(
            content=[SimpleNamespace(type="text", text=json.dumps(invalid_profile))],
            parsed=ThreatProfile.model_validate(invalid_profile),
            web_search_sources=[],
            tool_events=[],
            response_id=f"synthesis-{len(requests)}",
            model="google/gemini-3.5-flash-lite",
            provider="TestProvider",
            usage=SimpleNamespace(
                input_tokens=10,
                output_tokens=20,
                cached_tokens=0,
                cache_write_tokens=0,
                reasoning_tokens=0,
                web_search_calls=0,
                total_tokens=30,
            ),
        )

    monkeypatch.setattr(generator, "_request_model", request_model)

    result = generator.get_threat_intelligence("Example Threat")

    assert result["threatIntelligence"]["riskAssessment"]["riskFactors"] == ["Remote access"]
    assert result["detectionAndMitigation"]["iocs"]["ips"] == []
    assert result["evidenceAdmissibility"]["summary"]["excludedIndicators"] == 1
    assert result["evidenceAdmissibility"]["status"] == "passed"
    assert len(requests) == 1


def test_quality_enhancement_never_rewrites_claim_bound_sections(monkeypatch, threat_profile_data):
    validator = ParallelSectionValidator(client=None)
    enhanced_sections: list[str] = []

    def enhance(section_name, section_content, tool_name, evidence_text):
        enhanced_sections.append(section_name)
        return {**section_content, "enhancementMarker": tool_name}

    monkeypatch.setattr(validator, "_enhance_section_from_attested_evidence", enhance)
    monkeypatch.setattr(
        validator,
        "validate_section",
        lambda section_name, _content: evaluated_section(section_name),
    )
    failing_validation = {
        "was_evaluated": True,
        "verdict": "fail",
        "recommendation": "RETRY",
        "checks_passed": 2,
        "checks_total": 6,
        "blocking_failures": 2,
        "advisory_failures": 2,
    }
    results = {
        "section_validations": {
            "threatIntelligence": {"section": "threatIntelligence", **failing_validation},
            "detectionAndMitigation": {"section": "detectionAndMitigation", **failing_validation},
            "forensicArtifacts": {"section": "forensicArtifacts", **failing_validation},
            "mitigationAndResponse": {"section": "mitigationAndResponse", **failing_validation},
            "technicalDetails": evaluated_section(
                "technicalDetails",
                "technical_specificity",
                "factual_grounding",
                "environment_precision",
                "operational_utility",
            ),
        }
    }

    enhancements = validator._enhance_sections_parallel(
        results,
        deepcopy(threat_profile_data),
        "Example Threat",
        evidence_text="Attested evidence",
    )

    assert enhanced_sections == ["technicalDetails"]
    assert set(enhancements) == {"technicalDetails"}


@pytest.mark.parametrize("used", [False, True])
@pytest.mark.parametrize(
    "notice",
    [
        "Alderstone detected a security incident in our network logs. Remote access.",
        "Alderstone Help Desk. Our response to a data breach. Remote access.",
        "Alderstone Support. Our team discovered and contained a security incident. Remote access.",
        "Alderstone Updates. We recently detected unauthorized access. Remote access.",
    ],
)
def test_generation_prioritizes_admitted_statement_without_forcing_citation(
    monkeypatch, threat_profile_data, used, notice
):
    monkeypatch.setattr("src.core.threat_profile_generator.create_model_client", SimpleNamespace)
    generator = ThreatProfileGenerator(enable_tracing=False, enable_metrics=False)
    generator.enable_quality_control = False
    from unittest.mock import Mock
    from src.api import main as api_main
    from src.core.report_content_policy import public_report_content

    target = "Alderstone compromise"
    other = "Remote access. example.exe. HTTPS callbacks. Process creation. Unexpected service creation."
    items = [
        ("journal.org", "journal.org", other),
        ("alderstone.org", "help.alderstone.org", notice),
        ("alderstone.org", "outside.org", notice),
        ("alderstone.org.impostor.org", "alderstone.org.impostor.org", notice),
        ("fakealderstone.org", "fakealderstone.org", notice),
        ("alderstone.org", "alderstone.org", "Alderstone publishes technical documentation."),
        ("alderstone.org", "alderstone.org", "Alderstone news. Elmwood reported a breach."),
        ("alderstone.org", "alderstone.org", "Alderstone analyzes the Elmwood breach."),
    ]
    research = SimpleNamespace(
        content=[SimpleNamespace(type="text", text=other)],
        web_search_sources=[
            {"url": f"https://{host}/{i}", "title": "Official Alderstone incident report"}
            for i, (host, _, _) in enumerate(items)
        ],
        tool_events=[],
        response_id="research",
        usage=SimpleNamespace(),
    )
    monkeypatch.setattr(generator, "_research_evidence", lambda _target: research)

    def capture(batch):
        result = []
        for item in batch:
            _, destination, text = items[int(item["url"].rsplit("/", 1)[1])]
            text += " Malware detection and mitigation. Application control. Monitor service creation. Isolate affected host. Rebuild compromised systems."
            result.append(
                {
                    **item,
                    "contentSnapshot": {
                        "status": "captured",
                        "finalUrl": f"https://{destination}/notice",
                        "sha256": sha256(text.encode()).hexdigest(),
                        "text": text,
                    },
                }
            )
        return result

    monkeypatch.setattr("src.core.threat_profile_generator.capture_source_snapshots", capture)
    requests = []

    def synthesize(**kwargs):
        requests.append(kwargs)
        profile = generated_embedded_profile(threat_profile_data)
        if used:
            risk = profile["threatIntelligence"]["riskAssessment"]["riskFactors"][0]
            risk["sourceIds"] = ["S2"]
            risk["supportingEvidence"] = [{"sourceId": "S2", "excerpt": notice}]
        return SimpleNamespace(
            content=[SimpleNamespace(type="text", text=json.dumps(profile))],
            parsed=ThreatProfile.model_validate(profile),
            response_id="synthesis",
            model="synthetic",
            provider="offline",
            usage=SimpleNamespace(),
            tool_events=[],
        )

    monkeypatch.setattr(generator, "_request_model", synthesize)
    reports = Mock()
    reports.list_reports.return_value = []
    reports.get_report.return_value = None
    reports.categorize_tool.return_value = ("technology", "application")
    monkeypatch.setattr(api_main, "report_service", reports)
    monkeypatch.setattr(api_main, "ThreatProfileGenerator", lambda: generator)
    api_main.generate_report_artifact("report-1", target, "owner-1")
    saved = reports.finalize_report.call_args.args[1]
    result = public_report_content(saved)["threat_data"]
    [request] = requests
    prompt = request["messages"][0]["content"][0]["text"]
    catalog = json.loads(
        prompt.split("BEGIN ATTESTED OPERATIONAL SOURCE CATALOG")[1].split(
            "END ATTESTED OPERATIONAL SOURCE CATALOG"
        )[0]
    )
    assert [source["sourceId"] for source in catalog] == [
        "S2",
        "S1",
        "S3",
        "S4",
        "S5",
        "S6",
        "S7",
        "S8",
    ]
    assert "Possible first-party statements: S2." in prompt
    primary = result["webSearchSources"]["primarySources"]
    assert [source["sourceId"] for source in primary] == (["S1", "S2"] if used else ["S1"])
    if used:
        assert primary[1]["keyFindings"] == notice
    assert len(primary[0]["keyFindings"]) <= 600
    assert "service creation" in primary[0]["keyFindings"]
    gaps = result["researchPlan"]["remainingGaps"]
    assert all(gap in saved["markdown_content"] for gap in gaps)
    assert [entry["keyFindings"] for entry in saved["web_sources"]] == [
        entry["keyFindings"] for entry in primary
    ]
    omissions = [gap for gap in gaps if "admitted" in gap]
    assert omissions == (
        []
        if used
        else ["S2 was admitted as a possible first-party statement. No retained claim cites it."]
    )


def test_generation_stops_when_all_captured_passages_repeat(monkeypatch):
    from unittest.mock import Mock
    from src.core.generation_failures import EvidenceUnavailableError

    _repeat_captured_passages(monkeypatch)
    monkeypatch.setattr("src.core.threat_profile_generator.create_model_client", SimpleNamespace)
    generator = ThreatProfileGenerator(enable_tracing=False, enable_metrics=False)
    research = SimpleNamespace(
        content=[SimpleNamespace(type="text", text="Example evidence")],
        web_search_sources=[
            {"url": "https://research.vendor-security.com/report", "title": "Example report"}
        ],
        usage=SimpleNamespace(),
    )
    monkeypatch.setattr(generator, "_research_evidence", lambda _: research)
    request = Mock(side_effect=AssertionError("No usable passage was offered"))
    monkeypatch.setattr(generator, "_request_model", request)
    with pytest.raises(EvidenceUnavailableError, match="passage"):
        generator.get_threat_intelligence("Example Threat")
    request.assert_not_called()


@pytest.mark.parametrize("use_glm", [True, False])
@pytest.mark.parametrize("author_override", [None, "google/gemini-helium"])
def test_generation_recovers_each_stage_and_starts_next_report_on_primary(
    monkeypatch, threat_profile_data, use_glm, author_override
):
    monkeypatch.delenv("SENTRYSEARCH_MODEL", raising=False)
    if author_override is None:
        monkeypatch.delenv("SENTRYSEARCH_SYNTHESIS_MODEL", raising=False)
    else:
        monkeypatch.setenv("SENTRYSEARCH_SYNTHESIS_MODEL", author_override)
    research_model = "google/gemini-3.5-flash-lite"
    synthesis_model = author_override or "google/gemini-3.5-flash-lite"
    primaries = (research_model, synthesis_model)
    if use_glm:
        researcher = author = "z-ai/glm-5.3:free"
    else:
        researcher, author = "example/research:free", "example/author:free"
    monkeypatch.setenv("SENTRYSEARCH_RESEARCH_FALLBACK_MODEL", researcher)
    monkeypatch.setenv("SENTRYSEARCH_SYNTHESIS_FALLBACK_MODEL", author)
    url = "https://research.vendor-security.com/report"
    profile = generated_embedded_profile(threat_profile_data)
    profile["webSearchSources"]["primarySources"][0].update(
        {"url": url, "domain": "research.vendor-security.com"}
    )
    profile["referencesAndIntelligenceSharing"]["sources"][0]["url"] = url
    profile["operationalGuidance"]["communityResources"][0]["url"] = url
    interrupted = True
    requests = []

    def respond(request):
        body = json.loads(request.content)
        requests.append(body)
        research = "tools" in body
        if interrupted and body["model"] in primaries:
            status = 429 if research else 503
            return httpx.Response(status, json={"error": {"code": status}})
        message = {"content": json.dumps(profile)}
        if research:
            message = {
                "content": "Attested threat research",
                "annotations": [{"type": "url_citation", "url_citation": {"url": url}}],
            }
        return httpx.Response(
            200,
            json={
                "model": body["model"],
                "provider": "Google AI Studio" if body["model"] in primaries else "TestProvider",
                "choices": [
                    {
                        "finish_reason": "stop",
                        "native_finish_reason": "STOP",
                        "message": {"role": "assistant", "refusal": None, **message},
                    }
                ],
                "usage": {
                    "total_tokens": 10,
                    "cost": 0.007 if research else (0.001 if body["model"] in primaries else 0),
                    "cost_details": {"server_tool_cost": 0.007 if research else 0},
                    "server_tool_use_details": {"web_search_requests": 1 if research else 0},
                },
            },
        )

    with ModelClient(api_key="test-key", transport=httpx.MockTransport(respond)) as client:
        monkeypatch.setattr("src.core.threat_profile_generator.create_model_client", lambda: client)
        generator = ThreatProfileGenerator(enable_tracing=False, enable_metrics=False)
        generator.enable_quality_control = False
        report = generator.get_threat_intelligence("Example Threat")
        assert report["evidenceAdmissibility"]["status"] == "passed"
        assert len(requests) == 8
        assert sum(call.total_tokens for call in client.call_log) == 40
        for route, primary, selected, count in [
            (report["_research_route"], research_model, researcher, 3),
            (report["_synthesis_route"], synthesis_model, author, 1),
        ]:
            assert route["requested_models"] == [primary]
            assert route["selected_models"] == route["actual_models"] == [selected]
            assert route["used_fallback"] and route["request_count"] == count
            assert len(route["attempts"]) == count * 2
        for alternate in (item for item in requests if item["model"] not in primaries):
            original = next(
                item
                for item in requests
                if item["model"] in primaries and item["messages"] == alternate["messages"]
            )
            assert original["provider"]["only"] == ["google-ai-studio"]
            expected = dict(original)
            if "tools" in original:
                [tool] = original["tools"]
                assert "max_uses" not in tool["parameters"]
                expected["tools"] = [{**tool, "parameters": {**tool["parameters"], "max_uses": 3}}]
            assert alternate == {
                **expected,
                "model": researcher if "tools" in original else author,
                "provider": {
                    "allow_fallbacks": False,
                    "require_parameters": True,
                    "sort": "throughput",
                    "max_price": {"prompt": 0, "completion": 0, "request": 0, "image": 0},
                },
            }
        interrupted = False
        requests.clear()
        next_report = generator.get_threat_intelligence("Example Threat")
        assert [item["model"] for item in requests] == [research_model] * 3 + [synthesis_model]
        for route, primary, count in [
            (next_report["_research_route"], research_model, 3),
            (next_report["_synthesis_route"], synthesis_model, 1),
        ]:
            assert not route["used_fallback"]
            assert route["request_count"] == count
            assert route["requested_models"] == route["actual_models"] == [primary]


@pytest.mark.parametrize("denial", ["http", "refusal_part", "error_part", "filtered"])
def test_parallel_research_denial_suppresses_sibling_alternates_only_for_this_report(
    monkeypatch, denial
):
    from threading import Event

    from src.core.openrouter_client import ModelAccessDeniedError

    alternate = "example/research:free"
    monkeypatch.setenv("SENTRYSEARCH_RESEARCH_FALLBACK_MODEL", alternate)
    started = Barrier(3)
    denial_recorded = Event()
    first_report = True
    requests = []

    class Calls(list):
        def append(self, call):
            super().append(call)
            if not call.retryable:
                denial_recorded.set()

    def respond(request):
        model = json.loads(request.content)["model"]
        requests.append(model)
        if model != alternate:
            if first_report:
                if started.wait(timeout=10) == 0:
                    if denial == "http":
                        return httpx.Response(403)
                    parts: list[dict[str, object]] = [{"type": "text", "text": "Partial findings"}]
                    choice = {"finish_reason": "stop", "message": {"content": parts}}
                    if denial == "filtered":
                        choice["native_finish_reason"] = "content_filter"
                    elif denial == "error_part":
                        parts.append({"type": "error", "error": {"code": 403}})
                    else:
                        parts.append({"type": "refusal", "refusal": "denied"})
                    return httpx.Response(200, json={"model": model, "choices": [choice]})
                assert denial_recorded.wait(timeout=10)
            return httpx.Response(429, json={"error": {"code": 429}})
        message = {
            "content": "Research findings",
            "annotations": [
                {"type": "url_citation", "url_citation": {"url": "https://example.com/report"}}
            ],
        }
        return httpx.Response(
            200, json={"model": model, "choices": [{"finish_reason": "stop", "message": message}]}
        )

    with ModelClient(api_key="test-key", transport=httpx.MockTransport(respond)) as client:
        client.bind_call_log(Calls())
        monkeypatch.setattr("src.core.threat_profile_generator.create_model_client", lambda: client)
        generator = ThreatProfileGenerator(enable_tracing=False, enable_metrics=False)
        with pytest.raises(ModelAccessDeniedError):
            generator._research_evidence("Example Threat")
        assert len(client.call_log) == len(requests) == 3
        assert alternate not in requests
        assert not any(call.succeeded for call in client.call_log)
        first_report = False
        requests.clear()
        result = generator._research_evidence("Example Threat")
        assert len(result.content) == requests.count(alternate) == 3


@pytest.mark.parametrize(
    "case",
    [
        "valid",
        "two_missing",
        "all_missing",
        "denied",
        "ambiguous",
        "no_passages",
        "unknown_id",
        "invented_text",
        "alternate_failure",
    ],
)
def test_paid_research_selects_admitted_passages_after_siblings_finish(
    case, monkeypatch, threat_profile_data
):
    from src.core.openrouter_client import ModelClientError
    from src.core.generation_failures import EvidenceUnavailableError

    if case == "no_passages":
        _repeat_captured_passages(monkeypatch)
    url = "https://research.vendor-security.com/report"
    profile = generated_embedded_profile(threat_profile_data)
    profile["webSearchSources"]["primarySources"][0].update(
        {"url": url, "domain": "research.vendor-security.com"}
    )
    profile["referencesAndIntelligenceSharing"]["sources"][0]["url"] = url
    profile["operationalGuidance"]["communityResources"][0]["url"] = url
    requests = []
    paid = "deepseek/deepseek-v4.1-flash-1214"
    from src.core.threat_profile_generator import capture_source_snapshots as capture

    captured = []

    def observe(sources):
        captured.extend(sources)
        return capture(sources)

    monkeypatch.setattr("src.core.threat_profile_generator.capture_source_snapshots", observe)

    def respond(request):
        body = json.loads(request.content)
        requests.append(body)
        message = {}
        usage: dict[str, object] = {
            "prompt_tokens": 100,
            "completion_tokens": 10,
            "total_tokens": 110,
        }
        if "tools" in body:
            assert body["model"] != paid
            prompt = body["messages"][-1]["content"]
            if case == "all_missing" or "Observed technical behavior" in prompt:
                return httpx.Response(429, json={"error": {"code": 429}})
            if "Detection, mitigation," in prompt:
                if case == "denied":
                    return httpx.Response(403)
                if case == "ambiguous":
                    return httpx.Response(503, json={"error": {"code": 503}, "usage": {}})
                if case == "two_missing":
                    return httpx.Response(503, json={"error": {"code": 503}})
            message = {
                "content": "Raw sibling dossier",
                "annotations": [{"type": "url_citation", "url_citation": {"url": url}}],
            }
            usage["server_tool_use"] = {"web_search_requests": 1}
        elif body["model"] == paid:
            assert len(requests) == 4
            assert len(captured) == 1
            assert captured[0]["focusIndexes"] == ([2] if case == "two_missing" else [1, 2])
            assert "MUST use web search" not in str(body)
            assert "Raw sibling dossier" not in str(body)
            assert "session_id" not in body and "cache_control" not in str(body)
            assert body["provider"]["zdr"] and body["provider"]["only"] == ["digitalocean"]
            payload = json.loads(body["messages"][-1]["content"])
            choices = payload["passages"]
            assert all(key.startswith("S1:") for key in choices)
            assert "Remote access" in str(choices)
            if case == "alternate_failure":
                return httpx.Response(503, json={"error": {"code": 503}})
            selection: dict[str, object] = {
                "citations": ["unknown" if case == "unknown_id" else next(iter(choices))]
            }
            if case == "invented_text":
                selection["findings"] = "invented"
            message = {"content": json.dumps(selection)}
            usage.update(cost=0.00002, is_byok=False)
        else:
            assert "Selected captured passages" in str(body["messages"])
            message = {"content": json.dumps(profile)}
        return httpx.Response(
            200,
            json={
                "model": body["model"],
                "provider": "DigitalOcean" if body["model"] == paid else "Google AI Studio",
                "choices": [{"finish_reason": "stop", "message": message}],
                "usage": usage,
            },
        )

    with ModelClient(api_key="test-key", transport=httpx.MockTransport(respond)) as client:
        monkeypatch.setattr("src.core.threat_profile_generator.create_model_client", lambda: client)
        generator = ThreatProfileGenerator(enable_tracing=False, enable_metrics=False)
        generator.enable_quality_control = False
        if case in ("valid", "two_missing"):
            report = generator.get_threat_intelligence("Example Threat")
            assert report["evidenceAdmissibility"]["status"] == "passed"
            assert "Technical behavior" in report["researchPlan"]["remainingGaps"]
            assert ("Detection and response" in report["researchPlan"]["remainingGaps"]) == (
                case == "two_missing"
            )
            assert report["_research_route"]["used_fallback"]
            assert sum(call.web_search_calls for call in client.call_log) == (
                1 if case == "two_missing" else 2
            )
            assert len(requests) == 5
        else:
            with pytest.raises((ModelClientError, EvidenceUnavailableError)):
                generator.get_threat_intelligence("Example Threat")
            assert len(requests) <= 4
    assert len([r for r in requests if r["model"] == paid]) == int(
        case in ("valid", "two_missing", "unknown_id", "invented_text", "alternate_failure")
    )
