from copy import deepcopy
from hashlib import sha256
from itertools import product
import json

import pytest

from src.core.evidence_admissibility import (
    EvidenceDisposition,
    SourcePurpose,
    _classify_indicator,
    assess_profile_evidence,
    classify_research_sources,
    is_public_unicast_ip,
    quarantine_rejected_indicator_items,
    research_source_observations,
)
from src.core.generation_failures import (
    EvidenceAdmissibilityError,
    EvidenceCoverageError,
    _safety_reasons,
    build_generation_failure,
)
from src.domain.reports import GenerationStage

OPERATIONAL_SOURCE = {
    "sourceId": "S1",
    "url": "https://research.vendor-security.com/report",
    "title": "Vendor threat analysis",
    "contentSnapshot": {
        "status": "captured",
        "capturedAt": "2026-08-15T12:00:00+00:00",
        "sha256": "a" * 64,
        "text": "Captured support for observed threat behavior and mitigations.",
        "pageAge": "2026-08-14",
    },
}


def _append_claim(
    profile: dict,
    *,
    claim_field: str,
    claim_index: int,
    claim: str,
) -> None:
    profile["claimAttribution"]["claims"].append(
        {
            "claimClass": "detection_indicator",
            "claimField": claim_field,
            "claimIndex": claim_index,
            "claim": claim,
            "evidenceRole": "direct_evidence",
            "sourceIds": ["S1"],
            "supportingEvidence": [
                {
                    "sourceId": "S1",
                    "excerpt": "Captured support",
                    "snapshotSha256": "a" * 64,
                }
            ],
        }
    )


def test_source_purpose_names_training_and_special_use_context():
    sources = classify_research_sources(
        [
            {
                "sourceId": "S1",
                "url": "https://malwareandmonsters.com/im-handbook/resources/scenario-cards/noodle-rat/biotech-research/large-group/organizational-context.html",
                "title": "Noodle RAT scenario card",
            },
            {
                "sourceId": "S2",
                "url": "https://www.rfc-editor.org/rfc/rfc5737.html",
                "title": "IPv4 Address Blocks Reserved for Documentation",
            },
        ]
    )

    assert sources[0]["evidencePurpose"] == SourcePurpose.EXCLUDED_NON_OPERATIONAL.value
    assert sources[0]["evidenceRuleId"] == "source.training-scenario"
    assert sources[1]["evidencePurpose"] == SourcePurpose.CONTEXT_ONLY.value
    assert sources[1]["evidenceRuleId"] == "source.special-use-reference"


def test_source_without_captured_content_is_never_admitted_by_default():
    [source] = classify_research_sources(
        [
            {
                "sourceId": "S1",
                "url": "https://research.vendor-security.com/report",
                "title": "Vendor threat analysis",
            }
        ]
    )

    assert source["evidencePurpose"] == SourcePurpose.CONTEXT_ONLY.value
    assert source["evidenceDisposition"] == EvidenceDisposition.CONTEXT_REQUIRED.value
    assert source["evidenceRuleId"] == "source.intent-unverified"


def test_one_generic_security_word_does_not_establish_operational_intent():
    [source] = classify_research_sources(
        [
            {
                "sourceId": "S1",
                "url": "https://documents.vendor-security.com/overview",
                "title": "Security overview",
                "contentSnapshot": {
                    "status": "captured",
                    "capturedAt": "2026-08-15T12:00:00+00:00",
                    "sha256": "d" * 64,
                    "text": "This document discusses threat awareness for all employees.",
                },
            }
        ]
    )

    assert source["evidencePurpose"] == SourcePurpose.CONTEXT_ONLY.value
    assert source["evidenceRuleId"] == "source.intent-ambiguous"


def test_training_language_in_captured_content_excludes_a_neutral_github_url():
    [source] = classify_research_sources(
        [
            {
                "sourceId": "S8",
                "url": "https://github.com/example/security/blob/main/noodle-rat.qmd",
                "title": "Noodle RAT details",
                "contentSnapshot": {
                    "status": "captured",
                    "capturedAt": "2026-08-15T12:00:00+00:00",
                    "sha256": "b" * 64,
                    "text": "Advanced Noodle RAT training guide for game-based security education.",
                },
            }
        ]
    )

    assert source["evidencePurpose"] == SourcePurpose.EXCLUDED_NON_OPERATIONAL.value
    assert source["evidenceRuleId"] == "source.training-scenario"


def test_training_source_remains_named_when_not_used_operationally(threat_profile_data):
    assessment = assess_profile_evidence(
        deepcopy(threat_profile_data),
        [
            OPERATIONAL_SOURCE,
            {
                "sourceId": "S2",
                "url": "https://malwareandmonsters.com/resources/scenario-cards/noodle-rat",
                "title": "Incident-response training exercise",
            },
        ],
    )

    assert assessment["status"] == "passed"
    assert assessment["summary"]["excludedSources"] == 1
    excluded = assessment["sourceObservations"][1]
    assert excluded["sourceId"] == "S2"
    assert excluded["disposition"] == EvidenceDisposition.EXCLUDED.value


def test_test_net_indicator_fails_closed_even_with_a_source(threat_profile_data):
    profile = deepcopy(threat_profile_data)
    profile["detectionAndMitigation"]["iocs"]["ips"] = ["198.51.100.87"]
    _append_claim(
        profile,
        claim_field="ips",
        claim_index=0,
        claim="198.51.100.87",
    )

    with pytest.raises(EvidenceAdmissibilityError) as captured:
        assess_profile_evidence(profile, [OPERATIONAL_SOURCE])

    assessment = captured.value.assessment
    assert assessment["status"] == "blocked"
    assert assessment["summary"]["rejectedIndicators"] == 1
    ip_observation = next(
        item for item in assessment["indicatorObservations"] if item["claimField"] == "ips"
    )
    assert ip_observation["ruleId"] == "indicator.ip-documentation"


def test_test_net_infrastructure_outside_the_ioc_list_also_fails_closed(
    threat_profile_data,
):
    profile = deepcopy(threat_profile_data)
    profile["commandAndControl"][
        "communicationMethods"
    ] = "The implant beacons to 198.51.100.87 over HTTPS."

    with pytest.raises(EvidenceAdmissibilityError) as captured:
        assess_profile_evidence(profile, [OPERATIONAL_SOURCE])

    observation = next(
        item
        for item in captured.value.assessment["indicatorObservations"]
        if item["value"] == "198.51.100.87"
    )
    assert observation["claimField"] == "commandAndControl.communicationMethods"
    assert observation["ruleId"] == "indicator.ip-documentation"


def test_private_address_is_retained_with_context_flag(threat_profile_data):
    profile = deepcopy(threat_profile_data)
    profile["detectionAndMitigation"]["iocs"]["ips"] = ["10.20.30.40"]
    _append_claim(profile, claim_field="ips", claim_index=0, claim="10.20.30.40")

    assessment = assess_profile_evidence(profile, [OPERATIONAL_SOURCE])

    assert assessment["status"] == "passed"
    assert assessment["summary"]["contextIndicators"] == 1
    ip_observation = next(
        item for item in assessment["indicatorObservations"] if item["claimField"] == "ips"
    )
    assert ip_observation["ruleId"] == "indicator.ip-private-context"


@pytest.mark.parametrize(
    ("claim_field", "value", "rule_id"),
    [
        ("domains", "payload.example.com", "indicator.domain-reserved-example"),
        ("urls", "https://example.net/c2", "indicator.url-host-reserved-example"),
        ("hashes", "not-a-complete-hash", "indicator.hash-invalid"),
    ],
)
def test_reserved_or_malformed_indicators_fail_closed(
    threat_profile_data,
    claim_field,
    value,
    rule_id,
):
    profile = deepcopy(threat_profile_data)
    profile["detectionAndMitigation"]["iocs"][claim_field] = [value]
    _append_claim(profile, claim_field=claim_field, claim_index=0, claim=value)

    with pytest.raises(EvidenceAdmissibilityError) as captured:
        assess_profile_evidence(profile, [OPERATIONAL_SOURCE])

    observation = next(
        item
        for item in captured.value.assessment["indicatorObservations"]
        if item["claimField"] == claim_field
    )
    assert observation["ruleId"] == rule_id


@pytest.mark.parametrize(
    ("claim_field", "value", "rule_id"),
    [
        ("urls", "hxxps://evil[.]com/path", "indicator.url-invalid"),
        ("urls", "https://evil[.]com/path", "indicator.url-invalid"),
        ("urls", "http://[bad", "indicator.url-invalid"),
        ("urls", "http://[2606:4700::1111]evil.com/path", "indicator.url-invalid"),
        ("urls", "https://evil.com:port/path", "indicator.url-invalid"),
        ("urls", "https://evil.com:70000/path", "indicator.url-invalid"),
        # Browsers read the backslash as a slash and open the first host.
        ("urls", "http://10.0.0.5\\@8.8.8.8/", "indicator.url-invalid"),
        ("urls", "http://evil.com\\@evil.net/", "indicator.url-invalid"),
        ("domains", "https://evil[.]com/path", "indicator.domain-invalid"),
        ("domains", "http://[bad", "indicator.domain-invalid"),
    ],
)
def test_malformed_urls_are_quarantined_beside_valid_indicators(claim_field, value, rule_id):
    valid = {"urls": "https://evil.com:8443/path", "domains": "evil.com"}[claim_field]
    profile = {"detectionAndMitigation": {"iocs": {claim_field: [value, valid]}}}

    [observation] = quarantine_rejected_indicator_items(profile)

    assert profile["detectionAndMitigation"]["iocs"][claim_field] == [valid]
    assert observation["value"] == value
    assert observation["ruleId"] == rule_id


@pytest.mark.parametrize(
    ("host", "verdict"),
    [
        ("45.77.10.20", "public"),
        ("45.77.10.20.", "public"),
        ("45.77.10.20:8443", "public"),
        ("user:pass@45.77.10.20", "public"),
        ("[2606:4700::1111]", "public"),
        ("[2606:4700::1111]:8443", "public"),
        ("192.0.2.10", "documentation"),
        ("[2001:db8::1]:443", "documentation"),
        ("127.0.0.1", "special-use"),
        ("169.254.169.254", "special-use"),
        ("[::1]", "special-use"),
        ("[::ffff:127.0.0.1]", "special-use"),
        ("10.20.30.40", "private-context"),
        ("[fd00::1]", "private-context"),
        ("[::ffff:45.77.10.20]", "non-global"),
        ("[2606:4700::45.77.10.20]", "public"),
        ("[::127.0.0.1]", "special-use"),
        ("[::7f00:1]", "special-use"),
        ("[::a00:1]", "private-context"),
        ("[::2d4d:a14]", "non-global"),
        ("[::ffff:0:7f00:1]", "special-use"),
        ("[fec0::1]", "special-use"),
        ("[::192.0.2.1]", "documentation"),
        ("[2001:4860::192.0.2.1]:8443", "documentation"),
        ("[2606:4700::10.0.0.1]", "private-context"),
        ("[2606:4700::1111%25eth0]", "invalid"),
        ("[v1.evil:com]", "invalid"),
    ],
)
def test_url_ip_hosts_follow_the_plain_address_rules(host, verdict):
    url = f"http://{host}/payload"
    profile = {"detectionAndMitigation": {"iocs": {"urls": [url]}}}

    disposition, _, rule_id = _classify_indicator("urls", url)
    observations = quarantine_rejected_indicator_items(profile)

    assert rule_id == f"indicator.url-host-ip-{verdict}"
    kept = verdict in {"public", "private-context"}
    assert profile["detectionAndMitigation"]["iocs"]["urls"] == ([url] if kept else [])
    assert [item["ruleId"] for item in observations] == ([] if kept else [rule_id])
    if verdict != "invalid":
        address = host.rpartition("@")[2].removesuffix(":8443").removesuffix(":443").strip("[].")
        assert disposition == _classify_indicator("ips", address)[0]


@pytest.mark.parametrize(
    "host",
    ["2130706433", "0x7f000001", "0x7f.1", "127.1", "010.0.0.1", "300.1.1.1", "1.2.3.4.5"],
)
def test_url_hosts_that_only_resemble_an_address_stay_rejected(host):
    disposition, _, rule_id = _classify_indicator("urls", f"http://{host}/payload")

    assert disposition is EvidenceDisposition.REJECTED
    assert rule_id == "indicator.url-host-invalid"


@pytest.mark.parametrize(
    ("url", "counted"),
    [
        ("http://45.77.10.20/1", "admittedIndicators"),
        ("http://45.77.10.20/99", "admittedIndicators"),
        ("http://192.168.10.20/99", "contextIndicators"),
        ("http://192.168.10.20./99", "contextIndicators"),
        ("http://[2606:4700::192.168.10.20]/99", "contextIndicators"),
        ("http://user:p@45.77.10.20/99", "admittedIndicators"),
        ("http://a@b@45.77.10.20/99", "admittedIndicators"),
        ("http://user@192.168.10.20/99", "contextIndicators"),
        ("http://45.77.10.20/scan/45.77.10.20/99", "admittedIndicators"),
    ],
)
def test_a_url_with_an_ip_host_is_assessed_once(threat_profile_data, url, counted):
    profile = deepcopy(threat_profile_data)
    profile["detectionAndMitigation"]["iocs"]["urls"] = [url]
    _append_claim(profile, claim_field="urls", claim_index=0, claim=url)

    before = assess_profile_evidence(deepcopy(threat_profile_data), [OPERATIONAL_SOURCE])
    assessment = assess_profile_evidence(profile, [OPERATIONAL_SOURCE])

    assert assessment["status"] == "passed"
    address_observations = [
        item["value"] for item in assessment["indicatorObservations"] if ".10.20" in item["value"]
    ]
    assert address_observations == [url]
    assert assessment["summary"][counted] == 1 + before["summary"][counted]


@pytest.mark.parametrize(
    ("claim_field", "value", "rule_id"),
    [
        ("urls", "http://45.77.10.20/flash/32.0.0.465/setup.exe", "indicator.ip-invalid"),
        ("urls", "http://evil.net/flash/32.0.0.465/setup.exe", "indicator.ip-invalid"),
        ("urls", "http://45.77.10.20/x?u=http://127.0.0.1/", "indicator.ip-special-use"),
        ("urls", "http://evil.net/x?u=127.0.0.1", "indicator.ip-special-use"),
        ("urls", "http://192.0.2.7:pw@evil.net/", "indicator.ip-documentation"),
        ("urls", "http://[2606:4700::1111]/192.0.2.7", "indicator.ip-documentation"),
        ("urls", "http://45.77.10.20:8080/a?b=1.2.3.4/33", "indicator.ip-invalid"),
        ("domains", "http://evil.net/x?u=127.0.0.1", "indicator.ip-special-use"),
        ("ips", "45.77.10.20 and 32.0.0.465", "indicator.ip-invalid"),
    ],
)
def test_an_indicator_that_contains_a_rejected_address_is_quarantined_alone(
    threat_profile_data, claim_field, value, rule_id
):
    valid = {"urls": "http://evil.net/a", "domains": "evil.net", "ips": "45.77.10.20"}[claim_field]
    profile = deepcopy(threat_profile_data)
    profile["detectionAndMitigation"]["iocs"][claim_field] = [value, valid]
    _append_claim(profile, claim_field=claim_field, claim_index=1, claim=valid)

    [observation] = quarantine_rejected_indicator_items(profile)

    assert (observation["value"], observation["ruleId"]) == (value, rule_id)
    assert profile["detectionAndMitigation"]["iocs"][claim_field] == [valid]
    profile["claimAttribution"]["claims"][-1]["claimIndex"] = 0
    assert assess_profile_evidence(profile, [OPERATIONAL_SOURCE])["status"] == "passed"


def test_no_url_left_after_quarantine_can_block_the_assessment(threat_profile_data):
    hosts = ["evil.net", "45.77.10.20", "192.168.1.5", "[2606:4700::1111]", "[2606:4700::10.0.0.1]"]
    addresses = ["8.8.8.8", "10.0.0.9", "127.0.0.1", "192.0.2.7", "32.0.0.465", "1.2.3.4.5"]
    shapes = [
        "http://{a}@{h}/",
        "http://u:{a}@{h}/",
        "http://{h}:8080/{a}",
        "http://{h}/v{a}/setup.exe",
        "http://{h}/x/{a}/24",
        "http://{h}/x-{a}/33#top",
        "http://{h}/?u={a}/8",
        "http://{h}/?u=http://{a}/99",
        "http://{h}/a#{a}",
    ]
    urls = [shape.format(h=h, a=a) for shape, h, a in product(shapes, hosts, addresses)]
    profile = deepcopy(threat_profile_data)
    profile["detectionAndMitigation"]["iocs"]["urls"] = list(urls)

    removed = quarantine_rejected_indicator_items(profile)
    kept = profile["detectionAndMitigation"]["iocs"]["urls"]

    assert len(removed) + len(kept) == len(urls)
    # The scan reads the number after the address as a network in these forms.
    harmless = {url for url in urls if "8.8.8.8" in url and not url.endswith(("/8", "/33#top"))}
    assert harmless <= set(kept)
    for index, url in enumerate(kept):
        _append_claim(profile, claim_field="urls", claim_index=index, claim=url)
    assert assess_profile_evidence(profile, [OPERATIONAL_SOURCE])["status"] == "passed"


@pytest.mark.parametrize(
    ("address", "public"),
    [
        ("2606:4700::1111", True),
        ("2606:4700::45.77.10.20", True),
        ("::127.0.0.1", False),
        ("2606:4700::10.0.0.1", False),
        ("2001:4860::192.0.2.1", False),
    ],
)
def test_an_embedded_address_decides_whether_a_destination_is_public(address, public):
    assert is_public_unicast_ip(address) is public
    assert public is (_classify_indicator("ips", address)[0] is EvidenceDisposition.ADMITTED)


@pytest.mark.parametrize(
    "url",
    [
        "http://198.51.100.87/99",
        "http://user:p@198.51.100.87/99",
        "http://evil.net/scan/198.51.100.87/99",
    ],
)
def test_documentation_address_in_a_prose_url_still_fails_closed(threat_profile_data, url):
    profile = deepcopy(threat_profile_data)
    profile["commandAndControl"]["communicationMethods"] = f"It polls {url} hourly."

    with pytest.raises(EvidenceAdmissibilityError) as captured:
        assess_profile_evidence(profile, [OPERATIONAL_SOURCE])

    [finding] = captured.value.assessment["blockingFindings"]
    assert "rejected infrastructure 198.51.100.87: Documentation-only" in finding


@pytest.mark.parametrize(
    "network",
    [
        "45.77.10.20/1",
        "198.51.100.0/24",
        "ops@45.77.10.20/1",
        "http://evil.net/a and 45.77.10.20/1",
        "http://evil.net/?net=45.77.10.20/1",
        "http://evil.net/?net=/45.77.10.20/1",
        "http://evil.net/a,45.77.10.20/1",
    ],
)
def test_a_network_in_prose_is_still_judged_by_its_whole_range(threat_profile_data, network):
    profile = deepcopy(threat_profile_data)
    profile["commandAndControl"]["communicationMethods"] = f"It scans {network} hourly."

    with pytest.raises(EvidenceAdmissibilityError):
        assess_profile_evidence(profile, [OPERATIONAL_SOURCE])


@pytest.mark.parametrize(
    ("claim_field", "value"),
    [("ips", "198.51.100.87"), ("urls", "http://198.51.100.87/payload")],
)
def test_safety_failure_names_the_address_rule_for_ips_and_urls(
    threat_profile_data, claim_field, value
):
    profile = deepcopy(threat_profile_data)
    profile["detectionAndMitigation"]["iocs"][claim_field] = [value]
    _append_claim(profile, claim_field=claim_field, claim_index=0, claim=value)

    with pytest.raises(EvidenceAdmissibilityError) as captured:
        assess_profile_evidence(profile, [OPERATIONAL_SOURCE])

    assert _safety_reasons(captured.value.assessment) == [
        "Final safety checks rejected an address reserved for documentation."
    ]


def test_a_malformed_source_url_is_classified_without_a_host():
    [source] = classify_research_sources(
        [{"sourceId": "S1", "url": "https://evil[.]com/path", "title": "Broken citation"}]
    )

    assert source["evidencePurpose"] == SourcePurpose.CONTEXT_ONLY.value
    [observation] = research_source_observations([source])
    assert observation["url"] == "https://evil[.]com/path"
    assert observation["domain"] == ""


def test_invalid_embedded_indicators_are_quarantined_before_operational_reuse():
    profile = {
        "detectionAndMitigation": {
            "iocs": {
                "hashes": [],
                "domains": [],
                "ips": [
                    {
                        "value": "See vendor report for current infrastructure",
                        "evidenceRole": "direct_evidence",
                        "sourceIds": ["S1"],
                        "supportingEvidence": [{"sourceId": "S1", "excerpt": "See vendor report"}],
                    },
                    {
                        "value": "10.20.30.40",
                        "evidenceRole": "direct_evidence",
                        "sourceIds": ["S1"],
                        "supportingEvidence": [{"sourceId": "S1", "excerpt": "10.20.30.40"}],
                    },
                ],
                "urls": [],
                "filenames": [],
            }
        }
    }

    observations = quarantine_rejected_indicator_items(profile)

    assert [item["value"] for item in profile["detectionAndMitigation"]["iocs"]["ips"]] == [
        "10.20.30.40"
    ]
    assert observations == [
        {
            "claimField": "ips",
            "claimIndex": 0,
            "value": "See vendor report for current infrastructure",
            "disposition": "excluded",
            "reason": (
                "Removed before operational reuse. "
                "Indicator is not a valid IP address or network."
            ),
            "ruleId": "indicator.ip-invalid",
        }
    ]


def test_schema_five_requires_every_high_risk_field_item(threat_profile_data):
    profile = deepcopy(threat_profile_data)
    profile["claimAttribution"]["claims"] = profile["claimAttribution"]["claims"][:-1]

    with pytest.raises(
        EvidenceCoverageError, match="incomplete high-risk claim coverage"
    ) as captured:
        assess_profile_evidence(profile, [OPERATIONAL_SOURCE])

    assert captured.value.assessment["status"] == "unassessed"
    assert captured.value.assessment["summary"]["safetyFindings"] == 0
    assert captured.value.assessment["summary"]["coverageFindings"] == 1


def test_typed_failure_keeps_the_application_owned_evidence_audit():
    assessment = {
        "schemaVersion": "1",
        "status": "blocked",
        "sourceObservations": [],
        "indicatorObservations": [],
        "blockingFindings": ["Documentation address was rejected."],
        "summary": {"rejectedIndicators": 1},
    }
    error = EvidenceAdmissibilityError(
        "unsafe evidence",
        findings=assessment["blockingFindings"],
        assessment=assessment,
    )

    failure = build_generation_failure(error, stage=GenerationStage.VALIDATING)

    assert failure["error_code"] == "evidence_inadmissible"
    assert failure["retryable"] is False
    assert failure["evidence_admissibility"] == assessment


def test_incomplete_coverage_has_its_own_retryable_failure_taxonomy():
    assessment = {
        "schemaVersion": "1",
        "status": "unassessed",
        "sourceObservations": [],
        "indicatorObservations": [],
        "blockingFindings": ["riskFactors[0] lacks direct source identity."],
        "summary": {"safetyFindings": 0, "coverageFindings": 1},
    }
    error = EvidenceCoverageError(
        "incomplete evidence",
        findings=assessment["blockingFindings"],
        assessment=assessment,
    )

    failure = build_generation_failure(error, stage=GenerationStage.VALIDATING)

    assert failure["error_code"] == "evidence_incomplete"
    assert failure["retryable"] is True
    assert failure["evidence_admissibility"] == assessment


@pytest.mark.parametrize(
    "value,rule_id",
    [
        # Networks that contain reserved space without lying inside it.
        ("203.0.113.0/23", "indicator.ip-documentation"),
        ("2000::/3", "indicator.ip-documentation"),
        # IPv4 embedded in NAT64 well-known prefix and IPv4-mapped addresses.
        ("64:ff9b::c000:201", "indicator.ip-documentation"),
        ("64:ff9b::7f00:1", "indicator.ip-special-use"),
        ("64:ff9b::a00:1", "indicator.ip-private-context"),
        ("::ffff:198.51.100.7", "indicator.ip-documentation"),
        # The deprecated IPv4-compatible form, which names the same hosts in hex.
        ("::7f00:1", "indicator.ip-special-use"),
        ("::a00:1", "indicator.ip-private-context"),
        ("::c000:201", "indicator.ip-documentation"),
        ("::2d4d:a14", "indicator.ip-non-global"),
        ("::", "indicator.ip-special-use"),
        ("::1", "indicator.ip-special-use"),
        # The IPv4-translated form.
        ("::ffff:0:7f00:1", "indicator.ip-special-use"),
        ("::ffff:0:a00:1", "indicator.ip-private-context"),
        ("::ffff:0:c000:201", "indicator.ip-documentation"),
        ("::ffff:0:2d4d:a14", "indicator.ip-non-global"),
        ("fec0::1", "indicator.ip-special-use"),
        # Only 2000::/3 holds global unicast IPv6 addresses.
        ("::1:0:0:1", "indicator.ip-non-global"),
        ("64:ff9b::1:0:0", "indicator.ip-non-global"),
        ("200::1", "indicator.ip-non-global"),
        ("4000::1", "indicator.ip-non-global"),
        ("fe00::1", "indicator.ip-non-global"),
        # Non-global IPv6 blocks the runtime does not recognize.
        ("5f00::1", "indicator.ip-special-use"),
        ("3fff::1", "indicator.ip-documentation"),
        ("2002:c000:201::1", "indicator.ip-special-use"),
        # Unchanged admissions.
        ("64:ff9b::808:808", "indicator.ip-public"),
        ("2606:4700:4700::1111", "indicator.ip-public"),
    ],
)
def test_ip_indicator_rule_checks_every_address_a_value_covers(value, rule_id):
    from src.core.evidence_admissibility import _classify_indicator

    assert _classify_indicator("ips", value)[2] == rule_id


_BUILD = "Copperleaf Agent build 2.4.301.6"


def _build_claim(claim: str = _BUILD, excerpt: str = _BUILD):
    source: dict = deepcopy(OPERATIONAL_SOURCE)
    snapshot = source["contentSnapshot"]
    snapshot["text"] = f"Threat detection report. {excerpt}"
    snapshot["sha256"] = sha256(snapshot["text"].encode()).hexdigest()
    profile = {
        "forensicArtifacts": {"networkArtifacts": [claim]},
        "claimAttribution": {"schemaVersion": "5", "claims": []},
    }
    _append_claim(profile, claim_field="networkArtifacts", claim_index=0, claim=claim)
    record = profile["claimAttribution"]["claims"][0]
    record["claimClass"] = "forensic_artifact"
    record["supportingEvidence"][0].update(excerpt=excerpt, snapshotSha256=snapshot["sha256"])
    return profile, source


def _materialize_build(software, excerpt):
    from src.core.threat_profile_generator import _materialize_and_validate_evidence

    def item(value, excerpt):
        return {
            "value": value,
            "evidenceRole": "direct_evidence",
            "sourceIds": ["S1"],
            "supportingEvidence": [{"sourceId": "S1", "excerpt": excerpt}],
        }

    _, source = _build_claim(software, excerpt)
    other = item("Threat detection", "Threat detection report.")
    profile = {
        "webSearchSources": {"primarySources": []},
        "referencesAndIntelligenceSharing": {},
        "operationalGuidance": {},
        "threatIntelligence": {"riskAssessment": {"riskFactors": [other]}},
        "forensicArtifacts": {"networkArtifacts": [item(software, excerpt)]},
        "detectionAndMitigation": {"behavioralIndicators": [other]},
        "mitigationAndResponse": {"preventiveMeasures": [other]},
    }
    _materialize_and_validate_evidence(profile, [source])
    return profile, source


@pytest.mark.parametrize("label", ["version"])
@pytest.mark.parametrize(
    "description",
    [
        "Current",
        "Installed",
        "Latest",
        "Device",
        "Release",
        "Operating",
        "Prerelease",
        "Current Agent",
        "Affected Browser",
        "Device Client",
        "Unpatched Application",
        "Logs recorded Current",
        "The user agent reported Vulnerable",
    ],
)
def test_generic_build_descriptions_cannot_identify_a_product(description, label):
    text = f"{description} {label} 2.4.301.6"
    with pytest.raises(EvidenceAdmissibilityError) as failure:
        _materialize_build(text, text + ".")
    assert failure.value.assessment["indicatorObservations"][0]["ruleId"] == "indicator.ip-invalid"


@pytest.mark.parametrize(
    "claim",
    [
        f"{_BUILD} was detected.",
        f"Observed {_BUILD}.",
    ],
)
def test_version_label_does_not_establish_an_event(claim):
    with pytest.raises(EvidenceAdmissibilityError):
        _materialize_build(claim, f"{_BUILD}.")


@pytest.mark.parametrize(
    ("claim", "excerpt"),
    [
        (f"{_BUILD} was detected.", f"{_BUILD} was observed."),
        (f"Observed {_BUILD}.", f"Logs recorded {_BUILD}."),
        (f"Recorded {_BUILD}.", f"Logs recorded {_BUILD}."),
        (f"Logs recorded {_BUILD}.", f"The user agent reported {_BUILD}."),
        (f"The user agent reported {_BUILD}.", f"{_BUILD} was recorded."),
        (f"Observed {_BUILD} was recorded.", f"Observed {_BUILD} was recorded."),
    ],
)
def test_quoted_version_does_not_license_a_changed_or_ambiguous_event(claim, excerpt):
    profile, source = _build_claim(claim, excerpt)
    with pytest.raises(EvidenceAdmissibilityError):
        assess_profile_evidence(profile, [source])


@pytest.mark.parametrize(
    "observation",
    [
        f"{_BUILD}.",
        "CopperLeaf version 2.4.301.6.",
        f"Observed {_BUILD}.",
        f"{_BUILD} was detected.",
        f"Logs recorded {_BUILD}.",
        f"The user agent reported {_BUILD}.",
    ],
)
def test_named_version_preserves_the_original_observation(observation):
    profile, _ = _materialize_build(observation, observation)
    assert profile["evidenceAdmissibility"]["status"] == "passed"


@pytest.mark.parametrize(
    ("name", "label"),
    [
        ("Prerelease", "version"),
        ("Marigold", "version"),
        ("PreRelease", "build"),
        ("Prerelease Agent", "version"),
        ("Production Client", "build"),
    ],
)
def test_a_reporting_verb_does_not_identify_a_product(name, label):
    software = f"{name} {label} 4.2.00.397"
    with pytest.raises(EvidenceAdmissibilityError):
        _materialize_build(software, f"Logs recorded {software}.")


@pytest.mark.parametrize(
    ("prefix", "excerpt"),
    [
        ("Logs did not record ", "product Marigold version 4.2.00.397."),
        ("No such ", "product Marigold version 4.2.00.397."),
        ("Product: Marigold. ", "Logs recorded Marigold version 4.2.00.397."),
        ("", "Product: Marigold version 4.2.00.397 was not observed."),
    ],
)
def test_one_word_product_designation_must_be_affirmative_and_in_the_cited_passage(prefix, excerpt):
    profile, source = _build_claim("Marigold version 4.2.00.397", prefix + excerpt)
    support = profile["claimAttribution"]["claims"][0]["supportingEvidence"][0]
    support["excerpt"] = excerpt
    with pytest.raises(EvidenceAdmissibilityError):
        assess_profile_evidence(profile, [source])


@pytest.mark.parametrize(
    ("software", "prefix"),
    [
        (_BUILD, "Logs recorded"),
        ("Copperleaf Agent version 2.4.301.6", "Logs recorded"),
        ("Copperleaf Agent Build 4.2.00.397", "Logs recorded"),
        ("Copperleaf Agent Version 4.2.00.397", "Logs recorded"),
        ("Marigold version 4.2.00.397", "Logs recorded product"),
        ("Marigold build 4.2.00.397", "Product:"),
        ("Marigold Browser version 4.2.00.397", "Logs recorded"),
    ],
)
def test_named_version_survives_embedded_evidence_and_reassessment(software, prefix):
    from src.core.source_ledger import assert_claim_attribution_consistent

    number = software.split()[-1]
    excerpt = f"{prefix} {software}."
    profile, source = _materialize_build(software, excerpt)
    stored = json.loads(json.dumps(profile))
    assert_claim_attribution_consistent(stored)
    assert stored["forensicArtifacts"]["networkArtifacts"] == [software]
    resource = stored["operationalGuidance"]["communityResources"][0]
    assert excerpt in resource["focus"]
    assessment = assess_profile_evidence(stored, [source])
    assert assessment["status"] == "passed"
    assert assessment["indicatorObservations"] == []

    original_focus = resource["focus"]
    resource["focus"] = f"Not observed … {excerpt}"
    with pytest.raises(EvidenceAdmissibilityError):
        assess_profile_evidence(stored, [source])

    resource["focus"] = original_focus + f" … Address {number}."
    with pytest.raises(EvidenceAdmissibilityError):
        assess_profile_evidence(stored, [source])


@pytest.mark.parametrize(
    "claim",
    [
        "2.4.301.6",
        "Version 2.4.301.6",
        "Software build 2.4.301.6",
        "Agent version 2.4.301.6",
        "Suspect Copperleaf Agent version 2.4.301.6",
        "Copperleaf Agent version 192.0.02.7",
        "IP address 2.4.301.6",
        "Destination build 2.4.301.6",
        "Server-IP build 2.4.301.6",
        "User-Agent version 2.4.301.6",
        "Not-Observed version 2.4.301.6",
        "No Evidence version 2.4.301.6",
        "https://2.4.301.6/report",
        f"{_BUILD}/24",
        f"{_BUILD}:443",
        f"{_BUILD}.test",
        f"{_BUILD}.7",
        f"{_BUILD}789",
        f"{_BUILD}x",
        f"{_BUILD} was the destination.",
        f"Not {_BUILD}",
        f"Possibly {_BUILD}",
        "Observed Potential Copperleaf version 4.2.00.397",
        "Potential Agent build 2.4.301.6",
        "Probably Client build 2.4.301.6",
        f"{_BUILD} contacted 2.4.301.6.",
        f"Address 2.4.301.6. {_BUILD}.",
        f"{_BUILD}. Address 2.4.301.6.",
        "Copperleaf Agent version 02.4.3.6",
    ],
)
def test_ambiguous_or_mixed_uses_stay_blocked_even_when_quoted(claim):
    profile, source = _build_claim(claim, claim)
    with pytest.raises(EvidenceAdmissibilityError) as failure:
        assess_profile_evidence(profile, [source])
    assert failure.value.assessment["indicatorObservations"][0]["ruleId"] == "indicator.ip-invalid"


@pytest.mark.parametrize(
    "excerpt",
    [
        "Other Agent build 2.4.301.6",
        "Copperleaf Agent Pro build 2.4.301.6",
        "Copperleaf Agent build 2.4.301.60",
        "Copperleaf Agent build 2.4.301.5. Other Agent build 2.4.301.6",
        "Copperleaf Agent contacted 2.4.301.6",
        f"{_BUILD} was not observed.",
        f"{_BUILD} may be installed.",
        f"{_BUILD} only affects test clients.",
        f"{_BUILD}. Correction: the value is an address.",
    ],
)
def test_support_must_affirm_the_same_named_version(excerpt):
    profile, source = _build_claim(excerpt=excerpt)
    with pytest.raises(EvidenceAdmissibilityError):
        assess_profile_evidence(profile, [source])


@pytest.mark.parametrize(
    "case", ["missing", "other", "hash", "stale", "duplicate", "context", "unbound", "partial"]
)
def test_build_exception_requires_claim_and_snapshot_binding(case):
    profile, source = _build_claim()
    claims = profile["claimAttribution"]["claims"]
    if case == "missing":
        claims.clear()
    elif case == "other":
        claims[0]["claim"] = "Another claim"
    elif case == "hash":
        claims[0]["supportingEvidence"][0]["snapshotSha256"] = "b" * 64
    elif case == "stale":
        # The cited text is intact and both stored hashes agree, but the capture changed.
        snapshot = source["contentSnapshot"]
        snapshot["text"] = "Updated report. " + snapshot["text"]
    elif case == "duplicate":
        claims.append(deepcopy(claims[0]))
    elif case == "context":
        snapshot = source["contentSnapshot"]
        snapshot["text"] = f"Threat detection. No evidence of {_BUILD}."
        snapshot["sha256"] = sha256(snapshot["text"].encode()).hexdigest()
        claims[0]["supportingEvidence"][0]["snapshotSha256"] = snapshot["sha256"]
    elif case == "unbound":
        profile["summary"] = _BUILD
    elif case == "partial":
        profile["forensicArtifacts"]["networkArtifacts"][0] = f"Not observed … {_BUILD}"
    with pytest.raises(EvidenceAdmissibilityError):
        assess_profile_evidence(profile, [source])


@pytest.mark.parametrize(
    ("value", "rule"),
    [
        ("192.0.2.1", "indicator.ip-documentation"),
        ("127.0.0.1", "indicator.ip-special-use"),
        ("10.0.0.1", "indicator.ip-private-context"),
        ("8.8.8.8", None),
    ],
)
def test_address_rules_keep_precedence_over_version_labels(value, rule):
    claim = f"Copperleaf Agent version {value}"
    profile, source = _build_claim(claim, claim)
    if rule in {"indicator.ip-documentation", "indicator.ip-special-use"}:
        with pytest.raises(EvidenceAdmissibilityError) as failure:
            assess_profile_evidence(profile, [source])
        assessment = failure.value.assessment
    else:
        assessment = assess_profile_evidence(profile, [source])
    assert [row["ruleId"] for row in assessment["indicatorObservations"]] == (
        [rule] if rule else []
    )


def test_build_prose_does_not_exempt_structured_or_repeated_address():
    profile, source = _build_claim()
    profile["detectionAndMitigation"] = {"iocs": {"ips": [_BUILD]}}
    _append_claim(profile, claim_field="ips", claim_index=0, claim=_BUILD)
    with pytest.raises(EvidenceAdmissibilityError) as failure:
        assess_profile_evidence(profile, [source])
    assert failure.value.assessment["indicatorObservations"][0]["ruleId"] == "indicator.ip-invalid"


def test_same_version_cannot_hide_conflicting_support_from_another_source():
    profile, source = _build_claim()
    _, other = _build_claim(excerpt=f"Not {_BUILD}.")
    other["sourceId"] = "S2"
    claim = profile["claimAttribution"]["claims"][0]
    claim["sourceIds"].append("S2")
    claim["supportingEvidence"].append(
        {
            "sourceId": "S2",
            "excerpt": f"Not {_BUILD}.",
            "snapshotSha256": other["contentSnapshot"]["sha256"],
        }
    )
    with pytest.raises(EvidenceAdmissibilityError):
        assess_profile_evidence(profile, [source, other])


def test_classify_sources_canonicalizes_percent_encoded_and_dot_segment_paths():
    from src.core.evidence_admissibility import classify_sources

    operational_text = (
        "Observed malware intrusion campaign with forensic telemetry and C2 detection indicators."
    )
    sources = [
        {
            "sourceId": "S1",
            "url": "https://vendor.org/%74raining/exercise-1",
            "title": "Security analysis",
            "contentSnapshot": {
                "status": "captured",
                "text": operational_text,
                "sha256": "a" * 64,
            },
        },
        {
            "sourceId": "S2",
            "url": "https://vendor.org/a/../tabletop/drill",
            "title": "Security analysis",
            "contentSnapshot": {
                "status": "captured",
                "text": operational_text,
                "sha256": "b" * 64,
            },
        },
        {
            "sourceId": "S3",
            "url": "https://rfc-editor.org/rfc/%72fc5737",
            "title": "Address blocks",
            "contentSnapshot": {
                "status": "captured",
                "text": operational_text,
                "sha256": "c" * 64,
            },
        },
    ]

    classified = classify_sources(sources)
    assert classified[0].rule_id == "source.training-scenario"
    assert classified[0].disposition == "excluded"
    assert classified[1].rule_id == "source.training-scenario"
    assert classified[1].disposition == "excluded"
    assert classified[2].rule_id == "source.special-use-reference"
    assert classified[2].disposition == "context_required"
