"""A bounded repair may edit only destinations rejected in this request."""

from copy import deepcopy
from types import SimpleNamespace

import pytest

from src.core.generation_failures import EvidenceCoverageError
from src.core.source_ledger import materialize_embedded_claim_evidence, passage_catalog
from src.core.threat_profile_generator import _materialize_and_validate_evidence
from tests.test_passage_catalog import _catalog, _source
from tests.test_threat_profile_generator import generated_embedded_profile


def _item(text):
    return {
        "value": text,
        "sourceIds": ["S1"],
        "evidenceRole": "direct_evidence",
        "supportingEvidence": [{"sourceId": "S1", "excerpt": text}],
    }


@pytest.mark.parametrize(
    "text,excerpt,code",
    [
        ("Only affected machines.", "affected machines.", "dropped_qualifier"),
        ("Unaffected machines.", "affected machines.", "truncated_boundary"),
        (
            "Several affected machines. Additional affected machines.",
            "affected machines.",
            "conflicting_contexts",
        ),
        ("a " * 300 + "affected machines.", "affected machines.", "context_too_long"),
    ],
)
def test_distinct_context_failures_report_one_failed_item(text, excerpt, code):
    profile = {"threatIntelligence": {"riskAssessment": {"riskFactors": [_item(excerpt)]}}}
    with pytest.raises(EvidenceCoverageError) as caught:
        materialize_embedded_claim_evidence(profile, [_source(text)])
    error = caught.value
    assert list(error.rejected_claims) == ["C1"]
    assert code in error.rejected_claims["C1"]
    assert error.assessment["summary"]["failedItems"] == 1
    assert sum("riskFactors[0]" in message for message in error.findings) == 1


def _failed(profile):
    profile = generated_embedded_profile(profile)
    profile["threatIntelligence"]["riskAssessment"]["riskFactors"] = []
    iocs = profile["detectionAndMitigation"]["iocs"]
    iocs["domains"] = [
        _item("not a domain"),
        _item("ok.org"),
        _item("unknown.org"),
        _item("later.org"),
    ]
    text = (
        "Remote access. ok.org. fixed.org. later.org. example.exe. HTTPS callbacks. Process creation. "
        "Unexpected service creation. Application control. Monitor service creation. Isolate affected host. Rebuild compromised systems."
    )
    sources = [_source(text)]
    with pytest.raises(EvidenceCoverageError) as caught:
        _materialize_and_validate_evidence(deepcopy(profile), sources)
    return profile, sources, caught.value


def _patches(targets, sources):
    passages = passage_catalog(sources)["S1"]
    patches = []
    for target in targets:
        field = target["allowedFields"][0]
        value = "Remote access" if field == "riskFactors" else "fixed.org"
        pid = next(key for key, passage in passages.items() if passage == value + ".")
        patches.append(
            {
                "targetId": target["targetId"],
                "claimField": field,
                "value": value,
                "evidenceRole": "direct_evidence",
                "supportingEvidence": [{"sourceId": "S1", "passageId": pid}],
            }
        )
    return patches


def test_missing_class_and_rejected_item_use_original_index_and_preserve_siblings(
    threat_profile_data,
):
    from src.core.evidence_repair import repair_targets, apply_targeted_correction

    profile, sources, error = _failed(threat_profile_data)
    original = deepcopy(profile)
    targets = repair_targets(profile, error)
    assert len(targets) == 2
    assert {tuple(t["allowedFields"]) for t in targets} == {("riskFactors",), ("domains",)}
    assert {t["claimIndex"] for t in targets} == {None, 2}
    patches = _patches(targets, sources)
    repaired = apply_targeted_correction(
        profile, targets, SimpleNamespace(parsed={"patches": patches[::-1]}), sources
    )
    assert original == profile
    expected = deepcopy(profile)
    expected["threatIntelligence"]["riskAssessment"]["riskFactors"] = [_item("Remote access")]
    expected["detectionAndMitigation"]["iocs"]["domains"][2] = _item("fixed.org")
    for item in [
        expected["threatIntelligence"]["riskAssessment"]["riskFactors"][0],
        expected["detectionAndMitigation"]["iocs"]["domains"][2],
    ]:
        item["supportingEvidence"][0]["excerpt"] += "."
    assert repaired == expected


@pytest.mark.parametrize(
    "defect",
    [
        "stale",
        "missing",
        "duplicate",
        "field",
        "unsolicited",
        "raw_quote",
        "unknown_passage",
        "role",
    ],
)
def test_patch_set_is_exact_atomic_and_source_bound(threat_profile_data, defect):
    from src.core.evidence_repair import repair_targets, apply_targeted_correction

    profile, sources, error = _failed(threat_profile_data)
    original = deepcopy(profile)
    targets = repair_targets(profile, error)
    patches = _patches(targets, sources)
    if defect == "stale":
        targets = repair_targets(profile, error)
    elif defect == "duplicate":
        patches[1] = patches[0]
    elif defect == "missing":
        patches.pop()
    elif defect == "unsolicited":
        patches.append({**patches[0], "targetId": "unknown"})
    elif defect == "field":
        patches[0]["claimField"] = "responseActions"
    elif defect == "role":
        patches[0].update(evidenceRole="general_practice", supportingEvidence=[])
    elif defect == "raw_quote":
        patches[0]["supportingEvidence"] = [{"sourceId": "S1", "excerpt": "Remote access."}]
    elif defect == "unknown_passage":
        patches[0]["supportingEvidence"][0]["passageId"] = "0" * 16
    with pytest.raises(ValueError):
        apply_targeted_correction(
            profile, targets, SimpleNamespace(parsed={"patches": patches}), sources
        )
    assert profile == original


def test_response_action_repair_cannot_downgrade_to_uncited_guidance():
    from src.core.evidence_repair import repair_targets, apply_targeted_correction
    from tests.conftest import build_threat_profile_data

    url = "https://research.vendor-security.com/report"
    profile, sources, _ = _failed(build_threat_profile_data(url))
    sources[0].update(url=url, title="Malware detection report")
    profile["mitigationAndResponse"]["responseActions"] = [_item("Unsupported action")]
    with pytest.raises(EvidenceCoverageError) as caught:
        _materialize_and_validate_evidence(deepcopy(profile), sources)
    targets = repair_targets(profile, caught.value)
    patches = _patches(targets, sources)
    action = next(patch for patch in patches if patch["claimField"] == "responseActions")
    pid = next(
        key
        for key, passage in passage_catalog(sources)["S1"].items()
        if passage == "Isolate affected host."
    )
    action.update(
        value="Isolate affected host",
        supportingEvidence=[{"sourceId": "S1", "passageId": pid}],
    )
    repaired = apply_targeted_correction(
        profile, targets, SimpleNamespace(parsed={"patches": patches}), sources
    )
    assert (
        repaired["mitigationAndResponse"]["preventiveMeasures"]
        == profile["mitigationAndResponse"]["preventiveMeasures"]
    )
    assert ("responseActions", 0) in _materialize_and_validate_evidence(repaired, sources)
    action.update(
        value="Analysts confirmed that Example Threat destroyed 450 backups on June 12.",
        evidenceRole="general_practice",
        supportingEvidence=[],
    )
    with pytest.raises(ValueError):
        apply_targeted_correction(
            profile, targets, SimpleNamespace(parsed={"patches": patches}), sources
        )


def test_repair_does_not_bind_to_a_changed_sibling_or_renumbered_reason(threat_profile_data):
    from src.core.evidence_repair import repair_targets, apply_targeted_correction

    profile, sources, error = _failed(threat_profile_data)
    targets = repair_targets(profile, error)
    indexed = next(t for t in targets if t["claimIndex"] is not None)
    assert "domains[2]" in indexed["reason"]
    patches = _patches(targets, sources)
    profile["detectionAndMitigation"]["iocs"]["domains"].pop(0)
    with pytest.raises(ValueError, match="stale"):
        apply_targeted_correction(
            profile, targets, SimpleNamespace(parsed={"patches": patches}), sources
        )


@pytest.mark.parametrize("defect", ["bad_patch", "quarantined", "duplicate", "valid"])
def test_full_revalidation_cannot_hide_a_failed_patch_behind_a_sibling(defect):
    import json
    from src.core.threat_profile_generator import ThreatProfileGenerator
    from tests.conftest import build_threat_profile_data

    url = "https://research.vendor-security.com/report"
    profile, sources, _ = _failed(build_threat_profile_data(url))
    sources[0].update(url=url, title="Malware detection report")
    requests = []

    def request(**kwargs):
        requests.append(kwargs)
        if len(requests) == 1:
            return SimpleNamespace(parsed=profile)
        prompt = kwargs["messages"][0]["content"][0]["text"]
        targets = json.loads(prompt.split("BEGIN REPAIR TARGETS")[1].split("END REPAIR TARGETS")[0])
        patches = _patches(targets, sources)
        domain = next(p for p in patches if p["claimField"] == "domains")
        if defect == "bad_patch":
            domain["value"] = "different.org"
        elif defect == "quarantined":
            domain["value"] = "example.org"
        elif defect == "duplicate":
            patches.append(domain)
        return SimpleNamespace(parsed={"patches": patches})

    generator = ThreatProfileGenerator.__new__(ThreatProfileGenerator)
    generator._request_model = request

    def synthesize():
        return generator._synthesize_validated_profile(
            tool_name="Example Threat",
            prompt="Base prompt",
            source_catalog=_catalog(sources),
            research_response=SimpleNamespace(),
            research_sources=sources,
            source_observations=[],
            emit_progress=lambda *_: None,
        )

    if defect == "valid":
        _, result, _ = synthesize()
        assert result["detectionAndMitigation"]["iocs"]["domains"] == [
            "ok.org",
            "fixed.org",
            "later.org",
        ]
        assert result["evidenceAdmissibility"]["status"] == "passed"
    else:
        with pytest.raises(EvidenceCoverageError) as caught:
            synthesize()
        assert caught.value.assessment["summary"]["failedItems"] == 1
    assert len(requests) == 2


@pytest.mark.parametrize(
    "defect,reason",
    [
        ("unknown", "unknown or stale"),
        ("wrong_source", "unknown or stale"),
        ("stale", "unknown or stale"),
        ("mixed", "override"),
        ("missing_source", "malformed"),
        ("missing_id", "malformed"),
        ("short_id", "malformed"),
        ("long_id", "malformed"),
        ("wrong_type", "malformed"),
        ("wrong_container", "malformed"),
        ("non_object", "malformed"),
        ("mismatch", "source IDs"),
    ],
)
def test_invalid_passage_stops_without_retrying_the_profile(threat_profile_data, defect, reason):
    from src.core.threat_profile_generator import ThreatProfileGenerator
    from src.core.threat_profile_schema import ThreatProfile

    source = _source("Remote access. Service activity.")
    sources = [source, _source("Remote access. Service activity.", "S2")]
    pid = next(iter(passage_catalog(sources)["S1"]))
    support: dict[str, object] = {"sourceId": "S1", "passageId": pid}
    profile = generated_embedded_profile(threat_profile_data)
    risk = profile["threatIntelligence"]["riskAssessment"]["riskFactors"][0]
    risk["supportingEvidence"] = [support]
    if defect == "unknown":
        support["passageId"] = "0" * 16
    elif defect == "wrong_source":
        risk["sourceIds"] = ["S2"]
        support["sourceId"] = "S2"
    elif defect == "stale":
        sources[0] = _source("Remote access. Changed context.")
    elif defect == "mixed":
        support["excerpt"] = "Remote access."
    elif defect == "missing_source":
        del support["sourceId"]
    elif defect == "missing_id":
        del support["passageId"]
    elif defect == "short_id":
        support["passageId"] = pid[:-1]
    elif defect == "long_id":
        support["passageId"] = pid + "a"
    elif defect == "wrong_type":
        support["passageId"] = None
    elif defect == "wrong_container":
        risk["supportingEvidence"] = support
    elif defect == "non_object":
        risk["supportingEvidence"] = [pid]
    elif defect == "mismatch":
        risk["sourceIds"] = ["S2"]

    calls = []

    def request(**kwargs):
        calls.append(kwargs["response_format"])
        return SimpleNamespace(parsed=profile)

    generator = ThreatProfileGenerator.__new__(ThreatProfileGenerator)
    generator._request_model = request
    with pytest.raises(EvidenceCoverageError) as caught:
        generator._synthesize_validated_profile(
            tool_name="Example Threat",
            prompt="Base prompt",
            source_catalog=_catalog(sources),
            research_response=SimpleNamespace(),
            research_sources=sources,
            source_observations=[],
            emit_progress=lambda *_: None,
        )
    assert calls == [ThreatProfile]
    assert caught.value.assessment["summary"]["failedItems"] == 1
    [finding] = caught.value.assessment["blockingFindings"]
    assert "riskFactors[0]" in finding and reason in finding
    assert pid not in finding and "Remote access" not in finding
