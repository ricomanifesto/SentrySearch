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


@pytest.mark.parametrize(
    "defect", ["bad_patch", "quarantined", "duplicate", "dropped_append", "valid"]
)
def test_full_revalidation_cannot_hide_a_failed_patch_behind_a_sibling(defect, monkeypatch):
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

    if defect == "dropped_append":

        def remove_append(*args, **kwargs):
            retained = _materialize_and_validate_evidence(*args, **kwargs)
            retained.remove(("riskFactors", 0))
            return retained

        monkeypatch.setattr(
            "src.core.threat_profile_generator._materialize_and_validate_evidence", remove_append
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


def test_prompt_suggests_only_supplied_field_matches():
    import json
    from src.core.evidence_repair import targeted_correction_request

    targets = [
        {"allowedFields": ["behavioralIndicators", "domains"], "rejectedValue": "Unverified"},
        {"allowedFields": ["responseActions"]},
        {"allowedFields": ["hashes"]},
    ]
    catalog = json.dumps(
        [
            {
                "sourceId": "S4",
                "content": "Isolate hosts mentioned only in metadata.",
                "passages": {
                    "a" * 16: "Analysts observed unexpected service creation.",
                    "b" * 16: "Isolate affected hosts.",
                    "c" * 16: "example.org.",
                    "d" * 16: "fixed.org.",
                },
            }
        ]
    )
    prompt = targeted_correction_request("Example Threat", catalog, targets)
    detection, response, hashes = json.loads(
        prompt.split("BEGIN REPAIR TARGETS")[1].split("END REPAIR TARGETS")[0]
    )
    assert {
        "claimField": "behavioralIndicators",
        "sourceId": "S4",
        "passageId": "a" * 16,
    } in detection["suggestions"]
    assert {"claimField": "domains", "sourceId": "S4", "passageId": "d" * 16} in detection[
        "suggestions"
    ]
    assert all(item["passageId"] in {"a" * 16, "d" * 16} for item in detection["suggestions"])
    assert response["suggestions"] == [
        {"claimField": "responseActions", "sourceId": "S4", "passageId": "b" * 16}
    ]
    assert hashes["suggestions"] == []
    assert "one atomic" in prompt and "predicate" in prompt
    assert "verbatim" in prompt and "typed indicator" in prompt
    assert "suggestions" not in targets[0]


@pytest.mark.parametrize("rejected", [False, True], ids=["missing", "rejected"])
@pytest.mark.parametrize("change", ["none", "number", "qualifier"])
def test_detection_first_suggestion_keeps_observation_and_its_source(rejected, change):
    import json
    from src.core.threat_profile_generator import ThreatProfileGenerator
    from tests.conftest import build_threat_profile_data

    observed = "Unusual login activity was recorded on 2 devices with possible clock skew."
    distractors = [
        "A fictional user triggered unusual activity.",
        "Unusual activity was recorded only in a drill.",
        "Unusual activity was observed in training.",
    ]
    source = _source(
        "Remote access. demo.exe. sample.dll. example.exe. HTTPS callbacks. Process creation. "
        "Monitor service creation. Isolate affected host."
    )
    source.update(
        url="https://research.vendor-security.com/report", title="Malware detection report"
    )
    events = _source(
        "Monitor unusual login activity. No unusual activity was recorded. "
        "Unusual login activity. Unusual login activity may indicate trouble. "
        + " ".join([*distractors, observed]),
        "S2",
    )
    events.update(url="https://events.vendor-security.com/report", title="Malware detection report")
    sources = [source, events]
    passages = passage_catalog(sources)
    assert {observed, *distractors} <= set(passages["S2"].values())
    profile = generated_embedded_profile(build_threat_profile_data(source["url"]))
    detection = profile["detectionAndMitigation"]
    detection["iocs"]["filenames"] = []
    detection["behavioralIndicators"] = []
    before = deepcopy(profile)
    materialize_embedded_claim_evidence(before, sources)
    if rejected:
        detection["behavioralIndicators"] = [_item("Unusual activity confirmed.")]
    calls = []

    def request(**kwargs):
        calls.append(kwargs["response_format"])
        if len(calls) == 1:
            return SimpleNamespace(parsed=profile)
        prompt = kwargs["messages"][0]["content"][0]["text"]
        [target] = json.loads(
            prompt.split("BEGIN REPAIR TARGETS")[1].split("END REPAIR TARGETS")[0]
        )
        assert target["claimClass"] == "detection_indicator"
        assert target["claimIndex"] == (0 if rejected else None)
        if rejected:
            assert target["allowedFields"] == ["behavioralIndicators"]
        assert len(target["suggestions"]) == 3
        first = target["suggestions"][0]
        sid, pid = first["sourceId"], first["passageId"]
        value = passages[sid][pid]
        assert value == observed
        if change == "number":
            value = value.replace("2 devices", "5 devices")
        if change == "qualifier":
            value = value.replace("possible ", "")
        patch = {
            "targetId": target["targetId"],
            "claimField": first["claimField"],
            "value": value,
            "evidenceRole": "direct_evidence",
            "supportingEvidence": [{"sourceId": sid, "passageId": pid}],
        }
        return SimpleNamespace(parsed={"patches": [patch]})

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

    if change != "none":
        with pytest.raises(EvidenceCoverageError) as caught:
            synthesize()
        summary = caught.value.assessment["summary"]
        assert summary["droppedReplacements"] == summary["remainingMissingClasses"] == 1
        assert summary["otherDroppedItems"] == 0
        assert "material detail or qualification changed" in " ".join(caught.value.findings)
    else:
        _, result, _ = synthesize()
        claims = result["claimAttribution"]["claims"]
        [repair] = [row for row in claims if row["claimClass"] == "detection_indicator"]
        assert repair["claim"] == observed
        assert (repair["claimField"], repair["claimIndex"]) == ("behavioralIndicators", 0)
        assert repair["sourceIds"] == ["S2"]
        assert repair["supportingEvidence"] == [
            {
                "sourceId": "S2",
                "excerpt": observed,
                "snapshotSha256": events["contentSnapshot"]["sha256"],
            }
        ]

        assert [row for row in claims if row != repair] == before["claimAttribution"]["claims"]
    assert len(calls) == 2


@pytest.mark.parametrize(
    "field,rejected,expected",
    [
        ("filenames", "archive.exe", ["archive-preview.exe.", "demo.exe."]),
        (
            "behavioralIndicators",
            "Repeated login failures on clients.",
            ["Repeated login failures.", "Analysts observed unusual login activity."],
        ),
    ],
)
def test_rejected_detection_stays_in_field_and_prioritizes_matching_tokens(
    field, rejected, expected
):
    import json
    from src.core.evidence_repair import targeted_correction_request

    source = _source(
        "demo.exe. archive-preview.exe. Analysts observed unusual login activity. Repeated login failures."
    )
    target = {
        "claimClass": "detection_indicator",
        "allowedFields": [field],
        "claimIndex": 1,
        "rejectedValue": rejected,
    }
    prompt = targeted_correction_request("Example Threat", _catalog([source]), [target])
    [guided] = json.loads(prompt.split("BEGIN REPAIR TARGETS")[1].split("END REPAIR TARGETS")[0])
    choices = passage_catalog([source])["S1"]
    assert all(item["claimField"] == field for item in guided["suggestions"])
    assert [choices[item["passageId"]] for item in guided["suggestions"]] == expected


def test_appended_destination_uses_actual_selected_field_and_original_length(threat_profile_data):
    from src.core.evidence_repair import apply_targeted_correction, repair_targets

    profile, sources, _ = _failed(threat_profile_data)
    error = EvidenceCoverageError("missing", missing_classes=("detection_indicator",))
    targets = repair_targets(profile, error)
    [patch] = _patches(targets, sources)
    patch["claimField"] = "domains"
    destinations = set()
    repaired = apply_targeted_correction(
        profile,
        targets,
        SimpleNamespace(parsed={"patches": [patch]}),
        sources,
        destinations=destinations,
    )
    assert destinations == {("domains", 4)}
    assert repaired["detectionAndMitigation"]["iocs"]["domains"][4]["value"] == "fixed.org"


@pytest.mark.parametrize("outcome", ["lost", "missing", "invalid"])
def test_corrected_failure_round_trips_without_claim_text(outcome):
    import json
    from src.core.threat_profile_generator import ThreatProfileGenerator
    from tests.conftest import build_threat_profile_data

    url = "https://research.vendor-security.com/report"
    profile, sources, _ = _failed(build_threat_profile_data(url))
    sources[0].update(url=url, title="Malware detection report")
    detection = profile["detectionAndMitigation"]
    detection["iocs"]["domains"] = [_item("not a domain"), _item("unknown.org")]
    originals = {
        "riskFactors": "Remote access",
        "fileSystemArtifacts": "example.exe",
        "filenames": "example.exe",
        "behavioralIndicators": "Unexpected service creation",
        "domains": "fixed.org",
    }
    risk = profile["threatIntelligence"]["riskAssessment"]
    for section, field in [
        (risk, "riskFactors"),
        (profile["forensicArtifacts"], "fileSystemArtifacts"),
        (detection["iocs"], "filenames"),
        (detection, "behavioralIndicators"),
    ]:
        section[field] = [_item("PRIVATE original")]
    requests = []

    def respond(**kwargs):
        requests.append(kwargs)
        if len(requests) == 1:
            return SimpleNamespace(parsed=profile)
        prompt = kwargs["messages"][0]["content"][0]["text"]
        targets = json.loads(prompt.split("BEGIN REPAIR TARGETS")[1].split("END REPAIR TARGETS")[0])
        assert len(targets) == 5
        passages = {text: key for key, text in passage_catalog(sources)["S1"].items()}
        patches = []
        for target in targets:
            [field] = target["allowedFields"]
            value = originals[field]
            pid = passages[value + "."]
            if field in ("fileSystemArtifacts", "behavioralIndicators"):
                value = "PRIVATE replacement"
            if field == "riskFactors" and outcome == "missing":
                value = "PRIVATE replacement"
            if field == "domains" and outcome == "invalid":
                field = "PRIVATE invalid field"
            patches.append(
                {
                    "targetId": target["targetId"],
                    "claimField": field,
                    "evidenceRole": "direct_evidence",
                    "value": value,
                    "supportingEvidence": [{"sourceId": "S1", "passageId": pid}],
                }
            )
        return SimpleNamespace(parsed={"patches": patches})

    generator = ThreatProfileGenerator.__new__(ThreatProfileGenerator)
    generator._request_model = respond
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
    assert len(requests) == 2
    _, audit = _saved_failure(caught.value, url)
    assert audit.summary["initialFailedItems"] == 5
    assert audit.summary["initialMissingClasses"] == 2
    text = " ".join(audit.blocking_findings)
    assert "Initial" in text and "Correction" in text
    if outcome == "invalid":
        assert "invalid" in text and "droppedReplacements" not in audit.summary
    else:
        lost = 3 if outcome == "missing" else 2
        assert audit.summary["droppedReplacements"] == lost
        assert audit.summary["failedItems"] == lost
        assert audit.summary["otherDroppedItems"] == 1
        assert audit.summary["remainingMissingClasses"] == int(outcome == "missing")
        assert "fileSystemArtifacts[0]" in text and "behavioralIndicators[0]" in text
        assert "matching" in text and "domains[0]" not in text
        if outcome == "missing":
            assert "threat_activity" in text


def _saved_failure(error, url):
    import json
    from unittest.mock import MagicMock
    from uuid import uuid4

    from src.api.report_projection import get_validated_evidence_admissibility
    from src.core.generation_failures import build_generation_failure
    from src.storage.models import Report
    from src.storage.report_service import ReportStorageService

    failure = build_generation_failure(error, stage="validating")
    assert all(
        token not in json.dumps(failure)
        for token in ("PRIVATE", "unknown.org", "not a domain", "fixed.org", url)
    )
    report = Report(id=uuid4(), status="generating", generation_stage="validating")
    service = ReportStorageService.__new__(ReportStorageService)
    service.db_manager = MagicMock()
    service._generation_report = MagicMock(return_value=report)
    assert service.mark_report_failed(
        str(report.id), error_code=failure["error_code"], failure=failure
    )
    saved = json.loads(json.dumps({"evidence_admissibility": report.evidence_admissibility}))
    audit = get_validated_evidence_admissibility(saved)
    assert audit is not None
    return failure, audit


@pytest.mark.parametrize("rejected,missing_artifacts", [(12, False), (12, True), (15, False)])
def test_correction_limit_counts_only_distinct_destinations(rejected, missing_artifacts):
    import json
    from src.core.threat_profile_generator import ThreatProfileGenerator
    from src.core.threat_profile_schema import TargetedEvidenceCorrection, ThreatProfile
    from tests.conftest import build_threat_profile_data

    url = "https://research.vendor-security.com/report"
    profile, sources, _ = _failed(build_threat_profile_data(url))
    sources[0].update(url=url, title="Malware detection report")
    profile["detectionAndMitigation"]["iocs"]["domains"] = []
    risks = profile["threatIntelligence"]["riskAssessment"]
    risks["riskFactors"] = [_item(f"PRIVATE unsupported claim {i}") for i in range(rejected)]
    if rejected == 15:
        for index, claim in enumerate(risks["riskFactors"]):
            claim["supportingEvidence"][0]["excerpt"] = "Remote access."
            if index >= 7:
                claim["value"] = f"Remote access to {index} PRIVATE devices."
    if missing_artifacts:
        for field in ("fileSystemArtifacts", "networkArtifacts", "logArtifacts"):
            profile["forensicArtifacts"][field] = []
    calls = []

    def request(**kwargs):
        calls.append(kwargs["response_format"])
        if len(calls) == 1:
            return SimpleNamespace(parsed=profile)
        prompt = kwargs["messages"][0]["content"][0]["text"]
        targets = json.loads(prompt.split("BEGIN REPAIR TARGETS")[1].split("END REPAIR TARGETS")[0])
        assert [target["claimIndex"] for target in targets] == list(range(12))
        return SimpleNamespace(parsed={"patches": _patches(targets, sources)})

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

    required = rejected + int(missing_artifacts)
    if required == 12:
        _, result, _ = synthesize()
        assert calls == [ThreatProfile, TargetedEvidenceCorrection]
        assert result["evidenceAdmissibility"]["status"] == "passed"
        return

    with pytest.raises(EvidenceCoverageError) as caught:
        synthesize()
    assert calls == [ThreatProfile]
    failure, audit = _saved_failure(caught.value, url)
    assert failure["error_code"] == "evidence_incomplete"
    assert failure["retryable"] is True and audit.status == "unassessed"
    assert audit.blocking_findings[0] == (
        f"Correction skipped because {required} targets exceed the limit of 12."
    )
    assert audit.summary["requiredRepairTargets"] == required
    assert audit.summary["repairTargetLimit"] == 12
    assert audit.summary["initialFailedItems"] == audit.summary["failedItems"] == rejected
    assert audit.summary["initialMissingClasses"] == 1 + int(missing_artifacts)
    assert audit.summary["coverageFindings"] == len(audit.blocking_findings)
    if rejected == 15:
        assert audit.summary["unanchoredClaims"] == 7
        assert audit.summary["changedDetailClaims"] == 8
        assert audit.summary["otherRejectedClaims"] == 0
        assert audit.blocking_findings[2] == (
            "Of the rejected claims, 7 lacked a matching term, "
            "8 changed a detail or qualifier, and 0 failed for other reasons."
        )
    else:
        assert audit.summary["otherRejectedClaims"] == 12
    assert "requestedReplacements" not in audit.summary
    assert "droppedReplacements" not in audit.summary


def test_skipped_correction_only_counts_known_rejection_templates():
    from src.core.evidence_repair import repair_targets

    profile = {"threatIntelligence": {"riskAssessment": {"riskFactors": [_item("x")] * 13}}}
    reasons = [
        "riskFactors[0] support excerpt in S1 has no lexical claim anchor.",
        "riskFactors[1] changes a material detail or qualifier in the cited passages.",
        "riskFactors[2] support excerpt in S2 lacks unambiguous source context (dropped_qualifier).",
        "PRIVATE[3] support excerpt in S1 has no lexical claim anchor.",
        "riskFactors[4] PRIVATE has no lexical claim anchor.",
        "riskFactors[5] changes a material detail or qualifier in the cited passages. PRIVATE",
    ] + ["PRIVATE unknown qualifier"] * 7
    error = EvidenceCoverageError(
        "PRIVATE message",
        rejected_claims={f"C{i}": reason for i, reason in enumerate(reasons, 1)},
        findings=["PRIVATE finding"],
        assessment={"blockingFindings": ["PRIVATE finding"]},
    )
    with pytest.raises(EvidenceCoverageError) as caught:
        repair_targets(profile, error)
    _, audit = _saved_failure(caught.value, "https://example.org/report")
    assert audit.summary["unanchoredClaims"] == 1
    assert audit.summary["changedDetailClaims"] == 2
    assert audit.summary["otherRejectedClaims"] == 10


def test_repeated_missing_class_adds_only_one_target():
    from src.core.evidence_repair import repair_targets

    profile = {"threatIntelligence": {"riskAssessment": {"riskFactors": [_item("x")] * 11}}}
    error = EvidenceCoverageError(
        "missing",
        rejected_claims={f"C{i}": "unsupported" for i in range(1, 12)},
        missing_classes=("threat_activity", "forensic_artifact", "forensic_artifact"),
    )
    targets = repair_targets(profile, error)
    assert len(targets) == 12
    assert targets[-1]["claimClass"] == "forensic_artifact"
    assert targets[-1]["claimIndex"] is None


@pytest.mark.parametrize("lost", [False, True])
def test_safety_failure_preserves_correction_audit_and_redacts_observations(lost):
    import json
    from src.core.generation_failures import EvidenceAdmissibilityError
    from src.core.threat_profile_generator import ThreatProfileGenerator
    from tests.conftest import build_threat_profile_data

    url = "https://research.vendor-security.com/report"
    profile, sources, _ = _failed(build_threat_profile_data(url))
    safety_text = "Isolate the affected device at 192.0.2.1."
    sources = [_source(sources[0]["contentSnapshot"]["text"] + " " + safety_text)]
    sources[0].update(url=url, title="Malware detection report")
    profile["mitigationAndResponse"]["responseActions"] = [_item("PRIVATE unsupported action")]
    calls = []

    def respond(**kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            return SimpleNamespace(parsed=profile)
        prompt = kwargs["messages"][0]["content"][0]["text"]
        targets = json.loads(prompt.split("BEGIN REPAIR TARGETS")[1].split("END REPAIR TARGETS")[0])
        patches = _patches(targets, sources)
        assert len(patches) == 3
        for patch in patches:
            if patch["claimField"] == "responseActions":
                pid = next(
                    pid
                    for pid, text in passage_catalog(sources)["S1"].items()
                    if text == safety_text
                )
                patch.update(
                    value=safety_text, supportingEvidence=[{"sourceId": "S1", "passageId": pid}]
                )
            if patch["claimField"] == "domains" and lost:
                patch["value"] = "different.org"
        return SimpleNamespace(parsed={"patches": patches})

    generator = ThreatProfileGenerator.__new__(ThreatProfileGenerator)
    generator._request_model = respond
    with pytest.raises(EvidenceAdmissibilityError) as caught:
        generator._synthesize_validated_profile(
            tool_name="Example Threat",
            prompt="Base prompt",
            source_catalog=_catalog(sources),
            research_response=SimpleNamespace(),
            research_sources=sources,
            source_observations=[],
            emit_progress=lambda *_: None,
        )
    assert len(calls) == 2
    failure, audit = _saved_failure(caught.value, url)
    assert failure["error_code"] == "evidence_inadmissible"
    assert failure["retryable"] is False and audit.status == "blocked"
    assert "192.0.2.1" not in json.dumps(failure) and "different.org" not in json.dumps(failure)
    assert audit.summary["initialFailedItems"] == 2
    assert audit.summary["initialMissingClasses"] == 1
    assert audit.summary["requestedReplacements"] == 3
    assert audit.summary["droppedReplacements"] == int(lost)
    assert audit.summary["otherDroppedItems"] == 1
    assert audit.summary["safetyFindings"] == 1
    assert audit.summary["rejectedIndicators"] == 1
    text = " ".join(audit.blocking_findings)
    assert "Initial" in text and "Correction" in text
    assert "safety" in text and "documentation" in text
    assert ("domains[2]" in text) == lost


@pytest.mark.parametrize("source_rejected", [True, False])
def test_safety_summary_distinguishes_context_sources_from_blocking_sources(source_rejected):
    from src.core.generation_failures import EvidenceAdmissibilityError, correction_failure

    assessment = {
        "summary": {
            "safetyFindings": 1 + int(source_rejected),
            "rejectedIndicators": 1,
            "operationalSources": 2,
            "contextSources": 1,
        },
        "blockingFindings": (
            ["Primary source S2 is not operational evidence."] if source_rejected else []
        ),
        "sourceObservations": [{"purpose": "context_only", "title": "PRIVATE metadata"}],
        "indicatorObservations": [
            {
                "disposition": "rejected",
                "ruleId": "indicator.ip-invalid",
                "value": "PRIVATE indicator",
            }
        ],
    }
    blocked = correction_failure(
        EvidenceCoverageError("initial"),
        destinations={("riskFactors", 0)},
        dropped={},
        remaining=EvidenceAdmissibilityError("blocked", assessment=assessment),
    )
    assert isinstance(blocked, EvidenceAdmissibilityError)
    findings = " ".join(blocked.findings)
    assert ("source unsuitable" in findings) == source_rejected
    assert "invalid address" in findings and "PRIVATE" not in str(blocked.assessment)
    assert blocked.assessment["summary"]["contextSources"] == 1
    assert blocked.assessment["summary"]["operationalSources"] == 2


def test_corrected_promotion_does_not_blame_uncited_source():
    import json
    from src.core.generation_failures import EvidenceAdmissibilityError
    from src.core.threat_profile_generator import ThreatProfileGenerator
    from tests.conftest import build_threat_profile_data

    url = "https://research.vendor-security.com/report"
    profile, sources, _ = _failed(build_threat_profile_data(url))
    sources[0].update(url=url, title="Malware detection report")
    profile["webSearchSources"]["searchStrategy"] = "[Virtual Event] PRIVATE"
    catalog = _catalog(sources)
    sources.append(
        {
            "sourceId": "S2",
            "url": "https://uncited.org/report",
            "title": "PRIVATE metadata",
            "evidencePurpose": "context_only",
        }
    )
    requests = []

    def respond(**kwargs):
        requests.append(kwargs)
        if len(requests) == 1:
            return SimpleNamespace(parsed=profile)
        prompt = kwargs["messages"][0]["content"][0]["text"]
        targets = json.loads(prompt.split("BEGIN REPAIR TARGETS")[1].split("END REPAIR TARGETS")[0])
        return SimpleNamespace(parsed={"patches": _patches(targets, sources)})

    generator = ThreatProfileGenerator.__new__(ThreatProfileGenerator)
    generator._request_model = respond
    with pytest.raises(EvidenceAdmissibilityError) as caught:
        generator._synthesize_validated_profile(
            tool_name="Example Threat",
            prompt="Base prompt",
            source_catalog=catalog,
            research_response=SimpleNamespace(),
            research_sources=sources,
            source_observations=[],
            emit_progress=lambda *_: None,
        )
    assert len(requests) == 2
    failure, audit = _saved_failure(caught.value, url)
    assert audit.status == "blocked" and audit.summary["contextSources"] == 1
    assert audit.summary["safetyFindings"] == 1 and audit.summary["droppedReplacements"] == 0
    text = " ".join(audit.blocking_findings)
    assert "source unsuitable" not in text and "promotion" in text
    assert "[Virtual Event]" not in json.dumps(failure) and "uncited.org" not in json.dumps(failure)


def test_unknown_safety_rule_does_not_imply_a_source_failure():
    from src.core.generation_failures import EvidenceAdmissibilityError, correction_failure

    audit = {
        "summary": {"safetyFindings": 1, "rejectedIndicators": 0},
        "blockingFindings": ["PRIVATE unknown rule"],
        "sourceObservations": [{"purpose": "context_only"}],
    }
    blocked = correction_failure(
        EvidenceCoverageError("initial"),
        destinations={("riskFactors", 0)},
        dropped={},
        remaining=EvidenceAdmissibilityError("blocked", assessment=audit),
    )
    assert "Final safety checks blocked the corrected evidence." in blocked.findings
    assert "PRIVATE" not in str(blocked.assessment)
