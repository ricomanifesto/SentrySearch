"""Follow mitigation choices through the real correction and attribution gates."""

from copy import deepcopy
import json
from types import SimpleNamespace

import pytest

from src.core.evidence_admissibility import research_source_observations
from src.core.evidence_repair import targeted_correction_request
from src.core.generation_failures import EvidenceCoverageError
from src.core.source_ledger import passage_catalog
from src.core.threat_profile_generator import ThreatProfileGenerator
from src.core.threat_profile_schema import TargetedEvidenceCorrection, ThreatProfile
from tests.conftest import build_threat_profile_data
from tests.test_passage_catalog import _catalog, _source
from tests.test_targeted_repair import _item
from tests.test_threat_profile_generator import generated_embedded_profile

PREVENT = "Administrators should require multifactor authentication."
RESPOND = "Responders should revoke active sessions."


def _targets(prompt):
    return json.loads(prompt.split("BEGIN REPAIR TARGETS")[1].split("END REPAIR TARGETS")[0])


def _sources():
    report = _source(
        "Remote access. example.exe. HTTPS callbacks. Process creation. Unexpected service creation. "
        "Check logs. Review logs. Monitor events. Patch hosts. Enable MFA. Restrict access. "
        "Reset tokens. Block devices. Disable accounts. Restore data."
    )
    report.update(url="https://research.lab.org/report", title="Malware detection report")
    actions = _source(
        f"{PREVENT} {RESPOND} Monitor unusual logins. Restore verified backups. "
        "Example: Isolate affected hosts. Attackers disable affected accounts. "
        "Do not revoke compromised credentials.",
        "S2",
    )
    actions.update(url="https://response.lab.org/report", title="Malware mitigation report")
    return [report, actions]


def _patch(target, passages, defect):
    suggestion = target["suggestions"][0]
    field = suggestion["claimField"]
    sid, pid = suggestion["sourceId"], suggestion["passageId"]
    value = passages[sid][pid]
    assert value == {"preventiveMeasures": PREVENT, "responseActions": RESPOND}[field]
    assert sid == "S2"
    if field == "responseActions":
        if defect == "qualifier":
            value = value.replace("active", "all active")
        if defect == "count":
            value = value.replace("active", "12 active")
        if defect == "wrong_source":
            sid = "S1"
    return {
        "targetId": target["targetId"],
        "claimField": field,
        "value": value,
        "evidenceRole": "direct_evidence",
        "supportingEvidence": [{"sourceId": sid, "passageId": pid}],
    }


@pytest.mark.parametrize("missing", [False, True], ids=["rejected", "missing"])
@pytest.mark.parametrize("defect", [None, "qualifier", "count", "wrong_source"])
def test_guided_mitigation_survives_one_bounded_correction(missing, defect):
    sources = _sources()
    passages = passage_catalog(sources)
    fixture = build_threat_profile_data(sources[0]["url"])
    draft = generated_embedded_profile(fixture)
    actions = draft["mitigationAndResponse"]
    for field in actions:
        actions[field] = []
    if not missing:
        actions["preventiveMeasures"] = [_item("Unsupported prevention.")]
        actions["responseActions"] = [_item("Unsupported response.")]
    calls = []

    def request(**kwargs):
        calls.append(kwargs["response_format"])
        if len(calls) == 1:
            return SimpleNamespace(parsed=deepcopy(draft))
        targets = _targets(kwargs["messages"][0]["content"][0]["text"])
        if missing:
            [target] = targets
            assert target["claimIndex"] is None
            assert set(target["allowedFields"]) == set(actions)
            fields = [c["claimField"] for c in target["suggestions"]]
            assert len(set(fields)) == 3
            assert set(fields[:2]) == {"preventiveMeasures", "responseActions"}
        else:
            assert [(t["allowedFields"], t["claimIndex"]) for t in targets] == [
                (["preventiveMeasures"], 0),
                (["responseActions"], 0),
            ]
        patches = []
        for target in targets:
            assert target["claimClass"] == "mitigation_action"
            assert len(target["suggestions"]) == 3
            assert all(c["claimField"] in target["allowedFields"] for c in target["suggestions"])
            patches.append(_patch(target, passages, defect))
        return SimpleNamespace(parsed={"patches": patches[::-1]})

    generator = ThreatProfileGenerator.__new__(ThreatProfileGenerator)
    generator._request_model = request

    def synthesize():
        return generator._synthesize_validated_profile(
            tool_name="Example Threat",
            prompt="Base prompt",
            source_catalog=_catalog(sources),
            research_response=SimpleNamespace(),
            research_sources=sources,
            source_observations=research_source_observations(sources),
            emit_progress=lambda *_: None,
        )

    if defect:
        with pytest.raises(EvidenceCoverageError) as caught:
            synthesize()
        if defect == "wrong_source":
            assert "Invalid source passage selection" in str(caught.value.__cause__)
        else:
            assert caught.value.assessment["summary"]["droppedReplacements"] == 1
            assert any("responseActions[0]" in finding for finding in caught.value.findings)
    else:
        _, result, _ = synthesize()
        assert result["evidenceAdmissibility"]["status"] == "passed"
        assert result["forensicArtifacts"] == fixture["forensicArtifacts"]
        retained = [
            row
            for row in result["claimAttribution"]["claims"]
            if row["claimClass"] == "mitigation_action"
        ]
        expected = {"responseActions": RESPOND}
        if not missing:
            expected["preventiveMeasures"] = PREVENT
        assert {row["claimField"]: row["claim"] for row in retained} == expected
        for row in retained:
            field = row["claimField"]
            assert row["claimIndex"] == 0
            assert result["mitigationAndResponse"][field] == [expected[field]]
            assert row["sourceIds"] == ["S2"]
            assert row["supportingEvidence"] == [
                {
                    "sourceId": "S2",
                    "excerpt": expected[field],
                    "snapshotSha256": sources[1]["contentSnapshot"]["sha256"],
                }
            ]
    assert calls == [ThreatProfile, TargetedEvidenceCorrection]


def test_repeated_action_and_unsafe_context_do_not_crowd_out_short_choices():
    sources = [
        _source(
            "Example: Reset active passwords. Attackers disable accounts. "
            "Do not revoke sessions. Isolate affected hosts."
        ),
        _source("Isolate affected hosts. Revoke tokens. Reset accounts.", "S2"),
    ]
    target = {
        "claimClass": "mitigation_action",
        "allowedFields": ["responseActions"],
        "claimIndex": 1,
        "rejectedValue": "Unknown.",
    }
    [guided] = _targets(targeted_correction_request("Example Threat", _catalog(sources), [target]))
    assert guided["claimIndex"] == 1
    choices = passage_catalog(sources)
    assert {
        "Example: Reset active passwords.",
        "Attackers disable accounts.",
        "Do not revoke sessions.",
    } <= set(choices["S1"].values())
    assert [choices[c["sourceId"]][c["passageId"]] for c in guided["suggestions"]] == [
        "Isolate affected hosts.",
        "Revoke tokens.",
        "Reset accounts.",
    ]
