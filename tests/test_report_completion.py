"""Exercise the report generator through its offline research and model boundaries."""

from hashlib import sha256
import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from src.core import threat_profile_generator as generation
from src.core.generation_failures import EvidenceCoverageError, build_generation_failure
from src.core.source_ledger import (
    assert_claim_attribution_consistent,
    assert_source_ledger_consistent,
)
from src.domain.reports import GenerationStage
from tests.conftest import build_threat_profile_data

_URL = "https://research.copperleaf-lab.org/bulletin"
_BUILD = "Copperleaf Agent build 4.2.00.397"
_OBSERVED = "Remote access was observed in the east office."
_NEGATED = "Remote access was not observed in the west office."
_SNAPSHOT = " ".join(
    [
        "Example Threat detection and mitigation report.",
        _OBSERVED,
        _NEGATED,
        f"Logs recorded {_BUILD}.",
        "Unexpected service creation.",
        "Monitor service creation.",
        "Isolate affected host.",
    ]
)
_DIGEST = sha256(_SNAPSHOT.encode()).hexdigest()


def _prompt_json(prompt, name):
    _, start, remainder = prompt.partition(f"BEGIN {name}\n")
    body, end, _ = remainder.partition(f"\nEND {name}")
    assert start and end, f"Missing {name} in the model request"
    return json.loads(body)


def _response_payload(prompt, *, selected, repair):
    (source,) = _prompt_json(prompt, "ATTESTED OPERATIONAL SOURCE CATALOG")
    assert source["sourceId"] == "S1" and source["url"] == _URL
    passages = {text: key for key, text in source["passages"].items()}

    def item(value, quote):
        return {
            "value": value,
            "evidenceRole": "direct_evidence",
            "sourceIds": ["S1"],
            "supportingEvidence": [{"sourceId": "S1", "passageId": passages[quote]}],
        }

    risk = item(_OBSERVED, selected)
    if repair:
        (target,) = _prompt_json(prompt, "REPAIR TARGETS")
        assert target["claimClass"] == "threat_activity"
        assert target["claimIndex"] == 0
        assert target["allowedFields"] == ["riskFactors"]
        risk.pop("sourceIds")
        return {"patches": [{"targetId": target["targetId"], "claimField": "riskFactors", **risk}]}

    profile = build_threat_profile_data(_URL)
    profile.pop("claimAttribution")
    profile["webSearchSources"]["primarySources"][0]["domain"] = "research.copperleaf-lab.org"
    profile["threatIntelligence"]["riskAssessment"]["riskFactors"] = [risk]
    forensic = profile["forensicArtifacts"]
    forensic["networkArtifacts"] = [item(_BUILD, f"Logs recorded {_BUILD}.")]
    forensic["fileSystemArtifacts"] = []
    forensic["logArtifacts"] = []
    detection = profile["detectionAndMitigation"]
    detection["iocs"]["filenames"] = []
    detection["behavioralIndicators"] = [
        item("Unexpected service creation", "Unexpected service creation.")
    ]
    mitigation = profile["mitigationAndResponse"]
    mitigation["preventiveMeasures"] = [
        {
            "value": "Application control",
            "evidenceRole": "general_practice",
            "sourceIds": [],
            "supportingEvidence": [],
        }
    ]
    mitigation["detectionMethods"] = [item("Monitor service creation", "Monitor service creation.")]
    mitigation["responseActions"] = [item("Isolate affected host", "Isolate affected host.")]
    mitigation["recoveryGuidance"] = []
    return profile


@pytest.fixture
def offline_report(monkeypatch):
    def capture(sources):
        (source,) = sources
        assert source["url"] == _URL
        snapshot = {"status": "captured", "sha256": _DIGEST, "text": _SNAPSHOT, "finalUrl": _URL}
        return [{**source, "contentSnapshot": snapshot}]

    monkeypatch.setattr(generation, "create_model_client", SimpleNamespace)
    monkeypatch.setattr(generation, "capture_source_snapshots", capture)
    generator = generation.ThreatProfileGenerator(enable_metrics=False, enable_tracing=False)
    research = SimpleNamespace(
        content=[SimpleNamespace(type="text", text=_SNAPSHOT)],
        web_search_sources=[{"url": _URL, "title": "Example Threat detection bulletin"}],
        usage=SimpleNamespace(),
    )
    monkeypatch.setattr(generator, "_research_evidence", lambda _: research)
    evaluate = Mock(return_value={})
    monkeypatch.setattr(generator.validator, "validate_complete_profile", evaluate)
    progress = []
    requests = []

    def run(*selections):
        def respond(**kwargs):
            prompt = kwargs["messages"][0]["content"][0]["text"]
            payload = _response_payload(
                prompt, selected=selections[len(requests)], repair=bool(requests)
            )
            requests.append(kwargs["session_id"])
            return SimpleNamespace(
                content=[SimpleNamespace(type="text", text=json.dumps(payload))],
                usage=SimpleNamespace(),
                response_id="synthetic",
                model="synthetic",
            )

        monkeypatch.setattr(generator, "_request_model", respond)
        return generator.get_threat_intelligence(
            "Example Threat", progress_callback=progress.append
        )

    return run, generator, evaluate, progress, requests


@pytest.mark.parametrize("selections", [(_OBSERVED,), (_NEGATED, _OBSERVED)])
def test_report_round_trip_keeps_verified_passages_and_siblings(offline_report, selections):
    run, generator, evaluate, progress, requests = offline_report
    stored = json.loads(json.dumps(run(*selections)))
    assert len(requests) == len(selections)
    assert len(set(requests)) == 1
    assert progress[-1].stage == GenerationStage.FINALIZING
    assert generator.last_run.completed_profile
    evaluate.assert_called_once()
    assert_claim_attribution_consistent(stored)
    sources = stored["webSearchSources"]["primarySources"]
    assert_source_ledger_consistent(stored, sources)
    assert sources[0]["evidenceSnapshotSha256"] == _DIGEST
    assert stored["evidenceAdmissibility"]["status"] == "passed"
    assert stored["evidenceAdmissibility"]["indicatorObservations"] == []
    assert stored["forensicArtifacts"]["networkArtifacts"] == [_BUILD]
    assert stored["threatIntelligence"]["riskAssessment"]["riskFactors"] == [_OBSERVED]
    assert stored["claimAttribution"]["schemaVersion"] == "5"
    claims = {row["claimField"]: row for row in stored["claimAttribution"]["claims"]}
    for field, quote in (
        ("riskFactors", _OBSERVED),
        ("networkArtifacts", f"Logs recorded {_BUILD}."),
    ):
        assert claims[field]["supportingEvidence"] == [
            {"sourceId": "S1", "excerpt": quote, "snapshotSha256": _DIGEST}
        ]


def test_contradictory_repair_stops_before_evaluation_and_finalization(offline_report):
    run, generator, evaluate, progress, requests = offline_report
    with pytest.raises(EvidenceCoverageError) as failure:
        run(_NEGATED, _NEGATED)
    assert len(requests) == 2
    assert requests[0] == requests[1]
    evaluate.assert_not_called()
    assert not generator.last_run.completed_profile
    assert generator.last_run.quality_metrics is None
    assert progress[-1].stage == GenerationStage.FAILED
    assert GenerationStage.FINALIZING not in [step.stage for step in progress]
    audit = build_generation_failure(failure.value, stage=progress[-2].stage)
    stored = json.loads(json.dumps(audit))
    assert stored["error_code"] == "evidence_incomplete"
    assert stored["evidence_admissibility"]["status"] == "unassessed"
    assert stored["evidence_admissibility"]["blockingFindings"]
    assert stored["evidence_admissibility"]["summary"]["failedItems"] == 1
