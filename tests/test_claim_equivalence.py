"""Generated citations must preserve each source's meaning and original passage."""

from typing import Any

import pytest

from src.core.generation_failures import EvidenceCoverageError
from src.core.profile_tables import CLAIM_FIELD_PATHS, resolve_lists
from src.core.threat_profile_generator import _materialize_and_validate_evidence
from tests.conftest import build_threat_profile_data
from tests.test_targeted_repair import _item
from tests.test_passage_catalog import _source


def _attribute(claim, *passages, field="riskFactors"):
    controls = {
        "riskFactors": "Storage failures interrupt printing.",
        "logArtifacts": "The journal recorded a restart.",
        "behavioralIndicators": "Unusual login activity was recorded.",
        "detectionMethods": "Monitor service creation.",
    }
    sources = [_source(" ".join([*controls.values(), passages[0]]))]
    if len(passages) == 2:
        sources.append(_source(passages[1], "S2"))
    for source in sources:
        source.update(
            url=f"https://reports{source['sourceId']}.local/report", title="Threat detection report"
        )
    item = {
        "value": claim,
        "evidenceRole": "direct_evidence",
        "sourceIds": [source["sourceId"] for source in sources],
        "supportingEvidence": [
            {"sourceId": source["sourceId"], "excerpt": text}
            for source, text in zip(sources, passages, strict=True)
        ],
    }
    profile = build_threat_profile_data(sources[0]["url"])
    profile.pop("claimAttribution")
    for name, path in CLAIM_FIELD_PATHS.items():
        [values] = resolve_lists(profile, path)
        values.clear()
        if name == field:
            values.append(item)
        elif name in controls:
            values.append(_item(controls[name]))
    _materialize_and_validate_evidence(profile, sources)
    [record] = [row for row in profile["claimAttribution"]["claims"] if row["claimField"] == field]
    assert record["claim"] == claim
    assert record["sourceIds"] == item["sourceIds"]
    assert [entry["excerpt"] for entry in record["supportingEvidence"]] == list(passages)
    assert [entry["snapshotSha256"] for entry in record["supportingEvidence"]] == [
        source["contentSnapshot"]["sha256"] for source in sources
    ]


_KEEP = "Keep scheduled backups enabled on managed laptops."
_RESTORE = "Use the latest snapshot to restore only the damaged files."
_DELAY = "Nightly exports could be delayed by a slow connection."


@pytest.mark.parametrize(
    "field,claim,source",
    [
        ("preventiveMeasures", _KEEP, "Do not disable scheduled backups on managed laptops."),
        ("recoveryGuidance", _RESTORE, "Restore only the damaged files from the latest snapshot."),
        ("riskFactors", _DELAY, "A slow connection could delay nightly exports."),
        (
            "riskFactors",
            "Daily alerts might be delayed by the mail server.",
            "The mail server might delay daily alerts.",
        ),
    ],
)
def test_rewording_retains_each_captured_passage(field, claim, source):
    _attribute(claim, source, field=field)
    _attribute(claim, claim, source, field=field)


@pytest.mark.parametrize(
    "claim,source",
    [
        (_KEEP, "Disable scheduled backups on managed laptops."),
        (_KEEP, "Keep scheduled backups disabled on managed laptops."),
        (_KEEP.replace("enabled", "disabled"), _KEEP),
        (_KEEP, _KEEP + " Except on the administrative network."),
        (_RESTORE, _RESTORE + " Except for archives."),
        (_DELAY, _DELAY + " Unless the queue is empty."),
        (_DELAY, _DELAY.rstrip(".") + " only on weekends."),
        (_DELAY, "Nightly exports could be delayed by a slow connection if queues fill."),
        (_DELAY, "A slow connection could be delayed by nightly exports."),
        (_KEEP, "Do not disable scheduled backups on managed desktops."),
        (_KEEP, "Do not disable scheduled backups on managed laptops unless requested."),
        (_KEEP, "Examples\u2028Do not disable scheduled backups on managed laptops."),
        (_KEEP, "Do not disable scheduled backups on managed laptops. Pause them instead."),
        (_RESTORE, "Restore the damaged files from the latest snapshot."),
        (_RESTORE, "Restore only the damaged files from the oldest snapshot."),
        (_RESTORE, "If approved, restore only the damaged files from the latest snapshot."),
        (_RESTORE.replace("only ", ""), "Restore only the damaged files from the latest snapshot."),
        (
            _RESTORE.replace("only the ", ""),
            "Restore only the damaged files from the latest snapshot.",
        ),
        (
            "Use the backup to restore damaged files.",
            "Restore only the damaged files from the latest snapshot.",
        ),
        (
            "Restore the damaged files from the latest snapshot.",
            "Restore only the damaged files from the latest snapshot.",
        ),
        (_DELAY, "Nightly exports could delay a slow connection."),
        (_DELAY, "A slow connection may delay nightly exports."),
        (_DELAY, "A slow connection could delay only nightly exports."),
        (_DELAY, "A slow connection could delay nightly exports and reports."),
        (_DELAY, "A slow connection could delay transfers. Logging could delay nightly exports."),
        (_DELAY.replace("could be", "are"), "A slow connection could delay nightly exports."),
        (
            "Logs and exports could be delayed by a slow connection.",
            "A slow connection could delay logs and exports.",
        ),
    ],
)
def test_rewording_cannot_change_scope_roles_or_conditions(claim, source):
    with pytest.raises(EvidenceCoverageError, match="incomplete embedded"):
        _attribute(claim, source)


@pytest.mark.parametrize(
    "claim,other",
    [
        ("Reports recorded 12 failures.", "Reports recorded 14 failures."),
        ("Reports recorded 12 failures.", "Reports recorded at least 12 failures."),
        ("No exports were delayed.", "Exports were delayed."),
        ("Exports may be delayed.", "Exports were delayed."),
        ("The mail service stopped.", "The billing service stopped."),
        (_DELAY, "A slow connection could delay daily alerts."),
    ],
)
def test_one_matching_citation_cannot_cover_for_another(claim, other):
    for passages in ((claim, other), (other, claim)):
        with pytest.raises(EvidenceCoverageError) as caught:
            _attribute(claim, *passages)
        assert any(
            "changes a material detail" in message
            for message in caught.value.rejected_claims.values()
        )


def test_direct_and_reworded_evidence_may_share_one_source():
    from src.core.source_ledger import materialize_embedded_claim_evidence

    direct = "A slow connection could delay nightly exports."
    item = _item(_DELAY)
    item["sourceIds"].append("S1")
    item["supportingEvidence"].append({"sourceId": "S1", "excerpt": direct})
    profile: dict[str, Any] = {"threatIntelligence": {"riskAssessment": {"riskFactors": [item]}}}
    materialize_embedded_claim_evidence(profile, [_source(f"{direct} {_DELAY}")])
    [row] = profile["claimAttribution"]["claims"]
    assert set(row["sourceIds"]) == {"S1"}
    assert [entry["excerpt"] for entry in row["supportingEvidence"]] == [_DELAY, direct]


_OBSERVATION = "Unusual login activity was recorded on 12 accounts."


@pytest.mark.parametrize(
    "other",
    [
        "Unusual login activity was recorded on 12 accounts only if logging was enabled.",
        "Unusual login activity was detected on 12 accounts during a simulation.",
        "Unusual login activity was detected on 12 accounts unless filtering was active.",
        "Unusual login activity was detected on 12 accounts during a training exercise.",
        "Unusual login activity was detected on 12 accounts provided that logging was enabled.",
        "In a hypothetical scenario, unusual login activity was detected on 12 accounts.",
        "Unusual login activity was recorded only on 12 accounts.",
        "Unusual login activity was recorded on 12 accounts only when logging was enabled.",
        "Unusual login activity was recorded on 12 accounts in this example.",
        "Unusual login activity was recorded on 12 accounts. This was a drill.",
    ],
)
def test_corroboration_cannot_drop_a_condition_or_scenario(other):
    for passages in ((_OBSERVATION, other), (other, _OBSERVATION), (other,)):
        with pytest.raises(EvidenceCoverageError) as caught:
            _attribute(_OBSERVATION, *passages, field="behavioralIndicators")
        assert any(
            "changes a material detail" in message
            for message in caught.value.rejected_claims.values()
        )


def test_each_condition_must_keep_its_meaning():
    claim = "Unusual login activity was recorded on 12 accounts if logging was enabled."
    other = claim.replace("recorded", "detected")
    _attribute(claim, claim, other, field="behavioralIndicators")
    with pytest.raises(EvidenceCoverageError):
        _attribute(claim, claim, other.replace("enabled", "disabled"), field="behavioralIndicators")


@pytest.mark.parametrize("verdict", ["ruled out", "disproved", "dismissed", "excluded", "debunked"])
def test_explicit_disproval_cannot_corroborate_an_observation(verdict):
    other = _OBSERVATION.replace("recorded", verdict)
    with pytest.raises(EvidenceCoverageError):
        _attribute(_OBSERVATION, _OBSERVATION, other, field="behavioralIndicators")
    _attribute(other, other, other, field="behavioralIndicators")


@pytest.mark.parametrize(
    "qualified",
    [
        "Unusual login activity was ruled out on 12 accounts.",
        "Unusual login activity was disputed on 12 accounts.",
        "Unusual login activity was recorded on 12 accounts only if logging was enabled.",
        "Unusual login activity was recorded on 12 accounts during a simulation.",
    ],
)
@pytest.mark.parametrize("retain_context", [False, True])
def test_correction_cannot_turn_a_qualified_account_into_confirmation(qualified, retain_context):
    _check_correction(
        "behavioralIndicators",
        qualified,
        qualified if retain_context else _OBSERVATION,
        accepted=retain_context,
    )


@pytest.mark.parametrize(
    "field,directive",
    [
        ("responseActions", "isolate affected hosts"),
        ("responseActions", "revoke active sessions"),
        ("responseActions", "isolate confirmed devices"),
        ("detectionMethods", "monitor unusual logins"),
        ("preventiveMeasures", "enable logging"),
        ("recoveryGuidance", "restore clean backups"),
        ("recoveryGuidance", "restore verified backups"),
        ("recoveryGuidance", "restore the last backup"),
    ],
)
@pytest.mark.parametrize("form", ["If approved {}.", "{} if approved.", "If approved, {}!"])
def test_correction_preserves_one_conditional_directive(field, directive, form):
    source = f"If approved, {directive}."
    claim = form.format(directive).capitalize()
    _check_correction(field, source, claim, accepted=True)
    _attribute(source, claim, field=field)


@pytest.mark.parametrize(
    "source,claim",
    [
        ("If approved, isolate affected hosts.", "Isolate affected hosts."),
        ("If approved, isolate affected hosts.", "Isolate affected hosts if needed."),
        ("If approved, isolate affected hosts.", "Isolate affected hosts if permitted."),
        ("If approved, isolate affected hosts.", "Isolate affected hosts if approved?"),
        ("If approved, isolate affected hosts.", "If approved, isolate affected hosts?"),
        ("Only if approved, isolate affected hosts.", "Isolate affected hosts if approved."),
        ("Isolate affected hosts if approved.", "Block affected hosts if approved."),
        ("Isolate affected hosts if approved.", "Isolate hosts if approved."),
        ("Responders isolate affected hosts if approved.", "Isolate affected hosts if approved."),
        ("Enable logging if approved.", "Disable logging if approved."),
        ("Revoke active sessions if approved.", "Revoke sessions if approved."),
        ("If approved, restore verified backups.", "Restore clean backups if approved."),
        (
            "Monitor events for failures if approved.",
            "Monitor events for errors if approved.",
        ),
        (
            "The responders isolate hosts if approved.",
            "The analysts isolate hosts if approved.",
        ),
        (
            "The responders isolate hosts if approval is granted.",
            "The analysts isolate hosts if approval is granted.",
        ),
        (
            "If approved, monitor events for failures and disable accounts.",
            "Monitor events for failures and disable accounts if approved.",
        ),
        ("If approved, do not isolate affected hosts.", "Isolate affected hosts if approved."),
        ("Disputed: if approved, isolate affected hosts.", "Isolate affected hosts if approved."),
        (
            "If approved, isolate hosts and preserve logs.",
            "Isolate hosts and preserve logs if approved.",
        ),
        (
            "If approved, isolate hosts, preserve logs.",
            "If approved isolate hosts, preserve logs.",
        ),
        (
            "If approved, isolate hosts unless exempt.",
            "Isolate hosts unless exempt if approved.",
        ),
        (
            "If approved, isolate affected hosts.",
            "Isolate affected hosts if approved. Disable accounts.",
        ),
    ],
)
def test_correction_cannot_change_a_condition_or_its_scope(source, claim):
    _check_correction("responseActions", source, claim, accepted=False)


def test_approval_preserves_original_quotes_and_requires_independent_support():
    _attribute("If authorized, enable logging!", "Enable logging if authorized.")
    _attribute("Monitor logins, if permitted.", "If permitted, monitor logins.")
    quote = "If approved, isolate hosts and preserve logs."
    _attribute(quote, quote)
    directive = "If approved, isolate affected hosts."
    with pytest.raises(EvidenceCoverageError):
        _attribute(directive, directive, "If approved, isolate hosts.")


def _check_correction(field, qualified, replacement, *, accepted):
    import json
    from types import SimpleNamespace

    from src.core.source_ledger import passage_catalog
    from src.core.threat_profile_generator import ThreatProfileGenerator
    from src.core.threat_profile_schema import TargetedEvidenceCorrection, ThreatProfile
    from tests.test_passage_catalog import _catalog
    from tests.test_threat_profile_generator import generated_embedded_profile

    sources = [
        _source(
            "Remote access. example.exe. HTTPS callbacks. Process creation. "
            "Monitor service creation. Isolate affected host. Unexpected service creation."
        ),
        _source(_OBSERVATION, "S2"),
        _source(qualified, "S3"),
    ]
    for index, source in enumerate(sources):
        source.update(url=f"https://lab{index}.org/events", title="Malware detection report")
    choices = passage_catalog(sources)
    support = []
    for sid, text in (("S2", _OBSERVATION), ("S3", qualified)):
        [pid] = [pid for pid, passage in choices[sid].items() if passage == text]
        support.append({"sourceId": sid, "passageId": pid})
    draft = generated_embedded_profile(build_threat_profile_data(sources[0]["url"]))
    detection = draft["detectionAndMitigation"]
    detection["iocs"]["filenames"] = []
    if field == "behavioralIndicators":
        detection[field] = [
            dict(_item(_OBSERVATION), sourceIds=["S2", "S3"], supportingEvidence=support)
        ]
    else:
        actions = draft["mitigationAndResponse"]
        for name in actions:
            actions[name] = []
        actions[field] = [_item("Unsupported action.")]
    calls = []

    def request(**kwargs):
        calls.append(kwargs["response_format"])
        if len(calls) == 1:
            return SimpleNamespace(parsed=draft)
        prompt = kwargs["messages"][0]["content"][0]["text"]
        [target] = json.loads(
            prompt.split("BEGIN REPAIR TARGETS")[1].split("END REPAIR TARGETS")[0]
        )
        assert target["allowedFields"] == [field] and target["claimIndex"] == 0
        patch = {
            "targetId": target["targetId"],
            "claimField": field,
            "value": replacement,
            "evidenceRole": "direct_evidence",
            "supportingEvidence": [support[1]],
        }
        reply = {"patches": [patch]}
        TargetedEvidenceCorrection.model_validate(reply)
        return SimpleNamespace(parsed=reply)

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

    if accepted:
        _, result, _ = synthesize()
        [row] = [r for r in result["claimAttribution"]["claims"] if r["claimField"] == field]
        assert row["claim"] == replacement and row["sourceIds"] == ["S3"]
        [entry] = row["supportingEvidence"]
        assert entry["excerpt"] == qualified
        assert entry["snapshotSha256"] == sources[2]["contentSnapshot"]["sha256"]
    else:
        with pytest.raises(
            EvidenceCoverageError, match="Targeted evidence correction failed"
        ) as caught:
            synthesize()
        assert caught.value.assessment["summary"]["droppedReplacements"] == 1
        assert "material detail or qualification changed" in " ".join(caught.value.findings)
    assert calls == [ThreatProfile, TargetedEvidenceCorrection]


def test_single_source_retains_context_without_requiring_identical_sentences():
    _attribute(
        "Reports can arrive after the review.",
        "Reports can arrive after the review on Tuesday.",
    )
    _attribute(
        "Reports were recorded before the review.",
        "Reports were detected before the review on Tuesday.",
    )
    _attribute(
        _OBSERVATION[:-1] + " if logging was enabled.",
        "Analysts said unusual login activity was detected on 12 accounts if logging was enabled.",
    )
    _attribute(
        _KEEP, "Do not disable scheduled backups on managed laptops.", field="preventiveMeasures"
    )
