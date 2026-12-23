"""Complete evidence selections at the synthesis and correction boundary."""

from copy import deepcopy
from hashlib import sha256
import json
from types import SimpleNamespace

import httpx
import pytest

from src.core.evidence_admissibility import classify_research_sources
from src.core.source_snapshot import capture_source_snapshot, visible_source_text
from src.core.profile_tables import CLAIM_FIELDS, flatten, resolve_lists

from src.core import source_ledger as ledger
from src.core.threat_profile_schema import (
    parse_embedded_evidence_correction,
    parse_threat_profile_response,
)
from tests.test_threat_profile_generator import (
    generated_embedded_profile,
    generated_evidence_correction,
)


def _source(text, sid="S1"):
    return {
        "sourceId": sid,
        "url": "https://research.example.org/events",
        "evidencePurpose": "operational",
        "contentSnapshot": {
            "status": "captured",
            "text": text,
            "sha256": sha256(text.encode()).hexdigest(),
        },
    }


def _response(payload):
    return SimpleNamespace(content=[SimpleNamespace(type="text", text=json.dumps(payload))])


def test_catalog_offers_only_complete_resolvable_context():
    heading = "Monitor the following events. 1. Timeouts. 2. Failed logins."
    text = heading + " No access was reported. Access was reported. No Access was reported."
    source = _source(text)
    original = deepcopy(source)
    passages = ledger.passage_catalog([source])["S1"]
    assert source == original
    assert passages == ledger.passage_catalog([original])["S1"]
    assert heading in passages.values()
    assert "Failed logins." not in passages.values()
    assert "Access was reported." not in passages.values()
    assert "No Access was reported." in passages.values()
    assert not ledger.passage_catalog([_source("Repeated. Repeated.")])["S1"]
    for passage in passages.values():
        assert ledger.source_passage(text, passage) == passage


def test_catalog_has_bounded_whole_passages_and_excludes_capture_cutoff():
    exact = "A" * 599 + "."
    over = "B" * 600 + "."
    text = f"{over} {exact} " + "C" * 10797
    assert len(text) == 12000
    assert list(ledger.passage_catalog([_source(text)])["S1"].values()) == [exact]
    tail = "Context. " * 1000 + "X" * 2880 + ". " + "truncated " * 11 + "fragment"
    assert len(tail) == 12000
    assert "truncated " not in str(ledger.passage_catalog([_source(tail)]))
    many = " ".join(f"Record number {i} appeared." for i in range(300))
    choices = ledger.passage_catalog([_source(many)])["S1"]
    assert "Record number 299 appeared." in choices.values()
    assert 1 < len(choices) <= 24
    assert len(json.dumps(choices, indent=2)) <= 4096


def test_actual_capture_and_classification_offer_late_evidence_with_bounded_cost(monkeypatch):
    tail = "Service alerts may indicate unauthorized access."
    text = " ".join(f"Navigation entry {i} " + "x" * 530 + "." for i in range(20)) + " " + tail
    source = {
        "url": "https://lab.org/report",
        "sourceId": "S1",
        "title": "Malware detection report",
    }
    monkeypatch.setattr(
        "src.core.source_snapshot.socket.getaddrinfo",
        lambda *_, **kwargs: [(0, 0, 0, "", ("8.8.8.8", 443))],
    )
    with httpx.Client(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, text=text))
    ) as client:
        snapshot = capture_source_snapshot(source, client=client)
    [classified] = classify_research_sources([{**source, "contentSnapshot": snapshot}])
    assert classified["evidencePurpose"] == "operational"
    choices = ledger.passage_catalog([classified])["S1"]
    assert tail in choices.values()
    assert len(json.dumps(choices, indent=2)) <= 4096


def test_selection_resolves_before_both_validators_and_persists_only_snapshot_support(
    threat_profile_data,
):
    text = "No remote access was reported."
    source = _source(text)
    [pid] = ledger.passage_catalog([source])["S1"]
    profile = generated_embedded_profile(threat_profile_data)
    risk = profile["threatIntelligence"]["riskAssessment"]["riskFactors"][0]
    risk.update(
        value=text, sourceIds=["S1"], supportingEvidence=[{"sourceId": "S1", "passageId": pid}]
    )
    correction = generated_evidence_correction(profile)
    parsed = parse_threat_profile_response(_response(profile), sources=[source])
    repaired = parse_embedded_evidence_correction(_response(correction), sources=[source])
    for item in [
        parsed["threatIntelligence"]["riskAssessment"]["riskFactors"][0],
        repaired["riskFactor"],
    ]:
        [support] = item["supportingEvidence"]
        assert support["excerpt"] == text
        assert "passageId" not in support
    only = {"threatIntelligence": parsed["threatIntelligence"]}
    ledger.materialize_embedded_claim_evidence(only, [source])
    [record] = only["claimAttribution"]["claims"]
    assert record["supportingEvidence"] == [
        {"sourceId": "S1", "excerpt": text, "snapshotSha256": source["contentSnapshot"]["sha256"]}
    ]
    risk["value"] = "Remote access was reported."
    parsed = parse_threat_profile_response(_response(profile), sources=[source])
    with pytest.raises(ledger.EvidenceCoverageError):
        ledger.materialize_embedded_claim_evidence(
            {"threatIntelligence": parsed["threatIntelligence"]}, [source]
        )


@pytest.mark.parametrize(
    "defect",
    [
        "unknown",
        "wrong_source",
        "stale",
        "recaptured",
        "tamper",
        "url",
        "withheld",
        "duplicate",
        "clipped",
    ],
)
def test_cannot_rebind_or_override_a_passage(threat_profile_data, defect):
    source = _source("Remote access. Service activity.")
    pid = next(iter(ledger.passage_catalog([source])["S1"]))
    sources = [source, _source("Remote access. Service activity.", "S2")]
    support = {"sourceId": "S1", "passageId": pid}
    if defect == "unknown":
        support["passageId"] = "missing"
    elif defect == "wrong_source":
        support["sourceId"] = "S2"
    elif defect == "stale":
        sources[0] = _source("Remote access. Different context.")
    elif defect == "recaptured":
        source["contentSnapshot"]["capturedAt"] = "2026-01-01"
    elif defect == "tamper":
        source["contentSnapshot"]["text"] += " Extra text."
    elif defect == "url":
        source["url"] += "/other"
    elif defect == "withheld":
        source["evidencePurpose"] = "context_only"
    elif defect == "duplicate":
        sources.append(deepcopy(source))
    elif defect == "clipped":
        support["excerpt"] = "Remote access"
    profile = generated_embedded_profile(threat_profile_data)
    risk = profile["threatIntelligence"]["riskAssessment"]["riskFactors"][0]
    risk.update(sourceIds=[support["sourceId"]], supportingEvidence=[support])
    with pytest.raises(ValueError, match="passage"):
        parse_threat_profile_response(_response(profile), sources=sources)
    with pytest.raises(ValueError, match="passage"):
        parse_embedded_evidence_correction(
            _response(generated_evidence_correction(profile)), sources=sources
        )


_BUILD = "Copperleaf Agent build 2.4.301.6"
_BUILD_QUOTE = f"Logs recorded {_BUILD}"


def _capture_with_tail(quote, size=12000):
    text = (
        "Threat detection report. Remote access. example.exe. Unexpected service creation. "
        "Application control. Monitor service creation. Isolate affected host. "
    )
    text += "x" * (size - len(text) - len(quote) - 2) + ". " + quote
    source = _source(text)
    source.update(
        url="https://research.vendor-security.com/report", title="Malware detection report"
    )
    return source


@pytest.mark.parametrize("size", [12000, 12001])
def test_raw_build_cannot_use_an_unfinished_capture_window(size):
    from src.core.generation_failures import EvidenceCoverageError
    from src.core.threat_profile_generator import _materialize_and_validate_evidence
    from tests.conftest import build_threat_profile_data

    source = _capture_with_tail(_BUILD_QUOTE, size)
    assert _BUILD_QUOTE not in ledger.passage_catalog([source])["S1"].values()
    profile = generated_embedded_profile(build_threat_profile_data(source["url"]))
    forensic = profile["forensicArtifacts"]
    forensic["fileSystemArtifacts"] = []
    forensic["logArtifacts"] = []
    [artifact] = forensic["networkArtifacts"]
    artifact["value"] = _BUILD
    artifact["supportingEvidence"][0]["excerpt"] = _BUILD_QUOTE
    parsed = parse_threat_profile_response(_response(profile), sources=[source])
    with pytest.raises(EvidenceCoverageError) as caught:
        _materialize_and_validate_evidence(parsed, [source])
    assert any("capture_limit" in reason for reason in caught.value.findings)


def test_reassessment_rechecks_the_capture_window_even_when_the_digest_matches():
    from src.core.evidence_admissibility import assess_profile_evidence
    from src.core.generation_failures import EvidenceAdmissibilityError
    from tests.test_evidence_admissibility import _build_claim

    profile, _ = _build_claim(_BUILD, _BUILD_QUOTE)
    [claim] = profile["claimAttribution"]["claims"]
    [support] = claim["supportingEvidence"]
    complete = _capture_with_tail(_BUILD_QUOTE, 11999)
    support["snapshotSha256"] = complete["contentSnapshot"]["sha256"]
    assert assess_profile_evidence(profile, [complete])["status"] == "passed"
    capped = _capture_with_tail(_BUILD_QUOTE)
    support["snapshotSha256"] = capped["contentSnapshot"]["sha256"]
    with pytest.raises(EvidenceAdmissibilityError):
        assess_profile_evidence(profile, [capped])


def test_cutoff_rejects_the_entire_final_window_but_preserves_earlier_sentences():
    source = _capture_with_tail(_BUILD_QUOTE + " under review.")
    text = source["contentSnapshot"]["text"]
    assert ledger.source_passage(text, "Remote access") == "Remote access."
    assert "Remote access." in ledger.passage_catalog([source])["S1"].values()
    assert ledger.source_passage(text, _BUILD_QUOTE) is None
    assert ledger.source_passage(text, _BUILD_QUOTE + " under review.") is None


def test_flat_labels_do_not_bypass_the_capture_limit():
    first = "x" * (11999 - len(_BUILD))
    source = _source(first + " " + _BUILD)

    def label(value):
        return {
            "value": value,
            "sourceIds": ["S1"],
            "evidenceRole": "direct_evidence",
            "supportingEvidence": [{"sourceId": "S1", "excerpt": value}],
        }

    profile = {
        "threatIntelligence": {"riskAssessment": {"riskFactors": [label(first)]}},
        "forensicArtifacts": {"networkArtifacts": [label(_BUILD)]},
    }
    with pytest.raises(ledger.EvidenceCoverageError) as caught:
        ledger.materialize_embedded_claim_evidence(profile, [source])
    assert any(
        "networkArtifacts[0]" in reason and "capture_limit" in reason
        for reason in caught.value.findings
    )


@pytest.mark.parametrize("mixed", [False, True])
def test_generation_rejects_changed_capture_before_legacy_or_mixed_support_can_be_saved(mixed):
    from src.core.generation_failures import EvidenceAttestationError
    from src.core.threat_profile_generator import _materialize_and_validate_evidence
    from tests.conftest import build_threat_profile_data

    text = (
        "Remote access. example.exe. HTTPS callbacks. Process creation. "
        "Unexpected service creation. Application control. Monitor service creation. "
        "Isolate affected host. Rebuild compromised systems. Example malware detection report."
    )
    source = _source(text)
    source.update(
        url="https://research.vendor-security.com/report", title="Malware detection report"
    )
    sources = [source]
    profile = generated_embedded_profile(build_threat_profile_data(source["url"]))
    if mixed:
        second = _source("Remote access.", "S2")
        second.update(
            url="https://research.vendor-security.com/notice", title="Malware detection report"
        )
        sources.append(second)
        [pid] = ledger.passage_catalog(sources)["S2"]
        risk = profile["threatIntelligence"]["riskAssessment"]["riskFactors"][0]
        risk["sourceIds"].append("S2")
        risk["supportingEvidence"].append({"sourceId": "S2", "passageId": pid})
    source["contentSnapshot"]["text"] += " New material."
    assert not ledger.passage_catalog(sources)["S1"]
    parsed = parse_threat_profile_response(SimpleNamespace(parsed=profile), sources=sources)
    before = deepcopy(parsed)
    with pytest.raises(EvidenceAttestationError, match="snapshot"):
        _materialize_and_validate_evidence(parsed, sources)
    assert parsed == before
    source["contentSnapshot"]["text"] = text
    _materialize_and_validate_evidence(parsed, sources)
    assert parsed["claimAttribution"]["schemaVersion"] == "5"
    [first, *rest] = parsed["claimAttribution"]["claims"][0]["supportingEvidence"]
    assert first["snapshotSha256"] == sha256(text.encode()).hexdigest()
    assert bool(rest) is mixed


@pytest.mark.parametrize("timing", ["before_request", "before_gate", "before_schema_retry"])
def test_stale_snapshot_is_terminal_without_retry_or_repair(threat_profile_data, timing):
    from src.core.generation_failures import EvidenceAttestationError
    from src.core.threat_profile_generator import ThreatProfileGenerator
    from src.core.threat_profile_schema import ThreatProfile

    source = _source("Remote access.")
    original = source["contentSnapshot"]["text"]
    profile = generated_embedded_profile(threat_profile_data)
    calls = []
    if timing == "before_request":
        source["contentSnapshot"]["text"] += " New material."

    def request(**kwargs):
        calls.append(kwargs["response_format"])
        source["contentSnapshot"]["text"] = original + " New material."
        return SimpleNamespace(parsed={} if timing == "before_schema_retry" else profile)

    generator = ThreatProfileGenerator.__new__(ThreatProfileGenerator)
    generator._request_model = request
    with pytest.raises(EvidenceAttestationError, match="snapshot") as caught:
        generator._synthesize_validated_profile(
            tool_name="Example Threat",
            prompt="Base prompt",
            source_catalog=_catalog([source]),
            research_response=SimpleNamespace(),
            research_sources=[source],
            source_observations=[],
            emit_progress=lambda *_: None,
        )
    assert not caught.value.retryable
    assert calls == ([] if timing == "before_request" else [ThreatProfile])


@pytest.mark.parametrize("heading", ["The following builds were not detected:", "No evidence of:"])
@pytest.mark.parametrize(
    "items",
    [
        " 1. Marigold. 2. ",
        " 1) Marigold. 2) ",
        " • Marigold. • ",
        " 1. Marigold; 2. ",
        " 1. Marigold 2. ",
        "1. Marigold,2. ",
        "1. Marigold.2. ",
        "1.Marigold!2. ",
        "1.Marigold 2) Cedar. 3. ",
        " *Marigold. *",
        " (1) Marigold. (2) ",
        " 10. Marigold; 11. Cedar 12. ",
        "1. Marigold 2. Cedar / 3. ",
        " 1. Marigold; 2. Cedar. 3. ",
        "1. Marigold. 2. Cedar | 3. ",
        "•Marigold. •",
        "•Marigold•Cedar 3. ",
        " product releases 1. Marigold; 2. ",
    ],
)
@pytest.mark.parametrize("selection", ["raw", "id"])
def test_list_items_cannot_drop_a_negative_heading(heading, items, selection):
    from src.core.generation_failures import EvidenceCoverageError
    from src.core.threat_profile_generator import _materialize_and_validate_evidence

    build = "Copperleaf Agent build 4.2.00.397"
    numbered = f"{heading}{items}{build}."
    source = _source(
        "Example Threat detection and mitigation report. Remote access. example.exe. "
        "Unexpected service creation. Monitor service creation. Isolate affected host. "
        + numbered
        + "\n\nIndependent service event."
    )
    source.update(
        url="https://research.vendor-security.com/report", title="Malware detection report"
    )
    choices = ledger.passage_catalog([source])["S1"]
    parsed = _profile_citing_build(source, build, selection)
    with pytest.raises(EvidenceCoverageError) as caught:
        _materialize_and_validate_evidence(parsed, [source])
    assert any("networkArtifacts[0]" in finding for finding in caught.value.findings)
    assert [text for text in choices.values() if build in text] == [numbered]
    assert "Independent service event." in choices.values()
    assert ledger.source_passage(source["contentSnapshot"]["text"], build + ".") is None


def _profile_citing_build(source, build, selection):
    from tests.conftest import build_threat_profile_data

    choices = ledger.passage_catalog([source])["S1"]
    profile = generated_embedded_profile(build_threat_profile_data(source["url"]))
    forensic = profile["forensicArtifacts"]
    forensic["fileSystemArtifacts"] = []
    forensic["logArtifacts"] = []
    [artifact] = forensic["networkArtifacts"]
    artifact["value"] = build
    quote = {"excerpt": build + "."}
    if selection == "id":
        [pid] = [key for key, text in choices.items() if build in text]
        quote = {"passageId": pid}
    artifact["supportingEvidence"] = [{"sourceId": "S1", **quote}]
    return parse_threat_profile_response(_response(profile), sources=[source])


@pytest.mark.parametrize("selection", ["raw", "id"])
@pytest.mark.parametrize(
    "heading,items",
    [
        ("No evidence of:", "Marigold."),
        ("These builds were not detected.", "Marigold. Windmill."),
        ("The following builds may be present.", "Marigold. Windmill."),
        ("These software versions might be affected.", "Marigold. Windmill."),
        ("No evidence of:", "a. Marigold. b."),
        ("The following builds were not detected:", "Marigold. Windmill."),
        ("Note: The following builds were not detected.", "Marigold. Windmill."),
        ("Possible builds:", "Marigold. Windmill. Snowdrop."),
    ],
)
def test_flattened_lists_do_not_lose_qualifiers(heading, items, selection):
    from src.core.generation_failures import EvidenceCoverageError
    from src.core.threat_profile_generator import _materialize_and_validate_evidence

    build = "Copperleaf Agent build 4.2.00.397"
    text = f"{heading} {items} {build}."
    source = _source(
        "Example Threat detection and mitigation report. Remote access. example.exe. "
        "Unexpected service creation. Monitor service creation. Isolate affected host. " + text
    )
    source.update(
        url="https://research.vendor-security.com/report", title="Malware detection report"
    )
    parsed = _profile_citing_build(source, build, selection)
    with pytest.raises(EvidenceCoverageError) as caught:
        _materialize_and_validate_evidence(parsed, [source])
    assert any("networkArtifacts[0]" in finding for finding in caught.value.findings)
    assert ledger.source_passage(source["contentSnapshot"]["text"], build + ".") is None
    assert text in ledger.passage_catalog([source])["S1"].values()


def _capture_html_source(monkeypatch, html):
    source = {
        "url": "https://research.vendor-security.com/report",
        "title": "Malware detection report",
        "sourceId": "S1",
    }
    monkeypatch.setattr(
        "src.core.source_snapshot.socket.getaddrinfo",
        lambda *_, **kwargs: [(0, 0, 0, "", ("8.8.8.8", 443))],
    )
    with httpx.Client(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(200, headers={"content-type": "text/html"}, text=html)
        )
    ) as client:
        snapshot = capture_source_snapshot(source, client=client)
    [source] = classify_research_sources([{**source, "contentSnapshot": snapshot}])
    assert snapshot["text"] == visible_source_text(html)
    return source


@pytest.mark.parametrize("capture", ["html", "plain"])
@pytest.mark.parametrize(
    "intro",
    [
        "These findings may change.",
        "The following findings may change.",
        "Note: No attribution has been established.",
        "Review of these findings is not complete.",
        "Note: No attribution has been established as of 14:30.",
        "Note: No attribution was made in 2025.",
        "No attribution was reported at https://research.example.org/update.",
    ],
)
def test_ordinary_qualification_keeps_later_facts_independently_selectable(
    monkeypatch, capture, intro
):
    title = "Example Threat detection and mitigation report."
    action = "Monitor service creation."
    paragraphs = [
        intro,
        title,
        *(f"Investigators reviewed the service records at site {site}." for site in range(12)),
        action,
    ]
    if capture == "html":
        html = "<html><body>" + "".join(f"<p>{text}</p>" for text in paragraphs) + "</body></html>"
        source = _capture_html_source(monkeypatch, html)
    else:
        source = _source(" ".join(paragraphs))
    text = source["contentSnapshot"]["text"]
    assert source["evidencePurpose"] == "operational"
    assert len(text) > 600
    choices = ledger.passage_catalog([source])["S1"].values()
    # Ambiguous list introductions retain the next sentence with the
    # original qualifier. Neither that sentence nor later facts disappear.
    if "these" in intro.casefold() or "the following" in intro.casefold():
        assert ledger.source_passage(text, title) is None
        title = f"{intro} {title}"
    for passage in (title, *paragraphs[2:]):
        assert ledger.source_passage(text, passage) == passage
        assert passage in choices


@pytest.mark.parametrize(
    "heading",
    [
        "1. The following builds were not detected:",
        "Note: No evidence of:",
        "Assessment: The following builds were not detected:",
        "2) Findings — Possible builds:",
        "1. No evidence of:",
        "2) No evidence of:",
        "• Possible builds:",
    ],
)
@pytest.mark.parametrize(
    "items",
    [
        "a. Marigold.<br>b. Windmill.<br>c. ",
        "1. Marigold.<br>b. Windmill.<br>• ",
        "• Marigold.<br>2. Windmill.<br>",
        "Marigold.<br>Windmill.<br>",
    ],
)
@pytest.mark.parametrize("selection", ["raw", "id"])
def test_marked_html_heading_still_governs_ambiguous_list_tail(
    monkeypatch, heading, items, selection
):
    from src.core.generation_failures import EvidenceCoverageError
    from src.core.threat_profile_generator import _materialize_and_validate_evidence

    build = "Copperleaf Agent build 4.2.00.397"
    html = (
        "<html><body><p>Example Threat detection and mitigation report. Remote access. example.exe. "
        "Unexpected service creation. Monitor service creation. Isolate affected host.</p>"
        f"<h2>{heading}</h2><p>{items}{build}.</p></body></html>"
    )
    source = _capture_html_source(monkeypatch, html)
    parsed = _profile_citing_build(source, build, selection)
    with pytest.raises(EvidenceCoverageError) as caught:
        _materialize_and_validate_evidence(parsed, [source])
    assert any("networkArtifacts[0]" in finding for finding in caught.value.findings)
    assert ledger.source_passage(source["contentSnapshot"]["text"], build + ".") is None
    [choice] = [text for text in ledger.passage_catalog([source])["S1"].values() if build in text]
    assert choice.startswith(heading)


@pytest.mark.parametrize("selection", ["raw", "id"])
@pytest.mark.parametrize("position", ["first", "last"])
@pytest.mark.parametrize(
    "heading",
    [
        "These builds were not detected.",
        "The following builds may be present.",
        "These applications were never observed.",
        "Potentially affected packages",
        "No trace of these releases",
    ],
)
def test_qualified_html_section_protects_each_item_until_the_next_heading(
    monkeypatch, heading, position, selection
):
    from src.core.generation_failures import EvidenceCoverageError
    from src.core.threat_profile_generator import _materialize_and_validate_evidence

    build = "Copperleaf Agent build 4.2.00.397"
    items = [build + ".", "Marigold.", "Windmill."]
    if position == "last":
        items.reverse()
    html = (
        "<html><body><p>Example Threat detection and mitigation report. Remote access. example.exe. "
        "Unexpected service creation. Monitor service creation. Isolate affected host.</p>"
        f"<h2>{heading}</h2><p>{'<br>'.join(items)}</p>"
        "<h2>Other findings</h2><p>Independent service event.</p></body></html>"
    )
    source = _capture_html_source(monkeypatch, html)
    parsed = _profile_citing_build(source, build, selection)
    with pytest.raises(EvidenceCoverageError) as caught:
        _materialize_and_validate_evidence(parsed, [source])
    assert any("networkArtifacts[0]" in finding for finding in caught.value.findings)
    text = source["contentSnapshot"]["text"]
    assert ledger.source_passage(text, build + ".") is None
    assert ledger.source_passage(text, "Independent service event.") == "Independent service event."
    choices = ledger.passage_catalog([source])["S1"].values()
    [choice] = [passage for passage in choices if build in passage]
    assert choice.startswith(heading)
    assert "Independent service event." in choices


@pytest.mark.parametrize("selection", ["raw", "id"])
@pytest.mark.parametrize(
    "section,intervening,release",
    [
        ("<h2>These builds were not detected.</h2>", "<h3>Windows</h3>", "h2"),
        ("<h2>The following builds may be present.</h2>", "<ul><li>Marigold.</li></ul>", "h2"),
        (
            "<h2>These builds were <em>not</em> detected.</h2>",
            "<h3>Linux</h3><p>Marigold.</p><h3>Windows</h3><h4>Endpoints</h4>",
            "h1",
        ),
        (
            "<h3>The following builds <span>may be</span> present.</h3>",
            "<h4>Linux</h4><ol><li>Windmill.<ul><li>Marigold.</li></ul></li></ol>"
            "<h5>Server</h5><p>Reports.</p><h4>Windows</h4>",
            "h3",
        ),
        (
            "<h2>Unconfirmed reports. Build findings.</h2>",
            "<p>Linux.</p><ul><li>Marigold.</li></ul><p>Other products.</p>",
            "h2",
        ),
        (
            "<h3>Possible products.</h3>",
            "<h4>These builds were not detected.</h4><h4>Windows</h4>",
            "h2",
        ),
    ],
)
def test_qualified_heading_survives_descendants_and_intervening_lists(
    monkeypatch, section, intervening, release, selection
):
    from src.core.evidence_admissibility import assess_profile_evidence
    from src.core.generation_failures import EvidenceAdmissibilityError, EvidenceCoverageError
    from src.core.threat_profile_generator import _materialize_and_validate_evidence

    excluded = "Copperleaf Agent build 4.2.00.397"
    observed = "Sequoia Agent build 5.1.03.405"
    html = (
        "<html><body><p>Example Threat detection and mitigation report. Remote access. example.exe. "
        "Unexpected service creation. Monitor service creation. Isolate affected host.</p>"
        f"{section}{intervening}<p>{excluded}.</p>"
        f"<{release}>Observations</{release}><p>{observed}.</p></body></html>"
    )
    source = _capture_html_source(monkeypatch, html)
    text = source["contentSnapshot"]["text"]
    rejected = _profile_citing_build(source, excluded, selection)
    with pytest.raises(EvidenceCoverageError) as caught:
        _materialize_and_validate_evidence(rejected, [source])
    assert any("networkArtifacts[0]" in finding for finding in caught.value.findings)
    assert ledger.source_passage(text, excluded + ".") is None
    choices = ledger.passage_catalog([source])["S1"].values()
    [passage] = [choice for choice in choices if excluded in choice]
    assert passage.startswith(visible_source_text(section))
    assert observed + "." in choices
    accepted = _profile_citing_build(source, observed, selection)
    _materialize_and_validate_evidence(accepted, [source])
    stored, sources = json.loads(json.dumps([accepted, [source]]))
    assert assess_profile_evidence(stored, sources)["status"] == "passed"
    assert stored["forensicArtifacts"]["networkArtifacts"] == [observed]
    # Reassess an older record with a verbatim but decontextualized quote
    # against the same captured source and digest, bypassing generation.
    unsafe = json.loads(json.dumps(stored).replace(observed, excluded))
    with pytest.raises(EvidenceAdmissibilityError):
        assess_profile_evidence(unsafe, sources)


@pytest.mark.parametrize("selection", ["raw", "id"])
@pytest.mark.parametrize(
    "claim", ["Logs recorded a failed login", "Logs recorded Copperleaf Agent build 4.2.00.397"]
)
@pytest.mark.parametrize(
    "heading",
    [
        "Sample output",
        "Simulated results",
        "Hypothetical scenario",
        "In a drill",
        "Sample output:",
        "Simulated results.",
        "Hypothetical scenario:",
        "Expected result",
        "Mock data",
        "Illustrative output",
        "Examples",
        "Example Threat detection and mitigation report",
        "Assuming a test account",
        "When login auditing is enabled:",
        "If the service is enabled.",
        "Disputed reports.",
        "Recommendations.",
        "Monitoring guidance",
        "Best practices",
        "Suggested checks",
        "Would these records appear?",
    ],
)
def test_non_observational_heading_cannot_supply_a_bare_result(
    monkeypatch, heading, claim, selection
):
    from src.core.generation_failures import EvidenceCoverageError
    from src.core.threat_profile_generator import _materialize_and_validate_evidence

    subsection = "<h3>Windows</h3>" if heading.endswith((":", ".")) else ""
    html = (
        "<html><body><p>Example Threat detection and mitigation report. Remote access. example.exe. "
        "Unexpected service creation. Monitor service creation. Isolate affected host.</p>"
        f"<h2>{heading}</h2>{subsection}<p>{claim}.</p>"
        "<h2>Observations</h2><p>Independent service event.</p></body></html>"
    )
    source = _capture_html_source(monkeypatch, html)
    parsed = _profile_citing_build(source, claim, selection)
    with pytest.raises(EvidenceCoverageError) as caught:
        _materialize_and_validate_evidence(parsed, [source])
    assert any("networkArtifacts[0]" in finding for finding in caught.value.findings)
    choices = ledger.passage_catalog([source])["S1"].values()
    [passage] = [choice for choice in choices if claim in choice]
    assert passage.startswith(heading)
    assert ledger.source_passage(source["contentSnapshot"]["text"], claim + ".") != claim + "."
    assert "Independent service event." in choices


@pytest.mark.parametrize("selection", ["raw", "id"])
@pytest.mark.parametrize(
    "intro,subheading,claim",
    [
        (
            "<h2>Software findings</h2><p>The following builds were not detected:</p>",
            "Windows",
            "Copperleaf Agent build 4.2.00.397",
        ),
        (
            "<h2>Software findings</h2><p>The following builds were <em>not</em> detected:</p>"
            "<h3>Linux</h3><p>Marigold.</p>",
            "Windows",
            "Copperleaf Agent build 4.2.00.397",
        ),
        ("<p>Sample output:</p>", "Windows", "Logs recorded a failed login"),
        (
            "<p>These builds were not detected.</p>",
            "Windows",
            "Copperleaf Agent build 4.2.00.397",
        ),
        ("<p><strong>Simulated</strong> results:</p>", "Windows", "Logs recorded a failed login"),
        ("<h2>Internal findings</h2>", "Disputed reports.", "Logs recorded a failed login"),
        (
            "<h2>Internal findings</h2><h3>Linux</h3>",
            "Sample output",
            "Logs recorded a failed login",
        ),
        (
            "<h2>Internal findings</h2><p>Logs were collected.</p>",
            "Recommendations.",
            "Logs recorded a failed login",
        ),
    ],
)
def test_introductory_and_nested_qualifications_survive_a_subheading(
    monkeypatch, intro, subheading, claim, selection
):
    from src.core.generation_failures import EvidenceCoverageError
    from src.core.threat_profile_generator import _materialize_and_validate_evidence

    html = (
        "<html><body><p>Example Threat detection and mitigation report. Remote access. example.exe. "
        "Unexpected service creation. Monitor service creation. Isolate affected host.</p>"
        f"{intro}<section><div><h3>{subheading}</h3><p>{claim}.</p></div></section>"
        "<h2>Observations</h2><p>Independent service event.</p></body></html>"
    )
    source = _capture_html_source(monkeypatch, html)
    parsed = _profile_citing_build(source, claim, selection)
    with pytest.raises(EvidenceCoverageError) as caught:
        _materialize_and_validate_evidence(parsed, [source])
    assert any("networkArtifacts[0]" in finding for finding in caught.value.findings)
    assert ledger.source_passage(source["contentSnapshot"]["text"], claim + ".") is None
    choices = ledger.passage_catalog([source])["S1"].values()
    [choice] = [text for text in choices if claim in text]
    assert subheading in choice
    assert "Independent service event." in choices
    assert "Remote access." in choices


@pytest.mark.parametrize(
    "heading",
    [
        "In a drill",
        "Training",
        "Fictional account",
        "Tabletop exercises",
        "Rehearsal",
        "Simulations",
        "Demonstration",
    ],
)
def test_illustrative_html_sections_cannot_supply_detached_observations(heading):
    opening = "Unusual login activity was recorded on two devices."
    nested = "Unusual activity was detected."
    finding = "Analysts reported unexpected logins."
    text = visible_source_text(
        f"<h2>{heading}</h2><p>{opening}</p>"
        f"<h3>Events</h3><p>{nested}</p>"
        f"<h2>Findings</h2><p>{finding}</p>"
    )
    choices = ledger.passage_catalog([_source(text)])["S1"].values()
    assert [choice for choice in choices if ledger.is_reported_behavior(choice)] == [finding]
    [context] = [choice for choice in choices if opening in choice]
    assert context.startswith(heading) and nested in context
    for excerpt in (opening, nested):
        assert ledger.source_passage(text, excerpt) is None
        assert not ledger.material_details_supported(excerpt, [context])


def test_ordinary_prose_before_a_subheading_remains_independent(monkeypatch):
    html = (
        "<html><body><h2>Software findings</h2>"
        "<p>Note: No attribution has been established.</p><h3>Windows</h3>"
        "<p>Example Threat detection report.</p><p>Monitor service creation.</p></body></html>"
    )
    source = _capture_html_source(monkeypatch, html)
    choices = ledger.passage_catalog([source])["S1"].values()
    assert "Note: No attribution has been established." in choices
    assert "Monitor service creation." in choices


def test_cited_instruction_keeps_recommendation_context(monkeypatch):
    from src.core.threat_profile_generator import _materialize_and_validate_evidence
    from tests.conftest import build_threat_profile_data

    html = (
        "<html><body><p>Example Threat detection and mitigation report. Remote access. example.exe. "
        "Unexpected service creation. Isolate affected host. HTTPS callbacks. Process creation.</p>"
        "<h2>Recommendations</h2><p>Monitor service creation.</p></body></html>"
    )
    source = _capture_html_source(monkeypatch, html)
    profile = generated_embedded_profile(build_threat_profile_data(source["url"]))
    parsed = parse_threat_profile_response(_response(profile), sources=[source])
    _materialize_and_validate_evidence(parsed, [source])
    [record] = [
        row
        for row in parsed["claimAttribution"]["claims"]
        if row["claimField"] == "detectionMethods"
    ]
    [support] = record["supportingEvidence"]
    assert support["excerpt"].startswith("Recommendations")
    assert support["excerpt"].endswith("Monitor service creation.")


@pytest.mark.parametrize(
    "title",
    [
        "Threat detection and mitigation report",
        "Review of findings",
        "Query results",
        "Drill-down findings",
    ],
)
def test_unqualified_heading_allows_independent_nested_sections(monkeypatch, title):
    html = (
        f"<html><body><h2>{title}</h2>"
        "<p>Remote access.</p><h3>Logs</h3><p>Unexpected service creation.</p>"
        "<ul><li>Monitor service creation.</li></ul><p>Isolate affected host.</p>"
        "<h3>Windows</h3><p>Copperleaf Agent build 4.2.00.397.</p></body></html>"
    )
    source = _capture_html_source(monkeypatch, html)
    choices = ledger.passage_catalog([source])["S1"].values()
    assert "Remote access." in choices
    assert "Isolate affected host." in choices
    assert "Copperleaf Agent build 4.2.00.397." in choices


@pytest.mark.parametrize("heading", ["These were not found.", "The following might be present."])
def test_legacy_intro_retains_qualification_for_its_first_statement(heading):
    statement = "Copperleaf Agent build 4.2.00.397."
    text = f"{heading} {statement} Independent service event."
    assert ledger.source_passage(text, statement) is None
    assert statement not in ledger.passage_catalog([_source(text)])["S1"].values()


@pytest.mark.parametrize(
    "tag,heading,extra",
    [
        ("ul", "No evidence of:", ""),
        ("ol", "1. No evidence of:", "<li>b. Windmill.</li>"),
        ("ol", "The following builds were not detected:", "<li>Windmill.</li>"),
        ("ul", "No evidence of", "<li>Windmill.<ol><li>Snowdrop.</li></ol></li>"),
    ],
)
@pytest.mark.parametrize("selection", ["raw", "id"])
def test_html_list_protects_all_items_and_releases_following_finding(
    monkeypatch, tag, heading, extra, selection
):
    from src.core.evidence_admissibility import assess_profile_evidence
    from src.core.generation_failures import EvidenceAttestationError, EvidenceCoverageError
    from src.core.threat_profile_generator import _materialize_and_validate_evidence

    excluded = "Copperleaf Agent build 4.2.00.397"
    observed = "Sequoia Agent build 5.1.03.405"
    html = (
        "<html><body><p>Example Threat detection and mitigation report. Remote access. example.exe. "
        "Unexpected service creation. Monitor service creation. Isolate affected host.</p>"
        f"<p>{heading}</p><{tag}><li>Marigold.</li>{extra}<li>{excluded}.</li></{tag}>"
        f"<p>{observed}.</p></body></html>"
    )
    source = _capture_html_source(monkeypatch, html)
    snapshot = source["contentSnapshot"]
    for cut in (snapshot["text"].index("Marigold"), snapshot["text"].index(observed) - 1):
        assert visible_source_text(html, limit=cut) == snapshot["text"][:cut]
    assert snapshot["sha256"] == sha256(snapshot["text"].encode()).hexdigest()
    rejected = _profile_citing_build(source, excluded, selection)
    with pytest.raises(EvidenceCoverageError) as caught:
        _materialize_and_validate_evidence(rejected, [source])
    assert any("networkArtifacts[0]" in finding for finding in caught.value.findings)
    assert ledger.source_passage(snapshot["text"], excluded + ".") is None
    accepted = _profile_citing_build(source, observed, selection)
    _materialize_and_validate_evidence(accepted, [source])
    stored, sources = json.loads(json.dumps([accepted, [source]]))
    assert stored["forensicArtifacts"]["networkArtifacts"] == [observed]
    assert assess_profile_evidence(stored, sources)["status"] == "passed"
    ledger.assert_claim_attribution_consistent(stored)
    ledger.assert_source_ledger_consistent(stored, stored["webSearchSources"]["primarySources"])
    sources[0]["contentSnapshot"]["text"] = " ".join(snapshot["text"].split())
    with pytest.raises(EvidenceAttestationError):
        _materialize_and_validate_evidence(accepted, sources)


@pytest.mark.parametrize("prefix", ["1. ", "•", "2) "])
def test_numbered_or_bulleted_heading_keeps_its_own_qualifier(prefix):
    claim = "Copperleaf Agent build 4.2.00.397."
    heading = f"{prefix}No evidence of: 1. Marigold; 2. {claim}"
    source = _source(f"Preamble. {heading}")
    assert ledger.source_passage(source["contentSnapshot"]["text"], claim) is None
    choices = ledger.passage_catalog([source])["S1"].values()
    assert [choice for choice in choices if claim in choice] == [heading]


def test_oversized_flat_list_cannot_supply_an_unqualified_tail():
    claim = "Copperleaf Agent build 4.2.00.397."
    text = "No evidence of: 1. " + "Marigold " * 70 + "2. " + claim
    assert ledger.source_passage(text, claim) is None
    assert all(
        claim not in choice for choice in ledger.passage_catalog([_source(text)])["S1"].values()
    )


@pytest.mark.parametrize(
    "preamble",
    ["Released in 2025.", "Affected version 2.4.301.6.", "Service level 2."],
)
def test_numeric_prose_keeps_independent_sentence_boundaries(preamble):
    event = "Independent service event."
    text = f"{preamble} {event}"
    assert ledger.source_passage(text, event) == event
    assert set(ledger.passage_catalog([_source(text)])["S1"].values()) == {preamble, event}


@pytest.mark.parametrize(
    "claim, passage, supported",
    [
        ("Backups were destroyed.", "Preserve backups.", False),
        ("Backups were destroyed.", "Investigators found intact backups.", False),
        ("Backups were destroyed.", "If attackers delete backups.", False),
        ("Backups were destroyed.", "Backups were destroyed.", True),
        ("example.exe", "Investigators found example.exe.", True),
    ],
)
def test_terminal_punctuation_alone_cannot_support_a_new_claim(claim, passage, supported):
    from src.core.generation_failures import EvidenceCoverageError
    from src.core.threat_profile_generator import _materialize_and_validate_evidence
    from tests.conftest import build_threat_profile_data

    source = _source(
        "Example Threat detection and mitigation report. HTTPS callbacks. Process creation. "
        "Unexpected service creation. Monitor service creation. Isolate affected host. " + passage
    )
    source.update(
        url="https://research.vendor-security.com/report", title="Malware detection report"
    )
    choices = ledger.passage_catalog([source])["S1"]
    [pid] = [key for key, text in choices.items() if text == passage]
    profile = generated_embedded_profile(build_threat_profile_data(source["url"]))
    [risk] = profile["threatIntelligence"]["riskAssessment"]["riskFactors"]
    risk.update(value=claim, supportingEvidence=[{"sourceId": "S1", "passageId": pid}])
    parsed = parse_threat_profile_response(_response(profile), sources=[source])
    if supported:
        assert ("riskFactors", 0) in _materialize_and_validate_evidence(parsed, [source])
    else:
        with pytest.raises(EvidenceCoverageError) as caught:
            _materialize_and_validate_evidence(parsed, [source])
        assert any(
            "riskFactors[0]" in finding and "anchor" in finding for finding in caught.value.findings
        )


def _catalog(sources):
    passages = ledger.passage_catalog(sources)
    return json.dumps(
        [{**source, "passages": passages.get(source["sourceId"], {})} for source in sources]
    )


@pytest.mark.parametrize(
    "defect",
    [
        "absent",
        "empty",
        "malformed",
        "fabricated",
        "repeated",
        "too_long",
        "duplicate",
        "lost_before_repair",
    ],
)
def test_no_model_call_without_available_verified_passages(defect, threat_profile_data):
    from src.core.generation_failures import EvidenceUnavailableError
    from src.core.threat_profile_generator import ThreatProfileGenerator
    from src.core.threat_profile_schema import ThreatProfile

    sources = [_source("Remote access.")]
    if defect == "absent":
        sources = []
    elif defect == "repeated":
        sources = [_source("Remote access. Remote access.")]
    elif defect == "too_long":
        sources = [_source("x" * 601)]
    elif defect == "duplicate":
        sources *= 2
    catalog = _catalog(sources)
    if defect == "empty":
        catalog = "[]"
    elif defect == "malformed":
        catalog = "[null]"
    elif defect == "fabricated":
        catalog = json.dumps([{"sourceId": "S1", "passages": {"0" * 16: "Remote access."}}])
    calls = []

    def request(**kwargs):
        calls.append(kwargs["response_format"])
        if sources:
            sources[0]["evidencePurpose"] = "context_only"
        return SimpleNamespace(parsed=threat_profile_data)

    generator = ThreatProfileGenerator.__new__(ThreatProfileGenerator)
    generator._request_model = request
    with pytest.raises(EvidenceUnavailableError, match="passage") as caught:
        generator._synthesize_validated_profile(
            tool_name="Example Threat",
            prompt="Base prompt",
            source_catalog=catalog,
            research_response=SimpleNamespace(),
            research_sources=sources,
            source_observations=[],
            emit_progress=lambda *_: None,
        )
    assert caught.value.assessment["status"] == "unassessed"
    assert caught.value.assessment["blockingFindings"]
    assert calls == ([ThreatProfile] if defect == "lost_before_repair" else [])


@pytest.mark.parametrize("wrong, changed", [(2, 4), (4, 1)])
def test_detection_selection_distinguishes_wrong_passage_from_changed_details(
    threat_profile_data, wrong, changed
):
    observations = [
        f"Repeated sign-in failures may indicate suspicious activity in zone {i}."
        for i in range(wrong + changed)
    ]
    unrelated = "Publication notes."
    source = _source(
        "Remote access. example.exe. HTTPS callbacks. Process creation. Application control. "
        "Monitor service creation. Isolate affected host. Rebuild compromised systems. "
        + " ".join([unrelated, *observations])
    )
    choices = ledger.passage_catalog([source])["S1"]
    ids = {value: key for key, value in choices.items()}
    profile = generated_embedded_profile(threat_profile_data)
    detection = profile["detectionAndMitigation"]
    detection["iocs"]["filenames"] = []

    def item(value, passage):
        return {
            "value": value,
            "sourceIds": ["S1"],
            "evidenceRole": "direct_evidence",
            "supportingEvidence": [{"sourceId": "S1", "passageId": ids[passage]}],
        }

    def derive(items):
        detection["behavioralIndicators"] = items
        parsed = parse_threat_profile_response(_response(profile), sources=[source])
        rejected = {}
        gated, error = ledger.derive_embedded_attribution(
            flatten(parsed, [source]),
            require_complete_classes=True,
            rejected_claims=rejected,
        )
        return [row.value for row in gated.field_rows("behavioralIndicators")], error, rejected

    failures = [
        item(value, unrelated) if i < wrong else item(value.replace("may ", ""), value)
        for i, value in enumerate(observations)
    ]
    retained, error, rejected = derive(failures)
    assert not retained and error.missing_classes == ("detection_indicator",)
    assert rejected == error.rejected_claims
    assert sum("lexical claim anchor" in reason for reason in rejected.values()) == wrong
    assert sum("material detail" in reason for reason in rejected.values()) == changed

    selected = [
        item(text, text)
        for text in choices.values()
        if "behavioralIndicators" in ledger.passage_field_cues(text)
    ]
    retained, error, rejected_after = derive([*failures, *selected])
    assert error is None and rejected_after == rejected
    assert sorted(retained) == observations


@pytest.mark.parametrize(
    "passage, field",
    [
        ("Unexpected service creation.", "behavioralIndicators"),
        ("Monitor unusual service creation.", "detectionMethods"),
        ("Revoke affected sessions.", "responseActions"),
        ("Enable multifactor authentication.", "preventiveMeasures"),
        ("Restore verified backups.", "recoveryGuidance"),
        ("Audit logs recorded a session change.", "logArtifacts"),
        ("Unauthorized access was reported.", "riskFactors"),
    ],
)
def test_passage_field_cues_keep_actions_separate_from_observations(passage, field):
    assert field in ledger.passage_field_cues(passage)
    if field != "behavioralIndicators":
        assert "behavioralIndicators" not in ledger.passage_field_cues(passage)


@pytest.mark.parametrize(
    "passage",
    [
        "Recommended checks\u2028Unexpected service creation.",
        "Simulated examples\u2028Unexpected service creation.",
        "No unusual sign-in activity was recorded.",
        "example.exe.",
    ],
)
def test_passage_field_cues_do_not_promote_examples_negations_or_bare_filenames(passage):
    assert "behavioralIndicators" not in ledger.passage_field_cues(passage)


@pytest.mark.parametrize("rich", [False, True])
def test_initial_claim_guidance_prioritizes_breadth_without_a_quota(rich):
    from src.core.synthesis_prompt import synthesis_prompt
    from src.core.threat_profile_schema import MAX_REPAIR_TARGETS

    sources = [_source("Audit logs recorded account changes.")]
    if rich:
        sources.append(
            _source(
                "Audit logs recorded account changes. Unexpected service creation. "
                "Require multifactor authentication. Monitor unusual sign-in activity. "
                "Revoke affected sessions. Restore verified backups.",
                "S2",
            )
        )
        sources[1]["url"] = "https://other.example.org/review"
    prompt = synthesis_prompt(
        "Example", research_text="", source_catalog=_catalog(sources), withheld_source_count=0
    )
    instructions, _ = prompt.split("BEGIN ATTESTED EVIDENCE DOSSIER")
    goal = MAX_REPAIR_TARGETS - len(ledger.HIGH_RISK_CLAIM_CLASSES)
    assert goal == 8
    assert (
        f"Aim for at most {goal} embedded items total across all high-risk arrays" in instructions
    )
    assert "Use fewer when evidence is sparse" in instructions
    assert "before adding a second item to any field" in instructions
    assert (
        "preventiveMeasures, detectionMethods, responseActions and recoveryGuidance" in instructions
    )
    assert "independent corroboration on the same item" in instructions
    assert "does not limit technicalDetails" in instructions
    assert "For each supported high-risk item, append" not in instructions
    assert "logArtifacts: S1/" in instructions
    assert (", S2/" in instructions) is rich
    assert ("recoveryGuidance: S2/" in instructions) is rich


def test_initial_claim_goal_leaves_room_for_every_uncovered_class():
    from src.core.evidence_repair import repair_targets
    from src.core.threat_profile_schema import MAX_REPAIR_TARGETS

    # Concentrating all rejections in one class leaves the most classes to add.
    goal = MAX_REPAIR_TARGETS - len(ledger.HIGH_RISK_CLAIM_CLASSES)
    items = [
        {
            "value": f"Audit logs recorded event {i}.",
            "evidenceRole": "direct_evidence",
            "sourceIds": ["S1"],
            "supportingEvidence": [{"sourceId": "S1", "excerpt": "Archive inventory."}],
        }
        for i in range(goal)
    ]
    profile = {"forensicArtifacts": {"logArtifacts": items}}
    _, error = ledger.derive_embedded_attribution(
        flatten(profile, [_source("Archive inventory.")]), require_complete_classes=True
    )
    assert error and set(error.missing_classes) == ledger.HIGH_RISK_CLAIM_CLASSES
    targets = repair_targets(profile, error)
    assert len(targets) == 11 <= MAX_REPAIR_TARGETS
    assert {t["claimIndex"] for t in targets if t["claimIndex"] is not None} == set(range(goal))
    assert {t["claimClass"] for t in targets if t["claimIndex"] is None} == (
        ledger.HIGH_RISK_CLAIM_CLASSES - {"forensic_artifact"}
    )


def test_valid_synthesis_above_repair_capacity_keeps_every_item():
    from src.core.synthesis_prompt import synthesis_prompt
    from src.core.threat_profile_generator import ThreatProfileGenerator
    from src.core.threat_profile_schema import MAX_REPAIR_TARGETS
    from tests.conftest import build_threat_profile_data

    events = [f"Audit logs recorded account change {i}." for i in range(MAX_REPAIR_TARGETS + 1)]
    source = _source(
        "Remote access. example.exe. HTTPS callbacks. Unexpected service creation. "
        "Monitor service creation. Isolate affected host. " + " ".join(events)
    )
    source.update(
        url="https://research.vendor-security.com/report", title="Detection and mitigation report"
    )
    ids = {text: pid for pid, text in ledger.passage_catalog([source])["S1"].items()}
    profile = generated_embedded_profile(build_threat_profile_data(source["url"]))
    profile["forensicArtifacts"]["logArtifacts"] = [
        {
            "value": event,
            "evidenceRole": "direct_evidence",
            "sourceIds": ["S1"],
            "supportingEvidence": [{"sourceId": "S1", "passageId": ids[event]}],
        }
        for event in events
    ]
    catalog = _catalog([source])
    prompt = synthesis_prompt(
        "Example Threat", research_text="", source_catalog=catalog, withheld_source_count=0
    )
    generator = ThreatProfileGenerator.__new__(ThreatProfileGenerator)
    generator._request_model = lambda **kwargs: _response(profile)
    _, result, responses = generator._synthesize_validated_profile(
        tool_name="Example Threat",
        prompt=prompt,
        source_catalog=catalog,
        research_response=SimpleNamespace(),
        research_sources=[source],
        source_observations=[],
        emit_progress=lambda *_: None,
    )
    assert len(responses) == 1
    assert result["forensicArtifacts"]["logArtifacts"] == events
    assert len(result["claimAttribution"]["claims"]) == len(flatten(profile).claims)


def test_synthesis_suggests_short_source_bound_choices_without_duplicating_evidence():
    from src.core.synthesis_prompt import synthesis_prompt

    observed = "Unusual sign-in activity was reported."
    longer = "Unexpected service creation was reported across several hosts during the review."
    method = "Monitor unusual sign-in activity."
    other = "Repeated login failures may indicate a problem."
    sources = [_source(f"{longer} {method} {observed}"), _source(other, "S2")]
    choices = ledger.passage_catalog(sources)
    ids = {text: pid for choices_by_id in choices.values() for pid, text in choices_by_id.items()}
    catalog = _catalog(sources)
    prompt = synthesis_prompt(
        "Example Threat", research_text="", source_catalog=catalog, withheld_source_count=0
    )
    instructions, supplied = prompt.split("BEGIN ATTESTED OPERATIONAL SOURCE CATALOG")
    assert catalog in supplied
    assert observed not in instructions and longer not in instructions
    assert f"behavioralIndicators: S1/{ids[observed]}, S2/{ids[other]}" in instructions
    assert f"detectionMethods: S1/{ids[method]}" in instructions
    assert ids[longer] not in instructions
    assert "copy one short complete sentence" in instructions
    assert "each source independently" in instructions
    assert "only the exact indicator" in instructions


@pytest.mark.parametrize(
    "second, valid",
    [
        ("Analysts observed unexpected service creation.", True),
        ("Account records were archived.", False),
        ("No unexpected service creation was observed.", False),
        ("Simulated examples\u2028Unexpected service creation.", False),
    ],
)
def test_literal_selection_does_not_override_a_second_source_or_typed_checks(
    threat_profile_data, second, valid
):
    from src.core.evidence_admissibility import quarantine_indicators

    observation = "Unexpected service creation."
    sources = [_source(observation), _source(second, "S2")]
    sources[1]["url"] = "https://other.example.org/observations"
    catalog = ledger.passage_catalog(sources)
    profile = generated_embedded_profile(threat_profile_data)
    detection = profile["detectionAndMitigation"]
    [behavior] = detection["behavioralIndicators"]
    behavior.update(
        value=observation,
        sourceIds=["S1", "S2"],
        supportingEvidence=[
            {"sourceId": sid, "passageId": next(iter(catalog[sid]))} for sid in ("S1", "S2")
        ],
    )
    detection["iocs"]["filenames"] = []
    detection["iocs"]["ips"] = [deepcopy(behavior)]
    parsed = parse_threat_profile_response(_response(profile), sources=sources)
    tables, excluded = quarantine_indicators(flatten(parsed, sources))
    assert [row.field for row in excluded] == ["ips"]
    gated, _ = ledger.derive_embedded_attribution(tables)
    assert [row.value for row in gated.field_rows("behavioralIndicators")] == (
        [observation] if valid else []
    )


@pytest.mark.parametrize(
    "action", ["Isolate hosts.", "Enable MFA.", "Review logs.", "Restore backups."]
)
def test_catalog_preserves_a_short_action_at_capacity_without_adding_a_prompt_hint(action):
    content = [f"Appendix entry {n}." for n in range(65)]
    content[1] = "Unexpected service creation."
    content[3] = "No Unexpected service creation."
    content[5] = "Suspicious login activity was detected on two machines."
    content[7] = "Unexpected network activity was detected in the lobby."
    content[26] = action
    choices = ledger.passage_catalog([_source(" ".join(content))])["S1"]
    assert len(choices) == 24
    assert {content[7], action} <= set(choices.values())
    [field] = ledger.passage_field_cues(action)
    assert field not in ledger.preferred_passage_positions(list(choices.values()))


@pytest.mark.parametrize("extra", ["short_action", "ambiguous_behavior"])
@pytest.mark.parametrize(
    "detection", ["fixed.org.", "sample.exe.", "Unusual activity was recorded on two devices."]
)
def test_catalog_preserves_sampled_detection_at_capacity(extra, detection):
    content = [f"Appendix entry {n}." for n in range(65)]
    if extra == "short_action":
        content[1] = "Isolate hosts."
    else:
        content[1] = "Unexpected service creation."
        content[3] = "No Unexpected service creation."
        content[5] = "Unusual login activity may indicate trouble."
    content[26] = detection
    choices = ledger.passage_catalog([_source(" ".join(content))])["S1"]
    assert len(choices) == 24
    assert {content[0], detection, content[-1]} <= set(choices.values())


def test_last_sample_attempt_is_not_preempted_by_a_fallback():
    content = ["Repeated text."] * 257
    content[1] = "Unexpected service creation."
    content[3] = "No Unexpected service creation."
    content[5] = "Unusual login activity was reported."
    content[250] = "fixed.org."  # The 129th position with one preferred field.
    choices = ledger.passage_catalog([_source(" ".join(content))])["S1"]
    assert list(choices.values()) == [content[250]]


def test_sampled_label_does_not_hide_a_reported_behavior_at_capacity():
    content = [f"Appendix entry {n}." for n in range(65)]
    content[5] = "Unusual activity was reported."
    content[26] = "Unusual login activity."
    choices = ledger.passage_catalog([_source(" ".join(content))])["S1"]
    assert len(choices) == 24
    assert {content[5], content[26]} <= set(choices.values())


@pytest.mark.parametrize("defect", ["over_budget", "only_tokens"])
def test_unusable_fallback_leaves_the_sample_intact(defect):
    content = [f"Appendix entry {n}." for n in range(65)]
    if defect == "only_tokens":
        content = [f"record{n}." for n in range(65)]
    content[1] = "Unexpected service creation."
    content[3] = "No Unexpected service creation."
    before = ledger.passage_catalog([_source(" ".join(content))])["S1"]
    assert len(before) == 24
    if defect == "over_budget":
        content[5] = "Unexpected activity was reported in " + "\U00010400" * 350 + "."
    else:
        content[5] = "Unexpected network activity was reported."
    after = ledger.passage_catalog([_source(" ".join(content))])["S1"]
    assert list(after.values()) == list(before.values())


def test_qualified_alternatives_leave_room_for_other_fields_and_sampling():
    heading = "Monitor the following."
    method = "Monitor the activity for zone 1."
    content = ["Opening notes.", "Contents.", heading, "Unusual login activity."]
    content.extend(["Check the logs."] * 2)
    for i in range(138):
        content.extend([heading, f"Unusual logins were observed in {i}."])
    content.extend([method, method.replace("zone 1", "zone 2"), "Closing notes."])
    content.insert(len(content) // 2, "Appendix notes.")
    choices = ledger.passage_catalog([_source(" ".join(content))])["S1"]
    assert {method, "Appendix notes."} <= set(choices.values())
    assert "behavioralIndicators" not in ledger.preferred_passage_positions(list(choices.values()))


@pytest.mark.parametrize(
    "passage, reported",
    [
        ("Unusual login activity.", False),
        ("Unusual login activity may indicate trouble.", False),
        ("Analysts observed unusual login activity that may indicate trouble.", False),
        ("Analysts observed unusual login activity may indicate trouble.", False),
        ("Simulated examples\u2028Unusual login activity was recorded.", False),
        ("An investigator might have triggered unusual activity.", False),
        ("An investigator could have caused unusual activity.", False),
        ("An investigator may have produced unusual activity.", False),
        ("Unusual activity was recorded only in simulations.", False),
        ("A series of simulations triggered unusual activity.", False),
        ("A fictional user triggered unusual activity.", False),
        ("Unusual activity was recorded only in a drill.", False),
        ("Unusual activity was observed in training.", False),
        ("A rehearsal password reset caused unusual login activity.", False),
        ("A hypothetical investigator produced unusual activity.", False),
        ("Unusual activity was recorded on 2 practice devices.", False),
        ("Unusual activity was recorded on 2 devices during a drill.", False),
        ("Unusual activity was recorded on 2 devices with possible clock skew in training.", False),
        ("Unusual activity was recorded on three hosts with staged collection delays.", False),
        ("An investigator triggered unusual activity.", True),
        ("A password reset triggered unusual login activity.", True),
        ("Audit logs recorded unusual login activity.", True),
        ("Unexpected account changes were observed.", True),
        ("Unexpected account changes were observed in zone 1.", True),
        ("Suspicious login activity was detected on two machines.", True),
        ("Unusual activity was reported across 12 hosts.", True),
        ("Unusual activity was recorded on three hosts with collection delays.", True),
        ("Unusual activity was reported with suspected timestamp drift.", True),
        ("Unusual activity was detected on device 23 with known packet loss.", True),
        ("Unusual login activity was recorded on 2 devices with possible clock skew.", True),
        ("Analysts observed unusual login activity.", True),
    ],
)
def test_reported_behavior_distinguishes_observations_from_labels_and_hypotheses(passage, reported):
    assert ledger.is_reported_behavior(passage) is reported


@pytest.mark.parametrize("defect", [None, "repeated", "conflicting", "heading", "over_budget"])
def test_bounded_catalog_surfaces_distinct_technical_and_response_evidence(defect):
    from src.core.evidence_grounding import enforce_grounded_report_content
    from src.core.synthesis_prompt import synthesis_prompt
    from src.core.threat_profile_generator import _materialize_and_validate_evidence
    from tests.conftest import build_threat_profile_data

    first = "Unauthorized access was reported."
    last = "Unexpected account changes were observed."
    details = {
        "architecture": "Rivermill forwards account events to a central collector.",
        "capabilities": "Rivermill supports offline event analysis.",
        "logArtifacts": "Audit logs recorded account changes.",
        "detectionMethods": "Monitor unusual changes in account permissions.",
        "responseActions": "Revoke affected sessions.",
        "preventiveMeasures": "Require multifactor authentication.",
        "recoveryGuidance": "Restore the last verified backup.",
    }
    content = [first, *(f"Monitor routine service event {i}." for i in range(255)), last]
    # The old endpoint and midpoint sampling strategy skipped these odd positions.
    for position, value in zip(range(91, 105, 2), details.values(), strict=True):
        content[position] = value
    observed = last
    if defect:
        # Put both usable observations outside the bisection sample. The
        # first-ranked hint cannot be offered as a unique, complete choice.
        last = content[-1] = "Closing notes."
        observed = "Unexpected account changes were observed in zone 1."
        content[105] = observed
        content[107] = observed.replace("zone 1", "zone 2")
        unusable = "Unexpected service creation."
        if defect == "over_budget":
            # JSON escaping exceeds the budget even though this fits the excerpt limit.
            unusable = "Unexpected service creation was reported in " + "\U00010400" * 350 + "."
        elif defect == "repeated":
            content[87] = unusable
        elif defect == "heading":
            content[84] = "Monitor the following."
        else:
            content[87] = "No " + unusable
        content[85] = unusable
        assert ledger.preferred_passage_positions(content)["behavioralIndicators"] == 85
    source = _source(" ".join(content))
    source.update(
        url="https://research.vendor-security.com/report", title="Malware detection report"
    )
    choices = ledger.passage_catalog([source])["S1"]
    if defect:
        assert unusable not in choices.values()
        assert observed in choices.values()
    assert {first, last, *details.values()} <= set(choices.values())
    assert len(set(choices.values())) == len(choices) <= 24
    assert len(json.dumps([{"passages": choices}], indent=2)) <= 4096
    prompt = synthesis_prompt(
        "Rivermill", research_text="", source_catalog=_catalog([source]), withheld_source_count=0
    )
    ids = {text: pid for pid, text in choices.items()}
    assert f"behavioralIndicators: S1/{ids[observed]}" in prompt
    for field, text in details.items():
        assert f"{field}: S1/{ids[text]}" in prompt
    assert "independently supported" in prompt
    assert "avoid filler" in prompt

    technical = {
        "architecture": details["architecture"],
        "capabilities": [details["capabilities"], "Rivermill supports cloud hosting."],
    }
    profile = generated_embedded_profile(build_threat_profile_data(source["url"]))
    profile["coreMetadata"]["name"] = "Rivermill"
    profile["technicalDetails"].update(technical)
    direct = {"riskFactors": first, "behavioralIndicators": observed}
    direct.update({field: text for field, text in details.items() if field not in technical})
    for _, field, path in CLAIM_FIELDS:
        [values] = resolve_lists(profile, path)
        values.clear()
        if field in direct:
            values.append(
                {
                    "value": direct[field],
                    "sourceIds": ["S1"],
                    "evidenceRole": "direct_evidence",
                    "supportingEvidence": [{"sourceId": "S1", "passageId": ids[direct[field]]}],
                }
            )
    parsed = parse_threat_profile_response(_response(profile), sources=[source])
    assert _materialize_and_validate_evidence(parsed, [source]) == {(field, 0) for field in direct}
    enforce_grounded_report_content(parsed, [source])
    assert parsed["technicalDetails"]["architecture"] == details["architecture"]
    assert parsed["technicalDetails"]["capabilities"] == [details["capabilities"]]


@pytest.mark.parametrize(
    "passage, action",
    [
        ("Attackers disable audit logging.", None),
        ("A password reset triggered unusual login activity.", None),
        ("Attackers monitor incoming notifications.", None),
        ("Attackers enable remote access.", None),
        ("Operators observed a failed restore job.", None),
        ("Review of the audit logs revealed unusual activity.", None),
        ("Reset requests were recorded.", None),
        ("Patch deployment was delayed.", None),
        ("Restore jobs failed.", None),
        ("Monitor password reset events.", "detectionMethods"),
        ("Responders should revoke compromised sessions.", "responseActions"),
        ("Please isolate the affected host.", "responseActions"),
        ("Administrators should enforce stronger controls.", "preventiveMeasures"),
        ("Restore the last verified backup.", "recoveryGuidance"),
    ],
)
def test_action_hints_require_defensive_guidance(passage, action):
    fields = set(ledger.passage_field_cues(passage))
    actions = fields & set(ledger.CLAIM_CLASS_SELECTORS["mitigation_action"])
    assert actions == ({action} if action else set())


def test_password_reset_observation_is_not_suggested_as_a_response():
    from src.core.synthesis_prompt import synthesis_prompt

    observed = "A password reset triggered unusual login activity."
    source = _source(f"Attackers disable audit logging. {observed}")
    choices = ledger.passage_catalog([source])["S1"]
    [pid] = [key for key, text in choices.items() if text == observed]
    prompt = synthesis_prompt(
        "Example Threat",
        research_text="",
        source_catalog=_catalog([source]),
        withheld_source_count=0,
    )
    assert "responseActions: S1/" not in prompt
    assert f"behavioralIndicators: S1/{pid}" in prompt


@pytest.mark.parametrize(
    "passage",
    [
        "Review found unusual login activity.",
        "Review identified a compromised account.",
        "Reset requests increased.",
        "Reset tokens expired overnight.",
        "Restore operations resumed.",
        "Patch availability varies.",
        "Examine suspicious login activity.",
        "Investigate repeated login failures.",
        "Audit logs for unusual activity.",
        "Analyze files for unusual changes.",
        "Look for anomalous network traffic.",
        "Consider monitoring suspicious sign-ins.",
        "Examine the registry keys for unauthorized access.",
        "A guide to suspicious login activity.",
    ],
)
def test_ambiguous_labels_and_unrecognized_instructions_get_no_field_suggestion(passage):
    assert ledger.passage_field_cues(passage) == ()


@pytest.mark.parametrize(
    "passage, field",
    [
        ("Review affected account logs.", "detectionMethods"),
        ("Reset compromised passwords.", "responseActions"),
        ("Analysts observed unexpected service creation.", "behavioralIndicators"),
        ("Unusual login activity was detected.", "behavioralIndicators"),
        ("Audit logs recorded sign-ins.", "logArtifacts"),
    ],
)
def test_explicit_directives_and_observations_still_get_field_suggestions(passage, field):
    assert ledger.passage_field_cues(passage) == (field,)
