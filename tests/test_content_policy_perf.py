"""Tests for the artifact policy state machine, fast-path soundness, thread safety, and scan efficiency."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import UTC, datetime
import json
from pathlib import Path
from typing import Any

from markdown_it import MarkdownIt
import pytest

from src.core.evidence_admissibility import (
    ContentPolicyExclusion,
    assess_profile_evidence,
    reader_evidence_admissibility,
)
from src.core.markdown_generator import generate_markdown
from src.core.promotion_content import has_promotion_marker
from src.core.report_content_policy import (
    ARTIFACT_POLICY_VERSION,
    ArtifactPolicyState,
    ArtifactPolicyStatus,
    InvalidArtifactPolicyTransition,
    artifact_policy_allows_reader,
    artifact_policy_status,
    assert_report_content_allowed,
    effective_artifact_policy_status,
    load_checked_report,
    needs_artifact_policy_reconciliation,
    public_report_content,
    reader_safe_threat_data,
    reconcile_artifact_policy,
    transition_artifact_policy_status,
)
from tests.conftest import build_threat_profile_data
from tests.test_evidence_admissibility import OPERATIONAL_SOURCE
from tests.test_virtual_event_promotions import MARKERS

MARKDOWN_CASES = json.loads(
    (Path(__file__).parent / "fixtures/promotion-markdown.json").read_text()
)


def _synthetic_report(index: int = 0) -> dict[str, Any]:
    profile = build_threat_profile_data(f"https://intel.vendor-security.test/report-{index}")
    promotion = {
        **deepcopy(OPERATIONAL_SOURCE),
        "sourceId": "S2",
        "url": "https://events.vendor-security.test/briefing",
        "title": "[Virtual Event] Threat detection briefing",
    }
    assessment = assess_profile_evidence(profile, [deepcopy(OPERATIONAL_SOURCE), promotion])
    markdown = generate_markdown(profile)
    return {
        "id": f"report-{index}",
        "tool_name": f"Example Backdoor {index}",
        "category": "malware",
        "threat_type": "backdoor",
        "status": "completed",
        "created_at": datetime(2026, 8, 15, 12, 0, tzinfo=UTC),
        "content_preview": "Observed backdoor activity and detection guidance.",
        "markdown_content": markdown,
        "threat_data": profile,
        "evidence_admissibility": deepcopy(assessment),
        "web_sources": deepcopy(profile["webSearchSources"]["primarySources"]),
        "search_tags": ["backdoor", "https-c2", "windows"],
        "quality_assessment": {"overall_score": 90.0, "summary": "Verified report."},
        "disposition_history": [{"id": "d1", "disposition": "accepted", "note": "Clean"}],
    }


def test_artifact_policy_status_from_content():
    assert artifact_policy_status(None) is ArtifactPolicyStatus.UNKNOWN
    assert artifact_policy_status("Clean operational intel") is ArtifactPolicyStatus.ALLOWED
    assert artifact_policy_status("[Virtual Event] Join us") is ArtifactPolicyStatus.EXCLUDED


def test_artifact_policy_state_transitions_and_staleness_invariants():
    # Valid transitions within the same (s3_key, policy_version) epoch.
    assert (
        transition_artifact_policy_status(
            ArtifactPolicyStatus.UNKNOWN, ArtifactPolicyStatus.ALLOWED
        )
        is ArtifactPolicyStatus.ALLOWED
    )
    assert (
        transition_artifact_policy_status(
            ArtifactPolicyStatus.UNKNOWN, ArtifactPolicyStatus.EXCLUDED
        )
        is ArtifactPolicyStatus.EXCLUDED
    )
    assert (
        transition_artifact_policy_status(
            ArtifactPolicyStatus.UNKNOWN, ArtifactPolicyStatus.UNKNOWN
        )
        is ArtifactPolicyStatus.UNKNOWN
    )
    assert (
        transition_artifact_policy_status(
            ArtifactPolicyStatus.ALLOWED, ArtifactPolicyStatus.ALLOWED
        )
        is ArtifactPolicyStatus.ALLOWED
    )
    assert (
        transition_artifact_policy_status(
            ArtifactPolicyStatus.EXCLUDED, ArtifactPolicyStatus.EXCLUDED
        )
        is ArtifactPolicyStatus.EXCLUDED
    )

    # Disallowed regressions or silent flips within the same (s3_key, policy_version).
    for current, target in [
        (ArtifactPolicyStatus.ALLOWED, ArtifactPolicyStatus.UNKNOWN),
        (ArtifactPolicyStatus.EXCLUDED, ArtifactPolicyStatus.UNKNOWN),
        (ArtifactPolicyStatus.ALLOWED, ArtifactPolicyStatus.EXCLUDED),
        (ArtifactPolicyStatus.EXCLUDED, ArtifactPolicyStatus.ALLOWED),
    ]:
        with pytest.raises(InvalidArtifactPolicyTransition):
            transition_artifact_policy_status(current, target)


def test_artifact_policy_staleness_reset_and_reconciliation_rules():
    key = "reports/r1/v1.md"
    fresh_allowed = ArtifactPolicyState(
        s3_key=key, status=ArtifactPolicyStatus.ALLOWED, policy_version=ARTIFACT_POLICY_VERSION
    )
    fresh_unknown = ArtifactPolicyState(
        s3_key=key, status=ArtifactPolicyStatus.UNKNOWN, policy_version=ARTIFACT_POLICY_VERSION
    )
    old_version = ArtifactPolicyState(
        s3_key=key, status=ArtifactPolicyStatus.ALLOWED, policy_version=ARTIFACT_POLICY_VERSION - 1
    )
    old_key = ArtifactPolicyState(
        s3_key="reports/r1/v0.md",
        status=ArtifactPolicyStatus.ALLOWED,
        policy_version=ARTIFACT_POLICY_VERSION,
    )

    # Effective status fails closed to UNKNOWN on missing, version-stale, or key-stale rows.
    assert (
        effective_artifact_policy_status(None, expected_s3_key=key) is ArtifactPolicyStatus.UNKNOWN
    )
    assert (
        effective_artifact_policy_status(old_version, expected_s3_key=key)
        is ArtifactPolicyStatus.UNKNOWN
    )
    assert (
        effective_artifact_policy_status(old_key, expected_s3_key=key)
        is ArtifactPolicyStatus.UNKNOWN
    )
    assert (
        effective_artifact_policy_status(fresh_allowed, expected_s3_key=key)
        is ArtifactPolicyStatus.ALLOWED
    )

    # Reader eligibility: no key -> allowed; stale/unknown/excluded -> fail closed.
    assert artifact_policy_allows_reader(None, expected_s3_key=None) is True
    assert artifact_policy_allows_reader(None, expected_s3_key=key) is False
    assert artifact_policy_allows_reader(old_version, expected_s3_key=key) is False
    assert artifact_policy_allows_reader(old_key, expected_s3_key=key) is False
    assert artifact_policy_allows_reader(fresh_unknown, expected_s3_key=key) is False
    assert artifact_policy_allows_reader(fresh_allowed, expected_s3_key=key) is True

    # Reconciliation eligibility.
    assert needs_artifact_policy_reconciliation(None, expected_s3_key=key) is True
    assert needs_artifact_policy_reconciliation(fresh_unknown, expected_s3_key=key) is True
    assert needs_artifact_policy_reconciliation(old_version, expected_s3_key=key) is True
    assert needs_artifact_policy_reconciliation(old_key, expected_s3_key=key) is True
    assert needs_artifact_policy_reconciliation(fresh_allowed, expected_s3_key=key) is False

    # Unresolved UNKNOWN does NOT overwrite an existing UNKNOWN row at the same key/version.
    no_op = reconcile_artifact_policy(
        fresh_unknown,
        expected_s3_key=key,
        evaluated_status=ArtifactPolicyStatus.UNKNOWN,
    )
    assert no_op.should_persist is False
    assert no_op.reset_from_stale is False
    assert no_op.next_state == fresh_unknown

    # Resolved ALLOWED / EXCLUDED transitions cleanly from UNKNOWN.
    resolved = reconcile_artifact_policy(
        fresh_unknown,
        expected_s3_key=key,
        evaluated_status=ArtifactPolicyStatus.ALLOWED,
    )
    assert resolved.should_persist is True
    assert resolved.reset_from_stale is False
    assert resolved.next_state == fresh_allowed

    excluded = reconcile_artifact_policy(
        fresh_unknown,
        expected_s3_key=key,
        evaluated_status=ArtifactPolicyStatus.EXCLUDED,
    )
    assert excluded.should_persist is True
    assert excluded.next_state.status is ArtifactPolicyStatus.EXCLUDED

    # Version or key staleness resets the baseline so ALLOWED -> EXCLUDED or UNKNOWN is valid.
    re_eval_version = reconcile_artifact_policy(
        old_version,
        expected_s3_key=key,
        evaluated_status=ArtifactPolicyStatus.EXCLUDED,
    )
    assert re_eval_version.should_persist is True
    assert re_eval_version.reset_from_stale is True
    assert re_eval_version.next_state == ArtifactPolicyState(
        s3_key=key, status=ArtifactPolicyStatus.EXCLUDED, policy_version=ARTIFACT_POLICY_VERSION
    )

    re_eval_key = reconcile_artifact_policy(
        old_key,
        expected_s3_key=key,
        evaluated_status=ArtifactPolicyStatus.UNKNOWN,
    )
    assert re_eval_key.should_persist is True
    assert re_eval_key.reset_from_stale is True
    assert re_eval_key.next_state == fresh_unknown

    # Already-fresh ALLOWED is a no-op when re-evaluated as ALLOWED, and rejects regression.
    idem = reconcile_artifact_policy(
        fresh_allowed,
        expected_s3_key=key,
        evaluated_status=ArtifactPolicyStatus.ALLOWED,
    )
    assert idem.should_persist is False
    with pytest.raises(InvalidArtifactPolicyTransition):
        reconcile_artifact_policy(
            fresh_allowed,
            expected_s3_key=key,
            evaluated_status=ArtifactPolicyStatus.UNKNOWN,
        )


@pytest.mark.parametrize(
    "variant",
    [
        "[vırtual event]",
        "[vİrtual event]",
        "&#x5b;&#x76;irtual&nbsp;Event&#x5d;",
        '<img alt="[Virtual Event]">',
        '<a title="&#91;Virtual Event&#93;">click</a>',
        "[x][ref]\n\n[ref]: https://security.example.test '[Virtual Event]'",
        "[v![alt](https://security.example.test/x.png)irtual event]",
        "[v` i `rtual event]",
        "[v`\ni\n`rtual event]",
        "[[v](https://security.example.test)irtual event]",
        "[[vir](https://security.example.test/a_(b))tual event]",
        "[[v](https://security.example.test)` i `rtual event]",
        "[[v]irtual event]\n\n[v]: https://security.example.test",
    ],
)
def test_fast_path_preserves_recall_on_unicode_html_attribute_and_reference_variants(variant):
    assert has_promotion_marker(variant, representation="authored") is True


def test_fast_path_skips_markdown_parser_on_ordinary_strings(monkeypatch):
    renders = 0
    original_render = MarkdownIt.render

    def counting_render(self, src, env=None):
        nonlocal renders
        renders += 1
        return original_render(self, src, env)

    monkeypatch.setattr(MarkdownIt, "render", counting_render)

    ordinary_strings = [
        "",
        "short",
        "TI_EXAMPLE_THREAT_20260811",
        "2026-08-15T12:00:00+00:00",
        "https://intel.vendor-security.test/report?a=1&b=2",
        "Detection & Mitigation overview for enterprise teams.",
        "Observed malware intrusion with [T1543] persistence.",
        "A virtual event discussed threat detection without brackets.",
        "a" * 64,
    ]
    for text in ordinary_strings:
        assert has_promotion_marker(text, representation="authored") is False

    assert renders == 0


@pytest.mark.parametrize(
    "prose",
    [
        "It stops in a virtual machine.",
        "T1497 Virtualization/Sandbox Evasion",
        "It calls `VirtualAllocEx()` to reserve memory.",
        "It calls VirtualAlloc(), then VirtualProtect.",
        "The **virtual** (guest) host",
        "A virtual\nmachine",
        "It runs in a Python virtual environment.",
        "| T1497 | Virtual machine checks |",
        "R&D uses a virtual machine.",
        "It writes C:\\Users\\<user>\\update.dll from a virtual machine.",
        "Versions < 7.2.5 are affected.",
        "The builder leaked in 2022 [1][2].",
        "![flow](https://a.test/flow.png) shows the chain.",
        "The page held &lt;script&gt; and R&amp;D.",
        "R\\&D and AT\\&T both run a virtual machine.",
        "A virtual machine is in [cisa.gov](https://intel.vendor-security.test/aa26-1) too.",
        "A virtual machine: [**dev**](https://a.test/x) and ![lev](https://a.test/x.png)",
        "Fixed in [v1.2](https://intel.vendor-security.test/v1.2)",
        "A virtual machine event: [&](x)#118;irtual event]",
        "[S3](https://intel.vendor-security.test/c) is virtually identical",
    ],
)
def test_ordinary_words_do_not_render_markdown(monkeypatch, prose):
    def fail_on_render(self, src, env=None):
        raise AssertionError("ordinary prose must not be rendered")

    monkeypatch.setattr(MarkdownIt, "render", fail_on_render)
    text = (
        f"Seen in [S1](https://a.test/x).\n\n{prose}\n\nEvery event is in [S2](https://b.test/y)."
    )
    assert has_promotion_marker(text, representation="authored") is False


@pytest.mark.parametrize(
    "marker",
    [
        # Letters hidden between the two words.
        pytest.param("[[virtual](https://a.test) event]", id="link-target"),
        pytest.param("[[virtual](https://a.test 'x') event]", id="link-title-between-words"),
        pytest.param("[virtual\n\n[ref]: https://a.test 'title'\n\nevent]", id="definition"),
        pytest.param("[virtual\n```python\nevent]\n```", id="backtick-fence-info"),
        pytest.param("[virtual\n~~~python\nevent]\n~~~", id="tilde-fence-info"),
        pytest.param("a | b\n--|--\nx | [virtual | dropped\nevent] | y", id="dropped-cell"),
        pytest.param("[virtual\n\n" + ">" * 20 + "dropped\n\nevent]", id="nesting-limit"),
        # Letters hidden inside a word.
        pytest.param("[[v](https://a.test/x)irtual event]", id="plain-target"),
        pytest.param("[[v](https://a.test/x&#41;x)irtual event]", id="target-with-reference"),
        pytest.param("[[v](https://a.test/x\\)x)irtual event]", id="target-with-escape"),
        pytest.param("[[v](https://a.test/(x)x)irtual event]", id="target-with-parentheses"),
        pytest.param("[[v](</x)x>)irtual event]", id="target-in-angle-brackets"),
        pytest.param("[[v](https://a.test/x ')x')irtual event]", id="target-with-title"),
        pytest.param("[[v](&#41;x)irtual event]", id="target-starting-with-reference"),
        # A "](" that opens no link, or that sits inside something hidden.
        pytest.param("\\[invite]([virtual&#32;event])", id="shown-target-holds-marker"),
        pytest.param("x]([[vir][a)b]tual event]\n\n[a)b]: /u", id="target-ends-in-label"),
        pytest.param("|q|\n|-|\n|x]([virtual|a)|\n|event]|", id="target-ends-in-dropped-cell"),
        pytest.param('![[<b title="](">vir`)`tual event]](/u)', id="target-ends-hidden-tag"),
        pytest.param("[vir[tual ev](https://a.test)ent]", id="link-splits-event"),
        pytest.param("[[**vir**](https://a.test 'title')tual event]", id="link-splits-virtual"),
        pytest.param("- [vir\n  ```python\n  tual event]\n  ```", id="tight-backtick-fence"),
        pytest.param("- [vir\n  ~~~python\n  tual event]\n  ~~~", id="tight-tilde-fence"),
        # Whitespace and container prefixes that a code span or tight list drops.
        pytest.param("[v`\r\ni\r\n`rtual event]", id="code-span-crlf"),
        pytest.param("> [v`\n> i\n> `rtual event]", id="code-span-in-quote"),
        pytest.param("- [v`\n  i\n  `rtual event]", id="code-span-in-list"),
        pytest.param("- [vir\n  ```\n  tual event]\n  ```", id="tight-fence-without-info"),
        pytest.param("[v&imath;rtual&#32;&#101;vent]", id="entities"),
        # Tags, comments, ignored elements, images and full reference links.
        pytest.param("[virtual<b class='x'> event</b>]", id="tag-between-words"),
        pytest.param("[vir<b class='x'>tual</b> event]", id="tag-in-word"),
        pytest.param("- [vir\n  <!-- hidden -->tual event]", id="tight-list-comment"),
        pytest.param("[virtual<script>hidden()</script> event]", id="ignored-element"),
        pytest.param("[virtual![hidden](https://a.test) event]", id="image-between-words"),
        pytest.param("[vir![hidden](https://a.test)tual event]", id="image-in-word"),
        pytest.param("[&#118;ir![hidden](https://a.test)tual event]", id="image-after-entity"),
        pytest.param("[[vir][ref]tual event]\n\n[ref]: https://a.test", id="reference-label"),
        # An image description drops code, escapes and character references.
        pytest.param("![[vir`hidden`tual event]](https://a.test)", id="image-code"),
        pytest.param("![[vir\\xtual event]](https://a.test)", id="image-escape"),
        pytest.param("![[vir&#120;tual event]](https://a.test)", id="image-entity"),
        pytest.param("![[vir&#x78;tual event]](https://a.test)", id="image-hex-entity"),
        pytest.param("![[v\u0131r`hidden`tual event]](https://a.test)", id="image-dotless-i"),
        pytest.param("![[vir[tual](https://b.test) event]](https://a.test)", id="image-link"),
        pytest.param("![[vir<b>tual</b> event]](https://a.test)", id="image-tag"),
        pytest.param("![[vir  \ntual event]](https://a.test)", id="image-hard-break"),
        # The same description also shows a marker written with those constructs.
        pytest.param("![[virtual  \nevent]](https://a.test)", id="image-break-between-words"),
        pytest.param("![\\[virtual event\\]](https://a.test)", id="image-escaped-brackets"),
        pytest.param("![&#91;virtual event&#93;](https://a.test)", id="image-entity-brackets"),
        pytest.param("![`[virtual event]`](https://a.test)", id="image-code-marker"),
        pytest.param("![x ![\\[virtual event\\]](/a)](/b)", id="nested-image-brackets"),
        # Metadata and mixed inline markup.
        pytest.param("[x](https://a.test '[virtual event]')", id="link-title"),
        pytest.param("[~~vir~~*tu*__al__ `ev`ent]", id="inline-delimiters"),
    ],
)
def test_markers_split_by_hidden_text_are_still_found(marker):
    assert has_promotion_marker(marker, representation="authored") is True
    assert (
        has_promotion_marker(f"A virtual machine.\n\n{marker}", representation="authored") is True
    )


@pytest.mark.parametrize(
    "marker",
    [
        pytest.param("<https://a.test/%5B%76irtual%20event%5D>", id="percent-escapes"),
        pytest.param("<http://[xn--[vrtualevent]-9ma38s]>", id="international-host"),
        pytest.param("<mailto:a@[xn--[vrtualevent]-9ma38s]>", id="international-mail-host"),
        pytest.param("<xx:[virtual%0Aevent]\x00>", id="null-character"),
        pytest.param("<%5Bvirtual%0Aevent%5D@a.test>", id="mail-address"),
        pytest.param("[\\&&#35;118;irtual event]", id="escaped-ampersand-hash"),
        pytest.param("[\\&&num;118;irtual event]", id="escaped-ampersand-named-hash"),
        pytest.param("[\\&\\#118;irtual event]", id="escaped-ampersand-escaped-hash"),
        pytest.param("[\\&#11&#56;;irtual event]", id="escaped-ampersand-digits"),
    ],
)
def test_markers_decoded_while_rendering_are_still_found(marker):
    text = f"[S1] A virtual machine records every event [S2]. {marker}"
    assert has_promotion_marker(text, representation="authored") is True


@pytest.mark.parametrize(
    "character", [*" \t\n\r\"'`~|&;\\([]<>!*{}$@,^", "\x00", "\u00a0", "\u0131"]
)
def test_only_plain_link_targets_skip_the_render(monkeypatch, character):
    import src.core.promotion_content as pc

    # Any of these, alone or with another, can end the target, the tag or a hidden part.
    renders = []
    monkeypatch.setattr(pc, "_rendered_has_marker", lambda html: bool(renders.append(html)))
    text = "[S1] A virtual machine: [dev](https://a.test/x%sx) records every event [S2]"
    assert has_promotion_marker(text % "-", representation="authored") is False
    assert renders == []
    has_promotion_marker(text % character, representation="authored")
    assert renders


def test_unparseable_html_section_still_reaches_the_full_check(monkeypatch):
    import src.core.promotion_content as pc

    # The HTML parser may raise on this section; the fast path must not hide that.
    def refuse(rendered_html):
        raise AssertionError("unparseable section")

    monkeypatch.setattr(pc, "_rendered_has_marker", refuse)
    text = "<p>\n<![unknown\n</p>\n\n[S1] A virtual machine records every event [S2]"
    with pytest.raises(AssertionError, match="unparseable section"):
        has_promotion_marker(text, representation="authored")


def test_public_report_content_and_load_checked_report_avoid_redundant_scans_and_preserve_immutability(
    monkeypatch,
):
    report = _synthetic_report(1)
    original = deepcopy(report)

    # Track deepcopy calls inside report_content_policy and MarkdownIt.render calls.
    renders = 0
    original_render = MarkdownIt.render

    def counting_render(self, src, env=None):
        nonlocal renders
        renders += 1
        return original_render(self, src, env)

    monkeypatch.setattr(MarkdownIt, "render", counting_render)

    public = public_report_content(report)
    assert report == original
    # Mutating returned public projection must NEVER mutate the caller's report.
    public["tool_name"] = "MUTATED"
    public["threat_data"]["toolOverview"]["description"] = "MUTATED"
    public["evidence_admissibility"]["blockingFindings"].append("MUTATED")
    assert report == original
    # Ordinary clean report should invoke at most a couple MarkdownIt renders (e.g. long markdown body),
    # never hundreds/thousands across short JSON fields.
    assert renders <= 4

    # assert_report_content_allowed must not mutate and must stay fast.
    renders = 0
    assert_report_content_allowed(report)
    assert report == original
    assert renders <= 4

    # load_checked_report should scan pre-loaded fields once and only scan newly attached markdown_content.
    s3_report = deepcopy(report)
    markdown_body = s3_report.pop("markdown_content")
    s3_report["markdown_content"] = None
    s3_report["_markdown_s3_key"] = "reports/report-1.md"
    s3_original = deepcopy(s3_report)

    scan_calls: list[str] = []
    import src.core.evidence_admissibility as ea

    orig_hpm = ea.has_promotion_marker

    def recording_hpm(value: str, *, representation: Any = "authored") -> bool:
        scan_calls.append(value)
        return orig_hpm(value, representation=representation)

    monkeypatch.setattr(ea, "has_promotion_marker", recording_hpm)

    loaded = load_checked_report(s3_report, lambda _key: markdown_body)
    assert s3_report == s3_original
    assert loaded["markdown_content"] == markdown_body
    # tool_name must be scanned ONCE (not twice across pre-load and post-load checks).
    assert scan_calls.count(s3_report["tool_name"]) == 1
    assert scan_calls.count(markdown_body) == 1


def test_load_checked_report_rejects_prohibited_attached_markdown_without_mutating_input():
    report = _synthetic_report(2)
    report["markdown_content"] = None
    report["_markdown_s3_key"] = "reports/report-2.md"
    original = deepcopy(report)

    with pytest.raises(ContentPolicyExclusion):
        load_checked_report(report, lambda _key: "[**Virtual** Event] Join our webinar")
    assert report == original


def test_concurrent_multithreaded_content_policy_and_promotion_checks():
    reports = [_synthetic_report(i) for i in range(6)]
    blocked_report = _synthetic_report(99)
    blocked_report["markdown_content"] = "[**Virtual** Event] Register now"

    def worker(iteration: int) -> bool:
        # Mix clean reports, blocked reports, and all markdown/HTML marker edge cases concurrently.
        report = reports[iteration % len(reports)]
        projected = public_report_content(report)
        assert projected["id"] == report["id"]

        for case in MARKDOWN_CASES:
            assert (
                has_promotion_marker(case["markdown"], representation="authored") is case["blocked"]
            )
        for marker in MARKERS:
            assert has_promotion_marker(marker, representation="authored") is True

        with pytest.raises(ContentPolicyExclusion):
            public_report_content(blocked_report)

        # Ensure reader_safe_threat_data & reader_evidence_admissibility remain pure under concurrency.
        safe = reader_safe_threat_data(report)
        assert safe is not None
        audit = reader_evidence_admissibility(report["evidence_admissibility"])
        assert [src["sourceId"] for src in audit["sourceObservations"]] == ["S1"]
        return True

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(worker, range(32)))

    assert all(results)


def test_project_report_collection_skips_deep_clone_on_summary_rows(monkeypatch):
    import src.api.main as api_main
    import src.core.report_content_policy as policy

    clone_calls = 0

    def fail_on_clone(*args, **kwargs):
        nonlocal clone_calls
        clone_calls += 1
        raise AssertionError("list projection must not deep-clone report payloads")

    monkeypatch.setattr(policy, "_clone_and_check", fail_on_clone)

    reports = [_synthetic_report(i) for i in range(24)]
    blocked = _synthetic_report(99)
    blocked["threat_data"]["toolOverview"]["description"] = "[**Virtual** Event] Join our webinar"
    reports.append(blocked)
    originals = deepcopy(reports)

    projected, excluded_count = api_main._project_report_collection(reports)

    assert clone_calls == 0
    assert len(projected) == 24
    assert excluded_count == 1
    assert reports == originals


def test_seeded_differential_promotion_prefilter_matches_unprefiltered_oracle():
    import html
    import random
    import src.core.promotion_content as pc

    markdown_parser, authored_parser = pc._thread_parsers()

    def unprefiltered_oracle(value: str, representation: str) -> bool:
        if representation == "rss":
            decoded = html.unescape(value) if "&" in value else value
            return pc._rendered_has_marker(decoded)
        if representation == "html":
            return pc._rendered_has_marker(value)
        if representation == "markdown":
            return pc._rendered_has_marker(markdown_parser.render(value))
        if pc._rendered_has_marker(markdown_parser.render(value)):
            return True
        return pc._rendered_has_marker(authored_parser.render(value))

    def shrink(sample: str, representation: pc.Representation) -> str:
        current = sample
        improved = True
        while improved and len(current) > 1:
            improved = False
            for idx in range(len(current)):
                candidate = current[:idx] + current[idx + 1 :]
                if has_promotion_marker(
                    candidate, representation=representation
                ) != unprefiltered_oracle(candidate, representation):
                    current = candidate
                    improved = True
                    break
        return current

    tokens = [
        "[",
        "]",
        "v",
        "V",
        "i",
        "I",
        "\u0130",
        "\u0131",
        "r",
        "t",
        "u",
        "a",
        "l",
        " ",
        "\n",
        "event",
        "Event",
        "virtual",
        "Virtual",
        "*",
        "**",
        "_",
        "~",
        "`",
        "\\",
        "](https://example.test/x)",
        "][ref]\n\n[ref]: https://example.test",
        "![alt](https://example.test/i.png)",
        "&#91;",
        "&#93;",
        "&nbsp;",
        "<img alt=",
        "<span>",
        "</span>",
        '"',
    ]
    rng = random.Random(20261227)
    representations: tuple[pc.Representation, ...] = ("markdown", "authored", "html", "rss")

    for case_index in range(2_000):
        piece_count = rng.randint(2, 12)
        sample = "".join(rng.choices(tokens, k=piece_count))
        rep = representations[case_index % len(representations)]
        fast = has_promotion_marker(sample, representation=rep)
        oracle = unprefiltered_oracle(sample, rep)
        if fast != oracle:
            minimal = shrink(sample, rep)
            raise AssertionError(
                f"Prefilter mismatch on {rep!r}: fast={fast} oracle={oracle} minimal={minimal!r}"
            )


def test_seeded_split_markers_match_the_full_render():
    import random
    import src.core.promotion_content as pc

    markdown_parser, authored_parser = pc._thread_parsers()
    joints = (
        "* ** _ ~~ ` `` \\ [ ] | > x 1 & \\& &nbsp; &#101; &amp; ](u) ](/u][ ](u\t't') <b> ![a](u)"
    ).split(" ") + [
        "\n",
        "\r\n",
        "\n\n",
        "\n> ",
        "\n- ",
        "\n  ",
        "\n    ",
        "\n```py\n",
        "\n  ~~~ py\n  ",
        "\n\n[z]: /u 't'\n\n",
        " | z |\n| ",
        "\n\n" + ">" * 20 + "z\n\n",
        " machine ",
        "<i title='z'>",
        "<!-- z -->",
        "![z](u)",
        "][z]",
        "![",
        "`z`",
        "\\z",
        "&#120;",
    ]
    openings = [
        "",
        "> ",
        "- ",
        "- - ",
        "# ",
        "a | b\n--|--\n",
        "[z]: /u\n\n",
        "`",
        "A virtual ",
        "![",
        "<user> ",
    ]
    rng = random.Random(20261229)
    found = 0

    for _ in range(2_000):
        pieces = ["[", *"virtual", " ", *"event", "]"]
        for _ in range(rng.randint(0, 3)):
            pieces.insert(rng.randint(0, len(pieces)), rng.choice(joints))
        sample = (
            rng.choice(openings) + "".join(pieces) + rng.choice(["", "`", "](u)", "\n\n[z]: /u"])
        )
        oracle = pc._rendered_has_marker(markdown_parser.render(sample)) or pc._rendered_has_marker(
            authored_parser.render(sample)
        )
        found += oracle
        assert has_promotion_marker(sample, representation="authored") is oracle, repr(sample)

    assert found > 500
