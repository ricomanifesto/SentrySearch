"""Tests for deterministic detection-logic FP trap synthesis and offline CLI evaluator."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

import pytest

from src.core.detection_traps import (
    CorpusSample,
    DetectionPredicate,
    DetectionRule,
    ObservableProvenance,
    evaluate_rule_suite,
    generate_fp_traps,
    get_benign_parent_baseline,
    render_evaluation_markdown,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
CLI_SCRIPT = REPO_ROOT / "scripts" / "evaluate_rules.py"


def _naive_rce_rule() -> DetectionRule:
    return DetectionRule(
        rule_id="naive-rce-substring",
        title="Naive case-insensitive RCE: substring",
        predicate=DetectionPredicate(
            op="contains",
            field="command_line",
            value="RCE:",
            case_sensitive=False,
        ),
        required_parent_images=(),
        provenance=ObservableProvenance.QUOTED_VERBATIM,
    )


def _hardened_rce_rule() -> DetectionRule:
    return DetectionRule(
        rule_id="hardened-w3wp-rce-prefix",
        title="Hardened w3wp.exe exact RCE: prefix",
        predicate=DetectionPredicate(
            op="regex",
            field="command_line",
            value=r"(?:^|\s)RCE:",
            case_sensitive=True,
        ),
        required_parent_images=("w3wp.exe",),
        provenance=ObservableProvenance.QUOTED_VERBATIM,
    )


def _malicious_w3wp_sample(
    sample_id: str = "mal-w3wp-rce",
    provenance: ObservableProvenance = ObservableProvenance.QUOTED_VERBATIM,
) -> CorpusSample:
    return CorpusSample(
        sample_id=sample_id,
        label="Malicious w3wp.exe spawning cmd.exe with RCE: payload marker",
        expected_malicious=True,
        event={
            "parent_image": r"C:\Windows\System32\inetsrv\w3wp.exe",
            "image": r"C:\Windows\System32\cmd.exe",
            "command_line": "cmd.exe /c echo RCE:pwned && whoami",
        },
        provenance=provenance,
    )


def test_naive_rce_rule_fails_force_resource_source_and_parent_traps_while_hardened_passes():
    naive = _naive_rce_rule()
    hardened = _hardened_rce_rule()
    malicious = _malicious_w3wp_sample()

    traps = generate_fp_traps(naive, parent_context="iis_w3wp")
    trap_commands = [sample.event["command_line"] for sample in traps]
    assert any("-Force:True" in cmd for cmd in trap_commands)
    assert any("/p:Resource:AppManifest" in cmd for cmd in trap_commands)
    assert any("/p:Source:Production" in cmd for cmd in trap_commands)

    naive_report = evaluate_rule_suite(
        [naive],
        corpus=[malicious],
        parent_context="iis_w3wp",
        include_generated_traps=True,
    )
    naive_res = naive_report.results[0]
    assert naive_res.true_positives == 1
    assert naive_res.false_negatives == 0
    assert naive_res.false_positives >= 4
    assert naive_res.trap_survival_rate < 1.0
    hit_reasons = {hit.trap_reason for hit in naive_res.false_positive_hits}
    assert "substring_collision:rce_vs_force" in hit_reasons
    assert "substring_collision:rce_vs_resource" in hit_reasons
    assert "substring_collision:rce_vs_source" in hit_reasons
    assert "benign_parent_baseline:non_iis_parent_powershell" in hit_reasons
    assert any("word-boundary" in rec for rec in naive_res.hardening_recommendations)
    assert any("required_parent_images" in rec for rec in naive_res.hardening_recommendations)

    # Evaluate hardened rule against malicious sample + exact same -Force:/Resource:/Source: traps + baselines.
    hardened_report = evaluate_rule_suite(
        [hardened],
        corpus=[malicious, *traps],
        parent_context="iis_w3wp",
        include_generated_traps=True,
    )
    hardened_res = hardened_report.results[0]
    assert hardened_res.true_positives == 1
    assert hardened_res.false_negatives == 0
    assert hardened_res.false_positives == 0
    assert hardened_res.precision == 1.0
    assert hardened_res.recall == 1.0
    assert hardened_res.trap_survival_rate == 1.0


@pytest.mark.parametrize(
    ("token", "expected_collision_fragment", "expected_reason_prefix"),
    [
        ("-enc", "-encoder libx264", "substring_collision:enc_vs_encoder"),
        ("iwr", "firmware-iwr-controller", "substring_collision:iwr_vs_firmware"),
        ("cmd", "sqlcmd.exe", "substring_collision:cmd_vs_sqlcmd"),
        ("whoami", "--whoami-context", "substring_collision:whoami_vs_flag"),
    ],
)
def test_known_security_substring_traps_catch_naive_rules(
    token: str,
    expected_collision_fragment: str,
    expected_reason_prefix: str,
):
    rule = DetectionRule(
        rule_id=f"naive-{token.strip('-')}",
        title=f"Naive {token} rule",
        predicate=DetectionPredicate(
            op="contains",
            field="command_line",
            value=token,
            case_sensitive=False,
        ),
        required_parent_images=("w3wp.exe",),
    )

    traps = generate_fp_traps(rule, parent_context="iis_w3wp")
    assert any(expected_collision_fragment in t.event["command_line"] for t in traps)

    report = evaluate_rule_suite([rule], parent_context="iis_w3wp", include_generated_traps=True)
    result = report.results[0]
    assert result.false_positives >= 1
    assert any(hit.trap_reason == expected_reason_prefix for hit in result.false_positive_hits)


def test_morphological_traps_catch_arbitrary_short_tokens():
    rule = DetectionRule(
        rule_id="naive-short-token",
        title="Naive arbitrary token rule",
        predicate=DetectionPredicate(
            op="contains",
            field="command_line",
            value="eval",
            case_sensitive=False,
        ),
        required_parent_images=("w3wp.exe",),
    )

    traps = generate_fp_traps(rule, parent_context="iis_w3wp")
    assert len(traps) >= 3
    report = evaluate_rule_suite([rule], parent_context="iis_w3wp", include_generated_traps=True)
    result = report.results[0]
    assert result.false_positives >= 3
    assert any(
        (hit.trap_reason or "").startswith("morphological_affix:")
        for hit in result.false_positive_hits
    )
    assert any(
        (hit.trap_reason or "").startswith("morphological_case_collision:")
        for hit in result.false_positive_hits
    )


def test_provenance_breakdown_and_warnings_flag_inferred_only_detection():
    inferred_rule = DetectionRule(
        rule_id="inferred-rule-1",
        title="Rule built from inferred observable",
        predicate=DetectionPredicate(
            op="regex",
            field="command_line",
            value=r"(?:^|\s)RCE:",
            case_sensitive=True,
        ),
        required_parent_images=("w3wp.exe",),
        provenance=ObservableProvenance.INFERRED,
    )
    corpus = [
        _malicious_w3wp_sample(
            sample_id="mal-inferred-1",
            provenance=ObservableProvenance.INFERRED,
        ),
        _malicious_w3wp_sample(
            sample_id="mal-described-1",
            provenance=ObservableProvenance.DESCRIBED_NOT_QUOTED,
        ),
    ]

    report = evaluate_rule_suite(
        [inferred_rule],
        corpus=corpus,
        parent_context="iis_w3wp",
        include_generated_traps=True,
    )
    res = report.results[0]
    assert res.true_positives == 2
    assert res.tp_by_provenance == {"inferred": 1, "described_not_quoted": 1}
    assert len(res.provenance_warnings) == 2
    assert any("inferred" in warning for warning in res.provenance_warnings)
    assert any("zero quoted_verbatim" in warning for warning in res.provenance_warnings)
    assert any("quoted_verbatim" in rec for rec in res.hardening_recommendations)

    markdown = render_evaluation_markdown(report)
    assert "# Offline Detection Rule Evaluation" in markdown
    assert "`inferred-rule-1`" in markdown
    assert "Provenance warnings" in markdown


def test_benign_parent_baselines_and_predicate_validation():
    for context in ("iis_w3wp", "windows_service", "linux_server"):
        baseline = get_benign_parent_baseline(context)
        assert len(baseline) >= 4
        assert all(sample.expected_malicious is False for sample in baseline)

    with pytest.raises(ValueError, match="Invalid regex"):
        DetectionPredicate(op="regex", field="command_line", value="[unclosed")

    with pytest.raises(ValueError, match="Unsupported predicate operator"):
        DetectionPredicate(op="unknown_op", field="command_line", value="abc")

    # Combinators all_of / any_of / not_of
    combo = DetectionPredicate(
        op="all_of",
        children=(
            DetectionPredicate(op="contains", field="command_line", value="powershell"),
            DetectionPredicate(
                op="not_of",
                children=(
                    DetectionPredicate(op="contains", field="command_line", value="inventory.ps1"),
                ),
            ),
        ),
    )
    assert combo.matches({"command_line": "powershell.exe -c whoami"}) is True
    assert combo.matches({"command_line": "powershell.exe -File inventory.ps1"}) is False


def test_offline_cli_json_markdown_fail_on_fp_and_malformed_schema(tmp_path: Path):
    corpus_path = tmp_path / "corpus.json"
    corpus_path.write_text(
        json.dumps({"samples": [_malicious_w3wp_sample().to_dict()]}),
        encoding="utf-8",
    )

    naive_path = tmp_path / "naive_rules.json"
    naive_path.write_text(
        json.dumps({"rules": [_naive_rce_rule().to_dict()]}),
        encoding="utf-8",
    )

    hardened_path = tmp_path / "hardened_rules.json"
    hardened_path.write_text(
        json.dumps([_hardened_rce_rule().to_dict()]),
        encoding="utf-8",
    )

    malformed_path = tmp_path / "malformed.json"
    malformed_path.write_text("{not-valid-json", encoding="utf-8")

    # 1. Naive rule with --format json and --fail-on-fp returns exit code 1.
    naive_proc = subprocess.run(
        [
            sys.executable,
            str(CLI_SCRIPT),
            "--rules",
            str(naive_path),
            "--corpus",
            str(corpus_path),
            "--format",
            "json",
            "--fail-on-fp",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert naive_proc.returncode == 1
    naive_json = json.loads(naive_proc.stdout)
    assert naive_json["total_false_positives"] >= 4
    assert naive_json["results"][0]["rule_id"] == "naive-rce-substring"

    # 2. Hardened rule with --format markdown and --fail-on-fp returns exit code 0.
    hardened_proc = subprocess.run(
        [
            sys.executable,
            str(CLI_SCRIPT),
            "--rules",
            str(hardened_path),
            "--corpus",
            str(corpus_path),
            "--parent-context",
            "iis_w3wp",
            "--format",
            "markdown",
            "--fail-on-fp",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert hardened_proc.returncode == 0
    assert "# Offline Detection Rule Evaluation" in hardened_proc.stdout
    assert "`hardened-w3wp-rce-prefix`" in hardened_proc.stdout
    assert "100.00%" in hardened_proc.stdout

    # 3. Malformed JSON returns exit code 2 with concise stderr error.
    bad_proc = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--rules", str(malformed_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_proc.returncode == 2
    assert "Error:" in bad_proc.stderr


@pytest.mark.parametrize(
    ("leaf", "message"),
    [
        ({"op": "contains", "field": "command_line"}, "requires a string 'value'"),
        ({"op": "contains", "field": "command_line", "val": "RCE:"}, "requires a string 'value'"),
        ({"op": "equals", "field": "command_line", "value": None}, "requires a string 'value'"),
        ({"op": "startswith", "field": "command_line", "value": 7}, "requires a string 'value'"),
        ({"op": "regex", "field": "command_line", "value": ["RCE:"]}, "requires a string 'value'"),
        ({"op": "contains", "field": None, "value": "RCE:"}, "requires a string 'field'"),
        ({"op": "contains", "field": ["image"], "value": "RCE:"}, "requires a string 'field'"),
        ({"op": "contains", "field": "command_line", "value": ""}, "requires a non-empty value"),
        ({"op": "startswith", "field": "command_line", "value": ""}, "requires a non-empty value"),
        ({"op": "endswith", "field": "command_line", "value": ""}, "requires a non-empty value"),
        ({"op": "regex", "field": "command_line", "value": ""}, "requires a non-empty value"),
    ],
)
def test_a_leaf_that_would_match_every_event_is_rejected(leaf, message):
    for predicate in (leaf, {"op": "all_of", "children": [leaf]}):
        with pytest.raises(ValueError, match=message):
            DetectionPredicate.from_dict(predicate)


def test_equals_can_still_test_for_an_empty_field():
    predicate = DetectionPredicate.from_dict({"op": "equals", "field": "command_line", "value": ""})

    assert predicate.matches({"image": "a.exe"}) is True
    assert predicate.matches({"command_line": "a.exe"}) is False


@pytest.mark.parametrize("parents", [[""], ["w3wp.exe", "  "], [None], [7]])
def test_a_blank_required_parent_never_leaves_a_rule_unscoped(parents):
    rule = {**_hardened_rce_rule().to_dict(), "required_parent_images": parents}

    with pytest.raises(ValueError, match="required_parent_images"):
        DetectionRule.from_dict(rule)


def test_offline_cli_reports_a_leaf_without_a_value(tmp_path: Path):
    rule = _naive_rce_rule().to_dict()
    del rule["predicate"]["value"]
    rules_path = tmp_path / "rules.json"
    rules_path.write_text(json.dumps({"rules": [rule]}), encoding="utf-8")

    result = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--rules", str(rules_path)],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 2
    assert result.stdout == ""
    assert result.stderr == (
        "Error: Leaf operator 'contains' on 'command_line' requires a string 'value'\n"
    )


def _regex_hits(pattern: str, *, case_sensitive: bool = False) -> set[str]:
    rule = DetectionRule(
        rule_id="regex-rule",
        title="Regex rule",
        predicate=DetectionPredicate(
            op="regex", field="command_line", value=pattern, case_sensitive=case_sensitive
        ),
        required_parent_images=("w3wp.exe",),
    )
    result = evaluate_rule_suite([rule], parent_context="iis_w3wp").results[0]
    return {str(hit.trap_reason).rsplit(":", 1)[0] for hit in result.false_positive_hits}


@pytest.mark.parametrize(
    ("pattern", "reason"),
    [
        (r"RCE:[^.]*", "substring_collision"),
        (r"^.*RCE:", "substring_collision"),
        (r"iwr[^.]*", "substring_collision"),
        (r"cmd.*$", "substring_collision"),
        (r"-enc[^ ]", "substring_collision"),
        (r"(?!safe)eval", "morphological_affix:identifier"),
        (r"eval[^.]*", "morphological_affix:identifier"),
        (r"eval\b", "morphological_affix:cli_option"),
        (r"\beval", "morphological_affix:cli_option"),
        (r"mimikatz|\blsass\b", "morphological_affix:identifier"),
        (r"loader\.exe[^/]*", "morphological_affix:cli_option"),
        # A hyphen is a word boundary, so this one really matches --whoami-context.
        (r"\bwhoami\b", "substring_collision"),
    ],
)
def test_an_anchor_elsewhere_in_a_broad_regex_does_not_hide_its_collisions(pattern, reason):
    assert reason in _regex_hits(pattern)


@pytest.mark.parametrize(
    "pattern",
    [
        r"\bRCE:",
        r"(?:^|\s)RCE:",
        r"(?:^|\s)whoami(?:\s|$)",
        r"(?:^|\s)-enc(?:\s|$)",
        r"\beval\b",
        r"\beval:",
        r"(?<!\w)eval(?!\w)",
        r"\bloader\.exe\b",
        r"^eval\s",
    ],
)
@pytest.mark.parametrize("case_sensitive", [True, False])
def test_a_bounded_regex_has_no_false_alarms(pattern, case_sensitive):
    assert _regex_hits(pattern, case_sensitive=case_sensitive) == set()


def _unscoped_regex_hits(pattern: str) -> set[str]:
    predicate = DetectionPredicate(op="regex", field="command_line", value=pattern)
    rule = DetectionRule(rule_id="unscoped", title="Unscoped", predicate=predicate)
    hits = evaluate_rule_suite([rule]).results[0].false_positive_hits
    return {str(hit.trap_reason).removesuffix(":certutil") for hit in hits}


CLI = "morphological_affix:cli_option"
IDENTIFIER = "morphological_affix:identifier"
CASE = "morphological_case_collision"
PARENT = "parent_isolation:missing_required_parent"


@pytest.mark.parametrize(
    ("pattern", "reasons"),
    [
        (r"certutil", {CLI, IDENTIFIER, CASE, PARENT}),
        (r".+certutil.+", {CLI, IDENTIFIER, CASE, PARENT}),
        (r".{8,}certutil.{5,}", {CLI, CASE, PARENT}),
        (r"\S+certutil\S+", {CLI, IDENTIFIER, CASE}),
        (r"[a-z-]+certutil[a-z-]+", {CLI, IDENTIFIER, CASE}),
        (r"\w+certutil\w+", {IDENTIFIER, CASE}),
        (r"\w{3,}certutil", {IDENTIFIER, CASE}),
        (r"certutil[ -]", {CLI, PARENT}),
        (r"certutil\W", {CLI, PARENT}),
        (r"\Wcertutil", {CLI, PARENT}),
        (r"\bcertutil.+", {CLI, PARENT}),
        (r"certutil\s", {PARENT}),
        (r"certutil .*", {PARENT}),
        (r"certutil\s+-", {PARENT}),
        (r"\scertutil", {PARENT}),
    ],
)
def test_text_required_beside_a_token_does_not_hide_its_collisions(pattern, reasons):
    assert _unscoped_regex_hits(pattern) == reasons


@pytest.mark.parametrize("pattern", [".certutil.", "-certutil-", r"\bcertutil-"])
def test_punctuation_around_a_token_does_not_hide_its_collisions(pattern):
    assert any(reason.startswith(PARENT) for reason in _unscoped_regex_hits(pattern))


@pytest.mark.parametrize(
    "pattern",
    [
        r"\bcertutil\b",
        r"^.*\bcertutil\b.*$",
        r"\bcertutil\s",
        r"\bcertutil:",
        r"^certutil\s",
        r"(?<!\S)certutil(?!\S)",
        r"(?<![\w-])certutil(?![\w-])",
        r"(?:^|\s)certutil\.exe\s",
        r"(?:^|\s)-certutil(?:\s|$)",
        r"(?:^|\s)-certutil-(?:\s|$)",
        r"(?:^|\s)/certutil:",
        r"\bcertutil\b|\bbitsadmin\b",
        # The option prefix already bounds the token.
        r"-certutil\b",
        r"--dump-creds\b",
        r"/certutil\s",
        r"^sqlcmd\.exe\b",
    ],
)
def test_a_bounded_regex_without_a_parent_scope_has_no_false_alarms(pattern):
    assert _unscoped_regex_hits(pattern) == set()


def test_a_bounded_regex_needs_no_parent_scope_but_a_broad_one_does():
    def reasons(pattern: str) -> list[str]:
        predicate = DetectionPredicate(op="regex", field="command_line", value=pattern)
        rule = DetectionRule(rule_id="unscoped", title="Unscoped", predicate=predicate)
        return [str(trap.trap_reason) for trap in generate_fp_traps(rule)]

    assert reasons(r"\beval\b") == []
    assert "parent_isolation:missing_required_parent:eval" in reasons(r"eval[^.]*")


def test_a_bounded_regex_does_not_hide_a_broad_match_in_another_field():
    rule = DetectionRule(
        rule_id="mixed",
        title="Bounded command line with a broad script block",
        predicate=DetectionPredicate(
            op="any_of",
            children=(
                DetectionPredicate(op="regex", field="command_line", value=r"(?:^|\s)cmd(?:\s|$)"),
                DetectionPredicate(op="contains", field="script_block", value="cmd"),
            ),
        ),
        required_parent_images=("w3wp.exe",),
    )

    hits = evaluate_rule_suite([rule]).results[0].false_positive_hits

    assert "substring_collision:cmd_vs_sqlcmd" in {hit.trap_reason for hit in hits}
