"""Tests for first-party agentic evaluation harness and SentrySearch task packages."""

from __future__ import annotations

import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tarfile
from types import ModuleType
from typing import Any

import pytest

from evals.task_harness import (
    _extract_sanitized_tar_stream,
    classify_trial_error,
    compare_assembly_ablation,
    compute_verifier_sha256,
    evaluate_rubric_alignment,
    lint_task,
    main as harness_main,
    prepare_pairwise_comparison,
    record_pairwise_preference,
    regrade_trial,
    run_oracle_trial,
    summarize_trials,
    transfer_sanitized_artifacts,
)
from src.core.detection_traps import (
    COMBINATOR_OPERATORS,
    LEAF_OPERATORS,
    DetectionPredicate,
    DetectionRule,
    ObservableProvenance,
    generate_fp_traps,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
TASKS_ROOT = REPO_ROOT / "evals" / "tasks"
FP_TRAPS_TASK = TASKS_ROOT / "detection-rule-fp-traps"
MONOTONIC_TASK = TASKS_ROOT / "monotonic-profile-repair"


def _load_module(path: Path, name: str) -> ModuleType:
    previous = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location(name, path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        sys.dont_write_bytecode = previous


def test_both_task_packages_pass_static_lint() -> None:
    for task_dir in (FP_TRAPS_TASK, MONOTONIC_TASK):
        report = lint_task(task_dir)
        assert report["passed"] is True, report["errors"]
        assert report["errors"] == []


def test_lint_rejects_isolation_pinning_route_and_boundary_violations(tmp_path: Path) -> None:
    broken = tmp_path / "broken-task"
    shutil.copytree(FP_TRAPS_TASK, broken)

    # Corrupt task.toml with root user, overlapping artifacts, /logs/verifier, and :online route
    (broken / "task.toml").write_text(
        """
schema_version = 1
artifacts = ["output/rules.json", "output", "/logs/verifier/reward.json"]

[metadata]
id = "broken-task"
default_route = "google/gemini-3.5-flash-lite:online"

[metadata.lint]
strict_public_boundary = true

[agent]
user = "root"

[verifier]
environment_mode = "shared"
network_mode = "bridge"
""".strip() + "\n",
        encoding="utf-8",
    )
    # Unpinned FROM and COPY tests/ in environment/Dockerfile
    (broken / "environment" / "Dockerfile").write_text(
        "FROM python:3.11-slim\nCOPY tests/ /tests/\nUSER root\n",
        encoding="utf-8",
    )
    # Disallowed .evalignore outside tests/ and solution/
    (broken / "environment" / ".evalignore").write_text("*.tmp\n", encoding="utf-8")
    # Excluded content marker from portfolio-primitives-v1.json
    (broken / "instruction.md").write_text("[Virtual Event] Register now\n", encoding="utf-8")

    report = lint_task(
        broken, contract_path=REPO_ROOT / "contracts" / "portfolio-primitives-v1.json"
    )
    assert report["passed"] is False
    joined = "\n".join(report["errors"])
    assert "[agent].user must not be root" in joined
    assert "[verifier].environment_mode" in joined
    assert "[verifier].network_mode" in joined
    assert ":online" in joined
    assert "must be pinned with @sha256" in joined
    assert "must not include tests/ or solution/" in joined
    assert "overlapping artifacts" in joined
    assert "/logs/verifier" in joined
    assert ".evalignore is restricted" in joined
    assert "excluded content marker" in joined


def test_artifact_transfer_sanitizes_escaping_symlinks_fifos_and_setuid(tmp_path: Path) -> None:
    src_ws = tmp_path / "agent-ws"
    dst_ws = tmp_path / "verifier-ws"
    (src_ws / "output").mkdir(parents=True)

    # Regular file with setuid bit
    safe_file = src_ws / "output" / "rules.json"
    safe_file.write_text('{"rules": []}\n', encoding="utf-8")
    os.chmod(safe_file, 0o4755)

    # Escaping symlink
    outside = tmp_path / "host-secret.txt"
    outside.write_text("secret", encoding="utf-8")
    os.symlink(outside, src_ws / "output" / "escape.link")

    # FIFO special file
    os.mkfifo(src_ws / "output" / "pipe.fifo")

    transfer = transfer_sanitized_artifacts(src_ws, dst_ws, ["output"])
    transferred_paths = [item["path"] for item in transfer["transferred_files"]]
    dropped_reasons = {item["path"]: item["reason"] for item in transfer["dropped_entries"]}

    assert transferred_paths == ["output/rules.json"]
    assert dropped_reasons["output/escape.link"] == "symlink_escapes_root"
    assert dropped_reasons["output/pipe.fifo"] == "special_file"
    assert not (dst_ws / "output" / "escape.link").exists()
    assert not (dst_ws / "output" / "pipe.fifo").exists()
    transferred_mode = os.stat(dst_ws / "output" / "rules.json").st_mode
    assert (transferred_mode & (stat.S_ISUID | stat.S_ISGID)) == 0

    # Also test raw tar extraction via tarfile.data_filter against crafted archive
    crafted = tmp_path / "crafted.tar"
    with tarfile.open(crafted, "w") as tf:
        reg = tarfile.TarInfo("output/clean.json")
        raw = b'{"ok": true}\n'
        reg.size = len(raw)
        reg.mode = 0o6755
        tf.addfile(reg, io.BytesIO(raw))

        sym = tarfile.TarInfo("output/bad.link")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "../../../../etc/passwd"
        tf.addfile(sym)

        fifo = tarfile.TarInfo("output/bad.fifo")
        fifo.type = tarfile.FIFOTYPE
        tf.addfile(fifo)

    extracted = _extract_sanitized_tar_stream(
        io.BytesIO(crafted.read_bytes()), tmp_path / "tar-out"
    )
    assert [item["path"] for item in extracted["transferred_files"]] == ["output/clean.json"]
    assert {item["reason"] for item in extracted["dropped_entries"]} == {
        "symlink_escapes_root",
        "special_file",
    }
    clean_mode = os.stat(tmp_path / "tar-out" / "output" / "clean.json").st_mode
    assert (clean_mode & (stat.S_ISUID | stat.S_ISGID)) == 0


def test_fp_traps_oracle_regrade_and_evalignore_hash(tmp_path: Path) -> None:
    trial_dir = tmp_path / "fp-trial"
    result = run_oracle_trial(FP_TRAPS_TASK, trial_dir, solution_variant="1")

    assert result["reward"] == 1
    assert result["reward_valid"] is True
    assert result["blocking_failures"] == 0
    assert len(result["verifier_sha256"]) == 64
    assert set(result["assembly"]) == {"context_sha256", "tools_sha256", "model_route"}
    assert (trial_dir / "artifacts" / "manifest.json").is_file()

    # Regrade must succeed offline even when solution/solve.sh is removed
    task_copy = tmp_path / "task-copy"
    shutil.copytree(FP_TRAPS_TASK, task_copy)
    (task_copy / "solution" / "solve.sh").write_text(
        "#!/usr/bin/env bash\nexit 99\n", encoding="utf-8"
    )
    # Editing an .evalignore-excluded self-test must not change verifier_sha256
    (task_copy / "tests" / "selftest_grader.py").write_text("# edited\n", encoding="utf-8")
    assert compute_verifier_sha256(task_copy) == result["verifier_sha256"]

    regraded = regrade_trial(task_copy, trial_dir, output_dir=tmp_path / "regrade")
    assert regraded["mode"] == "regrade"
    assert regraded["reward"] == 1
    assert regraded["blocking_failures"] == 0
    assert regraded["verifier_sha256"] == result["verifier_sha256"]


def _documented_rule_format() -> tuple[str, list[dict[str, Any]]]:
    instruction = (FP_TRAPS_TASK / "instruction.md").read_text(encoding="utf-8")
    [example] = re.findall(r"```json\n(.*?)```", instruction, re.DOTALL)
    return instruction, json.loads(example)["rules"]


def _documented_names(instruction: str, label: str) -> set[str]:
    [names] = re.findall(rf"^- {label}: (.+)$", instruction, re.MULTILINE)
    return set(re.findall(r"`(\w+)`", names))


def test_fp_traps_instruction_documents_the_real_rule_format() -> None:
    instruction, [example] = _documented_rule_format()
    rule = DetectionRule.from_dict(example)
    corpus = json.loads(
        (FP_TRAPS_TASK / "environment" / "dossier" / "telemetry_corpus.json").read_text("utf-8")
    )

    assert _documented_names(instruction, "Leaf operators") == LEAF_OPERATORS
    assert _documented_names(instruction, "Combinator operators") == COMBINATOR_OPERATORS
    web_rule = DetectionRule(
        rule_id="web", title="Web", predicate=DetectionPredicate(op="contains", value=".aspx")
    )
    events = [sample["event"] for sample in corpus["samples"]]
    events += [trap.event for trap in generate_fp_traps(web_rule, parent_context="iis_w3wp")]
    assert _documented_names(instruction, "Event fields") == {name for e in events for name in e}
    documented_keys = set(re.findall(r"^\| `(\w+)` \|", instruction, re.MULTILINE))
    assert documented_keys == set(rule.to_dict()) == set(example)
    leaf = DetectionPredicate.from_dict({"op": "contains", "value": "x"}).to_dict()
    assert set(re.findall(r"^- `(\w+)`:", instruction, re.MULTILINE)) == set(leaf)
    assert leaf["field"] == "command_line" and leaf["case_sensitive"] is False
    [provenance_row] = re.findall(r"^\| `provenance` .+$", instruction, re.MULTILINE)
    documented_provenance = set(re.findall(r"`(\w+)`", provenance_row)) - {"provenance"}
    assert documented_provenance == {item.value for item in ObservableProvenance}


def test_fp_traps_instruction_example_works_but_does_not_solve_the_task(tmp_path: Path) -> None:
    _, examples = _documented_rule_format()
    rule = DetectionRule.from_dict(examples[0])
    event = {
        "parent_image": r"C:\Windows\explorer.exe",
        "image": r"C:\Windows\System32\notepad.exe",
        "command_line": "notepad.exe Draft-1.txt",
    }
    assert rule.matches(event) is True
    assert rule.matches({**event, "command_line": "notepad.exe draft-1.txt"}) is False
    assert rule.matches({**event, "command_line": "notepad.exe Draft-1.txt.bak"}) is False
    assert rule.matches({**event, "parent_image": r"C:\Windows\System32\cmd.exe"}) is False

    (tmp_path / "output").mkdir()
    (tmp_path / "output" / "rules.json").write_text(json.dumps({"rules": examples}), "utf-8")
    grade = _load_module(FP_TRAPS_TASK / "tests" / "grade.py", "fp_grade").grade_workspace(tmp_path)
    assert grade["checks"]["rules_valid_schema"] is True
    assert grade["checks"]["malicious_recall_complete"] is False


@pytest.mark.parametrize("variant", ["1", "2"])
def test_monotonic_profile_repair_multistep_oracle_and_regrade(
    tmp_path: Path, variant: str
) -> None:
    trial_dir = tmp_path / f"monotonic-trial-{variant}"
    result = run_oracle_trial(MONOTONIC_TASK, trial_dir, solution_variant=variant)

    assert result["reward"] == 1.0
    assert result["stopped_early"] is False
    assert result["blocking_failures"] == 0
    assert [step["step_id"] for step in result["steps"]] == ["step-1", "step-2"]
    assert all(step["reward"] == 1 for step in result["steps"])

    regraded = regrade_trial(MONOTONIC_TASK, trial_dir)
    assert regraded["mode"] == "regrade"
    assert regraded["reward"] == 1.0
    assert regraded["blocking_failures"] == 0


def test_multistep_early_stop_on_step_1_min_reward(tmp_path: Path) -> None:
    task_copy = tmp_path / "monotonic-early-stop"
    shutil.copytree(MONOTONIC_TASK, task_copy)
    # Force step-1 solver to emit an invalid diagnosis while step-2 would fail if reached
    (task_copy / "solution" / "solve.sh").write_text(
        """#!/usr/bin/env bash
set -euo pipefail
mkdir -p "${EVAL_WORKSPACE_DIR}/output"
if [[ "${EVAL_STEP_ID}" == "step-1" ]]; then
  echo '{"timeline_contradiction": false}' > "${EVAL_WORKSPACE_DIR}/output/diagnosis.json"
else
  echo "step-2 should not run" >&2
  exit 77
fi
""",
        encoding="utf-8",
    )

    result = run_oracle_trial(task_copy, tmp_path / "early-stop-out")
    assert result["stopped_early"] is True
    assert len(result["steps"]) == 1
    assert result["steps"][0]["step_id"] == "step-1"
    assert result["steps"][0]["reward"] == 0
    assert result["reward"] == 0.0


def test_negative_control_self_tests_fail_closed() -> None:
    fp_selftest = _load_module(FP_TRAPS_TASK / "tests" / "selftest_grader.py", "fp_selftest")
    fp_controls = fp_selftest.run_negative_controls()
    assert fp_controls["naive_fp_trap_rule"]["reward"] == 0
    assert fp_controls["naive_fp_trap_rule"]["blocking_failures"] > 0
    assert fp_controls["doc_ip_admitted"]["reward"] == 0
    assert fp_controls["doc_ip_admitted"]["blocking_failures"] > 0

    mono_selftest = _load_module(MONOTONIC_TASK / "tests" / "selftest_grader.py", "mono_selftest")
    mono_controls = mono_selftest.run_negative_controls()
    assert mono_controls["prose_polish_with_blocking_regression"]["reward"] == 0
    assert mono_controls["prose_polish_with_blocking_regression"]["blocking_failures"] > 0
    assert mono_controls["unresolved_timeline_contradiction"]["reward"] == 0
    assert mono_controls["unresolved_timeline_contradiction"]["blocking_failures"] > 0


def test_assembly_ablation_detects_single_axis_confounded_and_moving_goalpost(
    tmp_path: Path,
) -> None:
    base = run_oracle_trial(FP_TRAPS_TASK, tmp_path / "base", solution_variant="1")
    tools_only = run_oracle_trial(FP_TRAPS_TASK, tmp_path / "tools", solution_variant="2")
    confounded = run_oracle_trial(
        FP_TRAPS_TASK,
        tmp_path / "confounded",
        solution_variant="2",
        model_route="google/gemini-3.5-flash-lite",
    )

    single = compare_assembly_ablation(base, tools_only)
    assert single["varied_axes"] == ["tools"]
    assert single["single_axis"] == "tools"
    assert single["confounded"] is False
    assert single["reward_delta"] == 0.0

    multi = compare_assembly_ablation(base, confounded)
    assert multi["varied_axes"] == ["tools", "model_route"]
    assert multi["single_axis"] is None
    assert multi["confounded"] is True

    drifted = dict(tools_only)
    drifted["verifier_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="verifier_sha256"):
        compare_assembly_ablation(base, drifted)


def test_blind_pairwise_preference_and_rubric_alignment_workflow(tmp_path: Path) -> None:
    trial_a = {
        "trial_id": "sol-1",
        "task_id": "detection-rule-fp-traps",
        "reward_valid": True,
        "blocking_failures": 0,
        "checks_passed": 8,
        "checks_total": 8,
        "assembly": {"model_route": "secret-model-a"},
        "artifacts": {"summary": "Two specialized rules."},
    }
    trial_b = {
        "trial_id": "sol-2",
        "task_id": "detection-rule-fp-traps",
        "reward_valid": True,
        "blocking_failures": 0,
        "checks_passed": 8,
        "checks_total": 8,
        "assembly": {"model_route": "secret-model-b"},
        "artifacts": {"summary": "Single consolidated rule with explicit not_of exclusions."},
    }

    cmp_packet = prepare_pairwise_comparison(trial_a, trial_b, seed="seed-42")
    prompt_text = json.dumps(cmp_packet["blind_prompt"])
    assert "secret-model-a" not in prompt_text
    assert "secret-model-b" not in prompt_text
    assert set(cmp_packet["blinding_key"].values()) == {"sol-1", "sol-2"}

    # Failing trials must be refused
    failing = dict(trial_a, blocking_failures=1)
    with pytest.raises(ValueError, match="blocking_failures == 0"):
        prepare_pairwise_comparison(failing, trial_b, seed="seed-42")

    ledger = tmp_path / "preferences.jsonl"
    record_pairwise_preference(
        ledger,
        comparison_id="cmp-1",
        choice="left",
        rationale="explicit_benign_exclusion",
        blinding_key=cmp_packet["blinding_key"],
    )
    record_pairwise_preference(
        ledger,
        comparison_id="cmp-2",
        choice="right",
        rationale="explicit_benign_exclusion",
    )

    # Initial rubric ties on both decisive pairs
    initial_scores = {
        "cmp-1": {"left": {"parent_scoped": True}, "right": {"parent_scoped": True}},
        "cmp-2": {"left": {"parent_scoped": True}, "right": {"parent_scoped": True}},
    }
    before = evaluate_rubric_alignment(ledger, initial_scores)
    assert before["agreement_rate"] == 0.0
    assert before["reversal_rate"] == 0.0
    assert before["unexplained_tie_count"] == 2
    assert before["unexplained_ties_by_rationale"] == {
        "explicit_benign_exclusion": ["cmp-1", "cmp-2"]
    }

    # Minting a new binary criterion resolves the unexplained ties
    minted_scores = {
        "cmp-1": {
            "left": {"parent_scoped": True, "has_benign_not_of": True},
            "right": {"parent_scoped": True, "has_benign_not_of": False},
        },
        "cmp-2": {
            "left": {"parent_scoped": True, "has_benign_not_of": False},
            "right": {"parent_scoped": True, "has_benign_not_of": True},
        },
    }
    after = evaluate_rubric_alignment(ledger, minted_scores)
    assert after["agreement_rate"] == 1.0
    assert after["reversal_rate"] == 0.0
    assert after["unexplained_tie_count"] == 0


def test_error_classification_and_trial_summary_denominators() -> None:
    infra_err = classify_trial_error("rate_limited")
    assert infra_err["category"] == "transient_infra"
    assert infra_err["reward_valid"] is False

    stderr_err = classify_trial_error(stderr="HTTP 503 Service Unavailable")
    assert stderr_err["category"] == "transient_infra"
    assert stderr_err["reward_valid"] is False

    cap_err = classify_trial_error("agent_timeout")
    assert cap_err["category"] == "capability_failure"
    assert cap_err["reward_valid"] is True
    assert cap_err["reward"] == 0

    summary = summarize_trials(
        [
            {"reward": 1, "reward_valid": True},
            {"reward": 0, "reward_valid": True, "error_classification": cap_err},
            {"reward": None, "reward_valid": False, "error_classification": infra_err},
        ]
    )
    assert summary["planned_trials"] == 3
    assert summary["valid_trials"] == 2
    assert summary["invalid_trials"] == 1
    assert summary["mean_reward"] == pytest.approx(0.5)
    assert summary["invalid_reasons"] == {"rate_limited": 1}


def test_harness_cli_subcommands(tmp_path: Path) -> None:
    assert harness_main(["lint", str(FP_TRAPS_TASK)]) == 0
    out_1 = tmp_path / "cli-oracle-1"
    out_2 = tmp_path / "cli-oracle-2"
    assert harness_main(["oracle", str(FP_TRAPS_TASK), "--output-dir", str(out_1)]) == 0
    assert (
        harness_main(["oracle", str(FP_TRAPS_TASK), "--output-dir", str(out_2), "--solution", "2"])
        == 0
    )
    assert harness_main(["regrade", str(FP_TRAPS_TASK), str(out_1)]) == 0
    assert harness_main(["ablation", str(out_1), str(out_2)]) == 0


def test_assembly_fingerprint_domain_separates_directories_and_length_frames_files(
    tmp_path: Path,
) -> None:
    from evals.task_harness import _sha256_tree, compute_assembly_fingerprint

    task_a = tmp_path / "task-a"
    task_b = tmp_path / "task-b"
    for root in (task_a, task_b):
        (root / "solution").mkdir(parents=True)
        (root / "solution" / "solve.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (root / "task.toml").write_text('name = "demo"\n', encoding="utf-8")
        (root / "instruction.md").write_text("Demo\n", encoding="utf-8")

    (task_a / "steps").mkdir()
    (task_a / "steps" / "doc.txt").write_text("hello", encoding="utf-8")
    (task_b / "environment").mkdir()
    (task_b / "environment" / "doc.txt").write_text("hello", encoding="utf-8")

    fp_a = compute_assembly_fingerprint(task_a)
    fp_b = compute_assembly_fingerprint(task_b)
    assert fp_a["context_sha256"] != fp_b["context_sha256"]

    tree_a = tmp_path / "tree-a"
    tree_b = tmp_path / "tree-b"
    tree_a.mkdir()
    tree_b.mkdir()
    (tree_a / "a").write_bytes(b"x\x00b\x00y")
    (tree_b / "a").write_bytes(b"x")
    (tree_b / "b").write_bytes(b"y")
    assert _sha256_tree(tree_a) != _sha256_tree(tree_b)
