"""The parallel CI parts must run all of ``make check``, and the final job needs every part."""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")


def _commands(*targets: str) -> list[str]:
    """Return the commands Make would run for these targets."""

    env = {key: value for key, value in os.environ.items() if key != "MAKEFLAGS"}
    result = subprocess.run(
        ["make", "--dry-run", "--no-print-directory", *targets],
        cwd=ROOT,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return sorted(result.stdout.splitlines())


def _job(name: str) -> str:
    """Return one job's text, up to the next job."""

    return re.split(r"^  (?=\S)", WORKFLOW.split(f"\n  {name}:\n", 1)[1], maxsplit=1, flags=re.M)[0]


def _exit_code(job: str, step: str, env: dict[str, str]) -> int:
    """Run a step's one-line script the way the runner does and return its exit code."""

    command = re.search(r"^        run: (.+)$", job.split(f"- name: {step}\n", 1)[1], re.MULTILINE)
    assert command
    script = command[1].replace("${{ matrix.checks }}", "check-example")
    return subprocess.run(["bash", "-e", "-c", script], env=env, check=False).returncode


def test_ci_parts_run_every_make_check_command_once() -> None:
    parts = re.findall(r"^ +- checks: (.+)$", WORKFLOW, re.MULTILINE)
    commands = [command for part in parts for command in _commands(*part.split())]
    assert commands
    assert sorted(commands) == _commands("check")


@pytest.mark.parametrize("code", [0, 2])
def test_a_part_reports_the_result_of_its_checks(tmp_path: Path, code: int) -> None:
    make = tmp_path / "make"
    make.write_text(
        f'#!/bin/sh\n[ "$*" = check-example ] || exit 9\nexit {code}\n', encoding="utf-8"
    )
    make.chmod(0o755)
    env = {"PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"}
    job = _job("application-checks")
    assert _exit_code(job, "Run application checks", env) == code
    assert "continue-on-error" not in job


@pytest.mark.parametrize("result", ["success", "failure", "cancelled", "skipped", ""])
def test_the_final_job_accepts_only_success(result: str) -> None:
    env = {"PATH": os.environ["PATH"], "CHECKS_RESULT": result}
    code = _exit_code(_job("application"), "Require every part to pass", env)
    assert (code == 0) is (result == "success")


def test_the_final_job_always_reads_the_result_of_the_parts() -> None:
    job = _job("application")
    lines = [line.strip() for line in job.splitlines()]
    assert "needs: application-checks" in lines
    assert "CHECKS_RESULT: ${{ needs.application-checks.result }}" in lines
    # Without this, a failed part would skip the final job, and a skipped job counts as passing.
    assert [line for line in lines if line.startswith("if:")] == ["if: always()"]
    assert "continue-on-error" not in job


def test_only_the_listed_settings_can_skip_ci_work_or_hide_a_failure() -> None:
    # A skipped step leaves its job successful, so a new condition needs a decision here.
    assert _overrides(WORKFLOW) == [
        # Each part installs only the toolchains it uses. Its checks always run.
        ("application-checks", "astral-sh/setup-uv", "if: matrix.setup != 'setup-frontend'"),
        ("application-checks", "actions/setup-python", "if: matrix.setup != 'setup-frontend'"),
        ("application-checks", "actions/setup-node", "if: matrix.setup != 'setup-backend'"),
        ("application", "", "needs: application-checks"),
        ("application", "", "if: always()"),
        ("infrastructure", "", "needs: changes"),
        (
            "infrastructure",
            "",
            "if: ${{ !cancelled() && needs.changes.outputs.terraform != 'false' }}",
        ),
        ("formal", "", "needs: changes"),
        ("formal", "", "if: ${{ !cancelled() && needs.changes.outputs.formal != 'false' }}"),
    ]


@pytest.mark.parametrize(
    "setting",
    ["if: false", '"if": false', "if : false", "if:", "continue-on-error: true", "shell: bash {0}"],
)
def test_a_setting_on_the_check_step_is_found_however_it_is_written(setting: str) -> None:
    step = "      - name: Run application checks\n"
    assert WORKFLOW.count(step) == 1
    changed = WORKFLOW.replace(step, f"{step}        {setting}\n")
    added = [entry for entry in _overrides(changed) if entry not in _overrides(WORKFLOW)]
    assert added == [("application-checks", "Run application checks", setting)]


def test_a_condition_is_read_to_its_last_line() -> None:
    condition = "    if: always()\n"
    assert WORKFLOW.count(condition) == 1
    changed = WORKFLOW.replace(condition, f"{condition}      && github.event_name == 'push'\n")
    assert ("application", "", "if: always() && github.event_name == 'push'") in _overrides(changed)


def _overrides(workflow: str) -> list[tuple[str, str, str]]:
    """Return each setting that can skip work or hide a failure, with its job and step.

    A setting is an ``if``, ``needs``, ``continue-on-error``, ``shell``, ``defaults`` or
    ``|| true``, joined with the lines that continue it.
    """

    found: list[tuple[str, str, str]] = []
    job = step = ""
    column = None
    for line in workflow.splitlines():
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        if column is not None and len(line) - len(line.lstrip()) > column:
            found[-1] = (job, step, f"{found[-1][2]} {text}")
            continue
        column = None
        if name := re.fullmatch(r"  ([\w-]+):", line):
            job, step = name[1], ""
        elif name := re.match(r"      - (?:name: |uses: )?([^@]+)", line):
            step = name[1]
        if re.search(
            r"""\b(?:if|needs|continue-on-error|shell|defaults)["']?\s*:|\|\|\s*(?:true|:)""", line
        ):
            found.append((job, step, text))
            column = len(line) - len(line.lstrip(" -"))
    return found


def test_make_runs_the_backend_tests_and_stops_at_a_failure() -> None:
    assert _commands("check-backend-tests") == [
        "uv run --locked python dev/check_local_setup.py tests"
    ]
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    assert not re.search(r"^\t[@+]*-|^\.IGNORE|MAKEFLAGS", makefile, re.MULTILINE)
