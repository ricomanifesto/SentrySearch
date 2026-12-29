"""Run the step that decides whether CI needs the Terraform and Lean checks."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import textwrap

import pytest

ROOT = Path(__file__).resolve().parents[1]
CI_YML = ".github/workflows/ci.yml"
WORKFLOW = (ROOT / CI_YML).read_text(encoding="utf-8")
BOTH = {"terraform": "true", "formal": "true"}
NEITHER = {"terraform": "false", "formal": "false"}


def _job(name: str) -> str:
    """Return one job's text, up to the next job."""

    lines = WORKFLOW.split(f"\n  {name}:\n", 1)[1].splitlines()
    end = next((i for i, line in enumerate(lines) if line[:3].strip() and line[0] == " "), None)
    return "\n".join(lines[:end])


def _script() -> str:
    step = _job("changes").split("- name: Compare inputs with the last green main run\n", 1)[1]
    return textwrap.dedent(step.split("        run: |\n", 1)[1])


class Repository:
    """An origin and the checkout CI would have, with a stand-in for ``gh``."""

    def __init__(self, base: Path) -> None:
        self.base = base
        self.origin = base / "origin"
        self.env = {
            **os.environ,
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "ci",
            "GIT_AUTHOR_EMAIL": "ci@example.com",
            "GIT_COMMITTER_NAME": "ci",
            "GIT_COMMITTER_EMAIL": "ci@example.com",
        }
        self.green = ""

    def create(self) -> None:
        self.git(self.base, "init", "-q", "--template=", str(self.origin))
        for path in ("terraform/main.tf", "formal/Spec.lean", "Makefile", CI_YML, "src/app.py"):
            self.write(path, "first\n")
        self.commit()
        self.green = self.git(self.origin, "rev-parse", "HEAD")

    def copy_to(self, base: Path) -> Repository:
        shutil.copytree(self.origin, base / "origin")
        copy = Repository(base)
        copy.green = self.green
        return copy

    def git(self, cwd: Path, *args: str) -> str:
        return subprocess.run(
            ["git", *args], cwd=cwd, env=self.env, check=True, capture_output=True, text=True
        ).stdout.strip()

    def write(self, path: str, text: str) -> None:
        target = self.origin / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)

    def commit(self) -> None:
        self.git(self.origin, "add", "-A")
        self.git(self.origin, "commit", "-q", "-m", "change")

    def change(self, path: str) -> None:
        self.write(path, "second\n")
        self.commit()

    def select(
        self, green: str | None = None, event: str = "push", gh_status: int = 0
    ) -> tuple[dict[str, str], str]:
        """Run the step on a depth-1 checkout; return its outputs and the ``gh`` arguments."""

        checkout = self.base / "checkout"
        source = self.origin.as_uri()
        self.git(self.base, "clone", "-q", "--template=", "--depth=1", source, str(checkout))
        tools = self.base / "bin"
        tools.mkdir()
        gh = tools / "gh"
        gh.write_text('#!/bin/sh\necho "$@" >> "$GH_CALLS"\necho "$GH_REPLY"\nexit "$GH_STATUS"\n')
        gh.chmod(0o700)
        output, calls = self.base / "output", self.base / "calls"
        calls.touch()
        subprocess.run(
            ["bash", "-e", "-c", _script()],
            cwd=checkout,
            env={
                **self.env,
                "PATH": f"{tools}:{os.environ['PATH']}",
                "GH_CALLS": str(calls),
                "GH_REPLY": self.green if green is None else green,
                "GH_STATUS": str(gh_status),
                "GITHUB_EVENT_NAME": event,
                "GITHUB_OUTPUT": str(output),
                "GITHUB_REPOSITORY": "owner/repo",
            },
            check=True,
            capture_output=True,
        )
        pairs = (line.split("=", 1) for line in output.read_text().splitlines())
        return {key: value for key, value in pairs}, calls.read_text()


@pytest.fixture(scope="module")
def seed(tmp_path_factory: pytest.TempPathFactory) -> Repository:
    repository = Repository(tmp_path_factory.mktemp("seed"))
    repository.create()
    return repository


@pytest.fixture
def repository(seed: Repository, tmp_path: Path) -> Repository:
    return seed.copy_to(tmp_path)


@pytest.mark.parametrize("event", ["push", "pull_request"])
def test_unrelated_change_skips_both_checks(repository: Repository, event: str) -> None:
    repository.change("src/app.py")
    outputs, calls = repository.select(event=event)
    assert outputs == NEITHER
    # Only a main push whose whole run passed can vouch for unchanged inputs.
    assert "/actions/workflows/ci.yml/runs?branch=main&event=push&status=success" in calls


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("terraform/main.tf", {"terraform": "true", "formal": "false"}),
        ("Makefile", {"terraform": "true", "formal": "false"}),
        (".shellcheckrc", {"terraform": "true", "formal": "false"}),
        ("formal/Spec.lean", {"terraform": "false", "formal": "true"}),
        (CI_YML, BOTH),
        (".gitattributes", BOTH),
    ],
)
def test_changed_input_selects_its_check(
    repository: Repository, path: str, expected: dict[str, str]
) -> None:
    repository.change(path)
    assert repository.select()[0] == expected


def test_failed_change_is_checked_again_after_an_unrelated_push(repository: Repository) -> None:
    repository.change("terraform/main.tf")  # Its run fails, so ``green`` does not move.
    repository.change("src/app.py")
    assert repository.select()[0] == {"terraform": "true", "formal": "false"}


@pytest.mark.parametrize(
    ("green", "gh_status"),
    [
        ("", 0),  # No green run yet.
        ("a" * 40, 0),  # The commit is gone, for example after a force push.
        ("--upload-pack=touch pwned", 0),  # Not a commit ID.
        (None, 1),  # The request failed, whatever it printed.
    ],
)
def test_unknown_base_runs_both_checks(
    repository: Repository, green: str | None, gh_status: int
) -> None:
    repository.change("src/app.py")
    assert repository.select(green=green, gh_status=gh_status)[0] == BOTH


def test_manual_run_always_runs_both_checks(repository: Repository) -> None:
    outputs, calls = repository.select(event="workflow_dispatch")
    assert outputs == BOTH
    assert calls == ""


@pytest.mark.parametrize(("job", "output"), [("infrastructure", "terraform"), ("formal", "formal")])
def test_only_an_explicit_false_skips_a_check(job: str, output: str) -> None:
    condition = f"if: ${{{{ !cancelled() && needs.changes.outputs.{output} != 'false' }}}}"
    lines = [line.strip() for line in _job(job).splitlines()]
    assert "needs: changes" in lines
    assert [line for line in lines if line.startswith("if:")] == [condition]


def test_checks_read_only_the_inputs_that_select_them() -> None:
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    recipe = makefile.split("\ncheck-terraform:\n", 1)[1].split("\n\n", 1)[0].splitlines()
    assert recipe
    for line in recipe:
        assert line.startswith(("\tcd terraform && ", "\tshellcheck terraform/")), line
    assert "- run: make check-terraform" in _job("infrastructure")
    assert _job("formal").count("working-directory: formal") == 2
