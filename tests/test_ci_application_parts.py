"""The parallel CI parts must add up to exactly what ``make check`` runs."""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]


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


def test_ci_parts_run_every_make_check_command_once() -> None:
    workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    parts = re.findall(r"^ +- checks: (.+)$", workflow, re.MULTILINE)
    commands = [command for part in parts for command in _commands(*part.split())]
    assert commands
    assert sorted(commands) == _commands("check")
