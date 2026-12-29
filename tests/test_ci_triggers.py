"""CI must cover main and every pull request without running twice for one commit."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _triggers() -> dict[str, list[str]]:
    """Return each event in the workflow's ``on`` block with its option lines."""

    text = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    block = text.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
    events: dict[str, list[str]] = {}
    current: list[str] = []
    for line in block.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.startswith("    "):
            current.append(line.strip())
        else:
            current = events.setdefault(line.strip().rstrip(":"), [])
    return events


def test_ci_runs_once_for_a_pull_request_commit() -> None:
    # A push trigger on other branches would repeat every pull request run.
    assert _triggers()["push"] == ["branches: [main]"]


def test_every_pull_request_and_unopened_branch_can_run_ci() -> None:
    triggers = _triggers()
    # No path or event-type filter: any pull request, to any base, runs every job.
    assert triggers["pull_request"] == ['branches: ["**"]']
    assert triggers["workflow_dispatch"] == []
