"""``make check-backend-tests`` must run the whole suite, with the same settings in every worker."""

from __future__ import annotations

import asyncio
from pathlib import Path
import subprocess
import sys
import tomllib

import pytest

from dev import check_local_setup, smoke_api


def test_every_test_worker_runs_with_bytecode_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The suite itself runs through this command, so clear what it passed on.
    monkeypatch.delenv("PYTHONDONTWRITEBYTECODE", raising=False)
    monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)
    monkeypatch.delenv("PYTEST_XDIST_WORKER", raising=False)
    (tmp_path / "pytest.ini").write_text("[pytest]\n", encoding="utf-8")
    probe = tmp_path / "test_probe.py"
    probe.write_text(
        "import os, sys\n\n\ndef test_worker():\n"
        "    assert os.environ['PYTEST_XDIST_WORKER']\n"
        "    assert sys.dont_write_bytecode\n",
        encoding="utf-8",
    )
    pytest_options = ["-c", str(tmp_path / "pytest.ini"), "-p", "no:cacheprovider", "-n", "1"]
    check_local_setup.run_command(
        [sys.executable, "-B", "-m", "pytest", *pytest_options, str(probe)]
    )


def test_a_failed_command_stops_the_checks() -> None:
    with pytest.raises(subprocess.CalledProcessError):
        check_local_setup.run_command([sys.executable, "-c", "raise SystemExit(3)"])


def test_backend_tests_run_the_whole_suite_and_its_coverage_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []

    async def smoke_checks() -> None:
        calls.append(["smoke"])

    monkeypatch.setattr(check_local_setup, "run_command", calls.append)
    monkeypatch.setattr(smoke_api, "run_checks", smoke_checks)
    monkeypatch.setattr(sys, "path", list(sys.path))
    asyncio.run(check_local_setup.check_tests())

    python = [sys.executable, "-B", "-m"]
    assert calls == [
        [*python, "dev.openapi"],
        # Nothing here selects or leaves out tests. Coverage of all workers is combined,
        # and the report applies the limit to the total.
        [*python, "pytest", "--cov", "--cov-report=", "-n", "auto", "tests"],
        [*python, "coverage", "report"],
        ["smoke"],
    ]

    config = tomllib.loads((check_local_setup.REPO_ROOT / "pyproject.toml").read_text("utf-8"))
    # An option here applies to that pytest command too, so it could also leave out tests.
    assert config["tool"]["pytest"]["ini_options"]["addopts"] == "-q -p no:cacheprovider"
    assert config["tool"]["coverage"]["report"]["fail_under"] > 0
