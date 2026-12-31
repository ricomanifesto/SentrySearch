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


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
        env={
            "PATH": "/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin",
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.invalid",
        },
    )


def test_large_file_growth_advisory_warns_only_on_net_growth_above_threshold(
    tmp_path: Path,
) -> None:
    _git(tmp_path, "init", "--initial-branch=main")
    big_py = tmp_path / "src_big.py"
    shrink_py = tmp_path / "src_shrink.py"
    rename_ts = tmp_path / "old_module.ts"
    small_py = tmp_path / "small.py"
    data_txt = tmp_path / "big.txt"

    big_py.write_text("\n".join(f"x_{i} = {i}" for i in range(2005)) + "\n", encoding="utf-8")
    shrink_py.write_text("\n".join(f"y_{i} = {i}" for i in range(2020)) + "\n", encoding="utf-8")
    rename_ts.write_text(
        "\n".join(f"const z_{i} = {i};" for i in range(2005)) + "\n", encoding="utf-8"
    )
    small_py.write_text("a = 1\n", encoding="utf-8")
    data_txt.write_text("\n".join(f"row {i}" for i in range(2005)) + "\n", encoding="utf-8")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "initial")

    # Grow >2000 LOC .py file (+3 lines) -> MUST emit advisory ::warning
    big_py.write_text(
        big_py.read_text(encoding="utf-8") + "g1 = 1\ng2 = 2\ng3 = 3\n", encoding="utf-8"
    )
    # Shrink >2000 LOC .py file (-5 lines) -> must NOT warn
    shrink_py.write_text(
        "\n".join(shrink_py.read_text(encoding="utf-8").splitlines()[:-5]) + "\n",
        encoding="utf-8",
    )
    # Pure rename of >2000 LOC .ts file (0 net growth under git diff -M) -> must NOT warn
    _git(tmp_path, "mv", "old_module.ts", "renamed_module.ts")
    # Grow small .py file -> must NOT warn
    small_py.write_text("a = 1\nb = 2\n", encoding="utf-8")
    # Grow >2000 LOC non-code .txt file -> must NOT warn
    data_txt.write_text(data_txt.read_text(encoding="utf-8") + "extra\n", encoding="utf-8")

    warnings = check_local_setup.report_large_file_growth(tmp_path, base_ref="HEAD")
    assert len(warnings) == 1
    assert warnings[0].startswith("::warning file=src_big.py::src_big.py grew by +3 lines")
    assert "now 2008 LOC" in warnings[0]
