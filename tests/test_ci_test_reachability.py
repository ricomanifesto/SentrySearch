"""Every tracked backend, eval, frontend, and surface test must be reached by CI."""

from __future__ import annotations

import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import tomllib

REPO_ROOT = Path(__file__).resolve().parents[1]


def _tracked_files(repo_root: Path = REPO_ROOT) -> list[str]:
    result = subprocess.run(
        ["git", "ls-files"],
        cwd=repo_root,
        check=True,
        capture_output=True,
        text=True,
    )
    return sorted(line.strip() for line in result.stdout.splitlines() if line.strip())


def find_unreached_backend_tests(tracked_files: list[str], pyproject_text: str) -> list[str]:
    """Return tracked test_*.py files outside pytest's configured testpaths."""
    config = tomllib.loads(pyproject_text)
    testpaths = config.get("tool", {}).get("pytest", {}).get("ini_options", {}).get("testpaths", [])
    allowed_prefixes = tuple(f"{entry.rstrip('/')}/" for entry in testpaths)
    unreached: list[str] = []
    for rel in tracked_files:
        pure = PurePosixPath(rel)
        if not (pure.name.startswith("test_") and pure.suffix == ".py"):
            continue
        if pure.parts and pure.parts[0] == "evals":
            continue
        if not rel.startswith(allowed_prefixes):
            unreached.append(rel)
    return unreached


def find_unreached_eval_tests(
    tracked_files: list[str],
    eval_test_source: str,
    makefile_text: str,
) -> list[str]:
    """Return tracked eval test/selftest scripts not exercised by tests/test_task_evals.py or check-evals."""
    unreached: list[str] = []
    for rel in tracked_files:
        pure = PurePosixPath(rel)
        if not (pure.parts and pure.parts[0] == "evals" and pure.suffix == ".py"):
            continue
        if not (pure.name.startswith("test_") or pure.name.startswith("selftest_")):
            continue
        if (
            pure.name in eval_test_source
            and len(pure.parts) >= 3
            and pure.parts[2] in eval_test_source
        ):
            continue
        if rel in eval_test_source or rel in makefile_text:
            continue
        unreached.append(rel)
    return unreached


def find_unreached_frontend_tests(
    tracked_files: list[str],
    frontend_package_json: dict[str, object],
) -> list[str]:
    """Return tracked frontend/dev/**/*.test.{ts,tsx} files not matched by test:experience."""
    scripts = frontend_package_json.get("scripts")
    assert isinstance(scripts, dict)
    experience_cmd = str(scripts.get("test:experience", ""))
    pattern_match = re.search(r'"(dev/\*\*/\*\.test\.\{ts,tsx\})"', experience_cmd)
    unreached: list[str] = []
    for rel in tracked_files:
        if not rel.startswith("frontend/"):
            continue
        sub = rel.removeprefix("frontend/")
        if not re.search(r"\.test\.tsx?$", sub):
            continue
        if pattern_match and sub.startswith("dev/"):
            continue
        unreached.append(rel)
    return unreached


def find_unreached_surface_checks(
    tracked_files: list[str],
    run_surface_checks_source: str,
    surface_contract_source: str,
    frontend_package_json: dict[str, object],
) -> list[str]:
    """Return tracked frontend/dev/check-*-surface.mjs files not invoked by run-surface-checks.mjs."""
    scripts = frontend_package_json.get("scripts")
    assert isinstance(scripts, dict)

    direct_scripts = set(
        re.findall(r"run\(process\.execPath,\s*\['(dev/[^']+)'\]\)", run_surface_checks_source)
    )
    contract_pairs = re.findall(
        r"script:\s*'([^']+)',\s*\n\s*guard:\s*'([^']+)'",
        surface_contract_source,
    )
    reached_via_contract: set[str] = set()
    for script_name, guard_path in contract_pairs:
        script_cmd = str(scripts.get(script_name, ""))
        if script_cmd == f"node {guard_path}":
            reached_via_contract.add(guard_path)

    reached = direct_scripts | reached_via_contract
    unreached: list[str] = []
    for rel in tracked_files:
        if not re.fullmatch(r"frontend/dev/check-.+-surface\.mjs", rel):
            continue
        sub = rel.removeprefix("frontend/")
        if sub not in reached:
            unreached.append(rel)
    return unreached


def test_every_tracked_backend_and_eval_test_is_reached_by_ci() -> None:
    tracked = _tracked_files()
    pyproject_text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    check_local_setup_text = (REPO_ROOT / "dev/check_local_setup.py").read_text(encoding="utf-8")
    makefile_text = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
    eval_test_text = (REPO_ROOT / "tests/test_task_evals.py").read_text(encoding="utf-8")

    assert '"pytest", "--cov", "--cov-report=", "-n", "auto", "tests"' in check_local_setup_text
    assert "uv run --locked python dev/check_local_setup.py tests" in makefile_text
    assert find_unreached_backend_tests(tracked, pyproject_text) == []
    assert find_unreached_eval_tests(tracked, eval_test_text, makefile_text) == []


def test_every_tracked_frontend_test_and_surface_check_is_reached_by_ci() -> None:
    tracked = _tracked_files()
    makefile_text = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
    pkg = json.loads((REPO_ROOT / "frontend/package.json").read_text(encoding="utf-8"))
    run_surface = (REPO_ROOT / "frontend/dev/run-surface-checks.mjs").read_text(encoding="utf-8")
    contract = (REPO_ROOT / "frontend/dev/surface-route-contract.mjs").read_text(encoding="utf-8")

    assert "cd frontend && npm run check:surface-coverage" in makefile_text
    assert "cd frontend && npm test" in makefile_text
    assert pkg["scripts"]["check:surface-coverage"] == "node dev/run-surface-checks.mjs"
    assert "npm run test:experience" in pkg["scripts"]["test"]
    assert find_unreached_frontend_tests(tracked, pkg) == []
    assert find_unreached_surface_checks(tracked, run_surface, contract, pkg) == []


def test_reachability_checks_flag_orphan_tests_and_surface_scripts() -> None:
    pyproject_text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    makefile_text = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
    eval_test_text = (REPO_ROOT / "tests/test_task_evals.py").read_text(encoding="utf-8")
    pkg = json.loads((REPO_ROOT / "frontend/package.json").read_text(encoding="utf-8"))
    run_surface = (REPO_ROOT / "frontend/dev/run-surface-checks.mjs").read_text(encoding="utf-8")
    contract = (REPO_ROOT / "frontend/dev/surface-route-contract.mjs").read_text(encoding="utf-8")

    assert find_unreached_backend_tests(["scripts/test_orphan.py"], pyproject_text) == [
        "scripts/test_orphan.py"
    ]
    assert find_unreached_eval_tests(
        ["evals/tasks/unwired-task/tests/selftest_grader.py"],
        eval_test_text,
        makefile_text,
    ) == ["evals/tasks/unwired-task/tests/selftest_grader.py"]
    assert find_unreached_frontend_tests(["frontend/src/orphan.test.ts"], pkg) == [
        "frontend/src/orphan.test.ts"
    ]
    assert find_unreached_surface_checks(
        ["frontend/dev/check-orphan-surface.mjs"], run_surface, contract, pkg
    ) == ["frontend/dev/check-orphan-surface.mjs"]
