#!/usr/bin/env python3
"""Validate local setup contracts without production credentials."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
LOCAL_API_URL = "http://localhost:8001"
LARGE_FILE_LOC_THRESHOLD = 2000
LARGE_FILE_EXTENSIONS = frozenset({".py", ".ts", ".tsx"})
PYTHON_VALIDATION_PATHS = [
    "run_api.py",
    "src",
    "dev",
    "tests",
]


def read_text(relative_path: str) -> str:
    return (REPO_ROOT / relative_path).read_text(encoding="utf-8")


def require_contains(relative_path: str, expected: str) -> None:
    content = read_text(relative_path)
    if expected not in content:
        raise AssertionError(f"{relative_path} must contain {expected!r}")


def require_not_contains(relative_path: str, unexpected: str) -> None:
    content = read_text(relative_path)
    if unexpected in content:
        raise AssertionError(f"{relative_path} must not contain {unexpected!r}")


def validate_api_url_contract() -> None:
    checks = [
        (".env.example", "PORT=8001"),
        (".env.example", f"NEXT_PUBLIC_API_URL={LOCAL_API_URL}"),
        ("frontend/.env.example", f"NEXT_PUBLIC_API_URL={LOCAL_API_URL}"),
        ("frontend/src/lib/api.ts", f"'{LOCAL_API_URL}'"),
        ("README.md", f"`NEXT_PUBLIC_API_URL={LOCAL_API_URL}`"),
        ("frontend/README.md", f"NEXT_PUBLIC_API_URL={LOCAL_API_URL}"),
    ]
    for relative_path, expected in checks:
        require_contains(relative_path, expected)

    require_not_contains("frontend/README.md", "localhost:8000")
    require_not_contains("frontend/src/lib/api.ts", "localhost:8000")
    require_not_contains("frontend/src/app/page.tsx", "NEXT_PUBLIC_API_URL")
    require_not_contains("frontend/src/app/page.tsx", LOCAL_API_URL)
    require_not_contains("frontend/src/app/page.tsx", "localhost:8000")


def validate_auth_env_contract() -> None:
    for relative_path in [".env.example", "frontend/.env.example"]:
        require_contains(relative_path, "NEXT_PUBLIC_SUPABASE_URL=")
        require_contains(relative_path, "NEXT_PUBLIC_SUPABASE_ANON_KEY=")
    require_contains(".env.example", "SUPABASE_SERVICE_ROLE_KEY=")
    require_contains(".env.example", "SENTRYRUNTIME_LOCAL_URL=")


def validate_python_tooling_contract() -> None:
    require_contains("pyproject.toml", "[dependency-groups]")
    require_contains("pyproject.toml", '"ruff>=')
    require_contains("pyproject.toml", '"black>=')
    require_contains("pyproject.toml", '"ty>=')
    require_contains("pyproject.toml", '"pip-audit>=')
    require_contains("uv.lock", 'name = "ruff"')
    require_contains("uv.lock", 'name = "black"')
    require_contains("uv.lock", 'name = "ty"')
    require_contains("uv.lock", 'name = "pip-audit"')
    require_contains("requirements.txt", "\nhttpx==")
    require_not_contains("requirements.txt", "\nopenai==")

    exported = subprocess.run(
        ["uv", "export", "--frozen", "--no-dev", "--no-hashes", "--no-header"],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    requirements_lines = read_text("requirements.txt").splitlines()
    while requirements_lines and (
        not requirements_lines[0].strip() or requirements_lines[0].lstrip().startswith("#")
    ):
        requirements_lines.pop(0)
    if "\n".join(requirements_lines).strip() != exported:
        raise AssertionError(
            "requirements.txt must match uv.lock; run the export command recorded in its header"
        )


def validate_railway_config_contract() -> None:
    railway_config = json.loads(read_text("railway.json"))
    build_config = railway_config.get("build")
    deploy_config = railway_config.get("deploy")
    if build_config != {"builder": "RAILPACK"}:
        raise AssertionError("railway.json build config must use the current Railpack builder")
    if not isinstance(deploy_config, dict):
        raise AssertionError("railway.json must define deploy config")
    if deploy_config.get("startCommand") != "python run_api.py":
        raise AssertionError("railway.json must start the FastAPI launcher")
    if deploy_config.get("healthcheckPath") != "/api/ready":
        raise AssertionError("railway.json must healthcheck the FastAPI readiness endpoint")
    if deploy_config.get("restartPolicyType") != "ON_FAILURE":
        raise AssertionError("railway.json must restart failed containers")
    if deploy_config.get("restartPolicyMaxRetries") != 10:
        raise AssertionError("railway.json must keep the bounded restart retry policy")


def validate_portfolio_primitives_contract() -> None:
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    from dev.verify_portfolio_primitives import (  # pylint: disable=import-outside-toplevel
        verify_local_pinned_artifacts,
    )

    exit_code = verify_local_pinned_artifacts()
    if exit_code != 0:
        raise AssertionError(
            f"Local portfolio primitives verification failed with exit code {exit_code}"
        )


def run_command(command: list[str]) -> None:
    print(f"Running: {' '.join(command)}", flush=True)
    # The eval harness rejects task folders that hold bytecode. Test workers do not
    # inherit -B, so turn bytecode off for every child process.
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    subprocess.run(command, cwd=REPO_ROOT, env=env, check=True)


def _normalize_numstat_path(raw_path: str) -> str:
    """Resolve git diff -M rename notation (e.g. a/{old => new}/b) to the destination path."""
    path = raw_path.strip()
    if " => " not in path:
        return path
    brace_match = re.search(r"\{([^{}]*?) => ([^{}]*?)\}", path)
    if brace_match:
        resolved = f"{path[:brace_match.start()]}{brace_match.group(2)}{path[brace_match.end():]}"
        return re.sub(r"//+", "/", resolved).lstrip("/")
    return path.split(" => ", 1)[1].strip()


def _resolve_growth_base_ref(repo_root: Path, base_ref: str | None) -> str:
    """Choose the git ref to diff against for advisory large-file growth reporting."""
    if base_ref:
        return base_ref
    for candidate in ("origin/main", "main"):
        probe = subprocess.run(
            ["git", "merge-base", "HEAD", candidate],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
        if probe.returncode == 0 and probe.stdout.strip():
            return probe.stdout.strip()
    return "HEAD"


def report_large_file_growth(
    repo_root: Path = REPO_ROOT,
    *,
    base_ref: str | None = None,
    threshold: int = LARGE_FILE_LOC_THRESHOLD,
) -> list[str]:
    """Emit non-blocking ::warning annotations when >2,000-LOC source files grow."""
    resolved_base = _resolve_growth_base_ref(repo_root, base_ref)
    diff = subprocess.run(
        ["git", "diff", "-M", "--numstat", resolved_base],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if diff.returncode != 0:
        return []

    warnings: list[str] = []
    for line in diff.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        added_raw, deleted_raw, raw_path = parts[0], parts[1], parts[2]
        if added_raw == "-" or deleted_raw == "-":
            continue
        net_growth = int(added_raw) - int(deleted_raw)
        if net_growth <= 0:
            continue
        rel_path = _normalize_numstat_path(raw_path)
        target = repo_root / rel_path
        if target.suffix not in LARGE_FILE_EXTENSIONS or not target.is_file():
            continue
        line_count = len(target.read_text(encoding="utf-8", errors="replace").splitlines())
        if line_count > threshold:
            warning = (
                f"::warning file={rel_path}::{rel_path} grew by +{net_growth} lines "
                f"(now {line_count} LOC, advisory threshold {threshold} LOC); "
                "consider extracting cohesive modules."
            )
            warnings.append(warning)
            print(warning, flush=True)
    return warnings


def check_static() -> None:
    validate_api_url_contract()
    validate_auth_env_contract()
    validate_python_tooling_contract()
    validate_railway_config_contract()
    validate_portfolio_primitives_contract()

    run_command(["ruff", "check", *PYTHON_VALIDATION_PATHS])
    run_command(["black", "--check", *PYTHON_VALIDATION_PATHS])
    run_command(["ty", "check", *PYTHON_VALIDATION_PATHS])
    run_command(["mypy", "--cache-dir", os.devnull])
    run_command(["vulture", "run_api.py", "src", "dev", "--min-confidence", "90"])
    run_command(["bandit", "-q", "-ll", "-r", "run_api.py", "src"])
    run_command(["pip-audit", "--local"])
    report_large_file_growth()


async def check_tests() -> None:
    run_command([sys.executable, "-B", "-m", "dev.openapi"])
    run_command(
        [sys.executable, "-B", "-m", "pytest", "--cov", "--cov-report=", "-n", "auto", "tests"]
    )
    run_command([sys.executable, "-B", "-m", "coverage", "report"])
    sys.path.insert(0, str(REPO_ROOT))
    from dev.smoke_api import run_checks  # pylint: disable=import-outside-toplevel

    await run_checks()


async def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("part", nargs="?", choices=["static", "tests"], help="default: both")
    part = parser.parse_args().part
    if part != "tests":
        check_static()
    if part != "static":
        await check_tests()
    print("Local setup contract checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
