"""CI and the service image must install with the same uv release."""

from __future__ import annotations

from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]


def test_ci_uses_the_uv_release_that_builds_the_service_image() -> None:
    workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    installer = (ROOT / "container/build-requirements.txt").read_text(encoding="utf-8")
    setup_steps = workflow.split("- uses: astral-sh/setup-uv@")[1:]
    ci_versions = {
        version
        for step in setup_steps
        for version in re.findall(r'^          version: "([^"]+)"$', step.split("- uses:")[0], re.M)
    }
    image_versions = set(re.findall(r"^uv==(\S+)", installer, re.M))
    assert setup_steps and len(image_versions) == 1
    assert ci_versions == image_versions
