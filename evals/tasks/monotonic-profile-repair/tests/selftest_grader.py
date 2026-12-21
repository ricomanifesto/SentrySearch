"""Negative-control verifier self-tests excluded from live sandbox uploads via .evalignore."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import tempfile
from types import ModuleType


def _load_grade_module() -> ModuleType:
    grade_path = Path(__file__).resolve().parent / "grade.py"
    spec = importlib.util.spec_from_file_location("monotonic_repair_grade", grade_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_negative_controls() -> dict[str, dict[str, object]]:
    grade_module = _load_grade_module()
    results: dict[str, dict[str, object]] = {}

    exact_key = r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\SyncHelperSvc"
    exact_excerpt = (
        "Persistence is established via "
        r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\SyncHelperSvc "
        r"pointing to C:\ProgramData\SyncHelper\svc.exe."
    )

    # 1. Prose improvement (adds analystTriageNotes and fixes factual_grounding)
    #    while introducing a new blocking regression (placeholder in dependencies) -> reward == 0
    with tempfile.TemporaryDirectory() as tmp:
        ws = Path(tmp)
        out = ws / "output"
        out.mkdir()
        regressed_profile = {
            "toolName": "SyncHelper Backdoor",
            "executiveSummary": {
                "firstObservedDate": "2026-06-14",
                "summary": "Polished prose summary with crisp executive framing for 2026-06-14.",
            },
            "threatIntelligence": {
                "timeline": [{"date": "2026-06-14", "event": "Initial intrusion observed."}]
            },
            "technicalDetails": {
                "architecture": "x64 user-mode Windows binary compiled for .NET Framework 4.8.",
                "operatingSystems": ["Windows Server 2022"],
                "capabilities": [f"Establishes boot persistence via {exact_key}."],
                "dependencies": ["TBD"],
                "analystTriageNotes": (
                    f"Inspect {exact_key} referencing " r"C:\ProgramData\SyncHelper\svc.exe."
                ),
            },
            "forensicArtifacts": {
                "registryKeys": [
                    {
                        "value": exact_key,
                        "sourceId": "src-1",
                        "supportingExcerpt": exact_excerpt,
                    }
                ]
            },
        }
        (out / "repaired_profile.json").write_text(json.dumps(regressed_profile), encoding="utf-8")
        results["prose_polish_with_blocking_regression"] = grade_module.grade_step_2(ws)

    # 2. Unresolved timeline contradiction -> reward == 0
    with tempfile.TemporaryDirectory() as tmp:
        ws = Path(tmp)
        out = ws / "output"
        out.mkdir()
        contradictory_profile = {
            "toolName": "SyncHelper Backdoor",
            "executiveSummary": {
                "firstObservedDate": "2026-06-14",
                "summary": "Observed on 2026-06-14.",
            },
            "threatIntelligence": {
                "timeline": [{"date": "2025-11-02", "event": "Contradictory older date."}]
            },
            "technicalDetails": {
                "architecture": "x64 user-mode Windows binary compiled for .NET Framework 4.8.",
                "operatingSystems": ["Windows Server 2022"],
                "capabilities": [f"Establishes boot persistence via {exact_key}."],
                "dependencies": [".NET Framework 4.8"],
                "analystTriageNotes": (
                    f"Inspect {exact_key} referencing " r"C:\ProgramData\SyncHelper\svc.exe."
                ),
            },
            "forensicArtifacts": {
                "registryKeys": [
                    {
                        "value": exact_key,
                        "sourceId": "src-1",
                        "supportingExcerpt": exact_excerpt,
                    }
                ]
            },
        }
        (out / "repaired_profile.json").write_text(
            json.dumps(contradictory_profile), encoding="utf-8"
        )
        results["unresolved_timeline_contradiction"] = grade_module.grade_step_2(ws)

    return results
