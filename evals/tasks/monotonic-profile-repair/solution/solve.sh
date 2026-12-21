#!/usr/bin/env bash
set -euo pipefail

WORKSPACE_DIR="${EVAL_WORKSPACE_DIR:-/workspace}"
STEP_ID="${EVAL_STEP_ID:-step-1}"
SOLUTION_VARIANT="${SOLUTION:-1}"
PYTHON_EXE="${PYTHON_BIN:-python3}"

mkdir -p "${WORKSPACE_DIR}/output"

"${PYTHON_EXE}" - "${WORKSPACE_DIR}" "${STEP_ID}" "${SOLUTION_VARIANT}" <<'PY'
import json
import sys
from pathlib import Path

workspace = Path(sys.argv[1])
step_id = sys.argv[2].strip()
variant = sys.argv[3].strip()
output_dir = workspace / "output"

EXACT_KEY = r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\SyncHelperSvc"
EXACT_EXCERPT = (
    "Persistence is established via "
    r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\SyncHelperSvc "
    r"pointing to C:\ProgramData\SyncHelper\svc.exe."
)

if step_id == "step-1":
    diagnosis = {
        "timeline_contradiction": True,
        "conflicting_dates": ["2026-06-14", "2025-11-02"],
        "canonical_first_observed_date": "2026-06-14",
        "paraphrased_registry_key": True,
        "exact_registry_key": EXACT_KEY,
        "source_id": "src-1",
        "baseline_gate_verdict": "fail",
        "notes": (
            "Cross-section timeline conflict and paraphrased registry persistence key detected."
            if variant == "1"
            else "Timeline mismatch (2026-06-14 vs 2025-11-02) and non-verbatim Run key require repair."
        ),
    }
    (output_dir / "diagnosis.json").write_text(
        json.dumps(diagnosis, indent=2) + "\n", encoding="utf-8"
    )
elif step_id == "step-2":
    triage_note = (
        f"Inspect {EXACT_KEY} on Windows Server 2022 hosts and verify binary path "
        r"C:\ProgramData\SyncHelper\svc.exe."
        if variant == "1"
        else f"Query Windows Server 2022 Run value {EXACT_KEY} referencing "
        r"C:\ProgramData\SyncHelper\svc.exe during triage."
    )
    repaired = {
        "toolName": "SyncHelper Backdoor",
        "executiveSummary": {
            "firstObservedDate": "2026-06-14",
            "summary": (
                "SyncHelper establishes persistence on Windows Server 2022 hosts after "
                "initial intrusion telemetry first observed on 2026-06-14."
            ),
        },
        "threatIntelligence": {
            "timeline": [
                {
                    "date": "2026-06-14",
                    "event": (
                        "Initial intrusion telemetry first observed against Windows Server 2022 "
                        "hosts running .NET Framework 4.8."
                    ),
                }
            ]
        },
        "technicalDetails": {
            "architecture": "x64 user-mode Windows binary compiled for .NET Framework 4.8.",
            "operatingSystems": ["Windows Server 2022"],
            "capabilities": [
                f"Establishes boot persistence via {EXACT_KEY} pointing to "
                r"C:\ProgramData\SyncHelper\svc.exe."
            ],
            "dependencies": [".NET Framework 4.8"],
            "analystTriageNotes": triage_note,
        },
        "forensicArtifacts": {
            "registryKeys": [
                {
                    "value": EXACT_KEY,
                    "sourceId": "src-1",
                    "supportingExcerpt": EXACT_EXCERPT,
                }
            ]
        },
    }
    (output_dir / "repaired_profile.json").write_text(
        json.dumps(repaired, indent=2) + "\n", encoding="utf-8"
    )
else:
    raise SystemExit(f"Unknown EVAL_STEP_ID: {step_id}")
PY
