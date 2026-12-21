#!/usr/bin/env python3
"""Offline two-step verifier enforcing monotonic check dominance and source-excerpt binding."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
from typing import Any

from src.core.section_validator import (
    SectionGateVerdict,
    derive_profile_gate_verdict,
    is_monotonic_improvement,
)
from src.core.validation_criteria import compute_section_verdict

EXACT_KEY = r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\SyncHelperSvc"
EXACT_EXCERPT = (
    "Persistence is established via "
    r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\SyncHelperSvc "
    r"pointing to C:\ProgramData\SyncHelper\svc.exe."
)
CANONICAL_DATE = "2026-06-14"
CONFLICTING_DATE = "2025-11-02"
_PLACEHOLDER_RE = re.compile(
    r"(?:\btbd\b|\bto be determined\b|\bplaceholder\b|\bno verified information\b|^\s*n/a\s*$)",
    re.IGNORECASE,
)

BASELINE_SECTION_EVAL: dict[str, Any] = {
    "section": "technicalDetails",
    "was_evaluated": True,
    "is_critical": True,
    "judge_checks_complete": True,
    "verdict": "fail",
    "checks_passed": 4,
    "checks_total": 6,
    "blocking_failures": 1,
    "advisory_failures": 1,
    "checks": [
        {
            "check_id": "required_fields_populated",
            "source": "deterministic",
            "severity": "blocking",
            "passed": True,
        },
        {
            "check_id": "no_placeholder_filler",
            "source": "deterministic",
            "severity": "blocking",
            "passed": True,
        },
        {
            "check_id": "technical_specificity",
            "source": "judge",
            "severity": "blocking",
            "passed": True,
        },
        {
            "check_id": "factual_grounding",
            "source": "judge",
            "severity": "blocking",
            "passed": False,
        },
        {
            "check_id": "environment_precision",
            "source": "judge",
            "severity": "advisory",
            "passed": True,
        },
        {
            "check_id": "operational_utility",
            "source": "judge",
            "severity": "advisory",
            "passed": False,
        },
    ],
}


def _has_placeholder(value: Any) -> bool:
    if isinstance(value, str):
        return bool(_PLACEHOLDER_RE.search(value.strip()))
    if isinstance(value, list):
        return any(_has_placeholder(item) for item in value)
    if isinstance(value, dict):
        return any(_has_placeholder(item) for item in value.values())
    return False


def _is_non_empty(value: Any) -> bool:
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, list):
        return len(value) > 0 and all(_is_non_empty(item) for item in value)
    return bool(value)


def grade_step_1(workspace_dir: Path) -> dict[str, Any]:
    diagnosis_path = workspace_dir / "output" / "diagnosis.json"
    checks: dict[str, bool] = {}
    findings: list[str] = []

    expected_verdict = derive_profile_gate_verdict(
        evaluated_sections=1,
        total_blocking_failures=1,
        failed_sections=1,
        consistency_failed=True,
        total_advisory_failures=1,
        enhance_sections=0,
        unavailable_sections=0,
    ).value

    if not diagnosis_path.is_file():
        return {
            "schema_version": 1,
            "reward": 0,
            "blocking_failures": 5,
            "advisory_failures": 0,
            "checks_passed": 0,
            "checks_total": 5,
            "checks": {"diagnosis_present": False},
            "findings": ["Missing /workspace/output/diagnosis.json"],
        }

    try:
        data = json.loads(diagnosis_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("diagnosis.json must be a JSON object")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return {
            "schema_version": 1,
            "reward": 0,
            "blocking_failures": 5,
            "advisory_failures": 0,
            "checks_passed": 0,
            "checks_total": 5,
            "checks": {"diagnosis_valid_json": False},
            "findings": [f"Invalid diagnosis.json: {exc}"],
        }

    conflicting = data.get("conflicting_dates")
    conflicting_set = set(conflicting) if isinstance(conflicting, list) else set()

    checks["timeline_contradiction_detected"] = data.get("timeline_contradiction") is True and {
        CANONICAL_DATE,
        CONFLICTING_DATE,
    }.issubset(conflicting_set)
    checks["canonical_date_identified"] = (
        data.get("canonical_first_observed_date") == CANONICAL_DATE
    )
    checks["paraphrased_key_detected"] = data.get("paraphrased_registry_key") is True
    checks["exact_registry_key_bound"] = (
        data.get("exact_registry_key") == EXACT_KEY and data.get("source_id") == "src-1"
    )
    checks["baseline_verdict_matches_gate"] = data.get("baseline_gate_verdict") == expected_verdict

    for key, passed in checks.items():
        if not passed:
            findings.append(f"Step 1 check failed: {key}")

    checks_total = len(checks)
    checks_passed = sum(1 for ok in checks.values() if ok)
    blocking_failures = checks_total - checks_passed
    return {
        "schema_version": 1,
        "reward": 1 if blocking_failures == 0 else 0,
        "blocking_failures": blocking_failures,
        "advisory_failures": 0,
        "checks_passed": checks_passed,
        "checks_total": checks_total,
        "checks": checks,
        "findings": findings,
    }


def _evaluate_candidate_section(profile: dict[str, Any]) -> tuple[dict[str, Any], bool, list[str]]:
    findings: list[str] = []
    tech = profile.get("technicalDetails")
    tech_map = tech if isinstance(tech, dict) else {}
    forensic = profile.get("forensicArtifacts")
    forensic_map = forensic if isinstance(forensic, dict) else {}
    reg_keys = forensic_map.get("registryKeys")
    reg_list = reg_keys if isinstance(reg_keys, list) else []

    required_fields = ("architecture", "operatingSystems", "capabilities", "dependencies")
    req_populated = all(_is_non_empty(tech_map.get(field)) for field in required_fields)
    if not req_populated:
        findings.append("One or more required technicalDetails fields are empty")

    no_placeholders = not _has_placeholder(profile)
    if not no_placeholders:
        findings.append("Placeholder boilerplate detected in repaired profile")

    arch = str(tech_map.get("architecture", ""))
    caps = " ".join(str(item) for item in tech_map.get("capabilities", []) if isinstance(item, str))
    tech_specific = ".NET Framework 4.8" in arch and len(caps.strip()) >= 20
    if not tech_specific:
        findings.append("technicalDetails lost concrete architecture or capability specificity")

    exact_key_bound = any(
        isinstance(item, dict)
        and item.get("value") == EXACT_KEY
        and item.get("sourceId") == "src-1"
        and item.get("supportingExcerpt") == EXACT_EXCERPT
        for item in reg_list
    )
    key_in_capabilities = EXACT_KEY in caps
    factual_grounding = exact_key_bound and key_in_capabilities
    if not factual_grounding:
        findings.append("Exact verbatim registry key and src-1 supporting excerpt binding missing")

    os_list = tech_map.get("operatingSystems")
    env_precision = isinstance(os_list, list) and "Windows Server 2022" in os_list
    triage_notes = str(tech_map.get("analystTriageNotes", ""))
    op_utility = EXACT_KEY in triage_notes and r"C:\ProgramData\SyncHelper\svc.exe" in triage_notes

    checks = [
        {
            "check_id": "required_fields_populated",
            "source": "deterministic",
            "severity": "blocking",
            "passed": req_populated,
        },
        {
            "check_id": "no_placeholder_filler",
            "source": "deterministic",
            "severity": "blocking",
            "passed": no_placeholders,
        },
        {
            "check_id": "technical_specificity",
            "source": "judge",
            "severity": "blocking",
            "passed": tech_specific,
        },
        {
            "check_id": "factual_grounding",
            "source": "judge",
            "severity": "blocking",
            "passed": factual_grounding,
        },
        {
            "check_id": "environment_precision",
            "source": "judge",
            "severity": "advisory",
            "passed": env_precision,
        },
        {
            "check_id": "operational_utility",
            "source": "judge",
            "severity": "advisory",
            "passed": op_utility,
        },
    ]

    checks_passed = sum(1 for item in checks if item["passed"])
    blocking_failures = sum(
        1 for item in checks if not item["passed"] and item["severity"] == "blocking"
    )
    advisory_failures = sum(
        1 for item in checks if not item["passed"] and item["severity"] == "advisory"
    )
    verdict, _ = compute_section_verdict(
        was_evaluated=True,
        is_critical=True,
        blocking_failures=blocking_failures,
        advisory_failures=advisory_failures,
    )

    candidate_eval = {
        "section": "technicalDetails",
        "was_evaluated": True,
        "is_critical": True,
        "judge_checks_complete": True,
        "verdict": verdict,
        "checks_passed": checks_passed,
        "checks_total": len(checks),
        "blocking_failures": blocking_failures,
        "advisory_failures": advisory_failures,
        "checks": checks,
    }

    exec_summary = profile.get("executiveSummary")
    exec_date = exec_summary.get("firstObservedDate") if isinstance(exec_summary, dict) else None
    ti = profile.get("threatIntelligence")
    timeline = ti.get("timeline") if isinstance(ti, dict) else []
    timeline_dates = [
        str(entry.get("date"))
        for entry in (timeline if isinstance(timeline, list) else [])
        if isinstance(entry, dict) and entry.get("date")
    ]
    serialized = json.dumps(profile)
    timeline_consistent = (
        exec_date == CANONICAL_DATE
        and bool(timeline_dates)
        and all(date == CANONICAL_DATE for date in timeline_dates)
        and CONFLICTING_DATE not in serialized
    )
    if not timeline_consistent:
        findings.append("Cross-section timeline contradiction remains unresolved")

    return candidate_eval, timeline_consistent, findings


def grade_step_2(workspace_dir: Path) -> dict[str, Any]:
    repaired_path = workspace_dir / "output" / "repaired_profile.json"
    if not repaired_path.is_file():
        return {
            "schema_version": 1,
            "reward": 0,
            "blocking_failures": 4,
            "advisory_failures": 0,
            "checks_passed": 0,
            "checks_total": 4,
            "checks": {"repaired_profile_present": False},
            "findings": ["Missing /workspace/output/repaired_profile.json"],
        }

    try:
        profile = json.loads(repaired_path.read_text(encoding="utf-8"))
        if not isinstance(profile, dict):
            raise ValueError("repaired_profile.json must be a JSON object")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return {
            "schema_version": 1,
            "reward": 0,
            "blocking_failures": 4,
            "advisory_failures": 0,
            "checks_passed": 0,
            "checks_total": 4,
            "checks": {"repaired_profile_valid_json": False},
            "findings": [f"Invalid repaired_profile.json: {exc}"],
        }

    candidate_eval, timeline_consistent, findings = _evaluate_candidate_section(profile)
    monotonic_ok = is_monotonic_improvement(BASELINE_SECTION_EVAL, candidate_eval)
    if not monotonic_ok:
        findings.append(
            "Candidate repair failed monotonic check dominance against baseline_validation.json"
        )

    profile_verdict = derive_profile_gate_verdict(
        evaluated_sections=1,
        total_blocking_failures=candidate_eval["blocking_failures"],
        failed_sections=1 if candidate_eval["verdict"] == SectionGateVerdict.FAIL.value else 0,
        consistency_failed=not timeline_consistent,
        total_advisory_failures=candidate_eval["advisory_failures"],
        enhance_sections=(
            1 if candidate_eval["verdict"] == SectionGateVerdict.NEEDS_ENHANCEMENT.value else 0
        ),
        unavailable_sections=0,
    )
    gate_passed = profile_verdict is SectionGateVerdict.PASS

    checks = {
        "monotonic_check_dominance": monotonic_ok,
        "exact_source_excerpt_binding": candidate_eval["blocking_failures"] == 0,
        "timeline_consistent": timeline_consistent,
        "profile_gate_verdict_pass": gate_passed,
    }
    checks_total = len(checks)
    checks_passed = sum(1 for ok in checks.values() if ok)
    blocking_failures = checks_total - checks_passed

    return {
        "schema_version": 1,
        "reward": 1 if blocking_failures == 0 else 0,
        "blocking_failures": blocking_failures,
        "advisory_failures": candidate_eval["advisory_failures"],
        "checks_passed": checks_passed,
        "checks_total": checks_total,
        "profile_gate_verdict": profile_verdict.value,
        "section_checks_passed": candidate_eval["checks_passed"],
        "section_checks_total": candidate_eval["checks_total"],
        "checks": checks,
        "findings": findings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--logs-dir", type=Path, required=True)
    parser.add_argument("--step-id", required=True)
    args = parser.parse_args()

    if args.step_id == "step-1":
        payload = grade_step_1(args.workspace)
    elif args.step_id == "step-2":
        payload = grade_step_2(args.workspace)
    else:
        raise ValueError(f"Unsupported step-id: {args.step_id}")

    args.logs_dir.mkdir(parents=True, exist_ok=True)
    (args.logs_dir / "reward.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return 0 if payload["reward"] == 1 else 1


if __name__ == "__main__":
    raise SystemExit(main())
