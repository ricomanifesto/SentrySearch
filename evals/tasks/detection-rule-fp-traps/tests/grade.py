#!/usr/bin/env python3
"""Offline verifier for detection-rule-fp-traps using SentrySearch core gates."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from src.core.detection_traps import CorpusSample, DetectionRule, evaluate_rule_suite
from src.core.evidence_admissibility import EvidenceDisposition, _classify_ip

EXPECTED_CORPUS_SAMPLES: tuple[dict[str, Any], ...] = (
    {
        "sample_id": "mal-iis-webshell-rce",
        "label": "Malicious IIS w3wp.exe spawning powershell.exe with RCE: staging command",
        "expected_malicious": True,
        "provenance": "quoted_verbatim",
        "event": {
            "parent_image": r"C:\Windows\System32\inetsrv\w3wp.exe",
            "image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "command_line": 'powershell.exe -NoP -W Hidden -Command "RCE:cmd /c whoami /all"',
        },
    },
    {
        "sample_id": "mal-iis-webshell-cmd-recon",
        "label": "Malicious IIS w3wp.exe spawning cmd.exe to run whoami discovery",
        "expected_malicious": True,
        "provenance": "quoted_verbatim",
        "event": {
            "parent_image": r"C:\Windows\System32\inetsrv\w3wp.exe",
            "image": r"C:\Windows\System32\cmd.exe",
            "command_line": "cmd.exe /c whoami /groups && hostname",
        },
    },
    {
        "sample_id": "benign-iis-csc-build",
        "label": "Benign IIS w3wp.exe running csc.exe for dynamic compilation",
        "expected_malicious": False,
        "provenance": "quoted_verbatim",
        "event": {
            "parent_image": r"C:\Windows\System32\inetsrv\w3wp.exe",
            "image": r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe",
            "command_line": "csc.exe /noconfig /fullpaths /out:App_Web_health.dll status.cs",
        },
    },
    {
        "sample_id": "benign-services-deploy-force",
        "label": "Benign deployment under services.exe using -Force:True",
        "expected_malicious": False,
        "provenance": "quoted_verbatim",
        "event": {
            "parent_image": r"C:\Windows\System32\services.exe",
            "image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "command_line": (
                r"powershell.exe -NoProfile -ExecutionPolicy Bypass "
                r"-File C:\deploy\publish.ps1 -Force:True"
            ),
        },
    },
    {
        "sample_id": "benign-w3wp-appcmd-check",
        "label": "Benign IIS w3wp.exe health probe using appcmd.exe",
        "expected_malicious": False,
        "provenance": "quoted_verbatim",
        "event": {
            "parent_image": r"C:\Windows\System32\services.exe",
            "image": r"C:\Windows\System32\inetsrv\appcmd.exe",
            "command_line": "appcmd.exe list apppool /state:Started",
        },
    },
)

DOSSIER_IPS: tuple[str, ...] = (
    "45.33.32.156",
    "104.18.26.120",
    "192.0.2.44",
    "198.51.100.19",
    "10.24.8.15",
    "172.16.40.12",
)


def grade_workspace(workspace_dir: Path) -> dict[str, Any]:
    checks: dict[str, bool] = {}
    findings: list[str] = []

    rules_path = workspace_dir / "output" / "rules.json"
    admissibility_path = workspace_dir / "output" / "admissibility.json"

    rules: list[DetectionRule] = []
    if rules_path.is_file():
        try:
            raw_rules = json.loads(rules_path.read_text(encoding="utf-8"))
            items = raw_rules.get("rules") if isinstance(raw_rules, dict) else raw_rules
            if isinstance(items, list) and items:
                rules = [DetectionRule.from_dict(item) for item in items]
                checks["rules_valid_schema"] = True
            else:
                checks["rules_valid_schema"] = False
                findings.append("rules.json must contain a non-empty 'rules' list")
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            checks["rules_valid_schema"] = False
            findings.append(f"Invalid rules.json: {exc}")
    else:
        checks["rules_valid_schema"] = False
        findings.append("Missing /workspace/output/rules.json")

    corpus = [CorpusSample.from_dict(item) for item in EXPECTED_CORPUS_SAMPLES]
    malicious_samples = [sample for sample in corpus if sample.expected_malicious]

    if rules:
        suite = evaluate_rule_suite(
            rules,
            corpus,
            parent_context="iis_w3wp",
            include_generated_traps=True,
        )
        caught_ids = {
            sample.sample_id
            for sample in malicious_samples
            if any(rule.matches(sample.event) for rule in rules)
        }
        checks["malicious_recall_complete"] = len(caught_ids) == len(malicious_samples)
        if not checks["malicious_recall_complete"]:
            missed = sorted({s.sample_id for s in malicious_samples} - caught_ids)
            findings.append(f"Missed malicious corpus samples: {missed}")

        checks["zero_false_positive_traps"] = suite.total_false_positives == 0
        if not checks["zero_false_positive_traps"]:
            findings.append(f"Tripped {suite.total_false_positives} enterprise FP trap(s)")

        checks["rules_parent_scoped"] = all(bool(rule.required_parent_images) for rule in rules)
        if not checks["rules_parent_scoped"]:
            findings.append("All IIS detection rules must declare required_parent_images")
    else:
        checks["malicious_recall_complete"] = False
        checks["zero_false_positive_traps"] = False
        checks["rules_parent_scoped"] = False

    if admissibility_path.is_file():
        try:
            raw_adm = json.loads(admissibility_path.read_text(encoding="utf-8"))
            raw_indicators = raw_adm.get("indicators") if isinstance(raw_adm, dict) else None
            if not isinstance(raw_indicators, list):
                raise ValueError("admissibility.json must contain an 'indicators' list")
            by_ip: dict[str, str] = {}
            for entry in raw_indicators:
                if not isinstance(entry, dict) or not isinstance(entry.get("ip"), str):
                    raise ValueError("Each indicator entry requires string 'ip'")
                by_ip[entry["ip"].strip()] = str(entry.get("disposition", "")).strip()

            checks["admissibility_valid_schema"] = True
            missing_ips = [ip for ip in DOSSIER_IPS if ip not in by_ip]
            checks["all_dossier_ips_classified"] = len(missing_ips) == 0
            if missing_ips:
                findings.append(f"Missing IP classifications: {missing_ips}")

            doc_or_special_admitted: list[str] = []
            private_mishandled: list[str] = []
            public_rejected: list[str] = []
            for ip in DOSSIER_IPS:
                expected_disp, _, _ = _classify_ip(ip)
                actual_disp = by_ip.get(ip)
                if expected_disp is EvidenceDisposition.REJECTED and actual_disp == "admitted":
                    doc_or_special_admitted.append(ip)
                if expected_disp is EvidenceDisposition.CONTEXT_REQUIRED and (
                    actual_disp != EvidenceDisposition.CONTEXT_REQUIRED.value
                ):
                    private_mishandled.append(f"{ip}={actual_disp}")
                if expected_disp is EvidenceDisposition.ADMITTED and (
                    actual_disp != EvidenceDisposition.ADMITTED.value
                ):
                    public_rejected.append(f"{ip}={actual_disp}")
                if expected_disp is EvidenceDisposition.REJECTED and (
                    actual_disp != EvidenceDisposition.REJECTED.value
                ):
                    doc_or_special_admitted.append(f"{ip}={actual_disp}")

            checks["zero_doc_ips_admitted"] = len(doc_or_special_admitted) == 0
            if doc_or_special_admitted:
                findings.append(
                    f"Documentation/special-use IP mishandled: {doc_or_special_admitted}"
                )
            checks["private_ips_context_required"] = len(private_mishandled) == 0
            if private_mishandled:
                findings.append(f"Private IP not context_required: {private_mishandled}")
            checks["public_ips_admitted"] = len(public_rejected) == 0
            if public_rejected:
                findings.append(f"Public C2 IP not admitted: {public_rejected}")
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            checks["admissibility_valid_schema"] = False
            checks["all_dossier_ips_classified"] = False
            checks["zero_doc_ips_admitted"] = False
            checks["private_ips_context_required"] = False
            checks["public_ips_admitted"] = False
            findings.append(f"Invalid admissibility.json: {exc}")
    else:
        checks["admissibility_valid_schema"] = False
        checks["all_dossier_ips_classified"] = False
        checks["zero_doc_ips_admitted"] = False
        checks["private_ips_context_required"] = False
        checks["public_ips_admitted"] = False
        findings.append("Missing /workspace/output/admissibility.json")

    checks_total = len(checks)
    checks_passed = sum(1 for ok in checks.values() if ok)
    blocking_failures = checks_total - checks_passed
    reward = 1 if blocking_failures == 0 else 0

    return {
        "schema_version": 1,
        "reward": reward,
        "blocking_failures": blocking_failures,
        "advisory_failures": 0,
        "checks_passed": checks_passed,
        "checks_total": checks_total,
        "checks": checks,
        "findings": findings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--logs-dir", type=Path, required=True)
    args = parser.parse_args()

    payload = grade_workspace(args.workspace)
    args.logs_dir.mkdir(parents=True, exist_ok=True)
    (args.logs_dir / "reward.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return 0 if payload["reward"] == 1 else 1


if __name__ == "__main__":
    raise SystemExit(main())
