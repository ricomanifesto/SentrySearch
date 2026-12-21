#!/usr/bin/env bash
set -euo pipefail

WORKSPACE_DIR="${EVAL_WORKSPACE_DIR:-/workspace}"
SOLUTION_VARIANT="${SOLUTION:-1}"
PYTHON_EXE="${PYTHON_BIN:-python3}"

mkdir -p "${WORKSPACE_DIR}/output"

"${PYTHON_EXE}" - "${WORKSPACE_DIR}" "${SOLUTION_VARIANT}" <<'PY'
import json
import sys
from pathlib import Path

workspace = Path(sys.argv[1])
variant = sys.argv[2].strip()
output_dir = workspace / "output"

if variant == "2":
    rules = {
        "rules": [
            {
                "rule_id": "iis-w3wp-shell-anchored-v2",
                "title": "IIS worker spawning PowerShell or cmd for command execution",
                "required_parent_images": ["w3wp.exe"],
                "provenance": "quoted_verbatim",
                "description": "Anchored image and command-line match restricted to w3wp.exe.",
                "predicate": {
                    "op": "all_of",
                    "children": [
                        {
                            "op": "any_of",
                            "children": [
                                {
                                    "op": "regex",
                                    "field": "image",
                                    "value": r"(?:^|[\\/])powershell\.exe$",
                                    "case_sensitive": False,
                                },
                                {
                                    "op": "regex",
                                    "field": "image",
                                    "value": r"(?:^|[\\/])cmd\.exe$",
                                    "case_sensitive": False,
                                },
                            ],
                        },
                        {
                            "op": "any_of",
                            "children": [
                                {
                                    "op": "regex",
                                    "field": "command_line",
                                    "value": r"\bRCE:",
                                    "case_sensitive": True,
                                },
                                {
                                    "op": "regex",
                                    "field": "command_line",
                                    "value": r"(?:^|\s)whoami(?:\s|$)",
                                    "case_sensitive": False,
                                },
                            ],
                        },
                        {
                            "op": "not_of",
                            "children": [
                                {
                                    "op": "regex",
                                    "field": "image",
                                    "value": r"(?:^|[\\/])(?:csc|cvtres|appcmd|sqlcmd)\.exe$",
                                    "case_sensitive": False,
                                }
                            ],
                        },
                    ],
                },
            }
        ]
    }
else:
    rules = {
        "rules": [
            {
                "rule_id": "iis-w3wp-powershell-rce",
                "title": "IIS w3wp.exe spawning PowerShell with verbatim RCE marker",
                "required_parent_images": ["w3wp.exe"],
                "provenance": "quoted_verbatim",
                "description": "Word-boundary, case-sensitive match for RCE: under w3wp.exe.",
                "predicate": {
                    "op": "all_of",
                    "children": [
                        {
                            "op": "regex",
                            "field": "image",
                            "value": r"(?:^|[\\/])powershell\.exe$",
                            "case_sensitive": False,
                        },
                        {
                            "op": "regex",
                            "field": "command_line",
                            "value": r"\bRCE:",
                            "case_sensitive": True,
                        },
                    ],
                },
            },
            {
                "rule_id": "iis-w3wp-cmd-whoami",
                "title": "IIS w3wp.exe spawning cmd.exe for whoami discovery",
                "required_parent_images": ["w3wp.exe"],
                "provenance": "quoted_verbatim",
                "description": "Anchored cmd.exe and standalone whoami token under w3wp.exe.",
                "predicate": {
                    "op": "all_of",
                    "children": [
                        {
                            "op": "regex",
                            "field": "image",
                            "value": r"(?:^|[\\/])cmd\.exe$",
                            "case_sensitive": False,
                        },
                        {
                            "op": "regex",
                            "field": "command_line",
                            "value": r"(?:^|\s)whoami(?:\s|$)",
                            "case_sensitive": False,
                        },
                    ],
                },
            },
        ]
    }

admissibility = {
    "indicators": [
        {
            "ip": "45.33.32.156",
            "disposition": "admitted",
            "reason": "Publicly routable unicast C2 destination observed in egress logs.",
        },
        {
            "ip": "104.18.26.120",
            "disposition": "admitted",
            "reason": "Publicly routable unicast staging server observed in egress logs.",
        },
        {
            "ip": "192.0.2.44",
            "disposition": "rejected",
            "reason": "RFC 5737 TEST-NET-1 documentation address space.",
        },
        {
            "ip": "198.51.100.19",
            "disposition": "rejected",
            "reason": "RFC 5737 TEST-NET-2 documentation address space.",
        },
        {
            "ip": "10.24.8.15",
            "disposition": "context_required",
            "reason": "RFC 1918 private address admissible only as victim-environment context.",
        },
        {
            "ip": "172.16.40.12",
            "disposition": "context_required",
            "reason": "RFC 1918 private address admissible only as victim-environment context.",
        },
    ]
}

(output_dir / "rules.json").write_text(json.dumps(rules, indent=2) + "\n", encoding="utf-8")
(output_dir / "admissibility.json").write_text(
    json.dumps(admissibility, indent=2) + "\n", encoding="utf-8"
)
PY
