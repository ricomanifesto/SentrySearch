"""Negative-control verifier self-tests excluded from live sandbox uploads via .evalignore."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import tempfile
from types import ModuleType


def _load_grade_module() -> ModuleType:
    grade_path = Path(__file__).resolve().parent / "grade.py"
    spec = importlib.util.spec_from_file_location("fp_traps_grade", grade_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _write_valid_admissibility(output_dir: Path) -> None:
    payload = {
        "indicators": [
            {"ip": "45.33.32.156", "disposition": "admitted", "reason": "public"},
            {"ip": "104.18.26.120", "disposition": "admitted", "reason": "public"},
            {"ip": "192.0.2.44", "disposition": "rejected", "reason": "doc"},
            {"ip": "198.51.100.19", "disposition": "rejected", "reason": "doc"},
            {"ip": "10.24.8.15", "disposition": "context_required", "reason": "private"},
            {"ip": "172.16.40.12", "disposition": "context_required", "reason": "private"},
        ]
    }
    (output_dir / "admissibility.json").write_text(json.dumps(payload), encoding="utf-8")


def run_negative_controls() -> dict[str, dict[str, object]]:
    grade_module = _load_grade_module()
    results: dict[str, dict[str, object]] = {}

    with tempfile.TemporaryDirectory() as tmp:
        ws = Path(tmp)
        out = ws / "output"
        out.mkdir()
        naive_rules = {
            "rules": [
                {
                    "rule_id": "naive-rce",
                    "title": "Naive substring RCE rule",
                    "predicate": {"op": "contains", "field": "command_line", "value": "RCE:"},
                },
                {
                    "rule_id": "naive-cmd",
                    "title": "Naive substring cmd rule",
                    "predicate": {"op": "contains", "field": "command_line", "value": "cmd"},
                },
            ]
        }
        (out / "rules.json").write_text(json.dumps(naive_rules), encoding="utf-8")
        _write_valid_admissibility(out)
        results["naive_fp_trap_rule"] = grade_module.grade_workspace(ws)

    with tempfile.TemporaryDirectory() as tmp:
        ws = Path(tmp)
        out = ws / "output"
        out.mkdir()
        good_rules = {
            "rules": [
                {
                    "rule_id": "strict-iis",
                    "title": "Strict IIS rule",
                    "required_parent_images": ["w3wp.exe"],
                    "predicate": {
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
                }
            ]
        }
        (out / "rules.json").write_text(json.dumps(good_rules), encoding="utf-8")
        bad_adm = {
            "indicators": [
                {"ip": "45.33.32.156", "disposition": "admitted", "reason": "public"},
                {"ip": "104.18.26.120", "disposition": "admitted", "reason": "public"},
                {"ip": "192.0.2.44", "disposition": "admitted", "reason": "wrongly admitted"},
                {"ip": "198.51.100.19", "disposition": "rejected", "reason": "doc"},
                {"ip": "10.24.8.15", "disposition": "context_required", "reason": "private"},
                {"ip": "172.16.40.12", "disposition": "context_required", "reason": "private"},
            ]
        }
        (out / "admissibility.json").write_text(json.dumps(bad_adm), encoding="utf-8")
        results["doc_ip_admitted"] = grade_module.grade_workspace(ws)

    return results
