#!/usr/bin/env python3
"""Standalone offline CLI for evaluating local detection rules against FP traps."""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
import json
from pathlib import Path
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.core.detection_traps import (  # noqa: E402
    VALID_PARENT_CONTEXTS,
    CorpusSample,
    DetectionRule,
    evaluate_rule_suite,
    render_evaluation_markdown,
)


def _load_json_file(path: Path, *, kind: str) -> Any:
    if not path.is_file():
        raise ValueError(f"{kind} file not found: {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Failed to parse {kind} JSON at {path}: {exc}") from exc


def _parse_rules_payload(payload: Any) -> list[DetectionRule]:
    raw_items: Any
    if isinstance(payload, Mapping) and "rules" in payload:
        raw_items = payload["rules"]
    elif isinstance(payload, list):
        raw_items = payload
    else:
        raise ValueError("Rules JSON must be a list of rules or an object with a 'rules' list")

    if not isinstance(raw_items, list) or not raw_items:
        raise ValueError("Rules payload must contain at least one rule")
    return [DetectionRule.from_dict(item) for item in raw_items]


def _parse_corpus_payload(payload: Any) -> list[CorpusSample]:
    raw_items: Any
    if isinstance(payload, Mapping) and "samples" in payload:
        raw_items = payload["samples"]
    elif isinstance(payload, list):
        raw_items = payload
    else:
        raise ValueError("Corpus JSON must be a list of samples or an object with a 'samples' list")

    if not isinstance(raw_items, list):
        raise ValueError("Corpus 'samples' must be a list")
    return [CorpusSample.from_dict(item) for item in raw_items]


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate local detection rules offline against labeled telemetry and "
            "synthesized enterprise false-positive traps."
        )
    )
    parser.add_argument(
        "--rules",
        required=True,
        help="Path to JSON file containing {'rules': [...]} or [...]",
    )
    parser.add_argument(
        "--corpus",
        default=None,
        help="Optional path to JSON file containing {'samples': [...]} or [...]",
    )
    parser.add_argument(
        "--parent-context",
        choices=sorted(VALID_PARENT_CONTEXTS),
        default="iis_w3wp",
        help="Curated benign parent-process baseline context (default: iis_w3wp)",
    )
    parser.add_argument(
        "--no-generated-traps",
        action="store_true",
        help="Disable synthesized false-positive traps and benign parent baselines",
    )
    parser.add_argument(
        "--format",
        dest="output_format",
        choices=("json", "markdown"),
        default="json",
        help="Output format (default: json)",
    )
    parser.add_argument(
        "--fail-on-fp",
        action="store_true",
        help="Exit with code 1 if any evaluated rule produces false positives",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return code

    try:
        rules_payload = _load_json_file(Path(args.rules), kind="rules")
        rules = _parse_rules_payload(rules_payload)
        corpus: list[CorpusSample] = []
        if args.corpus:
            corpus_payload = _load_json_file(Path(args.corpus), kind="corpus")
            corpus = _parse_corpus_payload(corpus_payload)
        report = evaluate_rule_suite(
            rules,
            corpus,
            parent_context=args.parent_context,
            include_generated_traps=not args.no_generated_traps,
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.output_format == "markdown":
        sys.stdout.write(render_evaluation_markdown(report))
    else:
        sys.stdout.write(json.dumps(report.to_dict(), indent=2) + "\n")

    if args.fail_on_fp and report.total_false_positives > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
