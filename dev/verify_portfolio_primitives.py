#!/usr/bin/env python3
"""Verify pinned portfolio primitives artifacts and provide resilient CI fetch fallback."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time
from typing import Mapping

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_VERIFIER = REPO_ROOT / "contracts" / "portfolio-primitives-verifier-v1.py"
UNAVAILABLE_EXIT_CODE = 2
DRIFT_EXIT_CODE = 3

PINNED_ARTIFACTS: dict[str, tuple[Path, str]] = {
    "verifier": (
        REPO_ROOT / "contracts" / "portfolio-primitives-verifier-v1.py",
        "5eee8874f494d602a75dedbcd0036f5f16ecfed3e2b6acdc4e9a5fdc9f8dd3ae",
    ),
    "contract": (
        REPO_ROOT / "contracts" / "portfolio-primitives-v1.json",
        "1de2780b78f021633dc704646c1a806ff0fe71d8711e87bd589695c351fc017e",
    ),
}

SECONDARY_CANONICAL_URLS: dict[str, str] = {
    "contract": "https://sentrydigest.ricomanifesto.com/contracts/portfolio-primitives-v1.json",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_local_pinned_artifacts(
    pinned_artifacts: Mapping[str, tuple[Path, str]] | None = None,
) -> int:
    """Verify local pinned verifier and contract digests plus contract metadata."""
    targets = PINNED_ARTIFACTS if pinned_artifacts is None else pinned_artifacts
    contract_bytes: bytes | None = None

    for artifact_name in ("verifier", "contract"):
        if artifact_name not in targets:
            print(
                f"::error title=Portfolio primitives drift::Missing pinned target {artifact_name}.",
                file=sys.stderr,
            )
            return DRIFT_EXIT_CODE

        artifact_path, expected_digest = targets[artifact_name]
        try:
            content = artifact_path.read_bytes()
        except OSError:
            print(
                f"::error title=Portfolio primitives drift::"
                f"Local {artifact_name} artifact is missing or unreadable.",
                file=sys.stderr,
            )
            return DRIFT_EXIT_CODE

        actual_digest = sha256_bytes(content)
        if actual_digest != expected_digest:
            print(
                f"::error title=Portfolio primitives drift::"
                f"Local {artifact_name} SHA-256 {actual_digest} does not match pinned "
                f"SHA-256 {expected_digest}.",
                file=sys.stderr,
            )
            return DRIFT_EXIT_CODE

        if artifact_name == "contract":
            contract_bytes = content

    if contract_bytes is None:
        return DRIFT_EXIT_CODE

    try:
        parsed = json.loads(contract_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        print(
            f"::error title=Portfolio primitives drift::Contract JSON is invalid: {error}.",
            file=sys.stderr,
        )
        return DRIFT_EXIT_CODE

    if not isinstance(parsed, dict):
        print(
            "::error title=Portfolio primitives drift::Contract root must be a JSON object.",
            file=sys.stderr,
        )
        return DRIFT_EXIT_CODE

    contract_name = parsed.get("contract")
    version = parsed.get("version")
    surfaces = parsed.get("epistemic_surface_contracts")
    if (
        contract_name != "portfolio-primitives"
        or type(version) is not int
        or version != 1
        or not isinstance(surfaces, dict)
        or "SentrySearch" not in surfaces
    ):
        print(
            "::error title=Portfolio primitives drift::"
            "Contract metadata failed portfolio-primitives v1 / SentrySearch validation.",
            file=sys.stderr,
        )
        return DRIFT_EXIT_CODE

    print("Local portfolio primitives verifier and contract verified.")
    return 0


def _run_verifier_fetch(
    verifier: Path,
    artifact: str,
    canonical_output: Path,
    canonical_url: str | None,
    attempts: int,
    timeout_seconds: float,
) -> int:
    command = [
        sys.executable,
        str(verifier),
        "fetch",
        "--artifact",
        artifact,
        "--canonical-output",
        str(canonical_output),
        "--attempts",
        str(attempts),
        "--timeout-seconds",
        str(timeout_seconds),
    ]
    if canonical_url is not None:
        command.extend(["--canonical-url", canonical_url])
    completed = subprocess.run(command, check=False)
    return completed.returncode


def fetch_with_fallback(
    artifact: str,
    canonical_output: Path,
    verifier: Path = DEFAULT_VERIFIER,
    canonical_url: str | None = None,
    secondary_url: str | None = None,
    pinned_artifact: Path | None = None,
    expected_sha256: str | None = None,
    rounds: int = 3,
    backoff_seconds: float = 5.0,
    attempts: int = 4,
    timeout_seconds: float = 15.0,
) -> int:
    """Retry canonical fetch across primary and secondary origins, then verify pinned fallback."""
    if artifact not in PINNED_ARTIFACTS:
        raise ValueError(f"Unsupported artifact: {artifact}")
    if rounds < 1:
        raise ValueError("rounds must be at least 1")
    if backoff_seconds < 0:
        raise ValueError("backoff_seconds must be non-negative")
    if attempts < 1:
        raise ValueError("attempts must be at least 1")
    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be positive")

    last_code = UNAVAILABLE_EXIT_CODE
    for round_index in range(rounds):
        last_code = _run_verifier_fetch(
            verifier=verifier,
            artifact=artifact,
            canonical_output=canonical_output,
            canonical_url=canonical_url,
            attempts=attempts,
            timeout_seconds=timeout_seconds,
        )
        if last_code == 0:
            return 0
        if last_code != UNAVAILABLE_EXIT_CODE:
            return last_code
        if round_index + 1 < rounds and backoff_seconds > 0:
            time.sleep(backoff_seconds)

    default_pinned_path, default_expected_digest = PINNED_ARTIFACTS[artifact]
    resolved_pinned_path = pinned_artifact if pinned_artifact is not None else default_pinned_path
    resolved_expected_digest = (
        expected_sha256 if expected_sha256 is not None else default_expected_digest
    )

    resolved_secondary_url = (
        secondary_url
        if secondary_url is not None
        else (SECONDARY_CANONICAL_URLS.get(artifact) if canonical_url is None else None)
    )
    if resolved_secondary_url is not None:
        last_code = _run_verifier_fetch(
            verifier=verifier,
            artifact=artifact,
            canonical_output=canonical_output,
            canonical_url=resolved_secondary_url,
            attempts=attempts,
            timeout_seconds=timeout_seconds,
        )
        if last_code == 0:
            try:
                secondary_digest = sha256_bytes(canonical_output.read_bytes())
            except OSError:
                secondary_digest = None
            if secondary_digest == resolved_expected_digest:
                return 0
            canonical_output.unlink(missing_ok=True)
        elif last_code != UNAVAILABLE_EXIT_CODE:
            return last_code

    try:
        pinned_bytes = resolved_pinned_path.read_bytes()
    except OSError:
        print(
            f"::error title=Pinned portfolio primitives fallback failed::"
            f"Pinned {artifact} artifact is missing or unreadable.",
            file=sys.stderr,
        )
        return DRIFT_EXIT_CODE

    actual_digest = sha256_bytes(pinned_bytes)
    if actual_digest != resolved_expected_digest:
        print(
            f"::error title=Pinned portfolio primitives fallback failed::"
            f"Pinned {artifact} SHA-256 {actual_digest} does not match expected "
            f"SHA-256 {resolved_expected_digest}.",
            file=sys.stderr,
        )
        return DRIFT_EXIT_CODE

    try:
        canonical_output.parent.mkdir(parents=True, exist_ok=True)
        canonical_output.write_bytes(pinned_bytes)
    except OSError:
        print(
            f"::error title=Pinned portfolio primitives fallback failed::"
            f"Could not write fallback {artifact} artifact to output path.",
            file=sys.stderr,
        )
        return DRIFT_EXIT_CODE

    print(
        f"::warning title=Canonical portfolio primitives fetch fallback::"
        f"Canonical {artifact} origin unavailable; using SHA-256-verified pinned artifact "
        f"({actual_digest}).",
        file=sys.stderr,
    )
    advisory = {
        "code": "canonical_primitives_fetch_fallback",
        "artifact": artifact,
        "sha256": actual_digest,
        "pinned_artifact": resolved_pinned_path.name,
    }
    print(json.dumps(advisory, sort_keys=True))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser(
        "verify-local",
        help="Verify local pinned portfolio primitives digests and contract metadata.",
    )

    fallback_parser = subparsers.add_parser(
        "fetch-fallback",
        help="Retry canonical artifact fetch across origins with SHA-256-verified pinned fallback.",
    )
    fallback_parser.add_argument(
        "--artifact",
        choices=tuple(PINNED_ARTIFACTS),
        required=True,
    )
    fallback_parser.add_argument("--canonical-output", type=Path, required=True)
    fallback_parser.add_argument("--verifier", type=Path, default=DEFAULT_VERIFIER)
    fallback_parser.add_argument("--canonical-url", default=None)
    fallback_parser.add_argument("--secondary-url", default=None)
    fallback_parser.add_argument("--pinned-artifact", type=Path, default=None)
    fallback_parser.add_argument("--expected-sha256", default=None)
    fallback_parser.add_argument("--rounds", type=int, default=3)
    fallback_parser.add_argument("--backoff-seconds", type=float, default=5.0)
    fallback_parser.add_argument("--attempts", type=int, choices=range(1, 6), default=4)
    fallback_parser.add_argument("--timeout-seconds", type=float, default=15.0)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "verify-local":
        return verify_local_pinned_artifacts()
    return fetch_with_fallback(
        artifact=args.artifact,
        canonical_output=args.canonical_output,
        verifier=args.verifier,
        canonical_url=args.canonical_url,
        secondary_url=args.secondary_url,
        pinned_artifact=args.pinned_artifact,
        expected_sha256=args.expected_sha256,
        rounds=args.rounds,
        backoff_seconds=args.backoff_seconds,
        attempts=args.attempts,
        timeout_seconds=args.timeout_seconds,
    )


if __name__ == "__main__":
    raise SystemExit(main())
