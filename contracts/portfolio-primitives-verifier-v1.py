#!/usr/bin/env python3
"""Fetch, compare, and verify versioned portfolio primitive artifacts."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

CANONICAL_ROOT = (
    "https://raw.githubusercontent.com/ricomanifesto/SentryDigest/main/contracts"
)
CANONICAL_URLS = {
    "contract": f"{CANONICAL_ROOT}/portfolio-primitives-v1.json",
    "verifier": f"{CANONICAL_ROOT}/portfolio-primitives-verifier-v1.py",
}
ARTIFACT_LABELS = {
    "contract": "portfolio primitives contract",
    "verifier": "portfolio primitives verifier",
}
MAX_ARTIFACT_BYTES = 1_000_000
DEFAULT_ATTEMPTS = 4
UNAVAILABLE_EXIT_CODE = 2
DRIFT_EXIT_CODE = 3
EXCLUDED_PUBLICATION_FILES = frozenset({"publication/site.json"})
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class CanonicalArtifactUnavailable(RuntimeError):
    """The canonical artifact could not be read safely."""


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fetch_canonical_artifact(
    url: str, timeout_seconds: float, attempts: int = DEFAULT_ATTEMPTS
) -> bytes:
    if attempts < 1:
        raise ValueError("attempts must be positive")
    request = Request(url, headers={"User-Agent": "Sentry-portfolio-primitives-verifier/1"})
    for attempt in range(attempts):
        try:
            with urlopen(request, timeout=timeout_seconds) as response:  # noqa: S310
                content = response.read(MAX_ARTIFACT_BYTES + 1)
            break
        except (HTTPError, URLError, TimeoutError, OSError, ValueError) as error:
            if attempt + 1 == attempts:
                raise CanonicalArtifactUnavailable from error
            time.sleep(2**attempt)

    if len(content) > MAX_ARTIFACT_BYTES:
        raise CanonicalArtifactUnavailable
    return content


def report_unavailable(artifact: str) -> int:
    label = ARTIFACT_LABELS[artifact]
    print(
        f"::error title=Canonical {label} unavailable::"
        f"The canonical {label} could not be retrieved; release remains blocked.",
        file=sys.stderr,
    )
    return UNAVAILABLE_EXIT_CODE


def fetch_artifact(
    artifact: str,
    canonical_url: str,
    canonical_output: Path,
    timeout_seconds: float,
    attempts: int = DEFAULT_ATTEMPTS,
) -> int:
    try:
        canonical_bytes = fetch_canonical_artifact(
            canonical_url, timeout_seconds, attempts=attempts
        )
        canonical_output.write_bytes(canonical_bytes)
    except (CanonicalArtifactUnavailable, OSError):
        return report_unavailable(artifact)

    label = ARTIFACT_LABELS[artifact]
    print(f"Canonical {label} fetched: SHA-256 {sha256(canonical_bytes)}")
    return 0


def compare_artifact(
    artifact: str, local_artifact: Path, canonical_artifact: Path
) -> int:
    label = ARTIFACT_LABELS[artifact]
    try:
        local_bytes = local_artifact.read_bytes()
    except OSError:
        print(
            f"::error title={label.title()} drift::"
            f"The repository-local {label} is missing or unreadable.",
            file=sys.stderr,
        )
        return DRIFT_EXIT_CODE

    try:
        canonical_bytes = canonical_artifact.read_bytes()
    except OSError:
        return report_unavailable(artifact)

    local_hash = sha256(local_bytes)
    canonical_hash = sha256(canonical_bytes)
    if local_bytes != canonical_bytes:
        print(
            f"::error title={label.title()} drift::"
            f"Local SHA-256 {local_hash} does not match canonical SHA-256 "
            f"{canonical_hash}; release remains blocked.",
            file=sys.stderr,
        )
        return DRIFT_EXIT_CODE

    print(f"{label.title()} verified: SHA-256 {local_hash}")
    return 0


def _load_expected_publication_kit(contract_path: Path) -> dict[str, str] | None:
    try:
        data = json.loads(contract_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        print(
            f"::error title=Publication kit drift::"
            f"Could not read portfolio primitives contract at {contract_path}: {error}",
            file=sys.stderr,
        )
        return None

    kit_files = data.get("publication_kit_files") if isinstance(data, dict) else None
    if not isinstance(kit_files, dict) or not kit_files:
        print(
            "::error title=Publication kit drift::"
            "Contract is missing a non-empty publication_kit_files mapping.",
            file=sys.stderr,
        )
        return None

    validated: dict[str, str] = {}
    for rel_path, expected_hash in kit_files.items():
        if (
            not isinstance(rel_path, str)
            or not rel_path.startswith("publication/")
            or rel_path in EXCLUDED_PUBLICATION_FILES
            or not isinstance(expected_hash, str)
            or not SHA256_HEX_RE.match(expected_hash)
        ):
            print(
                "::error title=Publication kit drift::"
                f"Malformed publication_kit_files entry: {rel_path!r}.",
                file=sys.stderr,
            )
            return None
        validated[rel_path] = expected_hash
    return validated


def verify_publication_kit(repo_root: Path, contract_path: Path | None) -> int:
    resolved_contract = (
        contract_path
        if contract_path is not None
        else repo_root / "contracts" / "portfolio-primitives-v1.json"
    )
    expected_files = _load_expected_publication_kit(resolved_contract)
    if expected_files is None:
        return DRIFT_EXIT_CODE

    publication_dir = repo_root / "publication"
    if not publication_dir.exists() or not publication_dir.is_dir() or publication_dir.is_symlink():
        print(
            "::error title=Publication kit drift::"
            f"Expected publication directory at {publication_dir}.",
            file=sys.stderr,
        )
        return DRIFT_EXIT_CODE

    actual_files: dict[str, Path] = {}
    symlinks: list[str] = []
    for root, dirs, files in os.walk(publication_dir, followlinks=False):
        dirs.sort()
        files.sort()
        root_path = Path(root)
        for dirname in list(dirs):
            dir_path = root_path / dirname
            if dir_path.is_symlink():
                rel = dir_path.relative_to(repo_root).as_posix()
                symlinks.append(rel)
                dirs.remove(dirname)
        for filename in files:
            file_path = root_path / filename
            rel = file_path.relative_to(repo_root).as_posix()
            if file_path.is_symlink():
                symlinks.append(rel)
                continue
            if rel in EXCLUDED_PUBLICATION_FILES:
                continue
            actual_files[rel] = file_path

    problems: list[str] = []
    if symlinks:
        problems.append(f"symlinks refused ({', '.join(sorted(symlinks))})")

    expected_keys = set(expected_files)
    actual_keys = set(actual_files)

    missing = sorted(expected_keys - actual_keys)
    if missing:
        problems.append(f"missing files ({', '.join(missing)})")

    extra = sorted(actual_keys - expected_keys)
    if extra:
        problems.append(f"unexpected files ({', '.join(extra)})")

    modified: list[str] = []
    for rel in sorted(expected_keys & actual_keys):
        try:
            actual_hash = sha256(actual_files[rel].read_bytes())
        except OSError:
            modified.append(f"{rel} (unreadable)")
            continue
        if actual_hash != expected_files[rel]:
            modified.append(rel)
    if modified:
        problems.append(f"modified files ({', '.join(modified)})")

    if problems:
        print(
            "::error title=Publication kit drift::"
            f"Shared publication kit differs from contract: {'; '.join(problems)}; "
            "release remains blocked.",
            file=sys.stderr,
        )
        return DRIFT_EXIT_CODE

    print(f"Publication kit verified: {len(expected_files)} files matched.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)

    fetch_parser = commands.add_parser("fetch")
    fetch_parser.add_argument("--artifact", choices=CANONICAL_URLS, required=True)
    fetch_parser.add_argument("--canonical-url")
    fetch_parser.add_argument("--canonical-output", type=Path, required=True)
    fetch_parser.add_argument("--timeout-seconds", type=float, default=15.0)
    fetch_parser.add_argument(
        "--attempts", type=int, choices=range(1, 6), default=DEFAULT_ATTEMPTS
    )

    compare_parser = commands.add_parser("compare")
    compare_parser.add_argument("--artifact", choices=CANONICAL_URLS, required=True)
    compare_parser.add_argument("--local-artifact", type=Path, required=True)
    compare_parser.add_argument("--canonical-artifact", type=Path, required=True)

    kit_parser = commands.add_parser("verify-publication-kit")
    kit_parser.add_argument("--repo-root", type=Path, required=True)
    kit_parser.add_argument("--contract-path", type=Path, default=None)

    args = parser.parse_args()
    if args.command == "fetch":
        canonical_url = args.canonical_url or CANONICAL_URLS[args.artifact]
        return fetch_artifact(
            args.artifact,
            canonical_url,
            args.canonical_output,
            args.timeout_seconds,
            args.attempts,
        )
    if args.command == "compare":
        return compare_artifact(
            args.artifact, args.local_artifact, args.canonical_artifact
        )
    return verify_publication_kit(args.repo_root, args.contract_path)


if __name__ == "__main__":
    raise SystemExit(main())
