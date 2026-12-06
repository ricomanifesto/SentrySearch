"""Conformance tests against the versioned portfolio primitives contract."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import socket
import subprocess
import sys
from typing import Any

import pytest

from src.core import source_snapshot
from src.core.evidence_admissibility import EvidenceDisposition, _classify_indicator
from src.core.promotion_content import has_promotion_marker
from src.core.source_snapshot import SourceSnapshotError, _validate_public_url
from src.core.source_urls import canonical_source_url, parse_http_url
from src.domain.model_routes import (
    ModelRouteAttemptObservation,
    ModelRouteAttemptOutcome,
    ModelRouteObservation,
    ModelRouteProvenance,
    ModelRoutePurpose,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_PATH = REPO_ROOT / "contracts" / "portfolio-primitives-v1.json"
VERIFIER_PATH = REPO_ROOT / "contracts" / "portfolio-primitives-verifier-v1.py"
CONTRACT: dict[str, Any] = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))

NON_PUBLIC_IP_RULES = frozenset(
    {
        "indicator.ip-documentation",
        "indicator.ip-special-use",
        "indicator.ip-private-context",
        "indicator.ip-non-global",
    }
)


def _run_verifier(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(VERIFIER_PATH), *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_container_build_context_excludes_contract_vectors() -> None:
    dockerignore_lines = [
        line.strip()
        for line in (REPO_ROOT / "container" / "Dockerfile.dockerignore")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    dockerfile = (REPO_ROOT / "container" / "Dockerfile").read_text(encoding="utf-8")

    assert dockerignore_lines[0] == "*"
    assert not any("contracts" in line and line.startswith("!") for line in dockerignore_lines)
    assert "contracts" not in dockerfile


def test_model_route_attempt_outcomes_match_contract() -> None:
    expected_outcomes = CONTRACT["model_route_provenance"]["attempt_outcomes"]
    assert [outcome.value for outcome in ModelRouteAttemptOutcome] == expected_outcomes


@pytest.mark.parametrize(
    "case",
    CONTRACT["model_route_provenance"]["cases"],
    ids=lambda case: case["id"],
)
def test_model_route_provenance_matches_contract_vectors(case: dict[str, Any]) -> None:
    attempts = [
        ModelRouteAttemptObservation(
            purpose=ModelRoutePurpose.SYNTHESIS,
            requested_model=attempt["requested_model"],
            selected_model=attempt["selected_model"],
            outcome=ModelRouteAttemptOutcome(attempt["outcome"]),
            provider=attempt["provider"] or "",
            actual_model=attempt["actual_model"] or "",
            error_code=attempt["error_code"] or "",
            retryable=attempt["retryable"],
        )
        for attempt in case["attempts"]
    ]
    observations = [
        ModelRouteObservation(
            purpose=ModelRoutePurpose.SYNTHESIS,
            requested_model=attempt["requested_model"],
            selected_model=attempt["selected_model"],
            actual_model=attempt["actual_model"],
            provider=attempt["provider"] or "",
            requested_providers=tuple(case["requested_providers"]),
        )
        for attempt in case["attempts"]
        if attempt["outcome"] == ModelRouteAttemptOutcome.SUCCEEDED.value
    ]

    summary = ModelRouteProvenance.summarize(
        observations,
        requested_model=case["requested_models"][0],
        requested_providers=case["requested_providers"],
        attempts=attempts,
    ).to_dict()

    required_fields = CONTRACT["model_route_provenance"]["required_fields"]
    expected = case["expected"]

    assert list(summary.keys()) == required_fields
    assert summary["requested_models"] == case["requested_models"]
    assert summary["requested_providers"] == case["requested_providers"]
    assert summary["selected_models"] == expected["selected_models"]
    assert summary["actual_models"] == expected["actual_models"]
    assert summary["providers"] == expected["providers"]
    assert summary["used_fallback"] is expected["used_fallback"]
    assert summary["request_count"] == expected["request_count"]
    assert isinstance(summary["attempts"], list)
    assert len(summary["attempts"]) == expected["attempts_count"]
    assert summary["attempts"] == case["attempts"]


@pytest.mark.parametrize(
    "case",
    CONTRACT["public_artifact_boundary"]["content_marker_cases"],
    ids=lambda case: case["id"],
)
def test_promotion_content_matches_contract_marker_vectors(case: dict[str, Any]) -> None:
    assert has_promotion_marker(case["input"], representation="rss") is case["excluded"]
    if case["id"] != "double_entity_encoded_rss":
        assert has_promotion_marker(case["input"], representation="authored") is case["excluded"]
        assert has_promotion_marker(case["input"], representation="html") is case["excluded"]


@pytest.mark.parametrize(
    "case",
    CONTRACT["public_fetch_policy"]["ip_cases"],
    ids=lambda case: f"{case['category']}:{case['ip']}",
)
def test_ip_admissibility_and_snapshot_policy_match_contract_vectors(
    monkeypatch: pytest.MonkeyPatch,
    case: dict[str, Any],
) -> None:
    ip_value = case["ip"]
    expected_public = case["public_unicast"]

    disposition, _, rule_id = _classify_indicator("ips", ip_value)
    if expected_public:
        assert disposition is EvidenceDisposition.ADMITTED
        assert rule_id == "indicator.ip-public"
    else:
        assert disposition is not EvidenceDisposition.ADMITTED
        assert rule_id in NON_PUBLIC_IP_RULES

    family = socket.AF_INET6 if ":" in ip_value else socket.AF_INET
    sockaddr = (ip_value, 443, 0, 0) if family is socket.AF_INET6 else (ip_value, 443)
    monkeypatch.setattr(
        source_snapshot.socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [(family, socket.SOCK_STREAM, 6, "", sockaddr)],
    )
    if expected_public:
        assert _validate_public_url("https://example.test/report") == "https://example.test/report"
    else:
        with pytest.raises(SourceSnapshotError, match="non-public"):
            _validate_public_url("https://example.test/report")


@pytest.mark.parametrize(
    "case",
    CONTRACT["public_fetch_policy"]["url_cases"],
    ids=lambda case: case["url"],
)
def test_source_url_parser_and_snapshot_policy_enforce_contract_url_rules(
    case: dict[str, Any],
) -> None:
    url = case["url"]
    if not url.startswith(("http://", "https://")):
        assert parse_http_url(url) is None
        assert canonical_source_url(url) == ""
        with pytest.raises(SourceSnapshotError, match="HTTP or HTTPS"):
            _validate_public_url(url)
        return

    if case["allowed_shape"]:
        assert parse_http_url(url) is not None
        assert canonical_source_url(url) != ""
        return

    if "@" in url:
        with pytest.raises(SourceSnapshotError, match="credentials"):
            _validate_public_url(url)


def test_verifier_fetch_succeeds_for_local_contract_file(tmp_path: Path) -> None:
    output = tmp_path / "canonical-contract.json"
    result = _run_verifier(
        "fetch",
        "--artifact",
        "contract",
        "--canonical-url",
        CONTRACT_PATH.resolve().as_uri(),
        "--canonical-output",
        str(output),
        "--attempts",
        "1",
        "--timeout-seconds",
        "1.0",
    )

    expected_bytes = CONTRACT_PATH.read_bytes()
    expected_hash = hashlib.sha256(expected_bytes).hexdigest()
    assert result.returncode == 0, result.stderr
    assert output.read_bytes() == expected_bytes
    assert expected_hash in result.stdout


def test_verifier_fetch_rejects_oversized_artifact(tmp_path: Path) -> None:
    oversized = tmp_path / "oversized.json"
    oversized.write_bytes(b"x" * 1_000_001)
    output = tmp_path / "out.json"

    result = _run_verifier(
        "fetch",
        "--artifact",
        "contract",
        "--canonical-url",
        oversized.resolve().as_uri(),
        "--canonical-output",
        str(output),
        "--attempts",
        "1",
        "--timeout-seconds",
        "1.0",
    )

    assert result.returncode == 2
    assert not output.exists()
    assert "unavailable" in result.stderr


def test_verifier_fetch_reports_unavailable_endpoint(tmp_path: Path) -> None:
    output = tmp_path / "missing.json"
    result = _run_verifier(
        "fetch",
        "--artifact",
        "contract",
        "--canonical-url",
        "http://127.0.0.1:9/missing",
        "--canonical-output",
        str(output),
        "--attempts",
        "1",
        "--timeout-seconds",
        "0.2",
    )

    assert result.returncode == 2
    assert not output.exists()
    assert "unavailable" in result.stderr


def test_verifier_compare_handles_match_unavailable_and_drift(tmp_path: Path) -> None:
    canonical_copy = tmp_path / "canonical.json"
    canonical_copy.write_bytes(CONTRACT_PATH.read_bytes())

    matched = _run_verifier(
        "compare",
        "--artifact",
        "contract",
        "--local-artifact",
        str(CONTRACT_PATH),
        "--canonical-artifact",
        str(canonical_copy),
    )
    assert matched.returncode == 0, matched.stderr
    assert "verified" in matched.stdout

    unavailable = _run_verifier(
        "compare",
        "--artifact",
        "contract",
        "--local-artifact",
        str(CONTRACT_PATH),
        "--canonical-artifact",
        str(tmp_path / "does-not-exist.json"),
    )
    assert unavailable.returncode == 2
    assert "unavailable" in unavailable.stderr

    drifted_file = tmp_path / "drifted.json"
    drifted_file.write_bytes(CONTRACT_PATH.read_bytes() + b"\n")
    drifted = _run_verifier(
        "compare",
        "--artifact",
        "contract",
        "--local-artifact",
        str(CONTRACT_PATH),
        "--canonical-artifact",
        str(drifted_file),
    )
    assert drifted.returncode == 3
    assert "drift" in drifted.stderr
