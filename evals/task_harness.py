"""First-party agentic evaluation task package linter, runner, and calibration harness."""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
import fnmatch
import hashlib
import html
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from typing import Any, Protocol, TypeGuard

SCHEMA_VERSION = 1
DEFAULT_WORKSPACE_DIR = "/workspace"
DEFAULT_TESTS_DIR = "/tests"
DEFAULT_VERIFIER_LOGS_DIR = "/logs/verifier"

_PINNED_IMAGE_RE = re.compile(r"^[^@\s]+@sha256:[0-9a-f]{64}$")
_FORBIDDEN_ROUTE_MODIFIER_RE = re.compile(r"(?::online\b|@preset/)", re.IGNORECASE)
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_LOCAL_USER_PATH_RE = re.compile(
    r"(?:/[Uu]sers/[A-Za-z0-9._-]+/|C:\\\\[Uu]sers\\\\[A-Za-z0-9._-]+\\\\)"
)

_DEFAULT_PRIVATE_SEGMENT_NAMES: frozenset[str] = frozenset(
    {
        "__pycache__",
        "agent-instructions.md",
        "agent.md",
        "agent_instructions.md",
        "agents.md",
        "assistant-instructions.md",
        "assistant_instructions.md",
        "claude.md",
        "copilot-instructions.md",
        "gemini.md",
        "node_modules",
        "playwright-report",
        "test-results",
        "thumbs.db",
        "venv",
    }
)
_DEFAULT_PRIVATE_PATH_PREFIXES: tuple[str, ...] = ("docs/notes/",)
_DEFAULT_PRIVATE_EVIDENCE_RE = re.compile(r"(receipt|screenshot|\.log$)", re.IGNORECASE)
_DEFAULT_EXCLUDED_CONTENT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\[\s*virtual\s+event\s*\]", re.IGNORECASE),
)

ALLOWED_PREFERENCE_CHOICES: frozenset[str] = frozenset({"left", "right", "tie", "both_reject"})
TRANSIENT_INFRA_ERROR_CODES: frozenset[str] = frozenset(
    {
        "container_start_failed",
        "http_429",
        "http_502",
        "http_503",
        "http_504",
        "infra_timeout",
        "network_error",
        "provider_unavailable",
        "rate_limited",
        "sandbox_oom",
    }
)
CAPABILITY_ERROR_CODES: frozenset[str] = frozenset(
    {
        "agent_timeout",
        "invalid_output",
        "model_refusal",
        "nonzero_exit",
        "policy_refusal",
        "verification_failed",
    }
)
_TRANSIENT_STDERR_RE = re.compile(
    r"(?:429\b|502\b|503\b|504\b|rate[- ]limit|service unavailable|out of memory|oomkilled|"
    r"connection reset|temporary failure in name resolution)",
    re.IGNORECASE,
)


def _is_strict_int(value: Any) -> TypeGuard[int]:
    return type(value) is int


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _find_repo_root(start: Path) -> Path:
    resolved = start.resolve()
    for candidate in (resolved, *resolved.parents):
        if (candidate / "contracts" / "portfolio-primitives-v1.json").is_file():
            return candidate
        if (candidate / ".git").exists():
            return candidate
    harness_root = Path(__file__).resolve().parents[1]
    if (harness_root / "contracts" / "portfolio-primitives-v1.json").is_file() or (
        harness_root / ".git"
    ).exists():
        return harness_root
    return resolved


def _load_boundary_policy(
    task_dir: Path, contract_path: Path | None = None
) -> tuple[frozenset[str], tuple[str, ...], re.Pattern[str], tuple[re.Pattern[str], ...]]:
    resolved_contract = contract_path
    if resolved_contract is None:
        candidate = _find_repo_root(task_dir) / "contracts" / "portfolio-primitives-v1.json"
        if candidate.is_file():
            resolved_contract = candidate

    if resolved_contract is None or not resolved_contract.is_file():
        return (
            _DEFAULT_PRIVATE_SEGMENT_NAMES,
            _DEFAULT_PRIVATE_PATH_PREFIXES,
            _DEFAULT_PRIVATE_EVIDENCE_RE,
            _DEFAULT_EXCLUDED_CONTENT_PATTERNS,
        )

    payload = json.loads(resolved_contract.read_text(encoding="utf-8"))
    boundary = payload.get("public_artifact_boundary", {})
    segments = frozenset(
        str(name).casefold()
        for name in boundary.get("private_segment_names", _DEFAULT_PRIVATE_SEGMENT_NAMES)
    )
    prefixes = tuple(
        str(prefix)
        for prefix in boundary.get("private_path_prefixes", _DEFAULT_PRIVATE_PATH_PREFIXES)
    )
    evidence_pattern = re.compile(
        str(boundary.get("private_evidence_pattern", _DEFAULT_PRIVATE_EVIDENCE_RE.pattern)),
        re.IGNORECASE,
    )
    excluded_markers = boundary.get("excluded_content_markers", [])
    content_patterns = (
        tuple(
            re.compile(str(item["pattern"]), re.IGNORECASE)
            for item in excluded_markers
            if isinstance(item, Mapping) and isinstance(item.get("pattern"), str)
        )
        or _DEFAULT_EXCLUDED_CONTENT_PATTERNS
    )
    return segments, prefixes, evidence_pattern, content_patterns


def _load_ignore_patterns(ignore_file: Path) -> list[str]:
    if not ignore_file.is_file():
        return []
    patterns: list[str] = []
    for raw_line in ignore_file.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        patterns.append(line)
    return patterns


def _is_ignored(rel_posix: str, patterns: Sequence[str]) -> bool:
    normalized = rel_posix.strip("/")
    parts = normalized.split("/")
    for pattern in patterns:
        cleaned = pattern.strip("/")
        if not cleaned:
            continue
        if pattern.endswith("/"):
            if normalized == cleaned or normalized.startswith(f"{cleaned}/"):
                return True
            if any(fnmatch.fnmatch(part, cleaned) for part in parts):
                return True
            continue
        if fnmatch.fnmatch(normalized, cleaned):
            return True
        if "/" not in cleaned and any(fnmatch.fnmatch(part, cleaned) for part in parts):
            return True
    return False


class _HashSink(Protocol):
    def update(self, data: bytes, /) -> None: ...


def _hash_part(hasher: _HashSink, label: str, data: bytes) -> None:
    encoded_label = label.encode("utf-8")
    hasher.update(f"{len(encoded_label)}:".encode("ascii"))
    hasher.update(encoded_label)
    hasher.update(b":")
    hasher.update(f"{len(data)}:".encode("ascii"))
    hasher.update(data)
    hasher.update(b"\x00")


def _sha256_tree(
    root: Path,
    *,
    ignore_patterns: Sequence[str] = (),
    exclude_relpaths: frozenset[str] = frozenset(),
) -> str:
    hasher = hashlib.sha256()
    _hash_part(hasher, "domain", b"eval-tree/v1")
    if not root.is_dir():
        _hash_part(hasher, "state", b"missing")
        return hasher.hexdigest()
    _hash_part(hasher, "state", b"present")
    entries: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        base = Path(dirpath)
        kept_dirs: list[str] = []
        for dirname in dirnames:
            rel_dir = (base / dirname).relative_to(root).as_posix()
            if rel_dir in exclude_relpaths or _is_ignored(rel_dir, ignore_patterns):
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs
        for filename in filenames:
            file_path = base / filename
            rel_file = file_path.relative_to(root).as_posix()
            if rel_file in exclude_relpaths or _is_ignored(rel_file, ignore_patterns):
                continue
            if file_path.is_file() and not file_path.is_symlink():
                entries.append((rel_file, file_path))
    for rel_file, file_path in sorted(entries, key=lambda item: item[0]):
        _hash_part(hasher, f"file:{rel_file}", file_path.read_bytes())
    return hasher.hexdigest()


def _normalize_artifact_relpath(raw_path: str) -> str:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError("Artifact path must be a non-empty string")
    cleaned = raw_path.strip().replace("\\", "/")
    if cleaned.startswith("/logs/agent") or cleaned.startswith("/logs/verifier"):
        raise ValueError(
            f"Artifact path {raw_path!r} must lie outside /logs/agent and /logs/verifier"
        )
    if cleaned.startswith(f"{DEFAULT_WORKSPACE_DIR}/"):
        cleaned = cleaned[len(DEFAULT_WORKSPACE_DIR) + 1 :]
    elif cleaned == DEFAULT_WORKSPACE_DIR:
        raise ValueError("Artifact path cannot target the entire workspace root")
    elif cleaned.startswith("/"):
        raise ValueError(
            f"Artifact path {raw_path!r} must be workspace-relative or under /workspace"
        )

    parts = [part for part in cleaned.split("/") if part not in ("", ".")]
    if not parts or any(part == ".." for part in parts):
        raise ValueError(f"Artifact path {raw_path!r} escapes workspace root")
    normalized = "/".join(parts)
    if normalized in {"logs/agent", "logs/verifier"} or normalized.startswith(
        ("logs/agent/", "logs/verifier/")
    ):
        raise ValueError(
            f"Artifact path {raw_path!r} must lie outside /logs/agent and /logs/verifier"
        )
    return normalized


def _paths_overlap(path_a: str, path_b: str) -> bool:
    return path_a == path_b or path_a.startswith(f"{path_b}/") or path_b.startswith(f"{path_a}/")


def _parse_dockerfile_instructions(path: Path) -> list[tuple[str, str]]:
    raw_lines = path.read_text(encoding="utf-8").splitlines()
    merged: list[str] = []
    buffer = ""
    for line in raw_lines:
        stripped = line.strip()
        if not buffer and (not stripped or stripped.startswith("#")):
            continue
        if stripped.endswith("\\"):
            buffer += stripped[:-1].rstrip() + " "
        else:
            buffer += stripped
            merged.append(buffer.strip())
            buffer = ""
    if buffer.strip():
        merged.append(buffer.strip())

    instructions: list[tuple[str, str]] = []
    for entry in merged:
        parts = entry.split(None, 1)
        if not parts:
            continue
        directive = parts[0].upper()
        rest = parts[1].strip() if len(parts) > 1 else ""
        instructions.append((directive, rest))
    return instructions


def _check_dockerfile(
    path: Path,
    *,
    label: str,
    forbid_copy_dirs: tuple[str, ...] = (),
    require_non_root_user: str | None = None,
) -> list[str]:
    errors: list[str] = []
    if not path.is_file():
        return [f"Missing required {label}: {path.name}"]

    instructions = _parse_dockerfile_instructions(path)
    from_count = 0
    stage_aliases: set[str] = set()
    last_user: str | None = None

    for directive, rest in instructions:
        if directive == "FROM":
            from_count += 1
            tokens = rest.split()
            filtered = [token for token in tokens if not token.startswith("--")]
            if not filtered:
                errors.append(f"{label}: FROM instruction is missing an image reference")
                continue
            image_ref = filtered[0]
            if len(filtered) >= 3 and filtered[1].upper() == "AS":
                stage_aliases.add(filtered[2])
            if image_ref.lower() != "scratch" and image_ref not in stage_aliases:
                if not _PINNED_IMAGE_RE.fullmatch(image_ref):
                    errors.append(
                        f"{label}: FROM image {image_ref!r} must be pinned with @sha256:<64-hex>"
                    )
        elif directive in {"COPY", "ADD"} and forbid_copy_dirs:
            tokens = rest.split()
            if any(token.startswith("--from=") for token in tokens):
                continue
            positional = [token for token in tokens if not token.startswith("--")]
            sources = positional[:-1] if len(positional) >= 2 else positional
            for source in sources:
                norm = source.strip("\"'").replace("\\", "/")
                parts = [part for part in norm.split("/") if part not in ("", ".")]
                if any(part in forbid_copy_dirs for part in parts):
                    errors.append(
                        f"{label}: {directive} source {source!r} must not include tests/ or solution/"
                    )
        elif directive == "USER":
            last_user = rest.split()[0] if rest.split() else ""

    if from_count == 0:
        errors.append(f"{label}: Dockerfile must contain at least one FROM instruction")

    if require_non_root_user is not None:
        if not last_user:
            errors.append(f"{label}: missing non-root USER instruction")
        elif last_user.casefold() == "root" or last_user == "0" or last_user.startswith("0:"):
            errors.append(f"{label}: final USER {last_user!r} must not be root")
        elif last_user.split(":", 1)[0] != require_non_root_user:
            errors.append(
                f"{label}: final USER {last_user!r} does not match [agent].user "
                f"{require_non_root_user!r}"
            )

    return errors


def _iter_string_values(value: Any, prefix: str = "") -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if isinstance(value, str):
        found.append((prefix, value))
    elif isinstance(value, Mapping):
        for key, item in value.items():
            child_prefix = f"{prefix}.{key}" if prefix else str(key)
            found.extend(_iter_string_values(item, child_prefix))
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            found.extend(_iter_string_values(item, f"{prefix}[{idx}]"))
    return found


def _contains_excluded_marker(text: str, patterns: Sequence[re.Pattern[str]]) -> bool:
    candidates = [text]
    unescaped = html.unescape(html.unescape(text))
    stripped = _HTML_TAG_RE.sub(" ", unescaped)
    candidates.extend([unescaped, stripped])
    return any(pattern.search(candidate) for candidate in candidates for pattern in patterns)


def _check_public_boundary(task_dir: Path, contract_path: Path | None = None) -> list[str]:
    errors: list[str] = []
    segments, prefixes, evidence_re, content_patterns = _load_boundary_policy(
        task_dir, contract_path
    )
    allowed_evalignore = {"tests/.evalignore", "solution/.evalignore"}
    allowed_dotfiles = {".nojekyll"}

    for dirpath, dirnames, filenames in os.walk(task_dir, followlinks=False):
        dirnames.sort()
        filenames.sort()
        base = Path(dirpath)
        for dirname in list(dirnames):
            dir_path = base / dirname
            rel_dir = dir_path.relative_to(task_dir).as_posix()
            if dir_path.is_symlink():
                errors.append(f"Public boundary violation: symlink directory {rel_dir!r}")
                dirnames.remove(dirname)
                continue
            if dirname.startswith(".") or dirname.casefold() in segments:
                errors.append(f"Public boundary violation: disallowed directory {rel_dir!r}")
                dirnames.remove(dirname)
                continue
            if any(rel_dir.startswith(prefix.rstrip("/")) for prefix in prefixes):
                errors.append(f"Public boundary violation: private path prefix {rel_dir!r}")
                dirnames.remove(dirname)

        for filename in filenames:
            file_path = base / filename
            rel_file = file_path.relative_to(task_dir).as_posix()
            if file_path.is_symlink():
                errors.append(f"Public boundary violation: symlink file {rel_file!r}")
                continue
            if filename == ".evalignore":
                if rel_file not in allowed_evalignore:
                    errors.append(
                        f".evalignore is restricted to tests/ and solution/, found at {rel_file!r}"
                    )
            elif filename.startswith(".") and filename not in allowed_dotfiles:
                errors.append(f"Public boundary violation: disallowed dotfile {rel_file!r}")
            if filename.casefold() in segments:
                errors.append(f"Public boundary violation: private filename {rel_file!r}")
            if any(rel_file.startswith(prefix) for prefix in prefixes):
                errors.append(f"Public boundary violation: private path prefix {rel_file!r}")
            if evidence_re.search(rel_file):
                errors.append(f"Public boundary violation: private evidence filename {rel_file!r}")
            try:
                content = file_path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            if _LOCAL_USER_PATH_RE.search(content):
                errors.append(f"Public boundary violation: local host path in {rel_file!r}")
            if _contains_excluded_marker(content, content_patterns):
                errors.append(f"Public boundary violation: excluded content marker in {rel_file!r}")

    return errors


def _validate_artifact_list(raw_artifacts: Any, *, label: str) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    normalized: list[str] = []
    if not isinstance(raw_artifacts, list) or not raw_artifacts:
        return [], [f"{label}: must declare a non-empty list of artifacts"]
    for item in raw_artifacts:
        try:
            rel = _normalize_artifact_relpath(item)
        except ValueError as exc:
            errors.append(f"{label}: {exc}")
            continue
        for existing in normalized:
            if _paths_overlap(existing, rel):
                errors.append(f"{label}: overlapping artifacts {existing!r} and {rel!r}")
        normalized.append(rel)
    return normalized, errors


def _lint_config_roles(config: Mapping[str, Any]) -> tuple[str | None, list[str]]:
    errors: list[str] = []
    schema_version = config.get("schema_version")
    if not _is_strict_int(schema_version) or schema_version != SCHEMA_VERSION:
        errors.append("task.toml must declare integer schema_version = 1")

    metadata = config.get("metadata")
    if not isinstance(metadata, Mapping) or not isinstance(metadata.get("lint"), Mapping):
        errors.append("task.toml must include a [metadata.lint] table")

    verifier = config.get("verifier")
    if not isinstance(verifier, Mapping):
        errors.append("task.toml must include a [verifier] table")
    else:
        if verifier.get("environment_mode") != "separate":
            errors.append("[verifier].environment_mode must be 'separate'")
        if verifier.get("network_mode") != "no-network":
            errors.append("[verifier].network_mode must be 'no-network'")

    agent = config.get("agent")
    agent_user: str | None = None
    if not isinstance(agent, Mapping):
        errors.append("task.toml must include an [agent] table")
    else:
        raw_user = agent.get("user")
        if not isinstance(raw_user, str) or not raw_user.strip():
            errors.append("[agent].user must be a non-empty non-root username")
        elif (
            raw_user.strip().casefold() == "root"
            or raw_user.strip() == "0"
            or raw_user.strip().startswith("0:")
        ):
            errors.append("[agent].user must not be root")
        else:
            agent_user = raw_user.strip()

    for key_path, value in _iter_string_values(config):
        if _FORBIDDEN_ROUTE_MODIFIER_RE.search(value):
            errors.append(
                f"task.toml field {key_path!r} contains forbidden model route modifier "
                "(:online or @preset/)"
            )
    return agent_user, errors


def _lint_steps_and_artifacts(root: Path, config: Mapping[str, Any]) -> list[str]:
    errors: list[str] = []
    raw_steps = config.get("steps")
    if raw_steps is None:
        if not (root / "instruction.md").is_file():
            errors.append("Missing required instruction.md")
        _, art_errors = _validate_artifact_list(config.get("artifacts"), label="artifacts")
        errors.extend(art_errors)
        return errors

    if not isinstance(raw_steps, list) or not raw_steps:
        return ["[[steps]] must be a non-empty list when present"]

    strategy = config.get("multi_step_reward_strategy", "mean")
    if strategy not in {"mean", "final"}:
        errors.append("multi_step_reward_strategy must be 'mean' or 'final'")

    seen_step_ids: set[str] = set()
    for idx, step in enumerate(raw_steps):
        if not isinstance(step, Mapping):
            errors.append(f"steps[{idx}] must be a table")
            continue
        step_id = step.get("id")
        if not isinstance(step_id, str) or not step_id.strip():
            errors.append(f"steps[{idx}].id must be a non-empty string")
            continue
        if step_id in seen_step_ids:
            errors.append(f"Duplicate step id: {step_id!r}")
        seen_step_ids.add(step_id)
        if not (root / "steps" / step_id / "instruction.md").is_file():
            errors.append(f"Missing step instruction: steps/{step_id}/instruction.md")
        if "min_reward" in step:
            min_reward = step.get("min_reward")
            if isinstance(min_reward, bool) or not isinstance(min_reward, (int, float)):
                errors.append(f"steps[{idx}].min_reward must be numeric")
            elif not 0 <= float(min_reward) <= 1:
                errors.append(f"steps[{idx}].min_reward must be between 0 and 1")
        if "artifacts" in step:
            _, step_art_errors = _validate_artifact_list(
                step.get("artifacts"), label=f"steps[{idx}].artifacts"
            )
            errors.extend(step_art_errors)

    if "artifacts" in config:
        _, art_errors = _validate_artifact_list(config["artifacts"], label="artifacts")
        errors.extend(art_errors)
    elif any("artifacts" not in step for step in raw_steps if isinstance(step, Mapping)):
        errors.append(
            "Multi-step tasks must declare top-level artifacts or per-step artifacts for every step"
        )
    return errors


def lint_task(
    task_dir: Path | str,
    *,
    contract_path: Path | None = None,
) -> dict[str, Any]:
    """Statically verify a task package against isolation, pinning, and boundary contracts."""

    root = Path(task_dir).resolve()
    errors: list[str] = []
    warnings: list[str] = []
    task_id = root.name

    task_toml = root / "task.toml"
    if not task_toml.is_file():
        return {
            "passed": False,
            "task_id": task_id,
            "errors": ["Missing required task.toml"],
            "warnings": warnings,
        }

    try:
        config = tomllib.loads(task_toml.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return {
            "passed": False,
            "task_id": task_id,
            "errors": [f"Failed to parse task.toml: {exc}"],
            "warnings": warnings,
        }

    metadata = config.get("metadata")
    if (
        isinstance(metadata, Mapping)
        and isinstance(metadata.get("id"), str)
        and metadata["id"].strip()
    ):
        task_id = metadata["id"].strip()

    agent_user, role_errors = _lint_config_roles(config)
    errors.extend(role_errors)
    errors.extend(
        _check_dockerfile(
            root / "environment" / "Dockerfile",
            label="environment/Dockerfile",
            forbid_copy_dirs=("tests", "solution"),
            require_non_root_user=agent_user,
        )
    )
    errors.extend(
        _check_dockerfile(
            root / "tests" / "Dockerfile",
            label="tests/Dockerfile",
        )
    )

    if not (root / "solution" / "solve.sh").is_file():
        errors.append("Missing required solution/solve.sh")
    if not (root / "tests" / "test.sh").is_file():
        errors.append("Missing required tests/test.sh")

    errors.extend(_lint_steps_and_artifacts(root, config))
    errors.extend(_check_public_boundary(root, contract_path=contract_path))

    return {
        "passed": len(errors) == 0,
        "task_id": task_id,
        "errors": errors,
        "warnings": warnings,
    }


def _strip_dangerous_mode_bits(mode: int) -> int:
    return mode & ~(stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX)


def _extract_sanitized_tar_stream(
    stream: io.BytesIO,
    target_workspace: Path,
) -> dict[str, Any]:
    target_root = target_workspace.resolve()
    target_root.mkdir(parents=True, exist_ok=True)
    transferred: list[dict[str, Any]] = []
    dropped: list[dict[str, str]] = []

    stream.seek(0)
    with tarfile.open(fileobj=stream, mode="r:") as archive:
        for member in archive.getmembers():
            if member.isfifo() or member.ischr() or member.isblk() or member.isdev():
                dropped.append({"path": member.name, "reason": "special_file"})
                continue
            if member.issym() or member.islnk():
                try:
                    filtered = tarfile.data_filter(member, str(target_root))
                except tarfile.FilterError:
                    dropped.append({"path": member.name, "reason": "symlink_escapes_root"})
                    continue
                link_dest = (target_root / Path(filtered.name).parent / filtered.linkname).resolve()
                if not link_dest.is_relative_to(target_root):
                    dropped.append({"path": member.name, "reason": "symlink_escapes_root"})
                    continue
                member = filtered
            else:
                try:
                    member = tarfile.data_filter(member, str(target_root))
                except tarfile.FilterError:
                    dropped.append({"path": member.name, "reason": "blocked_by_data_filter"})
                    continue

            if member.mode is not None:
                member.mode = _strip_dangerous_mode_bits(member.mode)
            archive.extract(member, path=target_root, filter="data")
            dest_path = target_root / member.name
            if member.isfile() and dest_path.is_file():
                os.chmod(dest_path, _strip_dangerous_mode_bits(os.stat(dest_path).st_mode))
                raw_bytes = dest_path.read_bytes()
                transferred.append(
                    {
                        "path": dest_path.relative_to(target_root).as_posix(),
                        "sha256": _sha256_bytes(raw_bytes),
                        "size_bytes": len(raw_bytes),
                    }
                )

    transferred.sort(key=lambda item: item["path"])
    return {
        "transferred_files": transferred,
        "dropped_entries": dropped,
    }


def extract_sanitized_tar(archive_path: Path | str, target_workspace: Path | str) -> dict[str, Any]:
    """Extract an existing tar archive into a fresh workspace using tarfile.data_filter."""

    raw = Path(archive_path).read_bytes()
    return _extract_sanitized_tar_stream(io.BytesIO(raw), Path(target_workspace))


def _pack_artifact_entry(
    archive: tarfile.TarFile,
    *,
    source_root: Path,
    artifact_root: Path,
    entry_path: Path,
    dropped: list[dict[str, str]],
) -> None:
    rel = entry_path.relative_to(source_root).as_posix()
    st = os.lstat(entry_path)
    mode = st.st_mode

    if stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode) or stat.S_ISBLK(mode) or stat.S_ISCHR(mode):
        dropped.append({"path": rel, "reason": "special_file"})
        return

    if stat.S_ISLNK(mode):
        link_target = os.readlink(entry_path)
        if os.path.isabs(link_target):
            dropped.append({"path": rel, "reason": "symlink_escapes_root"})
            return
        resolved_target = (entry_path.parent / link_target).resolve()
        if not resolved_target.is_relative_to(artifact_root):
            dropped.append({"path": rel, "reason": "symlink_escapes_root"})
            return
        info = tarfile.TarInfo(name=rel)
        info.type = tarfile.SYMTYPE
        info.linkname = link_target
        info.mode = 0o777
        archive.addfile(info)
        return

    if stat.S_ISDIR(mode):
        info = tarfile.TarInfo(name=rel)
        info.type = tarfile.DIRTYPE
        info.mode = _strip_dangerous_mode_bits(stat.S_IMODE(mode)) or 0o755
        archive.addfile(info)
        return

    if stat.S_ISREG(mode):
        data = entry_path.read_bytes()
        info = tarfile.TarInfo(name=rel)
        info.type = tarfile.REGTYPE
        info.size = len(data)
        info.mode = _strip_dangerous_mode_bits(stat.S_IMODE(mode)) or 0o644
        archive.addfile(info, io.BytesIO(data))
        return

    dropped.append({"path": rel, "reason": "unsupported_entry"})


def transfer_sanitized_artifacts(
    source_workspace: Path | str,
    target_workspace: Path | str,
    artifacts: Sequence[str],
) -> dict[str, Any]:
    """Pack declared artifacts from the agent workspace and extract into a clean verifier sandbox."""

    source_root = Path(source_workspace).resolve()
    target_root = Path(target_workspace).resolve()
    target_root.mkdir(parents=True, exist_ok=True)
    normalized_artifacts = [_normalize_artifact_relpath(item) for item in artifacts]

    dropped_during_pack: list[dict[str, str]] = []
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:") as archive:
        for rel_artifact in normalized_artifacts:
            candidate = source_root / rel_artifact
            if not candidate.exists() and not candidate.is_symlink():
                dropped_during_pack.append({"path": rel_artifact, "reason": "missing_artifact"})
                continue
            artifact_root = (
                candidate.resolve()
                if candidate.is_dir() and not candidate.is_symlink()
                else candidate.parent.resolve()
            )
            if not artifact_root.is_relative_to(source_root):
                dropped_during_pack.append({"path": rel_artifact, "reason": "symlink_escapes_root"})
                continue

            if candidate.is_dir() and not candidate.is_symlink():
                _pack_artifact_entry(
                    archive,
                    source_root=source_root,
                    artifact_root=artifact_root,
                    entry_path=candidate,
                    dropped=dropped_during_pack,
                )
                for dirpath, dirnames, filenames in os.walk(candidate, followlinks=False):
                    dirnames.sort()
                    filenames.sort()
                    base = Path(dirpath)
                    for dirname in dirnames:
                        _pack_artifact_entry(
                            archive,
                            source_root=source_root,
                            artifact_root=artifact_root,
                            entry_path=base / dirname,
                            dropped=dropped_during_pack,
                        )
                    for filename in filenames:
                        _pack_artifact_entry(
                            archive,
                            source_root=source_root,
                            artifact_root=artifact_root,
                            entry_path=base / filename,
                            dropped=dropped_during_pack,
                        )
            else:
                _pack_artifact_entry(
                    archive,
                    source_root=source_root,
                    artifact_root=artifact_root,
                    entry_path=candidate,
                    dropped=dropped_during_pack,
                )

    extracted = _extract_sanitized_tar_stream(buffer, target_root)
    return {
        "transferred_files": extracted["transferred_files"],
        "dropped_entries": [*dropped_during_pack, *extracted["dropped_entries"]],
    }


def compute_verifier_sha256(task_dir: Path | str) -> str:
    """Compute a deterministic SHA-256 digest over verifier files uploaded to the verifier sandbox."""

    root = Path(task_dir).resolve()
    tests_dir = root / "tests"
    ignore_patterns = _load_ignore_patterns(tests_dir / ".evalignore")
    return _sha256_tree(
        tests_dir,
        ignore_patterns=ignore_patterns,
        exclude_relpaths=frozenset({".evalignore"}),
    )


def compute_assembly_fingerprint(
    task_dir: Path | str,
    *,
    solution_variant: str = "1",
    model_route: str = "oracle/reference",
    context_sha256_override: str | None = None,
    tools_sha256_override: str | None = None,
) -> dict[str, str]:
    """Compute the 3-axis agentic assembly fingerprint: context, tools, and model route."""

    if _FORBIDDEN_ROUTE_MODIFIER_RE.search(model_route):
        raise ValueError(
            f"Model route {model_route!r} uses a forbidden modifier (:online or @preset/)"
        )

    root = Path(task_dir).resolve()
    if context_sha256_override is not None:
        context_sha256 = context_sha256_override
    else:
        context_hasher = hashlib.sha256()
        _hash_part(context_hasher, "domain", b"eval-context/v1")
        for rel in ("task.toml", "instruction.md"):
            candidate = root / rel
            if candidate.is_file():
                _hash_part(context_hasher, f"file:{rel}", candidate.read_bytes())
            else:
                _hash_part(context_hasher, f"missing:{rel}", b"")
        steps_dir = root / "steps"
        if steps_dir.is_dir():
            _hash_part(context_hasher, "tree:steps", _sha256_tree(steps_dir).encode("ascii"))
        else:
            _hash_part(context_hasher, "missing:steps", b"")
        env_dir = root / "environment"
        if env_dir.is_dir():
            _hash_part(
                context_hasher,
                "tree:environment",
                _sha256_tree(env_dir, exclude_relpaths=frozenset({"Dockerfile"})).encode("ascii"),
            )
        else:
            _hash_part(context_hasher, "missing:environment", b"")
        context_sha256 = context_hasher.hexdigest()

    if tools_sha256_override is not None:
        tools_sha256 = tools_sha256_override
    else:
        solution_dir = root / "solution"
        ignore_patterns = _load_ignore_patterns(solution_dir / ".evalignore")
        tools_hasher = hashlib.sha256()
        _hash_part(tools_hasher, "domain", b"eval-tools/v1")
        _hash_part(
            tools_hasher,
            "tree:solution",
            _sha256_tree(
                solution_dir,
                ignore_patterns=ignore_patterns,
                exclude_relpaths=frozenset({".evalignore"}),
            ).encode("ascii"),
        )
        _hash_part(tools_hasher, "variant", solution_variant.encode("utf-8"))
        tools_sha256 = tools_hasher.hexdigest()

    return {
        "context_sha256": context_sha256,
        "tools_sha256": tools_sha256,
        "model_route": model_route,
    }


def validate_reward_payload(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Validate reward.json against schema_version=1 and all-pass binary blocking semantics."""

    if not isinstance(payload, Mapping):
        raise ValueError("reward.json must be a JSON object")
    schema_version = payload.get("schema_version")
    if not _is_strict_int(schema_version) or schema_version != SCHEMA_VERSION:
        raise ValueError("reward.json must declare integer schema_version == 1")
    reward = payload.get("reward")
    if not _is_strict_int(reward) or reward not in (0, 1):
        raise ValueError("reward.json must declare binary integer reward (0 or 1)")
    blocking_failures = payload.get("blocking_failures")
    if not _is_strict_int(blocking_failures) or blocking_failures < 0:
        raise ValueError("reward.json must declare non-negative integer blocking_failures")
    if blocking_failures > 0 and reward != 0:
        raise ValueError("all-pass blocking gate violated: reward == 1 with blocking_failures > 0")
    if reward == 1 and blocking_failures != 0:
        raise ValueError(
            "all-pass blocking gate violated: reward == 1 requires blocking_failures == 0"
        )

    result = dict(payload)
    for optional_count in ("checks_passed", "checks_total", "advisory_failures"):
        if optional_count in result:
            val = result[optional_count]
            if not _is_strict_int(val) or val < 0:
                raise ValueError(f"reward.json {optional_count!r} must be a non-negative integer")
    return result


def _stage_directory(
    source_dir: Path,
    dest_dir: Path,
    *,
    ignore_patterns: Sequence[str] = (),
    exclude_relpaths: frozenset[str] = frozenset(),
) -> None:
    dest_dir.mkdir(parents=True, exist_ok=True)
    if not source_dir.is_dir():
        return
    for dirpath, dirnames, filenames in os.walk(source_dir, followlinks=False):
        dirnames.sort()
        filenames.sort()
        base = Path(dirpath)
        kept_dirs: list[str] = []
        for dirname in dirnames:
            rel_dir = (base / dirname).relative_to(source_dir).as_posix()
            if rel_dir in exclude_relpaths or _is_ignored(rel_dir, ignore_patterns):
                continue
            (dest_dir / rel_dir).mkdir(parents=True, exist_ok=True)
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs
        for filename in filenames:
            src_file = base / filename
            rel_file = src_file.relative_to(source_dir).as_posix()
            if rel_file in exclude_relpaths or _is_ignored(rel_file, ignore_patterns):
                continue
            dst_file = dest_dir / rel_file
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_file, dst_file)


def _run_verifier(
    *,
    task_dir: Path,
    verifier_workspace: Path,
    verifier_logs_dir: Path,
    step_id: str | None = None,
    extra_env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    verifier_logs_dir.mkdir(parents=True, exist_ok=True)
    reward_path = verifier_logs_dir / "reward.json"
    if reward_path.exists():
        reward_path.unlink()

    repo_root = _find_repo_root(task_dir)
    tests_src = task_dir / "tests"
    ignore_patterns = _load_ignore_patterns(tests_src / ".evalignore")

    with tempfile.TemporaryDirectory(prefix="eval-verifier-tests-") as tmp_tests:
        staged_tests = Path(tmp_tests)
        _stage_directory(
            tests_src,
            staged_tests,
            ignore_patterns=ignore_patterns,
            exclude_relpaths=frozenset({".evalignore"}),
        )
        env = dict(os.environ)
        env.update(
            {
                "EVAL_WORKSPACE_DIR": str(verifier_workspace),
                "EVAL_TESTS_DIR": str(staged_tests),
                "EVAL_VERIFIER_LOGS_DIR": str(verifier_logs_dir),
                "PYTHONPATH": str(repo_root),
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHON_BIN": sys.executable,
            }
        )
        if step_id is not None:
            env["EVAL_STEP_ID"] = step_id
        if extra_env:
            env.update(extra_env)

        completed = subprocess.run(  # nosec B603
            ["/bin/bash", str(staged_tests / "test.sh")],
            cwd=str(verifier_workspace),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    if not reward_path.is_file():
        raise ValueError(
            f"Verifier did not emit reward.json (exit={completed.returncode}): {completed.stderr.strip()}"
        )
    raw_payload = json.loads(reward_path.read_text(encoding="utf-8"))
    validated = validate_reward_payload(raw_payload)
    validated["verifier_exit_code"] = completed.returncode
    return validated


def run_oracle_trial(
    task_dir: Path | str,
    output_dir: Path | str,
    *,
    solution_variant: str = "1",
    model_route: str = "oracle/reference",
    context_sha256_override: str | None = None,
    tools_sha256_override: str | None = None,
    extra_env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Run an oracle trial in isolated agent and verifier workspaces and persist artifacts."""

    root = Path(task_dir).resolve()
    lint_report = lint_task(root)
    if not lint_report["passed"]:
        raise ValueError(f"Task failed lint before oracle run: {lint_report['errors']}")

    config = tomllib.loads((root / "task.toml").read_text(encoding="utf-8"))
    task_id = lint_report["task_id"]
    verifier_sha256 = compute_verifier_sha256(root)
    assembly = compute_assembly_fingerprint(
        root,
        solution_variant=solution_variant,
        model_route=model_route,
        context_sha256_override=context_sha256_override,
        tools_sha256_override=tools_sha256_override,
    )

    out_root = Path(output_dir).resolve()
    artifacts_out = out_root / "artifacts"
    if artifacts_out.exists():
        shutil.rmtree(artifacts_out)
    artifacts_out.mkdir(parents=True, exist_ok=True)

    raw_steps = config.get("steps")
    solve_script = root / "solution" / "solve.sh"

    with tempfile.TemporaryDirectory(prefix="eval-agent-ws-") as tmp_agent:
        agent_workspace = Path(tmp_agent)
        _stage_directory(
            root / "environment",
            agent_workspace,
            exclude_relpaths=frozenset({"Dockerfile"}),
        )

        if raw_steps is None:
            artifacts = list(config["artifacts"])
            agent_env = dict(os.environ)
            agent_env.update(
                {
                    "EVAL_WORKSPACE_DIR": str(agent_workspace),
                    "SOLUTION": str(solution_variant),
                    "PYTHON_BIN": sys.executable,
                }
            )
            if extra_env:
                agent_env.update(extra_env)

            solve_run = subprocess.run(  # nosec B603
                ["/bin/bash", str(solve_script)],
                cwd=str(agent_workspace),
                env=agent_env,
                capture_output=True,
                text=True,
                check=False,
            )
            if solve_run.returncode != 0:
                raise RuntimeError(
                    f"solution/solve.sh failed (exit={solve_run.returncode}): {solve_run.stderr.strip()}"
                )

            transfer = transfer_sanitized_artifacts(agent_workspace, artifacts_out, artifacts)
            with tempfile.TemporaryDirectory(prefix="eval-verifier-ws-") as tmp_verifier:
                verifier_root = Path(tmp_verifier)
                verifier_ws = verifier_root / "workspace"
                verifier_logs = verifier_root / "logs"
                transfer_sanitized_artifacts(artifacts_out, verifier_ws, artifacts)
                reward_payload = _run_verifier(
                    task_dir=root,
                    verifier_workspace=verifier_ws,
                    verifier_logs_dir=verifier_logs,
                    extra_env=extra_env,
                )

            manifest_payload: dict[str, Any] = {
                "schema_version": SCHEMA_VERSION,
                "task_id": task_id,
                "multi_step": False,
                "artifacts": artifacts,
                "files": transfer["transferred_files"],
                "dropped_entries": transfer["dropped_entries"],
            }
            (artifacts_out / "manifest.json").write_text(
                json.dumps(manifest_payload, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )

            result: dict[str, Any] = {
                "schema_version": SCHEMA_VERSION,
                "task_id": task_id,
                "mode": "oracle",
                "solution_variant": str(solution_variant),
                "verifier_sha256": verifier_sha256,
                "assembly": assembly,
                "reward": reward_payload["reward"],
                "reward_valid": True,
                "error_classification": classify_trial_error(),
                "blocking_failures": reward_payload["blocking_failures"],
                "checks_passed": reward_payload.get("checks_passed", 0),
                "checks_total": reward_payload.get("checks_total", 0),
                "advisory_failures": reward_payload.get("advisory_failures", 0),
                "verifier_details": reward_payload,
                "steps": [],
            }
        else:
            strategy = str(config.get("multi_step_reward_strategy", "mean"))
            step_results: list[dict[str, Any]] = []
            manifest_steps: list[dict[str, Any]] = []
            stopped_early = False

            for index, step in enumerate(raw_steps):
                step_id = str(step["id"])
                step_artifacts = list(step.get("artifacts", config.get("artifacts", [])))
                setup_script = root / "steps" / step_id / "setup.sh"
                step_workdir_rel = step.get("workdir")
                step_workdir = (
                    agent_workspace / str(step_workdir_rel)
                    if isinstance(step_workdir_rel, str) and step_workdir_rel.strip()
                    else agent_workspace
                )
                step_workdir.mkdir(parents=True, exist_ok=True)

                agent_env = dict(os.environ)
                agent_env.update(
                    {
                        "EVAL_WORKSPACE_DIR": str(agent_workspace),
                        "EVAL_STEP_ID": step_id,
                        "EVAL_STEP_INDEX": str(index),
                        "SOLUTION": str(solution_variant),
                        "PYTHON_BIN": sys.executable,
                    }
                )
                if extra_env:
                    agent_env.update(extra_env)

                if setup_script.is_file():
                    setup_run = subprocess.run(  # nosec B603
                        ["/bin/bash", str(setup_script)],
                        cwd=str(step_workdir),
                        env=agent_env,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    if setup_run.returncode != 0:
                        raise RuntimeError(
                            f"steps/{step_id}/setup.sh failed (exit={setup_run.returncode}): "
                            f"{setup_run.stderr.strip()}"
                        )

                solve_run = subprocess.run(  # nosec B603
                    ["/bin/bash", str(solve_script)],
                    cwd=str(step_workdir),
                    env=agent_env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if solve_run.returncode != 0:
                    raise RuntimeError(
                        f"solution/solve.sh failed on step {step_id} "
                        f"(exit={solve_run.returncode}): {solve_run.stderr.strip()}"
                    )

                step_artifacts_dir = artifacts_out / "steps" / step_id
                transfer = transfer_sanitized_artifacts(
                    agent_workspace, step_artifacts_dir, step_artifacts
                )
                with tempfile.TemporaryDirectory(
                    prefix=f"eval-verifier-{step_id}-"
                ) as tmp_verifier:
                    verifier_root = Path(tmp_verifier)
                    verifier_ws = verifier_root / "workspace"
                    verifier_logs = verifier_root / "logs"
                    transfer_sanitized_artifacts(step_artifacts_dir, verifier_ws, step_artifacts)
                    reward_payload = _run_verifier(
                        task_dir=root,
                        verifier_workspace=verifier_ws,
                        verifier_logs_dir=verifier_logs,
                        step_id=step_id,
                        extra_env=extra_env,
                    )

                step_results.append(
                    {
                        "step_id": step_id,
                        "reward": reward_payload["reward"],
                        "blocking_failures": reward_payload["blocking_failures"],
                        "checks_passed": reward_payload.get("checks_passed", 0),
                        "checks_total": reward_payload.get("checks_total", 0),
                        "advisory_failures": reward_payload.get("advisory_failures", 0),
                        "verifier_details": reward_payload,
                    }
                )
                manifest_steps.append(
                    {
                        "step_id": step_id,
                        "artifacts": step_artifacts,
                        "files": transfer["transferred_files"],
                        "dropped_entries": transfer["dropped_entries"],
                    }
                )

                min_reward = step.get("min_reward")
                if min_reward is not None and float(reward_payload["reward"]) < float(min_reward):
                    stopped_early = True
                    break

            manifest_payload = {
                "schema_version": SCHEMA_VERSION,
                "task_id": task_id,
                "multi_step": True,
                "multi_step_reward_strategy": strategy,
                "steps": manifest_steps,
            }
            (artifacts_out / "manifest.json").write_text(
                json.dumps(manifest_payload, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )

            total_declared = len(raw_steps)
            if strategy == "final":
                agg_reward: float = (
                    0.0
                    if stopped_early or len(step_results) < total_declared
                    else float(step_results[-1]["reward"])
                )
            else:
                agg_reward = sum(item["reward"] for item in step_results) / total_declared

            result = {
                "schema_version": SCHEMA_VERSION,
                "task_id": task_id,
                "mode": "oracle",
                "solution_variant": str(solution_variant),
                "verifier_sha256": verifier_sha256,
                "assembly": assembly,
                "multi_step_reward_strategy": strategy,
                "stopped_early": stopped_early,
                "reward": agg_reward,
                "reward_valid": True,
                "error_classification": classify_trial_error(),
                "blocking_failures": sum(item["blocking_failures"] for item in step_results),
                "checks_passed": sum(item["checks_passed"] for item in step_results),
                "checks_total": sum(item["checks_total"] for item in step_results),
                "advisory_failures": sum(item["advisory_failures"] for item in step_results),
                "steps": step_results,
            }

    (out_root / "result.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return result


def _verify_saved_manifest_files(base_dir: Path, files: Sequence[Mapping[str, Any]]) -> None:
    for entry in files:
        rel_path = str(entry["path"])
        expected_hash = str(entry["sha256"])
        candidate = base_dir / rel_path
        if not candidate.is_file():
            raise ValueError(f"Saved artifact missing from manifest: {rel_path!r}")
        actual_hash = _sha256_bytes(candidate.read_bytes())
        if actual_hash != expected_hash:
            raise ValueError(
                f"Saved artifact digest mismatch for {rel_path!r}: "
                f"expected {expected_hash}, got {actual_hash}"
            )


def regrade_trial(
    task_dir: Path | str,
    trial_dir: Path | str,
    *,
    output_dir: Path | str | None = None,
    extra_env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Re-score saved trial artifacts offline without rerunning solution/solve.sh."""

    root = Path(task_dir).resolve()
    saved_root = Path(trial_dir).resolve()
    original_result = json.loads((saved_root / "result.json").read_text(encoding="utf-8"))
    artifacts_root = saved_root / "artifacts"
    manifest = json.loads((artifacts_root / "manifest.json").read_text(encoding="utf-8"))
    new_verifier_sha256 = compute_verifier_sha256(root)

    if not manifest.get("multi_step"):
        _verify_saved_manifest_files(artifacts_root, manifest.get("files", []))
        artifacts = list(manifest["artifacts"])
        with tempfile.TemporaryDirectory(prefix="eval-regrade-ws-") as tmp_verifier:
            verifier_root = Path(tmp_verifier)
            verifier_ws = verifier_root / "workspace"
            verifier_logs = verifier_root / "logs"
            transfer_sanitized_artifacts(artifacts_root, verifier_ws, artifacts)
            reward_payload = _run_verifier(
                task_dir=root,
                verifier_workspace=verifier_ws,
                verifier_logs_dir=verifier_logs,
                extra_env=extra_env,
            )

        regraded: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "task_id": original_result["task_id"],
            "mode": "regrade",
            "solution_variant": original_result.get("solution_variant"),
            "verifier_sha256": new_verifier_sha256,
            "regraded_from_verifier_sha256": original_result["verifier_sha256"],
            "assembly": original_result["assembly"],
            "reward": reward_payload["reward"],
            "reward_valid": True,
            "error_classification": classify_trial_error(),
            "blocking_failures": reward_payload["blocking_failures"],
            "checks_passed": reward_payload.get("checks_passed", 0),
            "checks_total": reward_payload.get("checks_total", 0),
            "advisory_failures": reward_payload.get("advisory_failures", 0),
            "verifier_details": reward_payload,
            "steps": [],
        }
    else:
        strategy = str(manifest.get("multi_step_reward_strategy", "mean"))
        step_results: list[dict[str, Any]] = []
        for step_entry in manifest.get("steps", []):
            step_id = str(step_entry["step_id"])
            step_dir = artifacts_root / "steps" / step_id
            _verify_saved_manifest_files(step_dir, step_entry.get("files", []))
            step_artifacts = list(step_entry["artifacts"])
            with tempfile.TemporaryDirectory(prefix=f"eval-regrade-{step_id}-") as tmp_verifier:
                verifier_root = Path(tmp_verifier)
                verifier_ws = verifier_root / "workspace"
                verifier_logs = verifier_root / "logs"
                transfer_sanitized_artifacts(step_dir, verifier_ws, step_artifacts)
                reward_payload = _run_verifier(
                    task_dir=root,
                    verifier_workspace=verifier_ws,
                    verifier_logs_dir=verifier_logs,
                    step_id=step_id,
                    extra_env=extra_env,
                )
            step_results.append(
                {
                    "step_id": step_id,
                    "reward": reward_payload["reward"],
                    "blocking_failures": reward_payload["blocking_failures"],
                    "checks_passed": reward_payload.get("checks_passed", 0),
                    "checks_total": reward_payload.get("checks_total", 0),
                    "advisory_failures": reward_payload.get("advisory_failures", 0),
                    "verifier_details": reward_payload,
                }
            )

        if strategy == "final":
            agg_reward: float = float(step_results[-1]["reward"]) if step_results else 0.0
        else:
            agg_reward = (
                sum(item["reward"] for item in step_results) / len(step_results)
                if step_results
                else 0.0
            )
        regraded = {
            "schema_version": SCHEMA_VERSION,
            "task_id": original_result["task_id"],
            "mode": "regrade",
            "solution_variant": original_result.get("solution_variant"),
            "verifier_sha256": new_verifier_sha256,
            "regraded_from_verifier_sha256": original_result["verifier_sha256"],
            "assembly": original_result["assembly"],
            "multi_step_reward_strategy": strategy,
            "reward": agg_reward,
            "reward_valid": True,
            "error_classification": classify_trial_error(),
            "blocking_failures": sum(item["blocking_failures"] for item in step_results),
            "checks_passed": sum(item["checks_passed"] for item in step_results),
            "checks_total": sum(item["checks_total"] for item in step_results),
            "advisory_failures": sum(item["advisory_failures"] for item in step_results),
            "steps": step_results,
        }

    if output_dir is not None:
        dest = Path(output_dir).resolve()
        dest.mkdir(parents=True, exist_ok=True)
        (dest / "result.json").write_text(
            json.dumps(regraded, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    else:
        (saved_root / "regrade_result.json").write_text(
            json.dumps(regraded, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    return regraded


def _load_trial_result(source: Path | str | Mapping[str, Any]) -> Mapping[str, Any]:
    if isinstance(source, (Path, str)):
        path = Path(source)
        if path.is_dir():
            path = path / "result.json"
        return dict(json.loads(path.read_text(encoding="utf-8")))
    return source


def compare_assembly_ablation(
    baseline: Path | str | Mapping[str, Any],
    candidate: Path | str | Mapping[str, Any],
) -> dict[str, Any]:
    """Compare two trials under a pinned verifier and detect single-axis vs confounded changes."""

    base = _load_trial_result(baseline)
    cand = _load_trial_result(candidate)

    base_verifier = base.get("verifier_sha256")
    cand_verifier = cand.get("verifier_sha256")
    if not isinstance(base_verifier, str) or base_verifier != cand_verifier:
        raise ValueError(
            "Moving-goalpost comparison refused: verifier_sha256 differs between "
            f"baseline ({base_verifier!r}) and candidate ({cand_verifier!r})"
        )

    base_assembly = base.get("assembly", {})
    cand_assembly = cand.get("assembly", {})
    axis_keys = (
        ("context", "context_sha256"),
        ("tools", "tools_sha256"),
        ("model_route", "model_route"),
    )
    varied_axes = [
        axis_name
        for axis_name, field_name in axis_keys
        if base_assembly.get(field_name) != cand_assembly.get(field_name)
    ]

    base_reward = base.get("reward") if base.get("reward_valid", True) else None
    cand_reward = cand.get("reward") if cand.get("reward_valid", True) else None
    reward_delta = (
        round(float(cand_reward) - float(base_reward), 6)
        if base_reward is not None and cand_reward is not None
        else None
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "task_id": base.get("task_id"),
        "verifier_sha256": base_verifier,
        "varied_axes": varied_axes,
        "single_axis": varied_axes[0] if len(varied_axes) == 1 else None,
        "confounded": len(varied_axes) > 1,
        "baseline_reward": base_reward,
        "candidate_reward": cand_reward,
        "reward_delta": reward_delta,
        "blocking_failures_delta": int(cand.get("blocking_failures", 0))
        - int(base.get("blocking_failures", 0)),
        "checks_passed_delta": int(cand.get("checks_passed", 0))
        - int(base.get("checks_passed", 0)),
    }


def _extract_blind_payload(trial: Mapping[str, Any]) -> dict[str, Any]:
    if trial.get("reward_valid") is not True or int(trial.get("blocking_failures", 1)) != 0:
        raise ValueError(
            "Blind pairwise comparison requires passing trials with blocking_failures == 0"
        )
    payload: dict[str, Any] = {
        "artifacts": trial.get("artifacts", {}),
        "checks_passed": trial.get("checks_passed"),
        "checks_total": trial.get("checks_total"),
    }
    if "output_excerpt" in trial:
        payload["output_excerpt"] = trial["output_excerpt"]
    return payload


def prepare_pairwise_comparison(
    trial_a: Mapping[str, Any],
    trial_b: Mapping[str, Any],
    *,
    seed: str,
    comparison_id: str | None = None,
) -> dict[str, Any]:
    """Package two passing trials into a position-debiased blind left/right comparison."""

    payload_a = _extract_blind_payload(trial_a)
    payload_b = _extract_blind_payload(trial_b)
    id_a = str(trial_a.get("trial_id") or trial_a.get("solution_variant") or "trial-a")
    id_b = str(trial_b.get("trial_id") or trial_b.get("solution_variant") or "trial-b")
    digest = _sha256_bytes(f"{seed}:{id_a}:{id_b}".encode("utf-8"))
    swap = int(digest[0], 16) % 2 == 1
    resolved_id = comparison_id or f"cmp-{digest[:12]}"

    if swap:
        left_payload, right_payload = payload_b, payload_a
        blinding_key = {"left": id_b, "right": id_a}
    else:
        left_payload, right_payload = payload_a, payload_b
        blinding_key = {"left": id_a, "right": id_b}

    return {
        "schema_version": SCHEMA_VERSION,
        "comparison_id": resolved_id,
        "task_id": trial_a.get("task_id") or trial_b.get("task_id"),
        "blind_prompt": {
            "comparison_id": resolved_id,
            "left": left_payload,
            "right": right_payload,
        },
        "blinding_key": blinding_key,
    }


def record_pairwise_preference(
    ledger_path: Path | str,
    *,
    comparison_id: str,
    choice: str,
    rationale: str,
    blinding_key: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Append one blind pairwise human preference record to a JSONL ledger."""

    if choice not in ALLOWED_PREFERENCE_CHOICES:
        raise ValueError(f"Unsupported preference choice {choice!r}")
    cleaned_rationale = rationale.strip()
    if not cleaned_rationale:
        raise ValueError("Pairwise preference requires a non-empty rationale")

    entry: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "comparison_id": comparison_id,
        "choice": choice,
        "rationale": cleaned_rationale,
    }
    if blinding_key is not None and choice in {"left", "right"}:
        entry["preferred_trial_id"] = blinding_key.get(choice)

    path = Path(ledger_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, sort_keys=True) + "\n")
    return entry


def evaluate_rubric_alignment(
    preferences: Path | str | Sequence[Mapping[str, Any]],
    rubric_scores: Mapping[str, Mapping[str, Mapping[str, bool]]],
) -> dict[str, Any]:
    """Score candidate binary rubric criteria against a pairwise preference ledger."""

    if isinstance(preferences, (Path, str)):
        lines = Path(preferences).read_text(encoding="utf-8").splitlines()
        records: list[Mapping[str, Any]] = [json.loads(line) for line in lines if line.strip()]
    else:
        records = list(preferences)

    decisive_pairs = 0
    agreements = 0
    reversals = 0
    human_ties = 0
    both_reject_count = 0
    unexplained_ties: list[dict[str, Any]] = []
    grouped_ties: dict[str, list[str]] = {}

    for record in records:
        cmp_id = str(record["comparison_id"])
        choice = str(record["choice"])
        rationale = str(record.get("rationale", "")).strip()
        if choice == "tie":
            human_ties += 1
            continue
        if choice == "both_reject":
            both_reject_count += 1
            continue
        if choice not in {"left", "right"}:
            raise ValueError(f"Unsupported preference choice {choice!r}")

        decisive_pairs += 1
        scores = rubric_scores.get(cmp_id)
        if not isinstance(scores, Mapping):
            raise ValueError(f"Missing rubric scores for comparison {cmp_id!r}")
        left_checks = scores.get("left", {})
        right_checks = scores.get("right", {})
        left_passed = sum(1 for value in left_checks.values() if value is True)
        right_passed = sum(1 for value in right_checks.values() if value is True)

        if left_passed == right_passed:
            unexplained_ties.append(
                {
                    "comparison_id": cmp_id,
                    "choice": choice,
                    "rationale": rationale,
                    "left_passed": left_passed,
                    "right_passed": right_passed,
                }
            )
            grouped_ties.setdefault(rationale, []).append(cmp_id)
        elif (choice == "left" and left_passed > right_passed) or (
            choice == "right" and right_passed > left_passed
        ):
            agreements += 1
        else:
            reversals += 1

    agreement_rate = agreements / decisive_pairs if decisive_pairs > 0 else None
    reversal_rate = reversals / decisive_pairs if decisive_pairs > 0 else None

    return {
        "schema_version": SCHEMA_VERSION,
        "decisive_pairs": decisive_pairs,
        "agreements": agreements,
        "reversals": reversals,
        "unexplained_tie_count": len(unexplained_ties),
        "human_ties": human_ties,
        "both_reject_count": both_reject_count,
        "agreement_rate": agreement_rate,
        "reversal_rate": reversal_rate,
        "unexplained_ties": unexplained_ties,
        "unexplained_ties_by_rationale": grouped_ties,
    }


def classify_trial_error(
    error_code: str | None = None,
    *,
    exit_code: int | None = None,
    stderr: str = "",
) -> dict[str, Any]:
    """Separate transient infrastructure failures from capability timeouts and refusals."""

    normalized = (
        error_code.strip().casefold()
        if isinstance(error_code, str) and error_code.strip()
        else None
    )
    if normalized in TRANSIENT_INFRA_ERROR_CODES or (
        normalized is None and stderr and _TRANSIENT_STDERR_RE.search(stderr)
    ):
        return {
            "category": "transient_infra",
            "reward_valid": False,
            "reward": None,
            "reason": normalized or "transient_stderr",
        }
    if normalized in CAPABILITY_ERROR_CODES or (exit_code is not None and exit_code != 0):
        return {
            "category": "capability_failure",
            "reward_valid": True,
            "reward": 0,
            "reason": normalized or f"exit_code_{exit_code}",
        }
    if normalized is not None:
        return {
            "category": "capability_failure",
            "reward_valid": True,
            "reward": 0,
            "reason": normalized,
        }
    return {
        "category": "none",
        "reward_valid": True,
        "reward": None,
        "reason": "ok",
    }


def summarize_trials(trials: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Aggregate trial outcomes while keeping invalid infrastructure trials out of mean reward."""

    planned_trials = len(trials)
    valid_rewards: list[float] = []
    invalid_reasons: dict[str, int] = {}
    passed_trials = 0
    failed_valid_trials = 0

    for trial in trials:
        if trial.get("reward_valid") is False:
            err = trial.get("error_classification")
            reason = (
                str(err.get("reason"))
                if isinstance(err, Mapping) and err.get("reason")
                else "invalid_trial"
            )
            invalid_reasons[reason] = invalid_reasons.get(reason, 0) + 1
            continue
        reward_val = float(trial.get("reward", 0))
        valid_rewards.append(reward_val)
        if reward_val >= 1.0:
            passed_trials += 1
        else:
            failed_valid_trials += 1

    valid_trials = len(valid_rewards)
    invalid_trials = planned_trials - valid_trials
    mean_reward = sum(valid_rewards) / valid_trials if valid_trials > 0 else None

    return {
        "schema_version": SCHEMA_VERSION,
        "planned_trials": planned_trials,
        "valid_trials": valid_trials,
        "invalid_trials": invalid_trials,
        "passed_trials": passed_trials,
        "failed_valid_trials": failed_valid_trials,
        "mean_reward": mean_reward,
        "invalid_reasons": invalid_reasons,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    lint_cmd = subparsers.add_parser("lint", help="Statically lint a task package")
    lint_cmd.add_argument("task_dir", type=Path)
    lint_cmd.add_argument("--contract", type=Path, default=None)

    oracle_cmd = subparsers.add_parser("oracle", help="Run an oracle trial for a task package")
    oracle_cmd.add_argument("task_dir", type=Path)
    oracle_cmd.add_argument("--output-dir", type=Path, required=True)
    oracle_cmd.add_argument("--solution", default="1")
    oracle_cmd.add_argument("--model-route", default="oracle/reference")

    regrade_cmd = subparsers.add_parser("regrade", help="Regrade saved trial artifacts offline")
    regrade_cmd.add_argument("task_dir", type=Path)
    regrade_cmd.add_argument("trial_dir", type=Path)
    regrade_cmd.add_argument("--output-dir", type=Path, default=None)

    ablation_cmd = subparsers.add_parser("ablation", help="Compare two trials under one verifier")
    ablation_cmd.add_argument("baseline", type=Path)
    ablation_cmd.add_argument("candidate", type=Path)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if args.command == "lint":
        report = lint_task(args.task_dir, contract_path=args.contract)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if report["passed"] else 1
    if args.command == "oracle":
        result = run_oracle_trial(
            args.task_dir,
            args.output_dir,
            solution_variant=args.solution,
            model_route=args.model_route,
        )
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if float(result["reward"]) >= 1.0 else 1
    if args.command == "regrade":
        result = regrade_trial(args.task_dir, args.trial_dir, output_dir=args.output_dir)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if float(result["reward"]) >= 1.0 else 1
    comparison = compare_assembly_ablation(args.baseline, args.candidate)
    print(json.dumps(comparison, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
