"""Deterministic detection-logic false-positive trap synthesizer and offline evaluator.

Pure Python standard-library module designed for local/offline detection engineering
so analysts never upload proprietary Sigma/KQL/SPL rules to an external service.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
import re
from typing import Any

LEAF_OPERATORS: frozenset[str] = frozenset(
    {"contains", "startswith", "endswith", "equals", "regex"}
)
COMBINATOR_OPERATORS: frozenset[str] = frozenset({"all_of", "any_of", "not_of"})
ALL_OPERATORS: frozenset[str] = LEAF_OPERATORS | COMBINATOR_OPERATORS

VALID_PARENT_CONTEXTS: frozenset[str] = frozenset({"iis_w3wp", "windows_service", "linux_server"})

# Regex syntax that is not literal text: character classes, escapes such as \b or
# \x41, group openings, counted repeats and repeated wildcards.
_REGEX_SYNTAX_RE = re.compile(
    r"\[\^?\]?(?:\\.|[^\]\\])*\]"
    r"|\\(?:x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|[A-Za-z0-9])"
    r"|\(\?(?:P?<\w+>|P=\w+|<?[=!]|>|[A-Za-z-]*[:)])"
    r"|\{[0-9]*,?[0-9]*\}"
    r"|\.(?=[*+?{])"
    r"|\\(?P<literal>.)"
)
_REGEX_LITERAL_SEGMENT_RE = re.compile(r"[A-Za-z0-9._:/-]{2,}")
# Benign command lines that name a rule's token on its own, not inside a longer word.
_CLI_OPTION_PAYLOAD = "service-agent.exe --config-{}-adapter --mode=verify"
_ADMIN_ARGUMENT_PAYLOAD = "ops-maintenance.exe --audit-arg {} --noop"
_SLUG_SAFE_RE = re.compile(r"[^A-Za-z0-9_-]+")


class ObservableProvenance(str, Enum):
    """Provenance classification aligned with observables-v1."""

    QUOTED_VERBATIM = "quoted_verbatim"
    ASSEMBLED_FROM_PARTS = "assembled_from_parts"
    DESCRIBED_NOT_QUOTED = "described_not_quoted"
    INFERRED = "inferred"
    SYNTHETIC_TRAP = "synthetic_trap"


@dataclass(frozen=True, slots=True)
class DetectionPredicate:
    """Composable boolean predicate evaluated against normalized event dictionaries."""

    op: str
    field: str = "command_line"
    value: str = ""
    case_sensitive: bool = False
    children: tuple[DetectionPredicate, ...] = ()

    def __post_init__(self) -> None:
        if self.op not in ALL_OPERATORS:
            raise ValueError(f"Unsupported predicate operator: {self.op!r}")

        if self.op in LEAF_OPERATORS:
            if self.children:
                raise ValueError(f"Leaf operator {self.op!r} cannot have children")
            if not isinstance(self.field, str) or not self.field.strip():
                raise ValueError(f"Leaf operator {self.op!r} requires a non-empty field name")
            if not isinstance(self.value, str):
                raise ValueError(f"Leaf operator {self.op!r} requires a string value")
            # An empty field can be tested with equals. Every other operator would
            # match any event when its value is empty.
            if not self.value and self.op != "equals":
                raise ValueError(f"Leaf operator {self.op!r} requires a non-empty value")
            if self.op == "regex":
                flags = 0 if self.case_sensitive else re.IGNORECASE
                try:
                    re.compile(self.value, flags)
                except re.error as exc:
                    raise ValueError(f"Invalid regex pattern {self.value!r}: {exc}") from exc
        else:
            if not self.children:
                raise ValueError(f"Combinator operator {self.op!r} requires at least one child")
            for child in self.children:
                if not isinstance(child, DetectionPredicate):
                    raise ValueError(
                        f"Combinator {self.op!r} children must be DetectionPredicate instances"
                    )

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DetectionPredicate:
        if not isinstance(data, Mapping):
            raise ValueError("Predicate definition must be a JSON object")
        op = data.get("op")
        if not isinstance(op, str):
            raise ValueError("Predicate requires a string 'op'")
        if op in COMBINATOR_OPERATORS:
            raw_children = data.get("children")
            if not isinstance(raw_children, Sequence) or isinstance(raw_children, (str, bytes)):
                raise ValueError(f"Combinator {op!r} requires a list of child predicates")
            children = tuple(cls.from_dict(child) for child in raw_children)
            return cls(op=op, children=children)
        if op not in LEAF_OPERATORS:
            raise ValueError(f"Unsupported predicate operator: {op!r}")
        field_name = data.get("field", "command_line")
        if not isinstance(field_name, str):
            raise ValueError(f"Leaf operator {op!r} requires a string 'field'")
        value = data.get("value")
        if not isinstance(value, str):
            raise ValueError(f"Leaf operator {op!r} on {field_name!r} requires a string 'value'")
        case_sensitive = data.get("case_sensitive", False)
        if not isinstance(case_sensitive, bool):
            raise ValueError("'case_sensitive' must be a boolean")
        return cls(
            op=op,
            field=field_name,
            value=value,
            case_sensitive=case_sensitive,
        )

    def to_dict(self) -> dict[str, Any]:
        if self.op in COMBINATOR_OPERATORS:
            return {
                "op": self.op,
                "children": [child.to_dict() for child in self.children],
            }
        return {
            "op": self.op,
            "field": self.field,
            "value": self.value,
            "case_sensitive": self.case_sensitive,
        }

    def matches(self, event: Mapping[str, Any]) -> bool:
        if self.op == "all_of":
            return all(child.matches(event) for child in self.children)
        if self.op == "any_of":
            return any(child.matches(event) for child in self.children)
        if self.op == "not_of":
            return not any(child.matches(event) for child in self.children)

        raw = event.get(self.field)
        text = "" if raw is None else str(raw)
        needle = self.value

        if self.op == "regex":
            flags = 0 if self.case_sensitive else re.IGNORECASE
            return re.search(needle, text, flags) is not None

        if not self.case_sensitive:
            text = text.casefold()
            needle = needle.casefold()

        if self.op == "contains":
            return needle in text
        if self.op == "startswith":
            return text.startswith(needle)
        if self.op == "endswith":
            return text.endswith(needle)
        if self.op == "equals":
            return text == needle
        raise ValueError(f"Unsupported predicate operator: {self.op!r}")

    def matched_fields(self, event: Mapping[str, Any]) -> tuple[str, ...]:
        """Return fields that positively matched ``event`` (excluding negated subtrees)."""

        if self.op == "not_of":
            return ()
        if self.op in {"all_of", "any_of"}:
            if not self.matches(event):
                return ()
            fields: list[str] = []
            for child in self.children:
                for name in child.matched_fields(event):
                    if name not in fields:
                        fields.append(name)
            return tuple(fields)
        return (self.field,) if self.matches(event) else ()


def _coerce_provenance(raw: object) -> ObservableProvenance:
    if isinstance(raw, ObservableProvenance):
        return raw
    if isinstance(raw, str):
        try:
            return ObservableProvenance(raw.strip())
        except ValueError as exc:
            raise ValueError(f"Unsupported observable provenance: {raw!r}") from exc
    raise ValueError(f"Unsupported observable provenance: {raw!r}")


@dataclass(frozen=True, slots=True)
class DetectionRule:
    """Candidate detection rule evaluated locally without external upload."""

    rule_id: str
    title: str
    predicate: DetectionPredicate
    required_parent_images: tuple[str, ...] = ()
    provenance: ObservableProvenance = ObservableProvenance.QUOTED_VERBATIM
    description: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.rule_id, str) or not self.rule_id.strip():
            raise ValueError("DetectionRule requires a non-empty rule_id")
        if not isinstance(self.title, str) or not self.title.strip():
            raise ValueError("DetectionRule requires a non-empty title")
        if not isinstance(self.predicate, DetectionPredicate):
            raise ValueError("DetectionRule requires a DetectionPredicate")
        object.__setattr__(self, "provenance", _coerce_provenance(self.provenance))
        # Dropping a blank name could leave the rule open to every parent process.
        if not all(isinstance(item, str) and item.strip() for item in self.required_parent_images):
            raise ValueError("'required_parent_images' must contain only non-empty strings")
        object.__setattr__(
            self,
            "required_parent_images",
            tuple(item.strip() for item in self.required_parent_images),
        )

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DetectionRule:
        if not isinstance(data, Mapping):
            raise ValueError("Rule definition must be a JSON object")
        rule_id = data.get("rule_id")
        title = data.get("title")
        raw_predicate = data.get("predicate")
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise ValueError("Rule requires a non-empty string 'rule_id'")
        if not isinstance(title, str) or not title.strip():
            raise ValueError("Rule requires a non-empty string 'title'")
        if not isinstance(raw_predicate, Mapping):
            raise ValueError("Rule requires a 'predicate' object")
        raw_parents = data.get("required_parent_images", ())
        if isinstance(raw_parents, (str, bytes)) or not isinstance(raw_parents, Sequence):
            raise ValueError("'required_parent_images' must be a list of image names or paths")
        parents = tuple(raw_parents)
        raw_provenance = data.get("provenance", ObservableProvenance.QUOTED_VERBATIM.value)
        description = data.get("description", "")
        if not isinstance(description, str):
            raise ValueError("'description' must be a string")
        return cls(
            rule_id=rule_id.strip(),
            title=title.strip(),
            predicate=DetectionPredicate.from_dict(raw_predicate),
            required_parent_images=parents,
            provenance=_coerce_provenance(raw_provenance),
            description=description,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "predicate": self.predicate.to_dict(),
            "required_parent_images": list(self.required_parent_images),
            "provenance": self.provenance.value,
            "description": self.description,
        }

    def matches_parent(self, event: Mapping[str, Any]) -> bool:
        if not self.required_parent_images:
            return True
        raw_parent = event.get("parent_image")
        if not isinstance(raw_parent, str) or not raw_parent.strip():
            return False
        parent_norm = raw_parent.strip().replace("\\", "/").casefold()
        parent_basename = parent_norm.rsplit("/", 1)[-1]
        for required in self.required_parent_images:
            req_norm = required.replace("\\", "/").casefold()
            if "/" not in req_norm:
                if parent_basename == req_norm:
                    return True
            elif parent_norm == req_norm or parent_norm.endswith(f"/{req_norm}"):
                return True
        return False

    def matches(self, event: Mapping[str, Any]) -> bool:
        return self.matches_parent(event) and self.predicate.matches(event)


@dataclass(frozen=True, slots=True)
class CorpusSample:
    """One labeled telemetry event for rule evaluation."""

    sample_id: str
    label: str
    expected_malicious: bool
    event: dict[str, str]
    provenance: ObservableProvenance = ObservableProvenance.QUOTED_VERBATIM
    trap_reason: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.sample_id, str) or not self.sample_id.strip():
            raise ValueError("CorpusSample requires a non-empty sample_id")
        if not isinstance(self.label, str) or not self.label.strip():
            raise ValueError("CorpusSample requires a non-empty label")
        if not isinstance(self.expected_malicious, bool):
            raise ValueError("CorpusSample 'expected_malicious' must be a boolean")
        if not isinstance(self.event, Mapping):
            raise ValueError("CorpusSample 'event' must be a mapping")
        normalized_event = {
            str(key): str(val) for key, val in self.event.items() if val is not None
        }
        object.__setattr__(self, "event", normalized_event)
        object.__setattr__(self, "provenance", _coerce_provenance(self.provenance))

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CorpusSample:
        if not isinstance(data, Mapping):
            raise ValueError("Corpus sample must be a JSON object")
        sample_id = data.get("sample_id")
        label = data.get("label")
        expected_malicious = data.get("expected_malicious")
        event = data.get("event")
        if not isinstance(sample_id, str) or not sample_id.strip():
            raise ValueError("Sample requires a non-empty string 'sample_id'")
        if not isinstance(label, str) or not label.strip():
            raise ValueError("Sample requires a non-empty string 'label'")
        if not isinstance(expected_malicious, bool):
            raise ValueError("Sample requires a boolean 'expected_malicious'")
        if not isinstance(event, Mapping):
            raise ValueError("Sample requires an 'event' object")
        raw_provenance = data.get("provenance", ObservableProvenance.QUOTED_VERBATIM.value)
        trap_reason = data.get("trap_reason")
        if trap_reason is not None and not isinstance(trap_reason, str):
            raise ValueError("'trap_reason' must be a string or null")
        return cls(
            sample_id=sample_id.strip(),
            label=label.strip(),
            expected_malicious=expected_malicious,
            event={str(k): str(v) for k, v in event.items() if v is not None},
            provenance=_coerce_provenance(raw_provenance),
            trap_reason=trap_reason,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "sample_id": self.sample_id,
            "label": self.label,
            "expected_malicious": self.expected_malicious,
            "event": dict(self.event),
            "provenance": self.provenance.value,
            "trap_reason": self.trap_reason,
        }


def get_benign_parent_baseline(parent_context: str = "iis_w3wp") -> tuple[CorpusSample, ...]:
    """Return curated benign enterprise baseline telemetry for the requested parent context."""

    if parent_context not in VALID_PARENT_CONTEXTS:
        allowed = ", ".join(sorted(VALID_PARENT_CONTEXTS))
        raise ValueError(
            f"Unsupported parent_context {parent_context!r}; expected one of: {allowed}"
        )

    if parent_context == "iis_w3wp":
        return (
            CorpusSample(
                sample_id="baseline-iis-w3wp-csc",
                label="Benign IIS w3wp.exe dynamic ASP.NET compilation via csc.exe",
                expected_malicious=False,
                event={
                    "parent_image": r"C:\Windows\System32\inetsrv\w3wp.exe",
                    "image": r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe",
                    "command_line": (
                        r'"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /noconfig '
                        r'/fullpaths @"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary '
                        r'ASP.NET Files\root\App_Web_health.cmdline" /out:App_Web_health.dll'
                    ),
                    "url_path": "/healthz/status.aspx",
                },
                provenance=ObservableProvenance.SYNTHETIC_TRAP,
                trap_reason="benign_parent_baseline:iis_aspnet_compilation",
            ),
            CorpusSample(
                sample_id="baseline-iis-w3wp-cvtres",
                label="Benign IIS w3wp.exe resource linker cvtres.exe",
                expected_malicious=False,
                event={
                    "parent_image": r"C:\Windows\System32\inetsrv\w3wp.exe",
                    "image": r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\cvtres.exe",
                    "command_line": (
                        r"cvtres.exe /NOLOGO /READONLY /MACHINE:AMD64 "
                        r'/OUT:"C:\Windows\TEMP\RES4A12.tmp" /RES:App_Web_health.res'
                    ),
                },
                provenance=ObservableProvenance.SYNTHETIC_TRAP,
                trap_reason="benign_parent_baseline:iis_resource_link",
            ),
            CorpusSample(
                sample_id="baseline-iis-appcmd",
                label="Benign IIS administration appcmd.exe status check",
                expected_malicious=False,
                event={
                    "parent_image": r"C:\Windows\System32\services.exe",
                    "image": r"C:\Windows\System32\inetsrv\appcmd.exe",
                    "command_line": r"C:\Windows\System32\inetsrv\appcmd.exe list apppool /state:Started",
                },
                provenance=ObservableProvenance.SYNTHETIC_TRAP,
                trap_reason="benign_parent_baseline:iis_admin_appcmd",
            ),
            CorpusSample(
                sample_id="baseline-iis-aspx-healthcheck",
                label="Benign IIS w3wp.exe normal .aspx health check request",
                expected_malicious=False,
                event={
                    "parent_image": r"C:\Windows\System32\inetsrv\w3wp.exe",
                    "image": r"C:\Windows\System32\inetsrv\w3wp.exe",
                    "command_line": r"C:\Windows\System32\inetsrv\w3wp.exe -ap DefaultAppPool -v v4.0",
                    "http_method": "GET",
                    "url_path": "/healthz/status.aspx?check=ready",
                },
                provenance=ObservableProvenance.SYNTHETIC_TRAP,
                trap_reason="benign_parent_baseline:iis_http_aspx",
            ),
            CorpusSample(
                sample_id="baseline-non-iis-deploy-force",
                label="Benign non-IIS deployment script using -Force:True under services.exe",
                expected_malicious=False,
                event={
                    "parent_image": r"C:\Windows\System32\services.exe",
                    "image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                    "command_line": (
                        r"powershell.exe -NoProfile -ExecutionPolicy Bypass "
                        r"-File C:\deploy\publish.ps1 -Force:True"
                    ),
                },
                provenance=ObservableProvenance.SYNTHETIC_TRAP,
                trap_reason="benign_parent_baseline:non_iis_parent_powershell",
            ),
        )

    if parent_context == "windows_service":
        return (
            CorpusSample(
                sample_id="baseline-win-svc-sc",
                label="Benign Windows svchost.exe querying service state",
                expected_malicious=False,
                event={
                    "parent_image": r"C:\Windows\System32\svchost.exe",
                    "image": r"C:\Windows\System32\sc.exe",
                    "command_line": "sc.exe queryex type= service state= active",
                },
                provenance=ObservableProvenance.SYNTHETIC_TRAP,
                trap_reason="benign_parent_baseline:windows_service_query",
            ),
            CorpusSample(
                sample_id="baseline-win-svc-sqlcmd",
                label="Benign Windows service health check via sqlcmd.exe",
                expected_malicious=False,
                event={
                    "parent_image": r"C:\Windows\System32\services.exe",
                    "image": r"C:\Program Files\Microsoft SQL Server\Client SDK\ODBC\170\Tools\Binn\SQLCMD.EXE",
                    "command_line": 'sqlcmd.exe -S tcp:db01.corp.example,1433 -Q "SELECT 1"',
                },
                provenance=ObservableProvenance.SYNTHETIC_TRAP,
                trap_reason="benign_parent_baseline:windows_sqlcmd_probe",
            ),
            CorpusSample(
                sample_id="baseline-win-svc-tiworker",
                label="Benign Windows Update TiWorker telemetry lookup",
                expected_malicious=False,
                event={
                    "parent_image": r"C:\Windows\servicing\TrustedInstaller.exe",
                    "image": r"C:\Windows\WinSxS\amd64_microsoft-windows-servicingstack\TiWorker.exe",
                    "command_line": "TiWorker.exe -Embedding /p:Resource:ServicingManifest",
                },
                provenance=ObservableProvenance.SYNTHETIC_TRAP,
                trap_reason="benign_parent_baseline:windows_update_tiworker",
            ),
            CorpusSample(
                sample_id="baseline-win-svc-sccm",
                label="Benign SCCM inventory collection script under services.exe",
                expected_malicious=False,
                event={
                    "parent_image": r"C:\Windows\System32\services.exe",
                    "image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                    "command_line": (
                        r"powershell.exe -NoProfile -ExecutionPolicy RemoteSigned "
                        r"-File C:\ProgramData\CCM\inventory.ps1"
                    ),
                },
                provenance=ObservableProvenance.SYNTHETIC_TRAP,
                trap_reason="benign_parent_baseline:windows_sccm_inventory",
            ),
        )

    # linux_server
    return (
        CorpusSample(
            sample_id="baseline-linux-systemd-journal",
            label="Benign systemd journal log verification",
            expected_malicious=False,
            event={
                "parent_image": "/usr/lib/systemd/systemd",
                "image": "/usr/bin/journalctl",
                "command_line": "journalctl --unit=nginx.service --since='5 minutes ago' --no-pager",
            },
            provenance=ObservableProvenance.SYNTHETIC_TRAP,
            trap_reason="benign_parent_baseline:linux_systemd_journal",
        ),
        CorpusSample(
            sample_id="baseline-linux-nginx-reload",
            label="Benign nginx configuration reload",
            expected_malicious=False,
            event={
                "parent_image": "/usr/lib/systemd/systemd",
                "image": "/usr/sbin/nginx",
                "command_line": "/usr/sbin/nginx -s reload -c /etc/nginx/nginx.conf",
            },
            provenance=ObservableProvenance.SYNTHETIC_TRAP,
            trap_reason="benign_parent_baseline:linux_nginx_reload",
        ),
        CorpusSample(
            sample_id="baseline-linux-fwupdmgr",
            label="Benign Linux firmware update controller check",
            expected_malicious=False,
            event={
                "parent_image": "/usr/lib/systemd/systemd",
                "image": "/usr/bin/fwupdmgr",
                "command_line": "fwupdmgr refresh --device firmware-iwr-controller",
            },
            provenance=ObservableProvenance.SYNTHETIC_TRAP,
            trap_reason="benign_parent_baseline:linux_firmware_refresh",
        ),
        CorpusSample(
            sample_id="baseline-linux-auditd-helper",
            label="Benign Linux audit helper checking service context",
            expected_malicious=False,
            event={
                "parent_image": "/usr/sbin/cron",
                "image": "/usr/local/bin/auditd-helper",
                "command_line": "auditd-helper --whoami-context=service-account --format=json",
            },
            provenance=ObservableProvenance.SYNTHETIC_TRAP,
            trap_reason="benign_parent_baseline:linux_audit_helper",
        ),
    )


@dataclass(frozen=True, slots=True)
class _PositiveLeafToken:
    field: str
    token: str
    case_sensitive: bool
    op: str
    leaf: DetectionPredicate

    def collides_with(self, payload: str) -> bool:
        """Return whether a match on a payload that names the token alone is a collision.

        A bounded regex such as ``\\btoken\\b`` is meant to match there. It collides
        only when it still matches the same text with the token part of a longer word.
        An option prefix or a colon or slash at the end already bounds the token.
        """

        if self.op != "regex" or not self._matches(payload, self.token):
            return True
        longer = []
        if not self.token.startswith(("-", "/")):
            longer.append(f"x{self.token}")
        if not self.token.endswith((":", "/")):
            longer.append(f"{self.token}x")
        return any(self._matches(payload, word) for word in longer)

    def _matches(self, payload: str, word: str) -> bool:
        return self.leaf.matches({self.field: payload.format(word)})


def _regex_literal_segments(pattern: str) -> list[str]:
    text = _REGEX_SYNTAX_RE.sub(lambda match: match["literal"] or " ", pattern)
    return _REGEX_LITERAL_SEGMENT_RE.findall(text)


def _collect_positive_tokens(predicate: DetectionPredicate) -> list[_PositiveLeafToken]:
    """Walk predicate AST collecting positive leaf tokens (ignoring negated subtrees)."""

    if predicate.op == "not_of":
        return []
    if predicate.op in {"all_of", "any_of"}:
        collected: list[_PositiveLeafToken] = []
        for child in predicate.children:
            collected.extend(_collect_positive_tokens(child))
        return collected

    if predicate.op == "contains":
        if predicate.value.strip():
            return [
                _PositiveLeafToken(
                    field=predicate.field,
                    token=predicate.value,
                    case_sensitive=predicate.case_sensitive,
                    op=predicate.op,
                    leaf=predicate,
                )
            ]
        return []

    if predicate.op == "regex":
        tokens: list[_PositiveLeafToken] = []
        for segment in _regex_literal_segments(predicate.value):
            tokens.append(
                _PositiveLeafToken(
                    field=predicate.field,
                    token=segment,
                    case_sensitive=predicate.case_sensitive,
                    op=predicate.op,
                    leaf=predicate,
                )
            )
        return tokens

    if predicate.value.strip():
        return [
            _PositiveLeafToken(
                field=predicate.field,
                token=predicate.value,
                case_sensitive=predicate.case_sensitive,
                op=predicate.op,
                leaf=predicate,
            )
        ]
    return []


def _default_parent_for_rule(rule: DetectionRule, parent_context: str) -> str:
    if rule.required_parent_images:
        first = rule.required_parent_images[0]
        if "\\" in first or "/" in first:
            return first
        if parent_context == "linux_server":
            return f"/usr/sbin/{first}"
        if first.casefold() == "w3wp.exe":
            return r"C:\Windows\System32\inetsrv\w3wp.exe"
        return rf"C:\Windows\System32\{first}"
    if parent_context == "iis_w3wp":
        return r"C:\Windows\System32\inetsrv\w3wp.exe"
    if parent_context == "windows_service":
        return r"C:\Windows\System32\services.exe"
    return "/usr/lib/systemd/systemd"


def _non_target_parent(parent_context: str) -> str:
    if parent_context == "linux_server":
        return "/usr/lib/systemd/systemd"
    return r"C:\Windows\System32\services.exe"


def _build_event_for_field(
    *,
    target_field: str,
    payload: str,
    parent_image: str,
    image: str,
    extra: Mapping[str, str] | None = None,
) -> dict[str, str]:
    event: dict[str, str] = {
        "parent_image": parent_image,
        "image": image,
        "command_line": payload,
    }
    event[target_field] = payload
    if extra:
        for key, value in extra.items():
            event.setdefault(key, value)
    return event


def _slugify(value: str) -> str:
    cleaned = _SLUG_SAFE_RE.sub("-", value.strip().lower()).strip("-")
    return cleaned[:32] or "token"


def generate_fp_traps(
    rule: DetectionRule,
    *,
    parent_context: str = "iis_w3wp",
) -> tuple[CorpusSample, ...]:
    """Synthesize deterministic benign enterprise collision traps for a candidate rule."""

    if parent_context not in VALID_PARENT_CONTEXTS:
        allowed = ", ".join(sorted(VALID_PARENT_CONTEXTS))
        raise ValueError(
            f"Unsupported parent_context {parent_context!r}; expected one of: {allowed}"
        )

    tokens = _collect_positive_tokens(rule.predicate)
    default_parent = _default_parent_for_rule(rule, parent_context)
    non_target_parent = _non_target_parent(parent_context)
    traps: list[CorpusSample] = []
    candidates: list[CorpusSample] = []
    seen_ids: set[str] = set()

    def _add_trap(
        sample_id: str,
        label: str,
        event: dict[str, str],
        trap_reason: str,
    ) -> None:
        candidates.append(
            CorpusSample(
                sample_id=sample_id,
                label=label,
                expected_malicious=False,
                event=event,
                provenance=ObservableProvenance.SYNTHETIC_TRAP,
                trap_reason=trap_reason,
            )
        )

    for leaf in tokens:
        candidates.clear()
        lower = leaf.token.casefold()
        slug = _slugify(leaf.token)
        matched_known = False

        if "rce:" in lower or lower == "rce":
            matched_known = True
            _add_trap(
                f"trap-{rule.rule_id}-rce-force",
                "Benign PowerShell publish script with -Force:True colliding with RCE:",
                _build_event_for_field(
                    target_field=leaf.field,
                    payload=(
                        r"powershell.exe -NoProfile -ExecutionPolicy Bypass "
                        r"-File C:\deploy\publish.ps1 -Force:True"
                    ),
                    parent_image=default_parent,
                    image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                ),
                "substring_collision:rce_vs_force",
            )
            _add_trap(
                f"trap-{rule.rule_id}-rce-resource",
                "Benign dotnet build /p:Resource:AppManifest colliding with RCE:",
                _build_event_for_field(
                    target_field=leaf.field,
                    payload="dotnet.exe build --configuration Release /p:Resource:AppManifest",
                    parent_image=default_parent,
                    image=r"C:\Program Files\dotnet\dotnet.exe",
                ),
                "substring_collision:rce_vs_resource",
            )
            _add_trap(
                f"trap-{rule.rule_id}-rce-source",
                "Benign msbuild /p:Source:Production colliding with RCE:",
                _build_event_for_field(
                    target_field=leaf.field,
                    payload="msbuild.exe WebApp.sln /p:Source:Production",
                    parent_image=default_parent,
                    image=r"C:\Program Files\Microsoft Visual Studio\MSBuild\Current\Bin\MSBuild.exe",
                ),
                "substring_collision:rce_vs_source",
            )

        if "iwr" in lower:
            matched_known = True
            _add_trap(
                f"trap-{rule.rule_id}-iwr-firmware",
                "Benign firmware refresh with firmware-iwr-controller colliding with iwr",
                _build_event_for_field(
                    target_field=leaf.field,
                    payload="fwupdmgr refresh --device firmware-iwr-controller",
                    parent_image=default_parent,
                    image="/usr/bin/fwupdmgr",
                ),
                "substring_collision:iwr_vs_firmware",
            )
            _add_trap(
                f"trap-{rule.rule_id}-iwr-tiworker",
                "Benign Windows event query for Microsoft-Windows-TiWorker",
                _build_event_for_field(
                    target_field=leaf.field,
                    payload="powershell.exe Get-WinEvent -ProviderName Microsoft-Windows-TiWorker",
                    parent_image=default_parent,
                    image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                ),
                "benign_enterprise_noise:tiworker_event_query",
            )

        if "whoami" in lower:
            matched_known = True
            _add_trap(
                f"trap-{rule.rule_id}-whoami-auditd",
                "Benign auditd-helper using --whoami-context option",
                _build_event_for_field(
                    target_field=leaf.field,
                    payload="auditd-helper --whoami-context=service-account",
                    parent_image=default_parent,
                    image="/usr/local/bin/auditd-helper",
                ),
                "substring_collision:whoami_vs_flag",
            )

        if "cmd" in lower.replace("sqlcmd", ""):
            matched_known = True
            _add_trap(
                f"trap-{rule.rule_id}-cmd-sqlcmd",
                "Benign sqlcmd.exe database health check colliding with cmd",
                _build_event_for_field(
                    target_field=leaf.field,
                    payload='sqlcmd.exe -S tcp:db01.corp.example,1433 -Q "SELECT 1"',
                    parent_image=default_parent,
                    image=r"C:\Program Files\Microsoft SQL Server\Client SDK\ODBC\170\Tools\Binn\SQLCMD.EXE",
                ),
                "substring_collision:cmd_vs_sqlcmd",
            )

        if "powershell" in lower or "pwsh" in lower:
            matched_known = True
            shell_bin = (
                "pwsh.exe" if "pwsh" in lower and "powershell" not in lower else "powershell.exe"
            )
            _add_trap(
                f"trap-{rule.rule_id}-shell-non-iis-parent",
                f"Benign SCCM deployment agent launching {shell_bin} under services.exe",
                _build_event_for_field(
                    target_field=leaf.field,
                    payload=(
                        f"{shell_bin} -NoProfile -ExecutionPolicy RemoteSigned "
                        r"-File C:\ProgramData\CCM\inventory.ps1"
                    ),
                    parent_image=r"C:\Windows\System32\services.exe",
                    image=rf"C:\Windows\System32\WindowsPowerShell\v1.0\{shell_bin}",
                ),
                "parent_isolation:legitimate_sccm_powershell",
            )

        if ".aspx" in lower or ".ashx" in lower:
            matched_known = True
            ext = ".ashx" if ".ashx" in lower and ".aspx" not in lower else ".aspx"
            _add_trap(
                f"trap-{rule.rule_id}-aspnet-health",
                f"Benign IIS w3wp.exe serving /healthz/status{ext}",
                _build_event_for_field(
                    target_field=leaf.field,
                    payload=f"GET /healthz/status{ext} HTTP/1.1",
                    parent_image=r"C:\Windows\System32\inetsrv\w3wp.exe",
                    image=r"C:\Windows\System32\inetsrv\w3wp.exe",
                    extra={"url_path": f"/healthz/status{ext}", "http_method": "GET"},
                ),
                "benign_enterprise_noise:aspnet_health_endpoint",
            )
            _add_trap(
                f"trap-{rule.rule_id}-aspnet-csc",
                "Benign ASP.NET dynamic compilation via csc.exe under w3wp.exe",
                _build_event_for_field(
                    target_field=leaf.field,
                    payload=(
                        r"csc.exe /out:App_Web_health.dll /target:library "
                        rf"C:\Windows\TEMP\status{ext}.cs"
                    ),
                    parent_image=r"C:\Windows\System32\inetsrv\w3wp.exe",
                    image=r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe",
                ),
                "benign_enterprise_noise:aspnet_dynamic_compile",
            )

        if "base64" in lower or "-enc" in lower:
            matched_known = True
            _add_trap(
                f"trap-{rule.rule_id}-base64-node",
                "Benign Node asset build using --base64-inline-limit",
                _build_event_for_field(
                    target_field=leaf.field,
                    payload="node.exe build-assets.mjs --base64-inline-limit=4096",
                    parent_image=default_parent,
                    image=r"C:\Program Files\nodejs\node.exe",
                ),
                "substring_collision:base64_build_flag",
            )
            _add_trap(
                f"trap-{rule.rule_id}-enc-ffmpeg",
                "Benign media transcode using -encoder libx264 colliding with -enc",
                _build_event_for_field(
                    target_field=leaf.field,
                    payload="ffmpeg.exe -i input.mp4 -encoder libx264 -y output.mp4",
                    parent_image=default_parent,
                    image=r"C:\Tools\ffmpeg\bin\ffmpeg.exe",
                ),
                "substring_collision:enc_vs_encoder",
            )

        # General morphological affix & case-collision traps for positive contains / unanchored regex
        if leaf.op in {"contains", "regex"} and not matched_known:
            token_title = (
                f"{leaf.token[0].upper()}{leaf.token[1:]}"
                if len(leaf.token) > 1
                else leaf.token.upper()
            )
            if leaf.collides_with(_CLI_OPTION_PAYLOAD):
                _add_trap(
                    f"trap-{rule.rule_id}-morph-cli-{slug}",
                    f"Benign CLI option embedding '{leaf.token}' inside an option identifier",
                    _build_event_for_field(
                        target_field=leaf.field,
                        payload=_CLI_OPTION_PAYLOAD.format(leaf.token),
                        parent_image=default_parent,
                        image=r"C:\Program Files\CorpAgent\service-agent.exe",
                    ),
                    f"morphological_affix:cli_option:{slug}",
                )
            _add_trap(
                f"trap-{rule.rule_id}-morph-ident-{slug}",
                f"Benign service worker identifier embedding '{leaf.token}'",
                _build_event_for_field(
                    target_field=leaf.field,
                    payload=f"Service{token_title}Worker.exe --healthcheck",
                    parent_image=default_parent,
                    image=rf"C:\Program Files\CorpAgent\Service{token_title}Worker.exe",
                ),
                f"morphological_affix:identifier:{slug}",
            )
            if not leaf.case_sensitive and leaf.token.swapcase() != leaf.token:
                swapped = leaf.token.swapcase()
                _add_trap(
                    f"trap-{rule.rule_id}-morph-case-{slug}",
                    f"Benign mixed-case parameter colliding case-insensitively with '{leaf.token}'",
                    _build_event_for_field(
                        target_field=leaf.field,
                        payload=f"telemetry-sync.exe --label=Corp{swapped}Cache",
                        parent_image=default_parent,
                        image=r"C:\Program Files\CorpAgent\telemetry-sync.exe",
                    ),
                    f"morphological_case_collision:{slug}",
                )

        # Parent-process isolation trap whenever the rule omits required_parent_images
        if not rule.required_parent_images and leaf.collides_with(_ADMIN_ARGUMENT_PAYLOAD):
            _add_trap(
                f"trap-{rule.rule_id}-parent-isolation-{slug}",
                f"Benign administrative process under {non_target_parent} referencing '{leaf.token}'",
                _build_event_for_field(
                    target_field=leaf.field,
                    payload=_ADMIN_ARGUMENT_PAYLOAD.format(leaf.token),
                    parent_image=non_target_parent,
                    image=r"C:\Program Files\CorpOps\ops-maintenance.exe",
                ),
                f"parent_isolation:missing_required_parent:{slug}",
            )

        # Only real matching can tell whether a regex collides with any of these.
        if leaf.op == "regex" and not any(leaf.leaf.matches(trap.event) for trap in candidates):
            continue
        for trap in candidates:
            if trap.sample_id not in seen_ids:
                seen_ids.add(trap.sample_id)
                traps.append(trap)

    return tuple(traps)


@dataclass(frozen=True, slots=True)
class FalsePositiveHit:
    """Single benign sample or synthetic trap incorrectly matched by a rule."""

    sample_id: str
    label: str
    field_matched: str
    trap_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "sample_id": self.sample_id,
            "label": self.label,
            "field_matched": self.field_matched,
            "trap_reason": self.trap_reason,
        }


@dataclass(frozen=True, slots=True)
class RuleEvaluationResult:
    """Offline evaluation metrics, provenance warnings, and hardening guidance for one rule."""

    rule_id: str
    title: str
    provenance: str
    true_positives: int
    false_negatives: int
    true_negatives: int
    false_positives: int
    precision: float | None
    recall: float | None
    trap_survival_rate: float
    tp_by_provenance: dict[str, int] = field(default_factory=dict)
    provenance_warnings: list[str] = field(default_factory=list)
    false_positive_hits: list[FalsePositiveHit] = field(default_factory=list)
    hardening_recommendations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "provenance": self.provenance,
            "true_positives": self.true_positives,
            "false_negatives": self.false_negatives,
            "true_negatives": self.true_negatives,
            "false_positives": self.false_positives,
            "precision": self.precision,
            "recall": self.recall,
            "trap_survival_rate": self.trap_survival_rate,
            "tp_by_provenance": dict(self.tp_by_provenance),
            "provenance_warnings": list(self.provenance_warnings),
            "false_positive_hits": [hit.to_dict() for hit in self.false_positive_hits],
            "hardening_recommendations": list(self.hardening_recommendations),
        }


@dataclass(frozen=True, slots=True)
class SuiteEvaluationReport:
    """Aggregate offline evaluation report across one or more candidate rules."""

    parent_context: str
    include_generated_traps: bool
    total_rules: int
    total_false_positives: int
    results: list[RuleEvaluationResult]

    def to_dict(self) -> dict[str, Any]:
        return {
            "parent_context": self.parent_context,
            "include_generated_traps": self.include_generated_traps,
            "total_rules": self.total_rules,
            "total_false_positives": self.total_false_positives,
            "results": [item.to_dict() for item in self.results],
        }


def _build_hardening_recommendations(
    rule: DetectionRule,
    *,
    parent_context: str,
    fp_hits: Sequence[FalsePositiveHit],
    provenance_warnings: Sequence[str],
    false_negatives: int,
) -> list[str]:
    recommendations: list[str] = []

    reasons = [hit.trap_reason or "" for hit in fp_hits]
    if any(
        reason.startswith(
            ("substring_collision:", "morphological_affix:", "morphological_case_collision:")
        )
        for reason in reasons
    ):
        recommendations.append(
            "Replace broad substring contains/unanchored regex matching with word-boundary "
            r"(\b) or anchored regex predicates and enable case_sensitive=true where token casing is fixed. "
            r"A hyphen also counts as a word boundary, so require whitespace, such as (?:^|\s), around "
            "a token that appears inside option names."
        )

    if any(
        reason.startswith(("parent_isolation:", "benign_parent_baseline:non_iis_parent"))
        for reason in reasons
    ) or (not rule.required_parent_images and fp_hits):
        example_parent = (
            "w3wp.exe"
            if parent_context == "iis_w3wp"
            else "services.exe" if parent_context == "windows_service" else "nginx"
        )
        recommendations.append(
            f"Scope required_parent_images (for example, ['{example_parent}']) to isolate the "
            "expected parent process tree and eliminate cross-service false positives."
        )

    if any(reason.startswith("benign_enterprise_noise:") for reason in reasons):
        recommendations.append(
            "Add explicit not_of exclusions for legitimate enterprise binaries, health endpoints, "
            "or ASP.NET compilation paths (such as csc.exe and cvtres.exe)."
        )

    if provenance_warnings:
        recommendations.append(
            "Corroborate inferred or described_not_quoted observables with quoted_verbatim "
            "telemetry from primary incident reports before deploying alerting."
        )

    if false_negatives > 0:
        recommendations.append(
            f"Review {false_negatives} missed malicious corpus sample(s) to ensure regex "
            "boundaries and parent-image filters do not over-constrain valid attack variants."
        )

    return recommendations


def evaluate_rule_suite(
    rules: Sequence[DetectionRule],
    corpus: Sequence[CorpusSample] = (),
    *,
    parent_context: str = "iis_w3wp",
    include_generated_traps: bool = True,
) -> SuiteEvaluationReport:
    """Evaluate candidate rules offline against labeled samples, baselines, and FP traps."""

    if parent_context not in VALID_PARENT_CONTEXTS:
        allowed = ", ".join(sorted(VALID_PARENT_CONTEXTS))
        raise ValueError(
            f"Unsupported parent_context {parent_context!r}; expected one of: {allowed}"
        )

    baselines = get_benign_parent_baseline(parent_context) if include_generated_traps else ()
    results: list[RuleEvaluationResult] = []
    total_fps = 0

    for rule in rules:
        samples: list[CorpusSample] = []
        seen_sample_ids: set[str] = set()
        generated_traps = (
            generate_fp_traps(rule, parent_context=parent_context)
            if include_generated_traps
            else ()
        )
        for sample in (*corpus, *baselines, *generated_traps):
            if sample.sample_id in seen_sample_ids:
                continue
            seen_sample_ids.add(sample.sample_id)
            samples.append(sample)

        true_positives = 0
        false_negatives = 0
        true_negatives = 0
        false_positives = 0
        traps_total = 0
        traps_triggered = 0
        tp_by_provenance: dict[str, int] = {}
        fp_hits: list[FalsePositiveHit] = []

        for sample in samples:
            matched = rule.matches(sample.event)
            is_trap = not sample.expected_malicious and (
                sample.provenance is ObservableProvenance.SYNTHETIC_TRAP
                or sample.trap_reason is not None
            )
            if is_trap:
                traps_total += 1

            if sample.expected_malicious:
                if matched:
                    true_positives += 1
                    prov_key = sample.provenance.value
                    tp_by_provenance[prov_key] = tp_by_provenance.get(prov_key, 0) + 1
                else:
                    false_negatives += 1
            else:
                if matched:
                    false_positives += 1
                    if is_trap:
                        traps_triggered += 1
                    matched_fields = rule.predicate.matched_fields(sample.event)
                    field_matched = ", ".join(matched_fields) if matched_fields else "predicate"
                    fp_hits.append(
                        FalsePositiveHit(
                            sample_id=sample.sample_id,
                            label=sample.label,
                            field_matched=field_matched,
                            trap_reason=sample.trap_reason,
                        )
                    )
                else:
                    true_negatives += 1

        precision: float | None = (
            true_positives / (true_positives + false_positives)
            if (true_positives + false_positives) > 0
            else None
        )
        recall: float | None = (
            true_positives / (true_positives + false_negatives)
            if (true_positives + false_negatives) > 0
            else None
        )
        if traps_total > 0:
            trap_survival_rate = (traps_total - traps_triggered) / traps_total
        else:
            benign_total = true_negatives + false_positives
            trap_survival_rate = true_negatives / benign_total if benign_total > 0 else 1.0

        provenance_warnings: list[str] = []
        if rule.provenance in {
            ObservableProvenance.DESCRIBED_NOT_QUOTED,
            ObservableProvenance.INFERRED,
        }:
            provenance_warnings.append(
                f"Rule provenance is '{rule.provenance.value}'; verify exact observables "
                "against quoted_verbatim telemetry before production alerting."
            )
        weak_tp_count = tp_by_provenance.get(
            ObservableProvenance.INFERRED.value, 0
        ) + tp_by_provenance.get(ObservableProvenance.DESCRIBED_NOT_QUOTED.value, 0)
        verbatim_tp_count = tp_by_provenance.get(ObservableProvenance.QUOTED_VERBATIM.value, 0)
        if true_positives > 0 and verbatim_tp_count == 0 and weak_tp_count == true_positives:
            provenance_warnings.append(
                "100% of true positives come from inferred or described_not_quoted samples "
                "with zero quoted_verbatim confirmation."
            )

        hardening_recommendations = _build_hardening_recommendations(
            rule,
            parent_context=parent_context,
            fp_hits=fp_hits,
            provenance_warnings=provenance_warnings,
            false_negatives=false_negatives,
        )

        total_fps += false_positives
        results.append(
            RuleEvaluationResult(
                rule_id=rule.rule_id,
                title=rule.title,
                provenance=rule.provenance.value,
                true_positives=true_positives,
                false_negatives=false_negatives,
                true_negatives=true_negatives,
                false_positives=false_positives,
                precision=precision,
                recall=recall,
                trap_survival_rate=trap_survival_rate,
                tp_by_provenance=tp_by_provenance,
                provenance_warnings=provenance_warnings,
                false_positive_hits=fp_hits,
                hardening_recommendations=hardening_recommendations,
            )
        )

    return SuiteEvaluationReport(
        parent_context=parent_context,
        include_generated_traps=include_generated_traps,
        total_rules=len(results),
        total_false_positives=total_fps,
        results=results,
    )


def _format_metric(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.2%}"


def render_evaluation_markdown(report: SuiteEvaluationReport) -> str:
    """Render an offline detection rule evaluation report as Markdown."""

    lines: list[str] = [
        "# Offline Detection Rule Evaluation",
        "",
        f"- **Parent context:** `{report.parent_context}`",
        f"- **Generated FP traps enabled:** {'Yes' if report.include_generated_traps else 'No'}",
        f"- **Rules evaluated:** {report.total_rules}",
        f"- **Total false positives:** {report.total_false_positives}",
        "",
        "| Rule ID | Provenance | TP | FN | TN | FP | Precision | Recall | Trap Survival |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]

    for item in report.results:
        lines.append(
            f"| `{item.rule_id}` | `{item.provenance}` | {item.true_positives} | "
            f"{item.false_negatives} | {item.true_negatives} | {item.false_positives} | "
            f"{_format_metric(item.precision)} | {_format_metric(item.recall)} | "
            f"{_format_metric(item.trap_survival_rate)} |"
        )

    for item in report.results:
        lines.extend(["", f"## `{item.rule_id}` — {item.title}", ""])
        if item.tp_by_provenance:
            prov_summary = ", ".join(
                f"`{prov}`: {count}" for prov, count in sorted(item.tp_by_provenance.items())
            )
            lines.append(f"- **True positives by provenance:** {prov_summary}")
        if item.provenance_warnings:
            lines.append("- **Provenance warnings:**")
            for warning in item.provenance_warnings:
                lines.append(f"  - {warning}")
        if item.false_positive_hits:
            lines.append("- **False-positive hits:**")
            for hit in item.false_positive_hits:
                reason = f" ({hit.trap_reason})" if hit.trap_reason else ""
                lines.append(f"  - `{hit.sample_id}` [{hit.field_matched}]: {hit.label}{reason}")
        if item.hardening_recommendations:
            lines.append("- **Hardening recommendations:**")
            for rec in item.hardening_recommendations:
                lines.append(f"  - {rec}")

    return "\n".join(lines) + "\n"
