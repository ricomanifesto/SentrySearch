"""Deterministic evidence-purpose and operational-indicator safety gates."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, replace
from enum import StrEnum
from hashlib import sha256
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network
import re
from typing import Any, Iterable, Mapping
from urllib.parse import SplitResult, unquote
import posixpath

from src.core.evidence_grounding import _EXACT_TECH_TOKENS, _ORDINARY_PROSE_WORDS
from src.core.generation_failures import (
    EvidenceAdmissibilityError,
    EvidenceCoverageError,
    EvidenceGateError,
)
from src.core.profile_tables import (
    CLAIM_FIELDS,
    CLAIM_FIELD_PATHS,
    INDICATOR_FIELDS,
    AttributionRow,
    ClaimRow,
    Finding,
    IndicatorObservation,
    ProfileTables,
    SourceRow,
    flatten,
    item_text,
    iter_prose,
    prose,
    render,
    with_claims,
    write_back,
)
from src.core.promotion_content import has_promotion_marker
from src.core.source_ledger import _NEGATION, _QUALIFIERS, _UNCERTAINTY, source_passage
from src.core.source_urls import (
    canonical_source_url,
    has_valid_port,
    split_url,
    url_hostname,
)
from src.domain.reports import EvidenceAdmissibilityStatus
from src.domain.versioning import EVIDENCE_ADMISSIBILITY_SCHEMA_VERSION_INT

EVIDENCE_ADMISSIBILITY_SCHEMA_VERSION = str(EVIDENCE_ADMISSIBILITY_SCHEMA_VERSION_INT)


class SourcePurpose(StrEnum):
    """How one researched source may participate in the operational report."""

    OPERATIONAL = "operational"
    CONTEXT_ONLY = "context_only"
    EXCLUDED_NON_OPERATIONAL = "excluded_non_operational"


class EvidenceDisposition(StrEnum):
    """Application-owned disposition for a source or indicator."""

    ADMITTED = "admitted"
    CONTEXT_REQUIRED = "context_required"
    EXCLUDED = "excluded"
    REJECTED = "rejected"


_TRAINING_URL_MARKERS = (
    "/scenario-cards/",
    "/tabletop/",
    "/training/",
    "/simulation/",
    "incident-response-exercise",
    "cyber-range",
)
_TRAINING_TEXT_MARKERS = (
    "tabletop exercise",
    "training exercise",
    "training guide",
    "scenario card",
    "scenario facilitator",
    "fictional scenario",
    "simulation exercise",
    "game-based security education",
    "malware and monsters",
)
_CONTEXT_URL_MARKERS = (
    "rfc-editor.org/rfc/rfc5737",
    "rfc-editor.org/rfc/rfc3849",
    "iana.org/assignments/iana-ipv4-special-registry",
    "iana.org/assignments/iana-ipv6-special-registry",
)
_OPERATIONAL_TEXT_MARKERS = (
    "adversary",
    "attack",
    "command and control",
    "cve-",
    "cybersecurity",
    "detection",
    "exploit",
    "forensic",
    "incident response",
    "indicator",
    "intrusion",
    "malware",
    "mitigation",
    "security advisory",
    "threat",
    "vulnerability",
)
_RESERVED_EXAMPLE_HOSTS = frozenset(
    {
        "example",
        "example.com",
        "example.net",
        "example.org",
        "invalid",
        "localhost",
        "test",
    }
)

_DOCUMENTATION_NETWORKS: tuple[IPv4Network | IPv6Network, ...] = (
    ip_network("192.0.2.0/24"),
    ip_network("198.51.100.0/24"),
    ip_network("203.0.113.0/24"),
    ip_network("2001:db8::/32"),
    ip_network("3fff::/20"),
)
_PRIVATE_NETWORKS: tuple[IPv4Network | IPv6Network, ...] = (
    ip_network("10.0.0.0/8"),
    ip_network("172.16.0.0/12"),
    ip_network("192.168.0.0/16"),
    ip_network("fc00::/7"),
)
_SPECIAL_USE_NETWORKS: tuple[IPv4Network | IPv6Network, ...] = (
    ip_network("0.0.0.0/8"),
    ip_network("100.64.0.0/10"),
    ip_network("127.0.0.0/8"),
    ip_network("169.254.0.0/16"),
    ip_network("192.0.0.0/24"),
    ip_network("192.88.99.0/24"),
    ip_network("198.18.0.0/15"),
    ip_network("224.0.0.0/4"),
    ip_network("240.0.0.0/4"),
    ip_network("::/128"),
    ip_network("::1/128"),
    ip_network("100::/64"),
    ip_network("fe80::/10"),
    ip_network("fec0::/10"),
    ip_network("ff00::/8"),
    # Non-global IANA IPv6 blocks that Python 3.11's ``is_global`` does not
    # cover by network address alone.
    ip_network("2001::/23"),
    ip_network("2002::/16"),
    ip_network("64:ff9b:1::/48"),
    ip_network("5f00::/16"),
)
# Fail closed against the IANA special-purpose registries: an address marked
# globally reachable inside a non-global block (such as 192.0.0.9/32), or one
# whose reachability is blank or N/A, is still not admitted.
_IPV4_ALIAS_PREFIXES: tuple[IPv6Network, ...] = (
    IPv6Network("::ffff:0:0/96"),  # IPv4-mapped
    IPv6Network("::/96"),  # IPv4-compatible, deprecated
    IPv6Network("::ffff:0:0:0/96"),  # IPv4-translated
)
_EMBEDDED_IPV4_PREFIXES: tuple[IPv6Network, ...] = (
    *_IPV4_ALIAS_PREFIXES,
    IPv6Network("64:ff9b::/96"),
)
_IPV6_GLOBAL_UNICAST = IPv6Network("2000::/3")
_IPV4_TOKEN = re.compile(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?:/[0-9]{1,2})?")
# The part of a URL that can stand before an address: userinfo or earlier path segments.
_URL_BEFORE_ADDRESS = re.compile(r"://(?:[^\s/?#]*@|[^\s?#]*/)?\Z")
_DOMAIN_TOKEN = re.compile(
    r"(?<![A-Za-z0-9-])(?:\*\.)?(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}"
)
_HEX_HASH = re.compile(r"^[0-9a-fA-F]+$")


class ContentPolicyExclusion(ValueError):
    """A record is unavailable by content policy, not malformed or a failed generation."""


def contains_virtual_event_promotion(value: Any) -> bool:
    """Recognize the explicit visible tag without rewriting a promotion as news."""

    value_type = type(value)
    if value_type is str:
        return has_promotion_marker(value)
    if value_type is dict:
        return any(contains_virtual_event_promotion(child) for child in value.values())
    if value_type is list or value_type is tuple:
        return any(contains_virtual_event_promotion(child) for child in value)
    if isinstance(value, str):
        return has_promotion_marker(value)
    if isinstance(value, Mapping):
        return any(contains_virtual_event_promotion(child) for child in value.values())
    if isinstance(value, (list, tuple)):
        return any(contains_virtual_event_promotion(child) for child in value)
    return False


def assert_no_virtual_event_promotions(*values: Any) -> None:
    """Reject forbidden reader content before persistence, regardless of assessment flags."""

    for value in values:
        for path, text in _profile_strings(value, include_sources=True):
            if contains_virtual_event_promotion(text):
                raise ContentPolicyExclusion(f"{path} contains an excluded virtual-event promotion")


_OBSERVATION_FIELD_ALIASES: dict[type, tuple[tuple[str, str], ...]] = {}


def _observation_fields(observation: Any) -> dict[str, Any]:
    obs_type = type(observation)
    fields = _OBSERVATION_FIELD_ALIASES.get(obs_type)
    if fields is None:
        fields = tuple(
            (name, str(field.validation_alias or name))
            for name, field in obs_type.model_fields.items()
        )
        _OBSERVATION_FIELD_ALIASES[obs_type] = fields
    return {alias: getattr(observation, name) for name, alias in fields}


def reader_evidence_admissibility(assessment: Mapping[str, Any]) -> dict[str, Any]:
    """Keep the private audit intact while omitting promotion records from public exports."""

    from src.domain.evidence import EvidenceAdmissibility

    validated = EvidenceAdmissibility.model_validate(assessment)

    # Only validated contract fields cross this boundary, never arbitrary audit
    # metadata. Validation aliases preserve the profile-owned representation.
    source_observations: list[dict[str, Any]] = []
    for item in validated.source_observations:
        source = _observation_fields(item)
        if source.get("ruleId") != "source.virtual-event-promotion" and not (
            contains_virtual_event_promotion(source)
        ):
            source_observations.append(source)

    indicator_observations = [
        _observation_fields(item) for item in validated.indicator_observations
    ]
    blocking_findings = list(validated.blocking_findings)

    # sourceObservations were already scanned while filtering above; status is an
    # enum value and summary maps str -> int. Only check remaining text-bearing fields.
    if (
        has_promotion_marker(validated.schema_version)
        or contains_virtual_event_promotion(indicator_observations)
        or contains_virtual_event_promotion(blocking_findings)
    ):
        raise ContentPolicyExclusion(
            "Public evidence assessment contains an excluded virtual-event promotion"
        )

    return {
        "schemaVersion": validated.schema_version,
        "status": validated.status.value,
        "sourceObservations": source_observations,
        "indicatorObservations": indicator_observations,
        "blockingFindings": blocking_findings,
        "summary": dict(validated.summary),
    }


def _host_is_reserved_example(hostname: str) -> bool:
    host = hostname.strip().strip(".").casefold()
    return any(host == value or host.endswith(f".{value}") for value in _RESERVED_EXAMPLE_HOSTS)


def _classify_source(source: SourceRow) -> SourceRow:
    """Decide one source's purpose from its URL, title, and captured content."""

    url = source.url.strip()
    title = (source.title or "Unknown source").strip()
    parts = split_url(url)
    hostname = url_hostname(url)
    decoded_path = unquote((parts.path if parts else "") or "/")
    normalized_path = posixpath.normpath(decoded_path)
    if decoded_path.endswith("/") and normalized_path != "/":
        normalized_path = f"{normalized_path}/"
    url_text = url.casefold()
    canonical_url_text = f"{hostname}{normalized_path}".casefold()
    title_text = title.casefold()
    snapshot_status = (source.snapshot_status or "unavailable").strip()
    snapshot_text = source.snapshot_text.casefold()
    operational_markers = {
        marker for marker in _OPERATIONAL_TEXT_MARKERS if marker in f"{title_text} {snapshot_text}"
    }

    if source.promotion or contains_virtual_event_promotion(source.record):
        purpose = SourcePurpose.EXCLUDED_NON_OPERATIONAL
        disposition = EvidenceDisposition.EXCLUDED
        rule_id = "source.virtual-event-promotion"
        reason = "Tagged virtual-event promotions are excluded from report content and evidence."
    elif _host_is_reserved_example(hostname):
        purpose = SourcePurpose.EXCLUDED_NON_OPERATIONAL
        disposition = EvidenceDisposition.EXCLUDED
        rule_id = "source.reserved-example-host"
        reason = "Reserved example infrastructure cannot support operational intelligence."
    elif any(
        marker in url_text or marker in canonical_url_text for marker in _TRAINING_URL_MARKERS
    ) or any(marker in f"{title_text} {snapshot_text}" for marker in _TRAINING_TEXT_MARKERS):
        purpose = SourcePurpose.EXCLUDED_NON_OPERATIONAL
        disposition = EvidenceDisposition.EXCLUDED
        rule_id = "source.training-scenario"
        reason = "Training, tabletop, or fictional scenario material is not operational evidence."
    elif any(marker in url_text or marker in canonical_url_text for marker in _CONTEXT_URL_MARKERS):
        purpose = SourcePurpose.CONTEXT_ONLY
        disposition = EvidenceDisposition.CONTEXT_REQUIRED
        rule_id = "source.special-use-reference"
        reason = "Special-use address documentation provides context, not threat-specific evidence."
    elif snapshot_status != "captured" or not snapshot_text or not source.snapshot_sha256:
        purpose = SourcePurpose.CONTEXT_ONLY
        disposition = EvidenceDisposition.CONTEXT_REQUIRED
        rule_id = "source.intent-unverified"
        reason = "Source content was not captured, so its operational intent could not be verified."
    elif len(operational_markers) < 2:
        purpose = SourcePurpose.CONTEXT_ONLY
        disposition = EvidenceDisposition.CONTEXT_REQUIRED
        rule_id = "source.intent-ambiguous"
        reason = "Captured content did not establish enough operational security context."
    else:
        purpose = SourcePurpose.OPERATIONAL
        disposition = EvidenceDisposition.ADMITTED
        rule_id = "source.captured-operational-content"
        reason = "Captured source content passed deterministic non-operational intent checks."
    return replace(
        source,
        promotion=purpose is SourcePurpose.EXCLUDED_NON_OPERATIONAL
        and rule_id == "source.virtual-event-promotion",
        purpose=purpose.value,
        disposition=disposition.value,
        rule_id=rule_id,
        reason=reason,
    )


def classify_sources(
    sources: Iterable[SourceRow | Mapping[str, Any]],
) -> tuple[SourceRow, ...]:
    """Classify each source once; already-classified rows are reused as-is."""

    rows = (
        source if isinstance(source, SourceRow) else SourceRow.from_record(source)
        for source in sources
        if isinstance(source, (SourceRow, Mapping))
    )
    return tuple(row if row.purpose is not None else _classify_source(row) for row in rows)


def source_observation(source: SourceRow) -> dict[str, Any]:
    """Project one classified source row into the published observation record."""

    if source.purpose is None:
        source = _classify_source(source)
    hostname = url_hostname(source.url)
    page_age = str(source.snapshot_page_age or source.page_age or "").strip() or None
    return {
        "sourceId": source.source_id,
        "title": (source.title or "Unknown source").strip(),
        "url": source.url.strip(),
        "domain": hostname,
        "purpose": source.purpose,
        "disposition": source.disposition,
        "reason": source.reason,
        "ruleId": source.rule_id,
        "snapshotStatus": (source.snapshot_status or "unavailable").strip(),
        "snapshotSha256": source.snapshot_sha256 or None,
        "snapshotCapturedAt": source.snapshot_captured_at,
        "snapshotFinalUrl": source.snapshot_final_url,
        "pageAge": page_age,
    }


def classify_research_sources(
    sources: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Annotate the attested catalog before synthesis without trusting model judgment."""

    classified: list[dict[str, Any]] = []
    for source in sources:
        item = deepcopy(dict(source))
        observation = source_observation(_classify_source(SourceRow.from_record(item)))
        item.update(
            {
                "evidencePurpose": observation["purpose"],
                "evidenceDisposition": observation["disposition"],
                "evidenceReason": observation["reason"],
                "evidenceRuleId": observation["ruleId"],
                "evidenceSnapshotStatus": observation["snapshotStatus"],
                "evidenceSnapshotSha256": observation["snapshotSha256"],
                "evidenceSnapshotCapturedAt": observation["snapshotCapturedAt"],
                "evidenceSnapshotFinalUrl": observation["snapshotFinalUrl"],
                "evidencePageAge": observation["pageAge"],
            }
        )
        classified.append(item)
    return classified


def research_source_observations(
    sources: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Publish the deterministic source-intent record without model inference."""

    return [source_observation(row) for row in classify_sources(sources)]


def _network_candidates(value: str) -> list[IPv4Network | IPv6Network]:
    tokens = _IPV4_TOKEN.findall(value)
    if ":" in value:
        tokens.extend(token.strip("[](),.;") for token in value.split() if ":" in token)
    networks: list[IPv4Network | IPv6Network] = []
    for token in dict.fromkeys(tokens):
        try:
            networks.append(ip_network(token, strict=False))
        except ValueError:
            continue
    return networks


def _embedded_ipv4(candidate: IPv4Network | IPv6Network) -> IPv4Network | IPv6Network:
    """Classify NAT64 values and the IPv4 alias forms by their IPv4 part."""

    if isinstance(candidate, IPv6Network) and candidate.prefixlen >= 96:
        for prefix in _EMBEDDED_IPV4_PREFIXES:
            if candidate.subnet_of(prefix):
                embedded = int(candidate.network_address) & 0xFFFFFFFF
                return IPv4Network((embedded, candidate.prefixlen - 96))
    return candidate


def _network_in(candidate: IPv4Network | IPv6Network, networks: tuple) -> bool:
    """True when any address the candidate covers lies in one of ``networks``."""

    return any(
        candidate.version == expected.version and candidate.overlaps(expected)
        for expected in networks
    )


def _is_global(candidate: IPv4Network | IPv6Network) -> bool:
    if isinstance(candidate, IPv6Network) and not candidate.subnet_of(_IPV6_GLOBAL_UNICAST):
        return False
    return candidate.network_address.is_global and candidate.broadcast_address.is_global


def _classify_ip(value: str) -> tuple[EvidenceDisposition, str, str]:
    raw_networks = _network_candidates(value)
    networks = [_embedded_ipv4(network) for network in raw_networks]
    if not networks:
        return (
            EvidenceDisposition.REJECTED,
            "Indicator is not a valid IP address or network.",
            "indicator.ip-invalid",
        )
    if any(_network_in(network, _DOCUMENTATION_NETWORKS) for network in networks):
        return (
            EvidenceDisposition.REJECTED,
            "Documentation-only address space cannot be promoted as a malicious indicator.",
            "indicator.ip-documentation",
        )
    if any(_network_in(network, _SPECIAL_USE_NETWORKS) for network in networks):
        return (
            EvidenceDisposition.REJECTED,
            "Special-use address space cannot be promoted as an operational indicator.",
            "indicator.ip-special-use",
        )
    if any(_network_in(network, _PRIVATE_NETWORKS) for network in networks):
        return (
            EvidenceDisposition.CONTEXT_REQUIRED,
            "Private addressing is admissible only as victim-environment context.",
            "indicator.ip-private-context",
        )
    if any(not _is_global(network) for network in networks) or any(
        _network_in(network, _IPV4_ALIAS_PREFIXES) for network in raw_networks
    ):
        return (
            EvidenceDisposition.REJECTED,
            "Non-global address space requires an explicit application rule before operational use.",
            "indicator.ip-non-global",
        )
    return (
        EvidenceDisposition.ADMITTED,
        "Publicly routable address passed deterministic special-use checks.",
        "indicator.ip-public",
    )


def _judge_ipv4_tokens(text: str) -> Iterable[tuple[str, EvidenceDisposition, str, str]]:
    """Judge each IPv4 address or network, reading ``/24`` inside a URL as a path."""

    for match in _IPV4_TOKEN.finditer(text):
        value = match[0]
        if _URL_BEFORE_ADDRESS.search(text, 0, match.start()):
            value = value.partition("/")[0]
        yield value, *_classify_ip(value)


def is_public_unicast_ip(value: str) -> bool:
    """Return True only when ``value`` is a globally routable unicast IP without a zone ID."""

    if "%" in value:
        return False
    try:
        ip_address(value)
    except ValueError:
        return False
    return _classify_ip(value)[0] is EvidenceDisposition.ADMITTED


def _domain_from_value(value: str) -> str:
    candidate = value.strip().casefold()
    if "://" in candidate:
        return url_hostname(candidate)
    return candidate.removeprefix("*.").split(":", 1)[0].strip(".")


def _classify_domain(value: str) -> tuple[EvidenceDisposition, str, str]:
    hostname = _domain_from_value(value)
    if not hostname or not _DOMAIN_TOKEN.fullmatch(hostname):
        return (
            EvidenceDisposition.REJECTED,
            "Indicator is not a valid domain name.",
            "indicator.domain-invalid",
        )
    if _host_is_reserved_example(hostname):
        return (
            EvidenceDisposition.REJECTED,
            "Reserved example domains cannot be promoted as malicious indicators.",
            "indicator.domain-reserved-example",
        )
    return (
        EvidenceDisposition.ADMITTED,
        "Domain passed deterministic reserved-name checks.",
        "indicator.domain-admitted",
    )


def _url_ip_host(parts: SplitResult) -> str | None:
    """Return the IP address a URL names as its host, if it names one.

    The address keeps its spelling, because the rules also judge a dotted IPv4 part
    of an IPv6 address.
    """

    host = (parts.hostname or "").removesuffix(".")
    try:
        address = ip_address(host)
    except ValueError:
        return None
    if address.version == 6:
        # A zone ID has meaning on one machine only, and text after the closing
        # bracket makes the real host ambiguous.
        authority = parts.netloc.rpartition("@")[2]
        if "%" in host or not re.fullmatch(r"\[[^\]]*\](?::[0-9]*)?", authority):
            return None
    return host


def _classify_url(value: str) -> tuple[EvidenceDisposition, str, str]:
    parsed = split_url(value)
    if (
        parsed is None
        or parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or not has_valid_port(parsed)
    ):
        return (
            EvidenceDisposition.REJECTED,
            "Indicator is not a valid HTTP or HTTPS URL.",
            "indicator.url-invalid",
        )
    if address := _url_ip_host(parsed):
        disposition, reason, rule_id = _classify_ip(address)
        return disposition, reason, rule_id.replace("indicator.", "indicator.url-host-", 1)
    if ":" in parsed.hostname:
        return (
            EvidenceDisposition.REJECTED,
            "Indicator URL has an invalid IP address as its host.",
            "indicator.url-host-ip-invalid",
        )
    disposition, reason, rule_id = _classify_domain(parsed.hostname)
    return disposition, reason, rule_id.replace("indicator.domain", "indicator.url-host")


def _classify_hash(value: str) -> tuple[EvidenceDisposition, str, str]:
    candidate = value.strip()
    if ":" in candidate:
        prefix, remainder = candidate.split(":", 1)
        if prefix.strip().casefold() in {"md5", "sha1", "sha-1", "sha256", "sha-256"}:
            candidate = remainder.strip()
    if len(candidate) not in {32, 40, 64} or not _HEX_HASH.fullmatch(candidate):
        return (
            EvidenceDisposition.REJECTED,
            "Indicator is not a complete MD5, SHA-1, or SHA-256 value.",
            "indicator.hash-invalid",
        )
    return (
        EvidenceDisposition.ADMITTED,
        "Hash passed deterministic length and encoding checks.",
        "indicator.hash-admitted",
    )


def _classify_indicator(
    claim_field: str,
    value: str,
) -> tuple[EvidenceDisposition, str, str]:
    classify = {"ips": _classify_ip, "domains": _classify_domain, "urls": _classify_url}.get(
        claim_field
    )
    if classify:
        verdict = classify(value)
        if verdict[0] is not EvidenceDisposition.REJECTED:
            # The prose scan also reads this text. An address it rejects here would
            # block the whole report instead of this one indicator.
            for address, disposition, reason, rule_id in _judge_ipv4_tokens(value):
                if disposition is EvidenceDisposition.REJECTED:
                    return disposition, f"Indicator contains {address}. {reason}", rule_id
        return verdict
    if claim_field == "hashes":
        return _classify_hash(value)
    return (
        EvidenceDisposition.ADMITTED,
        "Indicator type has no deterministic reserved-value rule.",
        "indicator.source-coverage-only",
    )


def quarantine_indicators(
    tables: ProfileTables,
) -> tuple[ProfileTables, tuple[IndicatorObservation, ...]]:
    """Remove malformed or reserved IOC values before they enter the operational ledger."""

    kept: list[ClaimRow] = []
    observations: list[IndicatorObservation] = []
    for row in tables.claims:
        if row.claim_field not in INDICATOR_FIELDS:
            kept.append(row)
            continue
        raw = row.raw
        value = str(raw.get("value") if isinstance(raw, Mapping) else raw or "").strip()
        disposition, reason, rule_id = _classify_indicator(row.claim_field, value)
        if disposition is not EvidenceDisposition.REJECTED:
            kept.append(row)
            continue
        observations.append(
            IndicatorObservation(
                claim_id=row.claim_id,
                field=row.claim_field,
                ordinal=row.ordinal,
                value=value,
                disposition=EvidenceDisposition.EXCLUDED.value,
                reason=f"Removed before operational reuse. {reason}",
                rule_id=rule_id,
            )
        )
    order = {claim_field: position for position, claim_field in enumerate(INDICATOR_FIELDS)}
    observations.sort(key=lambda item: (order[item.field], item.ordinal))
    return with_claims(tables, kept), tuple(observations)


def quarantine_rejected_indicator_items(profile: dict[str, Any]) -> list[dict[str, Any]]:
    """Remove malformed or reserved IOC values before they enter the operational ledger."""

    tables, observations = quarantine_indicators(flatten(profile))
    write_back(profile, render(tables))
    return [observation.to_dict() for observation in observations]


def _expected_values(tables: ProfileTables) -> list[tuple[str, str, int, str]]:
    """Every non-empty claim in field order: (class, field, ordinal, value)."""

    return [
        (row.claim_class, row.claim_field, row.ordinal, value)
        for _, claim_field, _ in CLAIM_FIELDS
        for row in tables.field_rows(claim_field)
        if (value := item_text(row.raw))
    ]


def _unique(values: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(value for value in values if value))


def _profile_strings(
    value: Any,
    path: str = "profile",
    *,
    include_sources: bool = False,
) -> Iterable[tuple[str, str]]:
    """Yield reader-visible profile strings without rescanning source metadata."""

    for row in iter_prose(value, path, include_sources=include_sources):
        yield row.path, row.text


# Only a complete, affirmative software observation can disambiguate a malformed
# address. Matching the whole statement keeps endpoints, qualifiers, and mixed
# uses of the same number out of the exception.
_SOFTWARE_OBSERVATION = re.compile(
    r"(?:(?P<prefix>Observed|Detected|Recorded|Logs recorded|The user agent reported) )?"
    r"(?:(?P<designation>[Pp]roduct:?) )?"
    r"(?P<product>[A-Z][A-Za-z0-9]+(?: [A-Z][A-Za-z0-9]+)?) "
    r"(?P<label>[Bb]uild|[Vv]ersion) (?P<number>(?:[0-9]{1,3}\.){3}[0-9]{1,3})"
    r"(?: was (?P<suffix>observed|detected|recorded))?\.?"
)
# Capitalization alone cannot tell a qualifier from part of a product name.
# Allow a single name followed by at most one explicit software category.
_SOFTWARE_CATEGORIES = frozenset(
    "agent app application browser client service suite system".split()
)
_AMBIGUOUS_PRODUCT_WORDS = (
    _SOFTWARE_CATEGORIES
    | _ORDINARY_PROSE_WORDS
    | _NEGATION
    | _QUALIFIERS
    | _UNCERTAINTY
    | frozenset(
        "ip ipv4 ipv6 address destination build suspect uncertain probable improbable perhaps "
        "hardware firmware driver kernel plugin revision current previous prior earlier "
        "new old newer older stable beta alpha preview baseline running vulnerable".split()
    )
)


@dataclass(frozen=True)
class _SoftwareObservation:
    version: str
    predicate: str


def _software_observation(text: str, *, from_source: bool = False) -> _SoftwareObservation | None:
    match = _SOFTWARE_OBSERVATION.fullmatch(text.strip())
    if not match or all(int(part) <= 255 for part in match["number"].split(".")):
        return None
    name, _, category = match["product"].partition(" ")
    # Exclude release labels and common adverb, participle and superlative forms.
    folded = name.casefold()
    if folded in _AMBIGUOUS_PRODUCT_WORDS or folded.endswith(("release", "ly", "ed", "est")):
        return None
    if category and category.casefold() not in _SOFTWARE_CATEGORIES:
        return None
    # A reporting verb alone cannot turn a release description into a name.
    # A single title-cased word needs explicit identification in the passage.
    if from_source and not (
        category
        or match["designation"]
        or folded in _EXACT_TECH_TOKENS
        or re.search(r"[a-z][A-Z]", name)
    ):
        return None
    if match["prefix"] and match["suffix"]:
        return None
    # Keep any named observer with its verb. Only a plain version label can
    # omit that information when summarizing the cited passage.
    return _SoftwareObservation(
        version=f"{match['product']} {match['label'].lower()} {match['number']}",
        predicate=(match["prefix"] or match["suffix"] or "").lower(),
    )


def _verified_version_quotes(
    tables: ProfileTables, record: AttributionRow
) -> list[tuple[str, str]]:
    observation = _software_observation(record.claim_text)
    if not observation or record.evidence_role != "direct_evidence":
        return []
    ids, supports = record.source_ids, record.supports
    if not ids or len(set(ids)) != len(ids) or not supports or len(supports) != len(ids):
        return []
    claim = tables.claim_at(record.claim_field, record.claim_index)
    if not claim or claim.raw != record.claim_text:
        return []
    quotes = []
    for source_id, support in zip(ids, supports, strict=True):
        sources = [source for source in tables.sources if source.source_id == source_id]
        if len(sources) != 1 or not isinstance(support, Mapping):
            return []
        source = sources[0]
        excerpt = support.get("excerpt")
        quoted = (
            _software_observation(excerpt, from_source=True) if isinstance(excerpt, str) else None
        )
        if (
            source.purpose != SourcePurpose.OPERATIONAL
            or not source.captured_snapshot
            or support.get("sourceId") != source_id
            or support.get("snapshotSha256") != source.snapshot_sha256
            or sha256(source.snapshot_text.encode()).hexdigest() != source.snapshot_sha256
            or not quoted
            or quoted.version != observation.version
            or (observation.predicate and quoted.predicate != observation.predicate)
            or source_passage(source.snapshot_text, excerpt) != excerpt
        ):
            return []
        quotes.append((source_id, excerpt))
    return quotes


def _version_prose(tables: ProfileTables) -> dict[str, set[str]]:
    """Bind each exception to the exact stored claim or its own cited source copy."""
    allowed: dict[str, set[str]] = {}
    by_source: dict[str, set[str]] = {}
    for record in tables.attributions:
        if not record.claim_id or record.claim_field in INDICATOR_FIELDS:
            continue
        quotes = _verified_version_quotes(tables, record)
        if quotes:
            path = ".".join(CLAIM_FIELD_PATHS[record.claim_field])
            allowed[f"profile.{path}[{record.claim_index}]"] = {record.claim_text}
            for source_id, excerpt in quotes:
                by_source.setdefault(source_id, set()).add(excerpt)

    # cite_sources copies up to two passages into each community resource.
    # Bind the complete projection before recognizing its individual quotes.
    guidance = tables.document.get("operationalGuidance")
    resources = guidance.get("communityResources") if isinstance(guidance, Mapping) else None
    web = tables.document.get("webSearchSources")
    primary = web.get("primarySources") if isinstance(web, Mapping) else None
    if isinstance(resources, list) and isinstance(primary, list):
        for index, (resource, entry) in enumerate(zip(resources, primary)):
            if not isinstance(resource, Mapping) or not isinstance(entry, Mapping):
                continue
            source_id = str(entry.get("sourceId"))
            source = tables.source(source_id)
            if (
                source_id in by_source
                and source
                and resource.get("url") == entry.get("url") == canonical_source_url(source.url)
                and resource.get("focus") == entry.get("keyFindings")
            ):
                path = f"profile.operationalGuidance.communityResources[{index}].focus"
                allowed[path] = by_source[source_id]
    return allowed


def assess_tables(  # noqa: C901 - existing evidence gate branches
    tables: ProfileTables,
    *,
    excluded_indicator_observations: Iterable[Mapping[str, Any]] | None = None,
) -> tuple[ProfileTables, dict[str, Any], tuple[Finding, ...], EvidenceGateError | None]:
    """Build the application-owned safety record over the flat relations.

    Returns the tables with the assessment attached, the assessment, typed
    findings, and the error the caller raises when the gate fails.
    """

    sources = classify_sources(tables.sources)
    tables = tables.with_sources(sources)
    source_observations = [source_observation(source) for source in sources]
    sources_by_id = {
        observation["sourceId"]: observation
        for observation in source_observations
        if observation["sourceId"]
    }
    coverage_findings: list[str] = []
    safety_findings: list[str] = [
        f"{row.path} contains an excluded virtual-event promotion."
        for row in prose(tables, include_sources=True)
        if contains_virtual_event_promotion(row.text)
    ]

    records = tables.attributions
    if not tables.has_attribution_mapping or tables.schema_version != "5":
        coverage_findings.append("Operational claim coverage does not use attribution schema 5.")
        records = ()
    elif not tables.attribution_listed:
        coverage_findings.append("Operational claim coverage is missing.")
        records = ()

    expected_values = _expected_values(tables)
    claims_by_selector: dict[tuple[str, str, int], list[AttributionRow]] = {}
    for record in records:
        if not record.valid:
            coverage_findings.append("Operational claim coverage contains an invalid record.")
            continue
        claim_index = record.claim_index
        selector = (
            record.claim_class,
            record.claim_field,
            int(claim_index) if isinstance(claim_index, int) else -1,
        )
        claims_by_selector.setdefault(selector, []).append(record)

        role = record.evidence_role
        source_ids = [str(value) for value in record.get("sourceIds") or []]
        supports = record.get("supportingEvidence")
        if role == "general_practice":
            if selector[0] != "mitigation_action" or source_ids:
                coverage_findings.append(
                    "General-practice attribution is only valid for uncited mitigation guidance."
                )
            continue
        if role != "direct_evidence" or not source_ids:
            coverage_findings.append("An operational claim lacks direct evidence.")
            continue
        if (
            not isinstance(supports, list)
            or [
                str(support.get("sourceId") or "")
                for support in supports
                if isinstance(support, Mapping)
            ]
            != source_ids
        ):
            coverage_findings.append("An operational claim lacks verified support excerpts.")
            continue
        for source_id in source_ids:
            observation = sources_by_id.get(source_id)
            if observation is None:
                coverage_findings.append(
                    f"Operational claim cites unknown source {source_id or 'without an ID'}."
                )
            elif observation["purpose"] != SourcePurpose.OPERATIONAL.value:
                safety_findings.append(
                    f"Operational claim cites {source_id}, which is {observation['purpose']}."
                )

    for claim_class, claim_field, claim_index, _ in expected_values:
        selector = (claim_class, claim_field, claim_index)
        matches = claims_by_selector.get(selector, [])
        if len(matches) != 1:
            coverage_findings.append(
                f"{claim_field}[{claim_index}] requires exactly one schema-5 attribution record."
            )

    expected_selectors = {
        (claim_class, claim_field, claim_index)
        for claim_class, claim_field, claim_index, _ in expected_values
    }
    for selector in claims_by_selector:
        if selector not in expected_selectors:
            coverage_findings.append(
                f"Claim attribution selector {selector[1]}[{selector[2]}] has no stored value."
            )

    if excluded_indicator_observations is None:
        previous = tables.document.get("evidenceAdmissibility")
        previous_observations = (
            previous.get("indicatorObservations") if isinstance(previous, Mapping) else []
        )
        excluded_indicator_observations = [
            observation
            for observation in previous_observations or []
            if isinstance(observation, Mapping)
            and observation.get("disposition") == EvidenceDisposition.EXCLUDED.value
        ]
    indicator_observations: list[dict[str, Any]] = [
        dict(observation) for observation in excluded_indicator_observations
    ]
    private_url_hosts: set[str] = set()
    for _, claim_field, claim_index, value in expected_values:
        if claim_field not in INDICATOR_FIELDS:
            continue
        disposition, reason, rule_id = _classify_indicator(claim_field, value)
        indicator_observations.append(
            IndicatorObservation(
                claim_id=None,
                field=claim_field,
                ordinal=claim_index,
                value=value,
                disposition=disposition.value,
                reason=reason,
                rule_id=rule_id,
            ).to_dict()
        )
        if disposition is EvidenceDisposition.REJECTED:
            safety_findings.append(f"{claim_field}[{claim_index}] was rejected: {reason}")
        elif rule_id == "indicator.url-host-ip-private-context":
            private_url_hosts.update(_IPV4_TOKEN.findall(url_hostname(value)))

    observed_indicator_keys = {
        (observation["value"], observation["ruleId"]) for observation in indicator_observations
    }
    # The scan below meets the same address inside the URL. Count it once.
    observed_indicator_keys |= {
        (host, "indicator.ip-private-context") for host in private_url_hosts
    }
    versions = {} if coverage_findings else _version_prose(tables)
    for row in prose(tables):
        for value, disposition, reason, rule_id in _judge_ipv4_tokens(row.text):
            observation_key = (value, rule_id)
            if (
                disposition is EvidenceDisposition.ADMITTED
                or observation_key in observed_indicator_keys
            ):
                continue
            if (
                rule_id == "indicator.ip-invalid"
                and (allowed := versions.get(row.path))
                and all(part in allowed for part in row.text.split(" … ") if value in part)
            ):
                continue
            observed_indicator_keys.add(observation_key)
            field_path = row.path.removeprefix("profile.")
            indicator_observations.append(
                IndicatorObservation(
                    claim_id=None,
                    field=field_path,
                    ordinal=0,
                    value=value,
                    disposition=disposition.value,
                    reason=reason,
                    rule_id=rule_id,
                ).to_dict()
            )
            if disposition is EvidenceDisposition.REJECTED:
                safety_findings.append(
                    f"{field_path} contains rejected infrastructure {value}: {reason}"
                )

    document = deepcopy(tables.document)
    web = document.get("webSearchSources")
    primary_sources = web.get("primarySources") if isinstance(web, dict) else None
    if isinstance(primary_sources, list):
        for source in primary_sources:
            if not isinstance(source, dict):
                continue
            observation = sources_by_id.get(str(source.get("sourceId") or ""))
            if observation is None:
                continue
            source["evidencePurpose"] = observation["purpose"]
            source["evidenceDisposition"] = observation["disposition"]
            source["evidenceReason"] = observation["reason"]
            source["evidenceRuleId"] = observation["ruleId"]
            source["evidenceSnapshotStatus"] = observation["snapshotStatus"]
            source["evidenceSnapshotSha256"] = observation["snapshotSha256"]
            source["evidenceSnapshotCapturedAt"] = observation["snapshotCapturedAt"]
            source["evidenceSnapshotFinalUrl"] = observation["snapshotFinalUrl"]
            source["evidencePageAge"] = observation["pageAge"]
            if observation["purpose"] != SourcePurpose.OPERATIONAL.value:
                safety_findings.append(
                    f"Primary source {observation['sourceId']} is not operational evidence."
                )

    coverage_findings = _unique(coverage_findings)
    safety_findings = _unique(safety_findings)
    blocking_findings = [*safety_findings, *coverage_findings]
    assessment = {
        "schemaVersion": EVIDENCE_ADMISSIBILITY_SCHEMA_VERSION,
        "status": (
            EvidenceAdmissibilityStatus.BLOCKED.value
            if safety_findings
            else (
                EvidenceAdmissibilityStatus.UNASSESSED.value
                if coverage_findings
                else EvidenceAdmissibilityStatus.PASSED.value
            )
        ),
        "sourceObservations": source_observations,
        "indicatorObservations": indicator_observations,
        "blockingFindings": blocking_findings,
        "summary": {
            "operationalSources": sum(
                observation["purpose"] == SourcePurpose.OPERATIONAL.value
                for observation in source_observations
            ),
            "contextSources": sum(
                observation["purpose"] == SourcePurpose.CONTEXT_ONLY.value
                for observation in source_observations
            ),
            "excludedSources": sum(
                observation["purpose"] == SourcePurpose.EXCLUDED_NON_OPERATIONAL.value
                for observation in source_observations
            ),
            "admittedIndicators": sum(
                observation["disposition"] == EvidenceDisposition.ADMITTED.value
                for observation in indicator_observations
            ),
            "contextIndicators": sum(
                observation["disposition"] == EvidenceDisposition.CONTEXT_REQUIRED.value
                for observation in indicator_observations
            ),
            "rejectedIndicators": sum(
                observation["disposition"] == EvidenceDisposition.REJECTED.value
                for observation in indicator_observations
            ),
            "excludedIndicators": sum(
                observation["disposition"] == EvidenceDisposition.EXCLUDED.value
                for observation in indicator_observations
            ),
            "coveredOperationalClaims": len(expected_values),
            "safetyFindings": len(safety_findings),
            "coverageFindings": len(coverage_findings),
        },
    }
    document["evidenceAdmissibility"] = assessment
    findings = (
        *(Finding("safety", "", "", message) for message in safety_findings),
        *(Finding("coverage", "", "", message) for message in coverage_findings),
    )
    error: EvidenceGateError | None = None
    if safety_findings:
        error = EvidenceAdmissibilityError(
            "Generated report contains evidence that is unsafe for operational use",
            findings=blocking_findings,
            assessment=assessment,
        )
    elif coverage_findings:
        error = EvidenceCoverageError(
            "Generated report has incomplete high-risk claim coverage",
            findings=coverage_findings,
            assessment=assessment,
        )
    return tables.with_document(document), assessment, findings, error


def assess_profile_evidence(
    profile: dict[str, Any],
    research_sources: Iterable[Mapping[str, Any] | SourceRow],
    *,
    excluded_indicator_observations: Iterable[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Attach an application-owned safety record and fail closed on unsafe evidence."""

    tables, assessment, _, error = assess_tables(
        flatten(profile, research_sources),
        excluded_indicator_observations=excluded_indicator_observations,
    )
    write_back(profile, render(tables))
    if error is not None:
        raise error
    return assessment


def evidence_correction_prompt(error: EvidenceGateError) -> str:
    """Give one bounded correction attempt the deterministic failures verbatim."""

    findings = "\n".join(f"- {finding}" for finding in error.findings[:12])
    return f"""CORRECTION ATTEMPT AFTER A FAILED EVIDENCE GATE:
The previous response contained inadmissible evidence or incomplete embedded
high-risk evidence. Return a complete corrected JSON object.

Deterministic findings:
{findings}

- Remove documentation, reserved, special-use, training, tabletop, and fictional
  infrastructure from operational indicators and target-specific actions.
- Do not include or cite sources marked context_only or excluded_non_operational
  in any high-risk operational claim.
- Every high-risk array item MUST carry value, evidenceRole, sourceIds, and
  supportingEvidence; do
  not emit a parallel claimAttribution map.
- Use evidenceRole direct_evidence with exact source IDs for supported items.
- For every direct source ID, copy one short verbatim excerpt from that source's
  captured content into supportingEvidence. Never paraphrase an excerpt.
- Make every direct-evidence value reuse at least one exact nontrivial token from
  every supporting excerpt so the application can verify the claim-to-source
  anchor deterministically. Omit an item rather than paraphrasing unsupported text.
- Use evidenceRole general_practice with no source IDs only for generic mitigation
  guidance that does not assert a target-specific fact; supportingEvidence must
  also be empty.
- The corrected report must retain at least one verified threat-activity item in
  riskFactors, one forensic artifact, one detection indicator, and one mitigation
  action. Do not invent evidence to fill a missing class.
- Do not replace rejected values with invented alternatives.
"""
