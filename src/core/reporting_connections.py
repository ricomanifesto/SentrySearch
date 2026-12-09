"""Deterministic 30-day sibling thread correlation and read-only dossier freshness advisories.

Aligned with ``contracts/reporting-connections-v1.json`` and SentrySearch's
fail-closed non-admissibility boundaries:

- Correlated sibling threads are strictly ``orientation_only=True``,
  ``admissible_as_direct_evidence=False``, and ``requires_live_snapshot_capture=True``.
- Post-vintage dossier freshness advisories are strictly ``read_only=True`` and
  ``mutates_saved_report=False``; they never alter a saved report's status,
  evaluation verdict, or analyst disposition.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from enum import StrEnum
import hashlib
import json
import re
from typing import TYPE_CHECKING, Any, Iterable, Mapping
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from src.core.evidence_admissibility import (
    EvidenceDisposition,
    _classify_domain,
    _classify_hash,
    is_public_unicast_ip,
)

if TYPE_CHECKING:
    from src.core.workspace_context import (
        PriorWorkspaceReport,
        SiblingProducer,
        SiblingSeed,
        SiblingSeedBundle,
    )

CONNECTION_WINDOW_DAYS = 30
CONTRACT_MIN_DAYS_APART = 1
MAX_CONNECTIONS_PER_ITEM = 3
MAX_ANCHOR_DOC_COUNT = 10
MAX_ANCHOR_DOC_RATIO = 0.025
MIN_CORPUS_SIZE_FOR_RATIO = 50
MIN_CORROBORATING_TERMS_FOR_SINGLE_TITLE_ANCHOR = 1
MIN_DISTINCTIVE_ANCHORS_WITHOUT_TITLE_BOTH = 2

EPISTEMIC_DISCLOSURE = (
    "Connections identify prior coverage within 30 days by shared CVE, direct source citation, "
    "or bounded entity correlation. Inferred threads indicate related prior reporting and do not "
    "assert verified single-incident equivalence."
)


class ConnectionBasis(StrEnum):
    """Explicit epistemic basis connecting two items within 30 days."""

    SAME_CVE = "same_cve"
    CITES_PRIOR_SOURCE = "cites_prior_source"
    SHARED_INDICATOR = "shared_indicator"
    INFERRED_30D_THREAD = "inferred_30d_thread"


BASIS_PRIORITY: tuple[ConnectionBasis, ...] = (
    ConnectionBasis.SAME_CVE,
    ConnectionBasis.CITES_PRIOR_SOURCE,
    ConnectionBasis.SHARED_INDICATOR,
    ConnectionBasis.INFERRED_30D_THREAD,
)
_BASIS_RANK: Mapping[ConnectionBasis, int] = {
    basis: rank for rank, basis in enumerate(BASIS_PRIORITY)
}

EPISTEMIC_LABELS: Mapping[ConnectionBasis, str] = {
    ConnectionBasis.SAME_CVE: "Shared CVE coverage (30d)",
    ConnectionBasis.CITES_PRIOR_SOURCE: "Cited prior coverage (30d)",
    ConnectionBasis.SHARED_INDICATOR: "Shared operational indicator (30d)",
    ConnectionBasis.INFERRED_30D_THREAD: "Earlier related coverage (30d)",
}


class ConnectionAbstentionReason(StrEnum):
    """Explicit fail-closed reasons no 30-day connection is emitted."""

    SAME_SOURCE = "same_source"
    MISSING_TIMESTAMP = "missing_timestamp"
    NOT_STRICTLY_EARLIER = "not_strictly_earlier"
    OUTSIDE_30D_WINDOW = "outside_30d_window"
    ALREADY_CITED_SOURCE = "already_cited_source"
    NO_DISTINCTIVE_ANCHOR = "no_distinctive_anchor"
    ANCHOR_EXCEEDS_FREQUENCY_BOUND = "anchor_exceeds_frequency_bound"
    INSUFFICIENT_CORROBORATION = "insufficient_corroboration"
    NO_SIGNAL_MATCH = "no_signal_match"


class FreshnessAdvisoryStatus(StrEnum):
    """Read-only post-vintage freshness status for a saved report."""

    CURRENT = "current"
    REVIEW_RECOMMENDED = "review_recommended"


STOPWORDS: frozenset[str] = frozenset(
    {
        "about",
        "according",
        "across",
        "add",
        "added",
        "adds",
        "admit",
        "admits",
        "admitted",
        "affect",
        "affected",
        "affecting",
        "affects",
        "after",
        "again",
        "against",
        "age",
        "all",
        "allow",
        "allowed",
        "allows",
        "along",
        "already",
        "also",
        "and",
        "announce",
        "announced",
        "announces",
        "another",
        "apr",
        "april",
        "are",
        "around",
        "aug",
        "august",
        "because",
        "been",
        "before",
        "behind",
        "being",
        "between",
        "beyond",
        "block",
        "blocked",
        "blocks",
        "but",
        "can",
        "caught",
        "confirm",
        "confirmed",
        "confirms",
        "could",
        "daily",
        "days",
        "dec",
        "december",
        "despite",
        "disclose",
        "disclosed",
        "discloses",
        "disclosure",
        "discovered",
        "drop",
        "dropped",
        "drops",
        "during",
        "eight",
        "expose",
        "exposed",
        "exposes",
        "exposing",
        "feb",
        "february",
        "find",
        "finds",
        "first",
        "five",
        "flag",
        "flagged",
        "flags",
        "for",
        "found",
        "four",
        "fri",
        "friday",
        "from",
        "gave",
        "get",
        "gets",
        "give",
        "gives",
        "got",
        "had",
        "has",
        "have",
        "help",
        "helping",
        "helps",
        "here",
        "hit",
        "hits",
        "how",
        "impact",
        "impacting",
        "impacts",
        "into",
        "investigated",
        "investigates",
        "investigating",
        "its",
        "jan",
        "january",
        "jul",
        "july",
        "jun",
        "june",
        "just",
        "keep",
        "keeps",
        "kept",
        "latest",
        "let",
        "lets",
        "major",
        "make",
        "many",
        "mar",
        "march",
        "may",
        "missed",
        "mon",
        "monday",
        "month",
        "months",
        "more",
        "most",
        "multiple",
        "new",
        "nine",
        "not",
        "nov",
        "november",
        "now",
        "oct",
        "october",
        "one",
        "only",
        "other",
        "our",
        "out",
        "over",
        "push",
        "pushes",
        "recap",
        "recent",
        "report",
        "reported",
        "reportedly",
        "reports",
        "reveal",
        "revealed",
        "reveals",
        "said",
        "sat",
        "saturday",
        "say",
        "says",
        "second",
        "sep",
        "september",
        "seven",
        "should",
        "show",
        "showed",
        "shows",
        "since",
        "six",
        "some",
        "state",
        "still",
        "stop",
        "stops",
        "such",
        "sun",
        "sunday",
        "take",
        "taken",
        "takes",
        "target",
        "targeted",
        "targeting",
        "targets",
        "ten",
        "than",
        "that",
        "the",
        "their",
        "them",
        "there",
        "they",
        "third",
        "this",
        "three",
        "through",
        "thu",
        "thursday",
        "today",
        "told",
        "took",
        "tue",
        "tuesday",
        "turn",
        "turns",
        "two",
        "uncovered",
        "under",
        "urge",
        "urged",
        "urges",
        "used",
        "using",
        "warn",
        "warned",
        "warning",
        "warnings",
        "warns",
        "was",
        "wed",
        "wednesday",
        "week",
        "weekly",
        "weeks",
        "were",
        "what",
        "when",
        "where",
        "which",
        "while",
        "who",
        "why",
        "will",
        "with",
        "within",
        "without",
        "would",
        "year",
        "years",
        "your",
    }
)

GENERIC_SECURITY_TERMS: frozenset[str] = frozenset(
    {
        "0-day",
        "access",
        "account",
        "accounts",
        "active",
        "actively",
        "actor",
        "actors",
        "address",
        "admin",
        "administrator",
        "admits",
        "advisories",
        "advisory",
        "africa",
        "agencies",
        "agency",
        "agent",
        "agents",
        "ai",
        "ai-assisted",
        "ai-driven",
        "ai-powered",
        "alert",
        "alerts",
        "amazon",
        "american",
        "americans",
        "android",
        "anthropic",
        "api",
        "apis",
        "app",
        "app-store",
        "apple",
        "application",
        "applications",
        "apps",
        "artificial",
        "asia",
        "attack",
        "attacker",
        "attackers",
        "attacks",
        "attribution",
        "audit",
        "australian",
        "authorities",
        "authority",
        "automated",
        "autonomous",
        "aws",
        "backdoor",
        "backdoors",
        "ban",
        "bank",
        "banks",
        "belarus",
        "belarusian",
        "billion",
        "bleeping",
        "bleepingcomputer",
        "bod",
        "botnet",
        "breach",
        "breached",
        "breaches",
        "british",
        "browser",
        "bug",
        "bugs",
        "bureau",
        "bypass",
        "c2",
        "ca",
        "campaign",
        "campaigns",
        "canadian",
        "capabilities",
        "cas",
        "catalog",
        "center",
        "centre",
        "cert",
        "cert-in",
        "certificate",
        "certificates",
        "chain",
        "china",
        "chinese",
        "chrome",
        "cisa",
        "cisco",
        "ciso",
        "cisos",
        "classic",
        "cli",
        "client",
        "cloud",
        "cloudflare",
        "cluster",
        "clusters",
        "cni",
        "code",
        "command",
        "commands",
        "commission",
        "commons",
        "companies",
        "company",
        "compliance",
        "compromise",
        "compromised",
        "computer",
        "confirm",
        "confirms",
        "console",
        "consoles",
        "container",
        "containers",
        "control",
        "controller",
        "controllers",
        "corruption",
        "creative",
        "credential",
        "credentials",
        "critical",
        "cryptographic",
        "cryptography",
        "customer",
        "customers",
        "cve",
        "cves",
        "cvss",
        "cyber",
        "cyberattack",
        "cyberattacks",
        "cybersecurity",
        "dark",
        "darkreading",
        "data",
        "defense",
        "defenses",
        "defender",
        "defenders",
        "department",
        "device",
        "devices",
        "digital",
        "director",
        "disruption",
        "disruptions",
        "dlp",
        "dns",
        "domain",
        "domains",
        "download",
        "downloads",
        "downtime",
        "during",
        "editors",
        "email",
        "emails",
        "encryption",
        "energy",
        "enforcement",
        "enterprise",
        "era",
        "escalation",
        "escape",
        "espionage",
        "europe",
        "european",
        "execution",
        "expert",
        "experts",
        "exploit",
        "exploitation",
        "exploited",
        "exploiting",
        "exploits",
        "extension",
        "extensions",
        "extortion",
        "faa",
        "fake",
        "fbi",
        "fceb",
        "features",
        "federal",
        "file",
        "files",
        "financial",
        "fix",
        "fixed",
        "fixes",
        "flaw",
        "flaws",
        "france",
        "framework",
        "frameworks",
        "fraud",
        "french",
        "ftp",
        "future",
        "gang",
        "gangs",
        "gdpr",
        "german",
        "germany",
        "github",
        "global",
        "google",
        "google-play",
        "governance",
        "government",
        "group",
        "groups",
        "guide",
        "hack",
        "hacked",
        "hacker",
        "hackers",
        "hacking",
        "hardware",
        "health",
        "healthcare",
        "high",
        "hijack",
        "hospital",
        "hospitals",
        "host",
        "hosts",
        "html",
        "http",
        "https",
        "hundreds",
        "ics",
        "ict",
        "identity",
        "incident",
        "incidents",
        "india",
        "indian",
        "infect",
        "infected",
        "info",
        "information",
        "infrastructure",
        "injection",
        "insights",
        "install",
        "installed",
        "intelligence",
        "internet",
        "investigation",
        "ios",
        "ip",
        "iphone",
        "iran",
        "iranian",
        "isc",
        "israel",
        "israeli",
        "issue",
        "issues",
        "italian",
        "italy",
        "japan",
        "japanese",
        "json",
        "kernel",
        "kev",
        "key",
        "keys",
        "known",
        "korea",
        "korean",
        "krebs",
        "krebsonsecurity",
        "kvm",
        "law",
        "leak",
        "leaked",
        "leaks",
        "library",
        "license",
        "link",
        "links",
        "linux",
        "llm",
        "low",
        "macos",
        "malware",
        "management",
        "manager",
        "medium",
        "memory",
        "message",
        "messages",
        "meta",
        "microsoft",
        "millions",
        "ministry",
        "model",
        "models",
        "modern",
        "msp",
        "msps",
        "nation",
        "national",
        "network",
        "networks",
        "new",
        "nist",
        "noncommercial",
        "north",
        "nsa",
        "nvidia",
        "offline",
        "official",
        "officials",
        "on-premises",
        "online",
        "open-source",
        "openai",
        "operation",
        "oracle",
        "organization",
        "organizations",
        "os",
        "ot",
        "outage",
        "outages",
        "overflow",
        "page",
        "pages",
        "password",
        "passwords",
        "patch",
        "patched",
        "patches",
        "patching",
        "payment",
        "payments",
        "pc",
        "pcs",
        "pdf",
        "percent",
        "personal",
        "phishing",
        "pki",
        "platform",
        "platforms",
        "play",
        "plc",
        "plcs",
        "plugin",
        "plugins",
        "police",
        "post-quantum",
        "power",
        "pqc",
        "pre-auth",
        "privacy",
        "private",
        "privilege",
        "provider",
        "providers",
        "public",
        "ransom",
        "ransomware",
        "rce",
        "reading",
        "regulator",
        "regulators",
        "regulatory",
        "release",
        "released",
        "remote",
        "researcher",
        "researchers",
        "response",
        "reverse",
        "reverse-shell",
        "risk",
        "root",
        "router",
        "routers",
        "russia",
        "russian",
        "sandbox",
        "sans",
        "scam",
        "scams",
        "school",
        "schools",
        "sdk",
        "sec",
        "secret",
        "secrets",
        "security",
        "self-hosted",
        "sensitive",
        "series",
        "server",
        "servers",
        "service",
        "services",
        "severity",
        "shell",
        "shells",
        "soc",
        "software",
        "spain",
        "spanish",
        "spotlight",
        "spyware",
        "sql",
        "ssh",
        "state-aligned",
        "state-sponsored",
        "states",
        "steal",
        "stole",
        "stolen",
        "store",
        "stormcast",
        "supply",
        "support",
        "system",
        "systems",
        "taiwan",
        "team",
        "teams",
        "thehackernews",
        "third-party",
        "thousands",
        "threat",
        "threats",
        "threatsday",
        "tls",
        "token",
        "tokens",
        "tool",
        "tools",
        "trojan",
        "tv",
        "u.k",
        "u.s",
        "ui",
        "uk",
        "united",
        "unpatched",
        "update",
        "updated",
        "updates",
        "url",
        "urls",
        "us",
        "usa",
        "user",
        "users",
        "using",
        "vendor",
        "vendors",
        "version",
        "versions",
        "video",
        "vm",
        "vms",
        "vpn",
        "vulnerabilities",
        "vulnerability",
        "vulnerable",
        "warns",
        "web",
        "website",
        "websites",
        "wild",
        "windows",
        "world",
        "xml",
        "xss",
        "zero-day",
        "zero-trust",
    }
)

_OPERATIONAL_CONTEXT_TERMS: frozenset[str] = frozenset(
    {
        "access",
        "advisory",
        "alert",
        "attack",
        "attacker",
        "backdoor",
        "botnet",
        "breach",
        "bug",
        "bypass",
        "c2",
        "callback",
        "campaign",
        "compromise",
        "credential",
        "cve",
        "cyber",
        "cyberattack",
        "cybersecurity",
        "device",
        "disclosure",
        "disruption",
        "exploit",
        "exploitation",
        "exposure",
        "firmware",
        "flaw",
        "governance",
        "hack",
        "hacker",
        "hardening",
        "hijack",
        "incident",
        "indicator",
        "infect",
        "injection",
        "intrusion",
        "ioc",
        "kev",
        "kvm",
        "leak",
        "malware",
        "mitigation",
        "outage",
        "patch",
        "payload",
        "phishing",
        "ransomware",
        "rce",
        "remediation",
        "remote",
        "response",
        "reverse",
        "risk",
        "root",
        "router",
        "security",
        "shell",
        "spyware",
        "telemetry",
        "threat",
        "trojan",
        "unpatched",
        "vulnerability",
        "vulnerable",
        "zero-day",
    }
)

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_TOKEN_RE = re.compile(r"[A-Za-z0-9]+(?:[._-][A-Za-z0-9]+)*")
_POSSESSIVE_RE = re.compile(r"['\u2019]s\b")
_VERSION_NUMBER_RE = re.compile(r"^v?\d+(?:\.\d+)*$", re.IGNORECASE)
_IPV4_RE = re.compile(r"(?<![0-9.A-Za-z])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?!(?:\.[0-9]|[0-9A-Za-z]))")
_HASH_RE = re.compile(
    r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9a-fA-F])"
)
_DOMAIN_RE = re.compile(
    r"(?<![A-Za-z0-9@._-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}"
    r"(?!(?:\.[A-Za-z0-9]|[A-Za-z0-9_-]))"
)
_INLINE_URL_RE = re.compile(r"https?://[^\s<>()\[\]{}\"']+", re.IGNORECASE)
_INLINE_FRAGMENT_RE = re.compile(r"\breporting-[0-9a-f]{12}\b")
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+")

_TRACKING_PARAMETERS = frozenset({"fbclid", "gclid"})
_TRACKING_PREFIX = "utm_"
_UNSAFE_HOST_SUFFIXES = frozenset({"home.arpa", "internal", "local", "localdomain", "localhost"})

_FILE_EXTENSION_SUFFIXES = frozenset(
    {
        "7z",
        "apk",
        "asp",
        "aspx",
        "avi",
        "bak",
        "bat",
        "bin",
        "cfg",
        "cmd",
        "conf",
        "css",
        "csv",
        "db",
        "deb",
        "dll",
        "dmg",
        "doc",
        "docx",
        "elf",
        "exe",
        "gif",
        "go",
        "gz",
        "htm",
        "html",
        "ico",
        "ini",
        "ipa",
        "jpeg",
        "jpg",
        "js",
        "json",
        "jsp",
        "log",
        "map",
        "md",
        "mp3",
        "mp4",
        "msi",
        "pdf",
        "php",
        "pkg",
        "png",
        "ppt",
        "pptx",
        "ps1",
        "py",
        "rar",
        "rb",
        "rpm",
        "rs",
        "scr",
        "sql",
        "svg",
        "sys",
        "tar",
        "tmp",
        "ts",
        "txt",
        "vbs",
        "xls",
        "xlsx",
        "xml",
        "yaml",
        "yml",
        "zip",
    }
)

_OPERATIONAL_DOMAIN_TLDS = frozenset(
    {
        "ai",
        "app",
        "ar",
        "at",
        "au",
        "bd",
        "be",
        "bg",
        "biz",
        "br",
        "by",
        "ca",
        "cc",
        "cf",
        "ch",
        "cl",
        "click",
        "cloud",
        "club",
        "cn",
        "co",
        "com",
        "cz",
        "de",
        "dev",
        "dk",
        "edu",
        "ee",
        "eg",
        "es",
        "eu",
        "fi",
        "fr",
        "ga",
        "gg",
        "gov",
        "gq",
        "gr",
        "hk",
        "hr",
        "hu",
        "id",
        "ie",
        "il",
        "in",
        "info",
        "io",
        "ir",
        "is",
        "it",
        "jp",
        "ke",
        "kp",
        "kr",
        "kz",
        "link",
        "live",
        "lt",
        "lu",
        "lv",
        "ly",
        "me",
        "mil",
        "ml",
        "mx",
        "my",
        "net",
        "ng",
        "nl",
        "no",
        "nz",
        "onion",
        "online",
        "org",
        "ph",
        "pk",
        "pl",
        "pro",
        "pt",
        "pw",
        "ro",
        "ru",
        "sa",
        "se",
        "sg",
        "shop",
        "si",
        "site",
        "sk",
        "su",
        "tech",
        "th",
        "tk",
        "to",
        "top",
        "tr",
        "tv",
        "tw",
        "ua",
        "uk",
        "us",
        "vn",
        "ws",
        "xyz",
        "za",
    }
)

_STANDARD_DOMAIN_AND_FILE_SUFFIXES = (
    _FILE_EXTENSION_SUFFIXES
    | _OPERATIONAL_DOMAIN_TLDS
    | {
        "example",
        "internal",
        "invalid",
        "local",
        "localdomain",
        "localhost",
        "test",
    }
)

_EXCLUDED_PROSE_PLATFORM_DOMAINS = frozenset(
    {
        "amazon.com",
        "apple.com",
        "bleepingcomputer.com",
        "cisa.gov",
        "cloudflare.com",
        "darkreading.com",
        "github.com",
        "google.com",
        "krebsonsecurity.com",
        "microsoft.com",
        "mitre.org",
        "nist.gov",
        "thehackernews.com",
    }
)

_NO_SINGULARIZE = frozenset(
    {
        "access",
        "address",
        "analysis",
        "bypass",
        "dns",
        "ics",
        "ios",
        "isc",
        "linux",
        "macos",
        "malicious",
        "news",
        "process",
        "series",
        "status",
        "suspicious",
        "tls",
        "windows",
        "xss",
    }
)


@dataclass(frozen=True, slots=True)
class ReportingConnectionEvaluation:
    """Pairwise result of evaluating one candidate 30-day reporting connection."""

    connected: bool
    basis: ConnectionBasis | None = None
    matched_bases: tuple[ConnectionBasis, ...] = ()
    epistemic_label: str | None = None
    days_apart: int | None = None
    shared_terms: tuple[str, ...] = ()
    corroborating_terms: tuple[str, ...] = ()
    abstention_reason: ConnectionAbstentionReason | None = None

    def __post_init__(self) -> None:
        if self.connected:
            if self.basis is None:
                raise ValueError("A connected evaluation must specify a basis.")
            if not self.shared_terms:
                raise ValueError("A connected evaluation must record shared_terms.")
            if self.abstention_reason is not None:
                raise ValueError("A connected evaluation cannot carry an abstention_reason.")
        else:
            if self.basis is not None:
                raise ValueError("An abstained evaluation cannot carry a basis.")
            if self.abstention_reason is None:
                raise ValueError("An abstained evaluation must specify an abstention_reason.")


@dataclass(frozen=True, slots=True)
class SeedConnectionEdge:
    """Explicit directed connection between two admitted sibling seeds within 30 days."""

    newer_source_url: str
    newer_match_key: str
    newer_producer: SiblingProducer
    earlier_source_url: str
    earlier_match_key: str
    earlier_producer: SiblingProducer
    basis: ConnectionBasis
    epistemic_label: str
    days_apart: int
    shared_terms: tuple[str, ...]
    corroborating_terms: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.days_apart < 0:
            raise ValueError("days_apart must be non-negative.")
        if self.newer_match_key == self.earlier_match_key:
            raise ValueError("Seed connection edges require distinct sources.")
        if not self.shared_terms:
            raise ValueError("Seed connection edges require at least one shared term.")


@dataclass(frozen=True, slots=True)
class SiblingSeedThread:
    """One chronologically ordered 30-day thread cluster of sibling seeds."""

    thread_id: str
    seeds: tuple[SiblingSeed, ...]
    edges: tuple[SeedConnectionEdge, ...]
    producers: tuple[SiblingProducer, ...]
    bases: tuple[ConnectionBasis, ...]
    shared_terms: tuple[str, ...]
    earliest_published_at: str | None
    latest_published_at: str | None
    days_span: int
    epistemic_disclosure: str = EPISTEMIC_DISCLOSURE
    orientation_only: bool = True
    admissible_as_direct_evidence: bool = False
    requires_live_snapshot_capture: bool = True

    def __post_init__(self) -> None:
        if not self.orientation_only:
            raise ValueError("Sibling seed threads must remain orientation_only=True.")
        if self.admissible_as_direct_evidence:
            raise ValueError("Sibling seed threads are never admissible as direct evidence.")
        if not self.requires_live_snapshot_capture:
            raise ValueError("Sibling seed threads always require live snapshot capture.")
        if self.days_span < 0:
            raise ValueError("days_span must be non-negative.")
        if not self.seeds:
            raise ValueError("SiblingSeedThread must contain at least one seed.")


@dataclass(frozen=True, slots=True)
class SiblingSeedThreadReport:
    """Bounded 30-day thread clustering output with fail-closed non-admissibility invariants."""

    threads: tuple[SiblingSeedThread, ...]
    unclustered_seeds: tuple[SiblingSeed, ...]
    edges: tuple[SeedConnectionEdge, ...]
    window_days: int = CONNECTION_WINDOW_DAYS
    epistemic_disclosure: str = EPISTEMIC_DISCLOSURE
    orientation_only: bool = True
    admissible_as_direct_evidence: bool = False
    requires_live_snapshot_capture: bool = True

    def __post_init__(self) -> None:
        if not self.orientation_only:
            raise ValueError("SiblingSeedThreadReport must remain orientation_only=True.")
        if self.admissible_as_direct_evidence:
            raise ValueError("SiblingSeedThreadReport is never admissible as direct evidence.")
        if not self.requires_live_snapshot_capture:
            raise ValueError("SiblingSeedThreadReport always requires live snapshot capture.")
        if self.window_days <= 0:
            raise ValueError("window_days must be positive.")


@dataclass(frozen=True, slots=True)
class SavedReportFreshnessSnapshot:
    """Immutable read-only snapshot of a saved dossier's evaluation vintage."""

    report_id: str
    tool_name: str
    created_at: str
    verified_source_urls: tuple[str, ...] = ()
    cve_ids: tuple[str, ...] = ()
    operational_indicators: tuple[str, ...] = ()
    evaluated_at: str | None = None
    summary_text: str | None = None
    report_status: str | None = None
    evaluation_verdict: str | None = None
    analyst_disposition: str | None = None

    def __post_init__(self) -> None:
        if not self.report_id.strip():
            raise ValueError("report_id must be non-empty.")
        if not self.tool_name.strip():
            raise ValueError("tool_name must be non-empty.")
        if _parse_timestamp(self.created_at) is None:
            raise ValueError("created_at must be a valid ISO-8601 timestamp.")
        if self.evaluated_at is not None and _parse_timestamp(self.evaluated_at) is None:
            raise ValueError("evaluated_at must be a valid ISO-8601 timestamp when provided.")

    @property
    def vintage_at(self) -> str:
        """Canonical ISO-8601 UTC timestamp representing the saved report's evaluation vintage."""

        vintage_dt = _parse_timestamp(self.evaluated_at or self.created_at)
        assert vintage_dt is not None
        return vintage_dt.isoformat()


@dataclass(frozen=True, slots=True)
class FreshnessAdvisoryMatch:
    """One strictly newer sibling development within 30 days of a saved report vintage."""

    seed: SiblingSeed
    basis: ConnectionBasis
    matched_bases: tuple[ConnectionBasis, ...]
    epistemic_label: str
    days_after_report: int
    shared_terms: tuple[str, ...]
    reason: str
    corroborating_terms: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.days_after_report < 0:
            raise ValueError("days_after_report must be non-negative.")
        if not self.shared_terms:
            raise ValueError("FreshnessAdvisoryMatch must include at least one shared term.")
        if self.basis not in self.matched_bases:
            raise ValueError("basis must appear in matched_bases.")
        if not self.reason.strip():
            raise ValueError("FreshnessAdvisoryMatch must provide a reader-facing reason.")


@dataclass(frozen=True, slots=True)
class DossierFreshnessAdvisory:
    """Immutable, read-only 30-day post-vintage freshness advisory for a saved dossier."""

    report_id: str
    tool_name: str
    report_vintage_at: str
    status: FreshnessAdvisoryStatus
    review_recommended: bool
    matches: tuple[FreshnessAdvisoryMatch, ...]
    summary: str
    window_days: int = CONNECTION_WINDOW_DAYS
    epistemic_disclosure: str = EPISTEMIC_DISCLOSURE
    read_only: bool = True
    mutates_saved_report: bool = False
    orientation_only: bool = True
    admissible_as_direct_evidence: bool = False
    requires_live_snapshot_capture: bool = True
    preserved_report_status: str | None = None
    preserved_evaluation_verdict: str | None = None
    preserved_analyst_disposition: str | None = None

    def __post_init__(self) -> None:
        if not self.read_only:
            raise ValueError("DossierFreshnessAdvisory must remain read_only=True.")
        if self.mutates_saved_report:
            raise ValueError("DossierFreshnessAdvisory must never mutate saved reports.")
        if not self.orientation_only:
            raise ValueError("DossierFreshnessAdvisory must remain orientation_only=True.")
        if self.admissible_as_direct_evidence:
            raise ValueError("DossierFreshnessAdvisory is never admissible as direct evidence.")
        if not self.requires_live_snapshot_capture:
            raise ValueError("DossierFreshnessAdvisory always requires live snapshot capture.")
        if self.window_days <= 0:
            raise ValueError("window_days must be positive.")
        if self.review_recommended != bool(self.matches):
            raise ValueError("review_recommended must equal bool(matches).")
        expected_status = (
            FreshnessAdvisoryStatus.REVIEW_RECOMMENDED
            if self.review_recommended
            else FreshnessAdvisoryStatus.CURRENT
        )
        if self.status is not expected_status:
            raise ValueError(f"status must be {expected_status.value} for the provided matches.")


def _parse_timestamp(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if not isinstance(value, str):
        return None
    candidate = value.strip()
    if not candidate:
        return None
    if len(candidate) == 10 and candidate[4:5] == "-" and candidate[7:8] == "-":
        try:
            parsed_date = date.fromisoformat(candidate)
            return datetime(
                parsed_date.year, parsed_date.month, parsed_date.day, tzinfo=timezone.utc
            )
        except ValueError:
            return None
    if candidate.endswith(("Z", "z")):
        candidate = f"{candidate[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _strip_default_port(scheme: str, netloc: str) -> str:
    lower_netloc = netloc.lower()
    if scheme == "https" and lower_netloc.endswith(":443"):
        return lower_netloc[:-4]
    if scheme == "http" and lower_netloc.endswith(":80"):
        return lower_netloc[:-3]
    return lower_netloc


def _filtered_sorted_query(query: str) -> str:
    if not query:
        return ""
    return urlencode(
        sorted(
            (key, item)
            for key, item in parse_qsl(query, keep_blank_values=True)
            if not key.lower().startswith(_TRACKING_PREFIX)
            and key.lower() not in _TRACKING_PARAMETERS
        )
    )


def normalize_reporting_url(raw_url: Any) -> str:
    """Normalize an HTTP(S) URL per reporting-identity-v1 (lowercase host, no default port/fragment)."""

    if not isinstance(raw_url, str):
        return ""
    candidate = raw_url.strip()
    if not candidate:
        return ""
    parts = urlsplit(candidate)
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"} or not parts.netloc:
        return ""
    try:
        _ = parts.port
    except ValueError:
        return ""
    netloc = _strip_default_port(scheme, parts.netloc)
    query = _filtered_sorted_query(parts.query)
    return urlunsplit((scheme, netloc, parts.path or "", query, ""))


def reporting_url_match_key(raw_url: Any) -> str:
    """Return a scheme- and trailing-slash-tolerant comparison key for reporting URLs."""

    normalized = normalize_reporting_url(raw_url)
    if not normalized:
        return ""
    parts = urlsplit(normalized)
    path = parts.path.rstrip("/") or "/"
    suffix = f"?{parts.query}" if parts.query else ""
    return f"{parts.netloc}{path}{suffix}"


def _hostname_from_url(raw_url: str | None) -> str:
    if not raw_url:
        return ""
    parts = urlsplit(raw_url.strip())
    return (parts.hostname or "").strip().strip(".").casefold()


def _has_unsafe_host_suffix(hostname: str) -> bool:
    host = hostname.strip().strip(".").casefold()
    return any(host == suffix or host.endswith(f".{suffix}") for suffix in _UNSAFE_HOST_SUFFIXES)


def _same_registered_site(host_a: str, host_b: str) -> bool:
    if not host_a or not host_b:
        return False
    a = host_a.removeprefix("www.")
    b = host_b.removeprefix("www.")
    if a == b or a.endswith(f".{b}") or b.endswith(f".{a}"):
        return True
    a_parts = a.split(".")
    b_parts = b.split(".")
    return len(a_parts) >= 2 and len(b_parts) >= 2 and a_parts[-2:] == b_parts[-2:]


def extract_cve_ids(
    *texts: str | None,
    explicit_cves: Iterable[str] = (),
) -> tuple[str, ...]:
    """Deterministically extract unique uppercase CVE identifiers."""

    found: set[str] = set()
    for raw in explicit_cves:
        if isinstance(raw, str):
            for match in _CVE_RE.findall(raw):
                found.add(match.upper())
    for text in texts:
        if isinstance(text, str) and text:
            for match in _CVE_RE.findall(text):
                found.add(match.upper())
    return tuple(sorted(found))


def _is_operational_domain(
    raw_token: str,
    *,
    source_host: str = "",
    from_explicit: bool = False,
) -> str | None:
    candidate = raw_token.strip().strip(".")
    if not candidate or "." not in candidate:
        return None
    parts = candidate.split(".")
    tld_raw = parts[-1]
    tld = tld_raw.casefold()
    if not from_explicit:
        # Dotted brand names like GL.iNet use mixed-case TLD segments or non-DNS suffixes.
        if not (tld_raw.islower() or tld_raw.isupper()):
            return None
        if tld in _FILE_EXTENSION_SUFFIXES or tld not in _OPERATIONAL_DOMAIN_TLDS:
            return None
    lower = candidate.casefold()
    if _has_unsafe_host_suffix(lower):
        return None
    disposition, _, _ = _classify_domain(lower)
    if disposition is not EvidenceDisposition.ADMITTED:
        return None
    if not from_explicit:
        if lower in _EXCLUDED_PROSE_PLATFORM_DOMAINS or any(
            lower.endswith(f".{dom}") for dom in _EXCLUDED_PROSE_PLATFORM_DOMAINS
        ):
            return None
        if source_host and _same_registered_site(lower, source_host):
            return None
    return lower


def extract_operational_indicators(
    *texts: str | None,
    source_url: str | None = None,
    explicit_indicators: Iterable[str] = (),
) -> tuple[str, ...]:
    """Deterministically extract global public-unicast IPv4s, operational domains, and hashes."""

    source_host = _hostname_from_url(source_url)
    found: set[str] = set()

    for raw in explicit_indicators:
        if not isinstance(raw, str):
            continue
        candidate = raw.strip()
        if not candidate:
            continue
        if is_public_unicast_ip(candidate):
            found.add(candidate)
            continue
        hash_disp, _, _ = _classify_hash(candidate)
        if hash_disp is EvidenceDisposition.ADMITTED:
            clean_hash = candidate.split(":", 1)[-1].strip().lower()
            found.add(clean_hash)
            continue
        domain = _is_operational_domain(candidate, source_host=source_host, from_explicit=True)
        if domain is not None:
            found.add(domain)

    for text in texts:
        if not isinstance(text, str) or not text:
            continue
        for ip_match in _IPV4_RE.findall(text):
            if is_public_unicast_ip(ip_match):
                found.add(ip_match)
        for hash_match in _HASH_RE.findall(text):
            hash_disp, _, _ = _classify_hash(hash_match)
            if hash_disp is EvidenceDisposition.ADMITTED:
                found.add(hash_match.lower())
        # Strip inline URLs before scanning bare domains so cited article hosts are not misread as IoCs.
        scrubbed = _INLINE_URL_RE.sub(" ", text)
        for domain_match in _DOMAIN_RE.findall(scrubbed):
            domain = _is_operational_domain(
                domain_match,
                source_host=source_host,
                from_explicit=False,
            )
            if domain is not None:
                found.add(domain)

    return tuple(sorted(found))


def _singularize(word: str) -> str:
    if len(word) < 4 or word in _NO_SINGULARIZE or not word.isalpha():
        return word
    if word.endswith("ies") and len(word) >= 5:
        return f"{word[:-3]}y"
    if word.endswith(("ches", "shes", "xes", "zes")) and len(word) >= 5:
        return word[:-2]
    if word.endswith("s") and not word.endswith(("ss", "us", "is")):
        return word[:-1]
    return word


def _is_dotted_brand_token(raw_token: str) -> bool:
    if "." not in raw_token:
        return False
    if _VERSION_NUMBER_RE.fullmatch(raw_token):
        return False
    if _IPV4_RE.fullmatch(raw_token):
        return False
    parts = raw_token.split(".")
    if len(parts) < 2 or any(not part for part in parts):
        return False
    if not any(ch.isalpha() for ch in parts[0]) or not any(ch.isalpha() for ch in parts[-1]):
        return False
    if parts[-1].casefold() in _STANDARD_DOMAIN_AND_FILE_SUFFIXES:
        return False
    return True


def _has_structural_entity_signature(raw_token: str) -> bool:
    if _is_dotted_brand_token(raw_token):
        return True
    if _IPV4_RE.fullmatch(raw_token) and is_public_unicast_ip(raw_token):
        return True
    has_upper_after_first = any(ch.isupper() for ch in raw_token[1:])
    has_lower = any(ch.islower() for ch in raw_token)
    if has_upper_after_first and has_lower:
        return True
    has_alpha = any(ch.isalpha() for ch in raw_token)
    has_digit = any(ch.isdigit() for ch in raw_token)
    if (
        has_alpha
        and has_digit
        and len(raw_token) >= 3
        and not _VERSION_NUMBER_RE.fullmatch(raw_token)
    ):
        return True
    alpha_chars = [ch for ch in raw_token if ch.isalpha()]
    if len(alpha_chars) >= 3 and all(ch.isupper() for ch in alpha_chars):
        return True
    return False


def _anchor_key_and_aliases(raw_token: str) -> tuple[str, frozenset[str]] | None:
    lower = raw_token.casefold()
    if _VERSION_NUMBER_RE.fullmatch(lower):
        return None
    if _IPV4_RE.fullmatch(raw_token):
        if not is_public_unicast_ip(raw_token):
            return None
        return raw_token, frozenset({raw_token})
    if "." in raw_token:
        if not _is_dotted_brand_token(raw_token):
            return None
        collapsed = lower.replace(".", "")
        if len(collapsed) < 3:
            return None
        if (
            lower in STOPWORDS
            or lower in GENERIC_SECURITY_TERMS
            or collapsed in STOPWORDS
            or collapsed in GENERIC_SECURITY_TERMS
        ):
            return None
        return collapsed, frozenset({lower, collapsed})
    if len(lower) < 3:
        return None
    singular = _singularize(lower)
    if (
        lower in STOPWORDS
        or lower in GENERIC_SECURITY_TERMS
        or singular in STOPWORDS
        or singular in GENERIC_SECURITY_TERMS
    ):
        return None
    return lower, frozenset({lower})


def _prefer_display_form(current: str | None, candidate: str) -> str:
    if current is None:
        return candidate

    def _rank(token: str) -> tuple[int, int, int, str]:
        is_dotted = 0 if "." in token else 1
        is_mixed_case = (
            0
            if (any(ch.isupper() for ch in token[1:]) and any(ch.islower() for ch in token))
            else 1
        )
        starts_upper = 0 if token[:1].isupper() else 1
        return (is_dotted, is_mixed_case, starts_upper, token)

    return candidate if _rank(candidate) < _rank(current) else current


def _is_title_case(title: str) -> bool:
    cleaned = _POSSESSIVE_RE.sub("", title)
    tokens = _TOKEN_RE.findall(cleaned)
    non_initial = [
        tok
        for tok in tokens[1:]
        if len(tok) >= 4
        and tok.isalpha()
        and not tok.isupper()
        and not any(ch.isupper() for ch in tok[1:])
    ]
    if len(non_initial) < 2:
        return False
    capitalized = sum(1 for tok in non_initial if tok[0].isupper())
    return (capitalized / len(non_initial)) >= 0.6


def _extract_distinctive_anchors(
    title: str,
    summary: str,
    *,
    treat_title_as_entity_name: bool = False,
) -> tuple[dict[str, str], frozenset[str], dict[str, frozenset[str]]]:
    """Extract distinctive anchor equivalence classes from title and summary."""

    clean_title = _POSSESSIVE_RE.sub("", title or "")
    clean_summary = _POSSESSIVE_RE.sub("", summary or "")

    summary_capitalized: set[str] = set()
    summary_non_initial_capitalized: set[str] = set()
    summary_tokens_with_pos: list[tuple[str, bool]] = []

    for sentence in _SENTENCE_SPLIT_RE.split(clean_summary):
        sent_tokens = _TOKEN_RE.findall(sentence)
        for idx, tok in enumerate(sent_tokens):
            is_non_initial = idx > 0
            summary_tokens_with_pos.append((tok, is_non_initial))
            if len(tok) >= 4 and tok[0].isupper():
                key_info = _anchor_key_and_aliases(tok)
                if key_info is not None:
                    summary_capitalized.add(key_info[0])
                    if is_non_initial:
                        summary_non_initial_capitalized.add(key_info[0])

    title_case = _is_title_case(clean_title)
    anchors: dict[str, str] = {}
    aliases_by_key: dict[str, set[str]] = {}
    title_anchor_keys: set[str] = set()

    for tok in _TOKEN_RE.findall(clean_title):
        key_info = _anchor_key_and_aliases(tok)
        if key_info is None:
            continue
        key, aliases = key_info
        accepted = (
            treat_title_as_entity_name
            or _has_structural_entity_signature(tok)
            or (
                len(tok) >= 4
                and tok[0].isupper()
                and (not title_case or key in summary_capitalized)
            )
        )
        if not accepted:
            continue
        anchors[key] = _prefer_display_form(anchors.get(key), tok)
        aliases_by_key.setdefault(key, set()).update(aliases)
        title_anchor_keys.add(key)

    for tok, is_non_initial in summary_tokens_with_pos:
        key_info = _anchor_key_and_aliases(tok)
        if key_info is None:
            continue
        key, aliases = key_info
        accepted = _has_structural_entity_signature(tok) or (
            len(tok) >= 4
            and tok[0].isupper()
            and (is_non_initial or key in summary_non_initial_capitalized)
        )
        if not accepted:
            continue
        anchors[key] = _prefer_display_form(anchors.get(key), tok)
        aliases_by_key.setdefault(key, set()).update(aliases)

    frozen_aliases = {key: frozenset(values) for key, values in aliases_by_key.items()}
    return anchors, frozenset(title_anchor_keys), frozen_aliases


def _extract_corroborating_terms(*texts: str | None) -> frozenset[str]:
    terms: set[str] = set()
    for text in texts:
        if not isinstance(text, str) or not text:
            continue
        cleaned = _POSSESSIVE_RE.sub("", text)
        for token in _TOKEN_RE.findall(cleaned):
            # Split hyphenated/underscored compounds (e.g. reverse-shell -> reverse, shell)
            subparts = re.split(r"[-_]", token) if ("-" in token or "_" in token) else [token]
            for part in subparts:
                lower = part.casefold()
                if len(lower) < 3 or _VERSION_NUMBER_RE.fullmatch(lower):
                    continue
                if "." in lower:
                    continue
                singular = _singularize(lower)
                if lower in STOPWORDS or singular in STOPWORDS:
                    continue
                terms.add(singular)
    return frozenset(terms)


def _extract_referenced_match_keys(
    *,
    referenced_urls: Iterable[str] = (),
    texts: Iterable[str | None] = (),
    own_match_key: str = "",
) -> dict[str, str]:
    """Return {match_key: canonical_normalized_url} for explicit citations/backlinks."""

    refs: dict[str, str] = {}
    candidates: list[str] = [url for url in referenced_urls if isinstance(url, str)]
    for text in texts:
        if isinstance(text, str) and text:
            for match in _INLINE_URL_RE.findall(text):
                candidates.append(match.rstrip(".,;:!?"))
    for raw in candidates:
        normalized = normalize_reporting_url(raw)
        match_key = reporting_url_match_key(normalized)
        if not normalized or not match_key or match_key == own_match_key:
            continue
        refs.setdefault(match_key, normalized)
    return refs


def _extract_referenced_fragments(
    *,
    texts: Iterable[str | None] = (),
    own_fragment: str | None = None,
) -> frozenset[str]:
    found: set[str] = set()
    for text in texts:
        if isinstance(text, str) and text:
            for frag in _INLINE_FRAGMENT_RE.findall(text):
                if frag != own_fragment:
                    found.add(frag)
    return frozenset(found)


def _anchor_exceeds_corpus_bound(
    anchor_key: str,
    aliases: frozenset[str],
    corpus_stats: Mapping[str, Any] | None,
) -> bool:
    if not isinstance(corpus_stats, Mapping):
        return False
    raw_counts = corpus_stats.get("anchor_doc_counts")
    if not isinstance(raw_counts, Mapping):
        return False
    doc_count = 0
    for lookup in (anchor_key, *aliases):
        val = raw_counts.get(lookup)
        if isinstance(val, int) and not isinstance(val, bool) and val > doc_count:
            doc_count = val
    if doc_count == 0:
        return False
    if doc_count > MAX_ANCHOR_DOC_COUNT:
        return True
    corpus_size = corpus_stats.get("corpus_size")
    if (
        isinstance(corpus_size, int)
        and not isinstance(corpus_size, bool)
        and corpus_size >= MIN_CORPUS_SIZE_FOR_RATIO
    ):
        return (doc_count / corpus_size) > MAX_ANCHOR_DOC_RATIO
    return False


def _item_field(item: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in item and item[key] is not None:
            return item[key]
    return None


def _item_timestamp(item: Mapping[str, Any]) -> datetime | None:
    published = _parse_timestamp(_item_field(item, "published_at"))
    if published is not None:
        return published
    return _parse_timestamp(_item_field(item, "issue_date"))


def evaluate_reporting_connection(
    source: Mapping[str, Any],
    target: Mapping[str, Any],
    *,
    window_days: int = CONNECTION_WINDOW_DAYS,
    min_days_apart: int = CONTRACT_MIN_DAYS_APART,
    corpus_stats: Mapping[str, Any] | None = None,
    allow_shared_indicator: bool = True,
) -> ReportingConnectionEvaluation:
    """Evaluate whether ``source`` connects backward to ``target`` within ``window_days``."""

    if window_days <= 0:
        raise ValueError("window_days must be positive.")
    if min_days_apart < 0:
        raise ValueError("min_days_apart must be non-negative.")

    source_url_raw = _item_field(source, "source_url", "url")
    target_url_raw = _item_field(target, "source_url", "url")
    source_norm_url = normalize_reporting_url(source_url_raw)
    target_norm_url = normalize_reporting_url(target_url_raw)
    source_match_key = reporting_url_match_key(source_norm_url)
    target_match_key = reporting_url_match_key(target_norm_url)

    if source_match_key and target_match_key and source_match_key == target_match_key:
        return ReportingConnectionEvaluation(
            connected=False,
            abstention_reason=ConnectionAbstentionReason.SAME_SOURCE,
        )

    source_dt = _item_timestamp(source)
    target_dt = _item_timestamp(target)
    if source_dt is None or target_dt is None:
        return ReportingConnectionEvaluation(
            connected=False,
            abstention_reason=ConnectionAbstentionReason.MISSING_TIMESTAMP,
        )

    days_apart = (source_dt.date() - target_dt.date()).days
    if days_apart < min_days_apart or (days_apart == 0 and source_dt < target_dt):
        return ReportingConnectionEvaluation(
            connected=False,
            days_apart=days_apart,
            abstention_reason=ConnectionAbstentionReason.NOT_STRICTLY_EARLIER,
        )
    if days_apart > window_days:
        return ReportingConnectionEvaluation(
            connected=False,
            days_apart=days_apart,
            abstention_reason=ConnectionAbstentionReason.OUTSIDE_30D_WINDOW,
        )

    source_title = str(_item_field(source, "title") or "")
    source_summary = str(_item_field(source, "summary") or "")
    target_title = str(_item_field(target, "title") or "")
    target_summary = str(_item_field(target, "summary") or "")

    source_cves = extract_cve_ids(
        source_title,
        source_summary,
        explicit_cves=_item_field(source, "cve_ids", "cves") or (),
    )
    target_cves = extract_cve_ids(
        target_title,
        target_summary,
        explicit_cves=_item_field(target, "cve_ids", "cves") or (),
    )
    shared_cves = tuple(sorted(set(source_cves) & set(target_cves)))

    # Explicit citation / backlink check (URL or reporting_fragment)
    source_refs = _extract_referenced_match_keys(
        referenced_urls=_item_field(source, "referenced_urls") or (),
        texts=(source_title, source_summary),
        own_match_key=source_match_key,
    )
    citation_terms: list[str] = []
    if target_match_key and target_match_key in source_refs:
        citation_terms.append(target_norm_url or source_refs[target_match_key])
    target_fragment = _item_field(target, "reporting_fragment")
    if isinstance(target_fragment, str) and target_fragment.strip():
        clean_frag = target_fragment.strip().lstrip("#")
        source_fragments = _extract_referenced_fragments(
            texts=(source_title, source_summary),
            own_fragment=str(_item_field(source, "reporting_fragment") or "").lstrip("#") or None,
        )
        if clean_frag in source_fragments:
            citation_terms.append(clean_frag)
    shared_citations = tuple(dict.fromkeys(citation_terms))

    # Shared operational indicator check
    shared_indicators: tuple[str, ...] = ()
    if allow_shared_indicator:
        source_iocs = extract_operational_indicators(
            source_title,
            source_summary,
            source_url=source_norm_url,
            explicit_indicators=_item_field(source, "operational_indicators", "indicators") or (),
        )
        target_iocs = extract_operational_indicators(
            target_title,
            target_summary,
            source_url=target_norm_url,
            explicit_indicators=_item_field(target, "operational_indicators", "indicators") or (),
        )
        shared_indicators = tuple(sorted(set(source_iocs) & set(target_iocs)))

    # Bounded 30-day entity correlation (inferred_30d_thread)
    source_anchors, source_title_keys, source_aliases = _extract_distinctive_anchors(
        source_title, source_summary
    )
    target_anchors, target_title_keys, target_aliases = _extract_distinctive_anchors(
        target_title, target_summary
    )
    candidate_shared_keys = sorted(set(source_anchors) & set(target_anchors))

    bounded_keys: list[str] = []
    exceeded_frequency = False
    for key in candidate_shared_keys:
        combined_aliases = source_aliases.get(key, frozenset()) | target_aliases.get(
            key, frozenset()
        )
        if _anchor_exceeds_corpus_bound(key, combined_aliases, corpus_stats):
            exceeded_frequency = True
            continue
        bounded_keys.append(key)

    inferred_shared_terms: tuple[str, ...] = ()
    corroborating_terms: tuple[str, ...] = ()
    inferred_abstention = ConnectionAbstentionReason.NO_DISTINCTIVE_ANCHOR

    if bounded_keys:
        in_both_titles = [
            key for key in bounded_keys if key in source_title_keys and key in target_title_keys
        ]
        in_either_title = [
            key for key in bounded_keys if key in source_title_keys or key in target_title_keys
        ]
        source_corrob = _extract_corroborating_terms(source_title, source_summary)
        target_corrob = _extract_corroborating_terms(target_title, target_summary)
        anchor_exclusions = set(bounded_keys)
        for key in bounded_keys:
            anchor_exclusions.update(source_aliases.get(key, frozenset()))
            anchor_exclusions.update(target_aliases.get(key, frozenset()))
        shared_corrob = tuple(sorted((source_corrob & target_corrob) - anchor_exclusions))

        meets_multi_anchor = len(
            bounded_keys
        ) >= MIN_DISTINCTIVE_ANCHORS_WITHOUT_TITLE_BOTH and bool(in_either_title)
        meets_single_title_anchor = (
            bool(in_both_titles)
            and len(shared_corrob) >= MIN_CORROBORATING_TERMS_FOR_SINGLE_TITLE_ANCHOR
        )

        if meets_multi_anchor or meets_single_title_anchor:
            display_terms = [
                _prefer_display_form(source_anchors[key], target_anchors[key])
                for key in bounded_keys
            ]
            inferred_shared_terms = tuple(sorted(set(display_terms)))
            corroborating_terms = shared_corrob
        else:
            inferred_abstention = ConnectionAbstentionReason.INSUFFICIENT_CORROBORATION
    elif exceeded_frequency:
        inferred_abstention = ConnectionAbstentionReason.ANCHOR_EXCEEDS_FREQUENCY_BOUND

    matched: list[tuple[ConnectionBasis, tuple[str, ...]]] = []
    if shared_cves:
        matched.append((ConnectionBasis.SAME_CVE, shared_cves))
    if shared_citations:
        matched.append((ConnectionBasis.CITES_PRIOR_SOURCE, shared_citations))
    if shared_indicators:
        matched.append((ConnectionBasis.SHARED_INDICATOR, shared_indicators))
    if inferred_shared_terms:
        matched.append((ConnectionBasis.INFERRED_30D_THREAD, inferred_shared_terms))

    if not matched:
        return ReportingConnectionEvaluation(
            connected=False,
            days_apart=days_apart,
            abstention_reason=inferred_abstention,
        )

    primary_basis, primary_terms = matched[0]
    return ReportingConnectionEvaluation(
        connected=True,
        basis=primary_basis,
        matched_bases=tuple(basis for basis, _ in matched),
        epistemic_label=EPISTEMIC_LABELS[primary_basis],
        days_apart=days_apart,
        shared_terms=primary_terms,
        corroborating_terms=corroborating_terms,
    )


def _seed_to_eval_record(seed: SiblingSeed) -> dict[str, Any]:
    return {
        "source_url": seed.source_url,
        "title": seed.title,
        "summary": seed.summary,
        "reporting_fragment": seed.reporting_fragment,
        "cve_ids": seed.cve_ids,
        "published_at": seed.published_at,
        "referenced_urls": seed.referenced_urls,
    }


def _coerce_seeds(
    seeds_or_bundle: SiblingSeedBundle | Iterable[SiblingSeed],
) -> tuple[SiblingSeed, ...]:
    from src.core.workspace_context import SiblingSeedBundle

    if isinstance(seeds_or_bundle, SiblingSeedBundle):
        return seeds_or_bundle.admitted
    deduped: list[SiblingSeed] = []
    seen_keys: set[str] = set()
    for seed in seeds_or_bundle:
        key = reporting_url_match_key(seed.source_url) or seed.match_key
        if key in seen_keys:
            continue
        seen_keys.add(key)
        deduped.append(seed)
    return tuple(deduped)


def _stable_thread_id(match_keys: Iterable[str]) -> str:
    digest = hashlib.sha256("\n".join(sorted(match_keys)).encode("utf-8")).hexdigest()[:12]
    return f"thread-{digest}"


def correlate_sibling_seed_threads(
    seeds_or_bundle: SiblingSeedBundle | Iterable[SiblingSeed],
    *,
    window_days: int = CONNECTION_WINDOW_DAYS,
    corpus_stats: Mapping[str, Any] | None = None,
) -> SiblingSeedThreadReport:
    """Cluster validated sibling seeds into bounded 30-day orientation-only threads."""

    if window_days <= 0:
        raise ValueError("window_days must be positive.")

    seeds = _coerce_seeds(seeds_or_bundle)
    dated: list[tuple[datetime, SiblingSeed]] = []
    undated: list[SiblingSeed] = []

    for seed in seeds:
        ts = _parse_timestamp(seed.published_at)
        if ts is None:
            undated.append(seed)
        else:
            dated.append((ts, seed))

    dated.sort(
        key=lambda item: (
            item[0].timestamp(),
            item[1].producer.value,
            item[1].match_key,
            item[1].source_url,
        )
    )

    records = [_seed_to_eval_record(seed) for _, seed in dated]
    edges: list[SeedConnectionEdge] = []
    edge_pairs: list[tuple[int, int, SeedConnectionEdge]] = []

    for earlier_idx in range(len(dated)):
        earlier_dt, earlier_seed = dated[earlier_idx]
        for newer_idx in range(earlier_idx + 1, len(dated)):
            newer_dt, newer_seed = dated[newer_idx]
            days_apart = (newer_dt.date() - earlier_dt.date()).days
            if days_apart > window_days:
                break

            evaluation = evaluate_reporting_connection(
                records[newer_idx],
                records[earlier_idx],
                window_days=window_days,
                min_days_apart=0,
                corpus_stats=corpus_stats,
                allow_shared_indicator=True,
            )
            oriented_newer_idx = newer_idx
            oriented_earlier_idx = earlier_idx

            # For exact-same-timestamp seeds, also check reverse citation direction.
            if not evaluation.connected and newer_dt == earlier_dt:
                reverse_eval = evaluate_reporting_connection(
                    records[earlier_idx],
                    records[newer_idx],
                    window_days=window_days,
                    min_days_apart=0,
                    corpus_stats=corpus_stats,
                    allow_shared_indicator=True,
                )
                if reverse_eval.connected:
                    evaluation = reverse_eval
                    oriented_newer_idx = earlier_idx
                    oriented_earlier_idx = newer_idx

            if not evaluation.connected or evaluation.basis is None:
                continue

            o_newer_seed = dated[oriented_newer_idx][1]
            o_earlier_seed = dated[oriented_earlier_idx][1]
            edge = SeedConnectionEdge(
                newer_source_url=o_newer_seed.source_url,
                newer_match_key=o_newer_seed.match_key,
                newer_producer=o_newer_seed.producer,
                earlier_source_url=o_earlier_seed.source_url,
                earlier_match_key=o_earlier_seed.match_key,
                earlier_producer=o_earlier_seed.producer,
                basis=evaluation.basis,
                epistemic_label=evaluation.epistemic_label or EPISTEMIC_LABELS[evaluation.basis],
                days_apart=(
                    evaluation.days_apart if evaluation.days_apart is not None else days_apart
                ),
                shared_terms=evaluation.shared_terms,
                corroborating_terms=evaluation.corroborating_terms,
            )
            edges.append(edge)
            edge_pairs.append((oriented_earlier_idx, oriented_newer_idx, edge))

    # Span-bounded union-find: never merge two components if their combined span exceeds window_days.
    parent = list(range(len(dated)))
    comp_min_date = [dt.date() for dt, _ in dated]
    comp_max_date = [dt.date() for dt, _ in dated]

    def _find(node: int) -> int:
        while parent[node] != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    sorted_pairs = sorted(
        edge_pairs,
        key=lambda item: (
            _BASIS_RANK[item[2].basis],
            item[2].days_apart,
            -dated[item[1]][0].timestamp(),
            dated[item[0]][0].timestamp(),
            item[2].newer_match_key,
            item[2].earlier_match_key,
        ),
    )

    for idx_a, idx_b, _ in sorted_pairs:
        root_a = _find(idx_a)
        root_b = _find(idx_b)
        if root_a == root_b:
            continue
        merged_min = min(comp_min_date[root_a], comp_min_date[root_b])
        merged_max = max(comp_max_date[root_a], comp_max_date[root_b])
        if (merged_max - merged_min).days > window_days:
            continue
        keep, drop = (root_a, root_b) if root_a < root_b else (root_b, root_a)
        parent[drop] = keep
        comp_min_date[keep] = merged_min
        comp_max_date[keep] = merged_max

    components: dict[int, list[int]] = {}
    for idx in range(len(dated)):
        components.setdefault(_find(idx), []).append(idx)

    threads: list[SiblingSeedThread] = []
    unclustered: list[tuple[datetime | None, SiblingSeed]] = [(None, seed) for seed in undated]

    for member_indices in components.values():
        if len(member_indices) < 2:
            dt, seed = dated[member_indices[0]]
            unclustered.append((dt, seed))
            continue

        member_indices.sort()
        member_set = set(member_indices)
        member_seeds = tuple(dated[idx][1] for idx in member_indices)
        member_dts = [dated[idx][0] for idx in member_indices]
        thread_edges = tuple(
            sorted(
                (
                    edge
                    for idx_a, idx_b, edge in edge_pairs
                    if idx_a in member_set and idx_b in member_set
                ),
                key=lambda item: (
                    _BASIS_RANK[item.basis],
                    item.days_apart,
                    item.earlier_match_key,
                    item.newer_match_key,
                ),
            )
        )
        producers = tuple(sorted({seed.producer for seed in member_seeds}, key=lambda p: p.value))
        bases = tuple(
            sorted({edge.basis for edge in thread_edges}, key=lambda basis: _BASIS_RANK[basis])
        )
        shared_terms = tuple(sorted({term for edge in thread_edges for term in edge.shared_terms}))
        days_span = (member_dts[-1].date() - member_dts[0].date()).days
        threads.append(
            SiblingSeedThread(
                thread_id=_stable_thread_id(seed.match_key for seed in member_seeds),
                seeds=member_seeds,
                edges=thread_edges,
                producers=producers,
                bases=bases,
                shared_terms=shared_terms,
                earliest_published_at=member_dts[0].isoformat(),
                latest_published_at=member_dts[-1].isoformat(),
                days_span=days_span,
                epistemic_disclosure=EPISTEMIC_DISCLOSURE,
                orientation_only=True,
                admissible_as_direct_evidence=False,
                requires_live_snapshot_capture=True,
            )
        )

    threads.sort(
        key=lambda thread: (
            -(
                _parse_timestamp(thread.latest_published_at)
                or datetime.min.replace(tzinfo=timezone.utc)
            ).timestamp(),
            -len(thread.seeds),
            thread.thread_id,
        )
    )
    unclustered.sort(
        key=lambda item: (
            0 if item[0] is not None else 1,
            -item[0].timestamp() if item[0] is not None else 0.0,
            item[1].producer.value,
            item[1].source_url,
            item[1].match_key,
        )
    )
    ordered_edges = tuple(
        sorted(
            edges,
            key=lambda item: (
                _BASIS_RANK[item.basis],
                item.days_apart,
                item.earlier_match_key,
                item.newer_match_key,
            ),
        )
    )

    return SiblingSeedThreadReport(
        threads=tuple(threads),
        unclustered_seeds=tuple(seed for _, seed in unclustered),
        edges=ordered_edges,
        window_days=window_days,
        epistemic_disclosure=EPISTEMIC_DISCLOSURE,
        orientation_only=True,
        admissible_as_direct_evidence=False,
        requires_live_snapshot_capture=True,
    )


def _extract_ioc_values_from_threat_data(threat_data: Mapping[str, Any]) -> tuple[str, ...]:
    raw_values: list[str] = []
    detection = threat_data.get("detectionAndMitigation")
    if isinstance(detection, Mapping):
        iocs = detection.get("iocs")
        if isinstance(iocs, Mapping):
            for field_name in ("ips", "domains", "hashes"):
                entries = iocs.get(field_name)
                if not isinstance(entries, list):
                    continue
                for entry in entries:
                    if isinstance(entry, Mapping):
                        val = entry.get("value")
                    else:
                        val = entry
                    if isinstance(val, str) and val.strip():
                        raw_values.append(val.strip())

    admissibility = threat_data.get("evidenceAdmissibility")
    if isinstance(admissibility, Mapping):
        observations = (
            admissibility.get("indicatorObservations")
            or admissibility.get("indicator_observations")
            or []
        )
        if isinstance(observations, list):
            for obs in observations:
                if not isinstance(obs, Mapping):
                    continue
                if str(obs.get("disposition") or "").strip().casefold() != "admitted":
                    continue
                val = obs.get("value")
                if isinstance(val, str) and val.strip():
                    raw_values.append(val.strip())

    return extract_operational_indicators(explicit_indicators=raw_values)


def extract_report_freshness_snapshot(
    report: SavedReportFreshnessSnapshot | PriorWorkspaceReport | Mapping[str, Any],
) -> SavedReportFreshnessSnapshot:
    """Build an immutable read-only freshness snapshot without mutating ``report``."""

    from src.core.workspace_context import (
        PriorWorkspaceReport,
        _extract_verified_operational_source_urls,
    )

    if isinstance(report, SavedReportFreshnessSnapshot):
        return report

    if isinstance(report, PriorWorkspaceReport):
        return SavedReportFreshnessSnapshot(
            report_id=report.report_id,
            tool_name=report.tool_name,
            created_at=report.created_at,
            evaluated_at=report.evaluated_at,
            verified_source_urls=report.verified_source_urls,
            cve_ids=report.cve_ids,
            operational_indicators=report.operational_indicators,
            summary_text=report.analyst_disposition_note,
        )

    if not isinstance(report, Mapping):
        raise TypeError(
            "report must be a SavedReportFreshnessSnapshot, PriorWorkspaceReport, or mapping."
        )

    report_id = str(report.get("id") or report.get("report_id") or "").strip()
    tool_name = str(report.get("tool_name") or "").strip()
    created_dt = _parse_timestamp(report.get("created_at"))
    if not report_id or not tool_name or created_dt is None:
        raise ValueError("Saved report mapping must provide id, tool_name, and valid created_at.")

    evaluated_dt = _parse_timestamp(report.get("evaluated_at"))
    evaluated_iso = evaluated_dt.isoformat() if evaluated_dt is not None else None

    verified_urls_raw = report.get("verified_source_urls")
    if isinstance(verified_urls_raw, (list, tuple)):
        verified_urls = tuple(
            url for url in (normalize_reporting_url(item) for item in verified_urls_raw) if url
        )
    else:
        verified_urls = _extract_verified_operational_source_urls(report)

    threat_data = report.get("threat_data")
    summary_text: str | None = None
    threat_iocs: tuple[str, ...] = ()
    if isinstance(threat_data, Mapping):
        overview = threat_data.get("toolOverview")
        if isinstance(overview, Mapping) and isinstance(overview.get("description"), str):
            desc = " ".join(overview["description"].split()).strip()
            if desc:
                summary_text = desc[:500]
        threat_iocs = _extract_ioc_values_from_threat_data(threat_data)

    explicit_cves = report.get("cve_ids")
    cve_list = explicit_cves if isinstance(explicit_cves, (list, tuple, set, frozenset)) else ()
    cves = extract_cve_ids(tool_name, summary_text, explicit_cves=cve_list)

    explicit_iocs = report.get("operational_indicators")
    ioc_list = explicit_iocs if isinstance(explicit_iocs, (list, tuple, set, frozenset)) else ()
    indicators = extract_operational_indicators(
        explicit_indicators=(*ioc_list, *threat_iocs),
    )

    status_val = report.get("status") or report.get("report_status")
    verdict_val = report.get("evaluation_verdict")
    disposition_val = report.get("analyst_disposition")

    return SavedReportFreshnessSnapshot(
        report_id=report_id,
        tool_name=tool_name,
        created_at=created_dt.isoformat(),
        evaluated_at=evaluated_iso,
        verified_source_urls=verified_urls,
        cve_ids=cves,
        operational_indicators=indicators,
        summary_text=summary_text,
        report_status=str(status_val) if status_val is not None else None,
        evaluation_verdict=str(verdict_val) if verdict_val is not None else None,
        analyst_disposition=str(disposition_val) if disposition_val is not None else None,
    )


def _freshness_match_reason(
    *,
    basis: ConnectionBasis,
    shared_terms: tuple[str, ...],
    days_after_report: int,
    producer_name: str,
) -> str:
    joined_terms = ", ".join(shared_terms[:3])
    day_label = "day" if days_after_report == 1 else "days"
    if basis is ConnectionBasis.SHARED_INDICATOR:
        return (
            f"Newer {producer_name} reporting ({days_after_report} {day_label} after report vintage) "
            f"references operational indicator(s) {joined_terms} recorded in this profile; "
            "review for indicator attribution overlap or post-vintage context updates."
        )
    if basis is ConnectionBasis.CITES_PRIOR_SOURCE:
        return (
            f"Newer {producer_name} reporting ({days_after_report} {day_label} after report vintage) "
            f"directly cites a verified operational source from this profile ({joined_terms}); "
            "review for follow-up findings."
        )
    if basis is ConnectionBasis.SAME_CVE:
        return (
            f"Newer {producer_name} reporting ({days_after_report} {day_label} after report vintage) "
            f"covers tracked vulnerability {joined_terms}; review for updated exploitation or remediation."
        )
    return (
        f"Newer {producer_name} reporting ({days_after_report} {day_label} after report vintage) "
        f"matches target entity anchor(s) {joined_terms} within the 30-day window; "
        "review to confirm whether this development affects the saved profile."
    )


def assess_report_freshness(
    report: SavedReportFreshnessSnapshot | PriorWorkspaceReport | Mapping[str, Any],
    seeds_or_bundle: SiblingSeedBundle | Iterable[SiblingSeed],
    *,
    window_days: int = CONNECTION_WINDOW_DAYS,
    corpus_stats: Mapping[str, Any] | None = None,
) -> DossierFreshnessAdvisory:
    """Detect strictly newer 30-day sibling developments affecting a saved dossier (read-only)."""

    if window_days <= 0:
        raise ValueError("window_days must be positive.")

    snapshot = extract_report_freshness_snapshot(report)
    report_dt = _parse_timestamp(snapshot.vintage_at)
    assert report_dt is not None

    verified_url_map: dict[str, str] = {}
    for url in snapshot.verified_source_urls:
        norm = normalize_reporting_url(url)
        key = reporting_url_match_key(norm)
        if norm and key:
            verified_url_map.setdefault(key, norm)

    report_cves = set(
        extract_cve_ids(snapshot.tool_name, snapshot.summary_text, explicit_cves=snapshot.cve_ids)
    )
    report_indicators = set(
        extract_operational_indicators(explicit_indicators=snapshot.operational_indicators)
    )
    report_anchors, report_title_keys, report_aliases = _extract_distinctive_anchors(
        snapshot.tool_name,
        snapshot.summary_text or "",
        treat_title_as_entity_name=True,
    )
    report_corrob_terms = _extract_corroborating_terms(snapshot.tool_name, snapshot.summary_text)

    seeds = _coerce_seeds(seeds_or_bundle)
    matches: list[FreshnessAdvisoryMatch] = []

    for seed in seeds:
        seed_dt = _parse_timestamp(seed.published_at)
        if seed_dt is None:
            continue
        delta = seed_dt - report_dt
        if delta <= timedelta(0) or delta > timedelta(days=window_days):
            continue
        days_after_report = (seed_dt.date() - report_dt.date()).days
        if days_after_report < 0 or days_after_report > window_days:
            continue

        seed_norm_url = normalize_reporting_url(seed.source_url)
        seed_match_key = reporting_url_match_key(seed_norm_url) or seed.match_key
        if seed_match_key in verified_url_map:
            continue

        seed_title = seed.title or ""
        seed_summary = seed.summary or ""

        # 1. same_cve
        seed_cves = set(extract_cve_ids(seed_title, seed_summary, explicit_cves=seed.cve_ids))
        shared_cves = tuple(sorted(report_cves & seed_cves))

        # 2. cites_prior_source
        seed_refs = _extract_referenced_match_keys(
            referenced_urls=seed.referenced_urls,
            texts=(seed_title, seed_summary),
            own_match_key=seed_match_key,
        )
        cited_urls = tuple(
            sorted(
                {verified_url_map[ref_key] for ref_key in seed_refs if ref_key in verified_url_map}
            )
        )

        # 3. shared_indicator
        seed_indicators = set(
            extract_operational_indicators(
                seed_title,
                seed_summary,
                source_url=seed_norm_url,
            )
        )
        shared_indicators = tuple(sorted(report_indicators & seed_indicators))

        # 4. inferred_30d_thread against saved target entity anchors
        seed_anchors, seed_title_keys, seed_aliases = _extract_distinctive_anchors(
            seed_title, seed_summary
        )
        candidate_keys = sorted(set(report_anchors) & set(seed_anchors))
        bounded_keys: list[str] = []
        for key in candidate_keys:
            combined_aliases = report_aliases.get(key, frozenset()) | seed_aliases.get(
                key, frozenset()
            )
            if _anchor_exceeds_corpus_bound(key, combined_aliases, corpus_stats):
                continue
            bounded_keys.append(key)

        inferred_terms: tuple[str, ...] = ()
        corroborating: tuple[str, ...] = ()
        if bounded_keys:
            seed_corrob_terms = _extract_corroborating_terms(seed_title, seed_summary)
            anchor_exclusions = set(bounded_keys)
            for key in bounded_keys:
                anchor_exclusions.update(report_aliases.get(key, frozenset()))
                anchor_exclusions.update(seed_aliases.get(key, frozenset()))

            direct_corrob = (report_corrob_terms & seed_corrob_terms) - anchor_exclusions
            operational_corrob = (
                seed_corrob_terms & _OPERATIONAL_CONTEXT_TERMS
            ) - anchor_exclusions
            combined_corrob = tuple(sorted(direct_corrob | operational_corrob))

            target_anchor_in_seed_title = any(
                key in report_title_keys and key in seed_title_keys for key in bounded_keys
            )
            meets_multi_anchor = len(bounded_keys) >= MIN_DISTINCTIVE_ANCHORS_WITHOUT_TITLE_BOTH
            meets_title_with_context = target_anchor_in_seed_title and bool(combined_corrob)
            meets_summary_with_direct_corrob = bool(direct_corrob) and bool(operational_corrob)

            if meets_multi_anchor or meets_title_with_context or meets_summary_with_direct_corrob:
                inferred_terms = tuple(
                    sorted(
                        {
                            _prefer_display_form(report_anchors[key], seed_anchors[key])
                            for key in bounded_keys
                        }
                    )
                )
                corroborating = combined_corrob

        matched_entries: list[tuple[ConnectionBasis, tuple[str, ...]]] = []
        if shared_cves:
            matched_entries.append((ConnectionBasis.SAME_CVE, shared_cves))
        if cited_urls:
            matched_entries.append((ConnectionBasis.CITES_PRIOR_SOURCE, cited_urls))
        if shared_indicators:
            matched_entries.append((ConnectionBasis.SHARED_INDICATOR, shared_indicators))
        if inferred_terms:
            matched_entries.append((ConnectionBasis.INFERRED_30D_THREAD, inferred_terms))

        if not matched_entries:
            continue

        primary_basis, primary_terms = matched_entries[0]
        matches.append(
            FreshnessAdvisoryMatch(
                seed=seed,
                basis=primary_basis,
                matched_bases=tuple(basis for basis, _ in matched_entries),
                epistemic_label=EPISTEMIC_LABELS[primary_basis],
                days_after_report=days_after_report,
                shared_terms=primary_terms,
                corroborating_terms=corroborating,
                reason=_freshness_match_reason(
                    basis=primary_basis,
                    shared_terms=primary_terms,
                    days_after_report=days_after_report,
                    producer_name=seed.producer.value,
                ),
            )
        )

    matches.sort(
        key=lambda item: (
            _BASIS_RANK[item.basis],
            -(
                _parse_timestamp(item.seed.published_at)
                or datetime.min.replace(tzinfo=timezone.utc)
            ).timestamp(),
            item.seed.producer.value,
            item.seed.source_url,
        )
    )

    review_recommended = bool(matches)
    status = (
        FreshnessAdvisoryStatus.REVIEW_RECOMMENDED
        if review_recommended
        else FreshnessAdvisoryStatus.CURRENT
    )
    if review_recommended:
        basis_list = ", ".join(dict.fromkeys(match.basis.value for match in matches))
        summary = (
            f"Detected {len(matches)} newer sibling development(s) within {window_days} days "
            f"of report vintage ({basis_list}). Saved evaluation vintage and analyst disposition "
            "remain unchanged; review or re-evaluate with live snapshot capture if warranted."
        )
    else:
        summary = (
            f"No strictly newer connected sibling developments detected within {window_days} days "
            "of report vintage."
        )

    return DossierFreshnessAdvisory(
        report_id=snapshot.report_id,
        tool_name=snapshot.tool_name,
        report_vintage_at=snapshot.vintage_at,
        status=status,
        review_recommended=review_recommended,
        matches=tuple(matches),
        summary=summary,
        window_days=window_days,
        epistemic_disclosure=EPISTEMIC_DISCLOSURE,
        read_only=True,
        mutates_saved_report=False,
        orientation_only=True,
        admissible_as_direct_evidence=False,
        requires_live_snapshot_capture=True,
        preserved_report_status=snapshot.report_status,
        preserved_evaluation_verdict=snapshot.evaluation_verdict,
        preserved_analyst_disposition=snapshot.analyst_disposition,
    )


def _serialize_seed(seed: SiblingSeed) -> dict[str, Any]:
    record: dict[str, Any] = {
        "producer": seed.producer.value,
        "source_url": seed.source_url,
        "match_key": seed.match_key,
    }
    if seed.title is not None:
        record["title"] = seed.title
    if seed.summary is not None:
        record["summary"] = seed.summary
    if seed.reporting_fragment is not None:
        record["reporting_fragment"] = seed.reporting_fragment
    if seed.cve_ids:
        record["cve_ids"] = list(seed.cve_ids)
    if seed.published_at is not None:
        record["published_at"] = seed.published_at
    if seed.referenced_urls:
        record["referenced_urls"] = list(seed.referenced_urls)
    if seed.exploitation_signal is not None:
        from src.core.workspace_context import serialize_seed_exploitation_signal

        record["exploitation_signal"] = serialize_seed_exploitation_signal(seed.exploitation_signal)
    return record


def _serialize_edge(edge: SeedConnectionEdge) -> dict[str, Any]:
    return {
        "newer_source_url": edge.newer_source_url,
        "newer_match_key": edge.newer_match_key,
        "newer_producer": edge.newer_producer.value,
        "earlier_source_url": edge.earlier_source_url,
        "earlier_match_key": edge.earlier_match_key,
        "earlier_producer": edge.earlier_producer.value,
        "basis": edge.basis.value,
        "epistemic_label": edge.epistemic_label,
        "days_apart": edge.days_apart,
        "shared_terms": list(edge.shared_terms),
        "corroborating_terms": list(edge.corroborating_terms),
    }


def serialize_sibling_seed_thread_report(report: SiblingSeedThreadReport) -> dict[str, Any]:
    """Serialize a 30-day sibling seed thread report into JSON-safe read-only structures."""

    return {
        "window_days": report.window_days,
        "epistemic_disclosure": report.epistemic_disclosure,
        "orientation_only": report.orientation_only,
        "admissible_as_direct_evidence": report.admissible_as_direct_evidence,
        "requires_live_snapshot_capture": report.requires_live_snapshot_capture,
        "threads": [
            {
                "thread_id": thread.thread_id,
                "days_span": thread.days_span,
                "earliest_published_at": thread.earliest_published_at,
                "latest_published_at": thread.latest_published_at,
                "producers": [producer.value for producer in thread.producers],
                "bases": [basis.value for basis in thread.bases],
                "shared_terms": list(thread.shared_terms),
                "seeds": [_serialize_seed(seed) for seed in thread.seeds],
                "edges": [_serialize_edge(edge) for edge in thread.edges],
                "epistemic_disclosure": thread.epistemic_disclosure,
                "orientation_only": thread.orientation_only,
                "admissible_as_direct_evidence": thread.admissible_as_direct_evidence,
                "requires_live_snapshot_capture": thread.requires_live_snapshot_capture,
            }
            for thread in report.threads
        ],
        "unclustered_seeds": [_serialize_seed(seed) for seed in report.unclustered_seeds],
    }


def serialize_freshness_advisory(advisory: DossierFreshnessAdvisory) -> dict[str, Any]:
    """Serialize a read-only dossier freshness advisory into JSON-safe structures."""

    return {
        "report_id": advisory.report_id,
        "tool_name": advisory.tool_name,
        "report_vintage_at": advisory.report_vintage_at,
        "status": advisory.status.value,
        "review_recommended": advisory.review_recommended,
        "window_days": advisory.window_days,
        "summary": advisory.summary,
        "epistemic_disclosure": advisory.epistemic_disclosure,
        "read_only": advisory.read_only,
        "mutates_saved_report": advisory.mutates_saved_report,
        "orientation_only": advisory.orientation_only,
        "admissible_as_direct_evidence": advisory.admissible_as_direct_evidence,
        "requires_live_snapshot_capture": advisory.requires_live_snapshot_capture,
        "preserved_report_status": advisory.preserved_report_status,
        "preserved_evaluation_verdict": advisory.preserved_evaluation_verdict,
        "preserved_analyst_disposition": advisory.preserved_analyst_disposition,
        "matches": [
            {
                "seed": _serialize_seed(match.seed),
                "basis": match.basis.value,
                "matched_bases": [basis.value for basis in match.matched_bases],
                "epistemic_label": match.epistemic_label,
                "days_after_report": match.days_after_report,
                "shared_terms": list(match.shared_terms),
                "corroborating_terms": list(match.corroborating_terms),
                "reason": match.reason,
            }
            for match in advisory.matches
        ],
    }


def render_sibling_seed_threads_prompt_block(report: SiblingSeedThreadReport) -> str:
    """Render compact orientation-only JSON context for correlated 30-day sibling seed threads."""

    if not report.threads:
        return ""

    payload = {
        "window_days": report.window_days,
        "epistemic_disclosure": report.epistemic_disclosure,
        "orientation_only": report.orientation_only,
        "admissible_as_direct_evidence": report.admissible_as_direct_evidence,
        "requires_live_snapshot_capture": report.requires_live_snapshot_capture,
        "threads": serialize_sibling_seed_thread_report(report)["threads"],
    }
    serialized = json.dumps(payload, indent=2, sort_keys=True)
    return "\n".join(
        [
            "SIBLING SEED 30-DAY DEVELOPING THREADS (ORIENTATION ONLY):",
            "Boundary: Correlated 30-day sibling threads are orientation-only context for query",
            "planning and candidate discovery. Inferred threads do not assert single-incident",
            "equivalence and are never admissible as direct evidence without live snapshot capture.",
            "",
            "BEGIN SIBLING SEED 30-DAY THREAD ORIENTATION JSON",
            serialized,
            "END SIBLING SEED 30-DAY THREAD ORIENTATION JSON",
        ]
    )
