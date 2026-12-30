"""Normalize article identifiers and extract candidate signals before correlation."""

from __future__ import annotations

import re
from typing import Any, Iterable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from src.core.evidence_admissibility import (
    EvidenceDisposition,
    _classify_domain,
    _classify_hash,
    is_public_unicast_ip,
)
from src.core.reporting_vocabulary import (
    GENERIC_SECURITY_TERMS,
    STOPWORDS,
)
from src.core.source_urls import split_url, url_hostname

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
    parts = split_url(candidate)
    if parts is None:
        return ""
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
    return url_hostname(raw_url).strip().strip(".")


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
