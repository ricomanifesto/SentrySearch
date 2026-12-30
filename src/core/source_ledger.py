"""Canonical source-ledger projection and persist-time consistency gate."""

from __future__ import annotations

from bisect import bisect_right
from collections import Counter
from collections.abc import Callable
from copy import deepcopy
from dataclasses import replace
from enum import StrEnum
from functools import lru_cache
from hashlib import sha256
import json
import logging
import re
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from src.core.generation_failures import EvidenceAttestationError, EvidenceCoverageError
from src.core.profile_tables import (
    CLAIM_FIELDS,
    AttributionRow,
    ClaimRow,
    ClaimSupportRow,
    ProfileTables,
    SourceRow,
    flatten,
    item_text,
    render,
    resolve_selector,
    with_attribution,
    with_claims,
    write_back,
)
from src.core.evidence_limits import MAX_PERSISTED_SUPPORT_EXCERPT, MAX_SNAPSHOT_TEXT
from src.core.source_urls import canonical_source_url, markdown_link_urls
from src.domain.reports import (
    ClaimAttributionStatus,
    EvidenceAdmissibilityStatus,
    GenerationErrorCode,
)
from src.domain.versioning import (
    CLAIM_ATTRIBUTION_SCHEMA_VERSION_INT,
    EVIDENCE_ADMISSIBILITY_SCHEMA_VERSION_INT,
)

logger = logging.getLogger(__name__)


class SourceLedgerError(ValueError):
    """Raised when a report cannot attest one coherent reader-visible source ledger."""

    generation_error_code = GenerationErrorCode.EVIDENCE_UNATTESTED
    retryable = False


CLAIM_ATTRIBUTION_SCHEMA_VERSION = str(CLAIM_ATTRIBUTION_SCHEMA_VERSION_INT)
CLAIM_ATTRIBUTION_GENERATION_SHAPE = "embedded_evidence_items"
SUPPORTED_CLAIM_ATTRIBUTION_VERSIONS = frozenset({"2", "3", "4", CLAIM_ATTRIBUTION_SCHEMA_VERSION})
HIGH_RISK_CLAIM_CLASSES = frozenset(
    {
        "threat_activity",
        "forensic_artifact",
        "detection_indicator",
        "mitigation_action",
    }
)
CLAIM_CLASS_SECTIONS = {
    "threat_activity": "threatIntelligence",
    "forensic_artifact": "forensicArtifacts",
    "detection_indicator": "detectionAndMitigation",
    "mitigation_action": "mitigationAndResponse",
}
# Derived from the single claim-field table so every consumer shares one order.
CLAIM_CLASS_SELECTORS: dict[str, dict[str, tuple[str, ...]]] = {}
for _claim_class, _claim_field, _field_path in CLAIM_FIELDS:
    CLAIM_CLASS_SELECTORS.setdefault(_claim_class, {})[_claim_field] = _field_path


_SUPPORT_TOKEN = re.compile(r"[a-z0-9][a-z0-9._/-]{2,}")
_MAX_PASSAGE_CHOICES = 24
_MAX_PASSAGE_JSON_CHARS = 4096
_MAX_FIELD_CANDIDATES = 4
_SUPPORT_STOPWORDS = frozenset(
    {
        "and",
        "are",
        "for",
        "from",
        "into",
        "that",
        "the",
        "this",
        "through",
        "using",
        "with",
    }
)


class ClaimAttributionEra(StrEnum):
    """Explicit schema eras for persisted claim-attribution ledgers."""

    LEGACY_MISSING = "legacy_missing"
    MALFORMED = "malformed"
    V2_PROSE = "v2_prose"
    V3_SELECTOR = "v3_selector"
    V4_EMBEDDED_ROLE = "v4_embedded_role"
    V5_SNAPSHOT_ATTESTED = "v5_snapshot_attested"
    UNSUPPORTED = "unsupported"


_VERSION_TO_ERA: dict[str, ClaimAttributionEra] = {
    "2": ClaimAttributionEra.V2_PROSE,
    "3": ClaimAttributionEra.V3_SELECTOR,
    "4": ClaimAttributionEra.V4_EMBEDDED_ROLE,
    CLAIM_ATTRIBUTION_SCHEMA_VERSION: ClaimAttributionEra.V5_SNAPSHOT_ATTESTED,
}


def classify_claim_attribution_era(
    tables: ProfileTables,
) -> tuple[ClaimAttributionEra, str | None]:
    """Classify the attribution ledger schema era before running record checks."""

    if not tables.attribution_key_present:
        return ClaimAttributionEra.LEGACY_MISSING, None
    if not tables.has_attribution_mapping:
        return ClaimAttributionEra.MALFORMED, None
    version = str(tables.schema_version or "").strip() or None
    if version is None:
        return ClaimAttributionEra.UNSUPPORTED, None
    return _VERSION_TO_ERA.get(version, ClaimAttributionEra.UNSUPPORTED), version


def _claim_anchor_tokens(claim: str) -> frozenset[str]:
    """Extract normalized non-stopword lexical anchor tokens from one claim."""

    return frozenset(
        token
        for token in _SUPPORT_TOKEN.findall(claim.casefold())
        if len(token.rstrip(".")) >= 3 and token.rstrip(".") not in _SUPPORT_STOPWORDS
    )


def _support_has_claim_anchor(
    claim: str,
    excerpt: str,
    *,
    claim_tokens: frozenset[str] | None = None,
) -> bool:
    tokens = _claim_anchor_tokens(claim) if claim_tokens is None else claim_tokens
    if not tokens:
        return False
    # A complete passage can add punctuation to a standalone indicator. A
    # period-insensitive word match alone cannot anchor a longer assertion.
    folded = claim.casefold()
    return any(
        token in tokens or token == folded + "."
        for token in _SUPPORT_TOKEN.findall(excerpt.casefold())
    )


_DETAIL_TOKEN = re.compile(r"\w+(?:[./:-]\w+|,(?=\d)\d+)*%?")
_SCOPE = frozenset(
    "all every entire only always first last confirmed verified attributed definitively "
    "successful successfully active actively public publicly sensitive privileged "
    "internal external private widespread limited global worldwide permanent complete "
    "full critical severe targeted exclusive unauthorized third-party".split()
)
_QUALIFIERS = _SCOPE | frozenset(
    "customer production "
    "million billion thousand january february march april may june july august september "
    "october november december".split()
)
_UNCERTAINTY = frozenset(
    "possible possibly potential potentially suspected allegedly alleged likely unconfirmed "
    "unverified might may could".split()
)
_LEAD_WORDS = frozenset(
    "a an at by during in on since to use detect monitor review check investigate preserve "
    "look alert block isolate identify strip revoke observed reported".split()
)
_NEGATION = frozenset("no not never neither without cannot denied".split())


_MONTH = (
    r"(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|"
    r"aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\.?"
)
_DAY = r"\d{1,2}(?:st|nd|rd|th)?"
_DATE = re.compile(
    rf"\b(?:{_MONTH} (?:{_DAY}(?: \d{{4}})?|\d{{4}})|{_DAY} {_MONTH}(?: \d{{4}})?)\b"
)
_AMOUNT = (
    r"(?:(?:[$€£¥₹]|usd|eur|gbp) *)?\d+(?:,\d{3})*(?:\.\d+)?"
    r"(?: *%| (?:hundred|thousand|million|billion|trillion|percent)\b)?"
)
_QUANTITY = re.compile(
    r"(?<![\w,./])"
    r"(?:(?:about|around|roughly|approximately|nearly|almost|over|under|above|below|"
    r"at (?:least|most)|up to|(?:more|less|fewer|greater) than) |[~≈<>≤≥]=? *)?"
    rf"(?:between {_AMOUNT} and )?{_AMOUNT}(?: *(?:[-–—]|to) *{_AMOUNT})?"
    r"(?: (?!(?:in|on|at|and|or|of|to|for|from|by|with|is|was|were|are)\b)[a-z]+\b)?"
    r"(?: or (?:less|more|fewer)|\+)?"
)


def _quantities(text: str) -> set[str]:
    """Match the whole expression on both sides, including its bounds, units and scale."""
    # Named dates have their own check, which permits omitting the year.
    return set(_QUANTITY.findall(_DATE.sub(";", text)))


_NAME = re.compile(r"\b[A-Z][\w-]+(?: [A-Z][\w-]+)+\b")
_CLAUSE = re.compile(r"[;!?]|[.,](?!\d)|\b(?:but|whereas|however|although|yet)\b")


def _detail_text(text: str) -> str:
    """Normalize contractions and date punctuation without merging counts or sentences."""
    text = re.sub(r"n['’]t\b", " not", text, flags=re.IGNORECASE)
    text = " ".join(text.split())
    # Canonicalize space-separated thousands without treating a date's year as a count.
    text = re.sub(r"(?<=\d) (?=\d{3}\b)", ",", text)
    return re.sub(r"(?<=\d), (?=\d{4}\b)", " ", text)


def _scope_tokens(text: str) -> set[str]:
    # A dated passage can mention May without expressing uncertainty.
    return set(_DETAIL_TOKEN.findall(re.sub(r"\bmay(?= \d)", "", text)))


# Limit identifier matching to one label on a named component. Logs often
# omit articles. A bare "the service" does not identify its participant.
_COMPONENT = r"\b(?!(?:the|an?) )[\w-]+ (?:service|server|process)\b"
_COMPONENT_NAME = re.compile(rf"(?:^|\b(?:the|an?|of|by|from|on|to) )({_COMPONENT})")
_COMPONENT_INTERACTION = re.compile(
    rf"({_COMPONENT}) (?:(?P<passive>was|is) )?(?:also |[a-z]+ly )?([a-z]+ed) "
    rf"(?(passive)by )(?:the |an? )?({_COMPONENT})"
)


def _component_interactions(text: str) -> set[tuple[str, str, str]]:
    """Normalize simple active and passive statements to (actor, action, recipient)."""
    return {
        (right, verb, left) if passive else (left, verb, right)
        for left, passive, verb, right in _COMPONENT_INTERACTION.findall(text)
    }


def _component_names(text: str) -> set[str]:
    return {
        name
        for name in _COMPONENT_NAME.findall(text)
        if name.partition(" ")[0] not in _LEAD_WORDS | _SUPPORT_STOPWORDS
    }


def _component_roles_supported(claim: str, passages: list[str]) -> bool:
    actions = _component_interactions(claim)
    names = _component_names(claim)
    for actor, _, recipient in actions:
        names.update((actor, recipient))
    if not names:
        return True

    # A short description can omit a modifier ("remote file server" becomes
    # "remote server"). Use the same comparison for identity and direction.
    # Keep the original passages intact for the other evidence checks.
    for name in sorted(names):
        label, kind = name.split()
        expanded = re.compile(rf"\b{re.escape(label)} [\w-]+ {kind}\b")
        passages = [expanded.sub(name, text) for text in passages]

    # Require an actual competing label of the same kind before treating a
    # missing phrase as a substitution.
    labels = {name for text in passages for name in _component_names(text)}
    kinds = {name.split()[-1] for name in labels}
    for name in names - labels:
        if name.split()[-1] in kinds and not any(
            re.search(rf"\b{re.escape(name)}\b", text) for text in passages
        ):
            return False

    if not actions:
        return True
    # Keep both participants together, but only infer reversal from explicit
    # roles. A modifier or an unfamiliar construction can obscure the verb.
    observed = [_component_interactions(text) for text in passages]
    for actor, verb, recipient in actions:
        forward = actor, verb, recipient
        reverse = recipient, verb, actor
        if not any(
            actor in sentence and recipient in sentence
            for passage in passages
            for sentence in _SENTENCE_BREAK.split(passage)
        ):
            return False
        if any(reverse in source and forward not in source for source in observed):
            return False
    return True


def _detail_phrases(claim: str) -> Iterable[str]:
    """Require adjacent names, dates, quantities and qualified clauses to stay intact."""
    for name in _NAME.findall(claim):
        first, _, rest = name.partition(" ")
        if first.casefold() in _LEAD_WORDS | _SUPPORT_STOPWORDS:
            name = rest
        if " " in name:
            yield name.casefold()
    folded = claim.casefold()
    yield from _DATE.findall(folded)
    for clause in _CLAUSE.split(folded):
        if _scope_tokens(clause) & (_SCOPE | _NEGATION | _UNCERTAINTY):
            yield clause.strip()


def _monitoring_instruction(claim: str) -> str | None:
    """Match a count of events, never a duration or a list of locations."""
    match = re.fullmatch(
        r"Watch for ([1-9][0-9]*(?: [a-z]+){0,2} (?:alerts|errors|failures|retries|timeouts)) "
        r"in (the(?: [a-z]+){1,3})\.?",
        claim,
    )
    if not match or _NON_OBSERVATIONAL.search(claim):
        return None
    event, location = match.groups()
    if set((event + " " + location).split()) & {"and", "or", "for", "in", "from", "to", "with"}:
        return None
    return f"Monitor {location} for {event}"


def _alternate_sentence(claim: str) -> str | None:
    """Reconstruct a complete source sentence from a single, bounded rewrite."""
    keep = re.fullmatch(
        r"Keep ((?:automatic|scheduled|daily|weekly) (?:updates|backups|scans)) "
        r"enabled on ((?:shared|managed|remote) (?:computers|laptops|devices|servers))\.?",
        claim,
    )
    if keep:
        feature, devices = keep.groups()
        return f"Do not disable {feature} on {devices}"

    restore = re.fullmatch(
        r"Use (the (?:latest|last|most recent) (?:backup|snapshot)) to restore "
        r"(only the (?:affected|damaged|deleted|missing) (?:folders|files|directories|records))\.?",
        claim,
    )
    if restore:
        backup, target = restore.groups()
        return f"Restore {target} from {backup}"

    delayed = re.fullmatch(
        r"([A-Z][a-z]+(?: [a-z]+){0,2}) (may|might|could) be delayed by "
        r"((?:a|an|the) [a-z]+(?: [a-z]+){0,2})\.?",
        claim,
    )
    if delayed:
        target, modal, cause = delayed.groups()
        participants = f"{target} {cause}".casefold()
        if not _NON_OBSERVATIONAL.search(participants) and not _scope_tokens(participants) & (
            _UNCERTAINTY | _NEGATION | {"and", "or", "but", "only", "by", "from", "to", "with"}
        ):
            return f"{cause.capitalize()} {modal} delay {target.lower()}"
    return None


def _changes_directive(claim: str, text: str) -> bool:
    """Also guard abbreviated directives that no longer match a complete rewrite."""
    if claim.startswith("keep "):
        states = {"enabled", "disabled"}
        return bool((_scope_tokens(text) - _scope_tokens(claim)) & states)
    if claim.startswith(("use ", "restore ")) and "restore " in claim:
        return "restore only " in text and "restore only " not in claim
    return False


def material_details_supported(claim: str, excerpts: Iterable[str]) -> bool:
    """Screen obvious additions and lost caveats. Token presence cannot prove entailment."""

    original = _alternate_sentence(claim)
    if not original:
        return _check_material_details(claim, excerpts)

    # A source may include both phrasings. Compare in its voice only when the
    # entire sentence matches. A partial match could drop a condition or actor.
    excerpts = tuple(excerpts)
    for text in excerpts:
        if text.removesuffix(".") == original:
            wording = original
        elif text.removesuffix(".") == claim.removesuffix("."):
            wording = claim
        else:
            return False
        if not _check_material_details(wording, [text]):
            return False
    return bool(excerpts)


def _check_material_details(claim: str, excerpts: Iterable[str]) -> bool:
    alternative = _monitoring_instruction(claim)
    if alternative:
        excerpts = tuple(excerpts)
        # A verbatim directive can keep its surrounding context. Only grant
        # the alternate lead when the entire Monitor instruction matches.
        directive = re.escape(claim.removesuffix(".").casefold())
        if any(
            re.search(rf"\b{directive}(?=$|[^\w\s/-](?!\w))", _detail_text(text).casefold())
            for text in excerpts
        ):
            alternative = None
        elif any(text.removesuffix(".") != alternative for text in excerpts):
            return False

    claim = _detail_text(claim)
    passages = []
    for text in excerpts:
        if _drops_heading_context(claim, text):
            return False
        passage = _detail_text(text).casefold()
        if _changes_directive(claim.casefold(), passage):
            return False
        passages.append(passage)
    if not _component_roles_supported(claim.casefold(), passages):
        return False
    quantities = _quantities(claim.casefold())
    if quantities and not quantities.issubset(
        quantity for passage in passages for quantity in _quantities(passage)
    ):
        return False
    for detail in _detail_phrases(claim):
        phrase = re.compile(r"(?<![\w,./])" + re.escape(detail) + r"(?![\w%]|[.,/]\d)")
        if not any(phrase.search(passage) for passage in passages):
            return False

    supported = {word for excerpt in passages for word in _DETAIL_TOKEN.findall(excerpt)}
    if alternative and passages:
        supported.add("watch")
    for position, word in enumerate(_DETAIL_TOKEN.findall(claim)):
        key = word.casefold()
        if key in supported or (position == 0 and word.istitle() and key in _LEAD_WORDS):
            continue
        if (
            any(ch.isdigit() for ch in word)
            or key in _QUALIFIERS
            or (any(ch.isupper() for ch in word) and key not in _SUPPORT_STOPWORDS)
        ):
            return False
    # A second source cannot silently cancel a caveat in the first.
    asserted = _scope_tokens(claim.casefold())
    observed = {word for excerpt in passages for word in _scope_tokens(excerpt)}
    for caveats in (_UNCERTAINTY, _NEGATION):
        if bool(asserted & caveats) != bool(observed & caveats):
            return False
    return True


# A list marker can follow a colon in the same sentence as its heading.
# Split before that marker so later items retain the governing context.
_LIST_MARKER = re.compile(r"(?:\d+\.(?!\d)|\(?\d+\)|[-*•–—])")
_NUMBERED_ITEM_END = re.compile(r"(?<!\d)(?<!\d\.)\d+\.$")
_SENTENCE_BREAK = re.compile(
    rf"\n\n?|\u2028|(?<=[.!?])[^\S\n\u2028]+|(?<=:)(?<!\d:)[^\S\n\u2028]*(?={_LIST_MARKER.pattern})"
)
_LIST_HEADING = re.compile(r"\b(?:the following|these)\b", re.IGNORECASE)
_SOFTWARE_LIST = re.compile(
    r"\b(?:builds|versions|releases|packages|products|applications)\b", re.IGNORECASE
)
_HEADING_SEPARATOR = re.compile(r":(?!/|\d)")


# Preserve the reader's distinction between an observation and examples,
# conditions or instructions, including a heading above nested subsections.
_NON_OBSERVATIONAL = re.compile(
    r"\b(?:examples?|hypothes[ie]s|hypothetical(?:ly)?|scenarios?|suppos(?:e|ing)|imagine|"
    r"assum(?:e|ing)|samples?|illustrative|mock|simulat(?:ed|ion)|expected|"
    r"if|when|unless|whenever|before|after|once|while|until|except|whether|"
    r"conditional|conditions?|would|can|will|must|shall|probabl[ey]|unlikely|reportedly|"
    r"disput(?:ed|es?)|contested|contradict(?:ed|ory)|refuted)\b|\?",
    re.IGNORECASE,
)
# A training section can contain realistic observations. Keep its scope
# without treating a mention of training in ordinary prose as a section.
_ILLUSTRATIVE_HEADING = re.compile(
    r"\b(?:drills?(?![- ]down\b)|training|fictional|exercises?|rehearsals?|simulations?|"
    r"demonstrations?)\b",
    re.IGNORECASE,
)
_ADVISORY = re.compile(
    r"\b(?:should|recommend(?:s|ed|ations?)?|suggest(?:s|ed|ions?)?|advis(?:e|es|ed)|"
    r"best practices?|guidance|instructions?|advice)\b",
    re.IGNORECASE,
)
_INSTRUCTION = re.compile(
    r"^(?:please )?(?:monitor|watch|check|search|query|review|inspect|collect|look for|"
    r"alert on|enable|consider|verify|correlate|capture|track|filter|create|configure|set up|"
    r"run|isolate|block|revoke|preserve|investigate|identify|disable|restore|rebuild)\b"
    r"(?! (?:of|is|was|complete|shows?|returned|recorded|showed|confirmed|revealed|found|results?|output)\b)",
    re.IGNORECASE,
)


def has_heading_qualifier(title: str) -> bool:
    """Identify headings that govern the meaning of their entire section."""
    title = _detail_text(title)
    return bool(
        _scope_tokens(title.casefold()) & (_NEGATION | _UNCERTAINTY | _SCOPE)
        or _NON_OBSERVATIONAL.search(title)
        or _ILLUSTRATIVE_HEADING.search(title)
        or _ADVISORY.search(title)
        or _INSTRUCTION.match(title)
    )


def _drops_heading_context(claim: str, passage: str) -> bool:
    # A nested heading can introduce a stronger caveat than its parent.
    prefix, separator, _ = passage.rpartition("\u2028")
    if not separator:
        return False
    title = _detail_text(prefix)
    if re.match(re.escape(title) + r"(?!\w)", claim, re.IGNORECASE):
        return False
    # Advice may support an instruction, but it cannot establish a past result.
    return bool(
        _NON_OBSERVATIONAL.search(title)
        or _ILLUSTRATIVE_HEADING.search(title)
        or (
            (
                _ADVISORY.search(title)
                or any(_INSTRUCTION.match(line.strip()) for line in prefix.splitlines())
            )
            and not _INSTRUCTION.match(claim)
        )
    )


def _qualified_list_heading(sentence: str) -> bool:
    """A qualifier must govern the list, not a statement following a label."""
    # Preserve nested headings such as "Section: Possible builds:" without
    # treating a time or URL in ordinary prose as the start of a list.
    if ":" in sentence:
        heading = " ".join(_HEADING_SEPARATOR.split(sentence)[:-1])
        if _scope_tokens(_detail_text(heading).casefold()) & (_NEGATION | _UNCERTAINTY | _SCOPE):
            return True
    # Unstructured prose normally binds just the next sentence. Explicit
    # software lists can continue across several flattened items.
    cue = _LIST_HEADING.search(sentence)
    if not cue:
        return False
    words = _scope_tokens(_detail_text(sentence).casefold())
    return bool(
        (cue.group().casefold() == "the following" and words & _NEGATION)
        or (_SOFTWARE_LIST.search(sentence) and words & (_NEGATION | _UNCERTAINTY | _SCOPE))
    )


def introduces_qualified_section(block: str) -> bool:
    """Retain a preceding list introduction when a subsection starts."""
    last = re.split(r"(?<=[.!?])\s+", _detail_text(block))[-1]
    return (last.endswith(":") and has_heading_qualifier(last)) or _qualified_list_heading(last)


def _list_heading_start(snapshot: str, boundaries: tuple[int, ...], left: int) -> int:
    """Walk back over consecutive numbered or bulleted items to their heading."""
    marked = _LIST_MARKER.match(snapshot, boundaries[left])
    heading = left
    for cursor in range(left - 1, -1, -1):
        previous = snapshot[boundaries[cursor] : boundaries[cursor + 1]]
        if previous.endswith("\n\n"):
            break
        previous = previous.strip()
        if _LIST_HEADING.search(previous) or (marked and previous.endswith(":")):
            heading = cursor
        if not marked or not _LIST_MARKER.match(previous):
            break
    return heading


def _bounded_support_excerpt(
    claim: str, excerpt: str, *, claim_tokens: frozenset[str] | None = None
) -> str:
    """Reduce oversized selections only at sentence boundaries, never mid-claim."""
    if len(excerpt) <= MAX_PERSISTED_SUPPORT_EXCERPT:
        return excerpt
    tokens = _claim_anchor_tokens(claim) if claim_tokens is None else claim_tokens
    sentences = {
        sentence
        for sentence in _SENTENCE_BREAK.split(excerpt)
        if _support_has_claim_anchor(claim, sentence, claim_tokens=tokens)
    }
    if len(sentences) != 1:
        return ""
    return sentences.pop()


# Every passage offered or checked needs the boundaries of its page, up to a thousand
# times per report. The limit covers the pages of a few reports at once, 12,000 characters each.
@lru_cache(maxsize=64)
def _passage_boundaries(snapshot: str) -> tuple[int, ...]:
    # In flattened lists, a numbered marker may follow arbitrary delimiters
    # or only whitespace. Its period belongs to the item, never a sentence end.
    boundaries = [0]
    section = 0
    previous = 0
    flattened_list = False
    for match in _SENTENCE_BREAK.finditer(snapshot):
        # Captured HTML starts the list on a new line and resumes prose
        # after a paragraph break. Nested items share the outer heading.
        if match.group() == "\n":
            flattened_list = True
            continue
        if match.group() == "\n\n":
            flattened_list = False
            previous = match.end()
            section = len(boundaries)
            boundaries.append(previous)
            continue
        if flattened_list:
            continue
        if match.group() == "\u2028":
            # A heading can contain punctuation. Keep every sentence of the
            # title when it qualifies the section.
            title = snapshot[boundaries[section] : match.start()]
            if has_heading_qualifier(title):
                del boundaries[section + 1 :]
                flattened_list = True
            else:
                previous = match.end()
                boundaries.append(previous)
            continue
        # A heading can itself be numbered. Later markers may change style
        # or disappear entirely, so only an explicit paragraph break releases
        # a qualified list. Oversized contexts are withheld by the resolver.
        sentence = snapshot[previous : match.start()]
        if _qualified_list_heading(sentence):
            flattened_list = True
            continue
        marker = _NUMBERED_ITEM_END.search(snapshot, previous, match.start())
        previous = match.end()
        if marker:
            start = boundaries[-1]
            if _LIST_MARKER.match(snapshot, start):
                continue
            # A preamble can separate the heading from the first marker.
            prefix = snapshot[start : marker.start()]
            if _LIST_HEADING.search(prefix):
                boundaries.append(marker.start())
                continue
        boundaries.append(match.end())
    boundaries.append(len(snapshot))
    return tuple(boundaries)


def source_passage(snapshot: str, excerpt: str) -> str | None:
    """Resolve a verbatim selection to one unambiguous, complete passage."""
    return _resolve_passage(snapshot, excerpt)[0]


def _resolve_passage(snapshot: str, excerpt: str) -> tuple[str | None, str]:
    """Keep the cause of rejection alongside the decision made by the resolver."""
    if len(snapshot) > MAX_SNAPSHOT_TEXT:
        return None, "capture_limit"
    if not excerpt or len(excerpt) > MAX_PERSISTED_SUPPORT_EXCERPT:
        return None, "context_too_long"
    boundaries = _passage_boundaries(snapshot)
    passage = None
    start = snapshot.find(excerpt)
    while start != -1:
        end = start + len(excerpt)
        if (start and snapshot[start - 1].isalnum() and excerpt[0].isalnum()) or (
            end < len(snapshot) and snapshot[end].isalnum() and excerpt[-1].isalnum()
        ):
            return None, "truncated_boundary"
        left = bisect_right(boundaries, start) - 1
        right = bisect_right(boundaries, end - 1)
        # A capped prefix cannot attest the final window, even if the excerpt
        # ends earlier within it. A following qualifier or digit may be missing.
        if len(snapshot) == MAX_SNAPSHOT_TEXT and right == len(boundaries) - 1:
            return None, "capture_limit"
        before = _DETAIL_TOKEN.findall(snapshot[boundaries[left] : start].casefold())
        after = _DETAIL_TOKEN.findall(snapshot[end : boundaries[right]].casefold())
        # Dropping a scope word on either side can reverse the selected meaning.
        if set(before[-1:] + after[:1]) & (_SCOPE | _NEGATION | _UNCERTAINTY):
            return None, "dropped_qualifier"
        # A list heading can carry the distinction between advice and observation.
        left = _list_heading_start(snapshot, boundaries, left)
        context = snapshot[boundaries[left] : boundaries[right]].strip()
        if len(context) > MAX_PERSISTED_SUPPORT_EXCERPT:
            return None, "context_too_long"
        if passage and context != passage:
            return None, "conflicting_contexts"
        passage = context
        start = snapshot.find(excerpt, start + 1)
    if passage != excerpt and passage and not material_details_supported(excerpt, [passage]):
        return None, "dropped_qualifier"
    return (passage, "") if passage else (None, "not_verbatim")


def _verified_selection(
    value: str, excerpt: str, claim_tokens: frozenset[str], snapshot_text: str
) -> tuple[str, str | None, str]:
    selected = _bounded_support_excerpt(value, excerpt, claim_tokens=claim_tokens)
    if not selected:
        return selected, None, "exceeds the excerpt limit (context_too_long)"
    if not _support_has_claim_anchor(value, selected, claim_tokens=claim_tokens):
        return selected, None, "has no lexical claim anchor"
    context, failure = _resolve_passage(snapshot_text, selected)
    return selected, context, f"lacks unambiguous source context ({failure})" if failure else ""


def _snapshot_matches_digest(text: object, digest: object) -> bool:
    return isinstance(text, str) and bool(text) and sha256(text.encode()).hexdigest() == digest


def verify_generation_snapshots(sources: Iterable[Mapping[str, Any]]) -> None:
    """Check the whole capture before generation, including legacy raw excerpt sources."""
    for source in sources:
        snapshot = source.get("contentSnapshot")
        if not isinstance(snapshot, Mapping) or snapshot.get("status") != "captured":
            continue
        if not _snapshot_matches_digest(snapshot.get("text"), snapshot.get("sha256")):
            raise EvidenceAttestationError("Captured snapshot does not match its digest")


# These are intentionally narrow suggestions. Require a directive with a
# fitting object, or a recognizable observation. Keep all other choices in
# the catalog without inferring a field from an isolated noun or verb.
_ACTION_LEAD = re.compile(
    r"^(?:please |(?:administrators|admins|analysts|responders|defenders|security teams|you) should )"
)
_ANOMALY = r"(?:unexpected|suspicious|anomalous|unusual|repeated|failed|abnormal)"
_SIGNAL = (
    r"(?:(?:account|service|process|login|sign[ -]?in|network|password reset|audit|access) ){0,2}"
    r"(?:activity|attempts?|events?|access|creation|traffic|requests?|connections?|"
    r"sign[ -]?ins?|logins?|failures?|sessions?|changes?|processes|logs?|alerts?)"
)
_SIMPLE_ACTIONS = {
    "detectionMethods": re.compile(
        rf"(?:monitor|detect|alert on|inspect|correlate|review|query|check) "
        rf"(?:the )?(?:(?:{_ANOMALY}|affected) )?{_SIGNAL}"
    ),
    "preventiveMeasures": re.compile(
        r"(?:enable|require|enforce|restrict|patch|harden) (?:the )?"
        r"(?:(?:stronger|multifactor|multi-factor|affected|access) )?"
        r"(?:controls?|authentication|mfa|access|logging|systems?|hosts?)"
    ),
    "responseActions": re.compile(
        r"(?:isolate|revoke|contain|disable|block|preserve|reset) (?:the )?"
        r"(?:(?:affected|compromised|suspicious|active|confirmed) )?"
        r"(?:hosts?|sessions?|accounts?|passwords?|credentials?|tokens?|systems?|devices?|evidence|logs?)"
    ),
    "recoveryGuidance": re.compile(
        r"(?:restore|rebuild|recover) (?:the )?(?:last )?(?:(?:verified|clean|affected|compromised) )?"
        r"(?:backups?|systems?|hosts?|devices?|data|services?)"
    ),
}
_ACTION_CUES = {
    **_SIMPLE_ACTIONS,
    # A location or filter can help rank a passage, but its free-form text
    # could include another clause and cannot establish a condition's scope.
    "detectionMethods": re.compile(
        _SIMPLE_ACTIONS["detectionMethods"].pattern + r"(?: (?:in|for|on) [\w -]+)?"
    ),
}
_REPORTING_LEAD = (
    r"(?:analysts|investigators|responders|we|(?:audit |event )?logs?) "
    r"(?:observed|recorded|detected|reported|identified|found|showed)"
)
_OBSERVATION_LEAD = re.compile(
    rf"^(?:{_REPORTING_LEAD}|" r"(?:a|an|the) (?:[\w-]+ ){1,4}(?:triggered|caused|produced)) "
)
_BEHAVIOR_LABEL = rf"{_ANOMALY} {_SIGNAL}"
_PASSIVE_REPORT = r"(?:was|were) (?:detected|observed|recorded|reported)"
_BEHAVIOR = re.compile(
    rf"{_BEHAVIOR_LABEL}(?: {_PASSIVE_REPORT}"
    r"(?: [\w -]+)?| (?:may |might |could )?indicate [\w -]+)?"
)
# Only these complete statements earn priority over other field suggestions.
# Free-form subjects and trailing clauses may describe an exercise or a condition.
_CAUSAL_LEAD = (
    r"(?:a|an|the) (?:investigator|analyst|responder|administrator|user|password reset|"
    r"account change|service restart) (?:triggered|caused|produced)"
)
_REPORT_SCOPE = (
    r"(?:on|across|from|in) "
    r"(?:[1-9]\d{0,8}|one|two|three|four|five|six|seven|eight|nine|ten) "
    r"(?:devices?|hosts?|machines?|accounts?|servers?|systems?|sessions?)|"
    r"(?:in zone|on host|on device|on server) \d{1,9}|in (?:audit|event|system) logs"
)
_TELEMETRY_QUALIFIER = (
    r"(?:possible |suspected |known |confirmed )?"
    r"(?:(?:clock|timestamp) (?:skew|drift)|(?:collection|reporting|ingestion) delays?|"
    r"packet loss|data gaps?)"
)
_REPORTED_BEHAVIOR = re.compile(
    rf"(?:(?:{_REPORTING_LEAD}|{_CAUSAL_LEAD}) {_BEHAVIOR_LABEL}|"
    rf"{_BEHAVIOR_LABEL} {_PASSIVE_REPORT}(?: (?:only )?(?:{_REPORT_SCOPE}))?"
    rf"(?: with {_TELEMETRY_QUALIFIER})?)"
)
_ARTIFACT_CUES = {
    "logArtifacts": re.compile(r"\b(?:logs?|telemetry|audit events?|event id)\b"),
    "networkArtifacts": re.compile(
        r"\b(?:callbacks?|dns requests?|network traffic|connections?)\b"
    ),
    "registryArtifacts": re.compile(r"\bregistry (?:keys?|values?|entries)\b"),
    "fileSystemArtifacts": re.compile(r"\b(?:file paths?|files?|directories)\b"),
    "memoryArtifacts": re.compile(r"\b(?:memory dumps?|memory images?|in memory)\b"),
    "riskFactors": re.compile(
        r"\b(?:breach|compromised?|unauthorized access|intrusion|exposure|remote access)\b"
    ),
}
_TECHNICAL_CUES = {
    "architecture": re.compile(
        r"^[\w.-]+ (?:forwards|writes|connects|communicates|transmits|sends|stores|receives|generates|emits) \w"
    ),
    "capabilities": re.compile(r"^[\w.-]+ (?:supports|provides|collects|exports|produces) \w"),
}


def passage_field_cues(passage: str) -> tuple[str, ...]:
    """Suggest fields for inspection only. Never validate a claim or infer a typed IOC."""
    text = _detail_text(passage).casefold().rstrip(".!")
    if _scope_tokens(text) & _NEGATION or _NON_OBSERVATIONAL.search(text):
        return ()
    directive = _ACTION_LEAD.sub("", text)
    for field, cue in _ACTION_CUES.items():
        if cue.fullmatch(directive):
            return (field,)
    if _INSTRUCTION.match(text) or _ADVISORY.search(text):
        return ()
    observation = _OBSERVATION_LEAD.sub("", text)
    if _BEHAVIOR.fullmatch(observation):
        return ("behavioralIndicators",)
    if observation != text or re.fullmatch(
        r"[\w -]+ (?:was|were) (?:detected|observed|recorded|reported)", text
    ):
        return tuple(field for field, cue in _ARTIFACT_CUES.items() if cue.search(text))
    return tuple(field for field, cue in _TECHNICAL_CUES.items() if cue.match(text))


def is_reported_behavior(passage: str) -> bool:
    """Distinguish an explicit observation from a label or possible implication."""
    if "behavioralIndicators" not in passage_field_cues(passage):
        return False
    text = _detail_text(passage).casefold().rstrip(".!")
    return _REPORTED_BEHAVIOR.fullmatch(text) is not None


def _ranked_passage_positions(passages: list[str]) -> dict[str, list[int]]:
    """Favor distinct prose over numbered boilerplate, then shorter passages."""
    templates = [re.sub(r"\d+", "#", text.casefold()) for text in passages]
    counts = Counter(templates)
    ranked: dict[str, list[int]] = {}
    seen: set[str] = set()

    for i in sorted(range(len(passages)), key=lambda i: (counts[templates[i]], len(passages[i]))):
        text = passages[i]
        if text in seen or len(text) > MAX_PERSISTED_SUPPORT_EXCERPT or len(text.split()) < 3:
            continue
        seen.add(text)
        for field in passage_field_cues(text):
            indices = ranked.setdefault(field, [])
            if len(indices) < _MAX_FIELD_CANDIDATES:
                indices.append(i)
    return ranked


def preferred_passage_positions(passages: list[str]) -> dict[str, int]:
    """Pick one short candidate per field from the supplied choices."""
    return {field: indices[0] for field, indices in _ranked_passage_positions(passages).items()}


def _catalog_proposal(
    passages: dict[str, str], key: str, passage: str, replaceable: set[str]
) -> dict[str, str] | None:
    """Try at most one substitution, leaving the sample intact on failure."""
    proposed = {**passages, key: passage}

    def fits() -> bool:
        return (
            len(proposed) <= _MAX_PASSAGE_CHOICES
            and len(json.dumps([{"passages": proposed}], indent=2)) <= _MAX_PASSAGE_JSON_CHARS
        )

    if fits():
        return proposed
    # The largest available slot gives the alternative the best chance to fit.
    victim = max(
        (pid for pid in reversed(passages) if pid in replaceable),
        key=lambda pid: len(json.dumps(passages[pid])),
        default=None,
    )
    if victim is None:
        return None
    del proposed[victim]
    return proposed if fits() else None


def _selectable_passages(source: SourceRow) -> dict[str, str]:
    """Keep complete, uniquely resolvable passages within a per-source prompt budget."""
    text = source.snapshot_text
    if (
        not source.captured_snapshot
        or not source.url
        or len(text) > MAX_SNAPSHOT_TEXT
        or not _snapshot_matches_digest(text, source.snapshot_sha256)
    ):
        return {}
    identity = json.dumps(
        [
            source.source_id,
            source.url,
            source.snapshot_final_url,
            source.snapshot_sha256,
            source.snapshot_captured_at,
        ]
    )
    boundaries = _passage_boundaries(text)
    # A capture at the prefix limit may have cut the final sentence mid-word.
    count = len(boundaries) - 1 - int(len(text) == MAX_SNAPSHOT_TEXT)
    if count <= 0:
        return {}
    # Keep both ends, then sample a range of fields before bisecting the
    # gaps. Only the normal resolver can admit any of these candidates.
    sentences = [text[boundaries[i] : boundaries[i + 1]].strip() for i in range(count)]
    ranked = _ranked_passage_positions(sentences)
    positions = [0, count - 1, *(indices[0] for indices in ranked.values())]
    for parts in (2, 4, 8, 16, 32, 64, 128):
        positions.extend(round(i * (count - 1) / parts) for i in range(1, parts, 2))
        if parts >= count - 1:
            break
    # Finish the original sample first. Only spend leftover attempts on
    # alternatives, alternating fields to avoid exhausting the source budget.
    sample = [(position, None) for position in dict.fromkeys(positions)]
    retries = [
        (indices[rank], field)
        for rank in range(1, _MAX_FIELD_CANDIDATES)
        for field, indices in ranked.items()
        if rank < len(indices)
    ]
    passages: dict[str, str] = {}
    replaceable: set[str] = set()
    represented: set[str] = set()
    reported = False
    attempts = 0
    for position, field in sample + retries:
        if attempts >= 129:
            break
        if field is None and len(passages) >= _MAX_PASSAGE_CHOICES:
            continue
        sentence = sentences[position]
        if field in represented:
            # A label is still useful, but need not hide an observation.
            if field != "behavioralIndicators" or reported or not is_reported_behavior(sentence):
                continue
        attempts += 1
        end = boundaries[position + 1]
        if (
            not _claim_anchor_tokens(sentence)
            or _LIST_MARKER.fullmatch(sentence)
            or sentence.endswith(":")
        ):
            continue
        left = _list_heading_start(text, boundaries, position)
        if field is not None and left != position:
            # The cue was for the sentence alone. Its full context remains
            # eligible for ordinary sampling, never as a detached observation.
            continue
        passage = text[boundaries[left] : end].strip()
        if len(passage) > MAX_PERSISTED_SUPPORT_EXCERPT or text.count(passage) != 1:
            continue
        key = sha256((identity + passage).encode()).hexdigest()[:16]
        proposed = _catalog_proposal(passages, key, passage, replaceable if field else set())
        if proposed and source_passage(text, passage) == passage:
            passages = proposed
            fields = passage_field_cues(passage)
            represented.update(fields)
            if "behavioralIndicators" in fields and is_reported_behavior(passage):
                reported = True
            # Protect endpoints, field cues (even short actions), and all
            # standalone tokens without guessing which tokens are indicators.
            if position not in (0, count - 1) and not fields and len(passage.split()) > 1:
                replaceable.add(key)
    return passages


def passage_catalog(sources: Iterable[Mapping[str, Any]]) -> dict[str, dict[str, str]]:
    """Rebuild request-local choices from the current admitted snapshots only."""
    choices: dict[str, dict[str, str]] = {}
    seen: set[str] = set()
    for record in sources:
        source = SourceRow.from_record(record)
        sid = source.source_id
        if sid in seen:
            choices.pop(sid, None)
            continue
        seen.add(sid)
        if sid and record.get("evidencePurpose") == "operational":
            choices[sid] = _selectable_passages(source)
    return choices


def _flat_label_sources(tables: ProfileTables) -> set[str]:
    """Recognize captures composed entirely of distinct, verbatim structured fields."""
    claims = {row.claim_id: row for row in tables.claims if row.evidence_role == "direct_evidence"}
    labels: dict[str, dict[str, str]] = {}
    for support in tables.claim_support:
        row = claims.get(support.owner_id)
        if row and row.value == support.excerpt and row.source_ids == (support.source_id,):
            labels.setdefault(support.source_id, {})[row.claim_field] = row.value
    flat = set()
    for source in tables.sources:
        fields = labels.get(source.source_id, {})
        text = source.snapshot_text
        if (
            len(fields) > 1
            and " ".join(fields.values()) == text
            and not _SENTENCE_BREAK.search(text)
            and not _LIST_HEADING.search(text)
            and not _scope_tokens(text.casefold()) & (_SCOPE | _NEGATION | _UNCERTAINTY)
        ):
            flat.add(source.source_id)
    return flat


def _normalized_http_url(value: object) -> str:
    url = canonical_source_url(value)
    if not url:
        raise SourceLedgerError("Source ledger contains a non-HTTP URL")
    return url


def canonical_source_urls(sources: Iterable[Mapping[str, Any]]) -> tuple[str, ...]:
    """Return normalized, ordered, unique URLs for one source collection."""

    urls: list[str] = []
    seen: set[str] = set()
    for source in sources:
        url = _normalized_http_url(source.get("url"))
        if url in seen:
            continue
        seen.add(url)
        urls.append(url)
    return tuple(urls)


def attach_source_ids(sources: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Assign stable request-local source IDs before synthesis and attestation."""

    identified: list[dict[str, Any]] = []
    seen: set[str] = set()
    for source in sources:
        item = dict(source)
        url = _normalized_http_url(item.get("url"))
        if url in seen:
            continue
        seen.add(url)
        item["url"] = url
        item["sourceId"] = f"S{len(identified) + 1}"
        identified.append(item)
    return identified


def _selected_claim_text(tables: ProfileTables, record: AttributionRow) -> str:
    row = resolve_selector(tables, record.claim_class, record.claim_field, record.claim_index)
    if row is None:
        raise SourceLedgerError("Current claim attribution selector is invalid")
    claim_text = item_text(row.raw)
    if not claim_text:
        raise SourceLedgerError("Current claim attribution selector is invalid")
    return claim_text


# -- table transforms ---------------------------------------------------------


def attribute_claim_text(tables: ProfileTables) -> ProfileTables:
    """Copy each selected structured value into its attribution record."""

    if not tables.has_attribution_mapping or tables.schema_version not in {"3", "4", "5"}:
        return tables
    if not tables.attribution_listed:
        raise SourceLedgerError("Current claim attribution selector is invalid")
    attributions = []
    for record in tables.attributions:
        if not record.valid:
            raise SourceLedgerError("Current claim attribution selector is invalid")
        raw = dict(record.raw)
        raw["claim"] = _selected_claim_text(tables, record)
        attributions.append(replace(record, raw=raw))
    return replace(tables, attributions=tuple(attributions))


_GENERATION_CAVEAT = re.compile(
    r"\b(?:only (?:if|when|on|during|in|for|after|before)|if|unless|whenever|except|"
    r"provided (?:that|there)|as long as|subject to|contingent on|in (?:this|an) example|"
    r"disput(?:ed|es?)|contested|contradict(?:ed|ory)|refuted|hypothetical(?:ly)?|"
    r"simulat(?:ed|ions?)|drills?(?![- ]down\b)|training exercise|fictional|mock|"
    r"tabletop|synthetic|emulated|test (?:environment|scenario|run)|"
    r"rule[ds]? out|ruling out|disprov(?:ed|en)|debunked|excluded|dismissed|"
    r"rejected|retracted|unfounded|unsupported|false (?:positive|alarm)s?|"
    r"failed to (?:find|detect|observe|confirm|verify))\b"
)
_APPROVAL_TERM = r"(?:approved|authorized|permitted)"
_APPROVAL_CONDITION = re.compile(
    rf"\bif\b[^.!?]*\b(?:{_APPROVAL_TERM}|approval|authorization|permission)\b"
)


def _approval_directive(text: str) -> tuple[str, str] | None:
    """Bind an approval condition to one complete imperative, in either order."""
    if _SENTENCE_BREAK.search(text):
        return None
    match = re.fullmatch(
        rf"(?:if ({_APPROVAL_TERM}),? ([a-z -]+)|([a-z -]+),? if ({_APPROVAL_TERM}))[.!]?",
        _detail_text(text).casefold(),
    )
    if match:
        before, following, preceding, after = match.groups()
        directive = following or preceding
        if any(pattern.fullmatch(directive) for pattern in _SIMPLE_ACTIONS.values()):
            return before or after, directive
    return None


def _qualified_statements(passages: Iterable[str], *, corroborating: bool) -> set[str]:
    """Keep conditions and disproof even when a correction cites just one source."""
    statements = set()
    for text in passages:
        if not corroborating:
            # Outside the simple grammar, an approval suffix alone cannot
            # establish who acts or what the condition governs.
            wording = _detail_text(text).casefold()
            if _APPROVAL_CONDITION.search(wording):
                statements.add(text.strip().casefold().removesuffix("."))
                continue
        for sentence in _SENTENCE_BREAK.split(text):
            wording = _alternate_sentence(sentence) or sentence
            wording = _detail_text(wording).casefold().removesuffix(".")
            caveat = _GENERATION_CAVEAT.search(wording)
            if corroborating:
                if not (
                    caveat
                    or _NON_OBSERVATIONAL.search(wording)
                    or _ILLUSTRATIVE_HEADING.search(wording)
                    or "only" in _scope_tokens(wording)
                ):
                    continue
            elif caveat:
                # Allow a different introduction to the same qualified statement.
                wording = wording[caveat.start() :]
            else:
                continue
            statements.add(re.sub(r"\b(was|were) (?:observed|detected)\b", r"\1 recorded", wording))
    return statements


def _sources_support_claim(claim: str, groups: dict[str, list[str]], *, complete: bool) -> bool:
    if complete and len(groups) == 1:
        [passages] = groups.values()
        directive = _approval_directive(claim)
        if directive:
            # Bind the condition first. Check the entire action as one phrase
            # so a moved condition cannot split a detail like "active sessions".
            if not passages or any(_approval_directive(text) != directive for text in passages):
                return False
            return material_details_supported(directive[1], passages)
    if not all(material_details_supported(claim, passages) for passages in groups.values()):
        return False
    if not complete:
        return True
    corroborating = len(groups) > 1
    required = _qualified_statements([claim], corroborating=corroborating)
    return all(
        _qualified_statements(passages, corroborating=corroborating) == required
        for passages in groups.values()
    )


def derive_embedded_attribution(
    tables: ProfileTables,
    *,
    require_complete_classes: bool = False,
    original_ordinals: Mapping[str, int] | None = None,
    rejected_claims: dict[str, str] | None = None,
) -> tuple[ProfileTables, EvidenceCoverageError | None]:
    """Derive schema-5 attribution and verify support against captured snapshots.

    Returns the gated tables and, when coverage is incomplete, the typed error
    the caller raises. Surviving claims keep their ``claim_id``; ``ordinal``
    becomes their position in the surviving list. Collect item failures by
    original claim ID even when remaining siblings satisfy class coverage.
    """

    snapshots_by_id = {
        source.source_id: source.captured_snapshot
        for source in tables.sources
        if source.source_id and source.captured_snapshot is not None
    }
    flat_sources = _flat_label_sources(tables)
    embedded_count = sum(1 for row in tables.claims if row.embedded)
    if embedded_count == 0 and tables.has_attribution_mapping:
        # Retained test and compatibility payloads can still supply the legacy
        # parallel ledger during the bounded migration window above.
        return tables, None

    kept: list[ClaimRow] = []
    records: list[tuple[str | None, dict[str, Any]]] = []
    support_rows: list[ClaimSupportRow] = []
    rejected: dict[str, str] = {}
    for claim_class, claim_field, _ in CLAIM_FIELDS:
        if claim_field not in tables.present_fields:
            continue
        surviving = 0
        for row in tables.field_rows(claim_field):
            claim_index = (original_ordinals or {}).get(row.claim_id, row.ordinal)
            if not row.embedded:
                value = item_text(row.raw)
                if value:
                    if embedded_count:
                        rejected[row.claim_id] = (
                            f"{claim_field}[{claim_index}] uses a legacy string without embedded evidence."
                        )
                    else:
                        kept.append(replace(row, raw=value))
                        surviving += 1
                continue
            value = row.value
            role = row.evidence_role
            source_ids = list(row.source_ids)
            raw_support = row.raw.get("supportingEvidence")
            supports = raw_support if isinstance(raw_support, list) else []
            verified_support: list[dict[str, str]] = []
            support_ids: list[str] = []
            selected: dict[str, list[str]] = {}
            contexts: dict[str, list[str]] = {}
            item_findings: list[str] = []
            claim_tokens = _claim_anchor_tokens(value) if supports and value else frozenset()
            for support in supports:
                if not isinstance(support, Mapping):
                    item_findings.append(
                        f"{claim_field}[{claim_index}] contains an invalid support record."
                    )
                    continue
                source_id = str(support.get("sourceId") or "").strip()
                excerpt = str(support.get("excerpt") or "").strip()
                snapshot = snapshots_by_id.get(source_id)
                if not source_id or not excerpt or snapshot is None:
                    item_findings.append(
                        f"{claim_field}[{claim_index}] support is not tied to a captured source."
                    )
                    continue
                snapshot_text, snapshot_sha256 = snapshot
                if excerpt not in snapshot_text:
                    item_findings.append(
                        f"{claim_field}[{claim_index}] support excerpt is not verbatim in {source_id}."
                    )
                    continue
                persisted_excerpt, context, reason = _verified_selection(
                    value, excerpt, claim_tokens, snapshot_text
                )
                if not context:
                    item_findings.append(
                        f"{claim_field}[{claim_index}] support excerpt in {source_id} {reason}."
                    )
                    continue
                # Complete generation requires independent support. The compatibility
                # projection can retain claims built from complementary sources.
                group = source_id if require_complete_classes else ""
                selected.setdefault(group, []).append(persisted_excerpt)
                contexts.setdefault(group, []).append(context)
                support_ids.append(source_id)
                verified_support.append(
                    {
                        "sourceId": source_id,
                        "excerpt": persisted_excerpt if source_id in flat_sources else context,
                        "snapshotSha256": snapshot_sha256,
                    }
                )
            if not value:
                item_findings.append(f"{claim_field}[{claim_index}] has no reader-visible value.")
            if role == "direct_evidence" and (not source_ids or source_ids != support_ids):
                item_findings.append(
                    f"{claim_field}[{claim_index}] lacks verified captured support for every source."
                )
            elif role == "direct_evidence" and any(
                not _sources_support_claim(value, groups, complete=require_complete_classes)
                for groups in (selected, contexts)
            ):
                item_findings.append(
                    f"{claim_field}[{claim_index}] changes a material detail or qualifier in the cited passages."
                )
            elif role == "general_practice" and (
                claim_class != "mitigation_action" or source_ids or supports
            ):
                item_findings.append(
                    f"{claim_field}[{claim_index}] uses general practice outside uncited mitigation guidance."
                )
            elif role not in {"direct_evidence", "general_practice"}:
                item_findings.append(f"{claim_field}[{claim_index}] has no valid evidence role.")

            if item_findings:
                # A broken quote also invalidates the support list. Report the
                # first actionable cause only once for the original claim.
                rejected[row.claim_id] = item_findings[0]
                continue
            kept.append(replace(row, raw=value))
            surviving += 1
            attribution_id = f"A{len(records) + 1}"
            support_rows.extend(
                ClaimSupportRow(
                    owner_id=attribution_id,
                    position=position,
                    source_id=support["sourceId"],
                    excerpt=support["excerpt"],
                    snapshot_sha256=support["snapshotSha256"],
                    verified=True,
                    anchor_ok=True,
                )
                for position, support in enumerate(verified_support)
            )
            records.append(
                (
                    row.claim_id,
                    {
                        "claimClass": claim_class,
                        "claim": value,
                        "claimField": claim_field,
                        "claimIndex": surviving - 1,
                        "evidenceRole": role,
                        "sourceIds": source_ids,
                        "supportingEvidence": verified_support,
                    },
                )
            )

    if rejected_claims is not None:
        rejected_claims.update(rejected)
    gated = with_claims(tables, kept)
    findings: list[str] = []
    if not records:
        findings.append("No high-risk item carried embedded evidence.")
    missing_classes: list[str] = []
    if rejected or require_complete_classes:
        observed_classes = {record["claimClass"] for _, record in records}
        missing_classes = sorted(HIGH_RISK_CLAIM_CLASSES - observed_classes)
        if missing_classes:
            findings.extend(rejected.values())
            findings.append(
                "Embedded evidence is missing required claim classes: " + ", ".join(missing_classes)
            )
        elif rejected:
            logger.warning(
                "Discarded %d unsupported embedded claim(s) while preserving complete schema-5 coverage",
                len(rejected),
            )

    if findings:
        assessment = {
            "schemaVersion": str(EVIDENCE_ADMISSIBILITY_SCHEMA_VERSION_INT),
            "status": EvidenceAdmissibilityStatus.UNASSESSED.value,
            "sourceObservations": [],
            "indicatorObservations": [],
            "blockingFindings": findings,
            "summary": {
                "safetyFindings": 0,
                "coverageFindings": len(findings),
                "failedItems": len(rejected),
            },
        }
        document = dict(gated.document)
        document["evidenceAdmissibility"] = assessment
        return gated.with_document(document), EvidenceCoverageError(
            "Generated report has incomplete embedded high-risk evidence",
            rejected_claims=rejected,
            missing_classes=tuple(missing_classes),
            findings=findings,
            assessment=assessment,
        )

    return (
        with_attribution(
            gated,
            {
                "schemaVersion": CLAIM_ATTRIBUTION_SCHEMA_VERSION,
                "generationShape": CLAIM_ATTRIBUTION_GENERATION_SHAPE,
            },
            records,
            support_rows,
        ),
        None,
    )


def _source_findings(tables: ProfileTables) -> dict[str, str]:
    """Keep up to two distinct verbatim passages per source, without cutting a quote."""
    if tables.schema_version != CLAIM_ATTRIBUTION_SCHEMA_VERSION:
        return {}
    sources = {source.source_id: source for source in tables.sources}
    hashes = {sid: source.snapshot_sha256 for sid, source in sources.items()}
    passages: dict[str, list[str]] = {}
    owners = set()
    for record in tables.attributions:
        if record.evidence_role != "direct_evidence":
            continue
        ids = record.source_ids
        if not ids or not _verify_snapshot_supports(record, ids, hashes):
            raise SourceLedgerError("Source finding does not match cited evidence")
        owners.add(record.attribution_id)
    for support in tables.claim_support:
        if support.owner_id not in owners:
            continue
        source = sources[support.source_id]
        context = source_passage(source.snapshot_text, support.excerpt)
        if not source.captured_snapshot or not context:
            raise SourceLedgerError("Source finding does not match captured evidence")
        passages.setdefault(source.source_id, []).append(context)
    findings = {}
    for source_id, quotes in passages.items():
        selected: list[str] = []
        for quote in sorted(quotes, key=len, reverse=True):
            if any(quote in previous for previous in selected):
                continue
            if len(" … ".join([*selected, quote])) <= MAX_PERSISTED_SUPPORT_EXCERPT:
                selected.append(quote)
            if len(selected) == 2:
                break
        findings[source_id] = " … ".join(selected)
    return findings


def cite_sources(tables: ProfileTables, *, access_date: str) -> ProfileTables:
    """Build every reader-visible source surface from cited attested evidence."""

    document = deepcopy(tables.document)
    web = document.get("webSearchSources")
    if not isinstance(web, dict) or not tables.has_attribution_mapping:
        raise SourceLedgerError("Current claim attribution source ledger is invalid")
    if not isinstance(web.get("primarySources"), list) or not tables.attribution_listed:
        raise SourceLedgerError("Current claim attribution source ledger is invalid")

    cited_set: set[str] = set()
    for record in tables.attributions:
        if not record.valid:
            continue
        for source_id in record.get("sourceIds") or []:
            normalized_id = str(source_id).strip()
            if normalized_id:
                cited_set.add(normalized_id)

    findings = _source_findings(tables)
    primary_sources: list[dict[str, Any]] = []
    for source in tables.sources:
        if source.source_id not in cited_set:
            continue
        url = _normalized_http_url(source.url)
        hostname = (urlsplit(url).hostname or "").lower()
        source_record: dict[str, Any] = {
            "sourceId": source.source_id,
            "url": url,
            "title": str(source.title or hostname or "Unknown source"),
            "domain": hostname,
            "accessDate": str(source.access_date or access_date),
            "relevanceScore": str(source.relevance_score or "Unknown"),
            "contentType": str(source.content_type or "Web source"),
            "keyFindings": findings.get(source.source_id)
            or str(source.key_findings or "No separate finding summary recorded"),
        }
        snapshot = source.record.get("contentSnapshot")
        snapshot = snapshot if isinstance(snapshot, Mapping) else {}
        optional_snapshot_fields = {
            "evidenceSnapshotStatus": snapshot.get("status"),
            "evidenceSnapshotSha256": snapshot.get("sha256"),
            "evidenceSnapshotCapturedAt": snapshot.get("capturedAt"),
            "evidenceSnapshotFinalUrl": snapshot.get("finalUrl"),
            "evidencePageAge": source.evidence_page_age,
        }
        source_record.update(
            {
                key: value
                for key, value in optional_snapshot_fields.items()
                if value is not None and str(value).strip()
            }
        )
        primary_sources.append(source_record)

    web["primarySources"] = primary_sources
    references = document.get("referencesAndIntelligenceSharing")
    if not isinstance(references, dict):
        raise SourceLedgerError("Current references source ledger is invalid")
    references["sources"] = [
        {
            "title": source["title"],
            "url": source["url"],
            "date": source["accessDate"],
            "relevanceScore": source["relevanceScore"],
        }
        for source in primary_sources
    ]
    operations = document.get("operationalGuidance")
    if isinstance(operations, dict):
        operations["communityResources"] = [
            {
                "resourceType": source["contentType"],
                "name": source["title"],
                "url": source["url"],
                "focus": source["keyFindings"],
            }
            for source in primary_sources
        ]
    return tables.with_document(document)


def _primary_source_ledger_index(
    tables: ProfileTables,
) -> tuple[set[str], dict[str, str]] | None:
    sources = tables.document.get("webSearchSources")
    primary_sources = sources.get("primarySources") if isinstance(sources, Mapping) else None
    if not isinstance(primary_sources, list) or not tables.attribution_listed:
        return None
    known_ids: set[str] = set()
    known_snapshot_hashes: dict[str, str] = {}
    for source in primary_sources:
        if not isinstance(source, Mapping):
            continue
        source_id = str(source.get("sourceId") or "").strip()
        if not source_id:
            continue
        known_ids.add(source_id)
        known_snapshot_hashes[source_id] = str(source.get("evidenceSnapshotSha256") or "").strip()
    return known_ids, known_snapshot_hashes


def _verify_embedded_role(record: AttributionRow, source_ids: tuple[str, ...]) -> bool:
    evidence_role = record.evidence_role
    if evidence_role == "direct_evidence":
        return bool(source_ids)
    if evidence_role == "general_practice":
        return record.get("claimClass") == "mitigation_action" and not source_ids
    return False


def _verify_snapshot_supports(
    record: AttributionRow,
    source_ids: tuple[str, ...],
    known_snapshot_hashes: Mapping[str, str],
) -> bool:
    supports = record.supports
    if supports is None:
        return False
    support_ids: list[str] = []
    for support in supports:
        if not isinstance(support, Mapping):
            return False
        support_source_id = str(support.get("sourceId") or "").strip()
        support_sha = str(support.get("snapshotSha256") or "").strip()
        if support_sha != known_snapshot_hashes.get(support_source_id):
            return False
        if support_source_id and str(support.get("excerpt") or "").strip() and support_sha:
            support_ids.append(support_source_id)
    if record.evidence_role == "direct_evidence" and support_ids != list(source_ids):
        return False
    if record.evidence_role == "general_practice" and supports:
        return False
    return True


def _verify_selector_match(tables: ProfileTables, record: AttributionRow, claim_text: str) -> bool:
    try:
        selected_claim = _selected_claim_text(tables, record)
    except SourceLedgerError:
        return False
    return claim_text == selected_claim


def _verify_exhaustive_selectors(
    tables: ProfileTables, observed_selectors: list[tuple[str, str, int]]
) -> bool:
    expected_selectors = [
        (row.claim_class, row.claim_field, row.ordinal)
        for row in tables.claims
        if item_text(row.raw)
    ]
    return sorted(observed_selectors) == sorted(expected_selectors)


def _verify_legacy_missing(
    _tables: ProfileTables, _version: str | None
) -> tuple[ClaimAttributionStatus, str | None]:
    return ClaimAttributionStatus.LEGACY, None


def _verify_malformed(
    _tables: ProfileTables, _version: str | None
) -> tuple[ClaimAttributionStatus, str | None]:
    return ClaimAttributionStatus.UNATTRIBUTED, None


def _verify_unsupported(
    _tables: ProfileTables, version: str | None
) -> tuple[ClaimAttributionStatus, str | None]:
    return ClaimAttributionStatus.UNATTRIBUTED, version


def _verify_v2_prose(
    tables: ProfileTables, version: str | None
) -> tuple[ClaimAttributionStatus, str | None]:
    ledger_index = _primary_source_ledger_index(tables)
    if ledger_index is None:
        return ClaimAttributionStatus.UNATTRIBUTED, version
    known_ids, _ = ledger_index
    rendered_tables = render(tables)
    section_text_cache: dict[str, str | None] = {}
    observed_classes: set[str] = set()
    for record in tables.attributions:
        if not record.valid:
            return ClaimAttributionStatus.UNATTRIBUTED, version
        claim_text = record.claim_text
        source_ids = record.source_ids
        if not claim_text or not source_ids:
            return ClaimAttributionStatus.UNATTRIBUTED, version
        if any(source_id not in known_ids for source_id in source_ids):
            return ClaimAttributionStatus.UNATTRIBUTED, version
        section_name = CLAIM_CLASS_SECTIONS.get(record.claim_class)
        if not section_name:
            return ClaimAttributionStatus.UNATTRIBUTED, version
        if section_name not in section_text_cache:
            section = rendered_tables.get(section_name)
            section_text_cache[section_name] = (
                json.dumps(section, sort_keys=True).casefold()
                if isinstance(section, Mapping)
                else None
            )
        section_text = section_text_cache[section_name]
        if section_text is None or claim_text.casefold() not in section_text:
            return ClaimAttributionStatus.UNATTRIBUTED, version
        observed_classes.add(record.claim_class)
    if not HIGH_RISK_CLAIM_CLASSES.issubset(observed_classes):
        return ClaimAttributionStatus.UNATTRIBUTED, version
    return ClaimAttributionStatus.ATTRIBUTED, version


def _verify_v3_selector(
    tables: ProfileTables, version: str | None
) -> tuple[ClaimAttributionStatus, str | None]:
    ledger_index = _primary_source_ledger_index(tables)
    if ledger_index is None:
        return ClaimAttributionStatus.UNATTRIBUTED, version
    known_ids, _ = ledger_index
    observed_classes: set[str] = set()
    for record in tables.attributions:
        if not record.valid:
            return ClaimAttributionStatus.UNATTRIBUTED, version
        claim_text = record.claim_text
        source_ids = record.source_ids
        if not claim_text or not source_ids:
            return ClaimAttributionStatus.UNATTRIBUTED, version
        if any(source_id not in known_ids for source_id in source_ids):
            return ClaimAttributionStatus.UNATTRIBUTED, version
        if not _verify_selector_match(tables, record, claim_text):
            return ClaimAttributionStatus.UNATTRIBUTED, version
        observed_classes.add(record.claim_class)
    if not HIGH_RISK_CLAIM_CLASSES.issubset(observed_classes):
        return ClaimAttributionStatus.UNATTRIBUTED, version
    return ClaimAttributionStatus.ATTRIBUTED, version


def _verify_v4_or_v5(
    tables: ProfileTables,
    version: str | None,
    *,
    require_snapshots: bool,
) -> tuple[ClaimAttributionStatus, str | None]:
    ledger_index = _primary_source_ledger_index(tables)
    if ledger_index is None:
        return ClaimAttributionStatus.UNATTRIBUTED, version
    known_ids, known_snapshot_hashes = ledger_index
    observed_classes: set[str] = set()
    observed_selectors: list[tuple[str, str, int]] = []
    for record in tables.attributions:
        if not record.valid:
            return ClaimAttributionStatus.UNATTRIBUTED, version
        claim_text = record.claim_text
        source_ids = record.source_ids
        if not claim_text or source_ids is None:
            return ClaimAttributionStatus.UNATTRIBUTED, version
        if not _verify_embedded_role(record, source_ids):
            return ClaimAttributionStatus.UNATTRIBUTED, version
        if any(source_id not in known_ids for source_id in source_ids):
            return ClaimAttributionStatus.UNATTRIBUTED, version
        if require_snapshots and not _verify_snapshot_supports(
            record, source_ids, known_snapshot_hashes
        ):
            return ClaimAttributionStatus.UNATTRIBUTED, version
        if not _verify_selector_match(tables, record, claim_text):
            return ClaimAttributionStatus.UNATTRIBUTED, version
        assert isinstance(record.claim_index, int)
        observed_selectors.append((record.claim_class, record.claim_field, int(record.claim_index)))
        observed_classes.add(record.claim_class)
    if not HIGH_RISK_CLAIM_CLASSES.issubset(observed_classes):
        return ClaimAttributionStatus.UNATTRIBUTED, version
    if not _verify_exhaustive_selectors(tables, observed_selectors):
        return ClaimAttributionStatus.UNATTRIBUTED, version
    return ClaimAttributionStatus.ATTRIBUTED, version


def _verify_v4_embedded_role(
    tables: ProfileTables, version: str | None
) -> tuple[ClaimAttributionStatus, str | None]:
    return _verify_v4_or_v5(tables, version, require_snapshots=False)


def _verify_v5_snapshot_attested(
    tables: ProfileTables, version: str | None
) -> tuple[ClaimAttributionStatus, str | None]:
    return _verify_v4_or_v5(tables, version, require_snapshots=True)


_EraValidator = Callable[[ProfileTables, str | None], tuple[ClaimAttributionStatus, str | None]]
_ERA_VALIDATORS: Mapping[ClaimAttributionEra, _EraValidator] = {
    ClaimAttributionEra.LEGACY_MISSING: _verify_legacy_missing,
    ClaimAttributionEra.MALFORMED: _verify_malformed,
    ClaimAttributionEra.UNSUPPORTED: _verify_unsupported,
    ClaimAttributionEra.V2_PROSE: _verify_v2_prose,
    ClaimAttributionEra.V3_SELECTOR: _verify_v3_selector,
    ClaimAttributionEra.V4_EMBEDDED_ROLE: _verify_v4_embedded_role,
    ClaimAttributionEra.V5_SNAPSHOT_ATTESTED: _verify_v5_snapshot_attested,
}


def attribution_status(
    tables: ProfileTables,
) -> tuple[ClaimAttributionStatus, str | None]:
    """Classify attribution over the flat relations via explicit era dispatch."""

    era, version = classify_claim_attribution_era(tables)
    return _ERA_VALIDATORS[era](tables, version)


def require_consistent_attribution(tables: ProfileTables) -> None:
    """Fail closed when a new profile lacks the versioned high-risk evidence map."""

    status, _ = attribution_status(tables)
    if status is not ClaimAttributionStatus.ATTRIBUTED:
        raise SourceLedgerError("Report claim attribution is inconsistent")


# -- dictionary adapters ------------------------------------------------------


def materialize_claim_attribution(profile: dict[str, Any]) -> None:
    """Copy model-selected structured values into the reader-visible claim map."""

    write_back(profile, render(attribute_claim_text(flatten(profile))))


def materialize_embedded_claim_evidence(
    profile: dict[str, Any],
    evidence_sources: Iterable[Mapping[str, Any]] = (),
    *,
    require_complete_classes: bool = False,
) -> None:
    """Derive schema-5 attribution and verify support against captured source text."""

    tables, error = derive_embedded_attribution(
        flatten(profile, evidence_sources),
        require_complete_classes=require_complete_classes,
    )
    write_back(profile, render(tables))
    if error is not None:
        raise error


def materialize_cited_sources(
    profile: dict[str, Any],
    evidence_sources: Iterable[Mapping[str, Any]],
    *,
    access_date: str,
) -> None:
    """Build every reader-visible source surface from cited attested evidence."""

    write_back(
        profile,
        render(cite_sources(flatten(profile, evidence_sources), access_date=access_date)),
    )


def claim_attribution_status(
    profile: Mapping[str, Any] | None,
) -> tuple[ClaimAttributionStatus, str | None]:
    """Classify attribution without inventing claim links for legacy records."""

    if not isinstance(profile, Mapping):
        return ClaimAttributionStatus.LEGACY, None
    return attribution_status(flatten(profile))


def assert_claim_attribution_consistent(profile: Mapping[str, Any]) -> None:
    """Fail closed when a new profile lacks the versioned high-risk evidence map."""

    require_consistent_attribution(flatten(profile))


def canonicalize_profile_sources(profile: Mapping[str, Any]) -> tuple[dict[str, Any], list[dict]]:
    """Make primary sources the only ledger used by references and reader surfaces."""

    normalized = deepcopy(dict(profile))
    web = normalized.get("webSearchSources")
    if not isinstance(web, dict):
        raise SourceLedgerError("Profile has no structured source ledger")
    raw_sources = web.get("primarySources")
    if not isinstance(raw_sources, list) or not raw_sources:
        raise SourceLedgerError("Profile source ledger is empty")

    sources: list[dict] = []
    seen: set[str] = set()
    for raw in raw_sources:
        if not isinstance(raw, Mapping):
            raise SourceLedgerError("Profile source ledger contains an invalid record")
        source = dict(raw)
        url = _normalized_http_url(source.get("url"))
        if url in seen:
            continue
        seen.add(url)
        source["url"] = url
        source["domain"] = urlsplit(url).netloc
        sources.append(source)

    if not sources:
        raise SourceLedgerError("Profile source ledger is empty")
    web["primarySources"] = sources

    references = normalized.setdefault("referencesAndIntelligenceSharing", {})
    if not isinstance(references, dict):
        raise SourceLedgerError("Profile references section is invalid")
    references["sources"] = [
        {
            "title": source.get("title") or source["domain"],
            "url": source["url"],
            "date": source.get("accessDate") or "Unknown",
            "relevanceScore": source.get("relevanceScore") or "Unknown",
        }
        for source in sources
    ]

    operations = normalized.setdefault("operationalGuidance", {})
    if isinstance(operations, dict):
        operations["communityResources"] = [
            {
                "resourceType": source.get("contentType") or "Source",
                "name": source.get("title") or source["domain"],
                "url": source["url"],
                "focus": source.get("keyFindings") or "Supporting evidence",
            }
            for source in sources
        ]

    # The legacy analysis summarized a broader transient search collection and
    # routinely disagreed with the persisted evidence rail. One ledger is clearer.
    normalized.pop("comprehensiveWebSearchSources", None)
    return normalized, sources


def assert_source_ledger_consistent(
    profile: Mapping[str, Any],
    persisted_sources: Iterable[Mapping[str, Any]],
) -> None:
    """Fail closed when any persisted reader source surface diverges."""

    web = profile.get("webSearchSources")
    references = profile.get("referencesAndIntelligenceSharing")
    if not isinstance(web, Mapping) or not isinstance(references, Mapping):
        raise SourceLedgerError("Profile source surfaces are incomplete")

    primary = web.get("primarySources")
    reference_sources = references.get("sources")
    if not isinstance(primary, list) or not isinstance(reference_sources, list):
        raise SourceLedgerError("Profile source surfaces are incomplete")

    expected = canonical_source_urls(primary)
    if not expected:
        raise SourceLedgerError("Profile source ledger is empty")
    if canonical_source_urls(reference_sources) != expected:
        raise SourceLedgerError("Profile references diverge from the source ledger")
    if canonical_source_urls(persisted_sources) != expected:
        raise SourceLedgerError("Persisted source evidence diverges from the source ledger")
    if "comprehensiveWebSearchSources" in profile:
        raise SourceLedgerError("Legacy competing source analysis must not be persisted")


def _markdown_subsection_urls(
    markdown: str, heading: str, ledger_urls: tuple[str, ...]
) -> tuple[str, ...]:
    lines = markdown.splitlines()
    try:
        start = lines.index(heading) + 1
    except ValueError as exc:
        raise SourceLedgerError(f"Markdown is missing {heading}") from exc

    urls: list[str] = []
    for line in lines[start:]:
        if line.startswith("## ") or line.startswith("### "):
            break
        try:
            targets = markdown_link_urls(line, ledger_urls)
        except ValueError as exc:
            raise SourceLedgerError(f"Markdown {heading} has an unreadable source link") from exc
        urls.extend(_normalized_http_url(target) for target in targets)
    return tuple(dict.fromkeys(urls))


def assert_markdown_source_ledger_consistent(
    markdown: str,
    persisted_sources: Iterable[Mapping[str, Any]],
) -> None:
    """Fail closed when rendered source subsections disagree with the evidence rail."""

    expected = canonical_source_urls(persisted_sources)
    if not expected:
        raise SourceLedgerError("Persisted source evidence is empty")
    subsection_headings = (
        "### Primary Sources",
        "### Sources",
        "### Community Resources",
    )
    for heading in subsection_headings:
        if _markdown_subsection_urls(markdown, heading, expected) != expected:
            raise SourceLedgerError(f"Markdown {heading} diverges from the source ledger")
