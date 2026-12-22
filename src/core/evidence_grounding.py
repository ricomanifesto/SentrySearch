"""Positive-evidence technical grounding, post-rewrite guards, and honest gap disclosure."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Iterator, Mapping, Sequence

# Paragraph, sentence, and contrast-clause splitters for target-scoped evidence extraction.
_PARAGRAPH_SPLIT_RE = re.compile(r"\n\s*\n+")
_CLAUSE_BOUNDARY_RE = re.compile(
    r"(?<=[.!?])\s+|\n+|;\s*|(?P<join>(?:,\s+(?P<while>while)|,?\s+(?:whereas|but|and))\s+)",
    re.IGNORECASE,
)
_PASSIVE_DEPENDENCY_RE = re.compile(
    r"\s+required\s+by\s+([\w.+#-]+(?:\s+[\w.+#-]+)?)", re.IGNORECASE
)
_NAV_BAR_RE = re.compile(r"(?:\||•|·|»)")
_CHROME_BOILERPLATE_RE = re.compile(
    r"(?:©|\bcopyright\b|\ball\s+rights\s+reserved\b|\bprivacy\s+policy\b|"
    r"\bterms\s+of\s+(?:service|use)\b|\bcookie\s+policy\b|\bskip\s+to\s+content\b|"
    r"\bpowered\s+by\s+wordpress\b|\bsubscribe\s+to\b|\bsign\s+up\b|\blog\s+in\b)",
    re.IGNORECASE,
)
_OTHER_SECTION_HEADING_RE = re.compile(
    r"^(?:related\s+(?:products?|tools?|articles?|posts?|solutions?)|"
    r"similar\s+(?:products?|tools?)|alternatives?\s+to\b|compare\s+(?:with|to)\b|"
    r"about\s+(?:us|the\s+company)\b|careers?\b|we\s+are\s+hiring\b|hiring\b|"
    r"more\s+from\b|also\s+read\b)",
    re.IGNORECASE,
)
_FIRST_PERSON_SUBJECT_RE = re.compile(
    r"^(?:we|our\s+[a-z0-9_-]+|the\s+(?:company|agency|team|blog|website|site|portal|storefront))\b",
    re.IGNORECASE,
)
_BEHAVIOR_VERB = (
    r"exports?|collects?|records?|logs?|stores?|sends?|receives?|forwards?|generates?|"
    r"writes?|reads?|transmits?|communicates?|connects?|exposes?|produces?|processes|reports?|emits?"
)
_OTHER_NAMED_SUBJECT_RE = re.compile(
    r"(?:(?:also|separately|meanwhile|likewise|alternatively|compare|unlike)\s*,?\s+)?"
    r"([A-Z][\w.+#-]{2,}(?:\s+(?:[A-Z][\w.+#-]*|v?\d[\w.+-]*)){0,3})\s+"
    r"(?:can|cannot|could|may|might|must|should|will|would|does|did|has|had|"
    r"(?P<state>is|was|are)|uses?|using|runs?|built|written|powers?|powered|developed|backed|hosted|"
    rf"deployed|supports?|requires?|depends?|provides?|offers?|serves?|{_BEHAVIOR_VERB})\b"
)
_TARGET_ANAPHOR_START_RE = re.compile(
    r"^(?:it|its|this\s+(?:tool|platform|application|software|product|system|service|"
    r"server|binary|malware|implant|agent|client|endpoint|advisory)|"
    r"the\s+(?:tool|platform|application|software|product|system|service|server|binary|"
    r"malware|implant|agent|client|endpoint|invoice|api)|"
    r"(?:technical\s+specifications?|system\s+requirements?|supported\s+os|"
    r"operating\s+systems?|dependencies|architecture|during|when|defenders?|analysts?)\b)",
    re.IGNORECASE,
)
_CONTRAST_NEGATION_SPLIT_RE = re.compile(
    # A bare "not" may negate the subject itself ("version 15 is not supported").
    # Split only at a contrast boundary. Otherwise check polarity on the entire clause.
    r"(?:(?P<ambiguous>[,–—]\s*not)|,?\s+(?:but\s+not|and\s+not|rather\s+than|instead\s+of|without|unlike|nor))\b",
    re.IGNORECASE,
)
_NEGATION_MARKER_RE = re.compile(
    r"\b(?:not|no|never|neither|nor|without|[a-z]+n['’]t|cannot|unsupported|"
    r"unrelated\s+to|unlike|excludes?|excluding|rather\s+than|instead\s+of)\b",
    re.IGNORECASE,
)
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+")

# Restrict label compatibility to short noun phrases. A previously unseen
# verb, a passive construction or a change of polarity must not skip grounding.
_TECHNICAL_LABEL_RE = re.compile(
    r"(?:[a-z][a-z+#-]* ){0,3}architecture\.?|(?:[a-z]+ )?capability|"
    r"(?:[a-z][a-z-]* ){0,4}(?:access|api|execution|handling|reuse|staging|validation)",
    re.IGNORECASE,
)
_LABEL_PREDICATE_RE = re.compile(
    rf"\b(?:is|are|was|were|be|can|could|may|must|has|have|via|supports?|{_BEHAVIOR_VERB})\b",
    re.IGNORECASE,
)
_GENERIC_PURPOSE_RE = re.compile(
    r"(?:(?:symmetric|asymmetric) )?(?:encryption|authentication|validation) is used for "
    r"(?:(?:data|payload|message) )?(?:protection|integrity|confidentiality)",
    re.IGNORECASE,
)

_PROTECTION_TOPIC_RE = re.compile(
    r"\b(?:[a-z]*encrypt[a-z]*|authenticat[a-z]*|validat[a-z]*|protect[a-z]*|"
    r"integrity|confidentiality|plain[ -]?text|clear[ -]?text|payloads?)\b",
    re.IGNORECASE,
)
# Only promote an explicit relative clause. A coordinated verb could apply
# to the product instead of its interface.
_INTERFACE_RE = re.compile(
    r"(?:It|[A-Z][\w-]*(?: [A-Z][\w-]*){0,2}) exposes (?:a|an|the) "
    r"(?P<component>[\w -]{1,80} (?:endpoint|API)) that (?P<action>parses .+)"
)
_PROCESSING_GAP = "This report did not verify parsing of "

_ADVICE_RE = re.compile(
    r"\bshould\b|^(?:monitor|review|check|inspect|verify|investigate)\b", re.IGNORECASE
)
_ENVIRONMENT_CAVEAT_RE = re.compile(
    r"\b(?:if|unless|when|while|only|except|may|might|could|possibly|optional|unconfirmed)\b",
    re.IGNORECASE,
)
# A parenthetical list of sample field names may be omitted as a unit. Do
# not strip arbitrary parentheses, which often contain limits or exceptions.
_FIELD_NAME = r"[A-Za-z][A-Za-z0-9_]{0,63}"
_FIELD_EXAMPLES_RE = re.compile(
    rf"(?<=\bfields) \((?:e\.g\.,|for example,) {_FIELD_NAME}"
    rf"(?:(?:, |,? and ){_FIELD_NAME}){{0,12}}\)"
)

_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9.+#_-]*", re.IGNORECASE)
_WINDOWS_EXECUTABLE_RE = re.compile(r"\b[a-z0-9_.-]+\.(?:exe|dll|sys|ps1|bat)\b", re.IGNORECASE)

# Explicit technology/stack assertion predicates in prose (catches arbitrary/unknown frameworks).
_STRONG_STACK_PREDICATE_RE = re.compile(
    r"\b(?:runs?\s+on|built\s+(?:on|with|in|using)|powered\s+by|written\s+in|"
    r"developed\s+(?:in|with|using)|implemented\s+(?:in|with|using)|"
    r"backed\s+by|hosted\s+on|deployed\s+on)\s+([^.,;!?()]{2,120})",
    re.IGNORECASE,
)
_GENERAL_STACK_PREDICATE_RE = re.compile(
    r"\b(?:uses?|using|requires?|depends?\s+on|leverag(?:es?|ing))\s+([^.,;!?()]{2,120})",
    re.IGNORECASE,
)
_SUBJECT_STACK_PREDICATE_RE = re.compile(
    r"^([A-Za-z0-9.+#_-]+(?:\s+[A-Za-z0-9.+#_-]+){0,2})\s+"
    r"(?:powers?\b|backs?\s+the\b|drives?\s+the\b|"
    r"(?:is\s+used\s+(?:for|as|in)|serves?\s+as)\s+(?:the\s+|a\s+|an\s+)?"
    r"(?:backend|frontend|server|database|datastore|runtime|framework|"
    r"application|platform|web|api|service|stack|hosting|deployment)\b)",
    re.IGNORECASE,
)

# Generic non-identifying words excluded when checking list-item technology tokens.
_GENERIC_LIST_TOKENS: frozenset[str] = frozenset(
    (
        "a all an and any api app application applicable architecture based business client "
        "cloud commercial common compatible component components container core corporate "
        "cross-platform data database db default dependency dependencies deployment deployments "
        "distributed edition endpoint endpoints engine enterprise environment environments "
        "existing for framework from general generic global host hosts hosted in interface "
        "latest legacy library libraries managed modern module modules multi-platform multiple "
        "native network none of on operating optional or organizational orm os package platform "
        "platforms process product protocol required runtime scalable server servers service "
        "services software stack standard support supported system systems technology the to "
        "tool typical underlying unknown unspecified various version versions virtual web with "
        "worldwide x64 x86 64-bit 32-bit"
    ).split()
)

# Concrete operating system / OS platform tokens required for operatingSystems entries.
_CONCRETE_OS_TOKENS: frozenset[str] = frozenset(
    (
        "windows win32 win64 winnt linux unix posix mac macos osx darwin android ios ipados "
        "watchos tvos chromeos ubuntu debian rhel redhat centos fedora suse opensuse sles "
        "alpine arch kali rocky almalinux freebsd openbsd netbsd bsd solaris aix hpux esxi "
        "qnx vxworks freertos zos ibmi raspbian oraclelinux amazonlinux wsl dos ms-dos"
    ).split()
)

# Generic suffixes ignored when identifying distinctive target name tokens.
_GENERIC_TARGET_SUFFIXES: frozenset[str] = _GENERIC_LIST_TOKENS | frozenset(
    "erp crm cms suite pro plus edition threat malware rat trojan backdoor".split()
)

# Ordinary prose/security vocabulary never treated as an unattested product/framework name.
_ORDINARY_PROSE_WORDS: frozenset[str] = _GENERIC_LIST_TOKENS | frozenset(
    (
        "access account accounting accounts action actions active activity admin "
        "administrative adversary advisory agent alert algorithm analysis analyst attack "
        "attacker attackers attested audit auth authenticated authentication authorization "
        "automated available backdoor backend beacon beaconing behavior behavioral binary "
        "browser built bypass callback callbacks campaign campaigns capabilities capability "
        "captured certificate channel cipher code command commands communication "
        "communications compromise compromised configuration connection connections control "
        "controls credential credentials custom cybersecurity defender defenders defensive "
        "deployment description detail details detect detection device devices direct domain "
        "domains dual-use encryption encrypted event events evidence example execution "
        "exploit exploitation exposed exposes external file files filesystem forensic "
        "forwarded forwarding frontend general guidance header headers host-based hosting "
        "http https identity impact incident indicator indicators information infrastructure "
        "injection internal intrusion invoice invoices it json key keys known lateral "
        "legitimate loader local log logging logs malicious malware management mechanism "
        "mechanisms memory method methods mitigation mitigations monitoring movement "
        "multi-stage network-based none normal obfuscation observed operation operational "
        "operations ordinary outbound overview packet packets parameter parameters parses "
        "password passwords patch path paths payload payloads persistence persistent "
        "placeholder policy port ports post-exploitation practice preventive primary "
        "privilege privileges proxy public purpose query queries ransomware rat record "
        "records recovery registry remote repeated report reporting reports request requests "
        "research response responses reuse reverse reverse-proxy review risk role rule rules "
        "safe script scripts search secret secrets sector sectors security session sessions "
        "shell signature signatures snapshot snapshots source sources specific stage staging "
        "state status storage strict stripping target targets tbd tcp technical technique "
        "techniques telemetry that their these this threat threats tls token tokens traffic "
        "transport trojan udp unauthorized unknown untrusted update updates url urls usage "
        "user users validation value values variant variants vendor verified verify "
        "vulnerability vulnerabilities workaround workflow workspace xml"
    ).split()
)

# Unambiguous technology/runtime/framework/DB/OS/cloud tokens checked case-insensitively
# by exact positive match only (never family-grouped).
_EXACT_TECH_TOKENS: frozenset[str] = frozenset(
    (
        "python java javascript typescript golang php perl kotlin scala elixir erlang "
        "haskell clojure nodejs deno bun jvm django flask fastapi tornado aiohttp springboot "
        "rails laravel symfony nestjs nextjs nuxtjs angular vue svelte quarkus micronaut "
        "struts hibernate actix aspnet blazor postgres postgresql mysql mariadb sqlite mssql "
        "mongodb redis memcached cassandra clickhouse elasticsearch opensearch dynamodb "
        "snowflake bigquery cockroachdb neo4j kafka rabbitmq nginx apache tomcat jetty iis "
        "caddy haproxy envoy gunicorn uvicorn kubernetes docker podman linux ubuntu debian "
        "centos rhel fedora alpine windows macos freebsd openbsd android ios aws azure gcp "
        "cloudflare heroku vercel railway"
    ).split()
)
# Homograph-sensitive tech names checked case-insensitively only inside stack predicates.
_PREDICATE_TECH_TOKENS: frozenset[str] = _EXACT_TECH_TOKENS | frozenset(
    "rust ruby swift react spring express oracle".split()
)

_CAPITALIZED_OR_TECH_TOKEN_RE = re.compile(
    r"(?<!\w)(?:\.NET|C#|C\+\+|[A-Za-z][A-Za-z0-9]*(?:\.[A-Za-z0-9]+)+|"
    r"[A-Z][a-z]+[A-Z][A-Za-z0-9]*|[A-Z][A-Za-z0-9+#_-]{1,})(?!\w)"
)
_CVE_OR_MITRE_RE = re.compile(r"^(?:cve-\d{4}-\d+|t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)
_PURE_NUMBER_RE = re.compile(r"^\d+(?:\.\d+)*$")


def _sentence_key(text: str) -> str:
    # Field identifiers can differ in case alone.
    return " ".join(text.split()).removesuffix(".")


@dataclass(frozen=True, slots=True)
class AffirmativeClause:
    tokens: frozenset[str]
    affirmative_text: str
    # Keep the complete wording only for checking a whole relationship,
    # where deleting the contrast could change the claim.
    sentence: str

    def supports_relation(self, claim: str) -> bool:
        if self.sentence == claim or (
            "fields (" in self.sentence and _FIELD_EXAMPLES_RE.sub("", self.sentence) == claim
        ):
            return True
        interface = _INTERFACE_RE.fullmatch(self.sentence)
        return bool(interface and claim == f"The {interface['component']} {interface['action']}")


@dataclass(frozen=True, slots=True)
class AffirmativeEvidenceIndex:
    """Target-scoped positive clause index built exclusively from raw captured operational snapshots."""

    has_snapshots: bool
    tokens: frozenset[str]
    clauses: tuple[AffirmativeClause, ...]
    has_windows_binary: bool
    mentions_protection: bool = False


@dataclass(frozen=True, slots=True)
class ContentGroundingReport:
    """Audit summary of unattested technical or product claims removed."""

    removed_technical_claims: tuple[str, ...]


def _distinctive_target_tokens(target_tokens: frozenset[str]) -> frozenset[str]:
    distinctive = frozenset(
        t
        for t in target_tokens
        if t not in _GENERIC_TARGET_SUFFIXES and not _PURE_NUMBER_RE.fullmatch(t.removeprefix("v"))
    )
    return distinctive or target_tokens


def _is_chrome_line(text: str) -> bool:
    stripped = text.strip()
    if not stripped:
        return True
    if len(_NAV_BAR_RE.findall(stripped)) >= 2:
        return True
    if _CHROME_BOILERPLATE_RE.search(stripped):
        return True
    return False


def _source_clauses(paragraph: str) -> Iterator[str]:
    """Split a conjunction only if it introduces a named subject and predicate."""
    start = 0
    for boundary in _CLAUSE_BOUNDARY_RE.finditer(paragraph):
        if boundary["join"]:
            subject = _OTHER_NAMED_SUBJECT_RE.match(paragraph, boundary.end())
            if not subject:
                continue
            # A state after "while" can be a condition ("while X is enabled").
            # Split a passive requirement only if it names a separate owner.
            if (
                boundary["while"]
                and subject["state"]
                and not _PASSIVE_DEPENDENCY_RE.match(paragraph, subject.end())
            ):
                continue
        yield paragraph[start : boundary.start()]
        start = boundary.end()
    yield paragraph[start:]


def _clause_mentions_other_subject(clause: str, distinctive_target: frozenset[str]) -> bool:
    stripped = clause.strip()
    if _OTHER_SECTION_HEADING_RE.match(stripped) or _FIRST_PERSON_SUBJECT_RE.match(stripped):
        return True
    # In passive requirements the named consumer follows the dependency.
    owner = _PASSIVE_DEPENDENCY_RE.search(stripped)
    if owner:
        return not bool(_expand_tokens(owner.group(1)) & distinctive_target)
    match = _OTHER_NAMED_SUBJECT_RE.match(stripped)
    if not match:
        return False
    subject_tokens = _expand_tokens(match.group(1))
    if distinctive_target and (subject_tokens & distinctive_target):
        return False
    if subject_tokens <= _ORDINARY_PROSE_WORDS:
        return False
    return True


def _expand_tokens(text: str) -> set[str]:
    found: set[str] = set()
    for match in _TOKEN_RE.findall(text.casefold()):
        cleaned = match.strip("._-")
        if not cleaned:
            continue
        found.add(cleaned)
        if "-" in cleaned or "/" in cleaned:
            for part in re.split(r"[-/]+", cleaned):
                if part:
                    found.add(part)
    # Preserve explicit symbols like .net, c#, c++
    lowered = text.casefold()
    for symbol in (".net", "c#", "c++"):
        if symbol in lowered:
            found.add(symbol)
    return found


def _affirmative_lead(clause: str) -> str:
    contrast = _CONTRAST_NEGATION_SPLIT_RE.search(clause)
    if not contrast:
        return clause
    lead = clause[: contrast.start()].strip()
    # Punctuation alone cannot distinguish "uses X, not Y" from a product
    # label followed by its status. Require an affirmative predicate first.
    if contrast["ambiguous"] and not (
        _GENERAL_STACK_PREDICATE_RE.search(lead)
        or _STRONG_STACK_PREDICATE_RE.search(lead)
        or re.search(r"\b(?:supports?|supported|compatible with)\b", lead, re.IGNORECASE)
    ):
        return ""
    return lead


def build_affirmative_evidence_index(
    operational_sources: Sequence[Mapping[str, Any]] | None = None,
    *,
    evidence_text: str | None = None,
    target_tokens: frozenset[str] = frozenset(),
) -> AffirmativeEvidenceIndex:
    """Index target-affirmative clauses from raw captured operational snapshot text only.

    Never reads generated metadata (coreMetadata, knownAliases, keyFindings, titles, or URLs)
    so generated fields can never self-attest. Filters out web navigation/footer chrome,
    negated clauses, and paragraphs attributed to unrelated products or site owners.
    """

    raw_texts: list[str] = []
    if operational_sources:
        for source in operational_sources:
            purpose = source.get("evidencePurpose")
            if purpose is not None and purpose != "operational":
                continue
            snapshot = source.get("contentSnapshot")
            if not isinstance(snapshot, Mapping):
                continue
            if snapshot.get("status") != "captured":
                continue
            text = snapshot.get("text")
            if isinstance(text, str) and text.strip():
                raw_texts.append(text)
    if isinstance(evidence_text, str) and evidence_text.strip():
        # Enhancement receives a source-labelled excerpt or the captured text
        # followed by a serialized catalog. Metadata cannot attest a relation.
        excerpts = evidence_text.partition("\n\nATTESTED SOURCE CATALOG\n")[0]
        raw_texts.append(re.sub(r"(?m)^\[S\d+\]\s+", "", excerpts))

    if not raw_texts:
        return AffirmativeEvidenceIndex(
            has_snapshots=False, tokens=frozenset(), clauses=(), has_windows_binary=False
        )

    distinctive_target = _distinctive_target_tokens(target_tokens)
    affirmative_clauses: list[AffirmativeClause] = []
    affirmative_tokens: set[str] = set()
    has_windows_binary = False

    for text in raw_texts:
        snapshot_mentions_target = bool(
            distinctive_target and (_expand_tokens(text) & distinctive_target)
        )
        for paragraph in _PARAGRAPH_SPLIT_RE.split(text):
            paragraph = paragraph.strip()
            if not paragraph or _is_chrome_line(paragraph):
                continue
            para_tokens = _expand_tokens(paragraph)
            para_mentions_target = bool(distinctive_target and (para_tokens & distinctive_target))
            if _OTHER_SECTION_HEADING_RE.match(paragraph):
                continue
            if (
                snapshot_mentions_target
                and not para_mentions_target
                and not _TARGET_ANAPHOR_START_RE.match(paragraph)
            ):
                continue
            subject_is_other = False
            for clause in _source_clauses(paragraph):
                clause = clause.strip()
                if not clause or _is_chrome_line(clause):
                    continue
                lead = _affirmative_lead(clause)
                if not lead:
                    continue
                lead_tokens = _expand_tokens(lead)
                mentions_target = bool(distinctive_target and (lead_tokens & distinctive_target))
                # A different named subject can mention the target as an object.
                if _clause_mentions_other_subject(lead, distinctive_target):
                    subject_is_other = True
                    continue
                if mentions_target:
                    subject_is_other = False
                elif subject_is_other:
                    continue
                if _NEGATION_MARKER_RE.search(lead):
                    continue
                clause_set = frozenset(lead_tokens)
                # Retain the original order. A token set cannot distinguish
                # which component produced a record or when it was recorded.
                affirmative_clauses.append(
                    AffirmativeClause(clause_set, _sentence_key(lead), _sentence_key(clause))
                )
                affirmative_tokens.update(clause_set)
                if _WINDOWS_EXECUTABLE_RE.search(lead):
                    has_windows_binary = True

    return AffirmativeEvidenceIndex(
        has_snapshots=True,
        tokens=frozenset(affirmative_tokens),
        clauses=tuple(affirmative_clauses),
        has_windows_binary=has_windows_binary,
        # Even negated passages excluded from affirmative clauses can rule out
        # treating encryption or protection as generic background.
        mentions_protection=any(_PROTECTION_TOPIC_RE.search(text) for text in raw_texts),
    )


def _is_token_attested(token: str, index: AffirmativeEvidenceIndex) -> bool:
    if not index.has_snapshots:
        return False
    lowered = token.casefold().strip("._-")
    if not lowered:
        return True
    if lowered in index.tokens:
        return True
    if lowered == "windows" and index.has_windows_binary:
        return True
    return False


def _nontrivial_list_tokens(item: str) -> list[str]:
    tokens: list[str] = []
    lowered = item.casefold()
    for symbol in (".net", "c#", "c++"):
        if symbol in lowered:
            tokens.append(symbol)
    for raw in _TOKEN_RE.findall(lowered):
        cleaned = raw.strip("._-")
        if not cleaned or _PURE_NUMBER_RE.fullmatch(cleaned):
            continue
        if cleaned in _GENERIC_LIST_TOKENS:
            continue
        tokens.append(cleaned)
    return tokens


def _has_concrete_os_token(item: str) -> bool:
    return bool(_expand_tokens(item) & _CONCRETE_OS_TOKENS)


def _is_list_item_attested(
    item: str,
    index: AffirmativeEvidenceIndex,
    *,
    require_concrete_os: bool = False,
) -> bool:
    if not index.has_snapshots:
        return False
    if require_concrete_os and not _has_concrete_os_token(item):
        return False
    required = _nontrivial_list_tokens(item)
    if not required:
        return False
    # Keep a version bound to its product, even if the same clause names
    # several products with different versions.
    versioned = any(char.isdigit() for char in item)
    phrase = re.compile(
        r"(?<![\w.+-])" + re.escape(_sentence_key(item)) + r"(?![\w.+-])", re.IGNORECASE
    )
    return any(
        clause.tokens.issuperset(required)
        and (not versioned or phrase.search(clause.affirmative_text))
        and not _ENVIRONMENT_CAVEAT_RE.search(clause.sentence)
        for clause in index.clauses
    )


def _extract_prose_tech_candidates(sentence: str, *, target_tokens: frozenset[str]) -> list[str]:
    """Extract concrete product/technology/OS tokens asserted in a prose sentence."""

    candidates: list[str] = []
    seen: set[str] = set()

    def _add(raw_token: str) -> None:
        cleaned = raw_token.strip(".,;:!?()[]\"'")
        lowered = cleaned.casefold()
        if (
            not lowered
            or len(lowered) < 2
            or lowered in seen
            or lowered in _ORDINARY_PROSE_WORDS
            or lowered in target_tokens
            or _PURE_NUMBER_RE.fullmatch(lowered)
            or _CVE_OR_MITRE_RE.fullmatch(lowered)
        ):
            return
        seen.add(lowered)
        candidates.append(cleaned)

    stripped = sentence.strip()

    # 1. Subject-position stack assertions ("Django powers...", "Python is used for the backend.")
    subject_match = _SUBJECT_STACK_PREDICATE_RE.match(stripped)
    if subject_match:
        for token in _TOKEN_RE.findall(subject_match.group(1)):
            _add(token)

    # 2. Strong stack predicates ("built with X", "written in Y", "powered by Z") — case-insensitive
    for match in _STRONG_STACK_PREDICATE_RE.finditer(stripped):
        phrase = match.group(1)
        for token in _TOKEN_RE.findall(phrase):
            _add(token)

    # 3. General predicates ("uses X", "requires Y") — capitalized/tech tokens + known tech names
    for match in _GENERAL_STACK_PREDICATE_RE.finditer(stripped):
        phrase = match.group(1)
        for token in _CAPITALIZED_OR_TECH_TOKEN_RE.findall(phrase):
            _add(token)
        for token in _TOKEN_RE.findall(phrase):
            if token.casefold() in _PREDICATE_TECH_TOKENS:
                _add(token)

    # 4. Mid-sentence capitalized product/technology names or explicit tech identifiers (.NET, Node.js, C++)
    for match in _CAPITALIZED_OR_TECH_TOKEN_RE.finditer(stripped):
        token = match.group(0)
        is_special_tech = (
            "." in token or "#" in token or "+" in token or any(ch.isupper() for ch in token[1:])
        )
        # Skip ordinary capitalized first word of a sentence unless it is an explicit tech identifier.
        if match.start() == 0 and not is_special_tech:
            continue
        _add(token)

    # 5. Unambiguous exact tech-stack tokens anywhere (including sentence start or lowercase)
    for token in _TOKEN_RE.findall(stripped):
        if token.casefold() in _EXACT_TECH_TOKENS:
            _add(token)

    return candidates


def _target_name_tokens(profile: Mapping[str, Any]) -> frozenset[str]:
    core = profile.get("coreMetadata")
    name = core.get("name") if isinstance(core, Mapping) else None
    if not isinstance(name, str) or not name.strip():
        return frozenset()
    return frozenset(_expand_tokens(name))


def _technical_text_supported(
    sentence: str,
    index: AffirmativeEvidenceIndex,
    *,
    field: str,
    target_tokens: frozenset[str],
    candidates: Sequence[str],
) -> bool:
    if _ADVICE_RE.search(sentence):
        return False
    key = _sentence_key(sentence)
    if any(clause.supports_relation(key) for clause in index.clauses):
        return True
    if (
        _NEGATION_MARKER_RE.search(sentence)
        or _ENVIRONMENT_CAVEAT_RE.search(sentence)
        or _expand_tokens(sentence) & _distinctive_target_tokens(target_tokens)
    ):
        return False
    if (
        _TECHNICAL_LABEL_RE.fullmatch(sentence)
        and (
            key.endswith((" architecture", " capability"))
            or _expand_tokens(key) <= _ORDINARY_PROSE_WORDS
        )
        and len(candidates) <= 1
        and not _LABEL_PREDICATE_RE.search(key)
        and not _GENERAL_STACK_PREDICATE_RE.search(key)
    ):
        return True
    return (
        field == "architecture"
        and not candidates
        and index.has_snapshots
        and not index.mentions_protection
        and bool(_GENERIC_PURPOSE_RE.fullmatch(key))
    )


def _processing_gap(sentence: str, index: AffirmativeEvidenceIndex) -> str:
    """Name a documented input without retaining an unsupported operation."""
    key = _sentence_key(sentence)
    if key.startswith(_PROCESSING_GAP):
        inputs = key.removeprefix(_PROCESSING_GAP)
    else:
        _, _, inputs = key.partition(" parses ")
    if not re.fullmatch(r"[\w-]{1,40} (?:headers|fields|records|messages)", inputs):
        return ""
    phrase = re.compile(r"(?<![\w-])" + re.escape(inputs) + r"(?![\w-])")
    if any(phrase.search(clause.affirmative_text) for clause in index.clauses):
        return f"{_PROCESSING_GAP}{inputs}."
    return ""


def _unattested_prose_claims(
    text: str,
    index: AffirmativeEvidenceIndex,
    *,
    target_tokens: frozenset[str],
    technical_field: str = "",
) -> tuple[str, list[str]]:
    sentences = [seg.strip() for seg in _SENTENCE_SPLIT_RE.split(text.strip()) if seg.strip()]
    kept: list[str] = []
    gaps: list[str] = []
    removed: list[str] = []
    for sentence in sentences:
        candidates = _extract_prose_tech_candidates(sentence, target_tokens=target_tokens)
        unattested = [tok for tok in candidates if not _is_token_attested(tok, index)]
        if technical_field in {"architecture", "capabilities"} and not _technical_text_supported(
            sentence,
            index,
            field=technical_field,
            target_tokens=target_tokens,
            candidates=candidates,
        ):
            gap = _processing_gap(sentence, index) if technical_field == "architecture" else ""
            if gap:
                gaps.append(gap)
            if gap != sentence:
                removed.append("unsupported technical relationship")
            continue
        if unattested:
            removed.extend(unattested)
        else:
            kept.append(sentence)
    # A gap alone cannot populate a required technical field.
    if kept:
        kept.extend(dict.fromkeys(gaps))
    elif gaps and not removed:
        removed.append("missing technical relationship")
    return " ".join(kept).strip(), removed


def find_unattested_section_claims(
    section_name: str,
    section_content: Mapping[str, Any],
    *,
    index: AffirmativeEvidenceIndex,
    target_tokens: frozenset[str] = frozenset(),
) -> list[str]:
    """Return unattested product/technology claims in technicalDetails or toolOverview."""

    findings: list[str] = []
    if section_name == "technicalDetails":
        for list_field in ("operatingSystems", "dependencies"):
            items = section_content.get(list_field)
            if isinstance(items, list):
                for item in items:
                    text = str(item).strip()
                    if text and not _is_list_item_attested(
                        text, index, require_concrete_os=(list_field == "operatingSystems")
                    ):
                        findings.append(f"technicalDetails.{list_field}: {text}")
        for prose_list in ("persistence", "capabilities"):
            items = section_content.get(prose_list)
            if isinstance(items, list):
                for item in items:
                    text = str(item).strip()
                    if not text:
                        continue
                    _, unattested = _unattested_prose_claims(
                        text,
                        index,
                        target_tokens=target_tokens,
                        technical_field=prose_list,
                    )
                    if unattested:
                        findings.append(f"technicalDetails.{prose_list}: {text}")
        for prose_field in ("architecture", "encryption", "obfuscation"):
            value = section_content.get(prose_field)
            if isinstance(value, str) and value.strip():
                _, unattested = _unattested_prose_claims(
                    value,
                    index,
                    target_tokens=target_tokens,
                    technical_field=prose_field,
                )
                if unattested:
                    findings.append(
                        f"technicalDetails.{prose_field}: {', '.join(dict.fromkeys(unattested))}"
                    )
    elif section_name == "toolOverview":
        for prose_field in ("description", "primaryPurpose"):
            value = section_content.get(prose_field)
            if isinstance(value, str) and value.strip():
                _, unattested = _unattested_prose_claims(value, index, target_tokens=target_tokens)
                if unattested:
                    findings.append(
                        f"toolOverview.{prose_field}: {', '.join(dict.fromkeys(unattested))}"
                    )
    return findings


def rewrite_introduces_unattested_claims(
    section_name: str,
    original_content: Mapping[str, Any],
    rewritten_content: Mapping[str, Any],
    *,
    evidence_text: str | None = None,
    target_tokens: frozenset[str] = frozenset(),
) -> list[str]:
    """Detect unattested product/technology claims in a post-evaluation section rewrite.

    When attested evidence text is present, every claim in the rewrite must be positively
    attested. When no evidence text is available, any *newly introduced* technical claim
    not present in the original section fails closed.
    """

    if section_name not in {"technicalDetails", "toolOverview"}:
        return []
    index = build_affirmative_evidence_index(
        evidence_text=evidence_text, target_tokens=target_tokens
    )
    if index.has_snapshots:
        return find_unattested_section_claims(
            section_name, rewritten_content, index=index, target_tokens=target_tokens
        )
    # Without snapshot text, build a baseline index from the already-persisted section so
    # an evaluator rewrite cannot smuggle in brand-new unverified stack claims.
    baseline_text = "\n".join(
        item
        for value in original_content.values()
        for item in (value if isinstance(value, list) else [value])
        if isinstance(item, str)
    )
    baseline_index = build_affirmative_evidence_index(
        evidence_text=baseline_text, target_tokens=target_tokens
    )
    return find_unattested_section_claims(
        section_name, rewritten_content, index=baseline_index, target_tokens=target_tokens
    )


def filter_unattested_research_text(
    research_text: str,
    operational_sources: Sequence[Mapping[str, Any]],
    *,
    tool_name: str,
) -> str:
    """Strip research-summary sentences asserting tech stacks unattested in operational snapshots."""

    if not research_text.strip():
        return research_text
    target_tokens = frozenset(_expand_tokens(tool_name))
    index = build_affirmative_evidence_index(operational_sources, target_tokens=target_tokens)
    if not index.has_snapshots:
        return ""
    kept_lines: list[str] = []
    for line in research_text.splitlines():
        stripped = line.strip()
        if not stripped:
            kept_lines.append("")
            continue
        cleaned, _ = _unattested_prose_claims(stripped, index, target_tokens=target_tokens)
        if cleaned:
            kept_lines.append(cleaned)
    return "\n".join(kept_lines).strip()


def enforce_grounded_report_content(
    profile: dict[str, Any],
    operational_sources: Sequence[Mapping[str, Any]],
) -> ContentGroundingReport:
    """Enforce positive snapshot-backed grounding on technicalDetails and toolOverview.

    Never self-attests from coreMetadata, aliases, URLs, or keyFindings. Fails closed when
    no captured operational snapshots exist. Never rewrites or masks placeholder boilerplate
    so evaluator placeholder checks remain active. Leaves unavailable architecture empty
    rather than injecting filler prose so missing-field checks remain blocking and evidence
    gaps are disclosed separately.
    """

    target_tokens = _target_name_tokens(profile)
    index = build_affirmative_evidence_index(operational_sources, target_tokens=target_tokens)
    removed_claims: list[str] = []

    technical = profile.get("technicalDetails")
    if isinstance(technical, dict):
        for list_field in ("operatingSystems", "dependencies"):
            items = technical.get(list_field)
            if not isinstance(items, list):
                continue
            kept_items: list[str] = []
            for item in items:
                text = str(item).strip()
                if not text:
                    continue
                if _is_list_item_attested(
                    text, index, require_concrete_os=(list_field == "operatingSystems")
                ):
                    kept_items.append(text)
                else:
                    removed_claims.append(f"technicalDetails.{list_field}: {text}")
            technical[list_field] = kept_items

        for prose_list in ("persistence", "capabilities"):
            items = technical.get(prose_list)
            if not isinstance(items, list):
                continue
            kept_items = []
            for item in items:
                text = str(item).strip()
                if not text:
                    continue
                _, unattested = _unattested_prose_claims(
                    text,
                    index,
                    target_tokens=target_tokens,
                    technical_field=prose_list,
                )
                if unattested:
                    removed_claims.append(f"technicalDetails.{prose_list}: {text}")
                else:
                    kept_items.append(text)
            technical[prose_list] = kept_items

        for prose_field, fallback_copy in (
            ("architecture", ""),
            (
                "encryption",
                "This report did not verify encryption mechanisms from captured sources.",
            ),
            (
                "obfuscation",
                "This report did not verify obfuscation mechanisms from captured sources.",
            ),
        ):
            value = technical.get(prose_field)
            if not isinstance(value, str) or not value.strip():
                continue
            cleaned, removed = _unattested_prose_claims(
                value,
                index,
                target_tokens=target_tokens,
                technical_field=prose_field,
            )
            if removed:
                removed_claims.append(
                    f"technicalDetails.{prose_field}: {', '.join(dict.fromkeys(removed))}"
                )
                technical[prose_field] = cleaned if cleaned else fallback_copy

    overview = profile.get("toolOverview")
    if isinstance(overview, dict):
        for prose_field, fallback_copy in (
            (
                "description",
                "This report did not verify product overview details from captured sources.",
            ),
            (
                "primaryPurpose",
                "This report did not verify primary purpose details from captured sources.",
            ),
        ):
            value = overview.get(prose_field)
            if not isinstance(value, str) or not value.strip():
                continue
            cleaned, removed = _unattested_prose_claims(value, index, target_tokens=target_tokens)
            if removed:
                removed_claims.append(
                    f"toolOverview.{prose_field}: {', '.join(dict.fromkeys(removed))}"
                )
                overview[prose_field] = cleaned if cleaned else fallback_copy

    return ContentGroundingReport(removed_technical_claims=tuple(removed_claims))


def _non_empty_list(mapping: Mapping[str, Any] | None, key: str) -> bool:
    if not isinstance(mapping, Mapping):
        return False
    items = mapping.get(key)
    return isinstance(items, list) and any(str(item).strip() for item in items)


def summarize_evidence_gaps(threat_data: Mapping[str, Any] | None) -> list[str]:
    """Return factual disclosures of what this report could not verify from captured sources."""

    if not isinstance(threat_data, Mapping):
        return []

    gaps: list[str] = []

    detection = threat_data.get("detectionAndMitigation")
    if isinstance(detection, Mapping):
        iocs = detection.get("iocs")
        has_atomic_iocs = isinstance(iocs, Mapping) and any(
            _non_empty_list(iocs, field)
            for field in ("hashes", "domains", "ips", "urls", "filenames")
        )
        if not has_atomic_iocs:
            gaps.append(
                "This report did not verify atomic indicators of compromise (hashes, domains, IPs, URLs, or filenames) from captured sources."
            )
        if not _non_empty_list(detection, "behavioralIndicators"):
            gaps.append("This report did not verify behavioral indicators from captured sources.")

    mitigation = threat_data.get("mitigationAndResponse")
    if isinstance(mitigation, Mapping):
        if not _non_empty_list(mitigation, "detectionMethods"):
            gaps.append("This report did not verify detection methods from captured sources.")
        if not _non_empty_list(mitigation, "preventiveMeasures"):
            gaps.append("This report did not verify preventive measures from captured sources.")
        if not _non_empty_list(mitigation, "responseActions"):
            gaps.append(
                "This report did not verify incident response actions from captured sources."
            )

    technical = threat_data.get("technicalDetails")
    if isinstance(technical, Mapping):
        architecture = str(technical.get("architecture") or "").strip()
        if not architecture or "did not verify technical architecture" in architecture.lower():
            gaps.append(
                "This report did not verify technical architecture details from captured sources."
            )
        if not _non_empty_list(technical, "capabilities"):
            gaps.append("This report did not verify technical capabilities from captured sources.")
        missing_env = [
            label
            for field, label in (
                ("operatingSystems", "supported operating systems"),
                ("dependencies", "software dependencies"),
            )
            if not _non_empty_list(technical, field)
        ]
        if missing_env:
            gaps.append(
                f"This report did not verify {' or '.join(missing_env)} from captured sources."
            )
        obfuscation = str(technical.get("obfuscation") or "").strip().lower()
        if (
            not obfuscation
            or "did not verify obfuscation" in obfuscation
            or "not documented" in obfuscation
            or obfuscation == "unknown"
        ):
            gaps.append("This report did not verify obfuscation mechanisms from captured sources.")

    return gaps


def format_report_content_preview(
    threat_data: Mapping[str, Any] | None,
    *,
    max_length: int = 240,
) -> str | None:
    """Build a bounded reader summary that reflects high-impact unverified evidence gaps."""

    if not isinstance(threat_data, Mapping):
        return None
    overview = threat_data.get("toolOverview")
    raw_desc = overview.get("description") if isinstance(overview, Mapping) else None
    base = " ".join(str(raw_desc or "").split()).strip()

    short_gaps: list[str] = []
    detection = threat_data.get("detectionAndMitigation")
    if isinstance(detection, Mapping):
        iocs = detection.get("iocs")
        has_atomic_iocs = isinstance(iocs, Mapping) and any(
            _non_empty_list(iocs, field)
            for field in ("hashes", "domains", "ips", "urls", "filenames")
        )
        if not has_atomic_iocs:
            short_gaps.append("no verified atomic IOCs")
    mitigation = threat_data.get("mitigationAndResponse")
    if isinstance(mitigation, Mapping) and not _non_empty_list(mitigation, "detectionMethods"):
        short_gaps.append("no verified detection methods")

    gap_suffix = f" Evidence gaps: {'; '.join(short_gaps)}." if short_gaps else ""
    if not base and not gap_suffix:
        return None
    if not base:
        combined = gap_suffix.strip()
    elif not gap_suffix:
        combined = base
    elif len(base) + len(gap_suffix) <= max_length:
        combined = f"{base}{gap_suffix}"
    else:
        budget = max_length - len(gap_suffix) - 3
        if budget >= 24:
            combined = f"{base[:budget].rstrip()}...{gap_suffix}"
        else:
            combined = base

    if len(combined) > max_length:
        return f"{combined[: max_length - 3].rstrip()}..."
    return combined
