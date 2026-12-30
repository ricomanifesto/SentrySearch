"""Select snapshots without reordering the source ledger or adding search requests."""

from collections import Counter
from collections.abc import Callable
from datetime import date, datetime, timezone
from itertools import islice
import re
from typing import Any
from urllib.parse import unquote, urlsplit

from src.core.evidence_admissibility import contains_virtual_event_promotion
from src.core.evidence_grounding import build_affirmative_evidence_index
from src.core.evidence_repair import suggested_fields
from src.core.research_plan import DEFAULT_RESEARCH, Method
from src.core.source_ledger import CLAIM_CLASS_SELECTORS, is_reported_behavior, passage_catalog
from src.core.source_snapshot import MAX_SNAPSHOT_SOURCES
from src.core.source_urls import attestation_match_key, split_url, url_hostname

Source = dict[str, Any]
Batch = Callable[[list[Source]], list[Source]]
FOCUSES = ("Technical behavior", "Detection and response", "Activity and context")


def _destination(source: Source) -> str:
    return (source.get("contentSnapshot") or {}).get("finalUrl") or source["url"]


def _host(source: Source) -> str:
    return url_hostname(_destination(source)).removeprefix("www.")


def _distinct_snapshots(admitted: list[Source]) -> list[Source]:
    """Retain ledger entries separately, but do not count redirects or copies twice."""
    destinations: set[str] = set()
    digests: set[str] = set()
    distinct: list[Source] = []
    for source in admitted:
        destination = attestation_match_key(_destination(source))
        digest = source["contentSnapshot"]["sha256"]
        if destination not in destinations and digest not in digests:
            distinct.append(source)
        destinations.add(destination)
        digests.add(digest)
    return distinct


_INCIDENT_TARGET = re.compile(
    r"([a-z][a-z0-9-]*(?: [a-z][a-z0-9-]*){0,2}?) "
    r"(?:data breach|security incident|cyberattack|breach|compromise|incident|attack)",
    re.IGNORECASE | re.ASCII,
)
_GENERIC_SUBJECTS = frozenset(
    "account accounts bank business chain cloud company corporate credential credentials "
    "customer customers data email enterprise file "
    "identity infrastructure malware network networks organization password platform ransomware "
    "security server service software supply system systems target user users vendor website".split()
)


def _incident_entity(target: str) -> str | None:
    """Strip only a terminal incident description, never split a name into aliases."""
    match = _INCIDENT_TARGET.fullmatch(target.strip())
    if not match:
        return None
    entity = match[1]
    if not any(len(word) >= 4 and word not in _GENERIC_SUBJECTS for word in entity.lower().split()):
        return None
    return entity


def statement_candidates(sources: list[Source], target: str) -> list[str]:
    """Rank admitted incident statements for synthesis, without asserting ownership."""
    entity = _incident_entity(target)
    if not entity:
        return []
    label = entity.replace(" ", "").lower()
    name = re.compile(rf"(?<![\w@/.-]){re.escape(entity)}(?![\w/-]|\.\w)", re.IGNORECASE)
    event = (
        r"(?:(?:a|an|the|our|recent|potential|possible|data|security|cybersecurity) ){0,4}"
        r"(?:breach|compromised?|incident|cyberattack|unauthorized access)\b"
        # Distinguish an incident notice from a service heading or a report
        # about a different organization, even on a matching support domain.
        r"(?![ -]+(?:response[ -]+)?(?:guides?|services?|training|plans?|templates?|playbooks?)\b)"
        r"(?! +(?:at|affecting|involving|targeting|impacting|against|of|within|to) +"
        rf"(?!(?:our (?!client|customer|partner)|us\b|{re.escape(entity)}\b)))"
    )
    notice = re.compile(
        r"(?:['’]s)?\s+"
        r"(?:(?:has |recently |is )?(?:detected|identified|experienced|discovered|"
        r"reported|disclosed|confirmed|investigating|suffered|was) )?" + event,
        re.IGNORECASE,
    )
    response = re.compile(
        r"\b(?:our response to|(?:we|our team) (?:recently )?"
        r"(?:responded to|detected|identified|discovered|experienced)"
        r"(?: and (?:contained|stopped|shut down|resolved))?) " + event,
        re.IGNORECASE,
    )
    candidates = []
    for source in sources:
        snapshot = source["contentSnapshot"]
        destination = split_url(snapshot.get("finalUrl"))
        # Restrict the suffix and use the complete final domain label. A title,
        # path, nested lookalike subdomain or pre-redirect host cannot qualify.
        if (
            destination
            and destination.scheme == "https"
            and re.fullmatch(
                rf"(?:[a-z0-9-]+\.)*{re.escape(label)}\.(?:org|com|net|gov|edu|io|co|ai)",
                destination.netloc.lower(),
            )
        ):
            text = snapshot["text"]
            for match in islice(name.finditer(text), 12):
                # First-person notices often identify the organization in a nearby heading.
                if notice.match(text, match.end()) or response.search(
                    text, max(0, match.start() - 500), match.end() + 500
                ):
                    candidates.append(source["sourceId"])
                    break
    return candidates


# A question can match a generic artifact without covering either defensive field.
_DEFENSIVE_CUES = (
    "detection detections detect detected alerts alert monitoring sigma yara siem queries",
    "response containment contained mitigation mitigations remediation recovery patch patches revoked reset",
)


# Cue words and exact-target hosts, keyed by question then defensive field.
SignalSupport = dict[int, tuple[set[str], set[str]]]


def _question_signals(
    sources: list[Source], target: str, method: Method
) -> tuple[list[int], bool, SignalSupport]:
    """Count distinct snapshots with topical cues near the target, never infer answers."""
    name = re.compile(r"(?<!\w)" + re.escape(target.strip()) + r"(?!\w)", re.IGNORECASE)
    entity = _incident_entity(target)
    subject = (
        re.compile(r"(?<![\w@/.-])" + re.escape(entity) + r"(?![\w/-]|\.\w)", re.IGNORECASE)
        if entity
        else None
    )
    target_tokens = frozenset(target.casefold().split())
    signals: SignalSupport = {
        i: (set(words.split()) - target_tokens, set())
        for i, words in enumerate((*method.signals, *_DEFENSIVE_CUES))
    }
    counts = [0] * len(method.signals)
    used_entity = False
    for source in sources:
        text = source["contentSnapshot"]["text"]
        tokens: set[str] = set()
        # Preserve exact-name windows. The fallback stays in the same sentence
        # and uses the same per-snapshot match and character limits.
        pattern = subject if subject and not name.search(text) else name
        for match in islice(pattern.finditer(text), 12):
            before = text[max(0, match.start() - 200) : match.start()]
            after = text[match.end() : match.end() + 300]
            if pattern is subject:
                before = re.split(r"[.!?;\n]", before)[-1]
                after = re.split(r"[.!?;\n]", after, maxsplit=1)[0]
            passage = before + match.group() + after
            index = build_affirmative_evidence_index(
                evidence_text=passage, target_tokens=target_tokens
            )
            tokens.update(index.tokens)
        for i, (cues, direct_hosts) in signals.items():
            if cues.intersection(tokens):
                if pattern is name:
                    direct_hosts.add(_host(source))
                if i < len(counts):
                    counts[i] += 1
                    used_entity |= pattern is subject
    return counts, used_entity, signals


def _currency(source: Source, *, today: date | None = None) -> int:
    try:
        published = date.fromisoformat(str(source.get("page_age"))[:10])
    except ValueError:
        return 0
    cutoff = today if today is not None else datetime.now(timezone.utc).date()
    return published.toordinal() if published <= cutoff else 0


def _priority(source: Source, target: str, *, today: date | None = None) -> tuple[bool, int, int]:
    description = f"{source.get('title', '')} {source['url']}".casefold()
    relevant = target.casefold() in description
    # These are ranking hints only. Admission still requires the actual snapshot.
    if re.search(r"\b(reposted|republished|mirror|roundup|syndicated|reprint)\b", description):
        authority = -1
    elif _host(source).endswith(".gov") or re.search(
        r"\b(advisory|advisories|documentation|incident report|release notes|docs)\b", description
    ):
        authority = 1
    else:
        authority = 0
    return relevant, authority, _currency(source, today=today)


def _select(
    candidates: list[Source],
    count: int,
    target: str,
    admitted: list[Source],
    targeted: dict[str, int] | None = None,
    *,
    today: date | None = None,
) -> list[Source]:
    """Balance the three searches, then favor targeted, independent, original reporting."""
    focuses = Counter(i for item in admitted for i in item.get("focusIndexes", []))
    hosts = Counter(_host(item) for item in admitted)
    selected: list[Source] = []
    priorities = {item["sourceId"]: _priority(item, target, today=today) for item in candidates}

    def rank(item: Source) -> tuple:
        relevant, authority, currency = priorities[item["sourceId"]]
        scarcity = min((focuses[i] for i in item.get("focusIndexes", [])), default=0)
        priority = targeted.get(item["sourceId"], 0) if targeted else 0
        return (
            priority > 0,
            priority > 0 and not hosts[_host(item)],
            priority,
            -scarcity,
            relevant,
            authority >= 0,
            -hosts[_host(item)],
            authority,
            currency,
        )

    for _ in range(count):
        if not candidates:
            break
        best = max(candidates, key=rank)
        selected.append(best)
        focuses.update(best.get("focusIndexes", []))
        hosts[_host(best)] += 1
        key = attestation_match_key(best["url"])
        candidates[:] = [item for item in candidates if attestation_match_key(item["url"]) != key]
    return selected


def _coverage(
    admitted: list[Source], corroborate: bool, target: str, method: Method
) -> tuple[dict[str, Any], SignalSupport]:
    represented = {i for item in admitted for i in item.get("focusIndexes", [])}
    distinct = _distinct_snapshots(admitted)
    hosts = {_host(item) for item in distinct}
    signals, used_entity, support = _question_signals(distinct, target, method)
    gaps = [name for i, name in enumerate(FOCUSES) if i not in represented]
    gaps.extend(
        f"No matching topical cue found for this question. {question}"
        for question, count in zip(method.questions, signals, strict=True)
        if not count
    )
    if used_entity:
        gaps.append(
            "Some topical cues matched the entity name alone. Check the cited passages "
            "to verify the incident and scope."
        )
    if corroborate:
        for i, name in enumerate(FOCUSES):
            if len(_focus_hosts(admitted, i)) == 1:
                gaps.append(f"{name} corroboration")
    if len(hosts) < 2:
        gaps.append("Multiple source hosts")
    return {
        "operationalSources": len(admitted),
        "distinctHosts": len(hosts),
        "coveredFocuses": [name for i, name in enumerate(FOCUSES) if i in represented],
        "questionSignals": signals,
        "remainingGaps": gaps,
    }, support


def _focus_hosts(admitted: list[Source], index: int) -> set[str]:
    matches = [item for item in admitted if index in item.get("focusIndexes", [])]
    return {_host(item) for item in _distinct_snapshots(matches)}


def _lead_words(item: Source, target: str, *, today: date | None = None) -> set[str]:
    """Use search metadata to choose what to inspect, never to establish coverage."""
    if _priority(item, target, today=today)[1] < 0:
        return set()
    description = f"{item.get('title', '')} {unquote(urlsplit(item['url']).path)}".casefold()
    description = re.sub(r"[-_/]+", " ", description)
    entity = _incident_entity(target)
    subject = (entity or target).strip().casefold().replace("-", " ")
    if not re.search(r"(?<!\w)" + re.escape(subject) + r"(?!\w)", description):
        return set()
    words = set(re.findall(r"\w+", description))
    if entity and not words.intersection(
        {"breach", "incident", "attack", "cyberattack", "compromise", "compromised", "unauthorized"}
    ):
        return set()
    return words


def _gap_priority(
    item: Source, target: str, weak: SignalSupport, *, today: date | None = None
) -> int:
    if not weak or not (words := _lead_words(item, target, today=today)):
        return 0
    # An explicit cue for a missing field outranks a general hit from the same search.
    host = _host(item)
    priority = 0
    for i, (cues, direct_hosts) in weak.items():
        if host in direct_hosts:
            continue
        if words.intersection(cues):
            return 2
        if i in item.get("focusIndexes", []):
            priority = 1
    return priority


_OBSERVATION_CUES = frozenset(
    "observation observations telemetry anomalies behavior behaviors behaviour behaviours "
    "indicator indicators ioc iocs".split()
)


def _has_detection_candidate(catalog: list[Source]) -> bool:
    """Use the same selectable passages as synthesis, without accepting any claim."""
    return any(
        field in CLAIM_CLASS_SELECTORS["detection_indicator"]
        and (field != "behavioralIndicators" or is_reported_behavior(text))
        for passages in passage_catalog(catalog).values()
        for text in passages.values()
        for field in suggested_fields(text)
    )


def capture_evidence(
    sources: list[Source],
    target: str,
    *,
    limit: int,
    capture: Batch,
    classify: Batch,
    corroborate: bool = False,
    method: Method = DEFAULT_RESEARCH.method,
    today: date | None = None,
) -> tuple[list[Source], dict[str, Any]]:
    """Spend up to two batches on untried URLs. Unavailable snapshots count as attempts."""
    if not 1 <= limit <= MAX_SNAPSHOT_SOURCES:
        raise ValueError("Capture limit outside snapshot budget")
    effective_today = today if today is not None else datetime.now(timezone.utc).date()
    untried = [item for item in sources if not contains_virtual_event_promotion(item)]
    initial = _select(untried, limit - limit // 3, target, [], today=effective_today)
    captured: dict[str, Source] = {}

    def inspect(batch: list[Source]) -> tuple[list[Source], list[Source]]:
        if batch:
            captured.update((item["sourceId"], item) for item in capture(batch))
        catalog = classify([captured.get(item["sourceId"], item) for item in sources])
        admitted = [item for item in catalog if item["evidencePurpose"] == "operational"]
        return catalog, admitted

    catalog, admitted = inspect(initial)
    coverage, support = _coverage(admitted, corroborate, target, method)
    followup: list[Source] = []
    if untried:
        hosts = {_host(item) for item in _distinct_snapshots(admitted)}
        by_focus = {i: _focus_hosts(admitted, i) for i in range(len(FOCUSES))}
        minimum = 2 if corroborate else 1
        tried = {attestation_match_key(_destination(item)) for item in captured.values()}
        untried = [item for item in untried if attestation_match_key(item["url"]) not in tried]
        useful = []
        targeted = {}
        weak = {i: entry for i, entry in support.items() if len(entry[1]) < minimum}
        for item in untried:
            host = _host(item)
            focus_gap = any(
                not coverage["questionSignals"][i]
                or (len(by_focus[i]) < minimum and host not in by_focus[i])
                for i in item.get("focusIndexes", [])
            )
            priority = _gap_priority(item, target, weak, today=effective_today)
            if not (priority or focus_gap or (len(hosts) < 2 and host not in hosts)):
                continue
            targeted[item["sourceId"]] = priority
            useful.append(item)
        followup = _select(
            useful, limit - len(initial), target, admitted, targeted, today=effective_today
        )
        # Only spend a spare attempt after the ordinary coverage checks are satisfied.
        if not followup and not weak and not coverage["remainingGaps"] and len(initial) < limit:
            tried_hosts = {_host(item) for item in [*initial, *captured.values()]}
            # URL and title checks can already disqualify an uncaptured source.
            pending = {
                item["sourceId"]
                for item in catalog
                if item.get("evidenceRuleId") == "source.intent-unverified"
            }
            cues = _OBSERVATION_CUES.difference(re.findall(r"\w+", target.casefold()))
            leads = [
                item
                for item in untried
                if item["sourceId"] in pending
                and _host(item) not in tried_hosts
                and cues.intersection(_lead_words(item, target, today=effective_today))
            ]
            if leads and not _has_detection_candidate(catalog):
                followup = _select(leads, 1, target, admitted, today=effective_today)
        if followup:
            catalog, admitted = inspect(followup)
            coverage, _ = _coverage(admitted, corroborate, target, method)
    return catalog, {
        **coverage,
        "captureLimit": limit,
        "attempts": len(initial) + len(followup),
        "followUpAttempts": len(followup),
    }
