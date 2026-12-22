"""Select snapshots without reordering the source ledger or adding search requests."""

from collections import Counter
from collections.abc import Callable
from datetime import date
from itertools import islice
import re
from typing import Any
from urllib.parse import urlsplit

from src.core.evidence_admissibility import contains_virtual_event_promotion
from src.core.evidence_grounding import build_affirmative_evidence_index
from src.core.research_plan import DEFAULT_RESEARCH, Method
from src.core.source_snapshot import MAX_SNAPSHOT_SOURCES
from src.core.source_urls import attestation_match_key

Source = dict[str, Any]
Batch = Callable[[list[Source]], list[Source]]
FOCUSES = ("Technical behavior", "Detection and response", "Activity and context")


def _destination(source: Source) -> str:
    return (source.get("contentSnapshot") or {}).get("finalUrl") or source["url"]


def _host(source: Source) -> str:
    return (urlsplit(_destination(source)).hostname or "").removeprefix("www.")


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


def _question_signals(sources: list[Source], target: str, method: Method) -> list[int]:
    """Count distinct snapshots with topical cues near the target, never infer answers."""
    name = re.compile(r"(?<!\w)" + re.escape(target.strip()) + r"(?!\w)", re.IGNORECASE)
    target_tokens = frozenset(target.casefold().split())
    signals = [set(words.split()) - target_tokens for words in method.signals]
    counts = [0] * len(signals)
    for source in sources:
        text = source["contentSnapshot"]["text"]
        tokens: set[str] = set()
        for match in islice(name.finditer(text), 12):
            passage = text[max(0, match.start() - 200) : match.end() + 300]
            index = build_affirmative_evidence_index(
                evidence_text=passage, target_tokens=target_tokens
            )
            tokens.update(index.tokens)
        for i, cues in enumerate(signals):
            if cues.intersection(tokens):
                counts[i] += 1
    return counts


def _currency(source: Source) -> int:
    try:
        published = date.fromisoformat(str(source.get("page_age"))[:10])
    except ValueError:
        return 0
    return published.toordinal() if published <= date.today() else 0


def _priority(source: Source, target: str) -> tuple[bool, int, int]:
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
    return relevant, authority, _currency(source)


def _select(
    candidates: list[Source], count: int, target: str, admitted: list[Source]
) -> list[Source]:
    """Balance the three searches, then favor targeted, independent, original reporting."""
    focuses = Counter(i for item in admitted for i in item.get("focusIndexes", []))
    hosts = Counter(_host(item) for item in admitted)
    selected: list[Source] = []
    priorities = {item["sourceId"]: _priority(item, target) for item in candidates}

    def rank(item: Source) -> tuple:
        relevant, authority, currency = priorities[item["sourceId"]]
        scarcity = min((focuses[i] for i in item.get("focusIndexes", [])), default=0)
        return -scarcity, relevant, authority >= 0, -hosts[_host(item)], authority, currency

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
) -> dict[str, Any]:
    represented = {i for item in admitted for i in item.get("focusIndexes", [])}
    distinct = _distinct_snapshots(admitted)
    hosts = {_host(item) for item in distinct}
    signals = _question_signals(distinct, target, method)
    gaps = [name for i, name in enumerate(FOCUSES) if i not in represented]
    gaps.extend(
        f"No matching passage found for this question. {question}"
        for question, count in zip(method.questions, signals, strict=True)
        if not count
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
    }


def _focus_hosts(admitted: list[Source], index: int) -> set[str]:
    matches = [item for item in admitted if index in item.get("focusIndexes", [])]
    return {_host(item) for item in _distinct_snapshots(matches)}


def capture_evidence(
    sources: list[Source],
    target: str,
    *,
    limit: int,
    capture: Batch,
    classify: Batch,
    corroborate: bool = False,
    method: Method = DEFAULT_RESEARCH.method,
) -> tuple[list[Source], dict[str, Any]]:
    """Spend up to two batches on untried URLs. Unavailable snapshots count as attempts."""
    if not 1 <= limit <= MAX_SNAPSHOT_SOURCES:
        raise ValueError("Capture limit outside snapshot budget")
    untried = [item for item in sources if not contains_virtual_event_promotion(item)]
    initial = _select(untried, limit - limit // 3, target, [])
    captured: dict[str, Source] = {}

    def inspect(batch: list[Source]) -> tuple[list[Source], list[Source]]:
        if batch:
            captured.update((item["sourceId"], item) for item in capture(batch))
        catalog = classify([captured.get(item["sourceId"], item) for item in sources])
        admitted = [item for item in catalog if item["evidencePurpose"] == "operational"]
        return catalog, admitted

    catalog, admitted = inspect(initial)
    coverage = _coverage(admitted, corroborate, target, method)
    followup: list[Source] = []
    if coverage["remainingGaps"] and untried:
        hosts = {_host(item) for item in _distinct_snapshots(admitted)}
        by_focus = {i: _focus_hosts(admitted, i) for i in range(len(FOCUSES))}
        minimum = 2 if corroborate else 1
        useful = [
            item
            for item in untried
            if any(
                not coverage["questionSignals"][i]
                or (len(by_focus[i]) < minimum and _host(item) not in by_focus[i])
                for i in item.get("focusIndexes", [])
            )
            or (len(hosts) < 2 and _host(item) not in hosts)
        ]
        followup = _select(useful, limit - len(initial), target, admitted)
        if followup:
            catalog, admitted = inspect(followup)
            coverage = _coverage(admitted, corroborate, target, method)
    return catalog, {
        **coverage,
        "captureLimit": limit,
        "attempts": len(initial) + len(followup),
        "followUpAttempts": len(followup),
    }
