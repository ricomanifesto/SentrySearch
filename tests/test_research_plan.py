"""Offline source selection and adaptive capture checks."""

from hashlib import sha256
from types import SimpleNamespace

import pytest

from src.core.evidence_admissibility import classify_research_sources
from src.core.research_plan import DEFAULT_RESEARCH, METHODS
from src.core.source_ledger import attach_source_ids
from src.core.threat_profile_generator import ThreatProfileGenerator


def candidate(index, focus=0, host="lab.org", title="Atlas research", date="unknown"):
    return {
        "url": f"https://{host}/{index}",
        "title": title,
        "page_age": date,
        "focusIndexes": [focus],
    }


def operational(item, passage=None):
    text = (
        passage
        or f"Atlas malware attack. Network protocol, forensic detection, campaign {item['url']}"
    )
    return {
        **item,
        "contentSnapshot": {
            "status": "captured",
            "text": text,
            "sha256": sha256(text.encode()).hexdigest(),
        },
    }


def run_capture(
    items,
    fetch=operational,
    limit=12,
    corroborate=True,
    target="Atlas",
    method=DEFAULT_RESEARCH.method,
):
    from src.core.research_capture import capture_evidence

    batches = []

    def capture(batch):
        batches.append([item["sourceId"] for item in batch])
        return [fetch(item) for item in batch]

    catalog, coverage = capture_evidence(
        attach_source_ids(items),
        target,
        capture=capture,
        classify=classify_research_sources,
        limit=limit,
        corroborate=corroborate,
        method=method,
    )
    return batches, catalog, coverage


def test_shared_source_preserves_the_focuses_that_found_it(monkeypatch):
    generator = ThreatProfileGenerator.__new__(ThreatProfileGenerator)

    def request(**kwargs):
        return SimpleNamespace(
            content=[SimpleNamespace(type="text", text="Evidence")],
            web_search_sources=[{"url": "https://lab.org/atlas", "title": "Atlas"}],
            usage=SimpleNamespace(),
        )

    monkeypatch.setattr(generator, "_request_model", request)
    response = generator._research_evidence("Atlas")
    assert len(response.web_search_sources) == 1
    assert response.web_search_sources[0]["focusIndexes"] == [0, 1, 2]


def test_focus_and_publisher_balance_with_stable_ids_and_no_unneeded_followup():
    items = [candidate(i) for i in range(15)] + [
        candidate(16, 1, "defense.org"),
        candidate(17, 2, "advisories.org"),
        candidate(18, title="[Virtual Event] Atlas security advisory"),
    ]
    batches, catalog, coverage = run_capture(items, corroborate=False)
    assert len(batches) == 1
    assert set(batches[0][:3]) == {"S1", "S16", "S17"}
    assert [item["sourceId"] for item in catalog] == [f"S{i+1}" for i in range(len(items))]
    assert catalog[-1]["evidencePurpose"] == "excluded_non_operational"
    assert "S18" not in batches[0]
    assert coverage["distinctHosts"] == 3
    assert len(coverage["coveredFocuses"]) == 3
    assert coverage["remainingGaps"] == []
    assert coverage["followUpAttempts"] == 0


def test_relevance_primary_source_and_publisher_currency_break_ties():
    items = [
        candidate(1, title="Atlas republished security advisory", date="2026-06-01"),
        candidate(2, title="Unrelated security advisory", date="2026-06-01"),
        candidate(3, title="Atlas security advisory", date="2023-04-11"),
        candidate(4, title="Atlas security advisory", date="2026-04-11"),
        candidate(5, host="news.org", title="Atlas incident report", date="malformed"),
    ]
    batches, _, _ = run_capture(items)
    assert batches[0][:2] == ["S4", "S5"]


def test_followup_targets_gap_after_classification_even_if_other_focus_has_more_candidates():
    items = [candidate(i) for i in range(10)] + [
        candidate(11, 1, "defense.org"),
        *[candidate(i, 2, "reports.org") for i in range(12, 22)],
    ]

    def fetch(item):
        result = operational(item)
        if item["focusIndexes"] == [2] and int(item["sourceId"][1:]) <= 14:
            result["contentSnapshot"]["text"] += " Training exercise."
        return result

    batches, catalog, coverage = run_capture(items, fetch)
    assert len(batches) == 2
    assert all(catalog[int(sid[1:]) - 1]["focusIndexes"] == [2] for sid in batches[1])
    assert coverage["followUpAttempts"] == len(batches[1])
    assert "Activity and context" in coverage["coveredFocuses"]
    assert "Activity and context corroboration" in coverage["remainingGaps"]


def test_failed_snapshots_consume_budget_and_do_not_invent_coverage():
    items = [candidate(i, i % 3) for i in range(20)]
    batches, _, coverage = run_capture(items, lambda item: item)
    assert len(batches) == 2
    assert len(set(sum(batches, []))) == coverage["attempts"] == 12
    assert coverage["operationalSources"] == coverage["distinctHosts"] == 0
    assert coverage["coveredFocuses"] == []
    assert len(coverage["remainingGaps"]) >= 3


def test_deep_tries_another_host_even_when_initial_sources_span_all_searches():
    items = [candidate(i, i % 3, host=f"lab{i%3}.org") for i in range(9)]
    items += [candidate(i, i % 3, host="other.org", title="Atlas roundup") for i in range(9, 12)]
    batches, _, coverage = run_capture(items)
    assert len(batches) == 2
    assert coverage["followUpAttempts"] == 3
    assert coverage["remainingGaps"] == []


def test_selection_improves_on_first_twelve_for_a_skewed_search():
    items = [candidate(i) for i in range(15)] + [
        candidate(16, 1, "defense.org"),
        candidate(17, 2, "advisories.org"),
    ]
    first = classify_research_sources([operational(item) for item in items[:12]])
    baseline = {
        index
        for item in first
        if item["evidencePurpose"] == "operational"
        for index in item["focusIndexes"]
    }
    _, _, measured = run_capture(items)
    assert measured["attempts"] <= len(first)
    assert len(measured["coveredFocuses"]) == 3 > len(baseline) == 1
    assert "Detection and response corroboration" in measured["remainingGaps"]


def _shared_hits():
    return [{**candidate(i, host=f"lab{i}.org"), "focusIndexes": [0, 1, 2]} for i in range(8)]


@pytest.mark.parametrize("duplicate", ["redirect", "same_text"])
def test_repeated_snapshot_or_final_url_cannot_close_deep_corroboration_gap(duplicate):
    def fetch(item):
        if duplicate == "same_text":
            return operational(
                item, "Atlas malware attack. Network protocol, forensic detection, campaign."
            )
        result = operational(item)
        result["contentSnapshot"]["finalUrl"] = "https://www.origin.org/atlas"
        return result

    items = _shared_hits() + [candidate(10, 0, "second.org", title="Atlas roundup")]
    batches, catalog, coverage = run_capture(items, fetch)
    assert batches[1] == ["S9"]
    assert len(catalog) == coverage["operationalSources"] == 9
    assert coverage["distinctHosts"] == 1
    assert "Technical behavior corroboration" in coverage["remainingGaps"]
    assert coverage["questionSignals"] == [1, 1, 1]


def test_generic_snapshots_across_three_searches_do_not_answer_questions():
    def fetch(item):
        if item["sourceId"] == "S9":
            return operational(
                item, "Atlas malware forensic artifacts include persistent registry entries."
            )
        # Titles, a negative sentence and far-away text concerning a different subject are insufficient.
        return operational(
            item,
            f"Atlas malware attack {item['sourceId']}. Atlas does not use HTTP. "
            + "General advice. " * 60
            + "Other software uses HTTPS in a campaign.",
        )

    items = _shared_hits() + [
        candidate(9, 1, "ir.org", title="Atlas roundup of forensic artifacts")
    ]
    for item in items[:8]:
        item["title"] = "Atlas network protocol, forensic detection, campaign"
    batches, _, coverage = run_capture(items, fetch, corroborate=False)
    assert batches[1] == ["S9"]
    assert len(coverage["coveredFocuses"]) == 3
    assert coverage["questionSignals"] == [0, 1, 0]
    gaps = " ".join(coverage["remainingGaps"])
    assert "observed behavior" in gaps and "campaigns and sectors" in gaps
    assert "detections and mitigations" not in gaps


def test_unanswered_question_targets_its_search_when_all_searches_are_represented():
    def fetch(item):
        return operational(
            item,
            f"Atlas malware attack {item['sourceId']}. Network protocol and forensic artifacts.",
        )

    items = _shared_hits() + [
        candidate(9, 0, "other.org", title="Atlas roundup"),
        candidate(10, 2, "ir.org", title="Atlas roundup"),
    ]
    batches, _, coverage = run_capture(items, fetch, corroborate=False)
    assert batches[1] == ["S10"]
    assert coverage["questionSignals"] == [9, 9, 0]
    assert len(coverage["remainingGaps"]) == 1


@pytest.mark.parametrize(
    "target,passage,expected",
    [
        ("Alderstone compromise", "Alderstone reported HTTPS artifacts in a campaign.", [1, 1, 1]),
        ("ALDERSTONE security incident", "Alderstone reported a campaign.", [0, 0, 1]),
        ("North Vale data breach", "North Vale recorded forensic artifacts.", [0, 1, 0]),
        ("North Vale compromise", "North recorded forensic artifacts.", [0, 0, 0]),
        ("Alderstone compromise", "NotAlderstone reported a campaign.", [0, 0, 0]),
        ("Alderstone compromise", "Alderstone-labs reported a campaign.", [0, 0, 0]),
        ("Alderstone compromise", "Alderstone did not report a campaign.", [0, 0, 0]),
        (
            "Alderstone compromise",
            "Alderstone issued a notice. Elm reported a campaign.",
            [0, 0, 0],
        ),
        ("Alderstone compromise", "Alderstone.org describes another campaign.", [0, 0, 0]),
        ("account compromise", "Account logs included forensic artifacts.", [0, 0, 0]),
        ("supply chain attack", "Supply chain analysis reports a campaign.", [0, 0, 0]),
        ("ABC breach", "ABC reported a campaign.", [0, 0, 0]),
        ("ABC breach", "ABC breach forensic artifacts.", [0, 1, 0]),
        ("Alderstone connector", "Alderstone reported a campaign.", [0, 0, 0]),
    ],
)
def test_incident_signals_use_the_whole_distinct_name_only_for_nearby_cues(
    target, passage, expected
):
    _, catalog, coverage = run_capture(
        [candidate(1)],
        lambda item: operational(item, passage + " Malware detection."),
        target=target,
    )
    assert catalog[0]["evidencePurpose"] == "operational"
    assert coverage["questionSignals"] == expected


@pytest.mark.parametrize("limit", [6, 12])
def test_incident_signals_target_only_the_missing_question_within_budget(limit):
    initial_count = limit - limit // 3
    items = _shared_hits()[:initial_count] + [
        candidate(10, 0, "other.org", title="Roundup"),
        *[candidate(i, 2, "industry.org", title="Roundup") for i in range(11, 23)],
    ]
    batches, _, coverage = run_capture(
        items,
        lambda item: operational(
            item, f"Alderstone malware HTTPS forensic artifacts {item['sourceId']}."
        ),
        limit=limit,
        corroborate=False,
        target="Alderstone compromise",
    )
    assert len(batches) == 2
    assert f"S{initial_count + 1}" not in batches[1]
    assert coverage["followUpAttempts"] == limit // 3
    assert coverage["attempts"] == limit
    assert coverage["questionSignals"] == [limit, limit, 0]
    assert len(coverage["remainingGaps"]) == 2
    assert "topical cue" in coverage["remainingGaps"][0]
    assert "entity name alone" in coverage["remainingGaps"][1]


def test_approximate_match_note_does_not_drive_extra_fetches():
    items = _shared_hits()
    batches, _, coverage = run_capture(
        items,
        lambda item: operational(
            item, f"Alderstone malware HTTPS forensic artifacts in campaign {item['sourceId']}."
        ),
        limit=6,
        corroborate=False,
        target="Alderstone compromise",
    )
    assert len(batches) == 1
    assert coverage["questionSignals"] == [4, 4, 4]
    [note] = coverage["remainingGaps"]
    assert "entity name alone" in note and "verify" in note


@pytest.mark.parametrize(
    "text",
    [
        "Our team identified a security incident.",
        "Alderstone security incident response guide for customers.",
        "Alderstone incident response services.",
        "Alderstone detected a breach at Elmwood, our customer.",
        "Alderstone Help. We detected a security incident affecting Elmwood.",
        "Alderstone reported an incident involving a customer.",
        "Alderstone reported an incident at our client Elmwood.",
        "Alderstone help. How we can help you respond to a security incident.",
        "Alderstone team. Our response to the Elmwood breach.",
        "Alderstone support. " + "Other content. " * 64 + "We detected a security incident.",
    ],
)
def test_first_person_notices_require_local_entity_and_relevant_response(text):
    from src.core.research_capture import statement_candidates

    [source] = attach_source_ids([candidate(1, host="help.alderstone.org")])
    source = operational(source, text + " Malware mitigation.")
    source["contentSnapshot"]["finalUrl"] = source["url"]
    assert statement_candidates(classify_research_sources([source]), "Alderstone breach") == []


@pytest.mark.parametrize(
    "text",
    [
        "Alderstone identified a security incident affecting our systems.",
        "Alderstone detected a breach at Alderstone.",
        "Alderstone incident update for our customers.",
    ],
)
def test_incident_statements_keep_explicit_target_and_customer_updates(text):
    from src.core.research_capture import statement_candidates

    [source] = attach_source_ids([candidate(1, host="help.alderstone.org")])
    source = operational(source, text + " Malware mitigation.")
    source["contentSnapshot"]["finalUrl"] = source["url"]
    assert statement_candidates(classify_research_sources([source]), "Alderstone compromise") == [
        "S1"
    ]


def _incident_hits():
    return [{**item, "title": "Alderstone compromise incident report"} for item in _shared_hits()]


def _investigate(items, fetch, corroborate=True):
    return run_capture(
        items,
        fetch,
        target="Alderstone compromise",
        corroborate=corroborate,
        method=METHODS["dfir"],
    )


def test_thin_incident_signals_spend_only_the_reserved_attempts_on_relevant_new_hosts():
    def fetch(item):
        sid = item["sourceId"]
        if sid == "S8":
            return item
        if sid == "S1":
            return operational(
                item, "Alderstone malware forensic timeline includes logs of the incident."
            )
        return operational(item, f"Alderstone reported malware attack impact at site {sid}.")

    items = _incident_hits() + [
        candidate(8, 1, "archive.org", "Alderstone compromise mirror"),
        candidate(9, 1, "updates.org", "Elmwood breach detection and response"),
        candidate(10, 0, "lab0.org", "Alderstone compromise timeline"),
        candidate(11, 0, "audit.org", "Alderstone compromise timeline"),
        candidate(12, 1, "defense.org", "Alderstone breach detection"),
        candidate(13, 1, "response.org", "Alderstone incident containment"),
        candidate(14, 1, "forensics.org", "Alderstone compromise logs"),
        candidate(15, 1, "generic.org", "Alderstone compromise summary"),
    ]
    initial, _, before = _investigate(items[:8], fetch)
    assert before["questionSignals"] == [1, 1, 7]
    assert before["distinctHosts"] == 7
    batches, catalog, after = _investigate(items, fetch)
    assert batches[0] == initial[0]
    assert set(batches[1]) == {"S12", "S13", "S14", "S15"}
    assert len(batches) == 2
    assert after["attempts"] == 12 and after["followUpAttempts"] == 4
    assert after["questionSignals"] == [1, 1, 11]
    assert any("entity name alone" in gap for gap in after["remainingGaps"])
    assert catalog[7]["evidencePurpose"] != "operational"


@pytest.mark.parametrize("corroborate", [False, True])
def test_defensive_gap_uses_specific_title_across_searches_and_stops_when_covered(corroborate):
    items = _incident_hits() + [
        candidate(8, 2, "news.org", "Alderstone compromise impact"),
        candidate(9, 0, "ir.org", "Alderstone compromise containment"),
        candidate(10, 1, "different.org", "NotAlderstone compromise containment"),
        candidate(11, 1, "lab.org", "Alderstone compromise containment reprint"),
    ]

    def fetch(item):
        return operational(
            item,
            f"Alderstone compromise timeline records malware detection logs and impact {item['sourceId']}. "
            "Alderstone did not confirm containment.",
        )

    batches, _, coverage = _investigate(items, fetch, corroborate)
    assert batches[1] == ["S10"]
    assert coverage["questionSignals"] == [9, 9, 9]

    def complete(item):
        return operational(
            item,
            f"Alderstone compromise timeline records malware detection logs, containment and impact {item['sourceId']}.",
        )

    batches, _, coverage = _investigate(items, complete, corroborate)
    assert len(batches) == 1
    assert coverage["remainingGaps"] == []


@pytest.mark.parametrize("duplicate", ["text", "redirect", "host", "independent"])
def test_deep_corroborates_each_question_with_distinct_direct_matches(duplicate):
    items = _incident_hits() + [
        candidate(8, 0, "independent.org", "Alderstone compromise timeline"),
        candidate(9, 1, "other.org", "Alderstone compromise logs"),
    ]

    def fetch(item):
        sid = item["sourceId"]
        detail = "timeline" if sid in {"S1", "S2"} else "report"
        label = "S1" if duplicate == "text" and sid == "S2" else sid
        result = operational(
            item,
            f"Alderstone compromise {detail} includes malware detection logs, containment and impact {label}.",
        )
        if sid == "S2" and duplicate in {"redirect", "host"}:
            result["contentSnapshot"]["finalUrl"] = (
                items[0]["url"] if duplicate == "redirect" else "https://lab0.org/other"
            )
        return result

    batches, _, coverage = _investigate(items, fetch)
    if duplicate == "independent":
        assert coverage["followUpAttempts"] == 0
    else:
        assert batches[1] == ["S9"]
        assert coverage["questionSignals"][0] == (2 if duplicate == "host" else 1)
    assert len(_investigate(items, fetch, corroborate=False)[0]) == 1


def test_entity_only_followup_requires_a_useful_untried_destination():
    items = _incident_hits() + [
        candidate(8, 1, "news.org", "Elmwood incident detection"),
        candidate(9, 1, "reports.org", "Alderstone financial results"),
        candidate(10, 1, "other.org", "Alderstone breach response"),
        candidate(11, 1, "mirror.org", "Alderstone breach response reposted"),
    ]

    def fetch(item):
        result = operational(
            item,
            f"Alderstone reported malware forensic timeline, logs and impact {item['sourceId']}.",
        )
        if item["sourceId"] == "S1":
            result["contentSnapshot"]["finalUrl"] = items[10]["url"] + "/?utm_source=news"
        return result

    batches, _, coverage = _investigate(items, fetch)
    assert coverage["questionSignals"] == [8, 8, 8]
    assert len(batches) == 1
