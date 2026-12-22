"""Offline source selection and adaptive capture checks."""

from hashlib import sha256
from types import SimpleNamespace

import pytest

from src.core.evidence_admissibility import classify_research_sources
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


def run_capture(items, fetch=operational, limit=12, corroborate=True):
    from src.core.research_capture import capture_evidence

    batches = []

    def capture(batch):
        batches.append([item["sourceId"] for item in batch])
        return [fetch(item) for item in batch]

    catalog, coverage = capture_evidence(
        attach_source_ids(items),
        "Atlas",
        capture=capture,
        classify=classify_research_sources,
        limit=limit,
        corroborate=corroborate,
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
