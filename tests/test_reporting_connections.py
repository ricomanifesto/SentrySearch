"""Tests for 30-day sibling thread correlation and read-only dossier freshness advisories."""

from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
from typing import Any

import pytest

from src.api.contracts import (
    DossierFreshnessAdvisoryResponse,
    SiblingSeedItemRequest,
    SiblingSeedThreadReportResponse,
    SiblingSeedThreadResponse,
)
from src.core.reporting_connections import (
    CONNECTION_WINDOW_DAYS,
    EPISTEMIC_DISCLOSURE,
    EPISTEMIC_LABELS,
    GENERIC_SECURITY_TERMS,
    STOPWORDS,
    ConnectionAbstentionReason,
    ConnectionBasis,
    DossierFreshnessAdvisory,
    FreshnessAdvisoryStatus,
    SavedReportFreshnessSnapshot,
    SiblingSeedThread,
    SiblingSeedThreadReport,
    assess_report_freshness,
    correlate_sibling_seed_threads,
    evaluate_reporting_connection,
    extract_operational_indicators,
    extract_report_freshness_snapshot,
    normalize_reporting_url,
    render_sibling_seed_threads_prompt_block,
    serialize_freshness_advisory,
    serialize_sibling_seed_thread_report,
)
from src.core.workspace_context import (
    PriorWorkspaceReport,
    SeedRejectionReason,
    SiblingProducer,
    assess_report_freshness as ws_assess_report_freshness,
    build_prior_workspace_context,
    correlate_sibling_seed_threads as ws_correlate_sibling_seed_threads,
    render_sibling_seed_prompt_block,
    validate_sibling_seed_context,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
CONNECTIONS_CONTRACT_PATH = REPO_ROOT / "contracts" / "reporting-connections-v1.json"
CONNECTIONS_CONTRACT: dict[str, Any] = json.loads(
    CONNECTIONS_CONTRACT_PATH.read_text(encoding="utf-8")
)


# ---------------------------------------------------------------------------
# 1. Contract Conformance: reporting-connections-v1.json
# ---------------------------------------------------------------------------


def test_contract_constants_match_reporting_connections_v1() -> None:
    params = CONNECTIONS_CONTRACT["parameters"]
    norm = CONNECTIONS_CONTRACT["normalization_and_tokenization"]

    assert CONNECTION_WINDOW_DAYS == params["window_days"]
    assert EPISTEMIC_DISCLOSURE == params["epistemic_disclosure"]
    for basis_key, label in params["epistemic_labels"].items():
        assert EPISTEMIC_LABELS[ConnectionBasis(basis_key)] == label
    assert STOPWORDS == frozenset(norm["stopwords"])
    assert GENERIC_SECURITY_TERMS == frozenset(norm["generic_security_terms"])


@pytest.mark.parametrize(
    "vector",
    CONNECTIONS_CONTRACT["test_vectors"]["connected"],
    ids=lambda vector: vector["name"],
)
def test_reporting_connections_contract_connected_vectors(vector: dict[str, Any]) -> None:
    result = evaluate_reporting_connection(
        vector["source"],
        vector["target"],
        corpus_stats=vector.get("corpus_stats"),
    )
    expected = vector["expected"]

    assert result.connected is True
    assert result.basis == ConnectionBasis(expected["basis"])
    assert result.days_apart == expected["days_apart"]
    assert list(result.shared_terms) == expected["shared_terms"]
    assert (
        result.epistemic_label
        == CONNECTIONS_CONTRACT["parameters"]["epistemic_labels"][expected["basis"]]
    )
    required_corroborating = expected.get("required_corroborating_terms")
    if required_corroborating:
        assert set(required_corroborating).issubset(set(result.corroborating_terms))


@pytest.mark.parametrize(
    "vector",
    CONNECTIONS_CONTRACT["test_vectors"]["abstained"],
    ids=lambda vector: vector["name"],
)
def test_reporting_connections_contract_abstained_vectors(vector: dict[str, Any]) -> None:
    result = evaluate_reporting_connection(
        vector["source"],
        vector["target"],
        corpus_stats=vector.get("corpus_stats"),
    )
    expected = vector["expected"]

    assert result.connected is False
    assert result.basis is None
    assert result.abstention_reason == ConnectionAbstentionReason(expected["reason"])


def test_normalize_reporting_url_strips_default_ports_and_fragments() -> None:
    assert (
        normalize_reporting_url(" HTTPS://NEWS.EXAMPLE.ORG:443/2026/12/initial-report#details ")
        == "https://news.example.org/2026/12/initial-report"
    )
    assert (
        normalize_reporting_url("HTTP://VENDOR.NET:80/advisory?b=2&utm_source=feed&a=1#top")
        == "http://vendor.net/advisory?a=1&b=2"
    )
    assert (
        normalize_reporting_url("https://vendor.net:8443/advisory")
        == "https://vendor.net:8443/advisory"
    )


# ---------------------------------------------------------------------------
# 2. Deterministic Operational Indicator Extraction
# ---------------------------------------------------------------------------


def test_extract_operational_indicators_admits_public_unicast_and_rejects_special_use() -> None:
    sha256_sample = "4a8f" * 16
    text = (
        "Observed callbacks to 170.39.226.219 and cdn.malicious-relay.net "
        f"with payload hash {sha256_sample}. "
        "Ignore RFC1918 10.0.0.5, 172.16.0.12, 192.168.1.1, "
        "RFC5737 192.0.2.10, 198.51.100.7, 203.0.113.42, "
        "loopback 127.0.0.1, link-local 169.254.169.254, "
        "CGNAT 100.64.0.1, reserved example.com, news.example.org, "
        "brand GL.iNet, and files beacon.dll report.pdf index.html."
    )

    indicators = extract_operational_indicators(
        text,
        source_url="https://vendor-sec.org/reports/glinet",
    )

    assert "170.39.226.219" in indicators
    assert "cdn.malicious-relay.net" in indicators
    assert sha256_sample in indicators
    for forbidden in (
        "10.0.0.5",
        "172.16.0.12",
        "192.168.1.1",
        "192.0.2.10",
        "198.51.100.7",
        "203.0.113.42",
        "127.0.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "example.com",
        "news.example.org",
        "gl.inet",
        "GL.iNet",
        "beacon.dll",
        "report.pdf",
        "index.html",
        "vendor-sec.org",
    ):
        assert forbidden not in indicators


# ---------------------------------------------------------------------------
# 3. 30-Day Sibling Seed Thread Correlation
# ---------------------------------------------------------------------------


def _glinet_seed_payloads(*, include_shared_ip: bool = False) -> list[dict[str, Any]]:
    ip_day0 = (
        " Researchers observed C2 reverse-shell traffic to 170.39.226.219."
        if include_shared_ip
        else ""
    )
    ip_day13 = (
        " The connections used 170.39.226.219, previously flagged as suspicious."
        if include_shared_ip
        else ""
    )
    return [
        {
            "producer": "sentrydigest",
            "source_url": "https://sec-news.org/2026/11/hackers-exploit-glinet-cloud-flaw",
            "title": "Hackers exploit GL.iNet cloud flaw to infect routers, KVM devices",
            "summary": (
                "GL.iNet confirmed hackers exploited its GoodCloud remote management service "
                "to install malware and reverse shells on customer routers and KVM devices."
                + ip_day0
            ),
            "reporting_fragment": "reporting-a1b2c3d4e5f6",
            "published_at": "2026-11-22T18:45:37Z",
        },
        {
            "producer": "grcinsight",
            "source_url": "https://advisories.vendorwatch.net/2026/11/glinet-goodcloud-exposure",
            "title": "GLiNet GoodCloud exposure drives router compromise risk",
            "summary": (
                "Risk briefing covering GL.iNet GoodCloud remote management compromise "
                "affecting enterprise routers and KVM devices."
            ),
            "published_at": "2026-11-23T09:04:08Z",
        },
        {
            "producer": "sentryinsight",
            "source_url": "https://sec-news.org/2026/12/glinet-admits-reverse-shells-breach-response",
            "title": "GL.iNet admits using reverse shells on routers during breach response",
            "summary": (
                "GL.iNet confirmed it initiated unannounced root reverse-shell connections to "
                "customer routers during breach response." + ip_day13
            ),
            "published_at": "2026-12-05T15:05:15Z",
        },
    ]


def test_correlate_sibling_seed_threads_links_13d_glinet_progression_across_producers() -> None:
    bundle = validate_sibling_seed_context(_glinet_seed_payloads(include_shared_ip=False))
    assert len(bundle.admitted) == 3

    report = correlate_sibling_seed_threads(bundle)

    assert isinstance(report, SiblingSeedThreadReport)
    assert report.orientation_only is True
    assert report.admissible_as_direct_evidence is False
    assert report.requires_live_snapshot_capture is True
    assert report.unclustered_seeds == ()
    assert len(report.threads) == 1

    thread = report.threads[0]
    assert isinstance(thread, SiblingSeedThread)
    assert thread.orientation_only is True
    assert thread.admissible_as_direct_evidence is False
    assert thread.requires_live_snapshot_capture is True
    assert thread.days_span == 13
    assert set(thread.producers) == {
        SiblingProducer.SENTRYDIGEST,
        SiblingProducer.GRCINSIGHT,
        SiblingProducer.SENTRYINSIGHT,
    }
    # Chronological order: Nov 22 -> Nov 23 -> Dec 5
    assert [seed.published_at for seed in thread.seeds] == [
        "2026-11-22T18:45:37+00:00",
        "2026-11-23T09:04:08+00:00",
        "2026-12-05T15:05:15+00:00",
    ]
    assert ConnectionBasis.INFERRED_30D_THREAD in thread.bases
    assert "GL.iNet" in thread.shared_terms
    assert any(edge.days_apart == 13 for edge in thread.edges)

    # Order-independence: reversed input yields identical thread report.
    reversed_bundle = validate_sibling_seed_context(
        list(reversed(_glinet_seed_payloads(include_shared_ip=False)))
    )
    reversed_report = correlate_sibling_seed_threads(reversed_bundle)
    assert reversed_report == report

    # Serialization validates cleanly against read-only API contract models.
    serialized = serialize_sibling_seed_thread_report(report)
    for raw_thread in serialized["threads"]:
        validated_model = SiblingSeedThreadResponse.model_validate(raw_thread)
        assert validated_model.orientation_only is True
        assert validated_model.admissible_as_direct_evidence is False
        assert validated_model.requires_live_snapshot_capture is True


def test_correlate_sibling_seed_threads_supports_all_four_explicit_bases() -> None:
    bundle = validate_sibling_seed_context(
        [
            # Pair 1: same_cve on same day (Δt = 0) across distinct URLs
            {
                "producer": "sentrydigest",
                "source_url": "https://sec-news.org/cve-2026-55555-initial",
                "title": "Critical flaw CVE-2026-55555 under exploitation",
                "cve_ids": ["CVE-2026-55555"],
                "published_at": "2026-12-01T08:00:00Z",
            },
            {
                "producer": "grcinsight",
                "source_url": "https://advisories.vendorwatch.net/cve-2026-55555-governance",
                "title": "Board risk note for active exploitation",
                "summary": "Tracks remediation timelines for cve-2026-55555 across edge gateways.",
                "published_at": "2026-12-01T16:00:00Z",
            },
            # Pair 2: cites_prior_source via referenced_urls and reporting_fragment
            {
                "producer": "sentrydigest",
                "source_url": "https://sec-news.org/2026/11/initial-outage-report",
                "title": "Unexplained outage hits regional telemetry nodes",
                "summary": "Operators investigate unexpected service disruption.",
                "reporting_fragment": "reporting-123456789abc",
                "published_at": "2026-11-18T10:00:00Z",
            },
            {
                "producer": "sentryinsight",
                "source_url": "https://threat-desk.org/2026/11/followup-root-cause",
                "title": "Post-incident root-cause review published",
                "summary": "Follows up on reporting-123456789abc with technical timeline.",
                "referenced_urls": ["https://sec-news.org/2026/11/initial-outage-report#section-2"],
                "published_at": "2026-11-25T10:00:00Z",
            },
            # Pair 3: shared_indicator via global public-unicast IPv4
            {
                "producer": "sentrydigest",
                "source_url": "https://sec-news.org/2026/11/unattributed-callbacks",
                "title": "Unattributed callbacks observed from embedded hosts",
                "summary": "Passive DNS logged outbound shells to 170.39.226.219.",
                "published_at": "2026-11-22T12:00:00Z",
            },
            {
                "producer": "sentryinsight",
                "source_url": "https://threat-desk.org/2026/12/vendor-shell-disclosure",
                "title": "Hardware maker acknowledges diagnostic shell infrastructure",
                "summary": "Statement confirms 170.39.226.219 belonged to incident response team.",
                "published_at": "2026-12-05T12:00:00Z",
            },
        ]
    )

    report = correlate_sibling_seed_threads(bundle)
    assert len(report.threads) == 3

    bases_by_thread = {thread.bases[0]: thread for thread in report.threads}
    assert ConnectionBasis.SAME_CVE in bases_by_thread
    assert bases_by_thread[ConnectionBasis.SAME_CVE].days_span == 0
    assert bases_by_thread[ConnectionBasis.SAME_CVE].shared_terms == ("CVE-2026-55555",)

    assert ConnectionBasis.CITES_PRIOR_SOURCE in bases_by_thread
    assert bases_by_thread[ConnectionBasis.CITES_PRIOR_SOURCE].days_span == 7

    assert ConnectionBasis.SHARED_INDICATOR in bases_by_thread
    assert bases_by_thread[ConnectionBasis.SHARED_INDICATOR].days_span == 13
    assert bases_by_thread[ConnectionBasis.SHARED_INDICATOR].shared_terms == ("170.39.226.219",)


def test_correlate_sibling_seed_threads_abstains_on_over_30d_generic_private_ip_and_undated() -> (
    None
):
    bundle = validate_sibling_seed_context(
        [
            # > 30 days apart (31 days) even with same CVE
            {
                "producer": "sentrydigest",
                "source_url": "https://sec-news.org/old-cve",
                "title": "Initial CVE-2026-90001 advisory",
                "cve_ids": ["CVE-2026-90001"],
                "published_at": "2026-11-05T12:00:00Z",
            },
            {
                "producer": "sentryinsight",
                "source_url": "https://threat-desk.org/new-cve",
                "title": "Late CVE-2026-90001 telemetry",
                "cve_ids": ["CVE-2026-90001"],
                "published_at": "2026-12-06T12:00:00Z",
            },
            # Generic security terms + RFC1918 / RFC5737 IPs only
            {
                "producer": "sentrydigest",
                "source_url": "https://sec-news.org/generic-a",
                "title": "Hackers exploit cloud flaw on routers and devices",
                "summary": "Malware reverse shells observed on 192.168.1.10 and 192.0.2.5.",
                "published_at": "2026-11-24T12:00:00Z",
            },
            {
                "producer": "grcinsight",
                "source_url": "https://advisories.vendorwatch.net/generic-b",
                "title": "Security breach response for router vulnerability",
                "summary": "Customers patched flaw affecting 192.168.1.10 and 192.0.2.5.",
                "published_at": "2026-12-01T12:00:00Z",
            },
            # Undated seed (cannot verify 30-day window -> must abstain)
            {
                "producer": "sentryinsight",
                "source_url": "https://threat-desk.org/undated-cve",
                "title": "Undated note mentioning CVE-2026-90001",
                "cve_ids": ["CVE-2026-90001"],
            },
        ]
    )

    report = correlate_sibling_seed_threads(bundle)
    assert report.threads == ()
    assert report.edges == ()
    assert len(report.unclustered_seeds) == 5


def test_correlate_sibling_seed_threads_prevents_over_30d_transitive_chaining() -> None:
    bundle = validate_sibling_seed_context(
        [
            {
                "producer": "sentrydigest",
                "source_url": "https://sec-news.org/day-0",
                "title": "Day 0 CVE-2026-44444 disclosure",
                "cve_ids": ["CVE-2026-44444"],
                "published_at": "2026-10-20T12:00:00Z",
            },
            {
                "producer": "sentryinsight",
                "source_url": "https://threat-desk.org/day-20",
                "title": "Day 20 CVE-2026-44444 follow-up",
                "cve_ids": ["CVE-2026-44444"],
                "published_at": "2026-11-09T12:00:00Z",
            },
            {
                "producer": "grcinsight",
                "source_url": "https://advisories.vendorwatch.net/day-40",
                "title": "Day 40 CVE-2026-44444 governance recap",
                "cve_ids": ["CVE-2026-44444"],
                "published_at": "2026-11-29T12:00:00Z",
            },
        ]
    )

    report = correlate_sibling_seed_threads(bundle)
    assert len(report.threads) == 1
    assert len(report.threads[0].seeds) == 2
    assert report.threads[0].days_span == 20
    assert all(thread.days_span <= 30 for thread in report.threads)


def test_sibling_seed_thread_dataclasses_enforce_fail_closed_invariants() -> None:
    bundle = validate_sibling_seed_context(_glinet_seed_payloads(include_shared_ip=False))
    seed = bundle.admitted[0]

    with pytest.raises(ValueError):
        SiblingSeedThread(
            thread_id="thread-000000000001",
            seeds=(seed,),
            edges=(),
            producers=(seed.producer,),
            bases=(),
            shared_terms=(),
            earliest_published_at=seed.published_at,
            latest_published_at=seed.published_at,
            days_span=0,
            admissible_as_direct_evidence=True,
        )
    with pytest.raises(ValueError):
        SiblingSeedThread(
            thread_id="thread-000000000001",
            seeds=(seed,),
            edges=(),
            producers=(seed.producer,),
            bases=(),
            shared_terms=(),
            earliest_published_at=seed.published_at,
            latest_published_at=seed.published_at,
            days_span=0,
            orientation_only=False,
        )
    with pytest.raises(ValueError):
        SiblingSeedThread(
            thread_id="thread-000000000001",
            seeds=(seed,),
            edges=(),
            producers=(seed.producer,),
            bases=(),
            shared_terms=(),
            earliest_published_at=seed.published_at,
            latest_published_at=seed.published_at,
            days_span=0,
            requires_live_snapshot_capture=False,
        )
    with pytest.raises(ValueError):
        SiblingSeedThreadReport(
            threads=(),
            unclustered_seeds=(),
            edges=(),
            admissible_as_direct_evidence=True,
        )


def test_render_sibling_seed_prompt_block_includes_threads_when_correlated_and_stays_clean() -> (
    None
):
    bundle = validate_sibling_seed_context(_glinet_seed_payloads(include_shared_ip=False))
    rendered = render_sibling_seed_prompt_block(bundle)
    assert "BEGIN SIBLING SEED ORIENTATION JSON" in rendered
    assert "BEGIN SIBLING SEED 30-DAY THREAD ORIENTATION JSON" in rendered
    assert "inferred_30d_thread" in rendered
    assert "GL.iNet" in rendered
    assert "never admissible as direct evidence" in rendered.lower()
    assert "\u2014" not in rendered

    report = correlate_sibling_seed_threads(bundle)
    thread_block = render_sibling_seed_threads_prompt_block(report)
    assert "ORIENTATION ONLY" in thread_block
    assert "\u2014" not in thread_block


# ---------------------------------------------------------------------------
# 4. Read-Only 30-Day Post-Vintage Dossier Freshness Advisories
# ---------------------------------------------------------------------------


def _saved_glinet_report_record() -> dict[str, Any]:
    return {
        "id": "rep-glinet-nov22",
        "tool_name": "GL.iNet GoodCloud",
        "category": "exposed_technology",
        "created_at": "2026-11-22T20:00:00Z",
        "status": "completed",
        "generation_stage": "completed",
        "evaluation_status": "completed",
        "evaluation_verdict": "pass",
        "analyst_disposition": "accepted",
        "evidence_admissibility_status": "passed",
        "claim_attribution_status": "attributed",
        "eligible_for_handoff": True,
        "web_sources": [
            {
                "source_id": "S1",
                "title": "Hackers exploit GL.iNet cloud flaw to infect routers, KVM devices",
                "url": "https://sec-news.org/2026/11/hackers-exploit-glinet-cloud-flaw",
                "evidence_purpose": "operational",
                "evidence_disposition": "admitted",
                "evidence_snapshot_status": "captured",
            }
        ],
        "threat_data": {
            "toolOverview": {
                "description": (
                    "Remote management service exploited to deploy malware and reverse shells "
                    "on GL.iNet routers and KVM devices."
                )
            },
            "detectionAndMitigation": {
                "iocs": {
                    "ips": [
                        {"value": "170.39.226.219"},
                        {"value": "192.168.1.1"},
                    ],
                    "domains": [{"value": "c2.goodcloud-abuse.net"}],
                    "hashes": [],
                }
            },
        },
    }


def test_freshness_advisory_detects_day13_glinet_ioc_overlap_without_mutating_report() -> None:
    raw_report = _saved_glinet_report_record()
    original_snapshot = deepcopy(raw_report)

    bundle = validate_sibling_seed_context(
        [
            # Day 0 source already cited in verified_source_urls -> must abstain
            {
                "producer": "sentrydigest",
                "source_url": "https://sec-news.org/2026/11/hackers-exploit-glinet-cloud-flaw",
                "title": "Hackers exploit GL.iNet cloud flaw to infect routers, KVM devices",
                "published_at": "2026-11-23T01:00:00Z",
            },
            # Day 13 development with IoC attribution collision on 170.39.226.219
            {
                "producer": "sentrydigest",
                "source_url": "https://sec-news.org/2026/12/glinet-admits-reverse-shells-breach-response",
                "title": "GL.iNet admits using reverse shells on routers during breach response",
                "summary": (
                    "GL.iNet confirmed it initiated unannounced root reverse-shell connections "
                    "from 170.39.226.219 to customer routers during breach response."
                ),
                "published_at": "2026-12-05T15:05:15Z",
            },
            # Day 13 GRCInsight follow-up without IP (connects via inferred_30d_thread on GL.iNet)
            {
                "producer": "grcinsight",
                "source_url": "https://advisories.vendorwatch.net/2026/12/glinet-disclosure-governance",
                "title": "GL.iNet breach-response shell disclosure raises vendor-access governance questions",
                "summary": "Unannounced remote root shells on customer routers require policy review.",
                "published_at": "2026-12-05T18:00:00Z",
            },
        ]
    )

    advisory = assess_report_freshness(raw_report, bundle)

    # Strictly read-only: saved report record was NEVER mutated.
    assert raw_report == original_snapshot
    assert isinstance(advisory, DossierFreshnessAdvisory)
    assert advisory.read_only is True
    assert advisory.mutates_saved_report is False
    assert advisory.orientation_only is True
    assert advisory.admissible_as_direct_evidence is False
    assert advisory.requires_live_snapshot_capture is True
    assert advisory.status is FreshnessAdvisoryStatus.REVIEW_RECOMMENDED
    assert advisory.review_recommended is True
    assert advisory.report_id == "rep-glinet-nov22"
    assert advisory.tool_name == "GL.iNet GoodCloud"
    assert advisory.preserved_report_status == "completed"
    assert advisory.preserved_evaluation_verdict == "pass"
    assert advisory.preserved_analyst_disposition == "accepted"

    # Already-cited Day 0 source excluded; both Day 13 developments surfaced.
    assert len(advisory.matches) == 2

    # Highest-priority match is shared_indicator on 170.39.226.219 (also matching GL.iNet thread).
    ioc_match = advisory.matches[0]
    assert ioc_match.basis is ConnectionBasis.SHARED_INDICATOR
    assert ConnectionBasis.INFERRED_30D_THREAD in ioc_match.matched_bases
    assert ioc_match.days_after_report == 13
    assert ioc_match.shared_terms == ("170.39.226.219",)
    assert "170.39.226.219" in ioc_match.reason
    assert "\u2014" not in ioc_match.reason

    # Second match is inferred_30d_thread on GL.iNet.
    thread_match = advisory.matches[1]
    assert thread_match.basis is ConnectionBasis.INFERRED_30D_THREAD
    assert thread_match.days_after_report == 13
    assert "GL.iNet" in thread_match.shared_terms

    # Serializes cleanly against read-only API contract.
    serialized = serialize_freshness_advisory(advisory)
    validated = DossierFreshnessAdvisoryResponse.model_validate(serialized)
    assert validated.read_only is True
    assert validated.mutates_saved_report is False
    assert validated.admissible_as_direct_evidence is False


def test_freshness_advisory_supports_cites_prior_source_and_same_cve_and_prior_report_input() -> (
    None
):
    prior = PriorWorkspaceReport(
        report_id="rep-prior-1",
        tool_name="TeamCity On-Premises",
        category="exposed_technology",
        created_at="2026-12-01T10:00:00+00:00",
        verified_source_urls=("https://advisories.vendorwatch.net/2026/12/teamcity-initial",),
    )
    snapshot = SavedReportFreshnessSnapshot(
        report_id=prior.report_id,
        tool_name=prior.tool_name,
        created_at=prior.created_at,
        verified_source_urls=prior.verified_source_urls,
        cve_ids=("CVE-2026-136858",),
    )

    bundle = validate_sibling_seed_context(
        [
            {
                "producer": "sentrydigest",
                "source_url": "https://sec-news.org/2026/12/teamcity-cve-exploit",
                "title": "Active exploitation of CVE-2026-136858",
                "cve_ids": ["CVE-2026-136858"],
                "published_at": "2026-12-04T10:00:00Z",
            },
            {
                "producer": "sentryinsight",
                "source_url": "https://threat-desk.org/2026/12/root-cause-followup",
                "title": "Follow-up technical analysis published",
                "summary": "Expands on the earlier disclosure.",
                "referenced_urls": [
                    "HTTPS://ADVISORIES.VENDORWATCH.NET:443/2026/12/teamcity-initial#summary"
                ],
                "published_at": "2026-12-05T10:00:00Z",
            },
        ]
    )

    advisory = assess_report_freshness(snapshot, bundle)
    assert advisory.review_recommended is True
    assert [match.basis for match in advisory.matches] == [
        ConnectionBasis.SAME_CVE,
        ConnectionBasis.CITES_PRIOR_SOURCE,
    ]
    assert advisory.matches[0].days_after_report == 3
    assert advisory.matches[1].days_after_report == 4

    # Also accepts PriorWorkspaceReport directly.
    prior_advisory = assess_report_freshness(prior, bundle)
    assert prior_advisory.review_recommended is True
    assert any(
        match.basis is ConnectionBasis.CITES_PRIOR_SOURCE for match in prior_advisory.matches
    )


def test_freshness_advisory_abstains_on_older_over_30d_already_cited_and_generic_seeds() -> None:
    snapshot = SavedReportFreshnessSnapshot(
        report_id="rep-glinet-nov22",
        tool_name="GL.iNet GoodCloud",
        created_at="2026-11-22T18:00:00Z",
        verified_source_urls=("https://sec-news.org/2026/11/hackers-exploit-glinet-cloud-flaw",),
        operational_indicators=("170.39.226.219",),
    )

    bundle = validate_sibling_seed_context(
        [
            # Older than report
            {
                "producer": "sentrydigest",
                "source_url": "https://sec-news.org/2026/11/earlier-glinet-note",
                "title": "GL.iNet router advisory",
                "summary": "Mentions 170.39.226.219 before report creation.",
                "published_at": "2026-11-22T12:00:00Z",
            },
            # Exact same timestamp (not strictly newer)
            {
                "producer": "sentrydigest",
                "source_url": "https://sec-news.org/2026/11/same-time-glinet",
                "title": "GL.iNet router alert",
                "summary": "Simultaneous mention of 170.39.226.219.",
                "published_at": "2026-11-22T18:00:00Z",
            },
            # > 30 days after report (31 days)
            {
                "producer": "sentryinsight",
                "source_url": "https://threat-desk.org/2026/12/day31-glinet",
                "title": "GL.iNet reverse shell retrospective",
                "summary": "References 170.39.226.219 31 days after report.",
                "published_at": "2026-12-23T18:00:00Z",
            },
            # Already cited in verified_source_urls (different query/scheme/fragment)
            {
                "producer": "grcinsight",
                "source_url": "http://sec-news.org/2026/11/hackers-exploit-glinet-cloud-flaw/?utm_source=digest#top",
                "title": "Hackers exploit GL.iNet cloud flaw to infect routers, KVM devices",
                "summary": "Same source URL already cited.",
                "published_at": "2026-11-25T10:00:00Z",
            },
            # Generic security terms only + RFC1918 IP
            {
                "producer": "sentrydigest",
                "source_url": "https://sec-news.org/2026/12/generic-router-flaw",
                "title": "Hackers exploit cloud flaw to install malware on routers and devices",
                "summary": "Reverse shells and breach response noted for 192.168.1.1.",
                "published_at": "2026-12-05T15:00:00Z",
            },
            # Non-security corporate announcement for another vendor / uncorroborated
            {
                "producer": "grcinsight",
                "source_url": "https://advisories.vendorwatch.net/2026/12/glinet-hq-relocation",
                "title": "GL.iNet opens new regional office",
                "summary": "Company celebrates expansion into new headquarters building.",
                "published_at": "2026-12-05T16:00:00Z",
            },
            # Undated seed
            {
                "producer": "sentryinsight",
                "source_url": "https://threat-desk.org/undated-glinet",
                "title": "GL.iNet reverse shells on routers",
                "summary": "Mentions 170.39.226.219 without publication timestamp.",
            },
        ]
    )

    advisory = assess_report_freshness(snapshot, bundle)
    assert advisory.status is FreshnessAdvisoryStatus.CURRENT
    assert advisory.review_recommended is False
    assert advisory.matches == ()


def test_freshness_advisory_enforces_fail_closed_invariants() -> None:
    with pytest.raises(ValueError):
        DossierFreshnessAdvisory(
            report_id="rep-1",
            tool_name="GL.iNet GoodCloud",
            report_vintage_at="2026-11-22T18:00:00+00:00",
            status=FreshnessAdvisoryStatus.CURRENT,
            review_recommended=False,
            matches=(),
            summary="No developments.",
            read_only=False,
        )
    with pytest.raises(ValueError):
        DossierFreshnessAdvisory(
            report_id="rep-1",
            tool_name="GL.iNet GoodCloud",
            report_vintage_at="2026-11-22T18:00:00+00:00",
            status=FreshnessAdvisoryStatus.CURRENT,
            review_recommended=False,
            matches=(),
            summary="No developments.",
            mutates_saved_report=True,
        )
    with pytest.raises(ValueError):
        DossierFreshnessAdvisory(
            report_id="rep-1",
            tool_name="GL.iNet GoodCloud",
            report_vintage_at="2026-11-22T18:00:00+00:00",
            status=FreshnessAdvisoryStatus.CURRENT,
            review_recommended=False,
            matches=(),
            summary="No developments.",
            admissible_as_direct_evidence=True,
        )


def test_extract_report_freshness_snapshot_excludes_private_and_doc_ips() -> None:
    record = _saved_glinet_report_record()
    snapshot = extract_report_freshness_snapshot(record)

    assert snapshot.report_id == "rep-glinet-nov22"
    assert snapshot.tool_name == "GL.iNet GoodCloud"
    assert "170.39.226.219" in snapshot.operational_indicators
    assert "c2.goodcloud-abuse.net" in snapshot.operational_indicators
    assert "192.168.1.1" not in snapshot.operational_indicators


def test_sibling_seed_item_request_accepts_optional_referenced_urls() -> None:
    req = SiblingSeedItemRequest(
        source_app="sentrydigest",
        url="https://sec-news.org/followup",
        referenced_urls=["https://sec-news.org/initial"],
    )
    assert req.referenced_urls == ["https://sec-news.org/initial"]


def test_validate_sibling_seeds_rejects_unsafe_referenced_urls_fail_closed() -> None:
    bundle = validate_sibling_seed_context(
        [
            {
                "producer": "sentrydigest",
                "source_url": "https://sec-news.org/valid-1",
                "referenced_urls": ["http://127.0.0.1/internal"],
            },
            {
                "producer": "sentrydigest",
                "source_url": "https://sec-news.org/valid-2",
                "referenced_urls": ["https://user:pass@sec-news.org/initial"],
            },
            {
                "producer": "sentrydigest",
                "source_url": "https://sec-news.org/valid-3",
                "referenced_urls": ["https://sec-news.org/%5Bvirtual%20event%5D"],
            },
            {
                "producer": "sentrydigest",
                "source_url": "https://sec-news.org/valid-4",
                "referenced_urls": "https://sec-news.org/not-a-list",
            },
        ]
    )
    assert bundle.admitted == ()
    assert [item.reason for item in bundle.rejected] == [
        SeedRejectionReason.UNSAFE_HOST,
        SeedRejectionReason.CREDENTIALED_URL,
        SeedRejectionReason.PROMOTION_MARKER,
        SeedRejectionReason.INVALID_RECORD,
    ]


def test_shared_indicator_domain_hash_and_inline_citation_across_threads_and_freshness() -> None:
    sha256_ioc = "9f8e7d6c" * 8
    bundle = validate_sibling_seed_context(
        [
            # Fragment-only citation (no referenced_urls)
            {
                "producer": "sentrydigest",
                "source_url": "https://sec-news.org/2026/11/frag-initial",
                "title": "Initial operational bulletin on regional outage",
                "reporting_fragment": "reporting-abcdef012345",
                "published_at": "2026-11-10T10:00:00Z",
            },
            {
                "producer": "grcinsight",
                "source_url": "https://advisories.vendorwatch.net/2026/11/frag-followup",
                "title": "Governance memo on service continuity",
                "summary": "Continues analysis from reporting-abcdef012345.",
                "published_at": "2026-11-15T10:00:00Z",
            },
            # Domain + SHA-256 indicator overlap
            {
                "producer": "sentrydigest",
                "source_url": "https://sec-news.org/2026/11/payload-sighting",
                "title": "New loader beacon captured in telemetry",
                "summary": f"Dropper contacts c2.goodcloud-abuse.net with sha256 {sha256_ioc}.",
                "published_at": "2026-11-22T12:00:00Z",
            },
            {
                "producer": "sentryinsight",
                "source_url": "https://threat-desk.org/2026/12/infrastructure-update",
                "title": "Follow-up telemetry on observed infrastructure",
                "summary": f"Sample {sha256_ioc} resolved c2.goodcloud-abuse.net during response.",
                "published_at": "2026-12-02T12:00:00Z",
            },
        ]
    )

    thread_report = ws_correlate_sibling_seed_threads(bundle)
    assert len(thread_report.threads) == 2
    serialized_report = serialize_sibling_seed_thread_report(thread_report)
    validated_report = SiblingSeedThreadReportResponse.model_validate(serialized_report)
    assert validated_report.admissible_as_direct_evidence is False

    bases = {thread.bases[0]: thread for thread in thread_report.threads}
    assert bases[ConnectionBasis.CITES_PRIOR_SOURCE].shared_terms == ("reporting-abcdef012345",)
    assert set(bases[ConnectionBasis.SHARED_INDICATOR].shared_terms) == {
        "c2.goodcloud-abuse.net",
        sha256_ioc,
    }

    # Inline URL citation + domain/hash freshness matching against saved report snapshot
    snapshot = SavedReportFreshnessSnapshot(
        report_id="rep-ioc-1",
        tool_name="GoodCloud Loader",
        created_at="2026-11-22T10:00:00Z",
        verified_source_urls=("https://sec-news.org/2026/11/frag-initial",),
        operational_indicators=(sha256_ioc, "c2.goodcloud-abuse.net"),
    )
    inline_cite_bundle = validate_sibling_seed_context(
        [
            {
                "producer": "sentryinsight",
                "source_url": "https://threat-desk.org/2026/11/inline-cite-followup",
                "title": "Updated timeline published",
                "summary": "See earlier report at https://sec-news.org/2026/11/frag-initial for baseline.",
                "published_at": "2026-11-26T10:00:00Z",
            },
            {
                "producer": "sentrydigest",
                "source_url": "https://sec-news.org/2026/12/hash-reattribution",
                "title": "Attribution update on observed payload",
                "summary": f"Researchers revisited {sha256_ioc} and c2.goodcloud-abuse.net.",
                "published_at": "2026-12-03T10:00:00Z",
            },
        ]
    )
    advisory = ws_assess_report_freshness(snapshot, inline_cite_bundle)
    assert [match.basis for match in advisory.matches] == [
        ConnectionBasis.CITES_PRIOR_SOURCE,
        ConnectionBasis.SHARED_INDICATOR,
    ]


def test_inferred_30d_thread_accepts_two_shared_distinctive_anchors_with_one_in_title() -> None:
    result = evaluate_reporting_connection(
        {
            "url": "https://sec-news.org/2026/12/goodcloud-audit",
            "published_at": "2026-12-04T12:00:00Z",
            "title": "GoodCloud telemetry audit highlights remote access findings",
            "summary": "Engineers at GL.iNet published diagnostic details.",
        },
        {
            "url": "https://threat-desk.org/2026/11/glinet-disclosure",
            "published_at": "2026-11-23T12:00:00Z",
            "title": "GL.iNet publishes remote access advisory",
            "summary": "Affected deployments rely on GoodCloud.",
        },
    )
    assert result.connected is True
    assert result.basis is ConnectionBasis.INFERRED_30D_THREAD
    assert result.days_apart == 11
    assert set(result.shared_terms) == {"GL.iNet", "GoodCloud"}


def test_freshness_advisory_boundaries_vintage_timestamp_and_prior_workspace_handoff() -> None:
    # Exact 30-day boundary connects; 30d + 1s abstains; same-day +2h connects (days_after=0).
    snapshot = SavedReportFreshnessSnapshot(
        report_id="rep-boundary",
        tool_name="GL.iNet GoodCloud",
        created_at="2026-11-05T12:00:00Z",
        evaluated_at="2026-11-06T12:00:00Z",
        operational_indicators=("170.39.226.219",),
    )
    bundle = validate_sibling_seed_context(
        [
            # Between created_at and evaluated_at -> older than evaluation vintage -> must abstain
            {
                "producer": "sentrydigest",
                "source_url": "https://sec-news.org/pre-eval",
                "title": "GL.iNet router alert",
                "summary": "Mentions 170.39.226.219 before evaluation vintage.",
                "published_at": "2026-11-06T08:00:00Z",
            },
            # Same day, 2 hours after evaluated_at -> connects with days_after_report=0
            {
                "producer": "sentrydigest",
                "source_url": "https://sec-news.org/same-day-newer",
                "title": "GL.iNet router update",
                "summary": "Mentions 170.39.226.219 two hours later.",
                "published_at": "2026-11-06T14:00:00Z",
            },
            # Exact 30 days after evaluated_at -> connects with days_after_report=30
            {
                "producer": "sentryinsight",
                "source_url": "https://threat-desk.org/exact-day30",
                "title": "GL.iNet day 30 update",
                "summary": "Mentions 170.39.226.219 at exact 30d mark.",
                "published_at": "2026-12-06T12:00:00Z",
            },
            # 30 days + 1 second after evaluated_at -> must abstain
            {
                "producer": "grcinsight",
                "source_url": "https://advisories.vendorwatch.net/day30-plus-1s",
                "title": "GL.iNet day 30 plus one second",
                "summary": "Mentions 170.39.226.219 just past cutoff.",
                "published_at": "2026-12-06T12:00:01Z",
            },
        ]
    )
    advisory = assess_report_freshness(snapshot, bundle)
    assert [(m.seed.source_url, m.days_after_report) for m in advisory.matches] == [
        ("https://threat-desk.org/exact-day30", 30),
        ("https://sec-news.org/same-day-newer", 0),
    ]

    # Generic-only tool_name abstains without CVE/citation/indicator.
    generic_snapshot = SavedReportFreshnessSnapshot(
        report_id="rep-generic",
        tool_name="Cloud Router Flaw",
        created_at="2026-11-20T12:00:00Z",
    )
    generic_advisory = assess_report_freshness(
        generic_snapshot,
        validate_sibling_seed_context(
            [
                {
                    "producer": "sentrydigest",
                    "source_url": "https://sec-news.org/generic-followup",
                    "title": "Hackers exploit cloud flaw on routers and devices",
                    "summary": "Malware reverse shells during breach response.",
                    "published_at": "2026-12-01T12:00:00Z",
                }
            ]
        ),
    )
    assert generic_advisory.review_recommended is False

    # Corpus frequency ceiling abstains in freshness advisory as well.
    freq_advisory = assess_report_freshness(
        SavedReportFreshnessSnapshot(
            report_id="rep-acme",
            tool_name="AcmeCorp Firmware",
            created_at="2026-11-20T12:00:00Z",
        ),
        validate_sibling_seed_context(
            [
                {
                    "producer": "sentrydigest",
                    "source_url": "https://sec-news.org/acme-update",
                    "title": "AcmeCorp ships firmware update for enterprise routers",
                    "summary": "AcmeCorp released router firmware security patches.",
                    "published_at": "2026-12-01T12:00:00Z",
                }
            ]
        ),
        corpus_stats={"corpus_size": 200, "anchor_doc_counts": {"acmecorp": 15}},
    )
    assert freq_advisory.review_recommended is False

    # End-to-end: build_prior_workspace_context preserves operational IoCs into PriorWorkspaceReport.
    saved_record = _saved_glinet_report_record()
    prior_ctx = build_prior_workspace_context("GL.iNet GoodCloud", [saved_record])
    assert len(prior_ctx.reports) == 1
    prior_report = prior_ctx.reports[0]
    assert "170.39.226.219" in prior_report.operational_indicators
    assert "192.168.1.1" not in prior_report.operational_indicators

    day13_bundle = validate_sibling_seed_context(
        [
            {
                "producer": "sentrydigest",
                "source_url": "https://sec-news.org/2026/12/glinet-admits-reverse-shells",
                "title": "GL.iNet admits using reverse shells on routers during breach response",
                "summary": "Unannounced connections originated from 170.39.226.219.",
                "published_at": "2026-12-05T15:05:15Z",
            }
        ]
    )
    prior_advisory = assess_report_freshness(prior_report, day13_bundle)
    assert prior_advisory.review_recommended is True
    assert prior_advisory.matches[0].basis is ConnectionBasis.SHARED_INDICATOR
    assert prior_advisory.matches[0].shared_terms == ("170.39.226.219",)
    assert prior_advisory.matches[0].days_after_report == 13


def test_correlate_sibling_seed_threads_precomputes_extractors_linearly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import src.core.reporting_connections as rc

    anchor_calls = 0
    ioc_calls = 0
    orig_anchors = rc._extract_distinctive_anchors
    orig_iocs = rc.extract_operational_indicators

    def counting_anchors(*args: Any, **kwargs: Any):
        nonlocal anchor_calls
        anchor_calls += 1
        return orig_anchors(*args, **kwargs)

    def counting_iocs(*args: Any, **kwargs: Any):
        nonlocal ioc_calls
        ioc_calls += 1
        return orig_iocs(*args, **kwargs)

    monkeypatch.setattr(rc, "_extract_distinctive_anchors", counting_anchors)
    monkeypatch.setattr(rc, "extract_operational_indicators", counting_iocs)

    from src.core.workspace_types import SiblingProducer, SiblingSeed

    seed_count = 40
    seeds = []
    for idx in range(seed_count):
        day = 1 + (idx % 15)
        group = idx % 4
        url = f"https://intel-{idx}.org/advisory/{idx}"
        seeds.append(
            SiblingSeed(
                producer=(
                    SiblingProducer.SENTRYDIGEST if idx % 2 == 0 else SiblingProducer.SENTRYINSIGHT
                ),
                source_url=url,
                match_key=f"intel-{idx}.org/advisory/{idx}",
                title=f"Campaign-{group} CVE-2026-500{group:02d} update {idx}",
                summary=f"Observed traffic from 198.18.0.{group + 1} during incident {group}.",
                cve_ids=(f"CVE-2026-500{group:02d}",),
                published_at=f"2026-11-{day:02d}T{idx % 24:02d}:00:00Z",
            )
        )

    report = correlate_sibling_seed_threads(seeds)

    assert len(report.threads) == 4
    assert sum(len(thread.seeds) for thread in report.threads) == seed_count
    assert anchor_calls <= seed_count
    assert ioc_calls <= seed_count
