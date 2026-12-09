"""Unit tests for sibling briefing seed validation and prior-workspace memory."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from src.core.workspace_context import (
    DEFAULT_MAX_SEEDS,
    ExploitationSignalTier,
    PriorWorkspaceContext,
    SeedExploitationSignal,
    SeedRejectionReason,
    SiblingProducer,
    SiblingSeedBundle,
    build_prior_workspace_context,
    render_prior_workspace_prompt_block,
    render_sibling_seed_prompt_block,
    serialize_sibling_seed_bundle,
    validate_sibling_seed_context,
)


def _valid_report(
    *,
    report_id: str = "rep-001",
    tool_name: str = "Cobalt Strike",
    category: str = "malware",
    created_at: str | datetime = "2026-10-15T12:00:00Z",
    status: str = "completed",
    generation_stage: str = "completed",
    evaluation_status: str = "completed",
    quality_score: float | None = 4.2,
    evaluation_verdict: str | None = None,
    quality_assessment: dict | None = None,
    claim_attribution_status: str = "attributed",
    evidence_admissibility_status: str = "passed",
    analyst_disposition: str = "accepted",
    eligible_for_handoff: bool | None = True,
    web_sources: list[dict] | None = None,
    threat_data: dict | None = None,
    evidence_admissibility: dict | None = None,
    current_disposition: dict | None = None,
    disposition_history: list[dict] | None = None,
) -> dict:
    record: dict = {
        "id": report_id,
        "tool_name": tool_name,
        "category": category,
        "created_at": created_at,
        "status": status,
        "generation_stage": generation_stage,
        "evaluation_status": evaluation_status,
        "quality_score": quality_score,
        "claim_attribution_status": claim_attribution_status,
        "evidence_admissibility_status": evidence_admissibility_status,
        "analyst_disposition": analyst_disposition,
        "web_sources": (
            web_sources
            if web_sources is not None
            else [
                {
                    "source_id": "S1",
                    "title": "CISA Advisory AA23-187A",
                    "url": "https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-187a",
                    "evidence_purpose": "operational",
                    "evidence_disposition": "admitted",
                    "evidence_snapshot_status": "captured",
                }
            ]
        ),
    }
    if eligible_for_handoff is not None:
        record["eligible_for_handoff"] = eligible_for_handoff
    if evaluation_verdict is not None:
        record["evaluation_verdict"] = evaluation_verdict
    if quality_assessment is not None:
        record["quality_assessment"] = quality_assessment
    if threat_data is not None:
        record["threat_data"] = threat_data
    if evidence_admissibility is not None:
        record["evidence_admissibility"] = evidence_admissibility
    if current_disposition is not None:
        record["current_disposition"] = current_disposition
    if disposition_history is not None:
        record["disposition_history"] = disposition_history
    return record


# ---------------------------------------------------------------------------
# A. Sibling Briefing Seed Ingestion
# ---------------------------------------------------------------------------


def test_validate_sibling_seeds_accepts_valid_producers_and_sets_boundary_flags():
    bundle = validate_sibling_seed_context(
        [
            {
                "producer": "SentryDigest",
                "source_url": "HTTPS://www.cisa.gov/news-events/cybersecurity-advisories/aa23-187a#top",
                "title": "CISA Advisory on Truebot and Beacon",
                "summary": "Documents active exploitation and Cobalt Strike post-exploitation.",
                "reporting_fragment": "reporting-a1b2c3d4e5f6",
                "cve_ids": ["CVE-2023-3519", "CVE-2022-31199", "CVE-2023-3519"],
                "published_at": "2026-10-01T08:30:00Z",
            },
            {
                "producer": "sentryinsight",
                "source_url": "https://attack.mitre.org/software/S0154/",
                "title": "MITRE ATT&CK S0154",
            },
            {
                "producer": "GRCInsight",
                "source_url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-30051",
                "cve_ids": ["CVE-2024-30051"],
                "published_at": "2026-10-12T00:00:00+00:00",
            },
        ]
    )

    assert isinstance(bundle, SiblingSeedBundle)
    assert bundle.requires_live_snapshot_capture is True
    assert bundle.admissible_as_direct_evidence is False
    assert bundle.truncated_count == 0
    assert bundle.rejected == ()
    assert len(bundle.seeds) == 3

    # Newest published_at first, then un-dated seeds deterministically.
    assert [seed.producer for seed in bundle.seeds] == [
        SiblingProducer.GRCINSIGHT,
        SiblingProducer.SENTRYDIGEST,
        SiblingProducer.SENTRYINSIGHT,
    ]
    digest_seed = bundle.seeds[1]
    assert (
        digest_seed.source_url
        == "https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-187a"
    )
    assert digest_seed.reporting_fragment == "reporting-a1b2c3d4e5f6"
    assert digest_seed.cve_ids == ("CVE-2022-31199", "CVE-2023-3519")
    assert digest_seed.published_at == "2026-10-01T08:30:00+00:00"


def test_sibling_seed_bundle_refuses_direct_admissibility_override():
    with pytest.raises(ValueError):
        SiblingSeedBundle(
            seeds=(),
            rejected=(),
            requires_live_snapshot_capture=False,
        )
    with pytest.raises(ValueError):
        SiblingSeedBundle(
            seeds=(),
            rejected=(),
            admissible_as_direct_evidence=True,
        )


@pytest.mark.parametrize(
    "producer",
    ["", "   ", None, "sentrysearch", "rss", "unknown_app", 123],
)
def test_validate_sibling_seeds_rejects_unknown_producers(producer):
    bundle = validate_sibling_seed_context(
        [
            {
                "producer": producer,
                "source_url": "https://www.cisa.gov/advisory/1",
            }
        ]
    )

    assert bundle.seeds == ()
    assert len(bundle.rejected) == 1
    assert bundle.rejected[0].reason == "unsupported_producer"


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "ftp://files.vendor-security.com/report.pdf",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "/relative/advisory",
        "https://user:pass@research.vendor-security.com/report",
        "https://analyst@research.vendor-security.com/report",
        "https://research.vendor-security.com:99999/report",
        "https://research.vendor-security.com/report\nX-Injected: true",
    ],
)
def test_validate_sibling_seeds_rejects_non_http_and_credentialed_urls(bad_url):
    bundle = validate_sibling_seed_context(
        [
            {
                "producer": "sentrydigest",
                "source_url": bad_url,
            }
        ]
    )

    assert bundle.seeds == ()
    assert len(bundle.rejected) == 1
    assert bundle.rejected[0].reason in {"invalid_url", "credentialed_url"}


@pytest.mark.parametrize(
    "unsafe_url",
    [
        "http://127.0.0.1/internal",
        "http://10.0.0.5/advisory",
        "http://172.16.0.12/advisory",
        "http://192.168.1.50/advisory",
        "http://169.254.169.254/latest/meta-data/",
        "http://192.0.2.10/doc-example",
        "http://198.51.100.7/doc-example",
        "http://203.0.113.42/doc-example",
        "http://[::1]/internal",
        "http://[fc00::1]/internal",
        "http://[fe80::1]/link-local",
        "http://[2001:db8::1]/doc",
        "http://[::ffff:127.0.0.1]/mapped-loopback",
        "http://[::ffff:10.0.0.1]/mapped-private",
        "http://localhost/admin",
        "https://api.localhost/v1",
        "https://scanner.local/report",
        "https://soc.internal/briefing",
        "https://intranet/briefing",
        "https://example.com/advisory",
        "https://blog.example.org/post",
        "https://portal.test/item",
    ],
)
def test_validate_sibling_seeds_rejects_non_global_private_doc_loopback_and_local_hosts(
    unsafe_url,
):
    bundle = validate_sibling_seed_context(
        [
            {
                "producer": "sentryinsight",
                "source_url": unsafe_url,
                "title": "Security briefing",
            }
        ]
    )

    assert bundle.seeds == ()
    assert len(bundle.rejected) == 1
    assert bundle.rejected[0].reason in {"unsafe_host", "training_or_non_operational"}


@pytest.mark.parametrize(
    "field,value",
    [
        ("title", "[Virtual Event] Threat Hunting Summit 2026"),
        ("summary", "Join our [*virtual* event] to learn detection engineering."),
        ("summary", "Register now: &#91;virtual event&#93; for SOC teams."),
        ("source_url", "https://vendor-security.com/blog/[virtual%20event]"),
    ],
)
def test_validate_sibling_seeds_rejects_virtual_event_promotion_markers(field, value):
    item = {
        "producer": "sentrydigest",
        "source_url": "https://vendor-security.com/advisories/2026-01",
        "title": "Threat advisory",
        "summary": "Observed malware activity.",
    }
    item[field] = value

    bundle = validate_sibling_seed_context([item])

    assert bundle.seeds == ()
    assert len(bundle.rejected) == 1
    assert bundle.rejected[0].reason in {"promotion_marker", "invalid_url"}


@pytest.mark.parametrize(
    "item",
    [
        {
            "producer": "sentrydigest",
            "source_url": "https://vendor-security.com/scenario-cards/cobalt-strike.html",
            "title": "Cobalt Strike exercise",
        },
        {
            "producer": "sentrydigest",
            "source_url": "https://vendor-security.com/tabletop/ransomware-drill",
            "title": "Ransomware drill",
        },
        {
            "producer": "sentrydigest",
            "source_url": "https://vendor-security.com/training/beacon-lab",
            "title": "Beacon lab",
        },
        {
            "producer": "sentrydigest",
            "source_url": "https://vendor-security.com/simulation/attack-path",
            "title": "Attack path",
        },
        {
            "producer": "sentryinsight",
            "source_url": "https://vendor-security.com/blog/post-1",
            "title": "Tabletop Exercise: Ransomware Response",
        },
        {
            "producer": "grcinsight",
            "source_url": "https://vendor-security.com/blog/post-2",
            "summary": "This fictional scenario walks analysts through Malware and Monsters.",
        },
    ],
)
def test_validate_sibling_seeds_rejects_training_tabletop_and_simulation_content(item):
    bundle = validate_sibling_seed_context([item])

    assert bundle.seeds == ()
    assert len(bundle.rejected) == 1
    assert bundle.rejected[0].reason == "training_or_non_operational"


@pytest.mark.parametrize(
    "bad_fragment",
    [
        "reporting-123",
        "reporting-a1b2c3d4e5f67",
        "reporting-A1B2C3D4E5F6",
        "reporting-g1b2c3d4e5f6",
        "section-a1b2c3d4e5f6",
    ],
)
def test_validate_sibling_seeds_rejects_malformed_reporting_fragment(bad_fragment):
    bundle = validate_sibling_seed_context(
        [
            {
                "producer": "sentrydigest",
                "source_url": "https://www.cisa.gov/advisories/aa24-001a",
                "reporting_fragment": bad_fragment,
            }
        ]
    )

    assert bundle.seeds == ()
    assert len(bundle.rejected) == 1
    assert bundle.rejected[0].reason == "invalid_reporting_fragment"


@pytest.mark.parametrize(
    "bad_cves",
    [
        ["CVE-24-1234"],
        ["CVE-2024-123"],
        ["cve-2024-12345"],
        ["NOT-A-CVE"],
        "CVE-2024-12345",
    ],
)
def test_validate_sibling_seeds_rejects_invalid_cve_ids(bad_cves):
    bundle = validate_sibling_seed_context(
        [
            {
                "producer": "grcinsight",
                "source_url": "https://www.cisa.gov/advisories/aa24-001a",
                "cve_ids": bad_cves,
            }
        ]
    )

    assert bundle.seeds == ()
    assert len(bundle.rejected) == 1
    assert bundle.rejected[0].reason == "invalid_cve_id"


def test_validate_sibling_seeds_deduplicates_deterministically_and_caps_max_seeds():
    seeds_a = [
        {
            "producer": "sentryinsight",
            "source_url": "http://Vendor-Sec.com/advisory/alpha/?utm_source=feed&b=2&a=1#frag",
            "published_at": "2026-10-05T10:00:00Z",
        },
        {
            "producer": "sentrydigest",
            "source_url": "https://vendor-sec.com/advisory/alpha?a=1&b=2",
            "published_at": "2026-10-05T10:00:00Z",
        },
        {
            "producer": "grcinsight",
            "source_url": "https://vendor-sec.com/advisory/beta",
            "published_at": "2026-10-08T10:00:00Z",
        },
        {
            "producer": "sentrydigest",
            "source_url": "https://vendor-sec.com/advisory/gamma",
            "published_at": "2026-10-02T10:00:00Z",
        },
    ]

    bundle_forward = validate_sibling_seed_context(seeds_a, max_seeds=2)
    bundle_reversed = validate_sibling_seed_context(list(reversed(seeds_a)), max_seeds=2)

    assert len(bundle_forward.seeds) == 2
    assert bundle_forward.seeds == bundle_reversed.seeds
    assert bundle_forward.seeds[0].source_url == "https://vendor-sec.com/advisory/beta"
    assert bundle_forward.seeds[1].source_url == "https://vendor-sec.com/advisory/alpha?a=1&b=2"
    assert bundle_forward.truncated_count == 1
    assert any(item.reason == "duplicate_source" for item in bundle_forward.rejected)

    with pytest.raises(ValueError):
        validate_sibling_seed_context(seeds_a, max_seeds=-1)


def test_exploitation_signal_tier_matches_contract_and_validates_fail_closed():
    assert [tier.value for tier in ExploitationSignalTier] == [
        "going_wild",
        "confirmed_exploited",
        "weaponization_watch",
        "observed_in_reporting",
    ]
    assert SeedRejectionReason.INVALID_EXPLOITATION_SIGNAL == "invalid_exploitation_signal"

    bundle = validate_sibling_seed_context(
        [
            {
                "producer": "sentrydigest",
                "source_url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748",
                "title": "NemesIIS IIS/ASP.NET pre-auth RCE actively exploited",
                "cve_ids": ["CVE-2026-142748"],
                "exploitation_signal": {
                    "tier": "going_wild",
                    "cisa_kev_listed": True,
                    "enisa_euvd_exploited": True,
                    "epss_percentile": 0.955,
                    "pre_auth_network": True,
                    "frontline_mdr_count": 4,
                    "waf_or_emergency_mitigation_cue": True,
                },
            },
            {
                "producer": "sentryinsight",
                "source_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                "exploitation_signal": None,
            },
        ]
    )

    assert bundle.rejected == ()
    assert len(bundle.seeds) == 2
    assert bundle.seeds[0].exploitation_signal == SeedExploitationSignal(
        tier=ExploitationSignalTier.GOING_WILD,
        cisa_kev_listed=True,
        enisa_euvd_exploited=True,
        epss_percentile=0.955,
        pre_auth_network=True,
        frontline_mdr_count=4,
        waf_or_emergency_mitigation_cue=True,
    )
    assert bundle.seeds[1].exploitation_signal is None

    # Round-trip serialization preserves exploitation_signal cleanly.
    serialized = serialize_sibling_seed_bundle(bundle)
    rehydrated = validate_sibling_seed_context(serialized)
    assert rehydrated.seeds == bundle.seeds
    assert rehydrated.admissible_as_direct_evidence is False
    assert rehydrated.requires_live_snapshot_capture is True


@pytest.mark.parametrize(
    "bad_signal",
    [
        "going_wild",
        123,
        [],
        {},
        {"tier": "unknown_tier"},
        {"tier": ""},
        {"tier": None},
        {"tier": 42},
        {"tier": "going_wild", "epss_percentile": True},
        {"tier": "going_wild", "epss_percentile": False},
        {"tier": "going_wild", "epss_percentile": float("nan")},
        {"tier": "going_wild", "epss_percentile": float("inf")},
        {"tier": "going_wild", "epss_percentile": float("-inf")},
        {"tier": "going_wild", "epss_percentile": -0.01},
        {"tier": "going_wild", "epss_percentile": 1.01},
        {"tier": "going_wild", "epss_percentile": "0.95"},
        {"tier": "going_wild", "frontline_mdr_count": True},
        {"tier": "going_wild", "frontline_mdr_count": -1},
        {"tier": "going_wild", "frontline_mdr_count": 51},
        {"tier": "going_wild", "frontline_mdr_count": 1.5},
        {"tier": "going_wild", "cisa_kev_listed": "true"},
        {"tier": "going_wild", "enisa_euvd_exploited": 1},
        {"tier": "going_wild", "pre_auth_network": "yes"},
        {"tier": "going_wild", "waf_or_emergency_mitigation_cue": 0},
        {"tier": "going_wild", "unexpected_field": True},
    ],
)
def test_validate_sibling_seeds_rejects_malformed_exploitation_signal_fail_closed(bad_signal):
    bundle = validate_sibling_seed_context(
        [
            {
                "producer": "sentrydigest",
                "source_url": "https://www.cisa.gov/advisories/aa26-100a",
                "exploitation_signal": bad_signal,
            }
        ]
    )

    assert bundle.seeds == ()
    assert len(bundle.rejected) == 1
    assert bundle.rejected[0].reason == SeedRejectionReason.INVALID_EXPLOITATION_SIGNAL


def test_validate_sibling_seeds_prioritizes_wild_exploitation_tiers_ahead_of_max_seeds():
    routine_seeds = [
        {
            "producer": "sentrydigest",
            "source_url": f"https://vendor-sec.org/routine/{idx:02d}",
            "published_at": f"2026-12-09T{10 + idx:02d}:00:00Z",
        }
        for idx in range(DEFAULT_MAX_SEEDS)
    ]
    prioritized_seeds = [
        {
            "producer": "grcinsight",
            "source_url": "https://vendor-sec.org/tier/observed",
            "published_at": "2026-12-01T00:00:00Z",
            "exploitation_signal": {"tier": "observed_in_reporting"},
        },
        {
            "producer": "sentryinsight",
            "source_url": "https://vendor-sec.org/tier/watch",
            "published_at": "2026-11-30T00:00:00Z",
            "exploitation_signal": {"tier": "weaponization_watch"},
        },
        {
            "producer": "sentryinsight",
            "source_url": "https://vendor-sec.org/tier/confirmed",
            "published_at": "2026-11-29T00:00:00Z",
            "exploitation_signal": {"tier": "confirmed_exploited", "cisa_kev_listed": True},
        },
        {
            "producer": "sentrydigest",
            "source_url": "https://vendor-sec.org/tier/going-wild",
            "published_at": "2026-11-28T00:00:00Z",
            "exploitation_signal": {
                "tier": "going_wild",
                "cisa_kev_listed": True,
                "pre_auth_network": True,
            },
        },
    ]

    bundle = validate_sibling_seed_context(routine_seeds + prioritized_seeds)

    assert len(bundle.seeds) == DEFAULT_MAX_SEEDS
    assert bundle.truncated_count == len(prioritized_seeds)
    assert [seed.source_url for seed in bundle.seeds[:4]] == [
        "https://vendor-sec.org/tier/going-wild",
        "https://vendor-sec.org/tier/confirmed",
        "https://vendor-sec.org/tier/watch",
        "https://vendor-sec.org/tier/observed",
    ]
    assert all(seed.exploitation_signal is None for seed in bundle.seeds[4:])

    # Deduplicating two copies of the same URL retains the higher-priority exploitation signal.
    dedup_bundle = validate_sibling_seed_context(
        [
            {
                "producer": "sentrydigest",
                "source_url": "https://vendor-sec.org/advisory/nemesiis",
                "published_at": "2026-12-09T10:00:00Z",
            },
            {
                "producer": "sentryinsight",
                "source_url": "https://vendor-sec.org/advisory/nemesiis?utm_source=feed",
                "published_at": "2026-12-09T09:00:00Z",
                "exploitation_signal": {
                    "tier": "going_wild",
                    "cisa_kev_listed": True,
                },
            },
        ]
    )
    assert len(dedup_bundle.seeds) == 1
    assert dedup_bundle.seeds[0].exploitation_signal is not None
    assert dedup_bundle.seeds[0].exploitation_signal.tier == ExploitationSignalTier.GOING_WILD

    # Direct dataclass construction also fails closed on invalid bounds/types.
    with pytest.raises(ValueError):
        SeedExploitationSignal(tier=ExploitationSignalTier.GOING_WILD, epss_percentile=1.5)
    with pytest.raises(ValueError):
        SeedExploitationSignal(tier=ExploitationSignalTier.GOING_WILD, frontline_mdr_count=51)


def test_render_sibling_seed_prompt_block_emits_hunting_focus_for_high_priority_signals():
    bundle = validate_sibling_seed_context(
        [
            {
                "producer": "sentrydigest",
                "source_url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748",
                "title": "NemesIIS IIS/ASP.NET RCE",
                "cve_ids": ["CVE-2026-142748"],
                "exploitation_signal": {
                    "tier": "going_wild",
                    "cisa_kev_listed": True,
                    "enisa_euvd_exploited": True,
                    "pre_auth_network": True,
                    "epss_percentile": 0.955,
                    "frontline_mdr_count": 3,
                    "waf_or_emergency_mitigation_cue": True,
                },
            },
            {
                "producer": "sentryinsight",
                "source_url": "https://vendor-sec.org/watch/poc-2026",
                "exploitation_signal": {
                    "tier": "weaponization_watch",
                    "frontline_mdr_count": 1,
                },
            },
        ]
    )

    rendered = render_sibling_seed_prompt_block(bundle)
    assert "going_wild" in rendered
    assert "CISA KEV" in rendered
    assert "ENISA EUVD exploited" in rendered
    assert "pre-auth network" in rendered
    assert "EPSS 95.5%" in rendered
    assert "3 frontline MDR reports" in rendered
    assert "1 frontline MDR report" in rendered
    assert "weaponization_watch" in rendered
    assert "WAF" in rendered
    assert "detection rules" in rendered
    assert "orientation only, not direct evidence" in rendered
    assert "\u2014" not in rendered

    routine_only = validate_sibling_seed_context(
        [
            {
                "producer": "grcinsight",
                "source_url": "https://vendor-sec.org/observed/1",
                "exploitation_signal": {"tier": "observed_in_reporting"},
            }
        ]
    )
    rendered_routine = render_sibling_seed_prompt_block(routine_only)
    assert "[orientation signal:" not in rendered_routine
    assert "\u2014" not in rendered_routine


# ---------------------------------------------------------------------------
# B. Prior Accepted Workspace Memory
# ---------------------------------------------------------------------------


def test_prior_workspace_context_accepts_legacy_scored_and_binary_rubric_reports():
    legacy_scored = _valid_report(
        report_id="rep-legacy-scored",
        tool_name="Cobalt Strike",
        created_at="2026-10-10T10:00:00Z",
        quality_score=4.1,
        eligible_for_handoff=True,
        current_disposition={
            "id": "disp-1",
            "disposition": "accepted",
            "note": "Verified C2 profile indicators against incident telemetry.",
            "created_at": "2026-10-10T12:00:00Z",
            "is_current": True,
        },
    )
    binary_rubric = _valid_report(
        report_id="rep-binary-rubric",
        tool_name="  cobalt   STRIKE ",
        created_at=datetime(2026, 10, 18, 9, 30, tzinfo=timezone.utc),
        quality_score=None,
        eligible_for_handoff=True,
        web_sources=[],
        threat_data={
            "webSearchSources": {
                "primarySources": [
                    {
                        "sourceId": "S1",
                        "title": "Mandiant Beacon Analysis",
                        "url": "https://cloud.google.com/blog/topics/threat-intelligence/cobalt-strike",
                        "evidencePurpose": "operational",
                        "evidenceDisposition": "admitted",
                        "evidenceSnapshotStatus": "captured",
                    }
                ]
            }
        },
        disposition_history=[
            {
                "id": "disp-old",
                "disposition": "needs_revision",
                "note": "Old revision note",
                "created_at": "2026-10-18T10:00:00Z",
                "is_current": False,
            },
            {
                "id": "disp-new",
                "disposition": "accepted",
                "note": "Binary rubric passed and analyst accepted for reuse.",
                "created_at": "2026-10-18T11:00:00Z",
                "is_current": True,
            },
        ],
    )

    context = build_prior_workspace_context(
        "Cobalt Strike",
        [legacy_scored, binary_rubric],
    )

    assert isinstance(context, PriorWorkspaceContext)
    assert context.orientation_only is True
    assert context.admissible_as_direct_evidence is False
    assert context.considered_count == 2
    assert context.excluded_count == 0
    assert [report.report_id for report in context.reports] == [
        "rep-binary-rubric",
        "rep-legacy-scored",
    ]
    assert context.reports[0].verified_source_urls == (
        "https://cloud.google.com/blog/topics/threat-intelligence/cobalt-strike",
    )
    assert (
        context.reports[0].analyst_disposition_note
        == "Binary rubric passed and analyst accepted for reuse."
    )
    assert (
        context.reports[1].analyst_disposition_note
        == "Verified C2 profile indicators against incident telemetry."
    )


@pytest.mark.parametrize(
    "overrides",
    [
        {"evidence_admissibility_status": "unassessed"},
        {"evidence_admissibility_status": "blocked"},
        {"claim_attribution_status": "legacy"},
        {"claim_attribution_status": "unattributed"},
        {"analyst_disposition": "rejected"},
        {"analyst_disposition": "needs_revision"},
        {"analyst_disposition": "unreviewed"},
        {"status": "failed", "generation_stage": "failed"},
        {"status": "generating", "generation_stage": "validating"},
        {"evaluation_status": "pending"},
        {"evaluation_status": "unrecorded"},
        {"evaluation_status": "failed"},
        {"eligible_for_handoff": False},
        {"tool_name": "Sliver C2"},
        {"evidence_admissibility": {"status": "blocked"}},
        {"current_disposition": {"disposition": "rejected", "note": "Do not reuse"}},
    ],
)
def test_prior_workspace_context_excludes_ineligible_and_mismatched_reports(overrides):
    ineligible = _valid_report(**overrides)

    context = build_prior_workspace_context("Cobalt Strike", [ineligible])

    assert context.reports == ()
    assert context.considered_count == 1
    assert context.excluded_count == 1


def test_prior_workspace_context_caps_at_max_reports_newest_first_and_filters_sources():
    reports = [
        _valid_report(
            report_id=f"rep-{idx}",
            created_at=f"2026-10-0{idx}T12:00:00Z",
            eligible_for_handoff=None,  # omitted key still eligible when gates pass
            web_sources=[
                {
                    "source_id": "S1",
                    "title": "Operational CISA Advisory",
                    "url": f"https://www.cisa.gov/advisories/aa26-00{idx}a",
                    "evidence_purpose": "operational",
                    "evidence_disposition": "admitted",
                },
                {
                    "source_id": "S2",
                    "title": "RFC 5737 Documentation IPs",
                    "url": "https://www.rfc-editor.org/rfc/rfc5737.html",
                    "evidence_purpose": "context_only",
                    "evidence_disposition": "context_required",
                },
                {
                    "source_id": "S3",
                    "title": "Tabletop Exercise Card",
                    "url": "https://vendor-security.com/scenario-cards/drill.html",
                    "evidence_purpose": "excluded_non_operational",
                    "evidence_disposition": "excluded",
                },
                {
                    "source_id": "S4",
                    "title": "[Virtual Event] Detection Webinar",
                    "url": "https://vendor-security.com/webinar",
                },
                {
                    "source_id": "S5",
                    "title": "Internal host",
                    "url": "http://10.1.2.3/notes",
                },
            ],
        )
        for idx in (1, 4, 2, 5, 3)
    ]

    context = build_prior_workspace_context("Cobalt Strike", reports, max_reports=3)

    assert [report.report_id for report in context.reports] == ["rep-5", "rep-4", "rep-3"]
    assert context.reports[0].verified_source_urls == ("https://www.cisa.gov/advisories/aa26-005a",)


def test_prior_workspace_context_excludes_sources_marked_non_operational_in_observations():
    report = _valid_report(
        report_id="rep-obs",
        web_sources=[
            {
                "source_id": "S1",
                "title": "Operational source",
                "url": "https://www.cisa.gov/advisories/aa26-100a",
            },
            {
                "source_id": "S2",
                "title": "Context only source",
                "url": "https://vendor-security.com/glossary/beacon",
            },
        ],
        evidence_admissibility={
            "schemaVersion": "1",
            "status": "passed",
            "sourceObservations": [
                {
                    "sourceId": "S1",
                    "url": "https://www.cisa.gov/advisories/aa26-100a",
                    "purpose": "operational",
                    "disposition": "admitted",
                },
                {
                    "sourceId": "S2",
                    "url": "https://vendor-security.com/glossary/beacon",
                    "purpose": "context_only",
                    "disposition": "context_required",
                },
            ],
        },
    )

    context = build_prior_workspace_context("Cobalt Strike", [report])

    assert len(context.reports) == 1
    assert context.reports[0].verified_source_urls == ("https://www.cisa.gov/advisories/aa26-100a",)


def test_render_prior_workspace_prompt_block_enforces_orientation_only_contract():
    empty_context = build_prior_workspace_context("Cobalt Strike", [])
    assert render_prior_workspace_prompt_block(empty_context) == ""

    populated_context = build_prior_workspace_context(
        "Cobalt Strike",
        [
            _valid_report(
                report_id="rep-2026",
                created_at="2026-10-20T15:00:00Z",
                quality_score=None,
                current_disposition={
                    "id": "d1",
                    "disposition": "accepted",
                    "note": "Focus follow-up on sleep-mask memory artifacts.",
                    "created_at": "2026-10-20T16:00:00Z",
                    "is_current": True,
                },
            )
        ],
    )

    block = render_prior_workspace_prompt_block(populated_context)

    assert "ORIENTATION ONLY" in block
    assert "never admissible as direct" in block.lower()
    assert "re-verified against a captured operational source in the current run" in block.lower()
    assert "rep-2026" in block
    assert "Cobalt Strike" in block
    assert "https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-187a" in block
    assert "Focus follow-up on sleep-mask memory artifacts." in block
    assert "\u2014" not in block


def test_workspace_context_additional_edge_cases():
    with pytest.raises(ValueError):
        PriorWorkspaceContext(
            tool_name="Cobalt Strike",
            reports=(),
            considered_count=0,
            excluded_count=0,
            orientation_only=False,
        )
    with pytest.raises(ValueError):
        PriorWorkspaceContext(
            tool_name="Cobalt Strike",
            reports=(),
            considered_count=0,
            excluded_count=0,
            admissible_as_direct_evidence=True,
        )

    bundle = validate_sibling_seed_context(
        [
            "not-a-mapping",
            {
                "producer": "sentrydigest",
                "source_url": "https://www.cisa.gov/advisory/valid",
                "published_at": "not-a-timestamp",
            },
        ]
    )
    assert bundle.seeds == ()
    assert [item.reason for item in bundle.rejected] == [
        "invalid_record",
        "invalid_published_at",
    ]

    promo_note_report = _valid_report(
        report_id="rep-promo-note",
        current_disposition={
            "id": "d2",
            "disposition": "accepted",
            "note": "[Virtual Event] Attend our promo session",
            "created_at": "2026-10-20T16:00:00Z",
            "is_current": True,
        },
    )
    context = build_prior_workspace_context("Cobalt Strike", [promo_note_report, promo_note_report])
    assert len(context.reports) == 1
    assert context.reports[0].analyst_disposition_note is None

    empty_target = build_prior_workspace_context("   ", [_valid_report()])
    assert empty_target.reports == ()
    assert empty_target.excluded_count == 1


def test_prior_workspace_context_enforces_v2_binary_evaluation_verdicts():
    v2_pass = _valid_report(
        report_id="rep-v2-pass",
        created_at="2026-10-22T12:00:00Z",
        quality_score=None,
        evaluation_verdict="pass",
        quality_assessment={
            "evaluation_schema_version": 2,
            "verdict": "pass",
            "checks_passed": 28,
            "checks_total": 28,
            "blocking_failures": 0,
            "advisory_failures": 0,
        },
    )
    v2_nested_pass = _valid_report(
        report_id="rep-v2-nested-pass",
        created_at="2026-10-21T12:00:00Z",
        quality_score=None,
        threat_data={
            "qualityAssessment": {
                "evaluation_schema_version": 2,
                "verdict": "pass",
                "checks_passed": 28,
                "checks_total": 28,
                "blocking_failures": 0,
                "advisory_failures": 0,
            }
        },
    )
    v2_fail = _valid_report(
        report_id="rep-v2-fail",
        created_at="2026-10-23T12:00:00Z",
        quality_score=None,
        evaluation_verdict="fail",
        quality_assessment={
            "evaluation_schema_version": 2,
            "verdict": "fail",
            "checks_passed": 20,
            "checks_total": 28,
            "blocking_failures": 2,
            "advisory_failures": 1,
        },
    )
    v2_needs_enhancement = _valid_report(
        report_id="rep-v2-enhance",
        created_at="2026-10-24T12:00:00Z",
        quality_score=None,
        quality_assessment={
            "evaluation_schema_version": 2,
            "verdict": "needs_enhancement",
            "checks_passed": 26,
            "checks_total": 28,
            "blocking_failures": 0,
            "advisory_failures": 2,
        },
    )
    v2_pass_with_blocking = _valid_report(
        report_id="rep-v2-blocking",
        created_at="2026-10-25T12:00:00Z",
        quality_score=None,
        quality_assessment={
            "evaluation_schema_version": 2,
            "verdict": "pass",
            "checks_passed": 27,
            "checks_total": 28,
            "blocking_failures": 1,
            "advisory_failures": 0,
        },
    )
    verdict_unrecorded = _valid_report(
        report_id="rep-verdict-unrecorded",
        created_at="2026-10-26T12:00:00Z",
        quality_score=None,
        evaluation_verdict="unrecorded",
    )

    context = build_prior_workspace_context(
        "Cobalt Strike",
        [
            v2_pass,
            v2_nested_pass,
            v2_fail,
            v2_needs_enhancement,
            v2_pass_with_blocking,
            verdict_unrecorded,
        ],
    )

    assert [report.report_id for report in context.reports] == [
        "rep-v2-pass",
        "rep-v2-nested-pass",
    ]
    assert context.considered_count == 6
    assert context.excluded_count == 4
