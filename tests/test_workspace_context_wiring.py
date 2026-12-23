"""End-to-end tests for live prior-workspace recall and sibling seed wiring."""

from __future__ import annotations

import asyncio
from copy import deepcopy
from hashlib import sha256
import json
from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import pytest

from src.api import main as api_main
from src.api.contracts import (
    ReportCreate,
    SiblingSeedExploitationSignalModel,
    SiblingSeedItemRequest,
    SiblingSeedSummaryResponse,
)
from src.auth.supabase_auth import AuthenticatedUser
from src.core.report_content_policy import (
    load_checked_report,
    public_report_content,
    reader_safe_threat_data,
)
from src.core.threat_profile_generator import ThreatProfileGenerator, synthesis_prompt
from src.core.workspace_context import (
    build_prior_workspace_context,
    render_sibling_seed_prompt_block,
    validate_sibling_seed_context,
)
from src.domain.execution import DispatchState, RuntimeDispatchSnapshot
from src.execution.runtime_client import RuntimeRun
from src.execution.worker import DurableGenerationWorker
from tests.test_threat_profile_generator import generated_embedded_profile


def _make_captured_snapshot_monkeypatch(monkeypatch):
    def capture(sources):
        result = []
        for source in sources:
            item = dict(source)
            item["contentSnapshot"] = {
                "status": "captured",
                "text": (
                    "CISA Cybersecurity Advisory AA23-187A details active Cobalt Strike Beacon "
                    "exploitation in enterprise environments. "
                    "Observed Cobalt Strike Beacon HTTP C2 communication on port 443. "
                    "File system artifact C:\\Windows\\Temp\\beacon.dll observed in host triage. "
                    "Network domain cdn.malicious-telemetry.net contacted during incident. "
                    "Block unauthorized egress traffic and isolate affected hosts immediately."
                ),
                "contentType": "text/html",
                "capturedAt": "2026-12-05T12:00:00Z",
                "finalUrl": item["url"],
            }
            snapshot = item["contentSnapshot"]
            snapshot["sha256"] = sha256(snapshot["text"].encode()).hexdigest()
            result.append(item)
        return result

    monkeypatch.setattr("src.core.threat_profile_generator.capture_source_snapshots", capture)


def _build_admissible_profile(threat_profile_data: dict) -> tuple[dict, list[dict]]:
    """Build a valid embedded-evidence profile matching captured snapshot text."""
    embedded = generated_embedded_profile(threat_profile_data)
    source_url = "https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-187a"
    source_record = {
        "sourceId": "S1",
        "title": "CISA Advisory AA23-187A",
        "url": source_url,
        "domain": "www.cisa.gov",
        "accessDate": "2026-12-05",
        "relevanceScore": "High",
        "contentType": "Advisory",
        "keyFindings": "Observed Cobalt Strike Beacon HTTP C2 communication on port 443.",
    }
    embedded["webSearchSources"]["primarySources"] = [source_record]
    embedded["referencesAndIntelligenceSharing"]["sources"] = [
        {
            "title": source_record["title"],
            "url": source_url,
            "date": "2026-12-05",
            "relevanceScore": "High",
        }
    ]
    embedded["operationalGuidance"]["communityResources"] = []
    embedded["threatIntelligence"]["riskAssessment"]["riskFactors"] = [
        {
            "value": "Observed Cobalt Strike Beacon HTTP C2 communication on port 443",
            "evidenceRole": "direct_evidence",
            "sourceIds": ["S1"],
            "supportingEvidence": [
                {
                    "sourceId": "S1",
                    "excerpt": "Observed Cobalt Strike Beacon HTTP C2 communication on port 443.",
                }
            ],
        }
    ]
    embedded["forensicArtifacts"] = {
        "fileSystemArtifacts": [
            {
                "value": "File system artifact C:\\Windows\\Temp\\beacon.dll observed in host triage",
                "evidenceRole": "direct_evidence",
                "sourceIds": ["S1"],
                "supportingEvidence": [
                    {
                        "sourceId": "S1",
                        "excerpt": "File system artifact C:\\Windows\\Temp\\beacon.dll observed in host triage.",
                    }
                ],
            }
        ],
        "registryArtifacts": [],
        "networkArtifacts": [],
        "memoryArtifacts": [],
        "logArtifacts": [],
    }
    embedded["detectionAndMitigation"] = {
        "iocs": {
            "hashes": [],
            "domains": [
                {
                    "value": "cdn.malicious-telemetry.net",
                    "evidenceRole": "direct_evidence",
                    "sourceIds": ["S1"],
                    "supportingEvidence": [
                        {
                            "sourceId": "S1",
                            "excerpt": "Network domain cdn.malicious-telemetry.net contacted during incident.",
                        }
                    ],
                }
            ],
            "ips": [],
            "urls": [],
            "filenames": [],
        },
        "behavioralIndicators": [],
    }
    embedded["mitigationAndResponse"] = {
        "preventiveMeasures": [],
        "detectionMethods": [],
        "responseActions": [
            {
                "value": "Block unauthorized egress traffic and isolate affected hosts immediately",
                "evidenceRole": "direct_evidence",
                "sourceIds": ["S1"],
                "supportingEvidence": [
                    {
                        "sourceId": "S1",
                        "excerpt": "Block unauthorized egress traffic and isolate affected hosts immediately.",
                    }
                ],
            }
        ],
        "recoveryGuidance": [],
    }
    research_sources = [
        {
            "url": source_url,
            "title": "CISA Advisory AA23-187A",
            "domain": "www.cisa.gov",
        }
    ]
    return embedded, research_sources


def _make_generator_with_capture(monkeypatch, threat_profile_data: dict):
    _make_captured_snapshot_monkeypatch(monkeypatch)
    embedded, research_sources = _build_admissible_profile(threat_profile_data)
    recorded_prompts: dict[str, list[str]] = {"research": [], "synthesis": []}

    generator = ThreatProfileGenerator.__new__(ThreatProfileGenerator)
    generator.client = SimpleNamespace(
        bind_call_log=lambda _calls: None,
        close=lambda: None,
    )
    generator.validator = SimpleNamespace(
        _extract_web_search_sources_from_response=lambda *_args, **_kwargs: [],
        web_search_sources=[],
    )
    generator.enable_quality_control = False
    generator.enable_metrics = False
    generator.performance_tracker = None
    generator.enable_tracing = False
    generator.trace_exporter = None
    generator.calls = []

    def fake_request_model(**kwargs):
        messages = kwargs["messages"]
        user_content = messages[0]["content"]
        if kwargs.get("tools"):
            assert isinstance(user_content, str)
            recorded_prompts["research"].append(user_content)
            return SimpleNamespace(
                content=[SimpleNamespace(type="text", text="Dossier findings for Cobalt Strike.")],
                web_search_sources=deepcopy(research_sources),
                tool_events=[],
                response_id="resp-research",
                model="test-research-model",
                provider="test-provider",
                usage=SimpleNamespace(
                    input_tokens=10,
                    output_tokens=20,
                    cached_tokens=0,
                    cache_write_tokens=0,
                    reasoning_tokens=0,
                    web_search_calls=1,
                    total_tokens=30,
                ),
            )
        text = user_content[0]["text"] if isinstance(user_content, list) else str(user_content)
        recorded_prompts["synthesis"].append(text)
        return SimpleNamespace(
            content=[SimpleNamespace(type="text", text=json.dumps(embedded))],
            parsed=None,
            web_search_sources=[],
            tool_events=[],
            response_id="resp-synth",
            model="test-synth-model",
            provider="test-provider",
            usage=SimpleNamespace(
                input_tokens=30,
                output_tokens=40,
                cached_tokens=0,
                cache_write_tokens=0,
                reasoning_tokens=0,
                web_search_calls=0,
                total_tokens=70,
            ),
        )

    generator._request_model = fake_request_model  # type: ignore[method-assign]
    return generator, recorded_prompts


def _valid_v2_report(
    *,
    report_id: str,
    user_id: str,
    tool_name: str = "Cobalt Strike",
    verdict: str = "pass",
    eligible_for_handoff: bool = True,
    source_url: str = "https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-187a",
    note: str | None = "Prior analyst verified Beacon sleep-mask memory artifacts.",
) -> dict:
    return {
        "id": report_id,
        "user_id": user_id,
        "tool_name": tool_name,
        "category": "malware",
        "created_at": "2026-11-20T12:00:00Z",
        "status": "completed",
        "generation_stage": "completed",
        "evaluation_status": "completed",
        "evaluation_verdict": verdict,
        "quality_score": None,
        "quality_assessment": {
            "evaluation_schema_version": 2,
            "verdict": verdict,
            "checks_passed": 28 if verdict == "pass" else 20,
            "checks_total": 28,
            "blocking_failures": 0 if verdict == "pass" else 2,
            "advisory_failures": 0,
        },
        "claim_attribution_status": "attributed",
        "evidence_admissibility_status": "passed",
        "analyst_disposition": "accepted",
        "eligible_for_handoff": eligible_for_handoff,
        "web_sources": [
            {
                "source_id": "S1",
                "title": "Prior Verified Operational Source",
                "url": source_url,
                "evidence_purpose": "operational",
                "evidence_disposition": "admitted",
                "evidence_snapshot_status": "captured",
            }
        ],
        "current_disposition": (
            {
                "id": f"disp-{report_id}",
                "disposition": "accepted",
                "note": note,
                "created_at": "2026-11-20T13:00:00Z",
                "is_current": True,
            }
            if note is not None
            else None
        ),
    }


def _api_request(method: str, path: str, **kwargs):
    async def run():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=api_main.app), base_url="http://test"
        ) as client:
            return await client.request(method, path, **kwargs)

    return asyncio.run(run())


# ---------------------------------------------------------------------------
# 1. Stateless Byte-Identical Prompt Parity & Seed Renderer Contract
# ---------------------------------------------------------------------------


def test_render_sibling_seed_prompt_block_contract():
    empty_bundle = validate_sibling_seed_context([])
    assert empty_bundle.admitted == ()
    assert render_sibling_seed_prompt_block(empty_bundle) == ""

    populated_bundle = validate_sibling_seed_context(
        [
            {
                "producer": "sentryinsight",
                "source_url": "https://nvd.nist.gov/vuln/detail/CVE-2026-1111",
                "title": "Active exploitation of CVE-2026-1111",
                "cve_ids": ["CVE-2026-1111"],
            }
        ]
    )
    assert len(populated_bundle.admitted) == 1
    rendered = render_sibling_seed_prompt_block(populated_bundle)
    assert rendered != ""
    assert "ORIENTATION" in rendered.upper()
    assert "never admissible as direct evidence" in rendered.lower()
    assert "https://nvd.nist.gov/vuln/detail/CVE-2026-1111" in rendered
    assert "CVE-2026-1111" in rendered
    assert "\u2014" not in rendered


def test_stateless_generation_prompts_are_byte_identical_to_baseline(
    monkeypatch, threat_profile_data
):
    gen_baseline, prompts_baseline = _make_generator_with_capture(monkeypatch, threat_profile_data)
    gen_empty_ctx, prompts_empty_ctx = _make_generator_with_capture(
        monkeypatch, threat_profile_data
    )

    gen_baseline.get_threat_intelligence("Cobalt Strike")

    empty_prior = build_prior_workspace_context("Cobalt Strike", [])
    empty_seeds = validate_sibling_seed_context([])
    gen_empty_ctx.get_threat_intelligence(
        "Cobalt Strike",
        prior_workspace_context=empty_prior,
        sibling_seed_bundle=empty_seeds,
    )

    assert sorted(prompts_baseline["research"]) == sorted(prompts_empty_ctx["research"])
    assert prompts_baseline["synthesis"] == prompts_empty_ctx["synthesis"]

    # Direct synthesis_prompt parity when orientation_block is omitted vs empty string.
    base_synth = synthesis_prompt(
        "Cobalt Strike",
        research_text="Findings",
        source_catalog="[]",
        withheld_source_count=0,
    )
    empty_synth = synthesis_prompt(
        "Cobalt Strike",
        research_text="Findings",
        source_catalog="[]",
        withheld_source_count=0,
        orientation_block="",
    )
    assert base_synth == empty_synth
    assert "PRIOR ACCEPTED WORKSPACE CONTEXT" not in base_synth
    assert "SIBLING BRIEFING SEED" not in base_synth


# ---------------------------------------------------------------------------
# 2. Prior Workspace Recall Wiring & Graceful Degradation
# ---------------------------------------------------------------------------


def test_prior_workspace_recall_filters_owner_and_eligibility_and_records_run_metadata(
    monkeypatch, threat_profile_data
):
    owner_eligible = _valid_v2_report(
        report_id="rep-owner-pass",
        user_id="owner-1",
        verdict="pass",
        eligible_for_handoff=True,
        source_url="https://prior-only.vendor-security.com/advisory/beacon-2026",
        note="Verify sleep-mask memory telemetry on Windows 11 hosts.",
    )
    owner_ineligible = _valid_v2_report(
        report_id="rep-owner-fail",
        user_id="owner-1",
        verdict="fail",
        eligible_for_handoff=False,
        source_url="https://ineligible.vendor-security.com/advisory/bad",
        note="Failed rubric note that must never appear.",
    )
    other_user_report = _valid_v2_report(
        report_id="rep-other-user",
        user_id="other-user",
        verdict="pass",
        eligible_for_handoff=True,
        source_url="https://other-user.vendor-security.com/advisory/private",
        note="Another user's private disposition note.",
    )

    reports = Mock()
    reports.list_reports.return_value = [owner_eligible, owner_ineligible, other_user_report]
    reports.get_report.return_value = {
        "id": "rep-new",
        "user_id": "owner-1",
        "tool_name": "Cobalt Strike",
        "status": "generating",
        "threat_data": None,
    }
    reports.categorize_tool.return_value = ("malware", "c2_framework")
    reports.update_generation_stage.return_value = True
    captured_finalized: dict = {}

    def capture_finalize(report_id, report_data, user_id=None, generation_lease=None):
        captured_finalized["report_id"] = report_id
        captured_finalized["report_data"] = report_data
        return report_id

    reports.finalize_report.side_effect = capture_finalize

    generator, recorded_prompts = _make_generator_with_capture(monkeypatch, threat_profile_data)
    monkeypatch.setattr(api_main, "report_service", reports)
    monkeypatch.setattr(api_main, "ThreatProfileGenerator", lambda: generator)

    api_main.generate_report_artifact("rep-new", "Cobalt Strike", "owner-1")

    # Orientation block injected into prompts contains ONLY owner's eligible report.
    assert len(recorded_prompts["research"]) == 3
    for prompt in recorded_prompts["research"]:
        assert "rep-owner-pass" in prompt
        assert "https://prior-only.vendor-security.com/advisory/beacon-2026" in prompt
        assert "Verify sleep-mask memory telemetry on Windows 11 hosts." in prompt
        assert "rep-owner-fail" not in prompt
        assert "Failed rubric note that must never appear." not in prompt
        assert "rep-other-user" not in prompt
        assert "Another user's private disposition note." not in prompt

    assert len(recorded_prompts["synthesis"]) == 1
    assert "rep-owner-pass" in recorded_prompts["synthesis"][0]
    assert "rep-other-user" not in recorded_prompts["synthesis"][0]

    # Prior URLs are NOT auto-added to web_sources / source_ledger / comprehensiveWebSearchSources.
    finalized_data = captured_finalized["report_data"]
    persisted_urls = [src["url"] for src in finalized_data["web_sources"]]
    assert "https://prior-only.vendor-security.com/advisory/beacon-2026" not in persisted_urls
    assert "comprehensiveWebSearchSources" not in finalized_data["threat_data"]

    plan = public_report_content(finalized_data)["threat_data"]["researchPlan"]
    assert plan["citedSources"] == plan["operationalSources"] == 1
    assert plan["remainingGaps"] == ["Multiple source hosts"]
    assert plan["questionSignals"] == [1, 1, 1]
    assert "avoid redundant citations" in recorded_prompts["synthesis"][0]

    # GenerationRun initialization stage metadata records prior_workspace_reports=1.
    assert generator.last_run is not None
    assert generator.last_run.stages["initialization"].metadata["prior_workspace_reports"] == 1


def test_prior_workspace_loader_degrades_gracefully_on_storage_error(
    monkeypatch, caplog, threat_profile_data
):
    reports = Mock()
    reports.list_reports.side_effect = RuntimeError("database connection lost")
    reports.get_report.return_value = None
    reports.categorize_tool.return_value = ("malware", "c2_framework")
    reports.update_generation_stage.return_value = True
    reports.finalize_report.return_value = "rep-fallback"

    generator, recorded_prompts = _make_generator_with_capture(monkeypatch, threat_profile_data)
    monkeypatch.setattr(api_main, "report_service", reports)
    monkeypatch.setattr(api_main, "ThreatProfileGenerator", lambda: generator)

    with caplog.at_level("WARNING"):
        api_main.generate_report_artifact("rep-fallback", "Cobalt Strike", "owner-1")

    assert any("prior workspace" in record.message.lower() for record in caplog.records)
    assert len(recorded_prompts["research"]) == 3
    for prompt in recorded_prompts["research"]:
        assert "PRIOR ACCEPTED WORKSPACE CONTEXT" not in prompt
    reports.finalize_report.assert_called_once()


# ---------------------------------------------------------------------------
# 3. API ReportCreate seed_context Fail-Closed Validation, Persistence & Worker
# ---------------------------------------------------------------------------


@pytest.fixture
def api_seed_env(monkeypatch):
    monkeypatch.setenv("SENTRYSEARCH_EXECUTION_MODE", "legacy")
    user = AuthenticatedUser(user_id="owner-1", email="owner@example.com", metadata={})
    api_main.app.dependency_overrides[api_main.verify_jwt_token] = lambda: user
    reports = Mock()
    reports.create_pending_report.return_value = "rep-1"
    monkeypatch.setattr(api_main, "report_service", reports)
    monkeypatch.setattr(api_main, "run_report_generation", Mock())
    try:
        yield reports
    finally:
        api_main.app.dependency_overrides.clear()


def test_create_report_omitted_or_none_seed_context_preserves_legacy_contract(api_seed_env):
    for payload in (
        {"tool_name": "Cobalt Strike"},
        {"tool_name": "Cobalt Strike", "seed_context": None},
    ):
        api_seed_env.create_pending_report.reset_mock()
        response = _api_request("POST", "/api/reports", json=payload)
        assert response.status_code == 200
        kwargs = api_seed_env.create_pending_report.call_args.kwargs
        assert "initial_threat_data" not in kwargs


@pytest.mark.parametrize(
    "bad_seed",
    [
        {
            "source_app": "sentryinsight",
            "url": "http://127.0.0.1/internal-admin",
            "title": "Loopback seed",
        },
        {
            "source_app": "sentryinsight",
            "url": "ftp://files.vendor-security.com/report.pdf",
            "title": "Non-HTTP scheme",
        },
        {
            "source_app": "sentrydigest",
            "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-1111",
            "title": "[Virtual Event] Register for Threat Summit",
        },
        {
            "source_app": "unknown_producer",
            "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-1111",
            "title": "Unsupported producer",
        },
    ],
)
def test_create_report_rejects_all_invalid_seed_context_with_422_before_persisting(
    api_seed_env, bad_seed
):
    response = _api_request(
        "POST",
        "/api/reports",
        json={
            "tool_name": "CVE-2026-1111",
            "seed_context": [bad_seed],
        },
    )

    assert response.status_code == 422
    api_seed_env.create_pending_report.assert_not_called()


def test_create_report_persists_admitted_seed_context_and_feeds_legacy_and_worker_paths(
    monkeypatch, threat_profile_data
):
    # Contract check: SiblingSeedItemRequest validates expected payload shape.
    seed_req = SiblingSeedItemRequest(
        source_app="sentryinsight",
        url="https://nvd.nist.gov/vuln/detail/CVE-2026-1111",
        title="Active exploitation of CVE-2026-1111",
        cves=["CVE-2026-1111"],
    )
    report_req = ReportCreate(tool_name="Cobalt Strike", seed_context=[seed_req])
    assert report_req.seed_context is not None
    assert len(report_req.seed_context) == 1

    # 1. Persist via POST /api/reports in runtime mode and inspect stored pending row stub.
    monkeypatch.setenv("SENTRYSEARCH_EXECUTION_MODE", "runtime")
    monkeypatch.setenv("SENTRYRUNTIME_LOCAL_URL", "http://127.0.0.1:8080")
    user = AuthenticatedUser(user_id="owner-1", email="owner@example.com", metadata={})
    api_main.app.dependency_overrides[api_main.verify_jwt_token] = lambda: user

    pending_store: dict[str, dict] = {}
    reports = Mock()

    def create_pending_report(
        report_id,
        tool_name,
        user_id=None,
        *,
        runtime_dispatch=False,
        initial_threat_data=None,
    ):
        pending_store[report_id] = {
            "id": report_id,
            "tool_name": tool_name,
            "user_id": user_id,
            "status": "generating",
            "generation_stage": "queued",
            "threat_data": initial_threat_data,
        }
        return report_id

    reports.create_pending_report.side_effect = create_pending_report
    reports.list_reports.return_value = []
    reports.get_report.side_effect = lambda rid, include_content=False, owner_user_id=None: (
        deepcopy(pending_store.get(rid))
    )
    reports.begin_runtime_attempt.return_value = True
    reports.update_generation_stage.return_value = True
    reports.categorize_tool.return_value = ("malware", "c2_framework")

    def finalize_report(report_id, report_data, user_id=None, generation_lease=None):
        pending_store[report_id].update(
            {
                "status": "completed",
                "generation_stage": "completed",
                "threat_data": report_data["threat_data"],
                "web_sources": report_data["web_sources"],
            }
        )
        return report_id

    reports.finalize_report.side_effect = finalize_report
    monkeypatch.setattr(api_main, "report_service", reports)

    try:
        response = _api_request(
            "POST",
            "/api/reports",
            json={
                "tool_name": "Cobalt Strike",
                "methodology": "dfir",
                "depth": "deep",
                "seed_context": [
                    {
                        "source_app": "sentryinsight",
                        "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-1111",
                        "title": "Active exploitation of CVE-2026-1111",
                        "cves": ["CVE-2026-1111"],
                    }
                ],
            },
        )
    finally:
        api_main.app.dependency_overrides.clear()

    assert response.status_code == 200
    report_id = response.json()["report_id"]
    pending_row = pending_store[report_id]
    assert isinstance(pending_row["threat_data"], dict)
    assert pending_row["threat_data"]["_research_options"] == {
        "methodology": "dfir",
        "depth": "deep",
    }
    assert "_research_options" not in public_report_content(pending_row)["threat_data"]
    assert "_seed_context" in pending_row["threat_data"]
    assert len(pending_row["threat_data"]["_seed_context"]) == 1

    # Pending report strips _seed_context from public reader projection AND passes load_checked_report.
    safe_pending_td = reader_safe_threat_data(pending_row)
    assert safe_pending_td is None or "_seed_context" not in safe_pending_td
    public_pending = public_report_content(pending_row)
    assert "_seed_context" not in (public_pending.get("threat_data") or {})
    checked = load_checked_report(pending_row, lambda _key: "")
    assert checked["threat_data"]["_seed_context"] == pending_row["threat_data"]["_seed_context"]

    # 2. Execute through DurableGenerationWorker to confirm load_checked_report + seed wiring work end-to-end!
    generator, recorded_prompts = _make_generator_with_capture(monkeypatch, threat_profile_data)
    monkeypatch.setattr(api_main, "ThreatProfileGenerator", lambda: generator)

    runtime_run = RuntimeRun(
        run_id="00000000-0000-4000-8000-000000000001",
        state="running",
        attempt=1,
        lease_owner="worker-1",
        lease_version=1,
        input_ref={"report_id": report_id},
    )
    runtime = Mock()
    runtime.claim.return_value = runtime_run
    runtime.complete.return_value = runtime_run
    reports.get_runtime_dispatch.return_value = RuntimeDispatchSnapshot(
        DispatchState.SUBMITTED, runtime_run.run_id
    )

    worker = DurableGenerationWorker(
        runtime=runtime,
        reports=reports,
        generate=api_main.generate_report_artifact,
        worker_id="worker-1",
        lease_seconds=60,
    )
    claimed = worker.run_once()
    assert claimed is True
    runtime.fail.assert_not_called()
    runtime.complete.assert_called_once()

    # Prompts received the sibling seed orientation block.
    assert len(recorded_prompts["research"]) == 3
    for prompt in recorded_prompts["research"]:
        assert "https://nvd.nist.gov/vuln/detail/CVE-2026-1111" in prompt
        assert "Active exploitation of CVE-2026-1111" in prompt
        assert "CVE-2026-1111" in prompt

    # Seed URL was NOT auto-added to web_sources and _seed_context is gone from finalized threat_data.
    completed_row = pending_store[report_id]
    assert completed_row["status"] == "completed"
    assert completed_row["threat_data"]["researchPlan"]["methodology"] == "dfir"
    assert completed_row["threat_data"]["researchPlan"]["depth"] == "deep"
    assert "_research_options" not in completed_row["threat_data"]
    assert "_seed_context" not in completed_row["threat_data"]
    assert "https://nvd.nist.gov/vuln/detail/CVE-2026-1111" not in [
        src["url"] for src in completed_row["web_sources"]
    ]

    # GenerationRun initialization stage metadata recorded seed_items_admitted=1.
    assert generator.last_run is not None
    assert generator.last_run.stages["initialization"].metadata["seed_items_admitted"] == 1


def test_legacy_generator_mock_without_context_kwargs_continues_working(monkeypatch):
    called = []

    class LegacyMockGenerator:
        enable_quality_control = True

        def get_threat_intelligence(self, tool_name: str, progress_callback=None):
            called.append(tool_name)
            return {
                "coreMetadata": {"name": tool_name, "category": "Backdoor"},
                "toolOverview": {"description": "Clean summary."},
                "webSearchSources": {
                    "primarySources": [
                        {
                            "title": "Primary",
                            "url": "https://www.cisa.gov/advisories/aa23-187a",
                            "accessDate": "2026-12-05",
                            "relevanceScore": "High",
                            "contentType": "Advisory",
                            "keyFindings": "Observed behavior.",
                        }
                    ]
                },
            }

    reports = Mock()
    reports.list_reports.return_value = []
    reports.get_report.return_value = None
    reports.categorize_tool.return_value = ("malware", "backdoor")
    reports.finalize_report.return_value = "rep-legacy-mock"
    monkeypatch.setattr(api_main, "report_service", reports)
    monkeypatch.setattr(api_main, "ThreatProfileGenerator", LegacyMockGenerator)

    api_main.generate_report_artifact("rep-legacy-mock", "Cobalt Strike", "owner-1")
    assert called == ["Cobalt Strike"]
    reports.finalize_report.assert_called_once()


def test_exploitation_signal_contract_and_end_to_end_worker_hunting_orientation(
    monkeypatch, threat_profile_data
):
    signal_model = SiblingSeedExploitationSignalModel(
        tier="going_wild",
        cisa_kev_listed=True,
        enisa_euvd_exploited=True,
        epss_percentile=0.955,
        pre_auth_network=True,
        frontline_mdr_count=2,
        waf_or_emergency_mitigation_cue=True,
    )
    summary = SiblingSeedSummaryResponse(
        producer="sentrydigest",
        source_url="https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748",
        match_key="msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748",
        cve_ids=["CVE-2026-142748"],
        exploitation_signal=signal_model,
    )
    assert summary.exploitation_signal is not None
    assert summary.exploitation_signal.tier == "going_wild"

    # Reject unknown fields, bool epss_percentile, and out-of-range counts fail-closed.
    from pydantic import ValidationError

    for invalid_payload in (
        {"tier": "going_wild", "extra_field": 1},
        {"tier": "going_wild", "epss_percentile": True},
        {"tier": "going_wild", "epss_percentile": 1.2},
        {"tier": "going_wild", "frontline_mdr_count": True},
        {"tier": "going_wild", "frontline_mdr_count": -1},
        {"tier": "going_wild", "frontline_mdr_count": 51},
        {"tier": "not_a_tier"},
    ):
        with pytest.raises(ValidationError):
            SiblingSeedExploitationSignalModel.model_validate(invalid_payload)

    # End-to-end API -> pending store -> DurableGenerationWorker -> research prompt hunting focus.
    monkeypatch.setenv("SENTRYSEARCH_EXECUTION_MODE", "runtime")
    monkeypatch.setenv("SENTRYRUNTIME_LOCAL_URL", "http://127.0.0.1:8080")
    user = AuthenticatedUser(user_id="owner-1", email="owner@example.com", metadata={})
    api_main.app.dependency_overrides[api_main.verify_jwt_token] = lambda: user

    pending_store: dict[str, dict] = {}
    reports = Mock()

    def create_pending_report(
        report_id,
        tool_name,
        user_id=None,
        *,
        runtime_dispatch=False,
        initial_threat_data=None,
    ):
        pending_store[report_id] = {
            "id": report_id,
            "tool_name": tool_name,
            "user_id": user_id,
            "status": "generating",
            "generation_stage": "queued",
            "threat_data": initial_threat_data,
        }
        return report_id

    reports.create_pending_report.side_effect = create_pending_report
    reports.list_reports.return_value = []
    reports.get_report.side_effect = lambda rid, include_content=False, owner_user_id=None: (
        deepcopy(pending_store.get(rid))
    )
    reports.begin_runtime_attempt.return_value = True
    reports.update_generation_stage.return_value = True
    reports.categorize_tool.return_value = ("malware", "c2_framework")

    def finalize_report(report_id, report_data, user_id=None, generation_lease=None):
        pending_store[report_id].update(
            {
                "status": "completed",
                "generation_stage": "completed",
                "threat_data": report_data["threat_data"],
                "web_sources": report_data["web_sources"],
            }
        )
        return report_id

    reports.finalize_report.side_effect = finalize_report
    monkeypatch.setattr(api_main, "report_service", reports)

    try:
        bad_response = _api_request(
            "POST",
            "/api/reports",
            json={
                "tool_name": "NemesIIS",
                "seed_context": [
                    {
                        "source_app": "sentrydigest",
                        "url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748",
                        "exploitation_signal": {
                            "tier": "going_wild",
                            "epss_percentile": 2.5,
                        },
                    }
                ],
            },
        )
        assert bad_response.status_code == 422

        ok_response = _api_request(
            "POST",
            "/api/reports",
            json={
                "tool_name": "Cobalt Strike",
                "seed_context": [
                    {
                        "source_app": "sentrydigest",
                        "url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748",
                        "title": "NemesIIS IIS/ASP.NET RCE",
                        "cves": ["CVE-2026-142748"],
                        "exploitation_signal": {
                            "tier": "going_wild",
                            "cisa_kev_listed": True,
                            "pre_auth_network": True,
                            "epss_percentile": 0.955,
                            "waf_or_emergency_mitigation_cue": True,
                        },
                    }
                ],
            },
        )
    finally:
        api_main.app.dependency_overrides.clear()

    assert ok_response.status_code == 200
    report_id = ok_response.json()["report_id"]
    stored_seed = pending_store[report_id]["threat_data"]["_seed_context"][0]
    assert stored_seed["exploitation_signal"]["tier"] == "going_wild"
    assert stored_seed["exploitation_signal"]["cisa_kev_listed"] is True

    generator, recorded_prompts = _make_generator_with_capture(monkeypatch, threat_profile_data)
    monkeypatch.setattr(api_main, "ThreatProfileGenerator", lambda: generator)

    runtime_run = RuntimeRun(
        run_id="00000000-0000-4000-8000-000000000002",
        state="running",
        attempt=1,
        lease_owner="worker-1",
        lease_version=1,
        input_ref={"report_id": report_id},
    )
    runtime = Mock()
    runtime.claim.return_value = runtime_run
    runtime.complete.return_value = runtime_run
    reports.get_runtime_dispatch.return_value = RuntimeDispatchSnapshot(
        DispatchState.SUBMITTED, runtime_run.run_id
    )

    worker = DurableGenerationWorker(
        runtime=runtime,
        reports=reports,
        generate=api_main.generate_report_artifact,
        worker_id="worker-1",
        lease_seconds=60,
    )
    assert worker.run_once() is True
    runtime.complete.assert_called_once()

    assert len(recorded_prompts["research"]) == 3
    for prompt in recorded_prompts["research"]:
        assert "[orientation signal: going_wild" in prompt
        assert "CISA KEV" in prompt
        assert "pre-auth network" in prompt
        assert "orientation only, not direct evidence" in prompt
        assert "\u2014" not in prompt


@pytest.mark.parametrize(
    "methodology,depth,focus,lead,limit",
    [
        ("threat_profile", "standard", "observed behavior", "Technical Details", 12),
        ("dfir", "deep", "timeline", "Forensic Artifacts", 12),
        ("detection_coverage", "brief", "telemetry", "Detection and Mitigation", 6),
        ("actor_dossier", "standard", "attribution", "Threat Intelligence", 12),
        ("technology_risk", "deep", "affected versions", "Mitigation and Response", 12),
    ],
)
def test_legacy_api_preserves_research_choices_and_prioritizes_sections(
    monkeypatch, threat_profile_data, methodology, depth, focus, lead, limit
):
    reports = Mock()
    reports.list_reports.return_value = []
    reports.categorize_tool.return_value = ("malware", "backdoor")
    reports.update_generation_stage.return_value = True
    reports.get_report.return_value = {}
    generator, prompts = _make_generator_with_capture(monkeypatch, threat_profile_data)
    monkeypatch.setattr(api_main, "ThreatProfileGenerator", lambda: generator)
    monkeypatch.setattr(api_main, "report_service", reports)
    monkeypatch.setattr(api_main, "run_report_evaluation", Mock())
    monkeypatch.setattr(api_main, "require_execution_admission", lambda: "legacy")
    user = AuthenticatedUser("owner-1", "owner@example.com")
    monkeypatch.setitem(api_main.app.dependency_overrides, api_main.verify_jwt_token, lambda: user)
    response = _api_request(
        "POST",
        "/api/reports",
        json={"tool_name": "Cobalt Strike", "methodology": methodology, "depth": depth},
    )
    assert response.status_code == 200
    completed = reports.finalize_report.call_args.args[1]
    plan = public_report_content(completed)["threat_data"]["researchPlan"]
    assert (plan["methodology"], plan["depth"], plan["captureLimit"]) == (methodology, depth, limit)
    assert len(plan["questions"]) == len(prompts["research"]) == 3
    if methodology == "technology_risk":
        assert plan["questionSignals"][0] == 0
        assert any(plan["questions"][0] in gap for gap in plan["remainingGaps"])
    assert focus in " ".join(plan["questions"]).lower()
    for question in plan["questions"]:
        assert any(question in prompt for prompt in prompts["research"])
        assert question in prompts["synthesis"][0]
    if depth == "deep":
        assert "conflicting" in prompts["research"][0]
        assert "corroboration" in prompts["synthesis"][0]
    markdown = completed["markdown_content"]
    assert f"## {lead}" in markdown
    assert markdown.index(f"## {lead}") == min(
        markdown.index(f"## {heading}")
        for heading in [
            "Technical Details",
            "Forensic Artifacts",
            "Threat Intelligence",
            "Detection and Mitigation",
            "Mitigation and Response",
        ]
    )
    assert "operational sources" in markdown
    assert "### Primary Sources" in markdown
    assert "### Community Resources" in markdown
