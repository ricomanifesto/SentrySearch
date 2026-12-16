"""Unit and resource-efficiency tests for core pipeline gate state machines."""

from __future__ import annotations

from copy import deepcopy
import json
from types import SimpleNamespace
from typing import Any

import pytest

from src.core import source_ledger
from src.core.generation_failures import (
    EvidenceAdmissibilityError,
    EvidenceAttestationError,
    EvidenceCoverageError,
    ProfileOutputError,
)
from src.core.generation_run import GenerationRun, RunLifecyclePhase
from src.core.markdown_generator import _humanize_section_name
from src.core.parallel_section_validator import ParallelSectionValidator
from src.core.profile_tables import flatten
from src.core.report_evaluator import SavedReportEvaluation, evaluate_saved_report
from src.core.section_validator import (
    SectionGateVerdict,
    SectionRecommendationAction,
    SectionValidator,
    apply_recommendation_integrity_gate,
    derive_profile_gate_verdict,
    derive_section_gate_state,
    is_completed_gate_verdict,
    is_evaluation_assessment_complete,
    should_accept_section_enhancement,
)
from src.core.source_ledger import (
    ClaimAttributionEra,
    SourceLedgerError,
    attribution_status,
    cite_sources,
    classify_claim_attribution_era,
    derive_embedded_attribution,
)
from src.core.threat_profile_generator import (
    INCONSISTENT_CLAIM_ATTRIBUTION_ERROR,
    INVALID_CLAIM_SELECTOR_ERROR,
    UNKNOWN_CLAIM_SOURCE_ERROR,
    SynthesisFailureKind,
    SynthesisGatePhase,
    SynthesisGateState,
    SynthesisRepairAction,
    ThreatProfileGenerator,
    advance_synthesis_attempt,
    classify_synthesis_failure,
)
from src.core.threat_profile_schema import EmbeddedEvidenceCorrection, ThreatProfile
from src.core.trace_exporter import project_trace
from src.core.validation_criteria import (
    SECTION_CRITERIA,
    ConsistencyEvaluation,
    SectionValidationResult,
)
from src.domain.reports import ClaimAttributionStatus, GenerationProgress

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _section_judge_payload(section_name: str) -> dict[str, Any]:
    return {
        "checks": [
            {"check_id": spec.check_id, "passed": True, "finding": None}
            for spec in SECTION_CRITERIA[section_name].criteria
        ],
        "strengths": ["Concrete details."],
        "weaknesses": [],
        "missing_elements": [],
        "improvement_suggestions": [],
    }


def _consistency_payload() -> ConsistencyEvaluation:
    return ConsistencyEvaluation(
        timeline_consistent=True,
        technical_claims_consistent=True,
        terminology_consistent=True,
        evidence_boundaries_respected=True,
        inconsistencies=[],
        recommendations=[],
    )


def _v2_profile(claim_count_per_class: int = 1) -> dict[str, Any]:
    risk_factors = [f"Risk factor {i}" for i in range(claim_count_per_class)]
    fs_artifacts = [f"artifact_{i}.dll" for i in range(claim_count_per_class)]
    indicators = [f"Behavioral alert {i}" for i in range(claim_count_per_class)]
    mitigations = [f"Containment step {i}" for i in range(claim_count_per_class)]
    claims: list[dict[str, Any]] = []
    for item in risk_factors:
        claims.append({"claimClass": "threat_activity", "claim": item, "sourceIds": ["S1"]})
    for item in fs_artifacts:
        claims.append({"claimClass": "forensic_artifact", "claim": item, "sourceIds": ["S1"]})
    for item in indicators:
        claims.append({"claimClass": "detection_indicator", "claim": item, "sourceIds": ["S1"]})
    for item in mitigations:
        claims.append({"claimClass": "mitigation_action", "claim": item, "sourceIds": ["S1"]})
    return {
        "webSearchSources": {
            "primarySources": [
                {
                    "sourceId": "S1",
                    "url": "https://example.com/report",
                    "title": "Primary report",
                }
            ]
        },
        "threatIntelligence": {"riskAssessment": {"riskFactors": risk_factors}},
        "forensicArtifacts": {"fileSystemArtifacts": fs_artifacts},
        "detectionAndMitigation": {"behavioralIndicators": indicators},
        "mitigationAndResponse": {"responseActions": mitigations},
        "claimAttribution": {
            "schemaVersion": "2",
            "claims": claims,
        },
    }


def _v4_or_v5_profile(*, version: str, valid_sha: bool = True) -> dict[str, Any]:
    sha = "a" * 64
    support_sha = sha if valid_sha else "b" * 64

    def _entry(
        claim_class: str,
        claim_field: str,
        claim_text: str,
        *,
        role: str = "direct_evidence",
    ) -> dict[str, Any]:
        record: dict[str, Any] = {
            "claimClass": claim_class,
            "claimField": claim_field,
            "claimIndex": 0,
            "claim": claim_text,
            "evidenceRole": role,
            "sourceIds": ["S1"] if role == "direct_evidence" else [],
        }
        if version == "5":
            record["supportingEvidence"] = (
                [{"sourceId": "S1", "excerpt": claim_text, "snapshotSha256": support_sha}]
                if role == "direct_evidence"
                else []
            )
        return record

    return {
        "webSearchSources": {
            "primarySources": [
                {
                    "sourceId": "S1",
                    "url": "https://example.com/report",
                    "title": "Primary report",
                    "evidenceSnapshotSha256": sha,
                }
            ]
        },
        "threatIntelligence": {"riskAssessment": {"riskFactors": ["Remote access"]}},
        "forensicArtifacts": {"fileSystemArtifacts": ["payload.dll"]},
        "detectionAndMitigation": {"behavioralIndicators": ["Service creation"]},
        "mitigationAndResponse": {"responseActions": ["Isolate host"]},
        "claimAttribution": {
            "schemaVersion": version,
            "claims": [
                _entry("threat_activity", "riskFactors", "Remote access"),
                _entry("forensic_artifact", "fileSystemArtifacts", "payload.dll"),
                _entry("detection_indicator", "behavioralIndicators", "Service creation"),
                _entry(
                    "mitigation_action",
                    "responseActions",
                    "Isolate host",
                    role="general_practice",
                ),
            ],
        },
    }


# ---------------------------------------------------------------------------
# 1. Synthesis & Evidence-Gate Repair Lifecycle Machine
# ---------------------------------------------------------------------------


def test_synthesis_gate_state_machine_classifies_all_failure_kinds():
    assert (
        classify_synthesis_failure(ValueError("bad json"), is_parse_error=True)
        is SynthesisFailureKind.SCHEMA_VALIDATION_FAILED
    )
    assert (
        classify_synthesis_failure(
            EvidenceCoverageError("Generated report used the retained parallel evidence shape"),
            legacy_parallel_map=True,
        )
        is SynthesisFailureKind.LEGACY_PARALLEL_ATTRIBUTION
    )
    assert (
        classify_synthesis_failure(EvidenceCoverageError("incomplete"))
        is SynthesisFailureKind.EMBEDDED_EVIDENCE_INCOMPLETE
    )
    assert (
        classify_synthesis_failure(EvidenceAdmissibilityError("blocked"))
        is SynthesisFailureKind.EVIDENCE_INADMISSIBLE
    )
    for message in (
        UNKNOWN_CLAIM_SOURCE_ERROR,
        INVALID_CLAIM_SELECTOR_ERROR,
        INCONSISTENT_CLAIM_ATTRIBUTION_ERROR,
    ):
        assert (
            classify_synthesis_failure(SourceLedgerError(message))
            is SynthesisFailureKind.CLAIM_LEDGER_MISMATCH
        )
    assert (
        classify_synthesis_failure(ValueError("unrelated attestation failure"))
        is SynthesisFailureKind.UNRECOVERABLE_ATTESTATION
    )


def test_synthesis_gate_state_machine_transitions_and_exhaustion():
    initial = SynthesisGateState()
    assert initial.phase is SynthesisGatePhase.AWAITING_SYNTHESIS
    assert initial.attempt == 0
    assert initial.is_terminal is False

    # Direct success: AWAITING_SYNTHESIS -> VALIDATED
    ok = advance_synthesis_attempt(initial, failure=None)
    assert ok.state.phase is SynthesisGatePhase.VALIDATED
    assert ok.state.is_terminal is True
    assert ok.action is None

    # Advancing from terminal state raises ValueError
    with pytest.raises(ValueError, match="terminal"):
        advance_synthesis_attempt(ok.state, failure=None)

    # Schema failure on attempt 0 -> retry full schema correction; attempt 1 -> exhausted
    schema_retry = advance_synthesis_attempt(
        initial, failure=SynthesisFailureKind.SCHEMA_VALIDATION_FAILED
    )
    assert schema_retry.state.phase is SynthesisGatePhase.RETRYING_SCHEMA_CORRECTION
    assert schema_retry.state.attempt == 1
    assert schema_retry.action is SynthesisRepairAction.RETRY_FULL_SCHEMA_CORRECTION
    assert schema_retry.progress_message == "Repairing the structured report contract..."

    schema_exhausted = advance_synthesis_attempt(
        schema_retry.state, failure=SynthesisFailureKind.SCHEMA_VALIDATION_FAILED
    )
    assert schema_exhausted.state.phase is SynthesisGatePhase.EXHAUSTED
    assert schema_exhausted.state.is_terminal is True
    assert schema_exhausted.action is SynthesisRepairAction.TERMINATE

    # Legacy parallel attribution & embedded coverage failures -> bounded 4-item repair once
    for failure_kind, expected_msg in (
        (
            SynthesisFailureKind.LEGACY_PARALLEL_ATTRIBUTION,
            "Completing high-risk evidence identity...",
        ),
        (
            SynthesisFailureKind.EMBEDDED_EVIDENCE_INCOMPLETE,
            "Completing high-risk evidence identity...",
        ),
        (
            SynthesisFailureKind.EVIDENCE_INADMISSIBLE,
            "Removing inadmissible operational evidence...",
        ),
    ):
        repair = advance_synthesis_attempt(initial, failure=failure_kind)
        assert repair.state.phase is SynthesisGatePhase.REPAIRING_EMBEDDED_EVIDENCE
        assert repair.state.embedded_repair_used is True
        assert repair.action is SynthesisRepairAction.REPAIR_EMBEDDED_EVIDENCE
        assert repair.progress_message == expected_msg

        second_fail = advance_synthesis_attempt(repair.state, failure=failure_kind)
        assert second_fail.state.phase is SynthesisGatePhase.EXHAUSTED
        assert second_fail.action is SynthesisRepairAction.TERMINATE

    # Claim ledger mismatch retries once, then exhausts
    ledger_retry = advance_synthesis_attempt(
        initial, failure=SynthesisFailureKind.CLAIM_LEDGER_MISMATCH
    )
    assert ledger_retry.state.phase is SynthesisGatePhase.RETRYING_CLAIM_LEDGER
    assert ledger_retry.state.attempt == 1
    assert ledger_retry.action is SynthesisRepairAction.RETRY_CLAIM_LEDGER_CORRECTION
    assert ledger_retry.progress_message == "Reconciling claim evidence with the source ledger..."

    ledger_exhausted = advance_synthesis_attempt(
        ledger_retry.state, failure=SynthesisFailureKind.CLAIM_LEDGER_MISMATCH
    )
    assert ledger_exhausted.state.phase is SynthesisGatePhase.EXHAUSTED
    assert ledger_exhausted.action is SynthesisRepairAction.TERMINATE

    # Unrecoverable attestation fails immediately
    unrecoverable = advance_synthesis_attempt(
        initial, failure=SynthesisFailureKind.UNRECOVERABLE_ATTESTATION
    )
    assert unrecoverable.state.phase is SynthesisGatePhase.EXHAUSTED
    assert unrecoverable.action is SynthesisRepairAction.TERMINATE


def test_synthesize_validated_profile_handles_claim_ledger_retry_and_exhaustion(
    monkeypatch, threat_profile_data
):
    monkeypatch.setattr(
        "src.core.threat_profile_generator.create_model_client",
        lambda: SimpleNamespace(),
    )
    generator = ThreatProfileGenerator(enable_tracing=False, enable_metrics=False)

    valid_profile = deepcopy(threat_profile_data)
    valid_profile.pop("claimAttribution", None)

    requests: list[dict[str, Any]] = []

    def request_model(**kwargs):
        requests.append(kwargs)
        return SimpleNamespace(
            content=[SimpleNamespace(type="text", text=json.dumps(valid_profile))],
            parsed=ThreatProfile.model_validate(valid_profile),
            web_search_sources=[],
            tool_events=[],
            response_id=f"synth-{len(requests)}",
            model="google/gemini-2.5-flash",
            provider="TestProvider",
            usage=SimpleNamespace(input_tokens=5, output_tokens=5, total_tokens=10),
        )

    gate_calls = 0

    def materialize_once_fails_ledger(profile, sources):
        nonlocal gate_calls
        gate_calls += 1
        if gate_calls == 1:
            raise SourceLedgerError(UNKNOWN_CLAIM_SOURCE_ERROR)

    monkeypatch.setattr(generator, "_request_model", request_model)
    monkeypatch.setattr(
        "src.core.threat_profile_generator._materialize_and_validate_evidence",
        materialize_once_fails_ledger,
    )

    progress: list[GenerationProgress] = []
    research_response = SimpleNamespace(tool_events=[], response_id="res-1")
    response, data, synth_responses = generator._synthesize_validated_profile(
        tool_name="Example Threat",
        prompt="Base synthesis prompt",
        source_catalog="[]",
        research_response=research_response,
        research_sources=[],
        source_observations=[],
        emit_progress=lambda p, s, m: progress.append(
            GenerationProgress(progress=p, stage=s, message=m)
        ),
    )

    assert len(requests) == 2
    assert len(synth_responses) == 2
    assert response.response_id == "synth-2"
    assert isinstance(data, dict)
    assert "CORRECTION ATTEMPT AFTER A FAILED EVIDENCE CONTRACT" in (
        requests[1]["messages"][0]["content"][1]["text"]
    )
    assert any(
        u.message == "Reconciling claim evidence with the source ledger..." for u in progress
    )

    # When both attempts fail with claim ledger mismatch, raises EvidenceAttestationError
    monkeypatch.setattr(
        "src.core.threat_profile_generator._materialize_and_validate_evidence",
        lambda _p, _s: (_ for _ in ()).throw(SourceLedgerError(INVALID_CLAIM_SELECTOR_ERROR)),
    )
    with pytest.raises(EvidenceAttestationError, match="Profile evidence attestation failed"):
        generator._synthesize_validated_profile(
            tool_name="Example Threat",
            prompt="Base synthesis prompt",
            source_catalog="[]",
            research_response=research_response,
            research_sources=[],
            source_observations=[],
            emit_progress=lambda _p, _s, _m: None,
        )


def test_synthesize_validated_profile_raises_profile_output_error_on_exhausted_schema(monkeypatch):
    monkeypatch.setattr(
        "src.core.threat_profile_generator.create_model_client",
        lambda: SimpleNamespace(),
    )
    generator = ThreatProfileGenerator(enable_tracing=False, enable_metrics=False)

    monkeypatch.setattr(
        generator,
        "_request_model",
        lambda **_kwargs: SimpleNamespace(
            content=[SimpleNamespace(type="text", text="{invalid json")],
            parsed=None,
            web_search_sources=[],
            tool_events=[],
            response_id="bad-synth",
            model="google/gemini-2.5-flash",
            provider="TestProvider",
            usage=SimpleNamespace(),
        ),
    )

    with pytest.raises(ProfileOutputError, match="Structured profile output was invalid"):
        generator._synthesize_validated_profile(
            tool_name="Example Threat",
            prompt="Base prompt",
            source_catalog="[]",
            research_response=SimpleNamespace(tool_events=[], response_id="res-1"),
            research_sources=[],
            source_observations=[],
            emit_progress=lambda _p, _s, _m: None,
        )


def test_synthesize_validated_profile_handles_embedded_repair_errors(
    monkeypatch, threat_profile_data
):
    monkeypatch.setattr(
        "src.core.threat_profile_generator.create_model_client",
        lambda: SimpleNamespace(),
    )
    generator = ThreatProfileGenerator(enable_tracing=False, enable_metrics=False)
    base_profile = deepcopy(threat_profile_data)
    base_profile.pop("claimAttribution", None)

    def request_invalid_correction(**kwargs):
        if kwargs["response_format"] is EmbeddedEvidenceCorrection:
            return SimpleNamespace(
                content=[SimpleNamespace(type="text", text='{"riskFactor": {}}')],
                parsed=None,
                usage=SimpleNamespace(),
            )
        return SimpleNamespace(
            content=[SimpleNamespace(type="text", text=json.dumps(base_profile))],
            parsed=ThreatProfile.model_validate(base_profile),
            web_search_sources=[],
            tool_events=[],
            response_id="synth-1",
            model="google/gemini-2.5-flash",
            provider="TestProvider",
            usage=SimpleNamespace(),
        )

    monkeypatch.setattr(generator, "_request_model", request_invalid_correction)
    monkeypatch.setattr(
        "src.core.threat_profile_generator._materialize_and_validate_evidence",
        lambda _p, _s: (_ for _ in ()).throw(
            EvidenceCoverageError("missing classes", findings=["missing risk factor"])
        ),
    )

    with pytest.raises(ProfileOutputError, match="Structured evidence correction was invalid"):
        generator._synthesize_validated_profile(
            tool_name="Example Threat",
            prompt="Base prompt",
            source_catalog="[]",
            research_response=SimpleNamespace(tool_events=[], response_id="res-1"),
            research_sources=[],
            source_observations=[],
            emit_progress=lambda _p, _s, _m: None,
        )

    valid_correction = {
        "riskFactor": {
            "value": "Remote access",
            "evidenceRole": "direct_evidence",
            "supportingEvidence": [{"sourceId": "S1", "excerpt": "Remote access"}],
        },
        "forensicArtifact": {
            "claimField": "fileSystemArtifacts",
            "value": "example.exe",
            "evidenceRole": "direct_evidence",
            "supportingEvidence": [{"sourceId": "S1", "excerpt": "example.exe"}],
        },
        "detectionIndicator": {
            "claimField": "behavioralIndicators",
            "value": "Service creation",
            "evidenceRole": "direct_evidence",
            "supportingEvidence": [{"sourceId": "S1", "excerpt": "Service creation"}],
        },
        "mitigationAction": {
            "claimField": "preventiveMeasures",
            "value": "Application control",
            "evidenceRole": "general_practice",
            "supportingEvidence": [],
        },
    }

    def request_valid_correction(**kwargs):
        if kwargs["response_format"] is EmbeddedEvidenceCorrection:
            return SimpleNamespace(
                content=[SimpleNamespace(type="text", text=json.dumps(valid_correction))],
                parsed=EmbeddedEvidenceCorrection.model_validate(valid_correction),
                usage=SimpleNamespace(),
            )
        return SimpleNamespace(
            content=[SimpleNamespace(type="text", text=json.dumps(base_profile))],
            parsed=ThreatProfile.model_validate(base_profile),
            web_search_sources=[],
            tool_events=[],
            response_id="synth-1",
            model="google/gemini-2.5-flash",
            provider="TestProvider",
            usage=SimpleNamespace(),
        )

    monkeypatch.setattr(generator, "_request_model", request_valid_correction)
    materialize_attempt = 0

    def materialize_then_ledger_error(_p, _s):
        nonlocal materialize_attempt
        materialize_attempt += 1
        if materialize_attempt == 1:
            raise EvidenceCoverageError("missing classes", findings=["missing risk factor"])
        raise SourceLedgerError("repaired attestation mismatch")

    monkeypatch.setattr(
        "src.core.threat_profile_generator._materialize_and_validate_evidence",
        materialize_then_ledger_error,
    )

    with pytest.raises(
        EvidenceAttestationError, match="Corrected profile evidence attestation failed"
    ):
        generator._synthesize_validated_profile(
            tool_name="Example Threat",
            prompt="Base prompt",
            source_catalog="[]",
            research_response=SimpleNamespace(tool_events=[], response_id="res-1"),
            research_sources=[],
            source_observations=[],
            emit_progress=lambda _p, _s, _m: None,
        )


# ---------------------------------------------------------------------------
# 2. Section & Profile Gate Verdict State Machine
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("was_evaluated", "blocking", "advisory", "expected_verdict", "expected_action"),
    [
        (False, 0, 0, SectionGateVerdict.UNAVAILABLE, SectionRecommendationAction.UNAVAILABLE),
        (False, 2, 1, SectionGateVerdict.UNAVAILABLE, SectionRecommendationAction.UNAVAILABLE),
        (True, 1, 0, SectionGateVerdict.FAIL, SectionRecommendationAction.REWRITE),
        (True, 2, 3, SectionGateVerdict.FAIL, SectionRecommendationAction.REWRITE),
        (True, 0, 1, SectionGateVerdict.NEEDS_ENHANCEMENT, SectionRecommendationAction.ENHANCE),
        (True, 0, 0, SectionGateVerdict.PASS, SectionRecommendationAction.PASS),
    ],
)
def test_derive_section_gate_state_truth_table(
    was_evaluated, blocking, advisory, expected_verdict, expected_action
):
    verdict, action = derive_section_gate_state(
        was_evaluated=was_evaluated,
        blocking_failures=blocking,
        advisory_failures=advisory,
    )
    assert verdict is expected_verdict
    assert action is expected_action


def test_derive_profile_gate_verdict_and_monotonic_enhancement_acceptance():
    assert (
        derive_profile_gate_verdict(
            evaluated_sections=0,
            total_blocking_failures=0,
            failed_sections=0,
            consistency_failed=False,
            total_advisory_failures=0,
            enhance_sections=0,
            unavailable_sections=2,
        )
        is SectionGateVerdict.UNAVAILABLE
    )
    assert (
        derive_profile_gate_verdict(
            evaluated_sections=3,
            total_blocking_failures=1,
            failed_sections=0,
            consistency_failed=False,
            total_advisory_failures=0,
            enhance_sections=0,
            unavailable_sections=0,
        )
        is SectionGateVerdict.FAIL
    )
    assert (
        derive_profile_gate_verdict(
            evaluated_sections=3,
            total_blocking_failures=0,
            failed_sections=0,
            consistency_failed=True,
            total_advisory_failures=0,
            enhance_sections=0,
            unavailable_sections=0,
        )
        is SectionGateVerdict.FAIL
    )
    assert (
        derive_profile_gate_verdict(
            evaluated_sections=3,
            total_blocking_failures=0,
            failed_sections=0,
            consistency_failed=False,
            total_advisory_failures=1,
            enhance_sections=0,
            unavailable_sections=0,
        )
        is SectionGateVerdict.NEEDS_ENHANCEMENT
    )
    assert (
        derive_profile_gate_verdict(
            evaluated_sections=3,
            total_blocking_failures=0,
            failed_sections=0,
            consistency_failed=False,
            total_advisory_failures=0,
            enhance_sections=0,
            unavailable_sections=1,
        )
        is SectionGateVerdict.NEEDS_ENHANCEMENT
    )
    assert (
        derive_profile_gate_verdict(
            evaluated_sections=3,
            total_blocking_failures=0,
            failed_sections=0,
            consistency_failed=False,
            total_advisory_failures=0,
            enhance_sections=0,
            unavailable_sections=0,
        )
        is SectionGateVerdict.PASS
    )

    initial = {"was_evaluated": True, "blocking_failures": 1, "checks_passed": 4}
    better = {"was_evaluated": True, "blocking_failures": 1, "checks_passed": 5}
    cleaner = {"was_evaluated": True, "blocking_failures": 0, "checks_passed": 5}
    regressed_blocking = {"was_evaluated": True, "blocking_failures": 2, "checks_passed": 5}
    stalled = {"was_evaluated": True, "blocking_failures": 0, "checks_passed": 4}
    unevaluated = {"was_evaluated": False, "blocking_failures": 0, "checks_passed": 6}
    bool_metric = {"was_evaluated": True, "blocking_failures": False, "checks_passed": 5}

    assert should_accept_section_enhancement(initial, better) is True
    assert should_accept_section_enhancement(initial, cleaner) is True
    assert should_accept_section_enhancement(initial, regressed_blocking) is False
    assert should_accept_section_enhancement(initial, stalled) is False
    assert should_accept_section_enhancement(initial, unevaluated) is False
    assert should_accept_section_enhancement(initial, bool_metric) is False


def test_recommendation_integrity_gate_and_shared_completion_predicate():
    passing = {
        "evaluation_schema_version": 2,
        "verdict": "pass",
        "needs_improvement": False,
        "unverified_recommendations": [
            {"recommendation": "Add unverified IP", "reason": "No proof"}
        ],
        "summary": {"evaluated_sections": 2},
    }
    apply_recommendation_integrity_gate(passing)
    assert passing["verdict"] == SectionGateVerdict.NEEDS_ENHANCEMENT.value
    assert passing["needs_improvement"] is True

    # Failing verdict must stay fail (never upgraded to needs_enhancement)
    failing = {
        "evaluation_schema_version": 2,
        "verdict": "fail",
        "needs_improvement": True,
        "unverified_recommendations": [
            {"recommendation": "Add unverified IP", "reason": "No proof"}
        ],
        "summary": {"evaluated_sections": 2},
    }
    apply_recommendation_integrity_gate(failing)
    assert failing["verdict"] == SectionGateVerdict.FAIL.value
    assert failing["needs_improvement"] is True

    # Clean pass without unverified recommendations remains pass
    clean = {
        "evaluation_schema_version": 2,
        "verdict": "pass",
        "needs_improvement": False,
        "unverified_recommendations": [],
        "summary": {"evaluated_sections": 2},
    }
    apply_recommendation_integrity_gate(clean)
    assert clean["verdict"] == SectionGateVerdict.PASS.value
    assert clean["needs_improvement"] is False

    # Shared verdict completion check matches SavedReportEvaluation.succeeded
    assert is_completed_gate_verdict(SectionGateVerdict.PASS) is True
    assert is_completed_gate_verdict("needs_enhancement") is True
    assert is_completed_gate_verdict("fail") is True
    assert is_completed_gate_verdict("unavailable") is False
    assert is_completed_gate_verdict(None) is False

    assert is_evaluation_assessment_complete(clean) is True
    assert (
        SavedReportEvaluation(profile={}, quality_assessment=clean, evaluation_route={}).succeeded
        is True
    )
    unavailable = {
        "evaluation_schema_version": 2,
        "verdict": "unavailable",
        "summary": {"evaluated_sections": 0},
    }
    assert is_evaluation_assessment_complete(unavailable) is False
    assert (
        SavedReportEvaluation(
            profile={}, quality_assessment=unavailable, evaluation_route={}
        ).succeeded
        is False
    )


# ---------------------------------------------------------------------------
# 3. GenerationRun Trace Lifecycle & Stage Span State Machine
# ---------------------------------------------------------------------------


def test_generation_run_stage_transitions_auto_close_open_spans_and_guard_terminal():
    run = GenerationRun(tool_name="Havoc", model="google/gemini-2.5-flash")
    assert run.phase is RunLifecyclePhase.RUNNING
    assert run.stages["initialization"].started_at is not None
    assert run.stages["initialization"].ended_at is None

    # Starting web_search closes still-open initialization span deterministically
    run.start_stage("web_search")
    assert run.stages["initialization"].ended_at is not None
    assert run.stages["web_search"].started_at is not None
    assert run.stages["web_search"].ended_at is None

    # Starting profile_synthesis closes web_search
    run.start_stage("profile_synthesis")
    assert run.stages["web_search"].ended_at is not None
    assert run.stages["profile_synthesis"].ended_at is None

    # Failing closes profile_synthesis and transitions to terminal FAILED
    run.fail(RuntimeError("synthesis boom"))
    assert run.phase is RunLifecyclePhase.FAILED
    assert run.stages["profile_synthesis"].ended_at == run.error_at
    assert run.completed_at == run.error_at
    assert run.error == "synthesis boom"

    # Post-terminal transitions are rejected
    with pytest.raises(ValueError):
        run.start_stage("quality_validation")
    with pytest.raises(ValueError):
        run.end_stage("profile_synthesis")
    with pytest.raises(ValueError):
        run.complete(profile=True)
    with pytest.raises(ValueError):
        run.fail(RuntimeError("second failure"))

    # to_trace() exposes expected backwards-compatible fields
    trace = run.to_trace(api_calls=[{"purpose": "research"}])
    assert trace["tool_name"] == "Havoc"
    assert trace["started_at"] is not None
    assert trace["completed_at"] is not None
    assert trace["failed_at"] is not None
    assert trace["api_calls"] == [{"purpose": "research"}]
    assert trace["contract_valid"] is False
    assert trace["error"] == "synthesis boom"
    assert isinstance(trace["wall_clock_ms"], int)
    assert trace["stages"]["web_search"]["ended_at"] is not None
    assert trace["stages"]["profile_synthesis"]["ended_at"] is not None

    # project_trace() also receives closed web_search stage and schema provenance
    exported = project_trace(run)
    assert "end_time" in exported["stages"]["web_search"]
    assert "duration_ms" in exported["stages"]["web_search"]
    assert exported["schema_version"] == 1
    assert exported["claim_attribution_schema_version"] == 5
    assert exported["evidence_admissibility_schema_version"] == 1
    assert "pipeline_version" not in exported
    assert "knowledge_base_version" not in exported


def test_generation_run_complete_closes_open_stage_and_rejects_post_terminal():
    run = GenerationRun(tool_name="Sliver", model="google/gemini-2.5-flash")
    run.start_stage("quality_validation")
    run.contract_valid = True
    run.complete(profile=True)

    assert run.phase is RunLifecyclePhase.COMPLETED
    assert run.stages["quality_validation"].ended_at == run.completed_at
    assert run.completed_profile is True

    trace = run.to_trace()
    assert trace["failed_at"] is None
    assert trace["error"] is None
    assert trace["contract_valid"] is True
    assert trace["stages"]["quality_validation"]["ended_at"] is not None

    with pytest.raises(ValueError):
        run.fail(RuntimeError("late failure"))
    with pytest.raises(ValueError):
        run.complete(profile=False)


# ---------------------------------------------------------------------------
# 4. Claim Attribution Schema Era Verification Machine
# ---------------------------------------------------------------------------


def test_claim_attribution_era_classifier_and_dispatch_across_all_eras():
    legacy_tables = flatten({"webSearchSources": {"primarySources": []}})
    assert classify_claim_attribution_era(legacy_tables) == (
        ClaimAttributionEra.LEGACY_MISSING,
        None,
    )
    assert attribution_status(legacy_tables) == (ClaimAttributionStatus.LEGACY, None)

    malformed_tables = flatten({"claimAttribution": ["not-a-dict"]})
    assert classify_claim_attribution_era(malformed_tables) == (
        ClaimAttributionEra.MALFORMED,
        None,
    )
    assert attribution_status(malformed_tables) == (ClaimAttributionStatus.UNATTRIBUTED, None)

    unsupported_tables = flatten({"claimAttribution": {"schemaVersion": "99", "claims": []}})
    assert classify_claim_attribution_era(unsupported_tables) == (
        ClaimAttributionEra.UNSUPPORTED,
        "99",
    )
    assert attribution_status(unsupported_tables) == (ClaimAttributionStatus.UNATTRIBUTED, "99")

    v2_tables = flatten(_v2_profile())
    assert classify_claim_attribution_era(v2_tables) == (ClaimAttributionEra.V2_PROSE, "2")
    assert attribution_status(v2_tables) == (ClaimAttributionStatus.ATTRIBUTED, "2")

    v4_tables = flatten(_v4_or_v5_profile(version="4"))
    assert classify_claim_attribution_era(v4_tables) == (ClaimAttributionEra.V4_EMBEDDED_ROLE, "4")
    assert attribution_status(v4_tables) == (ClaimAttributionStatus.ATTRIBUTED, "4")

    v5_valid_tables = flatten(_v4_or_v5_profile(version="5", valid_sha=True))
    assert classify_claim_attribution_era(v5_valid_tables) == (
        ClaimAttributionEra.V5_SNAPSHOT_ATTESTED,
        "5",
    )
    assert attribution_status(v5_valid_tables) == (ClaimAttributionStatus.ATTRIBUTED, "5")

    v5_bad_sha_tables = flatten(_v4_or_v5_profile(version="5", valid_sha=False))
    assert attribution_status(v5_bad_sha_tables) == (ClaimAttributionStatus.UNATTRIBUTED, "5")


# ---------------------------------------------------------------------------
# 5. Speed, CPU & Allocation Optimizations
# ---------------------------------------------------------------------------


def test_source_context_serialized_once_per_bucket_across_complete_profile(monkeypatch):
    class Messages:
        def create(self, **kwargs):
            if kwargs["response_format"] is ConsistencyEvaluation:
                return SimpleNamespace(parsed=_consistency_payload())
            prompt = kwargs["messages"][0]["content"]
            for name in SECTION_CRITERIA:
                if f"Section name: {name}\n" in prompt:
                    return SimpleNamespace(
                        parsed=SectionValidationResult.model_validate(_section_judge_payload(name))
                    )
            raise AssertionError("Unknown section in prompt")

    validator = ParallelSectionValidator(SimpleNamespace(messages=Messages()))
    serialize_calls: list[bool] = []
    original_builder = validator._build_serialized_source_context

    def counting_builder(*, include_claim_evidence: bool) -> str:
        serialize_calls.append(include_claim_evidence)
        return original_builder(include_claim_evidence=include_claim_evidence)

    monkeypatch.setattr(validator, "_build_serialized_source_context", counting_builder)

    profile = {
        "webSearchSources": {
            "searchQueriesUsed": ["q1"],
            "primarySources": [{"sourceId": "S1", "url": "https://example.com/a", "title": "A"}],
            "searchStrategy": "Reviewed primary reports.",
        },
        "technicalDetails": {
            "architecture": "Client-server C++ agent.",
            "operatingSystems": ["Windows 11"],
            "capabilities": ["Shell execution"],
            "dependencies": ["WinHTTP"],
        },
        "commandAndControl": {
            "communicationMethods": "HTTPS over port 443.",
            "commonCommands": ["shell", "upload"],
        },
        "threatIntelligence": {
            "entities": {"threatActors": [{"name": "Example Actor"}]},
            "riskAssessment": {"riskFactors": ["Remote access"]},
        },
        "forensicArtifacts": {
            "fileSystemArtifacts": ["payload.dll"],
            "registryArtifacts": ["HKCU\\Software\\Example"],
            "networkArtifacts": ["example.test:443"],
        },
        "detectionAndMitigation": {
            "iocs": {"filenames": ["payload.dll"]},
            "behavioralIndicators": ["Unexpected service creation"],
        },
        "mitigationAndResponse": {
            "preventiveMeasures": ["Application control"],
            "detectionMethods": ["Monitor service creation"],
            "responseActions": ["Isolate host"],
        },
    }

    result = validator.validate_complete_profile(
        profile,
        tool_name=None,
        evidence_text="At least some attested evidence text " * 200,
    )

    assert result["verdict"] == "pass"
    assert len(result["section_validations"]) == 7
    # Built at most twice (base context + claim-evidence context), NOT 7 times!
    assert len(serialize_calls) == 2
    assert set(serialize_calls) == {False, True}


def test_sequential_validation_reuses_serialized_source_context_across_revalidation(monkeypatch):
    call_count = 0

    class Messages:
        def create(self, **kwargs):
            nonlocal call_count
            if kwargs["response_format"] is ConsistencyEvaluation:
                return SimpleNamespace(parsed=_consistency_payload())
            call_count += 1
            if call_count == 1:
                payload = _section_judge_payload("technicalDetails")
                payload["checks"][-1] = {
                    "check_id": "operational_utility",
                    "passed": False,
                    "finding": "Needs more implementation detail.",
                }
                return SimpleNamespace(parsed=SectionValidationResult.model_validate(payload))
            return SimpleNamespace(
                parsed=SectionValidationResult.model_validate(
                    _section_judge_payload("technicalDetails")
                )
            )

    validator = SectionValidator(SimpleNamespace(messages=Messages()))
    serialize_calls: list[bool] = []
    original_builder = validator._build_serialized_source_context

    def counting_builder(*, include_claim_evidence: bool) -> str:
        serialize_calls.append(include_claim_evidence)
        return original_builder(include_claim_evidence=include_claim_evidence)

    monkeypatch.setattr(validator, "_build_serialized_source_context", counting_builder)
    monkeypatch.setattr(
        validator,
        "_enhance_section_with_web_search",
        lambda _name, content, _tool: {
            **content,
            "architecture": "Detailed client-server C++ architecture.",
        },
    )

    profile = {
        "technicalDetails": {
            "architecture": "Client-server C++ agent.",
            "operatingSystems": ["Windows 11"],
            "capabilities": ["Shell execution"],
            "dependencies": ["WinHTTP"],
        },
    }

    result = validator.validate_complete_profile(profile, tool_name="Example")

    assert result["verdict"] == "pass"
    assert result["validation_attempts"]["technicalDetails"] == 2
    # Serialized ONCE for technicalDetails and reused during enhancement revalidation
    assert serialize_calls == [False]


def test_validate_section_with_context_accepts_explicit_serialized_source_context(monkeypatch):
    captured: list[str] = []

    class Messages:
        def create(self, **kwargs):
            captured.append(kwargs["messages"][0]["content"])
            return SimpleNamespace(
                parsed=SectionValidationResult.model_validate(
                    _section_judge_payload("technicalDetails")
                )
            )

    validator = SectionValidator(SimpleNamespace(messages=Messages()))
    monkeypatch.setattr(
        validator,
        "_build_serialized_source_context",
        lambda **_kwargs: (_ for _ in ()).throw(
            AssertionError("must not rebuild serialized source_context when precomputed")
        ),
    )

    precomputed = json.dumps({"sourceLedger": {"precomputed": True}}, indent=2)
    result = validator.validate_section_with_context(
        "technicalDetails",
        {
            "architecture": "Modular C++ backdoor.",
            "operatingSystems": ["Windows 10"],
            "capabilities": ["Shell"],
            "dependencies": ["WinHTTP"],
        },
        serialized_source_context=precomputed,
    )

    assert result["verdict"] == "pass"
    assert '"precomputed": true' in captured[0]


def test_parallel_enhancement_copies_only_target_section_not_whole_profile():
    class NoDeepCopySentinel:
        def __deepcopy__(self, _memo):
            raise AssertionError("Untouched profile sections must not be deep-copied")

    class MutatingEnhancer(ParallelSectionValidator):
        def _enhance_section_with_web_search(self, section_name, content, tool_name):
            # Mutates passed copy in-place to prove caller isolation
            content["capabilities"].append("Added capability")
            return content

        def validate_section(self, section_name, content):
            return {
                "section": section_name,
                "was_evaluated": True,
                "verdict": "pass",
                "recommendation": "PASS",
                "checks_passed": 6,
                "checks_total": 6,
                "blocking_failures": 0,
                "advisory_failures": 0,
            }

    validator = MutatingEnhancer(client=None)
    profile = {
        "technicalDetails": {"architecture": "Base", "capabilities": ["Shell"]},
        "webSearchSources": {"hugeSnapshot": NoDeepCopySentinel()},
        "lineage": {"sentinel": NoDeepCopySentinel()},
    }
    validation_results = {
        "section_validations": {
            "technicalDetails": {
                "section": "technicalDetails",
                "was_evaluated": True,
                "verdict": "needs_enhancement",
                "recommendation": "ENHANCE",
                "checks_passed": 4,
                "checks_total": 6,
                "blocking_failures": 0,
                "advisory_failures": 2,
            }
        }
    }

    enhancements = validator._enhance_sections_parallel(validation_results, profile, "Example")

    assert "technicalDetails" in enhancements
    assert enhancements["technicalDetails"].content["capabilities"] == ["Shell", "Added capability"]
    # Original profile section must remain unmutated until caller applies enhancement
    assert profile["technicalDetails"]["capabilities"] == ["Shell"]


def test_source_ledger_v2_renders_once_and_caches_section_json(monkeypatch):
    tables = flatten(_v2_profile(claim_count_per_class=8))
    render_calls = 0
    dumps_calls = 0
    real_render = source_ledger.render
    real_dumps = source_ledger.json.dumps

    def counting_render(arg):
        nonlocal render_calls
        render_calls += 1
        return real_render(arg)

    def counting_dumps(*args, **kwargs):
        nonlocal dumps_calls
        dumps_calls += 1
        return real_dumps(*args, **kwargs)

    monkeypatch.setattr(source_ledger, "render", counting_render)
    monkeypatch.setattr(source_ledger.json, "dumps", counting_dumps)

    status, version = attribution_status(tables)

    assert (status, version) == (ClaimAttributionStatus.ATTRIBUTED, "2")
    # 32 claims across 4 sections: render() called once, json.dumps() called once per section (4)
    assert render_calls == 1
    assert dumps_calls == 4


def test_source_ledger_pretokenizes_claim_once_per_record_and_dedupes_cited_ids_linearly(
    monkeypatch,
):
    long_excerpt = f"{'Background info. ' * 45}Remote access payload{' Trailing info.' * 45}"
    sources = [
        {
            "sourceId": f"S{i}",
            "url": f"https://example.com/report-{i}",
            "contentSnapshot": {
                "status": "captured",
                "text": long_excerpt,
                "sha256": f"{i:064x}",
            },
        }
        for i in range(1, 6)
    ]
    supports = [{"sourceId": f"S{i}", "excerpt": long_excerpt} for i in range(1, 6)]
    profile = {
        "webSearchSources": {"primarySources": []},
        "referencesAndIntelligenceSharing": {"sources": []},
        "threatIntelligence": {
            "riskAssessment": {
                "riskFactors": [
                    {
                        "value": "Remote access payload",
                        "evidenceRole": "direct_evidence",
                        "sourceIds": [f"S{i}" for i in range(1, 6)],
                        "supportingEvidence": supports,
                    }
                ]
            }
        },
        "forensicArtifacts": {},
        "detectionAndMitigation": {},
        "mitigationAndResponse": {},
    }

    token_calls = 0
    real_claim_tokens = source_ledger._claim_anchor_tokens

    def counting_claim_tokens(claim: str):
        nonlocal token_calls
        token_calls += 1
        return real_claim_tokens(claim)

    monkeypatch.setattr(source_ledger, "_claim_anchor_tokens", counting_claim_tokens)

    tables = flatten(profile, sources)
    gated, error = derive_embedded_attribution(tables, require_complete_classes=False)

    assert error is None
    # One claim with 5 supportingEvidence items -> tokenized ONCE, not 10 times!
    assert token_calls == 1

    # cite_sources deduplicates repeated source IDs preserving first-seen order
    cited = cite_sources(gated, access_date="2026-12-01")
    primary = cited.document["webSearchSources"]["primarySources"]
    assert [item["sourceId"] for item in primary] == [f"S{i}" for i in range(1, 6)]


def test_compiled_regex_helpers_in_markdown_and_section_validator():
    assert _humanize_section_name("detectionAndMitigation") == "Detection And Mitigation"
    assert _humanize_section_name("web_search_sources") == "Web Search Sources"

    validator = SectionValidator(client=None)
    assert validator._fix_and_parse_json('{"a": 1, "b": [2, 3,],}') == {"a": 1, "b": [2, 3]}
    extracted = validator._extract_json_from_text('Here is the result:\n```json\n{"ok": true}\n```')
    assert extracted == {"ok": True}


# ---------------------------------------------------------------------------
# 6. Clean ModelClient Lifecycle Teardown
# ---------------------------------------------------------------------------


def test_threat_profile_generator_close_and_context_manager_close_client(monkeypatch):
    closed = 0

    class CloseableClient:
        def close(self) -> None:
            nonlocal closed
            closed += 1

    monkeypatch.setattr(
        "src.core.threat_profile_generator.create_model_client",
        lambda: CloseableClient(),
    )

    with ThreatProfileGenerator(enable_tracing=False, enable_metrics=False) as gen:
        assert closed == 0
        assert gen.client is not None

    assert closed == 1

    # Client without close() is handled safely
    monkeypatch.setattr(
        "src.core.threat_profile_generator.create_model_client",
        lambda: SimpleNamespace(),
    )
    gen_no_close = ThreatProfileGenerator(enable_tracing=False, enable_metrics=False)
    gen_no_close.close()


def test_evaluate_saved_report_always_closes_model_client(monkeypatch):
    closed = 0

    class CloseableClient:
        class _Messages:
            def create(self, **kwargs):
                if kwargs["response_format"] is ConsistencyEvaluation:
                    return SimpleNamespace(parsed=_consistency_payload())
                return SimpleNamespace(
                    parsed=SectionValidationResult.model_validate(
                        _section_judge_payload("technicalDetails")
                    )
                )

        def __init__(self):
            self.messages = self._Messages()

        def close(self) -> None:
            nonlocal closed
            closed += 1

    monkeypatch.setattr(
        "src.core.report_evaluator.create_model_client",
        lambda: CloseableClient(),
    )

    saved = evaluate_saved_report(
        {
            "technicalDetails": {
                "architecture": "Modular C++ backdoor.",
                "operatingSystems": ["Windows 10"],
                "capabilities": ["Shell"],
                "dependencies": ["WinHTTP"],
            }
        }
    )
    assert saved.succeeded is True
    assert closed == 1

    # Also closes client when an exception interrupts evaluation
    monkeypatch.setattr(
        ParallelSectionValidator,
        "validate_complete_profile",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError("validator crash")),
    )
    with pytest.raises(RuntimeError, match="validator crash"):
        evaluate_saved_report({"technicalDetails": {}})
    assert closed == 2
