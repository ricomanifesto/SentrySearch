"""Tests for workspace context, calibration, and recommendation state machines and speed."""

from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any

import pytest

import src.core.eval_calibration as eval_calibration
import src.core.recommendation_integrity as recommendation_integrity
from src.core.source_urls import attestation_match_key, canonical_source_url
import src.core.workspace_context as workspace_context
from src.domain.reports import (
    AnalystDisposition,
    EvaluationStatus,
    EvidenceAdmissibilityStatus,
    ReportAnalyticsRecord,
    ReportStatus,
    ReviewStatus,
)


def _valid_prior_report(**overrides: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "id": "rep-100",
        "user_id": "analyst-1",
        "tool_name": "Cobalt Strike",
        "category": "malware",
        "created_at": "2026-10-15T12:00:00Z",
        "status": "completed",
        "generation_stage": "completed",
        "evaluation_status": "completed",
        "quality_score": 4.3,
        "claim_attribution_status": "attributed",
        "evidence_admissibility_status": "passed",
        "analyst_disposition": "accepted",
        "eligible_for_handoff": True,
        "web_sources": [
            {
                "source_id": "S1",
                "title": "CISA Advisory AA23-187A",
                "url": "https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-187a",
                "evidence_purpose": "operational",
                "evidence_disposition": "admitted",
                "evidence_snapshot_status": "captured",
            }
        ],
    }
    record.update(overrides)
    return record


# ---------------------------------------------------------------------------
# 1. Sibling Seed Validation & Budget Gate State Machine
# ---------------------------------------------------------------------------


def test_seed_rejection_reason_and_pipeline_stage_enums() -> None:
    reason_cls = workspace_context.SeedRejectionReason
    stage_cls = workspace_context.SeedPipelineStage

    expected_reasons = {
        "invalid_record",
        "unsupported_producer",
        "invalid_url",
        "credentialed_url",
        "unsafe_host",
        "promotion_marker",
        "training_or_non_operational",
        "invalid_reporting_fragment",
        "invalid_cve_id",
        "invalid_published_at",
        "invalid_exploitation_signal",
        "duplicate_source",
    }
    assert {member.value for member in reason_cls} == expected_reasons

    expected_stages = {
        "raw",
        "normalized",
        "safety_verified",
        "deduplicated",
        "admitted",
        "truncated",
        "rejected",
    }
    assert {member.value for member in stage_cls} == expected_stages

    assert workspace_context.can_transition_seed_stage(stage_cls.RAW, stage_cls.NORMALIZED) is True
    assert (
        workspace_context.can_transition_seed_stage(stage_cls.NORMALIZED, stage_cls.SAFETY_VERIFIED)
        is True
    )
    assert (
        workspace_context.can_transition_seed_stage(
            stage_cls.SAFETY_VERIFIED, stage_cls.DEDUPLICATED
        )
        is True
    )
    assert (
        workspace_context.can_transition_seed_stage(stage_cls.DEDUPLICATED, stage_cls.ADMITTED)
        is True
    )
    assert (
        workspace_context.can_transition_seed_stage(stage_cls.DEDUPLICATED, stage_cls.TRUNCATED)
        is True
    )
    assert workspace_context.can_transition_seed_stage(stage_cls.ADMITTED, stage_cls.RAW) is False
    assert (
        workspace_context.can_transition_seed_stage(stage_cls.REJECTED, stage_cls.ADMITTED) is False
    )


def test_validate_sibling_seeds_emits_typed_rejection_reasons() -> None:
    reason_cls = workspace_context.SeedRejectionReason
    bundle = workspace_context.validate_sibling_seed_context(
        [
            "not-a-dict",
            {"producer": "unknown", "source_url": "https://www.cisa.gov/a"},
            {"producer": "sentrydigest", "source_url": "ftp://example.net/a"},
            {"producer": "sentrydigest", "source_url": "https://user:pw@www.cisa.gov/a"},
            {"producer": "sentrydigest", "source_url": "http://127.0.0.1/internal"},
            {
                "producer": "sentrydigest",
                "source_url": "https://vendor-sec.org/post",
                "title": "[Virtual Event] Threat Summit",
            },
            {
                "producer": "sentrydigest",
                "source_url": "https://vendor-sec.org/tabletop/drill",
                "title": "Tabletop Exercise",
            },
            {
                "producer": "sentrydigest",
                "source_url": "https://www.cisa.gov/advisory/frag",
                "reporting_fragment": "bad-fragment",
            },
            {
                "producer": "sentrydigest",
                "source_url": "https://www.cisa.gov/advisory/cve",
                "cve_ids": ["NOT-A-CVE"],
            },
            {
                "producer": "sentrydigest",
                "source_url": "https://www.cisa.gov/advisory/ts",
                "published_at": "invalid-date",
            },
            {
                "producer": "sentrydigest",
                "source_url": "https://www.cisa.gov/advisory/signal",
                "exploitation_signal": {"tier": "not-a-valid-tier"},
            },
            {
                "producer": "sentrydigest",
                "source_url": "https://www.cisa.gov/advisory/dup",
            },
            {
                "producer": "sentryinsight",
                "source_url": "http://www.cisa.gov/advisory/dup/",
            },
        ]
    )

    assert len(bundle.seeds) == 1
    assert [item.reason for item in bundle.rejected] == [
        reason_cls.INVALID_RECORD,
        reason_cls.UNSUPPORTED_PRODUCER,
        reason_cls.INVALID_URL,
        reason_cls.CREDENTIALED_URL,
        reason_cls.UNSAFE_HOST,
        reason_cls.PROMOTION_MARKER,
        reason_cls.TRAINING_OR_NON_OPERATIONAL,
        reason_cls.INVALID_REPORTING_FRAGMENT,
        reason_cls.INVALID_CVE_ID,
        reason_cls.INVALID_PUBLISHED_AT,
        reason_cls.INVALID_EXPLOITATION_SIGNAL,
        reason_cls.DUPLICATE_SOURCE,
    ]
    assert all(isinstance(item.reason, reason_cls) for item in bundle.rejected)
    assert bundle.rejected[1].reason == "unsupported_producer"


# ---------------------------------------------------------------------------
# 2. Prior-Report Context Eligibility State Machine
# ---------------------------------------------------------------------------


def test_prior_report_eligibility_decision_enforces_invariants() -> None:
    decision_cls = workspace_context.PriorReportEligibilityDecision
    reason_cls = workspace_context.PriorReportIneligibilityReason

    assert decision_cls(eligible=True).reason is None
    assert decision_cls(eligible=False, reason=reason_cls.NOT_COMPLETED).eligible is False

    with pytest.raises(ValueError):
        decision_cls(eligible=True, reason=reason_cls.NOT_COMPLETED)
    with pytest.raises(ValueError):
        decision_cls(eligible=False, reason=None)


def test_evaluate_prior_report_eligibility_returns_specific_reasons() -> None:
    evaluate = workspace_context.evaluate_prior_report_eligibility
    reason_cls = workspace_context.PriorReportIneligibilityReason

    assert evaluate(_valid_prior_report(), expected_user_id="analyst-1").eligible is True

    assert evaluate("not-a-mapping").reason is reason_cls.NOT_MAPPING
    assert (
        evaluate(_valid_prior_report(user_id="other-user"), expected_user_id="analyst-1").reason
        is reason_cls.WRONG_WORKSPACE_USER
    )
    assert (
        evaluate(
            _valid_prior_report(tool_name="Sliver C2"),
            normalized_target="cobalt strike",
        ).reason
        is reason_cls.TOOL_MISMATCH
    )
    assert (
        evaluate(_valid_prior_report(category="[Virtual Event] Promo")).reason
        is reason_cls.UNSAFE_PROMOTION_CONTENT
    )
    assert (
        evaluate(_valid_prior_report(status="generating", generation_stage="validating")).reason
        is reason_cls.NOT_COMPLETED
    )
    assert (
        evaluate(_valid_prior_report(evaluation_status="pending")).reason
        is reason_cls.EVALUATION_NOT_COMPLETED
    )
    assert (
        evaluate(_valid_prior_report(evaluation_verdict="fail")).reason
        is reason_cls.DISALLOWED_EVALUATION_VERDICT
    )
    assert (
        evaluate(_valid_prior_report(blocking_failures=1)).reason
        is reason_cls.EVALUATION_FAILURES_PRESENT
    )
    assert (
        evaluate(_valid_prior_report(evidence_admissibility_status="blocked")).reason
        is reason_cls.EVIDENCE_ADMISSIBILITY_NOT_PASSED
    )
    assert (
        evaluate(_valid_prior_report(evidence_admissibility={"status": "blocked"})).reason
        is reason_cls.EVIDENCE_ADMISSIBILITY_NOT_PASSED
    )
    assert (
        evaluate(_valid_prior_report(analyst_disposition="rejected")).reason
        is reason_cls.DISPOSITION_NOT_ACCEPTED
    )
    assert (
        evaluate(_valid_prior_report(current_disposition={"disposition": "rejected"})).reason
        is reason_cls.DISPOSITION_NOT_ACCEPTED
    )
    assert (
        evaluate(_valid_prior_report(claim_attribution_status="unattributed")).reason
        is reason_cls.UNATTRIBUTED_CLAIMS
    )
    assert (
        evaluate(_valid_prior_report(claim_attribution_status="legacy")).reason
        is reason_cls.LEGACY_CLAIM_SCHEMA
    )
    assert (
        evaluate(_valid_prior_report(eligible_for_handoff=False)).reason
        is reason_cls.EXPLICITLY_INELIGIBLE_FOR_HANDOFF
    )
    assert (
        evaluate(_valid_prior_report(quality_assessment="malformed")).reason
        is reason_cls.INVALID_QUALITY_ASSESSMENT
    )
    assert (
        evaluate(_valid_prior_report(quality_score=float("nan"))).reason
        is reason_cls.INVALID_QUALITY_SCORE
    )


def test_build_prior_workspace_context_filters_by_expected_user_id() -> None:
    own_report = _valid_prior_report(id="rep-own", user_id="analyst-1")
    other_report = _valid_prior_report(id="rep-other", user_id="analyst-2")

    context = workspace_context.build_prior_workspace_context(
        "Cobalt Strike",
        [own_report, other_report],
        expected_user_id="analyst-1",
    )

    assert [report.report_id for report in context.reports] == ["rep-own"]
    assert context.considered_count == 2
    assert context.excluded_count == 1


# ---------------------------------------------------------------------------
# 3. Judge-Analyst Calibration Confusion-Matrix State Machine
# ---------------------------------------------------------------------------


def test_calibration_state_machine_is_total_over_all_signals() -> None:
    outcome_cls = eval_calibration.CalibrationOutcome
    judge_cls = eval_calibration.JudgeGateSignal
    analyst_cls = eval_calibration.AnalystReviewSignal
    matrix = eval_calibration._CALIBRATION_MATRIX

    assert {member.value for member in outcome_cls} == {
        "true_pass",
        "true_flag",
        "false_pass",
        "false_flag",
        "uncalibrated",
    }
    assert {member.value for member in judge_cls} == {"ineligible", "cleared", "flagged"}
    assert {member.value for member in analyst_cls} == {
        "unreviewed",
        "accepted",
        "flagged_for_change",
    }

    expected_keys = {(j, a) for j in judge_cls for a in analyst_cls}
    assert set(matrix.keys()) == expected_keys
    assert all(isinstance(val, outcome_cls) for val in matrix.values())

    for review_status in ReviewStatus:
        signal = eval_calibration.derive_judge_gate_signal(review_status)
        assert isinstance(signal, judge_cls)
    for disposition in AnalystDisposition:
        signal = eval_calibration.derive_analyst_review_signal(disposition)
        assert isinstance(signal, analyst_cls)

    assert (
        eval_calibration.classify_calibration_bucket(
            ReviewStatus.REVIEWABLE, AnalystDisposition.ACCEPTED
        )
        is outcome_cls.TRUE_PASS
    )
    assert (
        eval_calibration.classify_calibration_bucket(
            ReviewStatus.NEEDS_ATTENTION, AnalystDisposition.REJECTED
        )
        is outcome_cls.TRUE_FLAG
    )
    assert (
        eval_calibration.classify_calibration_bucket(
            ReviewStatus.REVIEWABLE, AnalystDisposition.NEEDS_REVISION
        )
        is outcome_cls.FALSE_PASS
    )
    assert (
        eval_calibration.classify_calibration_bucket(
            ReviewStatus.NEEDS_ATTENTION, AnalystDisposition.ACCEPTED
        )
        is outcome_cls.FALSE_FLAG
    )
    assert (
        eval_calibration.classify_calibration_bucket(
            ReviewStatus.REVIEWABLE, AnalystDisposition.UNREVIEWED
        )
        is outcome_cls.UNCALIBRATED
    )
    assert (
        eval_calibration.classify_calibration_bucket(
            ReviewStatus.GENERATION_FAILED, AnalystDisposition.ACCEPTED
        )
        is outcome_cls.UNCALIBRATED
    )

    records = [
        ReportAnalyticsRecord(
            created_at=datetime(2026, 11, 22, 0, 0, tzinfo=timezone.utc),
            quality_score=None,
            processing_time_ms=1000,
            status=ReportStatus.COMPLETED,
            threat_type="malware",
            evaluation_status=EvaluationStatus.COMPLETED,
            source_count=2,
            evidence_admissibility_status=EvidenceAdmissibilityStatus.PASSED,
            review_status=ReviewStatus.REVIEWABLE,
            analyst_disposition=AnalystDisposition.ACCEPTED,
        ),
        ReportAnalyticsRecord(
            created_at=datetime(2026, 11, 22, 0, 0, tzinfo=timezone.utc),
            quality_score=None,
            processing_time_ms=1000,
            status=ReportStatus.FAILED,
            threat_type="malware",
            evaluation_status=EvaluationStatus.UNRECORDED,
            source_count=0,
            evidence_admissibility_status=EvidenceAdmissibilityStatus.UNASSESSED,
            review_status=ReviewStatus.GENERATION_FAILED,
            analyst_disposition=AnalystDisposition.ACCEPTED,
        ),
    ]
    summary = eval_calibration.build_judge_calibration(records)
    assert summary["calibrated_count"] == 1
    assert summary["uncalibrated_evaluated_count"] == 0
    assert summary["true_pass_count"] == 1


# ---------------------------------------------------------------------------
# 4. Workspace Context Speed & Call-Count Optimizations
# ---------------------------------------------------------------------------


def test_workspace_context_precompiles_whitespace_regex() -> None:
    assert isinstance(workspace_context._WHITESPACE_RE, re.Pattern)


def test_check_url_and_text_safety_skips_duplicate_unquote_promotion_scan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    checked_inputs: list[str] = []
    real_has_promotion_marker = workspace_context.has_promotion_marker

    def counting_marker(value: str, *args: Any, **kwargs: Any) -> bool:
        checked_inputs.append(value)
        return real_has_promotion_marker(value, *args, **kwargs)

    monkeypatch.setattr(workspace_context, "has_promotion_marker", counting_marker)

    plain_url = "https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-187a"
    result = workspace_context._check_url_and_text_safety(
        raw_url=plain_url,
        canonical_url=plain_url,
        title="CISA Advisory",
        summary="Operational malware analysis.",
    )
    assert result is None
    assert checked_inputs.count(plain_url) == 1

    checked_inputs.clear()
    encoded_url = "https://vendor-security.com/blog/%5Bvirtual%20event%5D"
    encoded_result = workspace_context._check_url_and_text_safety(
        raw_url=encoded_url,
        canonical_url=encoded_url,
        title="Post",
        summary="Summary",
    )
    assert encoded_result is not None
    assert encoded_result[0] is workspace_context.SeedRejectionReason.PROMOTION_MARKER


def test_extract_verified_operational_source_urls_classifies_each_source_at_most_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    call_count = 0
    real_classify_sources = workspace_context.classify_sources

    def counting_classify_sources(sources: Any) -> Any:
        nonlocal call_count
        call_count += 1
        return real_classify_sources(sources)

    monkeypatch.setattr(workspace_context, "classify_sources", counting_classify_sources)

    report = _valid_prior_report(
        web_sources=[
            {
                "source_id": "S1",
                "title": "CISA Advisory 1",
                "url": "https://www.cisa.gov/advisories/aa26-001a",
                "evidence_purpose": "operational",
                "evidence_disposition": "admitted",
            },
            {
                "source_id": "S2",
                "title": "Mandiant Analysis",
                "url": "https://cloud.google.com/blog/topics/threat-intelligence/analysis",
                "evidence_purpose": "operational",
                "evidence_disposition": "admitted",
            },
            {
                "source_id": "S3",
                "title": "RFC 5737 Documentation IPs",
                "url": "https://www.rfc-editor.org/rfc/rfc5737.html",
            },
        ]
    )

    urls = workspace_context._extract_verified_operational_source_urls(report)

    assert urls == (
        "https://www.cisa.gov/advisories/aa26-001a",
        "https://cloud.google.com/blog/topics/threat-intelligence/analysis",
    )
    assert call_count <= 3


@pytest.mark.parametrize(
    "raw_url",
    [
        "HTTPS://www.CISA.gov/news-events/advisory/#section",
        "http://Vendor-Sec.com/advisory/alpha/?utm_source=feed&b=2&a=1#frag",
        "https://attack.mitre.org/software/S0154/",
        "https://msrc.microsoft.com:443/update-guide/vulnerability/CVE-2024-30051?fbclid=xyz&k=v",
        "https://8.8.8.8/report?gclid=abc",
    ],
)
def test_validate_public_http_url_parses_once_and_matches_source_url_helpers(
    monkeypatch: pytest.MonkeyPatch,
    raw_url: str,
) -> None:
    import src.core.source_urls as source_urls

    urlsplit_calls = 0
    real_urlsplit = source_urls.urlsplit

    def counting_urlsplit(url: str, *args: Any, **kwargs: Any) -> Any:
        nonlocal urlsplit_calls
        urlsplit_calls += 1
        return real_urlsplit(url, *args, **kwargs)

    expected_canonical = canonical_source_url(raw_url)
    expected_match_key = attestation_match_key(raw_url)

    monkeypatch.setattr(source_urls, "urlsplit", counting_urlsplit)

    canonical, match_key = workspace_context._validate_public_http_url(raw_url)

    assert urlsplit_calls == 1
    assert canonical == expected_canonical
    assert match_key == expected_match_key


# ---------------------------------------------------------------------------
# 5. Recommendation Integrity State Machine & Lazy Memoized Scanning
# ---------------------------------------------------------------------------


def test_recommendation_integrity_enums_and_post_verification_gate() -> None:
    outcome_cls = recommendation_integrity.RecommendationVerificationOutcome
    action_cls = recommendation_integrity.PostVerificationGateAction
    resolve = recommendation_integrity.resolve_post_verification_gate_action

    assert {member.value for member in outcome_cls} == {
        "no_ioc_assertion",
        "verified_grounded",
        "unverified_ungrounded",
    }
    assert resolve(current_verdict="pass", has_unverified=False) is action_cls.PRESERVE
    assert (
        resolve(current_verdict="pass", has_unverified=True)
        is action_cls.DOWNGRADE_PASS_TO_ENHANCEMENT
    )
    assert resolve(current_verdict="fail", has_unverified=True) is action_cls.FLAG_NEEDS_IMPROVEMENT


def test_validate_quality_recommendations_skips_snapshot_build_when_no_ioc_requested(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    snapshot_calls = 0
    candidate_calls = 0
    real_snapshot = recommendation_integrity._operational_snapshot_text
    real_candidates = recommendation_integrity._candidate_values

    def counting_snapshot(*args: Any, **kwargs: Any) -> str:
        nonlocal snapshot_calls
        snapshot_calls += 1
        return real_snapshot(*args, **kwargs)

    def counting_candidates(field: str, text: str) -> list[str]:
        nonlocal candidate_calls
        candidate_calls += 1
        return real_candidates(field, text)

    monkeypatch.setattr(recommendation_integrity, "_operational_snapshot_text", counting_snapshot)
    monkeypatch.setattr(recommendation_integrity, "_candidate_values", counting_candidates)

    assessment: dict[str, Any] = {
        "verdict": "pass",
        "needs_improvement": False,
        "recommendations": ["Clarify the timeline of initial access and lateral movement."],
        "consistency": {"recommendations": ["Align malware family naming across sections."]},
        "section_validations": {
            "summary": {"improvement_suggestions": ["Tighten executive impact phrasing."]},
            "detection": {"improvement_suggestions": ["Add telemetry prerequisites."]},
        },
    }
    sources = [
        {
            "sourceId": "S1",
            "evidencePurpose": "operational",
            "contentSnapshot": {"status": "captured", "text": "Observed 8.8.8.8 and c2.vendor.org"},
        }
    ]

    recommendation_integrity.validate_quality_recommendations(assessment, sources)

    assert snapshot_calls == 0
    assert candidate_calls == 0
    assert assessment["unverified_recommendations"] == []
    assert assessment["needs_improvement"] is False
    assert assessment["verdict"] == "pass"


def test_validate_quality_recommendations_memoizes_snapshot_ioc_extraction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sha256_hash = "a" * 64
    snapshot_body = (
        f"Observed C2 IP 8.8.8.8, domain c2.threat-intel.org, "
        f"url https://c2.threat-intel.org/beacon, and sha256 {sha256_hash}."
    )
    snapshot_calls = 0
    snapshot_field_scans: dict[str, int] = {}
    real_snapshot = recommendation_integrity._operational_snapshot_text
    real_candidates = recommendation_integrity._candidate_values

    def counting_snapshot(*args: Any, **kwargs: Any) -> str:
        nonlocal snapshot_calls
        snapshot_calls += 1
        return real_snapshot(*args, **kwargs)

    def counting_candidates(field: str, text: str) -> list[str]:
        if text == snapshot_body:
            snapshot_field_scans[field] = snapshot_field_scans.get(field, 0) + 1
        return real_candidates(field, text)

    monkeypatch.setattr(recommendation_integrity, "_operational_snapshot_text", counting_snapshot)
    monkeypatch.setattr(recommendation_integrity, "_candidate_values", counting_candidates)

    grounded_rec = (
        f"Include IP 8.8.8.8, domain c2.threat-intel.org, "
        f"url https://c2.threat-intel.org/beacon, and sha256 {sha256_hash}."
    )
    ungrounded_rec = "Include IP 1.1.1.1 and domain unknown.threat-intel.org from memory."

    assessment: dict[str, Any] = {
        "verdict": "pass",
        "needs_improvement": False,
        "recommendations": [f"{grounded_rec} (top {idx})" for idx in range(6)],
        "consistency": {
            "recommendations": [f"{grounded_rec} (consistency {idx})" for idx in range(4)]
        },
        "section_validations": {
            f"section_{idx}": {
                "improvement_suggestions": [
                    f"{grounded_rec} (sec {idx})",
                    ungrounded_rec if idx == 0 else f"Verify sha256 {sha256_hash} (sec {idx})",
                ]
            }
            for idx in range(5)
        },
    }
    sources = [
        {
            "sourceId": "S1",
            "evidencePurpose": "operational",
            "contentSnapshot": {"status": "captured", "text": snapshot_body},
        }
    ]

    recommendation_integrity.validate_quality_recommendations(assessment, sources)

    assert snapshot_calls == 1
    assert snapshot_field_scans == {"ips": 1, "domains": 1, "urls": 1, "hashes": 1}
    assert assessment["needs_improvement"] is True
    assert assessment["verdict"] == "needs_enhancement"
    assert len(assessment["unverified_recommendations"]) == 1
    assert len(assessment["recommendation_evidence"]) == 19
