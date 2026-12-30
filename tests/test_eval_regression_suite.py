"""Offline golden-trace regression suite and judge-analyst calibration tests."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from src.core.eval_calibration import CALIBRATION_DELTA, build_judge_calibration
from src.core.sample_bounds import half_width
from src.domain.reports import (
    AnalystDisposition,
    EvaluationStatus,
    EvaluationVerdict,
    EvidenceAdmissibilityStatus,
    ReportAnalyticsRecord,
    ReportStatus,
    ReviewStatus,
    derive_evaluation_verdict,
    derive_reader_state,
    evaluation_conflict_count,
    extract_evaluation_summary_metrics,
    has_completed_evaluation_payload,
    has_completed_v2_evaluation,
)

CREATED_AT = datetime(2026, 11, 22, 12, 0, tzinfo=timezone.utc)


def _v2_assessment(
    *,
    verdict: str = "pass",
    checks_passed: int = 16,
    checks_total: int = 16,
    blocking_failures: int = 0,
    advisory_failures: int = 0,
    passed_sections: int = 5,
    failed_sections: int = 0,
    unavailable_sections: int = 0,
    consistency_passed: bool = True,
    inconsistencies: list[str] | None = None,
    unverified_recommendations: list[dict[str, str]] | None = None,
    critical_issues: list[str] | None = None,
    needs_improvement: bool | None = None,
) -> dict:
    return {
        "evaluation_schema_version": 2,
        "verdict": verdict,
        "overall_score": None,
        "checks_passed": checks_passed,
        "checks_total": checks_total,
        "blocking_failures": blocking_failures,
        "advisory_failures": advisory_failures,
        "needs_improvement": (
            needs_improvement if needs_improvement is not None else verdict != "pass"
        ),
        "critical_issues": critical_issues or [],
        "unverified_recommendations": unverified_recommendations or [],
        "consistency": {
            "was_evaluated": True,
            "passed": consistency_passed,
            "checks_passed": 4 if consistency_passed else 3,
            "checks_total": 4,
            "timeline_consistent": consistency_passed,
            "technical_claims_consistent": True,
            "terminology_consistent": True,
            "evidence_boundaries_respected": True,
            "inconsistencies": inconsistencies or [],
            "recommendations": [],
        },
        "summary": {
            "total_sections": passed_sections + failed_sections + unavailable_sections,
            "evaluated_sections": passed_sections + failed_sections,
            "passed_sections": passed_sections,
            "enhance_sections": 1 if verdict == "needs_enhancement" else 0,
            "failed_sections": failed_sections,
            "unavailable_sections": unavailable_sections,
            "checks_passed": checks_passed,
            "checks_total": checks_total,
            "blocking_failures": blocking_failures,
            "advisory_failures": advisory_failures,
        },
    }


def _analytics_record(
    *,
    status: ReportStatus = ReportStatus.COMPLETED,
    evaluation_status: EvaluationStatus = EvaluationStatus.COMPLETED,
    quality_score: float | None = None,
    quality_assessment: dict | None = None,
    review_status: ReviewStatus | None = None,
    analyst_disposition: AnalystDisposition = AnalystDisposition.UNREVIEWED,
    evidence_admissibility_status: EvidenceAdmissibilityStatus = EvidenceAdmissibilityStatus.PASSED,
    source_count: int = 2,
) -> ReportAnalyticsRecord:
    return ReportAnalyticsRecord(
        created_at=CREATED_AT,
        quality_score=quality_score,
        processing_time_ms=2500,
        status=status,
        threat_type="remote_access_trojan",
        evaluation_status=evaluation_status,
        quality_assessment=quality_assessment,
        source_count=source_count,
        evidence_admissibility_status=evidence_admissibility_status,
        review_status=review_status,
        analyst_disposition=analyst_disposition,
    )


@pytest.mark.parametrize(
    (
        "assessment",
        "quality_score",
        "admissibility",
        "disposition",
        "verdict",
        "review_status",
        "eligible_for_acceptance",
        "conflicts",
        "bucket",
    ),
    [
        pytest.param(
            _v2_assessment(),
            None,
            EvidenceAdmissibilityStatus.BLOCKED,
            AnalystDisposition.REJECTED,
            EvaluationVerdict.PASS,
            ReviewStatus.NEEDS_ATTENTION,
            False,
            0,
            "true_flag",
            id="doc-ip-tabletop-blocked",
        ),
        pytest.param(
            _v2_assessment(
                verdict="fail",
                checks_passed=13,
                blocking_failures=1,
                passed_sections=4,
                failed_sections=1,
                consistency_passed=False,
                inconsistencies=["First-seen date (2021) contradicts the summary (2024)."],
                critical_issues=["First-seen date (2021) contradicts the summary (2024)."],
            ),
            None,
            EvidenceAdmissibilityStatus.PASSED,
            AnalystDisposition.NEEDS_REVISION,
            EvaluationVerdict.FAIL,
            ReviewStatus.NEEDS_ATTENTION,
            True,
            1,
            "true_flag",
            id="cross-section-timeline-contradiction",
        ),
        pytest.param(
            _v2_assessment(
                verdict="needs_enhancement",
                checks_passed=15,
                advisory_failures=1,
                passed_sections=4,
                unverified_recommendations=[
                    {
                        "section": "detectionAndMitigation",
                        "recommendation": "Add a C2 domain not present in captured sources.",
                    }
                ],
            ),
            None,
            EvidenceAdmissibilityStatus.PASSED,
            AnalystDisposition.NEEDS_REVISION,
            EvaluationVerdict.NEEDS_ENHANCEMENT,
            ReviewStatus.NEEDS_ATTENTION,
            True,
            0,
            "true_flag",
            id="ungrounded-evaluator-ioc-recommendation",
        ),
        pytest.param(
            _v2_assessment(
                verdict="fail",
                checks_passed=11,
                blocking_failures=3,
                advisory_failures=2,
                passed_sections=3,
                failed_sections=2,
                critical_issues=["Technical capabilities section contains placeholder prose."],
            ),
            None,
            EvidenceAdmissibilityStatus.PASSED,
            AnalystDisposition.REJECTED,
            EvaluationVerdict.FAIL,
            ReviewStatus.NEEDS_ATTENTION,
            True,
            0,
            "true_flag",
            id="incomplete-synthesis-blocking-failure",
        ),
        pytest.param(
            _v2_assessment(checks_passed=18, checks_total=18, passed_sections=6),
            None,
            EvidenceAdmissibilityStatus.PASSED,
            AnalystDisposition.ACCEPTED,
            EvaluationVerdict.PASS,
            ReviewStatus.REVIEWABLE,
            True,
            0,
            "true_pass",
            id="clean-multisource-admitted-profile",
        ),
        pytest.param(
            {
                "overall_score": 4.4,
                "needs_improvement": False,
                "critical_issues": [],
                "consistency": {"is_consistent": True, "inconsistencies": []},
                "summary": {
                    "total_sections": 5,
                    "passed_sections": 5,
                    "failed_sections": 0,
                    "unavailable_sections": 0,
                },
            },
            4.4,
            EvidenceAdmissibilityStatus.PASSED,
            AnalystDisposition.ACCEPTED,
            EvaluationVerdict.LEGACY_LIKERT,
            ReviewStatus.REVIEWABLE,
            True,
            0,
            "true_pass",
            id="retained-v1-likert-historical",
        ),
    ],
)
def test_documented_failure_modes_keep_review_gates_and_calibration(
    assessment,
    quality_score,
    admissibility,
    disposition,
    verdict,
    review_status,
    eligible_for_acceptance,
    conflicts,
    bucket,
):
    state = derive_reader_state(
        report_status=ReportStatus.COMPLETED,
        evaluation_status=EvaluationStatus.COMPLETED,
        quality_score=quality_score,
        quality_assessment=assessment,
        source_count=2,
        evidence_admissibility_status=admissibility,
        analyst_disposition=disposition,
    )
    metrics = extract_evaluation_summary_metrics(
        evaluation_status=EvaluationStatus.COMPLETED,
        quality_score=quality_score,
        quality_assessment=assessment,
    )
    calibration = build_judge_calibration(
        [
            _analytics_record(
                quality_score=quality_score,
                quality_assessment=assessment,
                review_status=state.review_status,
                analyst_disposition=disposition,
                evidence_admissibility_status=admissibility,
            )
        ]
    )

    assert metrics["evaluation_verdict"] is verdict
    assert state.review_status is review_status
    assert state.eligible_for_judgment is True
    assert state.eligible_for_acceptance is eligible_for_acceptance
    assert state.eligible_for_handoff is (review_status is ReviewStatus.REVIEWABLE)
    assert evaluation_conflict_count(assessment) == conflicts
    assert calibration["calibrated_count"] == calibration[f"{bucket}_count"] == 1
    if verdict is EvaluationVerdict.LEGACY_LIKERT:
        assert metrics["evaluation_schema_version"] == 1
        for field in ("checks_passed", "checks_total", "blocking_failures", "advisory_failures"):
            assert metrics[field] is None, field
    else:
        assert metrics["evaluation_schema_version"] == 2


def test_v2_domain_helpers_keep_retained_v1_records_honest_without_fabricating_checks():
    v2_pass = _v2_assessment(verdict="pass", checks_passed=14, checks_total=14)
    v2_unavail = _v2_assessment(verdict="unavailable", checks_passed=0, checks_total=0)
    v1_legacy = {"overall_score": 4.4, "summary": {"passed_sections": 5, "failed_sections": 0}}

    assert has_completed_v2_evaluation(v2_pass) is True
    assert has_completed_v2_evaluation(v2_unavail) is False
    assert has_completed_v2_evaluation(v1_legacy) is False
    assert has_completed_v2_evaluation(None) is False

    assert has_completed_evaluation_payload(quality_score=None, quality_assessment=v2_pass) is True
    assert (
        has_completed_evaluation_payload(quality_score=None, quality_assessment=v2_unavail) is False
    )
    assert has_completed_evaluation_payload(quality_score=4.4, quality_assessment=v1_legacy) is True

    assert (
        derive_evaluation_verdict(
            evaluation_status=EvaluationStatus.COMPLETED,
            quality_score=None,
            quality_assessment=v2_pass,
        )
        is EvaluationVerdict.PASS
    )
    assert (
        derive_evaluation_verdict(
            evaluation_status=EvaluationStatus.PENDING,
            quality_score=None,
            quality_assessment=v2_pass,
        )
        is EvaluationVerdict.UNRECORDED
    )
    assert (
        derive_evaluation_verdict(
            evaluation_status=EvaluationStatus.FAILED,
            quality_score=4.4,
            quality_assessment=v1_legacy,
        )
        is EvaluationVerdict.UNRECORDED
    )

    v2_metrics = extract_evaluation_summary_metrics(
        evaluation_status=EvaluationStatus.COMPLETED,
        quality_score=None,
        quality_assessment=v2_pass,
    )
    assert v2_metrics == {
        "evaluation_verdict": EvaluationVerdict.PASS,
        "evaluation_schema_version": 2,
        "checks_passed": 14,
        "checks_total": 14,
        "blocking_failures": 0,
        "advisory_failures": 0,
    }

    legacy_metrics = extract_evaluation_summary_metrics(
        evaluation_status=EvaluationStatus.COMPLETED,
        quality_score=4.4,
        quality_assessment=v1_legacy,
    )
    assert legacy_metrics == {
        "evaluation_verdict": EvaluationVerdict.LEGACY_LIKERT,
        "evaluation_schema_version": 1,
        "checks_passed": None,
        "checks_total": None,
        "blocking_failures": None,
        "advisory_failures": None,
    }

    summary_fallback_metrics = extract_evaluation_summary_metrics(
        evaluation_status=EvaluationStatus.COMPLETED,
        quality_score=None,
        quality_assessment={
            "evaluation_schema_version": 2,
            "verdict": "needs_enhancement",
            "summary": {
                "checks_passed": 11,
                "checks_total": 12,
                "blocking_failures": 0,
                "advisory_failures": 1,
            },
        },
    )
    assert summary_fallback_metrics == {
        "evaluation_verdict": EvaluationVerdict.NEEDS_ENHANCEMENT,
        "evaluation_schema_version": 2,
        "checks_passed": 11,
        "checks_total": 12,
        "blocking_failures": 0,
        "advisory_failures": 1,
    }


def test_v2_advisory_or_consistency_failures_prevent_reviewable_status():
    advisory_only = _v2_assessment(
        verdict="pass",
        checks_passed=15,
        checks_total=16,
        blocking_failures=0,
        advisory_failures=1,
        needs_improvement=False,
    )
    advisory_state = derive_reader_state(
        report_status=ReportStatus.COMPLETED,
        evaluation_status=EvaluationStatus.COMPLETED,
        quality_score=None,
        quality_assessment=advisory_only,
        source_count=2,
        evidence_admissibility_status=EvidenceAdmissibilityStatus.PASSED,
        analyst_disposition=AnalystDisposition.UNREVIEWED,
    )
    assert advisory_state.review_status is ReviewStatus.NEEDS_ATTENTION
    assert advisory_state.eligible_for_judgment is True
    assert advisory_state.eligible_for_acceptance is True
    assert advisory_state.eligible_for_handoff is False

    inconsistent = _v2_assessment(
        verdict="pass",
        checks_passed=16,
        checks_total=16,
        blocking_failures=0,
        advisory_failures=0,
        consistency_passed=False,
        inconsistencies=[],
        needs_improvement=False,
    )
    inconsistent_state = derive_reader_state(
        report_status=ReportStatus.COMPLETED,
        evaluation_status=EvaluationStatus.COMPLETED,
        quality_score=None,
        quality_assessment=inconsistent,
        source_count=2,
        evidence_admissibility_status=EvidenceAdmissibilityStatus.PASSED,
        analyst_disposition=AnalystDisposition.UNREVIEWED,
    )
    assert inconsistent_state.review_status is ReviewStatus.NEEDS_ATTENTION


def test_judge_calibration_computes_confusion_matrix_and_hoeffding_interval():
    records = [
        # True pass (judge reviewable, human accepted)
        _analytics_record(
            quality_assessment=_v2_assessment(verdict="pass"),
            review_status=ReviewStatus.REVIEWABLE,
            analyst_disposition=AnalystDisposition.ACCEPTED,
        ),
        _analytics_record(
            quality_assessment=_v2_assessment(verdict="pass"),
            review_status=ReviewStatus.REVIEWABLE,
            analyst_disposition=AnalystDisposition.ACCEPTED,
        ),
        # True flag (judge needs_attention, human needs_revision or rejected)
        _analytics_record(
            quality_assessment=_v2_assessment(verdict="fail", blocking_failures=1),
            review_status=ReviewStatus.NEEDS_ATTENTION,
            analyst_disposition=AnalystDisposition.NEEDS_REVISION,
        ),
        _analytics_record(
            quality_assessment=_v2_assessment(verdict="fail", blocking_failures=2),
            review_status=ReviewStatus.NEEDS_ATTENTION,
            analyst_disposition=AnalystDisposition.REJECTED,
        ),
        # False pass (judge reviewable, human needs_revision)
        _analytics_record(
            quality_assessment=_v2_assessment(verdict="pass"),
            review_status=ReviewStatus.REVIEWABLE,
            analyst_disposition=AnalystDisposition.NEEDS_REVISION,
        ),
        # False flag (judge needs_attention, human accepted)
        _analytics_record(
            quality_assessment=_v2_assessment(verdict="needs_enhancement", advisory_failures=1),
            review_status=ReviewStatus.NEEDS_ATTENTION,
            analyst_disposition=AnalystDisposition.ACCEPTED,
        ),
        # Uncalibrated evaluated records (still unreviewed)
        _analytics_record(
            quality_assessment=_v2_assessment(verdict="pass"),
            review_status=ReviewStatus.REVIEWABLE,
            analyst_disposition=AnalystDisposition.UNREVIEWED,
        ),
        # Non-evaluated or failed reports excluded from calibration
        _analytics_record(
            status=ReportStatus.FAILED,
            evaluation_status=EvaluationStatus.UNRECORDED,
            review_status=ReviewStatus.GENERATION_FAILED,
            analyst_disposition=AnalystDisposition.UNREVIEWED,
        ),
        _analytics_record(
            status=ReportStatus.COMPLETED,
            evaluation_status=EvaluationStatus.PENDING,
            review_status=ReviewStatus.EVALUATION_PENDING,
            analyst_disposition=AnalystDisposition.UNREVIEWED,
        ),
    ]

    calibration = build_judge_calibration(records)
    expected_hw = half_width(6, CALIBRATION_DELTA)
    expected_agreement = 4 / 6

    assert calibration == {
        "calibrated_count": 6,
        "uncalibrated_evaluated_count": 1,
        "true_pass_count": 2,
        "true_flag_count": 2,
        "false_pass_count": 1,
        "false_flag_count": 1,
        "agreement_rate": pytest.approx(expected_agreement),
        "agreement_half_width": pytest.approx(expected_hw),
        "agreement_interval": [
            pytest.approx(max(0.0, expected_agreement - expected_hw)),
            pytest.approx(min(1.0, expected_agreement + expected_hw)),
        ],
        "false_pass_rate": pytest.approx(1 / 6),
    }


def test_judge_calibration_handles_empty_or_unreviewed_records_honestly():
    calibration = build_judge_calibration(
        [
            _analytics_record(
                quality_assessment=_v2_assessment(verdict="pass"),
                review_status=ReviewStatus.REVIEWABLE,
                analyst_disposition=AnalystDisposition.UNREVIEWED,
            )
        ]
    )

    assert calibration == {
        "calibrated_count": 0,
        "uncalibrated_evaluated_count": 1,
        "true_pass_count": 0,
        "true_flag_count": 0,
        "false_pass_count": 0,
        "false_flag_count": 0,
        "agreement_rate": None,
        "agreement_half_width": None,
        "agreement_interval": None,
        "false_pass_rate": None,
    }
