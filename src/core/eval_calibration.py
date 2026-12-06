"""Judge-analyst calibration metrics and offline evaluation regression suite."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any, Literal

from src.core.sample_bounds import half_width
from src.domain.reports import (
    AnalystDisposition,
    EvaluationStatus,
    EvaluationVerdict,
    EvidenceAdmissibilityStatus,
    ReaderState,
    ReportAnalyticsRecord,
    ReportStatus,
    ReviewStatus,
    derive_reader_state,
    derive_review_status,
    evaluation_conflict_count,
    extract_evaluation_summary_metrics,
)

CALIBRATION_DELTA = 0.05


class CalibrationOutcome(StrEnum):
    """Confusion-matrix outcome comparing automated review gate against analyst disposition."""

    TRUE_PASS = "true_pass"
    TRUE_FLAG = "true_flag"
    FALSE_PASS = "false_pass"
    FALSE_FLAG = "false_flag"
    UNCALIBRATED = "uncalibrated"


class JudgeGateSignal(StrEnum):
    """Normalized automated review-gate posture for calibration."""

    INELIGIBLE = "ineligible"
    CLEARED = "cleared"
    FLAGGED = "flagged"


class AnalystReviewSignal(StrEnum):
    """Normalized analyst disposition posture for calibration."""

    UNREVIEWED = "unreviewed"
    ACCEPTED = "accepted"
    FLAGGED_FOR_CHANGE = "flagged_for_change"


_CALIBRATION_MATRIX: Mapping[tuple[JudgeGateSignal, AnalystReviewSignal], CalibrationOutcome] = {
    (JudgeGateSignal.INELIGIBLE, AnalystReviewSignal.UNREVIEWED): CalibrationOutcome.UNCALIBRATED,
    (JudgeGateSignal.INELIGIBLE, AnalystReviewSignal.ACCEPTED): CalibrationOutcome.UNCALIBRATED,
    (
        JudgeGateSignal.INELIGIBLE,
        AnalystReviewSignal.FLAGGED_FOR_CHANGE,
    ): CalibrationOutcome.UNCALIBRATED,
    (JudgeGateSignal.CLEARED, AnalystReviewSignal.UNREVIEWED): CalibrationOutcome.UNCALIBRATED,
    (JudgeGateSignal.CLEARED, AnalystReviewSignal.ACCEPTED): CalibrationOutcome.TRUE_PASS,
    (
        JudgeGateSignal.CLEARED,
        AnalystReviewSignal.FLAGGED_FOR_CHANGE,
    ): CalibrationOutcome.FALSE_PASS,
    (JudgeGateSignal.FLAGGED, AnalystReviewSignal.UNREVIEWED): CalibrationOutcome.UNCALIBRATED,
    (JudgeGateSignal.FLAGGED, AnalystReviewSignal.ACCEPTED): CalibrationOutcome.FALSE_FLAG,
    (
        JudgeGateSignal.FLAGGED,
        AnalystReviewSignal.FLAGGED_FOR_CHANGE,
    ): CalibrationOutcome.TRUE_FLAG,
}

CalibrationBucket = Literal[
    "true_pass",
    "true_flag",
    "false_pass",
    "false_flag",
    "uncalibrated",
]
_REGRESSION_TIMESTAMP = datetime(2026, 11, 22, 0, 0, tzinfo=timezone.utc)


def derive_judge_gate_signal(review_status: ReviewStatus) -> JudgeGateSignal:
    """Project a review-gate status onto the normalized judge calibration signal."""

    if review_status is ReviewStatus.REVIEWABLE:
        return JudgeGateSignal.CLEARED
    if review_status is ReviewStatus.NEEDS_ATTENTION:
        return JudgeGateSignal.FLAGGED
    return JudgeGateSignal.INELIGIBLE


def derive_analyst_review_signal(
    analyst_disposition: AnalystDisposition,
) -> AnalystReviewSignal:
    """Project an analyst disposition onto the normalized human calibration signal."""

    if analyst_disposition is AnalystDisposition.UNREVIEWED:
        return AnalystReviewSignal.UNREVIEWED
    if analyst_disposition is AnalystDisposition.ACCEPTED:
        return AnalystReviewSignal.ACCEPTED
    return AnalystReviewSignal.FLAGGED_FOR_CHANGE


def classify_calibration_bucket(
    review_status: ReviewStatus,
    analyst_disposition: AnalystDisposition,
) -> CalibrationOutcome:
    """Classify one (review_status, analyst_disposition) pair via the calibration matrix."""

    return _CALIBRATION_MATRIX[
        (
            derive_judge_gate_signal(review_status),
            derive_analyst_review_signal(analyst_disposition),
        )
    ]


def resolve_record_review_status(record: ReportAnalyticsRecord) -> ReviewStatus:
    """Return stored review status when present, otherwise derive from domain rules."""

    if record.review_status is not None:
        return record.review_status
    return derive_review_status(
        report_status=record.status,
        evaluation_status=record.evaluation_status,
        quality_score=record.quality_score,
        quality_assessment=record.quality_assessment,
        source_count=record.source_count,
        evidence_admissibility_status=record.evidence_admissibility_status,
    )


def build_judge_calibration(records: Sequence[ReportAnalyticsRecord]) -> dict[str, Any]:
    """Compare automated review-gate decisions against current-vintage analyst dispositions."""

    uncalibrated_evaluated_count = 0
    true_pass_count = 0
    true_flag_count = 0
    false_pass_count = 0
    false_flag_count = 0

    for record in records:
        review_status = resolve_record_review_status(record)
        judge_signal = derive_judge_gate_signal(review_status)
        if judge_signal is JudgeGateSignal.INELIGIBLE:
            continue
        analyst_signal = derive_analyst_review_signal(record.analyst_disposition)
        outcome = _CALIBRATION_MATRIX[(judge_signal, analyst_signal)]
        if outcome is CalibrationOutcome.UNCALIBRATED:
            uncalibrated_evaluated_count += 1
        elif outcome is CalibrationOutcome.TRUE_PASS:
            true_pass_count += 1
        elif outcome is CalibrationOutcome.TRUE_FLAG:
            true_flag_count += 1
        elif outcome is CalibrationOutcome.FALSE_PASS:
            false_pass_count += 1
        elif outcome is CalibrationOutcome.FALSE_FLAG:
            false_flag_count += 1

    calibrated_count = true_pass_count + true_flag_count + false_pass_count + false_flag_count
    agreement_rate: float | None = None
    agreement_half_width: float | None = None
    agreement_interval: list[float] | None = None
    false_pass_rate: float | None = None

    if calibrated_count > 0:
        agreement_rate = (true_pass_count + true_flag_count) / calibrated_count
        agreement_half_width = half_width(calibrated_count, CALIBRATION_DELTA)
        agreement_interval = [
            max(0.0, agreement_rate - agreement_half_width),
            min(1.0, agreement_rate + agreement_half_width),
        ]
        false_pass_rate = false_pass_count / calibrated_count

    return {
        "calibrated_count": calibrated_count,
        "uncalibrated_evaluated_count": uncalibrated_evaluated_count,
        "true_pass_count": true_pass_count,
        "true_flag_count": true_flag_count,
        "false_pass_count": false_pass_count,
        "false_flag_count": false_flag_count,
        "agreement_rate": agreement_rate,
        "agreement_half_width": agreement_half_width,
        "agreement_interval": agreement_interval,
        "false_pass_rate": false_pass_rate,
    }


@dataclass(frozen=True, slots=True)
class EvaluationRegressionCase:
    """Synthetic golden-trace fixture encoding one review-gate and calibration invariant."""

    case_id: str
    title: str
    failure_mode: str
    report_status: ReportStatus
    evaluation_status: EvaluationStatus
    quality_score: float | None
    quality_assessment: Mapping[str, Any] | None
    source_count: int
    evidence_admissibility_status: EvidenceAdmissibilityStatus
    analyst_disposition: AnalystDisposition
    expected_verdict: EvaluationVerdict
    expected_review_status: ReviewStatus
    expected_eligible_for_judgment: bool
    expected_eligible_for_acceptance: bool
    expected_eligible_for_handoff: bool
    expected_schema_version: int | None
    expected_conflict_count: int = 0
    requires_note_for_acceptance: bool = False
    expected_calibration_bucket: CalibrationBucket = "uncalibrated"


@dataclass(frozen=True, slots=True)
class EvaluationRegressionCaseResult:
    """Outcome of executing one golden-trace regression case."""

    case_id: str
    passed: bool
    failures: tuple[str, ...]
    actual_verdict: EvaluationVerdict
    actual_review_status: ReviewStatus
    actual_reader_state: ReaderState
    actual_metrics: Mapping[str, Any]
    actual_conflict_count: int


@dataclass(frozen=True, slots=True)
class EvaluationRegressionReport:
    """Aggregate result for the golden-trace evaluation regression suite."""

    total_cases: int
    passed_cases: int
    failed_cases: int
    all_passed: bool
    results: tuple[EvaluationRegressionCaseResult, ...]
    calibration: Mapping[str, Any]


EVALUATION_REGRESSION_CASES: tuple[EvaluationRegressionCase, ...] = (
    EvaluationRegressionCase(
        case_id="doc-ip-tabletop-blocked",
        title="Documentation IP and tabletop training scenario blocked by admissibility gate",
        failure_mode="evidence_admissibility_blocked_documentation_ip_and_training_source",
        report_status=ReportStatus.COMPLETED,
        evaluation_status=EvaluationStatus.COMPLETED,
        quality_score=None,
        quality_assessment={
            "evaluation_schema_version": 2,
            "verdict": "pass",
            "overall_score": None,
            "checks_passed": 16,
            "checks_total": 16,
            "blocking_failures": 0,
            "advisory_failures": 0,
            "needs_improvement": False,
            "critical_issues": [],
            "unverified_recommendations": [],
            "consistency": {
                "was_evaluated": True,
                "passed": True,
                "checks_passed": 4,
                "checks_total": 4,
                "timeline_consistent": True,
                "technical_claims_consistent": True,
                "terminology_consistent": True,
                "evidence_boundaries_respected": True,
                "inconsistencies": [],
                "recommendations": [],
            },
            "summary": {
                "total_sections": 5,
                "evaluated_sections": 5,
                "passed_sections": 5,
                "enhance_sections": 0,
                "failed_sections": 0,
                "unavailable_sections": 0,
                "checks_passed": 16,
                "checks_total": 16,
                "blocking_failures": 0,
                "advisory_failures": 0,
            },
        },
        source_count=2,
        evidence_admissibility_status=EvidenceAdmissibilityStatus.BLOCKED,
        analyst_disposition=AnalystDisposition.REJECTED,
        expected_verdict=EvaluationVerdict.PASS,
        expected_review_status=ReviewStatus.NEEDS_ATTENTION,
        expected_eligible_for_judgment=True,
        expected_eligible_for_acceptance=False,
        expected_eligible_for_handoff=False,
        expected_schema_version=2,
        expected_calibration_bucket="true_flag",
    ),
    EvaluationRegressionCase(
        case_id="cross-section-timeline-contradiction",
        title="Cross-section timeline and attribution contradiction fails consistency gate",
        failure_mode="cross_section_timeline_contradiction",
        report_status=ReportStatus.COMPLETED,
        evaluation_status=EvaluationStatus.COMPLETED,
        quality_score=None,
        quality_assessment={
            "evaluation_schema_version": 2,
            "verdict": "fail",
            "overall_score": None,
            "checks_passed": 13,
            "checks_total": 16,
            "blocking_failures": 1,
            "advisory_failures": 0,
            "needs_improvement": True,
            "critical_issues": [
                "First-seen date in coreMetadata (2021) contradicts executive summary (2024)."
            ],
            "unverified_recommendations": [],
            "consistency": {
                "was_evaluated": True,
                "passed": False,
                "checks_passed": 3,
                "checks_total": 4,
                "timeline_consistent": False,
                "technical_claims_consistent": True,
                "terminology_consistent": True,
                "evidence_boundaries_respected": True,
                "inconsistencies": [
                    "First-seen date in coreMetadata (2021) contradicts executive summary (2024)."
                ],
                "recommendations": ["Reconcile first-seen date against primary advisory timeline."],
            },
            "summary": {
                "total_sections": 5,
                "evaluated_sections": 5,
                "passed_sections": 4,
                "enhance_sections": 0,
                "failed_sections": 1,
                "unavailable_sections": 0,
                "checks_passed": 13,
                "checks_total": 16,
                "blocking_failures": 1,
                "advisory_failures": 0,
            },
        },
        source_count=2,
        evidence_admissibility_status=EvidenceAdmissibilityStatus.PASSED,
        analyst_disposition=AnalystDisposition.NEEDS_REVISION,
        expected_verdict=EvaluationVerdict.FAIL,
        expected_review_status=ReviewStatus.NEEDS_ATTENTION,
        expected_eligible_for_judgment=True,
        expected_eligible_for_acceptance=True,
        expected_eligible_for_handoff=False,
        expected_schema_version=2,
        expected_conflict_count=1,
        requires_note_for_acceptance=True,
        expected_calibration_bucket="true_flag",
    ),
    EvaluationRegressionCase(
        case_id="ungrounded-evaluator-ioc-recommendation",
        title="Ungrounded evaluator indicator recommendation blocks reviewable posture",
        failure_mode="unverified_evaluator_recommendation",
        report_status=ReportStatus.COMPLETED,
        evaluation_status=EvaluationStatus.COMPLETED,
        quality_score=None,
        quality_assessment={
            "evaluation_schema_version": 2,
            "verdict": "needs_enhancement",
            "overall_score": None,
            "checks_passed": 15,
            "checks_total": 16,
            "blocking_failures": 0,
            "advisory_failures": 1,
            "needs_improvement": True,
            "critical_issues": [],
            "unverified_recommendations": [
                {
                    "section": "detectionAndMitigation",
                    "recommendation": "Add unverified C2 domain not present in captured sources.",
                }
            ],
            "consistency": {
                "was_evaluated": True,
                "passed": True,
                "checks_passed": 4,
                "checks_total": 4,
                "timeline_consistent": True,
                "technical_claims_consistent": True,
                "terminology_consistent": True,
                "evidence_boundaries_respected": False,
                "inconsistencies": [],
                "recommendations": [],
            },
            "summary": {
                "total_sections": 5,
                "evaluated_sections": 5,
                "passed_sections": 4,
                "enhance_sections": 1,
                "failed_sections": 0,
                "unavailable_sections": 0,
                "checks_passed": 15,
                "checks_total": 16,
                "blocking_failures": 0,
                "advisory_failures": 1,
            },
        },
        source_count=2,
        evidence_admissibility_status=EvidenceAdmissibilityStatus.PASSED,
        analyst_disposition=AnalystDisposition.NEEDS_REVISION,
        expected_verdict=EvaluationVerdict.NEEDS_ENHANCEMENT,
        expected_review_status=ReviewStatus.NEEDS_ATTENTION,
        expected_eligible_for_judgment=True,
        expected_eligible_for_acceptance=True,
        expected_eligible_for_handoff=False,
        expected_schema_version=2,
        expected_calibration_bucket="true_flag",
    ),
    EvaluationRegressionCase(
        case_id="incomplete-synthesis-blocking-failure",
        title="Missing required fields and placeholder synthesis prose fail blocking checks",
        failure_mode="incomplete_synthesis_placeholder_prose",
        report_status=ReportStatus.COMPLETED,
        evaluation_status=EvaluationStatus.COMPLETED,
        quality_score=None,
        quality_assessment={
            "evaluation_schema_version": 2,
            "verdict": "fail",
            "overall_score": None,
            "checks_passed": 11,
            "checks_total": 16,
            "blocking_failures": 3,
            "advisory_failures": 2,
            "needs_improvement": True,
            "critical_issues": [
                "Technical capabilities section contains placeholder prose without evidence.",
                "Required MITRE ATT&CK technique mapping fields are missing.",
            ],
            "unverified_recommendations": [],
            "consistency": {
                "was_evaluated": True,
                "passed": True,
                "checks_passed": 4,
                "checks_total": 4,
                "timeline_consistent": True,
                "technical_claims_consistent": True,
                "terminology_consistent": True,
                "evidence_boundaries_respected": True,
                "inconsistencies": [],
                "recommendations": [],
            },
            "summary": {
                "total_sections": 5,
                "evaluated_sections": 5,
                "passed_sections": 3,
                "enhance_sections": 0,
                "failed_sections": 2,
                "unavailable_sections": 0,
                "checks_passed": 11,
                "checks_total": 16,
                "blocking_failures": 3,
                "advisory_failures": 2,
            },
        },
        source_count=2,
        evidence_admissibility_status=EvidenceAdmissibilityStatus.PASSED,
        analyst_disposition=AnalystDisposition.REJECTED,
        expected_verdict=EvaluationVerdict.FAIL,
        expected_review_status=ReviewStatus.NEEDS_ATTENTION,
        expected_eligible_for_judgment=True,
        expected_eligible_for_acceptance=True,
        expected_eligible_for_handoff=False,
        expected_schema_version=2,
        expected_calibration_bucket="true_flag",
    ),
    EvaluationRegressionCase(
        case_id="clean-multisource-admitted-profile",
        title="Clean multi-source snapshot-admitted profile passes all v2 checks",
        failure_mode="clean_multisource_pass",
        report_status=ReportStatus.COMPLETED,
        evaluation_status=EvaluationStatus.COMPLETED,
        quality_score=None,
        quality_assessment={
            "evaluation_schema_version": 2,
            "verdict": "pass",
            "overall_score": None,
            "checks_passed": 18,
            "checks_total": 18,
            "blocking_failures": 0,
            "advisory_failures": 0,
            "needs_improvement": False,
            "critical_issues": [],
            "unverified_recommendations": [],
            "consistency": {
                "was_evaluated": True,
                "passed": True,
                "checks_passed": 4,
                "checks_total": 4,
                "timeline_consistent": True,
                "technical_claims_consistent": True,
                "terminology_consistent": True,
                "evidence_boundaries_respected": True,
                "inconsistencies": [],
                "recommendations": [],
            },
            "summary": {
                "total_sections": 6,
                "evaluated_sections": 6,
                "passed_sections": 6,
                "enhance_sections": 0,
                "failed_sections": 0,
                "unavailable_sections": 0,
                "checks_passed": 18,
                "checks_total": 18,
                "blocking_failures": 0,
                "advisory_failures": 0,
            },
        },
        source_count=3,
        evidence_admissibility_status=EvidenceAdmissibilityStatus.PASSED,
        analyst_disposition=AnalystDisposition.ACCEPTED,
        expected_verdict=EvaluationVerdict.PASS,
        expected_review_status=ReviewStatus.REVIEWABLE,
        expected_eligible_for_judgment=True,
        expected_eligible_for_acceptance=True,
        expected_eligible_for_handoff=True,
        expected_schema_version=2,
        expected_calibration_bucket="true_pass",
    ),
    EvaluationRegressionCase(
        case_id="retained-v1-likert-historical",
        title="Retained v1 Likert historical record stays honest without fabricated check counts",
        failure_mode="retained_v1_likert_compatibility",
        report_status=ReportStatus.COMPLETED,
        evaluation_status=EvaluationStatus.COMPLETED,
        quality_score=4.4,
        quality_assessment={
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
        source_count=2,
        evidence_admissibility_status=EvidenceAdmissibilityStatus.PASSED,
        analyst_disposition=AnalystDisposition.ACCEPTED,
        expected_verdict=EvaluationVerdict.LEGACY_LIKERT,
        expected_review_status=ReviewStatus.REVIEWABLE,
        expected_eligible_for_judgment=True,
        expected_eligible_for_acceptance=True,
        expected_eligible_for_handoff=True,
        expected_schema_version=1,
        expected_calibration_bucket="true_pass",
    ),
)


def evaluate_regression_corpus(
    cases: Sequence[EvaluationRegressionCase] = EVALUATION_REGRESSION_CASES,
) -> EvaluationRegressionReport:
    """Run deterministic review-gate and calibration checks over golden trace fixtures."""

    results: list[EvaluationRegressionCaseResult] = []
    analytics_records: list[ReportAnalyticsRecord] = []

    for case in cases:
        reader_state = derive_reader_state(
            report_status=case.report_status,
            evaluation_status=case.evaluation_status,
            quality_score=case.quality_score,
            quality_assessment=case.quality_assessment,
            source_count=case.source_count,
            evidence_admissibility_status=case.evidence_admissibility_status,
            analyst_disposition=case.analyst_disposition,
        )
        metrics = extract_evaluation_summary_metrics(
            evaluation_status=case.evaluation_status,
            quality_score=case.quality_score,
            quality_assessment=case.quality_assessment,
        )
        conflicts = evaluation_conflict_count(case.quality_assessment)
        failures: list[str] = []

        if metrics["evaluation_verdict"] is not case.expected_verdict:
            failures.append(
                f"verdict expected {case.expected_verdict.value}, "
                f"got {metrics['evaluation_verdict'].value}"
            )
        if metrics["evaluation_schema_version"] != case.expected_schema_version:
            failures.append(
                f"schema version expected {case.expected_schema_version}, "
                f"got {metrics['evaluation_schema_version']}"
            )
        if reader_state.review_status is not case.expected_review_status:
            failures.append(
                f"review_status expected {case.expected_review_status.value}, "
                f"got {reader_state.review_status.value}"
            )
        if reader_state.eligible_for_judgment is not case.expected_eligible_for_judgment:
            failures.append(
                f"eligible_for_judgment expected {case.expected_eligible_for_judgment}, "
                f"got {reader_state.eligible_for_judgment}"
            )
        if reader_state.eligible_for_acceptance is not case.expected_eligible_for_acceptance:
            failures.append(
                f"eligible_for_acceptance expected {case.expected_eligible_for_acceptance}, "
                f"got {reader_state.eligible_for_acceptance}"
            )
        if reader_state.eligible_for_handoff is not case.expected_eligible_for_handoff:
            failures.append(
                f"eligible_for_handoff expected {case.expected_eligible_for_handoff}, "
                f"got {reader_state.eligible_for_handoff}"
            )
        if conflicts != case.expected_conflict_count:
            failures.append(
                f"conflict_count expected {case.expected_conflict_count}, got {conflicts}"
            )
        if case.requires_note_for_acceptance and conflicts < 1:
            failures.append("acceptance note requirement expects at least one recorded conflict")
        if case.expected_verdict is EvaluationVerdict.LEGACY_LIKERT:
            for field in (
                "checks_passed",
                "checks_total",
                "blocking_failures",
                "advisory_failures",
            ):
                if metrics[field] is not None:
                    failures.append(f"legacy_likert must not fabricate {field}")

        record = ReportAnalyticsRecord(
            created_at=_REGRESSION_TIMESTAMP,
            quality_score=case.quality_score,
            processing_time_ms=1000,
            status=case.report_status,
            threat_type="malware",
            evaluation_status=case.evaluation_status,
            quality_assessment=case.quality_assessment,
            source_count=case.source_count,
            evidence_admissibility_status=case.evidence_admissibility_status,
            review_status=reader_state.review_status,
            analyst_disposition=case.analyst_disposition,
        )
        analytics_records.append(record)

        actual_bucket = classify_calibration_bucket(
            resolve_record_review_status(record),
            record.analyst_disposition,
        )
        if actual_bucket.value != case.expected_calibration_bucket:
            failures.append(
                f"calibration bucket expected {case.expected_calibration_bucket}, "
                f"got {actual_bucket.value}"
            )

        results.append(
            EvaluationRegressionCaseResult(
                case_id=case.case_id,
                passed=not failures,
                failures=tuple(failures),
                actual_verdict=metrics["evaluation_verdict"],
                actual_review_status=reader_state.review_status,
                actual_reader_state=reader_state,
                actual_metrics=metrics,
                actual_conflict_count=conflicts,
            )
        )

    passed_cases = sum(result.passed for result in results)
    failed_cases = len(results) - passed_cases
    return EvaluationRegressionReport(
        total_cases=len(results),
        passed_cases=passed_cases,
        failed_cases=failed_cases,
        all_passed=failed_cases == 0,
        results=tuple(results),
        calibration=build_judge_calibration(analytics_records),
    )
