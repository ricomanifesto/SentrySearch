"""Judge-analyst calibration metrics."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from enum import StrEnum
from typing import Any

from src.core.sample_bounds import half_width
from src.domain.reports import (
    AnalystDisposition,
    ReportAnalyticsRecord,
    ReviewStatus,
    derive_review_status,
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
