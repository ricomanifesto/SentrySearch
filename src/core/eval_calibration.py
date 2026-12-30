"""Judge-analyst calibration metrics."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from src.core.sample_bounds import half_width
from src.domain.reports import (
    AnalystDisposition,
    ReportAnalyticsRecord,
    ReviewStatus,
    derive_review_status,
)

CALIBRATION_DELTA = 0.05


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
        cleared = review_status is ReviewStatus.REVIEWABLE
        if not cleared and review_status is not ReviewStatus.NEEDS_ATTENTION:
            continue
        accepted = record.analyst_disposition is AnalystDisposition.ACCEPTED
        if record.analyst_disposition is AnalystDisposition.UNREVIEWED:
            uncalibrated_evaluated_count += 1
        elif cleared and accepted:
            true_pass_count += 1
        elif cleared:
            false_pass_count += 1
        elif accepted:
            false_flag_count += 1
        else:
            true_flag_count += 1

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
