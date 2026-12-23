import type { AnalyticsData, GenerationErrorCode } from './api-contracts';

export type FailureCategoryId =
  | 'evidence_gate'
  | 'rubric_blocking'
  | 'rubric_advisory'
  | 'evaluator_unavailable'
  | 'model_output_contract'
  | 'provider_transport'
  | 'persistence_or_unrecorded';

export type FailureCategoryBucket = {
  id: FailureCategoryId;
  label: string;
  description: string;
  count: number | null;
  share: number | null;
  measured: boolean;
};

export type FailureCategorySummary = {
  totalRecordedFailures: number | null;
  hasRecordedFailures: boolean;
  measuredCategoryCount: number;
  unmeasuredCategoryCount: number;
  emptyStateLabel: string;
  categories: FailureCategoryBucket[];
};

export type FailureCategoryInput = {
  overview?: {
    evaluated_v2_reports?: number;
    gate_failed_reports?: number;
    gate_needs_enhancement_reports?: number;
    evaluation_failed_reports?: number;
  } | null;
  generation_failure_breakdown?: AnalyticsData['generation_failure_breakdown'] | null;
};

const ERROR_CODE_CATEGORY: Record<GenerationErrorCode, FailureCategoryId> = {
  evidence_inadmissible: 'evidence_gate',
  evidence_incomplete: 'evidence_gate',
  evidence_unattested: 'evidence_gate',
  evidence_unavailable: 'evidence_gate',
  model_output_invalid: 'model_output_contract',
  model_request_rejected: 'model_output_contract',
  provider_rate_limited: 'provider_transport',
  provider_unavailable: 'provider_transport',
  provider_timeout: 'provider_transport',
  persistence_failed: 'persistence_or_unrecorded',
  unknown: 'persistence_or_unrecorded',
};

const CATEGORY_METADATA: ReadonlyArray<{
  id: FailureCategoryId;
  label: string;
  description: string;
}> = [
  {
    id: 'evidence_gate',
    label: 'Evidence & admissibility holds',
    description:
      'Runs stopped by inadmissible, incomplete, unattested, or unavailable operational evidence.',
  },
  {
    id: 'rubric_blocking',
    label: 'Blocking rubric gate failures',
    description:
      'Completed reports that failed one or more blocking binary evaluation criteria.',
  },
  {
    id: 'rubric_advisory',
    label: 'Advisory enhancement holds',
    description:
      'Completed reports held for advisory criterion enhancements before reuse.',
  },
  {
    id: 'evaluator_unavailable',
    label: 'Evaluator execution failures',
    description:
      'Completed drafts whose automated criterion evaluation did not finish.',
  },
  {
    id: 'model_output_contract',
    label: 'Model output & request rejections',
    description:
      'Runs stopped by invalid structured output or rejected model requests.',
  },
  {
    id: 'provider_transport',
    label: 'Provider availability & timeouts',
    description:
      'Runs stopped by upstream rate limits, route unavailability, or request timeouts.',
  },
  {
    id: 'persistence_or_unrecorded',
    label: 'Storage & unrecorded causes',
    description:
      'Runs stopped during record persistence or carrying an unrecorded legacy cause.',
  },
];

function nonNegativeCount(value: number | undefined): number | null {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : null;
}

/**
 * Aggregates gate holds and typed pipeline failures strictly by structural
 * category labels without reading target names, prompts, or source text.
 * Preserves null counts when a category is unmeasured in the current window.
 */
export function buildFailureCategorySummary(
  input: FailureCategoryInput | null | undefined,
): FailureCategorySummary {
  const overview = input?.overview ?? null;
  const breakdown = input?.generation_failure_breakdown;
  const hasBreakdown = Array.isArray(breakdown);

  const breakdownCounts = new Map<FailureCategoryId, number>();
  if (hasBreakdown) {
    for (const entry of breakdown) {
      const categoryId = Object.hasOwn(ERROR_CODE_CATEGORY, entry.error_code)
        ? ERROR_CODE_CATEGORY[entry.error_code]
        : 'persistence_or_unrecorded';
      const increment = nonNegativeCount(entry.report_count) ?? 0;
      breakdownCounts.set(categoryId, (breakdownCounts.get(categoryId) ?? 0) + increment);
    }
  }

  const evaluatedV2 = nonNegativeCount(overview?.evaluated_v2_reports);
  const binaryEvaluated = evaluatedV2 !== null && evaluatedV2 > 0;

  const rawCounts: Record<FailureCategoryId, number | null> = {
    evidence_gate: hasBreakdown ? (breakdownCounts.get('evidence_gate') ?? 0) : null,
    rubric_blocking: binaryEvaluated ? nonNegativeCount(overview?.gate_failed_reports) : null,
    rubric_advisory: binaryEvaluated
      ? nonNegativeCount(overview?.gate_needs_enhancement_reports)
      : null,
    evaluator_unavailable: nonNegativeCount(overview?.evaluation_failed_reports),
    model_output_contract: hasBreakdown
      ? (breakdownCounts.get('model_output_contract') ?? 0)
      : null,
    provider_transport: hasBreakdown ? (breakdownCounts.get('provider_transport') ?? 0) : null,
    persistence_or_unrecorded: hasBreakdown
      ? (breakdownCounts.get('persistence_or_unrecorded') ?? 0)
      : null,
  };

  let measuredTotal = 0;
  let measuredCategoryCount = 0;
  let unmeasuredCategoryCount = 0;

  for (const meta of CATEGORY_METADATA) {
    const count = rawCounts[meta.id];
    if (count === null) {
      unmeasuredCategoryCount += 1;
    } else {
      measuredCategoryCount += 1;
      measuredTotal += count;
    }
  }

  const totalRecordedFailures = measuredCategoryCount > 0 ? measuredTotal : null;
  const hasRecordedFailures = totalRecordedFailures !== null && totalRecordedFailures > 0;

  const categories: FailureCategoryBucket[] = CATEGORY_METADATA.map((meta) => {
    const count = rawCounts[meta.id];
    return {
      ...meta,
      count,
      share:
        count !== null && totalRecordedFailures !== null && totalRecordedFailures > 0
          ? count / totalRecordedFailures
          : null,
      measured: count !== null,
    };
  });

  return {
    totalRecordedFailures,
    hasRecordedFailures,
    measuredCategoryCount,
    unmeasuredCategoryCount,
    emptyStateLabel:
      measuredCategoryCount === 0 ? 'Failure categories unmeasured' : 'No failed checks recorded',
    categories,
  };
}
