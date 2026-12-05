import type {
  AnalystDisposition,
  EvaluationStatus,
  EvaluationVerdict,
  ListReportFilters,
  ReportSort,
  ReportSortField,
  ReviewStatus,
  SearchFilters,
  SortOrder,
} from './api-contracts';

export interface ReportQueryState {
  query: string;
  threatType: string;
  evaluationGate: '' | EvaluationVerdict;
  minQuality: string;
  dateRangeDays: string;
  reviewState: string;
  sortBy: ReportSortField;
  sortOrder: SortOrder;
}

export const defaultReportQuery: Readonly<ReportQueryState> = Object.freeze({
  query: '',
  threatType: '',
  evaluationGate: '',
  minQuality: '',
  dateRangeDays: '',
  reviewState: 'actionable',
  sortBy: 'created_at',
  sortOrder: 'desc',
});

export const evaluationGateFilterOptions: Array<{ value: '' | EvaluationVerdict; label: string }> = [
  { value: '', label: 'All gates' },
  { value: 'pass', label: 'Passed all checks' },
  { value: 'needs_enhancement', label: 'Needs enhancement' },
  { value: 'fail', label: 'Blocking failures' },
  { value: 'legacy_likert', label: 'Legacy 0–5 rubric' },
];

const validEvaluationVerdicts = new Set<EvaluationVerdict>([
  'pass',
  'needs_enhancement',
  'fail',
  'legacy_likert',
  'unrecorded',
]);

const acceptedSortFields = new Set<ReportSortField>([
  'created_at',
  'evaluation_verdict',
  'quality_score',
  'tool_name',
  'processing_time_ms',
]);

export const qualityFilterOptions = [
  { value: '', label: 'Any quality' },
  { value: '4.5', label: '4.50+ Excellent' },
  { value: '4.0', label: '4.00+ Good' },
  { value: '3.5', label: '3.50+ Acceptable' },
  { value: '3.0', label: '3.00+ Needs Improvement' },
];

export const dateRangeFilterOptions = [
  { value: '', label: 'Any time' },
  { value: '7', label: 'Last 7 days' },
  { value: '30', label: 'Last 30 days' },
  { value: '90', label: 'Last 90 days' },
  { value: '365', label: 'Last year' },
];

export const reviewStateFilterOptions = [
  { value: 'actionable', label: 'Unresolved work' },
  { value: 'unreviewed', label: 'Awaiting analyst judgment' },
  { value: 'needs_revision', label: 'Needs revision' },
  { value: 'accepted', label: 'Accepted for reuse' },
  { value: 'rejected', label: 'Rejected' },
  { value: 'reviewable', label: 'Reviewable' },
  { value: 'needs_attention', label: 'Needs attention' },
  { value: 'needs_evaluation', label: 'Needs evaluation' },
  { value: 'generation_failed', label: 'Generation failed' },
  { value: 'generating', label: 'Generating' },
  { value: 'all', label: 'All history' },
];

export function reviewStatusesForState(value: string): ReviewStatus[] | undefined {
  if (value === 'actionable' || ['unreviewed', 'needs_revision', 'accepted', 'rejected'].includes(value)) return undefined;
  if (value === 'all') return undefined;
  return reviewStateFilterOptions.some((option) => option.value === value)
    ? [value as ReviewStatus]
    : undefined;
}

export function analystDispositionsForState(value: string): AnalystDisposition[] | undefined {
  return ['unreviewed', 'needs_revision', 'accepted', 'rejected'].includes(value)
    ? [value as AnalystDisposition]
    : undefined;
}

export const reportSortOptions = [
  { value: 'created_at', label: 'Date created' },
  { value: 'evaluation_verdict', label: 'Evaluation gate' },
  { value: 'tool_name', label: 'Target name' },
  { value: 'processing_time_ms', label: 'Processing time' },
] satisfies Array<{ value: ReportSortField; label: string }>;

export const sortOrderOptions = [
  { value: 'desc', label: 'Descending' },
  { value: 'asc', label: 'Ascending' },
] satisfies Array<{ value: SortOrder; label: string }>;

export function toListReportFilters(state: ReportQueryState): ListReportFilters {
  return {
    query: state.query || undefined,
    threat_type: state.threatType || undefined,
    evaluation_verdicts: state.evaluationGate ? [state.evaluationGate] : undefined,
    min_quality: state.minQuality ? Number.parseFloat(state.minQuality) : undefined,
    review_statuses: reviewStatusesForState(state.reviewState),
    analyst_dispositions: analystDispositionsForState(state.reviewState),
    requires_action: state.reviewState === 'actionable',
    sort_by: state.sortBy,
    sort_order: state.sortOrder,
  };
}

export function toSearchFilters(state: ReportQueryState): SearchFilters {
  return {
    query: state.query || undefined,
    threat_types: state.threatType ? [state.threatType] : undefined,
    evaluation_verdicts: state.evaluationGate ? [state.evaluationGate] : undefined,
    min_quality_score: state.minQuality ? Number.parseFloat(state.minQuality) : undefined,
    date_range_days: state.dateRangeDays ? Number.parseInt(state.dateRangeDays, 10) : undefined,
    review_statuses: reviewStatusesForState(state.reviewState),
    analyst_dispositions: analystDispositionsForState(state.reviewState),
    requires_action: state.reviewState === 'actionable',
  };
}

export function toReportSort(state: ReportQueryState): ReportSort {
  return { sort_by: state.sortBy, sort_order: state.sortOrder };
}

export function countActiveReportFilters(state: ReportQueryState): number {
  return [state.query, state.threatType, state.evaluationGate, state.minQuality, state.dateRangeDays].filter(Boolean).length
    + (state.reviewState !== defaultReportQuery.reviewState ? 1 : 0);
}

export function reportQueryFromSearchParams(params: URLSearchParams): ReportQueryState {
  const sortBy = params.get('sort_by');
  const sortOrder = params.get('sort_order');
  const rawGate = params.get('evaluation_gate');
  return {
    query: params.get('query') || '',
    threatType: params.get('threat_type') || '',
    evaluationGate: rawGate && validEvaluationVerdicts.has(rawGate as EvaluationVerdict)
      ? rawGate as EvaluationVerdict
      : '',
    minQuality: params.get('min_quality') || '',
    dateRangeDays: params.get('date_range') || '',
    reviewState: reviewStateFilterOptions.some((option) => option.value === params.get('review_state'))
      ? params.get('review_state') as string
      : defaultReportQuery.reviewState,
    sortBy: sortBy && acceptedSortFields.has(sortBy as ReportSortField)
      ? sortBy as ReportSortField
      : defaultReportQuery.sortBy,
    sortOrder: sortOrder === 'asc' || sortOrder === 'desc'
      ? sortOrder
      : defaultReportQuery.sortOrder,
  };
}

export function reportQuerySearchParams(state: ReportQueryState, page = 1): URLSearchParams {
  const params = new URLSearchParams();
  if (state.query) params.set('query', state.query);
  if (state.threatType) params.set('threat_type', state.threatType);
  if (state.evaluationGate) params.set('evaluation_gate', state.evaluationGate);
  if (state.minQuality) params.set('min_quality', state.minQuality);
  if (state.dateRangeDays) params.set('date_range', state.dateRangeDays);
  if (state.reviewState !== defaultReportQuery.reviewState) params.set('review_state', state.reviewState);
  if (state.sortBy !== defaultReportQuery.sortBy) params.set('sort_by', state.sortBy);
  if (state.sortOrder !== defaultReportQuery.sortOrder) params.set('sort_order', state.sortOrder);
  if (page > 1) params.set('page', String(page));
  return params;
}

export type EvaluationGateSummaryInput = {
  evaluation_verdict?: EvaluationVerdict | null;
  evaluation_status?: EvaluationStatus | null;
  evaluation_schema_version?: number | null;
  checks_passed?: number | null;
  checks_total?: number | null;
  blocking_failures?: number | null;
  advisory_failures?: number | null;
  quality_score?: number | null;
};

export interface EvaluationGatePresentation {
  verdict: EvaluationVerdict;
  label: string;
  badge: string;
  value: string;
  detail: string;
  classes: string;
}

export function resolveEvaluationVerdict(input: EvaluationGateSummaryInput): EvaluationVerdict {
  if (input.evaluation_verdict && validEvaluationVerdicts.has(input.evaluation_verdict)) {
    return input.evaluation_verdict;
  }
  if (input.quality_score != null) {
    return 'legacy_likert';
  }
  return 'unrecorded';
}

export function getEvaluationVerdictLabel(verdict: EvaluationVerdict): string {
  switch (verdict) {
    case 'pass': return 'Passed all checks';
    case 'needs_enhancement': return 'Needs enhancement';
    case 'fail': return 'Failed gate';
    case 'legacy_likert': return 'Legacy 0–5 rubric';
    case 'unrecorded': return 'Not evaluated';
  }
}

export function getEvaluationGatePresentation(
  input: EvaluationGateSummaryInput,
): EvaluationGatePresentation {
  const verdict = resolveEvaluationVerdict(input);
  const hasChecks = typeof input.checks_passed === 'number'
    && typeof input.checks_total === 'number'
    && input.checks_total > 0;
  const checkRatio = hasChecks ? `${input.checks_passed}/${input.checks_total}` : null;

  switch (verdict) {
    case 'pass':
      return {
        verdict,
        label: 'Passed all checks',
        badge: 'Passed rubric',
        value: checkRatio ? `Passed · ${checkRatio}` : 'Passed',
        detail: '0 blocking failures · binary rubric',
        classes: 'bg-[var(--bg-success)] text-[var(--text-success)]',
      };

    case 'needs_enhancement': {
      const advisory = typeof input.advisory_failures === 'number' && input.advisory_failures > 0
        ? `${input.advisory_failures} advisory ${input.advisory_failures === 1 ? 'failure' : 'failures'} · 0 blocking`
        : 'Advisory findings · binary rubric';
      return {
        verdict,
        label: 'Needs enhancement',
        badge: 'Needs enhancement',
        value: checkRatio ? `Enhance · ${checkRatio}` : 'Needs enhancement',
        detail: advisory,
        classes: 'bg-[var(--bg-warning)] text-[var(--text-warning)]',
      };
    }

    case 'fail': {
      const blocking = typeof input.blocking_failures === 'number' && input.blocking_failures > 0
        ? input.blocking_failures
        : null;
      return {
        verdict,
        label: 'Failed gate',
        badge: 'Failed gate',
        value: blocking != null
          ? `Failed · ${blocking} blocking`
          : checkRatio
            ? `Failed · ${checkRatio}`
            : 'Failed gate',
        detail: checkRatio
          ? `${checkRatio} checks passed · binary rubric`
          : 'Blocking criterion failures · binary rubric',
        classes: 'bg-[var(--bg-danger)] text-[var(--text-danger)]',
      };
    }

    case 'legacy_likert':
      return {
        verdict,
        label: 'Legacy 0–5 rubric',
        badge: 'Legacy 0–5 rubric',
        value: input.quality_score != null
          ? `Legacy · ${Number(input.quality_score).toFixed(2)}/5`
          : 'Legacy 0–5 rubric',
        detail: 'Retired 0–5 rubric · re-run evaluation for binary checks',
        classes: 'bg-zinc-100 text-zinc-700',
      };

    case 'unrecorded':
      if (input.evaluation_status === 'pending') {
        return {
          verdict,
          label: 'Evaluation pending',
          badge: 'Evaluation pending',
          value: 'Evaluation pending',
          detail: 'Binary criterion checks are running',
          classes: 'bg-[var(--bg-accent)] text-[var(--text-accent)]',
        };
      }
      if (input.evaluation_status === 'failed') {
        return {
          verdict,
          label: 'Evaluation failed',
          badge: 'Evaluation failed',
          value: 'Evaluation failed',
          detail: 'Re-run evaluation without repeating research',
          classes: 'bg-[var(--bg-warning)] text-[var(--text-warning)]',
        };
      }
      return {
        verdict,
        label: 'Not evaluated',
        badge: 'Not evaluated',
        value: 'Not evaluated',
        detail: 'Binary criterion checks have not run yet',
        classes: 'bg-zinc-100 text-zinc-700',
      };
  }
}

export function getQualityLabel(score: number | null): string {
  if (score == null) return 'Not scored';
  if (score >= 4.5) return 'Excellent';
  if (score >= 4) return 'Good';
  if (score >= 3.5) return 'Acceptable';
  if (score >= 3) return 'Needs Improvement';
  return 'Poor';
}

export function formatTaxonomyLabel(value: string): string {
  return value.replace(/_/g, ' ').replace(/\b\w/g, (letter) => letter.toUpperCase());
}
