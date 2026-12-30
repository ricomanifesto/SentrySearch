/**
 * Post-commit React Query cache helpers for SentrySearch report mutations.
 *
 * Every helper updates the client cache only after the backend confirms a write
 * (200 OK) and never fabricates backend-owned compliance or eligibility states.
 */

import { queryOptions, type QueryClient, type QueryFunctionContext } from '@tanstack/react-query';
import { api, getHttpErrorStatus } from './api';
import type { PaginatedResponse, Report, ReportDetail } from './api-contracts';

/** How often lists and unopened reports check on a run. The open report page checks more often. */
const RUN_CHECK_MS = 10_000;
/** Each check of a failing server is already three attempts. */
const RETRY_CHECK_MS = 30_000;
/** A run whose process died can stay open on the server for good, so nothing is checked for longer than this. */
const RUN_LIMIT_MS = 60 * 60 * 1000;

/** Shared by report links and the report page, so the page joins a read that a link started. */
export function reportDetailQuery(reportId: string) {
  return queryOptions({
    queryKey: ['report', reportId],
    queryFn: ({ signal }) => api.getReport(reportId, true, { signal }),
  });
}

/** The server is still working on the report. A stalled evaluation is not running: it waits for a reader. */
export function isRunning(report: Pick<Report, 'review_status'>): boolean {
  return report.review_status === 'generating' || report.review_status === 'evaluation_pending';
}

export function runCheckInterval(
  report: Pick<Report, 'review_status' | 'created_at'>,
  startedAt = Date.parse(report.created_at),
): number | false {
  return isRunning(report) && Date.now() - startedAt < RUN_LIMIT_MS ? RUN_CHECK_MS : false;
}

/** The server answered that this reader may not see the data. Asking again cannot help. */
export function isRefused(error: unknown): boolean {
  return [401, 403, 404].includes(getHttpErrorStatus(error) ?? 0);
}

/** A failed refresh leaves the last list on the page. A refusal withdraws it, so no later failure can bring it back. */
export async function readReportList(
  { client, queryKey }: Pick<QueryFunctionContext, 'client' | 'queryKey'>,
  read: Promise<PaginatedResponse<Report>>,
): Promise<PaginatedResponse<Report>> {
  try {
    return await read;
  } catch (error) {
    if (isRefused(error)) {
      client.getQueryCache().find({ queryKey, exact: true })?.setState({ data: undefined, dataUpdatedAt: 0 });
    }
    throw error;
  }
}

/** Keeps a list current while it shows a recent run, and repeats a refresh that failed. */
export function listRefreshInterval(
  { state }: { state: { data?: PaginatedResponse<Report>; error: Error | null; dataUpdatedAt: number } },
): number | false {
  if (state.error) return Date.now() - state.dataUpdatedAt < RUN_LIMIT_MS ? RETRY_CHECK_MS : false;
  return state.data?.reports.some((report) => runCheckInterval(report)) ? RUN_CHECK_MS : false;
}

export function invalidateReportSummaryQueries(queryClient: QueryClient): void {
  void queryClient.invalidateQueries({ queryKey: ['reports'] });
  void queryClient.invalidateQueries({ queryKey: ['analytics'] });
}

/**
 * After a step of a run. Only the lists that show runs are read again at once; the other views,
 * such as a package that is being prepared, stay as they are until their next visit.
 */
export function refreshRunLists(queryClient: QueryClient): void {
  for (const scope of ['reports', 'analytics']) {
    void queryClient.invalidateQueries({ queryKey: [scope], refetchType: 'none' });
  }
  for (const list of ['list', 'recent']) {
    void queryClient.refetchQueries({ queryKey: ['reports', list], type: 'active' });
  }
}

const emptyEvaluation = {
  evaluation_verdict: 'unrecorded',
  evaluation_schema_version: null,
  checks_passed: null,
  checks_total: null,
  blocking_failures: null,
  advisory_failures: null,
  quality_score: null,
  evaluation_error_code: null,
  evaluated_at: null,
  evaluation_route: null,
  quality_assessment: null,
  current_disposition: null,
  analyst_disposition: 'unreviewed',
} as const;

export function buildQueuedReportDetailSeed({
  reportId,
  toolName,
  createdAt = new Date().toISOString(),
}: {
  reportId: string;
  toolName: string;
  createdAt?: string;
}): ReportDetail {
  return {
    id: reportId,
    tool_name: toolName.trim(),
    category: 'uncategorized',
    threat_type: 'other',
    classification_status: 'unrecorded',
    claim_attribution_status: 'unattributed',
    claim_attribution_version: null,
    evidence_admissibility_status: 'unassessed',
    evidence_admissibility_version: null,
    ...emptyEvaluation,
    created_at: createdAt,
    processing_time_ms: 0,
    status: 'generating',
    generation_stage: 'queued',
    generation_failure_stage: null,
    generation_error_code: null,
    generation_retryable: null,
    generation_failure: null,
    evaluation_status: 'unrecorded',
    evaluation_attempts: 0,
    review_status: 'generating',
    eligible_for_judgment: false,
    eligible_for_acceptance: false,
    eligible_for_handoff: false,
    content_preview: null,
    markdown_content: undefined,
    threat_data: undefined,
    web_sources: [],
    search_tags: [],
    generation_route: null,
    research_route: null,
    synthesis_route: null,
    claim_attributions: [],
    evidence_admissibility: null,
    disposition_history: [],
  };
}

export function seedCreatedReportCache(
  queryClient: QueryClient,
  params: { reportId: string; toolName: string; createdAt?: string },
): ReportDetail {
  const seed = buildQueuedReportDetailSeed(params);
  queryClient.setQueryData<ReportDetail>(['report', params.reportId], seed);
  invalidateReportSummaryQueries(queryClient);
  return seed;
}

function isPaginatedReportsResponse(data: unknown): data is PaginatedResponse<Report> {
  if (!data || typeof data !== 'object') {
    return false;
  }
  const candidate = data as Partial<PaginatedResponse<Report>>;
  return (
    Array.isArray(candidate.reports)
    && candidate.pagination !== null
    && typeof candidate.pagination === 'object'
    && typeof candidate.pagination.total === 'number'
  );
}

export function pruneDeletedReportFromCache(
  queryClient: QueryClient,
  reportId: string,
): void {
  queryClient.removeQueries({ queryKey: ['report', reportId], exact: true });
  queryClient.setQueriesData<unknown>({ queryKey: ['reports'] }, (cached: unknown) => {
    if (!isPaginatedReportsResponse(cached)) {
      return cached;
    }
    const remaining = cached.reports.filter((report) => report.id !== reportId);
    const removedCount = cached.reports.length - remaining.length;
    if (removedCount === 0) {
      return cached;
    }
    const nextTotal = Math.max(0, cached.pagination.total - removedCount);
    const limit = cached.pagination.limit > 0 ? cached.pagination.limit : 1;
    const nextPages = nextTotal === 0 ? 0 : Math.ceil(nextTotal / limit);
    return {
      ...cached,
      reports: remaining,
      pagination: {
        ...cached.pagination,
        total: nextTotal,
        pages: nextPages,
      },
    };
  });
  invalidateReportSummaryQueries(queryClient);
}

/** Reads the report again after a save. A read that started before the save must not put the old report back. */
export async function reconcileReportDetailMetadata(
  queryClient: QueryClient,
  reportId: string,
  fetchReport: () => Promise<ReportDetail>,
): Promise<ReportDetail | null> {
  const queryKey = ['report', reportId];
  const stopOlderRead = () => queryClient.cancelQueries({ queryKey, exact: true });
  const hasReport = () => queryClient.getQueryData(queryKey) !== undefined;

  if (hasReport()) await stopOlderRead();
  const latest = await fetchReport().catch(() => null);
  // Stopping a first read any earlier would show the report as unavailable until this one answers.
  if (!hasReport()) await stopOlderRead();
  if (latest) {
    queryClient.setQueryData<ReportDetail>(queryKey, latest);
  } else {
    void queryClient.invalidateQueries({ queryKey });
  }
  return latest;
}

export function applyEvaluationRetryPending(
  queryClient: QueryClient,
  reportId: string,
): ReportDetail | undefined {
  const queryKey = ['report', reportId];
  const pending = queryClient.setQueryData<ReportDetail>(queryKey, (cached) => {
    if (!cached) {
      return cached;
    }
    return {
      ...cached,
      ...emptyEvaluation,
      // The server owns the evaluation-free rendering of scored documents.
      markdown_content: /^(?:\*\*Quality (?:Gate|Score)\*\*:|## Quality Assessment Report)/m.test(cached.markdown_content ?? '')
        ? undefined
        : cached.markdown_content,
      disposition_history: cached.disposition_history.map((event) => ({ ...event, is_current: false })),
      evaluation_status: 'pending',
      review_status: 'evaluation_pending',
      eligible_for_judgment: false,
      eligible_for_acceptance: false,
      eligible_for_handoff: false,
    };
  });
  // Refetch the active full-detail query even when a fast failure stops polling.
  void queryClient.invalidateQueries({ queryKey, exact: true });
  return pending;
}
