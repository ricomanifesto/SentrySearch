/**
 * SentrySearch API Client
 * 
 * Axios-based client for communicating with the FastAPI backend.
 * Optimized for Vercel Hobby Plan deployment.
 */

import axios, { type AxiosAdapter, type AxiosInstance } from 'axios';
import log from 'loglevel';
import { createClient, hasSupabaseConfig } from './supabase';
import type {
  ActivityEvent,
  AnalyticsDashboard,
  AnalyticsData,
  EvaluationVerdict,
  ExportConfig,
  ListReportFilters,
  PaginatedResponse,
  Report,
  ReportBatchResponse,
  ReportCreateRequest,
  ReportDetail,
  ReportSort,
  SourceLeadsResponse,
  StoredAnalystDisposition,
  SearchFilterOptions,
  SearchFilters,
} from './api-contracts';
import { buildReportExport } from './report-export';
import { ExportHandoffEligibilityError } from './export-readiness';
import { LocalReportCache, localReportCache } from './local-report-cache';
import { EVALUATION_SCHEMA_VERSION } from './schema-versions';

export type * from './api-contracts';
export { ExportHandoffEligibilityError };

// API Configuration
const API_BASE_URL = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8001';
const REPORT_BATCH_SIZE = 100;
const EXPORT_BATCH_CONCURRENCY = 3;

function normalizeReportDetail(report: ReportDetail): ReportDetail {
  const assessmentVerdict = report.quality_assessment?.verdict;
  const derivedVerdict: EvaluationVerdict = report.evaluation_verdict
    ?? (assessmentVerdict === 'pass' || assessmentVerdict === 'needs_enhancement' || assessmentVerdict === 'fail'
      ? assessmentVerdict
      : report.quality_score != null
        ? 'legacy_likert'
        : 'unrecorded');
  const hasCompletedEvaluation =
    derivedVerdict !== 'unrecorded' || report.evaluation_schema_version === EVALUATION_SCHEMA_VERSION;
  return {
    ...report,
    evaluation_verdict: derivedVerdict,
    generation_stage: report.generation_stage
      ?? (report.status === 'generating' ? 'queued' : report.status ?? 'completed'),
    evaluation_status: report.evaluation_status ?? (hasCompletedEvaluation ? 'completed' : 'unrecorded'),
    evaluation_attempts: report.evaluation_attempts ?? 0,
    review_status: report.review_status ?? (
      hasCompletedEvaluation
        ? (derivedVerdict === 'pass' ? 'reviewable' : 'needs_attention')
        : 'needs_evaluation'
    ),
    analyst_disposition: report.analyst_disposition ?? 'unreviewed',
    eligible_for_judgment: report.eligible_for_judgment === true,
    eligible_for_acceptance: report.eligible_for_acceptance === true,
    eligible_for_handoff: report.eligible_for_handoff === true,
    classification_status: report.classification_status ?? 'unrecorded',
    claim_attribution_status: report.claim_attribution_status ?? 'legacy',
    evidence_admissibility_status: report.evidence_admissibility_status ?? 'unassessed',
    claim_attributions: report.claim_attributions ?? [],
    web_sources: report.web_sources ?? [],
    search_tags: report.search_tags ?? [],
    disposition_history: report.disposition_history ?? [],
  };
}

// Shared React Query key for dashboard analytics + activity trail deduplication
export const DASHBOARD_ANALYTICS_QUERY_KEY = ['analytics', 'dashboard'] as const;

export function mapDashboardAnalyticsToActivities(
  analytics: AnalyticsDashboard,
): { events: ActivityEvent[]; scanLimited: boolean } {
  const events: ActivityEvent[] = analytics.recent_activity.map((report) => ({
    id: report.id,
    type: 'report_created',
    description: report.status === 'failed'
      ? `Generation failed for ${report.tool_name}`
      : report.status === 'generating'
        ? `Generating ${report.tool_name}`
        : `Completed ${report.tool_name}`,
    metadata: {
      tool_name: report.tool_name,
      evaluation_verdict: report.evaluation_verdict,
      checks_passed: report.checks_passed,
      checks_total: report.checks_total,
      blocking_failures: report.blocking_failures,
      quality_score: report.quality_score,
      review_status: report.review_status,
    },
    created_at: report.created_at,
    severity: report.review_status === 'reviewable'
      ? 'success'
      : report.review_status === 'generating' || report.review_status === 'evaluation_pending'
        ? 'info'
        : 'warning',
  }));
  return { events, scanLimited: analytics.recent_activity_scan_limited === true };
}

export type SessionAbortReason = 'signed_out' | 'account_changed' | 'session_bound';

export type RequestFailureKind =
  | 'auth_session_changed'
  | 'canceled'
  | 'timeout'
  | 'network'
  | 'http'
  | 'unknown';

export type CreateReportOptions = {
  idempotencyKey?: string;
};

export type CreateReportResult = {
  report_id: string;
  status: string;
  message: string;
  idempotency_replayed?: boolean;
};

export type ReportSubmissionLookupResult =
  | {
      supported: true;
      found: true;
      report_id: string;
      status: string;
    }
  | {
      supported: true;
      found: false;
      report_id: null;
      status: null;
    }
  | {
      supported: false;
      found: false;
      report_id: null;
      status: null;
    };

const SESSION_ABORT_PREFIX = 'Session aborted: ';

export function createSessionAbortReason(reason: SessionAbortReason): Error {
  const message = `${SESSION_ABORT_PREFIX}${reason}`;
  if (typeof DOMException === 'function') {
    return new DOMException(message, 'AbortError');
  }
  const err = new Error(message);
  err.name = 'AbortError';
  return err;
}

export function getSessionAbortReason(value: unknown): SessionAbortReason | null {
  if (value === 'signed_out' || value === 'account_changed' || value === 'session_bound') {
    return value;
  }
  if (!value || typeof value !== 'object') {
    return null;
  }
  const candidate = value as {
    message?: unknown;
    code?: unknown;
    name?: unknown;
    config?: { signal?: { reason?: unknown } };
  };
  if (typeof candidate.message === 'string' && candidate.message.startsWith(SESSION_ABORT_PREFIX)) {
    const suffix = candidate.message.slice(SESSION_ABORT_PREFIX.length);
    if (suffix === 'signed_out' || suffix === 'account_changed' || suffix === 'session_bound') {
      return suffix;
    }
  }
  const nested = candidate.config?.signal?.reason;
  if (nested !== undefined && nested !== value) {
    const nestedReason = getSessionAbortReason(nested);
    if (nestedReason !== null) {
      return nestedReason;
    }
  }
  if (
    (candidate.code === 'ERR_CANCELED' || candidate.name === 'CanceledError')
    && candidate.message === 'Account changed'
  ) {
    return 'account_changed';
  }
  return null;
}

export function isAuthSessionAbortError(error: unknown): boolean {
  return getSessionAbortReason(error) !== null;
}

export function classifyRequestFailure(error: unknown): RequestFailureKind {
  if (isAuthSessionAbortError(error)) {
    return 'auth_session_changed';
  }
  if (!error || typeof error !== 'object') {
    return 'unknown';
  }
  const candidate = error as {
    code?: unknown;
    name?: unknown;
    response?: { status?: unknown };
    request?: unknown;
  };
  if (
    candidate.code === 'ERR_CANCELED'
    || candidate.name === 'CanceledError'
    || candidate.name === 'AbortError'
  ) {
    return 'canceled';
  }
  if (candidate.code === 'ECONNABORTED' || candidate.code === 'ETIMEDOUT') {
    return 'timeout';
  }
  if (typeof candidate.response?.status === 'number') {
    return 'http';
  }
  if (candidate.code === 'ERR_NETWORK' || (candidate.request && !candidate.response)) {
    return 'network';
  }
  return 'unknown';
}

export function getHttpErrorStatus(error: unknown): number | null {
  if (!error || typeof error !== 'object') {
    return null;
  }
  const response = (error as { response?: { status?: unknown } }).response;
  if (typeof response?.status === 'number') {
    return response.status;
  }
  const status = (error as { status?: unknown }).status;
  return typeof status === 'number' ? status : null;
}

function isOfflineTransportError(error: unknown): boolean {
  if (!error || typeof error !== 'object') {
    return false;
  }
  const candidate = error as {
    response?: unknown;
    status?: unknown;
    code?: unknown;
    name?: unknown;
    isAxiosError?: unknown;
  };
  if (candidate.response !== undefined && candidate.response !== null) {
    return false;
  }
  if (typeof candidate.status === 'number') {
    return false;
  }
  if (
    candidate.code === 'ERR_CANCELED'
    || candidate.name === 'CanceledError'
    || candidate.name === 'AbortError'
  ) {
    return false;
  }
  return error instanceof Error || candidate.isAxiosError === true;
}

export type SentrySearchAPIOptions = {
  supabaseFactory?: () => ReturnType<typeof createClient>;
  adapter?: AxiosAdapter;
  replica?: LocalReportCache;
  monotonicNow?: () => number;
};

export type RequestSignalOptions = {
  signal?: AbortSignal;
};

export type AppendDispositionOptions = {
  idempotencyKey?: string;
  signal?: AbortSignal;
};

function generateDispositionIdempotencyKey(): string {
  if (typeof globalThis.crypto?.randomUUID === 'function') {
    return `disp-${globalThis.crypto.randomUUID()}`;
  }
  const randomPart = Math.random().toString(36).slice(2, 12).padEnd(10, '0');
  return `disp-${Date.now().toString(36)}-${randomPart}`;
}

export class SentrySearchAPI {
  private client: AxiosInstance;
  private supabaseClient: ReturnType<typeof createClient> | null = null;
  private supabaseFactory: () => ReturnType<typeof createClient>;
  private inflightSessionPromise: Promise<string | null> | null = null;
  private replica: LocalReportCache;
  private monotonicNow: () => number;
  private activeUserId: string | null = null;
  private session = new AbortController();

  constructor(options: SentrySearchAPIOptions = {}) {
    this.supabaseFactory = options.supabaseFactory ?? createClient;
    this.replica = options.replica ?? localReportCache;
    this.monotonicNow = options.monotonicNow ?? (() => performance.now());
    this.client = axios.create({
      baseURL: API_BASE_URL,
      signal: this.session.signal,
      timeout: 30000, // 30 second timeout
      headers: {
        'Content-Type': 'application/json',
      },
      ...(options.adapter ? { adapter: options.adapter } : {}),
    });

    // Add auth token interceptor
    this.client.interceptors.request.use(
      async (config) => {
        const accessToken = await this.getAccessToken();
        if (accessToken) {
          config.headers.Authorization = `Bearer ${accessToken}`;
        }
        return config;
      },
      (error) => {
        return Promise.reject(error);
      }
    );

    // Request and error logging is intentionally development-only.
    if (process.env.NODE_ENV === 'development') {
      const logger = log.getLogger('sentrysearch.api');
      logger.setLevel('info', false);
      this.client.interceptors.request.use((config) => {
        const method = config.method?.toUpperCase();
        if (method === 'GET' || method === 'POST' || method === 'DELETE') {
          logger.info('API request', { method });
        }
        return config;
      });
      this.client.interceptors.response.use(
        (response) => response,
        (error) => {
          const status = error?.response?.status;
          if (Number.isInteger(status) && status >= 100 && status <= 599) {
            logger.error('API request failed', { status });
          } else {
            logger.error('API request failed');
          }
          return Promise.reject(error);
        },
      );
    }
  }

  private getSupabase() {
    if (!hasSupabaseConfig()) {
      this.supabaseClient = null;
      return null;
    }

    if (!this.supabaseClient) {
      this.supabaseClient = this.supabaseFactory();
    }

    return this.supabaseClient;
  }

  private getAccessToken(): Promise<string | null> {
    const supabase = this.getSupabase();
    if (!supabase) {
      return Promise.resolve(null);
    }

    if (!this.inflightSessionPromise) {
      const pending = supabase.auth
        .getSession()
        .then(({ data: { session } }) => {
          if (this.activeUserId && session && session.user?.id !== this.activeUserId) {
            throw new axios.CanceledError('Account changed');
          }
          return session?.access_token ?? null;
        })
        .finally(() => {
          if (this.inflightSessionPromise === pending) this.inflightSessionPromise = null;
        });
      this.inflightSessionPromise = pending;
    }

    return this.inflightSessionPromise;
  }

  setActiveUserId(userId: string | null): void {
    const normalized = typeof userId === 'string' && userId.trim().length > 0 ? userId.trim() : null;
    if (this.activeUserId === normalized) return;
    // Rotate on every boundary transition (including null -> user) so stale reads
    // cannot settle across sessions or leak cache.
    const reason: SessionAbortReason =
      this.activeUserId === null
        ? 'session_bound'
        : normalized === null
          ? 'signed_out'
          : 'account_changed';
    this.session.abort(createSessionAbortReason(reason));
    this.session = new AbortController();
    this.client.defaults.signal = this.session.signal;
    this.inflightSessionPromise = null;
    this.activeUserId = normalized;
  }

  getActiveUserId(): string | null {
    return this.activeUserId;
  }

  private async reconcilePaginatedSummaries(
    data: PaginatedResponse<Report>,
    signal: AbortSignal,
  ): Promise<PaginatedResponse<Report>> {
    signal.throwIfAborted();
    if (this.activeUserId && Array.isArray(data?.reports)) {
      await this.replica.reconcileWithSummaries(this.activeUserId, data.reports);
      signal.throwIfAborted();
    }
    return data;
  }

  // Health Check
  async healthCheck(): Promise<{ status: string; database: string }> {
    const response = await this.client.get('/api/health');
    return response.data;
  }

  private linkSignal(callerSignal?: AbortSignal): AbortSignal {
    return callerSignal ? AbortSignal.any([this.session.signal, callerSignal]) : this.session.signal;
  }

  // Report Management
  async listReports(
    page: number = 1,
    limit: number = 20,
    filters?: ListReportFilters,
    options?: RequestSignalOptions,
  ): Promise<PaginatedResponse<Report>> {
    const signal = this.linkSignal(options?.signal);
    const params = new URLSearchParams();
    params.append('page', page.toString());
    params.append('limit', limit.toString());
    
    if (filters?.query) params.append('query', filters.query);
    if (filters?.threat_type) params.append('threat_type', filters.threat_type);
    if (filters?.min_quality) params.append('min_quality', filters.min_quality.toString());
    filters?.evaluation_verdicts?.forEach((verdict) => params.append('evaluation_verdict', verdict));
    filters?.statuses?.forEach((status) => params.append('status', status));
    filters?.review_statuses?.forEach((status) => params.append('review_status', status));
    filters?.analyst_dispositions?.forEach((state) => params.append('analyst_disposition', state));
    if (filters?.requires_action) params.append('requires_action', 'true');
    if (filters?.eligible_for_handoff) params.append('eligible_for_handoff', 'true');
    if (filters?.sort_by) params.append('sort_by', filters.sort_by);
    if (filters?.sort_order) params.append('sort_order', filters.sort_order);

    const response = await this.client.get(`/api/reports?${params.toString()}`, { signal });
    return this.reconcilePaginatedSummaries(response.data as PaginatedResponse<Report>, signal);
  }

  async getReport(
    reportId: string,
    includeContent: boolean = true,
    options?: RequestSignalOptions,
  ): Promise<ReportDetail> {
    const signal = this.linkSignal(options?.signal);
    try {
      const response = await this.client.get(
        `/api/reports/${reportId}?include_content=${includeContent}`,
        { signal },
      );
      signal.throwIfAborted();
      const detail = normalizeReportDetail(response.data as ReportDetail);
      if (this.activeUserId) {
        await this.replica.put(this.activeUserId, detail, includeContent);
      }
      signal.throwIfAborted();
      return detail;
    } catch (error) {
      signal.throwIfAborted();
      if (this.activeUserId) {
        const status = getHttpErrorStatus(error);
        if (status === 403 || status === 404) {
          await this.replica.evict(this.activeUserId, reportId);
        } else if (isOfflineTransportError(error)) {
          const cached = await this.replica.get(this.activeUserId, reportId, { includeContent });
          signal.throwIfAborted();
          if (cached) {
            return cached;
          }
        }
      }
      throw error;
    }
  }

  async getReportSourceLeads(reportId: string): Promise<SourceLeadsResponse> {
    const response = await this.client.get<SourceLeadsResponse>(`/api/reports/${reportId}/source-leads`);
    return response.data;
  }

  async getReportsBatch(reportIds: string[], includeContent: boolean = true): Promise<ReportDetail[]> {
    if (reportIds.length === 0) {
      return [];
    }
    const { signal } = this.session;
    const response = await this.client.post<ReportBatchResponse>('/api/reports/batch', {
      report_ids: reportIds,
      include_content: includeContent,
    });
    signal.throwIfAborted();
    const reports = Array.isArray(response.data?.reports) ? response.data.reports : [];
    const normalized = reports.map(normalizeReportDetail);
    if (this.activeUserId) {
      if (normalized.length > 0) {
        await this.replica.putMany(this.activeUserId, normalized, includeContent);
        signal.throwIfAborted();
      }
      const returnedIds = new Set(normalized.map((report) => report.id));
      const omittedIds = reportIds.filter((id) => !returnedIds.has(id));
      if (omittedIds.length > 0) {
        await this.replica.evictMany(this.activeUserId, omittedIds);
        signal.throwIfAborted();
      }
    }
    return normalized;
  }

  async lookupReportSubmission(idempotencyKey: string): Promise<ReportSubmissionLookupResult> {
    const { signal } = this.session;
    try {
      const response = await this.client.get<{
        supported?: boolean;
        found?: boolean;
        report_id?: string | null;
        status?: string | null;
      }>(`/api/reports/idempotency/${encodeURIComponent(idempotencyKey)}`, {
        signal,
        headers: {
          'Cache-Control': 'no-cache',
        },
      });
      signal.throwIfAborted();
      if (response.data?.supported !== true) {
        return { supported: false, found: false, report_id: null, status: null };
      }
      if (response.data.found === true && typeof response.data.report_id === 'string') {
        return {
          supported: true,
          found: true,
          report_id: response.data.report_id,
          status: typeof response.data.status === 'string' ? response.data.status : 'generating',
        };
      }
      return { supported: true, found: false, report_id: null, status: null };
    } catch (error) {
      signal.throwIfAborted();
      const status = getHttpErrorStatus(error);
      if (status === 404 || status === 405) {
        return { supported: false, found: false, report_id: null, status: null };
      }
      throw error;
    }
  }

  async createReport(
    request: ReportCreateRequest,
    options?: CreateReportOptions,
  ): Promise<CreateReportResult> {
    // Returns immediately: the backend runs generation in the background and the
    // client polls the report until its status leaves "generating".
    const { signal } = this.session;
    const idempotencyKey = options?.idempotencyKey?.trim();
    const endpoint = idempotencyKey
      ? `/api/reports/idempotency/${encodeURIComponent(idempotencyKey)}`
      : '/api/reports';
    const startedAt = this.monotonicNow();
    try {
      const response = await this.client.post(endpoint, request, { signal });
      signal.throwIfAborted();
      const replayedHeader = response.headers?.['idempotency-replayed'];
      return {
        ...(response.data as { report_id: string; status: string; message: string }),
        ...(replayedHeader !== undefined
          ? { idempotency_replayed: String(replayedHeader).toLowerCase() === 'true' }
          : {}),
      };
    } catch (error) {
      const category = classifyRequestFailure(error);
      const status = getHttpErrorStatus(error);
      if (
        category === 'auth_session_changed'
        || category === 'canceled'
        || category === 'timeout'
        || category === 'network'
        || (status !== null && status >= 500)
      ) {
        const rawCode =
          error && typeof error === 'object' && typeof (error as { code?: unknown }).code === 'string'
            ? (error as { code: string }).code
            : status !== null
              ? `HTTP_${status}`
              : 'UNKNOWN';
        const sessionReason = getSessionAbortReason(error);
        console.warn('SentrySearch generate submission interrupted', {
          category,
          code: rawCode,
          ...(sessionReason ? { sessionReason } : {}),
          elapsedMs: Math.max(0, Math.round(this.monotonicNow() - startedAt)),
        });
      }
      throw error;
    }
  }

  private async afterReportMutation<T>(signal: AbortSignal, reportId: string, data: T): Promise<T> {
    signal.throwIfAborted();
    if (this.activeUserId) {
      await this.replica.evict(this.activeUserId, reportId);
      signal.throwIfAborted();
    }
    return data;
  }

  async deleteReport(reportId: string): Promise<{ message: string }> {
    const { signal } = this.session;
    const response = await this.client.delete(`/api/reports/${reportId}`);
    return this.afterReportMutation(signal, reportId, response.data);
  }

  async retryReportEvaluation(
    reportId: string,
    unfinishedOnly: boolean,
  ): Promise<{ report_id: string; evaluation_status: string; message: string }> {
    const { signal } = this.session;
    const response = await this.client.post(`/api/reports/${reportId}/evaluation`, null, {
      params: { unfinished_only: unfinishedOnly },
    });
    return this.afterReportMutation(signal, reportId, response.data);
  }

  async appendReportDisposition(
    reportId: string,
    disposition: StoredAnalystDisposition,
    note?: string,
    options?: AppendDispositionOptions,
  ) {
    const signal = this.linkSignal(options?.signal);
    const idempotencyKey = options?.idempotencyKey?.trim() || generateDispositionIdempotencyKey();
    const response = await this.client.post(
      `/api/reports/${reportId}/dispositions`,
      {
        disposition,
        note: note?.trim() || null,
      },
      {
        signal,
        headers: {
          'Idempotency-Key': idempotencyKey,
        },
      },
    );
    return this.afterReportMutation(signal, reportId, response.data);
  }

  // Search
  async searchReports(
    filters: SearchFilters,
    page: number = 1,
    limit: number = 20,
    sort?: ReportSort,
    options?: RequestSignalOptions,
  ): Promise<PaginatedResponse<Report>> {
    const signal = this.linkSignal(options?.signal);
    const params = new URLSearchParams();
    params.append('page', page.toString());
    params.append('limit', limit.toString());
    if (sort?.sort_by) params.append('sort_by', sort.sort_by);
    if (sort?.sort_order) params.append('sort_order', sort.sort_order);

    const response = await this.client.post(`/api/search?${params.toString()}`, filters, { signal });
    return this.reconcilePaginatedSummaries(response.data as PaginatedResponse<Report>, signal);
  }

  async getSearchFilters(options?: RequestSignalOptions): Promise<SearchFilterOptions> {
    const signal = this.linkSignal(options?.signal);
    const response = await this.client.get('/api/search/filters', { signal });
    return response.data;
  }

  // Analytics
  async getDashboardAnalytics(options?: RequestSignalOptions): Promise<AnalyticsDashboard> {
    const signal = this.linkSignal(options?.signal);
    const response = await this.client.get('/api/analytics/dashboard', { signal });
    return response.data;
  }

  async getAnalytics(
    timeRange: string = '30d',
    options?: RequestSignalOptions,
  ): Promise<AnalyticsData> {
    const signal = this.linkSignal(options?.signal);
    const response = await this.client.get(`/api/analytics?time_range=${timeRange}`, { signal });
    return response.data;
  }

  async exportReports(config: ExportConfig): Promise<string> {
    const { signal } = this.session;
    const selectedIds = [...new Set(config.selected_reports ?? [])];
    const configuredMaximum = typeof config.max_reports === 'number' && Number.isFinite(config.max_reports)
      ? Math.trunc(config.max_reports)
      : 1000;
    const maxReports = Math.min(Math.max(configuredMaximum, 1), 1000);
    const readExportReports = async (ids: string[]): Promise<ReportDetail[]> => {
      const chunks: string[][] = [];
      for (let offset = 0; offset < ids.length; offset += REPORT_BATCH_SIZE) {
        chunks.push(ids.slice(offset, offset + REPORT_BATCH_SIZE));
      }
      if (chunks.length === 0) {
        return [];
      }

      const orderedBatches: ReportDetail[][] = new Array(chunks.length);
      let nextChunkIndex = 0;
      const workerCount = Math.min(EXPORT_BATCH_CONCURRENCY, chunks.length);

      await Promise.all(
        Array.from({ length: workerCount }, async () => {
          while (nextChunkIndex < chunks.length) {
            signal.throwIfAborted();
            const chunkIndex = nextChunkIndex;
            nextChunkIndex += 1;
            orderedBatches[chunkIndex] = await this.getReportsBatch(
              chunks[chunkIndex],
              config.include_content,
            );
          }
        }),
      );

      return orderedBatches.flat();
    };
    let reports: ReportDetail[];

    if (selectedIds.length > 0) {
      reports = await readExportReports(selectedIds.slice(0, maxReports));
      const blockedCount = reports.filter((report) => !report.eligible_for_handoff).length;
      if (blockedCount > 0) {
        throw new ExportHandoffEligibilityError(blockedCount);
      }
    } else {
      const summaries: Report[] = [];
      let page = 1;
      while (summaries.length < maxReports) {
        const pageSize = 100;
        const response = await this.searchReports(
          {
            threat_types: config.threat_types,
            date_range_days: config.date_range_days,
            min_quality_score: config.min_quality_score,
            evaluation_verdicts: config.evaluation_verdicts,
            review_statuses: config.review_statuses,
            analyst_dispositions: config.analyst_dispositions,
            eligible_for_handoff: true,
          },
          page,
          pageSize,
          { sort_by: 'created_at', sort_order: 'desc' },
        );
        signal.throwIfAborted();
        const remaining = maxReports - summaries.length;
        summaries.push(...response.reports.slice(0, remaining));
        if (page >= response.pagination.pages
          || (response.reports.length === 0 && !response.pagination.excluded_on_page)) break;
        page += 1;
      }
      const needsDetails = config.include_content || config.include_tags || config.include_sources || config.include_metadata;
      if (needsDetails) {
        if (this.activeUserId) {
          const { hits, misses } = await this.replica.resolveMatchingSummaries(
            this.activeUserId,
            summaries,
            { includeContent: config.include_content },
          );
          const fetched = misses.length > 0
            ? await readExportReports(misses.map((report) => report.id))
            : [];
          const fetchedById = new Map(fetched.map((report) => [report.id, report]));
          reports = summaries
            .map((summary) => hits.get(summary.id) ?? fetchedById.get(summary.id))
            .filter((report): report is ReportDetail => report !== undefined);
        } else {
          reports = await readExportReports(summaries.map((report) => report.id));
        }
      } else {
        reports = summaries.map((report) => ({
          ...report,
          web_sources: [],
          search_tags: [],
          claim_attributions: [],
          disposition_history: [],
        }));
      }
      const blockedCount = reports.filter((report) => !report.eligible_for_handoff).length;
      if (blockedCount > 0) {
        throw new ExportHandoffEligibilityError(blockedCount);
      }
    }

    signal.throwIfAborted();
    return buildReportExport(reports, config);
  }

  async getActivities(): Promise<{ events: ActivityEvent[]; scanLimited: boolean }> {
    const analytics = await this.getDashboardAnalytics();
    return mapDashboardAnalyticsToActivities(analytics);
  }
}

// Create singleton instance
export const api = new SentrySearchAPI();

// Export for use in React Query
export default api;
