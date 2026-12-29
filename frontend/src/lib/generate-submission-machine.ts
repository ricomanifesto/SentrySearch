/**
 * Explicit discriminated-union state machine for the report generation console.
 *
 * Keeps the form locked across both request submission and post-creation route
 * navigation so a resolved createReport call cannot re-enable controls before
 * the router finishes navigating to the created report.
 */

import type {
  ExploitationSignalTier,
  ReportCreateRequest,
  ResearchDepth,
  ResearchMethodology,
  SiblingSeedExploitationSignal,
  SiblingSeedItem,
  SiblingSeedSourceApp,
} from './api-contracts';
import {
  classifyRequestFailure,
  createSessionAbortReason,
  isAuthSessionAbortError,
  type CreateReportOptions,
  type CreateReportResult,
  type ReportSubmissionLookupResult,
} from './api';
import { UncertainSubmissionError, UnverifiedLegacySubmissionError } from './generation-errors';

export type GenerateAnalysisType = 'comprehensive' | 'quick' | 'custom';

export type SearchParamsLike = {
  get(name: string): string | null;
};

const ALLOWED_SEED_SOURCES: ReadonlySet<SiblingSeedSourceApp> = new Set([
  'sentrydigest',
  'sentryinsight',
  'grcinsight',
]);
const ALLOWED_EXPLOITATION_SIGNAL_TIERS: ReadonlySet<ExploitationSignalTier> = new Set([
  'going_wild',
  'confirmed_exploited',
  'weaponization_watch',
  'observed_in_reporting',
]);
const CONTROL_OR_WHITESPACE_RE = /[\x00-\x1f\x7f\s]/;
const REPORTING_FRAGMENT_RE = /^reporting-[0-9a-f]{12}$/;
const CVE_ID_RE = /^CVE-\d{4}-\d{4,}$/;
const DECIMAL_NUMBER_RE = /^(?:\d+(?:\.\d+)?|\.\d+)$/;
const NON_NEGATIVE_INT_RE = /^\d+$/;
const MAX_SEED_TITLE_CHARS = 240;
const MAX_SEED_SUMMARY_CHARS = 500;
const MAX_SEED_CVES = 20;
const MAX_FRONTLINE_MDR_COUNT = 50;

const EXPLOITATION_TIER_LABELS: Record<ExploitationSignalTier, string> = {
  going_wild: 'Going wild',
  confirmed_exploited: 'Confirmed exploited',
  weaponization_watch: 'Weaponized / PoC',
  observed_in_reporting: 'Observed in reporting',
};

function parseSeedBooleanFlag(value: string | null): boolean {
  const normalized = value?.trim().toLowerCase() ?? '';
  return normalized === '1' || normalized === 'true';
}

function parseSeedEpssPercentile(value: string | null): number | null {
  const trimmed = value?.trim() ?? '';
  if (!trimmed || !DECIMAL_NUMBER_RE.test(trimmed)) {
    return null;
  }
  const parsed = Number(trimmed);
  if (!Number.isFinite(parsed) || parsed < 0 || parsed > 1) {
    return null;
  }
  return parsed;
}

function parseSeedFrontlineMdrCount(value: string | null): number | null {
  const trimmed = value?.trim() ?? '';
  if (!trimmed || !NON_NEGATIVE_INT_RE.test(trimmed)) {
    return null;
  }
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isInteger(parsed) || parsed < 0 || parsed > MAX_FRONTLINE_MDR_COUNT) {
    return null;
  }
  return parsed;
}

function parseSeedExploitationSignal(
  params: SearchParamsLike,
): SiblingSeedExploitationSignal | null {
  const rawTier = (
    params.get('seed_signal_tier') ?? params.get('seed_tier') ?? ''
  ).trim().toLowerCase();
  if (!ALLOWED_EXPLOITATION_SIGNAL_TIERS.has(rawTier as ExploitationSignalTier)) {
    return null;
  }

  const signal: SiblingSeedExploitationSignal = {
    tier: rawTier as ExploitationSignalTier,
  };
  if (parseSeedBooleanFlag(params.get('seed_kev'))) {
    signal.cisa_kev_listed = true;
  }
  if (parseSeedBooleanFlag(params.get('seed_euvd'))) {
    signal.enisa_euvd_exploited = true;
  }
  const epss = parseSeedEpssPercentile(params.get('seed_epss'));
  if (epss !== null) {
    signal.epss_percentile = epss;
  }
  if (parseSeedBooleanFlag(params.get('seed_pre_auth'))) {
    signal.pre_auth_network = true;
  }
  const mdrCount = parseSeedFrontlineMdrCount(params.get('seed_mdr_count'));
  if (mdrCount !== null) {
    signal.frontline_mdr_count = mdrCount;
  }
  if (parseSeedBooleanFlag(params.get('seed_mitigation'))) {
    signal.waf_or_emergency_mitigation_cue = true;
  }
  return signal;
}

export type ExploitationSignalPresentation = {
  tier: ExploitationSignalTier;
  tierLabel: string;
  cues: string[];
};

export function getExploitationSignalPresentation(
  signal: SiblingSeedExploitationSignal | null | undefined,
): ExploitationSignalPresentation | null {
  if (!signal || !ALLOWED_EXPLOITATION_SIGNAL_TIERS.has(signal.tier)) {
    return null;
  }

  const cues: string[] = [];
  if (signal.cisa_kev_listed) {
    cues.push('CISA KEV');
  }
  if (signal.enisa_euvd_exploited) {
    cues.push('ENISA EUVD exploited');
  }
  if (signal.pre_auth_network) {
    cues.push('Pre-auth network');
  }
  if (
    typeof signal.epss_percentile === 'number'
    && Number.isFinite(signal.epss_percentile)
    && signal.epss_percentile >= 0
    && signal.epss_percentile <= 1
  ) {
    cues.push(`EPSS percentile ${(signal.epss_percentile * 100).toFixed(1)}`);
  }
  if (
    typeof signal.frontline_mdr_count === 'number'
    && Number.isInteger(signal.frontline_mdr_count)
    && signal.frontline_mdr_count > 0
    && signal.frontline_mdr_count <= MAX_FRONTLINE_MDR_COUNT
  ) {
    const unit = signal.frontline_mdr_count === 1 ? 'report' : 'reports';
    cues.push(`${signal.frontline_mdr_count} MDR ${unit}`);
  }
  if (signal.waf_or_emergency_mitigation_cue) {
    cues.push('WAF / emergency mitigation cue');
  }

  return {
    tier: signal.tier,
    tierLabel: EXPLOITATION_TIER_LABELS[signal.tier],
    cues,
  };
}

function normalizeOptionalSeedText(value: string | null, maxLength: number): string | null {
  if (!value) return null;
  const cleaned = value.replace(/\s+/g, ' ').trim();
  if (!cleaned) return null;
  return cleaned.length > maxLength
    ? `${cleaned.slice(0, maxLength - 3).trimEnd()}...`
    : cleaned;
}

export function parseSeedQueryParams(
  params: SearchParamsLike | null | undefined,
): SiblingSeedItem | null {
  if (!params) return null;

  const rawSource = params.get('seed_source')?.trim().toLowerCase() ?? '';
  if (!ALLOWED_SEED_SOURCES.has(rawSource as SiblingSeedSourceApp)) {
    return null;
  }
  const sourceApp = rawSource as SiblingSeedSourceApp;

  const rawUrl = params.get('seed_url')?.trim() ?? '';
  if (!rawUrl || CONTROL_OR_WHITESPACE_RE.test(rawUrl)) {
    return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return null;
  }

  if (parsed.protocol !== 'https:' || !parsed.hostname) {
    return null;
  }
  if (parsed.username !== '' || parsed.password !== '') {
    return null;
  }
  const withoutScheme = rawUrl.slice('https://'.length);
  const authority = withoutScheme.split(/[/?#]/, 1)[0] ?? '';
  if (authority.includes('@')) {
    return null;
  }

  parsed.hash = '';
  const seed: SiblingSeedItem = {
    source_app: sourceApp,
    url: parsed.toString(),
  };

  const title = normalizeOptionalSeedText(params.get('seed_title'), MAX_SEED_TITLE_CHARS);
  if (title) {
    seed.title = title;
  }

  const summary = normalizeOptionalSeedText(params.get('seed_summary'), MAX_SEED_SUMMARY_CHARS);
  if (summary) {
    seed.summary = summary;
  }

  const rawFragment = (
    params.get('seed_reporting_fragment') ?? params.get('seed_fragment') ?? ''
  ).trim();
  if (rawFragment && REPORTING_FRAGMENT_RE.test(rawFragment)) {
    seed.reporting_fragment = rawFragment;
  }

  const rawCves = params.get('seed_cves') ?? params.get('seed_cve') ?? '';
  if (rawCves.trim()) {
    const validCves = Array.from(
      new Set(
        rawCves
          .split(',')
          .map((item) => item.trim())
          .filter((item) => CVE_ID_RE.test(item)),
      ),
    )
      .sort()
      .slice(0, MAX_SEED_CVES);
    if (validCves.length > 0) {
      seed.cves = validCves;
    }
  }

  const rawPublishedAt = params.get('seed_published_at')?.trim() ?? '';
  if (rawPublishedAt && !Number.isNaN(Date.parse(rawPublishedAt))) {
    seed.published_at = rawPublishedAt;
  }

  const exploitationSignal = parseSeedExploitationSignal(params);
  if (exploitationSignal) {
    seed.exploitation_signal = exploitationSignal;
  }

  return seed;
}

export type GenerateSubmissionPhase =
  | 'empty'
  | 'ready'
  | 'submitting'
  | 'redirecting'
  | 'failed';

export type GenerateSubmissionState = {
  methodology: ResearchMethodology;
  depth: ResearchDepth;
} & (
  | {
      phase: 'empty';
      target: string;
      analysisType: GenerateAnalysisType;
      seedContext: SiblingSeedItem | null;
      error: null;
      reportId: null;
    }
  | {
      phase: 'ready';
      target: string;
      analysisType: GenerateAnalysisType;
      seedContext: SiblingSeedItem | null;
      error: null;
      reportId: null;
    }
  | {
      phase: 'submitting';
      target: string;
      analysisType: GenerateAnalysisType;
      seedContext: SiblingSeedItem | null;
      error: null;
      reportId: null;
    }
  | {
      phase: 'redirecting';
      target: string;
      analysisType: GenerateAnalysisType;
      seedContext: SiblingSeedItem | null;
      error: null;
      reportId: string;
    }
  | {
      phase: 'failed';
      target: string;
      analysisType: GenerateAnalysisType;
      seedContext: SiblingSeedItem | null;
      error: unknown;
      reportId: null;
    }
);

export type GenerateSubmissionAction =
  | { type: 'SET_METHODOLOGY'; methodology: ResearchMethodology }
  | { type: 'SET_DEPTH'; depth: ResearchDepth }
  | { type: 'EDIT_TARGET'; target: string }
  | { type: 'APPLY_SEED'; target: string }
  | { type: 'CLEAR_SEED_CONTEXT' }
  | { type: 'SUBMIT_START' }
  | { type: 'SUBMIT_SUCCEEDED'; reportId: string }
  | { type: 'SUBMIT_FAILED'; error: unknown };

export type GenerateSubmissionPresentation = {
  canSubmit: boolean;
  isLocked: boolean;
  submitLabel: string;
  statusHeading: string;
  error: unknown;
};

export function createGenerateSubmissionState(
  initialTarget: string = '',
  analysisType: GenerateAnalysisType = 'comprehensive',
  initialSeedContext: SiblingSeedItem | null = null,
): GenerateSubmissionState {
  const normalizedTarget = initialTarget.trim().slice(0, 255);
  return {
    phase: normalizedTarget ? 'ready' : 'empty',
    target: normalizedTarget,
    analysisType,
    methodology: 'threat_profile',
    depth: 'standard',
    seedContext: initialSeedContext,
    error: null,
    reportId: null,
  };
}

// Preserve the existing payload and recovery hash when options are omitted or defaulted.
function researchChoices({ methodology, depth }: Pick<ReportCreateRequest, 'methodology' | 'depth'>) {
  return {
    ...(methodology && methodology !== 'threat_profile' ? { methodology } : {}),
    ...(depth && depth !== 'standard' ? { depth } : {}),
  };
}

export function buildGenerateCreateRequest(
  state: GenerateSubmissionState,
): ReportCreateRequest {
  const payload: ReportCreateRequest = {
    tool_name: state.target,
    analysis_type: state.analysisType,
    ...researchChoices(state),
  };
  if (state.seedContext !== null) {
    payload.seed_context = [state.seedContext];
  }
  return payload;
}

export function isGenerateFormLocked(state: GenerateSubmissionState): boolean {
  return state.phase === 'submitting' || state.phase === 'redirecting';
}

export function canSubmitGenerateForm(state: GenerateSubmissionState): boolean {
  if (state.phase === 'submitting' || state.phase === 'redirecting') {
    return false;
  }
  return state.target.trim().length > 0;
}

export function getGenerateSubmitLabel(state: GenerateSubmissionState): string {
  return isGenerateFormLocked(state) ? 'Preparing research…' : 'Generate report';
}

export function getGenerateSubmissionPresentation(
  state: GenerateSubmissionState,
): GenerateSubmissionPresentation {
  const isLocked = isGenerateFormLocked(state);
  return {
    canSubmit: canSubmitGenerateForm(state),
    isLocked,
    submitLabel: getGenerateSubmitLabel(state),
    statusHeading: state.phase === 'redirecting'
      ? 'Opening the report'
      : 'Generating the report',
    error: state.phase === 'failed' ? state.error : null,
  };
}

export function generateSubmissionReducer(
  state: GenerateSubmissionState,
  action: GenerateSubmissionAction,
): GenerateSubmissionState {
  switch (action.type) {
    case 'SET_METHODOLOGY':
    case 'SET_DEPTH':
      if (isGenerateFormLocked(state)) return state;
      return {
        ...state,
        phase: state.target.trim() ? 'ready' : 'empty',
        error: null,
        reportId: null,
        methodology: action.type === 'SET_METHODOLOGY' ? action.methodology : state.methodology,
        depth: action.type === 'SET_DEPTH' ? action.depth : state.depth,
      };

    case 'EDIT_TARGET':
    case 'APPLY_SEED': {
      if (isGenerateFormLocked(state)) {
        return state;
      }
      const nextTarget = action.target;
      const hasTarget = nextTarget.trim().length > 0;
      if (
        state.target === nextTarget
        && state.phase === (hasTarget ? 'ready' : 'empty')
      ) {
        return state;
      }
      return {
        ...state,
        phase: hasTarget ? 'ready' : 'empty',
        target: nextTarget,
        error: null,
        reportId: null,
      };
    }

    case 'CLEAR_SEED_CONTEXT': {
      if (isGenerateFormLocked(state) || state.seedContext === null) {
        return state;
      }
      return {
        ...state,
        seedContext: null,
      };
    }

    case 'SUBMIT_START': {
      if (!canSubmitGenerateForm(state)) {
        return state;
      }
      return {
        ...state,
        phase: 'submitting',
        error: null,
        reportId: null,
      };
    }

    case 'SUBMIT_SUCCEEDED': {
      if (state.phase !== 'submitting') {
        return state;
      }
      return {
        ...state,
        phase: 'redirecting',
        error: null,
        reportId: action.reportId,
      };
    }

    case 'SUBMIT_FAILED': {
      if (state.phase !== 'submitting') {
        return state;
      }
      return {
        ...state,
        phase: 'failed',
        error: action.error,
        reportId: null,
      };
    }
  }
}

export const PENDING_GENERATE_STORAGE_KEY = 'sentrysearch.pending_generate.v1';
const PENDING_GENERATE_TTL_MS = 15 * 60 * 1000;

export type PendingSubmissionStorage = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>;

export type PendingGenerateSubmission = {
  userId: string;
  idempotencyKey: string;
  payloadHash: string;
  startedAt: number;
};

export type GenerateSubmissionGateway = {
  getActiveUserId?: () => string | null;
  createReport: (
    request: ReportCreateRequest,
    options?: CreateReportOptions,
  ) => Promise<CreateReportResult>;
  lookupReportSubmission: (idempotencyKey: string) => Promise<ReportSubmissionLookupResult>;
};

export type SubmitGenerateReportResult = CreateReportResult & {
  recovered: boolean;
};

let inMemoryPendingSubmission: PendingGenerateSubmission | null = null;

function resolvePendingStorage(
  storage?: PendingSubmissionStorage | null,
): PendingSubmissionStorage | null {
  if (storage !== undefined) {
    return storage;
  }
  if (typeof window === 'undefined') {
    return null;
  }
  try {
    return window.sessionStorage;
  } catch {
    return null;
  }
}

function normalizeUserId(userId: string | null | undefined): string | null {
  return typeof userId === 'string' && userId.trim().length > 0 ? userId.trim() : null;
}

function defaultGenerateIdempotencyKey(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return `sub-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 14)}`;
}

function canonicalPayloadText(request: ReportCreateRequest): string {
  const canonicalSeeds = (request.seed_context ?? []).map((seed) => ({
    source_app: seed.source_app,
    url: seed.url,
    title: seed.title ?? null,
    summary: seed.summary ?? null,
    reporting_fragment: seed.reporting_fragment ?? null,
    cves: seed.cves ? [...seed.cves].sort() : [],
    published_at: seed.published_at ?? null,
    exploitation_signal: seed.exploitation_signal ?? null,
  }));
  return JSON.stringify({
    tool_name: request.tool_name.trim(),
    analysis_type: request.analysis_type,
    ...researchChoices(request),
    seed_context: canonicalSeeds,
  });
}

async function computeGeneratePayloadHash(request: ReportCreateRequest): Promise<string> {
  const bytes = new TextEncoder().encode(canonicalPayloadText(request));
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

export function clearPendingGenerateSubmission(
  storage?: PendingSubmissionStorage | null,
): void {
  inMemoryPendingSubmission = null;
  const target = resolvePendingStorage(storage);
  if (!target) {
    return;
  }
  try {
    target.removeItem(PENDING_GENERATE_STORAGE_KEY);
  } catch {
    // Storage access can fail in restricted browser contexts.
  }
}

function validatePendingRecord(
  candidate: Partial<PendingGenerateSubmission> | null,
  expectedUserId: string | null,
  now: () => number,
): PendingGenerateSubmission | null {
  if (!candidate || !expectedUserId) {
    return null;
  }
  const valid =
    typeof candidate.userId === 'string'
    && candidate.userId === expectedUserId
    && typeof candidate.idempotencyKey === 'string'
    && candidate.idempotencyKey.trim().length >= 16
    && typeof candidate.payloadHash === 'string'
    && /^[0-9a-f]{64}$/.test(candidate.payloadHash)
    && typeof candidate.startedAt === 'number'
    && Number.isFinite(candidate.startedAt)
    && now() - candidate.startedAt <= PENDING_GENERATE_TTL_MS;
  return valid ? (candidate as PendingGenerateSubmission) : null;
}

export function readPendingGenerateSubmission(
  userId: string | null | undefined,
  storage?: PendingSubmissionStorage | null,
  now: () => number = () => Date.now(),
): PendingGenerateSubmission | null {
  const target = resolvePendingStorage(storage);
  const expectedUserId = normalizeUserId(userId);
  if (!expectedUserId) {
    clearPendingGenerateSubmission(target);
    return null;
  }
  if (target) {
    try {
      const raw = target.getItem(PENDING_GENERATE_STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw) as Partial<PendingGenerateSubmission>;
        const valid = validatePendingRecord(parsed, expectedUserId, now);
        if (!valid) {
          clearPendingGenerateSubmission(target);
          return null;
        }
        return valid;
      }
      // Storage is readable and empty: drop any stale in-memory copy from a different user.
      if (inMemoryPendingSubmission && inMemoryPendingSubmission.userId !== expectedUserId) {
        inMemoryPendingSubmission = null;
      }
      return validatePendingRecord(inMemoryPendingSubmission, expectedUserId, now);
    } catch {
      // Fall through to in-memory fallback when sessionStorage is blocked.
    }
  }
  const memValid = validatePendingRecord(inMemoryPendingSubmission, expectedUserId, now);
  if (!memValid && inMemoryPendingSubmission !== null) {
    inMemoryPendingSubmission = null;
  }
  return memValid;
}

function writePendingGenerateSubmission(
  record: PendingGenerateSubmission,
  storage?: PendingSubmissionStorage | null,
): void {
  inMemoryPendingSubmission = record;
  const target = resolvePendingStorage(storage);
  if (!target) {
    return;
  }
  try {
    target.setItem(PENDING_GENERATE_STORAGE_KEY, JSON.stringify(record));
  } catch {
    // Keep in-memory fallback when sessionStorage is blocked or full.
  }
}

function getHttpStatus(error: unknown): number | null {
  if (!error || typeof error !== 'object') {
    return null;
  }
  const response = (error as { response?: { status?: unknown } }).response;
  return typeof response?.status === 'number' ? response.status : null;
}

function getDiagnosticCode(error: unknown): string {
  const status = getHttpStatus(error);
  if (status !== null) {
    return `HTTP_${status}`;
  }
  if (error && typeof error === 'object' && typeof (error as { code?: unknown }).code === 'string') {
    return (error as { code: string }).code;
  }
  return classifyRequestFailure(error).toUpperCase();
}

function isAmbiguousSubmissionFailure(error: unknown): boolean {
  if (isAuthSessionAbortError(error)) {
    return false;
  }
  const kind = classifyRequestFailure(error);
  if (kind === 'timeout' || kind === 'network' || kind === 'canceled') {
    return true;
  }
  const status = getHttpStatus(error);
  return status === 500 || status === 502 || status === 504;
}

function assertActiveUserUnchanged(
  apiClient: GenerateSubmissionGateway,
  expectedUserId: string | null,
  storage?: PendingSubmissionStorage | null,
): void {
  if (!expectedUserId || typeof apiClient.getActiveUserId !== 'function') {
    return;
  }
  const current = normalizeUserId(apiClient.getActiveUserId());
  if (current !== expectedUserId) {
    if (inMemoryPendingSubmission?.userId === expectedUserId) {
      inMemoryPendingSubmission = null;
    }
    const existing = resolvePendingStorage(storage);
    if (existing) {
      try {
        const raw = existing.getItem(PENDING_GENERATE_STORAGE_KEY);
        if (raw && (JSON.parse(raw) as Partial<PendingGenerateSubmission>).userId === expectedUserId) {
          existing.removeItem(PENDING_GENERATE_STORAGE_KEY);
        }
      } catch {
        // Ignore storage failures during session change cleanup.
      }
    }
    throw createSessionAbortReason(current === null ? 'signed_out' : 'account_changed');
  }
}

function recoveredFromLookup(
  request: ReportCreateRequest,
  lookup: Extract<ReportSubmissionLookupResult, { supported: true; found: true }>,
  storage?: PendingSubmissionStorage | null,
): SubmitGenerateReportResult {
  // A confirmed read-only lookup IS success: never issue a second POST after found.
  clearPendingGenerateSubmission(storage);
  return {
    report_id: lookup.report_id,
    status: lookup.status,
    message: `Recovered existing report for ${request.tool_name.trim()}`,
    idempotency_replayed: true,
    recovered: true,
  };
}

export async function submitGenerateReport({
  userId,
  request,
  apiClient,
  storage,
  generateKey = defaultGenerateIdempotencyKey,
  now = () => Date.now(),
}: {
  userId: string | null | undefined;
  request: ReportCreateRequest;
  apiClient: GenerateSubmissionGateway;
  storage?: PendingSubmissionStorage | null;
  generateKey?: () => string;
  now?: () => number;
}): Promise<SubmitGenerateReportResult> {
  const normalizedUser = normalizeUserId(userId);
  if (!normalizedUser) {
    throw createSessionAbortReason('signed_out');
  }
  assertActiveUserUnchanged(apiClient, normalizedUser, storage);
  const payloadHash = await computeGeneratePayloadHash(request);
  assertActiveUserUnchanged(apiClient, normalizedUser, storage);

  const existing = readPendingGenerateSubmission(normalizedUser, storage, now);
  let idempotencyKey: string;
  if (existing && existing.payloadHash === payloadHash) {
    const lookup = await apiClient.lookupReportSubmission(existing.idempotencyKey);
    assertActiveUserUnchanged(apiClient, normalizedUser, storage);
    if (!lookup.supported) {
      throw new UnverifiedLegacySubmissionError();
    }
    if (lookup.found) {
      return recoveredFromLookup(request, lookup, storage);
    }
    idempotencyKey = existing.idempotencyKey;
  } else {
    if (existing) {
      clearPendingGenerateSubmission(storage);
    }
    idempotencyKey = generateKey();
    writePendingGenerateSubmission(
      {
        userId: normalizedUser,
        idempotencyKey,
        payloadHash,
        startedAt: now(),
      },
      storage,
    );
  }

  try {
    const created = await apiClient.createReport(request, { idempotencyKey });
    assertActiveUserUnchanged(apiClient, normalizedUser, storage);
    clearPendingGenerateSubmission(storage);
    return {
      ...created,
      recovered: Boolean(created.idempotency_replayed),
    };
  } catch (error) {
    assertActiveUserUnchanged(apiClient, normalizedUser, storage);
    const status = getHttpStatus(error);
    if (status === 404 || status === 405) {
      clearPendingGenerateSubmission(storage);
      throw new UnverifiedLegacySubmissionError();
    }
    if (isAmbiguousSubmissionFailure(error)) {
      try {
        const lookup = await apiClient.lookupReportSubmission(idempotencyKey);
        assertActiveUserUnchanged(apiClient, normalizedUser, storage);
        if (lookup.supported && lookup.found) {
          return recoveredFromLookup(request, lookup, storage);
        }
      } catch (lookupError) {
        assertActiveUserUnchanged(apiClient, normalizedUser, storage);
        if (isAuthSessionAbortError(lookupError)) {
          clearPendingGenerateSubmission(storage);
          throw lookupError;
        }
      }
      throw new UncertainSubmissionError(getDiagnosticCode(error));
    }
    clearPendingGenerateSubmission(storage);
    throw error;
  }
}
