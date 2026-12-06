/**
 * Explicit discriminated-union state machine for the report generation console.
 *
 * Keeps the form locked across both request submission and post-creation route
 * navigation so a resolved createReport call cannot re-enable controls before
 * the router finishes navigating to the created report.
 */

import type {
  ReportCreateRequest,
  SiblingSeedItem,
  SiblingSeedSourceApp,
} from './api-contracts';

export type GenerateAnalysisType = 'comprehensive' | 'quick' | 'custom';

export type SearchParamsLike = {
  get(name: string): string | null;
};

const ALLOWED_SEED_SOURCES: ReadonlySet<SiblingSeedSourceApp> = new Set([
  'sentrydigest',
  'sentryinsight',
  'grcinsight',
]);
const CONTROL_OR_WHITESPACE_RE = /[\x00-\x1f\x7f\s]/;
const REPORTING_FRAGMENT_RE = /^reporting-[0-9a-f]{12}$/;
const CVE_ID_RE = /^CVE-\d{4}-\d{4,}$/;
const MAX_SEED_TITLE_CHARS = 240;
const MAX_SEED_SUMMARY_CHARS = 500;
const MAX_SEED_CVES = 20;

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

  return seed;
}

export type GenerateSubmissionPhase =
  | 'empty'
  | 'ready'
  | 'submitting'
  | 'redirecting'
  | 'failed';

export type GenerateSubmissionState =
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
    };

export type GenerateSubmissionAction =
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
  if (normalizedTarget.length > 0) {
    return {
      phase: 'ready',
      target: normalizedTarget,
      analysisType,
      seedContext: initialSeedContext,
      error: null,
      reportId: null,
    };
  }
  return {
    phase: 'empty',
    target: '',
    analysisType,
    seedContext: initialSeedContext,
    error: null,
    reportId: null,
  };
}

export function buildGenerateCreateRequest(
  state: GenerateSubmissionState,
): ReportCreateRequest {
  const payload: ReportCreateRequest = {
    tool_name: state.target,
    analysis_type: state.analysisType,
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
        phase: hasTarget ? 'ready' : 'empty',
        target: nextTarget,
        analysisType: state.analysisType,
        seedContext: state.seedContext,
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
        phase: 'submitting',
        target: state.target,
        analysisType: state.analysisType,
        seedContext: state.seedContext,
        error: null,
        reportId: null,
      };
    }

    case 'SUBMIT_SUCCEEDED': {
      if (state.phase !== 'submitting') {
        return state;
      }
      return {
        phase: 'redirecting',
        target: state.target,
        analysisType: state.analysisType,
        seedContext: state.seedContext,
        error: null,
        reportId: action.reportId,
      };
    }

    case 'SUBMIT_FAILED': {
      if (state.phase !== 'submitting') {
        return state;
      }
      return {
        phase: 'failed',
        target: state.target,
        analysisType: state.analysisType,
        seedContext: state.seedContext,
        error: action.error,
        reportId: null,
      };
    }
  }
}
