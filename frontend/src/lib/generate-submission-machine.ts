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
  SiblingSeedExploitationSignal,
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
    cues.push(`EPSS ${(signal.epss_percentile * 100).toFixed(1)}%`);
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
