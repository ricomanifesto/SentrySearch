/**
 * Gateway and controller for public exploitation briefing signals.
 *
 * Fetches read-only public JSON snapshots from SentryDigest and SentryInsight
 * with bounded timeouts and no credentials, strictly validates response
 * envelopes, and matches active CVEs locally in browser memory against loaded
 * workspace reports without transmitting private workspace data externally.
 */

import type { ExploitationSignalTier, ResearchMethodology } from './api-contracts';

export const SENTRYDIGEST_CVE_SIGNALS_URL =
  'https://sentrydigest.ricomanifesto.com/cve-signals.json';
export const SENTRYINSIGHT_CURRENT_FINDINGS_URL =
  'https://sentryinsight.ricomanifesto.com/current-findings.json';
export const SENTRYDIGEST_HOME_URL = 'https://sentrydigest.ricomanifesto.com/';
export const SENTRYINSIGHT_HOME_URL = 'https://sentryinsight.ricomanifesto.com/';
export const PUBLIC_SIGNAL_FETCH_TIMEOUT_MS = 4000;
export const ACTIVE_BRIEFING_SIGNAL_LIMIT = 5;
export const MAX_GENERATE_TARGET_LENGTH = 255;

export const CANONICAL_CVE_ID_RE = /^CVE-\d{4}-\d{4,}$/;
const CASE_INSENSITIVE_CVE_ID_RE = /^CVE-\d{4}-\d{4,}$/i;
const EMBEDDED_CVE_ID_RE = /(?<![A-Za-z0-9])CVE-\d{4}-\d{4,}(?![0-9])/gi;
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const REPORTING_FRAGMENT_RE = /^#?(reporting-[0-9a-f]{12})$/;
const CONTROL_OR_LINE_BREAK_RE = /[\x00-\x1f\x7f-\x9f\u2028\u2029]/;
const URL_WHITESPACE_OR_CONTROL_RE = /[\x00-\x1f\x7f\s]/;
const MAX_SEED_MDR_COUNT = 50;

export const ALLOWED_PUBLIC_BRIEFING_URLS: ReadonlySet<string> = new Set([
  SENTRYDIGEST_CVE_SIGNALS_URL,
  SENTRYINSIGHT_CURRENT_FINDINGS_URL,
]);

const ALLOWED_SIGNAL_TIERS: ReadonlySet<ExploitationSignalTier> = new Set([
  'going_wild',
  'confirmed_exploited',
  'weaponization_watch',
  'observed_in_reporting',
]);

export type ActiveExploitationTier = 'going_wild' | 'confirmed_exploited';

const ALLOWED_GENERATE_METHODOLOGIES: ReadonlySet<ResearchMethodology> = new Set([
  'threat_profile',
  'dfir',
  'detection_coverage',
  'actor_dossier',
  'technology_risk',
]);

export type QueryParamsLike = {
  get(name: string): string | null;
};

/**
 * Validates and normalizes a `/generate?target=` query parameter.
 *
 * Accepts any non-empty single-line target up to 255 characters without control
 * characters (matching backend `ReportCreate.tool_name` constraints so signed-in
 * `/reports` retry links and sibling-app handoffs remain compatible), while
 * normalizing canonical CVE identifiers to uppercase `CVE-YYYY-NNNN`.
 */
export function parseSafeGenerateTarget(rawTarget: string | null | undefined): string {
  const trimmed = rawTarget?.trim() ?? '';
  if (
    !trimmed ||
    trimmed.length > MAX_GENERATE_TARGET_LENGTH ||
    CONTROL_OR_LINE_BREAK_RE.test(trimmed)
  ) {
    return '';
  }
  if (CASE_INSENSITIVE_CVE_ID_RE.test(trimmed)) {
    return trimmed.toUpperCase();
  }
  return trimmed;
}

export function parseSafeGenerateMethodology(
  rawMethodology: string | null | undefined,
): ResearchMethodology | null {
  const normalized = rawMethodology?.trim().toLowerCase() ?? '';
  return ALLOWED_GENERATE_METHODOLOGIES.has(normalized as ResearchMethodology)
    ? (normalized as ResearchMethodology)
    : null;
}

export function parseSafeGeneratePrefill(
  params: QueryParamsLike | null | undefined,
): { target: string; methodology: ResearchMethodology | null } {
  if (!params) {
    return { target: '', methodology: null };
  }
  return {
    target: parseSafeGenerateTarget(params.get('target')),
    methodology: parseSafeGenerateMethodology(params.get('methodology')),
  };
}

export type ActiveSignalSeedHandoff = {
  cveId: string;
  tier: ActiveExploitationTier;
  seedUrl?: string | null;
  seedTitle?: string | null;
  reportingFragment?: string | null;
  publishedAt?: string | null;
  cisaKevListed?: boolean;
  enisaEuvdExploited?: boolean;
  preAuthNetwork?: boolean;
  epssPercentile?: number | null;
  frontlineMdrCount?: number;
  wafOrEmergencyMitigationCue?: boolean;
};

function formatSeedDecimal(value: number): string {
  return value
    .toFixed(6)
    .replace(/(\.\d*?[1-9])0+$/, '$1')
    .replace(/\.0+$/, '');
}

export function buildCveGenerateHref(
  signalOrCveId: string | ActiveSignalSeedHandoff,
  methodology: ResearchMethodology = 'technology_risk',
): string {
  const seed = typeof signalOrCveId === 'string' ? null : signalOrCveId;
  const rawCveId = typeof signalOrCveId === 'string' ? signalOrCveId : signalOrCveId.cveId;
  const target = parseSafeGenerateTarget(rawCveId) || rawCveId.toUpperCase();
  const resolvedMethodology = parseSafeGenerateMethodology(methodology) ?? 'technology_risk';
  const params = new URLSearchParams({
    target,
    methodology: resolvedMethodology,
  });

  if (seed) {
    params.set('seed_source', 'sentrydigest');
    const safeSeedUrl = parseSafeHttpsUrl(seed.seedUrl);
    if (safeSeedUrl) {
      params.set('seed_url', safeSeedUrl);
      if (seed.seedTitle) {
        params.set('seed_title', seed.seedTitle);
      }
      if (seed.reportingFragment) {
        params.set('seed_reporting_fragment', seed.reportingFragment);
      }
      if (seed.publishedAt) {
        params.set('seed_published_at', seed.publishedAt);
      }
    }
    params.set('seed_cve', target);
    params.set('seed_signal_tier', seed.tier);
    if (seed.cisaKevListed) {
      params.set('seed_kev', '1');
    }
    if (seed.enisaEuvdExploited) {
      params.set('seed_euvd', '1');
    }
    if (seed.preAuthNetwork) {
      params.set('seed_pre_auth', '1');
    }
    if (
      typeof seed.epssPercentile === 'number' &&
      Number.isFinite(seed.epssPercentile) &&
      seed.epssPercentile >= 0 &&
      seed.epssPercentile <= 1
    ) {
      params.set('seed_epss', formatSeedDecimal(seed.epssPercentile));
    }
    if (
      typeof seed.frontlineMdrCount === 'number' &&
      Number.isInteger(seed.frontlineMdrCount) &&
      seed.frontlineMdrCount > 0 &&
      seed.frontlineMdrCount <= MAX_SEED_MDR_COUNT
    ) {
      params.set('seed_mdr_count', String(seed.frontlineMdrCount));
    }
    if (seed.wafOrEmergencyMitigationCue) {
      params.set('seed_mitigation', '1');
    }
  }

  return `/generate?${params.toString()}`;
}

// ---------------------------------------------------------------------------
// Gateway layer
// ---------------------------------------------------------------------------

export type PublicJsonFetchFailureReason =
  | 'timeout'
  | 'network'
  | 'http_error'
  | 'invalid_json'
  | 'disallowed_url';

export type PublicJsonFetchResult =
  | { ok: true; data: unknown }
  | { ok: false; reason: PublicJsonFetchFailureReason; status?: number };

export type FetchPublicJsonGateway = (
  url: string,
  options?: { timeoutMs?: number; signal?: AbortSignal },
) => Promise<PublicJsonFetchResult>;

export const MAX_PUBLIC_BRIEFING_BYTES = 1024 * 1024;

async function readBoundedStreamBytes(
  body: ReadableStream<Uint8Array>,
  maxBytes: number,
): Promise<Uint8Array> {
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (!value) {
        continue;
      }
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel('Public briefing payload exceeded size limit').catch(() => {});
        throw new Error('Public briefing payload exceeded size limit');
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return combined;
}

async function readBoundedResponseJson(response: Response, maxBytes: number): Promise<unknown> {
  const headerLength = response.headers?.get?.('content-length');
  if (headerLength !== null && headerLength !== undefined) {
    const parsedLength = Number(headerLength);
    if (Number.isFinite(parsedLength) && parsedLength > maxBytes) {
      await response.body?.cancel?.().catch(() => {});
      throw new Error('Public briefing payload exceeded size limit');
    }
  }

  if (response.body && typeof response.body.getReader === 'function') {
    const combined = await readBoundedStreamBytes(response.body, maxBytes);
    const text = new TextDecoder('utf-8').decode(combined);
    return JSON.parse(text) as unknown;
  }

  if (typeof response.text === 'function') {
    const text = await response.text();
    if (new TextEncoder().encode(text).byteLength > maxBytes) {
      throw new Error('Public briefing payload exceeded size limit');
    }
    return JSON.parse(text) as unknown;
  }

  return response.json();
}

export const defaultFetchPublicJsonGateway: FetchPublicJsonGateway = async (
  url,
  options = {},
) => {
  if (!ALLOWED_PUBLIC_BRIEFING_URLS.has(url)) {
    return { ok: false, reason: 'disallowed_url' };
  }

  const timeoutMs = options.timeoutMs ?? PUBLIC_SIGNAL_FETCH_TIMEOUT_MS;
  const controller = new AbortController();
  let timedOut = false;

  const onExternalAbort = () => controller.abort();
  if (options.signal) {
    if (options.signal.aborted) {
      return { ok: false, reason: 'network' };
    }
    options.signal.addEventListener('abort', onExternalAbort, { once: true });
  }

  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);

  try {
    const response = await fetch(url, {
      method: 'GET',
      credentials: 'omit',
      cache: 'no-store',
      headers: { Accept: 'application/json' },
      signal: controller.signal,
    });

    if (!response.ok) {
      return { ok: false, reason: 'http_error', status: response.status };
    }

    try {
      const data: unknown = await readBoundedResponseJson(response, MAX_PUBLIC_BRIEFING_BYTES);
      return { ok: true, data };
    } catch {
      return { ok: false, reason: timedOut ? 'timeout' : 'invalid_json' };
    }
  } catch {
    return { ok: false, reason: timedOut ? 'timeout' : 'network' };
  } finally {
    clearTimeout(timer);
    options.signal?.removeEventListener('abort', onExternalAbort);
  }
};

// ---------------------------------------------------------------------------
// Schema validation helpers
// ---------------------------------------------------------------------------

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function parseSafeHttpsUrl(value: unknown): string | null {
  if (typeof value !== 'string') {
    return null;
  }
  const trimmed = value.trim();
  if (!trimmed || URL_WHITESPACE_OR_CONTROL_RE.test(trimmed)) {
    return null;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:' || !parsed.hostname) {
      return null;
    }
    if (parsed.username !== '' || parsed.password !== '') {
      return null;
    }
    const withoutScheme = trimmed.slice('https://'.length);
    const authority = withoutScheme.split(/[/?#]/, 1)[0] ?? '';
    if (authority.includes('@')) {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

function parseOptionalDate(value: unknown): string | null {
  if (typeof value !== 'string') {
    return null;
  }
  const trimmed = value.trim();
  return ISO_DATE_RE.test(trimmed) ? trimmed : null;
}

function parseOptionalTimestamp(value: unknown): string | null {
  if (typeof value !== 'string') {
    return null;
  }
  const trimmed = value.trim();
  return trimmed && !Number.isNaN(Date.parse(trimmed)) ? trimmed : null;
}

function parseOptionalReportingFragment(value: unknown): string | null {
  if (typeof value !== 'string') {
    return null;
  }
  const match = value.trim().match(REPORTING_FRAGMENT_RE);
  return match ? match[1] : null;
}

function parseNonNegativeInt(value: unknown): number | null {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0 ? value : null;
}

function parseUnitInterval(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 && value <= 1
    ? value
    : null;
}

export type ParsedDigestSignal = {
  cveId: string;
  tier: ExploitationSignalTier;
  cisaKevListed: boolean;
  enisaEuvdExploited: boolean;
  preAuthNetwork: boolean;
  epssPercentile: number | null;
  distinctPublishers7d: number | null;
  frontlineMdrCount: number;
  wafOrEmergencyMitigationCue: boolean;
  headline: string | null;
  digestItemUrl: string | null;
  seedUrl: string | null;
  seedTitle: string | null;
  seedReportingFragment: string | null;
  seedPublishedAt: string | null;
};

export type ParsedDigestSignalsEnvelope = {
  issueDate: string | null;
  signals: ParsedDigestSignal[];
};

export type ParsedInsightFindingsEnvelope = {
  reportDate: string | null;
  reportUrl: string;
  cveIds: Set<string>;
};

export function parseDigestSignalsEnvelope(raw: unknown): ParsedDigestSignalsEnvelope | null {
  if (!isRecord(raw) || raw.schema_version !== 1 || !Array.isArray(raw.signals)) {
    return null;
  }

  const parsedSignals: ParsedDigestSignal[] = [];

  for (const entry of raw.signals) {
    if (!isRecord(entry)) {
      return null;
    }
    if (typeof entry.cve_id !== 'string' || !CANONICAL_CVE_ID_RE.test(entry.cve_id)) {
      return null;
    }
    if (
      typeof entry.tier !== 'string' ||
      !ALLOWED_SIGNAL_TIERS.has(entry.tier as ExploitationSignalTier)
    ) {
      return null;
    }

    const kev = isRecord(entry.cisa_kev) ? entry.cisa_kev : null;
    const euvd = isRecord(entry.enisa_euvd) ? entry.enisa_euvd : null;
    const epss = isRecord(entry.epss) ? entry.epss : null;
    const velocity = isRecord(entry.reporting_velocity) ? entry.reporting_velocity : null;
    const mdrPublishers = Array.isArray(velocity?.frontline_mdr_publishers)
      ? velocity.frontline_mdr_publishers.filter(
          (item): item is string => typeof item === 'string' && item.trim().length > 0,
        )
      : [];

    let headline: string | null = null;
    let digestItemUrl: string | null = null;
    let seedUrl: string | null = null;
    let seedTitle: string | null = null;
    let seedReportingFragment: string | null = null;
    let seedPublishedAt: string | null = null;

    if (Array.isArray(entry.supporting_items)) {
      for (const item of entry.supporting_items) {
        if (!isRecord(item)) {
          continue;
        }
        const cleanedTitle =
          typeof item.title === 'string' && item.title.trim()
            ? item.title.replace(/\s+/g, ' ').trim()
            : null;
        const itemDigestUrl = parseSafeHttpsUrl(item.digest_item_url);
        const itemSourceUrl = parseSafeHttpsUrl(item.url);

        if (!headline && cleanedTitle) {
          headline = cleanedTitle;
        }
        if (!digestItemUrl && itemDigestUrl) {
          digestItemUrl = itemDigestUrl;
        }
        if (!seedUrl && (itemSourceUrl || itemDigestUrl)) {
          seedUrl = itemSourceUrl ?? itemDigestUrl;
          seedTitle = cleanedTitle;
          seedReportingFragment = parseOptionalReportingFragment(item.reporting_fragment);
          seedPublishedAt = parseOptionalTimestamp(item.published_at);
        }
      }
    }

    parsedSignals.push({
      cveId: entry.cve_id,
      tier: entry.tier as ExploitationSignalTier,
      cisaKevListed: kev?.listed === true,
      enisaEuvdExploited: euvd?.exploited === true,
      preAuthNetwork: euvd?.pre_auth_network === true,
      epssPercentile: parseUnitInterval(epss?.percentile),
      distinctPublishers7d: parseNonNegativeInt(velocity?.distinct_publishers_7d),
      frontlineMdrCount: mdrPublishers.length,
      wafOrEmergencyMitigationCue: velocity?.waf_or_emergency_mitigation_cue === true,
      headline,
      digestItemUrl,
      seedUrl,
      seedTitle,
      seedReportingFragment,
      seedPublishedAt,
    });
  }

  return {
    issueDate: parseOptionalDate(raw.issue_date),
    signals: parsedSignals,
  };
}

export function parseInsightFindingsEnvelope(raw: unknown): ParsedInsightFindingsEnvelope | null {
  if (!isRecord(raw) || raw.schema_version !== 1 || !Array.isArray(raw.cve_ids)) {
    return null;
  }

  const cveIds = new Set<string>();
  for (const item of raw.cve_ids) {
    if (typeof item !== 'string' || !CANONICAL_CVE_ID_RE.test(item)) {
      return null;
    }
    cveIds.add(item);
  }

  return {
    reportDate: parseOptionalDate(raw.report_date),
    reportUrl: parseSafeHttpsUrl(raw.report_url) ?? SENTRYINSIGHT_HOME_URL,
    cveIds,
  };
}

// ---------------------------------------------------------------------------
// Controller layer
// ---------------------------------------------------------------------------

export type WorkspaceReportMatchCandidate = {
  id: string;
  tool_name: string;
  search_tags?: readonly string[] | null;
};

export type WorkspaceReportMatch = {
  reportId: string;
  toolName: string;
};

export type ActiveBriefingSignalItem = {
  cveId: string;
  tier: ActiveExploitationTier;
  tierLabel: string;
  headline: string | null;
  digestItemUrl: string;
  inSentryInsight: boolean | null;
  insightReportUrl: string | null;
  telemetryCues: string[];
  workspaceMatch: WorkspaceReportMatch | null;
  primaryGenerateHref: string;
  detectionGenerateHref: string;
};

export type PublicBriefingFeedsResult =
  | {
      status: 'unavailable';
      failureReason: PublicJsonFetchFailureReason | 'invalid_schema';
    }
  | {
      status: 'ready';
      digest: ParsedDigestSignalsEnvelope;
      insight: ParsedInsightFindingsEnvelope | null;
      insightStatus: 'ok' | 'unavailable';
    };

export type ActiveBriefingTriageResult =
  | {
      status: 'unavailable';
      failureReason: PublicJsonFetchFailureReason | 'invalid_schema';
      items: [];
      totalActiveCount: null;
      issueDate: null;
      insightStatus: 'unavailable';
    }
  | {
      status: 'empty';
      items: [];
      totalActiveCount: 0;
      issueDate: string | null;
      insightStatus: 'ok' | 'unavailable';
    }
  | {
      status: 'ok';
      items: ActiveBriefingSignalItem[];
      totalActiveCount: number;
      issueDate: string | null;
      insightStatus: 'ok' | 'unavailable';
    };

const ACTIVE_TIER_PRIORITY: Record<ActiveExploitationTier, number> = {
  going_wild: 0,
  confirmed_exploited: 1,
};

const ACTIVE_TIER_LABELS: Record<ActiveExploitationTier, string> = {
  going_wild: 'Going wild',
  confirmed_exploited: 'Confirmed exploited',
};

function isActiveTier(tier: ExploitationSignalTier): tier is ActiveExploitationTier {
  return tier === 'going_wild' || tier === 'confirmed_exploited';
}

function buildTelemetryCues(signal: ParsedDigestSignal): string[] {
  const cues: string[] = [];
  if (signal.cisaKevListed) {
    cues.push('CISA KEV');
  }
  if (signal.enisaEuvdExploited) {
    cues.push('ENISA EUVD');
  }
  if (signal.preAuthNetwork) {
    cues.push('Pre-auth network');
  }
  if (signal.epssPercentile !== null) {
    cues.push(`EPSS percentile ${(signal.epssPercentile * 100).toFixed(1)}`);
  }
  if (signal.distinctPublishers7d !== null && signal.distinctPublishers7d > 0) {
    const unit = signal.distinctPublishers7d === 1 ? 'publisher' : 'publishers';
    cues.push(`${signal.distinctPublishers7d} ${unit} (7d)`);
  }
  if (signal.wafOrEmergencyMitigationCue) {
    cues.push('Emergency mitigation cue');
  }
  return cues;
}

function indexWorkspaceReportsByCve(
  reports: readonly WorkspaceReportMatchCandidate[] = [],
): Map<string, WorkspaceReportMatch> {
  const index = new Map<string, WorkspaceReportMatch>();

  const registerMatches = (text: string, candidate: WorkspaceReportMatchCandidate) => {
    const matches = text.match(EMBEDDED_CVE_ID_RE);
    if (!matches) {
      return;
    }
    for (const rawCve of matches) {
      const normalized = rawCve.toUpperCase();
      if (!index.has(normalized)) {
        index.set(normalized, {
          reportId: candidate.id,
          toolName: candidate.tool_name,
        });
      }
    }
  };

  for (const report of reports) {
    if (!report.id || !report.tool_name) {
      continue;
    }
    registerMatches(report.tool_name, report);
    if (Array.isArray(report.search_tags)) {
      for (const tag of report.search_tags) {
        if (typeof tag === 'string' && tag.trim()) {
          registerMatches(tag, report);
        }
      }
    }
  }

  return index;
}

export async function loadPublicBriefingFeeds({
  gateway = defaultFetchPublicJsonGateway,
  timeoutMs = PUBLIC_SIGNAL_FETCH_TIMEOUT_MS,
  signal,
}: {
  gateway?: FetchPublicJsonGateway;
  timeoutMs?: number;
  signal?: AbortSignal;
} = {}): Promise<PublicBriefingFeedsResult> {
  const [digestResult, insightResult] = await Promise.all([
    gateway(SENTRYDIGEST_CVE_SIGNALS_URL, { timeoutMs, signal }),
    gateway(SENTRYINSIGHT_CURRENT_FINDINGS_URL, { timeoutMs, signal }),
  ]);

  if (!digestResult.ok) {
    return {
      status: 'unavailable',
      failureReason: digestResult.reason,
    };
  }

  const parsedDigest = parseDigestSignalsEnvelope(digestResult.data);
  if (!parsedDigest) {
    return {
      status: 'unavailable',
      failureReason: 'invalid_schema',
    };
  }

  const parsedInsight = insightResult.ok
    ? parseInsightFindingsEnvelope(insightResult.data)
    : null;

  return {
    status: 'ready',
    digest: parsedDigest,
    insight: parsedInsight,
    insightStatus: parsedInsight ? 'ok' : 'unavailable',
  };
}

export function buildActiveBriefingTriage(
  feeds: PublicBriefingFeedsResult,
  workspaceReports: readonly WorkspaceReportMatchCandidate[] = [],
  limit: number = ACTIVE_BRIEFING_SIGNAL_LIMIT,
): ActiveBriefingTriageResult {
  if (feeds.status === 'unavailable') {
    return {
      status: 'unavailable',
      failureReason: feeds.failureReason,
      items: [],
      totalActiveCount: null,
      issueDate: null,
      insightStatus: 'unavailable',
    };
  }

  const sortedActiveSignals = feeds.digest.signals
    .filter((item): item is ParsedDigestSignal & { tier: ActiveExploitationTier } =>
      isActiveTier(item.tier),
    )
    .sort((a, b) => {
      const tierDelta = ACTIVE_TIER_PRIORITY[a.tier] - ACTIVE_TIER_PRIORITY[b.tier];
      if (tierDelta !== 0) return tierDelta;
      const kevDelta = Number(b.cisaKevListed) - Number(a.cisaKevListed);
      if (kevDelta !== 0) return kevDelta;
      const euvdDelta = Number(b.enisaEuvdExploited) - Number(a.enisaEuvdExploited);
      if (euvdDelta !== 0) return euvdDelta;
      const epssDelta = (b.epssPercentile ?? -1) - (a.epssPercentile ?? -1);
      if (epssDelta !== 0) return epssDelta;
      const pubDelta = (b.distinctPublishers7d ?? -1) - (a.distinctPublishers7d ?? -1);
      if (pubDelta !== 0) return pubDelta;
      return a.cveId.localeCompare(b.cveId);
    });

  const activeSignals: Array<ParsedDigestSignal & { tier: ActiveExploitationTier }> = [];
  const seenCveIds = new Set<string>();
  for (const entry of sortedActiveSignals) {
    if (!seenCveIds.has(entry.cveId)) {
      seenCveIds.add(entry.cveId);
      activeSignals.push(entry);
    }
  }

  if (activeSignals.length === 0) {
    return {
      status: 'empty',
      items: [],
      totalActiveCount: 0,
      issueDate: feeds.digest.issueDate,
      insightStatus: feeds.insightStatus,
    };
  }

  const workspaceIndex = indexWorkspaceReportsByCve(workspaceReports);
  const boundedSignals = activeSignals.slice(0, Math.max(1, limit));

  const items: ActiveBriefingSignalItem[] = boundedSignals.map((entry) => {
    const seedHandoff: ActiveSignalSeedHandoff = {
      cveId: entry.cveId,
      tier: entry.tier,
      seedUrl: entry.seedUrl,
      seedTitle: entry.seedTitle,
      reportingFragment: entry.seedReportingFragment,
      publishedAt: entry.seedPublishedAt,
      cisaKevListed: entry.cisaKevListed,
      enisaEuvdExploited: entry.enisaEuvdExploited,
      preAuthNetwork: entry.preAuthNetwork,
      epssPercentile: entry.epssPercentile,
      frontlineMdrCount: entry.frontlineMdrCount,
      wafOrEmergencyMitigationCue: entry.wafOrEmergencyMitigationCue,
    };
    return {
      cveId: entry.cveId,
      tier: entry.tier,
      tierLabel: ACTIVE_TIER_LABELS[entry.tier],
      headline: entry.headline,
      digestItemUrl: entry.digestItemUrl ?? SENTRYDIGEST_HOME_URL,
      inSentryInsight: feeds.insight ? feeds.insight.cveIds.has(entry.cveId) : null,
      insightReportUrl: feeds.insight ? feeds.insight.reportUrl : null,
      telemetryCues: buildTelemetryCues(entry),
      workspaceMatch: workspaceIndex.get(entry.cveId) ?? null,
      primaryGenerateHref: buildCveGenerateHref(seedHandoff, 'technology_risk'),
      detectionGenerateHref: buildCveGenerateHref(seedHandoff, 'detection_coverage'),
    };
  });

  return {
    status: 'ok',
    items,
    totalActiveCount: activeSignals.length,
    issueDate: feeds.digest.issueDate,
    insightStatus: feeds.insightStatus,
  };
}

export async function loadActiveBriefingTriage({
  gateway = defaultFetchPublicJsonGateway,
  workspaceReports = [],
  timeoutMs = PUBLIC_SIGNAL_FETCH_TIMEOUT_MS,
  limit = ACTIVE_BRIEFING_SIGNAL_LIMIT,
  signal,
}: {
  gateway?: FetchPublicJsonGateway;
  workspaceReports?: readonly WorkspaceReportMatchCandidate[];
  timeoutMs?: number;
  limit?: number;
  signal?: AbortSignal;
} = {}): Promise<ActiveBriefingTriageResult> {
  const feeds = await loadPublicBriefingFeeds({ gateway, timeoutMs, signal });
  return buildActiveBriefingTriage(feeds, workspaceReports, limit);
}
