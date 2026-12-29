import assert from 'node:assert/strict';
import test from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AppRouterContext } from 'next/dist/shared/lib/app-router-context.shared-runtime';
import {
  PathnameContext,
  SearchParamsContext,
} from 'next/dist/shared/lib/hooks-client-context.shared-runtime';

import Dashboard from '../src/app/dashboard/page';
import GeneratePage from '../src/app/generate/page';
import { AuthContext, type AuthContextType } from '../src/contexts/auth-context';
import {
  ACTIVE_BRIEFING_SIGNALS_QUERY_KEY,
  ActiveBriefingTriage,
  ActiveBriefingTriageView,
} from '../src/components/active-briefing-triage';
import {
  api,
  createSessionAbortReason,
  DASHBOARD_ANALYTICS_QUERY_KEY,
  SentrySearchAPI,
} from '../src/lib/api';
import type { PaginatedResponse, Report } from '../src/lib/api-contracts';
import { parseSeedQueryParams } from '../src/lib/generate-submission-machine';
import { createAppQueryClient, shouldRetryAppQuery } from '../src/lib/providers';
import {
  ALLOWED_PUBLIC_BRIEFING_URLS,
  buildActiveBriefingTriage,
  buildCveGenerateHref,
  CANONICAL_CVE_ID_RE,
  defaultFetchPublicJsonGateway,
  loadActiveBriefingTriage,
  loadPublicBriefingFeeds,
  MAX_GENERATE_TARGET_LENGTH,
  MAX_PUBLIC_BRIEFING_BYTES,
  parseDigestSignalsEnvelope,
  parseInsightFindingsEnvelope,
  parseSafeGenerateMethodology,
  parseSafeGeneratePrefill,
  parseSafeGenerateTarget,
  SENTRYDIGEST_CVE_SIGNALS_URL,
  SENTRYINSIGHT_CURRENT_FINDINGS_URL,
  type FetchPublicJsonGateway,
  type PublicBriefingFeedsResult,
  type WorkspaceReportMatchCandidate,
} from '../src/lib/public-briefing-signals';

const NOOP_ROUTER = {
  back() {},
  forward() {},
  refresh() {},
  push() {},
  replace() {},
  prefetch() {},
  bfcacheId: 'triage-test',
};

function makeDigestPayload(signals: unknown[], overrides: Record<string, unknown> = {}) {
  return {
    schema_version: 1,
    contract: 'exploitation-signals',
    contract_version: 1,
    issue_date: '2026-12-23',
    generated_at: '2026-12-23T15:07:58.388Z',
    window_days: 14,
    signals,
    ...overrides,
  };
}

function makeInsightPayload(cveIds: string[], overrides: Record<string, unknown> = {}) {
  return {
    schema_version: 1,
    report_date: '2026-12-23',
    generated_at: '2026-12-23T15:26:52Z',
    report_url: 'https://sentryinsight.ricomanifesto.com/',
    finding_count: cveIds.length,
    complete_cve_count: cveIds.length,
    cve_ids: cveIds,
    ...overrides,
  };
}

const SAMPLE_GOING_WILD_SIGNAL = {
  cve_id: 'CVE-2026-138442',
  tier: 'going_wild',
  tier_label: 'Going Wild (Mass Exploitation)',
  cisa_kev: { listed: true, date_added: '2026-12-22', due_date: '2026-12-25' },
  enisa_euvd: { exploited: true, cvss_base_score: 9.3, pre_auth_network: true },
  epss: { score: 0.01582, percentile: 0.7693, as_of: '2026-12-22' },
  reporting_velocity: {
    distinct_publishers_7d: 3,
    frontline_mdr_publishers: ['CISA Cybersecurity Advisories', 'SOCRadar'],
    waf_or_emergency_mitigation_cue: true,
  },
  supporting_items: [
    {
      url: 'https://www.cisa.gov/news-events/alerts/2026/12/22/cisa-adds-two-known-exploited-vulnerabilities-catalog',
      reporting_fragment: '#reporting-a05aa314a345',
      digest_item_url:
        'https://sentrydigest.ricomanifesto.com/archive/2026-12-23/#reporting-a05aa314a345',
      source_name: 'CISA Cybersecurity Advisories',
      title: 'CISA Adds Two Known Exploited Vulnerabilities to Catalog',
      published_at: '2026-12-22T12:00:00.000Z',
    },
  ],
};

const SAMPLE_CONFIRMED_SIGNAL = {
  cve_id: 'CVE-2026-145459',
  tier: 'confirmed_exploited',
  tier_label: 'Confirmed Active Exploitation',
  cisa_kev: { listed: true, date_added: '2026-12-22', due_date: '2026-12-25' },
  enisa_euvd: { exploited: true, cvss_base_score: 7.0, pre_auth_network: false },
  epss: { score: 0.00355, percentile: 0.30893, as_of: '2026-12-22' },
  reporting_velocity: {
    distinct_publishers_7d: 1,
    frontline_mdr_publishers: ['SOCRadar'],
    waf_or_emergency_mitigation_cue: false,
  },
  supporting_items: [
    {
      url: 'https://socradar.io/blog/cve-2026-145459-apple-mobilebackup-zero-day/',
      reporting_fragment: '#reporting-416e796516aa',
      digest_item_url:
        'https://sentrydigest.ricomanifesto.com/archive/2026-12-23/#reporting-416e796516aa',
      source_name: 'SOCRadar',
      title: 'CVE-2026-145459: MobileBackup Zero-Day Exploited',
      published_at: '2026-12-23T12:23:01.000Z',
    },
  ],
};

const SAMPLE_WATCH_SIGNAL = {
  cve_id: 'CVE-2026-143945',
  tier: 'weaponization_watch',
  tier_label: 'Weaponization Watch',
  cisa_kev: { listed: false },
  enisa_euvd: { exploited: false, pre_auth_network: true },
  epss: { score: 0.17675, percentile: 0.97308 },
  reporting_velocity: { distinct_publishers_7d: 2, frontline_mdr_publishers: ['SOCRadar'] },
  supporting_items: [],
};

function renderGenerateWithParams(query: string): string {
  const client = new QueryClient({
    defaultOptions: { queries: { staleTime: Infinity, retry: false } },
  });
  const workspace = GeneratePage().props.children;
  try {
    return renderToStaticMarkup(
      <AppRouterContext.Provider value={NOOP_ROUTER}>
        <PathnameContext.Provider value="/generate">
          <SearchParamsContext.Provider value={new URLSearchParams(query)}>
            <QueryClientProvider client={client}>{workspace}</QueryClientProvider>
          </SearchParamsContext.Provider>
        </PathnameContext.Provider>
      </AppRouterContext.Provider>,
    );
  } finally {
    client.clear();
  }
}

test('defaultFetchPublicJsonGateway enforces allowlist, credentials:omit, cache:no-store, HTTP checks, JSON checks, and timeout bounds including during body read', async () => {
  const originalFetch = globalThis.fetch;
  const capturedInits: Array<{ url: string; init?: RequestInit }> = [];

  try {
    // 0. Unallowlisted URL fails closed without invoking fetch
    let disallowedFetchCalls = 0;
    globalThis.fetch = (async () => {
      disallowedFetchCalls += 1;
      return new Response('{}', { status: 200 });
    }) as typeof fetch;
    assert.equal(ALLOWED_PUBLIC_BRIEFING_URLS.size, 2);
    const disallowed = await defaultFetchPublicJsonGateway(
      'https://untrusted.example.com/cve-signals.json',
    );
    assert.deepEqual(disallowed, { ok: false, reason: 'disallowed_url' });
    assert.equal(disallowedFetchCalls, 0);

    // 1. Successful JSON GET
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      capturedInits.push({ url: String(input), init });
      return new Response(JSON.stringify({ schema_version: 1, signals: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }) as typeof fetch;

    const ok = await defaultFetchPublicJsonGateway(SENTRYDIGEST_CVE_SIGNALS_URL);
    assert.equal(ok.ok, true);
    assert.equal(capturedInits[0]?.url, SENTRYDIGEST_CVE_SIGNALS_URL);
    assert.equal(capturedInits[0]?.init?.method, 'GET');
    assert.equal(capturedInits[0]?.init?.credentials, 'omit');
    assert.equal(capturedInits[0]?.init?.cache, 'no-store');

    // 2. HTTP 503 failure
    globalThis.fetch = (async () =>
      new Response('Service Unavailable', { status: 503 })) as typeof fetch;
    const httpErr = await defaultFetchPublicJsonGateway(SENTRYDIGEST_CVE_SIGNALS_URL);
    assert.deepEqual(httpErr, { ok: false, reason: 'http_error', status: 503 });

    // 3. Invalid JSON body
    globalThis.fetch = (async () =>
      new Response('{not-valid-json', { status: 200 })) as typeof fetch;
    const badJson = await defaultFetchPublicJsonGateway(SENTRYDIGEST_CVE_SIGNALS_URL);
    assert.deepEqual(badJson, { ok: false, reason: 'invalid_json' });

    // 4a. Bounded timeout abort during headers/fetch
    globalThis.fetch = (async (_input: string | URL | Request, init?: RequestInit) =>
      new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          reject(new DOMException('Aborted', 'AbortError'));
        });
      })) as typeof fetch;
    const timedOut = await defaultFetchPublicJsonGateway(SENTRYDIGEST_CVE_SIGNALS_URL, {
      timeoutMs: 15,
    });
    assert.deepEqual(timedOut, { ok: false, reason: 'timeout' });

    // 4b. Bounded timeout abort during response.json() body read reports timeout, not invalid_json
    globalThis.fetch = (async (_input: string | URL | Request, init?: RequestInit) =>
      ({
        ok: true,
        status: 200,
        json: () =>
          new Promise((_resolve, reject) => {
            init?.signal?.addEventListener('abort', () => {
              reject(new DOMException('Body read aborted', 'AbortError'));
            });
          }),
      }) as unknown as Response) as typeof fetch;
    const bodyTimedOut = await defaultFetchPublicJsonGateway(SENTRYDIGEST_CVE_SIGNALS_URL, {
      timeoutMs: 15,
    });
    assert.deepEqual(bodyTimedOut, { ok: false, reason: 'timeout' });

    // 5. Network failure and pre-aborted external signal
    globalThis.fetch = (async () => {
      throw new TypeError('Failed to fetch');
    }) as typeof fetch;
    const netErr = await defaultFetchPublicJsonGateway(SENTRYDIGEST_CVE_SIGNALS_URL);
    assert.deepEqual(netErr, { ok: false, reason: 'network' });

    const externalAbort = new AbortController();
    externalAbort.abort();
    const aborted = await defaultFetchPublicJsonGateway(SENTRYDIGEST_CVE_SIGNALS_URL, {
      signal: externalAbort.signal,
    });
    assert.deepEqual(aborted, { ok: false, reason: 'network' });
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('controller prioritizes going_wild + confirmed_exploited, enriches SentryInsight, matches workspace locally, and round-trips native seed handoff to /generate', async () => {
  const requestedUrls: string[] = [];
  const mockGateway: FetchPublicJsonGateway = async (url) => {
    requestedUrls.push(url);
    if (url === SENTRYDIGEST_CVE_SIGNALS_URL) {
      return {
        ok: true,
        data: makeDigestPayload([
          SAMPLE_WATCH_SIGNAL,
          SAMPLE_CONFIRMED_SIGNAL,
          SAMPLE_GOING_WILD_SIGNAL,
        ]),
      };
    }
    if (url === SENTRYINSIGHT_CURRENT_FINDINGS_URL) {
      return {
        ok: true,
        data: makeInsightPayload(['CVE-2026-138442', 'CVE-2026-0342']),
      };
    }
    return { ok: false, reason: 'http_error', status: 404 };
  };

  const workspaceReports: WorkspaceReportMatchCandidate[] = [
    {
      id: 'rep-prefix-trap',
      tool_name: 'CVE-2026-1384 unrelated legacy advisory',
      search_tags: ['cve-2026-1384'],
    },
    {
      id: 'rep-servicenow',
      tool_name: 'ServiceNow AI Platform Sandbox Escape',
      search_tags: ['kev', 'triage_cve-2026-138442'],
    },
    {
      id: '',
      tool_name: 'Ignored blank id',
    },
  ];

  const triage = await loadActiveBriefingTriage({
    gateway: mockGateway,
    workspaceReports,
  });

  // Zero private workspace titles/IDs leave browser memory.
  assert.deepEqual(requestedUrls, [
    SENTRYDIGEST_CVE_SIGNALS_URL,
    SENTRYINSIGHT_CURRENT_FINDINGS_URL,
  ]);
  assert.equal(triage.status, 'ok');
  assert.equal(triage.issueDate, '2026-12-23');
  assert.equal(triage.insightStatus, 'ok');
  assert.equal(triage.totalActiveCount, 2);
  assert.equal(triage.items.length, 2);

  // Going wild precedes confirmed_exploited, and lower tiers are filtered out.
  const [first, second] = triage.items;
  assert.equal(first.cveId, 'CVE-2026-138442');
  assert.equal(first.tier, 'going_wild');
  assert.equal(first.inSentryInsight, true);
  assert.deepEqual(first.workspaceMatch, {
    reportId: 'rep-servicenow',
    toolName: 'ServiceNow AI Platform Sandbox Escape',
  });
  assert.deepEqual(first.telemetryCues, [
    'CISA KEV',
    'ENISA EUVD',
    'Pre-auth network',
    'EPSS 76.9%',
    '3 publishers (7d)',
    'Emergency mitigation cue',
  ]);

  // Verify primary & secondary /generate hrefs round-trip cleanly into parseSafeGeneratePrefill AND parseSeedQueryParams.
  const primaryUrl = new URL(first.primaryGenerateHref, 'https://sentrysearch.ricomanifesto.com');
  assert.equal(primaryUrl.pathname, '/generate');
  assert.deepEqual(parseSafeGeneratePrefill(primaryUrl.searchParams), {
    target: 'CVE-2026-138442',
    methodology: 'technology_risk',
  });
  const parsedPrimarySeed = parseSeedQueryParams(primaryUrl.searchParams);
  assert.deepEqual(parsedPrimarySeed, {
    source_app: 'sentrydigest',
    url: 'https://www.cisa.gov/news-events/alerts/2026/12/22/cisa-adds-two-known-exploited-vulnerabilities-catalog',
    title: 'CISA Adds Two Known Exploited Vulnerabilities to Catalog',
    reporting_fragment: 'reporting-a05aa314a345',
    cves: ['CVE-2026-138442'],
    published_at: '2026-12-22T12:00:00.000Z',
    exploitation_signal: {
      tier: 'going_wild',
      cisa_kev_listed: true,
      enisa_euvd_exploited: true,
      epss_percentile: 0.7693,
      pre_auth_network: true,
      frontline_mdr_count: 2,
      waf_or_emergency_mitigation_cue: true,
    },
  });

  const detectionUrl = new URL(
    first.detectionGenerateHref,
    'https://sentrysearch.ricomanifesto.com',
  );
  assert.deepEqual(parseSafeGeneratePrefill(detectionUrl.searchParams), {
    target: 'CVE-2026-138442',
    methodology: 'detection_coverage',
  });
  assert.deepEqual(parseSeedQueryParams(detectionUrl.searchParams), parsedPrimarySeed);

  // Opening the generated link on /generate renders target, methodology, AND the native orientation seed banner.
  const generateHandoffHtml = renderGenerateWithParams(primaryUrl.searchParams.toString());
  assert.match(generateHandoffHtml, /id="tool_name"[^>]*value="CVE-2026-138442"/);
  assert.match(
    generateHandoffHtml,
    /<option value="technology_risk" selected="">Technology risk assessment<\/option>/,
  );
  assert.match(generateHandoffHtml, /Attached orientation seed from SentryDigest/);
  assert.match(generateHandoffHtml, /CISA Adds Two Known Exploited Vulnerabilities to Catalog/);
  assert.match(generateHandoffHtml, /Going wild/);
  assert.match(generateHandoffHtml, /CISA KEV/);
  assert.match(generateHandoffHtml, /ENISA EUVD exploited/);
  assert.match(generateHandoffHtml, /EPSS 76\.9%/);
  assert.match(generateHandoffHtml, /2 MDR reports/);
  assert.match(
    generateHandoffHtml,
    /Orientation signal only: claims still require captured operational sources\./,
  );

  assert.equal(second.cveId, 'CVE-2026-145459');
  assert.equal(second.tier, 'confirmed_exploited');
  assert.equal(second.inSentryInsight, false);
  assert.equal(second.workspaceMatch, null);
  const secondUrl = new URL(second.detectionGenerateHref, 'https://sentrysearch.ricomanifesto.com');
  assert.deepEqual(parseSafeGeneratePrefill(secondUrl.searchParams), {
    target: 'CVE-2026-145459',
    methodology: 'detection_coverage',
  });
  assert.equal(parseSeedQueryParams(secondUrl.searchParams)?.exploitation_signal?.tier, 'confirmed_exploited');

  const html = renderToStaticMarkup(
    <ActiveBriefingTriageView triage={triage} isLoading={false} />,
  );
  assert.match(html, /data-contract="Dashboard\.ActiveBriefingTriage\.v1"/);
  assert.match(html, /data-triage-status="ok"/);
  assert.match(html, /do not imply local asset exposure/);
  assert.match(html, /workspace matching runs locally in your browser/);
  assert.match(html, /CVE-2026-138442/);
  assert.match(html, /Going wild/);
  assert.match(html, /href="\/reports\/rep-servicenow"[^>]*>In workspace<\/a>/);
  assert.match(html, /Also in SentryInsight/);
  assert.match(html, /CVE-2026-145459/);
  assert.match(html, /Confirmed exploited/);
  assert.match(html, />Not yet profiled</);
  assert.match(
    html,
    /href="\/generate\?target=CVE-2026-138442&amp;methodology=technology_risk&amp;seed_source=sentrydigest/,
  );
  assert.match(
    html,
    /href="\/generate\?target=CVE-2026-138442&amp;methodology=detection_coverage&amp;seed_source=sentrydigest/,
  );
  assert.doesNotMatch(html, /CVE-2026-143945/);
  assert.doesNotMatch(html, /text-xs|bg-gradient/);
});

test('controller bounds active signals to top 5, handles SentryInsight unavailability truthfully, and omits seed_url when no valid HTTPS supporting item exists', async () => {
  const manySignals = Array.from({ length: 6 }, (_, index) => ({
    cve_id: `CVE-2026-1000${index}`,
    tier: index < 2 ? 'going_wild' : 'confirmed_exploited',
    cisa_kev: { listed: index % 2 === 0 },
    enisa_euvd: { exploited: index < 4, pre_auth_network: false },
    epss: { percentile: index === 5 ? null : 0.1 * (index + 1) },
    reporting_velocity: { distinct_publishers_7d: index + 1 },
    supporting_items: [
      {
        title: `Advisory ${index}`,
        url: 'http://insecure.example.com/blocked',
        digest_item_url: 'http://insecure.example.com/blocked',
      },
    ],
  }));

  const mockGateway: FetchPublicJsonGateway = async (url) => {
    if (url === SENTRYDIGEST_CVE_SIGNALS_URL) {
      return { ok: true, data: makeDigestPayload(manySignals) };
    }
    return { ok: false, reason: 'timeout' };
  };

  const triage = await loadActiveBriefingTriage({ gateway: mockGateway });
  assert.equal(triage.status, 'ok');
  assert.equal(triage.totalActiveCount, 6);
  assert.equal(triage.items.length, 5);
  assert.equal(triage.insightStatus, 'unavailable');
  for (const item of triage.items) {
    assert.equal(item.inSentryInsight, null);
    assert.equal(item.digestItemUrl, 'https://sentrydigest.ricomanifesto.com/');
    const parsedUrl = new URL(item.primaryGenerateHref, 'https://sentrysearch.ricomanifesto.com');
    assert.equal(parsedUrl.searchParams.get('seed_source'), 'sentrydigest');
    assert.equal(parsedUrl.searchParams.get('seed_signal_tier'), item.tier);
    assert.equal(parsedUrl.searchParams.get('seed_url'), null);
    assert.equal(parsedUrl.searchParams.get('seed_title'), null);
    assert.equal(parseSeedQueryParams(parsedUrl.searchParams), null);
  }

  const html = renderToStaticMarkup(
    <ActiveBriefingTriageView triage={triage} isLoading={false} />,
  );
  assert.match(html, /Showing top 5 of 6 active exploitation signals/);
  assert.match(html, /SentryInsight cross-check is currently unavailable/);
  assert.doesNotMatch(html, /Also in SentryInsight/);
});

test('timeout, HTTP 503, and malformed schemas render truthful unavailable state rather than 0 signals', async () => {
  const failureGateways: Array<{
    label: string;
    gateway: FetchPublicJsonGateway;
    expectedReason: string;
  }> = [
    {
      label: 'timeout',
      gateway: async () => ({ ok: false, reason: 'timeout' }),
      expectedReason: 'timeout',
    },
    {
      label: 'http 503',
      gateway: async () => ({ ok: false, reason: 'http_error', status: 503 }),
      expectedReason: 'http_error',
    },
    {
      label: 'unsupported schema_version',
      gateway: async () => ({
        ok: true,
        data: makeDigestPayload([SAMPLE_GOING_WILD_SIGNAL], { schema_version: 2 }),
      }),
      expectedReason: 'invalid_schema',
    },
    {
      label: 'lowercase cve_id in envelope',
      gateway: async () => ({
        ok: true,
        data: makeDigestPayload([{ ...SAMPLE_GOING_WILD_SIGNAL, cve_id: 'cve-2026-138442' }]),
      }),
      expectedReason: 'invalid_schema',
    },
    {
      label: 'unknown tier enum',
      gateway: async () => ({
        ok: true,
        data: makeDigestPayload([{ ...SAMPLE_GOING_WILD_SIGNAL, tier: 'zero_day_alert' }]),
      }),
      expectedReason: 'invalid_schema',
    },
  ];

  for (const scenario of failureGateways) {
    const triage = await loadActiveBriefingTriage({ gateway: scenario.gateway });
    assert.equal(triage.status, 'unavailable', scenario.label);
    assert.equal(triage.failureReason, scenario.expectedReason, scenario.label);
    assert.equal(triage.totalActiveCount, null, scenario.label);

    const html = renderToStaticMarkup(
      <ActiveBriefingTriageView triage={triage} isLoading={false} onRetry={() => {}} />,
    );
    assert.match(html, /data-triage-status="unavailable"/, scenario.label);
    assert.match(html, /Public briefing signals are unavailable right now/, scenario.label);
    assert.match(html, /No signal count is assumed/, scenario.label);
    assert.match(html, /Retry public signals/, scenario.label);
    assert.doesNotMatch(html, /0 signals|0 active threats|No active going-wild/i, scenario.label);
  }

  // Valid schema with zero going_wild/confirmed_exploited signals renders empty distinctly from unavailable.
  const emptyFeeds = await loadPublicBriefingFeeds({
    gateway: async (url) =>
      url === SENTRYDIGEST_CVE_SIGNALS_URL
        ? { ok: true, data: makeDigestPayload([SAMPLE_WATCH_SIGNAL]) }
        : { ok: true, data: makeInsightPayload([]) },
  });
  const emptyTriage = buildActiveBriefingTriage(emptyFeeds, []);
  assert.equal(emptyTriage.status, 'empty');
  assert.equal(emptyTriage.totalActiveCount, 0);

  const emptyHtml = renderToStaticMarkup(
    <ActiveBriefingTriageView triage={emptyTriage} isLoading={false} />,
  );
  assert.match(emptyHtml, /data-triage-status="empty"/);
  assert.match(
    emptyHtml,
    /No active going-wild or confirmed-exploited CVEs in the current public briefing/,
  );

  // Loading state renders accessible status skeleton.
  const loadingHtml = renderToStaticMarkup(
    <ActiveBriefingTriageView isLoading={true} />,
  );
  assert.match(loadingHtml, /role="status"/);
  assert.match(loadingHtml, /aria-label="Loading active exploitation signals"/);
});

test('ActiveBriefingTriage renders cleanly from TanStack Query cache for ready and unavailable feeds', () => {
  const readyFeeds: PublicBriefingFeedsResult = {
    status: 'ready',
    digest: parseDigestSignalsEnvelope(makeDigestPayload([SAMPLE_GOING_WILD_SIGNAL]))!,
    insight: parseInsightFindingsEnvelope(makeInsightPayload(['CVE-2026-138442']))!,
    insightStatus: 'ok',
  };

  const readyClient = new QueryClient({
    defaultOptions: { queries: { staleTime: Infinity, retry: false } },
  });
  readyClient.setQueryData([...ACTIVE_BRIEFING_SIGNALS_QUERY_KEY], readyFeeds);
  try {
    const html = renderToStaticMarkup(
      <QueryClientProvider client={readyClient}>
        <ActiveBriefingTriage
          workspaceReports={[{ id: 'rep-1', tool_name: 'CVE-2026-138442' }]}
        />
      </QueryClientProvider>,
    );
    assert.match(html, /data-triage-status="ok"/);
    assert.match(html, /href="\/reports\/rep-1"/);
  } finally {
    readyClient.clear();
  }

  const unavailableClient = new QueryClient({
    defaultOptions: { queries: { staleTime: Infinity, retry: false } },
  });
  unavailableClient.setQueryData([...ACTIVE_BRIEFING_SIGNALS_QUERY_KEY], {
    status: 'unavailable',
    failureReason: 'timeout',
  } satisfies PublicBriefingFeedsResult);
  try {
    const html = renderToStaticMarkup(
      <QueryClientProvider client={unavailableClient}>
        <ActiveBriefingTriage workspaceReports={[]} />
      </QueryClientProvider>,
    );
    assert.match(html, /data-triage-status="unavailable"/);
    assert.match(html, /Public briefing signals are unavailable right now/);
  } finally {
    unavailableClient.clear();
  }
});

test('envelope parsers reject malformed payloads and unsafe URLs', () => {
  assert.equal(parseDigestSignalsEnvelope(null), null);
  assert.equal(parseDigestSignalsEnvelope({ schema_version: 1, signals: 'not-array' }), null);
  assert.equal(parseDigestSignalsEnvelope({ schema_version: 1, signals: ['bad'] }), null);
  assert.equal(parseInsightFindingsEnvelope(null), null);
  assert.equal(parseInsightFindingsEnvelope({ schema_version: 2, cve_ids: [] }), null);
  assert.equal(
    parseInsightFindingsEnvelope({ schema_version: 1, cve_ids: ['cve-2026-1234'] }),
    null,
  );
  const parsedInsight = parseInsightFindingsEnvelope({
    schema_version: 1,
    report_date: 'not-a-date',
    report_url: 'https://user:pass@sentryinsight.ricomanifesto.com/',
    cve_ids: ['CVE-2026-1234'],
  });
  assert.ok(parsedInsight !== null);
  assert.equal(parsedInsight.reportDate, null);
  assert.equal(parsedInsight.reportUrl, 'https://sentryinsight.ricomanifesto.com/');
});

test('/generate safe prefill preserves signed-in non-CVE retry targets, normalizes CVE IDs, rejects control-char/multiline/overlong targets, and enforces methodology allowlist', () => {
  // 1. Canonical CVE normalization + valid methodology
  assert.deepEqual(
    parseSafeGeneratePrefill(
      new URLSearchParams('target=cve-2026-12345&methodology=detection_coverage'),
    ),
    { target: 'CVE-2026-12345', methodology: 'detection_coverage' },
  );
  assert.equal(parseSafeGenerateTarget('CVE-2026-1234'), 'CVE-2026-1234');
  assert.equal(parseSafeGenerateTarget('CVE-2026-1234567'), 'CVE-2026-1234567');
  assert.equal(parseSafeGeneratePrefill(null).target, '');
  assert.equal(parseSafeGeneratePrefill(null).methodology, null);

  // 2. Non-CVE single-line targets from /reports retries, public examples, and sibling handoffs remain supported
  for (const validTarget of [
    'Qakbot',
    'Ivanti Connect Secure',
    'Cobalt Strike',
    'ShadowPad',
    'Sliver C2',
    'A'.repeat(MAX_GENERATE_TARGET_LENGTH),
  ]) {
    assert.equal(parseSafeGenerateTarget(`  ${validTarget}  `), validTarget);
  }

  // 3. Control chars, newlines, Unicode line/paragraph separators, empty, and overlong (>255) targets are rejected
  for (const rejectedTarget of [
    '',
    '   ',
    'Qakbot\nInjected line',
    'Qakbot\r\nHeader: value',
    'Qakbot\tTabbed',
    'Qakbot\x00NullByte',
    'Qakbot\x7fDel',
    'Qakbot\u2028LineSep',
    'Qakbot\u2029ParaSep',
    'A'.repeat(MAX_GENERATE_TARGET_LENGTH + 1),
  ]) {
    assert.equal(
      parseSafeGenerateTarget(rejectedTarget),
      '',
      `Should reject ${JSON.stringify(rejectedTarget)}`,
    );
  }

  // 4. Strict 5-value methodology allowlist
  for (const methodology of [
    'threat_profile',
    'dfir',
    'detection_coverage',
    'actor_dossier',
    'technology_risk',
  ] as const) {
    assert.equal(parseSafeGenerateMethodology(methodology), methodology);
  }
  for (const rejectedMethodology of ['', 'custom_private', 'admin_override', 'threat-profile']) {
    assert.equal(
      parseSafeGenerateMethodology(rejectedMethodology),
      null,
      `Should reject ${rejectedMethodology}`,
    );
  }

  assert.equal(
    buildCveGenerateHref('cve-2026-12345', 'detection_coverage'),
    '/generate?target=CVE-2026-12345&methodology=detection_coverage',
  );

  // 5. Rendered /generate page honors valid CVE + methodology prefill
  const validCveHtml = renderGenerateWithParams(
    'target=cve-2026-12345&methodology=detection_coverage',
  );
  assert.match(validCveHtml, /id="tool_name"[^>]*value="CVE-2026-12345"/);
  assert.match(
    validCveHtml,
    /<option value="detection_coverage" selected="">Detection coverage<\/option>/,
  );

  // 6. Rendered /generate page preserves non-CVE signed-in retry targets (e.g. from /reports)
  const retryTargetHtml = renderGenerateWithParams('target=Ivanti+Connect+Secure&methodology=dfir');
  assert.match(retryTargetHtml, /id="tool_name"[^>]*value="Ivanti Connect Secure"/);
  assert.match(
    retryTargetHtml,
    /<option value="dfir" selected="">DFIR investigation<\/option>/,
  );

  // 7. Rendered /generate page rejects multiline/overlong target and invalid methodology cleanly
  const badParams = new URLSearchParams();
  badParams.set('target', 'Ivanti\nInjected');
  badParams.set('methodology', 'private_internal_mode');
  const rejectedHtml = renderGenerateWithParams(badParams.toString());
  assert.match(rejectedHtml, /id="tool_name"[^>]*value=""/);
  assert.doesNotMatch(rejectedHtml, /Injected/);
  assert.doesNotMatch(rejectedHtml, /private_internal_mode/);
  assert.match(
    rejectedHtml,
    /<option value="threat_profile" selected="">Threat profile<\/option>/,
  );
});

test('deduplicates duplicate CVE signals by highest priority, supports 8+ digit CVEs, formats tiny EPSS without scientific notation, and disables retry while fetching', () => {
  assert.equal(CANONICAL_CVE_ID_RE.test('CVE-2026-12345678'), true);
  assert.equal(parseSafeGenerateTarget('cve-2026-12345678'), 'CVE-2026-12345678');

  const duplicateFeeds: PublicBriefingFeedsResult = {
    status: 'ready',
    digest: parseDigestSignalsEnvelope(
      makeDigestPayload([
        {
          ...SAMPLE_CONFIRMED_SIGNAL,
          cve_id: 'CVE-2026-138442',
          tier: 'confirmed_exploited',
        },
        {
          ...SAMPLE_GOING_WILD_SIGNAL,
          cve_id: 'CVE-2026-138442',
          tier: 'going_wild',
          epss: { score: 0.0000006, percentile: 6e-7 },
        },
        {
          ...SAMPLE_CONFIRMED_SIGNAL,
          cve_id: 'CVE-2026-12345678',
          tier: 'confirmed_exploited',
          epss: { score: 0.0000001, percentile: 1e-7 },
        },
      ]),
    )!,
    insight: parseInsightFindingsEnvelope(makeInsightPayload(['CVE-2026-12345678']))!,
    insightStatus: 'ok',
  };

  const triage = buildActiveBriefingTriage(duplicateFeeds, []);
  assert.equal(triage.status, 'ok');
  assert.equal(triage.totalActiveCount, 2);
  assert.deepEqual(
    triage.items.map((item) => [item.cveId, item.tier]),
    [
      ['CVE-2026-138442', 'going_wild'],
      ['CVE-2026-12345678', 'confirmed_exploited'],
    ],
  );

  // Tiny EPSS values avoid scientific notation and round-trip through parseSeedQueryParams.
  const tinyUrl = new URL(triage.items[0].primaryGenerateHref, 'https://sentrysearch.ricomanifesto.com');
  assert.equal(tinyUrl.searchParams.get('seed_epss'), '0.000001');
  assert.equal(
    parseSeedQueryParams(tinyUrl.searchParams)?.exploitation_signal?.epss_percentile,
    0.000001,
  );
  const zeroRoundedUrl = new URL(
    triage.items[1].primaryGenerateHref,
    'https://sentrysearch.ricomanifesto.com',
  );
  assert.equal(zeroRoundedUrl.searchParams.get('seed_epss'), '0');
  assert.equal(
    parseSeedQueryParams(zeroRoundedUrl.searchParams)?.exploitation_signal?.epss_percentile,
    0,
  );

  // ActiveBriefingTriageView disables retry button while a retry is in flight.
  const retryingHtml = renderToStaticMarkup(
    <ActiveBriefingTriageView
      triage={{
        status: 'unavailable',
        failureReason: 'timeout',
        items: [],
        totalActiveCount: null,
        issueDate: null,
        insightStatus: 'unavailable',
      }}
      isLoading={false}
      isFetching={true}
      onRetry={() => {}}
    />,
  );
  assert.match(retryingHtml, /<button[^>]*disabled=""[^>]*>Retrying public signals…<\/button>/);
});

test('Dashboard keeps authenticated workspace queries behind AuthGuard, recovers from session_bound abort, and isolates workspace matches across account switches', async (t) => {
  let listReportsCalls = 0;
  let analyticsCalls = 0;
  t.mock.method(api, 'listReports', async () => {
    listReportsCalls += 1;
    return {
      reports: [],
      pagination: { page: 1, limit: 100, total: 0, pages: 0 },
    };
  });
  t.mock.method(api, 'getDashboardAnalytics', async () => {
    analyticsCalls += 1;
    return {
      summary: {
        total_reports: 0,
        runs_this_week: 0,
        completed_reports_this_week: 0,
        failed_reports_this_week: 0,
        avg_quality_score: null,
        scored_reports: 0,
        needs_attention_reports: 0,
        unresolved_reports: 0,
      },
      threat_distribution: {},
      quality_distribution: [],
      recent_activity: [],
    };
  });

  const renderDashboardForAuth = (auth: Partial<AuthContextType>, client: QueryClient) =>
    renderToStaticMarkup(
      <AppRouterContext.Provider value={NOOP_ROUTER}>
        <PathnameContext.Provider value="/dashboard">
          <AuthContext.Provider value={auth as AuthContextType}>
            <QueryClientProvider client={client}>
              <Dashboard />
            </QueryClientProvider>
          </AuthContext.Provider>
        </PathnameContext.Provider>
      </AppRouterContext.Provider>,
    );

  // (a) Unauthenticated and loading auth states must NOT fire workspace API queries.
  const guestClient = createAppQueryClient();
  try {
    const loadingHtml = renderDashboardForAuth({ user: null, loading: true }, guestClient);
    assert.match(loadingHtml, /Checking workspace access/);
    const signedOutHtml = renderDashboardForAuth({ user: null, loading: false }, guestClient);
    assert.match(signedOutHtml, /Sign in to review saved intelligence/);
    assert.equal(listReportsCalls, 0);
    assert.equal(analyticsCalls, 0);
  } finally {
    guestClient.clear();
  }

  // (b) session_bound abort on workspace index query is retried by shouldRetryAppQuery and recovers.
  const sessionAbortError = createSessionAbortReason('session_bound');
  assert.equal(shouldRetryAppQuery(0, sessionAbortError), true);

  let recoveryAttempt = 0;
  const recoveryClient = createAppQueryClient();
  try {
    const recovered = await recoveryClient.fetchQuery({
      queryKey: ['reports', 'workspace-signal-index', 'user-a'],
      queryFn: async () => {
        recoveryAttempt += 1;
        if (recoveryAttempt === 1) {
          throw sessionAbortError;
        }
        return {
          reports: [{ id: 'rep-recovered', tool_name: 'CVE-2026-138442 Advisory' }],
          pagination: { page: 1, limit: 100, total: 1, pages: 1 },
        };
      },
      retry: shouldRetryAppQuery,
      retryDelay: 1,
    });
    assert.equal(recoveryAttempt, 2);
    assert.equal(recovered.reports[0]?.id, 'rep-recovered');
  } finally {
    recoveryClient.clear();
  }

  // (c) Switching userA -> userB isolates cached workspace matches cleanly by userId.
  const sharedClient = new QueryClient({
    defaultOptions: { queries: { staleTime: Infinity, retry: false } },
  });
  const readyFeeds: PublicBriefingFeedsResult = {
    status: 'ready',
    digest: parseDigestSignalsEnvelope(makeDigestPayload([SAMPLE_GOING_WILD_SIGNAL]))!,
    insight: parseInsightFindingsEnvelope(makeInsightPayload(['CVE-2026-138442']))!,
    insightStatus: 'ok',
  };
  const emptyAnalytics = {
    summary: {
      total_reports: 1,
      runs_this_week: 1,
      completed_reports_this_week: 1,
      failed_reports_this_week: 0,
      avg_quality_score: null,
      scored_reports: 0,
      needs_attention_reports: 0,
      unresolved_reports: 0,
    },
    threat_distribution: {},
    quality_distribution: [],
    recent_activity: [],
  };

  sharedClient.setQueryData([...ACTIVE_BRIEFING_SIGNALS_QUERY_KEY], readyFeeds);
  sharedClient.setQueryData([...DASHBOARD_ANALYTICS_QUERY_KEY], emptyAnalytics);
  sharedClient.setQueryData(['reports', 'recent', 'user-a'], {
    reports: [],
    pagination: { page: 1, limit: 5, total: 0, pages: 0 },
  });
  sharedClient.setQueryData(['reports', 'recent', 'user-b'], {
    reports: [],
    pagination: { page: 1, limit: 5, total: 0, pages: 0 },
  });
  sharedClient.setQueryData(['reports', 'workspace-signal-index', 'user-a'], {
    reports: [{ id: 'rep-user-a', tool_name: 'CVE-2026-138442 ServiceNow Profile' }],
    pagination: { page: 1, limit: 100, total: 1, pages: 1 },
  });
  sharedClient.setQueryData(['reports', 'workspace-signal-index', 'user-b'], {
    reports: [],
    pagination: { page: 1, limit: 100, total: 0, pages: 0 },
  });

  try {
    const userAHtml = renderDashboardForAuth(
      { user: { id: 'user-a' } as AuthContextType['user'], loading: false },
      sharedClient,
    );
    assert.match(userAHtml, /href="\/reports\/rep-user-a"[^>]*>In workspace<\/a>/);

    const userBHtml = renderDashboardForAuth(
      { user: { id: 'user-b' } as AuthContextType['user'], loading: false },
      sharedClient,
    );
    assert.doesNotMatch(userBHtml, /rep-user-a/);
    assert.match(userBHtml, />Not yet profiled</);
  } finally {
    sharedClient.clear();
  }
});

test('Dashboard requests only CVE-titled reports for workspace matches and links a mixed-case title', async (t) => {
  const savedReports = [
    { id: 'rep-loader', tool_name: 'Example Loader' },
    { id: 'rep-mixed-case', tool_name: 'cVe-2026-138442 ServiceNow Profile' },
  ];
  const requests: URLSearchParams[] = [];
  const server = new SentrySearchAPI({
    adapter: async (config) => {
      const params = new URL(config.url ?? '', 'http://localhost').searchParams;
      requests.push(params);
      // The list endpoint matches titles with a case-insensitive substring filter.
      const query = (params.get('query') ?? '').toLowerCase();
      const reports = savedReports.filter((report) =>
        report.tool_name.toLowerCase().includes(query),
      );
      return {
        config,
        data: { reports, pagination: { page: 1, limit: 100, total: reports.length, pages: 1 } },
        headers: {},
        status: 200,
        statusText: 'OK',
      };
    },
  });
  t.mock.method(api, 'listReports', server.listReports.bind(server));

  const client = new QueryClient({
    defaultOptions: { queries: { staleTime: Infinity, retry: false } },
  });
  t.after(() => client.clear());
  client.setQueryData<PublicBriefingFeedsResult>([...ACTIVE_BRIEFING_SIGNALS_QUERY_KEY], {
    status: 'ready',
    digest: parseDigestSignalsEnvelope(makeDigestPayload([SAMPLE_GOING_WILD_SIGNAL]))!,
    insight: null,
    insightStatus: 'unavailable',
  });

  const renderDashboard = () =>
    renderToStaticMarkup(
      <AppRouterContext.Provider value={NOOP_ROUTER}>
        <PathnameContext.Provider value="/dashboard">
          <AuthContext.Provider
            value={{ user: { id: 'user-a' }, loading: false } as AuthContextType}
          >
            <QueryClientProvider client={client}>
              <Dashboard />
            </QueryClientProvider>
          </AuthContext.Provider>
        </PathnameContext.Provider>
      </AppRouterContext.Provider>,
    );

  // Server rendering registers the page's query without running it, so run it here.
  assert.match(renderDashboard(), />Not yet profiled</);
  const workspaceQuery = client
    .getQueryCache()
    .find<PaginatedResponse<Report>>({ queryKey: ['reports', 'workspace-signal-index', 'user-a'] });
  const fetched = await workspaceQuery?.fetch();

  assert.deepEqual(
    requests.map((params) => Object.fromEntries(params)),
    [{ page: '1', limit: '100', query: 'CVE-' }],
  );
  assert.deepEqual(
    fetched?.reports.map((report) => report.id),
    ['rep-mixed-case'],
  );
  assert.match(renderDashboard(), /href="\/reports\/rep-mixed-case"[^>]*>In workspace<\/a>/);
});

test('defaultFetchPublicJsonGateway cancels chunked streams exceeding 1 MiB before EOF', async () => {
  const originalFetch = globalThis.fetch;
  let pulledChunks = 0;
  let canceled = false;
  const chunkSize = 256 * 1024;
  const maxChunks = 20;

  globalThis.fetch = (async () => {
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulledChunks += 1;
        if (pulledChunks > maxChunks) {
          controller.close();
          return;
        }
        controller.enqueue(new Uint8Array(chunkSize).fill(0x61));
      },
      cancel() {
        canceled = true;
      },
    });
    return new Response(stream, {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  }) as typeof fetch;

  try {
    const result = await defaultFetchPublicJsonGateway(SENTRYDIGEST_CVE_SIGNALS_URL);
    assert.equal(result.ok, false);
    if (!result.ok) {
      assert.equal(result.reason, 'invalid_json');
    }
    assert.equal(canceled, true);
    assert.ok(
      pulledChunks <= Math.ceil(MAX_PUBLIC_BRIEFING_BYTES / chunkSize) + 2,
      `Expected stream to stop early, pulled ${pulledChunks} chunks`,
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});
