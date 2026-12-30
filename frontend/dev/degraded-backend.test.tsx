import assert from 'node:assert/strict';
import test from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { AxiosError, type AxiosAdapter, type InternalAxiosRequestConfig } from 'axios';
import { onlineManager, QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AppRouterContext } from 'next/dist/shared/lib/app-router-context.shared-runtime';
import { PathnameContext, SearchParamsContext } from 'next/dist/shared/lib/hooks-client-context.shared-runtime';

import {
  DASHBOARD_ANALYTICS_QUERY_KEY,
  SentrySearchAPI,
} from '../src/lib/api';
import { getGenerationErrorMessage } from '../src/lib/generation-errors';
import { reportQueryFromSearchParams } from '../src/lib/report-query';
import { SAMPLE_REPORT } from '../src/lib/sample-report';
import type { AnalyticsDashboard } from '../src/lib/api-contracts';
import { AuthContext, type AuthContextType } from '../src/contexts/auth-context';
import { ActivityFeed } from '../src/components/activity-feed';
import Dashboard from '../src/app/dashboard/page';
import ExportPage from '../src/app/export/page';
import ReportsPage from '../src/app/reports/page';

const noopRouter = {
  back() {},
  forward() {},
  refresh() {},
  push() {},
  replace() {},
  prefetch() {},
  bfcacheId: 'degraded-test',
};

function axiosHttpError(
  config: InternalAxiosRequestConfig,
  status: number,
  statusText: string,
  data: unknown,
): AxiosError {
  return new AxiosError(
    `Request failed with status code ${status}`,
    status >= 500 ? 'ERR_BAD_RESPONSE' : 'ERR_BAD_REQUEST',
    config,
    {},
    {
      status,
      statusText,
      data,
      headers: {},
      config,
    },
  );
}

function renderWithAppShell(
  pathname: string,
  params: URLSearchParams,
  client: QueryClient,
  node: React.ReactNode,
): string {
  return renderToStaticMarkup(
    <AppRouterContext.Provider value={noopRouter}>
      <PathnameContext.Provider value={pathname}>
        <SearchParamsContext.Provider value={params}>
          <QueryClientProvider client={client}>{node}</QueryClientProvider>
        </SearchParamsContext.Provider>
      </PathnameContext.Provider>
    </AppRouterContext.Provider>,
  );
}

test('queue record links to its report detail page', () => {
  const queryClient = new QueryClient({ defaultOptions: { queries: { staleTime: Infinity, retry: false } } });
  const params = new URLSearchParams('review_state=all&page=1');
  const filters = reportQueryFromSearchParams(params);
  queryClient.setQueryData(['reports', 'list', 1, filters], {
    reports: [SAMPLE_REPORT],
    pagination: { page: 1, limit: 20, total: 1, pages: 1 },
  });
  queryClient.setQueryData(['search', 'filters'], { threat_types: [], categories: [], tags: [] });
  try {
    const html = renderWithAppShell('/reports', params, queryClient, ReportsPage().props.children);
    assert.match(html, new RegExp(`href="/reports/${SAMPLE_REPORT.id}"`));
  } finally {
    queryClient.clear();
  }
});

test('transient http_500 degrades workspace views cleanly and preserves navigation until recovery', async () => {
  let attempts = 0;
  const adapter: AxiosAdapter = async (config) => {
    attempts += 1;
    if (attempts <= 2) {
      throw axiosHttpError(
        config,
        500,
        'Internal Server Error',
        { detail: 'Temporary upstream failure' },
      );
    }
    return {
      status: 200,
      statusText: 'OK',
      headers: {},
      config,
      data: {
        reports: [SAMPLE_REPORT],
        pagination: { page: 1, limit: 20, total: 1, pages: 1 },
      },
    };
  };

  const apiClient = new SentrySearchAPI({ adapter });

  let createError: unknown;
  try {
    await apiClient.createReport({ tool_name: 'StealC', analysis_type: 'comprehensive' });
    assert.fail('expected transient creation failure');
  } catch (error) {
    createError = error;
  }
  assert.ok(createError instanceof AxiosError);
  const createMessage = getGenerationErrorMessage(createError);
  assert.ok(createMessage.length > 0);
  assert.doesNotMatch(createMessage, /Check the target name/i);

  let listError: unknown;
  try {
    await apiClient.listReports(1, 20);
    assert.fail('expected transient list failure');
  } catch (error) {
    listError = error;
  }

  const recovered = await apiClient.listReports(1, 20);
  assert.equal(recovered.reports.length, 1);

  const queryClient = new QueryClient({
    defaultOptions: {
      queries: {
        staleTime: Infinity,
        retry: false,
        retryOnMount: false,
        refetchOnMount: false,
      },
    },
  });
  const params = new URLSearchParams('review_state=all&page=1');
  const filters = reportQueryFromSearchParams(params);
  await queryClient
    .fetchQuery({
      queryKey: ['reports', 'list', 1, filters],
      queryFn: () => Promise.reject(listError),
    })
    .catch(() => undefined);
  await queryClient
    .fetchQuery({
      queryKey: [...DASHBOARD_ANALYTICS_QUERY_KEY],
      queryFn: () => Promise.reject(listError),
    })
    .catch(() => undefined);

  try {
    const reportsHtml = renderWithAppShell('/reports', params, queryClient, ReportsPage().props.children);
    assert.match(reportsHtml, /role="alert"/);
    assert.match(reportsHtml, /href="\/generate"/);
    assert.match(reportsHtml, /type="search"/);

    const feedHtml = renderToStaticMarkup(
      <QueryClientProvider client={queryClient}>
        <ActivityFeed limit={6} compact={true} />
      </QueryClientProvider>,
    );
    assert.match(feedHtml, /data-contract="Dashboard\.ActivityTrail\.v1"/);
    assert.doesNotMatch(feedHtml, /Activity appears after a report is generated/);
  } finally {
    queryClient.clear();
  }
});

const analyst = { user: { id: 'analyst-1' }, loading: false } as AuthContextType;

function dashboardAnalytics(totalReports: number): AnalyticsDashboard {
  return {
    summary: {
      total_reports: totalReports,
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
}

async function renderDashboard(
  analytics: AnalyticsDashboard | 'pending' | 'failed' | 'retrying',
  reviewQueue: 'empty' | 'pending' = 'empty',
) {
  const client = new QueryClient({
    defaultOptions: {
      queries: { staleTime: Infinity, retry: false, retryOnMount: false, refetchOnMount: false },
    },
  });
  if (reviewQueue === 'empty') {
    client.setQueryData(['reports', 'recent', 'analyst-1'], {
      reports: [],
      pagination: { page: 1, limit: 5, total: 0, pages: 0 },
    });
  }
  if (analytics === 'failed' || analytics === 'retrying') {
    await client
      .fetchQuery({
        queryKey: [...DASHBOARD_ANALYTICS_QUERY_KEY],
        queryFn: () => Promise.reject(new Error('unavailable')),
      })
      .catch(() => undefined);
    if (analytics === 'retrying') {
      void client
        .fetchQuery({
          queryKey: [...DASHBOARD_ANALYTICS_QUERY_KEY],
          queryFn: () => new Promise<never>(() => undefined),
        })
        .catch(() => undefined);
      assert.equal(client.getQueryState([...DASHBOARD_ANALYTICS_QUERY_KEY])?.status, 'pending');
    }
  } else if (analytics !== 'pending') {
    client.setQueryData([...DASHBOARD_ANALYTICS_QUERY_KEY], analytics);
  }
  try {
    const html = renderWithAppShell(
      '/dashboard',
      new URLSearchParams(),
      client,
      <AuthContext.Provider value={analyst}><Dashboard /></AuthContext.Provider>,
    );
    const start = html.indexOf('>Review queue<');
    const end = html.indexOf('>Coverage map<');
    assert.ok(start > 0 && end > start);
    return { html, queue: html.slice(start, end) };
  } finally {
    client.clear();
  }
}

const claimsEmptyLibrary =
  /No reports yet|Generate your first report|>0<|No evaluated reports yet|Coverage appears once|Activity appears after/;

test('an empty review queue waits for the saved report total before offering a first report', async () => {
  const { html, queue } = await renderDashboard('pending');
  assert.match(queue, /role="status"/);
  assert.doesNotMatch(queue, /No reports need action/);
  assert.doesNotMatch(html, claimsEmptyLibrary);
});

test('the dashboard never presents an unavailable total as an empty library', async () => {
  const { html, queue } = await renderDashboard('failed');
  assert.match(queue, /No reports need action/);
  assert.match(queue, /href="\/reports\?review_state=all"[^>]*>Open all reports/);
  assert.doesNotMatch(queue, /role="status"|href="\/generate"|Your saved archive remains available/);
  assert.doesNotMatch(html, claimsEmptyLibrary);
  assert.match(html, /The briefing could not refresh/);
});

test('a retry after a failed read leaves the settled dashboard as it is', async () => {
  const failed = await renderDashboard('failed');
  const retrying = await renderDashboard('retrying');
  assert.match(retrying.queue, /Open all reports/);
  assert.match(retrying.html, /The briefing could not refresh/);
  assert.match(retrying.html, /Activity trail is unavailable right now/);
  assert.doesNotMatch(retrying.html, /Loading (?:workspace briefing|recent reports|coverage map|activity trail)/);
  assert.equal(retrying.html, failed.html);
});

test('a known total decides between a first report and a clear review queue', async () => {
  const empty = await renderDashboard(dashboardAnalytics(0));
  assert.match(empty.queue, /No reports yet/);
  assert.match(empty.queue, /href="\/generate"/);
  assert.match(empty.html, /Coverage appears once/);

  const saved = await renderDashboard(dashboardAnalytics(4));
  assert.match(saved.queue, /No reports need action/);
  assert.match(saved.queue, /Your saved archive remains available/);
  assert.doesNotMatch(saved.queue, /href="\/generate"/);
});

test('reads paused while offline are not presented as empty results', async (t) => {
  onlineManager.setOnline(false);
  t.after(() => onlineManager.setOnline(true));

  const { html, queue } = await renderDashboard('pending', 'pending');
  assert.match(queue, /role="status"/);
  assert.doesNotMatch(queue, /No reports need action/);
  assert.match(html, /Loading workspace briefing/);
  assert.match(html, /Loading coverage map/);
  assert.doesNotMatch(html, claimsEmptyLibrary);

  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  try {
    const exportHtml = renderWithAppShell(
      '/export',
      new URLSearchParams(),
      client,
      <AuthContext.Provider value={analyst}><ExportPage /></AuthContext.Provider>,
    );
    assert.match(exportHtml, /Checking scope/);
    assert.doesNotMatch(exportHtml, /No accepted reports match|No report records match|>0 records</);
  } finally {
    client.clear();
  }
});
