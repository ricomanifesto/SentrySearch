import assert from 'node:assert/strict';
import test from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { AxiosError, type AxiosAdapter, type InternalAxiosRequestConfig } from 'axios';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AppRouterContext } from 'next/dist/shared/lib/app-router-context.shared-runtime';
import { PathnameContext, SearchParamsContext } from 'next/dist/shared/lib/hooks-client-context.shared-runtime';

import {
  DASHBOARD_ANALYTICS_QUERY_KEY,
  SentrySearchAPI,
} from '../src/lib/api';
import { getGenerationErrorMessage } from '../src/lib/generation-errors';
import { reportQueryFromSearchParams } from '../src/lib/report-query';
import { SAMPLE_REPORT } from '../src/lib/sample-report';
import { ActivityFeed } from '../src/components/activity-feed';
import GeneratePage from '../src/app/generate/page';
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
  headers: Record<string, string> = {},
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
      headers,
      config,
    },
  );
}

function axiosNetworkError(
  config: InternalAxiosRequestConfig,
  code: 'ERR_NETWORK' | 'ECONNABORTED',
  message: string,
): AxiosError {
  return new AxiosError(message, code, config, {});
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

test('503 admission-paused response on report creation preserves read access and generate workspace rendering', async () => {
  const adapter: AxiosAdapter = async (config) => {
    if (config.method?.toLowerCase() === 'post' && config.url === '/api/reports') {
      throw axiosHttpError(
        config,
        503,
        'Service Unavailable',
        { detail: 'Report generation is temporarily paused' },
      );
    }
    if (config.method?.toLowerCase() === 'get' && config.url?.startsWith('/api/reports?')) {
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
    }
    throw new Error(`Unexpected request: ${config.method} ${config.url}`);
  };

  const client = new SentrySearchAPI({ adapter });

  let caughtError: unknown;
  try {
    await client.createReport({ tool_name: 'ShadowPad', analysis_type: 'comprehensive' });
    assert.fail('expected 503 admission-paused rejection');
  } catch (error) {
    caughtError = error;
  }

  assert.ok(caughtError instanceof AxiosError);
  assert.equal(caughtError.response?.status, 503);

  const message = getGenerationErrorMessage(caughtError);
  assert.ok(message.length > 0);
  assert.doesNotMatch(message, /Check the target name/i);

  const listed = await client.listReports(1, 20);
  assert.equal(listed.reports.length, 1);
  assert.equal(listed.reports[0].id, SAMPLE_REPORT.id);

  const queryClient = new QueryClient({ defaultOptions: { queries: { staleTime: Infinity, retry: false } } });
  try {
    const generateHtml = renderWithAppShell(
      '/generate',
      new URLSearchParams('target=ShadowPad'),
      queryClient,
      GeneratePage().props.children,
    );
    assert.match(generateHtml, /data-surface="generate-console"/);
    assert.match(generateHtml, /value="ShadowPad"/);
    assert.match(generateHtml, /type="submit"/);
  } finally {
    queryClient.clear();
  }
});

test('429 creation rate-limit with Retry-After keeps saved reports and navigation accessible', async () => {
  const adapter: AxiosAdapter = async (config) => {
    if (config.method?.toLowerCase() === 'post' && config.url === '/api/reports') {
      throw axiosHttpError(
        config,
        429,
        'Too Many Requests',
        { detail: 'Report creation limit reached' },
        { 'retry-after': '60' },
      );
    }
    if (config.method?.toLowerCase() === 'get' && config.url?.startsWith('/api/reports?')) {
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
    }
    if (config.method?.toLowerCase() === 'get' && config.url?.startsWith(`/api/reports/${SAMPLE_REPORT.id}`)) {
      return {
        status: 200,
        statusText: 'OK',
        headers: {},
        config,
        data: SAMPLE_REPORT,
      };
    }
    throw new Error(`Unexpected request: ${config.method} ${config.url}`);
  };

  const apiClient = new SentrySearchAPI({ adapter });

  let caughtError: unknown;
  try {
    await apiClient.createReport({ tool_name: 'Cobalt Strike', analysis_type: 'comprehensive' });
    assert.fail('expected 429 rate-limit rejection');
  } catch (error) {
    caughtError = error;
  }

  assert.ok(caughtError instanceof AxiosError);
  assert.equal(caughtError.response?.status, 429);
  assert.equal(caughtError.response?.headers['retry-after'], '60');

  const message = getGenerationErrorMessage(caughtError);
  assert.match(message, /saved reports/i);
  assert.doesNotMatch(message, /Check the target name/i);

  const listed = await apiClient.listReports(1, 20);
  assert.equal(listed.reports.length, 1);
  const detail = await apiClient.getReport(SAMPLE_REPORT.id, true);
  assert.equal(detail.id, SAMPLE_REPORT.id);
  assert.equal(detail.tool_name, SAMPLE_REPORT.tool_name);

  const queryClient = new QueryClient({ defaultOptions: { queries: { staleTime: Infinity, retry: false } } });
  const params = new URLSearchParams('review_state=all&page=1');
  const filters = reportQueryFromSearchParams(params);
  queryClient.setQueryData(['reports', 'list', 1, filters], listed);
  queryClient.setQueryData(['search', 'filters'], { threat_types: [], categories: [], tags: [] });
  try {
    const html = renderWithAppShell('/reports', params, queryClient, ReportsPage().props.children);
    assert.match(html, new RegExp(`href="/reports/${SAMPLE_REPORT.id}"`));
    assert.match(html, /href="\/generate"/);
    assert.doesNotMatch(html, /role="alert"/);
  } finally {
    queryClient.clear();
  }
});

for (const faultKind of ['http_500', 'network_error'] as const) {
  test(`transient ${faultKind} degrades workspace views cleanly and preserves navigation until recovery`, async () => {
    let attempts = 0;
    const adapter: AxiosAdapter = async (config) => {
      attempts += 1;
      if (attempts <= 2) {
        if (faultKind === 'http_500') {
          throw axiosHttpError(
            config,
            500,
            'Internal Server Error',
            { detail: 'Temporary upstream failure' },
          );
        }
        throw axiosNetworkError(config, 'ERR_NETWORK', 'Network Error');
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
}
