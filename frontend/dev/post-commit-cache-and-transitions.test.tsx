import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { keepPreviousData, QueryObserver } from '@tanstack/react-query';

import { createAppQueryClient, Providers, shouldRetryAppQuery } from '../src/lib/providers';
import {
  applyEvaluationRetryPending,
  buildQueuedReportDetailSeed,
  invalidateReportSummaryQueries,
  pruneDeletedReportFromCache,
  reconcileReportDetailMetadata,
  seedCreatedReportCache,
} from '../src/lib/report-cache';
import { resolveReportDetailViewState } from '../src/lib/report-detail-machine';
import { getExportScopeState } from '../src/lib/export-readiness';
import { splitReportContent } from '../src/lib/report-content';
import { SAMPLE_REPORT } from '../src/lib/sample-report';
import type {
  PaginatedResponse,
  Report,
  ReportDetail,
} from '../src/lib/api-contracts';

// ---------------------------------------------------------------------------
// 1. Non-idempotent mutation retry safety & status-aware query retries
// ---------------------------------------------------------------------------

test('createAppQueryClient disables mutation retries and preserves status-aware query retries', () => {
  const client = createAppQueryClient();
  try {
    const defaults = client.getDefaultOptions();
    assert.equal(defaults.mutations?.retry, 0);
    assert.equal(defaults.queries?.staleTime, 5 * 60 * 1000);
    assert.equal(defaults.queries?.gcTime, 10 * 60 * 1000);
    assert.equal(defaults.queries?.refetchOnWindowFocus, false);
    assert.equal(typeof defaults.queries?.retry, 'function');

    // Non-retryable auth/not-found statuses never retry (Axios response.status or plain status)
    for (const status of [401, 403, 404]) {
      assert.equal(shouldRetryAppQuery(0, { response: { status } }), false);
      assert.equal(shouldRetryAppQuery(0, { status }), false);
    }

    // Transient server/network failures retry up to 2 times (failureCount 0 and 1, stop at 2)
    assert.equal(shouldRetryAppQuery(0, { response: { status: 503 } }), true);
    assert.equal(shouldRetryAppQuery(1, { response: { status: 500 } }), true);
    assert.equal(shouldRetryAppQuery(2, { response: { status: 503 } }), false);
    assert.equal(shouldRetryAppQuery(0, new Error('Network error')), true);
    assert.equal(shouldRetryAppQuery(1, null), true);
    assert.equal(shouldRetryAppQuery(2, new Error('Network error')), false);
  } finally {
    client.clear();
  }
});

test('Providers mounts children inside the application query client', () => {
  const html = renderToStaticMarkup(
    <Providers>
      <span>workspace-ready</span>
    </Providers>,
  );
  assert.match(html, /workspace-ready/);
});

// ---------------------------------------------------------------------------
// 2. Post-commit cache seeding on /generate -> /reports/[id]
// ---------------------------------------------------------------------------

test('seedCreatedReportCache seeds queued generating detail and invalidates summary caches', () => {
  const client = createAppQueryClient();
  const invalidatedKeys: unknown[][] = [];
  const originalInvalidate = client.invalidateQueries.bind(client);
  client.invalidateQueries = ((filters?: { queryKey?: unknown[] }) => {
    if (filters?.queryKey) {
      invalidatedKeys.push(filters.queryKey);
    }
    return originalInvalidate(filters);
  }) as typeof client.invalidateQueries;

  try {
    const seeded = seedCreatedReportCache(client, {
      reportId: 'rep-created-1',
      toolName: '  ShadowPad  ',
      createdAt: '2026-12-16T10:00:00.000Z',
    });

    assert.equal(seeded.id, 'rep-created-1');
    assert.equal(seeded.tool_name, 'ShadowPad');
    assert.equal(seeded.status, 'generating');
    assert.equal(seeded.generation_stage, 'queued');
    assert.equal(seeded.review_status, 'generating');
    assert.equal(seeded.evaluation_status, 'unrecorded');
    assert.equal(seeded.evaluation_verdict, 'unrecorded');
    assert.equal(seeded.analyst_disposition, 'unreviewed');
    assert.equal(seeded.eligible_for_judgment, false);
    assert.equal(seeded.eligible_for_acceptance, false);
    assert.equal(seeded.eligible_for_handoff, false);
    assert.deepEqual(seeded.web_sources, []);
    assert.deepEqual(seeded.search_tags, []);
    assert.deepEqual(seeded.claim_attributions, []);
    assert.deepEqual(seeded.disposition_history, []);

    const cached = client.getQueryData<ReportDetail>(['report', 'rep-created-1']);
    assert.deepEqual(cached, seeded);

    // Report detail view state resolves directly to generating/queued without a loading skeleton flash
    const viewState = resolveReportDetailViewState({
      isLoading: false,
      error: null,
      report: cached,
    });
    assert.equal(viewState.kind, 'generating');
    if (viewState.kind === 'generating') {
      assert.equal(viewState.stage, 'queued');
      assert.equal(viewState.report.tool_name, 'ShadowPad');
    }

    assert.deepEqual(invalidatedKeys, [['reports'], ['analytics']]);
  } finally {
    client.clear();
  }
});

test('buildQueuedReportDetailSeed populates an ISO timestamp when createdAt is omitted', () => {
  const seed = buildQueuedReportDetailSeed({
    reportId: 'rep-now',
    toolName: 'BumbleBee',
  });
  assert.equal(Number.isNaN(Date.parse(seed.created_at)), false);
});

// ---------------------------------------------------------------------------
// 3. Post-delete cache pruning
// ---------------------------------------------------------------------------

test('pruneDeletedReportFromCache removes detail, prunes paginated lists, leaves unrelated entries untouched, and invalidates summaries', () => {
  const client = createAppQueryClient();
  const invalidatedKeys: unknown[][] = [];
  const originalInvalidate = client.invalidateQueries.bind(client);
  client.invalidateQueries = ((filters?: { queryKey?: unknown[] }) => {
    if (filters?.queryKey) {
      invalidatedKeys.push(filters.queryKey);
    }
    return originalInvalidate(filters);
  }) as typeof client.invalidateQueries;

  const targetReport: Report = { ...SAMPLE_REPORT, id: 'rep-delete-me', tool_name: 'DeleteMe' };
  const keptReport: Report = { ...SAMPLE_REPORT, id: 'rep-keep-me', tool_name: 'KeepMe' };

  const listPage: PaginatedResponse<Report> = {
    reports: [targetReport, keptReport],
    pagination: { page: 1, limit: 20, total: 2, pages: 1 },
  };
  const singleItemPage: PaginatedResponse<Report> = {
    reports: [targetReport],
    pagination: { page: 1, limit: 20, total: 1, pages: 1 },
  };
  const untouchedPage: PaginatedResponse<Report> = {
    reports: [keptReport],
    pagination: { page: 1, limit: 20, total: 1, pages: 1 },
  };
  const nonPaginatedShape = { count: 42 };

  try {
    client.setQueryData(['report', 'rep-delete-me'], { ...SAMPLE_REPORT, id: 'rep-delete-me' });
    client.setQueryData(['reports', 'list', 1, { reviewState: 'all' }], listPage);
    client.setQueryData(['reports', 'export-preview', ['reviewable']], singleItemPage);
    client.setQueryData(['reports', 'list', 2, { reviewState: 'all' }], untouchedPage);
    client.setQueryData(['reports', 'custom-non-paginated'], nonPaginatedShape);
    client.setQueryData(['reports', 'null-entry'], null);
    client.setQueryData(['reports', 'zero-limit'], {
      reports: [targetReport],
      pagination: { page: 1, limit: 0, total: 1, pages: 1 },
    });

    pruneDeletedReportFromCache(client, 'rep-delete-me');

    assert.equal(client.getQueryData(['report', 'rep-delete-me']), undefined);
    assert.equal(client.getQueryCache().find({ queryKey: ['report', 'rep-delete-me'], exact: true }), undefined);

    const updatedList = client.getQueryData<PaginatedResponse<Report>>([
      'reports',
      'list',
      1,
      { reviewState: 'all' },
    ]);
    assert.deepEqual(updatedList?.reports.map((r) => r.id), ['rep-keep-me']);
    assert.equal(updatedList?.pagination.total, 1);
    assert.equal(updatedList?.pagination.pages, 1);

    const updatedSingle = client.getQueryData<PaginatedResponse<Report>>([
      'reports',
      'export-preview',
      ['reviewable'],
    ]);
    assert.deepEqual(updatedSingle?.reports, []);
    assert.equal(updatedSingle?.pagination.total, 0);
    assert.equal(updatedSingle?.pagination.pages, 0);

    // Pages not containing the deleted ID keep referential identity
    assert.strictEqual(
      client.getQueryData(['reports', 'list', 2, { reviewState: 'all' }]),
      untouchedPage,
    );
    assert.strictEqual(
      client.getQueryData(['reports', 'custom-non-paginated']),
      nonPaginatedShape,
    );
    assert.equal(client.getQueryData(['reports', 'null-entry']), null);
    assert.deepEqual(
      client.getQueryData<PaginatedResponse<Report>>(['reports', 'zero-limit'])?.pagination,
      { page: 1, limit: 0, total: 0, pages: 0 },
    );

    assert.deepEqual(invalidatedKeys, [['reports'], ['analytics']]);
  } finally {
    client.clear();
  }
});

// ---------------------------------------------------------------------------
// 4. Metadata-only post-commit reconciliation & evaluation retry pending patch
// ---------------------------------------------------------------------------

test('reconcileReportDetailMetadata updates backend-owned fields while preserving cached markdown without re-fetching content', async () => {
  const client = createAppQueryClient();
  const cachedMarkdown = '# Cached Narrative\n\nFull report body already loaded.';
  const initialDetail: ReportDetail = {
    ...SAMPLE_REPORT,
    id: 'rep-meta-1',
    markdown_content: cachedMarkdown,
    review_status: 'reviewable',
    analyst_disposition: 'unreviewed',
    eligible_for_judgment: true,
    eligible_for_acceptance: true,
    eligible_for_handoff: false,
    current_disposition: null,
    disposition_history: [],
  };

  const backendDispositionEvent = {
    id: 'disp-1',
    disposition: 'accepted' as const,
    note: 'Verified all operational indicators.',
    evaluation_attempt: 1,
    created_at: '2026-12-16T10:30:00.000Z',
    is_current: true,
  };

  // FastAPI returns markdown_content: null when include_content=false
  const backendMetadata = {
    ...initialDetail,
    markdown_content: null as unknown as string | undefined,
    analyst_disposition: 'accepted' as const,
    eligible_for_handoff: true,
    current_disposition: backendDispositionEvent,
    disposition_history: [backendDispositionEvent],
  };

  let fetchCalls = 0;
  try {
    client.setQueryData(['report', 'rep-meta-1'], initialDetail);

    const result = await reconcileReportDetailMetadata(client, 'rep-meta-1', async () => {
      fetchCalls += 1;
      return backendMetadata;
    });

    assert.equal(fetchCalls, 1);
    assert.ok(result);

    const updated = client.getQueryData<ReportDetail>(['report', 'rep-meta-1']);
    assert.ok(updated);
    assert.equal(updated.markdown_content, cachedMarkdown);
    assert.equal(updated.analyst_disposition, 'accepted');
    assert.equal(updated.eligible_for_handoff, true);
    assert.equal(updated.current_disposition?.id, 'disp-1');
    assert.equal(updated.disposition_history.length, 1);

    // When cache was empty and backend returns markdown_content, it is stored directly
    const freshMarkdown = '# Fresh Markdown';
    await reconcileReportDetailMetadata(client, 'rep-meta-fresh', async () => ({
      ...initialDetail,
      id: 'rep-meta-fresh',
      markdown_content: freshMarkdown,
    }));
    assert.equal(
      client.getQueryData<ReportDetail>(['report', 'rep-meta-fresh'])?.markdown_content,
      freshMarkdown,
    );
  } finally {
    client.clear();
  }
});

test('reconcileReportDetailMetadata falls back to invalidation when metadata refetch rejects', async () => {
  const client = createAppQueryClient();
  const invalidatedKeys: unknown[][] = [];
  const originalInvalidate = client.invalidateQueries.bind(client);
  client.invalidateQueries = ((filters?: { queryKey?: unknown[] }) => {
    if (filters?.queryKey) {
      invalidatedKeys.push(filters.queryKey);
    }
    return originalInvalidate(filters);
  }) as typeof client.invalidateQueries;

  try {
    client.setQueryData(['report', 'rep-err-1'], { ...SAMPLE_REPORT, id: 'rep-err-1' });
    const result = await reconcileReportDetailMetadata(client, 'rep-err-1', async () => {
      throw new Error('Transient read error');
    });

    assert.equal(result, null);
    assert.deepEqual(invalidatedKeys, [['report', 'rep-err-1']]);
  } finally {
    client.clear();
  }
});

test('applyEvaluationRetryPending immediately marks cached report evaluation pending while preserving markdown', () => {
  const client = createAppQueryClient();
  const cachedMarkdown = '# Preserved Narrative\n\nMust stay intact during re-evaluation.';
  const completedDetail: ReportDetail = {
    ...SAMPLE_REPORT,
    id: 'rep-eval-1',
    markdown_content: cachedMarkdown,
    evaluation_status: 'failed',
    evaluation_error_code: 'evaluator_unavailable',
    review_status: 'needs_evaluation',
    eligible_for_judgment: true,
    eligible_for_acceptance: true,
    eligible_for_handoff: true,
  };

  try {
    assert.equal(applyEvaluationRetryPending(client, 'missing-id'), undefined);

    client.setQueryData(['report', 'rep-eval-1'], completedDetail);
    const patched = applyEvaluationRetryPending(client, 'rep-eval-1');

    assert.ok(patched);
    assert.equal(patched.evaluation_status, 'pending');
    assert.equal(patched.evaluation_error_code, null);
    assert.equal(patched.review_status, 'evaluation_pending');
    assert.equal(patched.eligible_for_judgment, false);
    assert.equal(patched.eligible_for_acceptance, false);
    assert.equal(patched.eligible_for_handoff, false);
    assert.equal(patched.markdown_content, cachedMarkdown);
    assert.deepEqual(patched.web_sources, completedDetail.web_sources);
  } finally {
    client.clear();
  }
});

for (const legacy of [true, false]) {
  test(`accepted retry clears cached ${legacy ? 'legacy' : 'binary'} results before a fast budget stop`, async () => {
    const client = createAppQueryClient();
    const previous: ReportDetail = {
      ...SAMPLE_REPORT,
      evaluation_verdict: legacy ? 'legacy_likert' : 'pass',
      quality_score: legacy ? 4.5 : null,
      quality_assessment: legacy ? { overall_score: 4.5 } : SAMPLE_REPORT.quality_assessment,
      markdown_content: [
        '# Report',
        legacy ? '**Quality Score**: 4.5/5.0' : '**Quality Gate**: PASS (28/28 checks passed)',
        '---',
        '## Saved narrative',
        'Retained evidence.',
        '## Quality Assessment Report',
        '### Summary',
        legacy ? '- **Overall Quality Score**: 4.5/5.0' : '- **Quality Gate Verdict**: PASS',
      ].join('\n\n'),
    };
    const key = ['report', previous.id];
    client.setQueryData(key, previous);
    const narrative = '# Report\n\n## Saved narrative\n\nRetained evidence.';
    let reads = 0;
    const observer = new QueryObserver<ReportDetail>(client, {
      queryKey: key,
      queryFn: async () => {
        reads += 1;
        return {
          ...previous,
          evaluation_status: 'failed',
          evaluation_error_code: 'evaluator_budget_exhausted',
          evaluation_verdict: 'unrecorded',
          review_status: 'needs_evaluation',
          quality_score: null,
          quality_assessment: null,
          checks_passed: null,
          checks_total: null,
          markdown_content: narrative,
        };
      },
    });
    const unsubscribe = observer.subscribe(() => {});
    try {
      assert.equal(reads, 0);
      const pending = applyEvaluationRetryPending(client, previous.id);
      assert.ok(pending);
      assert.equal(pending.evaluation_verdict, 'unrecorded');
      assert.equal(pending.quality_score, null);
      assert.equal(pending.quality_assessment, null);
      assert.equal(pending.evaluation_schema_version, null);
      assert.equal(pending.checks_passed, null);
      assert.equal(pending.checks_total, null);
      assert.equal(pending.evaluation_route, null);
      assert.equal(pending.evaluated_at, null);
      assert.doesNotMatch(pending.markdown_content ?? '', /Quality (Score|Gate|Assessment)/);
      assert.deepEqual(pending.web_sources, previous.web_sources);
      assert.equal(reads, 1);
      await client.getQueryCache().find({ queryKey: key })?.promise;
      const latest = client.getQueryData<ReportDetail>(key);
      assert.ok(latest);
      assert.equal(latest.evaluation_error_code, 'evaluator_budget_exhausted');
      assert.equal(latest.evaluation_status, 'failed');
      assert.deepEqual(splitReportContent(latest.markdown_content ?? ''), {
        narrative,
        appendices: '',
      });
    } finally {
      unsubscribe();
      client.clear();
    }
  });
}

test('invalidateReportSummaryQueries invalidates reports and analytics namespaces non-blockingly', () => {
  const client = createAppQueryClient();
  const invalidatedKeys: unknown[][] = [];
  const originalInvalidate = client.invalidateQueries.bind(client);
  client.invalidateQueries = ((filters?: { queryKey?: unknown[] }) => {
    if (filters?.queryKey) {
      invalidatedKeys.push(filters.queryKey);
    }
    return originalInvalidate(filters);
  }) as typeof client.invalidateQueries;

  try {
    invalidateReportSummaryQueries(client);
    assert.deepEqual(invalidatedKeys, [['reports'], ['analytics']]);
  } finally {
    client.clear();
  }
});

// ---------------------------------------------------------------------------
// 5. Export readiness safety during placeholder transitions
// ---------------------------------------------------------------------------

test('getExportScopeState blocks package preparation when placeholder data is active for a new filter', () => {
  const transitioning = getExportScopeState({
    loading: false || true, // isLoading || isPlaceholderData
    failed: false,
    matchingCount: 4,
    selectedCount: 2,
    maxReports: 1000,
  });
  assert.equal(transitioning.phase, 'checking_scope');
  assert.equal(transitioning.canPrepare, false);
  assert.equal(transitioning.isBusy, true);

  const settled = getExportScopeState({
    loading: false,
    failed: false,
    matchingCount: 4,
    selectedCount: 2,
    maxReports: 1000,
  });
  assert.equal(settled.phase, 'ready');
  assert.equal(settled.canPrepare, true);
});

// ---------------------------------------------------------------------------
// 6. Focus-preserving transitions & post-commit wiring contracts across routes
// ---------------------------------------------------------------------------

test('analytics route keeps previous window mounted with focus-safe select id and polite updating status', () => {
  const analyticsSource = readFileSync(
    new URL('../src/app/analytics/page.tsx', import.meta.url),
    'utf8',
  );
  assert.match(analyticsSource, /placeholderData:\s*keepPreviousData/);
  assert.match(analyticsSource, /id="analytics-time-range"/);
  assert.match(analyticsSource, /role="status"[^>]*aria-live="polite"[^>]*>[\s\S]*Updating…/);
  assert.match(analyticsSource, /aria-busy=\{isPlaceholderData\}/);
  assert.match(analyticsSource, /opacity-65/);
  assert.match(analyticsSource, /if\s*\(\s*error\s*\|\|\s*!analytics\s*\)/);

  const previousWindow = { overview: { reports_in_period: 8 } };
  assert.strictEqual(keepPreviousData(previousWindow), previousWindow);
});

test('export route preserves queue during scope transitions while blocking handoff until verified data settles', () => {
  const exportSource = readFileSync(
    new URL('../src/app/export/page.tsx', import.meta.url),
    'utf8',
  );
  assert.match(exportSource, /placeholderData:\s*keepPreviousData/);
  assert.match(exportSource, /loading:\s*isLoading \|\| isPlaceholderData/);
  assert.match(exportSource, /role="status"[^>]*aria-live="polite"[^>]*>[\s\S]*Updating…/);
  assert.match(exportSource, /aria-busy=\{isFetching\}/);
  assert.match(exportSource, /opacity-65/);
  assert.match(exportSource, /if\s*\(\s*isPlaceholderData\s*\)\s*return;/);
});

test('generate and report detail routes wire post-commit cache helpers without pre-commit optimistic mutations', () => {
  const generateSource = readFileSync(
    new URL('../src/app/generate/page.tsx', import.meta.url),
    'utf8',
  );
  assert.match(generateSource, /seedCreatedReportCache\(/);
  assert.doesNotMatch(generateSource, /Keep this page[\s\S]*open — you&apos;ll be taken to the report when it&apos;s ready/);
  assert.doesNotMatch(generateSource, /onMutate|useOptimistic/);

  const detailSource = readFileSync(
    new URL('../src/app/reports/[id]/page.tsx', import.meta.url),
    'utf8',
  );
  assert.match(detailSource, /pruneDeletedReportFromCache\(/);
  assert.match(detailSource, /reconcileReportDetailMetadata\(/);
  assert.match(detailSource, /applyEvaluationRetryPending\(/);
  const retry = detailSource.slice(detailSource.indexOf('const evaluationMutation'), detailSource.indexOf('const dispositionMutation'));
  assert.match(detailSource, /queryFn: \(\{ signal \}\) => api\.getReport\(reportId, true, \{ signal \}\)/);
  assert.doesNotMatch(retry, /reconcileReportDetailMetadata|getReport\(reportId, false\)/);
  assert.match(detailSource, /api\.getReport\(reportId, false\)/);
  assert.doesNotMatch(detailSource, /useOptimistic/);
});
