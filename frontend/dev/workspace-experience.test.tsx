import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { AxiosError, AxiosHeaders } from 'axios';

import { DashboardBriefingSignals } from '../src/components/dashboard-briefing-signals';
import { ReviewStatusBanner } from '../src/components/report/review-status-banner';
import {
  AnalystDispositionPanel,
  HITSTOP_FREEZE_MS,
  HITSTOP_RELEASE_MS,
} from '../src/components/report/analyst-disposition-panel';
import { GenerationProgress } from '../src/components/report/generation-progress';
import type {
  AnalyticsDashboard,
  AnalyticsData,
  ExportConfig,
  ReviewStatus,
  RoutePerformance,
  SearchFilters,
} from '../src/lib/api-contracts';
import { getRouteQualityPresentation } from '../src/lib/route-quality';
import { getReportSectionLinks, splitReportContent } from '../src/lib/report-content';
import { getReviewAttentionSummary } from '../src/lib/review-attention';
import { getGenerationFailurePresentation } from '../src/lib/generation-failure';
import { buildReportExport } from '../src/lib/report-export';
import { getExportScopeState } from '../src/lib/export-readiness';
import {
  getEvaluationGatePresentation,
  getEvaluationVerdictLabel,
  reportQueryFromSearchParams,
  reportQuerySearchParams,
  reviewStatusesForState,
  toListReportFilters,
  toSearchFilters,
  defaultReportQuery,
} from '../src/lib/report-query';
import { SAMPLE_REPORT } from '../src/lib/sample-report';
import { api, mapDashboardAnalyticsToActivities, SentrySearchAPI } from '../src/lib/api';
import ReportsPage from '../src/app/reports/page';
import AnalyticsPage from '../src/app/analytics/page';
import GeneratePage from '../src/app/generate/page';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AppRouterContext } from 'next/dist/shared/lib/app-router-context.shared-runtime';
import { PathnameContext, SearchParamsContext } from 'next/dist/shared/lib/hooks-client-context.shared-runtime';

function renderReportsPage({ page = 1, total = 21, excluded = 20, clean = false, reviewState = 'all' } = {}) {
  const client = new QueryClient({ defaultOptions: { queries: { staleTime: Infinity, retry: false } } });
  const params = new URLSearchParams(`review_state=${reviewState}&page=${page}`);
  const filters = reportQueryFromSearchParams(params);
  client.setQueryData(['reports', 'list', page, filters], {
    reports: clean ? [SAMPLE_REPORT] : [],
    pagination: { page, limit: 20, total, pages: Math.ceil(total / 20), excluded_on_page: excluded, total_includes_excluded: true },
  });
  client.setQueryData(['reports', 'library-count'], { reports: [], pagination: { total } });
  client.setQueryData(['search', 'filters'], { threat_types: [], categories: [], tags: [] });
  // Render the route's real workspace inside its Suspense boundary. Auth is
  // covered separately; this fixture supplies only navigation and API state.
  const workspace = ReportsPage().props.children;
  try {
    return renderToStaticMarkup(
      <AppRouterContext.Provider value={{ back() {}, forward() {}, refresh() {}, push() {}, replace() {}, prefetch() {}, bfcacheId: 'test' }}>
        <PathnameContext.Provider value="/reports">
          <SearchParamsContext.Provider value={params}>
            <QueryClientProvider client={client}>{workspace}</QueryClientProvider>
          </SearchParamsContext.Provider>
        </PathnameContext.Provider>
      </AppRouterContext.Provider>,
    );
  } finally {
    client.clear();
  }
}

test('an excluded first page keeps navigation to later saved reports', () => {
  const html = renderReportsPage();
  assert.match(html, /No reports available on this page/);
  assert.match(html, /20 reports excluded on this page/);
  assert.match(html, /Page 1 of 2/);
  assert.match(html, /<button(?![^>]*\sdisabled=)[^>]*>Next<\/button>/);
  assert.doesNotMatch(html, /No saved reports yet|review queue is clear|Showing 1–20/);
});

test('an excluded last page keeps navigation back to earlier reports', () => {
  const html = renderReportsPage({ page: 2, total: 40 });
  assert.match(html, /Page 2 of 2/);
  assert.match(html, /<button(?![^>]*\sdisabled=)[^>]*>Previous<\/button>/);
  assert.match(html, /<button[^>]*\sdisabled=[^>]*>Next<\/button>/);
});

test('a partial page discloses exclusions without presenting stored totals as visible counts', () => {
  const html = renderReportsPage({ excluded: 19, clean: true });
  assert.match(html, /19 reports excluded on this page/);
  assert.match(html, /Totals include reports excluded by content policy/);
  assert.match(html, /Showing 1 report from stored matches/);
  assert.doesNotMatch(html, /No reports available on this page/);
});

test('a later clean page still renders the saved report and previous navigation', () => {
  const html = renderReportsPage({ page: 2, excluded: 0, clean: true });
  assert.match(html, /Open record/);
  assert.match(html, /Page 2 of 2/);
  assert.match(html, /<button(?![^>]*\sdisabled=)[^>]*>Previous<\/button>/);
});

test('an empty library retains its first-report guidance without pagination', () => {
  const html = renderReportsPage({ total: 0, excluded: 0, reviewState: 'actionable' });
  assert.match(html, /No saved reports yet/);
  assert.doesNotMatch(html, />Next<|>Previous<|reports excluded on this page/);
});

const contentExportConfig: ExportConfig = {
  format: 'json', include_content: true, include_metadata: false,
  include_sources: false, include_tags: false,
};

function exportReadError(status: number, detail: string) {
  const error = new AxiosError('Report unavailable');
  error.response = {
    status, statusText: 'Unavailable', data: { detail }, headers: {},
    config: { headers: new AxiosHeaders() },
  };
  return error;
}

for (const selected of [true, false]) {
  test(`policy-excluded detail does not disable a ${selected ? 'selected' : 'matching'} export`, async (t) => {
    t.mock.method(api, 'getReportsBatch', async (ids: string[]) =>
      ids
        .filter((id) => id !== 'blocked')
        .map((id) => ({ ...SAMPLE_REPORT, id, eligible_for_handoff: true })),
    );
    t.mock.method(api, 'searchReports', async () => ({
      reports: ['blocked', 'clean'].map((id) => ({ ...SAMPLE_REPORT, id, eligible_for_handoff: true })),
      pagination: { page: 1, limit: 100, total: 2, pages: 1 },
    }));
    const exported = JSON.parse(await api.exportReports({
      ...contentExportConfig, selected_reports: selected ? ['blocked', 'clean'] : [],
    }));
    assert.deepEqual(exported.reports.map((report: { id: string }) => report.id), ['clean']);
    assert.equal(exported.export_metadata.total_reports, 1);
  });
}

test('matching export continues after a completely excluded page', async (t) => {
  const pages: number[] = [];
  t.mock.method(api, 'searchReports', async (_filters: SearchFilters, page = 1) => {
    pages.push(page);
    return {
      reports: page === 1 ? [] : [{ ...SAMPLE_REPORT, id: 'clean', eligible_for_handoff: true }],
      pagination: { page, limit: 100, total: 101, pages: 2, excluded_on_page: page === 1 ? 100 : 0, total_includes_excluded: true },
    };
  });
  const exported = JSON.parse(await api.exportReports({ ...contentExportConfig, include_content: false }));
  assert.deepEqual(pages, [1, 2]);
  assert.deepEqual(exported.reports.map((report: { id: string }) => report.id), ['clean']);
});

for (const [status, detail] of [[404, 'Report not found']] as const) {
  test(`export preserves unrelated ${status} errors`, async (t) => {
    const error = exportReadError(status, detail);
    t.mock.method(api, 'getReportsBatch', async () => { throw error; });
    await assert.rejects(api.exportReports({ ...contentExportConfig, selected_reports: ['clean'] }), (actual) => actual === error);
  });
}

const emptyDashboard: AnalyticsDashboard = {
  summary: {
    total_reports: 0,
    runs_this_week: 0,
    completed_reports_this_week: 0,
    failed_reports_this_week: 0,
    avg_quality_score: null,
    scored_reports: 0,
    evaluated_v2_reports: 0,
    gate_passed_reports: 0,
    gate_needs_enhancement_reports: 0,
    gate_failed_reports: 0,
    legacy_likert_reports: 0,
    rubric_pass_rate: null,
    needs_attention_reports: 0,
    unresolved_reports: 0,
  },
  threat_distribution: {},
  quality_distribution: [],
  recent_activity: [],
};

test('slow analytics renders a named loading state without impersonating an empty account', () => {
  const html = renderToStaticMarkup(
    <DashboardBriefingSignals isLoading={true} />,
  );

  assert.match(html, /role="status"/);
  assert.match(html, /aria-label="Loading workspace briefing"/);
  assert.doesNotMatch(html, />0</);
  assert.doesNotMatch(html, /No evaluated reports yet/);
});

test('a genuinely empty workspace states zero reports and no evaluated reports honestly', () => {
  const html = renderToStaticMarkup(
    <DashboardBriefingSignals analytics={emptyDashboard} isLoading={false} />,
  );

  assert.match(html, /Intelligence library/);
  assert.match(html, /Evaluation gate/);
  assert.match(html, /No evaluated reports yet/);
  assert.doesNotMatch(html, /Loading workspace briefing/);
  assert.doesNotMatch(html, /Dashboard\.SignalMicroStrip\.v1/);
});

test('a legacy-only workspace discloses retained 0-5 reports without grading them as 0% or empty', () => {
  const legacyOnlyDashboard: AnalyticsDashboard = {
    ...emptyDashboard,
    summary: {
      ...emptyDashboard.summary,
      total_reports: 3,
      avg_quality_score: 4.1,
      scored_reports: 3,
      evaluated_v2_reports: 0,
      legacy_likert_reports: 3,
      rubric_pass_rate: null,
    },
  };
  const html = renderToStaticMarkup(
    <DashboardBriefingSignals analytics={legacyOnlyDashboard} isLoading={false} />,
  );

  assert.match(html, /0 binary · 3 legacy/);
  assert.match(html, /Retained reports use the retired 0–5 rubric; re-run evaluation for binary checks/);
  assert.doesNotMatch(html, /0% passed|No evaluated reports yet/);
});

test('a binary-evaluated workspace leads with rubric pass rate and pass counts', () => {
  const binaryDashboard: AnalyticsDashboard = {
    ...emptyDashboard,
    summary: {
      ...emptyDashboard.summary,
      total_reports: 5,
      evaluated_v2_reports: 4,
      gate_passed_reports: 3,
      gate_needs_enhancement_reports: 1,
      gate_failed_reports: 0,
      legacy_likert_reports: 1,
      rubric_pass_rate: 0.75,
      unresolved_reports: 2,
    },
  };
  const html = renderToStaticMarkup(
    <DashboardBriefingSignals analytics={binaryDashboard} isLoading={false} />,
  );

  assert.match(html, /75% passed/);
  assert.match(html, /3 of 4 binary-evaluated/);
  assert.match(html, /data-contract="Dashboard\.SignalMicroStrip\.v1"/);
});

test('an unscored saved report offers evaluator-only recovery without hiding its narrative', () => {
  const html = renderToStaticMarkup(
    <ReviewStatusBanner status="needs_evaluation" />,
  );

  assert.match(html, /Needs evaluation/);
  assert.match(html, /narrative is preserved/);
  assert.match(html, />Retry evaluation</);
});

test('evaluation progress is announced politely to assistive technology', () => {
  const html = renderToStaticMarkup(
    <ReviewStatusBanner status="evaluation_pending" />,
  );

  assert.match(html, /role="status"/);
  assert.match(html, /aria-live="polite"/);
  assert.match(html, /Evaluation in progress/);
});

test('report-library filters survive a URL round trip with binary evaluation gates and legacy compatibility', () => {
  const initial = reportQueryFromSearchParams(new URLSearchParams(
    'query=socgholish&threat_type=loader&evaluation_gate=fail&date_range=90&review_state=all&sort_by=evaluation_verdict&sort_order=asc',
  ));
  const restored = reportQueryFromSearchParams(reportQuerySearchParams(initial, 3));

  assert.deepEqual(restored, initial);
  assert.equal(restored.evaluationGate, 'fail');
  assert.equal(restored.sortBy, 'evaluation_verdict');
  assert.deepEqual(toSearchFilters(initial).evaluation_verdicts, ['fail']);
  assert.deepEqual(toListReportFilters(initial).evaluation_verdicts, ['fail']);
  assert.equal(reportQuerySearchParams(initial, 3).get('page'), '3');

  // Old bookmarked URLs using min_quality and sort_by=quality_score still round-trip cleanly.
  const legacyUrl = reportQueryFromSearchParams(new URLSearchParams(
    'min_quality=3.5&sort_by=quality_score&sort_order=desc',
  ));
  assert.equal(legacyUrl.minQuality, '3.5');
  assert.equal(legacyUrl.sortBy, 'quality_score');
  assert.deepEqual(reportQueryFromSearchParams(reportQuerySearchParams(legacyUrl, 1)), legacyUrl);
});

test('evaluation gate presentation formats binary verdicts, check counts, legacy Likert, and unrecorded states', () => {
  assert.equal(getEvaluationVerdictLabel('pass'), 'Passed all checks');
  assert.equal(getEvaluationVerdictLabel('needs_enhancement'), 'Needs enhancement');
  assert.equal(getEvaluationVerdictLabel('fail'), 'Failed gate');
  assert.equal(getEvaluationVerdictLabel('legacy_likert'), 'Legacy 0–5 rubric');
  assert.equal(getEvaluationVerdictLabel('unrecorded'), 'Not evaluated');

  const passed = getEvaluationGatePresentation({
    evaluation_verdict: 'pass',
    checks_passed: 28,
    checks_total: 28,
    blocking_failures: 0,
    quality_score: null,
  });
  assert.equal(passed.value, 'Passed · 28/28');
  assert.equal(passed.badge, 'Passed rubric');
  assert.match(passed.detail, /0 blocking failures/);

  const enhance = getEvaluationGatePresentation({
    evaluation_verdict: 'needs_enhancement',
    checks_passed: 25,
    checks_total: 28,
    blocking_failures: 0,
    advisory_failures: 3,
    quality_score: null,
  });
  assert.equal(enhance.value, 'Enhance · 25/28');
  assert.match(enhance.detail, /3 advisory failures/);

  const failed = getEvaluationGatePresentation({
    evaluation_verdict: 'fail',
    checks_passed: 22,
    checks_total: 28,
    blocking_failures: 2,
    quality_score: null,
  });
  assert.equal(failed.value, 'Failed · 2 blocking');
  assert.match(failed.detail, /22\/28 checks passed/);

  const legacy = getEvaluationGatePresentation({
    evaluation_verdict: 'legacy_likert',
    quality_score: 4.2,
  });
  assert.equal(legacy.value, 'Legacy · 4.20/5');
  assert.match(legacy.detail, /Retired 0–5 rubric/);

  const pending = getEvaluationGatePresentation({
    evaluation_verdict: 'unrecorded',
    evaluation_status: 'pending',
    quality_score: null,
  });
  assert.equal(pending.value, 'Evaluation pending');
});

test('api.getReport preserves completed v2 binary verdicts when quality_score is null and api.listReports serializes evaluation_verdict', async () => {
  const requests: string[] = [];
  const testApi = new SentrySearchAPI({
    adapter: async (config) => {
      requests.push(config.url ?? '');
      if (config.url?.startsWith('/api/reports/v2-report')) {
        return {
          data: {
            ...SAMPLE_REPORT,
            id: 'v2-report',
            quality_score: null,
            evaluation_verdict: 'pass',
            evaluation_schema_version: 2,
            checks_passed: 28,
            checks_total: 28,
            blocking_failures: 0,
            advisory_failures: 0,
            evaluation_status: undefined,
            review_status: undefined,
          },
          status: 200,
          statusText: 'OK',
          headers: {},
          config,
        };
      }
      return {
        data: { reports: [], pagination: { page: 1, limit: 20, total: 0, pages: 0 } },
        status: 200,
        statusText: 'OK',
        headers: {},
        config,
      };
    },
  });

  const detail = await testApi.getReport('v2-report');
  assert.equal(detail.evaluation_verdict, 'pass');
  assert.equal(detail.evaluation_status, 'completed');
  assert.equal(detail.review_status, 'reviewable');

  await testApi.listReports(1, 20, { evaluation_verdicts: ['pass', 'fail'] });
  assert.match(requests[1], /evaluation_verdict=pass&evaluation_verdict=fail/);
});

test('the unresolved queue delegates current-vintage judgment semantics to the API', () => {
  assert.equal(reviewStatusesForState('actionable'), undefined);
  assert.equal(toSearchFilters({ ...defaultReportQuery }).requires_action, true);
  assert.deepEqual(toSearchFilters({ ...defaultReportQuery, reviewState: 'accepted' }).analyst_dispositions, ['accepted']);
});

test('evaluation detail is separated from the operational narrative', () => {
  const parts = splitReportContent([
    '# Example',
    '',
    '## Findings',
    '',
    'Operational evidence.',
    '',
    '## Quality Assessment Report',
    '',
    'Evaluator notes.',
  ].join('\n'));

  assert.match(parts.narrative, /Operational evidence/);
  assert.doesNotMatch(parts.narrative, /Evaluator notes/);
  assert.match(parts.appendices, /Quality Assessment Report/);
});

test('promoted conflicts and source ledgers are not duplicated in the report body', () => {
  const parts = splitReportContent([
    '# Example',
    '',
    '## Web Search Sources & Research Methodology',
    '',
    '### Primary Sources',
    '',
    '- https://example.com/evidence',
    '',
    '### Data Quality Assessment',
    '',
    'Freshness was reviewed.',
    '',
    '### Sources',
    '',
    '- [Report](https://example.com/duplicate)',
    '',
    '**MITRE ATT&CK Mapping**: T1001',
    '',
    '**CVE References**: CVE-2025-12345',
    '',
    '## Findings',
    '',
    'Operational evidence.',
    '',
    '## Quality Assessment Report',
    '',
    '### Cross-Section Consistency',
    '',
    '- Timeline conflicts with metadata.',
    '',
    '### Section Scores',
    '',
    '| Section | Score |',
  ].join('\n'));

  assert.doesNotMatch(parts.narrative, /example\.com\/evidence/);
  assert.match(parts.narrative, /Freshness was reviewed/);
  assert.doesNotMatch(parts.narrative, /example\.com\/duplicate/);
  assert.match(parts.narrative, /MITRE ATT&CK Mapping\*\*: T1001/);
  assert.match(parts.narrative, /CVE References\*\*: CVE-2025-12345/);
  assert.doesNotMatch(parts.appendices, /Timeline conflicts/);
  assert.match(parts.appendices, /Section Scores/);
});

test('report outline ids are deterministic and duplicate headings collapse to one link', () => {
  assert.deepEqual(
    getReportSectionLinks('## Findings\n\nFirst.\n\n## Findings\n\nSecond.'),
    [{ id: 'report-section-findings', label: 'Findings' }],
  );
});

test('needs-attention banner names the actual conflicts and recommendations', () => {
  const attention = getReviewAttentionSummary({
    summary: { enhance_sections: 2 },
    consistency: {
      inconsistencies: ['Timeline conflicts with metadata.'],
      recommendations: ['Verify the dated observation.'],
    },
  }, 3);
  const html = renderToStaticMarkup(
    <ReviewStatusBanner status="needs_attention" attention={attention} />,
  );

  assert.match(html, /1 cross-section conflict/);
  assert.match(html, /Operational reuse is blocked by 1 cross-section conflict and 2 sections marked to enhance until an analyst records a disposition\./);
  assert.match(html, /Timeline conflicts with metadata/);
  assert.match(html, /Verify the dated observation/);
});

test('unsupported evaluator advice is named instead of presented as verified guidance', () => {
  const attention = getReviewAttentionSummary({
    summary: { passed_sections: 8 },
    unverified_recommendations: [
      {
        recommendation: 'Populate IPs from the source ledger.',
        reason: 'The suggestion does not name a concrete admitted source-backed ips value.',
      },
    ],
  }, 3);
  const html = renderToStaticMarkup(
    <ReviewStatusBanner status="needs_attention" attention={attention} />,
  );

  assert.match(html, /1 unsupported evaluator suggestion/);
  assert.match(html, /Unverified evaluator suggestions/);
  assert.match(html, /Populate IPs from the source ledger/);
  assert.match(html, /does not name a concrete admitted source-backed ips value/);
});

test('failed binary criterion checks surface concisely in the review status banner', () => {
  const attention = getReviewAttentionSummary({
    evaluation_schema_version: 2,
    verdict: 'fail',
    blocking_failures: 1,
    advisory_failures: 1,
    section_validations: {
      detectionAndMitigation: {
        verdict: 'fail',
        checks: [
          {
            check_id: 'ioc.no_documentation_ip',
            label: 'Operational indicators exclude documentation ranges',
            severity: 'blocking',
            source: 'deterministic',
            passed: false,
            finding: '198.51.100.87 is reserved under RFC 5737 TEST-NET-2.',
          },
          {
            check_id: 'detection.telemetry_depth',
            label: 'Detection steps specify telemetry sources',
            severity: 'advisory',
            source: 'judge',
            passed: false,
            finding: 'Name specific Windows event IDs alongside process creation.',
          },
        ],
      },
    },
    consistency: { inconsistencies: [], recommendations: [] },
  }, 2);
  const html = renderToStaticMarkup(
    <ReviewStatusBanner status="needs_attention" attention={attention} />,
  );

  assert.match(html, /Failed evaluation checks/);
  assert.match(html, /198\.51\.100\.87 is reserved under RFC 5737 TEST-NET-2/);
  assert.match(html, /Name specific Windows event IDs/);
});

test('recorded judgment owns operational readiness without erasing machine conflicts', () => {
  const needsRevision = getReviewAttentionSummary({
    consistency: { inconsistencies: ['Timeline conflicts with metadata.'] },
  }, 3, 'needs_revision');
  const accepted = getReviewAttentionSummary({
    consistency: { inconsistencies: ['Timeline conflicts with metadata.'] },
  }, 3, 'accepted', 'passed', null, true);
  const revisionHtml = renderToStaticMarkup(
    <ReviewStatusBanner
      status="needs_attention"
      analystDisposition="needs_revision"
      acceptanceEligible={false}
      attention={needsRevision}
    />,
  );
  const acceptedHtml = renderToStaticMarkup(
    <ReviewStatusBanner
      status="needs_attention"
      analystDisposition="accepted"
      acceptanceEligible={true}
      attention={accepted}
    />,
  );

  assert.match(revisionHtml, /An analyst kept this evaluation vintage in unresolved work/);
  assert.match(revisionHtml, /Operational reuse remains blocked by 1 cross-section conflict/);
  assert.match(acceptedHtml, /Accepted for reuse/);
  assert.match(acceptedHtml, /An analyst accepted this evaluation vintage with 1 cross-section conflict still recorded below/);
  assert.match(acceptedHtml, /Timeline conflicts with metadata/);
});

test('an older acceptance cannot override an unassessed evidence record', () => {
  const attention = getReviewAttentionSummary(
    { consistency: { inconsistencies: ['Timeline conflicts with metadata.'] } },
    3,
    'accepted',
    'unassessed',
    null,
    false,
  );
  const html = renderToStaticMarkup(
    <ReviewStatusBanner
      status="needs_attention"
      analystDisposition="accepted"
      acceptanceEligible={false}
      attention={attention}
    />,
  );

  assert.match(html, /Needs analyst review/);
  assert.doesNotMatch(html, /Accepted for reuse/);
  assert.match(html, /earlier analyst acceptance remains in history/);
  assert.match(html, /no deterministic evidence-admissibility record/);
});

test('generation failure copy exonerates the target only when the record proves a route failure', () => {
  const provider = getGenerationFailurePresentation('provider_unavailable', true);
  const rejected = getGenerationFailurePresentation('model_request_rejected', false);
  const evidence = getGenerationFailurePresentation('evidence_unavailable', false);
  const incomplete = getGenerationFailurePresentation('evidence_incomplete', true);
  const inadmissible = getGenerationFailurePresentation('evidence_inadmissible', false);
  const unknown = getGenerationFailurePresentation('unknown', false);

  assert.match(provider.detail, /Your target was not the cause/);
  assert.match(rejected.detail, /Your target was not the cause/);
  assert.match(rejected.heading, /rejected the report contract/);
  assert.doesNotMatch(evidence.detail, /Your target was not the cause/);
  assert.match(evidence.detail, /too obscure|more specific name/);
  assert.match(incomplete.heading, /evidence coverage was incomplete/i);
  assert.equal(incomplete.targetExonerated, true);
  assert.match(inadmissible.heading, /evidence was unsafe for operational use/i);
  assert.doesNotMatch(inadmissible.detail, /Your target was not the cause/);
  assert.doesNotMatch(unknown.detail, /Your target was not the cause/);
});

test('downloaded exports carry the canonical evidence ledger and route attestation', () => {
  const config: ExportConfig = {
    format: 'json',
    include_content: true,
    include_metadata: true,
    include_tags: false,
    include_sources: true,
  };
  const exported = JSON.parse(buildReportExport([SAMPLE_REPORT], config));
  const record = exported.reports[0];

  assert.equal(record.web_sources.length, SAMPLE_REPORT.web_sources.length);
  assert.equal(record.web_sources[0].url, SAMPLE_REPORT.web_sources[0].url);
  assert.equal(record.review_status, 'needs_attention');
  assert.equal(record.analyst_disposition, 'unreviewed');
  assert.equal(record.eligible_for_handoff, false);
  assert.equal(record.evidence_admissibility_status, 'unassessed');
  assert.equal(record.evidence_admissibility.schema_version, '1');
  assert.equal(record.evidence_admissibility.source_observations.length, 0);
  assert.deepEqual(record.disposition_history, []);
  assert.ok(Object.hasOwn(record, 'generation_route'));
  assert.ok(Object.hasOwn(record, 'research_route'));
  assert.ok(Object.hasOwn(record, 'synthesis_route'));
  assert.ok(Object.hasOwn(record, 'evaluation_route'));
  assert.match(record.markdown_content, /Executive Summary/);
});

test('analyst judgment is presented as an append-only evaluation-vintage event', () => {
  const html = renderToStaticMarkup(
    <AnalystDispositionPanel
      report={{
        ...SAMPLE_REPORT,
        analyst_disposition: 'needs_revision',
        current_disposition: {
          id: 'event-1',
          disposition: 'needs_revision',
          note: 'Sources and contradictions checked.',
          evaluation_attempt: 1,
          created_at: '2026-08-14T12:00:00.000Z',
          is_current: true,
        },
        disposition_history: [{
          id: 'event-1',
          disposition: 'needs_revision',
          note: 'Sources and contradictions checked.',
          evaluation_attempt: 1,
          created_at: '2026-08-14T12:00:00.000Z',
          is_current: true,
        }],
      }}
      onRecord={() => undefined}
      onReevaluate={() => undefined}
    />,
  );

  assert.match(html, /Each judgment is appended to the audit history/);
  assert.match(html, /Needs revision/);
  assert.match(html, /checked="" value="needs_revision"/);
  assert.doesNotMatch(html, /value="accepted" checked=""/);
  assert.match(html, /Sources and contradictions checked/);
  assert.match(html, /current vintage/);
  assert.match(html, /Re-run evaluation/);
});

test('an unreviewed evaluation never arrives with an analyst judgment selected', () => {
  const html = renderToStaticMarkup(
    <AnalystDispositionPanel
      report={{ ...SAMPLE_REPORT, current_disposition: null, analyst_disposition: 'unreviewed' }}
      onRecord={() => undefined}
      onReevaluate={() => undefined}
    />,
  );

  assert.doesNotMatch(html, /checked="" value="accepted"/);
  assert.doesNotMatch(html, /checked="" value="needs_revision"/);
  assert.doesNotMatch(html, /checked="" value="rejected"/);
  assert.match(html, /<button[^>]*disabled=""[^>]*>Record judgment<\/button>/);
});

test('accepting recorded conflicts requires a proportional analyst note', () => {
  const html = renderToStaticMarkup(
    <AnalystDispositionPanel
      report={{
        ...SAMPLE_REPORT,
        analyst_disposition: 'accepted',
        current_disposition: {
          id: 'event-conflicted-accept',
          disposition: 'accepted',
          note: 'Earlier rationale.',
          evaluation_attempt: 1,
          created_at: '2026-08-14T12:00:00.000Z',
          is_current: true,
        },
        quality_assessment: {
          consistency: { inconsistencies: ['Timeline mismatch.', 'Header mismatch.'] },
        },
      }}
      onRecord={() => undefined}
      onReevaluate={() => undefined}
    />,
  );

  assert.match(html, /required to accept 2 recorded conflicts/);
  assert.match(html, /aria-required="true"/);
  assert.match(html, /why reuse is justified/);
  assert.match(html, /<button[^>]*disabled=""[^>]*>Record judgment<\/button>/);
});

test('ineligible report vintages expose no analyst judgment control', () => {
  const html = renderToStaticMarkup(
    <AnalystDispositionPanel
      report={{ ...SAMPLE_REPORT, eligible_for_judgment: false, evaluation_status: 'failed', quality_score: null }}
      onRecord={() => undefined}
      onReevaluate={() => undefined}
    />,
  );

  assert.equal(html, '');
});

test('retained legacy Likert records offer re-evaluation to upgrade to binary checks without repeating research', () => {
  const html = renderToStaticMarkup(
    <AnalystDispositionPanel
      report={{
        ...SAMPLE_REPORT,
        evaluation_verdict: 'legacy_likert',
        evaluation_schema_version: 1,
        quality_score: 4.1,
        current_disposition: null,
        analyst_disposition: 'unreviewed',
      }}
      onRecord={() => undefined}
      onReevaluate={() => undefined}
    />,
  );

  assert.match(html, /retired 0–5 rubric/);
  assert.match(html, /binary criterion checks without repeating web research/);
  assert.match(html, /Re-run evaluation/);
});

test('a bounded matching export scope reports the records it can package', () => {
  const state = getExportScopeState({
    loading: false,
    failed: false,
    matchingCount: 7,
    selectedCount: 0,
    maxReports: 5,
  });

  assert.equal(state.recordCount, 5);
  assert.equal(state.packageScope, '5 records matching');
  assert.equal(state.canPrepare, true);
});

test('activity feed distinguishes an incomplete scan from an empty workspace', async () => {
  const { ActivityFeed } = await import('../src/components/activity-feed');
  for (const scanLimited of [true, false]) {
    const client = new QueryClient({ defaultOptions: { queries: { staleTime: Infinity, retry: false } } });
    client.setQueryData(['activities', undefined, 10], { events: [], scanLimited });
    try {
      const html = renderToStaticMarkup(<QueryClientProvider client={client}><ActivityFeed /></QueryClientProvider>);
      if (scanLimited) {
        assert.match(html, /Recent activity is incomplete/);
        assert.match(html, /href="\/reports"/);
        assert.doesNotMatch(html, /Activity appears after a report is generated/);
      } else {
        assert.match(html, /Activity appears after a report is generated/);
        assert.doesNotMatch(html, /Recent activity is incomplete/);
      }
    } finally {
      client.clear();
    }
  }
});

test('activity trail names every review status in visible text', async () => {
  const { ActivityFeed } = await import('../src/components/activity-feed');
  const labels = {
    reviewable: 'Reviewable',
    needs_attention: 'Needs analyst review',
    needs_evaluation: 'Needs evaluation',
    evaluation_pending: 'Evaluation in progress',
    generating: 'Generating',
    generation_failed: 'Generation failed',
  } satisfies Record<ReviewStatus, string>;
  const statuses = Object.keys(labels) as ReviewStatus[];
  const feed = mapDashboardAnalyticsToActivities({
    recent_activity: statuses.map((review_status) => ({
      ...SAMPLE_REPORT, id: review_status, tool_name: 'Example', status: 'completed', review_status,
    })),
  } as unknown as AnalyticsDashboard);
  for (const compact of [true, false]) {
    const client = new QueryClient({ defaultOptions: { queries: { staleTime: Infinity, retry: false } } });
    client.setQueryData(['activities', undefined, 10], feed);
    try {
      const html = renderToStaticMarkup(<QueryClientProvider client={client}><ActivityFeed compact={compact} /></QueryClientProvider>);
      const rows = html.split('Completed Example').slice(1).map((row) => row.replace(/<[^>]*>/g, '|').split('|'));
      assert.equal(rows.length, statuses.length);
      statuses.forEach((status, index) => assert.ok(
        rows[index].includes(labels[status]),
        `${status} is not named in visible text: ${rows[index].filter(Boolean).join(', ')}`,
      ));
    } finally {
      client.clear();
    }
  }
});

test('activity API preserves scan completeness alongside real events', async () => {
  const original = api.getDashboardAnalytics;
  api.getDashboardAnalytics = async () => ({ recent_activity: [], recent_activity_scan_limited: true } as unknown as AnalyticsDashboard);
  try {
    const result = await api.getActivities();
    assert.deepEqual(result, { events: [], scanLimited: true });
  } finally {
    api.getDashboardAnalytics = original;
  }
});

const routeQualityLabels = {
  primary: 'Requested synthesis route',
  fallback: 'Fallback synthesis route',
  legacy_aggregate: 'Legacy aggregate route',
  unrecorded: 'Legacy / unrecorded',
} as const;

function routePerformance(overrides: Partial<RoutePerformance> & Pick<RoutePerformance, 'route'>): RoutePerformance {
  return {
    report_count: 0,
    scored_report_count: 0,
    runtime_recorded_count: 0,
    avg_quality_score: null,
    avg_processing_time_ms: null,
    quality_half_width: null,
    quality_interval: null,
    distinguishable_from: [],
    ...overrides,
  };
}

test('route quality presents binary rubric pass-rate intervals and separation notes', () => {
  const primary = routePerformance({
    route: 'primary',
    report_count: 20,
    evaluated_v2_count: 20,
    gate_passed_count: 16,
    pass_rate: 0.8,
    pass_rate_half_width: 0.3,
    pass_rate_interval: [0.5, 1.0],
    pass_rate_distinguishable_from: [],
  });
  const fallback = routePerformance({
    route: 'fallback',
    report_count: 20,
    evaluated_v2_count: 20,
    gate_passed_count: 12,
    pass_rate: 0.6,
    pass_rate_half_width: 0.3,
    pass_rate_interval: [0.3, 0.9],
    pass_rate_distinguishable_from: [],
  });
  const unrecorded = routePerformance({ route: 'legacy_aggregate', report_count: 3 });
  const routes = [primary, fallback, unrecorded];

  const primaryPresentation = getRouteQualityPresentation(primary, routes, routeQualityLabels);
  assert.equal(primaryPresentation.mode, 'binary');
  assert.equal(primaryPresentation.summary, '80% ± 30% rubric pass rate');
  assert.equal(
    primaryPresentation.indistinguishableNote,
    'Not distinguishable from fallback synthesis route at 95% confidence',
  );
  assert.deepEqual(getRouteQualityPresentation(unrecorded, routes, routeQualityLabels), {
    mode: 'unrecorded',
    summary: 'Evaluation gate not recorded',
    indistinguishableNote: null,
    intervalPercent: null,
    pointPercent: null,
  });
});

test('route quality omits the overlap note once binary pass-rate intervals separate and preserves legacy fallback', () => {
  const primary = routePerformance({
    route: 'primary',
    report_count: 100,
    evaluated_v2_count: 100,
    gate_passed_count: 90,
    pass_rate: 0.9,
    pass_rate_half_width: 0.14,
    pass_rate_interval: [0.76, 1.0],
    pass_rate_distinguishable_from: ['fallback'],
  });
  const fallback = routePerformance({
    route: 'fallback',
    report_count: 100,
    evaluated_v2_count: 100,
    gate_passed_count: 50,
    pass_rate: 0.5,
    pass_rate_half_width: 0.14,
    pass_rate_interval: [0.36, 0.64],
    pass_rate_distinguishable_from: ['primary'],
  });

  assert.equal(getRouteQualityPresentation(primary, [primary, fallback], routeQualityLabels).indistinguishableNote, null);
  assert.equal(getRouteQualityPresentation(fallback, [primary, fallback], routeQualityLabels).summary, '50% ± 14% rubric pass rate');

  const legacyOnly = routePerformance({
    route: 'legacy_aggregate',
    report_count: 10,
    scored_report_count: 10,
    evaluated_v2_count: 0,
    avg_quality_score: 4.1,
    quality_half_width: 0.5,
    quality_interval: [3.6, 4.6],
  });
  const legacyPresentation = getRouteQualityPresentation(legacyOnly, [legacyOnly], routeQualityLabels);
  assert.equal(legacyPresentation.mode, 'legacy');
  assert.equal(legacyPresentation.summary, '4.10 ± 0.50 legacy 0–5 average');
});

function renderAnalyticsWorkspace(data: AnalyticsData) {
  const client = new QueryClient({ defaultOptions: { queries: { staleTime: Infinity, retry: false } } });
  client.setQueryData(['analytics', '30d'], data);
  const workspace = AnalyticsPage().props.children;
  try {
    return renderToStaticMarkup(
      <QueryClientProvider client={client}>
        {workspace}
      </QueryClientProvider>,
    );
  } finally {
    client.clear();
  }
}

const baseAnalyticsData: AnalyticsData = {
  overview: {
    total_reports: 10,
    reports_last_24h: 2,
    reports_last_7d: 5,
    reports_in_period: 8,
    avg_quality_score: null,
    avg_processing_time_ms: 42000,
    most_common_threat_type: 'remote_access_trojan',
    generation_completion_rate: 0.875,
    terminal_reports: 8,
    scored_reports: 0,
    unscored_reports: 8,
    evaluated_v2_reports: 7,
    gate_passed_reports: 5,
    gate_needs_enhancement_reports: 1,
    gate_failed_reports: 1,
    legacy_likert_reports: 1,
    rubric_pass_rate: 5 / 7,
    evaluation_failed_reports: 0,
    generation_failed_reports: 1,
    reviewable_reports: 5,
    needs_attention_reports: 2,
    unresolved_reports: 3,
    accepted_reports: 4,
  },
  trends: {
    daily_reports: [],
    threat_type_distribution: [{ threat_type: 'remote_access_trojan', count: 5, percentage: 62.5 }],
    quality_score_distribution: [],
    evaluation_verdict_distribution: [
      { verdict: 'pass', count: 5, percentage: 62.5 },
      { verdict: 'needs_enhancement', count: 1, percentage: 12.5 },
      { verdict: 'fail', count: 1, percentage: 12.5 },
    ],
    processing_time_trends: [],
  },
  judge_calibration: {
    calibrated_count: 6,
    uncalibrated_evaluated_count: 1,
    true_pass_count: 3,
    true_flag_count: 1,
    false_pass_count: 1,
    false_flag_count: 1,
    agreement_rate: 4 / 6,
    agreement_half_width: 0.35,
    agreement_interval: [0.31, 1.0],
    false_pass_rate: 0.25,
  },
  route_performance: [
    routePerformance({
      route: 'primary',
      report_count: 7,
      runtime_recorded_count: 7,
      evaluated_v2_count: 7,
      gate_passed_count: 5,
      pass_rate: 5 / 7,
      pass_rate_half_width: 0.38,
      pass_rate_interval: [0.33, 1.0],
      pass_rate_distinguishable_from: [],
      avg_processing_time_ms: 42000,
    }),
  ],
  generation_failure_breakdown: [],
  recent_activity: [
    {
      id: 'rep-v2-1',
      tool_name: 'Noodle RAT',
      quality_score: null,
      evaluation_verdict: 'fail',
      checks_passed: 22,
      checks_total: 28,
      blocking_failures: 2,
      processing_time_ms: 42000,
      created_at: '2026-08-14T12:00:00.000Z',
      generation_used_fallback: false,
      generation_route_scope: 'synthesis',
      evaluation_status: 'completed',
      review_status: 'needs_attention',
      analyst_disposition: 'needs_revision',
      eligible_for_judgment: true,
      status: 'completed',
    },
  ],
};

test('analytics renders the Judge-Analyst Calibration 2x2 matrix and binary route pass-rate comparison', () => {
  const html = renderAnalyticsWorkspace(baseAnalyticsData);

  assert.match(html, /data-contract="Analytics\.JudgeCalibration\.v1"/);
  assert.match(html, /Judge–analyst calibration/);
  assert.match(html, /67% ± 35% agreement/);
  assert.match(html, /Agreed pass/);
  assert.match(html, /Agreed flag/);
  assert.match(html, /False pass/);
  assert.match(html, /False flag/);
  assert.match(html, /Evaluation gate: Failed · 2 blocking/);
  assert.match(html, /71% ± 38% rubric pass rate/);
  assert.match(html, />71%<\/span><span[^>]*>rubric pass rate<\/span>/);
  assert.match(html, />7 reports<\/span>/);
  assert.match(html, />Needs analyst review<\/span>/);
  assert.doesNotMatch(html, /Content quality:/);
});

test('analytics route comparison renders honest Unmeasured state when no evaluations are recorded', () => {
  const html = renderAnalyticsWorkspace({
    ...baseAnalyticsData,
    route_performance: [
      routePerformance({
        route: 'fallback',
        report_count: 3,
        evaluated_v2_count: 0,
        gate_passed_count: 0,
      }),
    ],
  });

  const routeSection =
    html.split('data-contract="Analytics.GenerationRouteComparison.v1"')[1]?.split('</section>')[0] ?? '';
  assert.match(routeSection, />Unmeasured<\/span>/);
  assert.match(routeSection, />3 reports<\/span>/);
  assert.match(routeSection, /Evaluation gate not recorded/);
});

test('analytics renders an honest empty calibration state before dispositions arrive', () => {
  const html = renderAnalyticsWorkspace({
    ...baseAnalyticsData,
    judge_calibration: {
      calibrated_count: 0,
      uncalibrated_evaluated_count: 4,
      true_pass_count: 0,
      true_flag_count: 0,
      false_pass_count: 0,
      false_flag_count: 0,
      agreement_rate: null,
      agreement_half_width: null,
      agreement_interval: null,
      false_pass_rate: null,
    },
  });

  assert.match(html, /Awaiting analyst dispositions/);
  assert.match(html, /4 evaluated reports awaiting analyst disposition/);
});

test('review queue preserves the initial loading skeleton', () => {
  // An empty cache (initial load) still renders the accessible loading skeleton.
  const emptyClient = new QueryClient({ defaultOptions: { queries: { staleTime: Infinity, retry: false } } });
  const params = new URLSearchParams('review_state=actionable&page=1');
  const workspace = ReportsPage().props.children;
  try {
    const html = renderToStaticMarkup(
      <AppRouterContext.Provider value={{ back() {}, forward() {}, refresh() {}, push() {}, replace() {}, prefetch() {}, bfcacheId: 'test' }}>
        <PathnameContext.Provider value="/reports">
          <SearchParamsContext.Provider value={params}>
            <QueryClientProvider client={emptyClient}>{workspace}</QueryClientProvider>
          </SearchParamsContext.Provider>
        </PathnameContext.Provider>
      </AppRouterContext.Provider>,
    );
    assert.match(html, /role="status" aria-label="Loading reports"/);
  } finally {
    emptyClient.clear();
  }
});

function findReactElement(
  node: React.ReactNode,
  predicate: (element: React.ReactElement<Record<string, unknown>>) => boolean,
): React.ReactElement<Record<string, unknown>> | null {
  if (!node || typeof node !== 'object') return null;
  if (Array.isArray(node)) {
    for (const child of node) {
      const match = findReactElement(child, predicate);
      if (match) return match;
    }
    return null;
  }
  if (React.isValidElement(node)) {
    const element = node as React.ReactElement<Record<string, unknown>>;
    if (predicate(element)) return element;
    return findReactElement(element.props.children as React.ReactNode, predicate);
  }
  return null;
}

function mountAnalystDispositionPanel(
  t: test.TestContext,
  props: React.ComponentProps<typeof AnalystDispositionPanel>,
) {
  const states: unknown[] = [];
  const refs: Array<{ current: unknown }> = [];
  const cleanups: Array<() => void> = [];
  let effectMounted = false;
  let stateCursor = 0;
  let refCursor = 0;

  t.mock.method(React, 'useReducer', (<S, A, I>(
    reducer: (state: S, action: A) => S,
    initialArg: I,
    init?: (arg: I) => S,
  ) => {
    const slot = stateCursor++;
    if (!(slot in states)) {
      states[slot] = init ? init(initialArg) : initialArg;
    }
    const dispatch = (action: A) => {
      states[slot] = reducer(states[slot] as S, action);
    };
    return [states[slot] as S, dispatch] as const;
  }) as typeof React.useReducer);

  t.mock.method(React, 'useState', (<S,>(initial: S | (() => S)) => {
    const slot = stateCursor++;
    if (!(slot in states)) {
      states[slot] = typeof initial === 'function' ? (initial as () => S)() : initial;
    }
    const setState = (next: S | ((prev: S) => S)) => {
      states[slot] = typeof next === 'function'
        ? (next as (prev: S) => S)(states[slot] as S)
        : next;
    };
    return [states[slot] as S, setState] as const;
  }) as typeof React.useState);

  t.mock.method(React, 'useRef', (<T,>(initial: T) => {
    const slot = refCursor++;
    if (!(slot in refs)) {
      refs[slot] = { current: initial };
    }
    return refs[slot] as React.RefObject<T>;
  }) as typeof React.useRef);

  t.mock.method(React, 'useMemo', (<T,>(factory: () => T) => factory()) as typeof React.useMemo);

  t.mock.method(React, 'useEffect', ((effect: () => void | (() => void)) => {
    if (!effectMounted) {
      effectMounted = true;
      const cleanup = effect();
      if (typeof cleanup === 'function') cleanups.push(cleanup);
    }
  }) as typeof React.useEffect);

  const render = () => {
    stateCursor = 0;
    refCursor = 0;
    return AnalystDispositionPanel(props);
  };

  const unmount = () => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  };

  return { render, unmount };
}

test('AnalystDispositionPanel calls onRecord immediately and runs freeze -> release -> idle hitstop when motion is enabled', (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const originalWindow = globalThis.window;
  Object.defineProperty(globalThis, 'window', {
    configurable: true,
    value: {
      matchMedia: (query: string) => ({
        matches: false,
        media: query,
      }),
    },
  });

  const recorded: Array<[string, string]> = [];
  const report = {
    ...SAMPLE_REPORT,
    analyst_disposition: 'unreviewed' as const,
    current_disposition: null,
    disposition_history: [],
  };

  const { render, unmount } = mountAnalystDispositionPanel(t, {
    report,
    onRecord: (disposition, note) => {
      recorded.push([disposition, note]);
    },
    onReevaluate: () => undefined,
  });

  try {
    let tree = render();
    const needsRevisionRadio = findReactElement(
      tree,
      (el) => el.type === 'input' && el.props.type === 'radio' && el.props.value === 'needs_revision',
    );
    assert.ok(needsRevisionRadio, 'Expected needs_revision radio input');
    (needsRevisionRadio.props.onChange as () => void)();
    tree = render();
    const getRecordButton = () => findReactElement(
      tree,
      (el) => el.type === 'button' && el.props.children === 'Record judgment',
    );
    const getStatusBadge = () => findReactElement(
      tree,
      (el) => el.type === 'span' && 'data-hitstop-badge' in el.props,
    );

    const initialButton = getRecordButton();
    const initialBadge = getStatusBadge();
    assert.ok(initialButton, 'Expected Record judgment button');
    assert.ok(initialBadge, 'Expected disposition status badge');
    assert.equal(initialButton.props['data-hitstop'], 'idle');
    assert.equal(initialBadge.props['data-hitstop-badge'], 'idle');

    // Frame 0: clicking Record judgment invokes onRecord synchronously and enters freeze
    (initialButton.props.onClick as () => void)();
    assert.deepEqual(recorded, [['needs_revision', '']]);

    tree = render();
    assert.equal(getRecordButton()?.props['data-hitstop'], 'freeze');
    assert.equal(getStatusBadge()?.props['data-hitstop-badge'], 'freeze');

    // Still frozen just before 80ms
    t.mock.timers.tick(HITSTOP_FREEZE_MS - 1);
    tree = render();
    assert.equal(getRecordButton()?.props['data-hitstop'], 'freeze');

    // At 80ms: transitions to release
    t.mock.timers.tick(1);
    tree = render();
    assert.equal(getRecordButton()?.props['data-hitstop'], 'release');
    assert.equal(getStatusBadge()?.props['data-hitstop-badge'], 'release');

    // After 160ms release window: returns to idle
    t.mock.timers.tick(HITSTOP_RELEASE_MS);
    tree = render();
    assert.equal(getRecordButton()?.props['data-hitstop'], 'idle');
    assert.equal(getStatusBadge()?.props['data-hitstop-badge'], 'idle');

    // Triggering again and unmounting mid-freeze cleans up pending timers safely
    (getRecordButton()?.props.onClick as () => void)();
    tree = render();
    assert.equal(getRecordButton()?.props['data-hitstop'], 'freeze');
    unmount();
    t.mock.timers.tick(HITSTOP_FREEZE_MS + HITSTOP_RELEASE_MS);
    tree = render();
    assert.equal(getRecordButton()?.props['data-hitstop'], 'freeze');
  } finally {
    unmount();
    if (originalWindow === undefined) {
      delete (globalThis as { window?: unknown }).window;
    } else {
      Object.defineProperty(globalThis, 'window', { configurable: true, value: originalWindow });
    }
  }
});

test('AnalystDispositionPanel keeps data-hitstop idle when prefers-reduced-motion: reduce is active', (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const originalWindow = globalThis.window;
  Object.defineProperty(globalThis, 'window', {
    configurable: true,
    value: {
      matchMedia: (query: string) => ({
        matches: query === '(prefers-reduced-motion: reduce)',
        media: query,
      }),
    },
  });

  const recorded: Array<[string, string]> = [];
  const report = {
    ...SAMPLE_REPORT,
    analyst_disposition: 'unreviewed' as const,
    current_disposition: null,
    disposition_history: [],
  };

  const { render, unmount } = mountAnalystDispositionPanel(t, {
    report,
    onRecord: (disposition, note) => {
      recorded.push([disposition, note]);
    },
    onReevaluate: () => undefined,
  });

  try {
    let tree = render();
    const rejectedRadio = findReactElement(
      tree,
      (el) => el.type === 'input' && el.props.type === 'radio' && el.props.value === 'rejected',
    );
    assert.ok(rejectedRadio, 'Expected rejected radio input');
    (rejectedRadio.props.onChange as () => void)();
    tree = render();
    const getRecordButton = () => findReactElement(
      tree,
      (el) => el.type === 'button' && el.props.children === 'Record judgment',
    );
    const getStatusBadge = () => findReactElement(
      tree,
      (el) => el.type === 'span' && 'data-hitstop-badge' in el.props,
    );

    (getRecordButton()?.props.onClick as () => void)();
    assert.deepEqual(recorded, [['rejected', '']]);

    tree = render();
    assert.equal(getRecordButton()?.props['data-hitstop'], 'idle');
    assert.equal(getStatusBadge()?.props['data-hitstop-badge'], 'idle');

    t.mock.timers.tick(HITSTOP_FREEZE_MS + HITSTOP_RELEASE_MS);
    tree = render();
    assert.equal(getRecordButton()?.props['data-hitstop'], 'idle');
    assert.equal(getStatusBadge()?.props['data-hitstop-badge'], 'idle');
  } finally {
    unmount();
    if (originalWindow === undefined) {
      delete (globalThis as { window?: unknown }).window;
    } else {
      Object.defineProperty(globalThis, 'window', { configurable: true, value: originalWindow });
    }
  }
});

test('AnalystDispositionPanel disables duplicate no-op submissions until disposition or note changes', (t) => {
  const recorded: Array<[string, string]> = [];
  const report = {
    ...SAMPLE_REPORT,
    analyst_disposition: 'needs_revision' as const,
    current_disposition: {
      id: 'event-existing-1',
      disposition: 'needs_revision' as const,
      note: 'Initial note',
      evaluation_attempt: 1,
      created_at: '2026-08-14T12:00:00.000Z',
      is_current: true,
    },
    disposition_history: [],
  };

  const { render, unmount } = mountAnalystDispositionPanel(t, {
    report,
    onRecord: (disposition, note) => {
      recorded.push([disposition, note]);
    },
    onReevaluate: () => undefined,
  });

  try {
    let tree = render();
    const getRecordButton = () => findReactElement(
      tree,
      (el) => el.type === 'button' && el.props.children === 'Record judgment',
    );
    assert.equal(getRecordButton()?.props.disabled, true);
    (getRecordButton()?.props.onClick as () => void)();
    assert.deepEqual(recorded, []);

    const textarea = findReactElement(tree, (el) => el.type === 'textarea');
    assert.ok(textarea, 'Expected reviewer note textarea');
    (textarea.props.onChange as (event: { target: { value: string } }) => void)({
      target: { value: 'Follow-up note' },
    });
    tree = render();
    assert.equal(getRecordButton()?.props.disabled, false);
  } finally {
    unmount();
  }
});

test('landing hero sample card, /sample gate badges, and motion CSS preserve responsive non-squeezed and reduced-motion contracts', () => {
  const landingSource = readFileSync(new URL('../src/app/page.tsx', import.meta.url), 'utf8');
  const sampleSource = readFileSync(new URL('../src/app/sample/page.tsx', import.meta.url), 'utf8');
  const globalsCss = readFileSync(new URL('../src/app/globals.css', import.meta.url), 'utf8');

  // Landing hero sample card header wraps cleanly without squeezing badges or Example report
  assert.match(landingSource, /flex flex-wrap items-center justify-between[\s\S]*SAMPLE_REPORT\.tool_name[\s\S]*whitespace-nowrap[\s\S]*sampleGate\.badge[\s\S]*whitespace-nowrap[^>]*>Example report</);
  assert.match(landingSource, /tactile-press/);

  // /sample keeps gate badge and Evaluation gate value non-wrapping without text-xs
  assert.match(sampleSource, /whitespace-nowrap[^>]*>\s*\{sampleGate\.badge\}/);
  assert.match(sampleSource, /label: 'Evaluation gate'[\s\S]*nowrap: true/);
  assert.match(sampleSource, /signal\.nowrap \? 'whitespace-nowrap' : ''/);
  assert.match(sampleSource, /tactile-press/);
  assert.doesNotMatch(landingSource, /text-xs|bg-gradient/);
  assert.doesNotMatch(sampleSource, /text-xs|bg-gradient/);

  // Motion tokens and hitstop rules live behind prefers-reduced-motion: no-preference
  assert.match(globalsCss, /--dur-hitstop:\s*80ms;/);
  assert.match(
    globalsCss,
    /@media \(prefers-reduced-motion: no-preference\)\s*\{[\s\S]*\.tactile-press:active:not\(:disabled\)[\s\S]*\.hitstop-commit\[data-hitstop="freeze"\][\s\S]*\.hitstop-commit\[data-hitstop="release"\][\s\S]*\[data-hitstop-badge="freeze"\]/,
  );

  // GenerationProgress exposes distinct completed vs current stage attributes
  const progressHtml = renderToStaticMarkup(
    <GenerationProgress toolName="Cobalt Strike" stage="finalizing" elapsedSeconds={95} />,
  );
  assert.match(progressHtml, /data-contract="Report\.GenerationProgress\.v1"/);
  assert.equal((progressHtml.match(/data-stage-complete="true"/g) ?? []).length, 4);
  assert.equal((progressHtml.match(/data-current-stage="true"/g) ?? []).length, 1);
  assert.match(progressHtml, /data-current-stage="true"[^>]*>[\s\S]*Saving review record[\s\S]*In progress/);
});

test('/generate renders active-exploitation orientation pills and non-evidential caption for wild seed handoffs', () => {
  const client = new QueryClient({ defaultOptions: { queries: { staleTime: Infinity, retry: false } } });
  const params = new URLSearchParams(
    'target=CVE-2026-142748&seed_source=sentrydigest&seed_url=https://sentrydigest.ricomanifesto.com/2026-12-09.html&seed_title=NemesIIS+IIS+RCE&seed_signal_tier=going_wild&seed_kev=1&seed_pre_auth=1&seed_epss=0.955&seed_mdr_count=3&seed_mitigation=1',
  );
  const workspace = GeneratePage().props.children;
  let html: string;
  try {
    html = renderToStaticMarkup(
      <AppRouterContext.Provider value={{ back() {}, forward() {}, refresh() {}, push() {}, replace() {}, prefetch() {}, bfcacheId: 'test' }}>
        <PathnameContext.Provider value="/generate">
          <SearchParamsContext.Provider value={params}>
            <QueryClientProvider client={client}>{workspace}</QueryClientProvider>
          </SearchParamsContext.Provider>
        </PathnameContext.Provider>
      </AppRouterContext.Provider>,
    );
  } finally {
    client.clear();
  }

  assert.match(html, /Attached orientation seed from SentryDigest/);
  assert.match(html, /Going wild/);
  assert.match(html, /CISA KEV/);
  assert.match(html, /Pre-auth network/);
  assert.match(html, /EPSS percentile 95\.5/);
  assert.match(html, /3 MDR reports/);
  assert.match(html, /WAF \/ emergency mitigation cue/);
  assert.match(html, /Orientation signal only: claims still require captured operational sources\./);
});
