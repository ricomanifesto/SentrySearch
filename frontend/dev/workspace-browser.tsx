import { useState } from 'react';
import { createRoot } from 'react-dom/client';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AppRouterContext } from 'next/dist/shared/lib/app-router-context.shared-runtime';
import { PathParamsContext, PathnameContext, SearchParamsContext } from 'next/dist/shared/lib/hooks-client-context.shared-runtime';
import { AuthContext, type AuthContextType } from '../src/contexts/auth-context';
import { api } from '../src/lib/api';
import { SAMPLE_REPORT } from '../src/lib/sample-report';
import Landing from '../src/app/page';
import SampleReport from '../src/app/sample/page';
import LocalSandboxPage from '../src/app/sandbox/page';
import GeneratePage from '../src/app/generate/page';
import ReportDetailPage from '../src/app/reports/[id]/page';
import { briefingFixture } from './briefing-fixture';
import ReportsPage from '../src/app/reports/page';
import ExportPage from '../src/app/export/page';
import { Navigation } from '../src/components/layout/navigation';
import { ReportNarrative } from '../src/components/report/report-narrative';

const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
const pending = new Map<string, (failed: boolean) => void>();
const auth = { user: window.signedOut ? null : { id: 'reader' }, loading: false } as AuthContextType;

window.reportAttempts = 0;
window.retries = [];
api.getActiveUserId = () => auth.user?.id ?? null;
api.createReport = async () => {
  window.reportAttempts++;
  throw new Error('Unexpected report submission');
};

api.getReport = async (id) => {
  const report = briefingFixture();
  if (id === 'blocked') {
    report.id = id;
    report.markdown_content = [
      '# Threat Intelligence Profile: Archive audit',
      '**Operational Evidence Safety**: Blocked',
      '**Quality Gate**: FAIL (26/47 checks passed, 9 blocking, 12 advisory)',
      '---',
      '## Tool Overview',
      '**Description**: An audit entry records each export. [S1](#source-S1)',
      '**Primary Purpose**: Verify archive retention.',
      '## Findings',
      'Check retention.',
      '## Quality Assessment Report',
      'Two blocking checks failed.',
    ].join('\n\n');
    const checks = { checks_passed: 26, checks_total: 47, blocking_failures: 9, advisory_failures: 12 };
    Object.assign(report, checks);
    report.evaluation_verdict = 'fail';
    report.quality_assessment = { ...checks, evaluation_schema_version: 2, verdict: 'fail' };
    report.review_status = 'needs_attention';
    report.evidence_admissibility_status = 'blocked';
    report.evidence_admissibility!.status = 'blocked';
    report.evidence_admissibility!.blocking_findings = Array.from({ length: 30 }, (_, i) => `Review evidence item ${i + 1}.`);
  }
  if (id === 'stalled' || id === 'judged') {
    report.id = id;
    // Another tab finishes the evaluation before this one sends its retry.
    if (id === 'stalled' && window.retries.length === 0) {
      report.evaluation_status = 'pending';
      report.review_status = 'needs_evaluation';
    } else {
      report.evaluation_status = 'completed';
      report.review_status = 'reviewable';
      report.eligible_for_judgment = true;
      report.evaluation_verdict = 'legacy_likert';
    }
  }
  if (id === 'long') {
    report.id = id;
    report.tool_name = 'Long Inspection Target';
    const sections = Array.from({ length: 10 }, (_, idx) => {
      const n = idx + 1;
      const cite = n === 6 ? ' [S12](#source-S12) [S1](#source-S1)' : ' [S1](#source-S1)';
      return `## Section ${n} Analysis\n\nDetailed operational finding for section ${n}.${cite}\n\n${'Operational telemetry observation across monitored hosts and control boundaries. '.repeat(10)}`;
    });
    report.markdown_content = `# Long Inspection Target\n\n${sections.join('\n\n')}`;
    report.web_sources = Array.from({ length: 12 }, (_, idx) => {
      const n = idx + 1;
      return {
        source_id: `S${n}`,
        title: `Operational Source ${n}`,
        url: `https://source-${n}.example/report`,
        domain: `source-${n}.example`,
        access_date: '2026-08-14',
        relevance_score: '0.95',
        content_type: 'Advisory',
        key_findings: `Captured operational finding from source ${n} supporting section evidence.`,
        evidence_purpose: 'operational',
        evidence_disposition: 'admitted',
        evidence_snapshot_status: 'captured',
        evidence_snapshot_sha256: String(n % 10).repeat(64),
        evidence_snapshot_captured_at: '2026-08-14T12:00:00Z',
      };
    });
  }
  if (id === 'approved') {
    report.id = id;
    report.review_status = 'reviewable';
    report.analyst_disposition = 'accepted';
    report.eligible_for_acceptance = true;
    report.eligible_for_handoff = true;
  }
  report.threat_data = { researchPlan: {
    methodology: 'dfir', depth: 'standard', questions: ['What evidence survives an export?'],
    coveredFocuses: ['Technical behavior'], remainingGaps: ['Activity and context'],
    attempts: 5, followUpAttempts: 2,
  } };
  return id === 'legacy' ? { ...SAMPLE_REPORT, eligible_for_handoff: false } : report;
};

api.retryReportEvaluation = async (_id, unfinishedOnly) => {
  window.retries.push(unfinishedOnly);
  throw { response: { status: 409 } };
};

// A fresh export read finds an older selection no longer eligible.
api.getReportsBatch = async () => [{ ...briefingFixture(), id: 'approved' }];

api.getSearchFilters = async () => ({
  threat_types: [], categories: [], tags: [], quality_range: { min: 0, max: 5 }, date_range_options: [],
});
api.searchReports = async (filters, page = 1) => {
  const name = filters.query ?? String(filters.date_range_days ?? 'Original');
  if (name !== 'Original' && page === 1) {
    const failed = await new Promise<boolean>((resolve) => pending.set(name, resolve));
    if (failed) throw new Error('Scope unavailable');
  }
  return {
    reports: [{ ...SAMPLE_REPORT, id: name, tool_name: name + ' report' }],
    pagination: { page, total: 42, pages: 3, limit: 20 },
  };
};

// Release each request independently so the tests can exercise out-of-order responses.
Object.assign(window, { pending });
function Workspace() {
  const [params, setParams] = useState(new URLSearchParams(location.search));
  const [router] = useState(() => ({
    back() {}, forward() {}, refresh() {}, push() {}, prefetch() {},
    replace(url: string) {
      if (url.startsWith('/auth/signin?')) history.replaceState(null, '', url);
      else setParams(new URL(url, location.href).searchParams);
    },
    bfcacheId: 'test',
  }));
  return (
    <AppRouterContext.Provider value={router}>
      <PathnameContext.Provider value={location.pathname}>
        <SearchParamsContext.Provider value={params}>
          <AuthContext.Provider value={auth}>
            <QueryClientProvider client={client}>
              <Navigation />
              {location.pathname === '/' && <Landing />}
              {location.pathname.startsWith('/reports/') && (
                <PathParamsContext.Provider value={{ id: location.pathname.split('/')[2] }}>
                  <ReportDetailPage />
                </PathParamsContext.Provider>
              )}
              {location.pathname === '/reports' && <ReportsPage />}
              {location.pathname === '/export' && <ExportPage />}
              {location.pathname === '/sample' && <SampleReport />}
              {location.pathname === '/sandbox' && <LocalSandboxPage />}
              {location.pathname === '/generate' && <GeneratePage />}
            </QueryClientProvider>
          </AuthContext.Provider>
        </SearchParamsContext.Provider>
      </PathnameContext.Provider>
    </AppRouterContext.Provider>
  );
}

createRoot(document.getElementById('root')!).render(
  location.pathname === '/detail'
    ? <ReportNarrative markdown={'~~~text\n' + 'item-'.repeat(50) + 'END\n~~~\n\n[Source](https://example.org)'} />
    : <Workspace />,
);
