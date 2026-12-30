import assert from 'node:assert/strict';
import test from 'node:test';

import { ExportHandoffEligibilityError, SentrySearchAPI } from '../src/lib/api';
import type { ExportConfig, ReportDetail } from '../src/lib/api-contracts';
import { buildReportExport } from '../src/lib/report-export';
import { SAMPLE_REPORT } from '../src/lib/sample-report';
import {
  EVALUATION_SCHEMA_VERSION,
  SOURCE_LEADS_SCHEMA_VERSION as CANONICAL_SOURCE_LEADS_SCHEMA_VERSION,
} from '../src/lib/schema-versions';
import {
  buildClientSourceLeadsPackage,
  FALLBACK_REMEDIATION_HINT,
  getRemediationHintForCheck,
  renderSourceLeadsMarkdown,
  SOURCE_LEADS_EPISTEMIC_NOTICE,
  SOURCE_LEADS_SCHEMA_NAME,
  SOURCE_LEADS_SCHEMA_VERSION,
} from '../src/lib/source-leads';

const config: ExportConfig = {
  format: 'csv',
  include_content: false,
  include_metadata: false,
  include_tags: false,
  include_sources: false,
};

function makeEligibleReport(id: string, overrides: Partial<ReportDetail> = {}): ReportDetail {
  return {
    ...SAMPLE_REPORT,
    id,
    tool_name: `Tool ${id}`,
    eligible_for_handoff: true,
    ...overrides,
  };
}

for (const name of ['=Example', '+Example', '-Example', '@Example', '  =Example', '\tExample', '\rExample', '\nExample']) {
  test(`CSV exports treat ${JSON.stringify(name)} as literal cell text`, () => {
    const csv = buildReportExport([{ ...SAMPLE_REPORT, tool_name: name }], config);
    assert.equal(csv, `"id","tool_name"\n"${SAMPLE_REPORT.id}","'${name}"`);
  });
}

test('CSV literal protection preserves ordinary text and CSV escaping', () => {
  const csv = buildReportExport([{ ...SAMPLE_REPORT, tool_name: 'Example, "Edition"' }], config);
  assert.equal(csv, `"id","tool_name"\n"${SAMPLE_REPORT.id}","Example, ""Edition"""`);
  assert.equal(buildReportExport([], config), 'id,tool_name\n');
});

test('Markdown keeps each report and portable citations before its own metadata and source list', () => {
  const reports = ['A', 'B'].map(id => makeEligibleReport(id, {
    markdown_content: `# Threat Intelligence Profile: Tool ${id}\n\n## Tool Overview\n\nFinding ${id} [S1](#source-S1)`,
  }));
  const markdown = buildReportExport(reports, {
    ...config, format: 'markdown', include_content: true, include_metadata: true, include_sources: true,
  });
  for (const id of ['A', 'B']) {
    const title = markdown.indexOf(`## Tool ${id}\n`);
    const claim = markdown.indexOf(`Finding ${id} [S1](<https://`);
    const metadata = markdown.indexOf(`- **id:** ${id}\n`);
    const sources = markdown.indexOf('- **web sources:**', title);
    assert.ok(title >= 0 && title < claim && claim < metadata && metadata < sources);
    assert.equal(markdown.match(new RegExp(`^#+ .*Tool ${id}$`, 'gm'))?.length, 1);
  }
  assert.ok(markdown.indexOf('- **web sources:**') < markdown.indexOf('## Tool B'));
  assert.match(buildReportExport(reports, { ...config, format: 'markdown' }), /## Tool A\n\n- \*\*id:\*\* A/);
});

test('Markdown keeps indentation after the report title and retains distinct headings', () => {
  const markdown = buildReportExport([
    makeEligibleReport('A', { markdown_content: '# Tool A\n\n    timestamp' }),
    makeEligibleReport('B', { markdown_content: '# Research notes\n\nObservations' }),
  ], { ...config, format: 'markdown', include_content: true });
  assert.match(markdown, /## Tool A\n\n    timestamp/);
  assert.match(markdown, /## Tool B\n\n# Research notes/);
});

test('JSON exports preserve report text verbatim', () => {
  const result = JSON.parse(buildReportExport([{ ...SAMPLE_REPORT, tool_name: '+Example' }], { ...config, format: 'json' }));
  assert.deepEqual(result.reports, [{ id: SAMPLE_REPORT.id, tool_name: '+Example' }]);
});

test('metadata exports include binary evaluation verdict and check counts in JSON and CSV', () => {
  const metadataConfig: ExportConfig = { ...config, include_metadata: true };
  const binaryReport = {
    ...SAMPLE_REPORT,
    evaluation_verdict: 'pass' as const,
    evaluation_schema_version: 2,
    checks_passed: 28,
    checks_total: 28,
    blocking_failures: 0,
    advisory_failures: 0,
    quality_score: null,
  };

  const jsonExport = JSON.parse(buildReportExport([binaryReport], { ...metadataConfig, format: 'json' }));
  const record = jsonExport.reports[0];
  assert.equal(record.evaluation_verdict, 'pass');
  assert.equal(record.evaluation_schema_version, 2);
  assert.equal(record.checks_passed, 28);
  assert.equal(record.checks_total, 28);
  assert.equal(record.blocking_failures, 0);
  assert.equal(record.advisory_failures, 0);
  assert.equal(record.quality_score, null);

  const csvExport = buildReportExport([binaryReport], metadataConfig);
  const [headerLine, rowLine] = csvExport.split('\n');
  assert.match(headerLine, /"evaluation_verdict"/);
  assert.match(headerLine, /"evaluation_schema_version"/);
  assert.match(headerLine, /"checks_passed"/);
  assert.match(headerLine, /"checks_total"/);
  assert.match(headerLine, /"blocking_failures"/);
  assert.match(headerLine, /"advisory_failures"/);
  assert.match(rowLine, /"pass","2","28","28","0","0"/);
});

test('getReportsBatch normalizes returned reports and skips empty requests', async () => {
  const requests: Array<{ method?: string; url?: string; data?: unknown }> = [];
  const client = new SentrySearchAPI({
    adapter: async (req) => {
      requests.push({ method: req.method, url: req.url, data: req.data ? JSON.parse(String(req.data)) : undefined });
      return {
        data: {
          reports: [
            {
              id: 'rep-1',
              tool_name: 'Sparse Report',
              category: 'malware',
              threat_type: 'trojan',
              quality_score: null,
              created_at: '2026-08-15T12:00:00Z',
              processing_time_ms: 500,
              status: 'completed',
              eligible_for_handoff: true,
            },
            {
              id: 'rep-v2',
              tool_name: 'Binary Evaluated Report',
              category: 'malware',
              threat_type: 'trojan',
              quality_score: null,
              quality_assessment: { evaluation_schema_version: 2, verdict: 'pass' },
              created_at: '2026-08-15T12:00:00Z',
              processing_time_ms: 500,
              status: 'completed',
              eligible_for_handoff: true,
            },
          ],
        },
        status: 200,
        statusText: 'OK',
        headers: {},
        config: req,
      };
    },
  });

  assert.deepEqual(await client.getReportsBatch([], true), []);
  assert.equal(requests.length, 0);

  const reports = await client.getReportsBatch(['rep-1', 'rep-v2'], false);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].method, 'post');
  assert.equal(requests[0].url, '/api/reports/batch');
  assert.deepEqual(requests[0].data, { report_ids: ['rep-1', 'rep-v2'], include_content: false });
  assert.equal(reports.length, 2);
  assert.equal(reports[0].evaluation_verdict, 'unrecorded');
  assert.equal(reports[0].evaluation_status, 'unrecorded');
  assert.equal(reports[0].review_status, 'needs_evaluation');
  assert.equal(reports[0].analyst_disposition, 'unreviewed');
  assert.deepEqual(reports[0].web_sources, []);
  assert.equal(reports[1].evaluation_verdict, 'pass');
  assert.equal(reports[1].evaluation_status, 'completed');
  assert.equal(reports[1].review_status, 'reviewable');
  assert.deepEqual(reports[0].search_tags, []);
  assert.deepEqual(reports[0].claim_attributions, []);
  assert.deepEqual(reports[0].disposition_history, []);
});

test('exportReports fetches 150 selected reports in 2 batch requests without per-report GETs', async () => {
  const batchChunks: string[][] = [];
  const getUrls: string[] = [];
  const ids = Array.from({ length: 150 }, (_, index) => `rep-${index + 1}`);
  const omittedPolicyId = 'rep-42';

  const client = new SentrySearchAPI({
    adapter: async (req) => {
      if (req.method === 'get') {
        getUrls.push(String(req.url));
        throw new Error(`Unexpected GET request: ${req.url}`);
      }
      if (req.method === 'post' && req.url === '/api/reports/batch') {
        const body = JSON.parse(String(req.data)) as { report_ids: string[]; include_content: boolean };
        assert.equal(body.include_content, true);
        batchChunks.push(body.report_ids);
        return {
          data: {
            reports: body.report_ids
              .filter((id) => id !== omittedPolicyId)
              .map((id) => makeEligibleReport(id)),
          },
          status: 200,
          statusText: 'OK',
          headers: {},
          config: req,
        };
      }
      throw new Error(`Unexpected request: ${req.method} ${req.url}`);
    },
  });

  const exported = await client.exportReports({
    ...config,
    format: 'json',
    include_content: true,
    selected_reports: [...ids, 'rep-1', 'rep-2'],
  });

  assert.deepEqual(getUrls, []);
  assert.deepEqual(batchChunks.map((chunk) => chunk.length), [100, 50]);
  const parsed = JSON.parse(exported) as { reports: Array<{ id: string }> };
  assert.equal(parsed.reports.length, 149);
  assert.ok(!parsed.reports.some((report) => report.id === omittedPolicyId));
});

test('exportReports preserves ExportHandoffEligibilityError on ineligible batched reports', async () => {
  const client = new SentrySearchAPI({
    adapter: async (req) => {
      const body = JSON.parse(String(req.data)) as { report_ids: string[] };
      return {
        data: {
          reports: body.report_ids.map((id, idx) =>
            makeEligibleReport(id, { eligible_for_handoff: idx === 0 }),
          ),
        },
        status: 200,
        statusText: 'OK',
        headers: {},
        config: req,
      };
    },
  });

  await assert.rejects(
    () =>
      client.exportReports({
        ...config,
        format: 'json',
        include_content: true,
        selected_reports: ['rep-1', 'rep-2', 'rep-3'],
      }),
    (error: unknown) => {
      assert.ok(error instanceof ExportHandoffEligibilityError);
      assert.equal(error.blockedCount, 2);
      return true;
    },
  );
});

test('exportReports paginates search and fetches 150 matching details in 2 batch requests', async () => {
  const batchChunks: string[][] = [];
  const searchPages: number[] = [];

  const client = new SentrySearchAPI({
    adapter: async (req) => {
      if (req.method === 'post' && String(req.url).startsWith('/api/search?')) {
        const searchBody = JSON.parse(String(req.data)) as { evaluation_verdicts?: string[] };
        assert.deepEqual(searchBody.evaluation_verdicts, ['pass']);
        const page = Number(new URL(`http://test.local${req.url}`).searchParams.get('page'));
        searchPages.push(page);
        const start = (page - 1) * 100;
        const count = page === 1 ? 100 : 50;
        const summaries = Array.from({ length: count }, (_, idx) =>
          makeEligibleReport(`search-${start + idx + 1}`),
        );
        return {
          data: {
            reports: summaries,
            pagination: { page, limit: 100, total: 150, pages: 2 },
          },
          status: 200,
          statusText: 'OK',
          headers: {},
          config: req,
        };
      }
      if (req.method === 'post' && req.url === '/api/reports/batch') {
        const body = JSON.parse(String(req.data)) as { report_ids: string[]; include_content: boolean };
        assert.equal(body.include_content, false);
        batchChunks.push(body.report_ids);
        return {
          data: {
            reports: body.report_ids.map((id) => makeEligibleReport(id)),
          },
          status: 200,
          statusText: 'OK',
          headers: {},
          config: req,
        };
      }
      throw new Error(`Unexpected request: ${req.method} ${req.url}`);
    },
  });

  const exported = await client.exportReports({
    ...config,
    format: 'json',
    include_sources: true,
    evaluation_verdicts: ['pass'],
    max_reports: 150,
  });

  assert.deepEqual(searchPages, [1, 2]);
  assert.deepEqual(batchChunks.map((chunk) => chunk.length), [100, 50]);
  const parsed = JSON.parse(exported) as { reports: Array<{ id: string }> };
  assert.equal(parsed.reports.length, 150);
  assert.equal(parsed.reports[0].id, 'search-1');
  assert.equal(parsed.reports[149].id, 'search-150');
});

test('buildClientSourceLeadsPackage and renderSourceLeadsMarkdown omit key_findings and narrative claims', () => {
  const blockedReport: ReportDetail = {
    ...SAMPLE_REPORT,
    id: 'rep-blocked-leads',
    tool_name: 'IIS RCE Example',
    eligible_for_handoff: false,
    evaluation_verdict: 'fail',
    review_status: 'needs_attention',
    evidence_admissibility_status: 'blocked',
    markdown_content: '# Unsafe\n\nUNVERIFIED_NARRATIVE_BODY 198.51.100.87',
    web_sources: [
      {
        source_id: 'S1',
        title: 'Vendor Security Bulletin',
        url: 'https://vendor.example.org/advisories/2026-01#overview',
        domain: 'vendor.example.org',
        access_date: '2026-08-20',
        relevance_score: '0.95',
        content_type: 'Advisory',
        key_findings: 'SECRET_KEY_FINDINGS_MUST_NOT_LEAK',
        evidence_purpose: 'operational',
      },
      {
        source_id: 'S2',
        title: 'Duplicate fragment URL',
        url: 'https://vendor.example.org/advisories/2026-01#mitigation',
        domain: 'vendor.example.org',
        access_date: '2026-08-20',
        relevance_score: '0.90',
        content_type: 'Advisory',
        key_findings: 'DUPLICATE_FINDING',
      },
      {
        source_id: 'S3',
        title: 'Unsafe script URI',
        url: 'javascript:alert(1)',
        domain: 'invalid',
        access_date: '2026-08-20',
        relevance_score: '0.1',
        content_type: 'Invalid',
        key_findings: 'SHOULD_DROP',
      },
    ],
    quality_assessment: {
      evaluation_schema_version: 2,
      verdict: 'fail',
      section_validations: {
        detectionAndMitigation: {
          section: 'detectionAndMitigation',
          was_evaluated: true,
          verdict: 'fail',
          checks: [
            {
              check_id: 'ioc_validity',
              label: 'Well-formed IOCs',
              severity: 'blocking',
              source: 'deterministic',
              passed: false,
              finding: 'RAW_EVALUATOR_PROSE_MUST_NOT_LEAK',
            },
            {
              check_id: 'custom_unmapped_check',
              label: 'Custom Check',
              severity: 'advisory',
              source: 'judge',
              passed: false,
              finding: 'MORE_UNVERIFIED_PROSE',
            },
          ],
        },
      },
    },
  };

  const pkg = buildClientSourceLeadsPackage(blockedReport);
  assert.equal(pkg.schema, SOURCE_LEADS_SCHEMA_NAME);
  assert.equal(pkg.schema_version, SOURCE_LEADS_SCHEMA_VERSION);
  assert.equal(pkg.eligible_for_handoff, false);
  assert.equal(pkg.epistemic_notice, SOURCE_LEADS_EPISTEMIC_NOTICE);
  assert.equal(pkg.sources.length, 1);
  assert.equal(pkg.sources[0].url, 'https://vendor.example.org/advisories/2026-01');
  assert.equal(pkg.sources[0].evidence_role, 'operational');
  assert.equal('key_findings' in (pkg.sources[0] as unknown as Record<string, unknown>), false);
  assert.equal(getRemediationHintForCheck('custom_unmapped_check'), FALLBACK_REMEDIATION_HINT);

  for (const [verdict, advice] of [
    ['private-context', /private network addresses/],
    ['documentation', /documentation-only IP ranges/],
    ['special-use', /special-use network addresses/],
  ] as const) {
    assert.match(getRemediationHintForCheck(`indicator.ip-${verdict}`), advice);
    assert.match(getRemediationHintForCheck(`indicator.url-host-ip-${verdict}`), advice);
  }
  assert.ok(pkg.failed_checks.some((item) => item.check_id === 'ioc_validity' && item.severity === 'blocking'));

  const serializedJson = JSON.stringify(pkg);
  const markdown = renderSourceLeadsMarkdown(pkg);
  assert.match(markdown, /# Source Leads: IIS RCE Example/);
  assert.match(markdown, /## Gate Remediation Guidance/);
  assert.match(markdown, /https:\/\/vendor\.example\.org\/advisories\/2026-01/);
  for (const forbidden of [
    'SECRET_KEY_FINDINGS_MUST_NOT_LEAK',
    'UNVERIFIED_NARRATIVE_BODY',
    'RAW_EVALUATOR_PROSE_MUST_NOT_LEAK',
    '198.51.100.87',
    'javascript:',
  ]) {
    assert.equal(serializedJson.includes(forbidden), false, `JSON leaked ${forbidden}`);
    assert.equal(markdown.includes(forbidden), false, `Markdown leaked ${forbidden}`);
  }
});

test('getReportSourceLeads calls the dedicated claims-free backend endpoint', async () => {
  const requests: Array<{ method?: string; url?: string }> = [];
  const client = new SentrySearchAPI({
    adapter: async (req) => {
      requests.push({ method: req.method, url: req.url });
      return {
        data: buildClientSourceLeadsPackage({ ...SAMPLE_REPORT, id: 'rep-leads-99' }),
        status: 200,
        statusText: 'OK',
        headers: {},
        config: req,
      };
    },
  });

  const leads = await client.getReportSourceLeads('rep-leads-99');
  assert.deepEqual(requests, [{ method: 'get', url: '/api/reports/rep-leads-99/source-leads' }]);
  assert.equal(leads.schema, SOURCE_LEADS_SCHEMA_NAME);
  assert.equal(leads.report_id, 'rep-leads-99');
});

test('schema-versions module pins evaluation and source-leads envelope versions', () => {
  assert.equal(EVALUATION_SCHEMA_VERSION, 2);
  assert.equal(CANONICAL_SOURCE_LEADS_SCHEMA_VERSION, 1);
});
