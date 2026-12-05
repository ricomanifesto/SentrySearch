import assert from 'node:assert/strict';
import test from 'node:test';

import type { ExportConfig } from '../src/lib/api-contracts';
import { buildReportExport } from '../src/lib/report-export';
import { SAMPLE_REPORT } from '../src/lib/sample-report';

const config: ExportConfig = {
  format: 'csv',
  include_content: false,
  include_metadata: false,
  include_tags: false,
  include_sources: false,
};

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

test('JSON exports preserve report text verbatim', () => {
  const result = JSON.parse(buildReportExport([{ ...SAMPLE_REPORT, tool_name: '+Example' }], { ...config, format: 'json' }));
  assert.equal(result.reports[0].tool_name, '+Example');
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
