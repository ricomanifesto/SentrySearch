import assert from 'node:assert/strict';
import test from 'node:test';
import { renderToStaticMarkup } from 'react-dom/server';
import { ExecutiveBriefing } from '../src/components/report/executive-briefing';
import { briefingClaim, briefingFixture } from './briefing-fixture';

test('conflicts pair citations and malformed capture dates never appear as historical events', () => {
  const report = briefingFixture();
  report.web_sources[0].evidence_snapshot_captured_at = '2026-02-30T13:56:00Z';
  report.web_sources[1].evidence_snapshot_captured_at = '1';
  report.claim_attributions = [
    briefingClaim('Export is available.', ['S1']),
    briefingClaim('Export is not available.', ['S2']),
  ];
  const html = renderToStaticMarkup(<ExecutiveBriefing report={report} />);
  assert.match(
    html,
    /Conflicting evidence[\s\S]+Export is available\.[\s\S]+#source-S1[\s\S]+Export is not available\.[\s\S]+#source-S2/,
  );
  assert.match(html, /Undated/);
  assert.doesNotMatch(html, /<time\b/);
});

test('key judgments and conflict pairs preserve internal whitespace and display repeated source passages', () => {
  const report = briefingFixture();
  const first = briefingClaim('Audit  Log is present.');
  const repeated = briefingClaim(first.claim);
  repeated.supporting_evidence![0].excerpt = 'Audit  Log is not present!';
  report.claim_attributions = [
    first,
    repeated,
    briefingClaim('Audit  Log is not present.', ['S2']),
    briefingClaim('Audit Log is present.', ['S3']),
  ];
  const html = renderToStaticMarkup(<ExecutiveBriefing report={report} />);
  assert.equal(html.match(/<p [^>]*whitespace-pre-wrap[^>]*>Audit  Log is present\./g)?.length, 2);
  assert.match(html, /<p [^>]*whitespace-pre-wrap[^>]*>Audit Log is present\./);
  assert.match(html, /View excerpts \(2\)/);
  assert.match(html, /<blockquote[^>]*>Audit  Log is present\.<\/blockquote>/);
  assert.match(html, /<blockquote[^>]*>Audit  Log is not present!<\/blockquote>/);
});
