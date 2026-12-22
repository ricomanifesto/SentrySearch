import assert from 'node:assert/strict';
import test from 'node:test';
import { renderToStaticMarkup } from 'react-dom/server';
import { ExecutiveBriefing } from '../src/components/report/executive-briefing';
import { SourceEvidence } from '../src/components/report/source-evidence';
import { buildReportBriefing, sourceSummaries } from '../src/lib/report-briefing';
import { briefingClaim, briefingFixture } from './briefing-fixture';

test('conflicts pair citations and malformed capture dates never appear as historical events', () => {
  const report = briefingFixture();
  report.web_sources[0].evidence_snapshot_captured_at = '2026-02-30T13:56:00Z';
  report.web_sources[1].evidence_snapshot_captured_at = '1';
  report.claim_attributions = [
    briefingClaim('Export is available.', ['S1']),
    briefingClaim('Export is not available.', ['S2']),
  ];
  const html = renderToStaticMarkup(<ExecutiveBriefing briefing={buildReportBriefing(report)} />);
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
  const html = renderToStaticMarkup(<ExecutiveBriefing briefing={buildReportBriefing(report)} />);
  assert.equal(html.match(/<p [^>]*whitespace-pre-wrap[^>]*>Audit  Log is present\./g)?.length, 2);
  assert.match(html, /<p [^>]*whitespace-pre-wrap[^>]*>Audit Log is present\./);
  assert.match(html, /View excerpts \(2\)/);
  assert.match(html, /<blockquote[^>]*>Audit  Log is present\.<\/blockquote>/);
  assert.match(html, /<blockquote[^>]*>Audit  Log is not present!<\/blockquote>/);
});

test('missing source notes use only distinct, intact passages from the same admitted source', () => {
  const report = briefingFixture();
  report.web_sources[0].key_findings = ' ';
  report.web_sources[1].key_findings = '';
  const claim = briefingClaim('The archive was sealed by Firgrove.');
  const excerpt = 'The recorded seal is intact.';
  claim.supporting_evidence![0].excerpt = excerpt;
  report.claim_attributions = [claim, claim];
  const render = () =>
    renderToStaticMarkup(
      <SourceEvidence
        sources={report.web_sources}
        attributionVersion={report.claim_attribution_version}
        attributionStatus={report.claim_attribution_status}
        evidenceAdmissibility={report.evidence_admissibility}
        summaries={sourceSummaries(buildReportBriefing(report).findings)}
      />,
    );
  const html = render();
  assert.equal(html.split(excerpt).length, 2);
  assert.doesNotMatch(html, /Firgrove/);
  assert.match(html, /No linked passage/);
  assert.equal(report.web_sources[0].key_findings, ' ');
  report.web_sources[0].evidence_snapshot_sha256 = '9'.repeat(64);
  assert.ok(!render().includes(excerpt));
  assert.doesNotMatch(render(), /Captured content verified|Every stored high-risk field item/);
  report.web_sources[0].evidence_snapshot_sha256 = '1'.repeat(64);
  report.claim_attribution_status = 'legacy';
  assert.ok(!render().includes(excerpt));
});

test('older summary placeholders use bounded excerpts, preserving real saved notes', () => {
  const report = briefingFixture();
  report.web_sources[0].key_findings = 'No separate finding summary recorded';
  report.web_sources[1].key_findings = 'No findings recorded';
  report.web_sources[2].key_findings = 'Field notes from the archive.';
  report.claim_attributions = [
    briefingClaim('The gate is sealed.'),
    briefingClaim('The gate is sealed. A record is available.'),
    briefingClaim('B'.repeat(601)),
    briefingClaim('The ledger was closed.'),
    briefingClaim('The seal is intact.', ['S2']),
  ];
  const summaries = sourceSummaries(buildReportBriefing(report).findings);
  assert.equal(
    summaries.get('S1'),
    'The gate is sealed. A record is available. … The ledger was closed.',
  );
  const html = renderToStaticMarkup(
    <SourceEvidence sources={report.web_sources} summaries={summaries} />,
  );
  assert.ok(html.includes(summaries.get('S1')!));
  assert.match(html, /The seal is intact/);
  assert.match(html, /Field notes from the archive/);
  assert.doesNotMatch(html, /No (separate finding summary|findings) recorded/);
});
