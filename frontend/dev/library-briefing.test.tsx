import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AuthContext } from '../src/contexts/auth-context';
import type { ReportDetail } from '../src/lib/api-contracts';
import { buildReportBriefing } from '../src/lib/report-briefing';
import { loadBriefings } from '../src/lib/library-briefing';
import { briefingDocument } from '../src/lib/briefing-document';
import { ExecutiveBriefing } from '../src/components/report/executive-briefing';
import { Comparison, ReportComparison } from '../src/components/report/report-comparison';
import { briefingClaim, briefingFixture } from './briefing-fixture';

function saved(id: string, days = 13): ReportDetail {
  return {
    ...briefingFixture(),
    id,
    created_at: `2026-08-${days}T12:00:00.000Z`,
    review_status: 'reviewable',
    analyst_disposition: 'accepted',
    eligible_for_acceptance: true,
    eligible_for_handoff: true,
  };
}

function load(selection: ReportDetail[], batch = selection, user = () => 'reader') {
  return loadBriefings(
    {
      getActiveUserId: user,
      getReportsBatch: async (ids, content) => {
        assert.deepEqual(
          ids,
          selection.map((item) => item.id),
        );
        assert.equal(content, true);
        return batch;
      },
    },
    'reader',
    selection,
    selection.length === 1 ? 'handoff' : 'comparison',
  );
}

test('matching a batch requires unique, current, eligible reports and the same session', async () => {
  const a = saved('one');
  const b = saved('two');
  const changed = { ...b, evaluated_at: '2026-08-14T11:11:11Z' };
  for (const batch of [[], [a], [a, a], [a, saved('three')], [a, b, b], [a, changed]]) {
    await assert.rejects(load([a, b], batch));
  }
  await assert.rejects(load([a, a]));
  let user = 'reader';
  const pending = load([a], [a], () => user);
  user = 'other';
  await assert.rejects(pending);
  await assert.rejects(load([a, b], [a, b], () => 'other'));
  for (const patch of [
    { status: 'failed' },
    { claim_attributions: [] },
    { created_at: 'unknown' },
    { blocking_failures: 1 },
    { evidence_admissibility_status: 'blocked' },
    { analyst_disposition: 'rejected' },
    { id: '../other' },
  ] as Partial<ReportDetail>[]) {
    const stale = { ...a, ...patch };
    await assert.rejects(load([stale]));
    await assert.rejects(load([stale, b]));
  }
  await assert.rejects(load([a], [{ ...a, eligible_for_handoff: false }]));
  const draft: ReportDetail = {
    ...b,
    analyst_disposition: 'unreviewed',
    eligible_for_handoff: false,
  };
  await assert.rejects(load([draft]));
  assert.equal((await load([a, draft])).length, 2);
});

test('both formats preserve cited decisions, dates and provenance, escape text and omit raw fields', async () => {
  const record = saved('one');
  record.tool_name = 'Archive </title><img src=x>';
  record.markdown_content = 'Full narrative should stay private.';
  const [summary] = await load([record]);
  for (const format of ['slides', 'executive'] as const) {
    const html = briefingDocument(summary, format);
    assert.match(html, /&lt;img src=x&gt;/);
    assert.doesNotMatch(html, /<img|Full narrative should stay private/);
    assert.match(html, /2026-08-13/);
    assert.match(html, /2026-07-16/);
    assert.match(html, /https:\/\/lab.example\/archive/);
    assert.match(html, /@media print/);
    const opening = html.split('</section>')[0];
    assert.ok(opening.includes(summary.briefing.judgments[0].claim));
    assert.match(opening, /UTC/);
    assert.match(opening, /cited sources/);
    for (const judgment of summary.briefing.judgments) {
      assert.ok(html.includes(judgment.claim));
      assert.ok(html.includes(judgment.action));
      assert.ok(html.includes(judgment.reason));
      assert.ok(html.includes(judgment.evidence[0].snapshotSha256));
    }
  }
});

test('same target sorts by report date and distinguishes changed sources, new and omitted findings', async () => {
  const later = saved('two');
  const earlier = saved('one', 10);
  earlier.tool_name = '  ARCHIVE   audit ';
  later.claim_attributions = [
    ...later.claim_attributions.slice(1),
    briefingClaim('A second archive is now available.', ['S1']),
  ];
  const hash = 'a'.repeat(64);
  later.web_sources[0].evidence_snapshot_sha256 = hash;
  later.evidence_admissibility!.source_observations[0].snapshot_sha256 = hash;
  for (const claim of later.claim_attributions) {
    for (const item of claim.supporting_evidence ?? []) {
      if (item.source_id === 'S1') item.snapshot_sha256 = hash;
    }
  }
  const reports = await load([later, earlier], [earlier, later]);
  const html = renderToStaticMarkup(<Comparison reports={reports} />);
  assert.ok(html.indexOf('/reports/one') < html.indexOf('/reports/two'));
  assert.match(html, /Earlier only/);
  assert.match(html, /Later only/);
  assert.match(html, /resolution is unknown/i);
  assert.match(html, /Snapshot changed/);
  assert.match(html, /2026-07-16/);
  assert.match(html, /Capture date unknown/);
  assert.match(html, /second archive/);
  assert.match(html, /href="https:\/\/lab.example\/archive"/);
});

test('different targets and tied dates never imply chronology', async () => {
  const a = saved('one');
  const b = saved('two');
  for (const other of [b, { ...saved('three', 11), tool_name: 'Other target' }]) {
    const reports = await load([a, other], [other, a]);
    const html = renderToStaticMarkup(<Comparison reports={reports} />);
    assert.match(html, /Both reports/);
    assert.match(html, /https:\/\/review.example\/archive/);
    assert.doesNotMatch(html, /Earlier only|Later only|What changed/);
  }
});

test('one finding and one source remain singular and conflicting snapshots stay visible', async () => {
  const report = saved('single');
  report.claim_attributions = [briefingClaim('One event is recorded.')];
  const [one] = await load([report]);
  assert.match(briefingDocument(one, 'slides'), /1 key finding · 1 cited source</);
  report.claim_attributions.push(briefingClaim('One event is not recorded.', ['S2']));
  const [conflict] = await load([report]);
  assert.match(briefingDocument(conflict, 'executive'), /1 conflicting pair requires review/);
});

test('support belongs to one finding even when sources swap between otherwise identical claims', async () => {
  const earlier = saved('first', 10);
  const later = saved('last');
  earlier.claim_attributions = [
    briefingClaim('Archive opened.', ['S1']),
    briefingClaim('Archive closed.', ['S2']),
  ];
  later.claim_attributions = [
    briefingClaim('Archive opened.', ['S2']),
    briefingClaim('Archive closed.', ['S1']),
  ];
  const reports = await load([earlier, later]);
  const html = renderToStaticMarkup(<Comparison reports={reports} />);
  assert.doesNotMatch(html, /Same snapshot/);
  assert.equal(html.match(/Earlier support only/g)?.length, 2);
  assert.equal(html.match(/Later support only/g)?.length, 2);
  assert.match(html, /resolution is unknown/);
});

test('distinguishes an excerpt change from a missing source on a matching finding', async () => {
  const earlier = saved('first', 10);
  const later = saved('last');
  earlier.claim_attributions = [briefingClaim('Archive opened.', ['S1', 'S2'])];
  later.claim_attributions = [briefingClaim('Archive opened.', ['S1'])];
  later.claim_attributions[0].supporting_evidence![0].excerpt =
    'Archive opened. A copy was retained.';
  const reports = await load([later, earlier]);
  const html = renderToStaticMarkup(<Comparison reports={reports} />);
  assert.match(html, /Same snapshot, different excerpt/);
  assert.match(html, /Earlier support only/);
  assert.match(html, /Confidence differs/);
  assert.doesNotMatch(html, /Snapshot changed/);
});

test('comparison preserves case and repeated spaces inside a quoted path', async () => {
  const earlier = saved('first', 10);
  const later = saved('last');
  earlier.claim_attributions = [
    briefingClaim('Archive path "/Logs/A B".'),
    briefingClaim('Archive path "/Logs/A  B".'),
    briefingClaim('Archive path "/logs/A B".'),
  ];
  later.claim_attributions = [briefingClaim('  Archive path "/Logs/A B".  ')];
  const reports = await load([earlier, later]);
  const html = renderToStaticMarkup(<Comparison reports={reports} />);
  assert.equal(html.match(/Earlier only/g)?.length, 2);
  assert.equal(html.match(/Both reports/g)?.length, 2);
});

test('briefs and comparisons preserve quoted whitespace and all excerpts sharing one source', async () => {
  const earlier = saved('first', 10);
  const later = saved('last');
  const first = briefingClaim('Check "Audit  Log".');
  const repeated = briefingClaim(first.claim);
  const distinct = briefingClaim('Check "Audit Log".');
  first.supporting_evidence![0].excerpt = 'First note about "Audit  Log".';
  repeated.supporting_evidence![0].excerpt = 'Second note about "Audit  Log".';
  distinct.supporting_evidence![0].excerpt = 'Separate note about "Audit Log".';
  earlier.claim_attributions = [first, repeated, distinct];
  later.claim_attributions = [first];
  const reports = await load([earlier, later]);
  const comparison = renderToStaticMarkup(<Comparison reports={reports} />);
  for (const format of ['slides', 'executive'] as const) {
    const html = briefingDocument(reports[0], format);
    assert.match(html, /h2,blockquote\{white-space:pre-wrap/);
    assert.match(html, /2 key findings · 1 cited source/);
    assert.match(html, /3 excerpts/);
    assert.equal(html.match(/<blockquote>/g)?.length, 3);
    for (const claim of earlier.claim_attributions) {
      const excerpt = claim.supporting_evidence![0].excerpt.replaceAll('"', '&quot;');
      assert.ok(html.includes(excerpt));
      assert.ok(comparison.includes('<blockquote class="whitespace-pre-wrap">' + excerpt));
    }
  }
  assert.match(comparison, /Same snapshot and excerpt/);
  assert.match(comparison, /Same snapshot, different excerpt/);
});

test('reader, comparison and print or slide headings do not turn suggested checks into events', async () => {
  const report = saved('first');
  const entry = briefingClaim('A new seal was observed.', ['S1', 'S2'], 'detection_indicator');
  entry.supporting_evidence![0].excerpt = 'Monitor the archive for new seals.';
  entry.supporting_evidence![1].excerpt = 'Collect archive logs for review.';
  report.claim_attributions = [entry];
  const other = saved('second');
  other.claim_attributions = [briefingClaim(entry.claim, ['S1'], 'detection_indicator')];
  const [one] = await load([report]);
  const pair = await load([report, other]);
  const compared = renderToStaticMarkup(<Comparison reports={pair} />);
  assert.match(compared, /Suggested check/);
  assert.match(compared, /0 matching findings/);
  for (const html of [
    renderToStaticMarkup(<ExecutiveBriefing briefing={buildReportBriefing(report)} />),
    briefingDocument(one, 'executive'),
    briefingDocument(one, 'slides'),
  ]) {
    assert.match(html, /Suggested check/);
    assert.doesNotMatch(html, /A new seal was observed/);
    assert.match(html, /Collect archive logs/);
  }
  await assert.rejects(load([report], [{ ...report, eligible_for_handoff: false }]));
});

test('material additions are withheld when no single passage supports the details', async () => {
  for (const detail of [
    'on 2025-10-06',
    'by Firgrove',
    'in 42 regions',
    'across all regions',
    'permanently',
  ]) {
    const report = saved('first');
    const entry = briefingClaim('The archive was sealed ' + detail + '.', ['S1', 'S2']);
    entry.supporting_evidence![0].excerpt = 'The archive was sealed.';
    entry.supporting_evidence![1].excerpt = 'A seal was placed on the archive.';
    report.claim_attributions = [entry];
    const [one] = await load([report]);
    const pair = await load([report, saved('second')]);
    for (const html of [
      renderToStaticMarkup(<ExecutiveBriefing briefing={buildReportBriefing(report)} />),
      renderToStaticMarkup(<Comparison reports={pair} />),
      briefingDocument(one, 'executive'),
      briefingDocument(one, 'slides'),
    ]) {
      assert.ok(!html.includes(detail), detail);
      assert.match(html, /unverified details/i);
      assert.match(html, /The archive was sealed\./);
    }
  }
});

test('report advice without a recommendation in the source preserves the observation as a quote', async () => {
  const report = saved('first');
  const entry = briefingClaim(
    'We recommend monitoring archive seals.',
    ['S1'],
    'detection_indicator',
  );
  const observation = 'An archive seal was recorded.';
  entry.supporting_evidence![0].excerpt = observation;
  report.claim_attributions = [entry];
  const [one] = await load([report]);
  const pair = await load([report, saved('second')]);
  for (const html of [
    renderToStaticMarkup(<ExecutiveBriefing briefing={one.briefing} />),
    renderToStaticMarkup(<Comparison reports={pair} />),
    briefingDocument(one, 'executive'),
    briefingDocument(one, 'slides'),
  ]) {
    assert.ok(!html.includes('Suggested check · ' + observation));
    assert.match(html, /report suggests a check/i);
    assert.match(html, /An archive seal was recorded/);
  }
});

test('reader, comparison and both exports distinguish descriptions from observations', async () => {
  const one = saved('first');
  const two = saved('second');
  const description = briefingClaim(
    'Archive log location: /var/log/Audit',
    ['S1'],
    'forensic_artifact',
  );
  const excerpt = 'The Archive log is stored at /var/log/Audit';
  description.supporting_evidence![0].excerpt = excerpt;
  one.claim_attributions = [description, briefingClaim('The archive was sealed.')];
  two.claim_attributions = [briefingClaim('The archive was sealed.')];
  const reports = await load([one, two]);
  for (const html of [
    renderToStaticMarkup(<ExecutiveBriefing briefing={reports[0].briefing} />),
    renderToStaticMarkup(<Comparison reports={reports} />),
    briefingDocument(reports[0], 'executive'),
    briefingDocument(reports[0], 'slides'),
  ]) {
    assert.ok(html.includes('Source description · ' + description.claim));
    assert.ok(html.includes(excerpt));
    assert.match(html, /Reported observation/);
  }
});

test('reopening a saved schema summary shows the quoted fields and excludes added attribution', async () => {
  const report = saved('schema');
  const entry = briefingClaim(
    'North River access logs record client roles such as reader and request modes such as batch.',
    ['S1'],
    'forensic_artifact',
  );
  const source =
    'Records in River access logs include ClientRole = reader, and responses include RequestMode = batch.';
  entry.supporting_evidence![0].excerpt = source;
  report.claim_attributions = [entry];
  const original = structuredClone(report);
  const changed = structuredClone(report);
  changed.claim_attributions[0].claim = entry.claim.replace('reader', 'owner');
  for (const record of [report, changed, report]) {
    const [result] = await load([record]);
    const html = renderToStaticMarkup(<ExecutiveBriefing briefing={result.briefing} />);
    assert.match(html, /Limited confidence/);
    assert.doesNotMatch(html, /North River|Reported observation|Moderate confidence/);
    if (record === changed) {
      assert.ok(html.includes('Unverified details · Source passage · ' + source));
      assert.doesNotMatch(html, /such as owner/);
    } else {
      assert.ok(html.includes('Source description · ' + source));
      assert.match(html, /does not establish.*vendor/);
    }
  }
  assert.deepEqual(report, original);
});

test('ReportComparison stays mounted with disabled submit during background refetch and KPI strips use tabular-nums', () => {
  const reportsPageSource = readFileSync(
    new URL('../src/app/reports/page.tsx', import.meta.url),
    'utf8',
  );
  // Must stay mounted on background refetch (no !isFetching guard, no dataUpdatedAt key).
  assert.doesNotMatch(reportsPageSource, /!isFetching\s*&&[\s\S]*?<ReportComparison/);
  assert.doesNotMatch(reportsPageSource, /dataUpdatedAt/);
  assert.match(reportsPageSource, /<ReportComparison[\s\S]*disabled=\{isPlaceholderData \|\| isFetching\}/);

  // ReportComparison disables Compare selection while disabled={true}.
  const qc = new QueryClient();
  const html = renderToStaticMarkup(
    <QueryClientProvider client={qc}>
      <AuthContext.Provider
        value={{
          user: { id: 'u1' } as never,
          loading: false,
          signUp: async () => ({ error: null }),
          signIn: async () => ({ error: null }),
          requestPasswordReset: async () => ({ error: null }),
          updatePassword: async () => ({ error: null }),
          signOut: async () => ({ error: null }),
        }}
      >
        <ReportComparison reports={[saved('first'), saved('second')]} disabled={true} />
      </AuthContext.Provider>
    </QueryClientProvider>,
  );
  assert.match(html, /<button[^>]*disabled=""[^>]*>Compare selection<\/button>/);

  // Verify tabular-nums on updated live KPI / counter surfaces.
  for (const relPath of [
    '../src/app/analytics/page.tsx',
    '../src/components/dashboard-briefing-signals.tsx',
    '../src/app/reports/page.tsx',
    '../src/components/active-briefing-triage.tsx',
    '../src/app/reports/[id]/page.tsx',
    '../src/components/report/generation-progress.tsx',
  ]) {
    const src = readFileSync(new URL(relPath, import.meta.url), 'utf8');
    assert.match(src, /tabular-nums/, `Expected tabular-nums in ${relPath}`);
  }
});
