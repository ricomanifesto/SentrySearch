import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';

import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

import LocalSandboxPage from '../src/app/sandbox/page';
import { Comparison } from '../src/components/report/report-comparison';
import { SourceEvidence } from '../src/components/report/source-evidence';
import type { ReportDetail } from '../src/lib/api-contracts';
import { canBrief, type LibraryBriefing } from '../src/lib/library-briefing';
import {
  SANDBOX_EXAMPLE_SOURCE_TEXTS,
  applySandboxDisposition,
  createSandboxSeedReports,
  exportSandboxPackage,
} from '../src/lib/local-sandbox-store';
import { buildReportBriefing } from '../src/lib/report-briefing';

const sha256 = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex');

// Every URL and every SHA-256 anywhere in a value, whatever the field is called.
const urlsIn = (value: unknown) => JSON.stringify(value).match(/https?:\/\/[^\s"'<>)\\]+/g) ?? [];
const hashesIn = (value: unknown) => JSON.stringify(value).match(/\b[a-f0-9]{64}\b/gi) ?? [];

function briefings(reports: ReportDetail[]): LibraryBriefing[] {
  return reports
    .filter((report) => canBrief(report, 'comparison'))
    .map((report) => ({ ...report, briefing: buildReportBriefing(report) }));
}

test('every source in the sandbox is an example that cannot be mistaken for a real publisher', () => {
  const reports = createSandboxSeedReports();
  for (const url of urlsIn(reports)) {
    assert.match(new URL(url).hostname, /^example-[a-z-]+\.invalid$/, url);
  }
  for (const report of reports) {
    const sources = [
      ...report.web_sources,
      ...(report.evidence_admissibility?.source_observations ?? []),
    ];
    for (const source of sources) {
      assert.match(source.title, /^Example /, `${report.id}: ${source.title}`);
      assert.equal(source.domain, new URL(source.url).hostname);
    }
  }
  // Notes and narratives must not credit a real advisory or catalog entry either.
  assert.doesNotMatch(
    JSON.stringify(reports),
    /\b(?:AA\d{2}-\d{3}[A-Z]?|S\d{4}|AML\.T\d{4}|MITRE|ATT&CK|CISA|OWASP|Unit 42)\b/,
  );
});

test('every sandbox hash is the SHA-256 of the example text its passages come from', () => {
  const texts = new Map(SANDBOX_EXAMPLE_SOURCE_TEXTS.map((text) => [sha256(text), text]));
  const reports = createSandboxSeedReports();
  assert.ok(hashesIn(reports).length > 0);
  for (const hash of hashesIn(reports)) assert.ok(texts.has(hash), hash);

  let passages = 0;
  for (const report of reports) {
    for (const source of report.web_sources) {
      assert.equal(
        source.evidence_snapshot_status === 'captured',
        Boolean(source.evidence_snapshot_sha256),
        `${report.id} ${source.source_id}`,
      );
    }
    for (const claim of report.claim_attributions) {
      for (const support of claim.supporting_evidence ?? []) {
        assert.ok(texts.get(support.snapshot_sha256)?.includes(support.excerpt), support.excerpt);
        passages += 1;
      }
    }
  }
  assert.ok(passages >= 9);
});

test('the comparison uses the recorded example evidence for all four eligible profiles', () => {
  const eligible = briefings(createSandboxSeedReports());
  assert.deepEqual(
    eligible.map((report) => [report.id, report.briefing.findings.length]),
    [
      ['sandbox-sliver-c2', 2],
      ['sandbox-oktos-agentic-c2', 4],
      ['sandbox-brute-ratel', 1],
      ['sandbox-lockbit-conflict', 1],
    ],
  );
  const recorded = new Set(SANDBOX_EXAMPLE_SOURCE_TEXTS.map(sha256));
  for (const defaultView of ['matrix', 'side-by-side'] as const) {
    const reports = defaultView === 'matrix' ? eligible : eligible.slice(0, 2);
    const html = renderToStaticMarkup(<Comparison reports={reports} defaultView={defaultView} />);
    const shown = html.match(/SHA-256 [a-f0-9]{64}/g) ?? [];
    assert.ok(shown.length > 0);
    for (const hash of shown) assert.ok(recorded.has(hash.slice('SHA-256 '.length)), hash);
    assert.match(html, /Example source, no page to open/);
    assert.doesNotMatch(html, /href="https?:/);
    assert.doesNotMatch(html, /unsupported URL/);
  }
});

test('the sandbox page says its evidence is made up and links to no example address', () => {
  const html = renderToStaticMarkup(<LocalSandboxPage />);
  assert.match(html, /All sources, passages, hashes and review notes here are made-up examples/);
  assert.doesNotMatch(html, /href="[^"]*\.invalid/);
});

test('example sources have no link while a real source keeps its link', () => {
  const [example] = createSandboxSeedReports()[0].web_sources;
  const real = { ...example, source_id: 'S9', url: 'https://vendor.example.org/advisory' };
  const lookalike = { ...example, source_id: 'S8', url: 'https://invalid.example.org/advisory' };
  const html = renderToStaticMarkup(<SourceEvidence sources={[example, real, lookalike]} />);
  assert.deepEqual(html.match(/href="[^"]+"/g), [
    'href="https://vendor.example.org/advisory"',
    'href="https://invalid.example.org/advisory"',
  ]);
});

test('an exported sandbox package carries only example sources and matching hashes', () => {
  const reports = createSandboxSeedReports().map((report) =>
    report.eligible_for_acceptance
      ? applySandboxDisposition(report, 'accepted', 'Reviewed.', '2026-09-14T17:00:00.000Z')
      : report,
  );
  const recorded = new Set(SANDBOX_EXAMPLE_SOURCE_TEXTS.map(sha256));
  for (const format of ['json', 'markdown', 'csv', 'xml'] as const) {
    const payload = exportSandboxPackage(reports, {
      format,
      include_content: true,
      include_metadata: true,
      include_sources: true,
      include_tags: true,
    });
    const urls = urlsIn(payload);
    assert.ok(urls.length > 0, format);
    for (const url of urls) assert.match(new URL(url).hostname, /\.invalid$/, `${format} ${url}`);
    for (const hash of hashesIn(payload)) assert.ok(recorded.has(hash), `${format} ${hash}`);
  }
});
