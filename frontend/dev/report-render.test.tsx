import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { renderToStaticMarkup } from 'react-dom/server';
import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';

import { ReportNarrative } from '../src/components/report/report-narrative';
import {
  ReportInspectionMain,
  ReportInspectionRail,
  ReportInspectionSplit,
} from '../src/components/report/report-inspection-layout';
import { ReviewStatusBanner } from '../src/components/report/review-status-banner';
import { SourceEvidence } from '../src/components/report/source-evidence';
import { GenerationProgress } from '../src/components/report/generation-progress';
import { RouteProvenance } from '../src/components/report/route-provenance';
import { ExecutiveBriefing } from '../src/components/report/executive-briefing';
import { ReportComparison } from '../src/components/report/report-comparison';
import { AuthContext } from '../src/contexts/auth-context';
import { buildReportBriefing } from '../src/lib/report-briefing';
import { getReviewAttentionSummary } from '../src/lib/review-attention';
import { SAMPLE_REPORT } from '../src/lib/sample-report';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { briefingClaim, briefingFixture } from './briefing-fixture';

type ProseNode = { type: string; tagName?: string; value?: string; children?: ProseNode[] };

function proseText(node: ProseNode): string {
  if (node.type === 'text' || node.type === 'raw') return node.value ?? '';
  if (node.tagName === 'br') return '\n';
  return (node.children ?? []).map(proseText).join('');
}

test('matches the shared promotion corpus with the reader Markdown parser', () => {
  const cases: { markdown: string; blocked: boolean }[] = JSON.parse(
    readFileSync(new URL('../../tests/fixtures/promotion-markdown.json', import.meta.url), 'utf8'),
  );
  for (const { markdown, blocked } of cases) {
    let renderedText = '';
    const captureText = () => (tree: ProseNode) => { renderedText = proseText(tree); };
    renderToStaticMarkup(
      <ReactMarkdown remarkPlugins={[remarkGfm]} rehypePlugins={[captureText]}>{markdown}</ReactMarkdown>,
    );
    assert.equal(/\[\s*virtual\s+event\s*\]/i.test(renderedText), blocked, markdown);
  }
  const html = renderToStaticMarkup(<ReportNarrative markdown={'[Virtual\n\nEvent]'} />);
  assert.match(html, /<p[^>]*>\[Virtual<\/p>\s*<p[^>]*>Event\]<\/p>/);
});

test('renders report markdown as semantic prose, tables, code, and guarded links', () => {
  const markdown = [
    '## Findings',
    '',
    'Evidence is tied to [MITRE ATT&CK](https://attack.mitre.org/software/S0154/).',
    '',
    '| Signal | Value |',
    '| --- | --- |',
    '| Confidence | High |',
    '',
    '```yara',
    'rule Example { condition: true }',
    '```',
    '',
    '[unsafe](javascript:alert(1))',
  ].join('\n');

  const html = renderToStaticMarkup(<ReportNarrative markdown={markdown} />);

  assert.match(html, /<h3[^>]*>Findings<\/h3>/);
  assert.match(html, /id="report-section-findings"/);
  assert.doesNotMatch(html, /<h1/);
  assert.doesNotMatch(html, /## Findings/);
  assert.match(html, /<table/);
  assert.match(html, /class="language-yara"/);
  assert.match(
    html,
    /<a href="https:\/\/attack\.mitre\.org\/software\/S0154\/" target="_blank" rel="noopener noreferrer"/,
  );
  assert.doesNotMatch(html, /href="javascript:/);
});

test('renders structured source evidence as inspectable links', () => {
  const html = renderToStaticMarkup(
    <SourceEvidence
      sources={[
        {
          title: 'MITRE ATT&CK: Cobalt Strike',
          url: 'https://attack.mitre.org/software/S0154/',
          domain: 'attack.mitre.org',
          access_date: '2026-08-13',
          relevance_score: '0.96',
          content_type: 'Knowledge base',
          key_findings: 'Maps observed behavior to ATT&CK techniques.',
        },
      ]}
    />,
  );

  assert.match(html, /MITRE ATT&amp;CK: Cobalt Strike/);
  assert.match(html, /attack\.mitre\.org/);
  assert.match(html, /Accessed 2026-08-13/);
  assert.match(html, /Relevance 0\.96/);
  assert.match(
    html,
    /href="https:\/\/attack\.mitre\.org\/software\/S0154\/" target="_blank" rel="noopener noreferrer"/,
  );
});

test('links explicit claim attribution to source identity without duplicating the ledger', () => {
  // The backend renderer places each claim's citation beside the claim it supports.
  const narrative = renderToStaticMarkup(
    <ReportNarrative markdown="## Detection\n\n- Unexpected service creation [S1](#source-S1)" />,
  );
  const sources = renderToStaticMarkup(
    <SourceEvidence
      attributionStatus="attributed"
      attributionVersion="3"
      sources={[
        {
          source_id: 'S1',
          title: 'Example analysis',
          url: 'https://example.com/report',
          domain: 'example.com',
          access_date: '2026-08-14',
          relevance_score: 'High',
          content_type: 'Analysis',
          key_findings: 'Observed service creation.',
        },
      ]}
    />,
  );

  assert.match(narrative, /href="#source-S1"/);
  assert.match(sources, /id="source-S1"/);
  assert.match(sources, /legacy attribution schema 3/);
  assert.match(sources, /1 recorded source/);
  assert.match(sources, /Operational evidence admissibility was not assessed/);
  assert.equal((sources.match(/Example analysis/g) ?? []).length, 1);
});

test('names quarantined sources and their reason instead of making them disappear', () => {
  const html = renderToStaticMarkup(
    <SourceEvidence
      attributionStatus="attributed"
      attributionVersion="4"
      sources={[]}
      evidenceAdmissibility={{
        schema_version: '1',
        status: 'blocked',
        source_observations: [
          {
            source_id: 'S1',
            title: 'Noodle RAT incident-response training scenario',
            url: 'https://malwareandmonsters.com/resources/scenario-cards/noodle-rat',
            domain: 'malwareandmonsters.com',
            purpose: 'excluded_non_operational',
            disposition: 'excluded',
            reason: 'Training, tabletop, or fictional scenario material is not operational evidence.',
            rule_id: 'source.training-scenario',
          },
        ],
        indicator_observations: [],
        blocking_findings: ['Operational claim cites S1, which is excluded_non_operational.'],
        summary: {
          operationalSources: 0,
          contextSources: 0,
          excludedSources: 1,
          admittedIndicators: 0,
          contextIndicators: 0,
          rejectedIndicators: 0,
          coveredOperationalClaims: 1,
        },
      }}
    />,
  );

  assert.match(html, /Operational evidence checks blocked this record from reuse/);
  assert.match(html, /Why this record was blocked/);
  assert.match(html, /Operational claim cites S1, which is excluded_non_operational/);
  assert.match(html, /Not used as operational evidence/);
  assert.match(html, /Noodle RAT incident-response training scenario/);
  assert.match(html, /id="source-S1"/);
  assert.match(html, /Training, tabletop, or fictional scenario material/);
});

test('renders incomplete coverage findings without calling the evidence unsafe', () => {
  const html = renderToStaticMarkup(
    <SourceEvidence
      attributionStatus="unattributed"
      attributionVersion="4"
      sources={[]}
      evidenceAdmissibility={{
        schema_version: '1',
        status: 'unassessed',
        source_observations: [],
        indicator_observations: [],
        blocking_findings: ['riskFactors[0] lacks direct source identity.'],
        summary: { safetyFindings: 0, coverageFindings: 1 },
      }}
    />,
  );

  assert.match(html, /Operational safety could not be assessed/);
  assert.match(html, /Why this run could not finalize/);
  assert.match(html, /riskFactors\[0\] lacks direct source identity/);
  assert.doesNotMatch(html, /unsafe|blocked this record/);
});

test('names indicators quarantined before operational reuse', () => {
  const html = renderToStaticMarkup(
    <SourceEvidence
      sources={[]}
      evidenceAdmissibility={{
        schema_version: '1',
        status: 'passed',
        source_observations: [],
        indicator_observations: [
          {
            claim_field: 'ips',
            claim_index: 0,
            value: 'See vendor report for current infrastructure',
            disposition: 'excluded',
            reason: 'Removed before operational reuse. Indicator is not a valid IP address or network.',
            rule_id: 'indicator.ip-invalid',
          },
        ],
        blocking_findings: [],
        summary: { excludedIndicators: 1 },
      }}
    />,
  );

  assert.match(html, /Not used as operational indicators/);
  assert.match(html, /See vendor report for current infrastructure/);
  assert.match(html, /Removed before operational reuse/);
});

test('cites retained Markdown that predates server-placed citations', () => {
  const narrative = renderToStaticMarkup(
    <ReportNarrative
      markdown="## Detection\n\nUnexpected service creation"
      claimAttributions={[
        {
          claim_class: 'detection_indicator',
          claim: 'Unexpected service creation',
          source_ids: ['S1'],
        },
      ]}
    />,
  );

  assert.match(narrative, /href="#source-S1"/);
});

test('never adds a second citation to server-cited Markdown', () => {
  const narrative = renderToStaticMarkup(
    <ReportNarrative
      markdown="## Detection\n\n- Unexpected service creation [S1](#source-S1)"
      claimAttributions={[
        {
          claim_class: 'detection_indicator',
          claim: 'Unexpected service creation',
          source_ids: ['S1'],
        },
      ]}
    />,
  );

  assert.equal(narrative.match(/href="#source-S1"/g)?.length, 1);
});

test('gives background generation a stage and elapsed-time shape', () => {
  const html = renderToStaticMarkup(
    <GenerationProgress
      toolName="Cobalt Strike"
      stage="validating"
      elapsedSeconds={125}
    />,
  );

  assert.match(html, /Validating report sections/);
  assert.match(html, /2m 05s elapsed/);
});

test('keeps healthy default model routing silent', () => {
  const html = renderToStaticMarkup(
    <RouteProvenance
      synthesisRoute={{
        requested_models: ['google/gemma-4-26b-a4b-it:free'],
        requested_providers: ['google-ai-studio'],
        selected_models: ['google/gemma-4-26b-a4b-it:free'],
        actual_models: ['google/gemma-4-26b-a4b-it:free'],
        providers: ['Google AI Studio'],
        used_fallback: false,
        request_count: 4,
      }}
    />,
  );

  assert.equal(html, '');
});

test('discloses the actual route when report generation uses fallback', () => {
  const html = renderToStaticMarkup(
    <RouteProvenance
      synthesisRoute={{
        requested_models: ['google/gemma-4-26b-a4b-it:free'],
        requested_providers: ['google-ai-studio'],
        selected_models: ['google/gemma-4-26b-a4b-it'],
        actual_models: ['google/gemma-4-26b-a4b-it'],
        providers: ['Google AI Studio'],
        used_fallback: true,
        request_count: 4,
      }}
    />,
  );

  assert.match(html, /Routing provenance/);
  assert.match(html, /application-owned fallback route/);
  assert.match(html, /google\/gemma-4-26b-a4b-it:free/);
  assert.match(html, /google-ai-studio/);
  assert.match(html, /google\/gemma-4-26b-a4b-it/);
  assert.match(html, /Google AI Studio/);
  assert.match(html, /Report authoring/);
});

test('exported narratives cite source URLs instead of in-page anchors', async () => {
  const { portableCitations } = await import('../src/lib/portable-markdown');
  const markdown = [
    '- Service creation [S1](#source-S1) [S2](#source-S2)',
    '- Unknown [S9](#source-S9)',
  ].join('\n');

  const portable = portableCitations(markdown, [
    { source_id: 'S1', url: 'https://research.example.com/report' },
    { source_id: 'S2', url: 'javascript:alert(1)' },
  ]);

  assert.equal(
    portable,
    [
      '- Service creation [S1](<https://research.example.com/report>) [S2]',
      '- Unknown [S9]',
    ].join('\n'),
  );
});

test('inline source citations expand hit area', () => {
  const narrative = renderToStaticMarkup(
    <ReportNarrative markdown="## Detection\n\n- Periodic callbacks [S2](#source-S2)" />,
  );

  assert.match(narrative, /<a href="#source-S2"[^>]*relative[^>]*after:absolute[^>]*after:-inset-1\.5[^>]*>S2<\/a>/);
});

test('sample narrative deduplicates the leading report title heading while keeping section structure', () => {
  assert.match(SAMPLE_REPORT.markdown_content ?? '', /^# Cobalt Strike\n/);

  const sampleHtml = renderToStaticMarkup(
    <ReportNarrative markdown={SAMPLE_REPORT.markdown_content ?? ''} />,
  );
  assert.doesNotMatch(sampleHtml, /<h2[^>]*>Cobalt Strike<\/h2>/);
  assert.match(sampleHtml, /<h3 id="report-section-executive-summary"/);
  assert.match(sampleHtml, /href="#source-S1"/);
  assert.match(sampleHtml, /href="#source-S2"/);
  assert.match(sampleHtml, /href="#source-S3"/);

  const nonLeadingHtml = renderToStaticMarkup(
    <ReportNarrative markdown={'## Intro\n\nBody.\n\n# Appendix Heading\n\nDetails.'} />,
  );
  assert.match(nonLeadingHtml, /<h2[^>]*>Appendix Heading<\/h2>/);
});

test('ReviewStatusBanner renders deterministic gate remediation guidance for failed checks and blockers', () => {
  const attention = getReviewAttentionSummary(
    {
      evaluation_schema_version: 2,
      verdict: 'fail',
      blocking_failures: 1,
      advisory_failures: 0,
      section_validations: {
        detectionAndMitigation: {
          section: 'detectionAndMitigation',
          was_evaluated: true,
          verdict: 'fail',
          checks: [
            {
              check_id: 'ioc_validity',
              label: 'Well-formed and admissible IOCs',
              severity: 'blocking',
              source: 'deterministic',
              passed: false,
              finding: 'Documentation-only IP address detected.',
            },
          ],
        },
      },
      summary: {
        evaluated_sections: 7,
        passed_sections: 6,
        failed_sections: 1,
        blocking_failures: 1,
        advisory_failures: 0,
      },
    },
    1,
    'unreviewed',
    'blocked',
    {
      schema_version: '1',
      status: 'blocked',
      source_observations: [
        {
          source_id: 'S1',
          title: 'Tabletop training scenario',
          url: 'https://malwareandmonsters.com/scenario-cards/demo',
          domain: 'malwareandmonsters.com',
          purpose: 'excluded_non_operational',
          disposition: 'excluded',
          reason: 'Training material is not operational evidence.',
          rule_id: 'source.training-scenario',
        },
      ],
      indicator_observations: [],
      blocking_findings: ['Operational claim cites S1, which is excluded_non_operational.'],
      summary: { excludedSources: 1 },
    },
    false,
  );

  assert.ok(attention);
  assert.ok((attention.remediationGuidance?.length ?? 0) >= 2);

  const html = renderToStaticMarkup(
    <ReviewStatusBanner
      status="needs_attention"
      analystDisposition="unreviewed"
      acceptanceEligible={false}
      attention={attention}
    />,
  );

  assert.match(html, /data-contract="Report\.ReviewStatus\.v1"/);
  assert.match(html, /Evidence blockers/);
  assert.match(html, /Failed evaluation checks/);
  assert.match(html, /Gate remediation guidance/);
  assert.match(html, /Discard training, tabletop, or fictional scenario sources/);
  assert.match(html, /Strip documentation-only, private, or malformed indicators/);
});

test('SourceEvidence and ExecutiveBriefing render human provenance labels and compact snapshot hashes', () => {
  const report = briefingFixture();
  report.claim_attributions = [briefingClaim('Beacon callbacks observed over HTTPS.', ['S1'])];
  const briefingHtml = renderToStaticMarkup(
    <ExecutiveBriefing briefing={buildReportBriefing(report)} />,
  );

  assert.match(briefingHtml, /Snapshot sha256:111111111111/);
  assert.match(briefingHtml, new RegExp(`title="SHA-256 ${'1'.repeat(64)}"`));
  assert.doesNotMatch(briefingHtml, new RegExp(`>SHA-256 ${'1'.repeat(64)}<`));

  const sourceHtml = renderToStaticMarkup(
    <SourceEvidence
      sources={report.web_sources}
      attributionStatus="attributed"
      attributionVersion="5"
      evidenceAdmissibility={report.evidence_admissibility}
    />,
  );
  assert.match(sourceHtml, /Claims link directly to captured source passages/);
  assert.match(sourceHtml, /Operational source and indicator checks passed/);
  assert.match(sourceHtml, /data-attribution-schema="5"/);
  assert.match(sourceHtml, /data-admissibility-schema="1"/);
  assert.doesNotMatch(sourceHtml, /Attribution schema 5 links|admissibility schema 1/);
});

test('ReportComparison disambiguates select options by human timestamp and verdict without raw id prefixes when distinct', () => {
  const base = briefingFixture();
  const distinctA = {
    ...base,
    id: 'aaaa1111-0000-0000-0000-000000000001',
    tool_name: 'Cobalt Strike',
    created_at: '2026-08-12T10:30:00.000Z',
    evaluation_verdict: 'pass' as const,
    analyst_disposition: 'accepted' as const,
    eligible_for_acceptance: true,
    eligible_for_handoff: true,
  };
  const distinctB = {
    ...distinctA,
    id: 'bbbb2222-0000-0000-0000-000000000002',
    created_at: '2026-08-14T15:45:00.000Z',
  };
  const duplicateB = {
    ...distinctB,
    id: 'cccc3333-0000-0000-0000-000000000003',
  };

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
        <ReportComparison reports={[distinctA, distinctB, duplicateB]} />
      </AuthContext.Provider>
    </QueryClientProvider>,
  );

  assert.match(html, /Cobalt Strike · 2026-08-12 10:30 UTC · Passed all checks · Accepted for reuse<\/option>/);
  assert.doesNotMatch(html, />[^<]*aaaa1111[^<]*<\/option>/);
  assert.match(html, /2026-08-14 15:45 UTC · Passed all checks · Accepted for reuse · #bbbb22/);
  assert.match(html, /2026-08-14 15:45 UTC · Passed all checks · Accepted for reuse · #cccc33/);
});

test('ReportInspectionSplit renders narrative before sticky rail outline tree without CSS order overrides', () => {
  const html = renderToStaticMarkup(
    <ReportInspectionSplit>
      <ReportInspectionMain>
        <section id="intelligence-narrative">Narrative body</section>
      </ReportInspectionMain>
      <ReportInspectionRail
        id="source-evidence"
        outlineGroups={[
          {
            id: 'intelligence-narrative',
            label: 'Read narrative',
            children: [{ id: 'report-section-findings', label: 'Findings' }],
          },
          { id: 'source-evidence', label: 'Sources' },
        ]}
      >
        <div>Source ledger</div>
      </ReportInspectionRail>
    </ReportInspectionSplit>,
  );

  assert.match(html, /data-contract="Report\.InspectionSplit\.v1"/);
  assert.match(html, /data-contract="Report\.OutlineTree\.v1"/);
  assert.match(html, /xl:grid-cols-\[minmax\(0,1fr\)_21rem\]/);
  assert.match(html, /xl:sticky xl:top-20/);
  assert.doesNotMatch(html, /\border-(?:first|last)\b/);
  assert.ok(html.indexOf('Narrative body') < html.indexOf('Source ledger'));
});
