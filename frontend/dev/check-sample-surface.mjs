import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { reportSurfaceSuccess } from './surface-reporter.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const samplePath = resolve(here, '../src/app/sample/page.tsx');
const sample = await readFile(samplePath, 'utf8');
const sampleReport = await readFile(resolve(here, '../src/lib/sample-report.ts'), 'utf8');
const sourceEvidence = await readFile(resolve(here, '../src/components/report/source-evidence.tsx'), 'utf8');

const expectations = [
  {
    name: 'declares the sample-report surface contract',
    source: sample,
    pattern: /data-surface="sample-report"/,
  },
  {
    name: 'labels the page as a sample',
    source: sample,
    pattern: /Abridged sample record/,
  },
  {
    name: 'states that no account is required',
    source: sample,
    pattern: /no account needed/,
  },
  {
    name: 'frames the content as a threat-intelligence report',
    source: sample,
    pattern: /Threat intelligence report/,
  },
  {
    name: 'ties findings to their sources',
    source: sample,
    pattern: /Sources/,
  },
  {
    name: 'uses the production markdown renderer',
    source: sample,
    pattern: /<ReportNarrative markdown=\{SAMPLE_REPORT\.markdown_content \?\? ''\} \/>/,
  },
  {
    name: 'renders inspectable structured source links',
    source: sample,
    pattern: /<SourceEvidence[\s\S]*sources=\{SAMPLE_REPORT\.web_sources\}[\s\S]*dateLabel="Captured"/,
  },
  {
    name: 'labels fixed source dates as historical capture dates',
    source: sample,
    pattern: /dateLabel="Captured"/,
  },
  {
    name: 'carries server-placed claim citations in the sample narrative',
    source: sampleReport,
    pattern: /intrusion chain\. \[S3\]\(#source-S3\)[\s\S]*sleep and jitter\. \[S1\]\(#source-S1\) \[S2\]\(#source-S2\)/,
  },
  {
    name: 'demonstrates versioned claim attribution against the source rail',
    source: sample,
    pattern: /<ReportNarrative markdown=\{SAMPLE_REPORT\.markdown_content[\s\S]*attributionStatus=\{SAMPLE_REPORT\.claim_attribution_status\}/,
  },
  {
    name: 'derives the threat family from the canonical sample report',
    source: sample,
    pattern: /formatTaxonomyLabel\(SAMPLE_REPORT\.threat_type\)/,
  },
  {
    name: 'separates evaluation gate verdict from analyst readiness',
    source: sample,
    pattern: /label: 'Evaluation gate'/,
  },
  {
    name: 'does not render legacy Likert 5-point scores on the sample page',
    source: sample,
    absentPattern: /\/ 5\.00|getQualityLabel/,
  },
  {
    name: 'uses v2 binary evaluation fields on the sample report fixture',
    source: sampleReport,
    pattern: /evaluation_verdict: 'pass'[\s\S]*evaluation_schema_version: 2[\s\S]*checks_passed: 28[\s\S]*checks_total: 28[\s\S]*quality_score: null/,
  },
  {
    name: 'leads with the sample narrative before metadata and sources',
    source: sample,
    pattern: /<ReportNarrative[\s\S]*sampleSignals\.map[\s\S]*<SourceEvidence/,
  },
  {
    name: 'keeps sample reading order on small screens',
    source: sample,
    absentPattern: /\border-(?:first|last)\b/,
  },
  {
    name: 'does not hardcode a competing threat-family label',
    source: sample,
    absentPattern: /value: 'Dual-use'/,
  },
  {
    name: 'keeps the report title in the product typeface',
    source: sample,
    absentPattern: /<h1 className="[^"]*font-mono/,
  },
  {
    name: 'uses monospace for machine-readable source domains',
    source: sourceEvidence,
    pattern: /font-mono[^>]*>\{source\.domain\}/,
  },
  {
    name: 'routes the call to action through the intent-preserving workspace boundary',
    source: sample,
    pattern: /href="\/generate"/,
  },
  {
    name: 'names the content omitted from the abridged fixture',
    source: sample,
    pattern: /omits the full[\s\S]*research methodology[\s\S]*raw extraction record[\s\S]*evaluator appendix/,
  },
  {
    name: 'does not misroute signed-in readers to account creation',
    source: sample,
    absentPattern: /href="\/auth\/signup"/,
  },
  {
    name: 'offers a path back to the public home',
    source: sample,
    pattern: /href="\/"/,
  },
  {
    name: 'does not gate the public sample behind the auth boundary',
    source: sample,
    absentPattern: /AuthGuard/,
  },
  {
    name: 'teaches the split research and authoring provenance shape',
    source: sampleReport,
    pattern: /research_route:[\s\S]*synthesis_route:[\s\S]*evaluation_route:/,
  },
  {
    name: 'does not teach the legacy aggregate route shape in the sample',
    source: sampleReport,
    absentPattern: /generation_route:/,
  },
  {
    name: 'pins every high-risk claim class in the teaching fixture',
    source: sampleReport,
    pattern: /claim_class: 'threat_activity'[\s\S]*claim_class: 'forensic_artifact'[\s\S]*claim_class: 'detection_indicator'[\s\S]*claim_class: 'mitigation_action'/,
  },
  {
    name: 'labels the retained schema-4 teaching fixture honestly',
    source: sampleReport,
    pattern: /claim_attribution_version: '4'[\s\S]*schemaVersion: '4'/,
  },
  {
    name: 'does not upgrade the retained fixture to current admissibility by assertion',
    source: sampleReport,
    pattern: /evidence_admissibility_status: 'unassessed'[\s\S]*schema_version: '1'[\s\S]*status: 'unassessed'/,
  },
  {
    name: 'teaches explicit claim selectors instead of duplicated model prose',
    source: sampleReport,
    pattern: /claimField: 'riskFactors'[\s\S]*claimField: 'memoryArtifacts'[\s\S]*claimField: 'behavioralIndicators'[\s\S]*claimField: 'preventiveMeasures'/,
  },
  {
    name: 'uses an artifact observation for the forensic-artifact class',
    source: sampleReport,
    pattern: /A memory-resident Beacon payload inside an injected process is a forensic artifact/,
  },
  {
    name: 'does not use fonts below the legible minimum',
    source: sample,
    absentPattern: /text-xs/,
  },
  {
    name: 'does not advertise a fabricated generation-time SLA',
    source: sample,
    absentPattern: /2-5 min|30-60s/,
  },
  {
    name: 'includes an analyst inspection guide heading on the sample page',
    source: sample,
    pattern: /What to inspect in this sample/,
  },
  {
    name: 'frames the three analyst proof points in plain language',
    source: sample,
    pattern: /Claim-to-source binding[\s\S]*Detection & triage starter[\s\S]*Separate gate & human review/,
  },
  {
    name: 'replaces internal schema-fixture jargon in the public sample header caveat',
    source: sample,
    absentPattern: /retained schema-4 fixture/,
  },
  {
    name: 'guards horizontal overflow with overflow-x-clip so the sticky rail remains pinned',
    source: sample,
    pattern: /overflow-x-clip/,
    absentPattern: /overflow-x-hidden/,
  },
  {
    name: 'uses the shared two-column desktop inspection split and sticky outline rail',
    source: sample,
    pattern: /<ReportInspectionSplit>[\s\S]*<ReportInspectionMain>[\s\S]*<ReportInspectionRail/,
  },
  {
    name: 'offers an accessible Security & GRC Notes newsletter discovery callout below workspace handoff',
    source: sample,
    pattern: /<WorkspaceHandoff href="\/generate" \/>[\s\S]*aria-labelledby="newsletter-discovery-heading"[\s\S]*Security &amp; GRC Notes[\s\S]*href=\{NEWSLETTER_URL\}[\s\S]*rel="noopener noreferrer"/,
  },
];

const failures = expectations.filter(({ source, pattern, absentPattern }) => {
  if (pattern && !pattern.test(source)) {
    return true;
  }

  if (absentPattern && absentPattern.test(source)) {
    return true;
  }

  return false;
});

if (failures.length > 0) {
  console.error('Sample surface contract check failed:');
  for (const failure of failures) {
    console.error(`- ${failure.name}`);
  }
  process.exit(1);
}

reportSurfaceSuccess('Sample', expectations.length);
