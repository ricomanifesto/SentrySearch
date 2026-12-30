import type { ReportDetail } from './api-contracts';
import { portableCitations } from './portable-markdown';
import { SAMPLE_REPORT } from './sample-report';
import { CANONICAL_AUTHOR, REPOSITORY_URL } from './structured-data';

export const SITE_ORIGIN = 'https://sentrysearch.ricomanifesto.com';
export const NEWSLETTER_URL = 'https://newsletter.ricomanifesto.com/';

export type PortfolioSiblingLink = {
  label: string;
  name: string;
  href: string;
  description: string;
};

export const PORTFOLIO_SIBLING_LINKS: readonly PortfolioSiblingLink[] = [
  {
    label: 'ricomanifesto.com',
    name: 'Rico Manifesto',
    href: 'https://ricomanifesto.com/',
    description: 'Personal portfolio, technical essays, and project case studies.',
  },
  {
    label: 'Security & GRC Notes',
    name: 'Security & GRC Notes',
    href: NEWSLETTER_URL,
    description: 'Free email briefings on active exploitation, threat research, and security governance shifts.',
  },
  {
    label: 'SentryDigest',
    name: 'SentryDigest',
    href: 'https://sentrydigest.ricomanifesto.com/',
    description: 'Daily curated security news archive.',
  },
  {
    label: 'SentryInsight',
    name: 'SentryInsight',
    href: 'https://sentryinsight.ricomanifesto.com/',
    description: 'Exploitation-focused threat briefings synthesized from daily reporting.',
  },
  {
    label: 'GRCInsight',
    name: 'GRCInsight',
    href: 'https://grcinsight.ricomanifesto.com/',
    description: 'Governance, risk, and compliance security briefings.',
  },
];

export function buildLlmsTxt(): string {
  return [
    '# SentrySearch',
    '',
    '> Source-backed threat intelligence profiles for malware, attack tools, and targeted technologies, with structured detection guidance, forensic artifacts, mitigations, and inspectable source evidence.',
    '',
    '## Public Surfaces',
    '',
    `- [Home](${SITE_ORIGIN}/): Product overview, workflow summary, and entry point to the public sample report.`,
    `- [Public Sample Report (HTML)](${SITE_ORIGIN}/sample): Abridged public sample fixture for Cobalt Strike rendered with the production report view (no account required).`,
    `- [Public Sample Report (Markdown)](${SITE_ORIGIN}/sample.md): Standalone portable Markdown twin of the public Cobalt Strike sample fixture with external source links and explicit status disclosures.`,
    `- [Interactive Review & Handoff Sandbox](${SITE_ORIGIN}/sandbox): Browser-local threat profile review queue with made-up example evidence, multi-report tabular evidence comparison, vintage-bound analyst dispositions, and fail-closed export checks (IndexedDB, no account or network requests required).`,
    `- [Sitemap](${SITE_ORIGIN}/sitemap.xml): Canonical list of public indexable pages.`,
    '',
    '## Evidence Admissibility and Claim-Attribution Boundaries',
    '',
    '- High-risk operational claims (threat activity, forensic artifacts, detection indicators, and mitigation actions) require explicit claim-attribution records tied to researched sources.',
    '- Deterministic evidence admissibility gates require captured operational sources and exclude virtual-event promotions, training/tabletop/fictional scenario material, reserved example domains, and documentation or special-use IP blocks.',
    '- Binary criterion evaluation gates (schema v2 pass, needs_enhancement, and fail verdicts across deterministic and rubric checks), deterministic evidence admissibility, and analyst review disposition are tracked separately. A report is eligible for operational handoff only after evaluation completes, admissibility passes, and an analyst accepts the current vintage.',
    '- The public Cobalt Strike sample is an abridged teaching fixture with evaluation_verdict `pass` (28/28 checks), claim_attribution_status `attributed`, and evidence_admissibility_status `unassessed`; it does not represent a live snapshot-verified operational handoff.',
    '',
    '## Workspace Isolation',
    '',
    '- Authenticated workspace routes (`/dashboard`, `/reports`, `/generate`, `/search`, `/analytics`, `/export`, `/settings`) are private per signed-in workspace and disallowed for public crawlers.',
    '- Cross-app sibling briefing handoff supports `/generate?target=<name>&seed_source=<sentrydigest|sentryinsight|grcinsight>&seed_url=<https-url>` (with optional `seed_title` and `seed_signal_tier=<going_wild|confirmed_exploited|weaponization_watch|observed_in_reporting>` orientation parameters) inside an authenticated workspace. Attached sibling seeds and exploitation signal cues are strictly orientation-only and require live snapshot capture and operational admissibility verification before any claim may cite them.',
    '- Only `/`, `/sample`, `/sample.md`, `/sandbox`, `/llms.txt`, `/robots.txt`, and `/sitemap.xml` are exposed without authentication.',
    '',
    '## Sibling Portfolio Surfaces',
    '',
    ...PORTFOLIO_SIBLING_LINKS.map(
      (surface) => `- [${surface.name}](${surface.href}): ${surface.description}`,
    ),
    '',
    '## Documentation and Source Code',
    '',
    '- [GitHub Repository](https://github.com/ricomanifesto/SentrySearch): Application source code, domain contracts, and deterministic evidence tests.',
    '- [LLM Evaluation Write-up](https://ricomanifesto.com/projects/sentrysearch/llm-evaluation/): Methodology and evaluation benchmarks for SentrySearch report generation.',
    '',
  ].join('\n');
}

export function buildSampleReportMarkdown(report: ReportDetail = SAMPLE_REPORT): string {
  const portableNarrative = portableCitations(
    report.markdown_content ?? '',
    report.web_sources,
  ).trim();
  const titleHeading = `# ${report.tool_name}`;
  const narrativeBody = portableNarrative.startsWith(`${titleHeading}\n`)
    ? portableNarrative.slice(titleHeading.length).trimStart()
    : portableNarrative === titleHeading
      ? ''
      : portableNarrative;

  const evaluationLines: string[] = [];
  if (report.evaluation_verdict) {
    evaluationLines.push(`- evaluation_verdict: ${report.evaluation_verdict}`);
  }
  if (
    typeof report.evaluation_schema_version === 'number' &&
    Number.isFinite(report.evaluation_schema_version)
  ) {
    evaluationLines.push(`- evaluation_schema_version: ${report.evaluation_schema_version}`);
  }
  if (
    typeof report.checks_passed === 'number' &&
    Number.isFinite(report.checks_passed) &&
    typeof report.checks_total === 'number' &&
    Number.isFinite(report.checks_total)
  ) {
    evaluationLines.push(`- evaluation_checks: ${report.checks_passed} / ${report.checks_total}`);
  }

  const qualityLine =
    typeof report.quality_score === 'number' && Number.isFinite(report.quality_score)
      ? `- quality_score: ${report.quality_score.toFixed(2)} / 5.00`
      : '- quality_score: not recorded';

  const opening = [
    titleHeading,
    '',
    '> Public sample disclosure: This document is an abridged public sample fixture of SentrySearch output. It omits the full research methodology, raw extraction record, and evaluator appendix, and its live snapshot-verified admissibility is intentionally unassessed.',
    '',
  ];

  const metadataLines = [
    '## Sample Record Metadata',
    '',
    `- author: [${CANONICAL_AUTHOR.name}](${CANONICAL_AUTHOR.url})`,
    `- source_repository: ${REPOSITORY_URL}`,
    `- canonical_html_url: ${SITE_ORIGIN}/sample`,
    `- canonical_markdown_url: ${SITE_ORIGIN}/sample.md`,
    `- report_id: ${report.id}`,
    `- tool_name: ${report.tool_name}`,
    `- category: ${report.category}`,
    `- threat_type: ${report.threat_type}`,
    `- created_at: ${report.created_at}`,
    `- claim_attribution_status: ${report.claim_attribution_status}${report.claim_attribution_version ? ` (schema ${report.claim_attribution_version})` : ''}`,
    `- evidence_admissibility_status: ${report.evidence_admissibility_status}${report.evidence_admissibility_version ? ` (schema ${report.evidence_admissibility_version})` : ''}`,
    `- review_status: ${report.review_status}`,
    `- analyst_disposition: ${report.analyst_disposition}`,
    `- eligible_for_handoff: ${String(report.eligible_for_handoff)}`,
    ...evaluationLines,
    qualityLine,
  ];

  const sourceLines = [
    '## Sources',
    '',
    ...report.web_sources.map((source) => {
      const idPrefix = source.source_id ? `[${source.source_id}] ` : '';
      const details = [
        source.domain ? `domain: ${source.domain}` : null,
        source.content_type ? `type: ${source.content_type}` : null,
        source.access_date ? `captured: ${source.access_date}` : null,
      ]
        .filter(Boolean)
        .join('; ');
      const suffix = details ? ` (${details})` : '';
      const summary = source.key_findings ? ` - ${source.key_findings}` : '';
      return `- ${idPrefix}[${source.title}](<${source.url}>)${suffix}${summary}`;
    }),
  ];

  const attributionLines =
    report.claim_attributions.length > 0
      ? [
          '## Claim Attribution Summary',
          '',
          ...report.claim_attributions.map((entry) => {
            const refs = entry.source_ids.length > 0 ? entry.source_ids.join(', ') : 'none';
            const role = entry.evidence_role ?? 'unspecified';
            return `- ${entry.claim_class} (${role}; sources: ${refs}): ${entry.claim}`;
          }),
        ]
      : [];

  return [
    ...opening,
    ...(narrativeBody ? [narrativeBody, ''] : []),
    ...metadataLines,
    '',
    ...sourceLines,
    ...(attributionLines.length > 0 ? ['', ...attributionLines] : []),
    '',
  ].join('\n');
}
