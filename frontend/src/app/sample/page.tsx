import type { Metadata } from 'next';
import Link from 'next/link';
import { ArrowLeftIcon, ArrowRightIcon, ArrowUpRightIcon, ChevronDownIcon } from '@heroicons/react/24/outline';

import { WorkspaceHandoff } from '@/components/workspace-handoff';
import {
  ReportInspectionMain,
  ReportInspectionRail,
  ReportInspectionSplit,
  type ReportOutlineGroup,
} from '@/components/report/report-inspection-layout';
import { ReportNarrative } from '@/components/report/report-narrative';
import { SourceEvidence } from '@/components/report/source-evidence';
import { NEWSLETTER_URL } from '@/lib/public-context';
import { getReportSectionLinks, reportHeadingId } from '@/lib/report-content';
import { formatTaxonomyLabel, getEvaluationGatePresentation } from '@/lib/report-query';
import { SAMPLE_REPORT } from '@/lib/sample-report';

const SAMPLE_METADATA_TITLE =
  'Cobalt Strike Sample Threat Intelligence Report | SentrySearch';
const SAMPLE_METADATA_DESCRIPTION =
  'Abridged public sample threat intelligence report for Cobalt Strike (ATT&CK S0154) with inline source citations, detection guidance, and mitigations.';

export const metadata: Metadata = {
  title: SAMPLE_METADATA_TITLE,
  description: SAMPLE_METADATA_DESCRIPTION,
  alternates: {
    canonical: 'https://sentrysearch.ricomanifesto.com/sample',
    types: {
      'text/markdown': 'https://sentrysearch.ricomanifesto.com/sample.md',
    },
  },
  openGraph: {
    type: 'website',
    locale: 'en_US',
    url: 'https://sentrysearch.ricomanifesto.com/sample',
    title: SAMPLE_METADATA_TITLE,
    description: SAMPLE_METADATA_DESCRIPTION,
    siteName: 'SentrySearch',
    images: [
      {
        url: '/social-preview.png',
        width: 1280,
        height: 640,
        alt: 'SentrySearch',
      },
    ],
  },
  twitter: {
    card: 'summary_large_image',
    title: SAMPLE_METADATA_TITLE,
    description: SAMPLE_METADATA_DESCRIPTION,
    images: ['/social-preview.png'],
  },
};

const sectionLinkClass =
  'rounded-sm text-blue-700 underline decoration-blue-300 underline-offset-4 hover:text-blue-800 hover:decoration-blue-700 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent-warm)]';

const sampleGate = getEvaluationGatePresentation(SAMPLE_REPORT);

const sampleSignals: Array<{ label: string; value: string; detail?: string; nowrap?: boolean }> = [
  { label: 'Evaluation gate', value: sampleGate.value, detail: `${sampleGate.detail} · readiness tracked separately`, nowrap: true },
  { label: 'Category', value: formatTaxonomyLabel(SAMPLE_REPORT.category) },
  { label: 'Threat family', value: formatTaxonomyLabel(SAMPLE_REPORT.threat_type) },
  { label: 'Sources', value: `${SAMPLE_REPORT.web_sources.length} cited` },
];

const sampleInspectionPoints = [
  {
    title: 'Claim-to-source binding',
    body: 'Select a citation such as [S3] to see the advisory behind the claim.',
  },
  {
    title: 'Detection & triage starter',
    body: 'The sample includes an experimental Sigma rule. Check which events your systems log before you try it.',
  },
  {
    title: 'Separate gate & human review',
    body: `This report passed ${SAMPLE_REPORT.checks_passed} of ${SAMPLE_REPORT.checks_total} automated checks. An analyst still decides whether to accept it for reuse.`,
  },
];

const sampleSectionLinks = getReportSectionLinks(SAMPLE_REPORT.markdown_content ?? '');

const sampleOutlineGroups: ReportOutlineGroup[] = [
  {
    id: 'intelligence-narrative',
    label: 'Intelligence narrative',
    children: sampleSectionLinks,
  },
  { id: 'sample-about', label: 'About this sample' },
  { id: 'sample-inspection-heading', label: 'What to inspect' },
  { id: 'source-evidence-heading', label: 'Sources' },
];

export default function SampleReport() {
  return (
    <div data-surface="sample-report" className="overflow-x-clip bg-[var(--surface-0)]">
      <div className="border-b border-[var(--border)] bg-[var(--surface-2)]">
        <div className="mx-auto flex max-w-6xl px-4 py-2.5 sm:px-6 lg:px-8">
          <p className="text-sm leading-6 text-zinc-600">
            <span className="font-medium text-zinc-950">Abridged sample record.</span> Read the
            report and check its sources, no account needed.
          </p>
        </div>
      </div>

      <article className="mx-auto max-w-6xl px-4 py-6 sm:px-6 sm:py-8 lg:px-8">
        <Link
          href="/"
          className="inline-flex items-center gap-1.5 rounded-sm text-sm text-zinc-500 transition-colors hover:text-zinc-950 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)]"
        >
          <ArrowLeftIcon className="h-4 w-4" aria-hidden="true" />
          Back to home
        </Link>

        <header className="mt-4 max-w-3xl">
          <p className="text-sm font-medium text-[var(--accent-warm)]">Threat intelligence report</p>
          <h1 className="mt-2 font-display text-3xl font-medium tracking-tight text-zinc-950 sm:text-4xl">
            {SAMPLE_REPORT.tool_name}
          </h1>
          <p className="mt-2 max-w-2xl text-sm leading-5 text-zinc-600 sm:text-base sm:leading-6">
            The vendor describes what Beacon can do. CISA documented{' '}
            <a href={`#${reportHeadingId('Capabilities and Observed Use')}`} className={sectionLinkClass}>
              how attackers used Beacon
            </a>
            . See{' '}
            <a href={`#${reportHeadingId('Detection Guidance')}`} className={sectionLinkClass}>
              what to look for in your logs
            </a>{' '}
            and{' '}
            <a href={`#${reportHeadingId('Mitigation Priorities')}`} className={sectionLinkClass}>
              which controls to prioritize
            </a>
            .
          </p>
          <p className="mt-2 text-sm leading-5 text-amber-800">
            Historical sample. Current evidence checks were not applied.
          </p>
        </header>

        <ReportInspectionSplit>
          <ReportInspectionMain>
            <section id="intelligence-narrative" tabIndex={-1} className="max-w-3xl scroll-mt-6">
              <h2 className="sr-only">Intelligence narrative</h2>
              <ReportNarrative markdown={SAMPLE_REPORT.markdown_content ?? ''} />
            </section>

            <section id="sample-about" className="scroll-mt-6">
              <div className="flex flex-wrap items-center gap-3">
                <h2 className="text-base font-semibold text-zinc-950">About this sample</h2>
                <span className={`shrink-0 whitespace-nowrap rounded-md px-2 py-0.5 text-sm font-medium ${sampleGate.classes}`}>
                  {sampleGate.badge}
                </span>
              </div>
              <p className="mt-2.5 max-w-2xl text-sm leading-6 text-zinc-500">
                This sample omits the full research methodology, raw extraction record, and
                evaluator appendix. The sources were captured in August 2026 and haven’t gone
                through the checks SentrySearch applies to new reports.
              </p>
              <dl className="mt-5 grid grid-cols-2 gap-x-5 gap-y-3.5 border-y border-[var(--border)] py-3.5 sm:grid-cols-4">
                {sampleSignals.map((signal) => (
                  <div key={signal.label} className="min-w-0">
                    <dt className="text-sm text-zinc-500">{signal.label}</dt>
                    <dd className={`mt-0.5 text-base font-semibold text-zinc-950 tabular-nums ${signal.nowrap ? 'whitespace-nowrap' : ''}`}>{signal.value}</dd>
                    {signal.detail ? (
                      <dd className="mt-0.5 text-sm leading-5 text-zinc-500">{signal.detail}</dd>
                    ) : null}
                  </div>
                ))}
              </dl>
            </section>

            <section aria-labelledby="sample-inspection-heading">
              <details className="group border-b border-[var(--border)]">
                <summary className="flex cursor-pointer list-none items-center justify-between gap-4 rounded-sm py-3.5 text-left transition-colors hover:text-zinc-950 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] [&::-webkit-details-marker]:hidden">
                  <h2
                    id="sample-inspection-heading"
                    className="text-base font-medium text-zinc-950"
                  >
                    What to inspect in this sample
                  </h2>
                  <ChevronDownIcon
                    className="h-5 w-5 shrink-0 text-zinc-500 transition-transform duration-150 group-open:rotate-180"
                    aria-hidden="true"
                  />
                </summary>
                <div className="divide-y divide-[var(--border)] border-t border-[var(--border)] pb-2">
                  {sampleInspectionPoints.map((point) => (
                    <div key={point.title} className="py-3.5">
                      <h3 className="text-sm font-semibold text-zinc-950">{point.title}</h3>
                      <p className="mt-1 text-sm leading-6 text-zinc-600">{point.body}</p>
                    </div>
                  ))}
                </div>
              </details>
            </section>
          </ReportInspectionMain>

          <ReportInspectionRail id="source-evidence" outlineGroups={sampleOutlineGroups}>
            <SourceEvidence
              sources={SAMPLE_REPORT.web_sources}
              dateLabel="Captured"
              heading="Sources"
              attributionStatus={SAMPLE_REPORT.claim_attribution_status}
              attributionVersion={SAMPLE_REPORT.claim_attribution_version}
              evidenceAdmissibility={SAMPLE_REPORT.evidence_admissibility}
            />
            <a href="#intelligence-narrative" className={`inline-block text-sm ${sectionLinkClass}`}>Back to narrative</a>
          </ReportInspectionRail>
        </ReportInspectionSplit>

        <div className="mt-12 space-y-8 border-t border-[var(--border)] pt-8 pb-4">
          <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
            <Link
              href="/sandbox"
              className="rounded-sm py-1 text-sm font-medium text-zinc-800 underline decoration-[var(--border-strong)] underline-offset-4 transition-colors hover:text-zinc-950 hover:decoration-[var(--accent-warm)] focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)]"
            >
              Try interactive sandbox
            </Link>
            <div>
              <Link
                href={`/generate?target=${encodeURIComponent(SAMPLE_REPORT.tool_name)}`}
                prefetch={false}
                className={`tactile-press group inline-flex items-center gap-1.5 py-1 text-sm font-medium ${sectionLinkClass}`}
              >
                Research {SAMPLE_REPORT.tool_name}
                <ArrowRightIcon className="h-4 w-4 transition-transform group-hover:translate-x-0.5" aria-hidden="true" />
              </Link>
              <p className="text-sm text-zinc-600">You can edit the target before generating.</p>
            </div>
          </div>
          <WorkspaceHandoff href="/generate" />

          <aside
            aria-labelledby="newsletter-discovery-heading"
            className="flex flex-col gap-5 border-t border-[var(--border)] pt-6 sm:flex-row sm:items-center sm:justify-between"
          >
            <div className="min-w-0 max-w-xl">
              <p className="text-sm font-medium text-zinc-500">Email briefings</p>
              <h2
                id="newsletter-discovery-heading"
                className="mt-1 font-display text-xl font-medium tracking-tight text-zinc-950"
              >
                Security &amp; GRC Notes
              </h2>
              <p className="mt-1.5 text-sm leading-6 text-zinc-600">
                Free email briefings on active exploitation, threat research, and
                security governance shifts.
              </p>
            </div>
            <a
              href={NEWSLETTER_URL}
              target="_blank"
              rel="noopener noreferrer"
              className="tactile-press group inline-flex h-10 shrink-0 items-center justify-center gap-2 self-start rounded-md border border-[var(--border-strong)] bg-[var(--surface-1)] px-4 text-sm font-medium text-zinc-900 transition-colors duration-150 hover:bg-[var(--surface-2)] focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] focus-visible:ring-offset-2 sm:self-auto"
            >
              Read &amp; subscribe
              <span className="sr-only"> to Security &amp; GRC Notes</span>
              <ArrowUpRightIcon
                className="h-4 w-4 transition-transform duration-150 group-hover:-translate-y-0.5 group-hover:translate-x-0.5"
                aria-hidden="true"
              />
            </a>
          </aside>
        </div>
      </article>
    </div>
  );
}
