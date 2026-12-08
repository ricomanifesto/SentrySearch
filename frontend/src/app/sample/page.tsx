import type { Metadata } from 'next';
import Link from 'next/link';
import { ArrowLeftIcon, ArrowRightIcon, ArrowUpRightIcon } from '@heroicons/react/24/outline';

import { WorkspaceHandoff } from '@/components/WorkspaceHandoff';
import { ReportNarrative } from '@/components/report/ReportNarrative';
import { SourceEvidence } from '@/components/report/SourceEvidence';
import { NEWSLETTER_URL } from '@/lib/public-context';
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

const sampleGate = getEvaluationGatePresentation(SAMPLE_REPORT);

const sampleSignals: Array<{ label: string; value: string; detail: string; nowrap?: boolean }> = [
  { label: 'Evaluation gate', value: sampleGate.value, detail: `${sampleGate.detail} · readiness tracked separately`, nowrap: true },
  { label: 'Category', value: formatTaxonomyLabel(SAMPLE_REPORT.category), detail: 'Canonical report category' },
  { label: 'Threat family', value: formatTaxonomyLabel(SAMPLE_REPORT.threat_type), detail: 'Canonical report classification' },
  { label: 'Sources', value: `${SAMPLE_REPORT.web_sources.length} cited`, detail: 'Open and inspect each source' },
];

const sampleInspectionPoints = [
  {
    step: '01',
    title: 'Claim-to-source binding',
    body: 'Inline [S1]–[S3] citations jump directly to captured product docs, MITRE ATT&CK S0154, and CISA AA23-187A in the Sources rail.',
  },
  {
    step: '02',
    title: 'Detection & triage starter',
    body: 'Includes process-creation Sigma logic and network callback hunting steps alongside dual-use context so defenders investigate behavior rather than a bare indicator.',
  },
  {
    step: '03',
    title: 'Separate gate & human review',
    body: `Automated binary checks (${SAMPLE_REPORT.checks_passed}/${SAMPLE_REPORT.checks_total} passed) verify structural completeness, while analyst acceptance and handoff remain explicit human decisions.`,
  },
];

export default function SampleReport() {
  return (
    <main data-surface="sample-report" className="overflow-x-hidden bg-[var(--surface-0)]">
      <div className="border-b border-zinc-200 bg-white">
        <div className="mx-auto flex max-w-6xl flex-col items-start justify-between gap-3 px-6 py-4 sm:flex-row sm:items-center lg:px-8">
          <p className="text-base text-zinc-600">
            <span className="font-medium text-zinc-950">Abridged sample record.</span> It uses
            the same report renderer as the analyst workspace, with no account needed.
          </p>
          <Link
            href="/generate"
            className="tactile-press group inline-flex h-10 shrink-0 items-center justify-center gap-2 rounded-lg bg-zinc-950 px-4 text-base font-medium text-white transition-colors hover:bg-zinc-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-zinc-950 focus-visible:ring-offset-2"
          >
            Generate a report
            <ArrowRightIcon className="h-4 w-4 transition-transform group-hover:translate-x-0.5" aria-hidden="true" />
          </Link>
        </div>
      </div>

      <article className="mx-auto max-w-6xl px-6 py-12 lg:px-8">
        <Link href="/" className="inline-flex items-center gap-1.5 text-base text-zinc-500 transition-colors hover:text-zinc-800">
          <ArrowLeftIcon className="h-4 w-4" aria-hidden="true" />
          Back to home
        </Link>

        <header className="fade-up mt-8 max-w-3xl">
          <p className="text-sm font-medium text-blue-700">Threat intelligence report</p>
          <div className="mt-3 flex flex-wrap items-center gap-3">
            <h1 className="text-3xl font-semibold tracking-tight text-zinc-950">{SAMPLE_REPORT.tool_name}</h1>
            <span className={`shrink-0 whitespace-nowrap rounded-md px-2 py-1 text-sm font-medium ${sampleGate.classes}`}>
              {sampleGate.badge}
            </span>
          </div>
          <p className="mt-4 max-w-2xl text-lg leading-8 text-zinc-600">
            Turn scattered advisories into one reviewable profile combining adversary behavior,
            ATT&amp;CK context, inline [S1]–[S3] source links, an experimental Sigma detection
            starter, and prioritized mitigations without chasing separate tabs.
          </p>
          <p className="mt-3 max-w-2xl text-sm leading-6 text-zinc-500">
            This sample is intentionally shorter than a generated report and omits the full
            research methodology, raw extraction record, and evaluator appendix. Inline claims
            are bound to the captured sources in the side rail, while live snapshot-admissibility
            verification runs on newly generated workspace reports rather than this static example.
          </p>
        </header>

        <dl className="fade-up fade-up-1 mt-8 grid grid-cols-2 gap-px overflow-hidden rounded-xl border border-zinc-200 bg-zinc-200 sm:grid-cols-4">
          {sampleSignals.map((signal) => (
            <div key={signal.label} className="min-w-0 bg-white px-4 py-4 sm:px-5">
              <dt className="text-sm text-zinc-500">{signal.label}</dt>
              <dd className={`mt-1 text-base font-semibold text-zinc-950 sm:text-lg ${signal.nowrap ? 'whitespace-nowrap' : ''}`}>{signal.value}</dd>
              <dd className="mt-0.5 text-sm text-zinc-500">{signal.detail}</dd>
            </div>
          ))}
        </dl>

        <section
          aria-labelledby="sample-inspection-heading"
          className="fade-up fade-up-2 mt-8"
        >
          <h2
            id="sample-inspection-heading"
            className="text-sm font-semibold text-zinc-950"
          >
            What to inspect in this sample
          </h2>
          <ol className="mt-3 grid gap-4 md:grid-cols-3">
            {sampleInspectionPoints.map((point) => (
              <li
                key={point.title}
                className="rounded-xl border border-zinc-200 bg-white p-5"
              >
                <div className="flex items-baseline gap-2">
                  <span className="font-mono text-sm font-medium tabular-nums text-blue-700">
                    {point.step}
                  </span>
                  <h3 className="text-base font-semibold text-zinc-950">{point.title}</h3>
                </div>
                <p className="mt-2 text-sm leading-6 text-zinc-600">{point.body}</p>
              </li>
            ))}
          </ol>
        </section>

        <div className="fade-up fade-up-3 mt-10 grid gap-6 lg:grid-cols-[minmax(0,1fr)_22rem] lg:items-start">
          <section className="order-last min-w-0 rounded-xl border border-zinc-200 bg-white p-6 sm:p-8 lg:order-first">
            <p className="text-base font-semibold text-zinc-950">Intelligence narrative</p>
            <ReportNarrative markdown={SAMPLE_REPORT.markdown_content ?? ''} />
          </section>
          <aside className="order-first rounded-xl border border-zinc-200 bg-white p-5 lg:order-last lg:sticky lg:top-24">
            <SourceEvidence
              sources={SAMPLE_REPORT.web_sources}
              dateLabel="Captured"
              heading="Sources"
              attributionStatus={SAMPLE_REPORT.claim_attribution_status}
              attributionVersion={SAMPLE_REPORT.claim_attribution_version}
              evidenceAdmissibility={SAMPLE_REPORT.evidence_admissibility}
            />
          </aside>
        </div>

        <div className="mt-16 space-y-8 py-4">
          <WorkspaceHandoff href="/generate" />

          <aside
            aria-labelledby="newsletter-discovery-heading"
            className="flex flex-col gap-5 rounded-xl border border-zinc-200 bg-white px-6 py-5 sm:flex-row sm:items-center sm:justify-between"
          >
            <div className="min-w-0 max-w-xl">
              <p className="text-sm font-medium text-zinc-500">Email briefings</p>
              <h2
                id="newsletter-discovery-heading"
                className="mt-1 text-lg font-semibold tracking-tight text-zinc-950"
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
              className="tactile-press group inline-flex h-11 shrink-0 items-center justify-center gap-2 self-start rounded-lg border border-zinc-300 bg-white px-5 text-sm font-medium text-zinc-900 transition-colors duration-150 hover:border-zinc-400 hover:bg-zinc-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 focus-visible:ring-offset-2 sm:self-auto"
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
    </main>
  );
}
