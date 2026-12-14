'use client';

import React, { useEffect } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { ArrowRightIcon } from '@heroicons/react/24/outline';

import { WorkspaceHandoff } from '@/components/WorkspaceHandoff';
import { useAuth } from '@/contexts/AuthContext';
import { PORTFOLIO_SIBLING_LINKS } from '@/lib/public-context';
import { getEvaluationGatePresentation } from '@/lib/report-query';
import { SAMPLE_REPORT, SAMPLE_REPORT_CARD } from '@/lib/sample-report';

const sampleGate = getEvaluationGatePresentation(SAMPLE_REPORT);

const steps = [
  {
    n: '01',
    title: 'Name a target',
    body: 'A malware family, attack tool, or exposed technology that needs a source-backed profile.',
  },
  {
    n: '02',
    title: 'Research and synthesis',
    body: 'Sources are gathered and analyzed into a structured profile, with inspectable evidence retained for review.',
  },
  {
    n: '03',
    title: 'Review the report',
    body: 'Read the narrative, detection guidance, and mitigations, then save it to your review queue.',
  },
];

export default function Landing() {
  const { user, loading } = useAuth();
  const router = useRouter();

  useEffect(() => {
    if (!loading && user) {
      router.replace('/dashboard');
    }
  }, [user, loading, router]);

  return (
    <main data-surface="landing" className="overflow-x-hidden bg-[var(--surface-0)]">
      <section className="landing-hero">
        <div className="landing-layout lg:mx-auto lg:grid lg:w-full lg:max-w-5xl lg:grid-cols-[minmax(0,1fr)_minmax(0,26rem)] lg:items-center lg:gap-14 lg:px-8">
          <div className="landing-intro fade-up">
            <p className="text-sm font-medium text-blue-700">Source-backed threat intelligence</p>
            <h1 className="mt-4 text-balance text-4xl font-semibold leading-[1.08] tracking-tight text-zinc-950 sm:text-5xl">
              Threat reports you can actually defend
            </h1>
            <p className="mt-5 max-w-md text-lg leading-8 text-zinc-600">
              SentrySearch researches malware, attack tools, and exposed
              technologies, then assembles a structured report with detection
              guidance and inspectable source evidence alongside the report.
            </p>
            <div className="mt-8 flex flex-col gap-3 sm:flex-row">
              <Link
                href="/auth/signup"
                className="tactile-press group inline-flex h-11 items-center justify-center gap-2 rounded-lg bg-zinc-950 px-6 text-base font-medium text-white transition-colors duration-150 hover:bg-zinc-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-zinc-950 focus-visible:ring-offset-2"
              >
                Get started
                <ArrowRightIcon className="h-4 w-4 transition-transform duration-150 group-hover:translate-x-0.5" />
              </Link>
              <Link
                href="/auth/signin"
                className="inline-flex h-11 items-center justify-center rounded-lg border border-zinc-300 bg-white px-6 text-base font-medium text-zinc-800 transition-colors duration-150 hover:bg-zinc-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-zinc-400 focus-visible:ring-offset-2"
              >
                Sign in
              </Link>
            </div>
            <p className="mt-4 text-balance text-base text-zinc-600">
              Or{' '}
              <Link
                href="/sample"
                className="font-medium text-blue-700 underline-offset-4 hover:underline"
              >
                see a sample report
              </Link>{' '}
              — no account needed.
            </p>
          </div>

          <Link
            href="/sample"
            className="fade-up fade-up-2 group mx-6 my-12 block rounded-xl border border-zinc-200 bg-white transition-colors duration-150 hover:border-zinc-300 focus:outline-none focus-visible:ring-2 focus-visible:ring-zinc-400 focus-visible:ring-offset-2 sm:mx-auto sm:w-full sm:max-w-xl lg:m-0"
          >
            <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2 border-b border-zinc-200 px-5 py-4">
              <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1.5">
                <span className="whitespace-nowrap text-base font-semibold text-zinc-950">{SAMPLE_REPORT.tool_name}</span>
                <span className={`shrink-0 whitespace-nowrap rounded-md px-2 py-1 text-sm font-medium ${sampleGate.classes}`}>
                  {sampleGate.badge}
                </span>
              </div>
              <span className="shrink-0 whitespace-nowrap text-sm text-zinc-400">Example report</span>
            </div>
            <div className="divide-y divide-zinc-100">
              {SAMPLE_REPORT_CARD.findings.map((finding, index) => (
                <div key={finding} className="px-5 py-4">
                  <p className="text-base leading-7 text-zinc-800">{finding}</p>
                  <p className="mt-2 font-mono text-sm text-zinc-500">
                    source · {SAMPLE_REPORT.web_sources[index]?.domain}
                  </p>
                </div>
              ))}
            </div>
            <div className="flex items-center gap-1.5 border-t border-zinc-100 px-5 py-3 text-base font-medium text-blue-700">
              View full sample report
              <ArrowRightIcon className="h-4 w-4 transition-transform duration-150 group-hover:translate-x-0.5" />
            </div>
          </Link>
        </div>
      </section>

      <section className="border-y border-zinc-200 bg-white">
        <div className="mx-auto max-w-5xl px-6 py-20 lg:px-8">
          <div className="max-w-2xl">
            <p className="text-sm font-medium text-blue-700">How it works</p>
            <h2 className="mt-3 text-2xl font-semibold tracking-tight text-zinc-950">
              From a name to a report you can defend
            </h2>
          </div>

          <ol className="mt-10 grid gap-10 sm:grid-cols-3 sm:gap-12">
            {steps.map((step) => (
              <li key={step.n}>
                <span className="text-sm font-semibold tabular-nums text-blue-700">Step {step.n}</span>
                <h3 className="mt-4 text-lg font-semibold text-zinc-950">{step.title}</h3>
                <p className="mt-2 text-base leading-7 text-zinc-600">{step.body}</p>
              </li>
            ))}
          </ol>
        </div>
      </section>

      <section className="mx-auto max-w-5xl px-6 py-20 lg:px-8">
        <WorkspaceHandoff href="/auth/signup" />
      </section>

      <footer className="border-t border-zinc-200">
        <div className="mx-auto flex max-w-5xl flex-col gap-5 px-6 py-10 text-sm text-zinc-600 lg:px-8">
          <div className="flex flex-col justify-between gap-2 sm:flex-row sm:items-center">
            <p className="text-base font-medium text-zinc-950">SentrySearch</p>
            <p className="text-base text-zinc-500">Source-backed threat intelligence.</p>
          </div>
          <nav
            aria-label="Portfolio and briefings"
            className="border-t border-zinc-200 pt-5"
          >
            <ul className="flex flex-wrap items-center gap-x-5 gap-y-2">
              {PORTFOLIO_SIBLING_LINKS.map((item) => (
                <li key={item.href}>
                  <a
                    href={item.href}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center rounded-sm py-1 font-medium text-zinc-600 underline-offset-4 transition-colors hover:text-zinc-950 hover:underline focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 focus-visible:ring-offset-2"
                  >
                    {item.label}
                  </a>
                </li>
              ))}
            </ul>
          </nav>
        </div>
      </footer>
    </main>
  );
}
