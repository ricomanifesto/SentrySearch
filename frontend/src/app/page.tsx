'use client';

import React, { useEffect } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { ArrowRightIcon } from '@heroicons/react/24/outline';

import { useAuth } from '@/contexts/AuthContext';
import { PORTFOLIO_SIBLING_LINKS } from '@/lib/public-context';
import { getEvaluationGatePresentation } from '@/lib/report-query';
import { SAMPLE_REPORT, SAMPLE_REPORT_CARD } from '@/lib/sample-report';

const sampleGate = getEvaluationGatePresentation(SAMPLE_REPORT);

export default function Landing() {
  const { user, loading } = useAuth();
  const router = useRouter();

  useEffect(() => {
    if (!loading && user) {
      router.replace('/dashboard');
    }
  }, [user, loading, router]);

  return (
    <div data-surface="landing" className="overflow-x-hidden bg-[var(--surface-0)]">
      <section className="landing-hero">
        <div className="landing-layout lg:mx-auto lg:grid lg:w-full lg:max-w-5xl lg:grid-cols-[minmax(0,1fr)_minmax(0,26rem)] lg:items-center lg:gap-14 lg:px-8">
          <div className="landing-intro fade-up">
            <p className="text-sm font-medium text-blue-700">Source-backed threat intelligence</p>
            <h1 className="mt-4 text-balance text-4xl font-semibold leading-[1.08] tracking-tight text-zinc-950 sm:text-5xl">
              Threat reports you can actually defend
            </h1>
            <p className="mt-5 max-w-md text-lg leading-8 text-zinc-600">
              Look up a malware family, an attack tool, or an exposed technology.
              Follow a finding back to its source before you write a detection.
            </p>
            <div className="mt-8 flex flex-col gap-3 sm:flex-row">
              <Link
                href="/auth/signup"
                className="tactile-press group inline-flex h-11 items-center justify-center gap-2 rounded-lg bg-zinc-950 px-6 text-base font-medium text-white transition-colors duration-150 hover:bg-zinc-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-zinc-950 focus-visible:ring-offset-2"
              >
                Create account
                <ArrowRightIcon
                  className="h-4 w-4 transition-transform duration-150 group-hover:translate-x-0.5"
                  aria-hidden="true"
                />
              </Link>
              <Link
                href="/auth/signin"
                className="inline-flex h-11 items-center justify-center rounded-lg border border-zinc-300 bg-white px-6 text-base font-medium text-zinc-800 transition-colors duration-150 hover:bg-zinc-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-zinc-400 focus-visible:ring-offset-2"
              >
                Sign in
              </Link>
            </div>
            <p className="mt-4 text-balance text-base text-zinc-600">
              <Link
                href="/sample"
                className="rounded-sm font-medium text-blue-700 underline decoration-blue-300 underline-offset-4 transition-colors hover:text-blue-800 hover:decoration-blue-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 focus-visible:ring-offset-2"
              >
                Read the sample report
              </Link>{' '}
              without an account.
            </p>
          </div>

          <aside
            aria-label="Sample report preview"
            className="fade-up fade-up-2 mx-6 my-10 rounded-xl border border-zinc-200 bg-white sm:mx-auto sm:w-full sm:max-w-xl lg:m-0"
          >
            <div className="border-b border-zinc-200 px-5 py-4">
              <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2">
                <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1.5">
                  <span className="whitespace-nowrap text-base font-semibold text-zinc-950">
                    {SAMPLE_REPORT.tool_name}
                  </span>
                  <span className={`shrink-0 whitespace-nowrap rounded-md px-2 py-1 text-sm font-medium ${sampleGate.classes}`}>
                    {sampleGate.badge}
                  </span>
                </div>
                <span className="shrink-0 whitespace-nowrap text-sm text-zinc-500">Example report</span>
              </div>
              <p className="mt-2 text-sm leading-6 text-zinc-600">
                {SAMPLE_REPORT.checks_passed} of {SAMPLE_REPORT.checks_total} automated checks passed.
                {SAMPLE_REPORT.analyst_disposition === 'unreviewed'
                  ? ' No analyst review is recorded.'
                  : ''}
              </p>
            </div>

            <ul className="divide-y divide-zinc-100">
              {SAMPLE_REPORT_CARD.findings.map((finding) => {
                const source = SAMPLE_REPORT.web_sources.find(
                  (item) => item.source_id === finding.sourceId,
                );
                return (
                  <li key={finding.sourceId} className="px-5 py-4">
                    <p className="text-base leading-7 text-zinc-800">{finding.text}</p>
                    {source ? (
                      <a
                        href={`/sample#source-${finding.sourceId}`}
                        className="mt-2 inline-block rounded-sm font-mono text-sm font-medium text-blue-700 underline decoration-blue-300 underline-offset-4 transition-colors hover:text-blue-800 hover:decoration-blue-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 focus-visible:ring-offset-2"
                      >
                        {source.domain}
                        <span className="sr-only"> in sample report sources</span>
                      </a>
                    ) : null}
                  </li>
                );
              })}
            </ul>

            <div className="border-t border-zinc-100 px-5 py-3">
              <Link
                href="/sample"
                className="group inline-flex items-center gap-1.5 rounded-sm text-base font-medium text-blue-700 transition-colors hover:text-blue-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 focus-visible:ring-offset-2"
              >
                Open sample report
                <ArrowRightIcon
                  className="h-4 w-4 transition-transform duration-150 group-hover:translate-x-0.5"
                  aria-hidden="true"
                />
              </Link>
            </div>
          </aside>
        </div>
      </section>

      <footer className="border-t border-zinc-200">
        <div className="mx-auto flex max-w-5xl flex-col gap-3 px-6 py-6 text-sm text-zinc-600 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between sm:gap-x-8 sm:gap-y-2 lg:px-8">
          <p className="shrink-0 text-base font-medium text-zinc-950">SentrySearch</p>
          <nav aria-label="Portfolio and briefings">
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
    </div>
  );
}
