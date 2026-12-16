'use client';

import React, { useEffect } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { ArrowRightIcon } from '@heroicons/react/24/outline';

import { useAuth } from '@/contexts/auth-context';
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
    <div
      data-surface="landing"
      className="flex min-h-[calc(100dvh-var(--nav-height)-1px)] flex-col overflow-x-hidden bg-[var(--surface-0)]"
    >
      <section className="landing-hero">
        <div className="landing-layout lg:mx-auto lg:grid lg:w-full lg:max-w-5xl lg:grid-cols-[minmax(0,1fr)_minmax(0,25rem)] lg:items-center lg:gap-12 lg:px-8">
          <div className="landing-intro fade-up">
            <p className="text-sm font-medium tracking-wide text-[var(--accent-warm)]">
              Source-backed threat intelligence
            </p>
            <h1 className="mt-2.5 font-display text-balance text-4xl font-medium leading-[1.06] tracking-tight text-zinc-950 sm:text-5xl">
              Threat reports you can actually defend
            </h1>
            <p className="mt-3.5 max-w-md text-base leading-7 text-zinc-700 sm:text-lg sm:leading-8">
              Look up a threat, then check the sources behind each finding before you write a detection.
            </p>
            <div className="mt-6 flex flex-nowrap items-center gap-4">
              <Link
                href="/auth/signup"
                className="tactile-press group inline-flex h-11 shrink-0 items-center justify-center gap-2 rounded-md bg-zinc-950 px-4 text-base font-medium text-[var(--surface-0)] transition-colors duration-150 hover:bg-zinc-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] focus-visible:ring-offset-2 focus-visible:ring-offset-[var(--surface-0)] sm:px-5"
              >
                Create account
                <ArrowRightIcon
                  className="h-4 w-4 transition-transform duration-150 group-hover:translate-x-0.5"
                  aria-hidden="true"
                />
              </Link>
              <Link
                href="/auth/signin"
                className="inline-flex min-h-11 shrink-0 items-center whitespace-nowrap rounded-sm px-1 text-base font-medium text-zinc-900 underline decoration-[var(--border-strong)] underline-offset-4 transition-colors duration-150 hover:text-zinc-950 hover:decoration-[var(--accent-warm)] focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] focus-visible:ring-offset-2 focus-visible:ring-offset-[var(--surface-0)]"
              >
                Sign in
              </Link>
            </div>
            <p className="mt-3 text-balance text-sm text-zinc-700 sm:text-zinc-600">
              <Link
                href="/sample"
                className="rounded-sm font-medium text-blue-700 underline decoration-blue-300 underline-offset-4 transition-colors hover:text-blue-800 hover:decoration-blue-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] focus-visible:ring-offset-2"
              >
                Read the sample report
              </Link>{' '}
              or{' '}
              <Link
                href="/sandbox"
                className="rounded-sm font-medium text-blue-700 underline decoration-blue-300 underline-offset-4 transition-colors hover:text-blue-800 hover:decoration-blue-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] focus-visible:ring-offset-2"
              >
                try the interactive sandbox
              </Link>{' '}
              without an account.
            </p>
          </div>

          <aside
            aria-label="Sample report preview"
            className="fade-up fade-up-2 mx-5 my-7 rounded-md border border-[var(--sheet-border)] bg-[var(--sheet-bg)] backdrop-blur-xs sm:mx-auto sm:w-full sm:max-w-xl lg:m-0 lg:rounded-none lg:border-0 lg:bg-transparent lg:backdrop-blur-none"
          >
            <div className="border-b border-[var(--sheet-border)] px-4 py-3.5 lg:border-t lg:px-0">
              <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5">
                <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                  <span className="whitespace-nowrap font-display text-lg font-medium text-zinc-950">
                    {SAMPLE_REPORT.tool_name}
                  </span>
                  <span className={`shrink-0 whitespace-nowrap rounded-sm px-2 py-0.5 text-sm font-medium ${sampleGate.classes}`}>
                    {sampleGate.badge}
                  </span>
                </div>
                <span className="shrink-0 whitespace-nowrap text-sm text-zinc-600">Example report</span>
              </div>
              <p className="mt-1.5 text-sm leading-6 text-zinc-700 sm:text-zinc-600 tabular-nums">
                {SAMPLE_REPORT.checks_passed} of {SAMPLE_REPORT.checks_total} automated checks passed.
                {SAMPLE_REPORT.analyst_disposition === 'unreviewed'
                  ? ' No analyst review is recorded.'
                  : ''}
              </p>
            </div>

            <ul className="divide-y divide-[var(--sheet-border)]">
              {SAMPLE_REPORT_CARD.findings.map((finding) => {
                const source = SAMPLE_REPORT.web_sources.find(
                  (item) => item.source_id === finding.sourceId,
                );
                return (
                  <li
                    key={finding.sourceId}
                    className="border-l-2 border-l-transparent px-4 py-3.5 transition-colors duration-150 hover:border-l-[var(--accent-warm)] focus-within:border-l-[var(--accent-warm)] lg:pl-3 lg:pr-0"
                  >
                    <p className="text-sm leading-6 text-zinc-900 sm:text-base sm:leading-7">{finding.text}</p>
                    {source ? (
                      <a
                        href={`/sample#source-${finding.sourceId}`}
                        className="group mt-1.5 inline-flex items-center gap-1 rounded-sm font-mono text-sm font-medium text-blue-700 underline decoration-blue-300 underline-offset-4 transition-colors hover:text-blue-800 hover:decoration-[var(--accent-warm)] focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] focus-visible:ring-offset-2"
                      >
                        {source.domain}
                        <span className="sr-only"> in sample report sources</span>
                        <ArrowRightIcon
                          className="h-3.5 w-3.5 transition-transform duration-150 group-hover:translate-x-0.5"
                          aria-hidden="true"
                        />
                      </a>
                    ) : null}
                  </li>
                );
              })}
            </ul>
          </aside>
        </div>
      </section>

      <footer className="border-t border-[var(--border)] bg-[var(--surface-0)]">
        <div className="mx-auto flex max-w-5xl flex-col gap-3 px-6 py-5 text-sm text-zinc-600 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between sm:gap-x-8 sm:gap-y-2 lg:px-8">
          <p className="shrink-0 font-display text-base font-medium text-zinc-950">SentrySearch</p>
          <nav aria-label="Portfolio and briefings">
            <ul className="flex flex-wrap items-center gap-x-5 gap-y-2">
              {PORTFOLIO_SIBLING_LINKS.map((item) => (
                <li key={item.href}>
                  <a
                    href={item.href}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center rounded-sm py-1 font-medium text-zinc-600 underline-offset-4 transition-colors hover:text-zinc-950 hover:underline focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] focus-visible:ring-offset-2"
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
