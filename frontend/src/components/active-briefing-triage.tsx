'use client';

import React from 'react';
import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import { ArrowRightIcon, ArrowUpRightIcon } from '@heroicons/react/24/outline';

import {
  buildActiveBriefingTriage,
  loadPublicBriefingFeeds,
  SENTRYDIGEST_HOME_URL,
  type ActiveBriefingTriageResult,
  type ActiveExploitationTier,
  type FetchPublicJsonGateway,
  type PublicBriefingFeedsResult,
  type WorkspaceReportMatchCandidate,
} from '@/lib/public-briefing-signals';

export const ACTIVE_BRIEFING_SIGNALS_QUERY_KEY = [
  'public-briefing-signals',
  'active-triage',
] as const;

const PUBLIC_BRIEFING_STALE_TIME_MS = 5 * 60 * 1000;

const TIER_BADGE_CLASSES: Record<ActiveExploitationTier, string> = {
  going_wild: 'border-red-300 bg-red-100 text-red-900 font-semibold',
  confirmed_exploited: 'border-amber-300 bg-amber-100 text-amber-950 font-semibold',
};

const FOCUS_RING_CLASS =
  'focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] focus-visible:ring-offset-2';

export type ActiveBriefingTriageViewProps = {
  triage?: ActiveBriefingTriageResult;
  isLoading: boolean;
  isFetching?: boolean;
  onRetry?: () => void;
};

export function ActiveBriefingTriageView({
  triage,
  isLoading,
  isFetching = false,
  onRetry,
}: ActiveBriefingTriageViewProps) {
  return (
    <section
      data-contract="Dashboard.ActiveBriefingTriage.v1"
      aria-labelledby="active-briefing-triage-heading"
      className="mt-6 border-t border-[var(--border)] pt-6"
    >
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0 max-w-3xl">
          <h2
            id="active-briefing-triage-heading"
            className="text-base font-semibold text-zinc-950"
          >
            Active exploitation signals
          </h2>
          <p className="mt-1 text-sm leading-6 text-zinc-600">
            Public telemetry from SentryDigest and SentryInsight for defender triage. These
            signals reflect external reporting and do not imply local asset exposure; workspace
            matching runs locally in your browser.
          </p>
        </div>

        <div className="flex shrink-0 flex-wrap items-center gap-3 text-sm text-zinc-500">
          {!isLoading && triage?.issueDate ? (
            <span className="tabular-nums">Issue {triage.issueDate}</span>
          ) : null}
          <a
            href={SENTRYDIGEST_HOME_URL}
            target="_blank"
            rel="noopener noreferrer"
            className={`inline-flex items-center gap-1 rounded-sm font-medium text-blue-700 hover:underline ${FOCUS_RING_CLASS}`}
          >
            SentryDigest
            <ArrowUpRightIcon className="h-4 w-4" aria-hidden="true" />
          </a>
        </div>
      </div>

      {!isLoading && triage && triage.status !== 'unavailable' && triage.insightStatus === 'unavailable' ? (
        <p className="mt-2 text-sm text-zinc-500">
          SentryInsight cross-check is currently unavailable; SentryDigest signals remain shown.
        </p>
      ) : null}

      <div className="mt-4">
        {isLoading ? (
          <div
            className="space-y-3"
            role="status"
            aria-label="Loading active exploitation signals"
          >
            {[0, 1, 2].map((index) => (
              <div
                key={index}
                aria-hidden="true"
                className="h-16 animate-pulse rounded-md bg-[var(--surface-2)]"
              />
            ))}
          </div>
        ) : !triage || triage.status === 'unavailable' ? (
          <div
            data-triage-status="unavailable"
            role="status"
            className="rounded-lg border border-[var(--border)] bg-[var(--surface-1)] px-4 py-5"
          >
            <p className="text-sm font-medium text-zinc-950">
              Public briefing signals are unavailable right now
            </p>
            <p className="mt-1 text-sm leading-6 text-zinc-600">
              Could not verify current SentryDigest exploitation signals. No signal count is
              assumed, and your saved workspace reports remain unaffected.
            </p>
            {onRetry ? (
              <button
                type="button"
                onClick={onRetry}
                disabled={isFetching}
                className={`mt-3 rounded-sm text-sm font-medium text-blue-700 underline underline-offset-4 hover:text-blue-800 disabled:cursor-not-allowed disabled:opacity-50 ${FOCUS_RING_CLASS}`}
              >
                {isFetching ? 'Retrying public signals…' : 'Retry public signals'}
              </button>
            ) : null}
          </div>
        ) : triage.status === 'empty' ? (
          <div
            data-triage-status="empty"
            className="rounded-lg border border-dashed border-[var(--border-strong)] px-4 py-6"
          >
            <p className="text-sm font-medium text-zinc-950">
              No active going-wild or confirmed-exploited CVEs in the current public briefing
            </p>
            <p className="mt-1 text-sm leading-6 text-zinc-600">
              Lower-tier watches remain browsable on SentryDigest.
            </p>
          </div>
        ) : (
          <div data-triage-status="ok">
            {triage.totalActiveCount > triage.items.length ? (
              <p className="mb-3 text-sm tabular-nums text-zinc-500">
                Showing top {triage.items.length} of {triage.totalActiveCount} active exploitation
                signals.
              </p>
            ) : null}
            <ul className="divide-y divide-[var(--border)] border-y border-[var(--border)]">
              {triage.items.map((item) => (
                <li
                  key={item.cveId}
                  data-signal-cve={item.cveId}
                  className="flex flex-col gap-3 py-4 lg:flex-row lg:items-start lg:justify-between lg:gap-6"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-sm font-semibold text-zinc-950">
                        {item.cveId}
                      </span>
                      <span
                        data-signal-tier={item.tier}
                        className={`inline-flex items-center rounded-sm border px-2 py-0.5 text-sm ${TIER_BADGE_CLASSES[item.tier]}`}
                      >
                        {item.tierLabel}
                      </span>
                      {item.workspaceMatch ? (
                        <Link
                          href={`/reports/${item.workspaceMatch.reportId}`}
                          aria-label={`In workspace: open report ${item.workspaceMatch.toolName}`}
                          className={`inline-flex items-center gap-1 rounded-sm border border-emerald-200 bg-emerald-50 px-2 py-0.5 text-sm font-medium text-emerald-900 hover:bg-emerald-100 ${FOCUS_RING_CLASS}`}
                        >
                          In workspace
                        </Link>
                      ) : (
                        <span className="inline-flex items-center rounded-md border border-[var(--border)] bg-[var(--surface-2)] px-2 py-0.5 text-sm font-medium text-zinc-700">
                          Not yet profiled
                        </span>
                      )}
                      {item.inSentryInsight === true && item.insightReportUrl ? (
                        <a
                          href={item.insightReportUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className={`inline-flex items-center gap-1 rounded-sm border border-blue-200 bg-blue-50 px-2 py-0.5 text-sm font-medium text-blue-900 hover:bg-blue-100 ${FOCUS_RING_CLASS}`}
                        >
                          Also in SentryInsight
                          <ArrowUpRightIcon className="h-3.5 w-3.5" aria-hidden="true" />
                        </a>
                      ) : null}
                    </div>

                    {item.headline ? (
                      <p className="mt-1.5 text-sm leading-6 text-zinc-700">
                        <a
                          href={item.digestItemUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className={`rounded-sm hover:text-zinc-950 hover:underline ${FOCUS_RING_CLASS}`}
                        >
                          {item.headline}
                        </a>
                      </p>
                    ) : null}

                    {item.telemetryCues.length > 0 ? (
                      <p className="mt-1 text-sm tabular-nums text-zinc-500">
                        {item.telemetryCues.join(' · ')}
                      </p>
                    ) : null}
                  </div>

                  <div className="flex shrink-0 flex-wrap items-center gap-2 lg:justify-end">
                    <Link
                      href={item.primaryGenerateHref}
                      prefetch={false}
                      aria-label={`Profile ${item.cveId} with technology risk methodology`}
                      className={`inline-flex h-9 items-center justify-center gap-1.5 rounded-md border border-[var(--border-strong)] bg-[var(--surface-1)] px-3 text-sm font-medium text-zinc-900 transition-colors hover:bg-[var(--surface-2)] ${FOCUS_RING_CLASS}`}
                    >
                      Profile risk
                      <ArrowRightIcon className="h-4 w-4" aria-hidden="true" />
                    </Link>
                    <Link
                      href={item.detectionGenerateHref}
                      prefetch={false}
                      aria-label={`Assess detection coverage for ${item.cveId}`}
                      className={`inline-flex h-9 items-center justify-center rounded-md px-3 text-sm font-medium text-zinc-700 transition-colors hover:bg-[var(--surface-2)] hover:text-zinc-950 ${FOCUS_RING_CLASS}`}
                    >
                      Detection coverage
                    </Link>
                  </div>
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </section>
  );
}

export type ActiveBriefingTriageProps = {
  workspaceReports?: readonly WorkspaceReportMatchCandidate[];
  gateway?: FetchPublicJsonGateway;
};

export function ActiveBriefingTriage({
  workspaceReports = [],
  gateway,
}: ActiveBriefingTriageProps) {
  const { data: feeds, isLoading, isFetching, isError, refetch } =
    useQuery<PublicBriefingFeedsResult>({
      queryKey: [...ACTIVE_BRIEFING_SIGNALS_QUERY_KEY],
      queryFn: ({ signal }) => loadPublicBriefingFeeds({ gateway, signal }),
      staleTime: (query) =>
        query.state.data?.status === 'unavailable' ? 0 : PUBLIC_BRIEFING_STALE_TIME_MS,
      retry: false,
      refetchOnWindowFocus: false,
    });

  const triage = React.useMemo<ActiveBriefingTriageResult | undefined>(() => {
    if (isLoading) {
      return undefined;
    }
    if (isError || !feeds) {
      return {
        status: 'unavailable',
        failureReason: 'network',
        items: [],
        totalActiveCount: null,
        issueDate: null,
        insightStatus: 'unavailable',
      };
    }
    return buildActiveBriefingTriage(feeds, workspaceReports);
  }, [feeds, isError, isLoading, workspaceReports]);

  return (
    <ActiveBriefingTriageView
      triage={triage}
      isLoading={isLoading}
      isFetching={isFetching && !isLoading}
      onRetry={() => {
        void refetch();
      }}
    />
  );
}
