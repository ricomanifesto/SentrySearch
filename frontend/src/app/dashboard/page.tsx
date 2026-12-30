'use client';

import React from 'react';
import Link from 'next/link';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  DocumentTextIcon,
  PlusIcon,
  MagnifyingGlassIcon,
  ArrowRightIcon,
} from '@heroicons/react/24/outline';

import { api, DASHBOARD_ANALYTICS_QUERY_KEY } from '@/lib/api';
import { AuthContext } from '@/contexts/auth-context';
import { listRefreshInterval, readReportList, reportDetailQuery } from '@/lib/report-cache';
import { formatRelativeTime } from '@/lib/utils';
import { ActivityFeed } from '@/components/activity-feed';
import { ActiveBriefingTriage } from '@/components/active-briefing-triage';
import { AuthGuard } from '@/components/auth-guard';
import { DashboardBriefingSignals } from '@/components/dashboard-briefing-signals';
import type { WorkspaceReportMatchCandidate } from '@/lib/public-briefing-signals';
import { formatTaxonomyLabel, getEvaluationGatePresentation } from '@/lib/report-query';
import { getReviewStatusClasses, getReviewStatusLabel } from '@/lib/report-status';
import { getAnalystDispositionClasses, getAnalystDispositionLabel } from '@/lib/analyst-disposition';

const THREAT_COVERAGE_ROW_LIMIT = 5;

type ThreatCoverageRow = {
  threatType: string;
  label: string;
  count: number;
  coveragePercent: number;
};

function buildThreatCoverageRows(distribution?: Record<string, number>): ThreatCoverageRow[] {
  if (!distribution) {
    return [];
  }

  const entries = Object.entries(distribution)
    .filter(([, count]) => Number.isFinite(count) && count > 0)
    .sort(([, a], [, b]) => b - a)
    .slice(0, THREAT_COVERAGE_ROW_LIMIT);

  const maxCount = Math.max(...entries.map(([, count]) => count), 0);

  return entries.map(([threatType, count]) => ({
    threatType,
    label: formatTaxonomyLabel(threatType),
    count,
    coveragePercent: maxCount > 0 ? Math.max(8, Math.round((count / maxCount) * 100)) : 0,
  }));
}

export default function Dashboard() {
  return (
    <AuthGuard>
      <AuthContext.Consumer>
        {(auth) => {
          const userId = auth?.user?.id ?? null;
          return <DashboardWorkspace key={userId ?? 'anonymous'} userId={userId} />;
        }}
      </AuthContext.Consumer>
    </AuthGuard>
  );
}

function DashboardWorkspace({ userId }: { userId: string | null }) {
  const queryClient = useQueryClient();
  const isAuthenticated = Boolean(userId);
  const { data: analytics, isFetched: analyticsFetched, error: analyticsError } = useQuery({
    queryKey: [...DASHBOARD_ANALYTICS_QUERY_KEY],
    queryFn: ({ signal }) => api.getDashboardAnalytics({ signal }),
    enabled: isAuthenticated,
  });

  const {
    data: recentReports,
    isPending: reportsPending,
    error: reportsError,
    refetch: refetchReports,
  } = useQuery({
    queryKey: ['reports', 'recent', userId],
    queryFn: (context) => readReportList(context, api.listReports(1, 5, {
      requires_action: true,
    }, { signal: context.signal })),
    enabled: isAuthenticated,
    refetchInterval: listRefreshInterval,
  });

  const { data: workspaceReports } = useQuery({
    queryKey: ['reports', 'workspace-signal-index', userId],
    queryFn: ({ signal }) => api.listReports(1, 100, { query: 'CVE-' }, { signal }),
    enabled: isAuthenticated,
  });

  const workspaceMatchCandidates = React.useMemo<WorkspaceReportMatchCandidate[]>(() => {
    const byId = new Map<string, WorkspaceReportMatchCandidate>();
    const addCandidate = (candidate: WorkspaceReportMatchCandidate) => {
      if (candidate.id && candidate.tool_name && !byId.has(candidate.id)) {
        byId.set(candidate.id, candidate);
      }
    };
    workspaceReports?.reports.forEach(addCandidate);
    recentReports?.reports.forEach(addCandidate);
    analytics?.recent_activity.forEach((item) =>
      addCandidate({ id: item.id, tool_name: item.tool_name }),
    );
    return Array.from(byId.values());
  }, [analytics?.recent_activity, recentReports?.reports, workspaceReports?.reports]);

  const threatCoverageRows = React.useMemo(
    () => buildThreatCoverageRows(analytics?.threat_distribution),
    [analytics?.threat_distribution],
  );

  // A retry after a failure sets the query back to pending. Keep what is shown
  // until it answers, so the page does not switch to loading at every retry.
  const analyticsLoading = !analytics && !analyticsFetched;
  const analyticsUnavailable = Boolean(analyticsError) || (!analytics && analyticsFetched);

  // Only a loaded total can say that the library is empty.
  const totalReports = analytics?.summary.total_reports;
  const checkingEmptyQueue = recentReports?.reports.length === 0 && analyticsLoading;

  return (
      <div data-surface="dashboard-workspace" className="overflow-x-hidden bg-[var(--surface-0)]">
        <div className="mx-auto max-w-6xl space-y-6 px-4 py-6 sm:px-6 sm:py-8 lg:px-8">
          <header className="max-w-2xl">
            <h1 className="font-display text-3xl font-medium tracking-tight text-zinc-950 sm:text-4xl">
              Your intelligence workspace
            </h1>
            <p className="mt-2 text-base leading-7 text-zinc-600">
              Track generated reports, source coverage, and review readiness before opening
              the next investigation.
            </p>
          </header>

          <section
            data-contract="Action.PrimaryInvestigation.v1"
            className="flex flex-wrap items-center gap-3"
          >
            <Link
              href="/generate"
              className="tactile-press group inline-flex h-11 items-center justify-center gap-2 rounded-md bg-zinc-950 px-5 text-base font-medium text-[var(--surface-0)] transition-colors hover:bg-zinc-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] focus-visible:ring-offset-2"
            >
              <PlusIcon className="h-5 w-5" aria-hidden="true" />
              Generate intelligence
            </Link>
            <Link
              href="/reports"
              className="inline-flex h-11 items-center justify-center gap-2 rounded-md border border-[var(--border-strong)] bg-[var(--surface-1)] px-4 text-sm font-medium text-zinc-800 transition-colors hover:bg-[var(--surface-2)] focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] focus-visible:ring-offset-2"
            >
              <MagnifyingGlassIcon className="h-4 w-4" aria-hidden="true" />
              Search and filter reports
            </Link>
            <Link
              href="/reports?review_state=all"
              className="inline-flex h-11 items-center justify-center gap-2 rounded-md px-3 text-sm font-medium text-zinc-700 transition-colors hover:bg-[var(--surface-2)] hover:text-zinc-950 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] focus-visible:ring-offset-2"
            >
              <DocumentTextIcon className="h-4 w-4" aria-hidden="true" />
              Review saved reports
            </Link>
          </section>

          <DashboardBriefingSignals analytics={analytics} isLoading={analyticsLoading} />

          <ActiveBriefingTriage workspaceReports={workspaceMatchCandidates} />

          <div className="grid grid-cols-1 gap-x-8 gap-y-8 lg:grid-cols-[minmax(0,1fr)_minmax(0,0.85fr)_minmax(0,0.85fr)]">
            <section className="min-w-0 border-t border-[var(--border)] pt-6">
              <div className="flex items-center justify-between gap-3">
                <h2 className="text-base font-semibold text-zinc-950">Review queue</h2>
                <Link href="/reports?review_state=all" className="text-sm font-medium text-blue-700 hover:underline">
                  All reports
                </Link>
              </div>
              <p className="mt-1 text-sm text-zinc-500">Continue failed runs, evaluation recovery, and unresolved analyst judgments.</p>
              {reportsError && recentReports && (
                <p role="status" className="mt-1 text-sm text-zinc-500">The last refresh failed, so this list may be out of date.</p>
              )}
              <div className="mt-4">
                {reportsPending || checkingEmptyQueue ? (
                  <div className="space-y-3" role="status" aria-label="Loading recent reports">
                    {[...Array(3)].map((_, i) => (
                      <div key={i} className="h-10 animate-pulse rounded-md bg-[var(--surface-2)]" />
                    ))}
                  </div>
                ) : reportsError && !recentReports ? (
                  <div className="rounded-lg border border-red-200 bg-red-50 px-4 py-5" role="alert">
                    <p className="text-sm font-medium text-red-900">Couldn&apos;t load your reports</p>
                    <p className="mt-1 text-sm leading-6 text-red-700">
                      The review queue is unavailable right now. Your saved records have not been removed.
                    </p>
                    <button
                      type="button"
                      onClick={() => refetchReports()}
                      className="mt-3 text-sm font-medium text-red-800 underline underline-offset-4 hover:text-red-900"
                    >
                      Retry loading reports
                    </button>
                  </div>
                ) : recentReports?.reports.length ? (
                  <ul className="divide-y divide-[var(--border)]">
                    {recentReports.reports.map((report) => {
                      const evaluationGate = getEvaluationGatePresentation(report);
                      const prioritizeDisposition =
                        report.review_status === 'reviewable' && report.eligible_for_judgment;
                      return (
                        <li key={report.id} className="py-3 first:pt-0">
                          <div className="flex items-baseline justify-between gap-3">
                            <Link
                              href={`/reports/${report.id}`}
                              onNavigate={() => void queryClient.prefetchQuery(reportDetailQuery(report.id))}
                              className="block truncate rounded-sm text-sm font-medium text-zinc-950 hover:text-blue-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)]"
                            >
                              {report.tool_name}
                            </Link>
                            <span className="shrink-0 text-sm text-zinc-500 tabular-nums">{formatRelativeTime(report.created_at)}</span>
                          </div>
                          <div className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-sm">
                            {prioritizeDisposition ? (
                              <>
                                {report.eligible_for_judgment ? (
                                  <span className={`rounded-md px-2 py-0.5 font-medium ${getAnalystDispositionClasses(report.analyst_disposition)}`}>
                                    {getAnalystDispositionLabel(report.analyst_disposition)}
                                  </span>
                                ) : null}
                                <span className="text-zinc-600">{getReviewStatusLabel(report.review_status)}</span>
                              </>
                            ) : (
                              <>
                                <span className={`rounded-md px-2 py-0.5 font-medium ${getReviewStatusClasses(report.review_status)}`}>
                                  {getReviewStatusLabel(report.review_status)}
                                </span>
                                {report.eligible_for_judgment ? (
                                  <span className="text-zinc-600">
                                    {getAnalystDispositionLabel(report.analyst_disposition)}
                                  </span>
                                ) : null}
                              </>
                            )}
                            <span className="text-zinc-500 tabular-nums">· {evaluationGate.value}</span>
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                ) : (
                  <div className="rounded-lg border border-dashed border-[var(--border-strong)] px-4 py-8 text-center">
                    <p className="text-sm font-medium text-zinc-950">
                      {totalReports === 0 ? 'No reports yet' : 'No reports need action'}
                    </p>
                    <p className="mt-1 text-sm text-zinc-500">
                      {totalReports === 0
                        ? 'Generate your first report to start the review queue.'
                        : totalReports === undefined
                          ? 'No runs currently need retry, evaluation, revision, or analyst judgment. Open all reports to check your saved archive.'
                          : 'Your saved archive remains available; no runs currently need retry, evaluation, revision, or analyst judgment.'}
                    </p>
                    <Link
                      href={totalReports === 0 ? '/generate' : '/reports?review_state=all'}
                      className="mt-4 inline-flex items-center gap-1.5 text-sm font-medium text-blue-700 hover:underline"
                    >
                      {totalReports === 0 ? 'Generate intelligence' : 'Open all reports'}
                      <ArrowRightIcon className="h-4 w-4" aria-hidden="true" />
                    </Link>
                  </div>
                )}
              </div>
            </section>

            <section data-contract="Dashboard.ThreatCoverageMap.v1" className="min-w-0 border-t border-[var(--border)] pt-6">
              <h2 className="text-base font-semibold text-zinc-950">Coverage map</h2>
              <p className="mt-1 text-sm text-zinc-500">Threat patterns represented in saved reports.</p>
              <div className="mt-4">
                {analyticsLoading ? (
                  <div className="space-y-3" role="status" aria-label="Loading coverage map">
                    {[...Array(4)].map((_, i) => (
                      <div key={i} className="h-4 animate-pulse rounded bg-[var(--surface-2)]" />
                    ))}
                  </div>
                ) : threatCoverageRows.length > 0 ? (
                  <div className="space-y-3">
                    {threatCoverageRows.map((row) => (
                      <div key={row.threatType} className="flex items-center justify-between gap-3">
                        <span className="min-w-0 flex-1 truncate text-sm text-zinc-700">{row.label}</span>
                        <div className="flex items-center gap-2">
                          <div className="h-2 w-16 rounded-full bg-[var(--surface-2)]">
                            <div className="h-2 rounded-full bg-blue-600" style={{ width: `${row.coveragePercent}%` }} />
                          </div>
                          <span className="w-8 text-right text-sm font-medium tabular-nums text-zinc-950">{row.count}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="rounded-lg border border-dashed border-[var(--border-strong)] px-4 py-8 text-center">
                    <p className="text-sm text-zinc-500">
                      {analytics
                        ? 'Coverage appears once reports classify threat patterns.'
                        : 'Coverage is unavailable right now.'}
                    </p>
                  </div>
                )}
              </div>
            </section>

            <ActivityFeed limit={6} compact={true} />
          </div>

          {analyticsUnavailable && (
            <div role="alert" className="rounded-lg border border-red-200 bg-red-50 p-4">
              <p className="text-sm font-medium text-red-900">The briefing could not refresh</p>
              <p className="mt-1 text-sm leading-6 text-red-700">
                Try again shortly, or continue with saved reports while the data source reconnects.
              </p>
            </div>
          )}
        </div>
      </div>
  );
}
