'use client';

import React, { Suspense, useEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import { keepPreviousData, useQuery, useQueryClient } from '@tanstack/react-query';
import Link from 'next/link';
import { usePathname, useRouter, useSearchParams } from 'next/navigation';
import {
  FunnelIcon,
  MagnifyingGlassIcon,
  PlusIcon,
  ArrowRightIcon,
  XMarkIcon,
} from '@heroicons/react/24/outline';

import { api, type Report } from '@/lib/api';
import { isListUnavailable, listRefreshInterval, reportDetailQuery } from '@/lib/report-cache';
import {
  countActiveReportFilters,
  dateRangeFilterOptions,
  defaultReportQuery,
  evaluationGateFilterOptions,
  formatTaxonomyLabel,
  getEvaluationGatePresentation,
  reviewStateFilterOptions,
  reportSortOptions,
  reportQueryFromSearchParams,
  reportQuerySearchParams,
  sortOrderOptions,
  toReportSort,
  toSearchFilters,
  type ReportQueryState,
} from '@/lib/report-query';
import { formatDate, formatProcessingTime, formatRelativeTime } from '@/lib/utils';
import { AuthContext } from '@/contexts/auth-context';
import { ReportComparison } from '@/components/report/report-comparison';
import { AuthGuard } from '@/components/auth-guard';
import { getReviewStatusClasses, getReviewStatusLabel } from '@/lib/report-status';
import { getAnalystDispositionClasses, getAnalystDispositionLabel } from '@/lib/analyst-disposition';
import { getGenerationFailurePresentation } from '@/lib/generation-failure';
import { isReportEscapeDismiss, isReportSearchShortcut } from '@/lib/keyboard-shortcuts';

type ReviewQueueControlKey = 'reviewState' | 'threatType' | 'evaluationGate' | 'dateRangeDays' | 'sortBy' | 'sortOrder';

type ReviewQueueControl = {
  key: ReviewQueueControlKey;
  label: string;
  options: Array<{ value: string; label: string }>;
};

type ReportRecordSignal = {
  label: string;
  value: string;
  detail: string;
};

type FailedRunGroup = {
  target: string;
  reports: Report[];
};

function groupVisibleFailedRuns(reports: Report[]): FailedRunGroup[] {
  const grouped = new Map<string, FailedRunGroup>();
  for (const report of reports) {
    if (report.status !== 'failed') continue;
    const key = report.tool_name.trim().replaceAll(/\s+/g, ' ').toLocaleLowerCase();
    const group = grouped.get(key);
    if (group) {
      group.reports.push(report);
    } else {
      grouped.set(key, { target: report.tool_name, reports: [report] });
    }
  }
  return [...grouped.values()];
}

const selectClass =
  'mt-1 block h-11 w-full rounded-md border border-[var(--field-border)] bg-[var(--surface-1)] px-3 text-base text-zinc-950 outline-none transition-colors focus:border-[var(--accent)] focus:ring-2 focus:ring-[var(--bg-accent)] sm:text-sm';

const secondaryButtonClass =
  'tactile-press inline-flex h-11 items-center justify-center gap-2 rounded-md border border-[var(--border-strong)] bg-[var(--surface-1)] px-4 text-sm font-medium text-zinc-800 transition-colors hover:bg-[var(--surface-2)] focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)]';

const primaryButtonClass =
  'tactile-press inline-flex h-11 items-center justify-center gap-2 rounded-md bg-zinc-950 px-5 text-sm font-medium text-[var(--surface-0)] transition-colors hover:bg-zinc-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] focus-visible:ring-offset-2';

export default function ReportsPage() {
  return (
    <AuthGuard>
      <Suspense fallback={<ReportsLoadingState />}>
        <AuthContext.Consumer>
          {(auth) => <ReportsWorkspace key={auth?.user?.id} />}
        </AuthContext.Consumer>
      </Suspense>
    </AuthGuard>
  );
}

function ReportsLoadingState() {
  return (
    <div className="min-h-[60vh] bg-[var(--surface-0)] px-4 py-6 sm:px-6 sm:py-8 lg:px-8" role="status" aria-label="Loading review queue">
      <div className="mx-auto max-w-6xl space-y-4">
        <div className="h-10 w-64 animate-pulse rounded-md bg-[var(--surface-2)]" />
        {[...Array(4)].map((_, index) => <div key={index} className="h-32 animate-pulse rounded-lg bg-[var(--surface-2)]" />)}
      </div>
    </div>
  );
}

const subscribeNoop = () => () => undefined;

function getSearchShortcutHint(): string {
  const platform = typeof navigator !== 'undefined' ? (navigator.platform || navigator.userAgent || '') : '';
  return /(Mac|iPhone|iPad|iPod)/i.test(platform) ? '⌘K' : 'Ctrl+K';
}

const SEARCH_DEBOUNCE_MS = 250;

function ReportsWorkspace() {
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const filters = useMemo(
    () => reportQueryFromSearchParams(new URLSearchParams(searchParams.toString())),
    [searchParams],
  );
  const currentPage = Math.max(1, Number.parseInt(searchParams.get('page') || '1', 10) || 1);
  const [showFilters, setShowFilters] = useState(false);
  const [searchInput, setSearchInput] = useState(filters.query);
  const shortcutHint = useSyncExternalStore(subscribeNoop, getSearchShortcutHint, () => 'Ctrl+K');
  const lastSyncedQueryRef = useRef(filters.query);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const filterToggleRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      const target = event.target instanceof HTMLElement ? event.target : null;
      if (
        isReportSearchShortcut({
          key: event.key,
          keyCode: event.keyCode,
          metaKey: event.metaKey,
          ctrlKey: event.ctrlKey,
          altKey: event.altKey,
          shiftKey: event.shiftKey,
          isComposing: event.isComposing,
          defaultPrevented: event.defaultPrevented,
          target,
        })
      ) {
        if (document.getElementById('mobile-navigation')) {
          return;
        }
        event.preventDefault();
        searchInputRef.current?.focus();
        searchInputRef.current?.select();
      } else if (
        showFilters &&
        !document.getElementById('mobile-navigation') &&
        isReportEscapeDismiss({
          key: event.key,
          keyCode: event.keyCode,
          isComposing: event.isComposing,
          defaultPrevented: event.defaultPrevented,
          target,
        })
      ) {
        event.preventDefault();
        setShowFilters(false);
        filterToggleRef.current?.focus();
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [showFilters]);

  const replaceQuery = React.useCallback((nextFilters: ReportQueryState, page = 1) => {
    const params = reportQuerySearchParams(nextFilters, page).toString();
    router.replace(params ? `${pathname}?${params}` : pathname, { scroll: false });
  }, [pathname, router]);

  useEffect(() => {
    if (filters.query !== lastSyncedQueryRef.current) {
      lastSyncedQueryRef.current = filters.query;
      setSearchInput(filters.query);
    }
  }, [filters.query]);

  useEffect(() => {
    if (searchInput === filters.query) {
      return;
    }

    if (searchInput === '') {
      lastSyncedQueryRef.current = '';
      replaceQuery({ ...filters, query: '' }, 1);
      return;
    }

    const timerId = window.setTimeout(() => {
      lastSyncedQueryRef.current = searchInput;
      replaceQuery({ ...filters, query: searchInput }, 1);
    }, SEARCH_DEBOUNCE_MS);

    return () => window.clearTimeout(timerId);
  }, [filters, replaceQuery, searchInput]);

  const activeFilterCount = countActiveReportFilters(filters);
  const hasActiveFilters = activeFilterCount > 0;
  const isUnnarrowedActionableQueue = filters.reviewState === 'actionable' && !hasActiveFilters;

  const {
    data: reportsData,
    isLoading,
    isFetching,
    isPlaceholderData,
    error,
    refetch: refetchReports,
  } = useQuery({
    queryKey: ['reports', 'list', currentPage, filters],
    queryFn: ({ signal }) => api.searchReports(
      toSearchFilters(filters),
      currentPage,
      20,
      toReportSort(filters),
      { signal },
    ),
    placeholderData: keepPreviousData,
    refetchInterval: listRefreshInterval,
  });

  const isUnavailable = isListUnavailable(error, reportsData);

  const { data: filterOptions } = useQuery({
    queryKey: ['search', 'filters'],
    queryFn: ({ signal }) => api.getSearchFilters({ signal }),
  });

  const {
    data: libraryCount,
    isPending: libraryCountPending,
    isError: libraryCountError,
  } = useQuery({
    queryKey: ['reports', 'library-count'],
    queryFn: ({ signal }) => api.listReports(1, 1, undefined, { signal }),
    enabled: isUnnarrowedActionableQueue && reportsData?.pagination.total === 0,
  });

  const threatTypeOptions = useMemo(() => [
    { value: '', label: 'All threat types' },
    ...(filterOptions?.threat_types.map((type) => ({
      value: type,
      label: formatTaxonomyLabel(type),
    })) || []),
  ], [filterOptions]);

  const sortByOptions = useMemo(
    () => (filters.sortBy === 'quality_score'
      ? [...reportSortOptions, { value: 'quality_score', label: 'Legacy 0–5 score' }]
      : reportSortOptions),
    [filters.sortBy],
  );

  const reviewQueueControls: ReviewQueueControl[] = useMemo(() => [
    { key: 'reviewState', label: 'Review state', options: reviewStateFilterOptions },
    { key: 'threatType', label: 'Threat type', options: threatTypeOptions },
    { key: 'evaluationGate', label: 'Evaluation gate', options: evaluationGateFilterOptions },
    { key: 'dateRangeDays', label: 'Date range', options: dateRangeFilterOptions },
    { key: 'sortBy', label: 'Sort by', options: sortByOptions },
    { key: 'sortOrder', label: 'Order', options: sortOrderOptions },
  ], [sortByOptions, threatTypeOptions]);

  const handleFilterChange = (key: ReviewQueueControlKey, value: string) => {
    lastSyncedQueryRef.current = searchInput;
    replaceQuery({ ...filters, query: searchInput, [key]: value } as ReportQueryState, 1);
  };

  const handleSearchChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    setSearchInput(e.target.value);
  };

  const handleClearSearch = () => {
    setSearchInput('');
    searchInputRef.current?.focus();
  };

  const handleSearchKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.defaultPrevented || e.nativeEvent.isComposing || e.keyCode === 229) {
      return;
    }
    if (e.key === 'Escape') {
      if (searchInput) {
        e.preventDefault();
        e.stopPropagation();
        setSearchInput('');
      } else if (showFilters) {
        e.preventDefault();
        e.stopPropagation();
        setShowFilters(false);
      }
    }
  };

  const clearFilters = () => {
    lastSyncedQueryRef.current = defaultReportQuery.query;
    setSearchInput(defaultReportQuery.query);
    replaceQuery({ ...defaultReportQuery }, 1);
  };

  const totalReports = reportsData?.pagination.total ?? 0;
  const isUnnarrowedEmpty = isUnnarrowedActionableQueue && totalReports === 0;
  const isLibraryCountPending = isUnnarrowedEmpty && libraryCountPending && !libraryCountError;
  const isLibraryCountUnavailable = isUnnarrowedEmpty && libraryCountError;
  const isClearDefaultQueue =
    isUnnarrowedEmpty && !libraryCountPending && !libraryCountError && (libraryCount?.pagination.total ?? 0) > 0;
  const excludedOnPage = reportsData?.pagination.excluded_on_page ?? 0;
  const pageStart = reportsData ? ((reportsData.pagination.page - 1) * reportsData.pagination.limit) + 1 : 0;
  const pageEnd = reportsData ? Math.min(reportsData.pagination.page * reportsData.pagination.limit, reportsData.pagination.total) : 0;
  const failedRunGroups = useMemo(
    () => groupVisibleFailedRuns(reportsData?.reports ?? []),
    [reportsData?.reports],
  );
  const completedRecords = useMemo(
    () => reportsData?.reports.filter((report) => report.status !== 'failed') ?? [],
    [reportsData?.reports],
  );

  return (
      <div data-surface="report-review-queue" className="overflow-x-hidden bg-[var(--surface-0)]">
        <div className="mx-auto max-w-6xl px-4 py-6 sm:px-6 sm:py-8 lg:px-8">
          <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1.5">
            <div className="min-w-0">
              <p className="text-sm font-medium text-[var(--accent-warm)]">Saved intelligence</p>
              <h1 className="mt-1 font-display text-2xl font-medium tracking-tight text-zinc-950 sm:text-3xl">Review queue</h1>
            </div>
            <Link
              href="/generate"
              className="inline-flex min-h-10 shrink-0 items-center gap-1.5 rounded-sm text-sm font-medium text-blue-700 transition-colors hover:text-blue-800 hover:underline focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)]"
            >
              <PlusIcon className="h-4 w-4" aria-hidden="true" />
              Generate report
            </Link>
          </div>

          <section data-contract="Reports.ReviewQueueControls.v1" className="mt-4 border-y border-[var(--border)] py-3">
            <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center">
              <div className="relative min-w-0 flex-1">
                <label htmlFor="report-queue-search" className="sr-only">
                  Search by target, category, or threat type
                </label>
                <MagnifyingGlassIcon className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-500" aria-hidden="true" />
                <input
                  ref={searchInputRef}
                  id="report-queue-search"
                  type="search"
                  placeholder="Search target or threat type"
                  aria-keyshortcuts="Control+K Meta+K"
                  value={searchInput}
                  onChange={handleSearchChange}
                  onKeyDown={handleSearchKeyDown}
                  className={`h-11 w-full appearance-none rounded-md border border-[var(--field-border)] bg-[var(--surface-1)] pl-10 text-base text-zinc-950 outline-none transition-colors placeholder:text-[var(--field-placeholder)] focus:border-[var(--accent)] focus:ring-2 focus:ring-[var(--bg-accent)] sm:text-sm [&::-webkit-search-cancel-button]:appearance-none [&::-webkit-search-cancel-button]:hidden [&::-webkit-search-decoration]:hidden ${searchInput ? 'pr-11' : 'pr-3 sm:pr-20'}`}
                />
                {searchInput ? (
                  <button
                    type="button"
                    onClick={handleClearSearch}
                    aria-label="Clear search"
                    className="absolute right-1.5 top-1/2 inline-flex h-8 w-8 -translate-y-1/2 items-center justify-center rounded-sm text-zinc-500 transition-colors hover:bg-[var(--surface-2)] hover:text-zinc-950 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)]"
                  >
                    <XMarkIcon className="h-4 w-4" aria-hidden="true" />
                  </button>
                ) : (
                  <kbd
                    aria-hidden="true"
                    className="pointer-events-none absolute right-2.5 top-1/2 hidden -translate-y-1/2 rounded-sm border border-[var(--border)] bg-[var(--surface-2)] px-1.5 py-0.5 font-mono text-sm text-zinc-500 sm:inline-block"
                  >
                    {shortcutHint}
                  </kbd>
                )}
              </div>
              <button
                ref={filterToggleRef}
                type="button"
                onClick={() => setShowFilters(!showFilters)}
                aria-expanded={showFilters}
                aria-controls="review-queue-filters"
                className={`${secondaryButtonClass} shrink-0 self-start sm:self-auto`}
              >
                <FunnelIcon className="h-4 w-4" aria-hidden="true" />
                Filter reports
                {hasActiveFilters && (
                  <span className="rounded-sm bg-[var(--bg-accent)] px-1.5 py-0.5 font-mono text-sm font-medium text-[var(--text-accent)] tabular-nums">{activeFilterCount}</span>
                )}
              </button>
            </div>

            <div className="mt-2.5 flex flex-wrap items-center gap-2" role="group" aria-label="Queue scope">
              <button
                type="button"
                aria-pressed={filters.reviewState === 'actionable'}
                onClick={() => handleFilterChange('reviewState', 'actionable')}
                className={`inline-flex min-h-9 items-center rounded-md px-3 text-sm font-medium transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] ${
                  filters.reviewState === 'actionable'
                    ? 'border border-[var(--border-strong)] bg-[var(--surface-1)] text-zinc-950'
                    : 'text-zinc-600 hover:bg-[var(--surface-2)] hover:text-zinc-950'
                }`}
              >
                Unresolved work
              </button>
              <button
                type="button"
                aria-pressed={filters.reviewState === 'all'}
                onClick={() => handleFilterChange('reviewState', 'all')}
                className={`inline-flex min-h-9 items-center rounded-md px-3 text-sm font-medium transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] ${
                  filters.reviewState === 'all'
                    ? 'border border-[var(--border-strong)] bg-[var(--surface-1)] text-zinc-950'
                    : 'text-zinc-600 hover:bg-[var(--surface-2)] hover:text-zinc-950'
                }`}
              >
                All history
              </button>
              {hasActiveFilters && !showFilters ? (
                <button
                  type="button"
                  onClick={clearFilters}
                  className="ml-auto rounded-sm text-sm font-medium text-blue-700 hover:underline focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)]"
                >
                  Clear queue constraints
                </button>
              ) : null}
            </div>

            {showFilters && (
              <div id="review-queue-filters" className="mt-3.5 border-t border-[var(--border)] pt-3.5">
                <div className="grid grid-cols-1 gap-3.5 md:grid-cols-2 xl:grid-cols-3">
                  {reviewQueueControls.map((control) => (
                    <label key={control.key} className="block">
                      <span className="block text-sm font-medium text-zinc-800">{control.label}</span>
                      <select
                        value={filters[control.key]}
                        onChange={(e) => handleFilterChange(control.key, e.target.value)}
                        className={selectClass}
                      >
                        {control.options.map((option) => (
                          <option key={option.value} value={option.value}>{option.label}</option>
                        ))}
                      </select>
                    </label>
                  ))}
                </div>
                {hasActiveFilters && (
                  <button
                    type="button"
                    onClick={clearFilters}
                    className="mt-3.5 rounded-sm text-sm font-medium text-blue-700 hover:underline focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)]"
                  >
                    Clear queue constraints
                  </button>
                )}
              </div>
            )}
          </section>

          {reportsData && !isUnavailable && (
            <ReportComparison
              key={searchParams.toString()}
              reports={completedRecords}
              disabled={isPlaceholderData || isFetching}
            />
          )}
          {reportsData && (
            <p className="mt-3 text-sm tabular-nums text-zinc-500">
              {totalReports === 0
                ? isClearDefaultQueue || isLibraryCountUnavailable || isLibraryCountPending
                  ? 'No reports currently need action'
                  : 'No matching reports'
                : reportsData.pagination.total_includes_excluded
                  ? `Showing ${reportsData.reports.length} ${reportsData.reports.length === 1 ? 'report' : 'reports'} from stored matches ${pageStart}–${pageEnd} of ${totalReports}. Totals include reports excluded by content policy.`
                  : `Showing ${pageStart}–${pageEnd} of ${totalReports} ${filters.reviewState === 'actionable' ? 'unresolved' : 'matching'} reports`}
              {excludedOnPage > 0 && (
                <span className="block">{excludedOnPage} {excludedOnPage === 1 ? 'report' : 'reports'} excluded on this page.</span>
              )}
              {isFetching && !isLoading && (
                <span className="ml-2 text-zinc-500" aria-live="polite">Updating…</span>
              )}
              {error && !isUnavailable && (
                <span className="block" role="status">The last refresh failed, so this list may be out of date.</span>
              )}
            </p>
          )}

          <div
            className={`mt-3 transition-opacity duration-150 ${isPlaceholderData ? 'opacity-65' : ''}`}
            aria-busy={isFetching}
          >
            {isLoading ? (
              <div className="space-y-4" role="status" aria-label="Loading reports">
                {[...Array(4)].map((_, i) => (
                  <div key={i} className="h-28 animate-pulse rounded-lg bg-[var(--surface-2)]" />
                ))}
              </div>
            ) : isUnavailable ? (
              <div role="alert" className="rounded-md border border-red-200 bg-red-50 p-6 text-center">
                <h2 className="text-base font-semibold text-red-900">Reports could not be loaded</h2>
                <p className="mx-auto mt-2 max-w-md text-sm leading-6 text-red-700">
                  The saved report list is unavailable. Try again to reload your saved reports.
                </p>
                <button
                  type="button"
                  onClick={() => void refetchReports()}
                  disabled={isFetching}
                  className={`${secondaryButtonClass} mt-4 disabled:pointer-events-none disabled:opacity-50`}
                >
                  Try again
                </button>
              </div>
            ) : reportsData?.reports.length === 0 ? (
              isLibraryCountPending ? (
                <div
                  role="status"
                  aria-label="Checking saved report history"
                  className="rounded-md border border-dashed border-[var(--border-strong)] px-6 py-10 text-center"
                >
                  <p className="text-sm text-zinc-600">Checking saved report history…</p>
                </div>
              ) : (
              <div className="rounded-md border border-dashed border-[var(--border-strong)] px-6 py-10 text-center">
                <h2 className="text-base font-semibold text-zinc-950">
                  {totalReports > 0
                    ? 'No reports available on this page'
                    : isClearDefaultQueue
                      ? 'The review queue is clear'
                      : isLibraryCountUnavailable
                        ? 'No unresolved reports found'
                        : hasActiveFilters
                          ? 'No matching reports'
                          : 'No saved reports yet'}
                </h2>
                <p className="mx-auto mt-2 max-w-md text-sm leading-6 text-zinc-500">
                  {totalReports > 0
                    ? reportsData.pagination.pages > 1
                      ? 'Use the page controls to check other saved reports. Reports excluded by content policy are not shown.'
                      : 'Reports on this page are excluded by content policy. Adjust the search or filters to check other saved reports.'
                    : isClearDefaultQueue
                      ? 'Saved reports remain available under All history; no runs currently need retry, evaluation, revision, or analyst judgment.'
                      : isLibraryCountUnavailable
                        ? 'Saved report history could not be checked right now. Open All history to check your saved archive.'
                        : hasActiveFilters
                          ? 'Adjust the search or filters to broaden the review queue.'
                          : 'Generate your first report to start building the review queue.'}
                </p>
                <div className="mt-5 flex flex-col justify-center gap-3 sm:flex-row">
                  {(isClearDefaultQueue || isLibraryCountUnavailable) && (
                    <button
                      type="button"
                      onClick={() => handleFilterChange('reviewState', 'all')}
                      className={secondaryButtonClass}
                    >
                      View all history
                    </button>
                  )}
                  {hasActiveFilters && (
                    <button type="button" onClick={clearFilters} className={secondaryButtonClass}>
                      Clear queue constraints
                    </button>
                  )}
                  {!isLibraryCountUnavailable && (
                    <Link href="/generate" className={primaryButtonClass}>Generate report</Link>
                  )}
                </div>
              </div>
              )
            ) : (
              <>
                {failedRunGroups.length > 0 ? (
                  <FailedRunLane groups={failedRunGroups} />
                ) : null}
                {completedRecords.length > 0 ? (
                  <div className={failedRunGroups.length > 0 ? 'mt-8 divide-y divide-[var(--border)] border-y border-[var(--border)]' : 'divide-y divide-[var(--border)] border-y border-[var(--border)]'}>
                    {completedRecords.map((report) => (
                      <ReportReviewRecord key={report.id} report={report} />
                    ))}
                  </div>
                ) : null}
              </>
            )}
            {!isLoading && !isUnavailable && reportsData && reportsData.pagination.pages > 1 && (
              <div className="mt-8 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <span className="text-sm tabular-nums text-zinc-600">
                  Page {reportsData.pagination.page} of {reportsData.pagination.pages}
                </span>
                <div className="flex gap-2">
                  <button
                    type="button"
                    disabled={isPlaceholderData || currentPage <= 1}
                    onClick={() => replaceQuery(filters, Math.max(1, currentPage - 1))}
                    className={`${secondaryButtonClass} disabled:pointer-events-none disabled:opacity-50`}
                  >
                    Previous
                  </button>
                  <button
                    type="button"
                    disabled={isPlaceholderData || currentPage >= reportsData.pagination.pages}
                    onClick={() => replaceQuery(filters, Math.min(reportsData.pagination.pages, currentPage + 1))}
                    className={`${secondaryButtonClass} disabled:pointer-events-none disabled:opacity-50`}
                  >
                    Next
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
  );
}

function FailedRunLane({ groups }: { groups: FailedRunGroup[] }) {
  return (
    <section data-contract="Reports.FailedRunLane.v1" className="border-l-4 border-red-500 pl-5">
      <h2 className="text-base font-semibold text-red-950">Failed generation attempts</h2>
      <p className="mt-1 text-sm leading-6 text-red-800">
        Repeated failures are grouped by target on this page so retry work does not crowd out completed intelligence.
      </p>
      <div className="mt-4 divide-y divide-red-200 border-y border-red-200">
        {groups.map((group) => {
          const latest = group.reports[0];
          const failure = getGenerationFailurePresentation(
            latest.generation_error_code,
            latest.generation_retryable,
          );
          return (
            <article key={group.target.toLocaleLowerCase()} className="py-4">
              <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                <div>
                  <Link href={`/reports/${latest.id}`} className="font-semibold text-zinc-950 hover:text-blue-700">
                    {group.target}
                  </Link>
                  <p className="mt-1 text-sm leading-6 text-zinc-600">{failure.heading}</p>
                  <p className="mt-1 text-sm text-zinc-500">
                    {group.reports.length} failed {group.reports.length === 1 ? 'attempt' : 'attempts'} shown · latest {formatRelativeTime(latest.created_at)}
                  </p>
                </div>
                <div className="flex flex-wrap gap-2">
                  <Link href={`/generate?target=${encodeURIComponent(group.target)}`} className={secondaryButtonClass}>
                    Retry target
                  </Link>
                  <Link href={`/reports?review_state=generation_failed&query=${encodeURIComponent(group.target)}`} className={secondaryButtonClass}>
                    View attempts
                  </Link>
                </div>
              </div>
            </article>
          );
        })}
      </div>
    </section>
  );
}

function ReportReviewRecord({ report }: { report: Report }) {
  const queryClient = useQueryClient();
  const startReportRead = () => void queryClient.prefetchQuery(reportDetailQuery(report.id));
  const evaluationGate = getEvaluationGatePresentation(report);
  const reportRecordSignals: ReportRecordSignal[] = [
    {
      label: 'Evaluation gate',
      value: evaluationGate.value,
      detail: evaluationGate.detail,
    },
    {
      label: 'Generated',
      value: formatRelativeTime(report.created_at),
      detail: formatDate(report.created_at),
    },
    {
      label: 'Runtime',
      value: report.processing_time_ms ? formatProcessingTime(report.processing_time_ms) : 'Not recorded',
      detail: 'Generation duration',
    },
  ];

  const prioritizeDisposition =
    report.review_status === 'reviewable' && report.eligible_for_judgment;

  return (
    <article
      data-contract="Card.ReportReviewRecord.v1"
      className="py-4 transition-colors hover:bg-[var(--surface-1)]/60 sm:px-3"
    >
      <div className="flex flex-col gap-2 sm:flex-row sm:items-baseline sm:justify-between">
        <div className="min-w-0">
          <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
            <Link
              href={`/reports/${report.id}`}
              onNavigate={startReportRead}
              className="truncate rounded-sm font-display text-xl font-medium text-zinc-950 hover:text-blue-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)]"
            >
              {report.tool_name}
            </Link>
            {(report.category || report.threat_type) ? (
              <span className="text-sm text-zinc-500">
                {[
                  report.category ? formatTaxonomyLabel(report.category) : null,
                  report.threat_type ? formatTaxonomyLabel(report.threat_type) : null,
                ].filter(Boolean).join(' · ')}
              </span>
            ) : null}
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
            {report.classification_status === 'reconciled' ? (
              <span className="text-emerald-700">· Classification reconciled</span>
            ) : report.classification_status === 'unmapped' ? (
              <span className="text-amber-700">· Stored classification unmapped</span>
            ) : report.classification_status === 'unrecorded' ? (
              <span className="text-zinc-500">· Legacy classification unrecorded</span>
            ) : null}
          </div>
        </div>
        <Link
          href={`/reports/${report.id}`}
          onNavigate={startReportRead}
          className="group inline-flex shrink-0 items-center gap-1.5 self-start rounded-sm py-1 text-sm font-medium text-blue-700 transition-colors hover:text-blue-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] sm:self-auto"
        >
          Open record
          <ArrowRightIcon className="h-4 w-4 transition-transform duration-150 group-hover:translate-x-0.5" aria-hidden="true" />
        </Link>
      </div>

      <p className="mt-2 line-clamp-2 text-sm leading-6 text-zinc-600">
        {report.content_preview || 'No preview was saved for this report. Open it to review the full intelligence record.'}
      </p>

      <dl
        data-contract="Reports.ReviewRecordSignals.v1"
        className="mt-3 grid gap-x-6 gap-y-2 border-t border-[var(--border)] pt-2.5 sm:grid-cols-3"
      >
        {reportRecordSignals.map((signal) => (
          <div key={signal.label} className="min-w-0">
            <dt className="text-sm text-zinc-500">{signal.label}</dt>
            <dd className="mt-0.5 text-sm font-medium text-zinc-950 tabular-nums">{signal.value}</dd>
            <dd className="text-sm leading-5 text-zinc-500">{signal.detail}</dd>
          </div>
        ))}
      </dl>
    </article>
  );
}
