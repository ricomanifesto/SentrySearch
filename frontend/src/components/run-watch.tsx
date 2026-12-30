'use client';

import { useEffect, useState } from 'react';
import { useQueries, useQueryClient, type QueryCacheNotifyEvent } from '@tanstack/react-query';
import { getHttpErrorStatus } from '@/lib/api';
import type { ReportDetail } from '@/lib/api-contracts';
import { invalidateReportSummaryQueries, isRunning, reportDetailQuery, runCheckInterval } from '@/lib/report-cache';

type Run = { step: string; startedAt: number };

const REFUSALS = new Set([401, 403, 404]);

/**
 * Follows the runs this tab knows about after the reader leaves their page.
 * Lists keep an answer for minutes, so every step of a run marks them as out of date.
 */
export function RunWatch() {
  const queryClient = useQueryClient();
  const [runs, setRuns] = useState<[string, Run][]>([]);

  useEffect(() => {
    const known = new Map<string, Run>();
    const follow = ({ type, query }: Pick<QueryCacheNotifyEvent, 'type' | 'query'>) => {
      const [scope, id] = query.queryKey;
      if (scope !== 'report' || typeof id !== 'string') return;
      const report = type === 'removed' ? undefined : query.state.data as ReportDetail | undefined;
      const before = known.get(id);
      const step = report && isRunning(report) ? report.review_status : undefined;
      if (step === before?.step) return;
      if (report && step) {
        // An old report can be evaluated again, so only generation is as old as its report.
        const startedAt = step === 'generating' ? Date.parse(report.created_at) : Date.now();
        known.set(id, { step, startedAt });
      } else {
        known.delete(id);
      }
      setRuns([...known]);
      if (before && report) invalidateReportSummaryQueries(queryClient);
    };
    const cache = queryClient.getQueryCache();
    for (const query of cache.getAll()) follow({ type: 'added', query });
    return cache.subscribe(follow);
  }, [queryClient]);

  useQueries({
    queries: runs.map(([id, { startedAt }]) => ({
      ...reportDetailQuery(id),
      // Every answer restarts this wait, so an open report page, which asks more often, stays the only reader.
      refetchInterval: ({ state }: { state: { data?: ReportDetail; error: Error | null } }) => (
        state.data && !REFUSALS.has(getHttpErrorStatus(state.error) ?? 0)
          ? runCheckInterval(state.data, startedAt)
          : false
      ),
    })),
  });

  return null;
}
