'use client';

import { useEffect, useState } from 'react';
import { useQueries, useQueryClient, type QueryCacheNotifyEvent } from '@tanstack/react-query';
import type { ReportDetail } from '@/lib/api-contracts';
import { getHttpErrorStatus } from '@/lib/api';
import { invalidateReportSummaryQueries, isRunning, reportDetailQuery, RUN_CHECK_MS } from '@/lib/report-cache';

const REFUSALS = new Set([401, 403, 404]);

function checkInterval({ state }: { state: { data?: ReportDetail; error: Error | null } }): number | false {
  const refused = REFUSALS.has(getHttpErrorStatus(state.error) ?? 0);
  return state.data && isRunning(state.data) && !refused ? RUN_CHECK_MS : false;
}

/**
 * Follows the runs this tab knows about after the reader leaves their page.
 * Lists keep an answer for minutes, so every step of a run marks them as out of date.
 */
export function RunWatch() {
  const queryClient = useQueryClient();
  const [running, setRunning] = useState<string[]>([]);

  useEffect(() => {
    const steps = new Map<string, string>();
    const follow = ({ type, query }: Pick<QueryCacheNotifyEvent, 'type' | 'query'>) => {
      const [scope, id] = query.queryKey;
      if (scope !== 'report' || typeof id !== 'string') return;
      const report = type === 'removed' ? undefined : query.state.data as ReportDetail | undefined;
      const before = steps.get(id);
      if (report && isRunning(report)) steps.set(id, report.review_status);
      else steps.delete(id);
      if (steps.has(id) !== Boolean(before)) setRunning([...steps.keys()]);
      if (before && report && before !== report.review_status) invalidateReportSummaryQueries(queryClient);
    };
    const cache = queryClient.getQueryCache();
    for (const query of cache.getAll()) follow({ type: 'added', query });
    return cache.subscribe(follow);
  }, [queryClient]);

  // Every answer restarts this wait, so an open report page, which asks more often, stays the only reader.
  useQueries({ queries: running.map((id) => ({ ...reportDetailQuery(id), refetchInterval: checkInterval })) });

  return null;
}
