'use client';

import React from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  DocumentTextIcon,
  UserIcon,
  ExclamationTriangleIcon,
  ArrowDownTrayIcon,
  PlusIcon,
  TrashIcon,
  EyeIcon,
} from '@heroicons/react/24/outline';

import {
  api,
  DASHBOARD_ANALYTICS_QUERY_KEY,
  mapDashboardAnalyticsToActivities,
  type ActivityEvent,
  type EvaluationVerdict,
} from '@/lib/api';
import { getEvaluationGatePresentation } from '@/lib/report-query';
import { formatRelativeTime } from '@/lib/utils';
import { RecentActivityNotice } from '@/components/recent-activity-notice';

type ActivityTrailRow = {
  id: string;
  label: string;
  detail: string;
  timestamp: string;
  severity: ActivityEvent['severity'];
  Icon: React.ComponentType<React.SVGProps<SVGSVGElement>>;
  metadataSummary?: string;
};

const getActivityIcon = (type: string) => {
  switch (type) {
    case 'report_created': return PlusIcon;
    case 'report_viewed': return EyeIcon;
    case 'report_deleted': return TrashIcon;
    case 'export_generated': return ArrowDownTrayIcon;
    case 'user_login': return UserIcon;
    case 'system_error': return ExclamationTriangleIcon;
    default: return DocumentTextIcon;
  }
};

const severityDotClass = (severity: string) => {
  switch (severity) {
    case 'success': return 'bg-green-500';
    case 'warning': return 'bg-amber-500';
    case 'error': return 'bg-red-500';
    case 'info':
    default: return 'bg-blue-500';
  }
};

function summarizeActivityMetadata(metadata?: Record<string, unknown>) {
  if (!metadata) {
    return undefined;
  }
  if (typeof metadata.tool_name === 'string') {
    if (typeof metadata.evaluation_verdict === 'string') {
      const gate = getEvaluationGatePresentation({
        evaluation_verdict: metadata.evaluation_verdict as EvaluationVerdict,
        checks_passed: typeof metadata.checks_passed === 'number' ? metadata.checks_passed : null,
        checks_total: typeof metadata.checks_total === 'number' ? metadata.checks_total : null,
        blocking_failures: typeof metadata.blocking_failures === 'number' ? metadata.blocking_failures : null,
        quality_score: typeof metadata.quality_score === 'number' ? metadata.quality_score : null,
      });
      return `${metadata.tool_name} · ${gate.value}`;
    }
    return metadata.tool_name;
  }
  if (typeof metadata.format === 'string' && typeof metadata.count === 'number') {
    return `${metadata.count} ${metadata.format.toUpperCase()} records`;
  }
  if (typeof metadata.source === 'string') {
    return `${metadata.source} source`;
  }
  return undefined;
}

function buildActivityTrailRows(activities: ActivityEvent[]): ActivityTrailRow[] {
  return activities.map((activity) => ({
    id: activity.id,
    label: activity.description,
    detail: 'Workspace event',
    timestamp: formatRelativeTime(activity.created_at),
    severity: activity.severity,
    Icon: getActivityIcon(activity.type),
    metadataSummary: summarizeActivityMetadata(activity.metadata),
  }));
}

interface ActivityFeedProps {
  userId?: string;
  limit?: number;
  showHeader?: boolean;
  compact?: boolean;
}

export function ActivityFeed({ userId, limit = 10, showHeader = true, compact = false }: ActivityFeedProps) {
  const queryClient = useQueryClient();
  const preloadedFeed = queryClient.getQueryData<{ events: ActivityEvent[]; scanLimited: boolean }>([
    'activities',
    userId,
    limit,
  ]);
  const { data: queriedFeed, isLoading: queryLoading, error: queryError } = useQuery({
    queryKey: [...DASHBOARD_ANALYTICS_QUERY_KEY],
    queryFn: () => api.getDashboardAnalytics(),
    select: mapDashboardAnalyticsToActivities,
    refetchInterval: 30000,
    enabled: preloadedFeed === undefined,
  });

  const feed = preloadedFeed ?? queriedFeed;
  const isLoading = preloadedFeed === undefined && queryLoading;
  const error = preloadedFeed === undefined ? queryError : null;

  // Only ever render real activity. Never fall back to fabricated events.
  const activityTrailRows = React.useMemo(
    () => buildActivityTrailRows(feed?.events || []),
    [feed?.events],
  );

  if (error) {
    return (
      <section data-contract="Dashboard.ActivityTrail.v1" className="min-w-0 border-l-4 border-red-500 pl-5">
        <h2 className="text-base font-semibold text-red-900">Activity trail</h2>
        <p className="mt-2 text-sm leading-6 text-red-700">
          Activity trail is unavailable right now. Continue with saved reports while the workspace events reconnect.
        </p>
      </section>
    );
  }

  return (
    <section data-contract="Dashboard.ActivityTrail.v1" className="min-w-0 border-t border-zinc-200 pt-6">
      {showHeader && (
        <div>
          <h2 className="text-base font-semibold text-zinc-950">Activity trail</h2>
          <p className="mt-1 text-sm leading-6 text-zinc-500">
            Recently generated reports in this workspace.
          </p>
        </div>
      )}
      {!isLoading && feed?.scanLimited ? <RecentActivityNotice /> : null}
      <div className={showHeader ? 'mt-4' : ''}>
        {isLoading ? (
          <div className="space-y-3" role="status" aria-label="Loading activity trail">
            {[...Array(5)].map((_, i) => (
              <div key={i} className="h-12 animate-pulse rounded-lg bg-zinc-100" />
            ))}
          </div>
        ) : activityTrailRows.length === 0 && !feed?.scanLimited ? (
          <div className="rounded-lg border border-dashed border-zinc-300 px-4 py-8 text-center">
            <p className="text-sm text-zinc-500">
              Activity appears after a report is generated.
            </p>
          </div>
        ) : (
          <div className="divide-y divide-zinc-200">
            {activityTrailRows.slice(0, limit).map((activity) => {
              const Icon = activity.Icon;
              return (
                <div key={activity.id} className="flex min-w-0 items-start gap-3 py-3 first:pt-0">
                  <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md bg-zinc-100 text-zinc-600">
                    <Icon aria-hidden="true" className="h-4 w-4" />
                  </div>
                  <div className="min-w-0 flex-1">
                    <p className={`text-sm font-medium text-zinc-950 ${compact ? 'truncate' : ''}`}>{activity.label}</p>
                    <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-sm text-zinc-500">
                      <span>{activity.detail}</span>
                      <span aria-hidden="true">&middot;</span>
                      <span>{activity.timestamp}</span>
                      {!compact && activity.metadataSummary ? (
                        <>
                          <span aria-hidden="true">&middot;</span>
                          <span className="font-medium text-zinc-600">{activity.metadataSummary}</span>
                        </>
                      ) : null}
                    </div>
                  </div>
                  <span
                    className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${severityDotClass(activity.severity)}`}
                    aria-label={activity.severity}
                  />
                </div>
              );
            })}
          </div>
        )}
      </div>
    </section>
  );
}

export default ActivityFeed;
