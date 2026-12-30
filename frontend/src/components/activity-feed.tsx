'use client';

import React from 'react';
import { useQuery } from '@tanstack/react-query';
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
} from '@/lib/api';
import { getReviewStatusClasses, getReviewStatusLabel } from '@/lib/report-status';
import { formatRelativeTime } from '@/lib/utils';
import { RecentActivityNotice } from '@/components/recent-activity-notice';

type ActivityTrailRow = {
  id: string;
  label: string;
  detail: string;
  timestamp: string;
  reviewStatus: ActivityEvent['review_status'];
  Icon: React.ComponentType<React.SVGProps<SVGSVGElement>>;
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

function buildActivityTrailRows(activities: ActivityEvent[]): ActivityTrailRow[] {
  return activities.map((activity) => ({
    id: activity.id,
    label: activity.description,
    detail: 'Workspace event',
    timestamp: formatRelativeTime(activity.created_at),
    reviewStatus: activity.review_status,
    Icon: getActivityIcon(activity.type),
  }));
}

interface ActivityFeedProps {
  limit?: number;
}

export function ActivityFeed({ limit = 10 }: ActivityFeedProps) {
  const { data: feed, isFetched: queryFetched, error: queryError } = useQuery({
    queryKey: [...DASHBOARD_ANALYTICS_QUERY_KEY],
    queryFn: () => api.getDashboardAnalytics(),
    select: mapDashboardAnalyticsToActivities,
    refetchInterval: 30000,
  });

  const isLoading = feed === undefined;
  // Each retry after a failure is pending again. Keep the notice until one answers.
  const isUnavailable = Boolean(queryError) || (!feed && queryFetched);

  // Only ever render real activity. Never fall back to fabricated events.
  const activityTrailRows = React.useMemo(
    () => buildActivityTrailRows(feed?.events || []),
    [feed?.events],
  );

  if (isUnavailable) {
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
    <section data-contract="Dashboard.ActivityTrail.v1" className="min-w-0 border-t border-[var(--border)] pt-6">
      <div>
        <h2 className="text-base font-semibold text-zinc-950">Activity trail</h2>
        <p className="mt-1 text-sm leading-6 text-zinc-500">
          Recently generated reports in this workspace.
        </p>
      </div>
      {!isLoading && feed?.scanLimited ? <RecentActivityNotice /> : null}
      <div className="mt-4">
        {isLoading ? (
          <div className="space-y-3" role="status" aria-label="Loading activity trail">
            {[...Array(5)].map((_, i) => (
              <div key={i} className="h-12 animate-pulse rounded-md bg-[var(--surface-2)]" />
            ))}
          </div>
        ) : activityTrailRows.length === 0 && !feed?.scanLimited ? (
          <div className="rounded-lg border border-dashed border-[var(--border-strong)] px-4 py-8 text-center">
            <p className="text-sm text-zinc-500">
              Activity appears after a report is generated.
            </p>
          </div>
        ) : (
          <div className="divide-y divide-[var(--border)]">
            {activityTrailRows.slice(0, limit).map((activity) => {
              const Icon = activity.Icon;
              return (
                <div key={activity.id} className="flex min-w-0 items-start gap-3 py-3 first:pt-0">
                  <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md bg-[var(--surface-2)] text-zinc-600">
                    <Icon aria-hidden="true" className="h-4 w-4" />
                  </div>
                  <div className="min-w-0 flex-1">
                    <p className="text-sm font-medium text-zinc-950 truncate">{activity.label}</p>
                    <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-sm text-zinc-500">
                      <span className={`rounded-sm px-2 py-0.5 font-medium ${getReviewStatusClasses(activity.reviewStatus)}`}>
                        {getReviewStatusLabel(activity.reviewStatus)}
                      </span>
                      <span>{activity.detail}</span>
                      <span aria-hidden="true">&middot;</span>
                      <span>{activity.timestamp}</span>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </section>
  );
}
