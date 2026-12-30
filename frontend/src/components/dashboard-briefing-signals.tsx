import type { AnalyticsDashboard } from '@/lib/api-contracts';

type DashboardBriefingSignalsProps = {
  analytics?: AnalyticsDashboard;
  isLoading: boolean;
};

type MicroStripSegment = {
  key: string;
  widthPercent: number;
  className: string;
};

type BriefingSignal = {
  label: string;
  value: string | number;
  detail: string;
  strip?: {
    ariaLabel: string;
    segments: MicroStripSegment[];
  };
};

function buildProportionalSegments(
  items: ReadonlyArray<{ key: string; count: number; className: string }>,
  total: number,
): MicroStripSegment[] {
  if (total <= 0) {
    return [];
  }
  return items
    .filter((item) => item.count > 0)
    .map((item) => ({
      key: item.key,
      widthPercent: Math.max(4, Math.min(100, Math.round((item.count / total) * 100))),
      className: item.className,
    }));
}

export function DashboardBriefingSignals({
  analytics,
  isLoading,
}: DashboardBriefingSignalsProps) {
  if (isLoading) {
    return (
      <dl
        data-contract="Dashboard.BriefingSignalStrip.v1"
        className="mt-6 grid gap-6 border-y border-[var(--border)] py-5 sm:grid-cols-3"
        role="status"
        aria-label="Loading workspace briefing"
      >
        {[0, 1, 2].map((index) => (
          <div key={index} aria-hidden="true">
            <div className="h-4 w-28 animate-pulse rounded bg-[var(--surface-2)]" />
            <div className="mt-3 h-8 w-16 animate-pulse rounded bg-[var(--surface-2)]" />
            <div className="mt-2 h-4 w-40 animate-pulse rounded bg-[var(--surface-2)]" />
          </div>
        ))}
      </dl>
    );
  }

  const evaluatedV2 = analytics?.summary.evaluated_v2_reports ?? 0;
  const legacyLikert = analytics?.summary.legacy_likert_reports
    ?? (evaluatedV2 === 0 ? (analytics?.summary.scored_reports ?? 0) : 0);
  const gatePassed = analytics?.summary.gate_passed_reports ?? 0;
  const gateEnhance = analytics?.summary.gate_needs_enhancement_reports ?? 0;
  const gateFailed = analytics?.summary.gate_failed_reports ?? 0;
  const rubricPassRate = analytics?.summary.rubric_pass_rate;
  const unresolvedCount = analytics?.summary.unresolved_reports ?? 0;

  let gateValue = '—';
  let gateDetail = 'No evaluated reports yet';
  if (evaluatedV2 > 0) {
    const ratePct = Math.round((rubricPassRate ?? (gatePassed / evaluatedV2)) * 100);
    gateValue = `${ratePct}% passed`;
    gateDetail = `${gatePassed} of ${evaluatedV2} binary-evaluated · ${unresolvedCount} unresolved${legacyLikert > 0 ? ` · ${legacyLikert} legacy` : ''}`;
  } else if (legacyLikert > 0) {
    gateValue = `0 binary · ${legacyLikert} legacy`;
    gateDetail = 'Retained reports use the retired 0–5 rubric; re-run evaluation for binary checks';
  }

  const runsThisWeek = analytics?.summary.runs_this_week ?? 0;
  const completedThisWeek = analytics?.summary.completed_reports_this_week ?? 0;
  const failedThisWeek = analytics?.summary.failed_reports_this_week ?? 0;
  const activeOrOtherThisWeek = Math.max(0, runsThisWeek - completedThisWeek - failedThisWeek);

  const weeklySegments = buildProportionalSegments(
    [
      { key: 'completed', count: completedThisWeek, className: 'bg-[var(--text-success)]' },
      { key: 'active', count: activeOrOtherThisWeek, className: 'bg-[var(--accent)]' },
      { key: 'failed', count: failedThisWeek, className: 'bg-[var(--text-danger)]' },
    ],
    runsThisWeek,
  );

  const gateSegments = buildProportionalSegments(
    [
      { key: 'passed', count: gatePassed, className: 'bg-[var(--text-success)]' },
      { key: 'enhance', count: gateEnhance, className: 'bg-[var(--text-warning)]' },
      { key: 'failed', count: gateFailed, className: 'bg-[var(--text-danger)]' },
    ],
    evaluatedV2,
  );

  const signals = [
    {
      label: 'Intelligence library',
      value: analytics?.summary.total_reports ?? 0,
      detail: 'Saved reports in this workspace',
      strip: undefined,
    },
    {
      label: 'Completed this week',
      value: completedThisWeek,
      detail: `${runsThisWeek} runs started · ${failedThisWeek} failed`,
      strip: weeklySegments.length > 0
        ? {
            ariaLabel: `${completedThisWeek} completed, ${failedThisWeek} failed out of ${runsThisWeek} runs started this week`,
            segments: weeklySegments,
          }
        : undefined,
    },
    {
      label: 'Evaluation gate',
      value: gateValue,
      detail: gateDetail,
      strip: gateSegments.length > 0
        ? {
            ariaLabel: `${gatePassed} passed, ${gateEnhance} enhance, ${gateFailed} failed out of ${evaluatedV2} binary-evaluated reports`,
            segments: gateSegments,
          }
        : undefined,
    },
  ] satisfies BriefingSignal[];

  return (
    <dl
      data-contract="Dashboard.BriefingSignalStrip.v1"
      className="mt-6 grid gap-6 border-y border-[var(--border)] py-5 sm:grid-cols-3"
    >
      {signals.map((signal) => (
        <div key={signal.label} className="min-w-0">
          <dt className="text-sm text-zinc-500">{signal.label}</dt>
          <dd className="mt-1 text-2xl font-semibold tabular-nums text-zinc-950">{analytics ? signal.value : '—'}</dd>
          {signal.strip ? (
            <dd className="mt-2">
              <div
                data-contract="Dashboard.SignalMicroStrip.v1"
                role="img"
                aria-label={signal.strip.ariaLabel}
                className="flex h-1.5 w-full overflow-hidden rounded-sm bg-[var(--surface-2)]"
              >
                {signal.strip.segments.map((segment) => (
                  <span
                    key={segment.key}
                    className={`h-full ${segment.className}`}
                    style={{ width: `${segment.widthPercent}%` }}
                  />
                ))}
              </div>
            </dd>
          ) : null}
          <dd className="mt-1 text-sm tabular-nums text-zinc-500">
            {analytics ? signal.detail : 'Unavailable right now'}
          </dd>
        </div>
      ))}
    </dl>
  );
}
