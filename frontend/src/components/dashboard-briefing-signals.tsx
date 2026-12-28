import type { AnalyticsDashboard } from '@/lib/api-contracts';

type DashboardBriefingSignalsProps = {
  analytics?: AnalyticsDashboard;
  isLoading: boolean;
};

export function DashboardBriefingSignals({
  analytics,
  isLoading,
}: DashboardBriefingSignalsProps) {
  if (isLoading) {
    return (
      <dl
        data-contract="Dashboard.BriefingSignalStrip.v1"
        className="mt-10 grid gap-6 border-y border-zinc-200 py-6 sm:grid-cols-3"
        role="status"
        aria-label="Loading workspace briefing"
      >
        {[0, 1, 2].map((index) => (
          <div key={index} aria-hidden="true">
            <div className="h-4 w-28 animate-pulse rounded bg-zinc-100" />
            <div className="mt-3 h-8 w-16 animate-pulse rounded bg-zinc-100" />
            <div className="mt-2 h-4 w-40 animate-pulse rounded bg-zinc-100" />
          </div>
        ))}
      </dl>
    );
  }

  const evaluatedV2 = analytics?.summary.evaluated_v2_reports ?? 0;
  const legacyLikert = analytics?.summary.legacy_likert_reports
    ?? (evaluatedV2 === 0 ? (analytics?.summary.scored_reports ?? 0) : 0);
  const gatePassed = analytics?.summary.gate_passed_reports ?? 0;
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

  const signals = [
    {
      label: 'Intelligence library',
      value: analytics?.summary.total_reports ?? 0,
      detail: 'Saved reports in this workspace',
    },
    {
      label: 'Completed this week',
      value: analytics?.summary.completed_reports_this_week ?? 0,
      detail: analytics
        ? `${analytics.summary.runs_this_week} runs started · ${analytics.summary.failed_reports_this_week} failed`
        : 'Completed report records',
    },
    {
      label: 'Evaluation gate',
      value: gateValue,
      detail: gateDetail,
    },
  ];

  return (
    <dl
      data-contract="Dashboard.BriefingSignalStrip.v1"
      className="mt-10 grid gap-6 border-y border-zinc-200 py-6 sm:grid-cols-3"
    >
      {signals.map((signal) => (
        <div key={signal.label}>
          <dt className="text-sm text-zinc-500">{signal.label}</dt>
          <dd className="mt-1 text-2xl font-semibold tabular-nums text-zinc-950">{signal.value}</dd>
          <dd className="mt-0.5 text-sm tabular-nums text-zinc-500">{signal.detail}</dd>
        </div>
      ))}
    </dl>
  );
}
