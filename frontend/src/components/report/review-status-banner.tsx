import type { AnalystDisposition, ReviewStatus } from '@/lib/api-contracts';
import type { ReviewAttentionSummary } from '@/lib/review-attention';
import { resolveReviewBannerState } from '@/lib/review-state-machine';

type ReviewStatusBannerProps = {
  status: ReviewStatus;
  evaluationErrorCode?: string | null;
  retryPending?: boolean;
  retryDisabled?: boolean;
  retryError?: boolean;
  onRetry?: () => void;
  handoffEligible?: boolean;
  attention?: ReviewAttentionSummary | null;
  analystDisposition?: AnalystDisposition;
  acceptanceEligible?: boolean;
};

const secondaryButtonClass =
  'inline-flex h-10 items-center justify-center gap-2 rounded-md border border-[var(--border-strong)] bg-[var(--surface-1)] px-4 text-sm font-medium text-zinc-800 transition-colors hover:bg-[var(--surface-2)] focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] disabled:pointer-events-none disabled:opacity-50';

export function ReviewStatusBanner({
  status,
  evaluationErrorCode,
  retryPending = false,
  retryDisabled = false,
  retryError = false,
  onRetry,
  attention,
  handoffEligible,
  analystDisposition = 'unreviewed',
  acceptanceEligible = false,
}: ReviewStatusBannerProps) {
  const banner = resolveReviewBannerState({
    status,
    evaluationErrorCode,
    analystDisposition,
    acceptanceEligible,
    retryPending,
    retryDisabled,
    retryError,
  });
  const active = banner.isLiveStatus;

  return (
    <section
      data-contract="Report.ReviewStatus.v1"
      className={`mt-4 border-l-4 py-2 pl-3 pr-4 ${banner.tone}`}
      role={active ? 'status' : undefined}
      aria-live={active ? 'polite' : undefined}
    >
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <p className="sr-only">Operational readiness</p>
          <span className={`inline-flex rounded-md px-2 py-1 text-sm font-medium ${banner.labelClasses}`}>
            {banner.label}
          </span>
          {handoffEligible === false ? (
            <span className="ml-2 text-sm font-medium text-zinc-900">Handoff disabled</span>
          ) : null}
          <p className="mt-1 text-sm leading-5 text-zinc-700">
            {banner.description}
          </p>
        </div>
        {banner.canRetryEvaluation ? (
          <button
            type="button"
            onClick={onRetry}
            disabled={banner.retryButtonDisabled}
            className={`${secondaryButtonClass} shrink-0`}
          >
            {banner.retryButtonLabel}
          </button>
        ) : null}
      </div>
      {banner.canRetryEvaluation && banner.showRetryError ? (
        <p className="mt-3 text-sm text-red-700" role="alert">
          Evaluation could not be restarted. The saved narrative has not been removed.
        </p>
      ) : null}
      {banner.showAttentionDetails && attention ? (
        <div className="mt-4 border-t border-[var(--border-warning)] pt-4">
          <p className="text-sm font-medium text-[var(--text-warning)]">{attention.headline}</p>
          <ReviewAttentionLists attention={attention} />
        </div>
      ) : null}
    </section>
  );
}

export function ReviewAttentionDetails({ attention }: { attention: ReviewAttentionSummary }) {
  const { headline, ...groups } = attention;
  const className = 'mt-4 border-l-4 border-[var(--border-warning)] bg-[var(--bg-warning)] p-4 text-sm text-zinc-950';
  if (!Object.values(groups).some(items => items?.length)) {
    return <p className={className}>{headline}</p>;
  }
  return (
    <details className={className}>
      <summary className="cursor-pointer font-medium focus-visible:ring-2 focus-visible:ring-blue-500">
        Review details · {headline}
      </summary>
      <ReviewAttentionLists attention={attention} />
    </details>
  );
}

function ReviewAttentionLists({ attention }: { attention: ReviewAttentionSummary }) {
  return (
    <>
      {attention.evidenceFindings.length > 0 ? (
        <div className="mt-3">
          <p className="text-sm font-medium text-zinc-900">Evidence blockers</p>
          <ul className="mt-1 list-disc space-y-1 pl-5 text-sm leading-6 text-zinc-700">
            {attention.evidenceFindings.map((finding) => <li key={finding}>{finding}</li>)}
          </ul>
        </div>
      ) : null}
      {attention.failedChecks.length > 0 ? (
        <div className="mt-3">
          <p className="text-sm font-medium text-zinc-900">Failed evaluation checks</p>
          <ul className="mt-1 list-disc space-y-1 pl-5 text-sm leading-6 text-zinc-700">
            {attention.failedChecks.map((check) => <li key={check}>{check}</li>)}
          </ul>
        </div>
      ) : null}
      {attention.remediationGuidance && attention.remediationGuidance.length > 0 ? (
        <div className="mt-3">
          <p className="text-sm font-medium text-zinc-900">Gate remediation guidance</p>
          <ul className="mt-1 list-disc space-y-1 pl-5 text-sm leading-6 text-zinc-700">
            {attention.remediationGuidance.map((step) => <li key={step}>{step}</li>)}
          </ul>
        </div>
      ) : null}
      {attention.conflicts.length > 0 ? (
        <div className="mt-3">
          <p className="text-sm font-medium text-zinc-900">Conflicts to resolve</p>
          <ul className="mt-1 list-disc space-y-1 pl-5 text-sm leading-6 text-zinc-700">
            {attention.conflicts.map((conflict) => <li key={conflict}>{conflict}</li>)}
          </ul>
        </div>
      ) : null}
      {attention.recommendations.length > 0 ? (
        <div className="mt-3">
          <p className="text-sm font-medium text-zinc-900">Recommended next checks</p>
          <ul className="mt-1 list-disc space-y-1 pl-5 text-sm leading-6 text-zinc-700">
            {attention.recommendations.map((recommendation) => <li key={recommendation}>{recommendation}</li>)}
          </ul>
        </div>
      ) : null}
      {attention.unverifiedRecommendations.length > 0 ? (
        <div className="mt-3">
          <p className="text-sm font-medium text-zinc-900">Unverified evaluator suggestions</p>
          <ul className="mt-1 list-disc space-y-1 pl-5 text-sm leading-6 text-zinc-700">
            {attention.unverifiedRecommendations.map((recommendation) => <li key={recommendation}>{recommendation}</li>)}
          </ul>
        </div>
      ) : null}
    </>
  );
}
