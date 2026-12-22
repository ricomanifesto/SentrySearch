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
  attention?: ReviewAttentionSummary | null;
  analystDisposition?: AnalystDisposition;
  acceptanceEligible?: boolean;
};

const secondaryButtonClass =
  'inline-flex h-10 items-center justify-center gap-2 rounded-lg border border-zinc-300 bg-white px-4 text-sm font-medium text-zinc-800 transition-colors hover:bg-zinc-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-zinc-400 disabled:pointer-events-none disabled:opacity-50';

export function ReviewStatusBanner({
  status,
  evaluationErrorCode,
  retryPending = false,
  retryDisabled = false,
  retryError = false,
  onRetry,
  attention,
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
      className={`mt-8 border-l-4 py-1 pl-5 pr-4 ${banner.tone}`}
      role={active ? 'status' : undefined}
      aria-live={active ? 'polite' : undefined}
    >
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <p className="text-sm font-medium text-zinc-900">Operational readiness</p>
          <span className={`mt-2 inline-flex rounded-md px-2 py-1 text-sm font-medium ${banner.labelClasses}`}>
            {banner.label}
          </span>
          <p className="mt-2 text-sm leading-6 text-zinc-700">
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
        </div>
      ) : null}
    </section>
  );
}
