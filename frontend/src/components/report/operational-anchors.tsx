import { claimLabels, type BriefingJudgment } from '@/lib/report-briefing';
import {
  extractOperationalAnchors,
  operationalAnchorCategoryLabels,
} from '@/lib/operational-anchors';

export function OperationalAnchors({ findings }: { findings: BriefingJudgment[] }) {
  const anchors = extractOperationalAnchors(findings);
  if (anchors.length === 0) {
    return null;
  }

  return (
    <aside
      data-contract="Report.OperationalAnchors.v1"
      aria-labelledby="operational-anchors-heading"
      className="mt-4 min-w-0 rounded-md border border-[var(--border-strong)] bg-[var(--surface-1)] px-3.5 py-3 text-sm text-[var(--text-primary)] [overflow-wrap:anywhere]"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 id="operational-anchors-heading" className="font-semibold">
          Operational anchors to verify first
        </h3>
        <span className="text-sm text-[var(--text-secondary)] tabular-nums">
          {anchors.length} {anchors.length === 1 ? 'anchor' : 'anchors'}
        </span>
      </div>
      <p className="mt-0.5 text-sm text-[var(--text-secondary)]">
        Verified claims with concrete paths, predicates, versions, protocols, or rules. Select an
        anchor to jump to its captured source.
      </p>
      <ol className="mt-2.5 divide-y divide-[var(--border)]">
        {anchors.map((anchor) => (
          <li key={anchor.key} className="min-w-0 py-2 first:pt-1 last:pb-0">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <a
                href={'#source-' + anchor.primarySourceId}
                aria-label={`Verify ${claimLabels[anchor.claimClass]} anchor at source ${anchor.primarySourceId}`}
                className="group min-w-0 flex-1 rounded-sm focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent-warm)]"
              >
                <span className="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm">
                  <span className="font-medium text-[var(--accent-warm)]">
                    {claimLabels[anchor.claimClass]}
                  </span>
                  <span className="text-[var(--text-secondary)]">
                    {anchor.categories
                      .map((category) => operationalAnchorCategoryLabels[category])
                      .join(' · ')}
                  </span>
                  {anchor.confidence === 'disputed' ? (
                    <span className="font-medium text-[var(--text-danger)]">Disputed</span>
                  ) : null}
                </span>
                <span className="mt-1 block line-clamp-2 text-sm font-medium leading-6 text-[var(--text-primary)] group-hover:underline">
                  {anchor.headline}
                </span>
                <span className="mt-1 flex flex-wrap gap-1.5">
                  {anchor.tokens.map((token) => (
                    <code
                      key={token}
                      className="rounded bg-[var(--surface-2)] px-1.5 py-0.5 font-mono text-sm text-[var(--text-primary)]"
                    >
                      {token}
                    </code>
                  ))}
                </span>
              </a>
              <span className="flex shrink-0 flex-wrap items-center gap-1 pt-0.5">
                {anchor.sourceIds.map((id) => (
                  <a
                    key={id}
                    href={'#source-' + id}
                    aria-label={'Jump to source ' + id}
                    className="inline-block rounded bg-[var(--bg-accent)] px-2 py-0.5 font-mono text-sm font-medium text-[var(--text-accent)] hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent-warm)]"
                  >
                    {id}
                  </a>
                ))}
              </span>
            </div>
          </li>
        ))}
      </ol>
    </aside>
  );
}
