import { type ReportBriefing, claimLabels, type BriefingJudgment } from '@/lib/report-briefing';
import { OperationalAnchors } from './operational-anchors';

function Citations({ ids }: { ids: string[] }) {
  return (
    <span className="inline-flex flex-wrap gap-1 align-middle">
      {ids.map((id) => (
        <a
          key={id}
          href={'#source-' + id}
          aria-label={'Source ' + id}
          className="inline-block rounded bg-[var(--bg-accent)] px-2 font-mono text-sm font-medium text-[var(--text-accent)] hover:underline focus-visible:outline-2"
        >
          {id}
        </a>
      ))}
    </span>
  );
}

function Finding({ item }: { item: BriefingJudgment }) {
  return (
    <li className="py-5">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm font-medium">
        <span className="text-[var(--accent-warm)]">{claimLabels[item.claimClass]}</span>
        <span className="text-[var(--text-secondary)]">
          {item.confidence === 'disputed'
            ? 'Disputed'
            : item.confidence === 'limited'
              ? 'Limited confidence'
              : 'Moderate confidence'}
        </span>
      </div>
      <p className="mt-1 whitespace-pre-wrap text-lg font-medium leading-7">
        {item.headline} <Citations ids={item.sourceIds} />
      </p>
      <p className="mt-2 text-sm text-[var(--text-secondary)]">{item.reason}</p>
      <p className="mt-2 text-sm">
        <strong>Next check</strong> · {item.action}
      </p>
      <details className="mt-2 text-sm">
        <summary className="cursor-pointer font-medium text-[var(--text-accent)]">
          View excerpts ({item.evidence.length})
        </summary>
        {item.evidence.map((source) => (
          <div
            key={source.sourceId + ':' + source.excerpt}
            className="mt-3 border-l-2 border-[var(--border-strong)] pl-4"
          >
            <Citations ids={[source.sourceId]} /> {new URL(source.url).hostname}
            <blockquote className="my-2 whitespace-pre-wrap text-[var(--text-secondary)]">
              {source.excerpt}
            </blockquote>
            <p
              className="font-mono text-sm tabular-nums text-[var(--text-secondary)]"
              title={`SHA-256 ${source.snapshotSha256}`}
            >
              Snapshot sha256:{source.snapshotSha256.slice(0, 12)}
            </p>
          </div>
        ))}
      </details>
    </li>
  );
}

function captureDay(stamp: string | null) {
  if (!stamp || !/^\d{4}-\d\d-\d\d(?:T\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d))?$/.test(stamp))
    return null;
  const day = stamp.slice(0, 10);
  if (!Number.isFinite(Date.parse(stamp)) || new Date(day).toISOString().slice(0, 10) !== day)
    return null;
  return new Date(stamp).toISOString().slice(0, 10);
}

function EvidenceOverview({ findings }: { findings: BriefingJudgment[] }) {
  const sources = new Map(
    findings.flatMap((item) => item.evidence.map((source) => [source.sourceId, source] as const)),
  );
  const days = new Map<string, string[]>();
  for (const source of sources.values()) {
    const day = captureDay(source.capturedAt) ?? 'Undated';
    days.set(day, [...(days.get(day) ?? []), source.sourceId]);
  }
  return (
    <>
      <table className="w-full table-fixed text-left text-sm">
        <caption className="pb-2 text-left text-base font-semibold">Evidence coverage</caption>
        <thead className="text-[var(--text-secondary)]">
          <tr>
            <th className="w-1/2 py-1 font-normal" scope="col">
              Finding type
            </th>
            <th scope="col" className="font-normal">
              Cited sources
            </th>
          </tr>
        </thead>
        <tbody>
          {Object.entries(claimLabels).map(([key, label]) => {
            const ids = [
              ...new Set(
                findings
                  .filter((item) => item.claimClass === key)
                  .flatMap((item) => item.sourceIds),
              ),
            ];
            return (
              <tr key={key} className="border-t border-[var(--border)]">
                <th scope="row" className="py-2 pr-2 font-medium">
                  {label}
                </th>
                <td className="py-2">
                  {ids.length ? <Citations ids={ids} /> : 'No direct support'}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      <figure className="mt-6" aria-labelledby="snapshot-timeline">
        <figcaption id="snapshot-timeline" className="font-semibold">
          Snapshot timeline
        </figcaption>
        <p className="mt-1 text-sm text-[var(--text-secondary)]">
          Dates show when sources were captured in UTC. Incident dates may differ.
        </p>
        <ol className="ml-1 mt-4">
          {[...days.keys()].sort().map((day) => (
            <li
              className="relative border-l border-[var(--border-strong)] pb-4 pl-4 last:border-transparent"
              key={day}
            >
              <span
                aria-hidden="true"
                className="absolute top-2 -left-1 h-2 w-2 rounded-full bg-[var(--accent-warm)]"
              />
              <p className="mb-1 text-sm font-medium tabular-nums">
                {day === 'Undated' ? day : <time dateTime={day}>{day}</time>}
              </p>
              <Citations ids={days.get(day)!} />
            </li>
          ))}
        </ol>
      </figure>
    </>
  );
}

export function ExecutiveBriefing({ briefing }: { briefing: ReportBriefing }) {
  const { judgments, findings, gaps, conflicts, plan } = briefing;
  return (
    <section
      id="briefing"
      tabIndex={-1}
      aria-labelledby="executive-heading"
      className="mt-6 scroll-mt-6 border-y border-[var(--border-strong)] py-6 text-[var(--text-primary)] [overflow-wrap:anywhere]"
    >
      <header className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 id="executive-heading" className="font-display text-3xl font-medium tracking-tight">
          Executive briefing
        </h2>
        {plan && (
          <p className="text-sm font-medium text-[var(--text-secondary)]">
            {plan.method} · {plan.depth} research
          </p>
        )}
      </header>
      {plan && (
        <details className="mt-3 text-sm">
          <summary className="cursor-pointer text-[var(--text-accent)]">
            Research questions and scope
          </summary>
          <ul className="mt-2 list-disc pl-5">
            {plan.questions.map((question, i) => (
              <li key={i}>{question}</li>
            ))}
          </ul>
          <p className="mt-2">
            Source attempts · {plan.attempts} including {plan.followUpAttempts} follow-ups
          </p>
          {plan.coveredFocuses.length > 0 && (
            <p>Areas with operational sources · {plan.coveredFocuses.join(', ')}</p>
          )}
        </details>
      )}
      {gaps.length > 0 && (
        <div className="mt-4 border-l-2 border-[var(--accent-warm)] bg-[var(--accent-warm-soft)] px-4 py-3 text-sm">
          <h3 className="font-semibold">
            {judgments.length ? 'Gaps and limits' : 'Insufficient evidence for key judgments'}
          </h3>
          <ul className="mt-1 space-y-1">
            {gaps.map((gap, i) => (
              <li key={i}>{gap}</li>
            ))}
          </ul>
        </div>
      )}
      {conflicts.length > 0 && (
        <div className="mt-5 rounded-md border border-[var(--border-warning)] bg-[var(--bg-warning)] p-4">
          <h3 className="font-semibold">Conflicting evidence</h3>
          <p className="mt-1 text-sm">
            These findings differ by an explicit negation. Check both passages before drawing a
            conclusion.
          </p>
          {conflicts.map(({ left, right }, i) => (
            <div key={i} className="mt-3 grid gap-3 sm:grid-cols-2">
              {[left, right].map((item) => (
                <p key={item.claim} className="whitespace-pre-wrap">
                  {item.headline} <Citations ids={item.sourceIds} />
                </p>
              ))}
            </div>
          ))}
        </div>
      )}
      <OperationalAnchors findings={findings} />
      {judgments.length > 0 && (
        <div className="mt-6 grid gap-6 lg:grid-cols-[minmax(0,1fr)_20rem]">
          <div className="min-w-0">
            <h3 className="font-semibold">Key judgments</h3>
            <p className="mt-1 text-sm text-[var(--text-secondary)]">
              Confidence reflects citation support. Next checks are suggestions for local review.
            </p>
            <ol className="divide-y divide-[var(--border)]">
              {judgments.map((item) => (
                <Finding key={item.claimClass + item.claim} item={item} />
              ))}
            </ol>
          </div>
          <div className="min-w-0 self-start rounded-md border border-[var(--border)] bg-[var(--surface-1)] p-4">
            <EvidenceOverview findings={findings} />
          </div>
        </div>
      )}
    </section>
  );
}
