import type {
  ClaimAttributionStatus,
  EvidenceAdmissibility,
  ReportSource,
} from '@/lib/api-contracts';

import { getSafeExternalUrl, isExampleSourceUrl } from './report-links';
import { SourceJumpFocus } from './source-jump-focus';

type SourceEvidenceProps = {
  sources: ReportSource[];
  summaries?: ReadonlyMap<string, string>;
  heading?: string;
  dateLabel?: 'Accessed' | 'Captured';
  attributionStatus?: ClaimAttributionStatus;
  attributionVersion?: string | null;
  evidenceAdmissibility?: EvidenceAdmissibility | null;
};

function sourceNote(source: ReportSource, summaries?: ReadonlyMap<string, string>) {
  const note = source.key_findings?.trim();
  const passage = source.source_id && summaries?.get(source.source_id);
  const missing = !note || /^No (?:separate finding summary|findings) recorded\.?$/i.test(note);
  if (!missing && note !== passage) return summaries ? 'Saved note · ' + note : note;
  return passage ? 'Captured passage · ' + passage : 'No linked passage available.';
}

export function SourceEvidence({
  sources,
  summaries,
  heading = 'Source evidence',
  dateLabel = 'Accessed',
  attributionStatus,
  attributionVersion,
  evidenceAdmissibility,
}: SourceEvidenceProps) {
  const nonOperationalSources = evidenceAdmissibility?.source_observations.filter(
    (source) => source.purpose !== 'operational',
  ) ?? [];
  const contextIndicators = evidenceAdmissibility?.indicator_observations.filter(
    (indicator) => indicator.disposition === 'context_required',
  ) ?? [];
  const excludedIndicators = evidenceAdmissibility?.indicator_observations.filter(
    (indicator) => indicator.disposition === 'excluded' || indicator.disposition === 'rejected',
  ) ?? [];
  const blockingFindings = evidenceAdmissibility?.blocking_findings ?? [];
  return (
    <section data-contract="Report.SourceEvidence.v1" aria-labelledby="source-evidence-heading">
      <SourceJumpFocus />
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2
          id="source-evidence-heading"
          tabIndex={-1}
          className="scroll-mt-4 text-base font-semibold text-zinc-950 focus:outline-none"
        >
          {heading}
        </h2>
        <span className="text-sm text-zinc-500">
          {sources.length}{' '}
          {evidenceAdmissibility?.status === 'passed' ? 'operational' : 'recorded'}{' '}
          {sources.length === 1 ? 'source' : 'sources'}
        </span>
      </div>

      {attributionStatus === 'attributed' ? (
        <p
          className="mt-2 text-sm leading-6 text-emerald-700"
          data-attribution-schema={attributionVersion ?? undefined}
          title={attributionVersion ? `Attribution schema ${attributionVersion}` : undefined}
        >
          {attributionVersion === '5'
            ? evidenceAdmissibility?.status === 'passed'
              ? 'Claims link directly to captured source passages. Check wording and scope against each source.'
              : 'Captured source passages are recorded below. Review the separate evidence check before reuse.'
            : `Selected high-risk claims link to this source ledger through legacy attribution schema ${attributionVersion ?? '2'}.`}
        </p>
      ) : attributionStatus === 'unattributed' ? (
        <p className="mt-2 text-sm leading-6 text-amber-700">
          The generated claim-level attribution did not pass the current contract.
        </p>
      ) : attributionStatus === 'legacy' ? (
        <p className="mt-2 text-sm leading-6 text-zinc-500">
          Claim-level attribution was not recorded for this legacy report.
        </p>
      ) : null}

      {evidenceAdmissibility?.status === 'passed' ? (
        <p
          className="mt-2 text-sm leading-6 text-emerald-700"
          data-admissibility-schema={evidenceAdmissibility.schema_version}
          title={`Admissibility schema ${evidenceAdmissibility.schema_version}`}
        >
          Operational source and indicator checks passed.
        </p>
      ) : evidenceAdmissibility?.status === 'blocked' ? (
        <p className="mt-2 text-sm leading-6 text-red-700">
          Operational evidence checks blocked this record from reuse.
        </p>
      ) : (
        <p className="mt-2 text-sm leading-6 text-amber-700">
          {blockingFindings.length > 0
            ? 'Operational safety could not be assessed because high-risk evidence coverage was incomplete.'
            : 'Operational evidence admissibility was not assessed for this retained record.'}
        </p>
      )}

      {blockingFindings.length > 0 ? (
        <div
          data-contract="Report.EvidenceBlockingFindings.v1"
          className={`mt-4 rounded-lg border p-4 ${
            evidenceAdmissibility?.status === 'blocked'
              ? 'border-red-200 bg-red-50'
              : 'border-amber-200 bg-amber-50'
          }`}
        >
          <h3 className="text-sm font-semibold text-zinc-950">
            {evidenceAdmissibility?.status === 'blocked'
              ? 'Why this record was blocked'
              : 'Why this run could not finalize'}
          </h3>
          <ul className="mt-2 list-disc space-y-1 pl-5 text-sm leading-6 text-zinc-800">
            {blockingFindings.map((finding, index) => (
              <li key={`${index}-${finding}`}>{finding}</li>
            ))}
          </ul>
        </div>
      ) : null}

      {sources.length > 0 ? (
        <ol className="mt-4 divide-y divide-[var(--border)] border-t border-[var(--border)]">
          {sources.map((source, index) => {
            const safeUrl = isExampleSourceUrl(source.url) ? null : getSafeExternalUrl(source.url);
            return (
              <li
                id={source.source_id ? `source-${source.source_id}` : undefined}
                tabIndex={-1}
                key={`${source.url}-${index}`}
                className="group source-evidence-item scroll-mt-6 border-l-2 border-l-transparent py-3.5 pl-3 pr-2 transition-colors duration-150 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] target:rounded-r-md target:border-l-[var(--accent)] target:bg-[var(--bg-accent)] data-[active-source=true]:rounded-r-md data-[active-source=true]:border-l-[var(--accent)] data-[active-source=true]:bg-[var(--bg-accent)]"
              >
                <div className="flex items-start gap-2.5">
                  <span className="pt-0.5 font-mono text-sm font-medium text-zinc-500 group-target:font-semibold group-target:text-[var(--text-accent)] group-data-[active-source=true]:font-semibold group-data-[active-source=true]:text-[var(--text-accent)]">
                    {source.source_id ?? String(index + 1).padStart(2, '0')}
                  </span>
                  <div className="min-w-0 flex-1">
                    {safeUrl ? (
                      <a
                        href={safeUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="rounded-sm font-medium leading-6 text-blue-700 underline decoration-blue-300 underline-offset-2 hover:text-blue-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)]"
                      >
                        {source.title}
                      </a>
                    ) : (
                      <p className="font-medium leading-6 text-zinc-950">{source.title}</p>
                    )}
                    <p className="mt-0.5 break-words font-mono text-sm text-zinc-500">{source.domain}</p>
                    <p className="mt-1.5 text-sm leading-6 text-zinc-600 [overflow-wrap:anywhere]">
                      {sourceNote(source, summaries)}
                    </p>
                    <p className="mt-2 flex flex-wrap gap-x-3 gap-y-1 text-sm text-zinc-500 tabular-nums">
                      <span>{source.content_type}</span>
                      <span>Relevance {source.relevance_score}</span>
                      <span>{dateLabel} {source.access_date}</span>
                      {source.evidence_snapshot_status === 'captured' ? (
                        <span>Snapshot captured</span>
                      ) : null}
                      {source.evidence_page_age ? (
                        <span>Source page age {source.evidence_page_age}</span>
                      ) : null}
                    </p>
                  </div>
                </div>
              </li>
            );
          })}
        </ol>
      ) : (
        <p className="mt-3 text-sm leading-6 text-amber-700">
          No source passed into this record&apos;s operational evidence ledger.
        </p>
      )}

      {nonOperationalSources.length > 0 ? (
        <div className="mt-6 border-t border-[var(--border)] pt-5">
          <h3 className="text-sm font-semibold text-zinc-950">
            Not used as operational evidence
          </h3>
          <p className="mt-1 text-sm leading-6 text-zinc-500">
            These sources remain named in the audit record even though their purpose prevents operational reuse.
          </p>
          <ol className="mt-3 space-y-3">
            {nonOperationalSources.map((source) => {
              const safeUrl = isExampleSourceUrl(source.url) ? null : getSafeExternalUrl(source.url);
              return (
                <li
                  id={source.source_id ? `source-${source.source_id}` : undefined}
                  tabIndex={-1}
                  key={`${source.source_id ?? source.url}-${source.rule_id}`}
                  className="source-evidence-item scroll-mt-6 rounded-md border border-amber-200 border-l-2 bg-amber-50 p-3 transition-colors duration-150 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] target:border-l-[var(--accent)] target:ring-1 target:ring-[var(--accent)]/40 data-[active-source=true]:border-l-[var(--accent)] data-[active-source=true]:ring-1 data-[active-source=true]:ring-[var(--accent)]/40"
                >
                  <p className="text-sm font-medium text-zinc-950">
                    {safeUrl ? (
                      <a href={safeUrl} target="_blank" rel="noopener noreferrer" className="text-blue-700 underline underline-offset-2">
                        {source.title}
                      </a>
                    ) : source.title}
                  </p>
                  {isExampleSourceUrl(source.url) ? (
                    <p className="mt-0.5 break-all font-mono text-sm text-zinc-500">{source.url}</p>
                  ) : null}
                  <p className="mt-1 text-sm leading-6 text-amber-900">
                    {source.purpose === 'context_only' ? 'Context only' : 'Excluded'} · {source.reason}
                  </p>
                </li>
              );
            })}
          </ol>
        </div>
      ) : null}

      {contextIndicators.length > 0 ? (
        <div className="mt-6 border-t border-[var(--border)] pt-5">
          <h3 className="text-sm font-semibold text-zinc-950">Environment context required</h3>
          <ul className="mt-2 space-y-2 text-sm leading-6 text-amber-900">
            {contextIndicators.map((indicator) => (
              <li key={`${indicator.claim_field}-${indicator.claim_index}`}>
                <span className="font-mono">{indicator.value}</span> · {indicator.reason}
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {excludedIndicators.length > 0 ? (
        <div className="mt-6 border-t border-[var(--border)] pt-5">
          <h3 className="text-sm font-semibold text-zinc-950">
            Not used as operational indicators
          </h3>
          <ul className="mt-2 space-y-2 text-sm leading-6 text-amber-900">
            {excludedIndicators.map((indicator) => (
              <li key={`${indicator.claim_field}-${indicator.claim_index}-${indicator.value}`}>
                <span className="font-mono">{indicator.value}</span> · {indicator.reason}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </section>
  );
}
