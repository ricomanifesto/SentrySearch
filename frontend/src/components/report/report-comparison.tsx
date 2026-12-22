import React from 'react';
import Link from 'next/link';
import { claimLabels, type BriefingJudgment } from '@/lib/report-briefing';
import { useMutation } from '@tanstack/react-query';
import { AuthContext } from '@/contexts/auth-context';
import { api, type Report } from '@/lib/api';
import {
  briefingDate,
  canBrief,
  loadBriefings,
  type LibraryBriefing,
} from '@/lib/library-briefing';

function normalized(text: string) {
  return text.trim().replace(/\s+/g, ' ');
}

function findingKey(finding: BriefingJudgment) {
  return finding.claimClass + ':' + finding.basis + ':' + finding.claim.trim();
}

function supportStatus(
  source: BriefingJudgment['evidence'][number],
  match: BriefingJudgment | undefined,
  side: string,
  timeline: boolean,
) {
  if (!match) return 'No matching finding';
  const common = match.evidence.filter((other) => other.url === source.url);
  if (!common.length) return side + ' support only';
  const same = common.filter((other) => other.snapshotSha256 === source.snapshotSha256);
  if (!same.length) return timeline ? 'Snapshot changed' : 'Different snapshot';
  return same.some((other) => other.excerpt === source.excerpt)
    ? 'Same snapshot and excerpt'
    : 'Same snapshot, different excerpt';
}

const columns = 'grid grid-cols-1 gap-4 sm:grid-cols-2';

export function Comparison({ reports }: { reports: LibraryBriefing[] }) {
  const [a, b] = reports;
  const delta = Date.parse(a.created_at) - Date.parse(b.created_at);
  const sameTarget =
    normalized(a.tool_name).toLowerCase() === normalized(b.tool_name).toLowerCase();
  const timeline = sameTarget && delta !== 0;
  const ordered = timeline && delta > 0 ? [b, a] : reports;
  const labels = timeline ? ['Earlier', 'Later'] : ['First', 'Second'];
  const sets = ordered.map(
    ({ briefing }) => new Map(briefing.findings.map((item) => [findingKey(item), item])),
  );
  const shared = [...sets[0].keys()].filter((key) => sets[1].has(key)).length;
  return (
    <section className="mt-5 space-y-4 text-sm leading-6 text-zinc-800 [overflow-wrap:anywhere]">
      <h3 className="font-display text-xl text-zinc-950">
        {timeline ? 'What changed' : 'Side by side'}
      </h3>
      <p>
        {shared} matching {shared === 1 ? 'finding' : 'findings'} by category, evidence type and
        exact wording.{' '}
        {timeline
          ? 'Ordered by report date. If a finding disappears, resolution is unknown. Check for changes in coverage or wording.'
          : sameTarget
            ? 'Report dates are tied. Chronology is unknown.'
            : 'Different targets may share wording without sharing exposure.'}{' '}
        For each matching finding, compare the cited URL, snapshot hash and excerpt. A missing
        citation leaves its support unknown.
      </p>
      <div className={columns}>
        {ordered.map((report, i) => (
          <div key={report.id} className="min-w-0 border-t border-zinc-300 pt-3">
            <p className="font-semibold">
              {labels[i]} ·{' '}
              <Link className="text-blue-700 underline" href={`/reports/${report.id}`}>
                {report.tool_name}
              </Link>
            </p>
            <time dateTime={report.created_at}>{briefingDate(report.created_at)}</time>
            <p>
              {report.analyst_disposition} · {report.evaluation_verdict?.replaceAll('_', ' ')} ·{' '}
              {sets[i].size - shared} unique {sets[i].size - shared === 1 ? 'finding' : 'findings'}
            </p>
            <p>{report.briefing.plan?.method ?? 'Research method unknown'}</p>
            {report.briefing.gaps.map((gap, index) => (
              <p key={index}>{gap}</p>
            ))}
          </div>
        ))}
      </div>
      {Object.entries(claimLabels).map(([category, label]) => (
        <div key={category} className="border-t border-zinc-300 pt-3">
          <h4 className="mb-2 text-base font-semibold">{label}</h4>
          <div className={columns}>
            {ordered.map((report, i) => {
              const items = report.briefing.findings.filter(
                (finding) => finding.claimClass === category,
              );
              const other = 1 - i;
              return (
                <div key={report.id} className="min-w-0 space-y-4">
                  <p className="font-medium text-zinc-600">
                    {labels[i]} · {report.tool_name}
                  </p>
                  {!items.length && <p>Unknown. No verified finding in this category.</p>}
                  {items.map((item) => {
                    const match = sets[other].get(findingKey(item));
                    return (
                      <article key={findingKey(item)}>
                        <p className="font-medium text-blue-800">
                          {match ? 'Both reports' : labels[i] + ' only'} · {item.confidence}{' '}
                          confidence
                          {match && item.confidence !== match.confidence
                            ? ' · Confidence differs'
                            : ''}
                        </p>
                        <p className="whitespace-pre-wrap font-semibold">{item.headline}</p>
                        <p>{item.reason}</p>
                        <p>{item.action}</p>
                        {item.evidence.map((source, index) => {
                          const status = supportStatus(source, match, labels[i], timeline);
                          return (
                            <details
                              key={JSON.stringify([source.sourceId, source.excerpt])}
                              className="mt-2 rounded bg-zinc-100 px-2"
                            >
                              <summary className="cursor-pointer py-2">
                                Excerpt {index + 1} · {source.sourceId} ·{' '}
                                {new URL(source.url).hostname} · {status} ·{' '}
                                <time dateTime={source.capturedAt ?? undefined}>
                                  {briefingDate(source.capturedAt)}
                                </time>
                              </summary>
                              <blockquote className="whitespace-pre-wrap">
                                {source.excerpt}
                              </blockquote>
                              <a
                                href={source.url}
                                rel="noopener noreferrer"
                                target="_blank"
                                className="text-blue-700 underline"
                              >
                                {source.url}
                              </a>
                              <p className="pb-2 font-mono">SHA-256 {source.snapshotSha256}</p>
                            </details>
                          );
                        })}
                      </article>
                    );
                  })}
                </div>
              );
            })}
          </div>
        </div>
      ))}
    </section>
  );
}

export function ReportComparison({ reports }: { reports: Report[] }) {
  const user = React.useContext(AuthContext)?.user;
  const [pair, setPair] = React.useState(['', '']);
  const choices = reports.filter((report) => canBrief(report, 'comparison'));
  const request = useMutation({
    retry: false,
    gcTime: 0,
    networkMode: 'always',
    mutationFn: () =>
      loadBriefings(
        api,
        user?.id ?? '',
        choices
          .filter(({ id }) => pair.includes(id))
          .sort((a, b) => pair.indexOf(a.id) - pair.indexOf(b.id)),
        'comparison',
      ),
  });
  if (!user) return null;
  return (
    <details className="mt-3 border-b border-zinc-200 pb-3 text-sm leading-6 text-zinc-700">
      <summary className="cursor-pointer py-2 font-medium text-blue-700">Compare reports</summary>
      <p>
        Choose two evaluated reports with admissible evidence on this page. Select the same target
        twice to see changes over time.
      </p>
      {choices.length < 2 ? (
        <p>Try All history or adjust the filters to find more reports.</p>
      ) : (
        <div className="mt-3 flex flex-col gap-3 sm:flex-row sm:items-end">
          {['First report', 'Second report'].map((label, i) => (
            <label className="min-w-0 flex-1 font-medium" key={label}>
              {label}
              <select
                className="block h-11 w-full rounded-md border border-zinc-300 bg-white px-2 text-base sm:text-sm"
                value={pair[i]}
                onChange={(event) => {
                  request.reset();
                  setPair(pair.map((id, index) => (index === i ? event.target.value : id)));
                }}
              >
                <option value="">Choose a report</option>
                {choices.map((record) => (
                  <option key={record.id} value={record.id} disabled={pair[1 - i] === record.id}>
                    {record.tool_name} · {briefingDate(record.created_at)} · {record.id.slice(0, 8)}
                  </option>
                ))}
              </select>
            </label>
          ))}
          <button
            type="button"
            className="h-11 rounded-md bg-zinc-950 px-4 font-medium text-white disabled:opacity-50"
            disabled={request.isPending || !pair.every(Boolean) || pair[0] === pair[1]}
            onClick={() => request.mutate()}
          >
            Compare selection
          </button>
        </div>
      )}
      {request.isPending && <p role="status">Checking both reports…</p>}
      {request.isError && (
        <p role="alert">
          Both reports need current verified citations. Refresh or select another pair.
        </p>
      )}
      {request.data && <Comparison reports={request.data} />}
    </details>
  );
}
