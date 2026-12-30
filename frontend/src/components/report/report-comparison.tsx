import React from 'react';
import Link from 'next/link';
import { claimLabels, type BriefingJudgment } from '@/lib/report-briefing';
import { useMutation } from '@tanstack/react-query';
import { AuthContext } from '@/contexts/auth-context';
import { api, type Report, type SentrySearchAPI } from '@/lib/api';
import {
  briefingDate,
  canBrief,
  loadBriefings,
  type LibraryBriefing,
} from '@/lib/library-briefing';
import { getAnalystDispositionLabel } from '@/lib/analyst-disposition';
import { getEvaluationVerdictLabel } from '@/lib/report-query';
import { getSafeExternalUrl, isExampleSourceUrl } from './report-links';

function formatComparisonTimestamp(stamp: string): string {
  const parsed = Date.parse(stamp);
  if (!Number.isFinite(parsed)) {
    return briefingDate(stamp);
  }
  const iso = new Date(parsed).toISOString();
  return `${iso.slice(0, 10)} ${iso.slice(11, 16)} UTC`;
}

function buildComparisonBaseLabel(record: Report): string {
  const parts = [
    record.tool_name,
    formatComparisonTimestamp(record.created_at),
  ];
  if (record.evaluation_verdict) {
    parts.push(getEvaluationVerdictLabel(record.evaluation_verdict));
  }
  if (record.analyst_disposition && record.analyst_disposition !== 'unreviewed') {
    parts.push(getAnalystDispositionLabel(record.analyst_disposition));
  }
  return parts.join(' · ');
}

function formatComparisonOptionLabels(choices: readonly Report[]): Map<string, string> {
  const baseLabels = choices.map((record) => ({
    id: record.id,
    base: buildComparisonBaseLabel(record),
  }));
  const counts = new Map<string, number>();
  for (const item of baseLabels) {
    counts.set(item.base, (counts.get(item.base) ?? 0) + 1);
  }
  const labels = new Map<string, string>();
  for (const item of baseLabels) {
    const duplicate = (counts.get(item.base) ?? 0) > 1;
    labels.set(item.id, duplicate ? `${item.base} · #${item.id.slice(0, 6)}` : item.base);
  }
  return labels;
}

export const MAX_COMPARISON_REPORTS = 6;

export type ComparisonViewMode = 'side-by-side' | 'matrix';

export type ComparisonProps = {
  reports: LibraryBriefing[];
  defaultView?: ComparisonViewMode;
  onSelectReport?: (reportId: string, sourceId?: string) => void;
};

function parseSafeSourceLink(rawUrl: string) {
  const url = getSafeExternalUrl(rawUrl);
  if (!url) {
    return {
      safeUrl: null,
      hostname: 'Invalid source URL',
      unlinkedReason: 'External link omitted (unsupported URL)',
    };
  }
  return {
    safeUrl: isExampleSourceUrl(url) ? null : url,
    hostname: new URL(url).hostname,
    unlinkedReason: 'Example source, no page to open',
  };
}

const SLOT_LABELS = [
  'First report',
  'Second report',
  'Third report',
  'Fourth report',
  'Fifth report',
  'Sixth report',
] as const;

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

export async function loadComparisonBriefings(
  client: Pick<SentrySearchAPI, 'getActiveUserId' | 'getReportsBatch'>,
  account: string,
  selected: Report[],
): Promise<LibraryBriefing[]> {
  const ids = selected.map((report) => report.id);
  if (
    !account ||
    account !== client.getActiveUserId() ||
    ids.length < 2 ||
    ids.length > MAX_COMPARISON_REPORTS ||
    new Set(ids).size !== ids.length ||
    !selected.every((report) => canBrief(report, 'comparison'))
  ) {
    throw new Error('Invalid briefing selection');
  }
  if (selected.length === 2) {
    return loadBriefings(client, account, selected, 'comparison');
  }

  const batch = await client.getReportsBatch(ids, true);
  if (account !== client.getActiveUserId() || batch.length !== ids.length) {
    throw new Error('Briefing selection unavailable');
  }

  const batchClient: Pick<SentrySearchAPI, 'getActiveUserId' | 'getReportsBatch'> = {
    getActiveUserId: () => client.getActiveUserId(),
    getReportsBatch: async (pairIds) => batch.filter((item) => pairIds.includes(item.id)),
  };

  const results: LibraryBriefing[] = [];
  for (let index = 0; index + 1 < selected.length; index += 2) {
    const pair = await loadBriefings(
      batchClient,
      account,
      [selected[index], selected[index + 1]],
      'comparison',
    );
    results.push(...pair);
  }
  if (selected.length % 2 === 1) {
    const [, last] = await loadBriefings(
      batchClient,
      account,
      [selected[selected.length - 2], selected[selected.length - 1]],
      'comparison',
    );
    results.push(last);
  }
  return results;
}

function ReportTargetLink({
  report,
  onSelectReport,
}: {
  report: LibraryBriefing;
  onSelectReport?: (reportId: string, sourceId?: string) => void;
}) {
  if (onSelectReport) {
    return (
      <button
        type="button"
        onClick={() => onSelectReport(report.id)}
        className="text-left font-semibold text-blue-700 underline hover:text-blue-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent-warm)]"
      >
        {report.tool_name}
      </button>
    );
  }
  return (
    <Link
      className="font-semibold text-blue-700 underline hover:text-blue-800"
      href={`/reports/${report.id}`}
    >
      {report.tool_name}
    </Link>
  );
}

const columns = 'grid grid-cols-1 gap-4 sm:grid-cols-2';

function SideBySideComparison({
  reports,
  onSelectReport,
}: {
  reports: [LibraryBriefing, LibraryBriefing];
  onSelectReport?: (reportId: string, sourceId?: string) => void;
}) {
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
    <>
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
          <div key={report.id} className="min-w-0 border-t border-[var(--border-strong)] pt-3">
            <p className="font-semibold">
              {labels[i]} · <ReportTargetLink report={report} onSelectReport={onSelectReport} />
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
        <div key={category} className="border-t border-[var(--border-strong)] pt-3">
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
                          const { safeUrl, hostname, unlinkedReason } = parseSafeSourceLink(source.url);
                          return (
                            <details
                              key={JSON.stringify([source.sourceId, source.excerpt])}
                              className="mt-2 rounded-md bg-[var(--surface-2)] px-2"
                            >
                              <summary className="cursor-pointer py-2">
                                Excerpt {index + 1} · {source.sourceId} · {hostname} · {status} ·{' '}
                                <time dateTime={source.capturedAt ?? undefined}>
                                  {briefingDate(source.capturedAt)}
                                </time>
                              </summary>
                              <blockquote className="whitespace-pre-wrap">
                                {source.excerpt}
                              </blockquote>
                              {safeUrl ? (
                                <a
                                  href={safeUrl}
                                  rel="noopener noreferrer"
                                  target="_blank"
                                  className="text-blue-700 underline"
                                >
                                  {safeUrl}
                                </a>
                              ) : (
                                <p className="text-zinc-600">{unlinkedReason}</p>
                              )}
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
    </>
  );
}

function MatrixCell({
  report,
  items,
  onSelectReport,
}: {
  report: LibraryBriefing;
  items: BriefingJudgment[];
  onSelectReport?: (reportId: string, sourceId?: string) => void;
}) {
  if (items.length === 0) {
    return <p className="text-zinc-500">Unknown — no verified finding</p>;
  }
  return (
    <ul className="space-y-3">
      {items.map((item) => (
        <li key={findingKey(item)} className="min-w-0 space-y-1.5">
          <p className="whitespace-pre-wrap font-semibold text-zinc-950">{item.headline}</p>
          <p className="text-zinc-600">{item.confidence} confidence</p>
          <div className="space-y-1.5">
            {item.evidence.map((source) => {
              const { safeUrl, hostname, unlinkedReason } = parseSafeSourceLink(source.url);
              return (
                <details
                  key={JSON.stringify([source.sourceId, source.excerpt])}
                  className="rounded-md bg-[var(--surface-2)] px-2"
                >
                  <summary className="cursor-pointer py-1.5 text-zinc-800">
                    <span className="font-mono font-medium">{source.sourceId}</span> ·{' '}
                    <span className="font-mono text-zinc-600">
                      sha256:{source.snapshotSha256.slice(0, 12)}
                    </span>{' '}
                    · {hostname}
                  </summary>
                  <div className="space-y-1.5 pb-2">
                    <blockquote className="whitespace-pre-wrap text-zinc-800">
                      {source.excerpt}
                    </blockquote>
                    <p className="flex flex-wrap gap-x-3 gap-y-1">
                      {onSelectReport ? (
                        <a
                          href={'#source-' + source.sourceId}
                          onClick={(event) => {
                            event.preventDefault();
                            onSelectReport(report.id, source.sourceId);
                          }}
                          className="font-medium text-blue-700 underline"
                        >
                          Inspect source {source.sourceId}
                        </a>
                      ) : (
                        <Link
                          href={`/reports/${report.id}#source-${source.sourceId}`}
                          className="font-medium text-blue-700 underline"
                        >
                          Report source {source.sourceId}
                        </Link>
                      )}
                      {safeUrl ? (
                        <a
                          href={safeUrl}
                          rel="noopener noreferrer"
                          target="_blank"
                          className="text-blue-700 underline"
                        >
                          {safeUrl}
                        </a>
                      ) : (
                        <span className="text-zinc-600">{unlinkedReason}</span>
                      )}
                    </p>
                    <p className="font-mono text-zinc-700">SHA-256 {source.snapshotSha256}</p>
                  </div>
                </details>
              );
            })}
          </div>
        </li>
      ))}
    </ul>
  );
}

function TabularEvidenceMatrix({
  reports,
  onSelectReport,
}: {
  reports: LibraryBriefing[];
  onSelectReport?: (reportId: string, sourceId?: string) => void;
}) {
  const categories = Object.entries(claimLabels);
  return (
    <div data-contract="Report.EvidenceMatrix.v1" className="min-w-0 space-y-3">
      <h3 className="font-display text-xl text-zinc-950">Tabular matrix</h3>
      <p>
        Comparing {reports.length} evaluated profiles across {categories.length} canonical evidence
        categories. Empty cells remain unknown — never inferred as zero risk. Check each cited
        excerpt and snapshot SHA-256 prefix before acting on a finding.
      </p>
      <div className="min-w-0 overflow-x-auto rounded-lg border border-[var(--border)] bg-[var(--surface-1)]">
        <table className="w-full min-w-[54rem] border-collapse text-left text-sm leading-6 text-zinc-800">
          <caption className="border-b border-[var(--border)] bg-[var(--surface-0)] px-3 py-2 text-left text-sm font-semibold text-zinc-950">
            Evidence comparison matrix across {reports.length} threat profiles
          </caption>
          <thead className="bg-[var(--surface-2)] text-zinc-950">
            <tr>
              <th scope="col" className="w-56 border-b border-[var(--border)] px-3 py-2.5 font-semibold">
                Threat profile
              </th>
              {categories.map(([category, label]) => (
                <th
                  key={category}
                  scope="col"
                  className="border-b border-l border-[var(--border)] px-3 py-2.5 font-semibold"
                >
                  {label}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {reports.map((report) => {
              const gapCount = report.briefing.gaps.length;
              return (
                <tr key={report.id} className="align-top">
                  <th
                    scope="row"
                    className="min-w-[13rem] border-t border-[var(--border)] px-3 py-3 text-left font-normal text-zinc-800"
                  >
                    <p>
                      <ReportTargetLink report={report} onSelectReport={onSelectReport} />
                    </p>
                    <time dateTime={report.created_at} className="mt-1 block text-zinc-600">
                      {briefingDate(report.created_at)}
                    </time>
                    <p className="mt-1 text-zinc-700">
                      {report.evaluation_verdict?.replaceAll('_', ' ') ?? 'unrecorded'} ·{' '}
                      {report.analyst_disposition}
                    </p>
                    <p className="mt-1 text-zinc-600">
                      {report.briefing.plan?.method ?? 'Research method unknown'}
                    </p>
                    <p className="mt-1 font-medium text-zinc-700 tabular-nums">
                      {gapCount} {gapCount === 1 ? 'coverage gap' : 'coverage gaps'}
                    </p>
                  </th>
                  {categories.map(([category]) => {
                    const items = report.briefing.findings.filter(
                      (finding) => finding.claimClass === category,
                    );
                    return (
                      <td
                        key={category}
                        className="min-w-[14rem] border-l border-t border-[var(--border)] px-3 py-3 align-top"
                      >
                        <MatrixCell
                          report={report}
                          items={items}
                          onSelectReport={onSelectReport}
                        />
                      </td>
                    );
                  })}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function Comparison({ reports, defaultView = 'side-by-side', onSelectReport }: ComparisonProps) {
  const [viewMode, setViewMode] = React.useState<ComparisonViewMode>(defaultView);
  const seenIds = new Set<string>();
  const compared: LibraryBriefing[] = [];
  for (const report of reports) {
    if (seenIds.has(report.id)) continue;
    seenIds.add(report.id);
    compared.push(report);
    if (compared.length >= MAX_COMPARISON_REPORTS) break;
  }
  if (compared.length < 2) {
    return null;
  }

  const canToggle = compared.length === 2;
  const activeView: ComparisonViewMode = canToggle ? viewMode : 'matrix';

  return (
    <section className="mt-5 min-w-0 space-y-4 text-sm leading-6 text-zinc-800 [overflow-wrap:anywhere]">
      {canToggle ? (
        <div
          className="flex flex-wrap items-center gap-2"
          role="group"
          aria-label="Comparison layout"
        >
          {(
            [
              ['side-by-side', 'Side by side'],
              ['matrix', 'Tabular matrix'],
            ] as const
          ).map(([mode, label]) => (
            <button
              key={mode}
              type="button"
              aria-pressed={activeView === mode}
              onClick={() => setViewMode(mode)}
              className={`inline-flex min-h-9 items-center rounded-md px-3 text-sm font-medium transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent-warm)] ${
                activeView === mode
                  ? 'border border-zinc-900 bg-zinc-950 text-[var(--surface-0)]'
                  : 'border border-[var(--border-strong)] bg-[var(--surface-1)] text-zinc-800 hover:bg-[var(--surface-2)]'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      ) : null}

      {activeView === 'side-by-side' && compared.length === 2 ? (
        <SideBySideComparison
          reports={[compared[0], compared[1]]}
          onSelectReport={onSelectReport}
        />
      ) : (
        <TabularEvidenceMatrix reports={compared} onSelectReport={onSelectReport} />
      )}
    </section>
  );
}

export function ReportComparison({
  reports,
  disabled = false,
}: {
  reports: Report[];
  disabled?: boolean;
}) {
  const user = React.useContext(AuthContext)?.user;
  const [slots, setSlots] = React.useState<string[]>(['', '']);
  const choices = reports.filter((report) => canBrief(report, 'comparison'));
  // The list can change under the reader. A report that left it is no longer selected or shown.
  const isListed = (id: string) => choices.some((report) => report.id === id);
  const selectedIds = slots.map((id) => (isListed(id) ? id : ''));
  const optionLabels = formatComparisonOptionLabels(choices);
  const maxSlots = Math.min(MAX_COMPARISON_REPORTS, choices.length);
  const validSelection =
    selectedIds.length >= 2 &&
    selectedIds.length <= MAX_COMPARISON_REPORTS &&
    selectedIds.every(Boolean) &&
    new Set(selectedIds).size === selectedIds.length;

  const request = useMutation({
    retry: false,
    gcTime: 0,
    networkMode: 'always',
    mutationFn: () =>
      loadComparisonBriefings(
        api,
        user?.id ?? '',
        choices
          .filter(({ id }) => selectedIds.includes(id))
          .sort((a, b) => selectedIds.indexOf(a.id) - selectedIds.indexOf(b.id)),
      ),
  });
  if (!user) return null;
  return (
    <details className="mt-3 border-b border-[var(--border)] pb-3 text-sm leading-6 text-zinc-700">
      <summary className="cursor-pointer py-2 font-medium text-blue-700">Compare reports</summary>
      <p>
        Choose 2 to {MAX_COMPARISON_REPORTS} evaluated reports with admissible evidence on this
        page. Select the same target twice to see changes over time, or compare 3 to{' '}
        {MAX_COMPARISON_REPORTS} profiles in the tabular evidence matrix.
      </p>
      {choices.length < 2 ? (
        <p>Try All history or adjust the filters to find more reports.</p>
      ) : (
        <div className="mt-3 space-y-3">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {selectedIds.map((selectedId, i) => (
              <div key={SLOT_LABELS[i]} className="min-w-0">
                <div className="flex items-center justify-between gap-2">
                  <label className="min-w-0 flex-1 font-medium" htmlFor={`compare-slot-${i}`}>
                    {SLOT_LABELS[i]}
                  </label>
                  {i >= 2 ? (
                    <button
                      type="button"
                      onClick={() => {
                        request.reset();
                        setSlots((current) => current.filter((_, index) => index !== i));
                      }}
                      className="text-sm font-medium text-zinc-600 underline hover:text-zinc-950"
                    >
                      Remove
                    </button>
                  ) : null}
                </div>
                <select
                  id={`compare-slot-${i}`}
                  className="mt-1 block h-11 w-full rounded-md border border-[var(--field-border)] bg-[var(--surface-1)] px-2 text-base sm:text-sm"
                  value={selectedId}
                  onChange={(event) => {
                    request.reset();
                    setSlots((current) =>
                      current.map((id, index) => (index === i ? event.target.value : id)),
                    );
                  }}
                >
                  <option value="">Choose a report</option>
                  {choices.map((record) => (
                    <option
                      key={record.id}
                      value={record.id}
                      disabled={selectedIds.some((id, idx) => idx !== i && id === record.id)}
                    >
                      {optionLabels.get(record.id)}
                    </option>
                  ))}
                </select>
              </div>
            ))}
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              className="h-11 rounded-md bg-zinc-950 px-4 font-medium text-[var(--surface-0)] disabled:opacity-50"
              disabled={disabled || request.isPending || !validSelection}
              onClick={() => request.mutate()}
            >
              Compare selection
            </button>
            {selectedIds.length < maxSlots ? (
              <button
                type="button"
                className="h-11 rounded-md border border-[var(--border-strong)] bg-[var(--surface-1)] px-4 font-medium text-zinc-900 hover:bg-[var(--surface-2)]"
                onClick={() => {
                  request.reset();
                  setSlots((current) =>
                    current.length < maxSlots ? [...current, ''] : current,
                  );
                }}
              >
                Add report ({selectedIds.length}/{maxSlots})
              </button>
            ) : null}
          </div>
        </div>
      )}
      {request.isPending && <p role="status">Checking {selectedIds.length} reports…</p>}
      {request.isError && (
        <p role="alert">
          Selected reports need current verified citations. Refresh or adjust your selection.
        </p>
      )}
      {request.data?.every(({ id }) => isListed(id)) && <Comparison reports={request.data} />}
    </details>
  );
}
