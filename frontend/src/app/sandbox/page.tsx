'use client';

import React, { useEffect, useMemo, useRef, useState } from 'react';
import Link from 'next/link';
import {
  ArrowDownTrayIcon,
  ArrowPathIcon,
  ArrowRightIcon,
  MagnifyingGlassIcon,
} from '@heroicons/react/24/outline';

import type {
  EvaluationVerdict,
  ExportFormat,
  ReportDetail,
  ReportSortField,
  SortOrder,
  StoredAnalystDisposition,
} from '@/lib/api-contracts';
import {
  getAnalystDispositionClasses,
  getAnalystDispositionLabel,
} from '@/lib/analyst-disposition';
import { getExportScopeState, reconcileVisibleSelection } from '@/lib/export-readiness';
import {
  SANDBOX_EXPORT_FORMATS,
  createSandboxSeedReports,
  defaultSandboxQuery,
  exportSandboxPackage,
  loadSandboxReports,
  querySandboxReports,
  recordSandboxDisposition,
  resetSandboxDispositions,
  resolveSelectedSandboxReport,
  type SandboxQueryState,
  type SandboxStorageMode,
} from '@/lib/local-sandbox-store';
import {
  evaluationGateFilterOptions,
  formatTaxonomyLabel,
  getEvaluationGatePresentation,
  reportSortOptions,
  reviewStateFilterOptions,
  sortOrderOptions,
} from '@/lib/report-query';
import { getReviewStatusClasses, getReviewStatusLabel } from '@/lib/report-status';
import { getReviewAttentionSummary } from '@/lib/review-attention';
import { downloadAsFile, formatDate, formatProcessingTime } from '@/lib/utils';
import { AnalystDispositionPanel } from '@/components/report/analyst-disposition-panel';
import { Comparison, MAX_COMPARISON_REPORTS } from '@/components/report/report-comparison';
import { ReportNarrative } from '@/components/report/report-narrative';
import { ReviewStatusBanner } from '@/components/report/review-status-banner';
import { RouteProvenance } from '@/components/report/route-provenance';
import { SourceEvidence } from '@/components/report/source-evidence';
import { canBrief, type LibraryBriefing } from '@/lib/library-briefing';
import { buildReportBriefing } from '@/lib/report-briefing';
import {
  findScrollableAncestor,
  focusSourceTarget,
  type SourceTargetElement,
} from '@/lib/source-jump';

type ExportLayersState = {
  include_content: boolean;
  include_metadata: boolean;
  include_sources: boolean;
  include_tags: boolean;
};

const EXPORT_LAYER_OPTIONS: ReadonlyArray<{ key: keyof ExportLayersState; label: string }> = [
  { key: 'include_content', label: 'Full narrative' },
  { key: 'include_metadata', label: 'Processing metadata' },
  { key: 'include_sources', label: 'Source evidence' },
  { key: 'include_tags', label: 'Search tags' },
];

const INITIAL_EXPORT_LAYERS: ExportLayersState = {
  include_content: true,
  include_metadata: true,
  include_sources: true,
  include_tags: true,
};

// Only public subjects belong in the workspace URL, even when a profile has local review notes.
const researchTargets = new Map([
  ['sandbox-sliver-c2', 'Sliver C2'],
  ['sandbox-oktos-agentic-c2', 'Oktos Agentic C2 Framework'],
  ['sandbox-brute-ratel', 'Brute Ratel C4'],
  ['sandbox-lockbit-conflict', 'LockBit 3.0'],
  ['sandbox-noodle-rat-blocked', 'Noodle RAT'],
  ['sandbox-lumma-needs-eval', 'Lumma Stealer'],
  ['sandbox-havoc-failed', 'Havoc C2'],
]);

const FIELD_CLASS =
  'mt-1 block h-10 w-full rounded-md border border-[var(--field-border)] bg-[var(--surface-1)] px-3 text-sm text-zinc-950 outline-none transition-colors focus:border-[var(--accent)] focus:ring-2 focus:ring-[var(--bg-accent)]';

function deterministicSandboxHex(seed: string): string {
  const words: string[] = [];
  for (let round = 0; round < 8; round += 1) {
    let hash = (0x811c9dc5 ^ (round * 0x9e3779b1)) >>> 0;
    for (let index = 0; index < seed.length; index += 1) {
      hash ^= seed.charCodeAt(index);
      hash = Math.imul(hash, 0x01000193) >>> 0;
    }
    words.push(hash.toString(16).padStart(8, '0'));
  }
  return words.join('');
}

function hydrateSandboxReportForBriefing(report: ReportDetail): ReportDetail {
  const shaBySourceId = new Map<string, string>();
  const webSources = report.web_sources.map((source) => {
    if (
      !source.source_id ||
      source.evidence_purpose !== 'operational' ||
      source.evidence_disposition !== 'admitted' ||
      source.evidence_snapshot_status !== 'captured'
    ) {
      return source;
    }
    const sha =
      source.evidence_snapshot_sha256 && /^[a-f0-9]{64}$/i.test(source.evidence_snapshot_sha256)
        ? source.evidence_snapshot_sha256
        : deterministicSandboxHex(`${report.id}:${source.source_id}:${source.url}`);
    shaBySourceId.set(source.source_id, sha);
    return {
      ...source,
      evidence_snapshot_sha256: sha,
      evidence_snapshot_captured_at:
        source.evidence_snapshot_captured_at ??
        (source.access_date ? `${source.access_date}T00:00:00Z` : null),
    };
  });

  const existingObservations = report.evidence_admissibility?.source_observations ?? [];
  const observedIds = new Set(existingObservations.map((obs) => obs.source_id).filter(Boolean));
  const syntheticObservations = webSources
    .filter((source) => source.source_id && shaBySourceId.has(source.source_id) && !observedIds.has(source.source_id))
    .map((source) => ({
      source_id: source.source_id!,
      title: source.title,
      url: source.url,
      domain: source.domain,
      purpose: 'operational' as const,
      disposition: 'admitted' as const,
      reason: 'Synthetic browser-local sandbox operational source.',
      rule_id: 'sandbox.seed-operational',
      snapshot_status: 'captured' as const,
      snapshot_sha256: shaBySourceId.get(source.source_id!)!,
      snapshot_captured_at: source.evidence_snapshot_captured_at ?? null,
    }));

  const claimAttributions = report.claim_attributions.map((entry) => {
    if (entry.evidence_role !== 'direct_evidence' || entry.supporting_evidence?.length) {
      return entry;
    }
    const supports = entry.source_ids.flatMap((sourceId) => {
      const sha = shaBySourceId.get(sourceId);
      return sha ? [{ source_id: sourceId, excerpt: entry.claim, snapshot_sha256: sha }] : [];
    });
    return supports.length === entry.source_ids.length
      ? { ...entry, supporting_evidence: supports }
      : entry;
  });

  return {
    ...report,
    web_sources: webSources,
    claim_attributions: claimAttributions,
    evidence_admissibility: report.evidence_admissibility
      ? {
          ...report.evidence_admissibility,
          source_observations: [...existingObservations, ...syntheticObservations],
        }
      : null,
  };
}

function buildSandboxBriefing(report: ReportDetail): LibraryBriefing | null {
  if (!canBrief(report, 'comparison')) {
    return null;
  }
  const direct = buildReportBriefing(report);
  const briefing =
    direct.findings.length > 0 ? direct : buildReportBriefing(hydrateSandboxReportForBriefing(report));
  if (briefing.findings.length === 0) {
    return null;
  }
  return {
    id: report.id,
    tool_name: report.tool_name,
    created_at: report.created_at,
    analyst_disposition: report.analyst_disposition,
    evaluation_verdict: report.evaluation_verdict,
    briefing,
  };
}

export default function LocalSandboxPage() {
  const [reports, setReports] = useState<ReportDetail[]>(createSandboxSeedReports);
  const [storageMode, setStorageMode] = useState<SandboxStorageMode>('indexeddb');
  const [queryState, setQueryState] = useState<SandboxQueryState>(() => ({ ...defaultSandboxQuery }));
  const [selectedId, setSelectedId] = useState<string>(() => reports[0]?.id ?? '');
  const [dispositionPending, setDispositionPending] = useState(false);
  const [dispositionFailed, setDispositionFailed] = useState(false);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);
  const [resetPending, setResetPending] = useState(false);

  const [exportFormat, setExportFormat] = useState<ExportFormat>('json');
  const [exportLayers, setExportLayers] = useState<ExportLayersState>(INITIAL_EXPORT_LAYERS);
  const [selectedExportIds, setSelectedExportIds] = useState<string[]>([]);
  const [selectedCompareIds, setSelectedCompareIds] = useState<string[]>(() =>
    reports
      .filter((item) => canBrief(item, 'comparison'))
      .slice(0, MAX_COMPARISON_REPORTS)
      .map((item) => item.id),
  );
  const [pendingSourceFocus, setPendingSourceFocus] = useState<{
    reportId: string;
    sourceId: string;
    request: number;
  } | null>(null);
  const nextSourceFocusRequestRef = useRef(0);
  const lastFocusedRequestRef = useRef(0);
  const [exportFailed, setExportFailed] = useState(false);
  const [exportConfirmation, setExportConfirmation] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    void loadSandboxReports().then((loaded) => {
      if (!active) return;
      setReports(loaded.reports);
      setStorageMode(loaded.storageMode);
    });
    return () => {
      active = false;
    };
  }, []);

  const visibleReports = useMemo(
    () => querySandboxReports(reports, queryState),
    [reports, queryState],
  );

  const selectedReport = useMemo(
    () => resolveSelectedSandboxReport(reports, visibleReports, selectedId),
    [reports, selectedId, visibleReports],
  );

  useEffect(() => {
    if (
      !pendingSourceFocus ||
      pendingSourceFocus.request === lastFocusedRequestRef.current ||
      selectedReport?.id !== pendingSourceFocus.reportId
    ) {
      return;
    }
    lastFocusedRequestRef.current = pendingSourceFocus.request;
    const hash = `#source-${pendingSourceFocus.sourceId}`;
    if (window.location.hash !== hash) {
      window.history.replaceState(null, '', hash);
    }
    focusSourceTarget(hash, {
      getElementById: (elementId) =>
        document.getElementById(elementId) as SourceTargetElement | null,
      getActiveSources: () => Array.from(document.querySelectorAll('[data-active-source="true"]')),
      getScrollContainer: findScrollableAncestor,
      activeElement: document.activeElement,
      body: document.body,
      documentElement: document.documentElement,
      viewportHeight: window.innerHeight,
      mode: 'navigate',
    });
  }, [pendingSourceFocus, selectedReport?.id]);

  const handoffEligibleReports = useMemo(
    () => reports.filter((item) => item.eligible_for_handoff),
    [reports],
  );

  const comparisonEligibleBriefings = useMemo(
    () =>
      reports
        .map((item) => buildSandboxBriefing(item))
        .filter((item): item is LibraryBriefing => item !== null),
    [reports],
  );

  const effectiveCompareIds = useMemo(
    () =>
      reconcileVisibleSelection(
        selectedCompareIds,
        comparisonEligibleBriefings.map((item) => item.id),
      ).slice(0, MAX_COMPARISON_REPORTS),
    [comparisonEligibleBriefings, selectedCompareIds],
  );

  const comparedBriefings = useMemo(
    () =>
      effectiveCompareIds
        .map((id) => comparisonEligibleBriefings.find((item) => item.id === id))
        .filter((item): item is LibraryBriefing => item !== undefined),
    [comparisonEligibleBriefings, effectiveCompareIds],
  );

  const effectiveExportSelection = useMemo(
    () => reconcileVisibleSelection(
      selectedExportIds,
      handoffEligibleReports.map((item) => item.id),
    ),
    [handoffEligibleReports, selectedExportIds],
  );

  const hasSelectedContentLayers = Object.values(exportLayers).some(Boolean);

  const exportScope = useMemo(
    () =>
      getExportScopeState({
        loading: false,
        failed: false,
        matchingCount: handoffEligibleReports.length,
        selectedCount: effectiveExportSelection.length,
        hasSelectedContentLayers,
        exportFailed,
      }),
    [effectiveExportSelection.length, exportFailed, handoffEligibleReports.length, hasSelectedContentLayers],
  );

  const attentionSummary = useMemo(
    () =>
      selectedReport
        ? getReviewAttentionSummary(
            selectedReport.quality_assessment,
            selectedReport.web_sources.length,
            selectedReport.analyst_disposition,
            selectedReport.evidence_admissibility_status,
            selectedReport.evidence_admissibility,
            selectedReport.eligible_for_acceptance,
          )
        : null,
    [selectedReport],
  );

  function updateQuery<K extends keyof SandboxQueryState>(key: K, value: SandboxQueryState[K]) {
    setQueryState((prev) => ({ ...prev, [key]: value }));
  }

  function toggleLayer(key: keyof ExportLayersState) {
    setExportConfirmation(null);
    setExportLayers((prev) => ({ ...prev, [key]: !prev[key] }));
  }

  async function handleRecordDisposition(disposition: StoredAnalystDisposition, note: string) {
    if (!selectedReport) return;
    setDispositionPending(true);
    setDispositionFailed(false);
    setStatusNotice(null);
    try {
      const result = await recordSandboxDisposition(selectedReport.id, disposition, note);
      setReports(result.reports);
      setStorageMode(result.storageMode);
      setExportConfirmation(null);
      setStatusNotice(
        result.updated.eligible_for_handoff
          ? `Recorded ${getAnalystDispositionLabel(disposition)} locally. This record is now eligible for local handoff export.`
          : `Recorded ${getAnalystDispositionLabel(disposition)} locally for evaluation ${result.updated.evaluation_attempts}.`,
      );
    } catch {
      setDispositionFailed(true);
    } finally {
      setDispositionPending(false);
    }
  }

  async function handleResetSandbox() {
    setResetPending(true);
    setDispositionFailed(false);
    setExportFailed(false);
    setExportConfirmation(null);
    try {
      const reset = await resetSandboxDispositions();
      setReports(reset.reports);
      setStorageMode(reset.storageMode);
      setSelectedExportIds([]);
      setPendingSourceFocus(null);
      setSelectedCompareIds(
        reset.reports
          .filter((item) => canBrief(item, 'comparison'))
          .slice(0, MAX_COMPARISON_REPORTS)
          .map((item) => item.id),
      );
      setQueryState({ ...defaultSandboxQuery });
      setSelectedId(reset.reports[0]?.id ?? '');
      setStatusNotice('Local sandbox reset to the deterministic baseline corpus.');
    } finally {
      setResetPending(false);
    }
  }

  function handleLocalExport() {
    if (!exportScope.canPrepare) return;
    setExportFailed(false);
    setExportConfirmation(null);
    try {
      const payload = exportSandboxPackage(reports, {
        format: exportFormat,
        ...exportLayers,
        selected_reports: effectiveExportSelection.length > 0 ? effectiveExportSelection : undefined,
      });
      const formatSpec = SANDBOX_EXPORT_FORMATS[exportFormat];
      downloadAsFile(payload, `sentrysearch_sandbox_handoff.${formatSpec.ext}`, formatSpec.mime);
      setExportConfirmation(
        `Prepared ${formatSpec.label} package locally (${exportScope.packageScope}) with zero network requests.`,
      );
    } catch {
      setExportFailed(true);
    }
  }

  function toggleExportRecord(id: string) {
    setExportFailed(false);
    setExportConfirmation(null);
    setSelectedExportIds((current) =>
      current.includes(id) ? current.filter((item) => item !== id) : [...current, id],
    );
  }

  function toggleCompareRecord(id: string) {
    setSelectedCompareIds((current) => {
      const reconciled = reconcileVisibleSelection(
        current,
        comparisonEligibleBriefings.map((item) => item.id),
      );
      if (reconciled.includes(id)) {
        return reconciled.filter((item) => item !== id);
      }
      if (reconciled.length >= MAX_COMPARISON_REPORTS) {
        return reconciled;
      }
      return [...reconciled, id];
    });
  }

  function handleSelectFromComparison(id: string, sourceId?: string) {
    if (!visibleReports.some((item) => item.id === id)) {
      setQueryState({ ...defaultSandboxQuery });
    }
    setSelectedId(id);
    setDispositionFailed(false);
    if (sourceId) {
      const request = ++nextSourceFocusRequestRef.current;
      setPendingSourceFocus({ reportId: id, sourceId, request });
    } else {
      setPendingSourceFocus(null);
    }
  }

  function handleWorkspaceOnlyAction() {
    setStatusNotice(
      'Re-running automated evaluation requires a signed-in workspace and server-owned evaluator.',
    );
  }

  const researchTarget = selectedReport && visibleReports.length > 0
    ? researchTargets.get(selectedReport.id)
    : null;
  const selectedGate = selectedReport ? getEvaluationGatePresentation(selectedReport) : null;
  const hasActiveFilters = Boolean(
    queryState.query || queryState.reviewState !== 'all' || queryState.evaluationGate,
  );

  return (
    <div data-surface="local-sandbox" className="min-h-[calc(100dvh-var(--nav-height)-1px)] overflow-x-clip bg-[var(--surface-0)]">
      <div className="border-b border-[var(--border)] bg-[var(--surface-2)]">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-x-6 gap-y-3 px-6 py-3 lg:px-8">
          <div className="min-w-0 max-w-3xl">
            <p className="text-sm leading-6 text-zinc-700">
              <span className="font-semibold text-zinc-950">Browser-local sandbox.</span>{' '}
              Explore review queues, vintage-bound analyst dispositions, fail-closed gates, and local evidence exports on this device via{' '}
              <span className="font-mono text-zinc-900">IndexedDB</span> — no account needed and zero network requests.
            </p>
            <p className="mt-0.5 text-sm text-zinc-600">
              Storage mode:{' '}
              <span className="font-medium text-zinc-900">
                {storageMode === 'indexeddb' ? 'Device IndexedDB' : 'Session memory fallback'}
              </span>
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={handleResetSandbox}
              disabled={resetPending}
              className="tactile-press inline-flex h-10 items-center gap-1.5 rounded-md border border-[var(--border-strong)] bg-[var(--surface-1)] px-3.5 text-sm font-medium text-zinc-900 transition-colors hover:bg-zinc-100 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] disabled:opacity-50"
            >
              <ArrowPathIcon className="h-4 w-4" aria-hidden="true" />
              {resetPending ? 'Resetting…' : 'Reset local sandbox'}
            </button>
            <Link
              href="/sample"
              className="rounded-sm py-1 text-sm font-medium text-zinc-700 underline decoration-[var(--border-strong)] underline-offset-4 hover:text-zinc-950 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)]"
            >
              Read abridged sample
            </Link>
            <Link
              href="/generate"
              className="group inline-flex items-center gap-1 rounded-sm py-1 text-sm font-medium text-blue-700 underline decoration-blue-300 underline-offset-4 hover:text-blue-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)]"
            >
              Generate a report
              <ArrowRightIcon className="h-4 w-4 transition-transform group-hover:translate-x-0.5" aria-hidden="true" />
            </Link>
          </div>
        </div>
      </div>

      <main className="mx-auto max-w-7xl px-6 py-8 lg:px-8">
        <header className="max-w-3xl">
          <p className="text-sm font-medium text-[var(--accent-warm)]">Interactive local workspace</p>
          <h1 className="mt-1.5 font-display text-3xl font-medium tracking-tight text-zinc-950 sm:text-4xl">
            Threat review &amp; handoff sandbox
          </h1>
          <p className="mt-2.5 text-base leading-7 text-zinc-600">
            Filter synthetic threat profiles at 0ms local latency, test fail-closed evidence and conflict rules, and package accepted records directly in your browser.
          </p>
        </header>

        {statusNotice ? (
          <p
            role="status"
            aria-live="polite"
            className="mt-5 rounded-md border border-[var(--border)] bg-[var(--surface-1)] px-4 py-3 text-sm text-zinc-800"
          >
            {statusNotice}
          </p>
        ) : null}

        <section
          aria-label="Local sandbox queue filters"
          className="mt-6 rounded-lg border border-[var(--border)] bg-[var(--surface-1)] p-4"
        >
          <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-5">
            <label className="min-w-0 lg:col-span-2">
              <span className="text-sm font-medium text-zinc-800">Search local queue</span>
              <div className="relative mt-1">
                <MagnifyingGlassIcon
                  className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-400"
                  aria-hidden="true"
                />
                <input
                  type="search"
                  value={queryState.query}
                  onChange={(event) => updateQuery('query', event.target.value)}
                  placeholder="Search by target, category, or threat type"
                  className="block h-10 w-full rounded-md border border-[var(--field-border)] bg-[var(--surface-0)] pl-9 pr-3 text-sm text-zinc-950 outline-none focus:border-[var(--accent)] focus:ring-2 focus:ring-[var(--bg-accent)]"
                />
              </div>
            </label>

            <label className="min-w-0">
              <span className="text-sm font-medium text-zinc-800">Review state</span>
              <select
                value={queryState.reviewState}
                onChange={(event) => updateQuery('reviewState', event.target.value)}
                className={FIELD_CLASS}
              >
                {reviewStateFilterOptions.map((option) => (
                  <option key={option.value} value={option.value}>
                    {option.label}
                  </option>
                ))}
              </select>
            </label>

            <label className="min-w-0">
              <span className="text-sm font-medium text-zinc-800">Evaluation gate</span>
              <select
                value={queryState.evaluationGate}
                onChange={(event) =>
                  updateQuery('evaluationGate', event.target.value as '' | EvaluationVerdict)
                }
                className={FIELD_CLASS}
              >
                {evaluationGateFilterOptions.map((option) => (
                  <option key={option.value || 'all'} value={option.value}>
                    {option.label}
                  </option>
                ))}
              </select>
            </label>

            <div className="grid min-w-0 grid-cols-2 gap-2">
              <label className="min-w-0">
                <span className="text-sm font-medium text-zinc-800">Sort by</span>
                <select
                  value={queryState.sortBy}
                  onChange={(event) => updateQuery('sortBy', event.target.value as ReportSortField)}
                  className={FIELD_CLASS}
                >
                  {reportSortOptions.map((option) => (
                    <option key={option.value} value={option.value}>
                      {option.label}
                    </option>
                  ))}
                </select>
              </label>
              <label className="min-w-0">
                <span className="text-sm font-medium text-zinc-800">Order</span>
                <select
                  value={queryState.sortOrder}
                  onChange={(event) => updateQuery('sortOrder', event.target.value as SortOrder)}
                  className={FIELD_CLASS}
                >
                  {sortOrderOptions.map((option) => (
                    <option key={option.value} value={option.value}>
                      {option.label}
                    </option>
                  ))}
                </select>
              </label>
            </div>
          </div>

          <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-[var(--border)] pt-3">
            <p role="status" aria-live="polite" className="text-sm text-zinc-600 tabular-nums">
              Showing {visibleReports.length} of {reports.length} local profiles ·{' '}
              {handoffEligibleReports.length} eligible for handoff
            </p>
            {hasActiveFilters ? (
              <button
                type="button"
                onClick={() => setQueryState({ ...defaultSandboxQuery })}
                className="rounded-sm text-sm font-medium text-blue-700 underline underline-offset-4 hover:text-blue-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)]"
              >
                Reset queue filters
              </button>
            ) : null}
          </div>
        </section>

        <section
          data-contract="Sandbox.EvidenceComparison.v1"
          aria-labelledby="sandbox-comparison-heading"
          className="mt-6 rounded-lg border border-[var(--border)] bg-[var(--surface-1)] p-4"
        >
          <details className="text-sm leading-6 text-zinc-700">
            <summary
              id="sandbox-comparison-heading"
              className="cursor-pointer py-1 font-semibold text-zinc-950"
            >
              Compare local profiles ({comparisonEligibleBriefings.length} eligible)
            </summary>
            <p className="mt-2 text-sm text-zinc-600">
              Select 2 to {MAX_COMPARISON_REPORTS} admissibility-passed sandbox profiles to compare
              verified claims offline. Blocked, unassessed, rejected, and failed profiles stay
              excluded.
            </p>
            {comparisonEligibleBriefings.length < 2 ? (
              <p className="mt-2 text-sm text-zinc-600">
                At least 2 eligible local profiles are required to compare findings. Reset the local
                sandbox if profiles were rejected.
              </p>
            ) : (
              <>
                <fieldset className="mt-3 flex flex-wrap gap-3">
                  <legend className="sr-only">Eligible sandbox profiles to compare</legend>
                  {comparisonEligibleBriefings.map((item) => {
                    const checked = effectiveCompareIds.includes(item.id);
                    const atLimit = !checked && effectiveCompareIds.length >= MAX_COMPARISON_REPORTS;
                    return (
                      <label
                        key={item.id}
                        className="inline-flex min-h-10 items-center gap-2 rounded-md border border-[var(--border)] bg-[var(--surface-0)] px-3 py-1.5 text-sm text-zinc-800"
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          disabled={atLimit}
                          onChange={() => toggleCompareRecord(item.id)}
                          className="h-4 w-4 rounded border-[var(--field-border)] text-blue-600 focus:ring-blue-500"
                        />
                        <span>{item.tool_name}</span>
                      </label>
                    );
                  })}
                </fieldset>
                {comparedBriefings.length >= 2 ? (
                  <Comparison
                    reports={comparedBriefings}
                    onSelectReport={handleSelectFromComparison}
                  />
                ) : (
                  <p className="mt-3 text-sm text-zinc-600">
                    Select at least 2 profiles above to display the comparison view.
                  </p>
                )}
              </>
            )}
          </details>
        </section>

        <div className="mt-8 grid gap-8 lg:grid-cols-[22rem_minmax(0,1fr)] lg:items-start">
          <div className="min-w-0 space-y-6">
            <section aria-label="Sandbox profile queue">
              <h2 className="text-base font-semibold text-zinc-950">Local profiles</h2>
              {visibleReports.length === 0 ? (
                <p className="mt-3 rounded-lg border border-[var(--border)] bg-[var(--surface-1)] p-4 text-sm text-zinc-600">
                  No sandbox profiles match the active filters.
                </p>
              ) : (
                <ul className="mt-3 space-y-2.5">
                  {visibleReports.map((item) => {
                    const gate = getEvaluationGatePresentation(item);
                    const isSelected = selectedReport?.id === item.id;
                    return (
                      <li key={item.id}>
                        <button
                          type="button"
                          onClick={() => {
                            setSelectedId(item.id);
                            setDispositionFailed(false);
                          }}
                          aria-pressed={isSelected}
                          className={`w-full rounded-lg border p-3.5 text-left transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] ${
                            isSelected
                              ? 'border-[var(--accent)] bg-[var(--surface-1)] ring-1 ring-[var(--accent)]'
                              : 'border-[var(--border)] bg-[var(--surface-1)] hover:border-[var(--border-strong)]'
                          }`}
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="font-medium text-zinc-950">{item.tool_name}</span>
                            <span className={`rounded-sm px-2 py-0.5 text-sm font-medium ${gate.classes}`}>
                              {gate.badge}
                            </span>
                          </div>
                          <p className="mt-1 text-sm text-zinc-600">
                            {formatTaxonomyLabel(item.threat_type)}
                          </p>
                          <div className="mt-2.5 flex flex-wrap gap-1.5">
                            <span className={`rounded-sm px-2 py-0.5 text-sm font-medium ${getReviewStatusClasses(item.review_status)}`}>
                              {getReviewStatusLabel(item.review_status)}
                            </span>
                            {item.eligible_for_judgment ? (
                              <span className={`rounded-sm px-2 py-0.5 text-sm font-medium ${getAnalystDispositionClasses(item.analyst_disposition)}`}>
                                {getAnalystDispositionLabel(item.analyst_disposition)}
                              </span>
                            ) : null}
                          </div>
                        </button>
                      </li>
                    );
                  })}
                </ul>
              )}
            </section>

            <section
              data-contract="Sandbox.LocalExport.v1"
              aria-labelledby="sandbox-export-heading"
              className="rounded-lg border border-[var(--border)] bg-[var(--surface-1)] p-4"
            >
              <div className="flex items-center justify-between gap-2">
                <h2 id="sandbox-export-heading" className="text-base font-semibold text-zinc-950">
                  Local handoff export
                </h2>
                <span className="text-sm font-medium text-zinc-600 tabular-nums">
                  {exportScope.readinessStatus}
                </span>
              </div>
              <p className="mt-1.5 text-sm leading-6 text-zinc-600">
                Only accepted, admissibility-passed records enter the local handoff package.
              </p>

              <label className="mt-4 block">
                <span className="text-sm font-medium text-zinc-800">Export format</span>
                <select
                  value={exportFormat}
                  onChange={(event) => {
                    setExportFormat(event.target.value as ExportFormat);
                    setExportConfirmation(null);
                  }}
                  className={FIELD_CLASS}
                >
                  {Object.entries(SANDBOX_EXPORT_FORMATS).map(([value, meta]) => (
                    <option key={value} value={value}>
                      {meta.label}
                    </option>
                  ))}
                </select>
              </label>

              <fieldset className="mt-4 space-y-2">
                <legend className="text-sm font-medium text-zinc-800">Package layers</legend>
                {EXPORT_LAYER_OPTIONS.map((layer) => (
                  <label key={layer.key} className="flex items-center gap-2 text-sm text-zinc-700">
                    <input
                      type="checkbox"
                      checked={exportLayers[layer.key]}
                      onChange={() => toggleLayer(layer.key)}
                      className="h-4 w-4 rounded border-[var(--field-border)] text-blue-600 focus:ring-blue-500"
                    />
                    <span>{layer.label}</span>
                  </label>
                ))}
              </fieldset>

              {handoffEligibleReports.length > 0 ? (
                <fieldset className="mt-4 space-y-1.5 border-t border-[var(--border)] pt-3">
                  <legend className="text-sm font-medium text-zinc-800">
                    Handoff-eligible records ({handoffEligibleReports.length})
                  </legend>
                  {handoffEligibleReports.map((item) => (
                    <label key={item.id} className="flex items-center gap-2 text-sm text-zinc-700">
                      <input
                        type="checkbox"
                        checked={effectiveExportSelection.includes(item.id)}
                        onChange={() => toggleExportRecord(item.id)}
                        className="h-4 w-4 rounded border-[var(--field-border)] text-blue-600 focus:ring-blue-500"
                      />
                      <span className="min-w-0 truncate">{item.tool_name}</span>
                    </label>
                  ))}
                </fieldset>
              ) : null}

              <p className="mt-4 text-sm text-zinc-600">
                <span className="font-medium text-zinc-900">{exportScope.packageScope}:</span>{' '}
                {exportScope.readinessDescription}
              </p>

              {exportScope.errorBanner ? (
                <p role="alert" className="mt-2 text-sm text-red-700">
                  {exportScope.errorBanner}
                </p>
              ) : null}

              {exportConfirmation ? (
                <p role="status" aria-live="polite" className="mt-2 text-sm text-emerald-700">
                  {exportConfirmation}
                </p>
              ) : null}

              <button
                type="button"
                disabled={!exportScope.canPrepare}
                onClick={handleLocalExport}
                className="tactile-press mt-4 inline-flex h-10 w-full items-center justify-center gap-2 rounded-md bg-zinc-950 px-4 text-sm font-medium text-[var(--surface-0)] hover:bg-zinc-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] disabled:pointer-events-none disabled:opacity-50"
              >
                <ArrowDownTrayIcon className="h-4 w-4" aria-hidden="true" />
                {exportScope.actionLabel}
              </button>
            </section>
          </div>

          <article className="min-w-0 rounded-lg border border-[var(--border)] bg-[var(--surface-1)] p-6">
            {selectedReport && selectedGate ? (
              <>
                <header className="border-b border-[var(--border)] pb-5">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <h2 className="font-display text-2xl font-medium tracking-tight text-zinc-950 sm:text-3xl">
                      {selectedReport.tool_name}
                    </h2>
                    <span className={`rounded-sm px-2 py-0.5 text-sm font-medium ${selectedGate.classes}`}>
                      {selectedGate.value}
                    </span>
                    {selectedReport.eligible_for_handoff ? (
                      <span className="rounded-sm bg-emerald-100 px-2 py-0.5 text-sm font-medium text-emerald-800">
                        Handoff ready
                      </span>
                    ) : null}
                  </div>
                  <p className="mt-2 text-sm leading-6 text-zinc-600">
                    {selectedReport.content_preview}
                  </p>
                  {researchTarget ? (
                    <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-1 text-sm">
                      <Link
                        href={`/generate?target=${encodeURIComponent(researchTarget)}`}
                        prefetch={false}
                        className="group inline-flex items-center gap-1 rounded-sm py-1 font-medium text-blue-700 underline decoration-blue-300 underline-offset-4 hover:text-blue-800 hover:decoration-blue-700 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent-warm)]"
                      >
                        Research {researchTarget}
                        <ArrowRightIcon className="h-4 w-4 transition-transform group-hover:translate-x-0.5" aria-hidden="true" />
                      </Link>
                      <p className="text-zinc-600">Only the target carries over. You can edit it before generating.</p>
                    </div>
                  ) : null}
                  <dl className="mt-4 grid grid-cols-2 gap-4 sm:grid-cols-4">
                    <div className="min-w-0">
                      <dt className="text-sm text-zinc-500">Category</dt>
                      <dd className="mt-0.5 text-sm font-medium text-zinc-950">
                        {formatTaxonomyLabel(selectedReport.category)}
                      </dd>
                    </div>
                    <div className="min-w-0">
                      <dt className="text-sm text-zinc-500">Threat family</dt>
                      <dd className="mt-0.5 text-sm font-medium text-zinc-950">
                        {formatTaxonomyLabel(selectedReport.threat_type)}
                      </dd>
                    </div>
                    <div className="min-w-0">
                      <dt className="text-sm text-zinc-500">Captured</dt>
                      <dd className="mt-0.5 text-sm font-medium text-zinc-950">
                        {formatDate(selectedReport.created_at)}
                      </dd>
                    </div>
                    <div className="min-w-0">
                      <dt className="text-sm text-zinc-500">Run time</dt>
                      <dd className="mt-0.5 text-sm font-medium text-zinc-950 tabular-nums">
                        {formatProcessingTime(selectedReport.processing_time_ms)}
                      </dd>
                    </div>
                  </dl>
                </header>

                <ReviewStatusBanner
                  status={selectedReport.review_status}
                  analystDisposition={selectedReport.analyst_disposition}
                  acceptanceEligible={selectedReport.eligible_for_acceptance}
                  attention={attentionSummary}
                  retryDisabled
                  onRetry={handleWorkspaceOnlyAction}
                />

                <RouteProvenance
                  researchRoute={selectedReport.research_route}
                  synthesisRoute={selectedReport.synthesis_route}
                  evaluationRoute={selectedReport.evaluation_route}
                />

                <AnalystDispositionPanel
                  key={`${selectedReport.id}-${selectedReport.disposition_history.length}`}
                  report={selectedReport}
                  pending={dispositionPending}
                  failed={dispositionFailed}
                  onRecord={handleRecordDisposition}
                  onReevaluate={handleWorkspaceOnlyAction}
                />

                <div className="mt-8 grid gap-8 border-t border-[var(--border)] pt-6 xl:grid-cols-[minmax(0,1fr)_20rem] xl:items-start">
                  <section className="min-w-0">
                    <h3 className="text-sm font-medium text-zinc-500">
                      Intelligence narrative
                    </h3>
                    {selectedReport.markdown_content ? (
                      <ReportNarrative
                        markdown={selectedReport.markdown_content}
                        claimAttributions={selectedReport.claim_attributions}
                      />
                    ) : (
                      <p className="mt-3 text-sm leading-6 text-zinc-600">
                        Generation stopped before a narrative was saved. No draft or evidence package is available for this attempt.
                      </p>
                    )}
                  </section>

                  <aside className="min-w-0 border-t border-[var(--border)] pt-6 xl:border-l xl:border-t-0 xl:pl-6 xl:pt-0">
                    <SourceEvidence
                      sources={selectedReport.web_sources}
                      dateLabel="Captured"
                      heading="Sources"
                      attributionStatus={selectedReport.claim_attribution_status}
                      attributionVersion={selectedReport.claim_attribution_version}
                      evidenceAdmissibility={selectedReport.evidence_admissibility}
                    />
                  </aside>
                </div>
              </>
            ) : null}
          </article>
        </div>
      </main>
    </div>
  );
}
