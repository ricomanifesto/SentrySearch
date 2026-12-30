'use client';

import React, { useState } from 'react';
import { keepPreviousData, useQuery, useMutation } from '@tanstack/react-query';
import { ArrowDownTrayIcon } from '@heroicons/react/24/outline';

import { api, ExportHandoffEligibilityError, type AnalystDisposition, type EvaluationVerdict, type ExportConfig, type Report, type ReviewStatus } from '@/lib/api';
import {
  dateRangeFilterOptions,
  evaluationGateFilterOptions,
  formatTaxonomyLabel,
  getEvaluationGatePresentation,
} from '@/lib/report-query';
import { formatDate, downloadAsFile } from '@/lib/utils';
import { useAuth } from '@/contexts/auth-context';
import { BriefingExports } from '@/components/report/briefing-exports';
import { AuthGuard } from '@/components/auth-guard';
import { getReviewStatusClasses, getReviewStatusLabel } from '@/lib/report-status';
import { getAnalystDispositionClasses, getAnalystDispositionLabel } from '@/lib/analyst-disposition';
import {
  areAllVisibleSelected,
  getExportScopeState,
  reconcileVisibleSelection,
  toggleAllVisibleSelection,
} from '@/lib/export-readiness';

type ExportEvidenceRecord = {
  id: string;
  title: string;
  gateLabel: string;
  gateClasses: string;
  date: string;
  threatType?: string;
  reviewStatus: ReviewStatus;
  analystDisposition: AnalystDisposition;
};

type PackageScopeControl = {
  key: 'review_statuses' | 'analyst_dispositions' | 'date_range_days' | 'threat_types' | 'evaluation_verdicts';
  label: string;
  options: Array<{ value: string; label: string }>;
  value: string;
  onChange: (value: string) => void;
};

type PackageManifestRow = { label: string; value: string; description: string };
type PackageReadinessRow = { label: string; status: string; description: string };

const formatOptions = [
  { value: 'json', label: 'JSON', description: 'Structured package for downstream tooling' },
  { value: 'csv', label: 'CSV', description: 'Tabular packet for analyst review' },
  { value: 'markdown', label: 'Markdown', description: 'Readable briefing for handoff notes' },
  { value: 'xml', label: 'XML', description: 'Structured exchange for legacy systems' },
];

const packageContentOptions = [
  { key: 'include_content' as const, label: 'Full narrative', description: 'Report markdown and analyst-readable context.' },
  { key: 'include_metadata' as const, label: 'Processing metadata', description: 'Timestamps, evaluation gate verdicts, check counts, lifecycle states, analyst judgments, and route details.' },
  { key: 'include_sources' as const, label: 'Source evidence', description: 'Canonical source records with URLs, access dates, and key findings.' },
  { key: 'include_tags' as const, label: 'Search context', description: 'Search tags and categorization markers.' },
];

const scopeConfigKeys: Array<keyof ExportConfig> = [
  'review_statuses',
  'analyst_dispositions',
  'date_range_days',
  'threat_types',
  'evaluation_verdicts',
  'max_reports',
];

const handoffStateOptions = [
  { value: 'evaluated', label: 'Evaluated reports' },
  { value: 'reviewable', label: 'Reviewable only' },
  { value: 'needs_attention', label: 'Needs attention' },
];

const analystDispositionOptions = [
  { value: 'accepted', label: 'Accepted for reuse' },
];

function reviewStatusesForHandoff(value: string): ReviewStatus[] | undefined {
  if (value === 'evaluated') return ['reviewable', 'needs_attention'];
  if (value === 'all') return undefined;
  return [value as ReviewStatus];
}

function handoffValueForReviewStatuses(statuses?: ReviewStatus[]): string {
  if (!statuses) return 'all';
  if (statuses.join(',') === 'reviewable,needs_attention') return 'evaluated';
  return statuses[0] ?? 'all';
}

function dispositionsForHandoff(value: string): AnalystDisposition[] | undefined {
  return value === 'all' ? undefined : [value as AnalystDisposition];
}

function handoffValueForDispositions(dispositions?: AnalystDisposition[]): string {
  return dispositions?.[0] ?? 'all';
}

function buildExportEvidenceRecord(report: Report): ExportEvidenceRecord {
  const gate = getEvaluationGatePresentation(report);
  return {
    id: report.id,
    title: report.tool_name,
    gateLabel: gate.value,
    gateClasses: gate.classes,
    date: formatDate(report.created_at),
    threatType: report.threat_type ? formatTaxonomyLabel(report.threat_type) : undefined,
    reviewStatus: report.review_status,
    analystDisposition: report.analyst_disposition,
  };
}

const selectClass =
  'mt-1.5 block h-11 w-full rounded-md border border-[var(--field-border)] bg-[var(--surface-1)] px-3 text-sm text-zinc-950 outline-none transition-colors focus:border-[var(--accent)] focus:ring-2 focus:ring-[var(--bg-accent)]';

export default function ExportPage() {
  const { user } = useAuth();
  return <AuthGuard><ExportWorkspace key={user?.id} /></AuthGuard>;
}

function ExportWorkspace() {
  const [config, setConfig] = useState<ExportConfig>({
    format: 'json',
    include_content: true,
    include_metadata: true,
    include_tags: true,
    include_sources: true,
    max_reports: 1000,
    review_statuses: ['reviewable', 'needs_attention'],
    analyst_dispositions: ['accepted'],
  });
  const [selectedReports, setSelectedReports] = useState<string[]>([]);

  const {
    data: reportsData,
    isLoading,
    isFetching,
    isPlaceholderData,
    error: reportsError,
  } = useQuery({
    queryKey: [
      'reports',
      'export-preview',
      config.review_statuses,
      config.analyst_dispositions,
      config.date_range_days,
      config.threat_types,
      config.evaluation_verdicts,
    ],
    queryFn: ({ signal }) => api.searchReports({
      review_statuses: config.review_statuses,
      analyst_dispositions: config.analyst_dispositions,
      date_range_days: config.date_range_days,
      threat_types: config.threat_types,
      evaluation_verdicts: config.evaluation_verdicts,
      eligible_for_handoff: true,
    }, 1, 50, undefined, { signal }),
    placeholderData: keepPreviousData,
  });

  const { data: filterOptions } = useQuery({
    queryKey: ['search', 'filters'],
    queryFn: ({ signal }) => api.getSearchFilters({ signal }),
  });

  const exportMutation = useMutation({
    mutationFn: (exportConfig: ExportConfig) => api.exportReports(exportConfig),
    onSuccess: (data, variables) => {
      const timestamp = new Date().toISOString().slice(0, 19).replace(/:/g, '-');
      const filename = `sentrysearch-export-${timestamp}.${variables.format}`;
      let mimeType = 'application/octet-stream';
      switch (variables.format) {
        case 'json': mimeType = 'application/json'; break;
        case 'csv': mimeType = 'text/csv'; break;
        case 'markdown': mimeType = 'text/markdown'; break;
        case 'xml': mimeType = 'application/xml'; break;
      }
      downloadAsFile(data, filename, mimeType);
    },
  });

  const { reset: resetExportMutation } = exportMutation;

  const threatTypeOptions = React.useMemo(() => [
    { value: '', label: 'All threat types' },
    ...(filterOptions?.threat_types?.map((type: string) => ({ value: type, label: formatTaxonomyLabel(type) })) || []),
  ], [filterOptions]);

  const handleConfigChange = (key: keyof ExportConfig, value: string | boolean | string[] | number | undefined) => {
    resetExportMutation();
    setConfig((prev) => ({ ...prev, [key]: value }));
    if (scopeConfigKeys.includes(key)) {
      setSelectedReports([]);
    }
  };

  const visibleReportIds = React.useMemo(
    () => (reportsData?.reports ?? []).map((report) => report.id),
    [reportsData?.reports],
  );

  const reconciledSelectedReports = React.useMemo(
    () => reconcileVisibleSelection(selectedReports, visibleReportIds),
    [selectedReports, visibleReportIds],
  );

  const selectedReportSet = React.useMemo(
    () => new Set(reconciledSelectedReports),
    [reconciledSelectedReports],
  );

  const allVisibleSelected = React.useMemo(
    () => areAllVisibleSelected(reconciledSelectedReports, visibleReportIds),
    [reconciledSelectedReports, visibleReportIds],
  );

  const exportEvidenceRecords = React.useMemo(
    () => (reportsData?.reports ?? []).map(buildExportEvidenceRecord),
    [reportsData?.reports],
  );

  const handleReportSelection = React.useCallback((reportId: string, selected: boolean) => {
    if (isPlaceholderData) return;
    resetExportMutation();
    setSelectedReports((prev) => {
      if (selected) {
        return prev.includes(reportId) ? prev : [...prev, reportId];
      }
      return prev.filter((id) => id !== reportId);
    });
  }, [isPlaceholderData, resetExportMutation]);

  const handleSelectAll = () => {
    if (isPlaceholderData) return;
    resetExportMutation();
    setSelectedReports((prev) => toggleAllVisibleSelection(prev, visibleReportIds));
  };

  const selectedFormat = React.useMemo(
    () => formatOptions.find((f) => f.value === config.format),
    [config.format],
  );
  const formatPreview = selectedFormat?.description || '';
  const scopeFailed = Boolean(reportsError);
  const matchingCount = reportsData?.pagination.total ?? 0;
  const selectedCount = reconciledSelectedReports.length;
  const maxReports = config.max_reports;
  const isPreparing = exportMutation.isPending;
  const blockedCount = exportMutation.error instanceof ExportHandoffEligibilityError
    ? exportMutation.error.blockedCount
    : null;
  const exportFailed = Boolean(exportMutation.error) && blockedCount === null;
  const includedEvidenceLabels = React.useMemo(
    () => packageContentOptions.filter((option) => Boolean(config[option.key])).map((option) => option.label),
    [config],
  );
  const hasSelectedContentLayers = includedEvidenceLabels.length > 0;
  const exportScope = React.useMemo(
    () => getExportScopeState({
      loading: isLoading || isPlaceholderData,
      failed: scopeFailed,
      matchingCount,
      selectedCount,
      maxReports,
      hasSelectedContentLayers,
      preparing: isPreparing,
      blockedCount,
      exportFailed,
    }),
    [
      isLoading,
      isPlaceholderData,
      scopeFailed,
      matchingCount,
      selectedCount,
      maxReports,
      hasSelectedContentLayers,
      isPreparing,
      blockedCount,
      exportFailed,
    ],
  );

  const handleExport = () => {
    if (!exportScope.canPrepare) return;
    exportMutation.mutate({
      ...config,
      selected_reports: reconciledSelectedReports.length > 0 ? reconciledSelectedReports : undefined,
    });
  };
  const packageScopeControls: PackageScopeControl[] = [
    {
      key: 'analyst_dispositions',
      label: 'Analyst disposition',
      options: analystDispositionOptions,
      value: handoffValueForDispositions(config.analyst_dispositions),
      onChange: (value) => handleConfigChange('analyst_dispositions', dispositionsForHandoff(value)),
    },
    {
      key: 'review_statuses',
      label: 'Lifecycle scope',
      options: handoffStateOptions,
      value: handoffValueForReviewStatuses(config.review_statuses),
      onChange: (value) => handleConfigChange('review_statuses', reviewStatusesForHandoff(value)),
    },
    {
      key: 'date_range_days',
      label: 'Review window',
      options: dateRangeFilterOptions,
      value: config.date_range_days?.toString() || '',
      onChange: (value) => handleConfigChange('date_range_days', value ? parseInt(value) : undefined),
    },
    {
      key: 'threat_types',
      label: 'Threat family',
      options: threatTypeOptions,
      value: config.threat_types?.[0] || '',
      onChange: (value) => handleConfigChange('threat_types', value ? [value] : undefined),
    },
    {
      key: 'evaluation_verdicts',
      label: 'Evaluation gate',
      options: evaluationGateFilterOptions,
      value: config.evaluation_verdicts?.[0] || '',
      onChange: (value) => handleConfigChange(
        'evaluation_verdicts',
        value ? [value as EvaluationVerdict] : undefined,
      ),
    },
  ];
  const packageManifestRows: PackageManifestRow[] = React.useMemo(() => [
    { label: 'File type', value: config.format.toUpperCase(), description: formatPreview },
    {
      label: 'Included evidence',
      value: `${includedEvidenceLabels.length} evidence layer${includedEvidenceLabels.length === 1 ? '' : 's'}`,
      description: includedEvidenceLabels.length > 0 ? includedEvidenceLabels.join(', ') : 'No evidence layers selected for this handoff.',
    },
    {
      label: 'Scope boundary',
      value: exportScope.packageScope,
      description: config.max_reports ? `Capped at ${config.max_reports} records before packaging.` : 'No record cap applied before packaging.',
    },
  ], [config.format, config.max_reports, exportScope.packageScope, formatPreview, includedEvidenceLabels]);
  const packageReadinessRows: PackageReadinessRow[] = React.useMemo(() => [
    {
      label: 'File package',
      status: exportScope.readinessStatus === 'Ready' ? selectedFormat?.label ?? config.format.toUpperCase() : exportScope.readinessStatus,
      description: exportScope.readinessStatus === 'Ready' ? `${formatPreview} ${exportScope.readinessDescription.toLowerCase()}` : exportScope.readinessDescription,
    },
    {
      label: 'Evidence queue',
      status: exportScope.queueStatus,
      description: exportScope.queueDescription,
    },
    {
      label: 'Scope constraints',
      status: config.max_reports ? `${config.max_reports} record cap` : 'No record cap',
      description: 'Disposition, lifecycle, review window, threat family, and evaluation-gate constraints apply before packaging.',
    },
  ], [config.format, config.max_reports, exportScope, formatPreview, selectedFormat]);

  return (
      <main data-surface="export-handoff" className="overflow-x-hidden bg-[var(--surface-0)]">
        <div className="mx-auto max-w-6xl space-y-6 px-4 py-6 sm:px-6 sm:py-8 lg:px-8">
          <header className="max-w-2xl">
            <p className="text-sm font-medium text-[var(--accent-warm)]">Analyst handoff</p>
            <h1 className="mt-1.5 font-display text-3xl font-medium tracking-tight text-zinc-950 sm:text-4xl">
              Intelligence handoff package
            </h1>
            <p className="mt-2 text-base leading-7 text-zinc-600">
              Prepare scoped report evidence for downstream review, briefings, or
              machine processing.
            </p>
          </header>

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
            <div className="min-w-0 space-y-6 lg:col-span-2">
              <section className="border-t border-[var(--border)] pt-6">
                <h2 id="package-format-heading" className="text-base font-semibold text-zinc-950">Package format</h2>
                <fieldset aria-labelledby="package-format-heading" className="mt-4 min-w-0 divide-y divide-[var(--border)] border-y border-[var(--border)]">
                  {formatOptions.map((format) => {
                    const isSelected = config.format === format.value;
                    return (
                      <label
                        key={format.value}
                        className={`flex min-w-0 cursor-pointer items-start gap-3 border-l-4 py-4 pl-4 pr-3 text-left transition-colors ${
                          isSelected ? 'border-blue-600 bg-blue-50' : 'border-transparent hover:bg-[var(--surface-2)]/70'
                        }`}
                      >
                        <input
                          type="radio"
                          name="export_format"
                          value={format.value}
                          checked={config.format === format.value}
                          onChange={() => handleConfigChange('format', format.value)}
                          disabled={exportMutation.isPending}
                          className="mt-1 h-4 w-4 shrink-0 border-[var(--field-border)] text-blue-600 focus:ring-blue-500"
                        />
                        <span className="min-w-0">
                          <span className={`block text-sm font-medium ${isSelected ? 'text-blue-900' : 'text-zinc-950'}`}>{format.label}</span>
                          <span className={`mt-1 block text-sm leading-6 ${isSelected ? 'text-blue-800' : 'text-zinc-600'}`}>{format.description}</span>
                        </span>
                      </label>
                    );
                  })}
                </fieldset>
              </section>

              <section className="border-t border-[var(--border)] pt-6">
                <h2 id="package-contents-heading" className="text-base font-semibold text-zinc-950">Package contents</h2>
                <fieldset aria-labelledby="package-contents-heading" className="mt-4 min-w-0 divide-y divide-[var(--border)] border-y border-[var(--border)]">
                  {packageContentOptions.map((option) => (
                    <label
                      key={option.key}
                      className={`flex min-w-0 cursor-pointer items-start justify-between gap-4 border-l-4 py-4 pl-4 pr-3 transition-colors ${
                        config[option.key] ? 'border-blue-600 bg-blue-50' : 'border-transparent hover:bg-[var(--surface-2)]/70'
                      }`}
                    >
                      <span className="min-w-0">
                        <span className="block text-sm font-medium text-zinc-950">{option.label}</span>
                        <span className="mt-1 block text-sm leading-6 text-zinc-500">{option.description}</span>
                      </span>
                      <input
                        type="checkbox"
                        checked={Boolean(config[option.key])}
                        onChange={(e) => handleConfigChange(option.key, e.target.checked)}
                        className="mt-1 h-4 w-4 shrink-0 rounded border-[var(--field-border)] text-blue-600 focus:ring-blue-500"
                      />
                    </label>
                  ))}
                </fieldset>
              </section>

              <section data-contract="Export.PackageScopeControls.v1" className="border-t border-[var(--border)] pt-6">
                <h2 className="text-base font-semibold text-zinc-950">Handoff constraints</h2>
                <p className="mt-1 text-sm leading-6 text-zinc-500">
                  Constrain the package by analyst judgment, lifecycle truth, evidence window, threat family, and evaluation gate.
                </p>
                <div className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-2">
                  {packageScopeControls.map((control) => (
                    <label key={control.key} className="block">
                      <span className="block text-sm font-medium text-zinc-800">{control.label}</span>
                      <select value={control.value} onChange={(event) => control.onChange(event.target.value)} className={selectClass}>
                        {control.options.map((option) => (
                          <option key={option.value} value={option.value}>{option.label}</option>
                        ))}
                      </select>
                    </label>
                  ))}
                  <label className="block">
                    <span className="block text-sm font-medium text-zinc-800">Maximum records</span>
                    <input
                      type="number"
                      value={config.max_reports?.toString() || ''}
                      onChange={(e) => handleConfigChange('max_reports', e.target.value ? parseInt(e.target.value) : undefined)}
                      placeholder="No limit"
                      className={selectClass}
                    />
                  </label>
                </div>
              </section>

              <section className="border-t border-[var(--border)] pt-6">
                <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                  <div className="min-w-0">
                    <div className="flex items-center gap-3">
                      <h2 id="report-selection-heading" className="text-base font-semibold text-zinc-950">Report selection</h2>
                      {isPlaceholderData ? (
                        <span role="status" aria-live="polite" className="text-sm text-zinc-500">
                          Updating…
                        </span>
                      ) : null}
                    </div>
                    <p className="mt-1 text-sm leading-6 text-zinc-500">
                      Visible reports matching the handoff scope, with analyst disposition, readiness, evaluation gate, and threat markers.
                    </p>
                  </div>
                  <button type="button" onClick={handleSelectAll} disabled={isLoading || isPlaceholderData || Boolean(reportsError) || visibleReportIds.length === 0} className="inline-flex h-9 shrink-0 items-center justify-center rounded-md border border-[var(--border-strong)] bg-[var(--surface-1)] px-3 text-sm font-medium text-zinc-800 transition-colors hover:bg-[var(--surface-2)] disabled:pointer-events-none disabled:opacity-50">
                    {allVisibleSelected ? 'Clear selection' : 'Select visible'}
                  </button>
                </div>
                <div className="mt-4">
                  {isLoading ? (
                    <div className="space-y-3">
                      {[...Array(5)].map((_, i) => (
                        <div key={i} className="h-16 animate-pulse rounded-md bg-[var(--surface-2)]" />
                      ))}
                    </div>
                  ) : reportsError ? (
                    <div className="rounded-lg border border-red-200 bg-red-50 px-5 py-8 text-center" role="alert">
                      <p className="text-sm font-medium text-red-900">The handoff scope could not be loaded</p>
                      <p className="mx-auto mt-1 max-w-md text-sm leading-6 text-red-700">
                        No package will be prepared until the matching records are available again.
                      </p>
                    </div>
                  ) : reportsData?.reports.length ? (
                    <div
                      role="group"
                      aria-labelledby="report-selection-heading"
                      aria-busy={isFetching}
                      className={`max-h-96 divide-y divide-[var(--border)] overflow-y-auto border-y border-[var(--border)] transition-opacity duration-150 ${
                        isPlaceholderData ? 'opacity-65' : ''
                      }`}
                    >
                      {exportEvidenceRecords.map((record) => (
                        <ExportEvidenceQueueRecord
                          key={record.id}
                          record={record}
                          isSelected={selectedReportSet.has(record.id)}
                          disabled={isPlaceholderData}
                          onSelectionChange={handleReportSelection}
                        />
                      ))}
                    </div>
                  ) : (
                    <div className="rounded-lg border border-dashed border-[var(--border-strong)] px-5 py-8 text-center">
                      <p className="text-sm font-medium text-zinc-950">No accepted reports match this handoff</p>
                      <p className="mx-auto mt-1 max-w-md text-sm leading-6 text-zinc-500">
                        Accept an evaluated, evidence-admissible report for reuse, or broaden the lifecycle, date, threat-family, or evaluation-gate constraints.
                      </p>
                    </div>
                  )}
                </div>
              </section>
            </div>

            <div className="min-w-0 space-y-6">
              <section data-contract="Export.PackageManifest.v1" className="border-t border-[var(--border)] pt-6">
                <h2 className="text-base font-semibold text-zinc-950">Handoff summary</h2>
                <div className="mt-4 space-y-3">
                  {packageManifestRows.map((row) => (
                    <div key={row.label}>
                      <div className="flex min-w-0 items-baseline justify-between gap-3">
                        <span className="text-sm text-zinc-500">{row.label}</span>
                        <span className="shrink-0 text-sm font-medium tabular-nums text-zinc-950">{row.value}</span>
                      </div>
                      <p className="mt-1 text-sm leading-6 text-zinc-600">{row.description}</p>
                    </div>
                  ))}
                </div>
              </section>

              <section data-contract="Export.PackageReadiness.v1" className="border-t border-[var(--border)] pt-6">
                <h2 className="text-base font-semibold text-zinc-950">Package readiness</h2>
                <div className="mt-4 space-y-3">
                  {packageReadinessRows.map((row) => (
                    <div key={row.label}>
                      <div className="flex min-w-0 items-baseline justify-between gap-3">
                        <span className="text-sm font-medium text-zinc-950">{row.label}</span>
                        <span className="shrink-0 text-sm font-medium tabular-nums text-zinc-700">{row.status}</span>
                      </div>
                      <p className="mt-1 text-sm leading-6 text-zinc-500">{row.description}</p>
                    </div>
                  ))}
                  {(exportScope.phase === 'eligibility_blocked' || exportScope.phase === 'package_failed') && (
                    <div role="alert" className="rounded-md border border-red-200 bg-red-50 p-3 text-sm text-red-700">
                      {exportScope.errorBanner ?? 'The export package could not be prepared. Adjust the package settings and try again.'}
                    </div>
                  )}
                  {exportScope.phase === 'preparing_package' && (
                    <div role="status" className="rounded-md border border-blue-200 bg-blue-50 p-3 text-sm text-blue-800">
                      Preparing export package for download.
                    </div>
                  )}
                </div>
              </section>

              <button
                type="button"
                onClick={handleExport}
                disabled={exportMutation.isPending || !exportScope.canPrepare}
                className="tactile-press flex h-11 w-full items-center justify-center gap-2 rounded-md bg-zinc-950 px-5 text-base font-medium text-[var(--surface-0)] transition-colors hover:bg-zinc-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] focus-visible:ring-offset-2 disabled:pointer-events-none disabled:opacity-50"
              >
                <ArrowDownTrayIcon className="h-5 w-5" aria-hidden="true" />
                {exportScope.actionLabel}
              </button>
              <BriefingExports
                report={exportScope.canPrepare && !isFetching && selectedReports.length === 1 &&
                  config.include_content && config.include_metadata && config.include_sources
                  ? reportsData?.reports.find((report) => report.id === selectedReports[0])
                  : undefined}
              />
            </div>
          </div>
        </div>
      </main>
  );
}

function ExportEvidenceQueueRecord({
  record,
  isSelected,
  disabled,
  onSelectionChange,
}: {
  record: ExportEvidenceRecord;
  isSelected: boolean;
  disabled: boolean;
  onSelectionChange: (reportId: string, selected: boolean) => void;
}) {
  return (
    <label
      data-contract="Export.EvidenceQueueRecord.v1"
      className={`flex min-w-0 items-start gap-3 border-l-4 py-3 pl-3 pr-2 transition-colors ${
        disabled ? 'cursor-not-allowed' : 'cursor-pointer'
      } ${
        isSelected ? 'border-blue-600 bg-blue-50' : 'border-transparent hover:bg-[var(--surface-2)]/70'
      }`}
    >
      <input
        type="checkbox"
        checked={isSelected}
        disabled={disabled}
        onChange={(event) => onSelectionChange(record.id, event.target.checked)}
        className="mt-1 h-4 w-4 shrink-0 rounded border-[var(--field-border)] text-blue-600 focus:ring-blue-500 disabled:cursor-not-allowed disabled:opacity-50"
      />
      <span className="min-w-0 flex-1">
        <span className="flex items-start justify-between gap-3">
          <span className="truncate text-sm font-medium text-zinc-950">{record.title}</span>
          <span className={`shrink-0 rounded-md px-2 py-0.5 text-sm font-medium ${record.gateClasses}`}>{record.gateLabel}</span>
        </span>
        <span className="mt-2 flex flex-wrap items-center gap-x-2 gap-y-1 text-sm">
          <span className="tabular-nums text-zinc-500">{record.date}</span>
          <span className={`rounded-md px-2 py-0.5 font-medium ${getReviewStatusClasses(record.reviewStatus)}`}>
            {getReviewStatusLabel(record.reviewStatus)}
          </span>
          <span className={`rounded-md px-2 py-0.5 font-medium ${getAnalystDispositionClasses(record.analystDisposition)}`}>
            {getAnalystDispositionLabel(record.analystDisposition)}
          </span>
          {record.threatType ? (
            <span className="text-zinc-500">· {record.threatType}</span>
          ) : null}
        </span>
      </span>
    </label>
  );
}
