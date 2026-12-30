'use client';

import React, { Suspense, useReducer } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useRouter, useSearchParams } from 'next/navigation';
import {
  DocumentMagnifyingGlassIcon,
  ExclamationTriangleIcon,
} from '@heroicons/react/24/outline';

import {
  api,
  type ExploitationSignalTier,
  type ReportCreateRequest,
  type SiblingSeedSourceApp,
} from '@/lib/api';
import type { ResearchDepth, ResearchMethodology } from '@/lib/api-contracts';
import { getGenerationErrorMessage } from '@/lib/generation-errors';
import { invalidateReportSummaryQueries, seedCreatedReportCache } from '@/lib/report-cache';
import {
  buildGenerateCreateRequest,
  createGenerateSubmissionState,
  generateSubmissionReducer,
  getExploitationSignalPresentation,
  getGenerateSubmissionPresentation,
  parseSeedQueryParams,
  submitGenerateReport,
} from '@/lib/generate-submission-machine';
import { parseSafeGeneratePrefill } from '@/lib/public-briefing-signals';
import { AuthGuard } from '@/components/auth-guard';

const SEED_SOURCE_LABELS: Record<SiblingSeedSourceApp, string> = {
  sentrydigest: 'SentryDigest',
  sentryinsight: 'SentryInsight',
  grcinsight: 'GRCInsight',
};

const SIGNAL_TIER_STYLES: Record<ExploitationSignalTier, string> = {
  going_wild: 'border-red-300 bg-red-100 text-red-900 font-semibold',
  confirmed_exploited: 'border-amber-300 bg-amber-100 text-amber-950 font-semibold',
  weaponization_watch: 'border-amber-200 bg-amber-50 text-amber-900 font-medium',
  observed_in_reporting: 'border-[var(--border-strong)] bg-[var(--surface-2)] text-zinc-800 font-medium',
};

type TargetSeedGroup = {
  label: string;
  description: string;
  examples: string[];
};

const targetGroups: TargetSeedGroup[] = [
  {
    label: 'Observed threats',
    description: 'Malware families and attack tools already seen in analyst queues.',
    examples: ['ShadowPad', 'Cobalt Strike', 'BumbleBee', 'StealC'],
  },
  {
    label: 'Exposed technologies',
    description: 'Vulnerable or exposed platforms that need source-backed review.',
    examples: ['SAP NetWeaver', 'Microsoft Exchange', 'VMware vCenter', 'AnyDesk'],
  },
];

const methods: Record<ResearchMethodology, { label: string; scope: string }> = {
  threat_profile: { label: 'Threat profile', scope: 'Connect observed behavior to campaign context and defensive actions.' },
  dfir: { label: 'DFIR investigation', scope: 'Reconstruct incident timelines and prioritize logs, files and memory to preserve.' },
  detection_coverage: { label: 'Detection coverage', scope: 'Match behaviors to telemetry, published detections and blind spots.' },
  actor_dossier: { label: 'Actor dossier', scope: 'Compare campaigns, aliases and victim patterns, with limits on attribution.' },
  technology_risk: { label: 'Technology risk assessment', scope: 'Identify affected versions, vendor fixes and remaining exposure.' },
};

const depths: Record<ResearchDepth, { label: string; limit: number; scope: string }> = {
  brief: { label: 'Brief', limit: 6, scope: 'Concise findings for an immediate decision.' },
  standard: { label: 'Standard', limit: 12, scope: 'Current findings with historical context.' },
  deep: { label: 'Deep', limit: 12, scope: 'Seek a second source host per focus and review conflicting accounts.' },
};

const reportIncludes = [
  {
    label: 'Source-backed findings',
    description: 'Claims tied back to the source context and extracted evidence.',
  },
  {
    label: 'Detection and mitigation',
    description: 'Defender-oriented guidance when the source material supports it.',
  },
  {
    label: 'Quality and risk framing',
    description: 'Evaluation results are recorded with the saved report for review.',
  },
  {
    label: 'A saved review record',
    description: 'Output lands as a saved report, ready for follow-up review.',
  },
];

export default function GeneratePage() {
  return (
    <AuthGuard>
      <Suspense fallback={<div className="min-h-[60vh] bg-[var(--surface-0)]" role="status" aria-label="Loading generation console" />}>
        <GenerateWorkspace />
      </Suspense>
    </AuthGuard>
  );
}

function GenerateWorkspace() {
  const router = useRouter();
  const queryClient = useQueryClient();
  const searchParams = useSearchParams();
  const initialPrefill = parseSafeGeneratePrefill(searchParams);
  const initialSeedContext = parseSeedQueryParams(searchParams);
  const [submission, dispatch] = useReducer(
    generateSubmissionReducer,
    { prefill: initialPrefill, seedContext: initialSeedContext },
    ({ prefill, seedContext }) => {
      const base = createGenerateSubmissionState(prefill.target, 'comprehensive', seedContext);
      return prefill.methodology
        ? generateSubmissionReducer(base, {
            type: 'SET_METHODOLOGY',
            methodology: prefill.methodology,
          })
        : base;
    },
  );

  const generateMutation = useMutation({
    mutationFn: (data: ReportCreateRequest) =>
      submitGenerateReport({
        userId: api.getActiveUserId(),
        request: data,
        apiClient: {
          getActiveUserId: () => api.getActiveUserId(),
          createReport: (request, options) => api.createReport(request, options),
          lookupReportSubmission: (key) => api.lookupReportSubmission(key),
        },
      }),
    onSuccess: (result, variables) => {
      if (result.status === 'generating') {
        seedCreatedReportCache(queryClient, {
          reportId: result.report_id,
          toolName: variables.tool_name,
        });
      } else {
        void queryClient.invalidateQueries({ queryKey: ['report', result.report_id] });
        invalidateReportSummaryQueries(queryClient);
      }
      dispatch({ type: 'SUBMIT_SUCCEEDED', reportId: result.report_id });
      router.push(`/reports/${result.report_id}`);
    },
    onError: (mutationError) => {
      dispatch({ type: 'SUBMIT_FAILED', error: mutationError });
    },
  });

  const presentation = getGenerateSubmissionPresentation(submission);
  const signalPresentation = getExploitationSignalPresentation(
    submission.seedContext?.exploitation_signal,
  );

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!presentation.canSubmit) return;
    dispatch({ type: 'SUBMIT_START' });
    generateMutation.mutate(buildGenerateCreateRequest(submission));
  };

  const depth = depths[submission.depth];
  const error = presentation.error;
  const errorMessage = error ? getGenerationErrorMessage(error) : null;
  const fieldClass =
    'mt-2 block h-11 w-full rounded-md border border-[var(--field-border)] bg-[var(--surface-1)] px-3 text-base text-zinc-950 outline-none transition-colors placeholder:text-[var(--field-placeholder)] focus:border-[var(--accent)] focus:ring-2 focus:ring-[var(--bg-accent)] disabled:cursor-not-allowed disabled:opacity-60';

  return (
    <div data-surface="generate-console" className="overflow-x-hidden bg-[var(--surface-0)]">
        <div className="mx-auto max-w-6xl space-y-6 px-4 py-6 sm:px-6 sm:py-8 lg:px-8">
          <header className="max-w-2xl">
            <p className="text-sm font-medium text-[var(--accent-warm)]">New investigation</p>
            <h1 className="mt-1.5 font-display text-3xl font-medium tracking-tight text-zinc-950 sm:text-4xl">
              Generate a threat intelligence report
            </h1>
            <p className="mt-2 text-base leading-7 text-zinc-600">
              Name a malware family, threat actor, tool or exposed technology. SentrySearch
              researches it and assembles a source-backed report with detection and
              mitigation guidance.
            </p>
          </header>

          <div className="grid grid-cols-1 gap-8 lg:grid-cols-[minmax(0,1fr)_20rem]">
            <form onSubmit={handleSubmit} className="border-t border-[var(--border)] pt-6">
              <label htmlFor="tool_name" className="block text-sm font-medium text-zinc-800">
                Target
              </label>
              <input
                id="tool_name"
                type="text"
                placeholder="ShadowPad or SAP NetWeaver"
                value={submission.target}
                onChange={(e) => dispatch({ type: 'EDIT_TARGET', target: e.target.value })}
                disabled={presentation.isLocked}
                required
                className={fieldClass}
              />
              <p className="mt-2 text-sm text-zinc-500">
                Use the exact name analysts or asset owners use in tickets and reports.
              </p>

              <div className="mt-6 grid gap-5 sm:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)]">
                <div className="min-w-0">
                  <label htmlFor="methodology" className="block text-sm font-medium text-zinc-800">Methodology</label>
                  <select
                    id="methodology"
                    value={submission.methodology}
                    disabled={presentation.isLocked}
                    className={fieldClass}
                    aria-describedby="method-scope"
                    onChange={(event) => dispatch({ type: 'SET_METHODOLOGY', methodology: event.target.value as ResearchMethodology })}
                  >
                    {Object.entries(methods).map(([value, method]) => (
                      <option key={value} value={value}>{method.label}</option>
                    ))}
                  </select>
                  <p id="method-scope" className="mt-2 text-sm leading-5 text-zinc-600">{methods[submission.methodology].scope}</p>
                </div>
                <div className="min-w-0">
                  <label htmlFor="depth" className="block text-sm font-medium text-zinc-800">Research depth</label>
                  <select
                    id="depth"
                    value={submission.depth}
                    disabled={presentation.isLocked}
                    className={fieldClass}
                    aria-describedby="depth-scope research-cost"
                    onChange={(event) => dispatch({ type: 'SET_DEPTH', depth: event.target.value as ResearchDepth })}
                  >
                    {Object.entries(depths).map(([value, option]) => (
                      <option key={value} value={value}>{option.label}</option>
                    ))}
                  </select>
                  <p id="depth-scope" className="mt-2 text-sm leading-5 text-zinc-600">{depth.scope}</p>
                </div>
              </div>
              <p id="research-cost" aria-live="polite" className="mt-5 border-l-2 border-[var(--border-strong)] pl-3 text-sm leading-6 text-zinc-700">
                Three research requests and up to {depth.limit} source capture attempts, including follow-ups.
                More evidence can increase processing time and model cost. Search usage and retries vary.
              </p>

              {submission.seedContext && (
                <div className="mt-6 rounded-lg border border-[var(--border)] bg-[var(--surface-1)] p-4">
                  <div className="flex items-start justify-between gap-4">
                    <div className="min-w-0">
                      <p className="text-sm font-medium text-zinc-900">
                        Attached orientation seed from {SEED_SOURCE_LABELS[submission.seedContext.source_app]}
                      </p>
                      {submission.seedContext.title && (
                        <p className="mt-1 text-sm font-medium text-zinc-800">
                          {submission.seedContext.title}
                        </p>
                      )}
                      <p className="mt-1 break-all text-sm text-zinc-600">
                        {submission.seedContext.url}
                      </p>
                      {signalPresentation ? (
                        <div className="mt-3" data-signal-tier={signalPresentation.tier}>
                          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1.5">
                            <span
                              className={`inline-flex items-center rounded-md border px-2.5 py-0.5 text-sm ${SIGNAL_TIER_STYLES[signalPresentation.tier]}`}
                            >
                              {signalPresentation.tierLabel}
                            </span>
                            {signalPresentation.cues.length > 0 ? (
                              <span className="text-sm tabular-nums text-zinc-700">
                                {signalPresentation.cues.join(' · ')}
                              </span>
                            ) : null}
                          </div>
                          <p className="mt-2 text-sm text-zinc-600">
                            Orientation signal only: claims still require captured operational sources.
                          </p>
                        </div>
                      ) : (
                        <p className="mt-2 text-sm text-zinc-500">
                          Orientation only: live snapshot capture and operational admissibility checks are still required before any claim cites this source.
                        </p>
                      )}
                    </div>
                    <button
                      type="button"
                      onClick={() => dispatch({ type: 'CLEAR_SEED_CONTEXT' })}
                      disabled={presentation.isLocked}
                      className="shrink-0 rounded-md border border-[var(--border-strong)] bg-[var(--surface-1)] px-3 py-1.5 text-sm font-medium text-zinc-700 transition-colors hover:bg-[var(--surface-2)] focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      Remove seed
                    </button>
                  </div>
                </div>
              )}

              {errorMessage && (
                <div role="alert" className="mt-6 rounded-lg border border-red-200 bg-red-50 p-4">
                  <div className="flex gap-3">
                    <ExclamationTriangleIcon className="mt-0.5 h-5 w-5 shrink-0 text-red-600" aria-hidden="true" />
                    <div>
                      <p className="text-sm font-medium text-red-900">Couldn&apos;t generate the report</p>
                      <p className="mt-1 text-sm leading-6 text-red-700">{errorMessage}</p>
                    </div>
                  </div>
                </div>
              )}

              {presentation.isLocked && (
                <div role="status" className="mt-6 rounded-lg border border-blue-200 bg-blue-50 p-4">
                  <div className="flex gap-3">
                    <span className="mt-1 h-4 w-4 shrink-0 animate-spin rounded-full border-2 border-blue-300 border-t-blue-700" aria-hidden="true" />
                    <div>
                      <p className="text-sm font-medium text-blue-900">{presentation.statusHeading}</p>
                      <p className="mt-1 text-sm leading-6 text-blue-800">
                        Reserving the report record and opening live generation progress
                        now. Research and synthesis can take a few minutes once the run
                        starts.
                      </p>
                    </div>
                  </div>
                </div>
              )}

              <button
                type="submit"
                disabled={!presentation.canSubmit}
                className="tactile-press mt-6 inline-flex h-11 w-full items-center justify-center gap-2 rounded-md bg-zinc-950 px-5 text-base font-medium text-[var(--surface-0)] transition-colors hover:bg-zinc-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] focus-visible:ring-offset-2 disabled:pointer-events-none disabled:opacity-50 sm:w-auto sm:min-w-52"
              >
                <DocumentMagnifyingGlassIcon className="h-5 w-5" aria-hidden="true" />
                {presentation.submitLabel}
              </button>
            </form>

            <aside className="space-y-6">
              <section data-contract="Generate.TargetSeedLibrary.v1" className="border-t border-[var(--border)] pt-6">
                <h2 className="text-base font-semibold text-zinc-950">Try a target</h2>
                <div className="mt-4 space-y-4">
                  {targetGroups.map((group) => (
                    <div key={group.label}>
                      <h3 className="text-sm font-medium text-zinc-800">{group.label}</h3>
                      <p className="mt-1 text-sm leading-6 text-zinc-500">{group.description}</p>
                      <div className="mt-2 flex flex-wrap gap-2">
                        {group.examples.map((example) => (
                          <button
                            key={example}
                            type="button"
                            onClick={() => dispatch({ type: 'APPLY_SEED', target: example })}
                            disabled={presentation.isLocked}
                            className="rounded-md border border-[var(--border)] bg-[var(--surface-1)] px-2.5 py-1.5 text-sm font-medium text-zinc-700 transition-colors hover:bg-[var(--surface-2)] focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] disabled:cursor-not-allowed disabled:opacity-50"
                          >
                            {example}
                          </button>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              </section>

              <section data-contract="Generate.ReportIncludes.v1" className="border-t border-[var(--border)] pt-6">
                <h2 className="text-base font-semibold text-zinc-950">What each report includes</h2>
                <ul className="mt-4 space-y-3">
                  {reportIncludes.map((item) => (
                    <li key={item.label}>
                      <p className="text-sm font-medium text-zinc-950">{item.label}</p>
                      <p className="mt-0.5 text-sm leading-6 text-zinc-500">{item.description}</p>
                    </li>
                  ))}
                </ul>
              </section>
            </aside>
          </div>
        </div>
    </div>
  );
}
