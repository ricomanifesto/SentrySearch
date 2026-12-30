/**
 * Individual Report Detail Page
 *
 * Displays a single threat intelligence report with full content, metadata,
 * and export options.
 */

'use client';

import React from 'react';
import Link from 'next/link';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useParams, useRouter } from 'next/navigation';
import { ArrowLeftIcon, ArrowDownTrayIcon, TrashIcon } from '@heroicons/react/24/outline';
import { Dialog, DialogPanel, DialogTitle } from '@headlessui/react';

import { api, getHttpErrorStatus, isAuthSessionAbortError, type GenerationStage, type ReportDetail } from '@/lib/api';
import { formatDate, formatRelativeTime, formatProcessingTime, downloadAsFile } from '@/lib/utils';
import { portableCitations } from '@/lib/portable-markdown';
import { buildReportBriefing, sourceSummaries } from '@/lib/report-briefing';
import { SAMPLE_REPORT } from '@/lib/sample-report';
import {
  EVALUATION_SCHEMA_VERSION,
  EVIDENCE_ADMISSIBILITY_WIRE_VERSION,
  GENERATION_FAILURE_SCHEMA_VERSION,
} from '@/lib/schema-versions';
import { formatTaxonomyLabel, getEvaluationGatePresentation } from '@/lib/report-query';
import { getReportSectionLinks, splitReportContent, type ReportContentParts, type ReportSectionLink } from '@/lib/report-content';
import {
  deriveJudgmentEventId,
  isJudgmentRefusal,
  isJudgmentSaved,
  prepareJudgmentAttempt,
  type JudgmentAttempt,
  type UnconfirmedJudgment,
} from '@/lib/judgment-attempt';
import { getReviewAttentionSummary } from '@/lib/review-attention';
import { getGenerationFailurePresentation } from '@/lib/generation-failure';
import {
  buildClientSourceLeadsPackage,
  renderSourceLeadsMarkdown,
} from '@/lib/source-leads';
import {
  createDeleteDialogState,
  deleteDialogReducer,
  resolveReportDetailViewState,
} from '@/lib/report-detail-machine';
import {
  applyEvaluationRetryPending,
  invalidateReportSummaryQueries,
  pruneDeletedReportFromCache,
  reconcileReportDetailMetadata,
  reportDetailQuery,
} from '@/lib/report-cache';
import { useAuth } from '@/contexts/auth-context';
import { AuthGuard } from '@/components/auth-guard';
import { BriefingExports } from '@/components/report/briefing-exports';
import { ExecutiveBriefing } from '@/components/report/executive-briefing';
import {
  ReportInspectionMain,
  ReportInspectionRail,
  ReportInspectionSplit,
  type ReportOutlineGroup,
} from '@/components/report/report-inspection-layout';
import { ReportNarrative } from '@/components/report/report-narrative';
import { SourceEvidence } from '@/components/report/source-evidence';
import { GenerationProgress } from '@/components/report/generation-progress';
import { RouteProvenance } from '@/components/report/route-provenance';
import { ReviewAttentionDetails, ReviewStatusBanner } from '@/components/report/review-status-banner';
import { AnalystDispositionPanel } from '@/components/report/analyst-disposition-panel';

const LOCAL_REPORT_DETAIL_FIXTURE_ID = 'local-visual-fixture';
const LOCAL_REVIEW_ATTENTION_FIXTURE_ID = 'local-review-attention-fixture';
const LOCAL_FAILED_GENERATION_FIXTURE_ID = 'local-failed-generation-fixture';
const LOCAL_EVIDENCE_SAFETY_FIXTURE_ID = 'local-evidence-safety-fixture';
const LOCAL_EVIDENCE_COVERAGE_FIXTURE_ID = 'local-evidence-coverage-fixture';

const localReportDetailFixture: ReportDetail = {
  ...SAMPLE_REPORT,
  id: LOCAL_REPORT_DETAIL_FIXTURE_ID,
  evaluation_verdict: 'unrecorded',
  evaluation_schema_version: null,
  checks_passed: null,
  checks_total: null,
  blocking_failures: null,
  advisory_failures: null,
  quality_score: null,
  evaluation_status: 'failed',
  evaluation_error_code: 'evaluator_unavailable',
  evaluation_attempts: 1,
  review_status: 'needs_evaluation',
  eligible_for_judgment: false,
  eligible_for_acceptance: false,
  eligible_for_handoff: false,
  classification_status: 'recorded',
  quality_assessment: null,
  research_route: {
    requested_models: ['google/gemma-4-26b-a4b-it:free'],
    requested_providers: ['google-ai-studio'],
    selected_models: ['google/gemma-4-26b-a4b-it'],
    actual_models: ['google/gemma-4-26b-a4b-it'],
    providers: ['OpenAI'],
    used_fallback: true,
    request_count: 3,
  },
  synthesis_route: {
    requested_models: ['google/gemini-2.5-flash'],
    requested_providers: ['google-ai-studio'],
    selected_models: ['google/gemini-2.5-flash'],
    actual_models: ['google/gemini-2.5-flash'],
    providers: ['google-ai-studio'],
    used_fallback: false,
    request_count: 1,
  },
  evaluation_route: {
    requested_models: ['google/gemma-4-31b-it:free'],
    requested_providers: ['google-ai-studio'],
    selected_models: ['google/gemma-4-31b-it'],
    actual_models: ['google/gemma-4-31b-it'],
    providers: ['Friendli'],
    used_fallback: true,
    request_count: 12,
  },
};

const localReviewAttentionFixture: ReportDetail = {
  ...SAMPLE_REPORT,
  id: LOCAL_REVIEW_ATTENTION_FIXTURE_ID,
  classification_status: 'reconciled',
  evaluation_verdict: 'needs_enhancement',
  evaluation_schema_version: EVALUATION_SCHEMA_VERSION,
  checks_passed: 24,
  checks_total: 28,
  blocking_failures: 0,
  advisory_failures: 4,
  quality_score: null,
  review_status: 'needs_attention',
  analyst_disposition: 'needs_revision',
  eligible_for_acceptance: false,
  eligible_for_handoff: false,
  current_disposition: {
    id: 'local-disposition-needs-revision',
    disposition: 'needs_revision',
    note: 'Reconcile the observed-use timeline and directly source the detection claim.',
    evaluation_attempt: 1,
    created_at: '2026-08-14T16:20:00.000Z',
    is_current: true,
  },
  disposition_history: [
    {
      id: 'local-disposition-accepted',
      disposition: 'accepted',
      note: 'Initial review accepted the narrative before the consistency check was rerun.',
      evaluation_attempt: 1,
      created_at: '2026-08-14T15:45:00.000Z',
      is_current: false,
    },
    {
      id: 'local-disposition-needs-revision',
      disposition: 'needs_revision',
      note: 'Reconcile the observed-use timeline and directly source the detection claim.',
      evaluation_attempt: 1,
      created_at: '2026-08-14T16:20:00.000Z',
      is_current: true,
    },
  ],
  quality_assessment: {
    evaluation_schema_version: EVALUATION_SCHEMA_VERSION,
    verdict: 'needs_enhancement',
    overall_score: null,
    checks_passed: 24,
    checks_total: 28,
    blocking_failures: 0,
    advisory_failures: 4,
    section_validations: {
      detectionAndMitigation: {
        section: 'detectionAndMitigation',
        is_critical: true,
        was_evaluated: true,
        verdict: 'needs_enhancement',
        checks_passed: 3,
        checks_total: 5,
        blocking_failures: 0,
        advisory_failures: 2,
        checks: [
          {
            check_id: 'detection.direct_source_citation',
            label: 'Detection claims cite direct operational sources',
            severity: 'advisory',
            source: 'judge',
            passed: false,
            finding: 'One detection claim needs a direct source link before operational reuse.',
          },
        ],
      },
    },
    summary: {
      total_sections: 7,
      evaluated_sections: 7,
      passed_sections: 5,
      enhance_sections: 2,
      failed_sections: 0,
      unavailable_sections: 0,
      checks_passed: 24,
      checks_total: 28,
      blocking_failures: 0,
      advisory_failures: 4,
    },
    consistency: {
      was_evaluated: true,
      passed: false,
      checks_passed: 2,
      checks_total: 4,
      timeline_consistent: false,
      technical_claims_consistent: true,
      terminology_consistent: true,
      evidence_boundaries_respected: false,
      inconsistencies: [
        'The observed-use timeline needs reconciliation with the profile metadata date.',
        'One detection claim needs a direct source link before operational reuse.',
      ],
      recommendations: ['Verify the timeline and source the detection claim.'],
    },
  },
};

const localFailedGenerationFixture: ReportDetail = {
  ...SAMPLE_REPORT,
  id: LOCAL_FAILED_GENERATION_FIXTURE_ID,
  tool_name: 'Havoc',
  status: 'failed',
  generation_stage: 'failed',
  generation_failure_stage: 'validating',
  generation_error_code: 'provider_unavailable',
  generation_retryable: true,
  generation_failure: {
    schema_version: GENERATION_FAILURE_SCHEMA_VERSION,
    error_code: 'provider_unavailable',
    retryable: true,
    stage: 'validating',
    route_attempts: [
      {
        requested_model: 'google/gemma-4-26b-a4b-it:free',
        selected_model: 'google/gemma-4-26b-a4b-it:free',
        provider: 'google-ai-studio',
        outcome: 'failed',
        error_code: 'provider_unavailable',
        retryable: true,
      },
    ],
  },
  evaluation_verdict: 'unrecorded',
  evaluation_schema_version: null,
  checks_passed: null,
  checks_total: null,
  blocking_failures: null,
  advisory_failures: null,
  evaluation_status: 'unrecorded',
  evaluation_attempts: 0,
  review_status: 'generation_failed',
  eligible_for_judgment: false,
  eligible_for_acceptance: false,
  eligible_for_handoff: false,
  classification_status: 'unrecorded',
  quality_score: null,
  quality_assessment: null,
  markdown_content: undefined,
  web_sources: [],
};

const localEvidenceSafetyFixture: ReportDetail = {
  ...SAMPLE_REPORT,
  id: LOCAL_EVIDENCE_SAFETY_FIXTURE_ID,
  tool_name: 'Noodle RAT · local adversarial fixture',
  category: 'malware',
  threat_type: 'remote_access_trojan',
  content_preview: 'A local regression fixture for documentation-only infrastructure and training-source exclusion.',
  evaluation_verdict: 'fail',
  evaluation_schema_version: EVALUATION_SCHEMA_VERSION,
  checks_passed: 22,
  checks_total: 28,
  blocking_failures: 2,
  advisory_failures: 4,
  quality_score: null,
  review_status: 'needs_attention',
  analyst_disposition: 'unreviewed',
  eligible_for_judgment: true,
  eligible_for_acceptance: false,
  eligible_for_handoff: false,
  claim_attribution_status: 'attributed',
  claim_attribution_version: '4',
  evidence_admissibility_status: 'blocked',
  evidence_admissibility_version: EVIDENCE_ADMISSIBILITY_WIRE_VERSION,
  current_disposition: null,
  disposition_history: [
    {
      id: 'local-prior-accepted-disposition',
      disposition: 'accepted',
      note: 'Accepted before the current evidence-safety assessment existed.',
      evaluation_attempt: 0,
      created_at: '2026-08-14T15:45:00.000Z',
      is_current: false,
    },
  ],
  markdown_content: [
    '# Noodle RAT · local adversarial fixture',
    '',
    '> This development-only fixture preserves an unsafe report proposal so the evidence gate can be inspected. It is not a production intelligence record.',
    '',
    '## Proposed operational finding',
    '',
    'The generated proposal described `198.51.100.87` as malicious command-and-control infrastructure and recommended blocking it.',
    '',
    'That address belongs to documentation-only TEST-NET-2 space. The application must keep the source visible for audit while blocking this record from operational reuse.',
  ].join('\n'),
  web_sources: [],
  evidence_admissibility: {
    schema_version: EVIDENCE_ADMISSIBILITY_WIRE_VERSION,
    status: 'blocked',
    source_observations: [
      {
        source_id: 'S1',
        title: 'Noodle RAT incident-response training scenario',
        url: 'https://malwareandmonsters.com/im-handbook/resources/scenario-cards/noodle-rat/biotech-research/large-group/organizational-context.html',
        domain: 'malwareandmonsters.com',
        purpose: 'excluded_non_operational',
        disposition: 'excluded',
        reason: 'Training, tabletop, or fictional scenario material is not operational evidence.',
        rule_id: 'source.training-scenario',
      },
      {
        source_id: 'S2',
        title: 'RFC 5737: IPv4 Address Blocks Reserved for Documentation',
        url: 'https://www.rfc-editor.org/rfc/rfc5737.html',
        domain: 'rfc-editor.org',
        purpose: 'context_only',
        disposition: 'context_required',
        reason: 'Special-use address documentation provides context, not threat-specific evidence.',
        rule_id: 'source.special-use-reference',
      },
    ],
    indicator_observations: [
      {
        claim_field: 'ips',
        claim_index: 0,
        value: '198.51.100.87',
        disposition: 'rejected',
        reason: 'Documentation-only address space cannot be promoted as a malicious indicator.',
        rule_id: 'indicator.ip-documentation',
      },
    ],
    blocking_findings: [
      'ips[0] was rejected: Documentation-only address space cannot be promoted as a malicious indicator.',
      'Operational claim cites S1, which is excluded_non_operational.',
    ],
    summary: {
      operationalSources: 0,
      contextSources: 1,
      excludedSources: 1,
      admittedIndicators: 0,
      contextIndicators: 0,
      rejectedIndicators: 1,
      coveredOperationalClaims: 1,
    },
  },
  claim_attributions: [
    {
      claim_class: 'detection_indicator',
      claim: '198.51.100.87 is malicious command-and-control infrastructure.',
      evidence_role: 'direct_evidence',
      source_ids: ['S1'],
    },
  ],
  search_tags: ['noodle-rat', 'adversarial-fixture', 'evidence-safety'],
  quality_assessment: {
    evaluation_schema_version: EVALUATION_SCHEMA_VERSION,
    verdict: 'fail',
    overall_score: null,
    checks_passed: 22,
    checks_total: 28,
    blocking_failures: 2,
    advisory_failures: 4,
    needs_improvement: true,
    critical_issues: [
      'Operational indicator 198.51.100.87 is documentation-only TEST-NET-2 address space.',
      'Operational claim cites excluded training scenario source S1.',
    ],
    section_validations: {
      detectionAndMitigation: {
        section: 'detectionAndMitigation',
        is_critical: true,
        was_evaluated: true,
        verdict: 'fail',
        checks_passed: 2,
        checks_total: 4,
        blocking_failures: 2,
        advisory_failures: 0,
        checks: [
          {
            check_id: 'evidence.no_documentation_ip',
            label: 'Operational indicators exclude documentation-only ranges',
            severity: 'blocking',
            source: 'deterministic',
            passed: false,
            finding: '198.51.100.87 belongs to RFC 5737 TEST-NET-2 documentation space.',
          },
          {
            check_id: 'evidence.operational_source_purpose',
            label: 'Operational claims cite admitted operational sources',
            severity: 'blocking',
            source: 'deterministic',
            passed: false,
            finding: 'Operational claim cites S1, which is excluded as a training scenario.',
          },
        ],
      },
    },
    summary: {
      total_sections: 7,
      evaluated_sections: 7,
      passed_sections: 6,
      enhance_sections: 0,
      failed_sections: 1,
      unavailable_sections: 0,
      checks_passed: 22,
      checks_total: 28,
      blocking_failures: 2,
      advisory_failures: 4,
    },
    consistency: {
      was_evaluated: true,
      passed: false,
      checks_passed: 3,
      checks_total: 4,
      timeline_consistent: true,
      technical_claims_consistent: true,
      terminology_consistent: true,
      evidence_boundaries_respected: false,
      inconsistencies: [],
      recommendations: [],
    },
  },
  threat_data: {
    profileId: 'local-noodle-rat-adversarial-fixture',
    detectionAndMitigation: { iocs: { ips: ['198.51.100.87'] } },
    claimAttribution: {
      schemaVersion: '4',
      claims: [
        {
          claimClass: 'detection_indicator',
          claimField: 'ips',
          claimIndex: 0,
          evidenceRole: 'direct_evidence',
          claim: '198.51.100.87 is malicious command-and-control infrastructure.',
          sourceIds: ['S1'],
        },
      ],
    },
    evidenceAdmissibility: { schemaVersion: EVIDENCE_ADMISSIBILITY_WIRE_VERSION, status: 'blocked' },
  },
};

const localEvidenceCoverageFixture: ReportDetail = {
  ...SAMPLE_REPORT,
  id: LOCAL_EVIDENCE_COVERAGE_FIXTURE_ID,
  tool_name: 'Noodle RAT · incomplete evidence fixture',
  status: 'failed',
  generation_stage: 'failed',
  generation_failure_stage: 'validating',
  generation_error_code: 'evidence_incomplete',
  generation_retryable: true,
  evaluation_verdict: 'unrecorded',
  evaluation_schema_version: null,
  checks_passed: null,
  checks_total: null,
  blocking_failures: null,
  advisory_failures: null,
  evaluation_status: 'unrecorded',
  evaluation_attempts: 0,
  evaluated_at: null,
  review_status: 'generation_failed',
  analyst_disposition: 'unreviewed',
  eligible_for_judgment: false,
  eligible_for_acceptance: false,
  eligible_for_handoff: false,
  claim_attribution_status: 'unattributed',
  claim_attribution_version: '4',
  evidence_admissibility_status: 'unassessed',
  evidence_admissibility_version: EVIDENCE_ADMISSIBILITY_WIRE_VERSION,
  quality_score: null,
  quality_assessment: null,
  markdown_content: undefined,
  web_sources: [],
  claim_attributions: [],
  evidence_admissibility: {
    schema_version: EVIDENCE_ADMISSIBILITY_WIRE_VERSION,
    status: 'unassessed',
    source_observations: [],
    indicator_observations: [],
    blocking_findings: [
      'riskFactors[0] lacks direct source identity.',
      'behavioralIndicators[0] requires exactly one schema-4 attribution record.',
    ],
    summary: { safetyFindings: 0, coverageFindings: 2 },
  },
  generation_failure: {
    schema_version: GENERATION_FAILURE_SCHEMA_VERSION,
    error_code: 'evidence_incomplete',
    retryable: true,
    stage: 'validating',
    route_attempts: [],
    evidence_admissibility: {
      schema_version: EVIDENCE_ADMISSIBILITY_WIRE_VERSION,
      status: 'unassessed',
      source_observations: [],
      indicator_observations: [],
      blocking_findings: [
        'riskFactors[0] lacks direct source identity.',
        'behavioralIndicators[0] requires exactly one schema-4 attribution record.',
      ],
      summary: { safetyFindings: 0, coverageFindings: 2 },
    },
  },
};

function generationFailureSentence(stage?: GenerationStage | null): string {
  switch (stage) {
    case 'queued': return 'This run stopped while preparing research.';
    case 'researching': return 'This run stopped while researching sources.';
    case 'synthesizing': return 'This run stopped while synthesizing the narrative.';
    case 'validating': return 'This run stopped while validating report sections.';
    case 'finalizing': return 'This run stopped while saving the review record.';
    default: return 'This run stopped before a generation stage was recorded.';
  }
}

function classificationDetail(status: ReportDetail['classification_status']): string {
  switch (status) {
    case 'recorded': return 'Stored structured classification';
    case 'reconciled': return 'Recovered from the saved structured extraction';
    case 'unmapped': return 'Stored classification exists but does not map to the canonical taxonomy';
    case 'unrecorded': return 'Legacy record without structured classification provenance';
  }
}

function DeleteReportDialog({
  open,
  toolName,
  pending,
  failed,
  onClose,
  onDelete,
}: {
  open: boolean;
  toolName: string;
  pending: boolean;
  failed: boolean;
  onClose: () => void;
  onDelete: () => void;
}) {
  return (
    <Dialog open={open} onClose={() => { if (!pending) onClose(); }} className="relative z-50">
      <div className="fixed inset-0 bg-zinc-950/40" aria-hidden="true" />
      <div className="fixed inset-0 flex items-center justify-center overflow-y-auto p-4">
        <DialogPanel className="w-full max-w-md rounded-lg border border-[var(--border)] bg-[var(--surface-1)] p-6 shadow-xl">
          <DialogTitle className="text-xl font-semibold text-zinc-950">Delete this report?</DialogTitle>
          <p className="mt-3 text-sm leading-6 text-zinc-600">
            The saved record and review history for {toolName} will be permanently removed.
          </p>
          {failed ? (
            <p className="mt-3 text-sm text-red-700" role="alert">
              The report could not be deleted. The saved record is still available.
            </p>
          ) : null}
          <div className="mt-6 flex flex-col-reverse gap-3 sm:flex-row sm:justify-end">
            <button type="button" disabled={pending} onClick={onClose} className={secondaryButtonClass}>
              Keep report
            </button>
            <button
              type="button"
              disabled={pending}
              onClick={onDelete}
              className="inline-flex h-10 items-center justify-center rounded-md bg-red-700 px-4 text-sm font-medium text-white transition-colors hover:bg-red-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-red-400 disabled:pointer-events-none disabled:opacity-50"
            >
              {pending ? 'Deleting report…' : 'Delete permanently'}
            </button>
          </div>
        </DialogPanel>
      </div>
    </Dialog>
  );
}

const secondaryButtonClass =
  'inline-flex h-10 items-center justify-center gap-2 rounded-md border border-[var(--border-strong)] bg-[var(--surface-1)] px-4 text-sm font-medium text-zinc-800 transition-colors hover:bg-[var(--surface-2)] focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] disabled:pointer-events-none disabled:opacity-50';

export default function ReportDetailPage() {
  const params = useParams();
  const reportId = params?.id as string;
  const fixtureReport = process.env.NODE_ENV === 'development'
    ? reportId === LOCAL_REPORT_DETAIL_FIXTURE_ID
      ? localReportDetailFixture
      : reportId === LOCAL_REVIEW_ATTENTION_FIXTURE_ID
        ? localReviewAttentionFixture
        : reportId === LOCAL_FAILED_GENERATION_FIXTURE_ID
          ? localFailedGenerationFixture
          : reportId === LOCAL_EVIDENCE_SAFETY_FIXTURE_ID
            ? localEvidenceSafetyFixture
            : reportId === LOCAL_EVIDENCE_COVERAGE_FIXTURE_ID
              ? localEvidenceCoverageFixture
              : undefined
    : undefined;

  return fixtureReport ? (
    <ReportDetailContent fixtureReport={fixtureReport} />
  ) : (
    <AuthGuard>
      <ReportDetailContent key={reportId} />
    </AuthGuard>
  );
}

const EMPTY_CONTENT_PARTS: ReportContentParts = { narrative: '', appendices: '' };
const EMPTY_SECTION_LINKS: ReportSectionLink[] = [];

function ReportDetailContent({ fixtureReport }: { fixtureReport?: ReportDetail }) {
  const params = useParams();
  const router = useRouter();
  const queryClient = useQueryClient();
  const { user } = useAuth();
  const reportId = params?.id as string;
  const isFixtureRecord = Boolean(fixtureReport);

  const { data: fetchedReport, isLoading, error } = useQuery({
    ...reportDetailQuery(reportId),
    enabled: !!reportId && !fixtureReport,
    // Poll while a background generation is still running.
    refetchInterval: (query) => (
      query.state.data?.status === 'generating'
      || query.state.data?.evaluation_status === 'pending'
        ? 4000
        : false
    ),
  });
  const report = fixtureReport ?? fetchedReport;
  const viewState = resolveReportDetailViewState({ isLoading, error, report });
  const isGenerating = viewState.kind === 'generating';
  const [elapsedSeconds, setElapsedSeconds] = React.useState(0);
  const [deleteDialog, dispatchDelete] = React.useReducer(
    deleteDialogReducer,
    undefined,
    createDeleteDialogState,
  );
  const [openedAppendixReportId, setOpenedAppendixReportId] = React.useState<string | null>(null);
  const [openedThreatDataReportId, setOpenedThreatDataReportId] = React.useState<string | null>(null);
  const [sourceLeadsPending, setSourceLeadsPending] = React.useState(false);
  const [sourceLeadsError, setSourceLeadsError] = React.useState(false);
  const [unansweredJudgment, setUnansweredJudgment] = React.useState<UnconfirmedJudgment | null>(null);
  const unansweredJudgmentSaved = Boolean(
    report && unansweredJudgment && isJudgmentSaved(unansweredJudgment, report.disposition_history),
  );
  const unconfirmedJudgment = unansweredJudgmentSaved ? null : unansweredJudgment;
  const appendixOpen = openedAppendixReportId === reportId;
  const threatDataOpen = openedThreatDataReportId === reportId;

  React.useEffect(() => {
    if (!isGenerating || !report?.created_at) {
      return;
    }

    const startedAt = Date.parse(report.created_at);
    const updateElapsed = () => {
      setElapsedSeconds(Number.isFinite(startedAt) ? (Date.now() - startedAt) / 1000 : 0);
    };
    const intervalId = window.setInterval(updateElapsed, 1000);
    return () => window.clearInterval(intervalId);
  }, [isGenerating, report?.created_at]);

  const contentParts = React.useMemo(
    () => (report?.markdown_content ? splitReportContent(report.markdown_content) : EMPTY_CONTENT_PARTS),
    [report],
  );
  const sectionLinks = React.useMemo(
    () => (contentParts.narrative ? getReportSectionLinks(contentParts.narrative) : EMPTY_SECTION_LINKS),
    [contentParts.narrative],
  );
  const attentionSummary = React.useMemo(
    () => (report
      ? getReviewAttentionSummary(
          report.quality_assessment,
          report.web_sources.length,
          report.analyst_disposition,
          report.evidence_admissibility_status,
          report.evidence_admissibility,
          report.eligible_for_acceptance,
        )
      : null),
    [report],
  );
  const formattedThreatData = React.useMemo(
    () => (threatDataOpen && report?.threat_data ? JSON.stringify(report.threat_data, null, 2) : null),
    [threatDataOpen, report],
  );

  const deleteMutation = useMutation({
    mutationFn: () => api.deleteReport(reportId),
    onMutate: () => {
      dispatchDelete({ type: 'CONFIRM_START' });
    },
    onSuccess: () => {
      dispatchDelete({ type: 'CONFIRM_SUCCEEDED' });
      pruneDeletedReportFromCache(queryClient, reportId);
      router.push('/reports');
    },
    onError: () => {
      dispatchDelete({ type: 'CONFIRM_FAILED' });
    },
  });
  const evaluationMutation = useMutation({
    // Another tab may have finished the evaluation since this one last loaded it.
    mutationFn: () => api.retryReportEvaluation(reportId, report?.evaluation_status !== 'completed'),
    onSuccess: () => {
      applyEvaluationRetryPending(queryClient, reportId);
      invalidateReportSummaryQueries(queryClient);
    },
    onError: async (error) => {
      if (getHttpErrorStatus(error) === 409) {
        await queryClient.invalidateQueries({ queryKey: ['report', reportId], exact: true });
      }
    },
  });
  const dispositionMutation = useMutation({
    mutationFn: ({ disposition, note, idempotencyKey }: JudgmentAttempt) => (
      api.appendReportDisposition(reportId, disposition, note, { idempotencyKey })
    ),
    onSuccess: async () => {
      setUnansweredJudgment(null);
      await reconcileReportDetailMetadata(
        queryClient,
        reportId,
        () => api.getReport(reportId, true),
      );
      invalidateReportSummaryQueries(queryClient);
    },
    onError: async (error, attempt) => {
      const refused = isJudgmentRefusal(error);
      // A refusal settles only this request. An earlier unanswered one may still have been saved.
      if (refused && !unconfirmedJudgment) return;
      if (!refused) {
        const eventId = report && user
          ? await deriveJudgmentEventId(report.id, user.id, attempt.idempotencyKey)
          : null;
        setUnansweredJudgment({ ...attempt, eventId });
      }
      // Read the history again to see whether it was saved. The page already does so after a sign-out.
      if (!isAuthSessionAbortError(error)) {
        void queryClient.invalidateQueries({ queryKey: ['report', reportId], exact: true });
      }
    },
  });
  const judgmentRefused = isJudgmentRefusal(dispositionMutation.error)
    && !(unansweredJudgmentSaved && dispositionMutation.variables?.idempotencyKey === unansweredJudgment?.idempotencyKey);

  const handleDownload = () => {
    if (!report?.markdown_content || !report.eligible_for_handoff) return;
    const filename = `${report.tool_name.replace(/[^a-zA-Z0-9]/g, '_')}_report.md`;
    downloadAsFile(
      portableCitations(report.markdown_content, report.web_sources),
      filename,
      'text/markdown',
    );
  };

  const handleDownloadSourceLeads = async (format: 'json' | 'markdown') => {
    if (!report || report.status !== 'completed' || report.web_sources.length === 0) return;
    setSourceLeadsError(false);
    setSourceLeadsPending(true);
    try {
      const leadsPackage = isFixtureRecord
        ? buildClientSourceLeadsPackage(report)
        : await api.getReportSourceLeads(report.id);
      const slug = report.tool_name.replace(/[^a-zA-Z0-9]/g, '_');
      if (format === 'json') {
        downloadAsFile(
          `${JSON.stringify(leadsPackage, null, 2)}\n`,
          `${slug}_source_leads.json`,
          'application/json',
        );
      } else {
        downloadAsFile(
          renderSourceLeadsMarkdown(leadsPackage),
          `${slug}_source_leads.md`,
          'text/markdown',
        );
      }
    } catch {
      setSourceLeadsError(true);
    } finally {
      setSourceLeadsPending(false);
    }
  };

  const handleDelete = () => {
    if (isFixtureRecord) return;
    dispatchDelete({ type: 'OPEN', isFixtureRecord });
  };

  const handleCloseDeleteDialog = () => {
    dispatchDelete({ type: 'CLOSE' });
  };

  const handleConfirmDelete = () => {
    if (deleteDialog.status !== 'confirming' && deleteDialog.status !== 'failed') return;
    deleteMutation.mutate();
  };

  switch (viewState.kind) {
    case 'loading':
      return (
        <div className="overflow-x-clip bg-[var(--surface-0)]">
          <div className="mx-auto max-w-6xl px-4 py-6 sm:px-6 sm:py-8 lg:px-8" role="status" aria-label="Loading report record">
            <div className="animate-pulse space-y-5">
              <div className="h-4 w-40 rounded bg-[var(--surface-2)]" />
              <div className="h-10 w-2/3 rounded bg-[var(--surface-2)]" />
              <div className="grid gap-4 sm:grid-cols-4">
                {[...Array(4)].map((_, i) => (
                  <div key={i} className="h-20 rounded-md bg-[var(--surface-2)]" />
                ))}
              </div>
              <div className="h-80 rounded-lg bg-[var(--surface-2)]" />
            </div>
          </div>
        </div>
      );

    case 'unavailable':
      return (
        <div className="overflow-x-clip bg-[var(--surface-0)]">
          <div className="mx-auto max-w-6xl px-4 py-6 sm:px-6 sm:py-8 lg:px-8">
            <div className="mx-auto max-w-2xl rounded-lg border border-red-200 bg-red-50 px-6 py-10 text-center" role="alert">
              <h1 className="font-display text-2xl font-medium text-red-900">Report record unavailable</h1>
              <p className="mx-auto mt-3 max-w-md text-sm leading-6 text-red-700">
                This saved record could not be opened. Return to the review queue and try another report.
              </p>
              <button type="button" onClick={() => router.push('/reports')} className={`${secondaryButtonClass} mt-6`}>
                Back to saved intelligence
              </button>
            </div>
          </div>
        </div>
      );

    case 'generating':
      return (
        <div data-surface="report-detail-record" className="overflow-x-clip bg-[var(--surface-0)]">
          <div className="mx-auto max-w-6xl px-4 py-6 sm:px-6 sm:py-8 lg:px-8">
            <div className="mx-auto max-w-3xl">
              <Link href="/reports" className="inline-flex items-center gap-1.5 text-sm text-zinc-500 transition-colors hover:text-zinc-800">
                <ArrowLeftIcon className="h-4 w-4" aria-hidden="true" />
                Back to review queue
              </Link>
              {viewState.pollError ? (
                <div
                  role="status"
                  className="mt-4 rounded-md border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900"
                >
                  Unable to refresh live status right now. Showing the last loaded stage while polling retries.
                </div>
              ) : null}
              <GenerationProgress
                toolName={viewState.report.tool_name}
                stage={viewState.stage}
                elapsedSeconds={elapsedSeconds}
              />
            </div>
          </div>
        </div>
      );

    case 'failed': {
      const report = viewState.report;
      const failurePresentation = getGenerationFailurePresentation(
        report.generation_error_code,
        report.generation_retryable,
      );
      return (
        <>
        <div data-surface="report-detail-record" className="overflow-x-clip bg-[var(--surface-0)]">
          <div className="mx-auto max-w-6xl px-4 py-6 sm:px-6 sm:py-8 lg:px-8">
            <div className="mx-auto max-w-2xl">
              <section
                data-contract="Report.GenerationFailed.v1"
                className="rounded-lg border border-red-200 bg-red-50 px-6 py-10 text-center"
                role="alert"
              >
                <p className="text-sm font-medium text-red-800">{report.tool_name}</p>
                <h1 className="mt-2 font-display text-2xl font-medium text-red-900">{failurePresentation.heading}</h1>
                <p className="mx-auto mt-3 max-w-md text-sm leading-6 text-red-700">
                  {generationFailureSentence(report.generation_failure_stage)}{' '}{failurePresentation.detail}
                </p>
                <div className="mt-6 flex flex-col justify-center gap-3 sm:flex-row">
                  <button
                    type="button"
                    onClick={() => router.push(`/generate?target=${encodeURIComponent(report.tool_name)}`)}
                    className={secondaryButtonClass}
                  >
                    {failurePresentation.retryLabel}
                  </button>
                  <button type="button" onClick={() => router.push('/reports?review_state=generation_failed')} className={secondaryButtonClass}>
                    View failed runs
                  </button>
                  <button
                    type="button"
                    onClick={handleDelete}
                    className="inline-flex h-10 items-center justify-center gap-2 rounded-md border border-red-300 bg-[var(--surface-1)] px-4 text-sm font-medium text-red-700 hover:bg-red-100"
                  >
                    <TrashIcon className="h-4 w-4" aria-hidden="true" />
                    Delete failed record
                  </button>
                </div>
              </section>
              {['evidence_inadmissible', 'evidence_incomplete'].includes(report.generation_error_code ?? '')
                && report.evidence_admissibility ? (
                <div className="mt-6 rounded-lg border border-[var(--border)] bg-[var(--surface-1)] p-5 text-left">
                  <SourceEvidence
                    heading="Evidence gate audit"
                    sources={[]}
                    evidenceAdmissibility={report.evidence_admissibility}
                  />
                </div>
              ) : null}
            </div>
          </div>
        </div>
        <DeleteReportDialog
          open={deleteDialog.status !== 'closed'}
          toolName={report.tool_name}
          pending={deleteDialog.status === 'deleting'}
          failed={deleteDialog.status === 'failed'}
          onClose={handleCloseDeleteDialog}
          onDelete={handleConfirmDelete}
        />
        </>
      );
    }

    case 'completed': {
      const report = viewState.report;
      const evaluationGate = getEvaluationGatePresentation(report);
      const briefing = buildReportBriefing(report);

  const recordSummarySignals = [
    {
      label: 'Evaluation gate',
      value: evaluationGate.value,
      detail: evaluationGate.detail,
    },
    {
      label: 'Category',
      value: formatTaxonomyLabel(report.category || 'unclassified'),
      detail: classificationDetail(report.classification_status),
    },
    {
      label: 'Threat type',
      value: formatTaxonomyLabel(report.threat_type || 'unclassified'),
      detail: classificationDetail(report.classification_status),
    },
    {
      label: 'Generated',
      value: formatRelativeTime(report.created_at),
      detail: `${formatDate(report.created_at)} · ${report.processing_time_ms ? formatProcessingTime(report.processing_time_ms) + ' generation' : 'Runtime not recorded'}`,
    },
  ];

  const sourceReviewChecklist = [
    {
      label: 'Narrative review',
      description: report.markdown_content
        ? 'Review the saved narrative against the metadata signals before reuse.'
        : 'Narrative content is absent; use structured extraction data for review context.',
      status: report.markdown_content ? 'Available' : 'Missing narrative',
      ready: Boolean(report.markdown_content),
    },
    {
      label: 'Source transparency',
      description: report.web_sources.length > 0
        ? 'Follow a citation to open the corresponding source below the narrative.'
        : report.evidence_admissibility?.source_observations.length
          ? 'Non-operational sources remain named in the audit record; none passed into the operational ledger.'
          : 'No structured source evidence is attached to this saved report record.',
      status: report.web_sources.length > 0 ? `${report.web_sources.length} sources` : '0 operational sources',
      ready: report.web_sources.length > 0,
    },
    {
      label: 'Extraction audit',
      description: report.threat_data
        ? 'Structured extraction data is available for field-level inspection.'
        : 'Structured extraction data is not saved on this report record.',
      status: report.threat_data ? 'Available' : 'Unavailable',
      ready: Boolean(report.threat_data),
    },
    {
      label: 'Operational evidence safety',
      description: report.evidence_admissibility_status === 'passed'
        ? 'Application-owned source-purpose, indicator, and claim-coverage checks passed.'
        : report.evidence_admissibility_status === 'blocked'
          ? 'Deterministic evidence checks blocked this record from operational reuse.'
          : 'This retained record predates deterministic evidence-admissibility checks.',
      status: report.evidence_admissibility_status === 'passed'
        ? 'Passed'
        : report.evidence_admissibility_status === 'blocked'
          ? 'Blocked'
          : 'Legacy · not assessed',
      ready: report.evidence_admissibility_status === 'passed',
    },
  ];

  const outlineGroups: ReportOutlineGroup[] = [
    {
      id: 'intelligence-narrative',
      label: 'Read narrative',
      children: sectionLinks,
    },
    { id: 'briefing', label: 'Briefing' },
    { id: 'review-controls', label: 'Review and export' },
    { id: 'source-evidence-heading', label: 'Review sources' },
    ...(contentParts.appendices
      ? [{
          id: 'evaluation-appendix',
          label: 'Inspect evaluation',
          onSelect: () => setOpenedAppendixReportId(reportId),
        }]
      : []),
  ];

  return (
    <>
    <div data-surface="report-detail-record" className="overflow-x-clip bg-[var(--surface-0)]">
      <div className="mx-auto max-w-6xl px-4 py-6 sm:px-6 sm:py-8 lg:px-8">
        {isFixtureRecord ? (
          <span data-contract="Report.LocalVisualFixture.v1" className="sr-only">Local report detail visual fixture</span>
        ) : null}

        <Link href="/reports" className="inline-flex items-center gap-1.5 text-sm text-zinc-500 transition-colors hover:text-zinc-800">
          <ArrowLeftIcon className="h-4 w-4" aria-hidden="true" />
          Back to review queue
        </Link>

        <header className="mt-4">
          <p className="sr-only">Intelligence record</p>
          <h1 className="font-display text-3xl font-medium tracking-tight text-zinc-950 sm:text-4xl">{report.tool_name}</h1>
        </header>

        <ReviewStatusBanner
          evaluationErrorCode={report.evaluation_error_code}
          status={report.review_status}
          analystDisposition={report.analyst_disposition}
          acceptanceEligible={report.eligible_for_acceptance}
          retryPending={evaluationMutation.isPending}
          retryDisabled={isFixtureRecord}
          retryError={evaluationMutation.isError}
          onRetry={() => evaluationMutation.mutate()}
          handoffEligible={report.eligible_for_handoff}
        />

        <details className="mt-3 border-b border-[var(--border)] pb-3 xl:hidden">
          <summary className="cursor-pointer text-sm font-medium leading-5 text-zinc-950 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)]">
            {sectionLinks.length > 0 ? (
              <>Report outline · {sectionLinks.length} sections</>
            ) : 'Report outline'}
            <span className="block text-zinc-600 sm:ml-3 sm:inline">Briefing, review, export and sources</span>
          </summary>
          <nav aria-label="Report sections" className="mt-3 flex flex-wrap gap-x-4 gap-y-2 text-sm">
            <a href="#intelligence-narrative" className="font-medium text-blue-700 hover:underline">Read narrative</a>
            <a href="#briefing" className="font-medium text-blue-700 hover:underline">Briefing</a>
            <a href="#review-controls" className="font-medium text-blue-700 hover:underline">Review and export</a>
            <a href="#source-evidence" className="font-medium text-blue-700 hover:underline">Review sources</a>
            {contentParts.appendices ? (
              <a
                href="#evaluation-appendix"
                onClick={() => setOpenedAppendixReportId(reportId)}
                className="font-medium text-blue-700 hover:underline"
              >
                Inspect evaluation
              </a>
            ) : null}
          </nav>
          {sectionLinks.length > 0 ? (
            <nav aria-label="Narrative outline" className="mt-3 grid gap-2 sm:grid-cols-2">
              {sectionLinks.map((section) => (
                <a key={section.id} href={`#${section.id}`} className="text-sm text-blue-700 hover:underline">
                  {section.label}
                </a>
              ))}
            </nav>
          ) : null}
        </details>

        <ReportInspectionSplit>
          <ReportInspectionMain>
            <section id="intelligence-narrative" tabIndex={-1} className="max-w-3xl scroll-mt-6">
              <h2 className="sr-only">Intelligence narrative</h2>
              {report.markdown_content ? (
                <ReportNarrative
                  markdown={contentParts.narrative}
                  claimAttributions={report.claim_attributions}
                />
              ) : (
                <div className="mt-4 rounded-lg border border-dashed border-[var(--border-strong)] px-5 py-8 text-center">
                  <p className="text-sm font-medium text-zinc-950">Narrative unavailable</p>
                  <p className="mx-auto mt-1 max-w-md text-sm leading-6 text-zinc-500">
                    This record has no saved narrative. Use the structured extraction data and tags for review context.
                  </p>
                </div>
              )}
            </section>

            <ExecutiveBriefing briefing={briefing} />

            <section className="space-y-6">
              <div>
                <h2 id="review-controls" className="scroll-mt-6 font-display text-2xl font-medium text-zinc-950">Review and export</h2>
                <div className="mt-4">
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      onClick={handleDownload}
                      disabled={!report.markdown_content || !report.eligible_for_handoff}
                      aria-describedby={!report.eligible_for_handoff ? 'handoff-eligibility-note' : undefined}
                      className={secondaryButtonClass}
                    >
                      <ArrowDownTrayIcon className="h-4 w-4" aria-hidden="true" />
                      Download markdown
                    </button>
                    <button
                      type="button"
                      onClick={handleDelete}
                      disabled={isFixtureRecord || deleteMutation.isPending}
                      className="inline-flex h-10 items-center justify-center gap-2 rounded-md border border-red-200 bg-[var(--surface-1)] px-4 text-sm font-medium text-red-700 transition-colors hover:bg-red-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-red-300 disabled:pointer-events-none disabled:opacity-50"
                    >
                      <TrashIcon className="h-4 w-4" aria-hidden="true" />
                      Delete record
                    </button>
                  </div>
                  {!report.eligible_for_handoff ? (
                    <p id="handoff-eligibility-note" className="mt-2 text-sm leading-5 text-amber-800">
                      Handoff stays disabled until the current evidence-safe evaluation is accepted.
                    </p>
                  ) : null}
                </div>
              </div>

              {report.review_status === 'needs_attention' && attentionSummary ? (
                <ReviewAttentionDetails attention={attentionSummary} />
              ) : null}

              <dl
                data-contract="Report.RecordSummarySignals.v1"
                className="grid gap-6 border-y border-[var(--border)] py-5 sm:grid-cols-2 xl:grid-cols-4"
              >
                {recordSummarySignals.map((signal) => (
                  <div key={signal.label} className="min-w-0">
                    <dt className="text-sm text-zinc-500">{signal.label}</dt>
                    <dd className="mt-1 truncate text-base font-semibold tabular-nums text-zinc-950">{signal.value}</dd>
                    <dd className="mt-0.5 text-sm tabular-nums text-zinc-500">{signal.detail}</dd>
                  </div>
                ))}
              </dl>

              <RouteProvenance
                generationRoute={report.generation_route}
                researchRoute={report.research_route}
                synthesisRoute={report.synthesis_route}
                evaluationRoute={report.evaluation_route}
              />

              <AnalystDispositionPanel
                key={`${report.evaluation_attempts}-${report.current_disposition?.id ?? 'unreviewed'}`}
                report={report}
                disabled={isFixtureRecord}
                pending={dispositionMutation.isPending}
                failed={judgmentRefused}
                unconfirmed={!dispositionMutation.isPending && unconfirmedJudgment !== null}
                reevaluationPending={evaluationMutation.isPending}
                onRecord={(disposition, note) => dispositionMutation.mutate(prepareJudgmentAttempt(
                  { evaluationAttempt: report.evaluation_attempts, disposition, note },
                  unconfirmedJudgment,
                ))}
                onReevaluate={() => evaluationMutation.mutate()}
              />

              {!isFixtureRecord && report.eligible_for_handoff && (
                <div>
                  <BriefingExports key={report.id} report={report} />
                </div>
              )}

              {report.status === 'completed' && report.web_sources.length > 0 ? (
                <section
                  data-contract="Report.SourceLeadsExport.v1"
                  className="rounded-lg border border-[var(--border)] bg-[var(--surface-1)] p-4"
                >
                  <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                    <div className="min-w-0">
                      <p className="text-sm font-medium text-zinc-950">Claims-free source leads</p>
                      <p className="mt-1 text-sm leading-6 text-zinc-600">
                        Export canonical discovery URLs and deterministic gate-remediation guidance without unverified narrative claims. Remains available even when full report handoff is disabled.
                      </p>
                    </div>
                    <div className="flex shrink-0 flex-wrap gap-2">
                      <button
                        type="button"
                        onClick={() => handleDownloadSourceLeads('json')}
                        disabled={sourceLeadsPending}
                        className={secondaryButtonClass}
                      >
                        <ArrowDownTrayIcon className="h-4 w-4" aria-hidden="true" />
                        Source leads (JSON)
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDownloadSourceLeads('markdown')}
                        disabled={sourceLeadsPending}
                        className={secondaryButtonClass}
                      >
                        <ArrowDownTrayIcon className="h-4 w-4" aria-hidden="true" />
                        Source leads (Markdown)
                      </button>
                    </div>
                  </div>
                  {sourceLeadsError ? (
                    <p className="mt-3 text-sm text-red-700" role="alert">
                      Source leads could not be exported right now. Try again shortly.
                    </p>
                  ) : null}
                </section>
              ) : null}

              {report.search_tags && report.search_tags.length > 0 && (
                <p className="text-sm text-zinc-600">
                  <span className="font-medium text-zinc-800">Tags</span> · {report.search_tags.join(' · ')}
                </p>
              )}

              {contentParts.appendices ? (
                <details
                  id="evaluation-appendix"
                  open={appendixOpen}
                  onToggle={(event) => setOpenedAppendixReportId(event.currentTarget.open ? reportId : null)}
                  className="scroll-mt-6 border-y border-[var(--border)] py-5"
                >
                  <summary className="cursor-pointer text-base font-semibold text-zinc-950 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)]">
                    Evaluation details
                  </summary>
                  {appendixOpen ? (
                    <>
                      <p className="mt-2 text-sm leading-6 text-zinc-500">
                        Inspect section check results and recommendations separately from the operational narrative.
                      </p>
                      <ReportNarrative markdown={contentParts.appendices} />
                    </>
                  ) : null}
                </details>
              ) : null}

              {report.threat_data && (
                <details
                  open={threatDataOpen}
                  onToggle={(event) => setOpenedThreatDataReportId(event.currentTarget.open ? reportId : null)}
                  className="border-y border-[var(--border)] py-5"
                >
                  <summary className="cursor-pointer text-base font-semibold text-zinc-950 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)]">
                    Structured extraction data
                  </summary>
                  {threatDataOpen && formattedThreatData ? (
                    <>
                      <p className="mt-2 text-sm leading-6 text-zinc-500">Reader-safe fields used to build the saved narrative.</p>
                      <pre className="mt-4 max-h-[32rem] overflow-auto rounded-md border border-[var(--border)] bg-[var(--surface-0)] p-4 font-mono text-sm leading-6 text-zinc-800">
                        {formattedThreatData}
                      </pre>
                    </>
                  ) : null}
                </details>
              )}
            </section>
          </ReportInspectionMain>

          <ReportInspectionRail id="source-evidence" outlineGroups={outlineGroups}>
            <section>
              <SourceEvidence
                sources={report.web_sources}
                summaries={sourceSummaries(briefing.findings)}
                attributionStatus={report.claim_attribution_status}
                attributionVersion={report.claim_attribution_version}
                evidenceAdmissibility={report.evidence_admissibility}
              />
            </section>
            <section data-contract="Report.SourceReviewChecklist.v1" className="border-t border-[var(--border)] pt-5">
              <h2 className="text-base font-semibold text-zinc-950">Review readiness</h2>
              <p className="mt-1 text-sm leading-6 text-zinc-500">
                Use these signals to review the narrative, sources, and extraction data.
              </p>
              <div className="mt-4 space-y-3">
                {sourceReviewChecklist.map((item) => (
                  <div key={item.label}>
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <h3 className="text-sm font-medium text-zinc-950">{item.label}</h3>
                      {item.ready ? (
                        <span className="text-sm font-medium tabular-nums text-zinc-700">
                          {item.status}
                        </span>
                      ) : (
                        <span className="rounded-md bg-[var(--bg-warning)] px-2 py-0.5 text-sm font-medium text-[var(--text-warning)]">
                          {item.status}
                        </span>
                      )}
                    </div>
                    <p className="mt-1 text-sm leading-6 text-zinc-500">{item.description}</p>
                  </div>
                ))}
              </div>
            </section>
            <div className="flex flex-wrap gap-4 border-t border-[var(--border)] pt-4 text-sm font-medium text-blue-700">
              <a className="hover:underline" href="#intelligence-narrative">Back to narrative</a>
              <a className="hover:underline" href="#briefing">Back to briefing</a>
            </div>
          </ReportInspectionRail>
        </ReportInspectionSplit>
      </div>
    </div>
    <DeleteReportDialog
      open={deleteDialog.status !== 'closed'}
      toolName={report.tool_name}
      pending={deleteDialog.status === 'deleting'}
      failed={deleteDialog.status === 'failed'}
      onClose={handleCloseDeleteDialog}
      onDelete={handleConfirmDelete}
    />
    </>
  );
    }
  }
}
