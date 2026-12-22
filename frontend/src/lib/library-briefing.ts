import { isValid, parseISO } from 'date-fns';
import type { Report, SentrySearchAPI } from './api';
import { buildReportBriefing, type ReportBriefing } from './report-briefing';
import { getSafeExternalUrl } from '../components/report/report-links';

export type LibraryBriefing = Pick<
  Report,
  'id' | 'tool_name' | 'created_at' | 'analyst_disposition' | 'evaluation_verdict'
> & {
  briefing: ReportBriefing;
};

type Purpose = 'comparison' | 'handoff';

export function briefingDate(value: string | null) {
  if (!value || !isValid(parseISO(value))) return 'Capture date unknown';
  return (
    new Date(value).toLocaleString('en-GB', {
      day: 'numeric',
      month: 'short',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      timeZone: 'UTC',
    }) + ' UTC'
  );
}

export function canBrief(report: Report, purpose: Purpose) {
  return (
    typeof report.id === 'string' &&
    /^[a-zA-Z0-9_-]+$/.test(report.id) &&
    typeof report.tool_name === 'string' &&
    Boolean(report.tool_name.trim()) &&
    typeof report.created_at === 'string' &&
    /^\d{4}-\d{2}-\d{2}T.+(Z|[+-]\d\d:\d\d)$/.test(report.created_at) &&
    isValid(parseISO(report.created_at)) &&
    report.status === 'completed' &&
    report.evaluation_status === 'completed' &&
    (report.evaluation_verdict === 'pass' || report.evaluation_verdict === 'needs_enhancement') &&
    report.blocking_failures === 0 &&
    report.eligible_for_acceptance === true &&
    report.claim_attribution_status === 'attributed' &&
    report.evidence_admissibility_status === 'passed' &&
    ((report.analyst_disposition === 'accepted' && report.eligible_for_handoff === true) ||
      (purpose === 'comparison' && report.analyst_disposition === 'unreviewed'))
  );
}

const versionFields: (keyof Report)[] = [
  'tool_name',
  'created_at',
  'evaluated_at',
  'evaluation_attempts',
  'evaluation_verdict',
  'review_status',
  'analyst_disposition',
  'claim_attribution_version',
  'evidence_admissibility_version',
];

// Use the online batch read for both actions. A cached detail may predate a disposition change.
export async function loadBriefings(
  api: Pick<SentrySearchAPI, 'getActiveUserId' | 'getReportsBatch'>,
  account: string,
  selected: Report[],
  purpose: Purpose,
): Promise<LibraryBriefing[]> {
  const ids = selected.map((report) => report.id);
  if (
    !account ||
    account !== api.getActiveUserId() ||
    ids.length !== (purpose === 'comparison' ? 2 : 1) ||
    new Set(ids).size !== ids.length ||
    !selected.every((report) => canBrief(report, purpose))
  ) {
    throw new Error('Invalid briefing selection');
  }
  const batch = await api.getReportsBatch(ids, true);
  if (account !== api.getActiveUserId() || batch.length !== ids.length) {
    throw new Error('Briefing selection unavailable');
  }
  return selected.map((summary) => {
    const detail = batch.find(({ id }) => id === summary.id);
    if (
      !detail ||
      !canBrief(detail, purpose) ||
      versionFields.some((key) => detail[key] !== summary[key])
    ) {
      throw new Error('Report changed');
    }
    const briefing = buildReportBriefing(detail);
    if (
      !briefing.judgments.length ||
      briefing.findings.some(
        (finding) =>
          !finding.evidence.length || finding.evidence.some(({ url }) => !getSafeExternalUrl(url)),
      )
    ) {
      throw new Error('No reliable briefing available');
    }
    const { id, tool_name, created_at, analyst_disposition, evaluation_verdict } = detail;
    return { id, tool_name, created_at, analyst_disposition, evaluation_verdict, briefing };
  });
}
