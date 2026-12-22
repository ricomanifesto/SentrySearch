import type { ClaimAttributionEntry, ReportDetail } from './api-contracts';
import { getSafeExternalUrl } from '../components/report/report-links';
import { CURRENT_CLAIM_ATTRIBUTION_WIRE_VERSION } from './schema-versions';
import { parseSourceHash } from './source-jump';

type ClaimClass = ClaimAttributionEntry['claim_class'];
type Citation = {
  sourceId: string;
  excerpt: string;
  snapshotSha256: string;
  url: string;
  capturedAt: string | null;
};

export type BriefingJudgment = {
  claim: string;
  claimClass: ClaimClass;
  confidence: 'limited' | 'moderate' | 'disputed';
  reason: string;
  action: string;
  sourceIds: string[];
  evidence: Citation[];
};

export type ReportBriefing = {
  judgments: BriefingJudgment[];
  findings: BriefingJudgment[];
  gaps: string[];
  conflicts: { left: BriefingJudgment; right: BriefingJudgment }[];
  plan: ReturnType<typeof readPlan>;
};

const methods = new Map<string, [string, ClaimClass]>([
  ['threat_profile', ['Threat profile', 'threat_activity']],
  ['dfir', ['Forensic investigation', 'forensic_artifact']],
  ['detection_coverage', ['Detection coverage', 'detection_indicator']],
  ['actor_dossier', ['Actor dossier', 'threat_activity']],
  ['technology_risk', ['Technology risk', 'mitigation_action']],
]);

function readPlan(raw: unknown) {
  if (!raw || typeof raw !== 'object') return null;
  const {
    methodology,
    depth,
    questions,
    coveredFocuses,
    remainingGaps,
    attempts,
    followUpAttempts,
  } = raw as Record<string, unknown>;
  const selected = typeof methodology === 'string' && methods.get(methodology);
  const labels = (value: unknown): value is string[] =>
    Array.isArray(value) && value.every((item) => typeof item === 'string' && item.trim());
  if (
    !selected ||
    typeof depth !== 'string' ||
    !['brief', 'standard', 'deep'].includes(depth) ||
    !labels(questions) ||
    !labels(coveredFocuses) ||
    !labels(remainingGaps) ||
    typeof attempts !== 'number' ||
    !Number.isSafeInteger(attempts) ||
    attempts < 0 ||
    typeof followUpAttempts !== 'number' ||
    !Number.isSafeInteger(followUpAttempts) ||
    followUpAttempts < 0 ||
    followUpAttempts > attempts
  )
    return null;
  const [method, lead] = selected;
  return {
    method,
    lead,
    depth,
    questions,
    coveredFocuses,
    remainingGaps,
    attempts,
    followUpAttempts,
  };
}

export const claimLabels: Record<ClaimClass, string> = {
  threat_activity: 'Threat activity',
  detection_indicator: 'Detection indicators',
  forensic_artifact: 'Forensic artifacts',
  mitigation_action: 'Mitigation',
};
const priorities = Object.keys(claimLabels) as ClaimClass[];
const actions: Record<ClaimClass, string> = {
  threat_activity: 'Check local records for the same behavior before attributing an incident.',
  detection_indicator: 'Compare matches with normal activity before escalating an alert.',
  forensic_artifact: 'Check collection coverage and retention before treating absence as evidence.',
  mitigation_action: 'Verify applicability and test the change in a controlled environment.',
};

// Keep case and internal spacing in paths, identifiers and quoted literals.
function claimKey(type: ClaimClass, text: string) {
  return type + ':' + text.trim();
}

function foldedText(text: string) {
  return text.trim().replace(/\s+/g, ' ').toLowerCase();
}

// Schema 5 verifies the excerpts against the snapshots at ingestion. The reader
// only has the excerpts and stored hashes, so require an intact link for every ID.
function readEvidence(report: ReportDetail, entry: ClaimAttributionEntry): Citation[] {
  const audit = report.evidence_admissibility!;
  const ids = entry.source_ids;
  const supports = entry.supporting_evidence;
  if (
    !supports?.length ||
    supports.length !== ids.length ||
    new Set(ids).size !== ids.length ||
    audit.indicator_observations.some(
      (item) =>
        item.disposition !== 'admitted' &&
        item.value.trim() &&
        foldedText(entry.claim).includes(foldedText(item.value)),
    )
  )
    return [];
  const evidence: Citation[] = [];
  for (const [index, sourceId] of ids.entries()) {
    const support = supports[index];
    const sources = report.web_sources.filter((source) => source.source_id === sourceId);
    const observations = audit.source_observations.filter((item) => item.source_id === sourceId);
    const source = sources[0];
    const observation = observations[0];
    if (
      sources.length !== 1 ||
      observations.length !== 1 ||
      !parseSourceHash('#source-' + sourceId) ||
      support.source_id !== sourceId ||
      !support.excerpt.trim() ||
      !/^[a-f0-9]{64}$/i.test(support.snapshot_sha256) ||
      source.evidence_purpose !== 'operational' ||
      observation.purpose !== 'operational' ||
      source.evidence_disposition !== 'admitted' ||
      observation.disposition !== 'admitted' ||
      source.evidence_snapshot_status !== 'captured' ||
      observation.snapshot_status !== 'captured' ||
      source.evidence_snapshot_sha256 !== support.snapshot_sha256 ||
      observation.snapshot_sha256 !== support.snapshot_sha256 ||
      !getSafeExternalUrl(source.url) ||
      getSafeExternalUrl(source.url) !== getSafeExternalUrl(observation.url)
    )
      return [];
    const url = getSafeExternalUrl(source.evidence_snapshot_final_url ?? source.url);
    if (!url) return [];
    evidence.push({
      sourceId,
      excerpt: support.excerpt,
      snapshotSha256: support.snapshot_sha256,
      url,
      capturedAt: source.evidence_snapshot_captured_at ?? null,
    });
  }
  return evidence;
}

// A passage may link two previously separate groups, for example by sharing
// a domain with one and wording with the other. Join every match before
// counting groups. Keep the original passages intact for conflict review.
function countEvidenceGroups(evidence: Citation[]) {
  const parent = evidence.map((_, i) => i);
  const firstSeen = new Map<string, number>();
  function root(index: number) {
    while (index !== parent[index]) {
      parent[index] = parent[parent[index]];
      index = parent[index];
    }
    return index;
  }
  for (const [index, item] of evidence.entries()) {
    const domain = new URL(item.url).hostname.replace(/\.$/, '').split('.').slice(-2).join('.');
    const passage = foldedText(item.excerpt)
      .replace(/[^\p{L}\p{N}]+/gu, ' ')
      .trim();
    for (const key of [
      'domain:' + domain,
      'snapshot:' + item.snapshotSha256.toLowerCase(),
      'passage:' + passage,
    ]) {
      const previous = firstSeen.get(key);
      if (previous === undefined) firstSeen.set(key, index);
      else parent[root(index)] = root(previous);
    }
  }
  return new Set(parent.map(root)).size;
}

function assess(entry: ClaimAttributionEntry, evidence: Citation[]): BriefingJudgment {
  const multiple = countEvidenceGroups(evidence) > 1;
  const sourceIds = [...new Set(evidence.map((item) => item.sourceId))];
  return {
    claim: entry.claim.trim(),
    claimClass: entry.claim_class,
    confidence: multiple ? 'moderate' : 'limited',
    reason: multiple
      ? 'Distinct captured passages on different domains support this claim. Editorial independence remains unverified.'
      : sourceIds.length > 1
        ? 'These citations share a domain, snapshot or passage. Treat them as one line of evidence.'
        : 'Only one captured source supports this claim.',
    action: actions[entry.claim_class],
    sourceIds,
    evidence,
  };
}

// Match explicit negation only. Preserve qualifiers, versions, dates and
// subjects verbatim so that similar descriptions don't imply a dispute.
function positiveForm(text: string) {
  return text.replace(
    /\b(is|are|was|were|has|have|can|will|did|does|do) not (?!(?:only|just)\b)/,
    '$1 ',
  );
}

function assertion(text: string) {
  const statement = text.trim().replace(/[.!]$/, '');
  return statement.endsWith('?') ? null : statement;
}

function opposingSources(item: BriefingJudgment) {
  const claim = assertion(item.claim);
  if (!claim) return [];
  const positive = positiveForm(claim);
  return item.evidence
    .filter(({ excerpt }) =>
      excerpt
        .trim()
        .split(/(?<=[.!?])\s+/)
        .some((sentence) => {
          const text = assertion(sentence);
          if (!text) return false;
          return claim === positive
            ? text !== claim && positiveForm(text) === claim
            : text === positive;
        }),
    )
    .map((source) => source.sourceId);
}

function dispute(item: BriefingJudgment, reason: string) {
  if (item.confidence === 'disputed') return;
  item.confidence = 'disputed';
  item.reason = reason;
  item.action =
    'Compare the finding with the original passages, dates and scope before relying on it.';
}

function flagConflicts(findings: BriefingJudgment[]) {
  const conflicts: ReportBriefing['conflicts'] = [];
  const byClaim = new Map<string, BriefingJudgment[]>();
  for (const item of findings) {
    const text = assertion(item.claim);
    if (!text) continue;
    const key = claimKey(item.claimClass, text);
    byClaim.set(key, [...(byClaim.get(key) ?? []), item]);
  }
  for (const item of findings) {
    const ids = [...new Set(opposingSources(item))];
    if (ids.length) dispute(item, 'An excerpt contradicts this finding in ' + ids.join(', ') + '.');
  }
  for (const right of findings) {
    const text = assertion(right.claim);
    if (!text) continue;
    const positive = positiveForm(text);
    if (positive === text) continue;
    for (const left of byClaim.get(claimKey(right.claimClass, positive)) ?? []) {
      conflicts.push({ left, right });
      for (const item of [left, right]) {
        dispute(item, 'Another cited finding states the opposite under the same wording.');
      }
    }
  }
  return conflicts;
}

export function buildReportBriefing(report: ReportDetail): ReportBriefing {
  const plan = readPlan(report.threat_data?.researchPlan);
  const gaps = (plan?.remainingGaps ?? []).map((label) => 'Research gap · ' + label);
  if (!report.eligible_for_handoff)
    gaps.push('Handoff is unavailable for this report. Review the saved checks and disposition.');
  const audit = report.evidence_admissibility;
  if (
    (report.status && report.status !== 'completed') ||
    report.claim_attribution_status !== 'attributed' ||
    report.claim_attribution_version !== CURRENT_CLAIM_ATTRIBUTION_WIRE_VERSION ||
    report.evidence_admissibility_status !== 'passed' ||
    audit?.status !== 'passed' ||
    audit.blocking_findings.length
  ) {
    gaps.unshift(
      'A briefing requires captured claim evidence and a passed evidence check. Refer to the saved narrative and source record.',
    );
    return { plan, gaps, judgments: [], findings: [], conflicts: [] };
  }

  const unique = new Map<
    string,
    { entry: ClaimAttributionEntry; passages: Map<string, Citation> }
  >();
  let incomplete = false;
  for (const entry of report.claim_attributions) {
    if (entry.evidence_role !== 'direct_evidence') continue;
    const evidence = readEvidence(report, entry);
    if (!entry.claim.trim() || !evidence.length || !priorities.includes(entry.claim_class)) {
      incomplete = true;
      continue;
    }
    const key = claimKey(entry.claim_class, entry.claim);
    const group = unique.get(key) ?? { entry, passages: new Map<string, Citation>() };
    // A single snapshot can contain several passages, including a direct rebuttal.
    for (const item of evidence) {
      group.passages.set(item.sourceId + ':' + item.excerpt, item);
    }
    unique.set(key, group);
  }
  const findings = [...unique.values()].map(({ entry, passages }) =>
    assess(entry, [...passages.values()]),
  );
  const conflicts = flagConflicts(findings);
  if (incomplete)
    gaps.push('Some claims lack complete, admissible snapshot links and were omitted.');
  const order = { disputed: 0, moderate: 1, limited: 2 };
  const ranked = plan
    ? [plan.lead, ...priorities.filter((type) => type !== plan.lead)]
    : priorities;
  const groups = ranked.map((type) =>
    findings
      .filter((item) => item.claimClass === type)
      .sort((a, b) => order[a.confidence] - order[b.confidence]),
  );
  const missing = ranked.filter((_, i) => groups[i].length === 0);
  if (missing.length)
    gaps.push(
      'No directly supported findings for ' +
        missing.map((type) => claimLabels[type].toLowerCase()).join(', ') +
        '.',
    );
  const judgments = groups
    .flatMap((group) => group.slice(0, 1))
    .concat(groups.flatMap((group) => group.slice(1)))
    .slice(0, 7);
  return { plan, gaps, judgments, findings, conflicts };
}
