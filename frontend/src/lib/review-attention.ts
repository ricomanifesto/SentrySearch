import type {
  AnalystDisposition,
  EvidenceAdmissibility,
  EvidenceAdmissibilityStatus,
} from './api-contracts';
import { getRemediationHintForCheck } from './source-leads';
import { EVALUATION_SCHEMA_VERSION } from './schema-versions';

export type ReviewAttentionSummary = {
  headline: string;
  evidenceFindings: string[];
  failedChecks: string[];
  remediationGuidance?: string[];
  conflicts: string[];
  recommendations: string[];
  unverifiedRecommendations: string[];
};

function failedCriterionChecks(assessment: Record<string, unknown>): {
  items: string[];
  checkIds: string[];
  blockingCount: number;
  advisoryCount: number;
} {
  const sections = assessment.section_validations;
  if (!sections || typeof sections !== 'object') {
    return { items: [], checkIds: [], blockingCount: 0, advisoryCount: 0 };
  }
  const blocking: string[] = [];
  const advisory: string[] = [];
  const blockingIds: string[] = [];
  const advisoryIds: string[] = [];
  for (const validation of Object.values(sections as Record<string, unknown>)) {
    if (!validation || typeof validation !== 'object') continue;
    const checks = (validation as Record<string, unknown>).checks;
    if (!Array.isArray(checks)) continue;
    for (const entry of checks) {
      if (!entry || typeof entry !== 'object') continue;
      const check = entry as Record<string, unknown>;
      if (check.passed !== false) continue;
      const severity = check.severity === 'blocking' ? 'blocking' : 'advisory';
      const checkId = typeof check.check_id === 'string' && check.check_id.trim().length > 0
        ? check.check_id.trim()
        : '';
      const label = typeof check.label === 'string' && check.label.trim().length > 0
        ? check.label.trim()
        : checkId || 'Evaluation criterion';
      const finding = typeof check.finding === 'string' ? check.finding.trim() : '';
      const prefix = severity === 'blocking' ? 'Blocking' : 'Advisory';
      const text = finding ? `${prefix} · ${label}: ${finding}` : `${prefix} · ${label}`;
      if (severity === 'blocking') {
        blocking.push(text);
        blockingIds.push(checkId || label);
      } else {
        advisory.push(text);
        advisoryIds.push(checkId || label);
      }
    }
  }
  const deduplicated = [...blocking, ...advisory]
    .filter((value, index, values) => values.indexOf(value) === index)
    .slice(0, 8);
  const deduplicatedIds = [...blockingIds, ...advisoryIds]
    .filter((value, index, values) => values.indexOf(value) === index);
  return {
    items: deduplicated,
    checkIds: deduplicatedIds,
    blockingCount: blocking.length,
    advisoryCount: advisory.length,
  };
}

function buildDeterministicRemediationGuidance(
  failedCheckIds: string[],
  evidenceStatus: EvidenceAdmissibilityStatus,
  evidenceAdmissibility?: EvidenceAdmissibility | null,
  consistency?: Record<string, unknown> | null,
  conflicts: string[] = [],
): string[] {
  const hints: string[] = [];
  const addHint = (checkId: string) => {
    const hint = getRemediationHintForCheck(checkId);
    if (!hints.includes(hint)) {
      hints.push(hint);
    }
  };

  if (evidenceStatus === 'blocked') {
    let addedRule = false;
    const observations = [
      ...(evidenceAdmissibility?.source_observations ?? []),
      ...(evidenceAdmissibility?.indicator_observations ?? []),
    ];
    for (const obs of observations) {
      if ((obs.disposition === 'excluded' || obs.disposition === 'rejected') && obs.rule_id) {
        addHint(obs.rule_id);
        addedRule = true;
      }
    }
    if (!addedRule) {
      addHint('evidence.admissibility_blocked');
    }
  } else if (evidenceStatus === 'unassessed') {
    addHint('evidence.admissibility_unassessed');
  }

  for (const checkId of failedCheckIds) {
    addHint(checkId);
  }

  if (consistency) {
    let addedConsistency = false;
    if (consistency.timeline_consistent === false) {
      addHint('consistency.timeline');
      addedConsistency = true;
    }
    if (consistency.technical_claims_consistent === false) {
      addHint('consistency.technical_claims');
      addedConsistency = true;
    }
    if (consistency.terminology_consistent === false) {
      addHint('consistency.terminology');
      addedConsistency = true;
    }
    if (consistency.evidence_boundaries_respected === false) {
      addHint('consistency.evidence_boundaries');
      addedConsistency = true;
    }
    if (!addedConsistency && (consistency.passed === false || conflicts.length > 0)) {
      addHint('consistency.cross_section_conflict');
    }
  } else if (conflicts.length > 0) {
    addHint('consistency.cross_section_conflict');
  }

  return hints.slice(0, 8);
}

function stringList(value: unknown): string[] {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
    : [];
}

function unverifiedRecommendationList(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((item) => {
    if (!item || typeof item !== 'object') return [];
    const record = item as Record<string, unknown>;
    const recommendation = typeof record.recommendation === 'string' ? record.recommendation.trim() : '';
    const reason = typeof record.reason === 'string' ? record.reason.trim() : '';
    return recommendation ? [`${recommendation}${reason ? ` — ${reason}` : ''}`] : [];
  });
}

function sentenceList(values: string[]): string {
  if (values.length < 2) return values[0] ?? '';
  if (values.length === 2) return `${values[0]} and ${values[1]}`;
  return `${values.slice(0, -1).join(', ')}, and ${values.at(-1)}`;
}

export function getRecordedConflictCount(
  assessment: Record<string, unknown> | null | undefined,
): number {
  if (!assessment?.consistency || typeof assessment.consistency !== 'object') return 0;
  const consistency = assessment.consistency as Record<string, unknown>;
  return stringList(consistency.inconsistencies).length;
}

function resolveConflictHeadline(
  reasons: string[],
  analystDisposition: AnalystDisposition,
  acceptanceEligible: boolean,
): string {
  const summary = sentenceList(reasons);
  switch (analystDisposition) {
    case 'accepted':
      return acceptanceEligible
        ? `An analyst accepted this evaluation vintage with ${summary} still recorded below.`
        : `An earlier analyst acceptance remains in history, but operational reuse is blocked by ${summary}.`;
    case 'rejected':
      return `This evaluation vintage was rejected; ${summary} remain in its audit record.`;
    case 'needs_revision':
      return `Operational reuse remains blocked by ${summary}.`;
    case 'unreviewed':
      return `Operational reuse is blocked by ${summary} until an analyst records a disposition.`;
  }
}

export function getReviewAttentionSummary(
  assessment: Record<string, unknown> | null | undefined,
  sourceCount: number,
  analystDisposition: AnalystDisposition = 'unreviewed',
  evidenceStatus: EvidenceAdmissibilityStatus = 'passed',
  evidenceAdmissibility?: EvidenceAdmissibility | null,
  acceptanceEligible = false,
): ReviewAttentionSummary | null {
  const evidenceFindings = evidenceAdmissibility?.blocking_findings ?? [];
  if (!assessment) {
    if (evidenceStatus !== 'passed') {
      return {
        headline: evidenceStatus === 'blocked'
          ? 'Operational reuse is blocked by deterministic evidence checks.'
          : 'Operational reuse is blocked because evidence admissibility was not assessed.',
        evidenceFindings,
        failedChecks: [],
        remediationGuidance: buildDeterministicRemediationGuidance(
          [],
          evidenceStatus,
          evidenceAdmissibility,
        ),
        conflicts: [],
        recommendations: [],
        unverifiedRecommendations: [],
      };
    }
    return sourceCount > 0
      ? null
      : { headline: 'No structured source evidence is attached.', evidenceFindings: [], failedChecks: [], remediationGuidance: [], conflicts: [], recommendations: [], unverifiedRecommendations: [] };
  }
  const summary = assessment.summary && typeof assessment.summary === 'object'
    ? assessment.summary as Record<string, unknown>
    : {};
  const consistency = assessment.consistency && typeof assessment.consistency === 'object'
    ? assessment.consistency as Record<string, unknown>
    : {};
  const conflicts = stringList(consistency.inconsistencies);
  const {
    items: failedChecks,
    checkIds: failedCheckIds,
    blockingCount: countedBlocking,
    advisoryCount: countedAdvisory,
  } = failedCriterionChecks(assessment);
  const blockingFailures = Number(assessment.blocking_failures ?? summary.blocking_failures ?? countedBlocking ?? 0);
  const advisoryFailures = Number(assessment.advisory_failures ?? summary.advisory_failures ?? countedAdvisory ?? 0);
  const isV2Assessment = assessment.evaluation_schema_version === EVALUATION_SCHEMA_VERSION
    || blockingFailures > 0
    || advisoryFailures > 0
    || failedChecks.length > 0;
  const recommendations = [
    ...stringList(assessment.recommendations),
    ...stringList(consistency.recommendations),
  ].filter((value, index, values) => values.indexOf(value) === index).slice(0, 5);
  const unverifiedRecommendations = unverifiedRecommendationList(
    assessment.unverified_recommendations,
  );
  const failed = Number(summary.failed_sections ?? 0);
  const unavailable = Number(summary.unavailable_sections ?? 0);
  const enhance = Number(summary.enhance_sections ?? 0);
  const reasons = [
    conflicts.length ? `${conflicts.length} cross-section conflict${conflicts.length === 1 ? '' : 's'}` : '',
    blockingFailures ? `${blockingFailures} blocking criterion failure${blockingFailures === 1 ? '' : 's'}` : '',
    advisoryFailures ? `${advisoryFailures} advisory criterion failure${advisoryFailures === 1 ? '' : 's'}` : '',
    !isV2Assessment && failed ? `${failed} failed section${failed === 1 ? '' : 's'}` : '',
    unavailable ? `${unavailable} unavailable section${unavailable === 1 ? '' : 's'}` : '',
    !isV2Assessment && enhance ? `${enhance} section${enhance === 1 ? '' : 's'} marked to enhance` : '',
    sourceCount < 1 ? 'no operational source evidence' : '',
    evidenceStatus === 'blocked' ? `${evidenceFindings.length || 1} deterministic evidence blocker${evidenceFindings.length === 1 ? '' : 's'}` : '',
    evidenceStatus === 'unassessed' ? 'no deterministic evidence-admissibility record' : '',
    unverifiedRecommendations.length
      ? `${unverifiedRecommendations.length} unsupported evaluator suggestion${unverifiedRecommendations.length === 1 ? '' : 's'}`
      : '',
  ].filter(Boolean);
  if (reasons.length === 0) {
    return null;
  }
  const remediationGuidance = buildDeterministicRemediationGuidance(
    failedCheckIds,
    evidenceStatus,
    evidenceAdmissibility,
    consistency,
    conflicts,
  );
  return {
    headline: conflicts.length > 0
      ? resolveConflictHeadline(reasons, analystDisposition, acceptanceEligible)
      : `Analyst review is required: ${sentenceList(reasons)}.`,
    evidenceFindings,
    failedChecks,
    remediationGuidance,
    conflicts,
    recommendations,
    unverifiedRecommendations,
  };
}
