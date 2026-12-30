import type {
  FailedCheckRemediation,
  ReportDetail,
  SourceLeadEntry,
  SourceLeadsResponse,
} from './api-contracts';
import { SOURCE_LEADS_SCHEMA_VERSION } from './schema-versions';

export const SOURCE_LEADS_SCHEMA_NAME = 'sentrysearch.source_leads';
export { SOURCE_LEADS_SCHEMA_VERSION };

export const SOURCE_LEADS_EPISTEMIC_NOTICE =
  'Claims-free discovery package: contains canonical source URLs and deterministic gate-remediation guidance only. Unverified model narrative and extracted claims are intentionally omitted.';

export const FALLBACK_REMEDIATION_HINT =
  'Verify this section directly against the primary vendor advisory and independent telemetry sources listed below before operational use.';

const MAX_TITLE_LENGTH = 200;
const MAX_ACCESS_DATE_LENGTH = 64;

const CANONICAL_EVIDENCE_ROLES = new Set([
  'operational',
  'context_only',
  'excluded_non_operational',
  'direct_evidence',
  'general_practice',
  'primary',
  'secondary',
  'supporting',
  'reference',
]);

const EXACT_REMEDIATION_HINTS: Record<string, string> = {
  authoritative_sources:
    'Confirm findings directly against primary vendor advisories, NVD/CISA records, or firsthand incident reports from the discovery links below.',
  evidence_boundaries:
    'Exclude non-operational, tabletop, or reserved-documentation sources and corroborate any operational claim using an admitted primary source.',
  query_specificity:
    'Broaden target investigation queries across vendor advisories, affected-version notes, telemetry observables, and defensive guidance.',
  source_recency_diversity:
    'Cross-check publication dates and corroborate single-source reporting with independent vendor and defender telemetry advisories.',
  technical_specificity:
    'Verify exact execution architecture, affected product versions, and technical root cause directly in the primary vendor advisory or technical analysis.',
  factual_grounding:
    'Audit technical claims line-by-line against primary source snapshots before reusing them in briefings or engineering tickets.',
  environment_precision:
    'Confirm exact affected software versions, operating systems, patches, and prerequisite configurations directly from vendor release notes.',
  operational_utility:
    'Extract concrete configuration, patch, and telemetry requirements directly from primary advisories before operational handoff.',
  protocol_specificity:
    'Validate transport protocols, ports, and request/response structures from packet captures or firsthand technical write-ups rather than narrative summaries.',
  observable_accuracy:
    'Verify protocol observables and distinguish confirmed verbatim telemetry from inferred or summarized behavior before writing network rules.',
  beaconing_detail:
    'Confirm traffic cadence, jitter, or ordinary communication baselines from primary telemetry reports before setting anomaly thresholds.',
  c2_detection_guidance:
    'Validate network monitoring logic against benign enterprise baselines and primary protocol references before deploying alerting.',
  ioc_validity:
    'Strip documentation-only, private, or malformed indicators and confirm any operational IOC verbatim against an admitted primary source.',
  behavioral_specificity:
    'Anchor behavioral detection rules to exact parent-child process trees, verbatim command patterns, and benign-corpus false-positive tests.',
  indicator_context:
    'Document the operational role, collection surface, and expected benign collisions for each candidate indicator before deployment.',
  detection_actionability:
    'Validate detection predicates locally against realistic benign enterprise logs before promoting rules to production monitoring.',
  'detection.direct_source_citation':
    'Confirm every detection claim against an admitted primary source link before promoting it into hunting queries or alerting.',
  attribution_discipline:
    'Treat actor and campaign links as unverified until corroborated by independent primary reporting with explicit confidence calibration.',
  risk_justification:
    'Verify exploitation status, exposure scope, and operational impact directly against authoritative advisories such as vendor bulletins and KEV/EPSS feeds.',
  campaign_timeframes:
    'Confirm first-observed, disclosure, and active-exploitation dates directly from primary advisory timelines.',
  ttp_linkage:
    'Map techniques only from directly observed telemetry documented in primary incident reports rather than extrapolated playbooks.',
  artifact_specificity:
    'Confirm exact file paths, registry keys, and event log IDs verbatim in firsthand forensic analyses before building collection scripts.',
  artifact_context:
    'Verify what each host or network artifact proves versus benign administrative activity before drawing incident conclusions.',
  artifact_breadth:
    'Review host, log, and network evidence surfaces in primary incident reports to ensure collection covers the full attack path.',
  actionable_mitigations:
    'Verify vendor patches, workarounds, and hardening steps directly in the official security bulletin before issuing change guidance.',
  ir_soundness:
    'Review containment and eradication steps against environment-specific change controls and primary vendor remediation guidance.',
  prioritization:
    'Sequence remediation actions using verified exposure, patch availability, and confirmed exploitation evidence from primary sources.',
  procedural_and_technical_balance:
    'Pair verified technical mitigations with documented containment, verification, and rollback procedures before execution.',
  'evidence.no_documentation_ip':
    'Remove RFC 5737 / RFC 3849 documentation-only IP indicators and verify any network observables against admitted operational telemetry.',
  'evidence.operational_source_purpose':
    'Replace excluded training, tabletop, or non-operational sources with admitted primary threat intelligence advisories before operational use.',
  'evidence.admissibility_blocked':
    'Resolve deterministic evidence-admissibility blockers by excluding non-operational sources and invalid indicators, then verify directly against primary advisories.',
  'evidence.admissibility_unassessed':
    'Re-generate or audit this record through deterministic evidence-admissibility checks before trusting extracted claims or indicators.',
  'source.training-scenario':
    'Discard training, tabletop, or fictional scenario sources and pivot to admitted primary vendor or incident-response advisories.',
  'source.reserved-example-host':
    'Discard reserved example domains (such as example.com or localhost) and locate authoritative operational sources for the target.',
  'source.special-use-reference':
    'Treat special-use address RFCs and registries as background reference only, not threat-specific operational evidence.',
  'source.intent-unverified':
    'Open and inspect the canonical source URL directly because snapshot content could not be captured for automated verification.',
  'indicator.ip-documentation':
    'Remove documentation-only IP ranges (TEST-NET / 2001:db8::/32) from indicator lists; never block documentation addresses in production controls.',
  'indicator.ip-private-context':
    'Remove RFC 1918 / ULA private network addresses from external blocklists unless scoped to internal incident-specific telemetry.',
  'indicator.ip-special-use':
    'Remove IANA special-use network addresses from indicator exports and verify external infrastructure directly in primary telemetry.',
  'indicator.ip-invalid':
    'Discard malformed indicator values and extract exact observables directly from primary advisories or local telemetry.',
  'consistency.timeline':
    'Reconcile conflicting disclosure, publication, and observed-activity dates directly against the primary vendor advisory timeline.',
  'consistency.technical_claims':
    'Resolve contradictory technical details across sections by verifying exact product behavior in primary documentation.',
  'consistency.terminology':
    'Standardize conflicting software names, CVE identifiers, and technical terms against authoritative vendor and NVD records.',
  'consistency.evidence_boundaries':
    'Audit cross-section claims to ensure non-operational or unverified context is not presented as direct operational evidence.',
  'consistency.cross_section_conflict':
    'Resolve recorded cross-section conflicts directly against primary sources before recording an analyst acceptance disposition.',
  'evaluation.legacy_likert':
    'Re-run binary criterion evaluation (without repeating web research) to upgrade this legacy 0-5 scored record to deterministic gate checks.',
  'evaluation.failed':
    'Retry quality evaluation to obtain binary criterion gate results before relying on narrative findings.',
  'evaluation.unrecorded':
    'Run binary criterion evaluation on this completed record before assessing operational reuse eligibility.',
  'evaluation.pending':
    'Wait for the active binary criterion evaluation run to finish before evaluating handoff eligibility.',
  section_evaluation_unavailable:
    'Re-run evaluation or manually verify this unevaluated section directly against the canonical discovery sources listed below.',
};

const CATEGORY_REMEDIATION_RULES: Array<[string[], string]> = [
  [
    ['citation', 'attribution', 'source_id', 'unattributed'],
    'Verify claim-to-source attribution directly against the canonical discovery URLs below before operational reuse.',
  ],
  [
    ['version', 'scope', 'environment', 'dependency', 'os_'],
    'Confirm exact affected versions, platforms, and prerequisite scope directly in the primary vendor advisory.',
  ],
  [
    ['ioc', 'indicator', 'observable', 'detect', 'sigma', 'kql', 'yara', 'artifact'],
    'Verify detection observables verbatim in primary sources and test candidate logic locally against benign enterprise baselines.',
  ],
  [
    ['conflict', 'consisten', 'timeline', 'contradict'],
    'Reconcile cross-section timeline and technical conflicts directly against primary advisory records before operational use.',
  ],
  [
    ['admissib', 'documentation', 'training', 'reserved', 'domain_safety', 'evidence'],
    'Audit source admissibility and exclude non-operational or reserved-range material before trusting downstream findings.',
  ],
  [
    ['legacy', 'likert', 'evaluat', 'unrecorded', 'unavailable'],
    'Run or retry binary criterion evaluation to obtain complete gate checks before operational handoff.',
  ],
];

function cleanPlainText(value: unknown, maxLength: number): string {
  if (typeof value !== 'string') return '';
  const cleaned = value.replace(/[\x00-\x1f\x7f]+/g, ' ').replace(/\s+/g, ' ').trim();
  if (cleaned.length > maxLength) {
    return `${cleaned.slice(0, maxLength - 3).trimEnd()}...`;
  }
  return cleaned;
}

export function getRemediationHintForCheck(checkIdOrLabel: string): string {
  // An address needs the same advice whether it stands alone or is a URL's host.
  const normalized = cleanPlainText(checkIdOrLabel, 120)
    .toLowerCase()
    .replace('indicator.url-host-ip-', 'indicator.ip-');
  if (!normalized) {
    return FALLBACK_REMEDIATION_HINT;
  }

  if (EXACT_REMEDIATION_HINTS[normalized]) {
    return EXACT_REMEDIATION_HINTS[normalized];
  }

  const dotIndex = normalized.lastIndexOf('.');
  if (dotIndex !== -1) {
    const suffix = normalized.slice(dotIndex + 1);
    if (EXACT_REMEDIATION_HINTS[suffix]) {
      return EXACT_REMEDIATION_HINTS[suffix];
    }
  }

  for (const [keywords, hint] of CATEGORY_REMEDIATION_RULES) {
    if (keywords.some((keyword) => normalized.includes(keyword))) {
      return hint;
    }
  }

  return FALLBACK_REMEDIATION_HINT;
}

function canonicalHttpUrl(rawUrl: string): { url: string; hostname: string } | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    const protocol = parsed.protocol.toLowerCase();
    if (protocol !== 'http:' && protocol !== 'https:') return null;
    const hostname = parsed.hostname.replace(/\.+$/, '').toLowerCase();
    if (!hostname) return null;
    parsed.hash = '';
    return {
      url: parsed.toString(),
      hostname,
    };
  } catch {
    return null;
  }
}

function sanitizeDomain(rawDomain: unknown, fallbackHost: string): string {
  if (typeof rawDomain === 'string') {
    const candidate = rawDomain.trim().replace(/\.+$/, '').toLowerCase();
    if (
      candidate
      && !candidate.includes('://')
      && !candidate.includes('/')
      && !/\s/.test(candidate)
    ) {
      return candidate;
    }
  }
  return fallbackHost;
}

function sanitizeEvidenceRole(rawRole: unknown): string | null {
  if (typeof rawRole !== 'string') return null;
  const normalized = rawRole.trim().toLowerCase();
  return CANONICAL_EVIDENCE_ROLES.has(normalized) ? normalized : null;
}

export function extractClaimsFreeSourcesFromReport(report: ReportDetail): SourceLeadEntry[] {
  const seen = new Set<string>();
  const leads: SourceLeadEntry[] = [];

  for (const source of report.web_sources ?? []) {
    if (!source || typeof source.url !== 'string') continue;
    const parsed = canonicalHttpUrl(source.url);
    if (!parsed) continue;
    if (seen.has(parsed.url)) continue;
    seen.add(parsed.url);

    const domain = sanitizeDomain(source.domain, parsed.hostname);
    const title = cleanPlainText(source.title, MAX_TITLE_LENGTH) || domain;
    const accessDate = cleanPlainText(source.access_date, MAX_ACCESS_DATE_LENGTH) || null;
    const evidenceRole = sanitizeEvidenceRole(source.evidence_purpose);

    leads.push({
      url: parsed.url,
      title,
      domain,
      access_date: accessDate,
      evidence_role: evidenceRole,
    });
  }

  return leads;
}

export function buildFailedCheckRemediationsFromReport(
  report: ReportDetail,
): FailedCheckRemediation[] {
  const items: FailedCheckRemediation[] = [];
  const seen = new Set<string>();

  const add = (checkId: string, section: string, severity: 'blocking' | 'advisory') => {
    const cleanId = cleanPlainText(checkId, 80) || 'unknown_check';
    const cleanSection = cleanPlainText(section, 64) || 'general';
    const key = `${cleanId.toLowerCase()}::${cleanSection.toLowerCase()}`;
    if (seen.has(key)) return;
    seen.add(key);
    items.push({
      check_id: cleanId,
      section: cleanSection,
      severity,
      remediation_hint: getRemediationHintForCheck(cleanId),
    });
  };

  const assessment = report.quality_assessment;
  if (assessment && typeof assessment === 'object') {
    const sectionValidations = assessment.section_validations;
    if (sectionValidations && typeof sectionValidations === 'object') {
      for (const [sectionKey, validation] of Object.entries(sectionValidations)) {
        if (!validation || typeof validation !== 'object') continue;
        const sectionName = validation.section || sectionKey;
        if (validation.was_evaluated === false || validation.verdict === 'unavailable') {
          add('section_evaluation_unavailable', sectionName, 'advisory');
        }
        if (Array.isArray(validation.checks)) {
          for (const check of validation.checks) {
            if (!check || check.passed !== false) continue;
            add(
              check.check_id || check.label || 'unknown_check',
              sectionName,
              check.severity === 'blocking' ? 'blocking' : 'advisory',
            );
          }
        }
      }
    }

    const consistency = assessment.consistency;
    if (consistency && typeof consistency === 'object') {
      let addedConsistency = false;
      if (consistency.timeline_consistent === false) {
        add('consistency.timeline', 'consistency', 'blocking');
        addedConsistency = true;
      }
      if (consistency.technical_claims_consistent === false) {
        add('consistency.technical_claims', 'consistency', 'blocking');
        addedConsistency = true;
      }
      if (consistency.terminology_consistent === false) {
        add('consistency.terminology', 'consistency', 'blocking');
        addedConsistency = true;
      }
      if (consistency.evidence_boundaries_respected === false) {
        add('consistency.evidence_boundaries', 'consistency', 'blocking');
        addedConsistency = true;
      }
      const hasInconsistencies = Array.isArray(consistency.inconsistencies)
        && consistency.inconsistencies.some((entry) => typeof entry === 'string' && entry.trim().length > 0);
      if (!addedConsistency && (consistency.passed === false || hasInconsistencies)) {
        add('consistency.cross_section_conflict', 'consistency', 'blocking');
      }
    }
  }

  const evidenceStatus = report.evidence_admissibility_status;
  if (evidenceStatus === 'blocked') {
    let addedRule = false;
    const obsList = [
      ...(report.evidence_admissibility?.source_observations ?? []),
      ...(report.evidence_admissibility?.indicator_observations ?? []),
    ];
    for (const obs of obsList) {
      if (obs.disposition === 'excluded' || obs.disposition === 'rejected') {
        if (obs.rule_id) {
          add(obs.rule_id, 'evidenceAdmissibility', 'blocking');
          addedRule = true;
        }
      }
    }
    if (!addedRule) {
      add('evidence.admissibility_blocked', 'evidenceAdmissibility', 'blocking');
    }
  } else if (evidenceStatus === 'unassessed') {
    add('evidence.admissibility_unassessed', 'evidenceAdmissibility', 'blocking');
  }

  if (report.evaluation_verdict === 'legacy_likert') {
    add('evaluation.legacy_likert', 'evaluation', 'advisory');
  } else if (
    report.evaluation_status === 'failed'
    || report.evaluation_status === 'unrecorded'
    || report.evaluation_status === 'pending'
  ) {
    add(`evaluation.${report.evaluation_status}`, 'evaluation', 'blocking');
  }

  return [
    ...items.filter((item) => item.severity === 'blocking'),
    ...items.filter((item) => item.severity !== 'blocking'),
  ];
}

export function buildClientSourceLeadsPackage(report: ReportDetail): SourceLeadsResponse {
  return {
    schema: SOURCE_LEADS_SCHEMA_NAME,
    schema_version: SOURCE_LEADS_SCHEMA_VERSION,
    report_id: report.id,
    target: cleanPlainText(report.tool_name, 255) || 'Unknown target',
    created_at: report.created_at,
    evaluation_status: report.evaluation_status,
    evaluation_verdict: report.evaluation_verdict ?? null,
    review_status: report.review_status,
    eligible_for_handoff: report.eligible_for_handoff === true,
    epistemic_notice: SOURCE_LEADS_EPISTEMIC_NOTICE,
    failed_checks: buildFailedCheckRemediationsFromReport(report),
    sources: extractClaimsFreeSourcesFromReport(report),
  };
}

function escapeMarkdownLinkText(text: string): string {
  return text.replace(/\\/g, '\\\\').replace(/\[/g, '\\[').replace(/\]/g, '\\]');
}

export function renderSourceLeadsMarkdown(pkg: SourceLeadsResponse): string {
  const lines: string[] = [
    `# Source Leads: ${pkg.target}`,
    '',
    `> **Epistemic notice:** ${pkg.epistemic_notice}`,
    '',
    '## Record Metadata',
    '',
    `- **Schema:** \`${pkg.schema}\` (v${pkg.schema_version})`,
    `- **Report ID:** \`${pkg.report_id}\``,
    `- **Target:** ${pkg.target}`,
    `- **Created at:** ${pkg.created_at || 'Unknown'}`,
    `- **Evaluation status:** ${pkg.evaluation_status}`,
    `- **Evaluation verdict:** ${pkg.evaluation_verdict || 'unrecorded'}`,
    `- **Review status:** ${pkg.review_status}`,
    `- **Eligible for handoff:** ${pkg.eligible_for_handoff ? 'Yes' : 'No'}`,
    '',
    '## Gate Remediation Guidance',
    '',
  ];

  if (pkg.failed_checks.length > 0) {
    for (const item of pkg.failed_checks) {
      const badge = item.severity === 'blocking' ? 'BLOCKING' : 'ADVISORY';
      lines.push(`- **[${badge}] \`${item.section}\` / \`${item.check_id}\`:** ${item.remediation_hint}`);
    }
  } else {
    lines.push('No failed gate checks recorded.');
  }

  lines.push('', '## Canonical Discovery Sources', '');

  if (pkg.sources.length > 0) {
    pkg.sources.forEach((source, index) => {
      const label = escapeMarkdownLinkText(source.title);
      const metaParts = [source.domain];
      if (source.access_date) {
        metaParts.push(`accessed ${source.access_date}`);
      }
      if (source.evidence_role) {
        metaParts.push(`role: ${source.evidence_role}`);
      }
      lines.push(`${index + 1}. [${label}](<${source.url}>) — ${metaParts.join(' | ')}`);
    });
  } else {
    lines.push('No canonical discovery sources recorded.');
  }

  return `${lines.join('\n')}\n`;
}
