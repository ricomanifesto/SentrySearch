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
  // Keep the saved wording for exact comparisons. Only the headline is for display.
  claim: string;
  headline: string;
  basis: 'reported' | 'guidance' | 'unverified';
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

// Hosted projects identify the publisher in the tenant label. Never use a
// substring, page title or path as a publisher signal.
function publisherKey(url: string) {
  const host = new URL(url).hostname.replace(/\.$/, '');
  const labels = host.split('.');
  const hosted = host.endsWith('.github.io');
  const country = /\.(?:co|com|org|net|gov|ac)\.[a-z]{2}$/.test(host);
  return labels.at(hosted || country ? -3 : -2) ?? host;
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
    const passage = foldedText(item.excerpt)
      .replace(/[^\p{L}\p{N}]+/gu, ' ')
      .trim();
    for (const key of [
      'publisher:' + publisherKey(item.url),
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

// A snapshot link authenticates a passage, not every detail of a paraphrase.
// Require one sentence to carry the material terms together, including dates,
// names, quantities and qualifiers. Fall back to the source's own wording.
function terms(text: string) {
  const normalized = text.replace(/\bMay(?=\s+\d)/g, 'MayDate').replace(/n['’]t\b/gi, ' not');
  return normalized.toLowerCase().match(/[\p{L}\p{N}]+(?:[./:_-][\p{L}\p{N}]+)*%?/gu) ?? [];
}

const observer =
  /^(?:(?:for )?detection )?(?:the |a )?(?:we|analysts?|investigators?|researchers?|team|lab|monitoring|logs?|records?|sensors?|systems?|(?:log )?query|collection)(?: reviewed (?:logs|records) and)?$/;
const resultVerb =
  /^(?:observed|recorded|confirmed|detected|documented|reported|identified|found|logged|showed|returned)$/;

// A list item can repeat the exact claim without asserting anything. Require
// a subject followed by a predicate before crediting a literal statement.
function statesResult(words: string[], alongsideAdvice: boolean) {
  return words.some((word, i) => {
    if (i === 0) return false;
    const next = words[i + 1];
    if (/^(?:is|are|was|were|has|have|did|does)$/.test(word)) return Boolean(next);
    if (resultVerb.test(word) && observer.test(words.slice(0, i).join(' '))) return true;
    if (alongsideAdvice) return false;
    if (word.endsWith('ed') && (!next || /^(on|in)$/.test(next))) return true;
    return /(?:ed|s)$/.test(word) && /^(?:the|an?|each|\d+)$/.test(next);
  });
}

function wordingMatch(claim: string, required: string[], sentence: string) {
  if (assertion(claim) === assertion(sentence)) return 'literal';
  const words = terms(sentence);
  const qualifier =
    /^(?:no|not|never|neither|without|cannot|denied|might|may|could|possible|possibly|suspected|potential|potentially|unconfirmed|unverified|unlikely|likely|alleged|allegedly|reportedly|if)$/;
  if (!required.length) return;
  const wanted = new Set(required);
  const caveat = words.some((word) => qualifier.test(word) && !wanted.has(word));
  // Reuse numeric claims only as full source statements. Even a contiguous
  // substring can omit a currency, multiplier, bound or unit of measurement.
  if (caveat || /\p{N}/u.test(claim)) {
    // A loose overlap can lower confidence, never establish a fact.
    const present = new Set(words);
    if (required.every((word) => present.has(word))) return 'qualified';
    return;
  }
  // A label in a longer sentence needs a direct result, even if the text
  // is not a recognized instruction. A heading or example is insufficient.
  const phrase = required.join(' ');
  const passage = words.join(' ');
  if (passage === phrase) return 'literal';
  if (passage.endsWith(' ' + phrase)) {
    const prefix = words.slice(0, -required.length);
    const verb = prefix.pop();
    // Require an observer, not an adjective as in "a list of recorded events".
    if (verb && resultVerb.test(verb) && observer.test(prefix.join(' '))) return 'match';
  }
  if (passage.startsWith(phrase + ' ')) {
    const passive = passage
      .slice(phrase.length + 1)
      .match(/^(?:was|were|has been|have been) (\w+)$/);
    if (passive && resultVerb.test(passive[1])) return 'match';
  }
  // Preserve an explicit link between a subject and a result, e.g.
  // "review of the audit confirms logging is enabled".
  const linked = passage.match(/^review of the ([a-z]+) confirms ([a-z]+ (?:is|are|was|were) .+)$/);
  if (linked && linked[1] + ' ' + linked[2] === phrase) return 'match';
}

function isGuidance(sentence: string) {
  const advice =
    /\b(?:should|recommend(?:s|ed|ation|ations)?|suggest(?:s|ed|ion|ions)?|advis(?:e|es|ed)|best practice|sample query|collection guidance|monitoring guidance)\b/i;
  const instruction =
    /^(?:please\s+)?(?:monitor|watch|check|search|query|review|inspect|collect|look for|alert on|enable|consider|verify|correlate|capture|track|filter|create|configure|set up|run (?:a |the )?(?:log )?quer(?:y|ies))\b/i;
  // "Review of the records" and "Query returned..." describe results.
  const result = /^\w+\s+(?:of|was|is|returned|recorded|showed|confirmed|revealed|found)\b/i;
  // Strip presentation and scope only for classification. The displayed quote
  // keeps the exact text, and a purpose clause alone never implies advice.
  const clause = sentence
    .trim()
    .replace(/^(?:[-*+•‣▪–—]|\d+[.)])\s*/u, '')
    .replace(/^[\p{L}][\p{L} -]{0,48}:\s*(?=\S)/u, '')
    .replace(/^(?:for|to)\s+[^,;:]+[,;:]\s*/i, '');
  return advice.test(sentence) || (instruction.test(clause) && !result.test(clause));
}

// Keep the whole quoted passage as the evidence unit. A heading and its
// list share context even across newlines. Only an affirmative result for
// this claim can independently support it alongside advice.
function passageBasis(claim: string, required: string[], excerpt: string) {
  let advice = false;
  let observed = false;
  let literal = false;
  for (const sentence of excerpt.trim().split(/(?<=[.!?])\s+|\n+/)) {
    if (isGuidance(sentence)) {
      advice = true;
      continue;
    }
    if (/\?|\bwhether\b/i.test(sentence)) continue;
    const match = wordingMatch(claim, required, sentence);
    if (match === 'qualified') return 'qualified';
    if (match === 'match') observed = true;
    if (match === 'literal') literal = true;
  }
  if (observed || (literal && statesResult(required, advice))) return 'reported';
  return advice ? 'guidance' : 'unverified';
}

function assess(entry: ClaimAttributionEntry, evidence: Citation[]): BriefingJudgment {
  const claim = entry.claim.trim();
  const required = terms(claim);
  const guidance = new Map<string, string>();
  const caveats = new Map<string, string>();
  const supporting: Citation[] = [];
  for (const item of evidence) {
    const basis = passageBasis(claim, required, item.excerpt);
    if (basis === 'guidance') guidance.set(item.sourceId, item.excerpt);
    if (basis === 'qualified') caveats.set(item.sourceId, item.excerpt);
    if (basis === 'reported') supporting.push(item);
  }
  const sourceIds = [...new Set(evidence.map((item) => item.sourceId))];
  const common = { claim, claimClass: entry.claim_class, sourceIds, evidence };
  const proposed = isGuidance(claim);
  const suggestion = guidance.values().next().value;
  const qualification = caveats.values().next().value;
  if (suggestion && (proposed || (!supporting.length && !qualification))) {
    return {
      ...common,
      basis: 'guidance',
      headline: 'Suggested check · ' + suggestion,
      confidence: 'limited',
      reason: 'Monitoring or collection guidance alone cannot establish that an event occurred.',
      action: 'Check local records and collection coverage before drawing a conclusion.',
    };
  }
  if (proposed || !supporting.length || qualification)
    return {
      ...common,
      basis: 'unverified',
      headline: 'Unverified details · Source passage · ' + (qualification ?? evidence[0].excerpt),
      confidence: 'limited',
      reason: proposed
        ? 'The report suggests a check. The cited text does not make that recommendation.'
        : qualification
          ? 'Check the qualification or negation in ' + [...caveats.keys()].join(', ') + '.'
          : 'No single passage confirms all the details in the saved wording.',
      action: 'Check the original source for names, dates, quantities and scope.',
    };
  const multiple = countEvidenceGroups(supporting) > 1;
  const supportingIds = new Set(supporting.map((item) => item.sourceId));
  const advisoryIds = [...guidance.keys()].filter((id) => !supportingIds.has(id));
  const reason = multiple
    ? 'Distinct captured passages on different domains support this claim. Editorial independence remains unverified.'
    : supportingIds.size > 1
      ? 'These citations share a publisher signal, snapshot or passage. Treat them as one line of evidence.'
      : 'Only one captured source supports this claim.';
  return {
    ...common,
    basis: 'reported',
    headline: claim,
    confidence: multiple ? 'moderate' : 'limited',
    reason: advisoryIds.length
      ? reason + ' Guidance only in ' + advisoryIds.join(', ') + '.'
      : reason,
    action: actions[entry.claim_class],
  };
}

export function sourceSummaries(findings: BriefingJudgment[]) {
  const excerpts = new Map<string, Set<string>>();
  for (const { evidence } of findings) {
    for (const { sourceId, excerpt } of evidence) {
      const passages = excerpts.get(sourceId) ?? new Set<string>();
      passages.add(excerpt.trim());
      excerpts.set(sourceId, passages);
    }
  }
  const summaries = new Map<string, string>();
  for (const [id, passages] of excerpts) {
    const selected: string[] = [];
    for (const quote of [...passages].sort((a, b) => b.length - a.length)) {
      if (selected.some((previous) => previous.includes(quote))) continue;
      if ([...selected, quote].join(' … ').length <= 600) selected.push(quote);
      if (selected.length === 2) break;
    }
    if (selected.length) summaries.set(id, selected.join(' … '));
  }
  return summaries;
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
    if (item.basis === 'guidance' || isGuidance(item.claim)) continue;
    const text = assertion(item.claim);
    if (!text) continue;
    const key = claimKey(item.claimClass, text);
    byClaim.set(key, [...(byClaim.get(key) ?? []), item]);
  }
  for (const item of findings) {
    if (isGuidance(item.claim)) continue;
    const ids = [...new Set(opposingSources(item))];
    if (ids.length) {
      // An exact rebuttal takes precedence even in a passage that also gives advice.
      if (item.basis !== 'reported') {
        item.basis = 'unverified';
        item.headline = item.claim;
      }
      dispute(item, 'An excerpt contradicts this finding in ' + ids.join(', ') + '.');
    }
  }
  for (const right of findings) {
    if (right.basis === 'guidance' || isGuidance(right.claim)) continue;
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
  const order = (item: BriefingJudgment) => {
    if (item.confidence === 'disputed') return 0;
    if (item.confidence === 'moderate') return 1;
    return item.basis === 'reported' ? 2 : 3;
  };
  const ranked = plan
    ? [plan.lead, ...priorities.filter((type) => type !== plan.lead)]
    : priorities;
  const groups = ranked.map((type) =>
    findings.filter((item) => item.claimClass === type).sort((a, b) => order(a) - order(b)),
  );
  const missing = ranked.filter((_, i) => !groups[i].some((item) => item.basis === 'reported'));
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
