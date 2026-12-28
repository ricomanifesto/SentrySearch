import type { ClaimAttributionEntry, ReportDetail } from './api-contracts';
import { sourceDescriptionReason } from './briefing-descriptions';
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
  basis: 'reported' | 'description' | 'guidance' | 'unverified';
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

type WebSource = ReportDetail['web_sources'][number];
type SourceObservation = NonNullable<ReportDetail['evidence_admissibility']>['source_observations'][number];

interface BriefingEvidenceIndex {
  sourcesById: Map<string, WebSource[]>;
  observationsById: Map<string, SourceObservation[]>;
  rejectedIndicatorFolded: string[];
}

function buildEvidenceIndex(report: ReportDetail): BriefingEvidenceIndex {
  const audit = report.evidence_admissibility!;
  const sourcesById = new Map<string, WebSource[]>();
  for (const source of report.web_sources) {
    const id = source.source_id;
    if (!id) continue;
    const bucket = sourcesById.get(id);
    if (bucket) {
      bucket.push(source);
    } else {
      sourcesById.set(id, [source]);
    }
  }

  const observationsById = new Map<string, SourceObservation[]>();
  for (const observation of audit.source_observations) {
    const id = observation.source_id;
    if (!id) continue;
    const bucket = observationsById.get(id);
    if (bucket) {
      bucket.push(observation);
    } else {
      observationsById.set(id, [observation]);
    }
  }

  const rejectedIndicatorFolded: string[] = [];
  for (const item of audit.indicator_observations) {
    if (item.disposition !== 'admitted' && item.value.trim()) {
      rejectedIndicatorFolded.push(foldedText(item.value));
    }
  }

  return { sourcesById, observationsById, rejectedIndicatorFolded };
}

// Schema 5 verifies the excerpts against the snapshots at ingestion. The reader
// only has the excerpts and stored hashes, so require an intact link for every ID.
function readEvidence(index: BriefingEvidenceIndex, entry: ClaimAttributionEntry): Citation[] {
  const ids = entry.source_ids;
  const supports = entry.supporting_evidence;
  if (
    !supports?.length ||
    supports.length !== ids.length ||
    new Set(ids).size !== ids.length
  ) {
    return [];
  }
  if (index.rejectedIndicatorFolded.length > 0) {
    const foldedClaim = foldedText(entry.claim);
    if (index.rejectedIndicatorFolded.some((value) => foldedClaim.includes(value))) {
      return [];
    }
  }
  const evidence: Citation[] = [];
  for (const [idx, sourceId] of ids.entries()) {
    const support = supports[idx];
    const sources = index.sourcesById.get(sourceId) ?? [];
    const observations = index.observationsById.get(sourceId) ?? [];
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
  const normalized = text
    .replace(/\bMay(?=\s+\d)|(?<=\b(?:[Ii]n|[Dd]uring|\d{1,2})\s)May\b/g, 'MayDate')
    .replace(/n['’]t\b/gi, ' not');
  return normalized.toLowerCase().match(/[\p{L}\p{N}]+(?:[./:_-][\p{L}\p{N}]+)*%?/gu) ?? [];
}

const observer =
  /^(?:(?:for )?detection )?(?:the |a )?(?:we|analysts?|investigators?|researchers?|team|lab|monitoring|logs?|records?|sensors?|systems?|(?:log )?query|collection)(?: reviewed (?:logs|records) and)?$/;
const resultVerb =
  /^(?:observed|recorded|confirmed|detected|documented|reported|identified|found|logged|showed|returned)$/;

const hypothetical =
  /^(?:example|examples|hypothesis|hypothetical|hypothetically|scenarios?|suppose|supposing|imagine|assuming|assume)$/;
const tentative =
  /^(?:if|unless|whenever|would|could|might|may|can|cannot|will|must|shall|possible|possibly|potential|potentially|probable|probably|suspected|likely|unlikely|unconfirmed|unverified|alleged|allegedly|reportedly)$/;

const qualifier =
  /^(?:no|not|never|neither|without|cannot|denied|might|may|could|possible|possibly|suspected|potential|potentially|unconfirmed|unverified|unlikely|likely|alleged|allegedly|reportedly|if|when|whenever|unless|except|before|after|until|only)$/;

// Require a measured unit and the entire scope. A query can contain
// columns or thresholds without showing any results.
function measuredCount(statement: string) {
  const output = statement.match(
    /^(?:(?:the|our|this) )?(?:(?:(?:event|audit|access|security|system|application) )?log (?:contains|shows|reports)|(?:log )?query shows) \d+ (.+)$/i,
  );
  if (!output) return false;
  const count = output[1].match(
    /^(?:(?:failed|successful|blocked|denied|duplicate|completed) )?(?:results?|matches|rows?|events?|entries|alerts?|logins?|sign-ins?|transfers?|requests?|connections?|errors?)(?: (.+))?$/i,
  );
  if (!count) return false;
  if (!count[1]) return true;
  const scope = count[1].match(
    /^(?:(?:on|in) (.+)|(?:from|during) the (.+) (?:incident|outage))$/i,
  );
  if (!scope) return false;
  return /^(?:\d{1,2} )?(?:January|February|March|April|May|June|July|August|September|October|November|December)(?: \d{1,2})?(?:,? \d{4})?$/.test(
    scope[1] ?? scope[2],
  );
}

// An exact quote establishes wording, not occurrence. Look for a completed
// action, a direct result or an explicit state rather than any present verb.
function statesResult(statement: string, alongsideAdvice: boolean) {
  if (terms(statement).some((word) => tentative.test(word) || hypothetical.test(word)))
    return false;
  // Read tense from the main clause only. The displayed statement and all
  // wording comparisons still include the timing clause.
  const main = statement
    .replace(/^(?:when|before|after|until|once|while)\s+[^,]+,\s*/i, '')
    .split(/\b(?:when|before|after|until|once|while)\b/i, 1)[0];
  const timed = main !== statement;
  const words = terms(main);
  for (let i = 1; i < words.length; i++) {
    const word = words[i];
    const next = words[i + 1];
    if (word === 'is' || word === 'are') {
      const state = next === 'not' || next === 'now' ? words[i + 2] : next;
      return (
        !timed &&
        /^(?:present|absent|valid|invalid|enabled|disabled|active|inactive|available|unavailable|intact)$/.test(
          state,
        )
      );
    }
    if (/^(?:was|were|did)$/.test(word)) return Boolean(next);
    if (word === 'has' || word === 'have') return next === 'been' || next?.endsWith('ed');
    if (resultVerb.test(word) && observer.test(words.slice(0, i).join(' '))) return true;
    if (alongsideAdvice) continue;
    if (word === 'contains')
      return (
        !timed &&
        /^(?:the|this) [\w -]+ contains (?:a|an|the) /i.test(statement) &&
        !/\d|\b(?:each|every|default|fields?|columns?|schema|threshold|sample)\b/i.test(statement)
      );
    if (word.endsWith('ed') && (!next || /^(?:on|in|the|an?|each|\d+)$/.test(next))) return true;
  }
  return false;
}

function wordingMatch(claim: string, required: string[], sentence: string) {
  if (assertion(claim) === assertion(sentence)) return 'literal';
  const words = terms(sentence);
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
  // Folded tokens lose case, paths, operators and internal spacing. Use them
  // to identify the observer only. Keep the result text intact.
  const text = assertion(claim);
  const statement = assertion(sentence);
  if (!text || !statement) return;
  const object = text.replace(/^[A-Z](?=[a-z]+ )/, (letter) => letter.toLowerCase());
  if (
    passage.endsWith(' ' + phrase) &&
    (statement.endsWith(' ' + text) || statement.endsWith(' ' + object))
  ) {
    const prefix = words.slice(0, -required.length);
    const verb = prefix.pop();
    // Require an observer, not an adjective as in "a list of recorded events".
    if (verb && resultVerb.test(verb) && observer.test(prefix.join(' '))) return 'match';
  }
  if (statement.startsWith(text + ' ')) {
    const passive = passage
      .slice(phrase.length + 1)
      .match(/^(?:was|were|has been|have been) (\w+)$/);
    if (passive && resultVerb.test(passive[1])) return 'match';
  }
  // Preserve an explicit link between a subject and a result, e.g.
  // "review of the audit confirms logging is enabled".
  const linked = statement.match(
    /^Review of the ([a-z]+) confirms ([a-z]+ (?:is|are|was|were) .+)$/,
  );
  if (linked && linked[1] + ' ' + linked[2] === object) return 'match';
}

// Compare complete, ordered statements. Keep field names, values, bounds and
// paths opaque. These forms can explain a source but never corroborate a result.
const durations = 'zero one two three four five six seven eight nine ten'.split(' ');

function description(statement: string) {
  if (!statement || /[\r\n?]|[.!] /.test(statement)) return;
  const location = statement.match(
    /^(?:The )?([\w -]*\blog) (?:location:|path:|is stored at|is located at) ((?:[A-Za-z]:\\|\/).+)$/i,
  );
  if (location) {
    const [, subject, path] = location;
    const title = subject.replace(/^[a-z](?=[a-z]+ )/, (letter) => letter.toUpperCase());
    return title + ' location: ' + path;
  }
  if (/^(?:The )?[\w -]*\b(?:log|schema|event) (?:includes|contains|lists) /.test(statement)) {
    return statement.replace(/\b(log|schema|event) (?:contains|lists) /, '$1 includes ');
  }
  // A device's behavior is distinct from the result of an actual run.
  // Keep the entire condition, including any leading prerequisite.
  if (
    /^(?:(?:When|Whenever|If|Unless|Before|After) [^,]+, )?[\w -]*\b(?:log|entry|sensor|rule|monitor|service|system|agent|collector|device|detector|application) (?:records|logs|captures|writes|generates|emits|triggers|flags) .+$/i.test(
      statement,
    )
  )
    return statement;
  if (/^(?:(?:Detection|Monitoring) pattern|Indicator|Condition): .+/.test(statement)) {
    if (/["'\x60/\\]/.test(statement)) return statement;
    return statement.replace(
      /\bwithin ([a-z]+) (?=(?:seconds?|minutes?|hours?|days?)\b)/g,
      (whole, word) =>
        durations.includes(word) ? 'within ' + durations.indexOf(word) + ' ' : whole,
    );
  }
  if (
    /^[\w -]+ (?:outside|exceeding|above|below|generating|sending|accessing) .+/.test(statement) &&
    !statesResult(statement, false)
  )
    return statement;
}

// Move only a single introductory timing or assumption clause. Do not
// reorder actions, change the condition or discard surrounding sentences.
function instructionText(text: string) {
  const value = assertion(text);
  if (!value || /[.!?\n;]|\b(?:and|or|unless|if|except|only)\b/i.test(value)) return;
  const prefix = value.match(/^(Before|After|Assuming) ([^,]+), ([a-z]+) ([^,]+)$/);
  if (!prefix)
    return value.replace(
      /^We recommend that (organizations|operators|administrators|teams) /,
      (_, audience: string) => audience[0].toUpperCase() + audience.slice(1) + ' should ',
    );
  const [, when, condition, verb, object] = prefix;
  if (/\b(?:before|after|assuming)\b/i.test(condition + ' ' + object)) return;
  const action = verb[0].toUpperCase() + verb.slice(1);
  return `${action} ${object} ${when.toLowerCase()} ${condition}`;
}

// Even after an audience heading, "Inventory and patch records" can be
// a compound subject. Require a complete action and its object, so a
// following predicate still goes through ordinary contradiction checks.
function inventoryInstruction(sentence: string) {
  const action = sentence
    .trim()
    .match(
      /^(?:(?:teams|operators|administrators|organizations):\s*|please\s+)inventory and (?:[a-z]+ly )?(?:patch|rotate|update|review|verify|secure|remove|replace|disable|monitor) ([a-z -]+)(?:, assuming [^.!?]+)?[.!]?$/i,
    );
  return (
    !!action &&
    /^(?:(?:the|all|your) )?(?:(?:affected|exposed|outdated|vulnerable) )?(?:(?:application|network|service) )?(?:accounts|assets|certificates|credentials|devices|keys|servers|services|systems|tokens|vulnerabilities)$/i.test(
      action[1],
    )
  );
}

function isGuidance(sentence: string) {
  // “Query shows …” uses query as a noun.
  if (/^query /i.test(sentence.trim()) && statementForm(sentence)?.measured) return false;
  const advice =
    /\b(?:should|recommend(?:s|ed|ation|ations)?|suggest(?:s|ed|ion|ions)?|advis(?:e|es|ed)|best practice|sample query|collection guidance|monitoring guidance)\b/i;
  const instruction =
    /^(?:please\s+)?(?:establish|monitor|watch|check|search|query|review|inspect|collect|look for|alert on|enable|consider|verify|correlate|capture|track|filter|create|configure|set up|run (?:a |the )?(?:log )?quer(?:y|ies))\b/i;
  // "Review of the records" and "Query returned..." describe results.
  const result =
    /^review complete[.!]?$|^\w+\s+(?:of|was|is|returned|recorded|showed|confirmed|revealed|found)\b/i;
  // Strip presentation and scope only for classification. The displayed quote
  // keeps the exact text, and a purpose clause alone never implies advice.
  const clause = sentence
    .trim()
    .replace(/^(?:[-*+•‣▪–—]|\d+[.)])\s*/u, '')
    .replace(/^[\p{L}][\p{L} -]{0,48}:\s*(?=\S)/u, '')
    .replace(/^(?:for|to|before|after|assuming)\s+[^,;:]+[,;:]\s*/i, '');
  return (
    advice.test(sentence) ||
    inventoryInstruction(sentence) ||
    (instruction.test(clause) && !result.test(clause))
  );
}

function illustrativePassage(excerpt: string) {
  // An example heading can govern an otherwise affirmative sentence on
  // the next line. It cannot serve as a second witness for the same event.
  return (
    terms(excerpt).some((word) => hypothetical.test(word)) ||
    /\b(?:sample|illustrative|expected|mock|simulated) (?:output|results?|data)\b/i.test(excerpt) ||
    /^(?:if|when|unless|whenever|before|after|once|while)\b[^.!?\n]*[:,]\s*\n/im.test(excerpt)
  );
}

// Keep the whole quoted passage as the evidence unit. A heading and its
// list share context even across newlines. Only an affirmative result for
// this claim can independently support it alongside advice.
function passageBasis(
  claim: string,
  required: string[],
  excerpt: string,
  summary: StatementForm | undefined,
) {
  const example = illustrativePassage(excerpt);
  let advice = false;
  let observed = false;
  let literal = false;
  for (const sentence of excerpt.trim().split(/(?<=[.!?])\s+|\n+/)) {
    if (isGuidance(sentence)) {
      advice = true;
      continue;
    }
    if (/\?|\bwhether\b/i.test(sentence)) continue;
    if (summary?.measured && assertion(sentence) === assertion(claim)) {
      observed = true;
      continue;
    }
    if (summary?.descriptive) {
      const source = statementForm(sentence);
      if (source && source.negative === summary.negative && matchesStatement(summary, source)) {
        if (sentence === excerpt.trim()) return 'description';
        continue;
      }
    }
    const match = wordingMatch(claim, required, sentence);
    if (match === 'qualified') return 'qualified';
    if (match === 'match' && !terms(sentence).some((word) => tentative.test(word))) observed = true;
    if (match === 'literal') literal = true;
  }
  if (!example && (observed || (literal && statesResult(claim, advice)))) return 'reported';
  if (
    literal &&
    !advice &&
    assertion(claim) === assertion(excerpt) &&
    (example ||
      required.some(
        (word) =>
          tentative.test(word) ||
          /^(?:when|after|before|once|until|while|is|are|contains)$/.test(word),
      ) ||
      /\b(?:[a-z]+s|generate|record|send|emit|trigger|write|capture) (?:an?|each|every|the) /i.test(
        claim,
      ))
  )
    return 'description';
  return advice ? 'guidance' : 'unverified';
}

function quotedDescription(entry: ClaimAttributionEntry, excerpt: string) {
  const claim = assertion(entry.claim);
  const source = assertion(excerpt);
  if (!claim || !source || claim.length > 600 || source.length > 600) return;
  // A location introduced by "can be found" still needs the exact path.
  const text = claim + ' ' + source.replace(/\bcan be found (in|at) (?=[\w -]+\\)/, 'located $1 ');
  if (
    /[\r\n.!?;]|\b(?:none|observed|confirmed|recorded)\b/i.test(text) ||
    illustrativePassage(excerpt) ||
    terms(text).some(
      (word) => qualifier.test(word) || tentative.test(word) || hypothetical.test(word),
    )
  )
    return;
  return sourceDescriptionReason(entry.claim_class, claim, source);
}

function assess(entry: ClaimAttributionEntry, evidence: Citation[]): BriefingJudgment {
  const claim = entry.claim.trim();
  const required = terms(claim);
  const summary = statementForm(claim);
  const guidance = new Map<string, string>();
  const caveats = new Map<string, string>();
  const supporting: Citation[] = [];
  const descriptions = new Set<string>();
  for (const item of evidence) {
    const basis = passageBasis(claim, required, item.excerpt, summary);
    if (basis === 'guidance') guidance.set(item.sourceId, item.excerpt);
    if (basis === 'qualified') caveats.set(item.sourceId, item.excerpt);
    if (basis === 'reported') supporting.push(item);
    if (basis === 'description') descriptions.add(item.sourceId);
  }
  const sourceIds = [...new Set(evidence.map((item) => item.sourceId))];
  const common = { claim, claimClass: entry.claim_class, sourceIds, evidence };
  const proposed = isGuidance(claim);
  // Resolve a direct rebuttal before quoting advice or counting corroboration.
  const opposing = proposed || !summary ? [] : opposingSources(summary, evidence);
  if (opposing.length) {
    const ids = new Set(opposing.map(({ sourceId }) => sourceId));
    return {
      ...common,
      basis: supporting.length ? 'reported' : 'unverified',
      headline: supporting.length
        ? claim
        : `Unverified details · Source disputes “${claim}” · ${opposing[0].excerpt}`,
      confidence: 'disputed',
      reason: 'An excerpt contradicts this finding in ' + [...ids].join(', ') + '.',
      action: disputeAction,
    };
  }
  const suggestion = guidance.values().next().value;
  const qualification = caveats.values().next().value;
  if (suggestion && (proposed || (!supporting.length && !qualification))) {
    const rewrite = proposed && !qualification && instructionText(claim);
    return {
      ...common,
      basis: 'guidance',
      headline:
        'Suggested check · ' +
        (rewrite && rewrite === instructionText(suggestion) ? claim : suggestion),
      confidence: 'limited',
      reason: 'Monitoring or collection guidance alone cannot establish that an event occurred.',
      action: 'Check local records and collection coverage before drawing a conclusion.',
    };
  }
  if (!proposed && !supporting.length && !qualification) {
    // Display a condensed summary only for an established match. Otherwise
    // keep the complete passage and never count it as an observation.
    const match = descriptions.size > 0;
    const reason = match
      ? 'The description matches ' +
        [...descriptions].join(', ') +
        '. It does not establish that an event occurred.'
      : evidence.length === 1 && quotedDescription(entry, evidence[0].excerpt);
    if (reason) {
      return {
        ...common,
        basis: 'description',
        headline: 'Source description · ' + (match ? claim : evidence[0].excerpt),
        confidence: 'limited',
        reason,
        action: actions[entry.claim_class],
      };
    }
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
    reason:
      'Reported observation · ' +
      reason +
      (advisoryIds.length ? ' Guidance only in ' + advisoryIds.join(', ') + '.' : ''),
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
function statementForm(text: string) {
  const statement = assertion(text);
  if (!statement) return;
  // Resolve polarity before schema wording. The same complete measurement
  // must match in both directions, including the verb, unit and date.
  const reading = statement.replace(/ (?:does not|doesn['’]t) ([a-z]+) (?=\d)/i, ' $1s ');
  if (measuredCount(reading))
    return {
      key: reading.toLowerCase(),
      negative: reading !== statement,
      descriptive: false,
      measured: true,
    };
  // A negation inside a field value or prerequisite is part of the description.
  const direct = description(statement);
  if (direct) return { key: direct, negative: false, descriptive: true };
  const predicate = statement.replace(
    /^((?:(?:When|Whenever|If|Unless|Before|After) [^,]+, )?[\w -]+\b) (?:does not (record|include|list|contain|log|capture|write|generate|emit|trigger|flag)|excludes) (?!(?:only|just)\b)/,
    (_, subject, verb) => subject + ' ' + (verb ?? 'include') + 's ',
  );
  const positive =
    predicate !== statement && description(predicate)
      ? predicate
      : statement.replace(
          /\b(is|are|was|were|has|have|can|will|did|does|do) not (?!(?:only|just)\b)/,
          '$1 ',
        );
  const summary = positive !== statement ? description(positive) : undefined;
  return { key: summary ?? positive, negative: positive !== statement, descriptive: !!summary };
}

type StatementForm = NonNullable<ReturnType<typeof statementForm>>;

function matchesStatement(claim: StatementForm, source: StatementForm) {
  if (claim.key === source.key) return true;
  // Only a trailing enumeration of fields in an affirmative source may be omitted.
  return (
    claim.descriptive &&
    !source.negative &&
    /^[\w -]*\blog records (?:each|every|all) /.test(source.key) &&
    claim.key ===
      source.key.replace(
        /, including (?:the fields )?[A-Za-z_]\w*(?:, [A-Za-z_]\w*)*,? and [A-Za-z_]\w*$/,
        '',
      )
  );
}

function assertion(text: string) {
  const statement = text.trim().replace(/[.!]$/, '');
  return statement.endsWith('?') ? null : statement;
}

function opposingSources(claim: StatementForm, evidence: Citation[]) {
  return evidence.filter(
    ({ excerpt }) =>
      !(claim.measured && illustrativePassage(excerpt)) &&
      excerpt
        .trim()
        .split(/(?<=[.!?])\s+/)
        .some((sentence) => {
          const source = statementForm(sentence);
          return source && source.negative !== claim.negative && matchesStatement(claim, source);
        }),
  );
}

const disputeAction =
  'Compare the finding with the original passages, dates and scope before relying on it.';

function dispute(item: BriefingJudgment, reason: string) {
  if (item.confidence === 'disputed') return;
  item.confidence = 'disputed';
  item.reason = reason;
  item.action = disputeAction;
}

function flagConflicts(findings: BriefingJudgment[]) {
  const conflicts: ReportBriefing['conflicts'] = [];
  const byClaim = new Map<string, BriefingJudgment[]>();
  for (const item of findings) {
    if (item.basis === 'guidance' || isGuidance(item.claim)) continue;
    const form = statementForm(item.claim);
    if (!form || form.negative) continue;
    const key = claimKey(item.claimClass, form.key);
    const bucket = byClaim.get(key);
    if (bucket) {
      bucket.push(item);
    } else {
      byClaim.set(key, [item]);
    }
  }
  for (const right of findings) {
    if (right.basis === 'guidance' || isGuidance(right.claim)) continue;
    const form = statementForm(right.claim);
    if (!form?.negative) continue;
    for (const left of byClaim.get(claimKey(right.claimClass, form.key)) ?? []) {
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

  const evidenceIndex = buildEvidenceIndex(report);
  const unique = new Map<
    string,
    { entry: ClaimAttributionEntry; passages: Map<string, Citation> }
  >();
  let incomplete = false;
  for (const entry of report.claim_attributions) {
    if (entry.evidence_role !== 'direct_evidence') continue;
    const evidence = readEvidence(evidenceIndex, entry);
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
