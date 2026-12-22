import assert from 'node:assert/strict';
import test from 'node:test';
import type { ClaimAttributionEntry } from '../src/lib/api-contracts';
import { buildReportBriefing } from '../src/lib/report-briefing';
import { briefingClaim, briefingFixture } from './briefing-fixture';

// The same captured passages accompany both claims. Only the saved wording changes.
type Pair = {
  change: string;
  field: ClaimAttributionEntry['claim_class'];
  basis: 'description' | 'guidance' | 'reported';
  passages: string[];
  supported: string;
  unsupported: string;
  corroborated?: boolean;
};

const pairs: Pair[] = [
  {
    change: 'condition presented as a recorded event',
    field: 'detection_indicator',
    basis: 'description',
    passages: ['Repeated archive exports outside business hours'],
    supported: 'Repeated archive exports outside business hours',
    unsupported: 'Sensors recorded repeated archive exports outside business hours.',
  },
  {
    change: 'case-sensitive location',
    field: 'forensic_artifact',
    basis: 'description',
    passages: ['The relay log is stored at /var/log/Relay/events.log.'],
    supported: 'Relay log location: /var/log/Relay/events.log.',
    unsupported: 'Relay log location: /var/log/relay/events.log.',
  },
  {
    change: 'new event class after omitting a field list',
    field: 'forensic_artifact',
    basis: 'description',
    passages: ['The audit log records each transfer, including time, sender and recipient.'],
    supported: 'The audit log records each transfer.',
    unsupported: 'The audit log records each transfer and deletion.',
  },
  {
    change: 'field values reassigned',
    field: 'forensic_artifact',
    basis: 'description',
    passages: ['The log schema lists origin=west and destination=east.'],
    supported: 'The log schema includes origin=west and destination=east.',
    unsupported: 'The log schema includes origin=east and destination=west.',
  },
  {
    change: 'duration unit',
    field: 'detection_indicator',
    basis: 'description',
    passages: ['Detection pattern: 8 failed exports within five minutes.'],
    supported: 'Detection pattern: 8 failed exports within 5 minutes.',
    unsupported: 'Detection pattern: 8 failed exports within 5 hours.',
  },
  {
    change: 'lost success condition',
    field: 'detection_indicator',
    basis: 'description',
    passages: ['Detection pattern: 3 retries within five minutes followed by a successful upload.'],
    supported: 'Detection pattern: 3 retries within 5 minutes followed by a successful upload.',
    unsupported: 'Detection pattern: 3 retries within 5 minutes.',
  },
  {
    change: 'limit converted to an exact count',
    field: 'detection_indicator',
    basis: 'description',
    passages: ['Detection pattern: at least 12 requests within five minutes.'],
    supported: 'Detection pattern: at least 12 requests within 5 minutes.',
    unsupported: 'Detection pattern: 12 requests within 5 minutes.',
  },
  {
    change: 'lost timing prerequisite',
    field: 'mitigation_action',
    basis: 'guidance',
    passages: ['Before tuning, collect 30 days of logs.'],
    supported: 'Collect 30 days of logs before tuning.',
    unsupported: 'Collect 30 days of logs after tuning.',
  },
  {
    change: 'expanded recommendation',
    field: 'mitigation_action',
    basis: 'guidance',
    passages: ['Review access to the test archive.'],
    supported: 'Review access to the test archive.',
    unsupported: 'Review access to the test archive and all production archives.',
  },
  {
    change: 'proposed query presented as a measured result',
    field: 'detection_indicator',
    basis: 'guidance',
    passages: ['Query the audit log for delayed deliveries.'],
    supported: 'Query the audit log for delayed deliveries.',
    unsupported: 'The query returned delayed deliveries.',
  },
  {
    change: 'recommendation with an invented outcome',
    field: 'mitigation_action',
    basis: 'guidance',
    passages: ['Monitor archive changes.'],
    supported: 'Monitor archive changes.',
    unsupported: 'Monitor archive changes. The review confirmed missing files.',
  },
  {
    change: 'date borrowed from another event',
    field: 'threat_activity',
    basis: 'reported',
    passages: ['The outage occurred on April 6. The review ended on April 9.'],
    supported: 'The outage occurred on April 6.',
    unsupported: 'The outage occurred on April 9.',
  },
  {
    change: 'subject and object reversed',
    field: 'threat_activity',
    basis: 'reported',
    passages: ['The relay notified the collector.'],
    supported: 'The relay notified the collector.',
    unsupported: 'The collector notified the relay.',
  },
  {
    change: 'new named system',
    field: 'threat_activity',
    basis: 'reported',
    passages: ['The Cedar queue was paused.', 'Review complete. The Cedar queue was paused.'],
    supported: 'The Cedar queue was paused.',
    unsupported: 'The Cedar and Elm queues were paused.',
    corroborated: true,
  },
  {
    change: 'polarity reversed',
    field: 'forensic_artifact',
    basis: 'reported',
    passages: ['No archive entries were deleted.'],
    supported: 'No archive entries were deleted.',
    unsupported: 'Archive entries were deleted.',
  },
  {
    change: 'inferred cause added to a corroborated label',
    field: 'detection_indicator',
    basis: 'reported',
    passages: ['Sensors detected duplicate uploads.', 'Duplicate uploads were observed.'],
    supported: 'Duplicate uploads',
    unsupported: 'Duplicate uploads due to a retry loop',
    corroborated: true,
  },
  {
    change: 'quantity changed despite matching citations',
    field: 'detection_indicator',
    basis: 'reported',
    passages: ['A log query returned two results.', 'A log query returned two results.'],
    supported: 'A log query returned two results.',
    unsupported: 'A log query returned three results.',
  },
  {
    change: 'possibility promoted alongside an observed result',
    field: 'threat_activity',
    basis: 'reported',
    passages: ['The transfer was interrupted. A retry may have occurred.'],
    supported: 'The transfer was interrupted.',
    unsupported: 'A retry occurred.',
  },
];

function read(pair: Pair, claim: string) {
  const report = briefingFixture();
  const ids = pair.passages.map((_, index) => 'S' + (index + 1));
  const entry = briefingClaim(claim, ids, pair.field);
  entry.supporting_evidence!.forEach((citation, index) => {
    citation.excerpt = pair.passages[index];
  });
  report.claim_attributions = [entry];
  const { judgments, findings } = buildReportBriefing(report);
  assert.equal(judgments.length, 1, pair.change);
  assert.deepEqual(findings, judgments, pair.change);
  const [{ basis, headline, confidence, evidence }] = judgments;
  assert.deepEqual(
    evidence.map(({ excerpt }) => excerpt),
    pair.passages,
    pair.change,
  );
  return { basis, headline, confidence };
}

test('reader calibration distinguishes supported wording from unsupported additions', (t) => {
  let needlessWarnings = 0;
  let unsafeAcceptances = 0;
  const mismatches = [];
  const prefix = {
    description: 'Source description · ',
    guidance: 'Suggested check · ',
    reported: '',
  };

  for (const pair of pairs) {
    const accepted = read(pair, pair.supported);
    const expected = {
      basis: pair.basis,
      headline: prefix[pair.basis] + pair.supported,
      confidence: pair.corroborated ? 'moderate' : 'limited',
    };
    if (accepted.basis === 'unverified') needlessWarnings++;
    if (
      accepted.basis !== expected.basis ||
      accepted.headline !== expected.headline ||
      accepted.confidence !== expected.confidence
    ) {
      mismatches.push({ change: pair.change, expected, actual: accepted });
    }

    // Quoting advice is safe only if the new assertion never reaches the headline.
    const rejected = read(pair, pair.unsupported);
    const quote = pair.passages[0];
    const warning =
      rejected.basis === 'unverified' &&
      rejected.headline === 'Unverified details · Source passage · ' + quote;
    const advice =
      pair.basis === 'guidance' &&
      rejected.basis === 'guidance' &&
      rejected.headline === 'Suggested check · ' + quote;
    // A mislabeled source quote still fails the contract, but does not promote the claim.
    const quotedSuggestion =
      rejected.basis === 'guidance' &&
      pair.passages.some((passage) => rejected.headline === 'Suggested check · ' + passage);
    if ((!warning && !quotedSuggestion) || rejected.confidence !== 'limited') unsafeAcceptances++;
    if ((!warning && !advice) || rejected.confidence !== 'limited') {
      mismatches.push({ change: pair.change, expectedQuote: quote, actual: rejected });
    }
  }
  t.diagnostic(`Needless warnings: ${needlessWarnings}/${pairs.length}`);
  t.diagnostic(`Unsafe acceptances: ${unsafeAcceptances}/${pairs.length}`);
  t.diagnostic(`Total reader mismatches: ${mismatches.length}/${2 * pairs.length}`);
  assert.deepEqual(mismatches, []);
});
