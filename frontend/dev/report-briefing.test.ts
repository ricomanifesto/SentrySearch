import assert from 'node:assert/strict';
import test from 'node:test';

import { buildReportBriefing } from '../src/lib/report-briefing';
import { SAMPLE_REPORT } from '../src/lib/sample-report';
import { briefingClaim, briefingFixture } from './briefing-fixture';

test('leads with supported activity, balances the review, and preserves every citation', () => {
  const report = briefingFixture();
  const original = structuredClone(report);
  const { judgments, findings } = buildReportBriefing(report);
  assert.deepEqual(report, original);
  assert.equal(judgments.length, 4);
  assert.equal(findings.length, 4);
  assert.equal(judgments[0].claimClass, 'threat_activity');
  assert.equal(judgments[0].confidence, 'moderate');
  assert.match(judgments[0].reason, /independence.*unverified/i);
  assert.deepEqual(judgments[0].sourceIds, ['S1', 'S2']);
  assert.equal(
    judgments[0].evidence[1].excerpt,
    report.claim_attributions[1].supporting_evidence![1].excerpt,
  );
  assert.equal(judgments[0].evidence[1].snapshotSha256, '2'.repeat(64));
  assert.equal(judgments[0].evidence[1].url, report.web_sources[1].url);
  assert.equal(judgments[1].confidence, 'limited');
  assert.equal(new Set(judgments.map((j) => j.action)).size, 4);
});

test('does not pad sparse records, invent capture dates, or infer handoff readiness', () => {
  const report = briefingFixture();
  report.eligible_for_handoff = false;
  report.claim_attributions = [report.claim_attributions[0]];
  const { judgments, gaps } = buildReportBriefing(report);
  assert.equal(judgments.length, 1);
  assert.equal(judgments[0].evidence[0].capturedAt, null);
  assert.match(gaps.join(' '), /handoff/i);
  assert.match(gaps.join(' '), /activity/i);
  assert.equal(buildReportBriefing(SAMPLE_REPORT).judgments.length, 0);
});

test('a failed evidence check excludes the claim even when another citation is valid', () => {
  for (const mode of [
    'legacy',
    'unassessed',
    'empty',
    'hash',
    'duplicate',
    'unsafe',
    'excluded',
    'unknown',
    'role',
    'observation',
    'partial',
    'blocked',
    'context',
    'failed',
  ]) {
    const report = briefingFixture();
    report.claim_attributions = [report.claim_attributions[1]];
    const claim = report.claim_attributions[0];
    const source = report.web_sources[1];
    const audit = report.evidence_admissibility!;
    switch (mode) {
      case 'legacy':
        report.claim_attribution_status = 'legacy';
        break;
      case 'unassessed':
        report.evidence_admissibility_status = 'unassessed';
        break;
      case 'empty':
        claim.supporting_evidence![1].excerpt = ' ';
        break;
      case 'hash':
        source.evidence_snapshot_sha256 = '0'.repeat(64);
        break;
      case 'duplicate':
        report.web_sources.push(source);
        break;
      case 'unsafe':
        source.url = 'javascript:void(0)';
        break;
      case 'excluded':
        source.evidence_disposition = 'excluded';
        break;
      case 'unknown':
        claim.source_ids[1] = 'S8';
        break;
      case 'role':
        claim.evidence_role = 'general_practice';
        break;
      case 'observation':
        audit.source_observations[1].purpose = 'context_only';
        break;
      case 'partial':
        claim.supporting_evidence!.pop();
        break;
      case 'blocked':
        audit.status = 'blocked';
        break;
      case 'context':
        audit.indicator_observations.push({
          claim_field: 'paths',
          claim_index: 0,
          value: 'timestamped audit log',
          disposition: 'context_required',
          reason: 'local context',
          rule_id: 'fixture',
        });
        break;
      case 'failed':
        report.status = 'failed';
        break;
    }
    const result = buildReportBriefing(report);
    assert.equal(result.findings.length, 0, mode);
    assert.ok(result.gaps.length, mode);
  }
});

test('single publisher, shared snapshot, copied excerpt and shared redirect cannot raise confidence', () => {
  for (const mode of ['publisher', 'hash', 'excerpt', 'redirect']) {
    const report = briefingFixture();
    const entry = briefingClaim('The archive contains a log.', [
      'S1',
      mode === 'publisher' ? 'S3' : 'S2',
    ]);
    report.claim_attributions = [entry];
    const supports = entry.supporting_evidence!;
    if (mode === 'hash') {
      report.evidence_admissibility!.source_observations[1].snapshot_sha256 =
        report.web_sources[1].evidence_snapshot_sha256 =
        supports[1].snapshot_sha256 =
          supports[0].snapshot_sha256;
    }
    if (mode === 'excerpt') supports[1].excerpt = supports[0].excerpt.toUpperCase();
    if (mode === 'redirect')
      report.web_sources[1].evidence_snapshot_final_url = report.web_sources[0].url;
    const result = buildReportBriefing(report);
    assert.equal(result.judgments[0].confidence, 'limited', mode);
    assert.deepEqual(result.judgments[0].sourceIds, entry.source_ids);
  }
});

test('flags only opposing statements with matching class and scope, pairing evidence on both sides', () => {
  const report = briefingFixture();
  report.claim_attributions = [
    briefingClaim('Export logging is enabled in v1.', ['S1', 'S2']),
    briefingClaim('Export logging is not enabled in v1.', ['S3']),
    briefingClaim('Export logging is not enabled in v2.', ['S2']),
    briefingClaim('Export logging is enabled in v2.', ['S1'], 'forensic_artifact'),
  ];
  const { conflicts, findings } = buildReportBriefing(report);
  assert.equal(conflicts.length, 1);
  assert.deepEqual(conflicts[0].left.sourceIds, ['S1', 'S2']);
  assert.deepEqual(conflicts[0].right.sourceIds, ['S3']);
  assert.equal(conflicts[0].left.confidence, 'disputed');
  assert.equal(conflicts[0].right.confidence, 'disputed');
  assert.equal(findings.filter((j) => j.confidence === 'limited').length, 2);
});

test('preserves one judgment per distinct claim, balancing scarce classes ahead of repeats', () => {
  const report = briefingFixture();
  report.claim_attributions.unshift(
    ...Array.from({ length: 11 }, (_, i) => briefingClaim('Event ' + i + ' was logged.')),
  );
  report.claim_attributions.push(report.claim_attributions[0]);
  const { judgments, findings } = buildReportBriefing(report);
  assert.equal(judgments.length, 7);
  assert.equal(findings.length, 15);
  assert.equal(new Set(judgments.slice(0, 4).map((j) => j.claimClass)).size, 4);
});

test('retains only supported research plans and distinguishes search gaps from evidence gaps', () => {
  const report = briefingFixture();
  const plan = {
    methodology: 'dfir',
    depth: 'deep',
    questions: ['What was logged?'],
    coveredFocuses: ['Activity'],
    remainingGaps: ['Detection'],
    attempts: 3,
    followUpAttempts: 1,
  };
  report.threat_data = { researchPlan: plan };
  assert.equal(buildReportBriefing(report).plan?.questions[0], plan.questions[0]);
  assert.match(buildReportBriefing(report).gaps.join(' '), /Detection/);
  report.threat_data = { researchPlan: { ...plan, questions: [{}] } };
  assert.equal(buildReportBriefing(report).plan, null);
});

test('prioritizes the first relevant judgment for each research method', () => {
  for (const [methodology, first] of Object.entries({
    threat_profile: 'threat_activity',
    actor_dossier: 'threat_activity',
    technology_risk: 'mitigation_action',
    detection_coverage: 'detection_indicator',
    dfir: 'forensic_artifact',
  })) {
    const report = briefingFixture();
    report.threat_data = {
      researchPlan: {
        methodology,
        depth: 'standard',
        questions: [],
        coveredFocuses: [],
        remainingGaps: [],
        attempts: 5,
        followUpAttempts: 2,
      },
    };
    assert.equal(buildReportBriefing(report).judgments[0].claimClass, first);
  }
});

test('case-sensitive paths and quoted identifiers keep their own citations and confidence', () => {
  for (const [first, second] of [
    ['/var/log/Audit', '/var/log/audit'],
    ['"RecordKey"', '"recordKey"'],
    ['"Audit  Log"', '"Audit Log"'],
  ]) {
    const report = briefingFixture();
    report.claim_attributions = [
      briefingClaim(first + ' is present.', ['S1']),
      briefingClaim(second + ' is present.', ['S2']),
    ];
    report.claim_attributions[1].supporting_evidence![0].excerpt = 'Found ' + second;
    const { findings } = buildReportBriefing(report);
    assert.deepEqual(
      findings.map(({ claim, sourceIds, confidence }) => [claim, sourceIds, confidence]),
      [
        [first + ' is present.', ['S1'], 'limited'],
        [second + ' is present.', ['S2'], 'limited'],
      ],
    );
  }
});

test('negated findings must preserve the exact case of paths and quoted identifiers', () => {
  const report = briefingFixture();
  report.claim_attributions = [
    briefingClaim('/var/log/Audit is present.', ['S1']),
    briefingClaim('/var/log/audit is not present.', ['S2']),
    briefingClaim('The key "ItemID" is enabled.', ['S1']),
    briefingClaim('The key "itemID" is not enabled.', ['S2']),
  ];
  const result = buildReportBriefing(report);
  assert.equal(result.conflicts.length, 0);
  assert.ok(result.findings.every((item) => item.confidence === 'limited'));
});

test('punctuation at either edge cannot turn a copied excerpt into separate support', () => {
  const report = briefingFixture();
  const entry = briefingClaim('The archive contains a log.', ['S1', 'S2']);
  report.claim_attributions = [entry];
  for (const copy of ['The archive contains a log', '“The archive contains a log.”']) {
    entry.supporting_evidence![1].excerpt = copy;
    const [finding] = buildReportBriefing(report).findings;
    assert.equal(finding.confidence, 'limited');
    assert.deepEqual(finding.sourceIds, ['S1', 'S2']);
  }
});

test('an explicitly opposing excerpt disputes one claim and retains both source links', () => {
  for (const [claim, opposite] of [
    ['Export logging is enabled.', 'Export logging is not enabled.'],
    ['Export logging is not enabled.', 'Export logging is enabled.'],
  ]) {
    const report = briefingFixture();
    const entry = briefingClaim(claim, ['S1', 'S2']);
    entry.supporting_evidence![1].excerpt = 'Archive review. ' + opposite;
    report.claim_attributions = [entry];
    const { judgments, findings } = buildReportBriefing(report);
    assert.equal(judgments.length, 1);
    assert.equal(findings.length, 1);
    assert.equal(judgments[0].confidence, 'disputed');
    assert.deepEqual(judgments[0].sourceIds, ['S1', 'S2']);
    assert.match(judgments[0].reason, /S2/);
    assert.equal(judgments[0].evidence[1].excerpt, 'Archive review. ' + opposite);
  }
});

test('one opposing passage alone warrants a dispute, preserving versions and scope', () => {
  const report = briefingFixture();
  const entry = briefingClaim('Export logging is enabled in v1.', ['S1']);
  report.claim_attributions = [entry];
  for (const passage of [
    'Export logging is not enabled in v2.',
    'Export logging is not enabled in v1.2.',
    'Export logging is not enabled in v1 on Windows.',
    'Export logging is not only enabled in v1.',
    'Local export logging is not enabled in v1.',
  ]) {
    entry.supporting_evidence![0].excerpt = passage;
    assert.equal(buildReportBriefing(report).judgments[0].confidence, 'limited', passage);
  }
  entry.supporting_evidence![0].excerpt = 'Export logging is not enabled in v1.';
  assert.equal(buildReportBriefing(report).judgments[0].confidence, 'disputed');
});

test('repeated entries preserve every distinct passage and count each source once in either order', () => {
  const report = briefingFixture();
  const claim = 'Export logging is enabled.';
  const opposite = 'Export logging is not enabled.';
  const positive = briefingClaim(claim);
  const negative = briefingClaim(claim);
  negative.supporting_evidence![0].excerpt = opposite;
  for (const entries of [
    [negative, positive, positive],
    [positive, positive, negative],
  ]) {
    report.claim_attributions = entries;
    const { findings } = buildReportBriefing(report);
    assert.equal(findings.length, 1);
    assert.equal(findings[0].confidence, 'disputed');
    assert.deepEqual(findings[0].sourceIds, ['S1']);
    assert.deepEqual(findings[0].evidence.map((item) => item.excerpt).sort(), [claim, opposite]);
  }
});

test('exclamations can dispute an assertion but questions do not', () => {
  const report = briefingFixture();
  const entry = briefingClaim('Export logging is enabled.');
  report.claim_attributions = [entry];
  entry.supporting_evidence![0].excerpt = 'Export logging is not enabled!';
  assert.equal(buildReportBriefing(report).judgments[0].confidence, 'disputed');
  entry.supporting_evidence![0].excerpt = 'Export logging is not enabled?';
  assert.equal(buildReportBriefing(report).judgments[0].confidence, 'limited');
  report.claim_attributions.push(briefingClaim('Export logging is not enabled!', ['S2']));
  assert.equal(buildReportBriefing(report).conflicts.length, 1);
  report.claim_attributions[1].claim = 'Export logging is not enabled?';
  assert.equal(buildReportBriefing(report).conflicts.length, 0);
});

test('linked domains, snapshots and copied passages form one group regardless of input order', () => {
  const report = briefingFixture();
  const claim = 'Export logging is enabled.';
  const a = briefingClaim(claim, ['S1']);
  const b = briefingClaim(claim, ['S1']);
  b.supporting_evidence![0].excerpt = 'The lab confirmed export logging is enabled.';
  const copy = briefingClaim(claim, ['S2']);
  const other = briefingClaim(claim, ['S3']);
  other.supporting_evidence![0].excerpt = 'Review of the export confirms logging is enabled.';
  const third = report.web_sources[2];
  const observation = report.evidence_admissibility!.source_observations[2];
  third.url = observation.url = 'https://third.example/logging';
  third.domain = observation.domain = 'third.example';
  for (const entries of [
    [a, b, copy],
    [b, a, copy],
    [copy, a, b],
    [a, copy, b],
    [b, copy, a],
    [copy, b, a],
  ]) {
    report.claim_attributions = entries;
    const [group] = buildReportBriefing(report).findings;
    assert.equal(group.confidence, 'limited');
    assert.equal(group.evidence.length, 3);
    assert.deepEqual(group.sourceIds.slice().sort(), ['S1', 'S2']);
    report.claim_attributions = [...entries, other];
    const [distinct] = buildReportBriefing(report).findings;
    assert.equal(distinct.confidence, 'moderate');
    assert.equal(distinct.evidence.length, 4);
  }
  // The fourth passage has a different host and different wording, but its
  // snapshot is the one carrying the copy. This joins both ends of the chain.
  third.evidence_snapshot_sha256 =
    observation.snapshot_sha256 =
    other.supporting_evidence![0].snapshot_sha256 =
      copy.supporting_evidence![0].snapshot_sha256;
  report.claim_attributions = [other, b, copy, a];
  const [linked] = buildReportBriefing(report).findings;
  assert.equal(linked.confidence, 'limited');
  assert.equal(linked.evidence.length, 4);
});

test('publisher signals join exact hosted owners to their site without merging unrelated tenants', () => {
  for (const [site, project, expected] of [
    ['docs.firgrove.example', 'firgrove.github.io', 'limited'],
    ['updates.firgrove.example', 'docs.firgrove.github.io', 'limited'],
    ['firgrove.github.io', 'elm.github.io', 'moderate'],
    ['docs.firgrove.example', 'firgrove-news.github.io', 'moderate'],
    ['firgrove.other.example', 'firgrove.github.io', 'moderate'],
    ['docs.firgrove.example', 'firgrove.github.io.other.example', 'moderate'],
  ]) {
    const report = briefingFixture();
    report.claim_attributions = [briefingClaim('A seal was recorded.', ['S1', 'S2'])];
    report.web_sources[0].evidence_snapshot_final_url = 'https://' + site + '/notice';
    report.web_sources[1].evidence_snapshot_final_url = 'https://' + project + '/firgrove';
    const [item] = buildReportBriefing(report).findings;
    assert.equal(item.confidence, expected, project);
    if (expected === 'limited') assert.match(item.reason, /publisher/i);
  }
});

test('guidance alone cannot establish activity, even across two publications', () => {
  for (const guidance of [
    'Monitor the archive for new seals.',
    'Operators should query the logs for new seals.',
    'Collect archive records to check for new seals.',
    'Suggested log query for new seals.',
    'We recommend monitoring archive seals.',
  ]) {
    const report = briefingFixture();
    const entry = briefingClaim('A new seal was observed.', ['S1', 'S2'], 'forensic_artifact');
    entry.supporting_evidence![0].excerpt = guidance;
    entry.supporting_evidence![1].excerpt = 'Archive guide. ' + guidance;
    report.claim_attributions = [entry];
    const [item] = buildReportBriefing(report).judgments;
    assert.equal(item.confidence, 'limited', guidance);
    assert.match(item.reason, /guidance/i);
    assert.match(item.action, /collect|check/i);
  }
});

test('only supporting accounts count when guidance and recorded observations coexist', () => {
  const report = briefingFixture();
  const entry = briefingClaim(
    'Monitoring recorded an archive seal.',
    ['S1', 'S2'],
    'detection_indicator',
  );
  report.claim_attributions = [entry];
  assert.equal(buildReportBriefing(report).judgments[0].confidence, 'moderate');
  const other = entry.supporting_evidence![1];
  other.excerpt = 'Monitor the archive for seals.';
  const [mixed] = buildReportBriefing(report).judgments;
  assert.equal(mixed.confidence, 'limited');
  assert.match(mixed.reason, /guidance.*S2|S2.*guidance/i);
  assert.deepEqual(mixed.sourceIds, ['S1', 'S2']);
  other.excerpt += ' Monitoring recorded an archive seal.';
  assert.equal(buildReportBriefing(report).judgments[0].confidence, 'moderate');
});

test('a suggested check cannot dispute a finding, but a contrary observation still can', () => {
  const report = briefingFixture();
  const observed = briefingClaim('The seal is valid.');
  const other = briefingClaim('The seal is not valid.', ['S2']);
  other.supporting_evidence![0].excerpt = 'Check whether the seal is valid.';
  report.claim_attributions = [observed, other];
  assert.equal(buildReportBriefing(report).conflicts.length, 0);
  observed.supporting_evidence![0].excerpt += ' Monitor for changes. The seal is not valid.';
  assert.equal(buildReportBriefing(report).judgments[0].confidence, 'disputed');
});

test('log queries and collection can describe actual results or suggested actions', () => {
  for (const [claim, expected] of [
    ['A log query returned two results.', 'reported'],
    ['Monitoring confirmed an export.', 'reported'],
    ['Collection recorded two samples.', 'reported'],
    ['Review of the records identified a discrepancy.', 'reported'],
    ['Run a log query for seal changes.', 'guidance'],
    ['Query the logs for new seals.', 'guidance'],
    ['Operators should collect audit logs.', 'guidance'],
    ['Consider monitoring archive activity.', 'guidance'],
  ]) {
    const report = briefingFixture();
    report.claim_attributions = [briefingClaim(claim, ['S1', 'S2'], 'detection_indicator')];
    const [item] = buildReportBriefing(report).judgments;
    assert.equal(item.basis, expected, claim);
    assert.equal(item.confidence, expected === 'reported' ? 'moderate' : 'limited');
  }
});

test('a tentative or negated source cannot verify an unqualified report statement', () => {
  for (const passage of [
    'An archive seal was possibly recorded.',
    'An archive seal was never recorded.',
    'An archive seal was not recorded in the audit.',
    'An archive seal may have been recorded.',
  ]) {
    const report = briefingFixture();
    const claim = briefingClaim('An archive seal was recorded.');
    report.claim_attributions = [claim];
    claim.supporting_evidence![0].excerpt = passage;
    const [item] = buildReportBriefing(report).judgments;
    assert.equal(item.basis, 'unverified', passage);
    assert.ok(item.headline.includes(passage));
  }
});

test('an explicit rebuttal outweighs suggestions in the same passage', () => {
  const report = briefingFixture();
  const item = briefingClaim('The seal is valid.');
  item.supporting_evidence![0].excerpt = 'Monitor the archive. The seal is not valid.';
  report.claim_attributions = [item];
  const [finding] = buildReportBriefing(report).judgments;
  assert.equal(finding.confidence, 'disputed');
  assert.doesNotMatch(finding.headline, /Suggested check/);
  assert.match(finding.headline, /seal is valid/);
});

test('guidance alone leaves an observation gap and ranks after direct evidence', () => {
  const report = briefingFixture();
  const advice = briefingClaim('Monitor archive changes.');
  const record = briefingClaim('The seal was recorded.');
  report.claim_attributions = [advice];
  assert.match(buildReportBriefing(report).gaps.join(' '), /threat activity/i);
  report.claim_attributions.push(record);
  assert.equal(buildReportBriefing(report).judgments[0].claim, record.claim);
});

test('tenant subdomains count once alongside documentation and a separate account', () => {
  const report = briefingFixture();
  const entry = briefingClaim('An archive was sealed.', ['S1', 'S2', 'S3']);
  report.claim_attributions = [entry];
  entry.supporting_evidence![2].excerpt = 'Independent follow-up. An archive was sealed.';
  report.web_sources[0].evidence_snapshot_final_url = 'https://docs.firgrove.example/notice';
  report.web_sources[1].evidence_snapshot_final_url = 'https://project.firgrove.github.io/';
  report.web_sources[2].evidence_snapshot_final_url = 'https://help.firgrove.github.io/';
  assert.equal(buildReportBriefing(report).judgments[0].confidence, 'limited');
  report.web_sources[2].evidence_snapshot_final_url = 'https://help.rowan.github.io/';
  assert.equal(buildReportBriefing(report).judgments[0].confidence, 'moderate');
});

test('negative wording cannot confirm an affirmative statement', () => {
  for (const negative of ["didn't", 'didn’t', 'cannot', 'can’t', "won't", 'do not']) {
    const report = briefingFixture();
    const entry = briefingClaim('The logs confirm the seal.', ['S1', 'S2']);
    report.claim_attributions = [entry];
    for (const support of entry.supporting_evidence!) {
      support.excerpt = 'The logs ' + negative + ' confirm the seal.';
    }
    const [item] = buildReportBriefing(report).judgments;
    assert.notEqual(item.basis, 'reported', negative);
    assert.ok(item.headline.includes(negative));
    assert.notEqual(item.confidence, 'moderate');
  }
});

test('another publication cannot erase a qualification attached to the same wording', () => {
  const report = briefingFixture();
  const entry = briefingClaim('The logs confirm the seal.', ['S1', 'S2']);
  entry.supporting_evidence![1].excerpt = 'The logs cannot confirm the seal.';
  report.claim_attributions = [entry];
  const [item] = buildReportBriefing(report).judgments;
  assert.equal(item.confidence, 'limited');
  assert.match(item.reason, /S2/);
  assert.match(item.headline, /cannot confirm/);
});

test('dates, counts, names and negations must stay together in their source sentence', () => {
  for (const [claim, excerpt] of [
    ['John Smith disclosed the breach.', 'John confirms Smith disclosed the breach.'],
    ['John Smith disclosed the breach.', 'John Taylor and Janet Smith disclosed the breach.'],
    [
      'No archive entries were deleted.',
      'No other errors were found but archive entries were deleted.',
    ],
    ['The breach affected 250 workers.', 'The breach affected 250 sites and 5 workers.'],
    ['The breach occurred on March 7.', 'The breach occurred on March 3 and affected 7 workers.'],
    ['The breach affected 250 workers.', 'The breach affected 1,250 workers.'],
    ['The breach affected 1,250 workers.', 'The breach affected 1 team of 250 workers.'],
    ['The breach affected 250 workers.', 'The breach affected 1\u202f250 workers.'],
    ['The breach occurred on 7 March.', 'The breach occurred on 7 February and ended in March.'],
    [
      'The breach occurred on March 7, 2025.',
      'The breach occurred on March 7, 2024 and was reported in 2025.',
    ],
  ]) {
    const report = briefingFixture();
    const entry = briefingClaim(claim);
    report.claim_attributions = [entry];
    assert.equal(buildReportBriefing(report).judgments[0].basis, 'reported', claim);
    entry.supporting_evidence![0].excerpt = excerpt;
    const [item] = buildReportBriefing(report).judgments;
    assert.equal(item.basis, 'unverified', excerpt);
    assert.ok(item.headline.includes(excerpt));
  }
});

test('list markers and purpose clauses do not turn instructions into independent observations', () => {
  for (const [first, second] of [
    ['• Monitor for failed logins.', '- Collect records of failed logins.'],
    ['For detection, monitor for failed logins.', 'To detect incidents, monitor failed logins.'],
    [
      '1) To detect incidents, query logs for failed logins.',
      '* For detection: monitor failed logins.',
    ],
  ]) {
    const report = briefingFixture();
    const entry = briefingClaim('Failed logins', ['S1', 'S2'], 'detection_indicator');
    const [a, b] = entry.supporting_evidence!;
    report.claim_attributions = [entry];
    a.excerpt = first;
    b.excerpt = second;
    const [item] = buildReportBriefing(report).judgments;
    assert.equal(item.basis, 'guidance', first);
    assert.equal(item.confidence, 'limited');
    assert.equal(item.evidence[0].excerpt, first);
    b.excerpt = '- Monitoring recorded failed logins.';
    const [mixed] = buildReportBriefing(report).judgments;
    assert.equal(mixed.basis, 'reported');
    assert.equal(mixed.confidence, 'limited');
    a.excerpt = 'For detection, analysts reviewed logs and identified failed logins.';
    assert.equal(buildReportBriefing(report).judgments[0].confidence, 'moderate');
  }
});

test('a retained numeric statement cannot drop a unit, scale, currency or bound', () => {
  for (const [claim, excerpt] of [
    ['The loss was $250.', 'The loss was $250 million.'],
    ['The loss was $250.', 'The loss was €250.'],
    ['The loss was $250.', 'The loss was $1\u202f250.'],
    ['The loss was $1,250.', 'The loss was €1,250.'],
    ['The loss was $250.', 'The loss was $250 per worker.'],
    ['250 workers were affected.', 'Fewer than 250 workers were affected.'],
    ['250 workers were affected.', 'At least 250 workers were affected.'],
    ['250 workers were affected.', 'Approximately 250 workers were affected.'],
    ['250 workers were affected.', '≥250 workers were affected.'],
  ]) {
    const report = briefingFixture();
    const entry = briefingClaim(claim, ['S1', 'S2']);
    report.claim_attributions = [entry];
    assert.equal(buildReportBriefing(report).judgments[0].confidence, 'moderate', claim);
    const [first, next] = entry.supporting_evidence!;
    first.excerpt = excerpt;
    next.excerpt = 'Records review. ' + excerpt;
    const [item] = buildReportBriefing(report).judgments;
    assert.equal(item.basis, 'unverified', excerpt);
    assert.equal(item.confidence, 'limited');
    assert.ok(item.headline.includes(excerpt));
  }
});

test('indicator labels require an observed result when embedded in a longer passage', () => {
  const report = briefingFixture();
  const entry = briefingClaim('Failed logins', ['S1', 'S2'], 'detection_indicator');
  report.claim_attributions = [entry];
  const [first, second] = entry.supporting_evidence!;
  for (const [a, b, basis] of [
    [
      'Detection: Monitor for failed logins.',
      'Detection: Collect records of failed logins.',
      'guidance',
    ],
    ['Create alerts for failed logins.', 'Configure alerts for failed logins.', 'guidance'],
    ['Route failed logins to the queue.', 'Send a notice about failed logins.', 'unverified'],
    ['A list of recorded failed logins.', 'Send a digest of observed failed logins.', 'unverified'],
    ['A glossary of failed logins.', 'Scenario involving failed logins.', 'unverified'],
    ['Detection: Logs recorded failed logins.', 'Failed logins were observed.', 'reported'],
  ]) {
    first.excerpt = a;
    second.excerpt = b;
    const [item] = buildReportBriefing(report).judgments;
    assert.equal(item.basis, basis, a);
    assert.equal(item.confidence, basis === 'reported' ? 'moderate' : 'limited', b);
  }
});

test('a label cannot become an observation by splitting a list across sentences or lines', () => {
  for (const [a, b] of [
    [
      'Monitor the following events. Failed logins.',
      'Collect evidence of the following. Failed logins.',
    ],
    [
      'Failed logins. Monitor the following events.',
      'Collect records of these events:\n• Failed logins.',
    ],
    ['Monitor:\nFailed logins.', 'Collect:\n- Failed logins.'],
  ]) {
    const report = briefingFixture();
    const entry = briefingClaim('Failed logins', ['S1', 'S2'], 'detection_indicator');
    report.claim_attributions = [entry];
    const [first, second] = entry.supporting_evidence!;
    first.excerpt = a;
    second.excerpt = b;
    const [advice] = buildReportBriefing(report).judgments;
    assert.equal(advice.basis, 'guidance', a);
    assert.equal(advice.confidence, 'limited');
    assert.ok(advice.headline.includes(a));
    assert.deepEqual(
      advice.evidence.map(({ excerpt }) => excerpt),
      [a, b],
    );

    first.excerpt += '\nLogs recorded failed logins.';
    const [mixed] = buildReportBriefing(report).judgments;
    assert.equal(mixed.basis, 'reported');
    assert.equal(mixed.confidence, 'limited');
    assert.match(mixed.reason, /S2/);
    second.excerpt = 'Failed logins were observed. ' + b;
    assert.equal(buildReportBriefing(report).judgments[0].confidence, 'moderate');
  }
});

test('headings and bare labels without a recorded result remain unverified', () => {
  for (const excerpt of [
    'Failed logins.',
    'Events of interest:\nFailed logins.',
    '### Examples\n- Failed logins.',
    'Logs recorded a backup. Failed logins.',
  ]) {
    const report = briefingFixture();
    const entry = briefingClaim('Failed logins', ['S1'], 'detection_indicator');
    report.claim_attributions = [entry];
    entry.supporting_evidence![0].excerpt = excerpt;
    const [item] = buildReportBriefing(report).judgments;
    assert.equal(item.basis, 'unverified', excerpt);
    assert.ok(item.headline.includes(excerpt));
  }
});

test('modifiers in a list label do not supply the missing observation', () => {
  for (const label of [
    'Failed logins in production',
    'Previously recorded failed logins',
    'Failed logins on servers',
  ]) {
    const report = briefingFixture();
    const entry = briefingClaim(label, ['S1'], 'detection_indicator');
    report.claim_attributions = [entry];
    entry.supporting_evidence![0].excerpt = 'Monitor the following events. ' + label + '.';
    assert.equal(buildReportBriefing(report).judgments[0].basis, 'guidance', label);
    entry.supporting_evidence![0].excerpt += ' Logs recorded ' + label.toLowerCase() + '.';
    assert.equal(buildReportBriefing(report).judgments[0].basis, 'reported', label);
  }
});

test('observations require a full assertion, without an enclosing question or conditional', () => {
  for (const [claim, a, b] of [
    [
      'Failed logins',
      'Determine whether logs recorded failed logins.',
      'Find out whether logs recorded failed logins.',
    ],
    [
      'Failed logins',
      'Imagine logs recorded failed logins.',
      'Example: logs recorded failed logins.',
    ],
    [
      'Failed logins',
      'Failed logins were observed only in a hypothetical example.',
      'Failed logins were observed unless the check failed.',
    ],
    [
      'Export logging is enabled.',
      'Determine whether review of the export confirms logging is enabled.',
      'Hypothesis: review of the export confirms logging is enabled.',
    ],
  ]) {
    const report = briefingFixture();
    const entry = briefingClaim(claim, ['S1', 'S2'], 'detection_indicator');
    report.claim_attributions = [entry];
    const [first, second] = entry.supporting_evidence!;
    first.excerpt = a;
    second.excerpt = b;
    const [item] = buildReportBriefing(report).judgments;
    assert.equal(item.basis, 'unverified', a);
    assert.equal(item.confidence, 'limited', b);
    assert.ok(item.headline.includes(a));
    assert.equal(item.evidence[1].excerpt, b);
  }
});
