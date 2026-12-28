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
  assert.equal(result.findings.length, 4);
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

test('single-passage descriptions retain their wording without establishing an occurrence', () => {
  for (const [claim, excerpt] of [
    [
      'Archive worker sending requests outside the configured region',
      'Archive worker sending requests outside the configured region',
    ],
    [
      'Archive log location: C:\\Data\\Audit.log',
      'The Archive log is stored at C:\\Data\\Audit.log',
    ],
    [
      'The audit log records each export.',
      'The audit log records each export, including the fields Actor, Region and Result.',
    ],
    [
      'The audit log includes Actor=operator and Result=success.',
      'The audit log contains Actor=operator and Result=success.',
    ],
    [
      'Detection pattern: 12 requests to distinct paths within 5 minutes with status 403 and 200.',
      'Detection pattern: 12 requests to distinct paths within five minutes with status 403 and 200.',
    ],
  ]) {
    const report = briefingFixture();
    const entry = briefingClaim(claim, ['S1', 'S2'], 'detection_indicator');
    report.claim_attributions = [entry];
    for (const support of entry.supporting_evidence!) support.excerpt = excerpt;
    const {
      judgments: [item],
      gaps,
    } = buildReportBriefing(report);
    assert.equal(item.basis, 'description', claim);
    assert.equal(item.headline, 'Source description · ' + claim);
    assert.equal(item.confidence, 'limited');
    assert.match(gaps.join(' '), /detection indicators/i);
    assert.equal(item.evidence[0].excerpt, excerpt);
  }
});

test('a description cannot drop a condition or change literals, paths or roles', () => {
  for (const [claim, excerpt] of [
    [
      'The log records each export.',
      'The log records each export, including Actor only if enabled.',
    ],
    ['The log records each export.', 'The log records each export only after approval.'],
    ['The log includes "Role".', 'The log contains "role".'],
    ['The log includes A=B.', 'The log includes B=A.'],
    ['The log includes A=B.', 'The log includes A!=B.'],
    ['The log is stored at /var/log/A.', 'The log is stored at /var/log/a.'],
    ['Archive log location: /var/log/A', 'Archive log location: /var/log/A if enabled'],
    ['The log lists "User  ID".', 'The log lists "User ID".'],
    ['Detection pattern: 5 or more exports.', 'Detection pattern: 5 exports.'],
    ['Detection pattern: 5 exports.', 'Detection pattern: >5 exports.'],
    ['Worker sending records to Atlas.', 'Atlas sending records to Worker.'],
    ['Worker sending records to Atlas.', 'Example: Worker sending records to Atlas.'],
  ]) {
    const report = briefingFixture();
    const entry = briefingClaim(claim, ['S1'], 'forensic_artifact');
    report.claim_attributions = [entry];
    entry.supporting_evidence![0].excerpt = excerpt;
    const [item] = buildReportBriefing(report).judgments;
    assert.equal(item.basis, 'unverified', excerpt);
    assert.ok(item.headline.includes(excerpt));
  }
});

test('a reordered instruction keeps its timing and uses the passage if the advice changes', () => {
  for (const [claim, excerpt, faithful] of [
    ['Collect a 30-day baseline before tuning.', 'Before tuning, collect a 30-day baseline.', true],
    ['Collect a 30-day baseline after tuning.', 'Before tuning, collect a 30-day baseline.', false],
    ['Collect a baseline before tuning.', 'Before tuning, collect a 30-day baseline.', false],
    ['Before tuning, collect logs.', 'Collect logs before tuning.', true],
    ['Collect logs before tuning.', 'Collect logs before tuning. Only if enabled.', false],
  ] as const) {
    const report = briefingFixture();
    const entry = briefingClaim(claim, ['S1'], 'mitigation_action');
    report.claim_attributions = [entry];
    entry.supporting_evidence![0].excerpt = excerpt;
    const [item] = buildReportBriefing(report).judgments;
    assert.equal(item.basis, 'guidance', excerpt);
    assert.equal(item.headline, 'Suggested check · ' + (faithful ? claim : excerpt));
  }
});

test('an unambiguous assumption can move with a single recommendation', () => {
  const report = briefingFixture();
  const claim = 'Verify the archive immediately assuming a delayed upload.';
  const entry = briefingClaim(claim, ['S1'], 'mitigation_action');
  report.claim_attributions = [entry];
  const source = entry.supporting_evidence![0];
  source.excerpt = 'Assuming a delayed upload, verify the archive immediately.';
  assert.equal(buildReportBriefing(report).judgments[0].headline, 'Suggested check · ' + claim);
  entry.claim = 'Verify the archive immediately.';
  assert.equal(
    buildReportBriefing(report).judgments[0].headline,
    'Suggested check · ' + source.excerpt,
  );
});

test('only an explicit result can raise the confidence of a described condition', () => {
  const report = briefingFixture();
  const entry = briefingClaim(
    'Repeated exports outside normal hours',
    ['S1', 'S2'],
    'detection_indicator',
  );
  report.claim_attributions = [entry];
  const [first, second] = entry.supporting_evidence!;
  second.excerpt = 'Repeated exports outside normal hours were observed.';
  const [mixed] = buildReportBriefing(report).judgments;
  assert.equal(mixed.basis, 'reported');
  assert.equal(mixed.confidence, 'limited');
  first.excerpt = 'Sensors recorded repeated exports outside normal hours.';
  assert.equal(buildReportBriefing(report).judgments[0].confidence, 'moderate');
  first.excerpt = 'Review complete. Repeated exports outside normal hours';
  second.excerpt = 'Sensors recorded a startup.';
  entry.claim += ' on Monday';
  assert.equal(buildReportBriefing(report).judgments[0].basis, 'unverified');
});

test('a recommendation keeps its audience, timing, action and assumption', () => {
  const report = briefingFixture();
  const entry = briefingClaim('', ['S1'], 'mitigation_action');
  report.claim_attributions = [entry];
  const source = entry.supporting_evidence![0];
  source.excerpt = 'Assuming an outage, organizations should verify exports immediately.';
  const claim = 'Organizations should verify exports immediately assuming an outage.';
  entry.claim = claim;
  assert.equal(buildReportBriefing(report).judgments[0].headline, 'Suggested check · ' + claim);
  source.excerpt = 'We recommend that organizations verify exports immediately assuming an outage.';
  for (const text of [
    claim,
    claim.replace('Organizations', 'Operators'),
    claim.replace(' immediately', ''),
    claim.replace(' assuming an outage', ''),
  ]) {
    entry.claim = text;
    const [item] = buildReportBriefing(report).judgments;
    assert.equal(item.basis, 'guidance');
    assert.equal(item.headline, 'Suggested check · ' + (text === claim ? claim : source.excerpt));
  }
});

test('disputes keep unsupported details visibly qualified', () => {
  const report = briefingFixture();
  const entry = briefingClaim(
    'The archive log is stored at /logs/a.',
    ['S1', 'S2'],
    'forensic_artifact',
  );
  report.claim_attributions = [entry];
  const opposite = 'The archive log is not stored at /logs/a.';
  entry.supporting_evidence![1].excerpt = opposite;
  const [item] = buildReportBriefing(report).judgments;
  assert.equal(item.confidence, 'disputed');
  assert.equal(item.basis, 'unverified');
  assert.match(item.headline, /^Unverified details/);
  assert.ok(item.headline.includes(opposite));
});

test('a raw identifier cannot change case inside an observation or a location', () => {
  const report = briefingFixture();
  const entry = briefingClaim('OriginID', ['S1'], 'forensic_artifact');
  report.claim_attributions = [entry];
  const source = entry.supporting_evidence![0];
  source.excerpt = 'Sensors recorded originID.';
  assert.equal(buildReportBriefing(report).judgments[0].basis, 'unverified');
  entry.claim = 'OriginID log location: /logs/a.';
  source.excerpt = 'The originID log is stored at /logs/a.';
  assert.equal(buildReportBriefing(report).judgments[0].basis, 'unverified');
});

test('a direct result and its exact rebuttal remain disputed even with independent citations', () => {
  const report = briefingFixture();
  const entry = briefingClaim('The archive was opened.', ['S1', 'S2', 'S3']);
  report.claim_attributions = [entry];
  entry.supporting_evidence![2].excerpt = 'The archive was not opened.';
  const [item] = buildReportBriefing(report).judgments;
  assert.equal(item.confidence, 'disputed');
  assert.equal(item.basis, 'reported');
  assert.match(item.reason, /contradicts.*S3/);
});

test('a time modifier cannot hide a direct result or shift a second action', () => {
  const report = briefingFixture();
  const result = briefingClaim('The service processed a transfer outside office hours.');
  const instruction = briefingClaim('Collect logs and check access before tuning.');
  instruction.supporting_evidence![0].excerpt = 'Before tuning, collect logs and check access.';
  report.claim_attributions = [result, instruction];
  const [observed, guidance] = buildReportBriefing(report).findings;
  assert.equal(observed.basis, 'reported');
  assert.equal(
    guidance.headline,
    'Suggested check · Before tuning, collect logs and check access.',
  );
});

for (const [summary, support, rebuttal] of [
  [
    'Archive log location: /var/log/A.',
    'The archive log is stored at /var/log/A.',
    'The archive log is not stored at /var/log/A.',
  ],
  [
    'The audit log records each export.',
    'The audit log records each export, including Actor and Result.',
    'The audit log does not record each export.',
  ],
  [
    'The log schema lists Mode=auto.',
    'The log schema includes Mode=auto.',
    'The log schema does not contain Mode=auto.',
  ],
]) {
  test('a rebuttal disputes a supported summary in either citation order · ' + summary, () => {
    for (const excerpts of [
      [support, rebuttal],
      [rebuttal, support],
    ]) {
      const report = briefingFixture();
      const entry = briefingClaim(summary, ['S1', 'S2'], 'forensic_artifact');
      report.claim_attributions = [entry];
      entry.supporting_evidence!.forEach((source, i) => {
        source.excerpt = excerpts[i];
      });
      const [item] = buildReportBriefing(report).judgments;
      assert.equal(item.confidence, 'disputed');
      assert.equal(item.basis, 'unverified');
      assert.ok(item.headline.includes(rebuttal));
      assert.ok(item.reason.includes(entry.source_ids[excerpts.indexOf(rebuttal)]));
    }
  });

  test('opposite descriptions remain comparable in separate claims · ' + summary, () => {
    const report = briefingFixture();
    const affirmative = briefingClaim(summary, ['S1'], 'forensic_artifact');
    affirmative.supporting_evidence![0].excerpt = support;
    const negative = briefingClaim(rebuttal, ['S2'], 'forensic_artifact');
    report.claim_attributions = [negative, affirmative];
    const { findings, conflicts } = buildReportBriefing(report);
    assert.equal(conflicts.length, 1);
    for (const item of findings) {
      assert.equal(item.confidence, 'disputed');
      assert.equal(item.basis, 'description');
    }
  });
}

test('conditional behavior is a description even if its predicate resembles a result', () => {
  for (const statement of [
    'The log records a transfer when backups start.',
    'When backups start, the log records a transfer.',
    'The service generates an alert if the queue fills.',
    'The sensor records a transfer only after approval.',
    'The log records a transfer.',
  ]) {
    const report = briefingFixture();
    const entry = briefingClaim(statement, ['S1', 'S2'], 'forensic_artifact');
    report.claim_attributions = [entry];
    const [item] = buildReportBriefing(report).judgments;
    assert.equal(item.basis, 'description', statement);
    assert.equal(item.confidence, 'limited');
    entry.supporting_evidence![1].excerpt = 'Monitor transfers.';
    assert.equal(buildReportBriefing(report).judgments[0].basis, 'guidance');
  }
});

test('conditions stay attached to support and opposition, and measured results stay distinct', () => {
  const report = briefingFixture();
  const entry = briefingClaim(
    'The log records a transfer when backups start.',
    ['S1', 'S2'],
    'forensic_artifact',
  );
  report.claim_attributions = [entry];
  entry.supporting_evidence![1].excerpt = 'The log does not record a transfer when backups end.';
  const [item] = buildReportBriefing(report).judgments;
  assert.equal(item.basis, 'description');
  assert.equal(item.confidence, 'limited');
  entry.claim = 'The log records a transfer.';
  assert.equal(buildReportBriefing(report).judgments[0].basis, 'unverified');
  entry.claim = 'The log recorded a transfer when backups started.';
  assert.equal(buildReportBriefing(report).judgments[0].basis, 'unverified');
  entry.supporting_evidence![0].excerpt = entry.claim;
  assert.equal(buildReportBriefing(report).judgments[0].basis, 'reported');
});

test('explicit exclusions and negative descriptions retain their polarity in either direction', () => {
  for (const [claim, positive, negative] of [
    [
      'The log schema includes Actor.',
      'The log schema lists Actor.',
      'The log schema excludes Actor.',
    ],
    [
      'The archive log is not stored at /var/log/A.',
      'Archive log location: /var/log/A.',
      'The archive log is not stored at /var/log/A.',
    ],
    [
      'When backups start, the log records a transfer.',
      'When backups start, the log records a transfer.',
      'When backups start, the log does not record a transfer.',
    ],
    [
      'The log records a transfer if the relay is not ready.',
      'The log records a transfer if the relay is not ready.',
      'The log does not record a transfer if the relay is not ready.',
    ],
  ]) {
    const report = briefingFixture();
    const entry = briefingClaim(claim, ['S1', 'S2'], 'forensic_artifact');
    report.claim_attributions = [entry];
    for (const [first, second] of [
      [positive, negative],
      [negative, positive],
    ]) {
      entry.supporting_evidence![0].excerpt = first;
      entry.supporting_evidence![1].excerpt = second;
      const [item] = buildReportBriefing(report).judgments;
      assert.equal(item.confidence, 'disputed', claim);
      assert.equal(item.basis, 'unverified', claim);
    }
  }
});

test('a negated prerequisite or a differently cased field cannot manufacture a dispute', () => {
  for (const [claim, source] of [
    [
      'The log records a transfer if the relay is ready.',
      'The log does not record a transfer if the relay is not ready.',
    ],
    ['The log schema includes Actor.', 'The log schema excludes actor.'],
    ['Archive log location: /var/log/A.', 'The archive log is not stored at /var/log/a.'],
  ]) {
    const report = briefingFixture();
    const entry = briefingClaim(claim, ['S1', 'S2'], 'forensic_artifact');
    report.claim_attributions = [entry];
    entry.supporting_evidence![1].excerpt = source;
    assert.notEqual(buildReportBriefing(report).judgments[0].confidence, 'disputed', claim);
  }
});

test('a second source cannot remove a logging prerequisite', () => {
  for (const prerequisite of ['when backups start', 'only after approval', 'unless disabled']) {
    const report = briefingFixture();
    const entry = briefingClaim('The log records a transfer.', ['S1', 'S2'], 'forensic_artifact');
    report.claim_attributions = [entry];
    entry.supporting_evidence![1].excerpt = 'The log records a transfer ' + prerequisite + '.';
    const [item] = buildReportBriefing(report).judgments;
    assert.equal(item.basis, 'unverified', prerequisite);
    assert.ok(item.headline.includes(prerequisite));
    assert.match(item.reason, /S2/);
  }
});

test('documented behavior stays descriptive across voice, tense and word order', () => {
  for (const text of [
    'A transfer is logged when backups start.',
    'An alert is generated if the queue fills.',
    'If the queue fills, an alert is generated.',
    'Entries are created whenever a transfer starts.',
    'The relays send a notice when the buffer fills.',
    'A receipt is issued for each export.',
    'Rules generate an alert.',
    'The scheduler starts a transfer.',
  ]) {
    const report = briefingFixture();
    report.claim_attributions = [briefingClaim(text, ['S1', 'S2'], 'forensic_artifact')];
    const [item] = buildReportBriefing(report).judgments;
    assert.equal(item.basis, 'description', text);
    assert.equal(item.confidence, 'limited');
    assert.ok(item.headline.includes(text));
  }
});

test('matching a possibility or hypothetical verbatim cannot establish an observation', () => {
  for (const text of [
    'A transfer might have been logged.',
    'The collector can generate a warning.',
    'The backup will have finished by noon.',
    'A retry may have occurred.',
    'A retry was possible.',
    'If a retry occurred, an alert was generated.',
    'Suppose the collector detected a transfer.',
    'In this example, the logs showed a transfer.',
    'A transfer would be logged under normal conditions.',
    'A transfer was logged in a hypothetical scenario.',
  ]) {
    const report = briefingFixture();
    report.claim_attributions = [briefingClaim(text, ['S1', 'S2'], 'detection_indicator')];
    const [item] = buildReportBriefing(report).judgments;
    assert.notEqual(item.basis, 'reported', text);
    assert.equal(item.confidence, 'limited');
    assert.ok(item.headline.includes(text));
  }
});

test('example headings cannot corroborate a real result or supply it to an indicator', () => {
  for (const text of ['A transfer was logged.', 'Duplicate uploads']) {
    const report = briefingFixture();
    const entry = briefingClaim(text, ['S1', 'S2'], 'detection_indicator');
    report.claim_attributions = [entry];
    const [result, example] = entry.supporting_evidence!;
    result.excerpt = text === 'Duplicate uploads' ? 'Sensors detected duplicate uploads.' : text;
    example.excerpt = 'Hypothetical example:\n' + result.excerpt;
    const [mixed] = buildReportBriefing(report).judgments;
    assert.equal(mixed.basis, 'reported');
    assert.equal(mixed.confidence, 'limited');
    result.excerpt = 'Example. ' + result.excerpt;
    assert.notEqual(buildReportBriefing(report).judgments[0].basis, 'reported');
  }
});

test('past results with timing clauses, completed actions and dates still corroborate', () => {
  for (const text of [
    'The relay recorded an export when backups started.',
    'A transfer was logged when backups started.',
    'When backups started, a transfer was logged.',
    'The collector has recorded an export.',
    'Analysts observed a transfer on May 7.',
    'The outage occurred on May 7.',
  ]) {
    const report = briefingFixture();
    report.claim_attributions = [briefingClaim(text, ['S1', 'S2'], 'forensic_artifact')];
    const [item] = buildReportBriefing(report).judgments;
    assert.equal(item.basis, 'reported', text);
    assert.equal(item.confidence, 'moderate', text);
  }
});

test('the prerequisite cannot supply the completed action for a generic result', () => {
  for (const text of [
    'A relay sends a message when enabled.',
    'When configured, the relays send a message.',
    'A receipt appears after the transfer is completed.',
    'When the scan finished, an entry is generated.',
  ]) {
    const report = briefingFixture();
    report.claim_attributions = [briefingClaim(text, ['S1', 'S2'], 'detection_indicator')];
    const [item] = buildReportBriefing(report).judgments;
    assert.equal(item.basis, 'description', text);
    assert.equal(item.confidence, 'limited');
  }
});

test('a conditional heading cannot turn a listed result into an observation', () => {
  const report = briefingFixture();
  const entry = briefingClaim('A transfer was logged.', ['S1', 'S2'], 'forensic_artifact');
  report.claim_attributions = [entry];
  for (const [i, heading] of ['If enabled:', 'When backups start:'].entries())
    entry.supporting_evidence![i].excerpt = heading + '\n' + entry.claim;
  const [item] = buildReportBriefing(report).judgments;
  assert.notEqual(item.basis, 'reported');
  assert.equal(item.confidence, 'limited');
});

for (const text of [
  'The event log contains 3 failed logins from the April 7 incident.',
  'The query shows 3 results.',
  'The audit log shows 2 failed transfers on 7 May.',
  'The log query shows 12 matches in May.',
  'Analysts observed a transfer on 7 May.',
  'Analysts observed a transfer in May.',
]) {
  test('independent accounts preserve a measured result · ' + text, () => {
    const report = briefingFixture();
    report.claim_attributions = [briefingClaim(text, ['S1', 'S2'], 'forensic_artifact')];
    const [item] = buildReportBriefing(report).judgments;
    assert.equal(item.basis, 'reported');
    assert.equal(item.confidence, 'moderate');
  });
}

test('a count cannot turn a limit, field definition or example into a result', () => {
  for (const text of [
    'The query shows 3 results when the queue fills.',
    'The query shows 3 results per page.',
    'The query shows at least 3 results.',
    'The query shows 3 results by default.',
    'The query shows 3 fields.',
    'The query contains 3 fields.',
    'The alert threshold contains 3 failed logins.',
    'The sample query shows 3 results.',
    'The event log contains 3 fields for each incident.',
    'The log contains 3 failed logins in this example.',
    'The event log contains 3 failed logins from the April 7 incident if logging is enabled.',
    'The collector may have observed a transfer in May.',
    'The query may show 3 results on 7 May.',
  ]) {
    const report = briefingFixture();
    report.claim_attributions = [briefingClaim(text, ['S1', 'S2'], 'forensic_artifact')];
    const [item] = buildReportBriefing(report).judgments;
    assert.notEqual(item.basis, 'reported', text);
    assert.equal(item.confidence, 'limited', text);
  }
});

test('illustrative output never corroborates a measured count', () => {
  const report = briefingFixture();
  const entry = briefingClaim('The query shows 3 results.', ['S1', 'S2'], 'forensic_artifact');
  report.claim_attributions = [entry];
  entry.supporting_evidence![1].excerpt = 'Sample output:\n' + entry.claim;
  const [item] = buildReportBriefing(report).judgments;
  assert.equal(item.basis, 'reported');
  assert.equal(item.confidence, 'limited');
  entry.supporting_evidence![0].excerpt = 'The query shows 30 results.';
  assert.notEqual(buildReportBriefing(report).judgments[0].basis, 'reported');
});

test('default contents describe a schema rather than a measured result', () => {
  for (const text of [
    'Each log entry contains timestamps by default.',
    'Every transfer record contains fields for time and destination.',
    'Each row contains a timestamp.',
    'The response contains a field by default.',
    'The file contains a field for each submission.',
  ]) {
    const report = briefingFixture();
    report.claim_attributions = [briefingClaim(text, ['S1', 'S2'], 'forensic_artifact')];
    const [item] = buildReportBriefing(report).judgments;
    assert.notEqual(item.basis, 'reported', text);
    assert.equal(item.confidence, 'limited', text);
  }
});

for (const [subject, verb, count] of [
  ['The query', 'show', '3 results'],
  ['Query', 'show', '8 matches'],
  ['The log', 'show', '3 failed logins'],
  ['The audit log', 'report', '4 errors on 7 May'],
  ['The event log', 'contain', '3 failed logins from the April 7 incident'],
]) {
  const positive = subject + ' ' + verb + 's ' + count + '.';
  const negative = subject + ' does not ' + verb + ' ' + count + '.';
  test('an explicit rebuttal outweighs corroborating measurements · ' + positive, () => {
    const report = briefingFixture();
    for (const [claim, opposite] of [
      [positive, negative],
      [negative, positive],
    ]) {
      const entry = briefingClaim(claim, ['S1', 'S2', 'S3'], 'forensic_artifact');
      report.claim_attributions = [entry];
      const last = entry.supporting_evidence![2];
      last.excerpt = opposite;
      const [item] = buildReportBriefing(report).judgments;
      assert.equal(item.confidence, 'disputed', claim);
      assert.match(item.reason, /contradicts.*S3/);
      last.excerpt = opposite.replace(/\d+/, '19');
      const [different] = buildReportBriefing(report).judgments;
      assert.equal(different.basis, 'reported', claim);
      assert.equal(different.confidence, 'moderate', claim);
    }
    report.claim_attributions = [briefingClaim(negative), briefingClaim(positive, ['S2'])];
    assert.equal(buildReportBriefing(report).conflicts.length, 1);
  });
}

test('measurement disputes preserve the subject, unit, date and conditions', () => {
  const report = briefingFixture();
  const entry = briefingClaim(
    'The log shows 3 failed logins on 7 May.',
    ['S1', 'S2'],
    'forensic_artifact',
  );
  report.claim_attributions = [entry];
  const source = entry.supporting_evidence![1];
  for (const text of [
    'The audit log does not show 3 failed logins on 7 May.',
    'The log does not show 3 failed transfers on 7 May.',
    'The log does not show 3 failed logins on 8 May.',
    'The log does not show 3 failed logins on 7 May if logging is disabled.',
    'The log does not only show 3 failed logins on 7 May.',
    'Example. The log does not show 3 failed logins on 7 May.',
  ]) {
    source.excerpt = text;
    assert.notEqual(buildReportBriefing(report).judgments[0].confidence, 'disputed', text);
  }
  source.excerpt = "The log doesn't show 3 failed logins on 7 May.";
  assert.equal(buildReportBriefing(report).judgments[0].confidence, 'disputed');
});

test('condensed technical descriptions keep the source wording and its limits', async (t) => {
  const path = 'Event Logs\\Cedar Relay\\Worker\\Status';
  const location = 'Cedar Relay worker logs stored in ' + path;
  const events = 'ExportAudit object-level events for ZIP uploads through Relay';
  const schema =
    'North Cedar audit logs record export format types such as archive and delivery methods such as bulk copy.';
  const pattern =
    'a single agent sending a high volume of requests across many distinct API routes in a 9-second window with a high 4xx/5xx error ratio and at least one 2xx success, which is typical of repeated polling that finds a live endpoint.';
  const detailed =
    'A single agent generating a high volume of requests across many distinct API routes within a 9-second window with a high 4xx/5xx error ratio and at least one 2xx success indicating repeated polling.';
  const brief =
    'High-volume requests across many distinct API routes in a 9-second window with elevated error ratios and successful responses, indicating repeated polling.';
  for (const { name, field, excerpt, claim, changes } of [
    {
      name: 'event log channel',
      field: 'forensic_artifact',
      excerpt: 'The data file that logs information can be found in ' + path + '.',
      claim: location,
      changes: [
        location.replace('Status', 'status'),
        location.replace('Cedar', 'Elm'),
        location.replace('stored', 'not stored'),
        location + ' since July 14',
      ],
    },
    {
      name: 'event class with trailing field names',
      field: 'forensic_artifact',
      excerpt:
        'ExportAudit Object-level events for every ZIP upload through Relay: user, upload size, file name',
      claim: events,
      changes: [
        events.replace('ExportAudit', 'ImportAudit'),
        events.replace('ZIP', 'TAR'),
        events.replace('through', 'bypassing'),
        events + ' and retries',
      ],
    },
    {
      name: 'schema examples without asserting vendor identity or field timing',
      field: 'forensic_artifact',
      excerpt:
        'An export appears in Cedar audit logs as a row with ExportFormat set to archive, and later entries carry OriginalDeliveryMethod set to bulk copy.',
      claim: schema,
      changes: [
        schema.replace('Cedar', 'Pine'),
        schema.replace('bulk copy', 'local copy'),
        schema.replace('export format', 'export method'),
        schema.replace('record', 'recorded'),
        schema.replace('archive', 'bulk copy').replace('as bulk copy.', 'as archive.'),
      ],
    },
    {
      name: 'complete request pattern',
      field: 'detection_indicator',
      excerpt: pattern,
      claim: detailed,
      changes: [
        detailed.replace('single agent', 'single account'),
        detailed.replace('at least one', 'exactly one'),
        detailed.replace('2xx', '3xx'),
        detailed.replace('4xx/5xx', '5xx'),
        detailed.replace('indicating', 'confirming'),
        detailed.replace('generating', 'generated'),
      ],
    },
    {
      name: 'abbreviated request pattern',
      field: 'detection_indicator',
      excerpt: pattern,
      claim: brief,
      changes: [
        brief.replace('9-second', '9-hour'),
        brief.replace('9-second', '8-second'),
        brief.replace(' and successful responses', ''),
        brief.replace('many distinct', 'all'),
        brief.replace('repeated polling', 'a data leak'),
        'Analysts observed ' + brief,
      ],
    },
  ] as const) {
    await t.test(name, () => {
      const report = briefingFixture();
      const entry = briefingClaim(claim, ['S1'], field);
      report.claim_attributions = [entry];
      const support = entry.supporting_evidence![0];
      support.excerpt = excerpt;
      const {
        judgments: [item],
        gaps,
      } = buildReportBriefing(report);
      assert.equal(item.basis, 'description');
      assert.equal(item.confidence, 'limited');
      assert.equal(item.headline, 'Source description · ' + excerpt);
      assert.match(item.reason, /does not establish/);
      assert.match(gaps.join(' '), /No directly supported findings/);
      for (const changed of changes) {
        entry.claim = changed;
        assert.equal(buildReportBriefing(report).judgments[0].basis, 'unverified', changed);
      }
      entry.claim = claim;
      for (const altered of ['Only if enabled, ' + excerpt, excerpt + ' Not on July 14.']) {
        support.excerpt = altered;
        assert.equal(buildReportBriefing(report).judgments[0].basis, 'unverified', altered);
      }
    });
  }
});

test('baseline and audience instructions keep the action, timing and assumptions', () => {
  const report = briefingFixture();
  const entry = briefingClaim('', ['S1'], 'mitigation_action');
  report.claim_attributions = [entry];
  const support = entry.supporting_evidence![0];
  support.excerpt = 'Before changing retention, establish a 14-day baseline of archive activity.';
  entry.claim = 'Establish a 14-day baseline of archive activity before changing retention.';
  const [item] = buildReportBriefing(report).judgments;
  assert.equal(item.basis, 'guidance');
  assert.equal(item.headline, 'Suggested check · ' + entry.claim);
  for (const changed of [
    entry.claim.replace('before', 'after'),
    entry.claim.replace('14-day', '30-day'),
    'Operators established a 14-day baseline of archive activity.',
  ]) {
    entry.claim = changed;
    assert.equal(
      buildReportBriefing(report).judgments[0].headline,
      'Suggested check · ' + support.excerpt,
    );
  }

  support.excerpt = 'Teams: inventory and promptly rotate keys, assuming backups can take hours.';
  for (const text of [
    'Teams should inventory and promptly rotate keys assuming slow backups.',
    'Managers should inventory and promptly rotate keys.',
    'The team rotated the keys.',
  ]) {
    entry.claim = text;
    const [advice] = buildReportBriefing(report).judgments;
    assert.equal(advice.basis, 'guidance');
    assert.equal(advice.confidence, 'limited');
    assert.equal(advice.headline, 'Suggested check · ' + support.excerpt);
  }
});

test('source-only matching excludes caveats, altered ownership and added scope', () => {
  const report = briefingFixture();
  const entry = briefingClaim('', ['S1'], 'forensic_artifact');
  report.claim_attributions = [entry];
  const support = entry.supporting_evidence![0];
  const schema =
    'An export appears in Cedar audit logs as a row with ExportFormat set to archive, and later entries carry OriginalDeliveryMethod set to bulk copy.';
  support.excerpt = schema;
  entry.claim =
    'UnknownVendor Cedar audit logs record export formats such as archive and delivery methods such as bulk copy.';
  const [quote] = buildReportBriefing(report).judgments;
  assert.equal(quote.headline, 'Source description · ' + schema);
  assert.doesNotMatch(quote.headline + quote.reason, /UnknownVendor/);
  for (const excerpt of [
    schema.replace('An export', 'An example export'),
    schema.replace('An export', 'A suspected export'),
    schema.replace('An export appears', 'An export cannot appear'),
    schema.replace('An export appears', 'An export does not appear'),
    schema.replace('An export appears', 'An export doesn’t appear'),
    schema.replace('later entries', 'only later entries'),
    schema.replace('later entries', 'entries on May 6'),
    schema.replace('later entries', 'entries on August 6'),
    schema.replace('carry', 'may carry'),
  ]) {
    support.excerpt = excerpt;
    assert.equal(buildReportBriefing(report).judgments[0].basis, 'unverified', excerpt);
  }
  entry.claim = 'FileAudit file-level events for image transfers via Bridge';
  support.excerpt =
    'FileAudit File-level events for each image transfer via Bridge: actor, file size, except drafts';
  assert.equal(buildReportBriefing(report).judgments[0].basis, 'unverified');
});

test('a numeric HTTP pattern retains the operator, response classes and bounds', () => {
  const report = briefingFixture();
  const entry = briefingClaim(
    'High-volume requests across distinct file names in a 3-minute window with high error rates and successful responses, indicating rapid retries.',
    ['S1'],
    'detection_indicator',
  );
  report.claim_attributions = [entry];
  const support = entry.supporting_evidence![0];
  const source =
    'A single worker generating a high volume of requests across distinct file names in a 3-minute window with a high 5xx error rate and at least 2 2xx successes, which is typical of rapid retries.';
  support.excerpt = source;
  assert.equal(buildReportBriefing(report).judgments[0].headline, 'Source description · ' + source);
  for (const excerpt of [
    source.replace('at least 2', 'at most 2'),
    source.replace('at least 2', 'at least 0'),
    source.replace('5xx', '3xx'),
    source.replace('2xx', '1xx'),
    source.replace('3-minute', '2-minute'),
    source.replace('successes', 'successes unless the queue is empty'),
  ]) {
    support.excerpt = excerpt;
    assert.equal(buildReportBriefing(report).judgments[0].basis, 'unverified', excerpt);
  }
});

test('a recorded inventory result remains distinct from an instruction', () => {
  const report = briefingFixture();
  report.claim_attributions = [briefingClaim('Inventory checks were completed on June 6.')];
  assert.equal(buildReportBriefing(report).judgments[0].basis, 'reported');
});

test('source descriptions keep exact channels, field bindings and event scope across phrasing', () => {
  const report = briefingFixture();
  const entry = briefingClaim('', ['S1'], 'forensic_artifact');
  report.claim_attributions = [entry];
  const support = entry.supporting_evidence![0];
  for (const [claim, excerpt] of [
    [
      'Oak router logs located at Channels\\Oak\\Router\\Main',
      'The file logging activity is located at Channels\\Oak\\Router\\Main.',
    ],
    [
      'ChangeFeed row-level events for database updates via Store',
      'ChangeFeed Row-level events for each database update via Store: database name, tenant, owner',
    ],
    [
      'River access logs record client roles such as reader and request modes such as batch.',
      'Records in River access logs include ClientRole = reader, and responses include RequestMode = batch.',
    ],
  ]) {
    entry.claim = claim;
    support.excerpt = excerpt;
    assert.equal(
      buildReportBriefing(report).judgments[0].headline,
      'Source description · ' + excerpt,
    );
  }
  support.excerpt = 'Logs in '.repeat(10000) + support.excerpt;
  assert.equal(buildReportBriefing(report).judgments[0].basis, 'unverified');
});

test('inventory as part of a compound subject preserves reported results and disputes', () => {
  const report = briefingFixture();
  const entry = briefingClaim('', ['S1'], 'forensic_artifact');
  report.claim_attributions = [entry];
  for (const subject of [
    'Inventory and audit logs',
    'Inventory and patch records',
    'Inventory and all backups',
  ]) {
    entry.claim = subject + ' were lost on June 6.';
    const support = entry.supporting_evidence![0];
    support.excerpt = entry.claim.replace('were lost', 'were not lost');
    const [rebuttal] = buildReportBriefing(report).judgments;
    assert.equal(rebuttal.confidence, 'disputed', subject);
    assert.equal(rebuttal.basis, 'unverified');
    support.excerpt = entry.claim;
    const [observation] = buildReportBriefing(report).judgments;
    assert.equal(observation.basis, 'reported', subject);
    assert.equal(observation.headline, entry.claim);
  }
});

test('source descriptions cannot drop a condition or reassign a field to another log', async (t) => {
  const path = 'Channels\\Oak\\Router\\Main';
  const schema = 'Records in River access logs include ClientRole = reader, and ';
  const activity =
    'High-volume requests across distinct routes in a 3-minute window with high error rates and successful responses';
  for (const [name, claim, excerpts] of [
    [
      'channel owner',
      'Oak router logs located at ' + path,
      [
        'The report about log rotation is located at ' + path,
        'The Elm gateway log is located at ' + path,
        'The log file for other systems is stored at ' + path,
      ],
    ],
    [
      'later record owner',
      'River access logs record client roles such as reader and request modes such as batch.',
      [
        'Pine backup logs carry',
        'entries from another session include',
        'responses from Pine carry',
      ].map((prefix) => schema + prefix + ' RequestMode = batch.'),
    ],
    [
      'field exclusion',
      'River access logs record client roles such as reader and request modes such as batch.',
      [
        'later entries lack',
        'responses omit',
        'later entries exclude',
        'records previously carried',
      ].map((prefix) => schema + prefix + ' RequestMode = batch.'),
    ],
    [
      'first field exclusion',
      'River access logs record client roles such as reader and request modes such as batch.',
      ['lack', 'omit', 'exclude'].map(
        (verb) => schema.replace('include', verb) + 'responses include RequestMode = batch.',
      ),
    ],
    [
      'event scope',
      'FileAudit file-level events for image transfers via Bridge',
      [
        'excluding drafts',
        'excluding user',
        'EXCLUDING user',
        'omitting retries',
        'except archived files',
        'during maintenance',
        'restricted to administrators',
      ].map(
        (scope) =>
          'FileAudit File-level events for each image transfer via Bridge: actor, file size, ' +
          scope,
      ),
    ],
    [
      'pattern limitation',
      activity + ', indicating rapid retries.',
      [
        'stopped in 2024',
        'affects one tenant',
        'finds a live endpoint during testing',
        'finds a disabled endpoint',
        'finds a working 2024 path',
        'finds a working restricted path',
      ].map(
        (condition) => activity + ', which is typical of rapid retries that ' + condition + '.',
      ),
    ],
  ] as const) {
    await t.test(name, () => {
      const report = briefingFixture();
      const entry = briefingClaim(
        claim,
        ['S1'],
        name === 'pattern limitation' ? 'detection_indicator' : 'forensic_artifact',
      );
      report.claim_attributions = [entry];
      for (const excerpt of excerpts) {
        entry.supporting_evidence![0].excerpt = excerpt;
        const [item] = buildReportBriefing(report).judgments;
        assert.equal(item.basis, 'unverified', excerpt);
        assert.equal(item.headline, 'Unverified details · Source passage · ' + excerpt);
        assert.equal(item.confidence, 'limited');
      }
    });
  }
});

test('a successful target cannot be dropped from a pattern without another success condition', () => {
  const report = briefingFixture();
  const traffic =
    'High-volume requests across distinct hosts in a 5-minute window with high error rates';
  const entry = briefingClaim(
    traffic + ', indicating repeated polling.',
    ['S1'],
    'detection_indicator',
  );
  entry.supporting_evidence![0].excerpt =
    traffic + ', which is typical of repeated polling that reaches a live endpoint.';
  report.claim_attributions = [entry];
  assert.equal(buildReportBriefing(report).judgments[0].basis, 'unverified');
});

test('addressing a team cannot turn an inventory dispute into instructions', () => {
  const report = briefingFixture();
  for (const [subject, verb] of [
    ['Teams: Inventory and patch records', 'do'],
    ['Operators: Inventory and review notes', 'will'],
    ['Administrators: Inventory and update logs', 'can'],
    ['Organizations: Inventory and monitor reports', 'did'],
  ]) {
    const positive = subject + ' ' + verb + ' match.';
    const negative = subject + ' ' + verb + ' not match.';
    for (const [claim, excerpt] of [
      [positive, negative],
      [negative, positive],
    ]) {
      const entry = briefingClaim(claim, ['S1'], 'forensic_artifact');
      entry.supporting_evidence![0].excerpt = excerpt;
      report.claim_attributions = [entry];
      const [item] = buildReportBriefing(report).judgments;
      assert.equal(item.confidence, 'disputed', claim);
      assert.equal(item.basis, 'unverified');
      assert.ok(item.headline.includes(excerpt));
    }

    report.claim_attributions = [
      briefingClaim(positive, ['S1'], 'forensic_artifact'),
      briefingClaim(negative, ['S2'], 'forensic_artifact'),
    ];
    const { conflicts, judgments } = buildReportBriefing(report);
    assert.equal(conflicts.length, 1, positive);
    for (const item of judgments) {
      assert.equal(item.confidence, 'disputed');
      assert.notEqual(item.basis, 'guidance');
    }
  }
});

test('addressed inventory instructions require a clear target', () => {
  const report = briefingFixture();
  for (const claim of [
    'Teams: Inventory and patch records differ.',
    'Teams: Inventory and patch records cover devices.',
    'Teams: Inventory and patch systems do match.',
    'Operators: Inventory and review notes mention keys.',
  ]) {
    report.claim_attributions = [briefingClaim(claim)];
    assert.notEqual(buildReportBriefing(report).judgments[0].basis, 'guidance', claim);
  }
  const instruction = 'Operators: inventory and update the affected devices.';
  report.claim_attributions = [briefingClaim(instruction, ['S1'], 'mitigation_action')];
  assert.equal(
    buildReportBriefing(report).judgments[0].headline,
    'Suggested check · ' + instruction,
  );
});

test('buildReportBriefing indexes sources and observations linearly without per-claim scans', () => {
  const sourceCount = 40;
  const claimCount = 50;
  const indicatorCount = 30;
  const sha = 'a'.repeat(64);

  const report = briefingFixture();
  report.web_sources = Array.from({ length: sourceCount }, (_, idx) => {
    const id = `S${idx + 1}`;
    const url = `https://vendor-${idx + 1}.example.test/advisory/${idx + 1}`;
    return {
      source_id: id,
      url,
      title: `Advisory ${idx + 1}`,
      domain: `vendor-${idx + 1}.example.test`,
      access_date: '2026-12-01',
      relevance_score: 'high',
      content_type: 'advisory',
      key_findings: `Observed indicator ${idx + 1}.`,
      evidence_purpose: 'operational',
      evidence_disposition: 'admitted',
      evidence_snapshot_status: 'captured',
      evidence_snapshot_sha256: sha,
      evidence_snapshot_final_url: url,
      evidence_snapshot_captured_at: '2026-12-01T12:00:00Z',
    };
  });
  report.evidence_admissibility!.source_observations = report.web_sources.map((src) => ({
    source_id: src.source_id!,
    title: src.title,
    url: src.url,
    domain: new URL(src.url).hostname,
    purpose: 'operational',
    disposition: 'admitted',
    reason: 'Captured.',
    rule_id: 'source.captured-operational-content',
    snapshot_status: 'captured',
    snapshot_sha256: sha,
    snapshot_captured_at: src.evidence_snapshot_captured_at ?? null,
    snapshot_final_url: src.url,
  }));
  report.evidence_admissibility!.indicator_observations = Array.from(
    { length: indicatorCount },
    (_, idx) => ({
      value: `192.0.2.${idx + 1}`,
      kind: 'ip',
      disposition: 'excluded',
      rule_id: 'indicator.documentation-ip',
      reason: 'Documentation address',
      claim_field: 'iocs',
      claim_index: idx,
    }),
  );
  report.claim_attributions = Array.from({ length: claimCount }, (_, idx) => {
    const firstId = `S${(idx % sourceCount) + 1}`;
    const secondId = `S${((idx + 1) % sourceCount) + 1}`;
    const claim = `Beacon ${idx} establishes outbound TLS sessions.`;
    return {
      claim,
      claim_class: 'threat_activity',
      claim_field: 'toolOverview.description',
      claim_index: idx,
      evidence_role: 'direct_evidence',
      source_ids: [firstId, secondId],
      supporting_evidence: [
        { source_id: firstId, excerpt: `Observed ${claim}`, snapshot_sha256: sha },
        { source_id: secondId, excerpt: `Confirmed ${claim}`, snapshot_sha256: sha },
      ],
    };
  });

  let webSourceReads = 0;
  let obsReads = 0;
  const countReads = <T extends object>(arr: T[], onRead: () => void): T[] =>
    new Proxy(arr, {
      get(target, prop, receiver) {
        if (typeof prop === 'string' && /^\d+$/.test(prop)) {
          onRead();
        }
        return Reflect.get(target, prop, receiver);
      },
    });

  report.web_sources = countReads(report.web_sources, () => {
    webSourceReads += 1;
  });
  report.evidence_admissibility!.source_observations = countReads(
    report.evidence_admissibility!.source_observations,
    () => {
      obsReads += 1;
    },
  );

  const result = buildReportBriefing(report);
  assert.equal(result.findings.length, claimCount);
  assert.ok(
    webSourceReads <= sourceCount * 2,
    `Expected <= ${sourceCount * 2} web_sources reads, got ${webSourceReads}`,
  );
  assert.ok(
    obsReads <= sourceCount * 2,
    `Expected <= ${sourceCount * 2} source_observations reads, got ${obsReads}`,
  );
});
