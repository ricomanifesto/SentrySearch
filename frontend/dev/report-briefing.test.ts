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
