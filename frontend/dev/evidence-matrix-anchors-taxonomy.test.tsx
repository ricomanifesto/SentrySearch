import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import test from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { build } from 'esbuild';
import { chromium } from 'playwright-core';
import postcss from 'postcss';
import tailwind from '@tailwindcss/postcss';

import type { AnalyticsData, ReportDetail } from '../src/lib/api-contracts';
import { buildReportBriefing, claimLabels } from '../src/lib/report-briefing';
import {
  extractOperationalAnchors,
  operationalAnchorCategoryLabels,
} from '../src/lib/operational-anchors';
import { buildFailureCategorySummary } from '../src/lib/failure-taxonomy';
import { ExecutiveBriefing } from '../src/components/report/executive-briefing';
import { OperationalAnchors } from '../src/components/report/operational-anchors';
import {
  Comparison,
  MAX_COMPARISON_REPORTS,
  ReportComparison,
  loadComparisonBriefings,
} from '../src/components/report/report-comparison';
import { AuthContext, type AuthContextType } from '../src/contexts/auth-context';
import AnalyticsPage from '../src/app/analytics/page';
import LocalSandboxPage from '../src/app/sandbox/page';
import { briefingClaim, briefingFixture } from './briefing-fixture';

function makeEligibleReport(
  id: string,
  toolName: string,
  day: number,
  claims: ReturnType<typeof briefingClaim>[],
  overrides: Partial<ReportDetail> = {},
): ReportDetail {
  const base = briefingFixture();
  return {
    ...base,
    id,
    tool_name: toolName,
    created_at: `2026-08-${String(day).padStart(2, '0')}T12:00:00.000Z`,
    review_status: 'reviewable',
    analyst_disposition: 'accepted',
    evaluation_verdict: 'pass',
    eligible_for_acceptance: true,
    eligible_for_handoff: true,
    claim_attributions: claims,
    ...overrides,
  };
}

function makeAuthValue(userId: string | null): AuthContextType {
  const noop = async () => ({ error: null });
  return {
    user: userId ? ({ id: userId } as AuthContextType['user']) : null,
    loading: false,
    signUp: noop,
    signIn: noop,
    requestPasswordReset: noop,
    updatePassword: noop,
    signOut: noop,
  };
}

function renderAnalytics(data: AnalyticsData): string {
  const client = new QueryClient({
    defaultOptions: { queries: { staleTime: Infinity, retry: false } },
  });
  client.setQueryData(['analytics', '30d'], data);
  const workspace = AnalyticsPage().props.children;
  try {
    return renderToStaticMarkup(
      <QueryClientProvider client={client}>{workspace}</QueryClientProvider>,
    );
  } finally {
    client.clear();
  }
}

test('loadComparisonBriefings validates and loads 2 to 6 unique eligible reports in one batch call', async () => {
  assert.equal(MAX_COMPARISON_REPORTS, 6);
  const reports = [1, 2, 3, 4, 5, 6, 7].map((index) =>
    makeEligibleReport(`rep-${index}`, `Target ${index}`, 10 + index, [
      briefingClaim(`Target ${index} used mTLS over TCP 443.`, ['S1'], 'threat_activity'),
    ]),
  );

  for (const count of [2, 3, 4, 5, 6]) {
    const selection = reports.slice(0, count);
    let batchCalls = 0;
    const loaded = await loadComparisonBriefings(
      {
        getActiveUserId: () => 'analyst-1',
        getReportsBatch: async (ids, includeContent) => {
          batchCalls += 1;
          assert.deepEqual(
            ids,
            selection.map((item) => item.id),
          );
          assert.equal(includeContent, true);
          return [...selection].reverse();
        },
      },
      'analyst-1',
      selection,
    );
    assert.equal(batchCalls, 1);
    assert.deepEqual(
      loaded.map((item) => item.id),
      selection.map((item) => item.id),
    );
  }

  const dummyClient = {
    getActiveUserId: () => 'analyst-1',
    getReportsBatch: async () => reports,
  };
  await assert.rejects(loadComparisonBriefings(dummyClient, 'analyst-1', reports.slice(0, 1)));
  await assert.rejects(loadComparisonBriefings(dummyClient, 'analyst-1', reports));
  await assert.rejects(
    loadComparisonBriefings(dummyClient, 'analyst-1', [reports[0], reports[1], reports[0]]),
  );
  await assert.rejects(
    loadComparisonBriefings(
      {
        getActiveUserId: () => 'analyst-1',
        getReportsBatch: async () => reports.slice(0, 2),
      },
      'analyst-1',
      reports.slice(0, 3),
    ),
  );
});

test('Comparison toggles Side by side and Tabular matrix for 2 reports and defaults to Tabular matrix for 3 to 6 reports', async () => {
  const r1 = makeEligibleReport('p1', 'Profile Alpha', 11, [
    briefingClaim('Alpha persisted under HKLM\\Software\\Vendor\\Run.', ['S1'], 'forensic_artifact'),
    briefingClaim('Alpha established outbound mTLS sessions.', ['S2'], 'threat_activity'),
  ]);
  const r2 = makeEligibleReport('p2', 'Profile Beta', 12, [
    briefingClaim('Alert on rundll32.exe loading unsigned DLLs.', ['S1'], 'detection_indicator'),
  ]);
  const r3 = makeEligibleReport('p3', 'Profile Gamma', 13, [
    briefingClaim('Restrict Group Policy writes via WDAC.', ['S3'], 'mitigation_action'),
  ]);

  const briefings = [r1, r2, r3].map((report) => ({
    id: report.id,
    tool_name: report.tool_name,
    created_at: report.created_at,
    analyst_disposition: report.analyst_disposition,
    evaluation_verdict: report.evaluation_verdict,
    briefing: buildReportBriefing(report),
  }));

  // Fewer than 2 reports renders nothing.
  assert.equal(renderToStaticMarkup(<Comparison reports={briefings.slice(0, 1)} />), '');

  // 2 reports: default Side by side with layout toggle, and optional matrix mode.
  const pairSideBySide = renderToStaticMarkup(<Comparison reports={briefings.slice(0, 2)} />);
  assert.match(pairSideBySide, /role="group" aria-label="Comparison layout"/);
  assert.match(pairSideBySide, /Side by side/);
  assert.match(pairSideBySide, /Tabular matrix/);
  assert.doesNotMatch(pairSideBySide, /data-contract="Report\.EvidenceMatrix\.v1"/);

  const pairMatrix = renderToStaticMarkup(
    <Comparison reports={briefings.slice(0, 2)} defaultView="matrix" />,
  );
  assert.match(pairMatrix, /data-contract="Report\.EvidenceMatrix\.v1"/);
  assert.match(pairMatrix, /<caption[^>]*>Evidence comparison matrix across 2 threat profiles/);

  // 3 reports: renders Tabular matrix directly without the 2-report layout toggle.
  const tripleMatrix = renderToStaticMarkup(<Comparison reports={briefings} />);
  assert.doesNotMatch(tripleMatrix, /aria-label="Comparison layout"/);
  assert.match(tripleMatrix, /data-contract="Report\.EvidenceMatrix\.v1"/);
  assert.match(tripleMatrix, /overflow-x-auto/);
  assert.match(tripleMatrix, /<table\b/);
  assert.match(tripleMatrix, /<caption[^>]*>Evidence comparison matrix across 3 threat profiles/);
  for (const label of Object.values(claimLabels)) {
    assert.match(tripleMatrix, new RegExp(`<th[^>]*scope="col"[^>]*>${label}</th>`));
  }
  assert.equal((tripleMatrix.match(/scope="row"/g) ?? []).length, 3);
  assert.match(tripleMatrix, /href="\/reports\/p1"/);
  assert.match(tripleMatrix, /href="\/reports\/p1#source-S1"/);
  assert.match(tripleMatrix, /sha256:111111111111/);
  assert.match(tripleMatrix, /Unknown — no verified finding/);
  assert.match(tripleMatrix, /coverage gap/);
  assert.doesNotMatch(tripleMatrix, />None<|0 risk/);

  // Sandbox selection callback renders button target links and in-page source anchors.
  const sandboxMatrix = renderToStaticMarkup(
    <Comparison reports={briefings} onSelectReport={() => undefined} />,
  );
  assert.match(sandboxMatrix, /<button type="button"[^>]*>Profile Alpha<\/button>/);
  assert.match(sandboxMatrix, /href="#source-S1"[^>]*>Inspect source S1<\/a>/);
  assert.doesNotMatch(sandboxMatrix, /href="\/reports\/p1"/);

  // Deduplicates repeated report IDs passed directly to Comparison.
  const deduped = renderToStaticMarkup(
    <Comparison reports={[briefings[0], briefings[0], briefings[1]]} defaultView="matrix" />,
  );
  assert.match(deduped, /Evidence comparison matrix across 2 threat profiles/);
  assert.equal((deduped.match(/scope="row"/g) ?? []).length, 2);

  // Sanitizes unsafe/malformed source URLs at the render sink in both Matrix and Side-by-side views.
  const unsafeLeft = structuredClone(briefings[0]);
  const unsafeRight = structuredClone(briefings[1]);
  unsafeLeft.briefing.findings[0].evidence[0].url = 'javascript:alert(1)';
  unsafeRight.briefing.findings[0].evidence[0].url = 'not a valid url';
  for (const view of ['matrix', 'side-by-side'] as const) {
    const rendered = renderToStaticMarkup(
      <Comparison reports={[unsafeLeft, unsafeRight]} defaultView={view} />,
    );
    assert.doesNotMatch(rendered, /javascript:/i);
    assert.match(rendered, /Invalid source URL/);
    assert.match(rendered, /External link omitted \(unsupported URL\)/);
  }
});

test('ReportComparison offers 2 to 6 selection slots on /reports when signed in', () => {
  const reports = [1, 2, 3].map((index) =>
    makeEligibleReport(`r-${index}`, `Report ${index}`, 10 + index, [
      briefingClaim('Observed TCP 443 beacon.', ['S1'], 'threat_activity'),
    ]),
  );
  const client = new QueryClient();
  try {
    const html = renderToStaticMarkup(
      <AuthContext.Provider value={makeAuthValue('analyst-1')}>
        <QueryClientProvider client={client}>
          <ReportComparison reports={reports} />
        </QueryClientProvider>
      </AuthContext.Provider>,
    );
    assert.match(html, /Choose 2 to 6 evaluated reports/);
    assert.match(html, /First report/);
    assert.match(html, /Second report/);
    assert.match(html, /Add report \(2\/3\)/);
  } finally {
    client.clear();
  }
});

test('LocalSandboxPage renders offline multi-profile comparison for eligible seeds while excluding blocked and failed profiles', (t) => {
  const fetchSpy = t.mock.method(globalThis, 'fetch', async () => new Response());
  const html = renderToStaticMarkup(<LocalSandboxPage />);

  assert.equal(fetchSpy.mock.callCount(), 0);
  assert.match(html, /data-contract="Sandbox\.EvidenceComparison\.v1"/);
  assert.match(html, /Compare local profiles \(4 eligible\)/);
  assert.match(html, /data-contract="Report\.EvidenceMatrix\.v1"/);
  assert.match(html, /Evidence comparison matrix across 4 threat profiles/);
  assert.match(html, /Unknown — no verified finding/);
  assert.match(html, /sha256:[a-f0-9]{12}/);

  const matrixSection = html.split('data-contract="Sandbox.EvidenceComparison.v1"')[1]?.split('</section>')[0] ?? '';
  assert.match(matrixSection, /Sliver C2/);
  assert.match(matrixSection, /Oktos Agentic C2 Framework/);
  assert.match(matrixSection, /Brute Ratel C4/);
  assert.match(matrixSection, /LockBit 3\.0 Affiliate Tradecraft/);
  assert.doesNotMatch(matrixSection, /Noodle RAT|Lumma Stealer|Havoc C2/);
});

test('extractOperationalAnchors deterministically extracts concrete operational tokens, excludes unverified claims, and powers ExecutiveBriefing jumps', () => {
  const report = makeEligibleReport('anchors-1', 'Anchor Target', 15, [
    briefingClaim(
      'The archive log location: /var/log/Audit recorded EventID == 4688 on TCP 443.',
      ['S1', 'S2'],
      'forensic_artifact',
    ),
    briefingClaim(
      'CVE-2026-142748 was observed in OpenSSH 9.8 and mapped to T1055.001.',
      ['S2'],
      'threat_activity',
    ),
    briefingClaim(
      'Monitor rundll32.exe execution with Sigma and Sysmon rules.',
      ['S3'],
      'detection_indicator',
    ),
    briefingClaim(
      'General prose without concrete operational artifacts was documented.',
      ['S1'],
      'threat_activity',
    ),
  ]);
  // Add an unverified claim containing a concrete path to confirm it is excluded.
  const unverified = briefingClaim(
    'Unverified claim referencing /etc/shadow and CVE-2026-999999.',
    ['S1'],
    'threat_activity',
  );
  unverified.supporting_evidence![0].excerpt = 'A generic note without that detail.';
  report.claim_attributions.push(unverified);

  const briefing = buildReportBriefing(report);
  const anchors = extractOperationalAnchors(briefing.findings);

  assert.equal(anchors.length, 3);
  assert.ok(anchors.some((anchor) => anchor.categories.includes('path')));
  assert.ok(anchors.some((anchor) => anchor.categories.includes('query')));
  assert.ok(anchors.some((anchor) => anchor.categories.includes('version')));
  assert.ok(anchors.some((anchor) => anchor.categories.includes('network')));
  assert.ok(anchors.some((anchor) => anchor.categories.includes('rule')));
  assert.ok(
    anchors.every(
      (anchor) =>
        !anchor.headline.includes('/etc/shadow') && !anchor.headline.includes('CVE-2026-999999'),
    ),
  );
  assert.equal(operationalAnchorCategoryLabels.path, 'Path / registry');

  const html = renderToStaticMarkup(<ExecutiveBriefing briefing={briefing} />);
  assert.match(html, /data-contract="Report\.OperationalAnchors\.v1"/);
  assert.match(html, /Operational anchors to verify first/);
  assert.match(html, /href="#source-S1"/);
  assert.match(html, /href="#source-S2"/);
  assert.match(html, /href="#source-S3"/);
  assert.match(html, /\/var\/log\/Audit/);
  assert.match(html, /CVE-2026-142748/);
  assert.doesNotMatch(html, /\/etc\/shadow|CVE-2026-999999/);

  // Zero operational anchors omits the strip cleanly, including English prose containing "contains".
  const plainReport = makeEligibleReport('anchors-none', 'Plain Target', 16, [
    briefingClaim('The archive was sealed.', ['S1'], 'threat_activity'),
    briefingClaim('The archive contains a timestamped audit log.', ['S1', 'S2'], 'threat_activity'),
  ]);
  const plainBriefing = buildReportBriefing(plainReport);
  assert.equal(extractOperationalAnchors(plainBriefing.findings).length, 0);
  assert.equal(renderToStaticMarkup(<OperationalAnchors findings={plainBriefing.findings} />), '');
  assert.doesNotMatch(
    renderToStaticMarkup(<ExecutiveBriefing briefing={plainBriefing} />),
    /Operational anchors to verify first/,
  );

  // Direct unit check on the exact prose strings for "contains" and IPv4-vs-SemVer.
  const directAnchors = extractOperationalAnchors([
    {
      claim: 'The archive contains a timestamped audit log.',
      headline: 'The archive contains a timestamped audit log.',
      basis: 'reported',
      claimClass: 'threat_activity',
      confidence: 'moderate',
      reason: 'Reported observation.',
      action: 'Check records.',
      sourceIds: ['S1'],
      evidence: [],
    },
    {
      claim: 'The advisory contains "high severity" language.',
      headline: 'The advisory contains "high severity" language.',
      basis: 'reported',
      claimClass: 'threat_activity',
      confidence: 'moderate',
      reason: 'Reported observation.',
      action: 'Check records.',
      sourceIds: ['S1'],
      evidence: [],
    },
    {
      claim: 'Observed beacon traffic to 203.0.113.10.',
      headline: 'Observed beacon traffic to 203.0.113.10.',
      basis: 'reported',
      claimClass: 'threat_activity',
      confidence: 'limited',
      reason: 'Reported observation.',
      action: 'Check records.',
      sourceIds: ['S1'],
      evidence: [],
    },
  ]);
  assert.equal(directAnchors.length, 1);
  assert.equal(directAnchors[0].headline, 'Observed beacon traffic to 203.0.113.10.');
  assert.deepEqual(directAnchors[0].categories, ['network']);
  assert.deepEqual(directAnchors[0].tokens, ['203.0.113.10']);

  // IPv4 octets never truncate into Version / ID tokens, while quoted word-operator predicates match query.
  const networkAndQueryReport = makeEligibleReport('anchors-ipv4-query', 'Network Target', 17, [
    briefingClaim('Analysts observed beacon traffic to 203.0.113.10.', ['S1'], 'threat_activity'),
    briefingClaim('To 203.0.113.10 over HTTPS was recorded.', ['S1'], 'threat_activity'),
    briefingClaim(
      'Monitor when process.cmdline contains "-EncodedCommand" in audit logs.',
      ['S2'],
      'detection_indicator',
    ),
  ]);
  const networkAndQueryAnchors = extractOperationalAnchors(
    buildReportBriefing(networkAndQueryReport).findings,
  );
  const ipv4Anchors = networkAndQueryAnchors.filter((anchor) =>
    anchor.headline.includes('203.0.113.10'),
  );
  assert.equal(ipv4Anchors.length, 2);
  for (const anchor of ipv4Anchors) {
    assert.ok(anchor.categories.includes('network'));
    assert.ok(!anchor.categories.includes('version'));
    assert.ok(!anchor.tokens.includes('203.0.113'));
    assert.ok(anchor.tokens.includes('203.0.113.10'));
  }
  const queryAnchor = networkAndQueryAnchors.find((anchor) =>
    anchor.headline.includes('-EncodedCommand'),
  );
  assert.ok(queryAnchor);
  assert.ok(queryAnchor.categories.includes('query'));
});

test('buildFailureCategorySummary and /analytics render content-free structural failure categories and preserve unmeasured null semantics', () => {
  // Completely unmeasured input (null or {}) preserves totalRecordedFailures: null and honest unmeasured label.
  for (const emptyInput of [null, {}]) {
    const allUnmeasured = buildFailureCategorySummary(emptyInput);
    assert.equal(allUnmeasured.totalRecordedFailures, null);
    assert.equal(allUnmeasured.hasRecordedFailures, false);
    assert.equal(allUnmeasured.measuredCategoryCount, 0);
    assert.equal(allUnmeasured.unmeasuredCategoryCount, 7);
    assert.equal(allUnmeasured.emptyStateLabel, 'Failure categories unmeasured');
    assert.ok(allUnmeasured.categories.every((item) => item.count === null && !item.measured));
  }

  // Omitted optional gate counts remain null even when evaluated_v2_reports > 0 (never fabricated as 0).
  const omittedGates = buildFailureCategorySummary({
    overview: {
      evaluated_v2_reports: 5,
      evaluation_failed_reports: 0,
    },
    generation_failure_breakdown: [],
  });
  assert.equal(omittedGates.totalRecordedFailures, 0);
  assert.equal(omittedGates.emptyStateLabel, 'No failed checks recorded');
  assert.equal(omittedGates.categories.find((item) => item.id === 'rubric_blocking')?.count, null);
  assert.equal(omittedGates.categories.find((item) => item.id === 'rubric_advisory')?.count, null);

  // Unmeasured binary gate + empty breakdown preserves null and honest empty label.
  const unmeasured = buildFailureCategorySummary({
    overview: {
      evaluated_v2_reports: 0,
      evaluation_failed_reports: 0,
    },
    generation_failure_breakdown: [],
  });
  assert.equal(unmeasured.hasRecordedFailures, false);
  assert.equal(unmeasured.totalRecordedFailures, 0);
  assert.equal(unmeasured.emptyStateLabel, 'No failed checks recorded');
  assert.equal(
    unmeasured.categories.find((item) => item.id === 'rubric_blocking')?.count,
    null,
  );
  assert.equal(
    unmeasured.categories.find((item) => item.id === 'rubric_advisory')?.count,
    null,
  );
  assert.equal(unmeasured.unmeasuredCategoryCount, 2);

  // Measured all-zero across all 7 categories reports 0 total and "No failed checks recorded".
  const measuredAllZero = buildFailureCategorySummary({
    overview: {
      evaluated_v2_reports: 5,
      gate_failed_reports: 0,
      gate_needs_enhancement_reports: 0,
      evaluation_failed_reports: 0,
    },
    generation_failure_breakdown: [],
  });
  assert.equal(measuredAllZero.totalRecordedFailures, 0);
  assert.equal(measuredAllZero.measuredCategoryCount, 7);
  assert.equal(measuredAllZero.unmeasuredCategoryCount, 0);
  assert.equal(measuredAllZero.emptyStateLabel, 'No failed checks recorded');

  // Prototype keys such as "toString" map safely to persistence_or_unrecorded without matching Object.prototype.
  const protoGuarded = buildFailureCategorySummary({
    overview: { evaluation_failed_reports: 0 },
    generation_failure_breakdown: [
      {
        error_code: 'toString' as unknown as AnalyticsData['generation_failure_breakdown'][number]['error_code'],
        report_count: 2,
        stages: {},
        routes: { primary: 0, fallback: 0, unrecorded: 2 },
        utc_hours: {},
      },
    ],
  });
  assert.equal(
    protoGuarded.categories.find((item) => item.id === 'persistence_or_unrecorded')?.count,
    2,
  );

  // Missing breakdown preserves null for breakdown-backed categories.
  const missingBreakdown = buildFailureCategorySummary({
    overview: {
      evaluated_v2_reports: 4,
      gate_failed_reports: 1,
      gate_needs_enhancement_reports: 0,
      evaluation_failed_reports: 0,
    },
  });
  assert.equal(missingBreakdown.totalRecordedFailures, 1);
  assert.equal(
    missingBreakdown.categories.find((item) => item.id === 'evidence_gate')?.count,
    null,
  );

  // Full analytics data aggregates structural categories with zero target names.
  const analyticsData: AnalyticsData = {
    overview: {
      total_reports: 12,
      reports_last_24h: 2,
      reports_last_7d: 6,
      reports_in_period: 10,
      avg_quality_score: null,
      avg_processing_time_ms: 41000,
      most_common_threat_type: 'remote_access_trojan',
      generation_completion_rate: 0.7,
      terminal_reports: 10,
      scored_reports: 0,
      unscored_reports: 10,
      evaluated_v2_reports: 7,
      gate_passed_reports: 4,
      gate_needs_enhancement_reports: 1,
      gate_failed_reports: 2,
      legacy_likert_reports: 0,
      rubric_pass_rate: 4 / 7,
      evaluation_failed_reports: 1,
      generation_failed_reports: 4,
      reviewable_reports: 4,
      needs_attention_reports: 3,
      unresolved_reports: 4,
      accepted_reports: 3,
    },
    trends: {
      daily_reports: [],
      threat_type_distribution: [],
      quality_score_distribution: [],
      processing_time_trends: [],
    },
    route_performance: [],
    generation_failure_breakdown: [
      {
        error_code: 'evidence_inadmissible',
        report_count: 2,
        stages: { validating: 2 },
        routes: { primary: 2, fallback: 0, unrecorded: 0 },
        utc_hours: { '12': 2 },
      },
      {
        error_code: 'provider_timeout',
        report_count: 1,
        stages: { synthesizing: 1 },
        routes: { primary: 0, fallback: 1, unrecorded: 0 },
        utc_hours: { '13': 1 },
      },
      {
        error_code: 'model_output_invalid',
        report_count: 1,
        stages: { validating: 1 },
        routes: { primary: 1, fallback: 0, unrecorded: 0 },
        utc_hours: { '14': 1 },
      },
    ],
    recent_activity: [
      {
        id: 'act-1',
        tool_name: 'SecretSensitiveTargetName',
        quality_score: null,
        evaluation_verdict: 'fail',
        checks_passed: 20,
        checks_total: 28,
        blocking_failures: 2,
        processing_time_ms: 41000,
        created_at: '2026-08-14T12:00:00.000Z',
        generation_used_fallback: false,
        generation_route_scope: 'synthesis',
        evaluation_status: 'completed',
        review_status: 'needs_attention',
        analyst_disposition: 'unreviewed',
        eligible_for_judgment: true,
        status: 'completed',
      },
    ],
  };

  const summary = buildFailureCategorySummary(analyticsData);
  assert.equal(summary.hasRecordedFailures, true);
  assert.equal(summary.totalRecordedFailures, 8);
  assert.equal(summary.categories.find((c) => c.id === 'evidence_gate')?.count, 2);
  assert.equal(summary.categories.find((c) => c.id === 'rubric_blocking')?.count, 2);
  assert.equal(summary.categories.find((c) => c.id === 'rubric_advisory')?.count, 1);
  assert.equal(summary.categories.find((c) => c.id === 'evaluator_unavailable')?.count, 1);
  assert.equal(summary.categories.find((c) => c.id === 'model_output_contract')?.count, 1);
  assert.equal(summary.categories.find((c) => c.id === 'provider_transport')?.count, 1);
  assert.equal(summary.categories.find((c) => c.id === 'persistence_or_unrecorded')?.count, 0);

  const html = renderAnalytics(analyticsData);
  assert.match(html, /data-contract="Analytics\.FailureCategorySummary\.v1"/);
  const failureSection =
    html.split('data-contract="Analytics.FailureCategorySummary.v1"')[1]?.split('</section>')[0] ??
    '';
  assert.match(failureSection, /Structural failure categories/);
  assert.match(failureSection, /Evidence &amp; admissibility holds/);
  assert.match(failureSection, /Blocking rubric gate failures/);
  assert.match(failureSection, /8 recorded holds and failures/);
  assert.doesNotMatch(failureSection, /SecretSensitiveTargetName/);

  // Empty/unmeasured analytics page renders "No failed checks recorded".
  const emptyHtml = renderAnalytics({
    ...analyticsData,
    overview: {
      ...analyticsData.overview,
      evaluated_v2_reports: 0,
      gate_passed_reports: 0,
      gate_needs_enhancement_reports: 0,
      gate_failed_reports: 0,
      evaluation_failed_reports: 0,
      generation_failed_reports: 0,
    },
    generation_failure_breakdown: [],
  });
  const emptySection =
    emptyHtml.split('data-contract="Analytics.FailureCategorySummary.v1"')[1]?.split('</section>')[0] ??
    '';
  assert.match(emptySection, /No failed checks recorded/);
  assert.match(emptySection, /2 structural categories remain unmeasured/);
});

test('phone browser exercises 2-to-3 report matrix toggle, offline sandbox comparison, and operational anchor source-jump at 320px', async (t) => {
  const browser = await chromium.launch(
    process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : { channel: 'chrome' },
  );
  t.after(() => browser.close());

  const page = await browser.newPage({ viewport: { width: 320, height: 740 } });
  page.setDefaultTimeout(60000);
  await page.route('**/*', (route) =>
    route.request().isNavigationRequest()
      ? route.fulfill({ contentType: 'text/html', body: '<!doctype html><div id="root"></div>' })
      : route.abort(),
  );

  const { outputFiles } = await build({
    stdin: {
      resolveDir: process.cwd(),
      contents: `
      import './dev/workspace-browser';
      import { api } from './src/lib/api';
      import { briefingClaim, briefingFixture } from './dev/briefing-fixture';
      const reports = [
        {
          ...briefingFixture(),
          id: 'alpha',
          tool_name: 'Alpha Framework',
          created_at: '2026-07-10T12:00:00Z',
          analyst_disposition: 'accepted',
          eligible_for_acceptance: true,
          eligible_for_handoff: true,
          claim_attributions: [
            briefingClaim('The archive log location: /var/log/Audit recorded TCP 443 beacons.', ['S1'], 'forensic_artifact'),
          ],
        },
        {
          ...briefingFixture(),
          id: 'beta',
          tool_name: 'Beta Loader',
          created_at: '2026-07-11T12:00:00Z',
          analyst_disposition: 'accepted',
          eligible_for_acceptance: true,
          eligible_for_handoff: true,
          claim_attributions: [
            briefingClaim('Monitor rundll32.exe execution with Sigma rules.', ['S2'], 'detection_indicator'),
          ],
        },
        {
          ...briefingFixture(),
          id: 'gamma',
          tool_name: 'Gamma Implant',
          created_at: '2026-07-12T12:00:00Z',
          analyst_disposition: 'accepted',
          eligible_for_acceptance: true,
          eligible_for_handoff: true,
          claim_attributions: [
            briefingClaim('CVE-2026-142748 was observed on OpenSSH 9.8.', ['S3'], 'threat_activity'),
          ],
        },
      ];
      api.searchReports = async () => ({ reports, pagination: { page: 1, limit: 20, pages: 1, total: 3 } });
      api.getReportsBatch = async (ids) => reports.filter((item) => ids.includes(item.id));
      api.getReport = async () => reports[0];
    `,
    },
    bundle: true,
    write: false,
    define: { 'process.env': '{}', 'process.env.NODE_ENV': '"production"' },
  });

  const from = resolve('src/app/globals.css');
  const css = (await postcss([tailwind()]).process(await readFile(from, 'utf8'), { from })).css;

  async function open(path: string) {
    await page.goto('http://workspace.test' + path);
    await page.addStyleTag({ content: css });
    await page.addScriptTag({ content: outputFiles[0].text });
  }

  // 1. /reports: 2-report Side by side <-> Tabular matrix toggle + 3-report matrix at 320px
  await open('/reports');
  await page.getByText('Compare reports', { exact: true }).first().click();
  await page.getByLabel('First report').selectOption('alpha');
  await page.getByLabel('Second report').selectOption('beta');
  await page.getByRole('button', { name: 'Compare selection' }).click();
  await page.getByRole('heading', { name: 'Side by side' }).waitFor();
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);

  await page.getByRole('button', { name: 'Tabular matrix' }).click();
  await page.getByRole('heading', { name: 'Tabular matrix' }).waitFor();
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);

  await page.getByRole('button', { name: 'Add report (2/3)' }).click();
  await page.getByLabel('Third report').selectOption('gamma');
  await page.getByRole('button', { name: 'Compare selection' }).click();
  await page.getByText('Evidence comparison matrix across 3 threat profiles').waitFor();
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);

  // 2. /sandbox: offline 4-profile matrix, cross-profile #source-S2 jump through an active search filter, & 2-profile toggle at 320px
  await open('/sandbox');
  // Apply a search filter that selects LockBit and hides Sliver C2 from the visible queue.
  await page.getByLabel('Search local queue').fill('LockBit');
  await page.getByRole('heading', { name: 'LockBit 3.0 Affiliate Tradecraft' }).waitFor();

  await page.getByText('Compare local profiles (4 eligible)').click();
  await page.getByText('Evidence comparison matrix across 4 threat profiles').waitFor();
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);

  // Clicking "Inspect source S2" inside Sliver C2's matrix row clears the conflicting filter,
  // switches the active inspector to Sliver C2, and focuses Sliver C2's #source-S2 after commit.
  const sliverRow = page.locator('[data-contract="Report.EvidenceMatrix.v1"] tbody tr', {
    hasText: 'Sliver C2',
  });
  await sliverRow.locator('summary', { hasText: 'S2' }).first().click();
  await sliverRow.getByRole('link', { name: 'Inspect source S2' }).first().click();
  await page.getByRole('heading', { name: 'Sliver C2' }).waitFor();
  await page.waitForFunction(
    () =>
      document.activeElement?.id === 'source-S2' &&
      document.activeElement.getAttribute('data-active-source') === 'true',
  );
  assert.equal(
    await page.evaluate(() => document.getElementById('source-S2')?.getAttribute('data-active-source')),
    'true',
  );
  assert.match(
    await page.evaluate(() => document.getElementById('source-S2')?.textContent ?? ''),
    /CISA Advisory AA23-144A/,
  );
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);

  // Follow-up sequence: clicking a profile header button (clearing pendingSourceFocus) and then
  // clicking Inspect source S1 must still advance the monotonic focus counter and focus #source-S1.
  const bruteRow = page.locator('[data-contract="Report.EvidenceMatrix.v1"] tbody tr', {
    hasText: 'Brute Ratel C4',
  });
  await bruteRow.locator('th[scope="row"] button', { hasText: 'Brute Ratel C4' }).click();
  await page.getByRole('heading', { name: 'Brute Ratel C4' }).waitFor();
  await bruteRow.locator('summary', { hasText: 'S1' }).first().click();
  await bruteRow.getByRole('link', { name: 'Inspect source S1' }).first().click();
  await page.waitForFunction(
    () =>
      document.activeElement?.id === 'source-S1' &&
      document.activeElement.getAttribute('data-active-source') === 'true',
  );
  assert.equal(
    await page.evaluate(() => document.getElementById('source-S1')?.getAttribute('data-active-source')),
    'true',
  );
  assert.match(
    await page.evaluate(() => document.getElementById('source-S1')?.textContent ?? ''),
    /Brute Ratel C4 \(S1063\)/,
  );
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);

  await page.getByRole('checkbox', { name: 'LockBit 3.0 Affiliate Tradecraft' }).uncheck();
  await page.getByRole('checkbox', { name: 'Oktos Agentic C2 Framework' }).uncheck();
  await page.getByRole('button', { name: 'Tabular matrix' }).waitFor();
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);

  // 3. /reports/alpha: operational anchor clicks jump directly to #source-S1 via SourceJumpFocus
  await open('/reports/alpha');
  const anchorsHeading = page.getByRole('heading', { name: 'Operational anchors to verify first' });
  await anchorsHeading.waitFor();
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);
  await page
    .locator('[data-contract="Report.OperationalAnchors.v1"] a[href="#source-S1"]')
    .first()
    .click();
  // Native fragment focus can precede the hashchange handler that marks the source active.
  await page.waitForFunction(
    () =>
      document.activeElement?.id === 'source-S1' &&
      document.activeElement.getAttribute('data-active-source') === 'true',
  );
  assert.equal(
    await page.evaluate(() => document.getElementById('source-S1')?.getAttribute('data-active-source')),
    'true',
  );
});
