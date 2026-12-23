import assert from 'node:assert/strict';
import test from 'node:test';

import type { ExportConfig } from '../src/lib/api-contracts';
import { ExportHandoffEligibilityError } from '../src/lib/export-readiness';
import {
  applySandboxDisposition,
  createSandboxSeedReports,
  exportSandboxPackage,
  querySandboxReports,
} from '../src/lib/local-sandbox-store';
import { buildReportBriefing } from '../src/lib/report-briefing';
import {
  CURRENT_CLAIM_ATTRIBUTION_WIRE_VERSION,
  EVALUATION_SCHEMA_VERSION,
  EVIDENCE_ADMISSIBILITY_WIRE_VERSION,
} from '../src/lib/schema-versions';

const SHA256_HEX = /^[a-f0-9]{64}$/;
const HTTPS_PUBLIC_URL = /^https:\/\/[a-z0-9.-]+\.[a-z]{2,}(\/|$)/i;

test('Oktos Agentic C2 Framework sandbox profile carries schema-v5 passage-grounded attribution and defensive boundaries', () => {
  const reports = createSandboxSeedReports();
  const oktos = reports.find((report) => report.id === 'sandbox-oktos-agentic-c2');

  assert.ok(oktos, 'Expected Oktos Agentic C2 Framework in sandbox seed corpus');
  assert.equal(oktos.tool_name, 'Oktos Agentic C2 Framework');
  assert.equal(oktos.category, 'malware');
  assert.equal(oktos.threat_type, 'post_exploitation_framework');
  assert.equal(oktos.evaluation_schema_version, EVALUATION_SCHEMA_VERSION);
  assert.equal(oktos.evaluation_verdict, 'pass');
  assert.equal(oktos.checks_passed, 28);
  assert.equal(oktos.checks_total, 28);
  assert.equal(oktos.blocking_failures, 0);
  assert.equal(oktos.advisory_failures, 0);
  assert.equal(oktos.analyst_disposition, 'unreviewed');
  assert.equal(oktos.eligible_for_judgment, true);
  assert.equal(oktos.eligible_for_acceptance, true);
  assert.equal(oktos.eligible_for_handoff, false);
  assert.equal(oktos.claim_attribution_status, 'attributed');
  assert.equal(oktos.claim_attribution_version, CURRENT_CLAIM_ATTRIBUTION_WIRE_VERSION);
  assert.equal(oktos.evidence_admissibility_status, 'passed');
  assert.equal(oktos.evidence_admissibility_version, EVIDENCE_ADMISSIBILITY_WIRE_VERSION);

  // Narrative covers agentic C2 mechanics and Sigma hunting telemetry without offensive command recipes.
  assert.ok(oktos.markdown_content);
  assert.match(oktos.markdown_content, /LLM/i);
  assert.match(oktos.markdown_content, /API-provider|model-provider/i);
  assert.match(oktos.markdown_content, /prompt-injected operator tool chains/i);
  assert.match(oktos.markdown_content, /```sigma[\s\S]+```/);

  // Structured threat_data keeps commonCommands empty and mirrors schema-v5 attribution & attested HTTPS sources.
  const threatData = oktos.threat_data as Record<string, unknown>;
  assert.ok(threatData);
  const c2 = threatData.commandAndControl as { commonCommands: unknown[] };
  assert.deepEqual(c2.commonCommands, []);

  const webSearchSources = threatData.webSearchSources as {
    primarySources: Array<{
      sourceId: string;
      url: string;
      evidenceSnapshotSha256: string;
      evidencePurpose: string;
      evidenceDisposition: string;
      evidenceSnapshotStatus: string;
    }>;
  };
  assert.ok(
    webSearchSources &&
      !Array.isArray(webSearchSources) &&
      Array.isArray(webSearchSources.primarySources),
    'Expected threat_data.webSearchSources.primarySources array matching backend source ledger schema',
  );
  assert.equal(webSearchSources.primarySources.length, oktos.web_sources.length);
  assert.ok(oktos.web_sources.length >= 3);

  const sourceHashById = new Map<string, string>();
  for (const source of oktos.web_sources) {
    assert.ok(source.source_id);
    assert.match(source.url, HTTPS_PUBLIC_URL);
    assert.doesNotMatch(source.domain, /^(localhost|127\.|10\.|192\.168\.|169\.254\.)/);
    assert.equal(source.evidence_purpose, 'operational');
    assert.equal(source.evidence_disposition, 'admitted');
    assert.equal(source.evidence_snapshot_status, 'captured');
    assert.match(source.evidence_snapshot_sha256 ?? '', SHA256_HEX);
    sourceHashById.set(source.source_id, source.evidence_snapshot_sha256!);
  }

  for (const structuredSource of webSearchSources.primarySources) {
    assert.equal(structuredSource.evidencePurpose, 'operational');
    assert.equal(structuredSource.evidenceDisposition, 'admitted');
    assert.equal(structuredSource.evidenceSnapshotStatus, 'captured');
    assert.equal(
      structuredSource.evidenceSnapshotSha256,
      sourceHashById.get(structuredSource.sourceId),
    );
  }

  // Admissibility source observations match every attested source digest.
  const admissibility = oktos.evidence_admissibility;
  assert.ok(admissibility);
  assert.equal(admissibility.status, 'passed');
  assert.equal(admissibility.blocking_findings.length, 0);
  assert.equal(admissibility.source_observations.length, oktos.web_sources.length);
  for (const observation of admissibility.source_observations) {
    assert.equal(observation.purpose, 'operational');
    assert.equal(observation.disposition, 'admitted');
    assert.equal(observation.snapshot_status, 'captured');
    assert.equal(observation.snapshot_sha256, sourceHashById.get(observation.source_id ?? ''));
  }

  // Every claim attribution entry has verbatim supporting_evidence passages bound to source digests.
  assert.equal(oktos.claim_attributions.length, 4);
  for (const entry of oktos.claim_attributions) {
    assert.equal(entry.evidence_role, 'direct_evidence');
    assert.ok(entry.supporting_evidence && entry.supporting_evidence.length === entry.source_ids.length);
    for (const [index, support] of entry.supporting_evidence.entries()) {
      assert.equal(support.source_id, entry.source_ids[index]);
      assert.ok(support.excerpt.trim().length > 20);
      assert.match(support.snapshot_sha256, SHA256_HEX);
      assert.equal(support.snapshot_sha256, sourceHashById.get(support.source_id));
    }
  }

  const structuredAttribution = threatData.claimAttribution as {
    schemaVersion: string;
    claims: Array<{
      claimClass: string;
      claimField: string;
      claimIndex: number;
      claim: string;
      sourceIds: string[];
      supportingEvidence: Array<{ sourceId: string; excerpt: string; snapshotSha256: string }>;
    }>;
  };
  assert.equal(structuredAttribution.schemaVersion, CURRENT_CLAIM_ATTRIBUTION_WIRE_VERSION);
  assert.equal(structuredAttribution.claims.length, oktos.claim_attributions.length);
  const fieldLookup: Record<string, string[]> = {
    riskFactors: (
      threatData.threatIntelligence as { riskAssessment: { riskFactors: string[] } }
    ).riskAssessment.riskFactors,
    logArtifacts: (threatData.forensicArtifacts as { logArtifacts: string[] }).logArtifacts,
    behavioralIndicators: (
      threatData.detectionAndMitigation as { behavioralIndicators: string[] }
    ).behavioralIndicators,
    preventiveMeasures: (
      threatData.mitigationAndResponse as { preventiveMeasures: string[] }
    ).preventiveMeasures,
  };
  for (const claim of structuredAttribution.claims) {
    assert.equal(claim.claimIndex, 0, `Expected 0-based per-field claimIndex for ${claim.claimField}`);
    const fieldArray = fieldLookup[claim.claimField];
    assert.ok(Array.isArray(fieldArray), `Expected claimField ${claim.claimField} array in threat_data`);
    assert.equal(fieldArray[claim.claimIndex], claim.claim);
    assert.equal(claim.supportingEvidence.length, claim.sourceIds.length);
    for (const [index, support] of claim.supportingEvidence.entries()) {
      assert.equal(support.sourceId, claim.sourceIds[index]);
      assert.equal(support.snapshotSha256, sourceHashById.get(support.sourceId));
      assert.ok(support.excerpt.trim().length > 20);
    }
  }

  // Executive briefing builder resolves all 4 passage-grounded findings without omissions or conflicts.
  const briefing = buildReportBriefing(oktos);
  assert.equal(briefing.findings.length, 4);
  assert.equal(briefing.conflicts.length, 0);
  assert.ok(
    briefing.gaps.every((gap) => !gap.includes('omitted') && !gap.includes('captured claim evidence')),
    `Unexpected briefing evidence gaps: ${briefing.gaps.join('; ')}`,
  );
});

test('Oktos Agentic C2 Framework enforces fail-closed export gating until accepted by an analyst', () => {
  const reports = createSandboxSeedReports();
  const oktos = reports.find((report) => report.id === 'sandbox-oktos-agentic-c2')!;

  const byQuery = querySandboxReports(reports, { query: 'oktos' });
  assert.equal(byQuery.length, 1);
  assert.equal(byQuery[0].id, oktos.id);

  const exportConfig: ExportConfig = {
    format: 'json',
    include_content: true,
    include_metadata: true,
    include_tags: true,
    include_sources: true,
  };

  // Unreviewed profile is blocked from direct export handoff.
  assert.throws(
    () => exportSandboxPackage(reports, { ...exportConfig, selected_reports: [oktos.id] }),
    (err: unknown) => err instanceof ExportHandoffEligibilityError && err.blockedCount === 1,
  );

  // Marking needs_revision keeps handoff closed.
  const revised = applySandboxDisposition(
    oktos,
    'needs_revision',
    'Verify Sigma logsource mapping for enterprise Linux fleet.',
    '2026-09-15T10:00:00.000Z',
  );
  assert.equal(revised.analyst_disposition, 'needs_revision');
  assert.equal(revised.eligible_for_handoff, false);
  const reportsWithRevised = reports.map((report) => (report.id === oktos.id ? revised : report));
  assert.throws(
    () =>
      exportSandboxPackage(reportsWithRevised, {
        ...exportConfig,
        selected_reports: [oktos.id],
      }),
    (err: unknown) => err instanceof ExportHandoffEligibilityError && err.blockedCount === 1,
  );

  // Accepting the reviewed profile opens handoff and preserves passage-grounded attribution in the export.
  const accepted = applySandboxDisposition(
    revised,
    'accepted',
    'Verified ATLAS, CISA, and OWASP passages against telemetry rules.',
    '2026-09-15T10:05:00.000Z',
  );
  assert.equal(accepted.analyst_disposition, 'accepted');
  assert.equal(accepted.eligible_for_handoff, true);
  assert.equal(accepted.disposition_history.length, 2);
  assert.equal(accepted.disposition_history[0].is_current, false);
  assert.equal(accepted.disposition_history[1].is_current, true);

  const reportsWithAccepted = reports.map((report) => (report.id === oktos.id ? accepted : report));
  const exported = JSON.parse(
    exportSandboxPackage(reportsWithAccepted, {
      ...exportConfig,
      selected_reports: [oktos.id],
    }),
  ) as {
    export_metadata: { total_reports: number };
    reports: Array<{
      id: string;
      tool_name: string;
      eligible_for_handoff: boolean;
      claim_attribution_version: string;
      claim_attributions: Array<{ supporting_evidence?: unknown[] }>;
    }>;
  };
  assert.equal(exported.export_metadata.total_reports, 1);
  assert.equal(exported.reports[0].id, oktos.id);
  assert.equal(exported.reports[0].eligible_for_handoff, true);
  assert.equal(exported.reports[0].claim_attribution_version, CURRENT_CLAIM_ATTRIBUTION_WIRE_VERSION);
  assert.equal(exported.reports[0].claim_attributions.length, 4);
  assert.ok(
    exported.reports[0].claim_attributions.every(
      (entry) => Array.isArray(entry.supporting_evidence) && entry.supporting_evidence.length > 0,
    ),
  );
});
