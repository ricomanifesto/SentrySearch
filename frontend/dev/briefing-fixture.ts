import type { ClaimAttributionEntry, ReportDetail, ReportSource } from '../src/lib/api-contracts';
import { SAMPLE_REPORT } from '../src/lib/sample-report';

export function briefingClaim(
  claim: string,
  sourceIds = ['S1'],
  claimClass: ClaimAttributionEntry['claim_class'] = 'threat_activity',
): ClaimAttributionEntry {
  return {
    claim,
    claim_class: claimClass,
    evidence_role: 'direct_evidence',
    source_ids: sourceIds,
    supporting_evidence: sourceIds.map((id, i) => ({
      source_id: id,
      excerpt: i === 0 ? claim : 'The lab recorded the following result. ' + claim,
      snapshot_sha256: id.slice(1).repeat(64),
    })),
  };
}

export function briefingFixture(): ReportDetail {
  const sources = ['lab.example', 'review.example', 'docs.lab.example'].map(
    (domain, i): ReportSource => ({
      ...SAMPLE_REPORT.web_sources[i],
      domain,
      title: ['Lab observations', 'Follow-up review', 'Collection guide'][i],
      key_findings: 'Recorded observations for the archive test.',
      url: 'https://' + domain + '/archive',
      evidence_purpose: 'operational',
      evidence_disposition: 'admitted',
      evidence_snapshot_status: 'captured',
      evidence_snapshot_sha256: String(i + 1).repeat(64),
      evidence_snapshot_captured_at: ['2026-07-16T09:30:00Z', '2026-07-02T08:30:00Z', null][i],
    }),
  );
  const claims = [
    briefingClaim('Check archive retention before rotating logs.', ['S3'], 'mitigation_action'),
    briefingClaim('The archive contains a timestamped audit log.', ['S1', 'S2']),
    briefingClaim('An audit entry records each export.', ['S1'], 'forensic_artifact'),
    briefingClaim('Unexpected exports warrant review.', ['S2'], 'detection_indicator'),
  ];
  return {
    ...SAMPLE_REPORT,
    id: 'archive',
    tool_name: 'Archive audit',
    markdown_content: claims.map(({ claim }) => claim).join('\n\n'),
    threat_data: {},
    claim_attribution_version: '5',
    claim_attributions: claims,
    web_sources: sources,
    evidence_admissibility_status: 'passed',
    evidence_admissibility: {
      ...structuredClone(SAMPLE_REPORT.evidence_admissibility!),
      status: 'passed',
      source_observations: sources.map((source) => ({
        source_id: source.source_id,
        title: source.title,
        domain: source.domain,
        url: source.url,
        purpose: 'operational',
        disposition: 'admitted',
        snapshot_status: 'captured',
        snapshot_sha256: source.evidence_snapshot_sha256,
        reason: 'Test observation',
        rule_id: 'test',
      })),
    },
  };
}
