/**
 * Deterministic browser-local sandbox store for SentrySearch.
 *
 * Persists analyst disposition overlays in IndexedDB with automatic graceful
 * in-memory fallback when IndexedDB is unavailable or restricted.
 */

import { ExportHandoffEligibilityError } from './export-readiness';
import {
  readIndexedDbStore,
  resolveIndexedDbFactory,
  writeIndexedDbStore,
  type IndexedDbStoreConfig,
} from './indexeddb-store';
import type {
  AnalystDispositionEvent,
  ClaimAttributionEntry,
  EvaluationVerdict,
  ExportConfig,
  ExportFormat,
  ModelRouteProvenance,
  QualityAssessment,
  ReportDetail,
  ReportSortField,
  SortOrder,
  StoredAnalystDisposition,
} from './api-contracts';
import { buildReportExport } from './report-export';
import { formatTaxonomyLabel, resolveEvaluationVerdict } from './report-query';
import { getRecordedConflictCount } from './review-attention';
import {
  CURRENT_CLAIM_ATTRIBUTION_WIRE_VERSION,
  EVALUATION_SCHEMA_VERSION,
  EVIDENCE_ADMISSIBILITY_WIRE_VERSION,
  GENERATION_FAILURE_SCHEMA_VERSION,
} from './schema-versions';

export const SANDBOX_DB_NAME = 'sentrysearch_local_sandbox_v1';
export const SANDBOX_STORE_NAME = 'dispositions';
const SANDBOX_STORE_CONFIG: IndexedDbStoreConfig = {
  dbName: SANDBOX_DB_NAME,
  storeName: SANDBOX_STORE_NAME,
  version: 1,
  keyPath: 'report_id',
};

export type SandboxStorageMode = 'indexeddb' | 'memory';

export interface SandboxQueryState {
  query: string;
  reviewState: string;
  evaluationGate: '' | EvaluationVerdict;
  sortBy: ReportSortField;
  sortOrder: SortOrder;
}

export const defaultSandboxQuery: Readonly<SandboxQueryState> = Object.freeze({
  query: '',
  reviewState: 'all',
  evaluationGate: '',
  sortBy: 'created_at',
  sortOrder: 'desc',
});

type SandboxDispositionErrorCode =
  | 'ineligible_for_judgment'
  | 'acceptance_blocked'
  | 'conflict_note_required';

export class SandboxDispositionError extends Error {
  constructor(
    readonly code: SandboxDispositionErrorCode,
    message: string,
  ) {
    super(message);
    this.name = 'SandboxDispositionError';
  }
}

export const SANDBOX_OVERLAY_SCHEMA_VERSION = 1 as const;

const VALID_STORED_DISPOSITIONS = new Set<string>(['accepted', 'needs_revision', 'rejected']);

interface SandboxDispositionOverlay {
  schemaVersion?: number;
  report_id: string;
  analyst_disposition: StoredAnalystDisposition;
  current_disposition: AnalystDispositionEvent;
  disposition_history: AnalystDispositionEvent[];
  eligible_for_handoff: boolean;
  updated_at: string;
}

function isValidDispositionEvent(value: unknown): value is AnalystDispositionEvent {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const candidate = value as Record<string, unknown>;
  return typeof candidate.id === 'string'
    && candidate.id.length > 0
    && typeof candidate.disposition === 'string'
    && VALID_STORED_DISPOSITIONS.has(candidate.disposition)
    && (candidate.note === null || candidate.note === undefined || typeof candidate.note === 'string')
    && typeof candidate.created_at === 'string';
}

export function isValidSandboxOverlay(value: unknown): value is SandboxDispositionOverlay {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const candidate = value as Record<string, unknown>;
  if (
    candidate.schemaVersion !== undefined
    && candidate.schemaVersion !== SANDBOX_OVERLAY_SCHEMA_VERSION
  ) {
    return false;
  }
  if (typeof candidate.report_id !== 'string' || candidate.report_id.length === 0) {
    return false;
  }
  if (
    typeof candidate.analyst_disposition !== 'string'
    || !VALID_STORED_DISPOSITIONS.has(candidate.analyst_disposition)
  ) {
    return false;
  }
  if (
    !isValidDispositionEvent(candidate.current_disposition)
    || candidate.current_disposition.disposition !== candidate.analyst_disposition
  ) {
    return false;
  }
  if (
    !Array.isArray(candidate.disposition_history)
    || !candidate.disposition_history.every(isValidDispositionEvent)
  ) {
    return false;
  }
  return true;
}

const memoryOverlays = new Map<string, SandboxDispositionOverlay>();

function makeStandardRoute(
  model: string,
  provider: string,
  requestCount: number,
  fallback?: { selected: string; actual: string; actualProvider: string },
): ModelRouteProvenance {
  return {
    requested_models: [model],
    requested_providers: [provider],
    selected_models: [fallback ? fallback.selected : model],
    actual_models: [fallback ? fallback.actual : model],
    providers: [fallback ? fallback.actualProvider : provider],
    used_fallback: Boolean(fallback),
    request_count: requestCount,
  };
}

function makePassedConsistency(checksTotal = 4) {
  return {
    was_evaluated: true,
    passed: true,
    checks_passed: checksTotal,
    checks_total: checksTotal,
    timeline_consistent: true,
    technical_claims_consistent: true,
    terminology_consistent: true,
    evidence_boundaries_respected: true,
    inconsistencies: [] as string[],
    recommendations: [] as string[],
  };
}

function makePassedAssessment(checksTotal = 28, sectionsTotal = 7): QualityAssessment {
  const zeroFailures = { blocking_failures: 0, advisory_failures: 0 };
  return {
    evaluation_schema_version: EVALUATION_SCHEMA_VERSION,
    verdict: 'pass',
    overall_score: null,
    checks_passed: checksTotal,
    checks_total: checksTotal,
    ...zeroFailures,
    needs_improvement: false,
    critical_issues: [],
    summary: {
      total_sections: sectionsTotal,
      evaluated_sections: sectionsTotal,
      passed_sections: sectionsTotal,
      enhance_sections: 0,
      failed_sections: 0,
      unavailable_sections: 0,
      checks_passed: checksTotal,
      checks_total: checksTotal,
      ...zeroFailures,
    },
    consistency: makePassedConsistency(),
  };
}

function makePassedSeedDefaults() {
  return {
    category: 'malware',
    classification_status: 'recorded' as const,
    claim_attribution_status: 'attributed' as const,
    claim_attribution_version: CURRENT_CLAIM_ATTRIBUTION_WIRE_VERSION,
    evidence_admissibility_status: 'passed' as const,
    evidence_admissibility_version: EVIDENCE_ADMISSIBILITY_WIRE_VERSION,
    evaluation_verdict: 'pass' as const,
    evaluation_schema_version: EVALUATION_SCHEMA_VERSION,
    checks_passed: 28,
    checks_total: 28,
    blocking_failures: 0,
    advisory_failures: 0,
    quality_score: null,
    status: 'completed' as const,
    generation_stage: 'completed' as const,
    evaluation_status: 'completed' as const,
    evaluation_attempts: 1,
    review_status: 'reviewable' as const,
    eligible_for_judgment: true,
    eligible_for_acceptance: true,
    quality_assessment: makePassedAssessment(),
  };
}

function makePassedAdmissibility(
  operationalSources: number,
  coveredClaims: number,
): NonNullable<ReportDetail['evidence_admissibility']> {
  return {
    schema_version: EVIDENCE_ADMISSIBILITY_WIRE_VERSION,
    status: 'passed',
    source_observations: [],
    indicator_observations: [],
    blocking_findings: [],
    summary: {
      operationalSources,
      contextSources: 0,
      excludedSources: 0,
      admittedIndicators: 0,
      contextIndicators: 0,
      rejectedIndicators: 0,
      coveredOperationalClaims: coveredClaims,
    },
  };
}

// Every sandbox source is made up. The .invalid domain is reserved, so no example can
// be mistaken for, or link to, a real publisher. Each hash is the SHA-256 of `text`, and
// every passage quoted from a source is part of its text.
const EXAMPLE_SOURCES = {
  SLIVER_KNOWLEDGE_BASE: {
    source_id: 'S1',
    title: 'Example threat knowledge base: Sliver',
    url: 'https://example-threat-kb.invalid/sliver',
    domain: 'example-threat-kb.invalid',
    access_date: '2026-09-14',
    relevance_score: '0.99',
    content_type: 'Example knowledge base',
    key_findings:
      'Catalogs Sliver implant transports, execution capabilities, and mapped techniques.',
    text:
      'Hunt for unsigned Go binaries initiating long-lived mTLS or DNS beaconing from user-writable directories.',
    snapshot_sha256: '95ed1c5596b48ec34e43d067319cd677c4b8ceb08b37b324f02fe7bbc154fe6b',
    snapshot_captured_at: '2026-09-14T00:00:00Z',
  },
  SLIVER_ADVISORY: {
    source_id: 'S2',
    title: 'Example government advisory: Sliver operations',
    url: 'https://example-gov-advisory.invalid/sliver',
    domain: 'example-gov-advisory.invalid',
    access_date: '2026-09-14',
    relevance_score: '0.95',
    content_type: 'Example government advisory',
    key_findings:
      'Documents operational threat-actor use of Sliver for command-and-control and lateral movement.',
    text: [
      'Threat actors have adopted Sliver as a cross-platform command-and-control alternative for persistence and lateral movement.',
      'Hunt for unsigned Go binaries initiating long-lived mTLS or DNS beaconing from user-writable directories.',
    ].join('\n'),
    snapshot_sha256: '96477deb63f2c61ddb2ed7db9879edff430d3f97439144d15c9d51c81dc04048',
    snapshot_captured_at: '2026-09-14T00:00:00Z',
  },
  OKTOS_KNOWLEDGE_BASE: {
    source_id: 'S1',
    title: 'Example threat knowledge base: Agent abuse',
    url: 'https://example-threat-kb.invalid/agent-abuse',
    domain: 'example-threat-kb.invalid',
    access_date: '2026-09-14',
    relevance_score: '0.98',
    content_type: 'Example knowledge base',
    key_findings:
      'Documents indirect prompt injection and unauthorized tool invocation across LLM-backed operator workflows.',
    text:
      'Oktos operators tasked autonomous LLM implants to adapt post-exploitation steps and relay command output through encrypted HTTPS calls to commercial model-provider APIs.',
    snapshot_sha256: '602550b1b6195a3ba1836077fa6a6dda7cc36287e268d310a19085fa83e5b685',
    snapshot_captured_at: '2026-09-14T15:48:00Z',
  },
  OKTOS_GUIDANCE: {
    source_id: 'S2',
    title: 'Example government guidance: AI egress monitoring',
    url: 'https://example-gov-advisory.invalid/ai-egress-monitoring',
    domain: 'example-gov-advisory.invalid',
    access_date: '2026-09-14',
    relevance_score: '0.96',
    content_type: 'Example government guidance',
    key_findings:
      'Details telemetry requirements for outbound model-provider HTTPS relays, process lineage auditing, and egress allowlisting.',
    text: [
      'Adversaries abused encrypted HTTPS calls to commercial model-provider APIs as covert command-and-control relay beacons for autonomous post-exploitation tasking.',
      'EDR and proxy telemetry flagged non-browser user-space binaries spawning shells immediately after periodic TLS POST beacons to external LLM API endpoints.',
      'Enforce egress allowlists for model-provider API gateways and restrict non-interactive host access to inference tokens.',
    ].join('\n'),
    snapshot_sha256: '0fc2eb49522771be77257fc93a026a808eabf1b007b967545b92cccd44a09234',
    snapshot_captured_at: '2026-09-14T15:48:30Z',
  },
  OKTOS_STANDARD: {
    source_id: 'S3',
    title: 'Example security standard: Agent tool-chain controls',
    url: 'https://example-security-standard.invalid/agent-tool-chains',
    domain: 'example-security-standard.invalid',
    access_date: '2026-09-14',
    relevance_score: '0.95',
    content_type: 'Example security standard',
    key_findings:
      'Catalogs prompt-injected tool chaining failure modes, runtime transcript artifacts, and least-privilege tool sandboxing.',
    text: [
      'Local agent runtime transcripts and temporary JSON tool-call caches preserve prompt-injected operator tool chains after implant execution.',
      'Isolate agent tool execution in least-privilege sandboxes with explicit human approval gates for shell or network actions.',
    ].join('\n'),
    snapshot_sha256: 'e3726120e1aba3d8c2bee0f23b454f08d30e3a818ba8c7ca2a6a726d96655887',
    snapshot_captured_at: '2026-09-14T15:49:00Z',
  },
  BRUTE_RATEL_KNOWLEDGE_BASE: {
    source_id: 'S1',
    title: 'Example threat knowledge base: Brute Ratel C4',
    url: 'https://example-threat-kb.invalid/brute-ratel-c4',
    domain: 'example-threat-kb.invalid',
    access_date: '2026-09-14',
    relevance_score: '0.98',
    content_type: 'Example knowledge base',
    key_findings:
      'Details Badger payload techniques including DLL sideloading and defense evasion.',
    text:
      'Inspect signed binaries loading unsigned DLLs from temporary or mounted removable media paths.',
    snapshot_sha256: 'dba3bc7fc624e1a4d8e836518152d390f6dab302a8fbc6d754991657f3ab6083',
    snapshot_captured_at: '2026-09-14T00:00:00Z',
  },
  BRUTE_RATEL_RESEARCH: {
    source_id: 'S2',
    title: 'Example vendor research: Brute Ratel C4 abuse',
    url: 'https://example-vendor-research.invalid/brute-ratel-c4',
    domain: 'example-vendor-research.invalid',
    access_date: '2026-09-14',
    relevance_score: '0.94',
    content_type: 'Example threat research',
    key_findings:
      'Documents operational intrusion chains delivering Badger payloads via ISO containers.',
    text:
      'Monitor in-memory payload execution coupled with anomalous outbound HTTPS beacon intervals.',
    snapshot_sha256: 'a5cdc3bfae8775be69cf6b180a885459f15cd9fe44d08df7e5d6e02066478abf',
    snapshot_captured_at: '2026-09-14T00:00:00Z',
  },
  LOCKBIT_ADVISORY: {
    source_id: 'S1',
    title: 'Example government advisory: LockBit',
    url: 'https://example-gov-advisory.invalid/lockbit',
    domain: 'example-gov-advisory.invalid',
    access_date: '2026-09-14',
    relevance_score: '0.97',
    content_type: 'Example government advisory',
    key_findings:
      'Documents affiliate initial access, credential dumping, and Group Policy encryption patterns.',
    text:
      'Restrict unauthorized Group Policy edits and enforce offline, immutable backup verification.',
    snapshot_sha256: 'b843e07fd42f377073c5c21e112985a5a15a27881b5d83c0d9f307fea33cc14c',
    snapshot_captured_at: '2026-09-14T00:00:00Z',
  },
} as const;

type ExampleSource = (typeof EXAMPLE_SOURCES)[keyof typeof EXAMPLE_SOURCES];
type ReportEvidence = Pick<
  ReportDetail,
  'web_sources' | 'claim_attributions' | 'evidence_admissibility'
>;

export const SANDBOX_EXAMPLE_SOURCE_TEXTS: readonly string[] = Object.values(EXAMPLE_SOURCES).map(
  (source) => source.text,
);

// A claim quotes the same words from each source unless it names other excerpts.
function makeExampleEvidence(
  sources: readonly ExampleSource[],
  claims: readonly {
    claim_class: ClaimAttributionEntry['claim_class'];
    claim: string;
    source_ids: readonly string[];
    excerpts?: readonly string[];
  }[],
): ReportEvidence {
  const hashes = new Map<string, string>(
    sources.map((source) => [source.source_id, source.snapshot_sha256]),
  );
  return {
    web_sources: sources.map((source) => ({
      source_id: source.source_id,
      title: source.title,
      url: source.url,
      domain: source.domain,
      access_date: source.access_date,
      relevance_score: source.relevance_score,
      content_type: source.content_type,
      key_findings: source.key_findings,
      evidence_purpose: 'operational',
      evidence_disposition: 'admitted',
      evidence_snapshot_status: 'captured',
      evidence_snapshot_sha256: source.snapshot_sha256,
      evidence_snapshot_captured_at: source.snapshot_captured_at,
      evidence_snapshot_final_url: source.url,
    })),
    claim_attributions: claims.map((entry) => ({
      claim_class: entry.claim_class,
      claim: entry.claim,
      evidence_role: 'direct_evidence',
      source_ids: [...entry.source_ids],
      supporting_evidence: entry.source_ids.map((sourceId, index) => ({
        source_id: sourceId,
        excerpt: entry.excerpts?.[index] ?? entry.claim,
        snapshot_sha256: hashes.get(sourceId)!,
      })),
    })),
    evidence_admissibility: {
      ...makePassedAdmissibility(sources.length, claims.length),
      source_observations: sources.map((source) => ({
        source_id: source.source_id,
        title: source.title,
        url: source.url,
        domain: source.domain,
        purpose: 'operational',
        disposition: 'admitted',
        reason: 'Made-up example source, treated as operational evidence in this sandbox.',
        rule_id: 'source.operational-admitted',
        snapshot_status: 'captured',
        snapshot_sha256: source.snapshot_sha256,
        snapshot_captured_at: source.snapshot_captured_at,
        snapshot_final_url: source.url,
      })),
    },
  };
}

const OKTOS_CLAIMS = [
  {
    claim_class: 'threat_activity' as const,
    claim_field: 'riskFactors',
    claim_index: 0,
    claim:
      'Oktos operators tasked autonomous LLM implants to adapt post-exploitation steps and relay command output through encrypted HTTPS calls to commercial model-provider APIs.',
    source_ids: ['S1', 'S2'],
    excerpts: [
      'Oktos operators tasked autonomous LLM implants to adapt post-exploitation steps and relay command output through encrypted HTTPS calls to commercial model-provider APIs.',
      'Adversaries abused encrypted HTTPS calls to commercial model-provider APIs as covert command-and-control relay beacons for autonomous post-exploitation tasking.',
    ],
  },
  {
    claim_class: 'forensic_artifact' as const,
    claim_field: 'logArtifacts',
    claim_index: 0,
    claim:
      'Local agent runtime transcripts and temporary JSON tool-call caches preserve prompt-injected operator tool chains after implant execution.',
    source_ids: ['S3'],
    excerpts: [
      'Local agent runtime transcripts and temporary JSON tool-call caches preserve prompt-injected operator tool chains after implant execution.',
    ],
  },
  {
    claim_class: 'detection_indicator' as const,
    claim_field: 'behavioralIndicators',
    claim_index: 0,
    claim:
      'EDR and proxy telemetry flagged non-browser user-space binaries spawning shells immediately after periodic TLS POST beacons to external LLM API endpoints.',
    source_ids: ['S2'],
    excerpts: [
      'EDR and proxy telemetry flagged non-browser user-space binaries spawning shells immediately after periodic TLS POST beacons to external LLM API endpoints.',
    ],
  },
  {
    claim_class: 'mitigation_action' as const,
    claim_field: 'preventiveMeasures',
    claim_index: 0,
    claim:
      'Enforce egress allowlists for model-provider API gateways, restrict non-interactive host access to inference tokens, and isolate agent tool execution in least-privilege sandboxes.',
    source_ids: ['S2', 'S3'],
    excerpts: [
      'Enforce egress allowlists for model-provider API gateways and restrict non-interactive host access to inference tokens.',
      'Isolate agent tool execution in least-privilege sandboxes with explicit human approval gates for shell or network actions.',
    ],
  },
] as const;

const OKTOS_SOURCES = [
  EXAMPLE_SOURCES.OKTOS_KNOWLEDGE_BASE,
  EXAMPLE_SOURCES.OKTOS_GUIDANCE,
  EXAMPLE_SOURCES.OKTOS_STANDARD,
] as const;
const OKTOS_EVIDENCE = makeExampleEvidence(OKTOS_SOURCES, OKTOS_CLAIMS);

const SANDBOX_SEED_CORPUS: readonly ReportDetail[] = [
  {
    ...makePassedSeedDefaults(),
    id: 'sandbox-sliver-c2',
    tool_name: 'Sliver C2',
    threat_type: 'post_exploitation_framework',
    created_at: '2026-09-14T16:10:00.000Z',
    processing_time_ms: 41200,
    evaluated_at: '2026-09-14T16:12:00.000Z',
    analyst_disposition: 'accepted',
    eligible_for_handoff: true,
    current_disposition: {
      id: 'sandbox-seed-disp-sliver-1',
      disposition: 'accepted',
      note: 'Findings checked against both example sources. Ready for SOC handoff.',
      evaluation_attempt: 1,
      created_at: '2026-09-14T16:30:00.000Z',
      is_current: true,
    },
    disposition_history: [
      {
        id: 'sandbox-seed-disp-sliver-1',
        disposition: 'accepted',
        note: 'Findings checked against both example sources. Ready for SOC handoff.',
        evaluation_attempt: 1,
        created_at: '2026-09-14T16:30:00.000Z',
        is_current: true,
      },
    ],
    content_preview:
      'Open-source Go command-and-control framework with mTLS, WireGuard, HTTP(S), and DNS implant transports.',
    markdown_content: [
      '# Sliver C2',
      '',
      '## Executive Summary',
      '',
      'Sliver is an open-source adversary emulation framework written in Go that supports encrypted mTLS, WireGuard, HTTP(S), and DNS implants. [S1](#source-S1)',
      '',
      '## Observed Adversary Activity',
      '',
      '- Threat actors have adopted Sliver as a cross-platform command-and-control alternative for persistence and lateral movement after initial compromise. [S2](#source-S2)',
      '',
      '## Detection Guidance',
      '',
      '- Hunt for unsigned Go binaries initiating long-lived mTLS or DNS beaconing from user-writable directories. [S1](#source-S1) [S2](#source-S2)',
      '- Alert on unexpected `named pipe` pivoting and remote service creation immediately following anomalous outbound TLS sessions. [S2](#source-S2)',
    ].join('\n'),
    ...makeExampleEvidence(
      [EXAMPLE_SOURCES.SLIVER_KNOWLEDGE_BASE, EXAMPLE_SOURCES.SLIVER_ADVISORY],
      [
        {
          claim_class: 'threat_activity',
          claim: 'Threat actors have adopted Sliver as a cross-platform command-and-control alternative for persistence and lateral movement.',
          source_ids: ['S2'],
        },
        {
          claim_class: 'detection_indicator',
          claim: 'Hunt for unsigned Go binaries initiating long-lived mTLS or DNS beaconing from user-writable directories.',
          source_ids: ['S1', 'S2'],
        },
      ],
    ),
    search_tags: ['sliver', 'c2', 'post-exploitation', 'sandbox'],
    research_route: makeStandardRoute('google/gemma-4-26b-a4b-it:free', 'google-ai-studio', 3),
    synthesis_route: makeStandardRoute('google/gemini-2.5-flash', 'google-ai-studio', 1),
    evaluation_route: makeStandardRoute('google/gemma-4-31b-it:free', 'google-ai-studio', 8),
  },
  {
    ...makePassedSeedDefaults(),
    id: 'sandbox-oktos-agentic-c2',
    tool_name: 'Oktos Agentic C2 Framework',
    threat_type: 'post_exploitation_framework',
    created_at: '2026-09-14T15:50:00.000Z',
    processing_time_ms: 46300,
    evaluated_at: '2026-09-14T15:52:00.000Z',
    analyst_disposition: 'unreviewed',
    eligible_for_handoff: false,
    current_disposition: null,
    disposition_history: [],
    content_preview:
      'Autonomous LLM-driven command-and-control framework using encrypted API-provider relay beacons and prompt-injected operator tool chains.',
    markdown_content: [
      '# Oktos Agentic C2 Framework',
      '',
      '## Executive Summary',
      '',
      'Oktos is an autonomous agentic command-and-control framework that delegates host discovery and follow-on tasking to an LLM reasoning loop while relaying telemetry through encrypted HTTPS calls to commercial model-provider APIs. [S1](#source-S1) [S2](#source-S2)',
      '',
      '## Observed Adversary Activity',
      '',
      '- Oktos operators tasked autonomous LLM implants to adapt post-exploitation steps and relay command output through encrypted HTTPS calls to commercial model-provider APIs. [S1](#source-S1) [S2](#source-S2)',
      '- Prompt-injected operator tool chains bridge local shell utilities and structured function-calling loops without relying on static operator scripts. [S1](#source-S1) [S3](#source-S3)',
      '',
      '## Forensic Artifacts',
      '',
      '- Local agent runtime transcripts and temporary JSON tool-call caches preserve prompt-injected operator tool chains after implant execution. [S3](#source-S3)',
      '',
      '## Detection Guidance',
      '',
      '- EDR and proxy telemetry flagged non-browser user-space binaries spawning shells immediately after periodic TLS POST beacons to external LLM API endpoints. [S2](#source-S2)',
      '',
      '```sigma',
      'title: Non-Browser Process Spawning Shell After LLM API Egress',
      'status: experimental',
      'logsource:',
      '  category: process_creation',
      '  product: linux',
      'detection:',
      '  selection_parent:',
      '    ParentImage|startswith:',
      '      - "/tmp/"',
      '      - "/var/tmp/"',
      '  selection_shell:',
      '    Image|endswith:',
      '      - "/sh"',
      '      - "/bash"',
      '      - "/zsh"',
      '  condition: selection_parent and selection_shell',
      '```',
      '',
      '## Mitigation Priorities',
      '',
      '- Enforce egress allowlists for model-provider API gateways, restrict non-interactive host access to inference tokens, and isolate agent tool execution in least-privilege sandboxes. [S2](#source-S2) [S3](#source-S3)',
    ].join('\n'),
    ...OKTOS_EVIDENCE,
    threat_data: {
      coreMetadata: {
        name: 'Oktos Agentic C2 Framework',
        category: 'Agentic C2 Framework',
        firstSeen: '2026',
      },
      commandAndControl: {
        protocols: ['HTTPS/TLS API-provider relay beacons'],
        beaconPattern: 'Jittered JSON POST intervals proxied through commercial inference gateways.',
        commonCommands: [],
      },
      threatIntelligence: {
        riskAssessment: {
          riskFactors: [OKTOS_CLAIMS[0].claim],
        },
      },
      forensicArtifacts: {
        logArtifacts: [OKTOS_CLAIMS[1].claim],
      },
      detectionAndMitigation: {
        behavioralIndicators: [OKTOS_CLAIMS[2].claim],
      },
      mitigationAndResponse: {
        preventiveMeasures: [OKTOS_CLAIMS[3].claim],
      },
      webSearchSources: {
        primarySources: OKTOS_SOURCES.map((src) => ({
          sourceId: src.source_id,
          title: src.title,
          url: src.url,
          domain: src.domain,
          accessDate: src.access_date,
          relevanceScore: src.relevance_score,
          contentType: src.content_type,
          keyFindings: src.key_findings,
          evidencePurpose: 'operational',
          evidenceDisposition: 'admitted',
          evidenceSnapshotStatus: 'captured',
          evidenceSnapshotSha256: src.snapshot_sha256,
          evidenceSnapshotCapturedAt: src.snapshot_captured_at,
          evidenceSnapshotFinalUrl: src.url,
        })),
      },
      claimAttribution: {
        schemaVersion: CURRENT_CLAIM_ATTRIBUTION_WIRE_VERSION,
        claims: OKTOS_CLAIMS.map((entry, index) => ({
          claimClass: entry.claim_class,
          claimField: entry.claim_field,
          claimIndex: entry.claim_index,
          evidenceRole: 'direct_evidence',
          claim: entry.claim,
          sourceIds: [...entry.source_ids],
          supportingEvidence: OKTOS_EVIDENCE.claim_attributions[index].supporting_evidence!.map(
            (item) => ({
              sourceId: item.source_id,
              excerpt: item.excerpt,
              snapshotSha256: item.snapshot_sha256,
            }),
          ),
        })),
      },
      evidenceAdmissibility: {
        schemaVersion: EVIDENCE_ADMISSIBILITY_WIRE_VERSION,
        status: 'passed',
      },
    },
    search_tags: ['oktos', 'agentic-c2', 'ai-security', 'post-exploitation', 'sandbox'],
    research_route: makeStandardRoute('google/gemma-4-26b-a4b-it:free', 'google-ai-studio', 3),
    synthesis_route: makeStandardRoute('google/gemini-2.5-flash', 'google-ai-studio', 1),
    evaluation_route: makeStandardRoute('google/gemma-4-31b-it:free', 'google-ai-studio', 8),
  },
  {
    ...makePassedSeedDefaults(),
    id: 'sandbox-brute-ratel',
    tool_name: 'Brute Ratel C4',
    threat_type: 'command_and_control',
    created_at: '2026-09-14T15:20:00.000Z',
    processing_time_ms: 48600,
    evaluated_at: '2026-09-14T15:22:00.000Z',
    analyst_disposition: 'unreviewed',
    eligible_for_handoff: false,
    current_disposition: null,
    disposition_history: [],
    content_preview:
      'Commercial red-team Badger payload observed in targeted intrusions using DLL sideloading and indirect syscalls.',
    markdown_content: [
      '# Brute Ratel C4',
      '',
      '## Executive Summary',
      '',
      'Brute Ratel C4 is a commercial red-team platform whose Badger implant has been abused in intrusion campaigns featuring ISO/LNK delivery and DLL sideloading. [S1](#source-S1)',
      '',
      '## Detection Guidance',
      '',
      '- Inspect signed binaries loading unsigned DLLs from temporary or mounted removable media paths. [S1](#source-S1)',
      '- Monitor in-memory payload execution coupled with anomalous outbound HTTPS beacon intervals. [S2](#source-S2)',
    ].join('\n'),
    ...makeExampleEvidence(
      [EXAMPLE_SOURCES.BRUTE_RATEL_KNOWLEDGE_BASE, EXAMPLE_SOURCES.BRUTE_RATEL_RESEARCH],
      [
        {
          claim_class: 'detection_indicator',
          claim: 'Inspect signed binaries loading unsigned DLLs from temporary or mounted removable media paths.',
          source_ids: ['S1'],
        },
      ],
    ),
    search_tags: ['brute-ratel', 'badger', 'c2', 'sandbox'],
    research_route: makeStandardRoute('google/gemma-4-26b-a4b-it:free', 'google-ai-studio', 4),
    synthesis_route: makeStandardRoute('google/gemini-2.5-flash', 'google-ai-studio', 1),
    evaluation_route: makeStandardRoute('google/gemma-4-31b-it:free', 'google-ai-studio', 8),
  },
  {
    id: 'sandbox-lockbit-conflict',
    tool_name: 'LockBit 3.0 Affiliate Tradecraft',
    category: 'malware',
    threat_type: 'ransomware',
    classification_status: 'reconciled',
    claim_attribution_status: 'attributed',
    claim_attribution_version: CURRENT_CLAIM_ATTRIBUTION_WIRE_VERSION,
    evidence_admissibility_status: 'passed',
    evidence_admissibility_version: EVIDENCE_ADMISSIBILITY_WIRE_VERSION,
    evaluation_verdict: 'needs_enhancement',
    evaluation_schema_version: EVALUATION_SCHEMA_VERSION,
    checks_passed: 25,
    checks_total: 28,
    blocking_failures: 0,
    advisory_failures: 3,
    quality_score: null,
    created_at: '2026-09-14T13:45:00.000Z',
    processing_time_ms: 54100,
    status: 'completed',
    generation_stage: 'completed',
    evaluation_status: 'completed',
    evaluation_attempts: 1,
    evaluated_at: '2026-09-14T13:48:00.000Z',
    review_status: 'needs_attention',
    analyst_disposition: 'unreviewed',
    eligible_for_judgment: true,
    eligible_for_acceptance: true,
    eligible_for_handoff: false,
    current_disposition: null,
    disposition_history: [],
    content_preview:
      'Ransomware-as-a-service affiliate tooling profile with one recorded cross-section timeline inconsistency requiring analyst justification before acceptance.',
    markdown_content: [
      '# LockBit 3.0 Affiliate Tradecraft',
      '',
      '## Executive Summary',
      '',
      'LockBit 3.0 affiliates pair living-off-the-land reconnaissance with rapid Active Directory deployment and double-extortion staging. [S1](#source-S1)',
      '',
      '## Mitigation Priorities',
      '',
      '- Restrict unauthorized Group Policy edits and enforce offline, immutable backup verification. [S1](#source-S1)',
    ].join('\n'),
    ...makeExampleEvidence(
      [EXAMPLE_SOURCES.LOCKBIT_ADVISORY],
      [
        {
          claim_class: 'mitigation_action',
          claim: 'Restrict unauthorized Group Policy edits and enforce offline, immutable backup verification.',
          source_ids: ['S1'],
        },
      ],
    ),
    quality_assessment: {
      evaluation_schema_version: EVALUATION_SCHEMA_VERSION,
      verdict: 'needs_enhancement',
      overall_score: null,
      checks_passed: 25,
      checks_total: 28,
      blocking_failures: 0,
      advisory_failures: 3,
      needs_improvement: true,
      section_validations: {
        detectionAndMitigation: {
          section: 'detectionAndMitigation',
          is_critical: true,
          was_evaluated: true,
          verdict: 'needs_enhancement',
          checks_passed: 3,
          checks_total: 5,
          blocking_failures: 0,
          advisory_failures: 2,
          checks: [
            {
              check_id: 'detection.direct_source_citation',
              label: 'Detection claims cite direct operational sources',
              severity: 'advisory',
              source: 'judge',
              passed: false,
              finding: 'Add a direct event-ID reference for Group Policy deployment telemetry.',
            },
          ],
        },
      },
      summary: {
        total_sections: 7,
        evaluated_sections: 7,
        passed_sections: 6,
        enhance_sections: 1,
        failed_sections: 0,
        unavailable_sections: 0,
        checks_passed: 25,
        checks_total: 28,
        blocking_failures: 0,
        advisory_failures: 3,
      },
      consistency: {
        was_evaluated: true,
        passed: false,
        checks_passed: 3,
        checks_total: 4,
        timeline_consistent: false,
        technical_claims_consistent: true,
        terminology_consistent: true,
        evidence_boundaries_respected: true,
        inconsistencies: [
          'The executive summary references 2023 builder leakage while the campaign timeline cites 2024 affiliate infrastructure without reconciling the span.',
        ],
        recommendations: ['Reconcile the builder-leak date with the observed affiliate campaign window before reuse.'],
      },
    },
    search_tags: ['lockbit', 'ransomware', 'advisory-conflict', 'sandbox'],
    research_route: makeStandardRoute('google/gemma-4-26b-a4b-it:free', 'google-ai-studio', 3),
    synthesis_route: makeStandardRoute('google/gemini-2.5-flash', 'google-ai-studio', 1),
    evaluation_route: makeStandardRoute('google/gemma-4-31b-it:free', 'google-ai-studio', 10, {
      selected: 'google/gemma-4-31b-it',
      actual: 'google/gemma-4-31b-it',
      actualProvider: 'Friendli',
    }),
  },
  {
    id: 'sandbox-noodle-rat-blocked',
    tool_name: 'Noodle RAT (Admissibility Blocked)',
    category: 'malware',
    threat_type: 'remote_access_trojan',
    classification_status: 'recorded',
    claim_attribution_status: 'attributed',
    claim_attribution_version: CURRENT_CLAIM_ATTRIBUTION_WIRE_VERSION,
    evidence_admissibility_status: 'blocked',
    evidence_admissibility_version: EVIDENCE_ADMISSIBILITY_WIRE_VERSION,
    evaluation_verdict: 'fail',
    evaluation_schema_version: EVALUATION_SCHEMA_VERSION,
    checks_passed: 22,
    checks_total: 28,
    blocking_failures: 2,
    advisory_failures: 4,
    quality_score: null,
    created_at: '2026-09-14T11:30:00.000Z',
    processing_time_ms: 43900,
    status: 'completed',
    generation_stage: 'completed',
    evaluation_status: 'completed',
    evaluation_attempts: 1,
    evaluated_at: '2026-09-14T11:33:00.000Z',
    review_status: 'needs_attention',
    analyst_disposition: 'unreviewed',
    eligible_for_judgment: true,
    eligible_for_acceptance: false,
    eligible_for_handoff: false,
    current_disposition: null,
    disposition_history: [
      {
        id: 'sandbox-seed-disp-noodle-prior',
        disposition: 'accepted',
        note: 'Historical acceptance from prior vintage before deterministic evidence checks flagged RFC 5737 space.',
        evaluation_attempt: 0,
        created_at: '2026-09-13T18:00:00.000Z',
        is_current: false,
      },
    ],
    content_preview:
      'Fail-closed adversarial profile blocked by documentation-only IP space and an excluded training scenario source.',
    markdown_content: [
      '# Noodle RAT (Admissibility Blocked)',
      '',
      '> Synthetic sandbox record illustrating fail-closed evidence admissibility.',
      '',
      '## Quarantined Proposal',
      '',
      'A draft claim proposed blocking `198.51.100.42` based on a tabletop training card. Deterministic checks excluded the training source and rejected the RFC 5737 documentation IP, preventing acceptance and handoff.',
    ].join('\n'),
    web_sources: [],
    claim_attributions: [
      {
        claim_class: 'detection_indicator',
        claim: '198.51.100.42 is active Noodle RAT command-and-control infrastructure.',
        evidence_role: 'direct_evidence',
        source_ids: ['S1'],
      },
    ],
    evidence_admissibility: {
      schema_version: EVIDENCE_ADMISSIBILITY_WIRE_VERSION,
      status: 'blocked',
      source_observations: [
        {
          source_id: 'S1',
          title: 'Example training card: Noodle RAT tabletop exercise',
          url: 'https://example-training.invalid/noodle-rat-tabletop',
          domain: 'example-training.invalid',
          purpose: 'excluded_non_operational',
          disposition: 'excluded',
          reason: 'Training, tabletop, or fictional scenario material is not operational evidence.',
          rule_id: 'source.training-scenario',
        },
      ],
      indicator_observations: [
        {
          claim_field: 'ips',
          claim_index: 0,
          value: '198.51.100.42',
          disposition: 'rejected',
          reason: 'Documentation-only TEST-NET-2 address space cannot be promoted as a malicious indicator.',
          rule_id: 'indicator.ip-documentation',
        },
      ],
      blocking_findings: [
        'ips[0] was rejected: Documentation-only TEST-NET-2 address space cannot be promoted as a malicious indicator.',
        'Operational claim cites S1, which is excluded_non_operational.',
      ],
      summary: {
        operationalSources: 0,
        contextSources: 0,
        excludedSources: 1,
        admittedIndicators: 0,
        contextIndicators: 0,
        rejectedIndicators: 1,
        coveredOperationalClaims: 1,
      },
    },
    quality_assessment: {
      evaluation_schema_version: EVALUATION_SCHEMA_VERSION,
      verdict: 'fail',
      overall_score: null,
      checks_passed: 22,
      checks_total: 28,
      blocking_failures: 2,
      advisory_failures: 4,
      needs_improvement: true,
      critical_issues: [
        'Operational indicator 198.51.100.42 belongs to RFC 5737 documentation space.',
        'Operational claim cites excluded training scenario source S1.',
      ],
      section_validations: {
        detectionAndMitigation: {
          section: 'detectionAndMitigation',
          is_critical: true,
          was_evaluated: true,
          verdict: 'fail',
          checks_passed: 2,
          checks_total: 4,
          blocking_failures: 2,
          advisory_failures: 0,
          checks: [
            {
              check_id: 'ioc_validity',
              label: 'Operational indicators exclude documentation-only ranges',
              severity: 'blocking',
              source: 'deterministic',
              passed: false,
              finding: '198.51.100.42 belongs to RFC 5737 TEST-NET-2 documentation space.',
            },
          ],
        },
      },
      summary: {
        total_sections: 7,
        evaluated_sections: 7,
        passed_sections: 6,
        enhance_sections: 0,
        failed_sections: 1,
        unavailable_sections: 0,
        checks_passed: 22,
        checks_total: 28,
        blocking_failures: 2,
        advisory_failures: 4,
      },
    },
    search_tags: ['noodle-rat', 'blocked', 'evidence-safety', 'sandbox'],
    research_route: makeStandardRoute('google/gemma-4-26b-a4b-it:free', 'google-ai-studio', 2),
    synthesis_route: makeStandardRoute('google/gemini-2.5-flash', 'google-ai-studio', 1),
    evaluation_route: makeStandardRoute('google/gemma-4-31b-it:free', 'google-ai-studio', 6),
  },
  {
    id: 'sandbox-lumma-needs-eval',
    tool_name: 'Lumma Stealer',
    category: 'malware',
    threat_type: 'infostealer',
    classification_status: 'recorded',
    claim_attribution_status: 'attributed',
    claim_attribution_version: CURRENT_CLAIM_ATTRIBUTION_WIRE_VERSION,
    evidence_admissibility_status: 'unassessed',
    evidence_admissibility_version: EVIDENCE_ADMISSIBILITY_WIRE_VERSION,
    evaluation_verdict: 'unrecorded',
    evaluation_schema_version: null,
    checks_passed: null,
    checks_total: null,
    blocking_failures: null,
    advisory_failures: null,
    quality_score: null,
    created_at: '2026-09-14T09:15:00.000Z',
    processing_time_ms: 36400,
    status: 'completed',
    generation_stage: 'completed',
    evaluation_status: 'failed',
    evaluation_error_code: 'evaluator_unavailable',
    evaluation_attempts: 1,
    evaluated_at: null,
    review_status: 'needs_evaluation',
    analyst_disposition: 'unreviewed',
    eligible_for_judgment: false,
    eligible_for_acceptance: false,
    eligible_for_handoff: false,
    current_disposition: null,
    disposition_history: [],
    content_preview:
      'Preserved infostealer draft whose evaluator run failed; judgment and handoff remain locked until evaluation succeeds.',
    markdown_content: [
      '# Lumma Stealer',
      '',
      '## Executive Summary',
      '',
      'Lumma Stealer is a C-based information stealer distributed through malvertising and fake verification lures to harvest browser credentials and session tokens. [S1](#source-S1)',
      '',
      '> Automated criterion evaluation failed for this draft. The narrative is preserved, but analyst judgment and export handoff remain locked.',
    ].join('\n'),
    web_sources: [
      {
        source_id: 'S1',
        title: 'Example government alert: Lumma Stealer distribution',
        url: 'https://example-gov-advisory.invalid/lumma-stealer',
        domain: 'example-gov-advisory.invalid',
        access_date: '2026-09-14',
        relevance_score: '0.96',
        content_type: 'Example government alert',
        key_findings: 'Summarizes credential theft mechanics and fake CAPTCHA delivery chains.',
      },
    ],
    claim_attributions: [],
    evidence_admissibility: {
      schema_version: EVIDENCE_ADMISSIBILITY_WIRE_VERSION,
      status: 'unassessed',
      source_observations: [],
      indicator_observations: [],
      blocking_findings: [],
      summary: { operationalSources: 1, excludedSources: 0 },
    },
    quality_assessment: null,
    search_tags: ['lumma', 'infostealer', 'needs-evaluation', 'sandbox'],
    research_route: makeStandardRoute('google/gemma-4-26b-a4b-it:free', 'google-ai-studio', 3, {
      selected: 'google/gemma-4-26b-a4b-it',
      actual: 'google/gemma-4-26b-a4b-it',
      actualProvider: 'OpenRouter Fallback',
    }),
    synthesis_route: makeStandardRoute('google/gemini-2.5-flash', 'google-ai-studio', 1),
    evaluation_route: null,
  },
  {
    id: 'sandbox-havoc-failed',
    tool_name: 'Havoc C2',
    category: 'malware',
    threat_type: 'post_exploitation_framework',
    classification_status: 'unrecorded',
    claim_attribution_status: 'unattributed',
    claim_attribution_version: CURRENT_CLAIM_ATTRIBUTION_WIRE_VERSION,
    evidence_admissibility_status: 'unassessed',
    evidence_admissibility_version: EVIDENCE_ADMISSIBILITY_WIRE_VERSION,
    evaluation_verdict: 'unrecorded',
    evaluation_schema_version: null,
    checks_passed: null,
    checks_total: null,
    blocking_failures: null,
    advisory_failures: null,
    quality_score: null,
    created_at: '2026-09-14T08:05:00.000Z',
    processing_time_ms: 14800,
    status: 'failed',
    generation_stage: 'failed',
    generation_failure_stage: 'validating',
    generation_error_code: 'provider_unavailable',
    generation_retryable: true,
    generation_failure: {
      schema_version: GENERATION_FAILURE_SCHEMA_VERSION,
      error_code: 'provider_unavailable',
      retryable: true,
      stage: 'validating',
      route_attempts: [
        {
          requested_model: 'google/gemma-4-26b-a4b-it:free',
          selected_model: 'google/gemma-4-26b-a4b-it:free',
          provider: 'google-ai-studio',
          outcome: 'failed',
          error_code: 'provider_unavailable',
          retryable: true,
        },
      ],
    },
    evaluation_status: 'unrecorded',
    evaluation_attempts: 0,
    evaluated_at: null,
    review_status: 'generation_failed',
    analyst_disposition: 'unreviewed',
    eligible_for_judgment: false,
    eligible_for_acceptance: false,
    eligible_for_handoff: false,
    current_disposition: null,
    disposition_history: [],
    content_preview: 'Generation failed during section validation before a reviewable narrative was saved.',
    markdown_content: undefined,
    web_sources: [],
    claim_attributions: [],
    evidence_admissibility: null,
    quality_assessment: null,
    search_tags: ['havoc', 'failed-generation', 'sandbox'],
    research_route: null,
    synthesis_route: null,
    evaluation_route: null,
  },
];

export function createSandboxSeedReports(): ReportDetail[] {
  return structuredClone(SANDBOX_SEED_CORPUS) as ReportDetail[];
}

function isAcceptanceAllowed(report: ReportDetail): boolean {
  const verdict = resolveEvaluationVerdict(report);
  return (
    report.eligible_for_judgment === true &&
    report.eligible_for_acceptance === true &&
    report.evidence_admissibility_status === 'passed' &&
    report.evaluation_status === 'completed' &&
    verdict !== 'fail' &&
    verdict !== 'unrecorded'
  );
}

export function applySandboxDisposition(
  report: ReportDetail,
  disposition: StoredAnalystDisposition,
  note = '',
  nowIso: string = new Date().toISOString(),
): ReportDetail {
  if (!report.eligible_for_judgment) {
    throw new SandboxDispositionError(
      'ineligible_for_judgment',
      'This sandbox record is not eligible for analyst judgment.',
    );
  }

  const acceptanceAllowed = isAcceptanceAllowed(report);
  if (disposition === 'accepted' && !acceptanceAllowed) {
    throw new SandboxDispositionError(
      'acceptance_blocked',
      'Acceptance is blocked until evaluation and evidence admissibility pass.',
    );
  }

  const trimmedNote = note.trim();
  const conflictCount = getRecordedConflictCount(report.quality_assessment);
  if (disposition === 'accepted' && conflictCount > 0 && trimmedNote.length === 0) {
    throw new SandboxDispositionError(
      'conflict_note_required',
      'A justification note is required to accept a record with recorded conflicts.',
    );
  }

  const priorHistory = report.disposition_history.map((event) => ({
    ...event,
    is_current: false,
  }));

  const nextEvent: AnalystDispositionEvent = {
    id: `sandbox-disp-${report.id}-v${report.evaluation_attempts}-${priorHistory.length + 1}`,
    disposition,
    note: trimmedNote.length > 0 ? trimmedNote : null,
    evaluation_attempt: report.evaluation_attempts,
    created_at: nowIso,
    is_current: true,
  };

  return {
    ...report,
    analyst_disposition: disposition,
    current_disposition: nextEvent,
    disposition_history: [...priorHistory, nextEvent],
    eligible_for_acceptance: acceptanceAllowed,
    eligible_for_handoff: acceptanceAllowed && disposition === 'accepted',
  };
}

const VERDICT_SORT_RANK: Record<EvaluationVerdict, number | null> = {
  pass: 4,
  needs_enhancement: 3,
  fail: 2,
  legacy_likert: 1,
  unrecorded: null,
};

function matchesReviewState(report: ReportDetail, reviewState: string): boolean {
  if (!reviewState || reviewState === 'all') {
    return true;
  }
  if (reviewState === 'actionable') {
    if (report.review_status === 'generation_failed' || report.review_status === 'needs_evaluation') {
      return true;
    }
    return (
      (report.review_status === 'needs_attention' || report.review_status === 'reviewable') &&
      (report.analyst_disposition === 'unreviewed' || report.analyst_disposition === 'needs_revision')
    );
  }
  if (
    reviewState === 'unreviewed' ||
    reviewState === 'accepted' ||
    reviewState === 'needs_revision' ||
    reviewState === 'rejected'
  ) {
    return report.analyst_disposition === reviewState;
  }
  return report.review_status === reviewState;
}

function compareNullableNumbers(
  left: number | null,
  right: number | null,
  direction: 1 | -1,
): number {
  if (left === null && right === null) return 0;
  if (left === null) return 1;
  if (right === null) return -1;
  return (left - right) * direction;
}

export function querySandboxReports(
  reports: readonly ReportDetail[],
  queryState: Partial<SandboxQueryState> = {},
): ReportDetail[] {
  const merged: SandboxQueryState = { ...defaultSandboxQuery, ...queryState };
  const needle = merged.query.trim().toLowerCase();
  const direction: 1 | -1 = merged.sortOrder === 'asc' ? 1 : -1;

  const filtered = reports.filter((report) => {
    if (needle.length > 0) {
      const searchable = [
        report.tool_name,
        report.category,
        report.threat_type,
        formatTaxonomyLabel(report.category),
        formatTaxonomyLabel(report.threat_type),
      ]
        .join(' ')
        .toLowerCase();
      if (!searchable.includes(needle)) {
        return false;
      }
    }

    if (!matchesReviewState(report, merged.reviewState)) {
      return false;
    }

    if (merged.evaluationGate && resolveEvaluationVerdict(report) !== merged.evaluationGate) {
      return false;
    }

    return true;
  });

  return [...filtered].sort((left, right) => {
    let comparison = 0;
    switch (merged.sortBy) {
      case 'tool_name':
        comparison = left.tool_name.localeCompare(right.tool_name, undefined, { sensitivity: 'base' }) * direction;
        break;
      case 'processing_time_ms':
        comparison = (left.processing_time_ms - right.processing_time_ms) * direction;
        break;
      case 'evaluation_verdict':
        comparison = compareNullableNumbers(
          VERDICT_SORT_RANK[resolveEvaluationVerdict(left)],
          VERDICT_SORT_RANK[resolveEvaluationVerdict(right)],
          direction,
        );
        break;
      case 'quality_score':
        comparison = compareNullableNumbers(left.quality_score, right.quality_score, direction);
        break;
      case 'created_at':
      default:
        comparison = (Date.parse(left.created_at) - Date.parse(right.created_at)) * direction;
        break;
    }

    return comparison !== 0 ? comparison : left.id.localeCompare(right.id);
  });
}

export function exportSandboxPackage(
  reports: readonly ReportDetail[],
  config: ExportConfig,
): string {
  const maxReports =
    typeof config.max_reports === 'number' && Number.isFinite(config.max_reports)
      ? Math.max(1, Math.trunc(config.max_reports))
      : reports.length || 1;

  const selectedIds = [...new Set(config.selected_reports ?? [])];
  if (selectedIds.length > 0) {
    const byId = new Map(reports.map((report) => [report.id, report]));
    let blockedCount = 0;
    const selected: ReportDetail[] = [];

    for (const id of selectedIds.slice(0, maxReports)) {
      const report = byId.get(id);
      if (!report || !report.eligible_for_handoff) {
        blockedCount += 1;
      } else {
        selected.push(report);
      }
    }

    if (blockedCount > 0) {
      throw new ExportHandoffEligibilityError(blockedCount);
    }

    return buildReportExport(selected, config);
  }

  const eligible = reports
    .filter((report) => report.eligible_for_handoff === true)
    .slice(0, maxReports);

  return buildReportExport(eligible, config);
}

async function readIndexedDbOverlays(factory: IDBFactory): Promise<SandboxDispositionOverlay[]> {
  const result = await readIndexedDbStore<SandboxDispositionOverlay[]>(
    factory,
    SANDBOX_STORE_CONFIG,
    'read',
    (store) => store.getAll(),
  );
  return result ?? [];
}

async function writeIndexedDbOverlay(
  factory: IDBFactory,
  overlay: SandboxDispositionOverlay,
): Promise<void> {
  await writeIndexedDbStore(factory, SANDBOX_STORE_CONFIG, 'write', (store) => {
    store.put(overlay);
  });
}

async function clearIndexedDbOverlays(factory: IDBFactory): Promise<void> {
  await writeIndexedDbStore(factory, SANDBOX_STORE_CONFIG, 'clear', (store) => {
    store.clear();
  });
}

function hydrateReportWithOverlay(
  seed: ReportDetail,
  overlay: SandboxDispositionOverlay | undefined,
): ReportDetail {
  if (!overlay || !isValidSandboxOverlay(overlay) || !seed.eligible_for_judgment) {
    return seed;
  }

  const acceptanceAllowed = isAcceptanceAllowed(seed);
  if (overlay.analyst_disposition === 'accepted' && !acceptanceAllowed) {
    return {
      ...seed,
      eligible_for_acceptance: false,
      eligible_for_handoff: false,
    };
  }

  const conflictCount = getRecordedConflictCount(seed.quality_assessment);
  const currentNote = overlay.current_disposition?.note?.trim() ?? '';
  if (overlay.analyst_disposition === 'accepted' && conflictCount > 0 && currentNote.length === 0) {
    return seed;
  }

  // A stored history also holds a copy of the seed's own events. Take their notes from
  // the current seed, so wording corrected since then does not come back.
  const seedNotes = new Map(seed.disposition_history.map((event) => [event.id, event.note]));
  const withSeedNote = (event: AnalystDispositionEvent) =>
    seedNotes.has(event.id) ? { ...event, note: seedNotes.get(event.id) ?? null } : event;

  return {
    ...seed,
    analyst_disposition: overlay.analyst_disposition,
    current_disposition: withSeedNote(overlay.current_disposition),
    disposition_history: (overlay.disposition_history.length > 0
      ? overlay.disposition_history
      : [overlay.current_disposition]
    ).map(withSeedNote),
    eligible_for_acceptance: acceptanceAllowed,
    eligible_for_handoff: acceptanceAllowed && overlay.analyst_disposition === 'accepted',
  };
}

function hydrateReports(overlays: Iterable<unknown>): ReportDetail[] {
  const overlayMap = new Map<string, SandboxDispositionOverlay>();
  for (const overlay of overlays) {
    if (isValidSandboxOverlay(overlay)) {
      overlayMap.set(overlay.report_id, overlay);
    }
  }
  return createSandboxSeedReports().map((seed) =>
    hydrateReportWithOverlay(seed, overlayMap.get(seed.id)),
  );
}

export async function loadSandboxReports(
  idbFactory?: IDBFactory | null,
): Promise<{ reports: ReportDetail[]; storageMode: SandboxStorageMode }> {
  const factory = resolveIndexedDbFactory(idbFactory);
  if (factory) {
    try {
      const overlays = await readIndexedDbOverlays(factory);
      return { reports: hydrateReports(overlays), storageMode: 'indexeddb' };
    } catch {
      return { reports: hydrateReports(memoryOverlays.values()), storageMode: 'memory' };
    }
  }
  return { reports: hydrateReports(memoryOverlays.values()), storageMode: 'memory' };
}

export async function recordSandboxDisposition(
  reportId: string,
  disposition: StoredAnalystDisposition,
  note = '',
  options: { nowIso?: string; idbFactory?: IDBFactory | null } = {},
): Promise<{ reports: ReportDetail[]; updated: ReportDetail; storageMode: SandboxStorageMode }> {
  const current = await loadSandboxReports(options.idbFactory);
  const target = current.reports.find((report) => report.id === reportId);
  if (!target) {
    throw new SandboxDispositionError(
      'ineligible_for_judgment',
      'The requested sandbox record could not be found.',
    );
  }

  const updated = applySandboxDisposition(target, disposition, note, options.nowIso);
  const overlay: SandboxDispositionOverlay = {
    schemaVersion: SANDBOX_OVERLAY_SCHEMA_VERSION,
    report_id: updated.id,
    analyst_disposition: disposition,
    current_disposition: updated.current_disposition!,
    disposition_history: updated.disposition_history,
    eligible_for_handoff: updated.eligible_for_handoff,
    updated_at: updated.current_disposition!.created_at,
  };

  let storageMode: SandboxStorageMode = 'memory';
  const factory = resolveIndexedDbFactory(options.idbFactory);
  if (factory) {
    try {
      await writeIndexedDbOverlay(factory, overlay);
      storageMode = 'indexeddb';
    } catch {
      memoryOverlays.set(overlay.report_id, overlay);
      storageMode = 'memory';
    }
  } else {
    memoryOverlays.set(overlay.report_id, overlay);
  }

  const nextReports = current.reports.map((report) =>
    report.id === updated.id ? updated : report,
  );
  return { reports: nextReports, updated, storageMode };
}

export const SANDBOX_EXPORT_FORMATS: Readonly<
  Record<ExportFormat, { ext: string; mime: string; label: string }>
> = Object.freeze({
  json: { ext: 'json', mime: 'application/json', label: 'JSON' },
  csv: { ext: 'csv', mime: 'text/csv', label: 'CSV' },
  markdown: { ext: 'md', mime: 'text/markdown', label: 'Markdown' },
  xml: { ext: 'xml', mime: 'application/xml', label: 'XML' },
});

export function resolveSelectedSandboxReport(
  reports: readonly ReportDetail[],
  visibleReports: readonly ReportDetail[],
  selectedId: string,
): ReportDetail | null {
  return (
    visibleReports.find((item) => item.id === selectedId) ??
    visibleReports[0] ??
    reports.find((item) => item.id === selectedId) ??
    reports[0] ??
    null
  );
}

export async function resetSandboxDispositions(
  idbFactory?: IDBFactory | null,
): Promise<{ reports: ReportDetail[]; storageMode: SandboxStorageMode }> {
  memoryOverlays.clear();
  const factory = resolveIndexedDbFactory(idbFactory);
  if (factory) {
    try {
      await clearIndexedDbOverlays(factory);
      return { reports: createSandboxSeedReports(), storageMode: 'indexeddb' };
    } catch {
      return { reports: createSandboxSeedReports(), storageMode: 'memory' };
    }
  }
  return { reports: createSandboxSeedReports(), storageMode: 'memory' };
}
