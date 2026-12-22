/** Stable wire contracts shared by the SentrySearch frontend. */

import type { GENERATION_FAILURE_SCHEMA_VERSION } from './schema-versions';

export type ReportStatus = 'generating' | 'completed' | 'failed';
export type EvaluationStatus = 'unrecorded' | 'pending' | 'completed' | 'failed';
export type EvaluationVerdict = 'pass' | 'needs_enhancement' | 'fail' | 'legacy_likert' | 'unrecorded';
export type ReviewStatus = 'generating' | 'generation_failed' | 'evaluation_pending' | 'needs_evaluation' | 'needs_attention' | 'reviewable';
export type AnalystDisposition = 'unreviewed' | 'accepted' | 'needs_revision' | 'rejected';
export type StoredAnalystDisposition = Exclude<AnalystDisposition, 'unreviewed'>;
export type ClassificationStatus = 'recorded' | 'reconciled' | 'unmapped' | 'unrecorded';
export type ClaimAttributionStatus = 'attributed' | 'unattributed' | 'legacy';
export type EvidenceAdmissibilityStatus = 'unassessed' | 'passed' | 'blocked';
export type GenerationErrorCode = 'provider_rate_limited' | 'provider_unavailable' | 'provider_timeout' | 'model_request_rejected' | 'model_output_invalid' | 'evidence_unavailable' | 'evidence_unattested' | 'evidence_incomplete' | 'evidence_inadmissible' | 'persistence_failed' | 'unknown';
export type GenerationStage = 'queued' | 'researching' | 'synthesizing' | 'validating' | 'finalizing' | 'completed' | 'failed';
export type GenerationRouteScope = 'synthesis' | 'legacy_aggregate' | 'unrecorded';
export type ReportSortField = 'created_at' | 'evaluation_verdict' | 'quality_score' | 'tool_name' | 'processing_time_ms';
export type SortOrder = 'asc' | 'desc';

export interface UnverifiedEvaluatorSuggestion {
  recommendation: string;
  reason?: string | null;
  section?: string | null;
}

export interface CriterionCheck {
  check_id: string;
  label: string;
  severity: 'blocking' | 'advisory';
  source: 'deterministic' | 'judge';
  passed: boolean;
  finding?: string | null;
}

export interface QualitySectionValidation {
  section?: string;
  is_critical?: boolean;
  was_evaluated?: boolean;
  verdict?: 'pass' | 'needs_enhancement' | 'fail' | 'unavailable';
  recommendation?: string;
  checks_passed?: number;
  checks_total?: number;
  blocking_failures?: number;
  advisory_failures?: number;
  checks?: CriterionCheck[];
  strengths?: string[];
  weaknesses?: string[];
  missing_elements?: string[];
  improvement_suggestions?: string[];
  unverified_suggestions?: UnverifiedEvaluatorSuggestion[];
}

export interface QualityConsistency {
  was_evaluated?: boolean;
  passed?: boolean;
  checks_passed?: number;
  checks_total?: number;
  timeline_consistent?: boolean;
  technical_claims_consistent?: boolean;
  terminology_consistent?: boolean;
  evidence_boundaries_respected?: boolean;
  consistency_score?: number;
  inconsistencies?: string[];
  recommendations?: string[];
  unverified_recommendations?: UnverifiedEvaluatorSuggestion[];
}

export interface QualitySummary {
  total_sections?: number;
  evaluated_sections?: number;
  passed_sections?: number;
  enhance_sections?: number;
  failed_sections?: number;
  unavailable_sections?: number;
  checks_passed?: number;
  checks_total?: number;
  blocking_failures?: number;
  advisory_failures?: number;
}

export interface QualityAssessment {
  evaluation_schema_version?: number;
  verdict?: 'pass' | 'needs_enhancement' | 'fail' | 'unavailable';
  overall_score?: number | null;
  checks_passed?: number | null;
  checks_total?: number | null;
  blocking_failures?: number;
  advisory_failures?: number;
  needs_improvement?: boolean;
  critical_issues?: string[];
  recommendations?: string[];
  unverified_recommendations?: UnverifiedEvaluatorSuggestion[];
  section_validations?: Record<string, QualitySectionValidation>;
  consistency?: QualityConsistency;
  summary?: QualitySummary;
  [key: string]: unknown;
}

export interface Report {
  id: string;
  tool_name: string;
  category: string;
  threat_type: string;
  classification_status: ClassificationStatus;
  claim_attribution_status: ClaimAttributionStatus;
  claim_attribution_version?: string | null;
  evidence_admissibility_status: EvidenceAdmissibilityStatus;
  evidence_admissibility_version?: string | null;
  evaluation_verdict?: EvaluationVerdict;
  evaluation_schema_version?: number | null;
  checks_passed?: number | null;
  checks_total?: number | null;
  blocking_failures?: number | null;
  advisory_failures?: number | null;
  quality_score: number | null;
  created_at: string;
  processing_time_ms: number;
  status?: ReportStatus;
  generation_stage?: GenerationStage;
  generation_failure_stage?: GenerationStage | null;
  generation_error_code?: GenerationErrorCode | null;
  generation_retryable?: boolean | null;
  generation_failure?: GenerationFailureObservation | null;
  evaluation_status: EvaluationStatus;
  evaluation_error_code?: string | null;
  evaluation_attempts: number;
  evaluated_at?: string | null;
  review_status: ReviewStatus;
  analyst_disposition: AnalystDisposition;
  eligible_for_judgment: boolean;
  eligible_for_acceptance: boolean;
  eligible_for_handoff: boolean;
  content_preview?: string | null;
}

export interface ReportDetail extends Report {
  markdown_content?: string;
  threat_data?: Record<string, unknown>;
  web_sources: ReportSource[];
  search_tags: string[];
  // TODO(route-provenance-v2): Remove after retained aggregate-only reports expire.
  generation_route?: ModelRouteProvenance | null;
  research_route?: ModelRouteProvenance | null;
  synthesis_route?: ModelRouteProvenance | null;
  evaluation_route?: ModelRouteProvenance | null;
  quality_assessment?: QualityAssessment | null;
  claim_attributions: ClaimAttributionEntry[];
  evidence_admissibility?: EvidenceAdmissibility | null;
  current_disposition?: AnalystDispositionEvent | null;
  disposition_history: AnalystDispositionEvent[];
}

export interface SourceLeadEntry {
  url: string;
  title: string;
  domain: string;
  access_date?: string | null;
  evidence_role?: string | null;
}

export interface FailedCheckRemediation {
  check_id: string;
  section: string;
  severity: 'blocking' | 'advisory';
  remediation_hint: string;
}

export interface SourceLeadsResponse {
  schema: string;
  schema_version: number;
  report_id: string;
  target: string;
  created_at: string;
  evaluation_status: string;
  evaluation_verdict: string | null;
  review_status: string;
  eligible_for_handoff: boolean;
  epistemic_notice: string;
  failed_checks: FailedCheckRemediation[];
  sources: SourceLeadEntry[];
}

export interface ReportBatchRequest {
  report_ids: string[];
  include_content?: boolean;
}

export interface ReportBatchResponse {
  reports: ReportDetail[];
}

export interface AnalystDispositionEvent {
  id: string;
  disposition: StoredAnalystDisposition;
  note?: string | null;
  evaluation_attempt: number;
  created_at: string;
  is_current: boolean;
}

export interface GenerationFailureObservation {
  schema_version: typeof GENERATION_FAILURE_SCHEMA_VERSION;
  error_code: GenerationErrorCode;
  retryable: boolean;
  stage: GenerationStage | null;
  route_attempts: ModelRouteAttempt[];
  route?: ModelRouteProvenance | null;
  evidence_admissibility?: EvidenceAdmissibility | null;
}

export interface ModelRouteAttempt {
  requested_model: string;
  selected_model: string;
  actual_model?: string | null;
  provider?: string | null;
  outcome: 'succeeded' | 'failed';
  error_code?: string | null;
  retryable: boolean;
}

export interface ModelRouteProvenance {
  requested_models: string[];
  requested_providers: string[];
  selected_models: string[];
  actual_models: string[];
  providers: string[];
  used_fallback: boolean;
  request_count: number;
  attempts?: ModelRouteAttempt[];
}

export interface ReportSource {
  source_id?: string | null;
  title: string;
  url: string;
  domain: string;
  access_date: string;
  relevance_score: string;
  content_type: string;
  key_findings: string;
  evidence_purpose?: SourcePurpose | null;
  evidence_disposition?: EvidenceDisposition | null;
  evidence_reason?: string | null;
  evidence_rule_id?: string | null;
  evidence_snapshot_status?: 'captured' | 'unavailable' | null;
  evidence_snapshot_sha256?: string | null;
  evidence_snapshot_captured_at?: string | null;
  evidence_snapshot_final_url?: string | null;
  evidence_page_age?: string | null;
}

export type SourcePurpose = 'operational' | 'context_only' | 'excluded_non_operational';
export type EvidenceDisposition = 'admitted' | 'context_required' | 'excluded' | 'rejected';

export interface EvidenceSourceObservation {
  source_id?: string | null;
  title: string;
  url: string;
  domain: string;
  purpose: SourcePurpose;
  disposition: EvidenceDisposition;
  reason: string;
  rule_id: string;
  snapshot_status?: 'captured' | 'unavailable';
  snapshot_sha256?: string | null;
  snapshot_captured_at?: string | null;
  snapshot_final_url?: string | null;
  page_age?: string | null;
}

export interface EvidenceIndicatorObservation {
  claim_field: string;
  claim_index: number;
  value: string;
  disposition: EvidenceDisposition;
  reason: string;
  rule_id: string;
}

export interface EvidenceAdmissibility {
  schema_version: string;
  status: EvidenceAdmissibilityStatus;
  source_observations: EvidenceSourceObservation[];
  indicator_observations: EvidenceIndicatorObservation[];
  blocking_findings: string[];
  summary: Record<string, number>;
}

export interface ClaimAttributionEntry {
  claim_class: 'threat_activity' | 'forensic_artifact' | 'detection_indicator' | 'mitigation_action';
  claim: string;
  evidence_role?: 'direct_evidence' | 'general_practice' | null;
  source_ids: string[];
  supporting_evidence?: Array<{
    source_id: string;
    excerpt: string;
    snapshot_sha256: string;
  }>;
}

export type SiblingSeedSourceApp = 'sentrydigest' | 'sentryinsight' | 'grcinsight';

export type ExploitationSignalTier =
  | 'going_wild'
  | 'confirmed_exploited'
  | 'weaponization_watch'
  | 'observed_in_reporting';

export interface SiblingSeedExploitationSignal {
  tier: ExploitationSignalTier;
  cisa_kev_listed?: boolean;
  enisa_euvd_exploited?: boolean;
  epss_percentile?: number | null;
  pre_auth_network?: boolean;
  frontline_mdr_count?: number;
  waf_or_emergency_mitigation_cue?: boolean;
}

export interface SiblingSeedItem {
  source_app: SiblingSeedSourceApp;
  url: string;
  title?: string | null;
  summary?: string | null;
  reporting_fragment?: string | null;
  cves?: string[];
  published_at?: string | null;
  exploitation_signal?: SiblingSeedExploitationSignal;
}

export type ResearchMethodology = 'threat_profile' | 'dfir' | 'detection_coverage' | 'actor_dossier' | 'technology_risk';
export type ResearchDepth = 'brief' | 'standard' | 'deep';

export interface ReportCreateRequest {
  methodology?: ResearchMethodology;
  depth?: ResearchDepth;
  tool_name: string;
  analysis_type?: 'comprehensive' | 'quick' | 'custom';
  seed_context?: SiblingSeedItem[];
}

export interface ListReportFilters {
  query?: string;
  threat_type?: string;
  min_quality?: number;
  evaluation_verdicts?: EvaluationVerdict[];
  statuses?: ReportStatus[];
  review_statuses?: ReviewStatus[];
  analyst_dispositions?: AnalystDisposition[];
  requires_action?: boolean;
  eligible_for_handoff?: boolean;
  sort_by?: ReportSortField;
  sort_order?: SortOrder;
}

export interface SearchFilters {
  query?: string;
  threat_types?: string[];
  date_range_days?: number;
  min_quality_score?: number;
  evaluation_verdicts?: EvaluationVerdict[];
  tags?: string[];
  statuses?: ReportStatus[];
  review_statuses?: ReviewStatus[];
  analyst_dispositions?: AnalystDisposition[];
  requires_action?: boolean;
  eligible_for_handoff?: boolean;
}

export interface ReportSort {
  sort_by?: ReportSortField;
  sort_order?: SortOrder;
}

export interface PaginatedResponse<T> {
  reports: T[];
  pagination: {
    page: number;
    limit: number;
    total: number;
    pages: number;
    // Totals and offsets describe stored matches; exclusion counts are page-local.
    excluded_on_page?: number;
    total_includes_excluded?: boolean;
  };
}

export interface JudgeCalibration {
  calibrated_count: number;
  uncalibrated_evaluated_count: number;
  true_pass_count: number;
  true_flag_count: number;
  false_pass_count: number;
  false_flag_count: number;
  agreement_rate: number | null;
  agreement_half_width: number | null;
  agreement_interval: [number, number] | null;
  false_pass_rate: number | null;
}

export interface AnalyticsDashboard {
  summary: {
    total_reports: number;
    runs_this_week: number;
    completed_reports_this_week: number;
    failed_reports_this_week: number;
    avg_quality_score: number | null;
    scored_reports: number;
    evaluated_v2_reports?: number;
    gate_passed_reports?: number;
    gate_needs_enhancement_reports?: number;
    gate_failed_reports?: number;
    legacy_likert_reports?: number;
    rubric_pass_rate?: number | null;
    needs_attention_reports: number;
    unresolved_reports: number;
  };
  threat_distribution: Record<string, number>;
  quality_distribution: Array<{ range: string; count: number }>;
  recent_activity_scan_limited?: boolean;
  recent_activity: Array<{
    id: string;
    tool_name: string;
    created_at: string;
    quality_score: number | null;
    evaluation_verdict?: EvaluationVerdict;
    checks_passed?: number | null;
    checks_total?: number | null;
    blocking_failures?: number | null;
    evaluation_status: EvaluationStatus;
    review_status: ReviewStatus;
    analyst_disposition: AnalystDisposition;
    eligible_for_judgment: boolean;
    status: ReportStatus;
  }>;
}

export type GenerationRoute = 'primary' | 'fallback' | 'legacy_aggregate' | 'unrecorded';
export type RouteBucket = GenerationRoute;

export interface RoutePerformance {
  route: GenerationRoute;
  report_count: number;
  scored_report_count: number;
  runtime_recorded_count: number;
  avg_quality_score: number | null;
  avg_processing_time_ms: number | null;
  /** Two-sided 95% Hoeffding half-width in native 0-5 points; null when unscored. */
  quality_half_width: number | null;
  /** [low, high] clipped to the native 0-5 range; null when unscored. */
  quality_interval: [number, number] | null;
  /** Other routes whose 95% intervals do not overlap this route's interval. */
  distinguishable_from: GenerationRoute[];
  evaluated_v2_count?: number;
  gate_passed_count?: number;
  pass_rate?: number | null;
  pass_rate_half_width?: number | null;
  pass_rate_interval?: [number, number] | null;
  pass_rate_distinguishable_from?: RouteBucket[];
}

export interface AnalyticsRecentActivity {
  id: string;
  tool_name: string;
  quality_score: number | null;
  evaluation_verdict?: EvaluationVerdict;
  checks_passed?: number | null;
  checks_total?: number | null;
  blocking_failures?: number | null;
  processing_time_ms: number | null;
  created_at: string;
  threat_type?: string;
  generation_used_fallback: boolean | null;
  generation_route_scope: GenerationRouteScope;
  evaluation_status: EvaluationStatus;
  review_status: ReviewStatus;
  analyst_disposition: AnalystDisposition;
  eligible_for_judgment: boolean;
  status: ReportStatus;
}

export interface AnalyticsData {
  overview: {
    total_reports: number;
    reports_last_24h: number;
    reports_last_7d: number;
    reports_in_period: number;
    avg_quality_score: number | null;
    avg_processing_time_ms: number | null;
    most_common_threat_type: string;
    generation_completion_rate: number | null;
    terminal_reports: number;
    scored_reports: number;
    unscored_reports: number;
    evaluated_v2_reports?: number;
    gate_passed_reports?: number;
    gate_needs_enhancement_reports?: number;
    gate_failed_reports?: number;
    legacy_likert_reports?: number;
    rubric_pass_rate?: number | null;
    evaluation_failed_reports: number;
    generation_failed_reports: number;
    reviewable_reports: number;
    needs_attention_reports: number;
    unresolved_reports: number;
    accepted_reports: number;
  };
  trends: {
    daily_reports: Array<{ date: string; count: number }>;
    threat_type_distribution: Array<{ threat_type: string; count: number; percentage: number }>;
    quality_score_distribution: Array<{ range: string; count: number; percentage: number }>;
    evaluation_verdict_distribution?: Array<{ verdict: EvaluationVerdict; count: number; percentage: number }>;
    processing_time_trends: Array<{ date: string; avg_time_ms: number }>;
  };
  judge_calibration?: JudgeCalibration;
  route_performance: RoutePerformance[];
  generation_failure_breakdown: Array<{
    error_code: GenerationErrorCode;
    report_count: number;
    stages: Record<string, number>;
    routes: { primary: number; fallback: number; unrecorded: number };
    utc_hours: Record<string, number>;
  }>;
  recent_activity_scan_limited?: boolean;
  recent_activity: AnalyticsRecentActivity[];
}

export interface SearchFilterOptions {
  threat_types: string[];
  categories: string[];
  tags: string[];
  quality_range: { min: number; max: number };
  date_range_options: Array<{ label: string; days: number }>;
}

export type ExportFormat = 'json' | 'csv' | 'markdown' | 'xml';

export interface ExportConfig extends Record<string, unknown> {
  format: ExportFormat;
  include_content: boolean;
  include_metadata: boolean;
  include_tags: boolean;
  include_sources: boolean;
  date_range_days?: number;
  threat_types?: string[];
  min_quality_score?: number;
  evaluation_verdicts?: EvaluationVerdict[];
  max_reports?: number;
  selected_reports?: string[];
  review_statuses?: ReviewStatus[];
  analyst_dispositions?: AnalystDisposition[];
}

export interface ActivityEvent {
  id: string;
  type: 'report_created';
  description: string;
  metadata: Record<string, unknown>;
  created_at: string;
  severity: 'success' | 'warning' | 'info';
}
