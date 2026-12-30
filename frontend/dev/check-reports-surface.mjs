import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { reportSurfaceSuccess } from './surface-reporter.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const reportsPagePath = resolve(here, '../src/app/reports/page.tsx');
const apiPath = resolve(here, '../src/lib/api.ts');
const reportQueryPath = resolve(here, '../src/lib/report-query.ts');
const reportsPage = await readFile(reportsPagePath, 'utf8');
const apiClient = await readFile(apiPath, 'utf8');
const reportQuery = await readFile(reportQueryPath, 'utf8');

const expectations = [
  { name: 'keeps reports behind the auth boundary', source: reportsPage, pattern: /<AuthGuard>/ },
  { name: 'anchors the surface as saved intelligence', source: reportsPage, pattern: /Saved intelligence/ },
  { name: 'declares the report review queue surface contract', source: reportsPage, pattern: /data-surface="report-review-queue"/ },
  { name: 'frames saved reports as a review queue', source: reportsPage, pattern: /Review queue/ },
  { name: 'declares each report review record contract', source: reportsPage, pattern: /data-contract="Card\.ReportReviewRecord\.v1"/ },
  { name: 'extracts report record rendering into a named component', source: reportsPage, pattern: /function ReportReviewRecord\(/ },
  { name: 'uses a canonical report record signals collection', source: reportsPage, pattern: /const reportRecordSignals/ },
  { name: 'declares the report record signals contract', source: reportsPage, pattern: /data-contract="Reports\.ReviewRecordSignals\.v1"/ },
  {
    name: 'renders report record signals from the canonical collection',
    source: reportsPage,
    pattern: /reportRecordSignals\.map\(\(signal\)[\s\S]*signal\.label[\s\S]*signal\.value[\s\S]*signal\.detail/,
  },
  { name: 'uses the shared evaluation gate vocabulary', source: reportsPage, pattern: /label: 'Evaluation gate'/ },
  { name: 'filters the queue by evaluation gate instead of Likert score thresholds', source: reportsPage, pattern: /key: 'evaluationGate', label: 'Evaluation gate'/ },
  { name: 'removes legacy Likert filter and label references from reports queue', source: reportsPage, absentPattern: /Minimum content quality|getQualityLabel/ },
  { name: 'shows reader-facing readiness beside the evaluation gate', source: reportsPage, pattern: /getReviewStatusLabel\(report\.review_status\)/ },
  { name: 'shows analyst judgment separately from machine readiness', source: reportsPage, pattern: /getAnalystDispositionLabel\(report\.analyst_disposition\)/ },
  { name: 'shows analyst judgment only when the backend marks the vintage eligible', source: reportsPage, pattern: /report\.eligible_for_judgment \? \([\s\S]*getAnalystDispositionLabel/ },
  { name: 'separates failed attempts from completed intelligence', source: reportsPage, pattern: /data-contract="Reports\.FailedRunLane\.v1"[\s\S]*Failed generation attempts/ },
  { name: 'groups visible failure attempts by normalized target', source: reportsPage, pattern: /function groupVisibleFailedRuns\([\s\S]*grouped\.get\(key\)/ },
  { name: 'offers target-preserving retry and failure-history paths', source: reportsPage, pattern: /Retry target[\s\S]*View attempts/ },
  { name: 'declares the report review queue controls contract', source: reportsPage, pattern: /data-contract="Reports\.ReviewQueueControls\.v1"/ },
  { name: 'uses a canonical review queue controls collection', source: reportsPage, pattern: /const reviewQueueControls/ },
  { name: 'renders queue controls from the canonical collection', source: reportsPage, pattern: /reviewQueueControls\.map/ },
  { name: 'makes reader-facing review state a first-class queue filter', source: reportQuery, pattern: /reviewStatusesForState[\s\S]*review_statuses/ },
  { name: 'defaults the queue to action-needed records', source: reportQuery, pattern: /reviewState: 'actionable'/ },
  { name: 'delegates unresolved-work semantics to the backend current-vintage query', source: reportQuery, pattern: /requires_action: state\.reviewState === 'actionable'/ },
  { name: 'offers analyst disposition filters', source: reportQuery, pattern: /Awaiting analyst judgment[\s\S]*Needs revision[\s\S]*Accepted for reuse[\s\S]*Rejected/ },
  { name: 'preserves completed-archive previews in all-history results', source: reportsPage, pattern: /report\.content_preview \|\| 'No preview was saved/ },
  { name: 'keeps classification unknowns distinct', source: reportsPage, pattern: /Classification reconciled[\s\S]*Stored classification unmapped[\s\S]*Legacy classification unrecorded/ },
  { name: 'uses queue constraint language for active filters', source: reportsPage, pattern: /queue constraints/ },
  { name: 'does not use generic filter button copy', source: reportsPage, absentPattern: /<FunnelIcon className="h-4 w-4" \/>\s*Filters/ },
  { name: 'labels the queue filter disclosure specifically as Filter reports with explicit ARIA controls', source: reportsPage, pattern: /aria-expanded=\{showFilters\}[\s\S]*aria-controls="review-queue-filters"[\s\S]*<FunnelIcon[\s\S]*Filter reports/, absentPattern: /Tune queue|>\s*Filters\s*</ },
  { name: 'does not use generic clear filters copy', source: reportsPage, absentPattern: />\s*Clear filters\s*</ },
  { name: 'uses product-specific open-record action copy', source: reportsPage, pattern: /Open record/ },
  { name: 'uses a non-leaky reports error state', source: reportsPage, pattern: /The saved report list is unavailable/ },
  { name: 'keeps accessible report loading semantics', source: reportsPage, pattern: /role="status" aria-label="Loading reports"/ },
  { name: 'keeps accessible report error semantics', source: reportsPage, pattern: /role="alert"/ },
  { name: 'does not render raw report loading errors', source: reportsPage, absentPattern: /error\?\.message|error\.message/ },
  { name: 'keeps mobile overflow guarded', source: reportsPage, pattern: /overflow-x-hidden/ },
  { name: 'keeps report search copy aligned with listReports fields', source: reportsPage, pattern: /Search by target, category, or threat type/ },
  { name: 'does not advertise unsupported body or tag search', source: reportsPage, absentPattern: /report text, tag|tag, or threat type/ },
  { name: 'runs the consolidated report library through backend search', source: reportsPage, pattern: /api\.searchReports\(/ },
  { name: 'keeps report-library state in the URL', source: reportsPage, pattern: /reportQueryFromSearchParams[\s\S]*reportQuerySearchParams/ },
  { name: 'passes evaluation_verdict filters from the shared report query contract', source: reportQuery, pattern: /evaluation_verdicts:[\s\S]*evaluation_gate/ },
  { name: 'offers evaluation gate sorting in the shared report query contract', source: reportQuery, pattern: /value: 'evaluation_verdict', label: 'Evaluation gate'/ },
  { name: 'passes sort_by from the shared report query contract', source: reportQuery, pattern: /sort_by: state\.sortBy/ },
  { name: 'passes sort_order from the shared report query contract', source: reportQuery, pattern: /sort_order: state\.sortOrder/ },
  { name: 'adds evaluation_verdict to the listReports API query', source: apiClient, pattern: /filters\?\.evaluation_verdicts\?\.forEach[\s\S]*params\.append\('evaluation_verdict'/ },
  { name: 'adds sort_by to the listReports API query', source: apiClient, pattern: /params\.append\('sort_by', filters\.sort_by\)/ },
  { name: 'adds sort_order to the listReports API query', source: apiClient, pattern: /params\.append\('sort_order', filters\.sort_order\)/ },
  { name: 'passes review-state filters to listReports', source: apiClient, pattern: /filters\?\.review_statuses\?\.forEach[\s\S]*params\.append\('review_status'/ },
  { name: 'passes analyst disposition filters to listReports', source: apiClient, pattern: /filters\?\.analyst_dispositions\?\.forEach[\s\S]*params\.append\('analyst_disposition'/ },
  { name: 'does not use fonts below the legible minimum', source: reportsPage, absentPattern: /text-xs|text-\[11px\]/ },
  { name: 'does not use gradient backgrounds', source: reportsPage, absentPattern: /bg-gradient/ },
];

const failures = expectations
  .filter(({ pattern, absentPattern, source }) => (
    Boolean((pattern && !pattern.test(source)) || (absentPattern && absentPattern.test(source)))
  ))
  .map(({ name }) => `- ${name}`);

if (failures.length > 0) {
  console.error(`Reports surface contract check failed:\n${failures.join('\n')}`);
  process.exit(1);
}

reportSurfaceSuccess('Reports', expectations.length);
