import type { ExportConfig, ReportDetail } from './api-contracts';
import { isExampleSourceUrl } from '../components/report/report-links';
import { portableCitations } from './portable-markdown';

type ExportRecord = Record<string, unknown>;

function projectReport(report: ReportDetail, config: ExportConfig): ExportRecord {
  return {
    id: report.id,
    tool_name: report.tool_name,
    ...(config.include_metadata
      ? {
          category: report.category,
          threat_type: report.threat_type,
          classification_status: report.classification_status,
          claim_attribution_status: report.claim_attribution_status,
          claim_attribution_version: report.claim_attribution_version ?? null,
          evidence_admissibility_status: report.evidence_admissibility_status,
          evidence_admissibility_version: report.evidence_admissibility_version ?? null,
          evaluation_verdict: report.evaluation_verdict ?? null,
          evaluation_schema_version: report.evaluation_schema_version ?? null,
          checks_passed: report.checks_passed ?? null,
          checks_total: report.checks_total ?? null,
          blocking_failures: report.blocking_failures ?? null,
          advisory_failures: report.advisory_failures ?? null,
          quality_score: report.quality_score,
          created_at: report.created_at,
          processing_time_ms: report.processing_time_ms,
          status: report.status,
          evaluation_status: report.evaluation_status,
          evaluation_error_code: report.evaluation_error_code ?? null,
          evaluation_attempts: report.evaluation_attempts,
          evaluated_at: report.evaluated_at ?? null,
          review_status: report.review_status,
          analyst_disposition: report.analyst_disposition,
          eligible_for_handoff: report.eligible_for_handoff,
          current_disposition: report.current_disposition ?? null,
          disposition_history: report.disposition_history,
          generation_route: report.generation_route ?? null,
          research_route: report.research_route ?? null,
          synthesis_route: report.synthesis_route ?? null,
          generation_error_code: report.generation_error_code ?? null,
          generation_retryable: report.generation_retryable ?? null,
          generation_failure: report.generation_failure ?? null,
          evaluation_route: report.evaluation_route ?? null,
        }
      : {}),
    ...(config.include_tags ? { search_tags: report.search_tags } : {}),
    ...(config.include_sources
      ? {
          web_sources: report.web_sources,
          claim_attributions: report.claim_attributions,
          evidence_admissibility: report.evidence_admissibility ?? null,
        }
      : {}),
    ...(config.include_content
      ? {
          markdown_content:
            report.markdown_content == null
              ? null
              : portableCitations(report.markdown_content, report.web_sources),
        }
      : {}),
  };
}

function csvCell(value: unknown): string {
  const serialized = typeof value === 'object' && value !== null
    ? JSON.stringify(value)
    : value === null || value === undefined
      ? ''
      : String(value);
  // Quoting alone does not stop a spreadsheet from interpreting cell text.
  const literal = typeof value === 'string' && (/^[\t\r\n]/.test(serialized) || /^\s*[=+\-@]/.test(serialized))
    ? `'${serialized}`
    : serialized;
  return `"${literal.replaceAll('"', '""')}"`;
}

function asCsv(records: ExportRecord[]): string {
  if (records.length === 0) {
    return 'id,tool_name\n';
  }
  const columns = Object.keys(records[0]);
  return [
    columns.map(csvCell).join(','),
    ...records.map((record) => columns.map((column) => csvCell(record[column])).join(',')),
  ].join('\n');
}

// Markdown viewers turn a bare address into a link. Example sources have no page to
// open, so a report built on them writes its structured values as code.
function markdownValue(value: unknown, isExample: boolean): string {
  if (typeof value !== 'object' || value === null) return String(value ?? '');
  const json = JSON.stringify(value);
  if (!isExample) return json;
  const longestRun = Math.max(0, ...(json.match(/`+/g) ?? []).map((run) => run.length));
  const fence = '`'.repeat(longestRun + 1);
  return `${fence} ${json} ${fence}`;
}

function asMarkdown(records: ExportRecord[], isExample: boolean[], generatedAt: string): string {
  const sections = records.map((record, index) => {
    const metadata = Object.entries(record)
      .filter(([key]) => !['tool_name', 'markdown_content'].includes(key))
      .map(([key, value]) => `- **${key.replaceAll('_', ' ')}:** ${markdownValue(value, isExample[index])}`)
      .join('\n');
    const content = typeof record.markdown_content === 'string' ? record.markdown_content : '';
    const title = content.split(/\r?\n/, 1)[0];
    const body = title === `# ${record.tool_name}` || title === `# Threat Intelligence Profile: ${record.tool_name}`
      ? content.slice(title.length).replace(/^(?:\r?\n)+/, '')
      : content;
    return [`## ${record.tool_name}`, body, metadata].filter(Boolean).join('\n\n');
  });
  return [`# SentrySearch report export`, `Generated: ${generatedAt}`, ...sections].join('\n\n');
}

function xmlText(value: unknown): string {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&apos;');
}

function asXml(records: ExportRecord[], generatedAt: string): string {
  const reports = records.map((record) => {
    const fields = Object.entries(record)
      .map(([key, value]) => {
        const text = typeof value === 'object' && value !== null ? JSON.stringify(value) : value;
        return `    <${key}>${xmlText(text)}</${key}>`;
      })
      .join('\n');
    return `  <report>\n${fields}\n  </report>`;
  });
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<sentrysearch-export generated-at="${xmlText(generatedAt)}">`,
    ...reports,
    '</sentrysearch-export>',
  ].join('\n');
}

export function buildReportExport(reports: ReportDetail[], config: ExportConfig): string {
  const generatedAt = new Date().toISOString();
  const records = reports.map((report) => projectReport(report, config));

  switch (config.format) {
    case 'csv':
      return asCsv(records);
    case 'markdown':
      return asMarkdown(
        records,
        reports.map((report) => report.web_sources.some((source) => isExampleSourceUrl(source.url))),
        generatedAt,
      );
    case 'xml':
      return asXml(records, generatedAt);
    case 'json':
      return JSON.stringify(
        {
          export_metadata: { generated_at: generatedAt, total_reports: records.length },
          reports: records,
        },
        null,
        2,
      );
  }
}
