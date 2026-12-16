import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { reportSurfaceSuccess } from './surface-reporter.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const sandboxPagePath = resolve(here, '../src/app/sandbox/page.tsx');
const sandboxStorePath = resolve(here, '../src/lib/local-sandbox-store.ts');
const navigationPath = resolve(here, '../src/components/layout/navigation.tsx');

const [sandboxPage, sandboxStore, navigation] = await Promise.all([
  readFile(sandboxPagePath, 'utf8'),
  readFile(sandboxStorePath, 'utf8'),
  readFile(navigationPath, 'utf8'),
]);

const expectations = [
  {
    name: 'declares the local-sandbox surface contract',
    source: sandboxPage,
    pattern: /data-surface="local-sandbox"/,
  },
  {
    name: 'does not gate the public sandbox behind AuthGuard',
    source: sandboxPage,
    absentPattern: /AuthGuard/,
  },
  {
    name: 'classifies /sandbox as a public entry route in Navigation',
    source: navigation,
    pattern: /pathname === '\/sandbox'/,
  },
  {
    name: 'discloses browser-local IndexedDB persistence with zero network requests and no account needed',
    source: sandboxPage,
    pattern: /browser-local sandbox[\s\S]*IndexedDB[\s\S]*no account needed[\s\S]*zero network requests/i,
  },
  {
    name: 'provides a Reset local sandbox button with explicit button type',
    source: sandboxPage,
    pattern: /type="button"[\s\S]*Reset local sandbox/,
  },
  {
    name: 'links back to the public sample and workspace generation routes',
    source: sandboxPage,
    pattern: /href="\/sample"[\s\S]*href="\/generate"|href="\/generate"[\s\S]*href="\/sample"/,
  },
  {
    name: 'provides local queue search aligned with target, category, and threat type fields',
    source: sandboxPage,
    pattern: /Search by target, category, or threat type/,
  },
  {
    name: 'exposes Review state and Evaluation gate filters with live match status',
    source: sandboxPage,
    pattern: /Review state[\s\S]*Evaluation gate[\s\S]*role="status"[\s\S]*aria-live="polite"/,
  },
  {
    name: 'reuses shared report inspection components without duplicating markup',
    source: sandboxPage,
    pattern: /<ReviewStatusBanner[\s\S]*<RouteProvenance[\s\S]*<AnalystDispositionPanel[\s\S]*<ReportNarrative[\s\S]*<SourceEvidence/,
  },
  {
    name: 'wires ReviewStatusBanner to getReviewAttentionSummary',
    source: sandboxPage,
    pattern: /getReviewAttentionSummary\(/,
  },
  {
    name: 'declares the local handoff export contract backed by getExportScopeState and exportSandboxPackage',
    source: sandboxPage,
    pattern: /data-contract="Sandbox\.LocalExport\.v1"[\s\S]*getExportScopeState|getExportScopeState[\s\S]*data-contract="Sandbox\.LocalExport\.v1"/,
  },
  {
    name: 'delegates local package downloads to exportSandboxPackage and downloadAsFile',
    source: sandboxPage,
    pattern: /exportSandboxPackage\([\s\S]*downloadAsFile\(/,
  },
  {
    name: 'never makes HTTP or API client requests from /sandbox',
    source: sandboxPage,
    absentPattern: /from ['"]@\/lib\/api['"]|\bfetch\s*\(|axios/,
  },
  {
    name: 'never collects API keys on /sandbox',
    source: sandboxPage,
    absentPattern: /OPENROUTER|api[_-]?key/i,
  },
  {
    name: 'persists sandbox dispositions in IndexedDB with a deterministic database name',
    source: sandboxStore,
    pattern: /sentrysearch_local_sandbox_v1[\s\S]*dispositions/,
  },
  {
    name: 'enforces fail-closed handoff eligibility and conflict notes in the sandbox store',
    source: sandboxStore,
    pattern: /getRecordedConflictCount[\s\S]*ExportHandoffEligibilityError[\s\S]*buildReportExport/,
  },
  {
    name: 'keeps mobile overflow guarded and flex/grid children shrinkable',
    source: sandboxPage,
    pattern: /overflow-x-hidden[\s\S]*min-w-0/,
  },
  {
    name: 'does not use fonts below the legible minimum',
    source: sandboxPage,
    absentPattern: /text-xs|text-\[11px\]/,
  },
  {
    name: 'does not use gradient backgrounds',
    source: sandboxPage,
    absentPattern: /bg-gradient/,
  },
  {
    name: 'does not render raw error.message strings in the sandbox UI',
    source: sandboxPage,
    absentPattern: /error\?\.message|error\.message/,
  },
];

const failures = expectations.filter(({ source, pattern, absentPattern }) => {
  if (pattern && !pattern.test(source)) {
    return true;
  }

  if (absentPattern && absentPattern.test(source)) {
    return true;
  }

  return false;
});

if (failures.length > 0) {
  console.error('Sandbox surface contract check failed:');
  for (const failure of failures) {
    console.error(`- ${failure.name}`);
  }
  process.exit(1);
}

reportSurfaceSuccess('Sandbox', expectations.length);
