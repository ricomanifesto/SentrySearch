import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { reportSurfaceSuccess } from './surface-reporter.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const sandboxPagePath = resolve(here, '../src/app/sandbox/page.tsx');
const sandboxLayoutPath = resolve(here, '../src/app/sandbox/layout.tsx');
const structuredDataPath = resolve(here, '../src/lib/structured-data.ts');
const sandboxStorePath = resolve(here, '../src/lib/local-sandbox-store.ts');
const navigationPath = resolve(here, '../src/components/layout/navigation.tsx');
const sitemapPath = resolve(here, '../src/app/sitemap.ts');
const robotsPath = resolve(here, '../src/app/robots.ts');
const publicContextPath = resolve(here, '../src/lib/public-context.ts');

const [
  sandboxPage,
  sandboxLayout,
  structuredData,
  sandboxStore,
  navigation,
  sitemap,
  robots,
  publicContext,
] = await Promise.all([
  readFile(sandboxPagePath, 'utf8'),
  readFile(sandboxLayoutPath, 'utf8'),
  readFile(structuredDataPath, 'utf8'),
  readFile(sandboxStorePath, 'utf8'),
  readFile(navigationPath, 'utf8'),
  readFile(sitemapPath, 'utf8'),
  readFile(robotsPath, 'utf8'),
  readFile(publicContextPath, 'utf8'),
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
    pattern: /overflow-x-clip[\s\S]*min-w-0/,
    absentPattern: /overflow-x-hidden/,
  },
  {
    name: 'keeps sandbox section micro-headers free of uppercase wide-tracking styles',
    source: sandboxPage,
    absentPattern: /uppercase tracking-wider/,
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
  {
    name: 'exports server layout metadata with distinct title and self-canonical /sandbox URL',
    source: sandboxLayout,
    pattern: /https:\/\/sentrysearch\.ricomanifesto\.com\/sandbox[\s\S]*Threat Review & Handoff Sandbox \| SentrySearch[\s\S]*export const metadata:\s*Metadata[\s\S]*alternates:\s*\{[\s\S]*canonical:/,
  },
  {
    name: 'emits /sandbox JSON-LD structured data naming canonical author, publisher, and repository',
    source: `${sandboxLayout}\n${structuredData}`,
    pattern: /buildSandboxStructuredData\([\s\S]*type="application\/ld\+json"[\s\S]*serializeJsonLd\(sandboxStructuredData\)[\s\S]*https:\/\/ricomanifesto\.com\/#michael-rico[\s\S]*https:\/\/github\.com\/ricomanifesto\/SentrySearch[\s\S]*Michael Rico[\s\S]*Rico Manifesto[\s\S]*['"]@type['"]:\s*['"]SoftwareApplication['"][\s\S]*sameAs:\s*REPOSITORY_URL/,
  },
  {
    name: 'lists /sandbox in sitemap.ts',
    source: sitemap,
    pattern: /url:\s*['"]https:\/\/sentrysearch\.ricomanifesto\.com\/sandbox['"]/,
  },
  {
    name: 'allows /sandbox in robots.ts',
    source: robots,
    pattern: /allow:\s*\[['"]\/['"],\s*['"]\/sample['"],\s*['"]\/sandbox['"]\]/,
  },
  {
    name: 'documents /sandbox in buildLlmsTxt() public surfaces and workspace isolation',
    source: publicContext,
    pattern: /Interactive Review & Handoff Sandbox\]\(\$\{SITE_ORIGIN\}\/sandbox\)[\s\S]*Only `\/`, `\/sample`, `\/sample\.md`, `\/sandbox`, `\/llms\.txt`, `\/robots\.txt`, and `\/sitemap\.xml` are exposed without authentication\./,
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
