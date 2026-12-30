import { readFile, stat } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { reportSurfaceSuccess } from './surface-reporter.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const landingPath = resolve(here, '../src/app/page.tsx');
const publicContextPath = resolve(here, '../src/lib/public-context.ts');
const [landing, publicContext, styles] = await Promise.all([
  readFile(landingPath, 'utf8'),
  readFile(publicContextPath, 'utf8'),
  readFile(resolve(here, '../src/app/globals.css'), 'utf8'),
]);

const expectations = [
  {
    name: 'declares the landing surface contract',
    source: landing,
    pattern: /data-surface="landing"/,
  },
  {
    name: 'routes authenticated visitors to the dashboard',
    source: landing,
    pattern: /router\.replace\('\/dashboard'\)/,
  },
  {
    name: 'uses product-specific hero copy',
    source: landing,
    pattern: /Threat reports you can actually defend/,
  },
  {
    name: 'frames the product as source-backed threat intelligence',
    source: landing,
    pattern: /Source-backed threat intelligence/,
  },
  {
    name: 'leads the landing intro directly with the display h1 without an eyebrow above it',
    source: landing,
    pattern: /<div className="landing-intro[^"]*">\s*<h1\b/,
  },
  {
    name: 'keeps the desktop sample report preview framed as a bordered translucent sheet',
    source: landing,
    pattern: /aria-label="Sample report preview"[\s\S]*?rounded-lg border border-\[var\(--sheet-border\)\] bg-\[var\(--sheet-bg\)\] shadow-xs backdrop-blur-xs/,
    absentPattern: /lg:border-0|lg:bg-transparent|lg:rounded-none|lg:backdrop-blur-none|lg:border-t|lg:px-0|lg:pl-3|lg:pr-0/,
  },
  {
    name: 'offers a no-signup sample report entry point',
    source: landing,
    pattern: /href="\/sample"/,
  },
  {
    name: 'routes the primary action to account creation',
    source: landing,
    pattern: /href="\/auth\/signup"/,
  },
  {
    name: 'uses binary evaluation gate labels on the landing sample card',
    source: landing,
    pattern: /getEvaluationGatePresentation\(SAMPLE_REPORT\)/,
  },
  {
    name: 'does not render legacy Likert labels on the landing page',
    source: landing,
    absentPattern: /getQualityLabel/,
  },
  {
    name: 'keeps mobile overflow guarded',
    source: landing,
    pattern: /overflow-x-hidden/,
  },
  {
    name: 'does not use fonts below the legible minimum',
    source: landing,
    absentPattern: /text-xs/,
  },
  {
    name: 'does not use gradient backgrounds',
    source: landing,
    absentPattern: /bg-gradient/,
  },
  {
    name: 'keeps the decorative landscape on the landing hero',
    source: landing,
    pattern: /<section className="landing-hero"/,
  },
  {
    name: 'shows the daylight landscape by default',
    source: styles,
    pattern: /^\.landing-hero\s*\{[^}]*url\(['"]?\/lookout-day\.webp['"]?\)/m,
  },
  {
    name: 'switches the landscape with the existing dark theme',
    source: styles,
    pattern: /\.dark \.landing-hero\s*\{[^}]*url\(['"]?\/lookout-night\.webp['"]?\)/,
  },
  {
    name: 'does not advertise a fabricated generation-time SLA',
    source: landing,
    absentPattern: /2-5 min|30-60s/,
  },
  {
    name: 'renders wrapping sibling portfolio and briefing links in the public footer',
    source: landing,
    pattern: /aria-label="Portfolio and briefings"[\s\S]*flex-wrap[\s\S]*PORTFOLIO_SIBLING_LINKS[\s\S]*rel="noopener noreferrer"/,
  },
  {
    name: 'lists Security & GRC Notes and sibling portfolio URLs in shared public context',
    source: publicContext,
    pattern: /NEWSLETTER_URL = 'https:\/\/newsletter\.ricomanifesto\.com\/'[\s\S]*https:\/\/ricomanifesto\.com\/[\s\S]*href: NEWSLETTER_URL[\s\S]*https:\/\/sentrydigest\.ricomanifesto\.com\/[\s\S]*https:\/\/sentryinsight\.ricomanifesto\.com\/[\s\S]*https:\/\/grcinsight\.ricomanifesto\.com\//,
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

for (const theme of ['day', 'night']) {
  const asset = resolve(here, `../public/lookout-${theme}.webp`);
  const file = await stat(asset).catch(() => null);
  if (!file?.isFile() || !file.size) {
    failures.push({ name: `ships the local ${theme} landscape` });
  }
}

if (failures.length > 0) {
  console.error('Landing surface contract check failed:');
  for (const failure of failures) {
    console.error(`- ${failure.name}`);
  }
  process.exit(1);
}

reportSurfaceSuccess('Landing', expectations.length);
