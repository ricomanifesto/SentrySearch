import assert from 'node:assert/strict';
import test from 'node:test';

import nextConfig from '../next.config';
import { buildLlmsTxt, buildSampleReportMarkdown } from '../src/lib/public-context';
import { SENTRYSEARCH_DISAMBIGUATING_DESCRIPTION } from '../src/lib/structured-data';
import {
  GET as getLlmsTxt,
  dynamic as llmsDynamic,
} from '../src/app/llms.txt/route';
import {
  GET as getSampleMarkdown,
  dynamic as sampleMarkdownDynamic,
} from '../src/app/sample.md/route';

test('buildLlmsTxt publishes canonical links, evidence boundaries, and workspace isolation', () => {
  const text = buildLlmsTxt();

  assert.match(text, /^# SentrySearch\b/m);
  for (const requiredUrl of [
    'https://sentrysearch.ricomanifesto.com/',
    'https://sentrysearch.ricomanifesto.com/sample',
    'https://sentrysearch.ricomanifesto.com/sample.md',
    'https://sentrysearch.ricomanifesto.com/sandbox',
    'https://sentrysearch.ricomanifesto.com/sitemap.xml',
    'https://ricomanifesto.com/',
    'https://newsletter.ricomanifesto.com/',
    'https://sentrydigest.ricomanifesto.com/',
    'https://sentryinsight.ricomanifesto.com/',
    'https://grcinsight.ricomanifesto.com/',
    'https://github.com/ricomanifesto/SentrySearch',
    'https://ricomanifesto.com/projects/sentrysearch/llm-evaluation/',
  ]) {
    assert.ok(text.includes(requiredUrl), `Expected llms.txt to link ${requiredUrl}`);
  }

  assert.match(text, /^## Sibling Portfolio Surfaces$/m);
  assert.ok(
    text.includes('- [Security & GRC Notes](https://newsletter.ricomanifesto.com/):'),
    'Expected llms.txt to list Security & GRC Notes under sibling portfolio surfaces',
  );

  for (const privateRoute of [
    '/dashboard',
    '/reports',
    '/generate',
    '/search',
    '/analytics',
    '/export',
    '/settings',
  ]) {
    assert.ok(
      text.includes(privateRoute),
      `Expected llms.txt to document private route ${privateRoute}`,
    );
  }

  assert.match(text, /evidence admissibility/i);
  assert.match(text, /claim[- ]attribution/i);
  assert.match(text, /binary criterion/i);
  assert.ok(
    text.includes(
      [
        '# SentrySearch',
        '',
        '> Source-backed threat intelligence profiles for malware, attack tools, and targeted technologies, with structured detection guidance, forensic artifacts, mitigations, and inspectable source evidence.',
        '',
        '> Scope and authorship: Independent open-source cybersecurity threat-intelligence and detection-engineering workspace by Michael Rico (https://ricomanifesto.com/), hosted at https://sentrysearch.ricomanifesto.com/ with source code at https://github.com/ricomanifesto/SentrySearch. Distinct from application error, crash, or performance monitoring platforms and unrelated third-party domains.',
      ].join('\n'),
    ),
    'Expected llms.txt to include plain-ASCII scope and authorship disclosure under the opening blockquote',
  );
  assert.match(text, /cybersecurity threat-intelligence and detection-engineering workspace/i);
  assert.match(
    text,
    /distinct from application error, crash, or performance monitoring platforms/i,
  );
  assert.ok(!text.includes('\u2014'), 'Expected llms.txt to omit em-dashes');
  assert.equal(
    Array.from(text).some((ch) => ch.charCodeAt(0) > 0x7f),
    false,
    'Expected llms.txt to use plain ASCII characters only',
  );
  assert.ok(
    text.includes(
      '- Only `/`, `/sample`, `/sample.md`, `/sandbox`, `/llms.txt`, `/robots.txt`, and `/sitemap.xml` are exposed without authentication.',
    ),
    'Expected llms.txt Workspace Isolation to include /sandbox',
  );
});

test('buildSampleReportMarkdown emits portable citations and truthful abridged fixture status', () => {
  const markdown = buildSampleReportMarkdown();

  assert.match(markdown, /^# Cobalt Strike\n/);
  assert.match(markdown, /abridged public sample fixture/i);
  assert.ok(markdown.includes('evaluation_verdict: pass'));
  assert.ok(markdown.includes('evaluation_checks: 28 / 28'));
  assert.ok(markdown.includes('claim_attribution_status: attributed'));
  assert.ok(markdown.includes('evidence_admissibility_status: unassessed'));

  // All in-page citations must be rewritten to portable external URLs.
  assert.ok(!markdown.includes('(#source-S'));
  assert.ok(markdown.includes('[S1](<https://www.cobaltstrike.com/product>)'));
  assert.ok(markdown.includes('[S2](<https://attack.mitre.org/software/S0154/>)'));
  assert.ok(
    markdown.includes(
      '[S3](<https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-187a>)',
    ),
  );

  assert.match(markdown, /Public sample disclosure[\s\S]*## Executive Summary[\s\S]*## Mitigation Priorities[\s\S]*## Profile Metadata[\s\S]*## Sample Record Metadata[\s\S]*## Sources/);
  assert.ok(
    markdown.includes(
      [
        '## Sample Record Metadata',
        '',
        '- author: [Michael Rico](https://ricomanifesto.com/)',
        '- source_repository: https://github.com/ricomanifesto/SentrySearch',
        `- product_scope: ${SENTRYSEARCH_DISAMBIGUATING_DESCRIPTION}`,
        '- canonical_html_url: https://sentrysearch.ricomanifesto.com/sample',
        '- canonical_markdown_url: https://sentrysearch.ricomanifesto.com/sample.md',
      ].join('\n'),
    ),
    'Expected Sample Record Metadata to open with author, source_repository, product_scope, and canonical URLs',
  );
  assert.match(markdown, /cybersecurity threat-intelligence and detection-engineering workspace/i);
  assert.match(
    markdown,
    /distinct from application error, crash, or performance monitoring platforms/i,
  );
  assert.ok(!markdown.includes('\u2014'), 'Expected sample.md to omit em-dashes');
  assert.equal(
    Array.from(markdown).some((ch) => ch.charCodeAt(0) > 0x7f),
    false,
    'Expected sample.md to use plain ASCII characters only',
  );
  assert.equal(markdown.match(/^# Cobalt Strike$/gm)?.length, 1);
});

test('buildSampleReportMarkdown never publishes literal NaN or undefined values', () => {
  const markdown = buildSampleReportMarkdown();

  assert.ok(!markdown.includes('NaN'));
  assert.ok(!markdown.includes('undefined'));
});

test('GET /llms.txt serves static plain-text context', async () => {
  assert.equal(llmsDynamic, 'force-static');

  const response = await getLlmsTxt();
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('content-type'), 'text/plain; charset=utf-8');

  const body = await response.text();
  assert.equal(body, buildLlmsTxt());
});

test('GET /sample.md serves static portable markdown twin', async () => {
  assert.equal(sampleMarkdownDynamic, 'force-static');

  const response = await getSampleMarkdown();
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('content-type'), 'text/markdown; charset=utf-8');
  assert.equal(
    response.headers.get('link'),
    '<https://sentrysearch.ricomanifesto.com/sample>; rel="canonical"',
  );

  const body = await response.text();
  assert.equal(body, buildSampleReportMarkdown());
});

test('next.config headers advertise RFC 8288 discovery links on public HTML routes', async () => {
  assert.equal(typeof nextConfig.headers, 'function');

  const rules = await nextConfig.headers!();
  const linkBySource = new Map(
    rules.map((rule) => [
      rule.source,
      rule.headers.find((header) => header.key.toLowerCase() === 'link')?.value,
    ]),
  );

  assert.equal(
    linkBySource.get('/'),
    '</llms.txt>; rel="alternate"; type="text/plain"; title="LLM Context Index"',
  );
  assert.equal(
    linkBySource.get('/sandbox'),
    '</llms.txt>; rel="alternate"; type="text/plain"; title="LLM Context Index"',
  );
  assert.equal(
    linkBySource.get('/sample'),
    '</sample.md>; rel="alternate"; type="text/markdown"; title="Public Sample Report (Markdown)", </llms.txt>; rel="alternate"; type="text/plain"; title="LLM Context Index"',
  );
});
