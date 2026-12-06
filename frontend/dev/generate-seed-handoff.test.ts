import assert from 'node:assert/strict';
import test from 'node:test';

import {
  buildGenerateCreateRequest,
  createGenerateSubmissionState,
  generateSubmissionReducer,
  parseSeedQueryParams,
} from '../src/lib/generate-submission-machine';
import { buildLlmsTxt } from '../src/lib/public-context';

test('parseSeedQueryParams extracts valid cross-app sibling seed orientation params', () => {
  const params = new URLSearchParams(
    'target=CVE-2026-1111&seed_source=sentryinsight&seed_url=https://sentryinsight.ricomanifesto.com/reports/2026-12-05.html&seed_title=Active+CVE',
  );

  const seed = parseSeedQueryParams(params);
  assert.ok(seed !== null);
  assert.equal(seed.source_app, 'sentryinsight');
  assert.equal(seed.url, 'https://sentryinsight.ricomanifesto.com/reports/2026-12-05.html');
  assert.equal(seed.title, 'Active CVE');
});

test('parseSeedQueryParams ignores unsupported sources, non-https URLs, credentialed URLs, and empty URLs without throwing', () => {
  const invalidQueries = [
    '',
    'target=Cobalt+Strike',
    'seed_source=unknownapp&seed_url=https://nvd.nist.gov/vuln/detail/CVE-2026-1111',
    'seed_source=sentryinsight&seed_url=',
    'seed_source=sentryinsight&seed_url=   ',
    'seed_source=sentrydigest&seed_url=http://nvd.nist.gov/vuln/detail/CVE-2026-1111',
    'seed_source=grcinsight&seed_url=javascript:alert(1)',
    'seed_source=sentryinsight&seed_url=ftp://files.vendor.example/report.pdf',
    'seed_source=sentryinsight&seed_url=https://user:pass@sentryinsight.ricomanifesto.com/reports/1',
    'seed_source=sentryinsight&seed_url=https://analyst@sentryinsight.ricomanifesto.com/reports/1',
    'seed_source=sentryinsight&seed_url=not-a-valid-url',
  ];

  for (const query of invalidQueries) {
    assert.equal(
      parseSeedQueryParams(new URLSearchParams(query)),
      null,
      `Expected query ${JSON.stringify(query)} to be ignored cleanly`,
    );
  }
});

test('generate submission machine supports dismissing seed context and includes or omits seed_context on submit', () => {
  const seed = parseSeedQueryParams(
    new URLSearchParams(
      'target=CVE-2026-1111&seed_source=sentryinsight&seed_url=https://sentryinsight.ricomanifesto.com/reports/2026-12-05.html&seed_title=Active+CVE',
    ),
  );
  assert.ok(seed !== null);

  let state = createGenerateSubmissionState('CVE-2026-1111', 'comprehensive', seed);
  assert.equal(state.phase, 'ready');
  assert.deepEqual(state.seedContext, seed);

  const requestWithSeed = buildGenerateCreateRequest(state);
  assert.deepEqual(requestWithSeed, {
    tool_name: 'CVE-2026-1111',
    analysis_type: 'comprehensive',
    seed_context: [seed],
  });

  // Dismissing seed context clears it cleanly and omits seed_context from request.
  state = generateSubmissionReducer(state, { type: 'CLEAR_SEED_CONTEXT' });
  assert.equal(state.seedContext, null);
  const requestAfterDismiss = buildGenerateCreateRequest(state);
  assert.equal('seed_context' in requestAfterDismiss, false);
  assert.deepEqual(requestAfterDismiss, {
    tool_name: 'CVE-2026-1111',
    analysis_type: 'comprehensive',
  });

  // Submitting locks seed context so CLEAR_SEED_CONTEXT is ignored while submitting/redirecting.
  let locked = createGenerateSubmissionState('CVE-2026-1111', 'comprehensive', seed);
  locked = generateSubmissionReducer(locked, { type: 'SUBMIT_START' });
  assert.strictEqual(
    generateSubmissionReducer(locked, { type: 'CLEAR_SEED_CONTEXT' }),
    locked,
  );
  assert.deepEqual(locked.seedContext, seed);

  locked = generateSubmissionReducer(locked, { type: 'SUBMIT_SUCCEEDED', reportId: 'rep-42' });
  assert.strictEqual(
    generateSubmissionReducer(locked, { type: 'CLEAR_SEED_CONTEXT' }),
    locked,
  );
  assert.deepEqual(locked.seedContext, seed);

  // Without seed context from the start, seed_context is omitted.
  const plainState = createGenerateSubmissionState('Cobalt Strike');
  const plainRequest = buildGenerateCreateRequest(plainState);
  assert.equal('seed_context' in plainRequest, false);
});

test('buildLlmsTxt documents cross-app /generate seed handoff orientation truthfully', () => {
  const text = buildLlmsTxt();

  assert.ok(
    text.includes(
      '/generate?target=<name>&seed_source=<sentrydigest|sentryinsight|grcinsight>&seed_url=<https-url>',
    ),
    'Expected llms.txt to document cross-app /generate seed handoff URL format',
  );
  assert.match(text, /orientation/i);
  assert.ok(!text.includes('\u2014'), 'llms.txt must not contain em-dashes');
  assert.ok(!text.includes('vercel.app'), 'llms.txt must not contain vercel.app');
});
