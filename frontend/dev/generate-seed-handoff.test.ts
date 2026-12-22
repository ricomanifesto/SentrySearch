import assert from 'node:assert/strict';
import test from 'node:test';

import {
  buildGenerateCreateRequest,
  createGenerateSubmissionState,
  generateSubmissionReducer,
  getExploitationSignalPresentation,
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
  assert.ok(
    text.includes('seed_signal_tier'),
    'Expected llms.txt to document optional seed_signal_tier orientation parameter',
  );
  for (const tier of [
    'going_wild',
    'confirmed_exploited',
    'weaponization_watch',
    'observed_in_reporting',
  ]) {
    assert.ok(text.includes(tier), `Expected llms.txt to document tier ${tier}`);
  }
  assert.ok(!text.includes('\u2014'), 'llms.txt must not contain em-dashes');
  assert.ok(!text.includes('vercel.app'), 'llms.txt must not contain vercel.app');
});

test('parseSeedQueryParams extracts validated exploitation_signal metadata from URL handoff params', () => {
  const params = new URLSearchParams(
    'target=CVE-2026-142748&seed_source=sentrydigest&seed_url=https://sentrydigest.ricomanifesto.com/2026-12-09.html&seed_title=NemesIIS+IIS+RCE&seed_signal_tier=going_wild&seed_kev=1&seed_euvd=true&seed_epss=0.955&seed_pre_auth=1&seed_mdr_count=3&seed_mitigation=true',
  );

  const seed = parseSeedQueryParams(params);
  assert.ok(seed !== null);
  assert.deepEqual(seed.exploitation_signal, {
    tier: 'going_wild',
    cisa_kev_listed: true,
    enisa_euvd_exploited: true,
    epss_percentile: 0.955,
    pre_auth_network: true,
    frontline_mdr_count: 3,
    waf_or_emergency_mitigation_cue: true,
  });

  // Also supports seed_tier alias and includes exploitation_signal in create request payload.
  const aliasSeed = parseSeedQueryParams(
    new URLSearchParams(
      'seed_source=sentryinsight&seed_url=https://sentryinsight.ricomanifesto.com/reports/2026-12-09.html&seed_tier=confirmed_exploited&seed_kev=true',
    ),
  );
  assert.ok(aliasSeed !== null);
  assert.deepEqual(aliasSeed.exploitation_signal, {
    tier: 'confirmed_exploited',
    cisa_kev_listed: true,
  });

  const state = createGenerateSubmissionState('CVE-2026-142748', 'comprehensive', seed);
  const request = buildGenerateCreateRequest(state);
  assert.deepEqual(request.seed_context?.[0]?.exploitation_signal, seed.exploitation_signal);
});

test('parseSeedQueryParams ignores invalid signal tier and out-of-range telemetry params without breaking base seed', () => {
  const unknownTier = parseSeedQueryParams(
    new URLSearchParams(
      'seed_source=sentrydigest&seed_url=https://sentrydigest.ricomanifesto.com/2026-12-09.html&seed_signal_tier=critical_zero_day&seed_kev=1',
    ),
  );
  assert.ok(unknownTier !== null);
  assert.equal(unknownTier.source_app, 'sentrydigest');
  assert.equal(unknownTier.exploitation_signal, undefined);

  const malformedTelemetry = parseSeedQueryParams(
    new URLSearchParams(
      'seed_source=grcinsight&seed_url=https://grcinsight.ricomanifesto.com/reports/1&seed_signal_tier=weaponization_watch&seed_epss=1.5&seed_mdr_count=99&seed_kev=yes&seed_pre_auth=false',
    ),
  );
  assert.ok(malformedTelemetry !== null);
  assert.deepEqual(malformedTelemetry.exploitation_signal, {
    tier: 'weaponization_watch',
  });

  const negativeTelemetry = parseSeedQueryParams(
    new URLSearchParams(
      'seed_source=grcinsight&seed_url=https://grcinsight.ricomanifesto.com/reports/1&seed_signal_tier=observed_in_reporting&seed_epss=-0.1&seed_mdr_count=-2',
    ),
  );
  assert.ok(negativeTelemetry !== null);
  assert.deepEqual(negativeTelemetry.exploitation_signal, {
    tier: 'observed_in_reporting',
  });

  // Presentation formats all four tiers and singular/plural MDR counts cleanly.
  assert.deepEqual(
    getExploitationSignalPresentation({
      tier: 'weaponization_watch',
      enisa_euvd_exploited: true,
      frontline_mdr_count: 1,
    }),
    {
      tier: 'weaponization_watch',
      tierLabel: 'Weaponized / PoC',
      cues: ['ENISA EUVD exploited', '1 MDR report'],
    },
  );
  assert.equal(
    getExploitationSignalPresentation({ tier: 'confirmed_exploited' })?.tierLabel,
    'Confirmed exploited',
  );
  assert.equal(
    getExploitationSignalPresentation({ tier: 'observed_in_reporting' })?.tierLabel,
    'Observed in reporting',
  );
  assert.equal(getExploitationSignalPresentation(null), null);
});

test('research choices survive edits and errors and lock while submitting', () => {
  let state = createGenerateSubmissionState('Atlas');
  state = generateSubmissionReducer(state, { type: 'SET_METHODOLOGY', methodology: 'dfir' });
  state = generateSubmissionReducer(state, { type: 'SET_DEPTH', depth: 'deep' });
  state = generateSubmissionReducer(state, { type: 'EDIT_TARGET', target: 'Atlas 2' });
  const chosen = { tool_name: 'Atlas 2', analysis_type: 'comprehensive', methodology: 'dfir', depth: 'deep' };
  assert.deepEqual(buildGenerateCreateRequest(state), chosen);
  state = generateSubmissionReducer(state, { type: 'SUBMIT_START' });
  assert.equal(generateSubmissionReducer(state, { type: 'SET_DEPTH', depth: 'brief' }), state);
  assert.equal(generateSubmissionReducer(state, { type: 'SET_METHODOLOGY', methodology: 'actor_dossier' }), state);
  state = generateSubmissionReducer(state, { type: 'SUBMIT_FAILED', error: new Error('Timeout') });
  assert.deepEqual(buildGenerateCreateRequest(state), chosen);
});
