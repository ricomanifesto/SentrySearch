import assert from 'node:assert/strict';
import test from 'node:test';

import {
  ROOT_STRUCTURED_DATA,
  SENTRYSEARCH_DISAMBIGUATING_DESCRIPTION,
  buildSandboxStructuredData,
  serializeJsonLd,
} from '../src/lib/structured-data';

const EXPECTED_DISAMBIGUATING_DESCRIPTION =
  'Independent open-source cybersecurity threat-intelligence and detection-engineering workspace by Michael Rico at sentrysearch.ricomanifesto.com, distinct from application error, crash, or performance monitoring platforms and unrelated third-party domains.';

const EXPECTED_AUTHOR = {
  '@type': 'Person',
  '@id': 'https://ricomanifesto.com/#michael-rico',
  name: 'Michael Rico',
  url: 'https://ricomanifesto.com/',
  sameAs: [
    'https://github.com/ricomanifesto',
    'https://www.linkedin.com/in/ricomanifesto',
    'https://x.com/ricomanifesto',
  ],
};

test('ROOT_STRUCTURED_DATA binds canonical #michael-rico author and repository sameAs', () => {
  assert.equal(SENTRYSEARCH_DISAMBIGUATING_DESCRIPTION, EXPECTED_DISAMBIGUATING_DESCRIPTION);

  const serialized = serializeJsonLd(ROOT_STRUCTURED_DATA);
  assert.doesNotMatch(serialized, /[<>]/);

  const parsed = JSON.parse(serialized) as Record<string, unknown>;
  assert.equal(parsed['@context'], 'https://schema.org');
  assert.equal(parsed['@type'], 'WebApplication');
  assert.equal(parsed.name, 'SentrySearch');
  assert.equal(parsed.url, 'https://sentrysearch.ricomanifesto.com/');
  assert.equal(parsed.disambiguatingDescription, SENTRYSEARCH_DISAMBIGUATING_DESCRIPTION);
  assert.equal(parsed.codeRepository, 'https://github.com/ricomanifesto/SentrySearch');
  assert.equal(parsed.sameAs, 'https://github.com/ricomanifesto/SentrySearch');
  assert.deepEqual(parsed.author, EXPECTED_AUTHOR);
  assert.deepEqual(parsed.publisher, {
    '@type': 'Organization',
    name: 'Rico Manifesto',
    url: 'https://ricomanifesto.com/',
  });
});

test('buildSandboxStructuredData binds canonical #michael-rico author and repository sameAs', () => {
  const sandboxData = buildSandboxStructuredData({
    name: 'Threat Review & Handoff Sandbox | SentrySearch',
    url: 'https://sentrysearch.ricomanifesto.com/sandbox',
    description: 'Browser-local threat profile triage sandbox.',
  });

  const serialized = serializeJsonLd(sandboxData);
  assert.doesNotMatch(serialized, /[<>]/);
  assert.doesNotMatch(serialized, /&/);

  const parsed = JSON.parse(serialized) as Record<string, unknown>;
  assert.equal(parsed['@context'], 'https://schema.org');
  assert.equal(parsed['@type'], 'SoftwareApplication');
  assert.equal(parsed.name, 'Threat Review & Handoff Sandbox | SentrySearch');
  assert.equal(parsed.url, 'https://sentrysearch.ricomanifesto.com/sandbox');
  assert.equal(parsed.disambiguatingDescription, EXPECTED_DISAMBIGUATING_DESCRIPTION);
  assert.equal(parsed.codeRepository, 'https://github.com/ricomanifesto/SentrySearch');
  assert.equal(parsed.sameAs, 'https://github.com/ricomanifesto/SentrySearch');
  assert.deepEqual(parsed.isPartOf, {
    '@type': 'WebApplication',
    name: 'SentrySearch',
    url: 'https://sentrysearch.ricomanifesto.com/',
    disambiguatingDescription: EXPECTED_DISAMBIGUATING_DESCRIPTION,
    sameAs: 'https://github.com/ricomanifesto/SentrySearch',
  });
  assert.deepEqual(parsed.author, EXPECTED_AUTHOR);
  assert.deepEqual(parsed.publisher, {
    '@type': 'Organization',
    name: 'Rico Manifesto',
    url: 'https://ricomanifesto.com/',
  });
});

test('serializeJsonLd neutralizes script-closing and HTML-sensitive sequences losslessly', () => {
  const payload = {
    '@context': 'https://schema.org',
    '@type': 'WebApplication',
    description: 'Safe </script><script>alert(1)</script> & line\u2028sep\u2029check',
  };

  const serialized = serializeJsonLd(payload);
  assert.equal(serialized.includes('</script>'), false);
  assert.equal(serialized.includes('<'), false);
  assert.equal(serialized.includes('>'), false);
  assert.equal(serialized.includes('&'), false);
  assert.equal(serialized.includes('\u2028'), false);
  assert.equal(serialized.includes('\u2029'), false);
  assert.ok(serialized.includes('\\u003c/script\\u003e'));
  assert.ok(serialized.includes('\\u0026'));
  assert.deepEqual(JSON.parse(serialized), payload);
});
