import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

import {
  CANONICAL_AUTHOR,
  CANONICAL_AUTHOR_ID,
  CANONICAL_AUTHOR_SAME_AS,
  CANONICAL_PUBLISHER,
  REPOSITORY_URL,
  ROOT_STRUCTURED_DATA,
  buildSandboxStructuredData,
  serializeJsonLd,
} from '../src/lib/structured-data';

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
  assert.equal(CANONICAL_AUTHOR_ID, 'https://ricomanifesto.com/#michael-rico');
  assert.deepEqual([...CANONICAL_AUTHOR_SAME_AS], EXPECTED_AUTHOR.sameAs);
  assert.deepEqual(CANONICAL_AUTHOR, EXPECTED_AUTHOR);
  assert.equal(REPOSITORY_URL, 'https://github.com/ricomanifesto/SentrySearch');
  assert.deepEqual(CANONICAL_PUBLISHER, {
    '@type': 'Organization',
    name: 'Rico Manifesto',
    url: 'https://ricomanifesto.com/',
  });

  const serialized = serializeJsonLd(ROOT_STRUCTURED_DATA);
  assert.doesNotMatch(serialized, /[<>]/);

  const parsed = JSON.parse(serialized) as Record<string, unknown>;
  assert.equal(parsed['@context'], 'https://schema.org');
  assert.equal(parsed['@type'], 'WebApplication');
  assert.equal(parsed.name, 'SentrySearch');
  assert.equal(parsed.url, 'https://sentrysearch.ricomanifesto.com/');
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
  assert.equal(parsed.codeRepository, 'https://github.com/ricomanifesto/SentrySearch');
  assert.equal(parsed.sameAs, 'https://github.com/ricomanifesto/SentrySearch');
  assert.deepEqual(parsed.isPartOf, {
    '@type': 'WebApplication',
    name: 'SentrySearch',
    url: 'https://sentrysearch.ricomanifesto.com/',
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

test('root and sandbox layouts wire serializeJsonLd into application/ld+json script tags', () => {
  const rootLayoutSource = readFileSync(new URL('../src/app/layout.tsx', import.meta.url), 'utf8');
  const sandboxLayoutSource = readFileSync(
    new URL('../src/app/sandbox/layout.tsx', import.meta.url),
    'utf8',
  );

  assert.match(
    rootLayoutSource,
    /type="application\/ld\+json"[\s\S]*serializeJsonLd\(ROOT_STRUCTURED_DATA\)/,
  );
  assert.match(
    sandboxLayoutSource,
    /type="application\/ld\+json"[\s\S]*serializeJsonLd\(sandboxStructuredData\)/,
  );
});
