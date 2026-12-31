import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import nextConfig from '../next.config';
import robots from '../src/app/robots';

const here = dirname(fileURLToPath(import.meta.url));
const frontendRoot = resolve(here, '..');
const repoRoot = resolve(frontendRoot, '..');
const securityPolicyPath = resolve(repoRoot, 'SECURITY.md');
const securityTxtPath = resolve(frontendRoot, 'public/.well-known/security.txt');

const EXPIRES_MIN_MS = Date.parse('2027-01-01T00:00:00.000Z');
const EXPIRES_MAX_MS = Date.parse('2027-12-30T23:59:59.999Z');
const ALLOWED_RICOMANIFESTO_HOSTS = new Set([
  'sentrysearch.ricomanifesto.com',
  'ricomanifesto.com',
]);

function assertPublicSecurityEndpointAllowlist(label: string, content: string): void {
  const hosts = content.match(/\b(?:[a-z0-9-]+\.)*ricomanifesto\.com\b/gi) ?? [];
  assert.ok(hosts.length > 0, `Expected ${label} to reference SentrySearch public hostnames`);
  for (const host of hosts) {
    assert.ok(
      ALLOWED_RICOMANIFESTO_HOSTS.has(host.toLowerCase()),
      `${label} referenced unexpected ricomanifesto.com host: ${host}`,
    );
  }

  const emails = content.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) ?? [];
  assert.ok(emails.length > 0, `Expected ${label} to include security@ricomanifesto.com`);
  for (const email of emails) {
    assert.equal(
      email.toLowerCase(),
      'security@ricomanifesto.com',
      `${label} referenced unexpected email: ${email}`,
    );
  }

  const githubUrls = content.match(/https:\/\/github\.com\/[^\s)\]>]+/g) ?? [];
  assert.ok(githubUrls.length > 0, `Expected ${label} to link to the SentrySearch repository`);
  for (const url of githubUrls) {
    assert.ok(
      url.startsWith('https://github.com/ricomanifesto/SentrySearch/'),
      `${label} referenced unexpected GitHub URL: ${url}`,
    );
  }
}

function parseSecurityTxt(content: string): Map<string, string[]> {
  assert.ok(content.endsWith('\n'), 'Expected security.txt to end with a trailing newline');
  assert.equal(content.includes('\r'), false, 'Expected security.txt to use LF line endings');

  const directives = new Map<string, string[]>();
  for (const line of content.slice(0, -1).split('\n')) {
    if (line.length === 0 || line.startsWith('#')) {
      continue;
    }
    const separator = line.indexOf(': ');
    assert.ok(separator > 0, `Expected RFC 9116 directive line, got: ${line}`);
    const key = line.slice(0, separator);
    const value = line.slice(separator + 2);
    assert.match(key, /^[A-Za-z-]+$/, `Invalid RFC 9116 field name: ${key}`);
    assert.ok(value.length > 0 && value.trim() === value, `Invalid value for ${key}: ${value}`);
    const values = directives.get(key) ?? [];
    values.push(value);
    directives.set(key, values);
  }
  return directives;
}

function assertBoundedUtcExpires(value: string): void {
  const match = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{3}))?Z$/.exec(value);
  assert.ok(match, `Expires must be an ISO-8601 UTC timestamp ending in Z: ${value}`);

  const normalized = `${match[1]}.${match[2] ?? '000'}Z`;
  const parsedMs = Date.parse(normalized);
  assert.ok(!Number.isNaN(parsedMs), `Expires must parse to a valid timestamp: ${value}`);
  assert.equal(
    new Date(parsedMs).toISOString(),
    normalized,
    `Expires must represent a real calendar date without rollover: ${value}`,
  );
  assert.ok(
    parsedMs >= EXPIRES_MIN_MS && parsedMs <= EXPIRES_MAX_MS,
    `Expires must fall within the 2027 renewal window: ${value}`,
  );
}

test('SECURITY.md defines coordinated vulnerability disclosure channels, scope, and safe-testing boundaries', () => {
  assert.equal(existsSync(securityPolicyPath), true, 'Expected SECURITY.md at repository root');
  const content = readFileSync(securityPolicyPath, 'utf8');

  for (const requiredFragment of [
    '# Security Policy',
    '## Reporting a Vulnerability',
    'Do not report security vulnerabilities through public GitHub Issues, Discussions, pull requests, or comments.',
    'https://github.com/ricomanifesto/SentrySearch/security/advisories/new',
    'mailto:security@ricomanifesto.com',
    '## Scope',
    'https://sentrysearch.ricomanifesto.com/',
    '/sandbox',
    '## What to Expect',
    'https://github.com/ricomanifesto/SentrySearch/issues',
  ]) {
    assert.ok(
      content.includes(requiredFragment),
      `Expected SECURITY.md to include ${JSON.stringify(requiredFragment)}`,
    );
  }

  assert.doesNotMatch(content, /@gmail\.com/i, 'SECURITY.md must not expose personal Gmail addresses');
  assert.doesNotMatch(
    content,
    /\/discussions\b/i,
    'SECURITY.md must not link to disabled GitHub Discussions',
  );
  assertPublicSecurityEndpointAllowlist('SECURITY.md', content);
  assert.equal(content.includes('\u2014'), false, 'SECURITY.md should avoid em-dashes');
});

test('frontend/public/.well-known/security.txt satisfies RFC 9116 with bounded UTC Expires', () => {
  assert.equal(
    existsSync(securityTxtPath),
    true,
    'Expected frontend/public/.well-known/security.txt',
  );
  const content = readFileSync(securityTxtPath, 'utf8');
  const directives = parseSecurityTxt(content);

  assert.deepEqual(directives.get('Contact'), [
    'mailto:security@ricomanifesto.com',
    'https://github.com/ricomanifesto/SentrySearch/security/advisories/new',
  ]);

  const expiresValues = directives.get('Expires') ?? [];
  assert.equal(expiresValues.length, 1, 'Expected exactly one Expires directive');
  assertBoundedUtcExpires(expiresValues[0]);

  assert.deepEqual(directives.get('Preferred-Languages'), ['en']);
  assert.deepEqual(directives.get('Canonical'), [
    'https://sentrysearch.ricomanifesto.com/.well-known/security.txt',
  ]);
  assert.deepEqual(directives.get('Policy'), [
    'https://github.com/ricomanifesto/SentrySearch/blob/main/SECURITY.md',
  ]);

  assert.doesNotMatch(content, /@gmail\.com/i);
  assert.doesNotMatch(content, /\/discussions\b/i);
  assertPublicSecurityEndpointAllowlist('security.txt', content);
});

test('Next.js routing and robots policy keep /.well-known/security.txt publicly reachable', async () => {
  const policy = robots();
  const rules = Array.isArray(policy.rules) ? policy.rules : [policy.rules];
  const wildcardRule = rules.find((rule) => rule.userAgent === '*');
  assert.ok(wildcardRule, 'Expected wildcard user-agent rule in robots.ts');

  const allowed = Array.isArray(wildcardRule.allow)
    ? wildcardRule.allow
    : wildcardRule.allow
      ? [wildcardRule.allow]
      : [];
  const disallowed = Array.isArray(wildcardRule.disallow)
    ? wildcardRule.disallow
    : wildcardRule.disallow
      ? [wildcardRule.disallow]
      : [];

  assert.ok(allowed.includes('/'), 'Expected robots.ts to allow root public paths');
  for (const pathPattern of disallowed) {
    assert.equal(
      '/.well-known/security.txt'.startsWith(pathPattern),
      false,
      `robots.ts must not disallow /.well-known/security.txt via ${pathPattern}`,
    );
  }

  for (const relativeCandidate of [
    'middleware.ts',
    'middleware.js',
    'middleware.mjs',
    'src/middleware.ts',
    'src/middleware.js',
    'src/middleware.mjs',
    'proxy.ts',
    'proxy.js',
    'proxy.mjs',
    'src/proxy.ts',
    'src/proxy.js',
    'src/proxy.mjs',
  ]) {
    assert.equal(
      existsSync(resolve(frontendRoot, relativeCandidate)),
      false,
      `Unexpected middleware/proxy file ${relativeCandidate} could intercept /.well-known/security.txt`,
    );
  }

  assert.equal(nextConfig.redirects, undefined, 'next.config.ts must not define unexpected redirects');
  assert.equal(nextConfig.rewrites, undefined, 'next.config.ts must not define unexpected rewrites');
});
