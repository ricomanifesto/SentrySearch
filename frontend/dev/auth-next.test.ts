import assert from 'node:assert/strict';
import test from 'node:test';

import { getSafeNextPath } from '../src/lib/auth-next';

test('preserves an internal report deep link and its query', () => {
  assert.equal(
    getSafeNextPath('/reports/4c85?include_content=true'),
    '/reports/4c85?include_content=true',
  );
});

test('rejects external and protocol-relative redirect targets', () => {
  assert.equal(getSafeNextPath('https://example.com/phish'), '/dashboard');
  assert.equal(getSafeNextPath('//example.com/phish'), '/dashboard');
  assert.equal(getSafeNextPath('/\\example.com/phish'), '/dashboard');
});

test('rejects paths that become another site once dot segments are resolved', () => {
  for (const value of [
    '/.//example.com/phish',
    '/..//example.com/phish',
    '/reports/..//example.com/phish',
    '/%2e//example.com/phish',
    '/%2E%2e//example.com/phish',
    '/.\\/example.com/phish',
    '/.\\\\example.com/phish',
    '/.\t//example.com/phish',
    '/.///example.com/phish',
  ]) {
    assert.equal(getSafeNextPath(value), '/dashboard', JSON.stringify(value));
  }
});

test('keeps internal links whose query or fragment holds a full address', () => {
  assert.equal(
    getSafeNextPath('/generate?seed_url=https://example.com//a#//b'),
    '/generate?seed_url=https://example.com//a#//b',
  );
});

test('uses the dashboard when no protected intent exists', () => {
  assert.equal(getSafeNextPath(null), '/dashboard');
  assert.equal(getSafeNextPath(''), '/dashboard');
});
