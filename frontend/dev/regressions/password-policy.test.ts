import assert from 'node:assert/strict';
import test from 'node:test';

import { meetsPasswordPolicy } from '../../src/lib/password-policy';

test('the minimum length includes the required symbol', () => {
  assert.equal(meetsPasswordPolicy('Abcdefghi1!'), false);
  assert.equal(meetsPasswordPolicy('Abcdefghij1!'), true);
});

test('a long password still needs each class, and whitespace is not a symbol', () => {
  for (const value of ['abcdefghijk1!', 'ABCDEFGHIJK1!', 'Abcdefghijkl!', 'Abcdefghijk1 ']) {
    assert.equal(meetsPasswordPolicy(value), false);
  }
});
