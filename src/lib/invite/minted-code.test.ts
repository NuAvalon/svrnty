// src/lib/invite/minted-code.test.ts
// The client's idea of a minted code must match the relay's: a drift would make every real joiner reply look like "not a code". Run: npx tsx --test src/lib/invite/minted-code.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { MINTED_CODE_ALPHABET, MINTED_CODE_LENGTH, isMintedInviteCode } from './minted-code';

const relaySource = readFileSync(join(process.cwd(), 'src/lib/relay/grow-store.ts'), 'utf8');

test('M1 the alphabet and the length are the relay\'s own constants, read from its source', () => {
  const alphabet = /const ALPHABET = '([^']+)'/.exec(relaySource)?.[1];
  const length = /const CODE_LENGTH = (\d+)/.exec(relaySource)?.[1];
  assert.equal(MINTED_CODE_ALPHABET, alphabet);
  assert.equal(String(MINTED_CODE_LENGTH), length);
});

test('M2 every character the relay can mint is accepted, in every position; a code of the wrong length or with a character outside the alphabet is not', () => {
  for (const ch of MINTED_CODE_ALPHABET) assert.equal(isMintedInviteCode(ch.repeat(MINTED_CODE_LENGTH)), true, ch);
  assert.equal(isMintedInviteCode('abc23'), false, 'too short');
  assert.equal(isMintedInviteCode('abc2345'), false, 'too long');
  for (const bad of ['abcde0', 'abcdeO', 'abcdel', 'abcdeI', 'abcde1', 'abcde-', 'abcde_', 'abcde ', 'abcde\n']) assert.equal(isMintedInviteCode(bad), false, JSON.stringify(bad));
});

test('M3 the names that live on every object are not codes', () => {
  for (const k of ['__proto__', 'constructor', 'toString', 'hasOwnProperty', 'valueOf', 'prototype']) assert.equal(isMintedInviteCode(k), false, k);
  for (const v of [undefined, null, 123456, {}, ['abcdef']]) assert.equal(isMintedInviteCode(v), false);
});
