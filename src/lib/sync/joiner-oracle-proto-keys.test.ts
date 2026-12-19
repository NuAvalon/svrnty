// src/lib/sync/joiner-oracle-proto-keys.test.ts
// The solicited-gate oracle on its OWN, with the shape check out of the way: a name every object has ("__proto__", "constructor", ...) is an UNKNOWN code (false), never 'spent'. The shape check in the reply parser already stops these names before the oracle,
// so a test through the real poll cannot see the oracle's own-key read; this one calls the oracle directly, so losing that read turns it red even with the shape check in place.
// Run: npx tsx --test src/lib/sync/joiner-oracle-proto-keys.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildJoinerOracle } from './live-book-poll';
import type { IssuedCodeMap } from '@/lib/identity/client-store';

const OWN = 'ab'.repeat(32);
const BOB = 'cd'.repeat(32);
const KEYS = ['__proto__', 'constructor', 'toString', 'hasOwnProperty', 'valueOf'] as const;
const future = () => Date.now() + 3_600_000;
const past = () => Date.now() - 3_600_000;
const map = (): IssuedCodeMap => ({
  [OWN]: {
    OPEN22: { acceptUntil: future(), accepted: [], cap: 1, channel: 'remote' },
    USED33: { acceptUntil: future(), accepted: ['ee'.repeat(32)], cap: 1, channel: 'remote' },
    GONE44: { acceptUntil: past(), accepted: [], cap: 1, channel: 'remote' },
    SAME55: { acceptUntil: future(), accepted: [BOB], cap: 1, channel: 'remote' },
  } as never,
});

test('O1 control: the oracle still answers every real case (outstanding true, used up spent, past its window spent, this joiner already accepted, never issued false)', () => {
  const o = buildJoinerOracle(map(), OWN);
  assert.equal(o('OPEN22', BOB), true);
  assert.equal(o('USED33', BOB), 'spent');
  assert.equal(o('GONE44', BOB), 'spent');
  assert.equal(o('SAME55', BOB), 'already-accepted');
  assert.equal(o('zzzzz9', BOB), false);
});

for (const key of KEYS) {
  test(`O2 "${key}" asked of the oracle directly is UNKNOWN (false), not spent: whatever the map holds, and whoever the claimed joiner is`, () => {
    const o = buildJoinerOracle(map(), OWN);
    assert.equal(o(key, BOB), false, `${key}: not a code`);
    assert.equal(o(key, key), false, `${key}: not a code even when the claimed joiner has the same name`);
    assert.equal(buildJoinerOracle({}, OWN)(key, BOB), false, `${key}: on an empty map`);
  });
}

test('O3 a JSON-built map that holds a row whose OWN key is "__proto__" answers for THAT row (own keys are real), and still not for "constructor"', () => {
  const codes = JSON.parse(`{"${OWN}":{"__proto__":{"acceptUntil":1,"cap":1,"accepted":[],"channel":"remote"}}}`) as IssuedCodeMap;
  assert.ok(Object.hasOwn(codes[OWN], '__proto__'), 'control: an own key');
  const o = buildJoinerOracle(codes, OWN);
  assert.equal(o('__proto__', BOB), 'spent', 'an own row past its window is spent');
  assert.equal(o('constructor', BOB), false);
});

test('O4 even if a shared prototype already CARRIES row-shaped fields (the state a planted count leaves behind), a prototype name is still UNKNOWN: never already-accepted, never spent', () => {
  const planted: Record<string, unknown> = { accepted: [BOB], acceptUntil: future(), cap: 5, channel: 'in_person' };
  try {
    for (const k of Object.keys(planted)) (Object.prototype as unknown as Record<string, unknown>)[k] = planted[k];
    const o = buildJoinerOracle(map(), OWN);
    for (const key of KEYS) assert.equal(o(key, BOB), false, `${key}: unknown`);
  } finally {
    for (const k of Object.keys(planted)) delete (Object.prototype as unknown as Record<string, unknown>)[k];
  }
});
