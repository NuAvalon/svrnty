// src/lib/trust/person-id.test.ts
// WHO A PERSON IS: the one rule every trust and latch path uses. Separators (white space, colon, dash, underscore, dot) and case are removed, and the rest must be exactly 64 hex.
// Run: npx tsx --test src/lib/trust/person-id.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { canonicalPersonId } from './person-id';

const ID = 'ab12'.repeat(16);

test('P1 every separator form of one id is the same person; the answer is the canonical lower-case form', () => {
  for (const f of [ID, ID.toUpperCase(), `  ${ID}\t`, ID.replace(/(..)/g, '$1:').slice(0, -1), ID.replace(/(.{4})/g, '$1 ').trim(), ID.replace(/(.{8})/g, '$1-').slice(0, -1), ID.replace(/(.{16})/g, '$1._').slice(0, -2), ID.toUpperCase().replace(/(..)/g, '$1 : ').trim()]) {
    assert.equal(canonicalPersonId(f), ID, JSON.stringify(f));
  }
});

test('P2 anything else is NOT a person id (null): wrong length, a 0x prefix, a stray letter or symbol, a legacy 40-hex value, empty, and anything that is not a string', () => {
  for (const f of ['', ' ', '::', ID.slice(1), `${ID}a`, `0x${ID}`, `${ID.slice(0, 20)}g${ID.slice(21)}`, `${ID}!`, `${ID.slice(0, 10)}/${ID.slice(10)}`, 'ab12'.repeat(10)]) {
    assert.equal(canonicalPersonId(f), null, JSON.stringify(f));
  }
  for (const f of [null, undefined, 0, 12345, {}, [], [ID], true]) assert.equal(canonicalPersonId(f), null, String(f));
});

test('P3 it never maps a malformed string onto someone else: dropping every non-hex character would turn the stray-letter strings above into a real id; this rule does not', () => {
  const sloppy = (x: string) => x.toLowerCase().replace(/[^0-9a-f]/g, '');
  const stray = `${ID.slice(0, 20)}g${ID.slice(20)}`;
  assert.equal(sloppy(stray), ID, 'control: the looser rule WOULD accept it');
  assert.equal(canonicalPersonId(stray), null);
});
