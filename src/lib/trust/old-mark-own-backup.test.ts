// src/lib/trust/old-mark-own-backup.test.ts: whether trust in the owner's own sealed backup stands although no mark names the current key. Pure table.
// Who asks, and what happens to the person: src/lib/identity/own-backup-brings-everybody-back.test.ts (the real store).
// Run: npx tsx --test src/lib/trust/old-mark-own-backup.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { oldMarkStandsInOwnBackup, ownerHasVerified, trustGrantRefused } from './trust-recipe';

const KEY = 'ab'.repeat(32), OTHER = 'cd'.repeat(32), AT = '2026-10-01T09:00:00.000Z';
type Source = Parameters<typeof ownerHasVerified>[0];
const old = { owner_verified_at: AT, method: 'in_person' as const };
const forKey = { ...old, fingerprint: KEY }, forOther = { ...old, fingerprint: OTHER };
const person = (o: object): Source => ({ fingerprint: KEY, ...o }) as Source;

/** The rule as the app had it before marks named a key. */
const before = (s: Source): boolean => !!s.owner_verify?.owner_verified_at || !!(s.metadata?.owner_verify as { owner_verified_at?: string } | undefined)?.owner_verified_at
  || (!!s.verification?.verified_at && ['in_person', 'other_channel'].includes(s.verification.method ?? ''));

const CASES: Array<[name: string, source: Source, stands: boolean]> = [
  ['an old mark in both places, as the app wrote it', person({ owner_verify: old, metadata: { owner_verify: old } }), true],
  ['an old mark at the top only', person({ owner_verify: old }), true],
  ['an old mark in the metadata only', person({ metadata: { owner_verify: old } }), true],
  ['every old method counts', person({ owner_verify: { owner_verified_at: AT, method: 'owner_confirmed' } }), true],
  ['the oldest form, in person', person({ verification: { verified_at: AT, method: 'in_person' } }), true],
  ['the oldest form, another channel', person({ verification: { verified_at: AT, method: 'other_channel' } }), true],
  ['the oldest form beside an empty mark', person({ owner_verify: {}, verification: { verified_at: AT, method: 'in_person' } }), true],
  ['the oldest form by e-mail never counted', person({ verification: { verified_at: AT, method: 'email' } }), false],
  ['the oldest form without a time', person({ verification: { verified_at: null, method: 'in_person' } }), false],
  ['a mark without a time', person({ owner_verify: { method: 'in_person' } }), false],
  ['no mark at all', person({}), false],
  ['a mark that is not an object', person({ owner_verify: 'yes', metadata: { owner_verify: 1 } }), false],
  ['a mark for another key', person({ owner_verify: forOther }), false],
  ['a mark for another key beside an old one', person({ owner_verify: old, metadata: { owner_verify: forOther } }), false],
  ['a mark for another key beside the oldest form', person({ owner_verify: forOther, verification: { verified_at: AT, method: 'in_person' } }), false],
  ['a mark whose key is empty', person({ owner_verify: { ...old, fingerprint: '' } }), false],
];
for (const [name, source, stands] of CASES) test(`${name}: ${stands ? 'trust stands' : 'trust does not stand'}`, () => {
  assert.equal(ownerHasVerified(source), false, 'the gate says no first: only then is this question asked');
  assert.equal(oldMarkStandsInOwnBackup(source), stands);
  const namesAKey = [source.owner_verify, source.metadata?.owner_verify].some((m) => !!m && typeof m === 'object' && 'fingerprint' in m);
  if (!namesAKey) assert.equal(oldMarkStandsInOwnBackup(source), before(source), 'without a named key it answers exactly what the app answered then');
});

test('a mark for the current key never gets this far, and an old mark still does not count for a NEW grant', () => {
  assert.equal(trustGrantRefused(false, true, person({ owner_verify: forKey })), false);
  assert.equal(trustGrantRefused(false, true, person({ owner_verify: old, metadata: { owner_verify: old } })), true);
});

test('asking changes nothing on the record', () => {
  const s = person({ owner_verify: { ...old }, metadata: { owner_verify: { ...old } } });
  const was = structuredClone(s);
  oldMarkStandsInOwnBackup(s);
  assert.deepEqual(s, was);
});
