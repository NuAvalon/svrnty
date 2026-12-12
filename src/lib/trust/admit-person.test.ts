// src/lib/trust/admit-person.test.ts
// #1177: a Block holds for the PERSON, whatever row their data lands on. The person = every row whose stored id matches the sender's DERIVED
// (key-computed) 64-hex id under canonicalClaimMatches (full id, colon form, other case, or a stored 16+ hex prefix). Admitted only if the person has
// a row and NONE of their rows is blocked; frozen (held) if they have a row and ANY is blocked.
// Run: npx tsx --test src/lib/trust/admit-person.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { personRows, admitPerson, isFrozenPerson, isBlockedPerson } from '@/lib/trust/admit-person';

const ID = 'ab12'.repeat(16); // a derived 64-hex id
const OTHER = 'cd34'.repeat(16);
const colon = (fp: string) => fp.toUpperCase().replace(/(..)/g, '$1:').slice(0, -1);

const canon = (extra: Record<string, unknown> = {}) => ({ id: 'r-canon', fingerprint: ID, ...extra });
const twin = (extra: Record<string, unknown> = {}) => ({ id: 'r-twin', fingerprint: colon(ID), ...extra });

test('the person groups the canonical row, the colon/upper-case twin and a stored 16+ hex prefix; never another person, never a short prefix', () => {
  const rows = [canon(), twin(), { id: 'r-pre', fingerprint: ID.slice(0, 16) }, { id: 'r-short', fingerprint: ID.slice(0, 15) }, { id: 'r-other', fingerprint: OTHER }, { id: 'r-junk', fingerprint: 'zz' }, null, 7];
  assert.deepEqual(personRows(rows, ID).map((r) => (r as { id: string }).id), ['r-canon', 'r-twin', 'r-pre']);
});

test('a non-64-hex id has no person (the claimed string is never the key)', () => {
  const rows = [canon(), twin()];
  assert.deepEqual(personRows(rows, ID.slice(0, 16)), []);
  assert.deepEqual(personRows(rows, colon(ID)), personRows(rows, ID), 'separators/case of the DERIVED id are normalised');
  assert.equal(admitPerson(rows, ID.slice(0, 40)), false);
});

test('Block on the CANONICAL row refuses the person through the twin; Block on the TWIN refuses through the canonical row', () => {
  assert.equal(admitPerson([canon({ blocked: true }), twin()], ID), false);
  assert.equal(isFrozenPerson([canon({ blocked: true }), twin()], ID), true);
  assert.equal(admitPerson([canon(), twin({ metadata: { blocked: true } })], ID), false, 'metadata.blocked counts too');
  assert.equal(isFrozenPerson([canon(), twin({ metadata: { blocked: true } })], ID), true);
});

test('no row blocked: admitted, not frozen; no row at all: not admitted, not frozen (a stranger is dropped, never held)', () => {
  assert.equal(admitPerson([canon(), twin()], ID), true);
  assert.equal(isFrozenPerson([canon(), twin()], ID), false);
  assert.equal(admitPerson([{ fingerprint: OTHER }], ID), false);
  assert.equal(isFrozenPerson([{ fingerprint: OTHER, blocked: true }], ID), false);
  assert.equal(admitPerson([], ID), false);
});

test('another person being blocked never refuses this one', () => {
  assert.equal(admitPerson([canon(), { fingerprint: OTHER, blocked: true }], ID), true);
});

test('isBlockedPerson (display): a row reads blocked if ANY row of its person is blocked', () => {
  const rows = [canon({ blocked: true }), twin(), { id: 'r-other', fingerprint: OTHER }];
  assert.equal(isBlockedPerson(rows, rows[1]), true, 'the twin of a blocked person shows as blocked');
  assert.equal(isBlockedPerson(rows, rows[2]), false);
  assert.equal(isBlockedPerson(rows, { fingerprint: 'zz', blocked: true }), true, 'a junk row keeps its own flag');
  assert.equal(isBlockedPerson(rows, { fingerprint: 'zz' }), false);
});

test('a prefix-stored row of a blocked person is grouped by the full id it is a prefix of', () => {
  assert.equal(admitPerson([{ fingerprint: ID.slice(0, 20), blocked: true }, canon()], ID), false);
});

test('blockFlagRowIds: Block writes the clicked row only; Unblock writes EVERY row of the person (clicked first), never another person', async () => {
  const { blockFlagRowIds } = await import('@/lib/trust/admit-person');
  const rows = [{ id: 'r-canon', fingerprint: ID }, { id: 'r-twin', fingerprint: colon(ID) }, { id: 'r-pre', fingerprint: ID.slice(0, 16) }, { id: 'r-other', fingerprint: OTHER }];
  assert.deepEqual(blockFlagRowIds(rows, rows[1], true), ['r-twin']);
  assert.deepEqual(blockFlagRowIds(rows, rows[1], false), ['r-twin', 'r-canon', 'r-pre']);
  assert.deepEqual(blockFlagRowIds([], { id: 'gone', fingerprint: ID }, false), ['gone'], 'the clicked row even if the book read is empty');
});
