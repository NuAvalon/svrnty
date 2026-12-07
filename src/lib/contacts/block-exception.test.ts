// src/lib/contacts/block-exception.test.ts
// The one exception to "a keyed row whose fingerprint does not bind to its key cannot be updated": an update that is EXACTLY the Block patch applied to the row the write read.
// The comparison is field by field over the union of both records' keys, deep, with a fixed named list of fields it may ignore (empty: the merge adds none).
// Run: npx tsx --test src/lib/contacts/block-exception.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { ContactRecord } from '@/lib/identity/client-store';
import { blockPatch } from '@/lib/contacts/metadata-patches';
import { BLOCK_EXCEPTION_IGNORED_FIELDS, isExactBlockUpdate } from '@/lib/contacts/block-exception';

const row = (over: Record<string, unknown> = {}): ContactRecord => ({
  id: 'c1', owner_fingerprint: 'o'.repeat(64), fingerprint: 'ab'.repeat(20), name: 'Old Row', email: 'o@t.test', public_key: 'KEY', trust_level: 'trusted', trusted: true, trusted_since: '2026-01-02T00:00:00Z',
  added_at: '2026-01-01T00:00:00Z', trust_history: [{ timestamp: 't', action: 'trust' }], tags: ['a', 'b'], metadata: { notes: 'n', share_settings: { open_visibility: true, other: 1 }, extra: { deep: [1, 2] } }, ...over,
}) as unknown as ContactRecord;
const merge = (existing: ContactRecord, patch: unknown): ContactRecord => ({ ...existing, ...(patch as object), id: existing.id }) as ContactRecord;

test('B1 E-3 pin: what the Block patch sets is exactly these keys and values (a field added to blockPatch turns this red, so the exception cannot widen unseen)', () => {
  const p = blockPatch(row(), true) as Record<string, unknown>;
  assert.deepEqual(Object.keys(p).sort(), ['blocked', 'metadata', 'trust_level', 'trusted', 'trusted_since']);
  assert.equal(p.blocked, true);
  assert.equal(p.trusted, false);
  assert.equal(p.trust_level, 'unverified');
  assert.equal(p.trusted_since, null);
  assert.deepEqual(p.metadata, { notes: 'n', share_settings: { open_visibility: false, other: 1 }, extra: { deep: [1, 2] }, blocked: true });
  const q = blockPatch(row(), false) as Record<string, unknown>;
  assert.deepEqual(Object.keys(q).sort(), ['blocked', 'metadata'], 'an Unblock changes only the flag');
});

test('B2 E-2: the list of fields the comparison may ignore is a named constant and it is EMPTY (the merge adds no bookkeeping field)', () => {
  assert.deepEqual([...BLOCK_EXCEPTION_IGNORED_FIELDS], []);
});

test('B3 the exact Block of the row that was read is accepted, whatever the row held (trusted or not, with history, tags, nested metadata)', () => {
  for (const r of [row(), row({ trust_level: 'unverified', trusted: false, trusted_since: null }), row({ blocked: false }), row({ metadata: undefined })]) {
    assert.equal(isExactBlockUpdate(r, merge(r, blockPatch(r, true))), true);
  }
});

test('B4 key order does not matter, array order does', () => {
  const r = row();
  const next = merge(r, blockPatch(r, true));
  const reordered = Object.fromEntries(Object.entries(next).reverse()) as unknown as ContactRecord;
  assert.equal(isExactBlockUpdate(r, reordered), true);
  assert.equal(isExactBlockUpdate(r, { ...next, tags: ['b', 'a'] } as ContactRecord), false);
  assert.equal(isExactBlockUpdate(r, { ...next, trust_history: [] } as unknown as ContactRecord), false);
  assert.equal(isExactBlockUpdate(r, { ...next, tags: ['a', 'b', 'c'] } as ContactRecord), false, 'an extra element');
  assert.equal(isExactBlockUpdate(r, { ...next, tags: ['a'] } as ContactRecord), false, 'a missing element');
});

test('B5 NEG: anything else is refused: an Unblock, a field changed, a field added, a field missing, a nested change, an undefined key that is not in the expected record', () => {
  const r = row();
  const ok = merge(r, blockPatch(r, true));
  const blocked = merge(r, blockPatch(r, true));
  assert.equal(isExactBlockUpdate(blocked, merge(blocked, blockPatch(blocked, false))), false, 'an Unblock');
  assert.equal(isExactBlockUpdate(r, { ...ok, name: 'X' } as ContactRecord), false, 'name changed');
  assert.equal(isExactBlockUpdate(r, { ...ok, public_key: 'OTHER' } as ContactRecord), false, 'key changed');
  assert.equal(isExactBlockUpdate(r, { ...ok, trust_level: 'trusted' } as ContactRecord), false, 'trust up');
  assert.equal(isExactBlockUpdate(r, { ...ok, newField: 1 } as unknown as ContactRecord), false, 'a new key');
  assert.equal(isExactBlockUpdate(r, { ...ok, newField: undefined } as unknown as ContactRecord), false, 'a new key holding undefined');
  const withoutName = { ...ok } as unknown as Record<string, unknown>;
  delete withoutName.name;
  assert.equal(isExactBlockUpdate(r, withoutName as unknown as ContactRecord), false, 'a missing key');
  assert.equal(isExactBlockUpdate(r, { ...ok, metadata: { ...(ok.metadata as object), notes: 'changed' } } as ContactRecord), false, 'nested metadata changed');
  assert.equal(isExactBlockUpdate(r, { ...ok, metadata: { ...(ok.metadata as object), extra: { deep: [1, 3] } } } as ContactRecord), false, 'a change two levels down');
  assert.equal(isExactBlockUpdate(r, { ...ok, metadata: { ...(ok.metadata as object), share_settings: { open_visibility: false, other: 2 } } } as ContactRecord), false, 'a sibling inside share_settings');
  assert.equal(isExactBlockUpdate(r, { ...ok, metadata: { ...(ok.metadata as object), added: undefined } } as ContactRecord), false, 'a nested key that is only present, holding undefined');
});

test('B6 the comparison is against the row the write READ: a record built from a different copy of the row is refused', () => {
  const stored = row();
  const callerCopy = row({ name: 'Another copy' });
  assert.equal(isExactBlockUpdate(stored, merge(callerCopy, blockPatch(callerCopy, true))), false);
});

test('B7 WIRING pin (E-1, E-4): finalizeContactUpdate hands the exception the row the compare-and-swap read, only inside the failed-binding branch; a binding check that throws counts as failed', () => {
  const store = readFileSync(join(process.cwd(), 'src/lib/identity/client-store.ts'), 'utf8').replace(/^\s*\/\/.*$/gm, '');
  const a = store.indexOf('export async function finalizeContactUpdate(');
  const body = store.slice(a, store.indexOf('\n}\n', a));
  assert.match(body, /assertFingerprintUnchanged\(existing\.fingerprint, next\.fingerprint\);/, 'the identity assertion stays first');
  assert.match(body, /let bound = false;\s*let failure: \{ thrown: unknown \} \| null = null;\s*try \{ bound = await fingerprintMatchesKey\(next\.fingerprint, pk, \{[^}]*\}\); \} catch \(e\) \{ failure = \{ thrown: e \}; \}/, 'a throwing binding check counts as failed for the exception only');
  assert.match(body, /if \(!bound && !isExactBlockUpdate\(existing, next\)\) \{\s*if \(failure\) throw failure\.thrown;\s*throw new ContactUpdateRefused\('binding'/, 'only the exact Block passes a failed binding; a throwing check keeps its own error; everything else is the binding refusal');
  assert.equal([...store.matchAll(/isExactBlockUpdate\(/g)].length, 1, 'the exception is used in one place');
  const cas = readFileSync(join(process.cwd(), 'src/lib/identity/contact-cas.ts'), 'utf8');
  assert.match(cas, /const existing = await io\.decrypt\(raw\);/);
  assert.match(cas, /const next = await io\.finalize\(existing, built\);/, 'finalize gets the row the CAS read, never one a caller hands in');
});

test('B8 F-1: what is compared is what is stored: an object that only LOOKS equal is refused (a Date, a Map, a toJSON object, a class instance, a boxed string), at the top and one level down', () => {
  const stored = row({ extra: {}, metadata: { notes: 'n', share_settings: { open_visibility: true }, extra: {} } });
  const ok = merge(stored, blockPatch(stored, true)) as unknown as Record<string, unknown>;
  class Thing { x = 1; }
  const lookalikes: Array<[string, unknown]> = [['Date', new Date(0)], ['Map with content', new Map([['a', 1]])], ['toJSON object', { toJSON: () => ({ other: 'data' }) }], ['class instance', new Thing()], ['boxed String', new String('x')]];
  for (const [what, v] of lookalikes) {
    assert.equal(isExactBlockUpdate(stored, { ...ok, extra: v } as unknown as ContactRecord), false, `${what} at the top`);
    assert.equal(isExactBlockUpdate(stored, { ...ok, metadata: { ...(ok.metadata as object), extra: v } } as unknown as ContactRecord), false, `${what} one level down`);
  }
});

test('B9 F-1: key presence is by OWN property: an own "constructor" or "toString" key that matches the inherited one is not "the same key"', () => {
  const r = row();
  const ok = merge(r, blockPatch(r, true)) as unknown as Record<string, unknown>;
  assert.equal(isExactBlockUpdate(r, { ...ok, constructor: Object } as unknown as ContactRecord), false, 'own constructor at the top');
  assert.equal(isExactBlockUpdate(r, { ...ok, metadata: { ...(ok.metadata as object), constructor: Object } } as unknown as ContactRecord), false, 'own constructor nested');
  assert.equal(isExactBlockUpdate(r, { ...ok, hasOwnProperty: Object.prototype.hasOwnProperty } as unknown as ContactRecord), false, 'own hasOwnProperty');
});

test('B10 F-1: an array is compared by index with own-property presence: a hole is not equal to a value, and a hole equals a hole', () => {
  const holey = row({ tags: ['a', , 'c'] as unknown as string[] });
  const ok = merge(holey, blockPatch(holey, true)) as unknown as Record<string, unknown>;
  assert.equal(isExactBlockUpdate(holey, ok as unknown as ContactRecord), true, 'the same array with the same hole');
  assert.equal(isExactBlockUpdate(holey, { ...ok, tags: ['a', 'b', 'c'] } as unknown as ContactRecord), false, 'next fills the hole');
  assert.equal(isExactBlockUpdate(holey, { ...ok, tags: ['a', undefined, 'c'] } as unknown as ContactRecord), false, 'next holds an explicit undefined where the stored array has a hole');
});

test('B11 F-1: the SAME instance on both sides is equal (a Date the row already holds, carried by the merge, is not a change)', () => {
  const when = new Date(0);
  const r = row({ seen_at: when, metadata: { notes: 'n', when } });
  assert.equal(isExactBlockUpdate(r, merge(r, blockPatch(r, true))), true);
  assert.equal(isExactBlockUpdate(r, { ...merge(r, blockPatch(r, true)), seen_at: new Date(0) } as unknown as ContactRecord), false, 'an equal-looking but different Date is not the same');
});

test('B12 F-1: the NEW record itself must be a plain object: an instance of any class carrying the same own fields is refused', () => {
  const r = row();
  const ok = merge(r, blockPatch(r, true)) as unknown as Record<string, unknown>;
  class Rec { constructor(o: object) { Object.assign(this, o); } }
  assert.equal(isExactBlockUpdate(r, ok as unknown as ContactRecord), true, 'control: the plain record');
  assert.equal(isExactBlockUpdate(r, new Rec(ok) as unknown as ContactRecord), false, 'a class instance with the same own fields');
  assert.equal(isExactBlockUpdate(r, Object.assign(Object.create({ inherited: 1 }), ok) as ContactRecord), false, 'an object with another prototype');
  assert.equal(isExactBlockUpdate(r, Object.assign(Object.create(null), ok) as ContactRecord), true, 'a null-prototype object with the same fields is plain');
});
