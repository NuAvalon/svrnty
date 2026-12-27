// src/lib/identity/identity-hold-store.test.ts
// The friend's record of one person's key-change line: the row and index codec, what reading one person answers from the index and the row, and the write and
// remove plans. Over in-memory ports with the real row-id keys (deriveHoldRowIdKey); the sealing over the app's IndexedDB is client-store's and is tested there.
// Run: node --import tsx --test src/lib/identity/identity-hold-store.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { deriveHoldRowIdKey, deriveKnowRowIdKey } from './contact-crypto';
import { claimsAmong, compare, holdView, type HoldInput } from './identity-hold';
import {
  HOLD_ALL_MAX, HOLD_NAMES_INPUT, HOLD_ENTRIES_MAX, HOLD_LEFT_OUT_MAX, HOLD_OUTSIDE_MAX, HoldStoreError, fitHoldCopy, fitHoldOverAll, holdAfterArrival, holdAfterVerify, holdCopies, holdGiveUpOne, holdWaits, decodeHoldRow, encodeHoldRow, holdIndexKey, holdRowAad, holdRowPrefix, planHoldRemove, planHoldWrite,
  readHold, readHoldIndex, type HoldDeps, type HoldRecord, type HoldWritePlan, type StoreOnlyField, type StoredRow,
} from './identity-hold-store';
import { C1, C2, C3, K1, K2, OTHER, WRONG, H1, H2, H3, T1, change, after, arrive, fold, hashOf, hex, kit, start } from './identity-hold-test-kit';

// T47, at the type level: the stored row minus the store's own fields has exactly the function's input fields, so a field added to HoldInput can't be forgotten here.
type Same<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false;
const T47_FIELDS: Same<Exclude<keyof StoredRow, StoreOnlyField>, keyof HoldInput> = true;

// A failed deepEqual prints every byte of a Uint8Array on its own line and compares the two printouts; with 16 copies of 14 KB on each side that never ends.
// So bytes are compared by length and digest: the same strength, and a failure that prints one short line per copy.
const small = (x: unknown): unknown =>
  x instanceof Uint8Array ? `bytes:${x.length}:${createHash('sha256').update(x).digest('hex').slice(0, 16)}`
    : Array.isArray(x) ? x.map(small)
      : x && typeof x === 'object' ? Object.fromEntries(Object.entries(x).map(([k, v]) => [k, small(v)])) : x;

const OWNER = 'a'.repeat(40);
const DID = 'did:svrnty:alice';
const DID2 = 'did:svrnty:bob';

async function keysFor(seed: number) {
  const master = await crypto.subtle.importKey('raw', new Uint8Array(32).fill(seed), 'HKDF', false, ['deriveKey']);
  return { indexBase: master, indexSalt: new Uint8Array(16).fill(seed + 1) };
}
const hmacHex = async (key: CryptoKey, input: string) => Buffer.from(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(input))).toString('hex');

// A store: a Map of settings rows, a sealer that binds the AAD (a wrong AAD or a changed blob throws), the index sealed as an object.
async function store(o: { seed?: number; owner?: string; locked?: () => boolean } = {}) {
  const rows = new Map<string, unknown>();
  const owner = o.owner ?? OWNER;
  const key = await deriveHoldRowIdKey(await keysFor(o.seed ?? 1), owner);
  const opened: string[] = [];
  const d: HoldDeps = {
    owner,
    rowIdOf: (input) => hmacHex(key, input),
    get: async (k) => (rows.has(k) ? { value: rows.get(k) } : undefined),
    keys: async (p) => [...rows.keys()].filter((k) => k.startsWith(p)),
    sealer: {
      seal: async (aad, value) => JSON.stringify({ aad, value }),
      open: async (aad, blob) => {
        opened.push(aad);
        if (o.locked?.()) throw new Error('locked');
        const p = JSON.parse(blob);
        if (p.aad !== aad) throw new Error('bad tag');
        return p.value;
      },
    },
    index: {
      seal: async (value) => ({ sealed: JSON.stringify(value) }),
      open: async (stored) => {
        if (o.locked?.()) throw new Error('locked');
        const s = stored as { sealed?: unknown };
        if (!s || typeof s.sealed !== 'string') throw new Error('bad tag');
        return JSON.parse(s.sealed);
      },
    },
    unlocked: () => !o.locked?.(),
  };
  // The caller's commit: every pin must still hold, then every write lands.
  const commit = (plan: HoldWritePlan) => {
    for (const pin of plan.pins) assert.deepEqual(rows.has(pin.key) ? { value: rows.get(pin.key) } : null, pin.row, `pin ${pin.key} still holds`);
    for (const w of plan.writes) {
      if (w.value === undefined) rows.delete(w.key);
      else rows.set(w.key, w.value);
    }
  };
  return { d, rows, commit, opened };
}

const rec = (input: HoldInput, did = DID, more: Partial<HoldRecord> = {}): HoldRecord => ({ did, input, owesAsk: false, leftOut: [], leftOutMore: false, ...more });

async function write(s: Awaited<ReturnType<typeof store>>, ...records: HoldRecord[]) {
  const index = await readHoldIndex(s.d);
  const reads = [];
  for (const r of records) reads.push({ read: await readHold(s.d, r.did, index), record: r });
  s.commit(await planHoldWrite(s.d, index, reads));
}
async function readInput(s: Awaited<ReturnType<typeof store>>, did = DID): Promise<HoldInput> {
  const r = await readHold(s.d, did);
  assert.equal(r.state, 'read');
  return (r as { record: HoldRecord }).record.input;
}
const rowKeyOf = async (s: Awaited<ReturnType<typeof store>>, did = DID) => holdRowPrefix(OWNER) + (await s.d.rowIdOf(did));

test('T47 write, read and holdView give the same view, with an unproven root; every field comes back', async () => {
  assert.equal(T47_FIELDS, true);
  const W = change({ kind: 2, number: 2, before: new Uint8Array(32), next: OTHER });
  const R = change({ number: 2, before: H1, beforeKit: K1, next: K2, answers: [{ hash: hashOf(W), verb: 2 }] });
  const atR = compare(start(), R); // R compared while 1 is missing: an unproven root
  assert.ok(atR.ok);
  const input = after(start(), atR);
  assert.ok(input.entries.some((e) => e.unproven), 'the fixture has an unproven root');
  const s = await store();
  await write(s, rec(input, DID, { owesAsk: true, leftOut: [H1], leftOutMore: true }));
  const back = await readHold(s.d, DID);
  assert.equal(back.state, 'read');
  const r = (back as { record: HoldRecord }).record;
  assert.deepEqual(small(r.input), small(input), 'every HoldInput field, `first` and `unproven` included');
  assert.deepEqual([r.owesAsk, r.leftOut, r.leftOutMore], [true, [H1], true]);
  assert.deepEqual(small(holdView(r.input)), small(holdView(input)));
});

test('T17 a write and a read between any two arrivals give the same end as no store, a dispute among them', async () => {
  for (const docs of [[C1, C2, C3], [C3, C1, C2], [C1, T1, C2], [C2, T1, C1]]) {
    const s = await store();
    let input = start();
    await write(s, rec(input));
    for (const doc of docs) {
      input = arrive(await readInput(s), doc).input;
      await write(s, rec(input));
    }
    assert.deepEqual(small(holdView(await readInput(s))), small(fold(docs).view));
  }
});

test('reading: nothing at all = absent; an index that opens and names neither him nor a row of his = absent', async () => {
  const s = await store();
  assert.equal((await readHold(s.d, DID)).state, 'absent');
  await write(s, rec(start(), DID2));
  assert.equal((await readHold(s.d, DID)).state, 'absent');
  assert.equal((await readHold(s.d, DID2)).state, 'read');
});

test('T41 his row deleted, the index intact: unreadable, never absent; a row the index doesn\'t name: unreadable', async () => {
  const s = await store();
  await write(s, rec(fold([C1]).input));
  s.rows.delete(await rowKeyOf(s));
  assert.equal((await readHold(s.d, DID)).state, 'unreadable');
  const t = await store();
  await write(t, rec(start(), DID2));
  const lone = await store();
  await write(lone, rec(start()));
  t.rows.set(await rowKeyOf(t), lone.rows.get(await rowKeyOf(lone)));
  assert.equal((await readHold(t.d, DID)).state, 'unreadable', 'a row beside an index that doesn\'t name it');
});

test('T42 the index deleted or damaged while rows stay: unreadable for everyone; T61 a damaged index and NO row: unreadable, never missing', async () => {
  const s = await store();
  await write(s, rec(fold([C1]).input), rec(start(), DID2));
  const saved = s.rows.get(holdIndexKey(OWNER));
  s.rows.delete(holdIndexKey(OWNER));
  assert.equal((await readHold(s.d, DID)).state, 'unreadable');
  assert.equal((await readHold(s.d, 'did:svrnty:nobody')).state, 'unreadable', 'not even a stranger reads as absent: rows exist');
  s.rows.set(holdIndexKey(OWNER), { sealed: 'not json' });
  assert.equal((await readHold(s.d, DID2)).state, 'unreadable');
  const t = await store();
  t.rows.set(holdIndexKey(OWNER), { sealed: '{' });
  assert.equal((await readHold(t.d, DID)).state, 'unreadable', 'T61: the index is there, nothing else');
  t.rows.set(holdIndexKey(OWNER), saved);
  assert.equal((await readHold(t.d, DID)).state, 'unreadable', 'T61: an index that opens but names rows that aren\'t there');
});

test('T58 index and rows written under ANOTHER row-id key, sealed under today\'s: unreadable for everyone, not absent (the `names` check)', async () => {
  const old = await store({ seed: 7 });
  await write(old, rec(fold([C1]).input));
  const now = await store({ seed: 9 });
  for (const [k, v] of old.rows) now.rows.set(k, v);
  assert.equal((await readHoldIndex(now.d)).state, 'unreadable');
  assert.equal((await readHold(now.d, DID)).state, 'unreadable', 'his row under the new name is missing, and that must not read as "never had one"');
});

test('T59 the row id is the hold key\'s own: another than Know for the same DID, another per owner, never the `names` input', async () => {
  const keys = await keysFor(3);
  const hold = await hmacHex(await deriveHoldRowIdKey(keys, OWNER), DID);
  const know = await hmacHex(await deriveKnowRowIdKey(keys, OWNER), DID);
  const other = await hmacHex(await deriveHoldRowIdKey(keys, 'b'.repeat(40)), DID);
  assert.notEqual(hold, know);
  assert.notEqual(hold, other);
  assert.ok(HOLD_NAMES_INPUT.includes('\u0000'), 'the names input holds a NUL');
  const s = await store();
  await assert.rejects(readHold(s.d, HOLD_NAMES_INPUT), (e: unknown) => e instanceof HoldStoreError && e.why === 'bad-row-id', 'a DID with a NUL is refused, so none can be the names input');
});

test('T60 an index entry that isn\'t a whole count from 0 to the limit, or a bad or inherited name: the index is unreadable', async () => {
  const names = await (await store()).d.rowIdOf(HOLD_NAMES_INPUT);
  const id = 'c'.repeat(64);
  for (const rows of [{ [id]: { copies: -1 } }, { [id]: { copies: 1.5 } }, { [id]: { copies: 1e9 } }, { ['C'.repeat(64)]: { copies: 0 } }, { short: { copies: 0 } },
    JSON.parse('{"__proto__": {"copies": 0}}'), { [id]: { copies: 0, more: 1 } }]) {
    const s = await store();
    s.rows.set(holdIndexKey(OWNER), { sealed: JSON.stringify({ v: 1, names, rows }) });
    assert.equal((await readHoldIndex(s.d)).state, 'unreadable', JSON.stringify(rows));
  }
});

test('T45 no settings key holds the DID, a number or a fingerprint: only the owner and opaque ids', async () => {
  const s = await store();
  await write(s, rec(fold([C1, C2]).input), rec(start(), DID2));
  for (const k of s.rows.keys()) {
    assert.ok(!k.includes('did:') && !k.includes('alice') && !k.includes('bob'), k);
    assert.match(k, new RegExp(`^(identity_hold:${OWNER}:[0-9a-f]{64}|identity_hold_index:${OWNER})$`));
  }
});

test('a row whose sealed DID doesn\'t give its own id is unreadable (a row can\'t stand in for another person)', async () => {
  const s = await store();
  await write(s, rec(start(), DID), rec(start(), DID2));
  const a = await rowKeyOf(s, DID), b = await rowKeyOf(s, DID2);
  const sealedB = JSON.parse(s.rows.get(b) as string);
  s.rows.set(a, JSON.stringify({ aad: holdRowAad(OWNER, a), value: sealedB.value })); // B's record, re-sealed under A's own AAD
  assert.equal((await readHold(s.d, DID)).state, 'unreadable');
});

test('the row codec: an extra, missing or bad field, or a row over its limits, is unreadable; nothing is cut', () => {
  const good = encodeHoldRow(rec(fold([C1]).input));
  assert.doesNotThrow(() => decodeHoldRow(good));
  const bad: unknown[] = [
    { ...good, extra: 1 }, Object.fromEntries(Object.entries(good).filter(([k]) => k !== 'mark')), { ...good, v: 2 }, { ...good, present: 'zz' }, { ...good, mark: 'yes' },
    { ...good, entries: [{ ...good.entries[0], unproven: false }] }, { ...good, entries: [{ ...good.entries[0], kind: 'other' }] },
    { ...good, entries: Array.from({ length: HOLD_ENTRIES_MAX + 1 }, () => good.entries[0]) }, { ...good, leftOut: Array.from({ length: 65 }, () => good.root) },
  ];
  for (const b of bad) assert.throws(() => decodeHoldRow(b), Error, JSON.stringify(b).slice(0, 80));
});

test('writing REFUSES and writes nothing when the index or his own row is unreadable; a record over its limits is never written', async () => {
  const s = await store();
  await write(s, rec(fold([C1]).input), rec(start(), DID2));
  const before = new Map(s.rows);
  s.rows.set(await rowKeyOf(s), 'damaged');
  await assert.rejects(write(s, rec(fold([C1, C2]).input)), (e: unknown) => e instanceof HoldStoreError && e.why === 'unreadable');
  s.rows.set(await rowKeyOf(s), before.get(await rowKeyOf(s)));
  s.rows.set(holdIndexKey(OWNER), { sealed: '{' });
  await assert.rejects(write(s, rec(start(), DID2)), (e: unknown) => e instanceof HoldStoreError && e.why === 'unreadable');
  s.rows.set(holdIndexKey(OWNER), before.get(holdIndexKey(OWNER)));
  const big = fold([C1]).input;
  await assert.rejects(write(s, rec({ ...big, entries: Array.from({ length: HOLD_ENTRIES_MAX + 1 }, () => big.entries[0]) })), (e: unknown) => e instanceof HoldStoreError && e.why === 'limit');
  assert.deepEqual(s.rows, before, 'nothing was written');
});

test('the index count is worked out from the record at each write: a wrong count is mended, never added to', async () => {
  const s = await store();
  const withCopy = fold([C2]).input; // C2 can't be checked yet: one unchecked copy
  assert.equal(withCopy.unchecked.length, 1);
  await write(s, rec(withCopy));
  const names = await s.d.rowIdOf(HOLD_NAMES_INPUT), id = await s.d.rowIdOf(DID);
  s.rows.set(holdIndexKey(OWNER), { sealed: JSON.stringify({ v: 1, names, rows: { [id]: { copies: 16 } } }) });
  assert.equal((await readHold(s.d, DID)).state, 'read', 'a count that differs from the row is no reason for unreadable');
  await write(s, rec(withCopy));
  const idx = await readHoldIndex(s.d);
  assert.equal(idx.state === 'read' && idx.index.rows[id].copies, 1);
});

test('Remove takes the row BY KEY, never opening it, and rewrites an index that opens; a damaged index is left as it is', async () => {
  const s = await store();
  await write(s, rec(fold([C1]).input), rec(start(), DID2));
  s.rows.set(await rowKeyOf(s), 'damaged');
  s.opened.length = 0;
  s.commit(await planHoldRemove(s.d, DID));
  assert.deepEqual(s.opened, [], 'no row was opened');
  assert.equal((await readHold(s.d, DID)).state, 'absent', 'gone with his index entry');
  assert.equal((await readHold(s.d, DID2)).state, 'read');
  s.rows.set(holdIndexKey(OWNER), { sealed: '{' });
  s.commit(await planHoldRemove(s.d, DID2));
  assert.deepEqual(s.rows.get(holdIndexKey(OWNER)), { sealed: '{' }, 'the damaged index is untouched');
  assert.equal(await s.d.get(await rowKeyOf(s, DID2)), undefined, 'and his row went all the same');
});

test('a locked session decides nothing: reading throws instead of answering unreadable', async () => {
  let locked = false;
  const s = await store({ locked: () => locked });
  await write(s, rec(start()));
  locked = true;
  await assert.rejects(readHold(s.d, DID), (e: unknown) => e instanceof HoldStoreError && e.why === 'storage');
});

// ---- one person's limits -------------------------------------------------------------------------------------
// Claims: real changes on state 1 by distinct new keys. The friend holds only the first state, so each is unchecked, outside the line, and a claim.
const claims = (n: number, from = 300) => Array.from({ length: n }, (_, i) => change({ number: 2, before: H1, beforeKit: K1, next: kit(from + i) }));

test('T35a at most 16 copies outside the line: the oldest claim goes first and its hash stays as left out, so it still counts as a claim', async () => {
  const cs = claims(18);
  let r = rec(start());
  for (const c of cs) r = fitHoldCopy(r, c);
  assert.equal(r.input.unchecked.length, HOLD_OUTSIDE_MAX);
  assert.deepEqual(small(r.input.unchecked), small(cs.slice(2)), 'the two oldest went');
  assert.deepEqual(r.leftOut, [hashOf(cs[0]), hashOf(cs[1])], 'their hashes stay');
  assert.equal(holdCopies(r), HOLD_OUTSIDE_MAX);
  assert.equal(holdView(r.input).wait, true, 'still unsettled');
});

test('T35 d a settled copy goes before any claim; the root\'s own bytes are never counted', async () => {
  const cs = claims(17, 400);
  let r = rec(start({ settled: [hashOf(cs[5])] }));
  for (const c of cs) r = fitHoldCopy(r, c);
  assert.ok(!r.input.unchecked.includes(cs[5]), 'the settled copy went');
  assert.ok(r.input.unchecked.includes(cs[0]), 'the oldest claim stayed');
  assert.deepEqual(r.leftOut, [], 'a settled copy leaves no hash: it holds nothing');
  const one = holdGiveUpOne(r);
  assert.ok(one && !one.input.unchecked.includes(cs[0]) && one.leftOut.length === 1, 'giving one up: the oldest claim, its hash kept');
});

test('T35 f past 64 left-out hashes only the bare fact is kept, and it still holds', async () => {
  let r = rec(start(), DID, { leftOut: Array.from({ length: HOLD_LEFT_OUT_MAX }, (_, i) => new Uint8Array(32).fill(i + 1)) });
  for (const c of claims(17, 500)) r = fitHoldCopy(r, c);
  assert.equal(r.leftOut.length, HOLD_LEFT_OUT_MAX);
  assert.equal(r.leftOutMore, true);
});

// ---- the limit over all people ------------------------------------------------------------------------------------
type Store = Awaited<ReturnType<typeof store>>;
const person = (i: number) => `did:svrnty:p${i}`;
const holding = (copies: Uint8Array[], did: string) => rec(start({ unchecked: copies }), did);
const recordOf = async (s: Store, did: string) => {
  const r = await readHold(s.d, did);
  assert.equal(r.state, 'read', did);
  return (r as { record: HoldRecord }).record;
};
const heldOverAll = async (s: Store) => {
  const idx = await readHoldIndex(s.d);
  assert.equal(idx.state, 'read');
  return Object.values((idx as { index: { rows: Record<string, { copies: number }> } }).index.rows).reduce((n, r) => n + r.copies, 0);
};
// One new copy for one person, through the limit over all and ONE commit.
async function arrival(s: Store, did: string, copy: Uint8Array) {
  const index = await readHoldIndex(s.d);
  const read = await readHold(s.d, did, index);
  const fit = await fitHoldOverAll(s.d, index, read, read.state === 'read' ? read.record : rec(start(), did), copy);
  s.commit(await planHoldWrite(s.d, index, fit.writes, fit.mended));
  return fit;
}
const setCount = async (s: Store, did: string, copies: number) => {
  const names = await s.d.rowIdOf(HOLD_NAMES_INPUT), id = await s.d.rowIdOf(did);
  const idx = await readHoldIndex(s.d);
  assert.equal(idx.state, 'read');
  const rows = { ...(idx as { index: { rows: Record<string, { copies: number }> } }).index.rows, [id]: { copies } };
  s.rows.set(holdIndexKey(OWNER), { sealed: JSON.stringify({ v: 1, names, rows }) });
};

test('T35 d (over all) 64 held, one more person\'s claim: the one who holds MOST gives one up, its hash kept; every single claim stays', async () => {
  const cs = claims(17);
  const s = await store();
  const big = [0, 1, 2].map(person), singles = Array.from({ length: 16 }, (_, i) => person(10 + i));
  await write(s, ...big.map((d) => holding(cs.slice(0, 16), d)), ...singles.map((d) => holding([cs[0]], d)));
  assert.equal(await heldOverAll(s), HOLD_ALL_MAX);
  const fit = await arrival(s, person(99), cs[16]);
  assert.equal(fit.stored, true);
  assert.equal(await heldOverAll(s), HOLD_ALL_MAX, 'the store did not grow');
  assert.deepEqual(small((await recordOf(s, person(99))).input.unchecked), small([cs[16]]), 'the new claim is held');
  for (const d of singles) assert.deepEqual(small((await recordOf(s, d)).input.unchecked), small([cs[0]]), 'a single claim stays');
  const ends = await Promise.all(big.map((d) => recordOf(s, d)));
  const gave = ends.filter((r) => r.input.unchecked.length === 15);
  assert.equal(gave.length, 1, 'exactly one of those who hold most gave one up');
  assert.deepEqual(small(gave[0].input.unchecked), small(cs.slice(1, 16)), 'his oldest claim');
  assert.deepEqual(gave[0].leftOut, [hashOf(cs[0])], 'its hash stays, so it still counts as a claim');
  assert.equal(ends.filter((r) => r.input.unchecked.length === 16 && r.leftOut.length === 0).length, 2, 'the other two are as they were');
});

test('T35 e FULL: 64 people with one claim each and 3 roots, then one more person\'s claim: 64 stay, the roots stay, the new one owes an ask and its hash is kept', async () => {
  const cs = claims(2);
  const W = change({ kind: 2, number: 2, before: new Uint8Array(32), next: OTHER });
  const R = change({ number: 2, before: H1, beforeKit: K1, next: K2, answers: [{ hash: hashOf(W), verb: 2 }] });
  const atR = compare(start(), R);
  assert.ok(atR.ok);
  const rooted = after(start(), atR); // an unproven root: its own bytes are held and never counted
  assert.ok(rooted.unchecked.includes(R) && holdCopies(rec(rooted)) === 0, 'the fixture holds the root\'s own bytes, counted as none');
  const s = await store();
  const people = Array.from({ length: HOLD_ALL_MAX }, (_, i) => person(i)), roots = [200, 201, 202].map(person);
  await write(s, ...people.map((d) => holding([cs[0]], d)), ...roots.map((d) => rec(rooted, d)));
  const before = new Map(s.rows);
  const fit = await arrival(s, person(99), cs[1]);
  assert.equal(fit.stored, false, 'nobody holds more than he would: not stored');
  assert.equal(fit.writes.length, 1, 'nobody else is written');
  const r = await recordOf(s, person(99));
  assert.deepEqual(small([r.input.unchecked, r.owesAsk, r.leftOut]), small([[], true, [hashOf(cs[1])]]), 'he owes an ask, and the hash that still counts as a claim is kept');
  assert.equal(await heldOverAll(s), HOLD_ALL_MAX, 'the store did not grow');
  for (const d of [...people, ...roots]) assert.equal(s.rows.get(await rowKeyOf(s, d)), before.get(await rowKeyOf(s, d)), 'every other row is as it was');
  for (const d of roots) assert.ok((await recordOf(s, d)).input.unchecked.some((b) => hex(b) === hex(R)), 'a root\'s own bytes stay');
});

test('giving up: the index says 20, his row holds 2: his entry is mended and nobody gives a copy up', async () => {
  const cs = claims(17);
  const s = await store();
  const A = person(0);
  await write(s, holding(cs.slice(0, 2), A), holding(cs.slice(0, 16), person(1)), holding(cs.slice(0, 16), person(2)), ...Array.from({ length: 12 }, (_, i) => holding([cs[0]], person(10 + i))));
  await setCount(s, A, 20);
  assert.equal(await heldOverAll(s), HOLD_ALL_MAX, 'by the index the store is full');
  const rowA = s.rows.get(await rowKeyOf(s, A));
  const fit = await arrival(s, person(99), cs[16]);
  assert.equal(fit.stored, true);
  assert.equal(fit.writes.length, 1, 'only the new person\'s record is written');
  assert.deepEqual(fit.mended.map((m) => m.copies), [2]);
  assert.equal(s.rows.get(await rowKeyOf(s, A)), rowA, 'his row is as it was');
  assert.equal(await heldOverAll(s), 2 + 16 + 16 + 12 + 1, 'the index now counts what the rows hold');
  for (const d of [person(1), person(2)]) assert.equal((await recordOf(s, d)).input.unchecked.length, 16, 'nobody gave a copy up');
});

test('giving up: the one the index says holds most doesn\'t open: he is passed over, his copies don\'t count, and somebody else\'s change is stored', async () => {
  const cs = claims(17);
  const s = await store();
  const A = person(0);
  await write(s, holding(cs.slice(0, 2), A), holding(cs.slice(0, 16), person(1)), holding(cs.slice(0, 16), person(2)), ...Array.from({ length: 12 }, (_, i) => holding([cs[0]], person(10 + i))));
  await setCount(s, A, 20);
  s.rows.set(await rowKeyOf(s, A), 'damaged');
  const index = s.rows.get(holdIndexKey(OWNER));
  const fit = await arrival(s, person(99), cs[16]);
  assert.equal(fit.stored, true);
  assert.deepEqual([fit.writes.length, fit.mended.length], [1, 0]);
  assert.equal(s.rows.get(await rowKeyOf(s, A)), 'damaged', 'his row stays as it is');
  const idx = await readHoldIndex(s.d);
  assert.equal(idx.state === 'read' && idx.index.rows[await s.d.rowIdOf(A)].copies, 20, 'and so does his entry');
  assert.notDeepEqual(s.rows.get(holdIndexKey(OWNER)), index, 'the index was written with the new person');
  assert.equal((await readHold(s.d, A)).state, 'unreadable', 'his own record is unreadable as before');
});

test('T35 b the owner\'s 2 waits for 1 and the friend compares 3: the store fills, what is outside the line goes, 2 stays; 1 arrives and 3 is a checked entry', async () => {
  const held2 = arrive(start(), C2).input;
  const at3 = compare(held2, C3);
  assert.ok(at3.ok);
  let r = rec(after(held2, at3));
  assert.ok(r.input.unchecked.includes(C2) && r.input.unchecked.includes(C3), 'the root\'s own bytes and the line (2) are held');
  assert.equal(holdCopies(r), 1, 'the line counts, the root\'s own bytes don\'t');
  for (const c of claims(17)) r = fitHoldCopy(r, c);
  for (let i = 0; i < HOLD_OUTSIDE_MAX; i++) r = holdGiveUpOne(r)!;
  assert.deepEqual(small(r.input.unchecked.filter((b) => b !== C3)), small([C2]), 'everything outside the line went before 2');
  const end = arrive(r.input, C1);
  assert.equal(end.view.current && hex(end.view.current.hash), hex(H3()));
  const three = end.input.entries.find((e) => hex(e.hash) === hex(H3()));
  assert.ok(three && !three.unproven && three.kind === 'both', '3 is a checked entry: the root kept its proof');
});

test('T13 a claim that was given up doesn\'t cost a real change: the owner\'s own changes arrive and are current', async () => {
  // Forged claims on state 1 (the second signature isn't 1's keys): unchecked while the friend holds only the first state.
  const forged = Array.from({ length: 17 }, (_, i) => change({ number: 2, before: H1, signer: WRONG, next: kit(300 + i) }));
  const s = await store();
  for (const f of forged) await arrival(s, DID, f);
  let r = await recordOf(s, DID);
  assert.deepEqual(r.leftOut, [hashOf(forged[0])], 'the oldest claim was given up, its hash kept');
  for (const doc of [C1, C2]) {
    await write(s, { ...r, input: arrive(r.input, doc).input });
    r = await recordOf(s, DID);
  }
  const view = holdView(r.input);
  assert.equal(view.current && hex(view.current.hash), hex(H2), 'the real change is current');
  assert.deepEqual(r.leftOut, [hashOf(forged[0])], 'a copy that failed its check ends nothing: the left-out hash stays');
});

test('bytes that are no document are refused as a bad copy before anything is fitted or written; a record that holds such bytes is never written', async () => {
  const junk = new Uint8Array(71); // shaped like a change with both signatures, carrying none
  junk[0] = 1; junk[1] = 1; junk.set(new Uint8Array(32).fill(7), 38);
  const s = await store();
  await write(s, rec(start()));
  const before = new Map(s.rows);
  await assert.rejects(arrival(s, DID, junk), (e: unknown) => e instanceof HoldStoreError && e.why === 'bad-copy', 'turned away at the door, with its own reason');
  await assert.rejects(write(s, rec(start({ unchecked: [junk] }))), (e: unknown) => e instanceof HoldStoreError && e.why === 'unreadable', 'and never written by another road');
  assert.deepEqual(s.rows, before, 'nothing was written');
  assert.equal((await arrival(s, DID, claims(1)[0])).stored, true, 'control: a real change for the same person is stored');
});

// ---- how a left-out hash ends --------------------------------------------------------------------------------------
test('claimsAmong is the view\'s own rule: a hash the record holds no copy of IS a claim; one on the path, settled, over, against or answered is not', () => {
  const absent = new Uint8Array(32).fill(9);
  assert.deepEqual(claimsAmong(start(), [absent]), [absent], 'absent = still a claim: a hold can\'t lift because a copy is gone');
  assert.deepEqual(claimsAmong(fold([C1, C2]).input, [absent, H1, H2]), [absent], 'states on the path are no claims');
  for (const known of [start({ settled: [absent] }), start({ over: [absent] }), start({ against: [absent] })]) assert.deepEqual(claimsAmong(known, [absent]), []);
  const T = hashOf(T1);
  const A2 = change({ number: 2, before: H1, beforeKit: K1, next: K2, answers: [{ hash: T, verb: 2 }] });
  assert.deepEqual(claimsAmong(fold([C1, A2]).input, [T, absent]), [absent], 'named by an answer on the line');
  assert.deepEqual(claimsAmong(fold([C1, C2, T1]).input, [hashOf(T1), absent]).length, 2, 'a second checked child (a dispute) is not on the path: it stays');
  assert.deepEqual(claimsAmong({ ...start(), first: new Uint8Array(3) }, [absent]), [absent], 'an unreadable record ends nothing');
});

test('T35 g the owner\'s real change was left out: it comes back, passes its check and is on the path: the hash ends and nothing is unsettled, nobody has to meet; a copy that is back unchecked ends nothing', () => {
  let r = rec(start(), DID, { leftOut: [H2], owesAsk: true }); // 2 arrived before 1, and was not stored
  assert.deepEqual(holdWaits(r), { wait: true, why: 'claim' }, 'the left-out hash counts as a claim');
  r = holdAfterArrival({ ...r, input: arrive(r.input, C2).input });
  assert.deepEqual([r.leftOut, holdWaits(r).wait], [[H2], true], 'back, but 1 is still missing: unchecked, so nothing ends');
  r = holdAfterArrival({ ...r, input: arrive(r.input, C1).input });
  assert.deepEqual(r.leftOut, [], 'checked and on the path: the hash ended by itself');
  assert.deepEqual(holdWaits(r), { wait: false, why: null });
  assert.equal(hex(holdView(r.input).current!.hash), hex(H2));
});

test('T35 g "that was me": an answer on the owner\'s line names the left-out hash: it stops counting, and stays listed (only a Verify clears it); the bare fact goes on counting', () => {
  const T = hashOf(T1);
  const A2 = change({ number: 2, before: H1, beforeKit: K1, next: K2, answers: [{ hash: T, verb: 2 }] });
  let r = rec(start(), DID, { leftOut: [T] });
  assert.equal(holdWaits(r).wait, true);
  for (const doc of [C1, A2]) r = holdAfterArrival({ ...r, input: arrive(r.input, doc).input });
  assert.deepEqual([r.leftOut, holdWaits(r).wait], [[T], false], 'named by an answer: nothing is unsettled; the hash is kept, the answer counts only while its line stands');
  let bare = rec(start(), DID, { leftOutMore: true });
  for (const doc of [C1, A2]) bare = holdAfterArrival({ ...bare, input: arrive(bare.input, doc).input });
  assert.deepEqual([bare.leftOutMore, holdWaits(bare)], [true, { wait: true, why: 'claim' }], 'the bare fact ends only by a Verify or the mark');
});

test('T35 f a claim that was not stored still counts as a claim; a Verify ends it, writes its hash into settled, and ends the bare fact', () => {
  const [c] = claims(1);
  let r = rec(start(), DID, { leftOut: [hashOf(c)], leftOutMore: true, owesAsk: true });
  assert.deepEqual(holdWaits(r), { wait: true, why: 'claim' });
  const at1 = compare(r.input, C1);
  assert.ok(at1.ok);
  r = holdAfterVerify({ ...r, input: after(r.input, at1) });
  assert.deepEqual([r.leftOut, r.leftOutMore], [[], false]);
  assert.ok(r.input.settled.some((h) => hex(h) === hex(hashOf(c))), 'written into settled: an older backup can\'t bring it back');
  assert.deepEqual(holdWaits(r), { wait: false, why: null });
  assert.deepEqual(claimsAmong(r.input, [hashOf(c)]), [], 'and it is no claim any more if it is named again');
});

test('under the mark neither a left-out hash nor the bare fact counts, as a claim doesn\'t; the mark read is the VIEW\'s, and an arrival under it clears nothing', () => {
  const X = new Uint8Array(32).fill(9);
  const marked = rec(start({ mark: true }), DID, { leftOut: [X], leftOutMore: true });
  assert.deepEqual(holdWaits(marked), { wait: false, why: null });
  // "not me" on the owner's line: the stored mark is still false, the view's is true.
  const N2 = change({ number: 2, before: H1, beforeKit: K1, next: K2, answers: [{ hash: hashOf(T1), verb: 1 }] });
  let r = rec(start(), DID, { leftOut: [X], leftOutMore: true });
  for (const doc of [C1, N2]) r = holdAfterArrival({ ...r, input: arrive(r.input, doc).input });
  assert.deepEqual([r.input.mark, holdView(r.input).mark], [false, true], 'the fixture: marked by the line, not by the stored field');
  assert.deepEqual(holdWaits(r), { wait: false, why: null });
  assert.deepEqual([r.leftOut, r.leftOutMore], [[X], true], 'nothing was cleared: if the mark goes, both count again');
});

test('holdWaits is the only reader of "is something unsettled": no app code reads holdView outside the hold function and its store', () => {
  const sources = (dir: string): string[] => readdirSync(dir).flatMap((f) => {
    const p = join(dir, f);
    if (statSync(p).isDirectory()) return f === 'node_modules' ? [] : sources(p);
    return /\.(ts|tsx)$/.test(f) && !/\.test\.(ts|tsx)$/.test(f) && !/-test-kit\.ts$/.test(f) ? [p] : [];
  });
  const readers = sources('src').filter((p) => /\bholdView\b/.test(readFileSync(p, 'utf8'))).map((p) => p.replace(/\\/g, '/')).sort();
  assert.deepEqual(readers, ['src/lib/identity/identity-hold-store.ts', 'src/lib/identity/identity-hold.ts'], 'a new reader of the view must ask holdWaits');
});
