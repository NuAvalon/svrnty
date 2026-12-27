// src/lib/identity/identity-hold-store.test.ts
// The friend's record of one person's key-change line: the row and index codec, what reading one person answers from the index and the row, and the write and
// remove plans. Over in-memory ports with the real row-id keys (deriveHoldRowIdKey); the sealing over the app's IndexedDB is client-store's and is tested there.
// Run: node --import tsx --test src/lib/identity/identity-hold-store.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { deriveHoldRowIdKey, deriveKnowRowIdKey } from './contact-crypto';
import { compare, holdView, type HoldInput } from './identity-hold';
import {
  HOLD_NAMES_INPUT, HOLD_ENTRIES_MAX, HOLD_LEFT_OUT_MAX, HOLD_OUTSIDE_MAX, HoldStoreError, fitHoldCopy, holdCopies, holdGiveUpOne, decodeHoldRow, encodeHoldRow, holdIndexKey, holdRowAad, holdRowPrefix, planHoldRemove, planHoldWrite,
  readHold, readHoldIndex, type HoldDeps, type HoldRecord, type HoldWritePlan, type StoreOnlyField, type StoredRow,
} from './identity-hold-store';
import { C1, C2, C3, K1, K2, OTHER, H1, T1, change, after, arrive, fold, hashOf, kit, start } from './identity-hold-test-kit';

// T47, at the type level: the stored row minus the store's own fields has exactly the function's input fields, so a field added to HoldInput can't be forgotten here.
type Same<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false;
const T47_FIELDS: Same<Exclude<keyof StoredRow, StoreOnlyField>, keyof HoldInput> = true;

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
  assert.deepEqual(r.input, input, 'every HoldInput field, `first` and `unproven` included');
  assert.deepEqual([r.owesAsk, r.leftOut, r.leftOutMore], [true, [H1], true]);
  assert.deepEqual(holdView(r.input), holdView(input));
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
    assert.deepEqual(holdView(await readInput(s)), fold(docs).view);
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

// ---- one person's limits (brief a, d, f) -------------------------------------------------------------------------------------
// Claims: real changes on state 1 by distinct new keys. The friend holds only the first state, so each is unchecked, outside the line, and a claim.
const claims = (n: number, from = 300) => Array.from({ length: n }, (_, i) => change({ number: 2, before: H1, beforeKit: K1, next: kit(from + i) }));

test('T35a at most 16 copies outside the line: the oldest claim goes first and its hash stays as left out, so it still holds letters', async () => {
  const cs = claims(18);
  let r = rec(start());
  for (const c of cs) r = fitHoldCopy(r, c);
  assert.equal(r.input.unchecked.length, HOLD_OUTSIDE_MAX);
  assert.deepEqual(r.input.unchecked, cs.slice(2), 'the two oldest went');
  assert.deepEqual(r.leftOut, [hashOf(cs[0]), hashOf(cs[1])], 'their hashes stay');
  assert.equal(holdCopies(r), HOLD_OUTSIDE_MAX);
  assert.equal(holdView(r.input).wait, true, 'letters still wait');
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
