// src/lib/identity/turned-away.test.ts
// One blocked person, one place on an invite, however often they answer; and never a place more or less than a decline would leave. The pure rules, then the sealed row on the real store
// (fake-indexeddb, a test double: real-browser behaviour is not covered here).
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import {
  initSessionKey, lockSession, storeKey, setActiveFingerprint, recordIssuedGrowCode, recordAcceptedJoiner, loadIssuedCodeMap, releaseAcceptedJoiner, releaseAcceptedInMap, markAcceptedInMap, turnAwayInMap,
  turnedAwayOn, issuedCodeUsedSlots, pruneIssuedCodes, addContact, getAllContacts, getGateArrival, enqueueGateArrival, blockedLeavesGateRows, commitExtra, type IssuedCodeEntry, type IssuedCodeMap,
} from './client-store';
import { atrestRowKey } from './atrest-test-fixture';
import { blockContactWithSets } from '@/lib/trust/block-latch-wiring';

const [ME, BOB, EVE, DAN] = ['a', 'b', 'e', 'd'].map((c) => c.repeat(64));
const NOW = 1_000_000_000_000;
const world = (e: Partial<IssuedCodeEntry> = {}): { map: IssuedCodeMap; row: () => IssuedCodeEntry } => {
  const map: IssuedCodeMap = { [ME]: { c1: { acceptUntil: NOW + 60_000, accepted: [], cap: 5, channel: 'remote', ...e } } };
  return { map, row: () => map[ME].c1 };
};
/** Each one named has a counted place, nobody is named twice, and nobody is both in and turned away. */
function sound(e: IssuedCodeEntry): void {
  const t = e.turnedAway ?? [];
  assert.ok(t.length <= (e.consumed ?? 0), `named ${t.length}, counted ${e.consumed ?? 0}`);
  assert.equal(new Set([...t, ...e.accepted]).size, t.length + e.accepted.length);
}
const seen = (e: IssuedCodeEntry) => { sound(e); return [e.accepted, e.consumed ?? 0, e.turnedAway ?? [], issuedCodeUsedSlots(e)]; };

test('T1 a blocked person who answers five times uses one place, and a second person still gets in', () => {
  const w = world();
  assert.deepEqual([1, 2, 3, 4, 5].map(() => turnAwayInMap(w.map, ME, 'c1', BOB, NOW)), [true, false, false, false, false]);
  assert.deepEqual(seen(w.row()), [[], 1, [BOB], 1]);
  markAcceptedInMap(w.map, ME, 'c1', EVE);
  assert.deepEqual(seen(w.row()), [[EVE], 1, [BOB], 2]);
});

test('T2 joined, then blocked, then answers again: the same one place', () => {
  const w = world();
  markAcceptedInMap(w.map, ME, 'c1', BOB);
  markAcceptedInMap(w.map, ME, 'c1', EVE);
  assert.equal(releaseAcceptedInMap(w.map, ME, BOB, true), 1);
  assert.deepEqual(seen(w.row()), [[EVE], 1, [BOB], 2]);
  assert.equal(turnAwayInMap(w.map, ME, 'c1', BOB, NOW), false);
  assert.deepEqual(seen(w.row()), [[EVE], 1, [BOB], 2]);
  assert.equal(releaseAcceptedInMap(w.map, ME, BOB, true), 0, 'and the release again, as the unlock repair does, changes nothing');
  assert.deepEqual(seen(w.row()), [[EVE], 1, [BOB], 2]);
});

test('T3 still accepted on the row when a blocked answer comes (the Block\'s own release has not run yet): the place they had is the one that stays', () => {
  const w = world({ accepted: [BOB, EVE] });
  assert.equal(turnAwayInMap(w.map, ME, 'c1', BOB, NOW), true);
  assert.deepEqual(seen(w.row()), [[EVE], 1, [BOB], 2]);
});

test('T4 unblocked and answering again: back on the row with the place that was theirs, also on a single-use invite', () => {
  const w = world({ cap: 1 });
  turnAwayInMap(w.map, ME, 'c1', BOB, NOW);
  assert.equal(issuedCodeUsedSlots(w.row()), 1);
  markAcceptedInMap(w.map, ME, 'c1', BOB);
  assert.deepEqual(seen(w.row()), [[BOB], 0, [], 1]);
  assert.deepEqual(Object.keys(w.row()).sort(), ['acceptUntil', 'accepted', 'cap', 'channel'], 'and the row looks like any other again');
});

test('T5 one back, the others stay named and counted', () => {
  const w = world();
  for (const p of [BOB, EVE, DAN]) turnAwayInMap(w.map, ME, 'c1', p, NOW);
  markAcceptedInMap(w.map, ME, 'c1', EVE);
  assert.deepEqual(seen(w.row()), [[EVE], 2, [BOB, DAN], 3]);
});

test('T6 a decline and a Block leave the same number of places; only the Block keeps a name', () => {
  const no = world({ accepted: [BOB] });
  const block = world({ accepted: [BOB] });
  releaseAcceptedInMap(no.map, ME, BOB);
  releaseAcceptedInMap(block.map, ME, BOB, true);
  assert.deepEqual(seen(no.row()), [[], 1, [], 1]);
  assert.deepEqual(seen(block.row()), [[], 1, [BOB], 1]);
});

test('T7 a full invite, one past its window and one that is not there: nothing is written', () => {
  for (const e of [{ cap: 1, accepted: [EVE] }, { cap: 2, consumed: 2 }, { acceptUntil: NOW - 1 }]) {
    const w = world(e);
    const was = JSON.stringify(w.row());
    assert.equal(turnAwayInMap(w.map, ME, 'c1', BOB, NOW), false);
    assert.equal(JSON.stringify(w.row()), was);
  }
  assert.equal(turnAwayInMap(world().map, ME, 'other', BOB, NOW), false);
  assert.equal(turnAwayInMap(world().map, ME, '__proto__', BOB, NOW), false);
});

test('T8 a row without the field stays byte for byte as it was, and the prune keeps the field', () => {
  const old = world({ consumed: 2 });
  assert.equal(JSON.stringify(pruneIssuedCodes(old.map, NOW)[ME].c1), '{"acceptUntil":1000000060000,"accepted":[],"cap":5,"channel":"remote","consumed":2}');
  const w = world();
  turnAwayInMap(w.map, ME, 'c1', BOB, NOW);
  assert.deepEqual(seen(pruneIssuedCodes(w.map, NOW)[ME].c1), [[], 1, [BOB], 1]);
});

// ---------------------------------------------------------------- the real store
let me: HybridRecipient; let bob: HybridRecipient; let eve: HybridRecipient;
before(async () => { [me, bob, eve] = await Promise.all([mintHybridRecipient(), mintHybridRecipient(), mintHybridRecipient()]); });
const PASS = 'session-pass';
beforeEach(async () => {
  lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey(PASS);
  await storeKey(me.fingerprint, me.privateKeyArmored, me.passphrase);
  await setActiveFingerprint(me.fingerprint);
  await recordIssuedGrowCode(me.fingerprint, 'i1', 3);
});
const row = async () => (await loadIssuedCodeMap(me.fingerprint))[me.fingerprint].i1;
const arrival = (who: HybridRecipient) => ({ fingerprint: who.fingerprint, displayName: 'x', publicKeyArmored: who.publicKeyArmored, pqKemPublicKey: who.pqKemPublicKey, pqSigPublicKey: who.pqSigPublicKey, epoch: 0, inviteNonce: 'i1',
  mintChannel: 'remote' as const, arrivedAt: '2026-12-26T00:00:00.000Z', direction: 'inbound_joiner' as const });
const contact = (who: HybridRecipient) => ({ name: 'x', fingerprint: who.fingerprint, public_key: who.publicKeyArmored, pq_kem_public_key: who.pqKemPublicKey, pq_sig_public_key: who.pqSigPublicKey });
async function settings<T>(f: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const d = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  try { return await new Promise<T>((res, rej) => { const t = d.transaction('settings', 'readwrite'); const q = f(t.objectStore('settings')); t.oncomplete = () => res(q.result); t.onabort = () => rej(t.error); }); } finally { d.close(); }
}
const gateKey = () => atrestRowKey('atrest:gate', me.fingerprint);

test('T9 through the sealed row: the name survives a lock and the link being issued again, and one place stays one place', async () => {
  await recordAcceptedJoiner(me.fingerprint, 'i1', bob.fingerprint);
  assert.equal(await releaseAcceptedJoiner(me.fingerprint, bob.fingerprint, true), 1);
  lockSession();
  await initSessionKey(PASS);
  assert.deepEqual(seen(await row()), [[], 1, [bob.fingerprint], 1]);
  await recordIssuedGrowCode(me.fingerprint, 'i1', 3);
  assert.deepEqual(seen(await row()), [[], 1, [bob.fingerprint], 1]);
  assert.equal(turnedAwayOn(await loadIssuedCodeMap(me.fingerprint), me.fingerprint, 'i1', bob.fingerprint), true);
  await recordAcceptedJoiner(me.fingerprint, 'i1', bob.fingerprint);
  assert.deepEqual(seen(await row()), [[bob.fingerprint], 0, [], 1]);
});

test('T10 the accept inside the commit: a full link takes back somebody turned away on it, and still refuses a stranger', async () => {
  await recordIssuedGrowCode(me.fingerprint, 'i2', 1);
  await recordAcceptedJoiner(me.fingerprint, 'i2', bob.fingerprint);
  await releaseAcceptedJoiner(me.fingerprint, bob.fingerprint, true);
  await assert.rejects(recordAcceptedJoiner(me.fingerprint, 'i2', eve.fingerprint), /full/);
  await recordAcceptedJoiner(me.fingerprint, 'i2', bob.fingerprint);
  assert.deepEqual(seen((await loadIssuedCodeMap(me.fingerprint))[me.fingerprint].i2), [[bob.fingerprint], 0, [], 1]);
});

test('T11 blocked while they wait: the Gate entry goes in the Block\'s own commit, and the other person stays', async () => {
  const c = await addContact(me.fingerprint, contact(bob) as never);
  await enqueueGateArrival(me.fingerprint, arrival(bob));
  await enqueueGateArrival(me.fingerprint, arrival(eve));
  await blockContactWithSets(me.fingerprint, c.id, bob.fingerprint);
  assert.equal(await getGateArrival(me.fingerprint, bob.fingerprint), null);
  assert.ok(await getGateArrival(me.fingerprint, eve.fingerprint));
  assert.equal(((await getAllContacts(me.fingerprint)).find((x) => x.id === c.id)?.metadata as { blocked?: boolean } | undefined)?.blocked, true, 'control: the Block landed');
});

test('T12 a Gate record that does not open never stops a Block, and is left as it is', async () => {
  const c = await addContact(me.fingerprint, contact(bob) as never);
  await enqueueGateArrival(me.fingerprint, arrival(bob));
  const was = await settings((s) => s.get(gateKey())) as object;
  assert.ok(was, 'control: there is a row to damage');
  await settings((s) => s.put({ ...was, value: { broken: true } }));
  await blockContactWithSets(me.fingerprint, c.id, bob.fingerprint);
  assert.equal(((await getAllContacts(me.fingerprint)).find((x) => x.id === c.id)?.metadata as { blocked?: boolean } | undefined)?.blocked, true);
  assert.deepEqual((await settings((s) => s.get(gateKey())) as { value: unknown }).value, { broken: true });
});

test('T13 an answer that lands during the Block\'s commit makes it run again, and doesn\'t stay behind', async () => {
  let runs = 0;
  const tryOnce = () => commitExtra(async (snap) => {
    const rows = await blockedLeavesGateRows(me.fingerprint, bob.fingerprint, snap);
    if (runs++ === 0) await enqueueGateArrival(me.fingerprint, arrival(bob));
    return rows;
  });
  while (!(await tryOnce())) assert.ok(runs < 5);
  assert.equal(runs, 2);
  assert.equal(await getGateArrival(me.fingerprint, bob.fingerprint), null);
});

test('T14 a stored row whose names and count do not fit is damaged, never read in part: more names than places, one twice, one also accepted, no count, an empty list', async () => {
  await recordAcceptedJoiner(me.fingerprint, 'i1', bob.fingerprint);
  await releaseAcceptedJoiner(me.fingerprint, bob.fingerprint, true);
  const [B, E] = [bob.fingerprint, eve.fingerprint];
  const real = globalThis.crypto.subtle.decrypt.bind(globalThis.crypto.subtle);
  /** The row as it is stored, with one part of its text changed on the way to the reader. */
  async function readWith(from: string, to: string): Promise<IssuedCodeEntry> {
    let hit = 0;
    (globalThis.crypto.subtle as { decrypt: unknown }).decrypt = async (...a: Parameters<typeof real>) => {
      const out = await real(...a);
      const text = new TextDecoder().decode(out);
      if (!text.includes('"turnedAway"')) return out;
      assert.ok(text.includes(from), `control: the row holds ${from}`);
      hit += 1;
      return new TextEncoder().encode(text.replace(from, to)).buffer;
    };
    try { return await row(); } finally { (globalThis.crypto.subtle as { decrypt: unknown }).decrypt = real; assert.ok(hit > 0, 'control: the row was read'); }
  }
  const names = `"turnedAway":["${B}"]`;
  assert.deepEqual(seen(await readWith(names, names)), [[], 1, [B], 1], 'control: unchanged it opens');
  assert.deepEqual(seen(await readWith(`"consumed":1,${names}`, `"consumed":2,"turnedAway":["${B}","${E}"]`)), [[], 2, [B, E], 2], 'control: two names, two places');
  for (const [why, from, to] of [
    ['more names than places', names, `"turnedAway":["${B}","${E}"]`],
    ['one twice', `"consumed":1,${names}`, `"consumed":2,"turnedAway":["${B}","${B}"]`],
    ['one also accepted', '"accepted":[]', `"accepted":["${B}"]`],
    ['no count', '"consumed":1,', ''],
    ['an empty list', names, '"turnedAway":[]'],
  ]) await assert.rejects(readWith(from, to), why);
});
