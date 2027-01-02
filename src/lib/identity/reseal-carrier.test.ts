// The carrier's rows under a new password, checked with the app's own store: filled under the old key, sealed again, and every reader asked under the new one.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { memKV, otherKeys, ownerOf, peerTagFor, sealedSide, sealerFor, type SealedSide } from '../carrier/carrier-store-test-fixture';
import { CARRIER_STORE_KEY_FAMILIES } from '../carrier/carrier-store';
import { carrierRowId, type PeerState } from '../carrier/update-carrier';
import { resealCarrierRows, type CarrierReseal } from './reseal-carrier';

const OWNER = ownerOf('reseal');
const PEERS = Array.from({ length: 24 }, (_, i) => (i + 16).toString(16).repeat(32)); // enough people that their tags spread over the shards
const KEY = '11'.repeat(16);
const ROWS = PEERS.map((p) => carrierRowId(p, KEY));
const COUNT = '44'.repeat(16);
const NOW = 5_000_000;
const state = (n: number): PeerState => ({ nextSeq: String(n + 3), recvEpoch: null, recvHighest: '0', held: [], ackOwedAt: null, ended: false,
  out: [{ seq: '2', inner: 'abcd', breakKind: true, sentAt: 5, lastDepositAt: 6, mailboxAck: true }] });
const dueOf = (i: number) => 100 + i;

function phone() {
  const kv = memKV();
  const from = sealedSide(OWNER, kv);
  const k = otherKeys();
  return { kv, from, to: sealedSide(OWNER, kv, k.aes, k.tag), k };
}
/** One row of every kind, by the store's own writers. */
async function fill(s: SealedSide): Promise<void> {
  for (const [i, row] of ROWS.entries()) await s.store.putRow(row, state(i), dueOf(i));
  await s.store.setRelink(PEERS[1], 'stranded');
  await s.store.setEraFloor!(PEERS[2], 7);
  await s.device.set(COUNT, BigInt(12345));
  await s.repairs.noteReset(ROWS[0], 7);
  await s.store.setLastPhoneAckAt(99);
  await s.device.setRestoredAt(55);
  await s.store.putSent!([{ at: 3, bytes: 4 }]);
  await s.store.putParting!([{ peer: PEERS[3], sealed: 'abcd', at: 1, tries: 0, nextAt: 2 }]);
}
/** What every reader answers. */
async function readAll(s: SealedSide) {
  const byRow: Record<string, unknown> = {};
  for (const row of ROWS) byRow[row] = [await s.store.getRow(row), await s.repairs.resetsAt(row)];
  const dueBy: Record<string, string[]> = {};
  for (const t of [99, 100, 111, 999]) { const d = await s.store.dueIndex!.due(t); assert.deepEqual(d.unreadable, []); dueBy[t] = d.rows.sort(); }
  return { byRow, rows: (await s.store.rows()).sort(), dueBy, relink: await s.store.getRelink(PEERS[1]), era: await s.store.getEraFloor!(PEERS[2]), count: String(await s.device.get(COUNT)),
    ack: await s.store.getLastPhoneAckAt(), restored: await s.device.getRestoredAt(), sent: await s.store.getSent!(), parting: await s.store.getParting!(), canary: await s.canaryOpens() };
}
async function reseal(p: ReturnType<typeof phone>, newer: string[] = []): Promise<CarrierReseal> {
  const old = sealerFor(OWNER), fresh = sealerFor(OWNER, { v: false }, p.k.aes);
  return resealCarrierRows(OWNER, [...p.kv.map].map(([key, value]) => ({ key, value })), {
    oldTag: peerTagFor(OWNER), newTag: peerTagFor(OWNER, p.k.tag), now: NOW, seal: fresh.seal,
    open: async (aad, raw) => {
      if (newer.some((k) => p.kv.map.get(k) === raw)) return { is: 'newer' };
      try { return { is: 'opens', value: await old.open(aad, raw as string) }; } catch { return { is: 'shut' }; }
    },
  });
}
function commit(p: ReturnType<typeof phone>, r: CarrierReseal): Extract<CarrierReseal, { ok: true }> {
  assert.ok(r.ok, r.ok ? '' : `refused by ${r.refusedBy}`);
  for (const k of r.deletes) p.kv.map.delete(k);
  for (const w of r.writes) p.kv.map.set(w.key, w.value);
  return r;
}
const keysOf = (p: ReturnType<typeof phone>, family: string) => [...p.kv.map.keys()].filter((k) => k.startsWith(`${family}:`));
const keyOf = async (p: ReturnType<typeof phone>, family: 'row' | 'resets', i: number) => `${(await p.from.layout())[family]}${await peerTagFor(OWNER)(PEERS[i])}:${KEY}`;
const spoil = (p: ReturnType<typeof phone>, key: string) => { assert.ok(p.kv.map.has(key), 'the row is there'); p.kv.map.set(key, '{"iv":"AAAA","ciphertext":"AAAA"}'); };

test('C1 every reader answers under the new password what it answered under the old one, and the old one finds nothing', async () => {
  const p = phone();
  await fill(p.from);
  for (const f of CARRIER_STORE_KEY_FAMILIES) assert.ok([...p.kv.map.keys()].some((k) => k.startsWith(f)), `a row of ${f}`);
  const before = await readAll(p.from);
  assert.equal(before.dueBy[111].length, 12);
  const oldKeys = [...p.kv.map.keys()];
  const r = commit(p, await reseal(p));
  assert.deepEqual(await readAll(p.to), before);
  assert.deepEqual([r.leftOut, r.tightened], [{}, {}]);
  assert.ok(oldKeys.every((k) => !p.kv.map.has(k)), 'no old name is left');
  assert.deepEqual(await p.from.store.rows(), []);
});

test('C2 a due shard that doesn\'t open: every row that belongs to it is due at once, the others keep their time', async () => {
  const p = phone();
  await fill(p.from);
  const shard = keysOf(p, 'carrier_due')[0];
  const digit = shard.slice(-1);
  const mine: string[] = [];
  for (const [i, row] of ROWS.entries()) if ((await peerTagFor(OWNER)(PEERS[i]))[0] === digit) mine.push(row);
  assert.ok(mine.length > 0 && mine.length < ROWS.length);
  spoil(p, shard);
  const r = commit(p, await reseal(p));
  assert.deepEqual((await p.to.store.dueIndex!.due(0)).rows.sort(), mine.sort());
  assert.equal((await p.to.store.dueIndex!.due(999)).rows.length, ROWS.length);
  assert.deepEqual(r.tightened, { 'carrier-due': 1 });
});

test('C3 a key in doubt refuses: the canary shut, or absent beside rows', async () => {
  for (const how of ['shut', 'absent']) {
    const p = phone();
    await fill(p.from);
    const canary = keysOf(p, 'carrier_canary')[0];
    if (how === 'shut') spoil(p, canary); else p.kv.map.delete(canary);
    assert.deepEqual(await reseal(p), { ok: false, refusedBy: 'carrier-canary' }, how);
  }
});

test('C4 a reset log that doesn\'t open is written full; when its row is gone too, nobody can say whose it was: refused', async () => {
  const p = phone();
  await fill(p.from);
  spoil(p, await keyOf(p, 'resets', 0));
  const r = commit(p, await reseal(p));
  assert.deepEqual(await p.to.repairs.resetsAt(ROWS[0]), new Array(16).fill(NOW));
  assert.deepEqual(r.tightened, { 'carrier-resets': 1 });

  const q = phone();
  await fill(q.from);
  assert.equal(await q.from.resetRow(ROWS[0]), 'reset');
  spoil(q, await keyOf(q, 'resets', 0));
  assert.deepEqual(await reseal(q), { ok: false, refusedBy: 'carrier-resets' });
});

test('C5 a row that lies under another person\'s name counts as shut, and a shut row refuses', async () => {
  const p = phone();
  await fill(p.from);
  const [a, b] = [await keyOf(p, 'row', 0), await keyOf(p, 'row', 1)];
  // The same contents sealed for the other name: it opens there, and speaks of somebody else.
  const aad = (k: string) => `carrier-row:${k.slice(k.indexOf(':') + 1)}`;
  const s = sealerFor(OWNER);
  p.kv.map.set(b, await s.seal(aad(b), await s.open(aad(a), p.kv.map.get(a)!)));
  assert.deepEqual(await reseal(p), { ok: false, refusedBy: 'carrier-row' });
  const q = phone();
  await fill(q.from);
  spoil(q, await keyOf(q, 'row', 5));
  assert.deepEqual(await reseal(q), { ok: false, refusedBy: 'carrier-row' });
});

test('C6 last letters that don\'t open are left out and counted; in a newer form they refuse; the send record is left out either way', async () => {
  const p = phone();
  await fill(p.from);
  spoil(p, keysOf(p, 'carrier_parting')[0]);
  spoil(p, keysOf(p, 'carrier_sent')[0]);
  const r = commit(p, await reseal(p));
  assert.deepEqual(r.leftOut, { 'carrier-parting': 1, 'carrier-sent': 1 });
  assert.deepEqual([await p.to.store.getParting!(), await p.to.store.getSent!()], [[], []]);
  const q = phone();
  await fill(q.from);
  assert.deepEqual(await reseal(q, keysOf(q, 'carrier_parting')), { ok: false, refusedBy: 'carrier-parting' });
  assert.equal((await reseal(q, keysOf(q, 'carrier_sent'))).ok, true);
});

test('C7 a read that fails proves nothing: the whole change stops', async () => {
  const p = phone();
  await fill(p.from);
  const rows = [...p.kv.map].map(([key, value]) => ({ key, value }));
  await assert.rejects(resealCarrierRows(OWNER, rows, { oldTag: peerTagFor(OWNER), newTag: peerTagFor(OWNER, p.k.tag), now: NOW, seal: async () => '', open: async () => { throw new Error('storage'); } }), /storage/);
  await assert.rejects(resealCarrierRows(ownerOf('other'), rows, { oldTag: peerTagFor(OWNER), newTag: peerTagFor(OWNER, p.k.tag), now: NOW, seal: async () => '', open: async () => ({ is: 'shut' }) }), /not this owner/);
});

test('C8 each due entry lies where the store looks for it: cleared one by one, nothing stays due', async () => {
  const p = phone();
  await fill(p.from);
  commit(p, await reseal(p));
  for (const [i, row] of ROWS.entries()) {
    await p.to.store.dueIndex!.clear(row);
    assert.equal((await p.to.store.dueIndex!.due(999)).rows.length, ROWS.length - i - 1, `entry ${i} is gone`);
  }
});

test('C9 an entry that stands in two shards keeps its earlier time, whichever shard is read first', async () => {
  const sealer = sealerFor(OWNER);
  for (const [which, more, want] of [[0, 500, 0], [0, -50, -50], [-1, 500, 0], [-1, -50, -50]]) {
    const p = phone();
    await fill(p.from);
    const shards = keysOf(p, 'carrier_due');
    assert.ok(shards.length >= 2);
    const aad = (key: string) => `carrier-due:${key.slice('carrier_due:'.length)}`;
    type Shard = { due: Record<string, { id: string; at: number }> };
    const into = shards.at(which)!, from = shards.at(which === 0 ? -1 : 0)!;
    const [name, entry] = Object.entries((await sealer.open(aad(from), p.kv.map.get(from)!) as Shard).due)[0];
    const there = await sealer.open(aad(into), p.kv.map.get(into)!) as Shard;
    p.kv.map.set(into, await sealer.seal(aad(into), { ...there, due: { ...there.due, [name]: { id: entry.id, at: entry.at + more } } }));
    commit(p, await reseal(p));
    const isDue = async (t: number) => (await p.to.store.dueIndex!.due(t)).rows.includes(entry.id);
    assert.deepEqual([await isDue(entry.at + want - 1), await isDue(entry.at + want)], [false, true]);
  }
});
