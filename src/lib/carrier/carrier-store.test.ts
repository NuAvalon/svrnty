// src/lib/carrier/carrier-store.test.ts
// The SEALED carrier store: the persistence behind the carrier's CarrierStore and CarrierDeviceStore, over an in-memory KV and the same sealer shape
// client-store builds. What is pinned: every kind round-trips; a locked session refuses every call; a row that is there but cannot be opened THROWS and is
// never read as absent or written over; a row moved to another contact's key, another owner's prefix or another kind's key does not open; the keys never
// name the contact; rows() answers the carrier's own ids and skips what can't be opened; an unreadable seal count reads as exhausted, never 0; resetRow
// deletes that row alone (its epoch and secret are in it) on the exact bytes read and nothing else of any kind; the row parser refuses a row that is not
// whole, rule by rule, on read and on write; the canary tells a wrong key from a bad row; and the carrier's whole suite runs over this store
// (CARRIER_STORE=sealed).
// Run: npx --no-install tsx --test src/lib/carrier/carrier-store.test.ts
import { before, test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { spawnSync } from 'node:child_process';
import { CarrierRowUnreadableError, CARRIER_STORE_KEY_FAMILIES, createSealedCarrierStores, type CarrierStoreLayout } from './carrier-store';
import { memKV, otherKeys, ownerOf, peerTagFor, sealedSide, sealerFor, type SealedSide } from './carrier-store-test-fixture';
import { RekeyRequiredError, pairKeyId } from './update-seal';
import { CarrierEraFloorUnreadableError, carrierRowId, createUpdateCarrier, type PeerState } from './update-carrier';
import { testStoredSize } from './carrier-size-test-kit';

const SRC = readFileSync(join(__dirname, 'carrier-store.ts'), 'utf8');
const noComments = (t: string): string => t.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');
const CODE = noComments(SRC);

const OWNER = ownerOf('alice');
const OWNER2 = ownerOf('carol');
const PEER = 'bb'.repeat(32);
const PEER2 = 'dd'.repeat(32);
const KEY1 = '11'.repeat(16);
const KEY2 = '22'.repeat(16);
const ROW = carrierRowId(PEER, KEY1);
const ROW2 = carrierRowId(PEER2, KEY1);
const COUNT = '33'.repeat(16);
/** OWNER's layout (its generation comes from its tag key, fixed for this run). */
let P!: CarrierStoreLayout;
before(async () => { P = await sealedSide(OWNER).layout(); });

const state = (over: Partial<PeerState> = {}): PeerState => ({
  nextSeq: '3', myEpoch: 'a1'.repeat(16), rowSecret: '5c'.repeat(16), opened: true, recvEpoch: '07'.repeat(16), takes: 1, era: 1,
  recvHighest: '2', held: [], ackOwedAt: null, ended: false,
  out: [{ seq: '2', inner: 'abcd', breakKind: true, sentAt: 5, lastDepositAt: 6, mailboxAck: true, holdUntil: 9 }],
  ...over,
});

/** Flip one character of the stored ciphertext so the tag fails. */
function tamper(kv: ReturnType<typeof memKV>, key: string) {
  const p = JSON.parse(kv.map.get(key)!) as { ciphertext: string };
  p.ciphertext = (p.ciphertext[0] === 'A' ? 'B' : 'A') + p.ciphertext.slice(1);
  kv.map.set(key, JSON.stringify(p));
}
const onlyKey = (kv: ReturnType<typeof memKV>, prefix: string) => {
  const ks = [...kv.map.keys()].filter((k) => k.startsWith(prefix));
  assert.equal(ks.length, 1, `one key under ${prefix}`);
  return ks[0];
};

// ── NEG first ──────────────────────────────────────────────────────────────────────────────────────────────────────────────
test('S1 LOCKED refuses every call: no read answers "absent", no write lands in plaintext', async () => {
  const s = sealedSide(OWNER);
  await s.store.putRow(ROW, state());
  await s.device.set(COUNT, BigInt(4));
  await s.store.setRelink(PEER, 'pass1');
  await s.store.setEraFloor!(PEER, 2);
  const before = new Map(s.kv.map);
  s.locked.v = true;
  await assert.rejects(s.store.getRow(ROW), CarrierRowUnreadableError);
  await assert.rejects(s.store.getEraFloor!(PEER)); // never 0
  await assert.rejects(s.store.setEraFloor!(PEER, 3));
  await assert.rejects(s.store.putRow(ROW, state()));
  await assert.rejects(s.store.putRow(ROW2, state())); // even a new row: the seal refuses
  await assert.rejects(s.store.getRelink(PEER));
  await assert.rejects(s.device.get(COUNT), RekeyRequiredError); // a stored count: exhausted, never 0
  await assert.rejects(s.device.set(COUNT, BigInt(5)));
  await assert.rejects(s.device.setRestoredAt(1));
  await assert.rejects(s.device.get('44'.repeat(16)).then(() => s.device.set('44'.repeat(16), BigInt(1))));
  assert.equal(await s.resetRow(ROW), 'locked');
  assert.deepEqual(s.kv.map, before, 'nothing written or deleted while locked');
});

test('S2 an UNREADABLE row throws, is never read as absent, and is never written over', async () => {
  const s = sealedSide(OWNER);
  await s.store.putRow(ROW, state());
  const key = onlyKey(s.kv, P.row);
  tamper(s.kv, key);
  const bad = s.kv.map.get(key);
  await assert.rejects(s.store.getRow(ROW), (e: unknown) => e instanceof CarrierRowUnreadableError && e.row === ROW);
  await assert.rejects(s.store.putRow(ROW, state({ nextSeq: '9' })), CarrierRowUnreadableError);
  await assert.rejects(s.store.deleteRow(ROW), CarrierRowUnreadableError);
  assert.equal(s.kv.map.get(key), bad, 'the unreadable bytes stay exactly as they were');
  // the carrier's standing relink read fails closed on an unreadable relink row
  await s.store.setRelink(PEER, 'pass1');
  tamper(s.kv, onlyKey(s.kv, P.relink));
  await assert.rejects(s.store.getRelink(PEER));
  await assert.rejects(s.store.setRelink(PEER, null), 'never cleared over bytes that cannot be opened');
  const carrier = createUpdateCarrier({ me: 'a', keys: async () => null, transport: { storedSize: testStoredSize, depositBatch: async () => [] }, store: s.store, device: s.device, gOf: async () => 0, now: () => 0 });
  assert.equal(await carrier.relinkNeeded(PEER), true, 'unreadable = relink needed, never "linked"');
});

test('S3 a row MOVED does not open: to another contact\'s key, another owner\'s prefix, another kind\'s key', async () => {
  const kv = memKV();
  const a = sealedSide(OWNER, kv);
  await a.store.putRow(ROW, state());
  await a.store.putRow(ROW2, state({ nextSeq: '7' }));
  const k1 = (await a.kv.keys(P.row))[0];
  const keys = await kv.keys(P.row);
  assert.equal(keys.length, 2);
  // swap the two contacts' sealed rows: each now sits under the other contact's key
  const [x, y] = keys;
  const vx = kv.map.get(x)!, vy = kv.map.get(y)!;
  kv.map.set(x, vy);
  kv.map.set(y, vx);
  await assert.rejects(a.store.getRow(ROW), CarrierRowUnreadableError);
  await assert.rejects(a.store.getRow(ROW2), CarrierRowUnreadableError);
  assert.deepEqual(await a.store.rows(), [], 'rows() never answers a row that sits under the wrong key');
  kv.map.set(x, vx);
  kv.map.set(y, vy);
  // another owner's prefix (same KV, same AES key)
  const b = sealedSide(OWNER2, kv);
  const moved = k1.replace(P.row, (await b.layout()).row); // under the other owner's own prefix and generation
  kv.map.set(moved, kv.map.get(k1)!);
  assert.deepEqual(await b.store.rows(), [], 'another owner\'s row never opens under this owner');
  // a reset log's blob under its own row's key (another kind, the same contact and key set)
  await a.repairs.noteReset(ROW, 1);
  const lk = onlyKey(kv, P.resets);
  const rk = (await kv.keys(P.row)).find((k) => k.endsWith(lk.slice(P.resets.length)))!;
  kv.map.set(rk, kv.map.get(lk)!);
  await assert.rejects(a.store.getRow(ROW), CarrierRowUnreadableError);
});

test('S4 an unreadable SEAL COUNT reads as exhausted (RekeyRequiredError), never as 0; absent is 0', async () => {
  const s = sealedSide(OWNER);
  const id = '33'.repeat(16);
  assert.equal(await s.device.get(id), BigInt(0));
  await s.device.set(id, BigInt(41));
  assert.equal(await s.device.get(id), BigInt(41));
  tamper(s.kv, onlyKey(s.kv, P.count));
  await assert.rejects(s.device.get(id), RekeyRequiredError);
  await assert.rejects(s.device.set(id, BigInt(1)), 'a count is never written over bytes that cannot be opened');
  await assert.rejects(s.device.get('not-a-key-id'), /malformed count id/, 'a malformed id is a caller error, not "exhausted"');
});

test('S5 resetRow deletes THAT ROW ALONE, on the exact bytes read: every other row and every other kind stays byte-equal; "absent" = no row is stored', async () => {
  const s = sealedSide(OWNER);
  await s.store.putRow(ROW, state(), 100); // with its due-index entry
  await s.store.putRow(carrierRowId(PEER, KEY2), state({ nextSeq: '5' }), 200); // the same contact's other key set
  await s.store.putRow(ROW2, state(), 300); // another contact
  await s.store.setRelink(PEER, 'pass1');
  await s.repairs.noteReset(ROW, 7);
  await s.device.set(COUNT, BigInt(5));
  await s.device.setRestoredAt(9);
  await s.store.setLastPhoneAckAt(11);
  await s.store.putSent!([{ at: 1, bytes: 2 }]);
  await s.store.putParting!([{ peer: PEER2, sealed: 'ab', at: 1, tries: 0, nextAt: 1 }]);
  await s.store.setEraFloor!(PEER, 3);
  for (const f of CARRIER_STORE_KEY_FAMILIES) assert.ok([...s.kv.map.keys()].some((k) => k.startsWith(f)), `something is stored under ${f}`);
  const mine = `${P.row}${await peerTagFor(OWNER)(PEER)}:${KEY1}`; // this contact's row, by its key (tags change every run)
  tamper(s.kv, mine);
  const before = new Map(s.kv.map);
  // raced: the row changes between the read and the swap -> nothing is deleted
  s.kv.beforeSwap = async () => { s.kv.map.set(mine, s.kv.map.get(mine)! + ' '); };
  assert.equal(await s.resetRow(ROW), 'raced');
  s.kv.map.set(mine, s.kv.map.get(mine)!.trimEnd());
  assert.deepEqual(s.kv.map, before, 'a raced reset deletes nothing');
  assert.equal(await s.resetRow(ROW), 'reset');
  const after = new Map(before);
  after.delete(mine);
  assert.deepEqual(s.kv.map, after, 'only that row is gone: the contact\'s other row, its relink flag, the reset log, the due index, the counts and every other contact\'s rows are the bytes they were');
  assert.equal(await s.store.getRow(ROW), undefined);
  assert.equal((await s.store.getRow(carrierRowId(PEER, KEY2)))!.nextSeq, '5', 'the same contact\'s other key set still reads');
  assert.equal(await s.device.get(COUNT), BigInt(5), 'counts are never deleted');
  assert.equal(await s.store.getRelink(PEER), 'pass1', 'the relink flag is never reset');
  assert.equal(await s.store.getEraFloor!(PEER), 3, 'nor the contact\'s era floor');
  assert.deepEqual(await s.repairs.resetsAt(ROW), [7], 'nor the reset log');
  assert.ok((await s.store.rows()).includes(ROW2), 'another contact\'s row is untouched');
  // absent = no row is stored, whatever else of that row and contact still is (its reset log, its relink flag, its due entry)
  assert.equal(await s.resetRow(ROW), 'absent');
  assert.deepEqual(s.kv.map, after);
});

test('S6 putRow refuses a malformed row; the strict parser reads an unknown field as unreadable', async () => {
  const s = sealedSide(OWNER);
  await assert.rejects(s.store.putRow(ROW, { ...state(), extra: 1 } as unknown as PeerState), /malformed row/);
  await assert.rejects(s.store.putRow(ROW, state({ nextSeq: '-1' })), /malformed row/);
  await assert.rejects(s.store.putRow('no-key-id', state()), /malformed row id/);
  assert.deepEqual(s.kv.map.size, 0);
});

test('S7 the CANARY: written on first use, opens under the same key, fails under another (a key problem, not a row problem)', async () => {
  const kv = memKV();
  const s = sealedSide(OWNER, kv);
  assert.equal(await s.canaryOpens(), true);
  assert.equal(await s.canaryOpens(), true);
  const other = createSealedCarrierStores({
    kv, owner: OWNER, peerTag: peerTagFor(OWNER), unlocked: () => true,
    sealer: sealerFor(OWNER, { v: false }, crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])),
  });
  assert.equal(await other.canaryOpens(), false);
  s.locked.v = true;
  assert.equal(await sealedSide(OWNER, memKV()).canaryOpens(), true);
  const lockedFresh = sealedSide(OWNER, memKV());
  lockedFresh.locked.v = true;
  assert.equal(await lockedFresh.canaryOpens(), false, 'locked: nothing written, and the answer is "in doubt"');
  assert.equal(lockedFresh.kv.map.size, 0);
});

// ── round trips and keys ─────────────────────────────────────────────────────────────────────────────────────────────────────
test('S8 every kind round-trips; values come back as copies', async () => {
  const s = sealedSide(OWNER);
  const st = state({ takesAt: [1, 2], proved: true, posOwed: false, relinkOwed: false, held: [{ seq: '5', g: 0, feature: 'know', body: 'ff', slot: 'ab'.repeat(80) }] });
  await s.store.putRow(ROW, st);
  assert.deepEqual(await s.store.getRow(ROW), st);
  (await s.store.getRow(ROW))!.out.length = 0;
  assert.equal((await s.store.getRow(ROW))!.out.length, 1);
  await s.store.putRow(ROW, state({ nextSeq: '4' }));
  assert.equal((await s.store.getRow(ROW))!.nextSeq, '4');
  assert.equal(await s.store.getLastPhoneAckAt(), null);
  await s.store.setLastPhoneAckAt(123);
  assert.equal(await s.store.getLastPhoneAckAt(), 123);
  assert.equal(await s.store.getRelink(PEER), null);
  await s.store.setRelink(PEER, 'pass1');
  assert.equal(await s.store.getRelink(PEER), 'pass1');
  await s.store.setRelink(PEER, null);
  assert.equal(await s.store.getRelink(PEER), null);
  assert.equal(await s.device.getRestoredAt(), null);
  await s.device.setRestoredAt(77);
  assert.equal(await s.device.getRestoredAt(), 77);
  await s.device.setRestoredAt(null);
  assert.equal(await s.device.getRestoredAt(), null);
  await s.store.deleteRow(ROW);
  assert.equal(await s.store.getRow(ROW), undefined);
});

test('S9 the keys never name the contact and stay in the eleven named families (none is an epoch\'s); rows() answers the carrier\'s own ids and skips what cannot be opened', async () => {
  const s = sealedSide(OWNER);
  // every writer the store has
  await s.store.putRow(ROW, state());
  await s.store.putRow(carrierRowId(PEER, KEY2), state(), 100);
  await s.store.putRows!([{ row: ROW2, state: state(), dueAt: 200 }]);
  await s.store.dueIndex!.touch([ROW]);
  await s.store.setRelink(PEER, 'pass1');
  await s.store.setLastPhoneAckAt(1);
  await s.store.putSent!([{ at: 1, bytes: 2 }]);
  await s.store.putParting!([{ peer: PEER2, sealed: 'ab', at: 1, tries: 0, nextAt: 1 }]);
  await s.store.setEraFloor!(PEER, 2);
  await s.device.set(COUNT, BigInt(1));
  await s.device.setRestoredAt(1);
  await s.repairs.noteReset(ROW, 1);
  await s.repairs.rebaseResets(ROW, 0);
  assert.equal(CARRIER_STORE_KEY_FAMILIES.length, 11);
  for (const f of CARRIER_STORE_KEY_FAMILIES) assert.ok([...s.kv.map.keys()].some((k) => k.startsWith(f)), `nothing was written under ${f}`);
  for (const k of s.kv.map.keys()) {
    assert.ok(!k.includes(PEER) && !k.includes(PEER2), `a key names a contact: ${k}`);
    assert.ok(CARRIER_STORE_KEY_FAMILIES.some((f) => k.startsWith(f)), `a key outside the named families: ${k}`);
    assert.ok(!k.startsWith('carrier_epoch:'), `an epoch has a key of its own: ${k}`);
  }
  // no epoch family in the layout, no epoch method on the device store: a row's epoch is in the row
  assert.deepEqual(Object.keys(P).sort(), ['canary', 'count', 'due', 'era', 'gen', 'owner', 'parting', 'relink', 'resets', 'restored', 'row', 'sent']);
  assert.deepEqual(Object.keys(s.device).sort(), ['get', 'getRestoredAt', 'set', 'setRestoredAt']);
  assert.deepEqual((await s.store.rows()).sort(), [ROW, carrierRowId(PEER, KEY2), ROW2].sort());
  tamper(s.kv, (await s.kv.keys(P.row))[0]);
  assert.equal((await s.store.rows()).length, 2, 'an unreadable row is skipped, never answered');
});

test('S23 a contact\'s ERA FLOOR is only ever raised, kept per contact, never read as 0 when it cannot be opened, and the repair deletes it only then', async () => {
  const s = sealedSide(OWNER);
  assert.equal(await s.store.getEraFloor!(PEER), 0, 'none stored = 0');
  await s.store.setEraFloor!(PEER, 4);
  await s.store.setEraFloor!(PEER, 2);
  assert.equal(await s.store.getEraFloor!(PEER), 4, 'a lower era never lowers it');
  await s.store.setEraFloor!(PEER, 6);
  assert.equal(await s.store.getEraFloor!(PEER), 6);
  assert.equal(await s.store.getEraFloor!(PEER2), 0, 'one contact\'s floor is not another\'s');
  for (const bad of [0, -1, 1.5, Number.NaN]) await assert.rejects(s.store.setEraFloor!(PEER, bad), /malformed era/);
  const key = onlyKey(s.kv, P.era);
  assert.ok(!key.includes(PEER), 'the key does not name the contact');
  // moved under another contact's key: it does not open there
  s.kv.map.set(`${P.era}${await peerTagFor(OWNER)(PEER2)}`, s.kv.map.get(key)!);
  await assert.rejects(s.store.getEraFloor!(PEER2), CarrierEraFloorUnreadableError, 'the typed error: only it puts the contact\'s row in doubt');
  await s.repairs.resetEraFloor!(PEER2);
  assert.equal(await s.store.getEraFloor!(PEER2), 0, 'the repair deletes a floor that cannot be opened');
  // unreadable: throws, is never written over, and only the repair takes it away
  await s.repairs.resetEraFloor!(PEER);
  assert.equal(await s.store.getEraFloor!(PEER), 6, 'the repair leaves a floor that opens');
  tamper(s.kv, key);
  await assert.rejects(s.store.getEraFloor!(PEER), CarrierEraFloorUnreadableError, 'never read as 0');
  await assert.rejects(s.store.setEraFloor!(PEER, 9), CarrierEraFloorUnreadableError, 'never written over bytes that cannot be opened');
  s.locked.v = true;
  await s.repairs.resetEraFloor!(PEER);
  s.locked.v = false;
  await assert.rejects(s.store.getEraFloor!(PEER), /cannot be read/, 'a locked session repairs nothing');
  await s.repairs.resetEraFloor!(PEER);
  assert.equal(await s.store.getEraFloor!(PEER), 0);
  await s.store.setEraFloor!(PEER, 1);
  assert.equal(await s.store.getEraFloor!(PEER), 1, 'and it is raised again from there');
});

test('S10 the restore mark fails closed: unreadable throws (the caller reads it as SET)', async () => {
  const s = sealedSide(OWNER);
  await s.device.setRestoredAt(5);
  tamper(s.kv, P.restored);
  await assert.rejects(s.device.getRestoredAt());
  await assert.rejects(s.device.setRestoredAt(null), 'never cleared over bytes that cannot be opened');
});

test('S11 a lost swap re-reads and decides again (another tab wrote between the read and the write)', async () => {
  const s = sealedSide(OWNER);
  await s.store.putRow(ROW, state({ nextSeq: '1' }));
  const other = sealedSide(OWNER, s.kv);
  s.kv.beforeSwap = async () => { await other.store.putRow(ROW, state({ nextSeq: '2' })); };
  await s.store.putRow(ROW, state({ nextSeq: '3' }));
  assert.equal((await s.store.getRow(ROW))!.nextSeq, '3');
});

test('S22 a ONE-STEP grouped write stores every row of the list or none: it is ONE swap whatever shards the rows fall in; a write by another tab in between makes the whole list go again; a list that never lands throws and leaves the store byte for byte as it was', async () => {
  const s = sealedSide(OWNER);
  const ids = ['b1', 'b3', 'b4', 'b5', 'b6', 'b7', 'b8', 'b9'].map((x) => carrierRowId(x.repeat(32), KEY1)); // eight contacts: more than one shard
  await s.store.putRow(ids[0], state({ nextSeq: '5' }), 100);
  const list = (n: string) => ids.map((row) => ({ row, state: state({ nextSeq: n }), dueAt: 100 }));
  const real = s.kv.swapAll.bind(s.kv);
  let swaps = 0;
  s.kv.swapAll = async (ops) => {
    swaps += 1;
    return real(ops);
  };
  await s.store.putRows!(list('6'), true);
  assert.equal(swaps, 1, 'one swap for the whole list');
  assert.deepEqual(await Promise.all(ids.map(async (id) => (await s.store.getRow(id))!.nextSeq)), ids.map(() => '6'));
  // Another tab writes one of the rows between this write's read and its swap: the swap fails as a whole and the list goes again.
  const other = sealedSide(OWNER, s.kv);
  swaps = 0;
  s.kv.beforeSwap = async () => { await other.store.putRow(ids[3], state({ nextSeq: '2' }), 100); };
  await s.store.putRows!(list('7'), true);
  assert.deepEqual(await Promise.all(ids.map(async (id) => (await s.store.getRow(id))!.nextSeq)), ids.map(() => '7'));
  // A store on which the list can never land: nothing of it is stored.
  const before = [...s.kv.map];
  s.kv.swapAll = async (ops) => (ops.length > ids.length ? false : real(ops));
  await assert.rejects(s.store.putRows!(list('8'), true), /kept changing/);
  s.kv.swapAll = real;
  assert.deepEqual([...s.kv.map], before, 'byte for byte as before');
});

// ── source pins ──────────────────────────────────────────────────────────────────────────────────────────────────────────────
test('S12 PINS: no default dependencies, no client-store import, no plaintext write path', () => {
  assert.ok(!/from '\.\.\/identity\/client-store'/.test(CODE), 'the pure module never imports client-store');
  assert.ok(/every dependency is required; there are no defaults/.test(CODE));
  assert.equal((CODE.match(/kv\.swap\(/g) ?? []).length, 4, 'four swap sites: write(), the canary, a due-index shard edit, and the rebuild of an unreadable shard');
  assert.equal((CODE.match(/kv\.swapAll\(/g) ?? []).length, 5, 'five swapAll sites: putRow (a row and its due entry together), putRows twice (a shard group of rows and their one shard; or, in one step, every row and shard of the list), resetRow (the row alone) and resetEraFloor (a floor that cannot be opened, alone)');
  assert.match(CODE, /if \(\(await openRaw\(key, raw, parseEra\(peer\)\)\) !== null\) return;[^\n]*\n\s*await kv\.swapAll\(\[\{ key, expected: raw, next: undefined \}\]\)/, 'resetEraFloor deletes only a floor that does not open, on the bytes it read');
  assert.match(CODE, /kv\.swapAll\(\[\{ key: rk, expected: rowRaw, next: undefined \}\]\)/, 'resetRow swaps one key: the row, on the bytes it read');
  assert.doesNotMatch(CODE, /carrier_epoch|getEpoch|setEpoch|deleteEpoch/, 'no epoch family and no epoch method: an epoch lives in its row');
  assert.match(CODE, /kv\.swapAll\(\[\{ key, expected: raw, next: rowBlob \}, \{ key: sk, expected: sh\.raw/, 'a row and its due entry are ONE swapAll');
  assert.doesNotMatch(CODE, /carrier_freeze|copyGeneration|dropOtherGenerations/, 'no re-seal path: the passphrase change re-keys in its own single transaction');
  assert.ok(!/deleteCount|count.*next: undefined/.test(CODE), 'nothing deletes a seal count');
});

test('S13 the carrier\'s WHOLE suite passes over the sealed store (CARRIER_STORE=sealed)', { timeout: 600_000 }, () => {
  // The suite = every test file here that builds its phones with the shared rig (the rig reads CARRIER_STORE).
  const suite = readdirSync(__dirname).filter((f) => f.endsWith('.test.ts') && /from '\.\/update-carrier-test-kit'/.test(readFileSync(join(__dirname, f), 'utf8'))).sort();
  assert.ok(suite.length >= 4 && suite.includes('update-carrier.test.ts'), `the suite's files: ${suite}`);
  const declared = suite.reduce((n, f) => n + (readFileSync(join(__dirname, f), 'utf8').match(/^test\(/gm) ?? []).length, 0);
  // A child of a --test run reports in the runner's own format unless NODE_TEST_CONTEXT is dropped; TAP is asked for by name.
  const env: NodeJS.ProcessEnv = { ...process.env, CARRIER_STORE: 'sealed' };
  delete env.NODE_TEST_CONTEXT;
  const r = spawnSync(process.execPath, ['--import', 'tsx', '--test', '--test-concurrency=1', '--test-reporter=tap', ...suite.map((f) => join(__dirname, f))], {
    cwd: join(__dirname, '..', '..', '..'), env, encoding: 'utf8', timeout: 590_000, maxBuffer: 64 * 1024 * 1024,
  });
  const n = (k: string) => Number(new RegExp(`^# ${k} (\\d+)$`, 'm').exec(r.stdout)?.[1] ?? NaN);
  assert.ok(declared >= suite.length && n('tests') >= declared, `the suite ran (tests ${n('tests')} of ${declared} declared)`);
  // Each failed test with its own error and place: its title alone does not say what went wrong.
  const failed = r.stdout.split(/^(?=(?:not )?ok \d+ - |# Subtest: )/m).filter((part) => part.startsWith('not ok')).map((part) => part.slice(0, 1_500));
  assert.equal(n('fail'), 0, failed.join('\n'));
  assert.equal(n('cancelled'), 0, failed.join('\n')); // a test that hit its own time limit: counted here and not as failed, but printed as "not ok" too
  // A test that runs only when asked (the simulation's shrinker and planted-fault runs) is skipped by name, never failed or dropped.
  assert.equal(n('pass') + n('skipped'), n('tests'), r.stdout.split('\n').filter((l) => / # SKIP/.test(l)).join('\n'));
});

test('S14 each blob is sealed under ITS OWN key\'s AAD, and names its own id: a confused writer\'s value never opens or lists', async () => {
  const s = sealedSide(OWNER);
  const tag = await peerTagFor(OWNER)(PEER);
  const rk = `${P.row}${tag}:${KEY1}`, lk = `${P.resets}${tag}:${KEY1}`;
  await s.store.putRow(ROW, state());
  await s.repairs.noteReset(ROW, 1);
  const seal = sealerFor(OWNER);
  // the AAD is the key's kind and suffix: opening under the row's own AAD works, under any other row's AAD it does not
  await seal.open(`carrier-row:${OWNER}:${P.gen}:${tag}:${KEY1}`, s.kv.map.get(rk)!);
  await assert.rejects(seal.open(`carrier-row:${OWNER}:${P.gen}:${tag}:${KEY2}`, s.kv.map.get(rk)!));
  await seal.open(`carrier-resets:${OWNER}:${P.gen}:${tag}:${KEY1}`, s.kv.map.get(lk)!); // another kind of the same contact and key set, under its own AAD
  await assert.rejects(seal.open(`carrier-resets:${OWNER}:${P.gen}:${tag}:${KEY1}`, s.kv.map.get(rk)!));
  // a value naming ANOTHER row id, sealed under this key's correct AAD (a confused writer): unreadable, and never listed
  s.kv.map.set(rk, await seal.seal(`carrier-row:${OWNER}:${P.gen}:${tag}:${KEY1}`, { v: 2, id: ROW2, state: state() }));
  await assert.rejects(s.store.getRow(ROW), CarrierRowUnreadableError);
  assert.deepEqual(await s.store.rows(), []);
  assert.deepEqual(await s.store.rowsOf!(PEER), [], 'nor by contact');
  s.kv.map.set(lk, await seal.seal(`carrier-resets:${OWNER}:${P.gen}:${tag}:${KEY1}`, { v: 1, id: ROW2, at: [1] }));
  await assert.rejects(s.repairs.resetsAt(ROW));
});

test('S15 a lock that lands while a reset reads decides nothing (every row would look unreadable)', async () => {
  const s = sealedSide(OWNER);
  await s.store.putRow(ROW, state());
  const before = new Map(s.kv.map);
  const get = s.kv.get.bind(s.kv);
  s.kv.get = async (key) => { const v = await get(key); s.locked.v = true; return v; };
  assert.equal(await s.resetRow(ROW), 'locked');
  assert.deepEqual(s.kv.map, before);
});

test('S16 the canary is written before the first row; ABSENT while rows exist = in doubt, never rewritten', async () => {
  const s = sealedSide(OWNER);
  await s.store.putRow(ROW, state());
  assert.ok(s.kv.map.has(P.canary), 'the first row writes the canary first');
  assert.equal(await s.canaryOpens(), true);
  s.kv.map.delete(P.canary);
  assert.equal(await s.canaryOpens(), false, 'deleted while a row exists: in doubt');
  await s.store.putRow(ROW, state({ nextSeq: '9' }));
  assert.ok(!s.kv.map.has(P.canary), 'never rewritten while rows exist, not even by a later write');
  assert.equal(await s.canaryOpens(), false);
});

test('S17 rowsOf(peer) answers only that contact\'s rows, and never one that does not open or sits under the wrong key', async () => {
  const s = sealedSide(OWNER);
  await s.store.putRow(ROW, state());
  await s.store.putRow(carrierRowId(PEER, KEY2), state());
  await s.store.putRow(ROW2, state());
  assert.deepEqual((await s.store.rowsOf!(PEER)).sort(), [ROW, carrierRowId(PEER, KEY2)].sort());
  assert.deepEqual(await s.store.rowsOf!(PEER2), [ROW2]);
  tamper(s.kv, `${P.row}${await peerTagFor(OWNER)(PEER)}:${KEY2}`);
  assert.deepEqual(await s.store.rowsOf!(PEER), [ROW]);
});

test('S18 the reset log: appended, the newest RESETS_KEPT kept, an unreadable log throws (the carrier then holds)', async () => {
  const s = sealedSide(OWNER);
  assert.deepEqual(await s.repairs.resetsAt(ROW), []);
  for (let i = 1; i <= 20; i++) await s.repairs.noteReset(ROW, i);
  const at = await s.repairs.resetsAt(ROW);
  assert.equal(at.length, 16);
  assert.deepEqual(at.slice(-2), [19, 20]);
  assert.deepEqual(await s.repairs.resetsAt(ROW2), [], 'per row');
  tamper(s.kv, onlyKey(s.kv, P.resets));
  await assert.rejects(s.repairs.resetsAt(ROW));
  await assert.rejects(s.repairs.noteReset(ROW, 21));
  await s.device.setRestoredAt(9);
  assert.equal(await s.repairs.restoredAt(), 9, 'the restore mark is the device store\'s');
});


// ── generations: one store per key, never meeting another key's rows ──────────────────────────────────────────────
/** One owner's store as it is now, and the same owner under another passphrase's keys, on one KV. */
function twoGenerations() {
  const kv = memKV();
  const from = sealedSide(OWNER, kv);
  const k = otherKeys();
  const to = sealedSide(OWNER, kv, k.aes, k.tag);
  return { kv, from, to };
}
const RESTORE_COUNT = '44'.repeat(16); // stands for a restore key's count: it must survive with its value
async function fill(s: SealedSide) {
  await s.store.putRow(ROW, state({ proved: true }));
  await s.store.putRow(ROW2, state({ nextSeq: '9' }));
  await s.store.setRelink(PEER2, 'stranded-pass');
  await s.device.set(RESTORE_COUNT, BigInt(12345));
  await s.repairs.noteReset(ROW, 7);
  await s.store.setLastPhoneAckAt(99);
  await s.device.setRestoredAt(55);
}

test('S19 GENERATIONS: two keys for one owner on one store see only their own rows; a peer containing NUL is refused', async () => {
  const { from, to } = twoGenerations();
  assert.notEqual((await from.layout()).gen, (await to.layout()).gen);
  await fill(from);
  assert.deepEqual(await to.store.rows(), []);
  assert.equal(await to.store.getRelink(PEER2), null);
  assert.equal(await to.device.get(RESTORE_COUNT), BigInt(0));
  await assert.rejects(from.store.getRelink('peer\u0000x'), /malformed peer/);
});

// ── the row parser, rule by rule ─────────────────────────────────────────────────────────────────────────────────────────────
type Loose = Record<string, unknown>;
const copy = <T>(x: T): T => JSON.parse(JSON.stringify(x)) as T;
/** A row with every field the parser knows, each with a value the carrier can write. */
const FULL: PeerState = {
  nextSeq: '9', myEpoch: 'a1'.repeat(16), rowSecret: '5c'.repeat(16), opened: true,
  recvEpoch: '07'.repeat(16), takes: 2, takesAt: [10, 20], proofOwed: 'e4'.repeat(16), answered: [{ epoch: 'c3'.repeat(16), at: 30 }], era: 3,
  answeredOnce: ['c3'.repeat(16)], inbox: [{ seq: '6', g: 1, feature: 'know', body: 'ff', slot: 'cd'.repeat(80), era: 3, hooked: true }], ackedOwed: ['ref-1'], batches: ['batch-1'],
  ackSeq: '4', peerAckSeq: '6', peerHas: '5', ackAnswer: 'd2'.repeat(32),
  out: [
    { seq: 'marker', marker: true, inner: '', breakKind: true, sentAt: 40, lastDepositAt: 41, mailboxAck: false, refusals: 2 },
    { seq: '8', ref: 'ref-1', dueNow: true, inner: 'abcd', breakKind: false, sentAt: 42, lastDepositAt: 43, mailboxAck: true, holdUntil: 99 },
    { seq: '7', inner: 'ef01', breakKind: false, sentAt: 44, lastDepositAt: 44, mailboxAck: false, waited: true },
  ],
  recvHighest: '7', held: [{ seq: '9', g: 1, feature: 'know', body: 'ff', slot: 'ab'.repeat(80), cut: true }],
  ackOwedAt: 50, ended: false, restoredOwed: 2, posOwed: true, relinkOwed: false, proved: true,
  gOwed: 4, relinkEndOwed: true, resetOwed: 7,
};
/** The carrier's fresh row: nothing sealed, nothing taken. */
const FRESH: PeerState = { nextSeq: '1', recvEpoch: null, out: [], recvHighest: '0', held: [], ackOwedAt: null, ended: false };
const full = (): Loose => copy(FULL) as unknown as Loose;
const fullWith = (edit: (r: Loose) => void) => (): Loose => { const r = full(); edit(r); return r; };
const outOf = (r: Loose) => r.out as Loose[];
const markerOf = (r: Loose) => outOf(r).find((e) => e.marker === true)!;
const updateOf = (r: Loose) => outOf(r).find((e) => e.marker !== true)!;
const heldOf = (r: Loose) => (r.held as Loose[])[0];
const answeredOf = (r: Loose) => r.answered as Loose[];
const ANSWER = { epoch: 'c3'.repeat(16), at: 30 };

/** One rule each: `from` is a row that opens (the full row unless named), `change` is the one thing that breaks the rule. */
const PARSER_CASES: { rule: string; from?: () => Loose; change: (row: Loose) => void }[] = [
  // an update that has not left yet
  { rule: 'the marker entry marked as waiting', change: (r) => { markerOf(r).waited = true; } },
  { rule: 'waited that is not true', change: (r) => { updateOf(r).waited = false; } },
  // what a row can only hold after something else
  { rule: 'a marker entry on a row with no epoch', from: () => copy(FRESH) as unknown as Loose, change: (r) => { r.out = [{ seq: 'marker', marker: true, inner: '', breakKind: true, sentAt: 1, lastDepositAt: 1, mailboxAck: false }]; } },
  { rule: 'a restore report owed by a row that took nothing', from: () => ({ ...(copy(FRESH) as unknown as Loose), myEpoch: 'a1'.repeat(16), rowSecret: '5c'.repeat(16) }), change: (r) => { r.restoredOwed = 1; } },
  { rule: 'more held updates than the carrier ever holds', from: fullWith((r) => { r.held = Array.from({ length: 64 }, (_, i) => ({ seq: String(100 + i), g: 0, feature: 'know', body: 'ff', slot: 'ab'.repeat(80) })); }), change: (r) => { (r.held as Loose[]).push({ seq: '900', g: 0, feature: 'know', body: 'ff', slot: 'ab'.repeat(80) }); } },
  // a kept update's hook mark, and the batch ids a row remembers
  { rule: 'a hook mark that is not true', change: (r) => { (r.inbox as Loose[])[0].hooked = false; } },
  { rule: 'an empty list of batch ids', change: (r) => { r.batches = []; } },
  { rule: 'more batch ids than a row remembers', change: (r) => { r.batches = Array.from({ length: 17 }, (_, i) => `b${i}`); } },
  { rule: 'a batch id that is empty', change: (r) => { r.batches = ['']; } },
  { rule: 'a batch id longer than a tag', change: (r) => { r.batches = ['x'.repeat(65)]; } },
  // a key outside the allowed list
  { rule: 'a row key outside the list (a field of an older row shape)', change: (r) => { r.seenEpochs = []; } },
  { rule: 'a queued entry key outside the list (a field of an older row shape)', change: (r) => { updateOf(r).phoneAcked = false; } },
  { rule: 'a held entry key outside the list', change: (r) => { heldOf(r).extra = 1; } },
  { rule: 'an answered entry with a third key', change: (r) => { answeredOf(r)[0].n = 1; } },
  // my epoch and its secret come together
  { rule: 'myEpoch without rowSecret', change: (r) => { delete r.rowSecret; } },
  { rule: 'rowSecret without myEpoch', change: (r) => { delete r.myEpoch; } },
  { rule: 'myEpoch that is not 16 bytes of hex', change: (r) => { r.myEpoch = 'a1'.repeat(15); } },
  { rule: 'rowSecret that is not hex', change: (r) => { r.rowSecret = 'zz'.repeat(16); } },
  // a take is whole
  { rule: 'recvEpoch set without takes', change: (r) => { delete r.takes; } },
  { rule: 'recvEpoch set with takes 0', change: (r) => { r.takes = 0; } },
  { rule: 'takes >= 1 without recvEpoch', change: (r) => { r.recvEpoch = null; } },
  { rule: 'recvEpoch set without era', change: (r) => { delete r.era; } },
  { rule: 'recvEpoch set without myEpoch (the pair is gone together)', from: fullWith((r) => { delete r.opened; }), change: (r) => { delete r.myEpoch; delete r.rowSecret; } },
  { rule: 'opened true without myEpoch', from: () => copy(FRESH) as unknown as Loose, change: (r) => { r.opened = true; } },
  { rule: 'recvEpoch that is not 16 bytes of hex', change: (r) => { r.recvEpoch = '07'.repeat(17); } },
  { rule: 'takes that is not a whole number', change: (r) => { r.takes = 1.5; } },
  { rule: 'era below zero', change: (r) => { r.era = -1; } },
  // the one marker entry
  { rule: 'two marker entries', change: (r) => { outOf(r).push(copy(markerOf(r))); } },
  { rule: 'a marker entry whose seq is a number', change: (r) => { markerOf(r).seq = '3'; } },
  { rule: 'a marker entry with a payload', change: (r) => { markerOf(r).inner = 'abcd'; } },
  { rule: 'a marker flag that is not true', change: (r) => { updateOf(r).marker = false; } },
  { rule: 'an update whose seq is not a decimal', change: (r) => { updateOf(r).seq = 'marker'; } },
  // an update carries a payload
  { rule: 'an update entry with an empty inner', change: (r) => { updateOf(r).inner = ''; } },
  { rule: 'an update entry whose inner is not hex', change: (r) => { updateOf(r).inner = 'abc'; } },
  { rule: 'a ref that is empty', change: (r) => { updateOf(r).ref = ''; } },
  { rule: 'a ref that is not text', change: (r) => { updateOf(r).ref = 5; } },
  { rule: 'a ref longer than 64 characters', from: fullWith((r) => { updateOf(r).ref = 'r'.repeat(64); }), change: (r) => { updateOf(r).ref = 'r'.repeat(65); } },
  { rule: 'dueNow that is not a boolean', change: (r) => { updateOf(r).dueNow = 1; } },
  { rule: 'refusals below zero', change: (r) => { markerOf(r).refusals = -1; } },
  { rule: 'holdUntil that is not a number', change: (r) => { updateOf(r).holdUntil = null; } },
  // a held update keeps its slot
  { rule: 'a held entry without a slot', change: (r) => { delete heldOf(r).slot; } },
  { rule: 'a held entry whose slot is one byte short', change: (r) => { heldOf(r).slot = 'ab'.repeat(79); } },
  { rule: 'a held entry whose slot is one byte long', change: (r) => { heldOf(r).slot = 'ab'.repeat(81); } },
  { rule: 'a held entry whose slot is not hex', change: (r) => { heldOf(r).slot = 'zz'.repeat(80); } },
  { rule: 'a held entry whose cut is not a boolean', change: (r) => { heldOf(r).cut = 'yes'; } },
  // the restore report owed
  { rule: 'restoredOwed 0', change: (r) => { r.restoredOwed = 0; } },
  { rule: 'restoredOwed that is not a whole number', change: (r) => { r.restoredOwed = 1.5; } },
  { rule: 'restoredOwed below zero', change: (r) => { r.restoredOwed = -1; } },
  { rule: 'restoredOwed that is a boolean (an older shape)', change: (r) => { r.restoredOwed = true; } },
  // answered entries are exactly { epoch, at }
  { rule: 'an answered entry without its time', change: (r) => { delete answeredOf(r)[0].at; } },
  { rule: 'an answered entry without its epoch', change: (r) => { delete answeredOf(r)[0].epoch; } },
  { rule: 'an answered entry whose epoch is not 16 bytes of hex', change: (r) => { answeredOf(r)[0].epoch = 'c3'.repeat(15); } },
  { rule: 'an answered entry whose time is not a number', change: (r) => { answeredOf(r)[0].at = '30'; } },
  { rule: 'an answered entry that is a bare time (an older shape)', change: (r) => { answeredOf(r)[0] = 30 as unknown as Loose; } },
  { rule: 'answered that is not a list', change: (r) => { r.answered = {}; } },
  // the rolling-day lists are bounded: 256 entries open, 257 do not
  { rule: 'takesAt longer than 256', from: fullWith((r) => { r.takesAt = Array.from({ length: 256 }, (_, i) => i); }), change: (r) => { (r.takesAt as number[]).push(256); } },
  { rule: 'answered longer than 256', from: fullWith((r) => { r.answered = Array.from({ length: 256 }, () => ({ ...ANSWER })); }), change: (r) => { answeredOf(r).push({ ...ANSWER }); } },
  { rule: 'takesAt that holds something other than a time', change: (r) => { (r.takesAt as unknown[])[0] = '10'; } },
  { rule: 'takesAt that is not a list', change: (r) => { r.takesAt = 10; } },
  // the other fields the row gained
  { rule: 'proofOwed that is not 16 bytes of hex', change: (r) => { r.proofOwed = 'e4'.repeat(15); } },
  { rule: 'ackSeq that is not a decimal', change: (r) => { r.ackSeq = '04'; } },
  { rule: 'peerAckSeq that is not a decimal', change: (r) => { r.peerAckSeq = 6; } },
  { rule: 'peerHas that is not a decimal', change: (r) => { r.peerHas = '-1'; } },
  { rule: 'ackAnswer that is not 32 bytes', change: (r) => { r.ackAnswer = 'd2'.repeat(31); } },
  { rule: 'ackAnswer that is not hex', change: (r) => { r.ackAnswer = 'zz'.repeat(32); } },
  { rule: 'opened that is not a boolean', change: (r) => { r.opened = 1; } },
  { rule: 'posOwed that is not a boolean', change: (r) => { r.posOwed = 'yes'; } },
  { rule: 'relinkOwed that is not a boolean', change: (r) => { r.relinkOwed = 0; } },
  { rule: 'proved that is not a boolean', change: (r) => { r.proved = 'true'; } },
  // updates used and not yet handed to their feature; the epochs this row has answered
  { rule: 'inbox that is not a list', change: (r) => { r.inbox = {}; } },
  { rule: 'inbox that is an empty list', change: (r) => { r.inbox = []; } },
  { rule: 'an inbox entry without its era', change: (r) => { delete (r.inbox as Loose[])[0].era; } },
  { rule: 'an inbox entry whose era is not a whole number', change: (r) => { (r.inbox as Loose[])[0].era = 1.5; } },
  { rule: 'an inbox entry whose slot is one byte short', change: (r) => { (r.inbox as Loose[])[0].slot = 'cd'.repeat(79); } },
  { rule: 'inbox longer than its bound', from: fullWith((r) => { r.inbox = Array.from({ length: 64 }, () => ({ seq: '6', g: 1, feature: 'know', body: 'ff', slot: 'cd'.repeat(80), era: 3 })); }), change: (r) => { (r.inbox as Loose[]).push({ seq: '6', g: 1, feature: 'know', body: 'ff', slot: 'cd'.repeat(80), era: 3 }); } },
  { rule: 'answeredOnce that is not a list', change: (r) => { r.answeredOnce = 'c3'; } },
  { rule: 'answeredOnce that holds something other than an epoch', change: (r) => { (r.answeredOnce as unknown[])[0] = 'c3'.repeat(15); } },
  { rule: 'answeredOnce longer than its bound', from: fullWith((r) => { r.answeredOnce = Array.from({ length: 128 }, () => 'c3'.repeat(16)); }), change: (r) => { (r.answeredOnce as string[]).push('c3'.repeat(16)); } },
  { rule: 'ackedOwed that is not a list', change: (r) => { r.ackedOwed = 'ref-1'; } },
  { rule: 'ackedOwed that is an empty list', change: (r) => { r.ackedOwed = []; } },
  { rule: 'ackedOwed that holds an empty ref', change: (r) => { (r.ackedOwed as unknown[])[0] = ''; } },
  { rule: 'ackedOwed that holds something other than text', change: (r) => { (r.ackedOwed as unknown[])[0] = 7; } },
  { rule: 'ackedOwed longer than its bound', from: fullWith((r) => { r.ackedOwed = Array.from({ length: 256 }, (_, i) => `ref-${i}`); }), change: (r) => { (r.ackedOwed as string[]).push('one more'); } },
  // the fields a row always had
  { rule: 'a row without one of its required fields', change: (r) => { delete r.ended; } },
  { rule: 'nextSeq that is not a decimal', change: (r) => { r.nextSeq = '09'; } },
  { rule: 'recvHighest that is not a decimal', change: (r) => { r.recvHighest = 7; } },
  { rule: 'ended that is not a boolean', change: (r) => { r.ended = 'no'; } },
  { rule: 'ackOwedAt that is neither null nor a time', change: (r) => { r.ackOwedAt = '50'; } },
  { rule: 'out that is not a list', change: (r) => { r.out = {}; } },
  { rule: 'held that is not a list', change: (r) => { r.held = {}; } },
  { rule: 'a queued entry without one of its required fields', change: (r) => { delete updateOf(r).mailboxAck; } },
  { rule: 'a queued entry whose breakKind is not a boolean', change: (r) => { updateOf(r).breakKind = 0; } },
  { rule: 'a queued entry whose sentAt is not a time', change: (r) => { updateOf(r).sentAt = null; } },
  { rule: 'a queued entry whose lastDepositAt is not a time', change: (r) => { updateOf(r).lastDepositAt = '43'; } },
  { rule: 'a queued entry whose mailboxAck is not a boolean', change: (r) => { updateOf(r).mailboxAck = 1; } },
  { rule: 'a held entry whose seq is not a decimal', change: (r) => { heldOf(r).seq = 'x'; } },
  { rule: 'a held entry whose break counter is not a whole number', change: (r) => { heldOf(r).g = 1.5; } },
  { rule: 'a held entry whose feature is not text', change: (r) => { heldOf(r).feature = 5; } },
  { rule: 'a held entry whose body is not hex', change: (r) => { heldOf(r).body = 'zz'; } },
  // what a take owes: the taken marker's break counter (a count, zero included) and a relink flag's end (set or absent)
  { rule: 'gOwed below zero (a counter of zero is owed like any other)', from: fullWith((r) => { r.gOwed = 0; }), change: (r) => { r.gOwed = -1; } },
  { rule: 'gOwed that is not a whole number', change: (r) => { r.gOwed = 1.5; } },
  { rule: 'gOwed that is text', change: (r) => { r.gOwed = '4'; } },
  { rule: 'gOwed that is a boolean', change: (r) => { r.gOwed = true; } },
  { rule: 'gOwed that is null', change: (r) => { r.gOwed = null; } },
  { rule: 'relinkEndOwed that is false (it is set or absent)', change: (r) => { r.relinkEndOwed = false; } },
  { rule: 'relinkEndOwed that is not a boolean', change: (r) => { r.relinkEndOwed = 1; } },
  { rule: 'a taken marker\'s counter owed by a row that took nothing', from: () => ({ ...(copy(FRESH) as unknown as Loose), myEpoch: 'a1'.repeat(16), rowSecret: '5c'.repeat(16) }), change: (r) => { r.gOwed = 4; } },
  { rule: 'a relink flag\'s end owed by a row that took nothing', from: () => ({ ...(copy(FRESH) as unknown as Loose), myEpoch: 'a1'.repeat(16), rowSecret: '5c'.repeat(16) }), change: (r) => { r.relinkEndOwed = true; } },
  // the reset report owed: set or absent, and a fresh row that took nothing may carry it (the row a reset writes)
  { rule: 'resetOwed 0 (it marks a reset, or is absent)', from: () => ({ ...(copy(FRESH) as unknown as Loose), resetOwed: 3 }), change: (r) => { r.resetOwed = 0; } },
  { rule: 'resetOwed that is not a whole number', change: (r) => { r.resetOwed = 1.5; } },
  { rule: 'resetOwed that is a boolean (an older shape)', change: (r) => { r.resetOwed = true; } },
];

/** The keys a parser allows, read from its own text: a field it gains must be added to the full row above. */
function allowedIn(fn: string): string[] {
  const m = new RegExp(`function ${fn}\\([\\s\\S]*?exactKeys\\(\\w+, \\[([^\\]]*)\\]`).exec(CODE);
  assert.ok(m, `${fn}: its allowed keys are not where this test reads them`);
  return m[1].split(',').map((k) => k.trim().replace(/^'|'$/g, '')).sort();
}

test('S20 the row PARSER, rule by rule: a full row round-trips unchanged; each one change below leaves a stored row that no longer opens, and a write of it is refused', async () => {
  const s = sealedSide(OWNER);
  const seal = sealerFor(OWNER);
  const tag = await peerTagFor(OWNER)(PEER);
  const rk = `${P.row}${tag}:${KEY1}`, aad = `carrier-row:${OWNER}:${P.gen}:${tag}:${KEY1}`;
  // the full row names every field the parsers allow
  assert.deepEqual(Object.keys(FULL).sort(), allowedIn('parseState'));
  assert.deepEqual([...new Set(FULL.out.flatMap((e) => Object.keys(e)))].sort(), allowedIn('parseOut'));
  assert.deepEqual(Object.keys(FULL.held[0]).sort(), allowedIn('parseHeld'));
  await s.store.putRow(ROW, FULL);
  assert.deepEqual(await s.store.getRow(ROW), FULL, 'the full row round-trips unchanged');
  /** Seals `st` as ROW's value under ROW's own key and AAD, as the store would, but with no check of the state: the parser on READ is what answers. */
  const plant = async (st: unknown, v = 2) => { const blob = await seal.seal(aad, { v, id: ROW, state: st }); s.kv.map.set(rk, blob); return blob; };
  const UNREADABLE = Symbol('unreadable');
  const read = () => s.store.getRow(ROW).then((v): unknown => v, (e: unknown) => { if (e instanceof CarrierRowUnreadableError && e.row === ROW) return UNREADABLE; throw e; });
  const refused = (p: Promise<void>) => p.then(() => false, (e: unknown) => /refusing to store a malformed row/.test((e as Error).message));
  const wrong: string[] = [];
  for (const c of PARSER_CASES) {
    const from = c.from ? c.from() : full();
    await plant(from);
    if (!isDeepStrictEqual(await read(), from)) { wrong.push(`${c.rule}: the row it starts from does not open`); continue; }
    const bad = copy(from);
    c.change(bad);
    const blob = await plant(bad);
    if ((await read()) !== UNREADABLE) wrong.push(`${c.rule}: the stored row still opens`);
    if ((await s.store.rows()).includes(ROW) || (await s.store.rowsOf!(PEER)).includes(ROW)) wrong.push(`${c.rule}: the stored row is listed`);
    // never written over, like any row that cannot be opened
    const over = await s.store.putRow(ROW, FULL).then(() => 'written', (e: unknown) => (e instanceof CarrierRowUnreadableError ? 'refused' : String(e)));
    if (over !== 'refused' || s.kv.map.get(rk) !== blob) wrong.push(`${c.rule}: the stored row was written over (${over})`);
    // a WRITE of that state is refused before anything is stored, alone or in a batch
    const w = sealedSide(OWNER);
    const st = bad as unknown as PeerState;
    if (!(await refused(w.store.putRow(ROW, st))) || !(await refused(w.store.putRow(ROW, st, 0))) || !(await refused(w.store.putRows!([{ row: ROW2, state: FULL, dueAt: 0 }, { row: ROW, state: st, dueAt: 0 }]))) || w.kv.map.size !== 0) {
      wrong.push(`${c.rule}: a write of it is not refused`);
    }
  }
  assert.deepEqual(wrong, []);
  // the value's version: a row written in an older shape's version never opens, whatever its state
  await plant(full());
  assert.deepEqual(await read(), full());
  await plant(full(), 1);
  assert.equal(await read(), UNREADABLE, 'a row value of another version does not open');
});

test('S21 a row holds its own epoch and secret: the carrier\'s first send stores both in the row and under no other key; after resetRow the next send draws new ones', async () => {
  const s = sealedSide(OWNER);
  const pair = new Uint8Array(32).fill(9);
  const row = carrierRowId(PEER, pairKeyId(pair));
  const carrier = createUpdateCarrier({
    me: OWNER, keys: async () => ({ current: { key: pair, passId: 'pass1' }, others: [] }), transport: { storedSize: testStoredSize, depositBatch: async (cells) => cells.map((c) => ({ peer: c.peer, mailboxAck: true })) },
    store: s.store, device: s.device, repairs: s.repairs, gOf: async () => 0, now: () => 1_000,
  });
  const send = () => carrier.send({ peer: PEER, kind: 'update', feature: 'know', body: new Uint8Array([1]) });
  await send();
  const first = (await s.store.getRow(row))!;
  assert.match(first.myEpoch ?? '', /^[0-9a-f]{32}$/);
  assert.match(first.rowSecret ?? '', /^[0-9a-f]{32}$/);
  for (const [k, v] of s.kv.map) {
    assert.ok(CARRIER_STORE_KEY_FAMILIES.some((f) => k.startsWith(f)) && !k.startsWith('carrier_epoch:'), `a key outside the named families: ${k}`);
    assert.ok(!v.includes(first.myEpoch!) && !v.includes(first.rowSecret!), `readable in a stored value: ${k}`);
  }
  await send();
  assert.equal((await s.store.getRow(row))!.myEpoch, first.myEpoch, 'an epoch never changes while its row lives');
  assert.equal(await s.resetRow(row), 'reset');
  assert.equal(await s.store.getRow(row), undefined);
  await send();
  const second = (await s.store.getRow(row))!;
  assert.match(second.myEpoch ?? '', /^[0-9a-f]{32}$/);
  assert.notEqual(second.myEpoch, first.myEpoch, 'a new row draws a new epoch');
  assert.notEqual(second.rowSecret, first.rowSecret, 'and a new secret');
  assert.equal(second.nextSeq, '2', 'and numbers from the start, under that new epoch');
});
