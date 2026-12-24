// src/lib/carrier/carrier-store.test.ts
// The SEALED carrier store: the persistence behind the carrier's CarrierStore and CarrierDeviceStore, over an in-memory KV and the same sealer shape
// client-store builds. What is pinned: every kind round-trips; a locked session refuses every call; a row that is there but cannot be opened THROWS and is
// never read as absent or written over; a row moved to another contact's key, another owner's prefix or another kind's key does not open; the keys never
// name the contact; rows() answers the carrier's own ids and skips what can't be opened; an unreadable seal count reads as exhausted, never 0; resetRow
// deletes a row AND its epoch together on the exact bytes read and never a count or a relink flag; the canary tells a wrong key from a bad row; and the
// carrier's whole suite runs over this store (CARRIER_STORE=sealed).
// Run: npx --no-install tsx --test src/lib/carrier/carrier-store.test.ts
import { before, test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { CarrierFrozenError, CarrierRowUnreadableError, CARRIER_STORE_KEY_FAMILIES, copyGeneration, createSealedCarrierStores, dropOtherGenerations, type CarrierStoreLayout } from './carrier-store';
import { memKV, otherKeys, ownerOf, peerTagFor, sealedSide, sealerFor, type SealedSide } from './carrier-store-test-fixture';
import { RekeyRequiredError } from './update-seal';
import { carrierRowId, createUpdateCarrier, type PeerState } from './update-carrier';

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
const EPOCH = new Uint8Array(16).fill(7);
/** OWNER's layout (its generation comes from its tag key, fixed for this run). */
let P!: CarrierStoreLayout;
before(async () => { P = await sealedSide(OWNER).layout(); });

const state = (over: Partial<PeerState> = {}): PeerState => ({
  nextSeq: '3', recvEpoch: '07'.repeat(16), seenEpochs: [], recvHighest: '2', held: [], ackOwedAt: null, ended: false,
  out: [{ seq: '2', inner: 'abcd', breakKind: true, sentAt: 5, lastDepositAt: 6, mailboxAck: true, holdUntil: 9, phoneAcked: false }],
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
  await s.device.setEpoch(ROW, EPOCH);
  await s.store.setRelink(PEER, 'pass1');
  const before = new Map(s.kv.map);
  s.locked.v = true;
  await assert.rejects(s.store.getRow(ROW), CarrierRowUnreadableError);
  await assert.rejects(s.store.putRow(ROW, state()));
  await assert.rejects(s.store.putRow(ROW2, state())); // even a new row: the seal refuses
  await assert.rejects(s.store.getRelink(PEER));
  await assert.rejects(s.device.getEpoch(ROW));
  await assert.rejects(s.device.setRestoredAt(1));
  await assert.rejects(s.device.get('33'.repeat(16)).then(() => s.device.set('33'.repeat(16), BigInt(1))));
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
  const carrier = createUpdateCarrier({ me: 'a', keys: async () => null, transport: { depositBatch: async () => [] }, store: s.store, device: s.device, gOf: async () => 0, now: () => 0 });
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
  // an epoch blob under a row key (another kind)
  await a.device.setEpoch(ROW, EPOCH);
  const ek = onlyKey(kv, P.epoch);
  const rk = (await kv.keys(P.row)).find((k) => k.endsWith(ek.slice(P.epoch.length)))!;
  kv.map.set(rk, kv.map.get(ek)!);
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

test('S5 resetRow deletes the row AND its epoch together, on the exact bytes read; never a count or a relink flag', async () => {
  const s = sealedSide(OWNER);
  await s.store.putRow(ROW, state());
  await s.device.setEpoch(ROW, EPOCH);
  await s.device.set('33'.repeat(16), BigInt(5));
  await s.store.setRelink(PEER, 'pass1');
  await s.store.putRow(ROW2, state());
  const mine = `${P.row}${await peerTagFor(OWNER)(PEER)}:${KEY1}`; // this contact's row, by its key (tags change every run)
  tamper(s.kv, mine);
  // raced: the row changes between the read and the swap -> nothing is deleted, not even the epoch
  const rk = [mine];
  s.kv.beforeSwap = async () => { for (const k of rk) s.kv.map.set(k, s.kv.map.get(k)! + ' '); };
  const raced = await s.resetRow(ROW);
  assert.equal(raced, 'raced');
  assert.equal((await s.kv.keys(P.epoch)).length, 1, 'a raced reset leaves the epoch');
  for (const k of rk) s.kv.map.set(k, s.kv.map.get(k)!.trimEnd());
  assert.equal(await s.resetRow(ROW), 'reset');
  assert.equal(await s.store.getRow(ROW), undefined);
  assert.equal(await s.device.getEpoch(ROW), undefined);
  assert.equal(await s.device.get('33'.repeat(16)), BigInt(5), 'counts are never deleted');
  assert.equal(await s.store.getRelink(PEER), 'pass1', 'the relink flag is never reset');
  assert.ok((await s.store.rows()).includes(ROW2), 'another contact\'s row is untouched');
  assert.equal(await s.resetRow(ROW), 'absent');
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
  const st = state({ answersAt: [1, 2], proved: true, answerOwed: false, relinkOwed: false, held: [{ seq: '5', g: 0, feature: 'know', body: 'ff' }] });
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
  assert.equal(await s.device.getEpoch(ROW), undefined);
  await s.device.setEpoch(ROW, EPOCH);
  assert.deepEqual(await s.device.getEpoch(ROW), EPOCH);
  await s.device.deleteEpoch(ROW);
  assert.equal(await s.device.getEpoch(ROW), undefined);
  assert.equal(await s.device.getRestoredAt(), null);
  await s.device.setRestoredAt(77);
  assert.equal(await s.device.getRestoredAt(), 77);
  await s.device.setRestoredAt(null);
  assert.equal(await s.device.getRestoredAt(), null);
  await s.store.deleteRow(ROW);
  assert.equal(await s.store.getRow(ROW), undefined);
});

test('S9 the keys never name the contact; rows() answers the carrier\'s own ids and skips what cannot be opened', async () => {
  const s = sealedSide(OWNER);
  await s.store.putRow(ROW, state());
  await s.store.putRow(carrierRowId(PEER, KEY2), state());
  await s.store.putRow(ROW2, state());
  await s.device.setEpoch(ROW, EPOCH);
  await s.store.setRelink(PEER, 'pass1');
  for (const k of s.kv.map.keys()) {
    assert.ok(!k.includes(PEER) && !k.includes(PEER2), `a key names a contact: ${k}`);
    assert.ok(CARRIER_STORE_KEY_FAMILIES.some((f) => k.startsWith(f)), `a key outside the named families: ${k}`);
  }
  assert.deepEqual((await s.store.rows()).sort(), [ROW, carrierRowId(PEER, KEY2), ROW2].sort());
  tamper(s.kv, (await s.kv.keys(P.row))[0]);
  assert.equal((await s.store.rows()).length, 2, 'an unreadable row is skipped, never answered');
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

// ── source pins ──────────────────────────────────────────────────────────────────────────────────────────────────────────────
test('S12 PINS: no default dependencies, no client-store import, no plaintext write path', () => {
  assert.ok(!/from '\.\.\/identity\/client-store'/.test(CODE), 'the pure module never imports client-store');
  assert.ok(/every dependency is required; there are no defaults/.test(CODE));
  // every sealed write is a swapAll that carries the not-frozen compare; a plain swap touches only the plaintext freeze key or another generation
  const swapAlls = [...CODE.matchAll(/kv\.swapAll\(\[[^\n]*/g)].map((m) => m[0]);
  assert.equal(swapAlls.length, 3, 'three swapAll sites: write(), the canary, resetRow');
  for (const call of swapAlls) assert.match(call, /await unfrozen\(\)\]\)/, `a sealed write without the freeze compare: ${call}`);
  const plainSwaps = [...CODE.matchAll(/\.swap\(/g)].length;
  assert.equal(plainSwaps, 4, 'plain swaps: freeze, thaw, and dropOtherGenerations (a generation copied into this one: its keys, then its freeze key last)');
  assert.ok(!/deleteCount|count.*next: undefined/.test(CODE), 'nothing deletes a seal count');
});

test('S13 the carrier\'s WHOLE suite passes over the sealed store (CARRIER_STORE=sealed)', { timeout: 600_000 }, () => {
  // A child of a --test run reports in the runner's own format unless NODE_TEST_CONTEXT is dropped; TAP is asked for by name.
  const env: NodeJS.ProcessEnv = { ...process.env, CARRIER_STORE: 'sealed' };
  delete env.NODE_TEST_CONTEXT;
  const r = spawnSync(process.execPath, ['--import', 'tsx', '--test', '--test-reporter=tap', join(__dirname, 'update-carrier.test.ts')], {
    cwd: join(__dirname, '..', '..', '..'), env, encoding: 'utf8', timeout: 590_000,
  });
  const n = (k: string) => Number(new RegExp(`^# ${k} (\\d+)$`, 'm').exec(r.stdout)?.[1] ?? NaN);
  assert.ok(n('tests') >= 73, `the suite ran (tests ${n('tests')})`);
  assert.equal(n('fail'), 0, r.stdout.split('\n').filter((l) => l.startsWith('not ok')).join('\n'));
  assert.equal(n('cancelled'), 0);
  assert.equal(n('pass'), n('tests'));
});

test('S14 each blob is sealed under ITS OWN key\'s AAD, and names its own id: a confused writer\'s value never opens or lists', async () => {
  const s = sealedSide(OWNER);
  const tag = await peerTagFor(OWNER)(PEER);
  const rk = `${P.row}${tag}:${KEY1}`, ek = `${P.epoch}${tag}:${KEY1}`;
  await s.store.putRow(ROW, state());
  await s.device.setEpoch(ROW, EPOCH);
  const seal = sealerFor(OWNER);
  // the AAD is the key's kind and suffix: opening under the row's own AAD works, under any other row's AAD it does not
  await seal.open(`carrier-row:${OWNER}:${P.gen}:${tag}:${KEY1}`, s.kv.map.get(rk)!);
  await assert.rejects(seal.open(`carrier-row:${OWNER}:${P.gen}:${tag}:${KEY2}`, s.kv.map.get(rk)!));
  await assert.rejects(seal.open(`carrier-epoch:${OWNER}:${P.gen}:${tag}:${KEY1}`, s.kv.map.get(rk)!));
  // a value naming ANOTHER row id, sealed under this key's correct AAD (a confused writer): unreadable, and never listed
  s.kv.map.set(rk, await seal.seal(`carrier-row:${OWNER}:${P.gen}:${tag}:${KEY1}`, { v: 1, id: ROW2, state: state() }));
  await assert.rejects(s.store.getRow(ROW), CarrierRowUnreadableError);
  assert.deepEqual(await s.store.rows(), []);
  assert.deepEqual(await s.store.rowsOf!(PEER), [], 'nor by contact');
  s.kv.map.set(ek, await seal.seal(`carrier-epoch:${OWNER}:${P.gen}:${tag}:${KEY1}`, { v: 1, id: ROW2, epoch: '07'.repeat(16) }));
  await assert.rejects(s.device.getEpoch(ROW));
});

test('S15 a lock that lands while a reset reads decides nothing (every row would look unreadable)', async () => {
  const s = sealedSide(OWNER);
  await s.store.putRow(ROW, state());
  await s.device.setEpoch(ROW, EPOCH);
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


// ── generations: the re-seal a passphrase change will need (nothing calls it yet) ──────────────────────────────────────────────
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
  await s.device.setEpoch(ROW, EPOCH);
  await s.store.setRelink(PEER2, 'stranded-pass');
  await s.device.set(RESTORE_COUNT, BigInt(12345));
  await s.repairs.noteReset(ROW, 7);
  await s.store.setLastPhoneAckAt(99);
  await s.device.setRestoredAt(55);
}
/** Everything a carrier can read, through one store. */
async function readAll(s: SealedSide) {
  return {
    rows: (await s.store.rows()).sort(),
    row: await s.store.getRow(ROW), row2: await s.store.getRow(ROW2),
    epoch: await s.device.getEpoch(ROW), relink: await s.store.getRelink(PEER2), relink1: await s.store.getRelink(PEER),
    count: await s.device.get(RESTORE_COUNT), resets: await s.repairs.resetsAt(ROW),
    ack: await s.store.getLastPhoneAckAt(), restored: await s.device.getRestoredAt(),
  };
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

test('S20 copyGeneration: EVERYTHING reads the same through the new key (restore-key counts included), the source is untouched and FROZEN, a rerun is the same', async () => {
  const { from, to } = twoGenerations();
  await fill(from);
  const before = await readAll(from);
  const r = await copyGeneration(from, to);
  assert.ok(r.copied >= 8);
  assert.deepEqual(await readAll(to), before, 'every row, epoch, relink, count, reset log, ack time and restore mark');
  assert.equal(await to.canaryOpens(), true);
  assert.deepEqual(await readAll(from), before, 'nothing was deleted from the source');
  assert.equal(await from.freezeState(), (await to.layout()).gen, 'the source is frozen for the target');
  const target = (await to.layout()).gen;
  await assert.rejects(from.store.putRow(ROW, state()), (e: unknown) => e instanceof CarrierFrozenError && e.target === target);
  await assert.rejects(from.device.set(RESTORE_COUNT, BigInt(1)), CarrierFrozenError);
  await assert.rejects(copyGeneration(from, to), /refusing to copy over a complete generation/, 'a complete target is never copied over');
  assert.deepEqual(await readAll(to), before);
});

test('S21 a copy that dies part way: the source reads everything unchanged; the target has rows and NO canary (in doubt); a rerun completes', async () => {
  const { from, to } = twoGenerations();
  await fill(from);
  const before = await readAll(from);
  const put = to._putEntry;
  let n = 0;
  to._putEntry = async (e) => { if (++n > 3) throw new Error('killed'); return put(e); };
  await assert.rejects(copyGeneration(from, to), /killed/);
  assert.deepEqual(await readAll(from), before);
  assert.ok((await to.store.rows()).length > 0 || n > 0);
  assert.equal(await to._canaryStrict(), false, 'no canary: the copy is not complete');
  assert.equal(await to.canaryOpens(), false, 'and the guard reads it as in doubt (rows, no canary)');
  to._putEntry = put;
  await copyGeneration(from, to);
  assert.deepEqual(await readAll(to), before);
  assert.equal(await to.canaryOpens(), true);
});

test('S22 a source entry that cannot be opened STOPS the copy (never skipped: a skipped relink would show Linked); no canary is written', async () => {
  const { kv, from, to } = twoGenerations();
  await fill(from);
  tamper(kv, (await kv.keys((await from.layout()).relink))[0]);
  await assert.rejects(copyGeneration(from, to), /unreadable relink row/);
  assert.equal(await to._canaryStrict(), false);
});

test('S23 the FREEZE: a write racing it loses its compare and is refused; another target is refused; thaw lets writes land again', async () => {
  const s = sealedSide(OWNER);
  await s.store.putRow(ROW, state());
  const target = 'ab'.repeat(8);
  s.kv.beforeSwap = async () => { await s.freeze(target); };
  await assert.rejects(s.store.putRow(ROW, state({ nextSeq: '7' })), (e: unknown) => e instanceof CarrierFrozenError && e.target === target);
  assert.equal((await s.store.getRow(ROW))!.nextSeq, '3', 'the racing write did not land');
  assert.equal(await s.freezeState(), target);
  await s.freeze(target); // idempotent
  await assert.rejects(s.freeze('cd'.repeat(8)), CarrierFrozenError);
  assert.equal(await s.resetRow(ROW).catch((e) => e instanceof CarrierFrozenError), true, 'a reset is a write too');
  await s.thaw();
  await s.store.putRow(ROW, state({ nextSeq: '8' }));
  assert.equal((await s.store.getRow(ROW))!.nextSeq, '8');
});

test('S24 dropOtherGenerations: refused before the copy is complete (no canary) and on a frozen source; after it, removes only the other generation', async () => {
  const { kv, from, to } = twoGenerations();
  await fill(from);
  const filled = await readAll(from);
  await assert.rejects(dropOtherGenerations(to, OWNER), /canary is not there/);
  await copyGeneration(from, to);
  await assert.rejects(dropOtherGenerations(from, OWNER), /frozen/, 'the source, frozen for the copy, never drops the target');
  const toGen = (await to.layout()).gen;
  const mineBefore = [...kv.map.keys()].filter((k) => k.includes(`:${toGen}`)).sort();
  const r = await dropOtherGenerations(to, OWNER);
  assert.ok(r.dropped >= 9, 'the old rows, epoch, relink, count, log, marks, canary and its freeze key');
  const left = [...kv.map.keys()].filter((k) => k.startsWith('carrier_')).sort();
  assert.deepEqual(left, mineBefore, 'only the target generation is left');
  assert.deepEqual(await readAll(to), filled, 'and it still reads everything');
});

test('S25 a copy rerun AFTER the switch is refused: the live target is never rolled back to the frozen source', async () => {
  const { from, to } = twoGenerations();
  await from.store.putRow(ROW, state({ nextSeq: '5' }));
  await copyGeneration(from, to);
  await to.store.putRow(ROW, state({ nextSeq: '9' })); // the new key is in use and the row moved on
  await assert.rejects(copyGeneration(from, to), /refusing to copy over a complete generation/);
  assert.equal((await to.store.getRow(ROW))!.nextSeq, '9');
});

test('S26 drop LEAVES a generation not copied into it: after an abort (source thawed and live again), its rows survive and are reported', async () => {
  const { kv, from, to } = twoGenerations();
  await from.store.putRow(ROW, state({ nextSeq: '5' }));
  await copyGeneration(from, to);
  await from.thaw(); // the switch was abandoned: the old key stays in use
  await from.store.putRow(ROW, state({ nextSeq: '7' }));
  const r = await dropOtherGenerations(to, OWNER);
  assert.equal(r.dropped, 0);
  assert.deepEqual(r.kept, [(await from.layout()).gen]);
  assert.equal((await from.store.getRow(ROW))!.nextSeq, '7', 'the live source is untouched');
  // a third generation frozen for ANOTHER target is left too
  const k = otherKeys();
  const third = sealedSide(OWNER, kv, k.aes, k.tag);
  await third.store.putRow(ROW, state());
  await third.freeze('ab'.repeat(8));
  const r2 = await dropOtherGenerations(to, OWNER);
  assert.equal(r2.dropped, 0);
  assert.equal(r2.kept.length, 2);
});

test('S27 a drop that stops part way leaves the freeze key, so a rerun finishes it', async () => {
  const { kv, from, to } = twoGenerations();
  await fill(from);
  await copyGeneration(from, to);
  const fromGen = (await from.layout()).gen;
  const swap = kv.swap.bind(kv);
  let n = 0;
  kv.swap = async (k, e, x) => { if (++n > 3) throw new Error('killed'); return swap(k, e, x); };
  await assert.rejects(dropOtherGenerations(to, OWNER), /killed/);
  kv.swap = swap;
  assert.equal(await kv.get(`carrier_freeze:${OWNER}:${fromGen}`), (await to.layout()).gen, 'the mark that it was copied into me is still there');
  const r = await dropOtherGenerations(to, OWNER);
  assert.ok(r.dropped > 0);
  assert.deepEqual([...kv.map.keys()].filter((k) => k.includes(`:${fromGen}`)), []);
});

test('S28 killed at EVERY write in turn, a drop leaves the freeze mark or nothing of that generation (never data without its mark)', async () => {
  const fullDrop = async () => {
    const g = twoGenerations();
    await fill(g.from);
    await copyGeneration(g.from, g.to);
    return g;
  };
  const probe = await fullDrop();
  const swap0 = probe.kv.swap.bind(probe.kv);
  let total = 0;
  probe.kv.swap = async (k, e, x) => { total++; return swap0(k, e, x); };
  await dropOtherGenerations(probe.to, OWNER);
  assert.ok(total >= 9);
  for (let k = 1; k <= total; k++) {
    const { kv, from, to } = await fullDrop();
    const fromGen = (await from.layout()).gen;
    const swap = kv.swap.bind(kv);
    let n = 0;
    kv.swap = async (key, e, x) => { if (++n >= k) throw new Error('killed'); return swap(key, e, x); };
    await assert.rejects(dropOtherGenerations(to, OWNER), /killed/);
    kv.swap = swap;
    const left = [...kv.map.keys()].filter((key) => key.includes(`:${fromGen}`));
    const marked = left.includes(`carrier_freeze:${OWNER}:${fromGen}`);
    assert.ok(marked || left.length === 0, `killed at write ${k}: ${left.length} keys of the old generation left without its freeze mark`);
  }
});
