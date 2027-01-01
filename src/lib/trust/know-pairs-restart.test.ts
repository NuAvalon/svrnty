// The lines after a restart, on the real store: tables received before the lock give the lines again after the unlock, before anything is sent. fake-indexeddb is a
// test double: real-browser behaviour is not measured here.
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import type { CarrierIncoming } from '@/lib/carrier/update-carrier';
import { initSessionKey, lockSession, storeKey, setActiveFingerprint, getContactByFingerprint, addContact, updateContact, issueGatePass, setOutboundGatePass, setPairKey } from '@/lib/identity/client-store';
import { applyVisibility } from '@/lib/contacts/contact-visibility';
import { createKnowFill, type KnowFillCarrier } from './know-fill';
import { createKnowFiller } from './know-filler';
import { createKnowPairs } from './know-pairs';
import { knowTieChords, type KnowPairsRead } from './peer-trust-chords';
import { KNOW_SLOT_BYTES, myKnowSlot } from './know-slot';
import { encodeKnowTable, decodeKnowTable } from './know-tables';
import { KNOW_FULL_FEATURE, KNOW_WIRED_TABLE_PLACES } from './know-wiring';

let alice: HybridRecipient; let bob: HybridRecipient; let carol: HybridRecipient; let dave: HybridRecipient;
before(async () => { [alice, bob, carol, dave] = await Promise.all([1, 2, 3, 4].map(() => mintHybridRecipient())); });
const A = () => alice.fingerprint;
const NOT_LATCHED = async () => false;
beforeEach(async () => {
  lockSession(); (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass'); await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase); await setActiveFingerprint(alice.fingerprint);
});
const body = (p: HybridRecipient, name: string) => ({ name, email: '', fingerprint: p.fingerprint, public_key: p.publicKeyArmored, pq_kem_public_key: p.pqKemPublicKey, pq_sig_public_key: p.pqSigPublicKey, trust_level: 'unverified' });
let passes = 0;
async function linkedShown(p: HybridRecipient, pairKey: boolean) {
  await addContact(A(), body(p, 'P') as never);
  await issueGatePass(A(), p.fingerprint);
  const n = (++passes).toString(16).padStart(2, '0');
  await setOutboundGatePass(A(), { peer: p.fingerprint, passId: n.repeat(16), pass: 'cd'.repeat(32), peerMailboxId: `mbx2_${n.repeat(32)}`, seq: 1 }, NOT_LATCHED);
  const r = (await getContactByFingerprint(A(), p.fingerprint))!;
  await updateContact(r.id, { metadata: applyVisibility(r.metadata, true) } as never);
  if (pairKey) assert.equal(await setPairKey(A(), p.fingerprint, '11'.repeat(32)), 'stored');
}
/** One run of the app: a new fill over the same store. `atSend` is asked at every letter that leaves. */
function run(atSend: () => void = () => {}, opts: { pause?: () => Promise<void>; onPairs?: () => void } = {}) {
  const handlers = new Map<string, (msg: CarrierIncoming) => Promise<void>>();
  let sent = 0;
  const carrier: KnowFillCarrier = {
    async send() { atSend(); sent += 1; return { seq: BigInt(sent) }; },
    onDeliver(feature, h) { handlers.set(feature, h as (msg: CarrierIncoming) => Promise<void>); }, onRowReset() {}, onPhoneAcked() {},
  };
  const fill = createKnowFill(A(), carrier, { pause: async () => {}, ...opts });
  const full = (peer: string, body: Uint8Array, seq = 1) => handlers.get(KNOW_FULL_FEATURE)!({ peer, era: 0, seq: BigInt(seq), g: 0, cut: false, feature: KNOW_FULL_FEATURE, body });
  return { fill, full, sent: () => sent };
}
const K = new Uint8Array(32).fill(7);
const linesOf = (r: KnowPairsRead) => (r.state === 'unreadable' ? [] : r.value);
const decodeTable = (b: Uint8Array) => decodeKnowTable(b).places;
function tableOf(from: string, ...to: string[]): Uint8Array {
  const places = new Uint8Array(KNOW_WIRED_TABLE_PLACES * KNOW_SLOT_BYTES);
  for (let i = 0; i < KNOW_WIRED_TABLE_PLACES; i++) for (const o of [0, 30]) places.set([i >> 8, i & 255], i * KNOW_SLOT_BYTES + o);
  to.forEach((t, i) => places.set(myKnowSlot({ K, myFp: from, peerFp: t, viewerFp: A() }), i * KNOW_SLOT_BYTES));
  return encodeKnowTable({ edition: new Uint8Array(16).fill(1), places });
}

test('tables that came before the lock give the line again after the unlock, before the first letter leaves', { timeout: 120_000 }, async () => {
  const b = bob.fingerprint, c = carol.fingerprint;
  await linkedShown(bob, true); await linkedShown(carol, true);
  const one = run();
  await one.fill.filler.repair();
  await one.full(b, tableOf(b, c)); await one.full(c, tableOf(c, b));
  const line = [[b, c].sort()];
  assert.deepEqual(one.fill.pairs.read(), { state: 'ok', value: line }, 'CONTROL: the line is there before the lock');
  one.fill.pairs.end(); lockSession(); await initSessionKey('session-pass');
  // Carol is hidden meanwhile, so the next repair has something to send. The received tables stay as they were.
  const row = (await getContactByFingerprint(A(), c))!;
  await updateContact(row.id, { metadata: applyVisibility(row.metadata, false) } as never);
  const atSend: string[] = [];
  const two = run(() => { atSend.push(two.fill.pairs.read().state); });
  assert.equal(two.fill.pairs.read().state, 'unreadable', 'CONTROL: a new run starts without');
  await two.fill.filler.repair();
  assert.deepEqual(two.fill.pairs.read(), { state: 'ok', value: line });
  assert.ok(atSend.length > 0, 'CONTROL: the repair sent something');
  assert.ok(atSend.every((s) => s === 'ok'), 'no letter left before the lines were there');
});

test('the book cannot be read at the unlock: the repair fails as before, and a look brings the lines once it can', { timeout: 120_000 }, async () => {
  const calls: string[] = [];
  let bad = true;
  const f = createKnowFiller({
    sender: { run: async () => ({ waiting: false }) as never },
    receiver: { openKnowRow: async () => 'open', forgetKnowPeer: async () => {}, askForEmptyKnowRows: async () => {} } as never,
    pairs: createKnowPairs({ fillTies: async (peers) => { calls.push(peers.join()); return []; }, pause: async () => {}, now: () => 1, changed: () => {} }),
    unlocked: () => true, viewers: async () => { if (bad) throw new Error('book'); return ['p']; }, latched: async () => false, forgetRow: async () => {}, pause: async () => {},
  } as never);
  await assert.rejects(f.repair(), /book/);
  bad = false;
  await f.look();
  assert.deepEqual(calls, ['p']);
});

test('during the pass: a line shows as soon as both tables are in, goes when a letter takes it away, and does not come back', { timeout: 120_000 }, async () => {
  const all = [bob, carol, dave]; const ids = all.map((p) => p.fingerprint);
  for (const p of all) await linkedShown(p, true);
  const one = run();
  await one.fill.filler.repair();
  for (const a of ids) await one.full(a, tableOf(a, ...ids.filter((b) => b !== a)));
  assert.equal(linesOf(one.fill.pairs.read()).length, 3, 'CONTROL: everybody knows everybody');
  one.fill.pairs.end(); lockSession(); await initSessionKey('session-pass');

  const has = (r: KnowPairsRead, x: string, y: string) => linesOf(r).some(([p, q]) => (p === x && q === y) || (p === y && q === x));
  let pauses = 0; let taken: string[] | null = null; let back = false; let early = 0;
  const seen: KnowPairsRead[] = [];
  const two = run(() => {}, {
    onPairs: () => seen.push(two.fill.pairs.read()),
    pause: async () => {
      const now = two.fill.pairs.read();
      if (++pauses !== 2 || now.state !== 'reading') return; // two people are in, the third is not
      early = now.value.length;
      taken = [...now.value[0]];
      await two.full(taken[0], tableOf(taken[0], ...ids.filter((b) => b !== taken![0] && b !== taken![1])), 2);
      back = has(two.fill.pairs.read(), taken[0], taken[1]);
    },
  });
  await two.fill.filler.repair();
  assert.equal(early, 1, 'the first line is there while the third person is still unread');
  assert.equal(back, false, 'gone with the letter');
  const end = two.fill.pairs.read();
  assert.equal(end.state, 'ok');
  assert.equal(has(end, taken![0], taken![1]), false, 'the stored table did not bring it back');
  assert.equal(linesOf(end).length, 2, 'the other two lines are there');
  assert.ok(seen.some((r) => r.state === 'reading'), 'CONTROL: the pass was told');
});

test('no picture on the way draws a line to somebody blocked, hidden, unanswered, pending or unknown', () => {
  let seed = 11;
  const pick = (n: number) => (seed = (seed * 48271) % 2147483647) % n;
  const id = (i: number) => (i + 1).toString(16).padStart(2, '0').repeat(32);
  let lines = 0;
  for (let round = 0; round < 60; round++) {
    const N = 8;
    const kind = Array.from({ length: N }, () => (pick(2) ? 0 : 1 + pick(5)));
    const contacts = Array.from({ length: N }, (_, i) => ({
      peer_fingerprint: id(i), peer_name: `P${i}`, trusted: false, tags: [],
      per_contact_private: kind[i] === 2 ? true : kind[i] === 3 ? undefined : false,
      ...(kind[i] === 1 ? { metadata: { blocked: true } } : {}), ...(kind[i] === 4 ? { connection_status: 'pending' } : {}),
    })).filter((_, i) => kind[i] !== 5) as never[];
    const told: KnowPairsRead[] = [];
    const w: ReturnType<typeof createKnowPairs> = createKnowPairs({
      fillTies: async (peers) => { for (const p of peers) { w.ties.setTable(p, decodeTable(tableOf(p, ...peers.filter((q) => q !== p)))); told.push(w.read()); } return []; },
      pause: async () => {}, now: () => 1, changed: () => { told.push(w.read()); }, drawn: (fn) => fn(),
    });
    const ids = Array.from({ length: N }, (_, i) => id(i));
    void w.fill(ids, () => true);
    for (const read of told) {
      if (read.state === 'unreadable') continue;
      for (const { a, b } of knowTieChords(read.value, contacts)) {
        lines += 1;
        for (const x of [a, b]) assert.equal(kind[ids.indexOf(x)], 0, 'only people who may show');
      }
    }
  }
  assert.ok(lines > 100, 'CONTROL: lines were drawn');
});
