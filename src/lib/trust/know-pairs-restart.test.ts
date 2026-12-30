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
import { KNOW_SLOT_BYTES, myKnowSlot } from './know-slot';
import { encodeKnowTable } from './know-tables';
import { KNOW_FULL_FEATURE, KNOW_WIRED_TABLE_PLACES } from './know-wiring';

let alice: HybridRecipient; let bob: HybridRecipient; let carol: HybridRecipient;
before(async () => { [alice, bob, carol] = await Promise.all([mintHybridRecipient(), mintHybridRecipient(), mintHybridRecipient()]); });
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
function run(atSend: () => void = () => {}) {
  const handlers = new Map<string, (msg: CarrierIncoming) => Promise<void>>();
  let sent = 0;
  const carrier: KnowFillCarrier = {
    async send() { atSend(); sent += 1; return { seq: BigInt(sent) }; },
    onDeliver(feature, h) { handlers.set(feature, h as (msg: CarrierIncoming) => Promise<void>); }, onRowReset() {}, onPhoneAcked() {},
  };
  const fill = createKnowFill(A(), carrier, { pause: async () => {} });
  const full = (peer: string, body: Uint8Array) => handlers.get(KNOW_FULL_FEATURE)!({ peer, era: 0, seq: BigInt(1), g: 0, cut: false, feature: KNOW_FULL_FEATURE, body });
  return { fill, full, sent: () => sent };
}
const K = new Uint8Array(32).fill(7);
function tableOf(from: string, to: string): Uint8Array {
  const places = new Uint8Array(KNOW_WIRED_TABLE_PLACES * KNOW_SLOT_BYTES);
  for (let i = 0; i < KNOW_WIRED_TABLE_PLACES; i++) for (const o of [0, 30]) places.set([i >> 8, i & 255], i * KNOW_SLOT_BYTES + o);
  places.set(myKnowSlot({ K, myFp: from, peerFp: to, viewerFp: A() }));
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
