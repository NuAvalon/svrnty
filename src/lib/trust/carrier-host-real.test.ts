import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import { initSessionKey, lockSession, storeKey, setActiveFingerprint, addContact, issueGatePass, setOutboundGatePass, setPairKey, isOwnerVerifiedBySession, createCarrierStorePorts } from '@/lib/identity/client-store';
import { createCarrierHost } from './carrier-host';
import type { CarrierLocks } from '../carrier/carrier-runtime';
import { testStoredSize } from '@/lib/carrier/carrier-size-test-kit';

let alice: HybridRecipient, bob: HybridRecipient, other: HybridRecipient;
before(async () => { [alice, bob, other] = await Promise.all([mintHybridRecipient(), mintHybridRecipient(), mintHybridRecipient()]); });
const A = () => alice.fingerprint;
const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));
const body = (p: HybridRecipient, name: string) => ({ name, email: '', fingerprint: p.fingerprint, public_key: p.publicKeyArmored, pq_kem_public_key: p.pqKemPublicKey, pq_sig_public_key: p.pqSigPublicKey, trust_level: 'known' });
beforeEach(async () => {
  lockSession(); (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass'); await storeKey(A(), alice.privateKeyArmored, alice.passphrase); await setActiveFingerprint(A());
  await addContact(A(), body(bob, 'Bob') as never); const p = await issueGatePass(A(), bob.fingerprint) as unknown as { passId?: string };
  await setOutboundGatePass(A(), { peer: bob.fingerprint, passId: '01'.repeat(16), pass: 'cd'.repeat(32), peerMailboxId: `mbx2_${'01'.repeat(32)}`, seq: 1 }, async () => false);
  await setPairKey(A(), bob.fingerprint, 'ab'.repeat(32)); void p;
});
function locks(): { l: CarrierLocks; held: Set<string> } {
  const held = new Set<string>();
  return { held, l: { async request(name, { signal }, cb) { while (held.has(name)) { if (signal.aborted) throw new Error('aborted'); await wait(2); } held.add(name); try { await cb(); } finally { held.delete(name); } } } };
}
function host() {
  const k = locks(); const cells: string[] = []; let gate: Promise<void> | null = null;
  const h = createCarrierHost({ locks: k.l, now: () => Date.now(), schedule: (fn, ms) => { const t = setTimeout(fn, ms); return () => clearTimeout(t); },
    gOf: () => async () => { if (gate) await gate; return 0; },
    transportFor: () => ({ storedSize: testStoredSize, async depositBatch(cs: { peer: string }[]) { return cs.map((c) => { cells.push(c.peer); return { peer: c.peer, mailboxAck: true, holdUntil: Date.now() + 1e9 }; }); } }) as never });
  return { h, k, cells, hold(p: Promise<void>) { gate = p; } };
}
const until = async (f: () => unknown) => { for (let i = 0; i < 400; i++) { if (f()) return; await wait(10); } throw new Error('never'); };
const rows = async () => (await createCarrierStorePorts(A()).store.rows()).length;

test('HR1 the REAL parts, by the real unlock notice: built, started, a hello leaves; a kept carrier is dead after the lock', async () => {
  const x = host();
  try {
  lockSession(); await initSessionKey('session-pass');
  assert.equal(isOwnerVerifiedBySession(A()), true);
  await until(() => x.h.current());
  const c = x.h.current()!; assert.equal(c.owner, A());
  await c.carrier.announce(bob.fingerprint, Date.now());
  assert.ok(x.cells.length >= 1 && (await rows()) === 1);
  lockSession(); assert.equal(x.h.current(), null);
  await assert.rejects(async () => c.carrier.announce(bob.fingerprint, Date.now()), /stopped/);
  } finally { x.h.dispose(); }
});
const state = async () => { const st = createCarrierStorePorts(A()).store; const out: string[] = []; for (const id of await st.rows()) { const r = await st.getRow(id); out.push(JSON.stringify({ next: r!.nextSeq, out: r!.out.length })); } return out.join(); };
for (const end of ['switch', 'none'] as const) test(`HR2 ${end}: a send in flight when the run ends`, async () => {
  const x = host();
  try {
    lockSession(); await initSessionKey('session-pass'); await until(() => x.h.current()); await wait(60);
    const before = await state(); const lock = `svrnty-carrier:${A()}`;
    const c = x.h.current()!; let settled = false;
    const call = c.carrier.send({ peer: bob.fingerprint, kind: 'update', feature: 'know', body: new Uint8Array(8) } as never).then(() => 'done', (e: Error) => 'refused: ' + e.message).finally(() => { settled = true; });
    let lockHeld = true, inFlight = true;
    if (end === 'switch') { const sw = setActiveFingerprint(other.fingerprint); inFlight = !settled; await Promise.resolve(); await sw; }
    const how = await Promise.race([call, wait(3000).then(() => 'hangs')]); lockHeld = x.k.held.has(lock); await wait(60);
    const after = await state();
    console.log('# HR2', JSON.stringify({ end, how, inFlight, lockHeld, before, after }));
    if (end === 'none') { assert.equal(how, 'done'); assert.notEqual(after, before, 'CONTROL: an ordinary send writes the row'); }
    else assert.equal(after, before, 'the ended run wrote its old owner\'s row');
  } finally { x.h.dispose(); lockSession(); }
});
setTimeout(() => process.exit(99), 40_000).unref(); // never holds a runner slot
