// One contact's latch row is damaged for good. What happens to everybody else's Know lines?
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import { initSessionKey, lockSession, storeKey, setActiveFingerprint, getContactByFingerprint, addContact, updateContact, issueGatePass, setOutboundGatePass, blockLatchPortsFor } from '@/lib/identity/client-store';
import { applyVisibility } from '@/lib/contacts/contact-visibility';
import { createKnowFill, type KnowFillCarrier } from './know-fill';
import { knowAdmitted, knowShown } from './know-wiring';

let me: HybridRecipient; let bob: HybridRecipient; let carol: HybridRecipient; let dave: HybridRecipient;
before(async () => { [me, bob, carol, dave] = await Promise.all([mintHybridRecipient(), mintHybridRecipient(), mintHybridRecipient(), mintHybridRecipient()]); });
beforeEach(async () => {
  lockSession(); (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass'); await storeKey(me.fingerprint, me.privateKeyArmored, me.passphrase); await setActiveFingerprint(me.fingerprint);
  let n = 0;
  for (const p of [bob, carol, dave]) {
    await addContact(me.fingerprint, { name: `P${n}`, email: '', fingerprint: p.fingerprint, public_key: p.publicKeyArmored, pq_kem_public_key: p.pqKemPublicKey, pq_sig_public_key: p.pqSigPublicKey, trust_level: 'unverified' } as never);
    await issueGatePass(me.fingerprint, p.fingerprint);
    const h = (++n).toString(16).padStart(2, '0');
    await setOutboundGatePass(me.fingerprint, { peer: p.fingerprint, passId: h.repeat(16), pass: 'cd'.repeat(32), peerMailboxId: `mbx2_${h.repeat(32)}`, seq: 1 }, async () => false);
    const r = (await getContactByFingerprint(me.fingerprint, p.fingerprint))!;
    await updateContact(r.id, { metadata: applyVisibility(r.metadata, true) } as never);
  }
});
const ROWLESS = Symbol('no value');
async function damage(p: HybridRecipient, side: 'local' | 'remote', bad: unknown = 'damaged') {
  const { pairIdFor, latch } = blockLatchPortsFor(me.fingerprint);
  const pair = await pairIdFor(p.fingerprint);
  await latch.setLatched(pair, side); // a real row first, so the key below is the real one
  const key = `beacon_latch:${me.fingerprint}:${side}:${pair}`;
  const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty', 5); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  const had = await new Promise<{ value?: unknown } | undefined>((res, rej) => { const q = db.transaction('settings').objectStore('settings').get(key); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
  assert.equal(typeof had?.value, 'string', 'CONTROL: the real latch row is at this key');
  await new Promise<void>((res, rej) => { const q = db.transaction('settings', 'readwrite').objectStore('settings').put(bad === ROWLESS ? { key } : { key, value: bad }); q.onsuccess = () => res(); q.onerror = () => rej(q.error); });
  db.close();
}
const carrier: KnowFillCarrier = { async send() { return { seq: BigInt(1) }; }, onDeliver() {}, onRowReset() {}, onPhoneAcked() {} };
const rig = () => { const runs = { own: 0 }; const told: string[] = []; return { runs, told, fill: createKnowFill(me.fingerprint, carrier, { pause: async () => {}, onRead: (k) => { if (k === 'own') runs.own += 1; }, onLatchUnreadable: (peer) => { told.push(peer); } }) }; };

test('CONTROL: three contacts, no damage: three viewers, three plans', async () => {
  const { fill, runs } = rig();
  assert.equal((await fill.book()).filter(knowAdmitted).length, 3);
  await fill.filler.nudge({ kind: 'shown' });
  assert.ok(runs.own >= 3, String(runs.own));
});
for (const side of ['local', 'remote'] as const) {
  test(`DAMAGED ${side}: Bob's latch can't be read; Carol and Dave are still planned for, Bob is shown to nobody`, async () => {
    await damage(bob, side);
    const { fill, runs } = rig();
    const said = await fill.filler.nudge({ kind: 'shown' }).then(() => 'ran', (e: Error) => `threw: ${e.message}`);
    const repaired = await fill.filler.repair().then(() => 'ran', (e: Error) => `threw: ${e.message}`);
    assert.deepEqual({ said, repaired }, { said: 'ran', repaired: 'ran' });
    assert.ok(runs.own >= 2, `plans: ${runs.own}`);
    const b = await fill.book();
    assert.deepEqual(b.filter(knowAdmitted).map((e) => e.peer).sort(), [carol.fingerprint, dave.fingerprint].sort());
    assert.equal(knowShown(b.find((e) => e.peer === bob.fingerprint)), false);
  });
}

test('DAMAGED told and kept: the owner is told whose latch can\'t be read, and the damaged row stays where it is', async () => {
  await damage(bob, 'remote');
  const { fill, told } = rig();
  await fill.filler.nudge({ kind: 'shown' });
  assert.ok(told.includes(bob.fingerprint), 'the owner is told');
  assert.ok(!told.includes(carol.fingerprint) && !told.includes(dave.fingerprint), 'only that person');
  const { pairIdFor } = blockLatchPortsFor(me.fingerprint);
  const key = `beacon_latch:${me.fingerprint}:remote:${await pairIdFor(bob.fingerprint)}`;
  const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty', 5); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  const row = await new Promise<{ value?: unknown } | undefined>((res, rej) => { const q = db.transaction('settings').objectStore('settings').get(key); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
  db.close();
  assert.equal(row?.value, 'damaged', 'nothing deleted or rewrote the row');
});

test('STORE FAULT on one latch is not damage: the whole book read fails and nobody is told', async () => {
  const { pairIdFor } = blockLatchPortsFor(me.fingerprint);
  const pair = await pairIdFor(bob.fingerprint);
  const { fill, told } = rig();
  assert.equal((await fill.book()).filter(knowAdmitted).length, 3, 'CONTROL: the book reads before the fault');
  const get = IDBObjectStore.prototype.get;
  IDBObjectStore.prototype.get = function (this: IDBObjectStore, q: IDBValidKey | IDBKeyRange) {
    if (typeof q === 'string' && q.startsWith(`beacon_latch:${me.fingerprint}:`) && q.endsWith(`:${pair}`)) throw new DOMException('the store failed', 'UnknownError');
    return get.call(this, q);
  } as typeof get;
  try {
    const read = await fill.book().then(() => 'read', (e: Error) => `threw: ${e.message}`);
    assert.match(read, /^threw/, 'a store fault on one latch fails the whole book');
    assert.deepEqual(told, [], 'a store fault is not a damaged row: nobody is told');
  } finally { IDBObjectStore.prototype.get = get; }
});

for (const [tag, bad] of [['a number', 7], ['null', null], ['an object', { a: 1 }], ['no value', ROWLESS]] as const) {
  test(`NOT TEXT (${tag}): a latch row that isn't text darkens only Bob; Carol and Dave are still planned for`, async () => {
    await damage(bob, 'local', bad);
    const { fill, told } = rig();
    const said = await fill.filler.nudge({ kind: 'shown' }).then(() => 'ran', (e: Error) => `threw: ${e.message}`);
    assert.equal(said, 'ran', 'the book read still runs');
    const b = await fill.book();
    assert.deepEqual(b.filter(knowAdmitted).map((e) => e.peer).sort(), [carol.fingerprint, dave.fingerprint].sort());
    assert.equal(knowShown(b.find((e) => e.peer === bob.fingerprint)), false);
    assert.ok(told.includes(bob.fingerprint), 'the owner is told whose latch can\'t be read');
  });
}
