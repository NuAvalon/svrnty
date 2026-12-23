// A saved choice can change between ANY read of the saved-choices row the untouched Admit makes and its commit. Swept over every such read. Whatever the moment, the owner's No is either
// still saved with the arrival waiting and the contact as it was (choice-changed), or it is on the contact as private. Never: the contact still pending and the saved No gone.
//
// The row is planted raw: the No is saved the normal way, copied out of the settings store and deleted, THEN the file adds the person (so the screen sees no No); the other tab's save is the
// raw copy put back, once, right after one chosen read.
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import {
  initSessionKey, lockSession, storeKey, setActiveFingerprint, enqueueGateArrival, loadGateArrivals, getContactByFingerprint, addContactFromFile, pendingVisibilitySettingKey, type GateArrival,
} from '@/lib/identity/client-store';
import { admitWithVisibility, recordPendingVisibility, pendingVisibilityFor } from './pending-visibility';
import { readKnowChoice } from './contact-visibility';

let alice: HybridRecipient; let bob: HybridRecipient;
before(async () => { [alice, bob] = await Promise.all([mintHybridRecipient(), mintHybridRecipient()]); });
const A = () => alice.fingerprint;
const arrival = (): GateArrival => ({ fingerprint: bob.fingerprint, displayName: 'Arrival', publicKeyArmored: bob.publicKeyArmored, pqKemPublicKey: bob.pqKemPublicKey, pqSigPublicKey: bob.pqSigPublicKey,
  epoch: 0, inviteNonce: 'nonce-1', mintChannel: 'in_person', arrivedAt: new Date().toISOString(), direction: 'inbound_joiner' });
beforeEach(async () => {
  lockSession(); (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass'); await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase); await setActiveFingerprint(alice.fingerprint); await enqueueGateArrival(A(), arrival());
});
const file = () => addContactFromFile(A(), { name: 'Bob', email: '', fingerprint: bob.fingerprint, public_key: bob.publicKeyArmored, pq_kem_public_key: bob.pqKemPublicKey, pq_sig_public_key: bob.pqSigPublicKey, trust_level: 'known', epoch: 0, version: 0 } as never);
const choice = async () => readKnowChoice((await getContactByFingerprint(A(), bob.fingerprint))?.metadata);

const rawDb = () => new Promise<IDBDatabase>((ok, no) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
async function rawRow(op: 'take' | 'put' | 'delete', key: string, row?: unknown): Promise<unknown> {
  const db = await rawDb();
  try {
    return await new Promise((ok, no) => {
      const tx = db.transaction('settings', op === 'take' ? 'readonly' : 'readwrite'); const st = tx.objectStore('settings'); let out: unknown;
      if (op === 'take') { const g = st.get(key); g.onsuccess = () => { out = g.result; }; } else if (op === 'put') st.put(row); else st.delete(key);
      tx.oncomplete = () => ok(out); tx.onerror = () => no(tx.error);
    });
  } finally { db.close(); }
}

// ONE chosen read of the settings store (the nth) is held; the other tab's change lands, then the read's answer is handed back as it was before the change.
async function holdSettingsRead(nth: number, here: () => Promise<unknown>, there: () => Promise<unknown>) {
  const g = globalThis as unknown as Record<string, { prototype: Record<string, unknown> }>;
  let reads = 0; let started = false; let other = 'never started'; const undo: Array<() => void> = [];
  for (const [cls, names] of [['IDBObjectStore', ['get', 'getAll']], ['IDBIndex', ['get', 'getAll']]] as const) for (const n of names) {
    const proto = g[cls].prototype; const real = proto[n] as (...a: unknown[]) => IDBRequest; undo.push(() => { proto[n] = real; });
    proto[n] = function (this: { name: string; objectStore?: { name: string; transaction: IDBTransaction }; transaction?: IDBTransaction }, ...a: unknown[]) {
      const request = real.apply(this, a); const st = this.objectStore ?? (this as unknown as { name: string; transaction: IDBTransaction });
      if (started || st.name !== 'settings' || st.transaction.mode !== 'readonly' || ++reads !== nth) return request; // a read inside a write transaction can't be held: no other tab gets in there
      started = true;
      Object.defineProperty(request, 'onsuccess', { get: () => null, set: (go: (e: Event) => void) => request.addEventListener('success', (e) => {
        void there().then(() => { other = 'done'; }, (x) => { other = 'FAILED ' + String(x); }).then(() => go.call(request, e)); }) });
      return request;
    };
  }
  try { const end = await here().then(() => 'returned', (e: unknown) => String((e as { code?: string }).code ?? e)); return { end, other }; } finally { undo.forEach((u) => u()); }
}

test('H-A the screen saw no saved No (not carried); another tab saves one after any read: never "pending" with the No gone', async () => {
  const key = pendingVisibilitySettingKey(A());
  let moments = 0; let refused = 0; let wrote = 0;
  for (let nth = 1; nth < 40; nth += 1) {
    lockSession(); (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
    await initSessionKey('session-pass'); await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase); await setActiveFingerprint(alice.fingerprint); await enqueueGateArrival(A(), arrival());
    await recordPendingVisibility(arrival(), false, 'none');
    const row = await rawRow('take', key); assert.ok(row, 'PRECONDITION the No is saved');
    await rawRow('delete', key); assert.equal(await pendingVisibilityFor(arrival()), 'none', 'PRECONDITION the screen sees none');
    await file(); assert.equal(await choice(), 'pending', 'PRECONDITION pending');
    const r = await holdSettingsRead(nth, () => admitWithVisibility(arrival(), false, { name: 'Arrival', tags: [], notes: '' }, 'off', { answered: false, kind: 'no-choice' }), () => rawRow('put', key, row));
    if (r.other === 'never started') break;
    moments += 1; assert.equal(r.other, 'done', 'PRECONDITION the other tab finished');
    const c = await choice(); const saved = await pendingVisibilityFor(arrival()); const waiting = (await loadGateArrivals(A())).length;
    const lost = c === 'pending' && saved === 'none';
    assert.equal(lost, false, `RESULT read ${nth}: the contact is pending and the saved No is gone (end=${r.end})`);
    if (r.end === 'choice-changed') { refused += 1; assert.equal(saved, 'off', 'RESULT the No stays saved'); assert.equal(waiting, 1, 'RESULT the arrival stays'); assert.equal(c, 'pending'); }
    else { wrote += 1; assert.equal(c, 'private', `RESULT read ${nth}: written, so as private`); }
  }
  assert.ok(moments > 0, 'PRECONDITION no read was held');
  assert.equal(refused, moments, `RESULT every held moment is refused (wrote ${wrote}): the compare uses the fresh row`);
});
