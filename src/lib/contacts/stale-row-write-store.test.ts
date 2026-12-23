// A change by another tab can land between ANY read the write makes and its commit: the write must refuse (choice-changed), keep the other tab's answer, and leave the arrival waiting. Swept over every read of the contacts.
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import {
  initSessionKey, lockSession, storeKey, setActiveFingerprint, enqueueGateArrival, loadGateArrivals, getContactByFingerprint,
  addContact, updateContact, type GateArrival,
} from '@/lib/identity/client-store';
import { admitWithVisibility } from './pending-visibility';
import { readKnowChoice, applyVisibility } from './contact-visibility';

let alice: HybridRecipient; let bob: HybridRecipient;
before(async () => { [alice, bob] = await Promise.all([mintHybridRecipient(), mintHybridRecipient()]); });
const A = () => alice.fingerprint;
const arrival = (): GateArrival => ({ fingerprint: bob.fingerprint, displayName: 'Arrival', publicKeyArmored: bob.publicKeyArmored, pqKemPublicKey: bob.pqKemPublicKey, pqSigPublicKey: bob.pqSigPublicKey,
  epoch: 0, inviteNonce: 'nonce-1', mintChannel: 'in_person', arrivedAt: new Date().toISOString(), direction: 'inbound_joiner' });
beforeEach(async () => {
  lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass');
  await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase);
  await setActiveFingerprint(alice.fingerprint);
  await enqueueGateArrival(A(), arrival());
});
const rec = (metadata?: object) => ({ name: 'Bob', email: '', fingerprint: bob.fingerprint, public_key: bob.publicKeyArmored, pq_kem_public_key: bob.pqKemPublicKey, pq_sig_public_key: bob.pqSigPublicKey,
  trust_level: 'known', epoch: 0, version: 0, ...(metadata ? { metadata } : {}) }) as never;
const stored = async () => (await getContactByFingerprint(A(), bob.fingerprint))?.metadata;
const choice = async () => readKnowChoice(await stored());

// The other tab does its whole change right after ONE chosen read of the contacts; this tab goes on with the row it read before. Swept over every read, so the moment between the
// write's own look and its commit is among them.
async function holdRead(nth: number, here: () => Promise<unknown>, there: () => Promise<unknown>) {
  const g = globalThis as unknown as Record<string, { prototype: Record<string, unknown> }>;
  let reads = 0; let started = false; let other = 'never started'; const undo: Array<() => void> = [];
  for (const [cls, names] of [['IDBObjectStore', ['get', 'getAll']], ['IDBIndex', ['get', 'getAll']]] as const) for (const n of names) {
    const proto = g[cls].prototype; const real = proto[n] as (...a: unknown[]) => IDBRequest; undo.push(() => { proto[n] = real; });
    proto[n] = function (this: { name: string; objectStore?: { name: string; transaction: IDBTransaction }; transaction?: IDBTransaction }, ...a: unknown[]) {
      const request = real.apply(this, a); const st = this.objectStore ?? (this as unknown as { name: string; transaction: IDBTransaction });
      if (started || st.name !== 'contacts' || st.transaction.mode !== 'readonly' || ++reads !== nth) return request;
      started = true;
      Object.defineProperty(request, 'onsuccess', { get: () => null, set: (go: (e: Event) => void) => request.addEventListener('success', (e) => {
        void there().then(() => { other = 'done'; }, (x) => { other = 'FAILED ' + String(x); }).then(() => go.call(request, e)); }) });
      return request;
    };
  }
  try { const end = await here().then(() => 'returned', (e: unknown) => String((e as { code?: string }).code ?? e)); return { end, other }; } finally { undo.forEach((u) => u()); }
}
const flds = { name: 'Arrival', tags: [] as string[], notes: '' };
const CASES = [
  ['setExisting: private sheet, now SHOWN', false, true, { answered: true, kind: 'private' }, 'shown'],
  ['keepAsTheyAre: no-choice sheet, now PRIVATE', undefined, false, { answered: false, kind: 'no-choice' }, 'private'],
] as const;
for (const [label, was, now, answer, want] of CASES) test(label, async () => {
  let refused = 0; let moments = 0;
  for (let nth = 1; nth <= 12; nth += 1) {
    lockSession(); (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
    await initSessionKey('session-pass'); await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase); await setActiveFingerprint(alice.fingerprint); await enqueueGateArrival(A(), arrival());
    await addContact(A(), rec(was === undefined ? undefined : applyVisibility({}, was)));
    const r = await holdRead(nth, () => admitWithVisibility(arrival(), false, flds, 'off', answer),
      async () => { const c = await getContactByFingerprint(A(), bob.fingerprint); await updateContact(String(c?.id), { metadata: applyVisibility(c?.metadata, now) } as never); });
    if (r.other === 'never started') break;
    moments += 1; assert.equal(r.other, 'done', 'PRECONDITION the other tab finished');
    const left = (await loadGateArrivals(A())).length; const c = await choice();
    assert.equal(c, want, `RESULT read ${nth}: the other tab's answer was overwritten`);
    if (r.end === 'choice-changed') { refused += 1; assert.equal(left, 1, 'RESULT the arrival stays'); }
  }
  assert.ok(moments > 0, 'PRECONDITION no read was held'); assert.ok(refused > 0, 'RESULT no moment was refused: the compare does not use the fresh row');
});
