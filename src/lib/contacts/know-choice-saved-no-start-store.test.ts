// START RULE x the owner's saved choices. A "private" is saved at the Gate for somebody who waits there; the same person is then added BY HAND (addContact, no setting).
// The start rule copies the owner's default into the new contact, so with the default ON the person ended up SHOWN beside their own saved No. What must hold:
//   S1  a saved No for the person, added by hand => the contact starts as a CHOSEN 'private' (reads hidden, "kept private" is true), whatever the default was
//   S2  no saved choice => the default decides as before (on shown, off private, not set pending)
//   S3  saved choices that cannot be read, or were lost lately => no answer: 'pending' (hidden), never 'shown'
//   S4  a No saved between the read and the commit => the attempt runs again and ends private, never shown beside the No
//   S5  a file (addContactFromFile) is always pending: the default and the saved choices do not touch it
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import {
  initSessionKey, lockSession, storeKey, setActiveFingerprint, enqueueGateArrival, getContactByFingerprint, addContact, addContactFromFile, writeVisibilityDefault,
  pendingVisibilitySettingKey, type GateArrival,
} from '@/lib/identity/client-store';
import { recordPendingVisibility, pendingVisibilityFor } from './pending-visibility';
import { readKnowChoice, readVisibility } from './contact-visibility';

let alice: HybridRecipient; let bob: HybridRecipient; let carol: HybridRecipient;
before(async () => { [alice, bob, carol] = await Promise.all([mintHybridRecipient(), mintHybridRecipient(), mintHybridRecipient()]); });
const A = () => alice.fingerprint;
const arrivalOf = (who: HybridRecipient): GateArrival => ({ fingerprint: who.fingerprint, displayName: 'Arrival', publicKeyArmored: who.publicKeyArmored, pqKemPublicKey: who.pqKemPublicKey, pqSigPublicKey: who.pqSigPublicKey,
  epoch: 0, inviteNonce: 'nonce-1', mintChannel: 'in_person', arrivedAt: new Date().toISOString(), direction: 'inbound_joiner' });
const arrival = () => arrivalOf(bob);
beforeEach(async () => {
  lockSession(); (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass'); await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase); await setActiveFingerprint(alice.fingerprint); await enqueueGateArrival(A(), arrival());
});
const byHand = () => addContact(A(), { name: 'Bob', email: '', fingerprint: bob.fingerprint, public_key: bob.publicKeyArmored, pq_kem_public_key: bob.pqKemPublicKey, pq_sig_public_key: bob.pqSigPublicKey, trust_level: 'unverified', metadata: { connection_method: 'manual' } } as never);
const file = () => addContactFromFile(A(), { name: 'Bob', email: '', fingerprint: bob.fingerprint, public_key: bob.publicKeyArmored, pq_kem_public_key: bob.pqKemPublicKey, pq_sig_public_key: bob.pqSigPublicKey, trust_level: 'known', epoch: 0, version: 0 } as never);
const stored = async () => (await getContactByFingerprint(A(), bob.fingerprint))?.metadata;
const choice = async () => readKnowChoice(await stored());
const seen = async () => readVisibility(await stored());
const saveNo = async () => { await recordPendingVisibility(arrival(), false, 'none'); assert.equal(await pendingVisibilityFor(arrival()), 'off', 'PRECONDITION: the No is saved'); };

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

// ONE chosen read of the settings store (the nth, in a read-only transaction) is held; the other tab's change lands, then the read's answer is handed back as it was before the change.
async function holdSettingsRead(nth: number, here: () => Promise<unknown>, there: () => Promise<unknown>) {
  const g = globalThis as unknown as Record<string, { prototype: Record<string, unknown> }>;
  let reads = 0; let started = false; let other = 'never started'; const undo: Array<() => void> = [];
  for (const [cls, names] of [['IDBObjectStore', ['get', 'getAll']], ['IDBIndex', ['get', 'getAll']]] as const) for (const n of names) {
    const proto = g[cls].prototype; const real = proto[n] as (...a: unknown[]) => IDBRequest; undo.push(() => { proto[n] = real; });
    proto[n] = function (this: { name: string; objectStore?: { name: string; transaction: IDBTransaction }; transaction?: IDBTransaction }, ...a: unknown[]) {
      const request = real.apply(this, a); const st = this.objectStore ?? (this as unknown as { name: string; transaction: IDBTransaction });
      if (started || st.name !== 'settings' || st.transaction.mode !== 'readonly' || ++reads !== nth) return request; // a read inside a write transaction can't be held
      started = true;
      Object.defineProperty(request, 'onsuccess', { get: () => null, set: (go: (e: Event) => void) => request.addEventListener('success', (e) => {
        void there().then(() => { other = 'done'; }, (x) => { other = 'FAILED ' + String(x); }).then(() => go.call(request, e)); }) });
      return request;
    };
  }
  try { const end = await here().then(() => 'returned', (e: unknown) => String((e as { code?: string }).code ?? e)); return { end, other }; } finally { undo.forEach((u) => u()); }
}

type Def = 'unset' | 'off' | 'on';
const setDefault = async (def: Def) => { if (def !== 'unset') await writeVisibilityDefault(A(), { v: 1, value: def }); };

for (const def of ['unset', 'off', 'on'] as const) {
  test(`S1 default ${def}: a saved No, then added by hand => a CHOSEN private, hidden`, async () => {
    await setDefault(def); await saveNo();
    await byHand();
    assert.equal(await seen(), 'hidden', 'a saved private ended up SHOWN');
    assert.equal(await choice(), 'private', "the owner said No: 'private' (kept private), not 'pending' (you haven't chosen yet)");
  });
}

// A card may carry the id in another spelling and still pass the key check (the full id, a prefix of 16+ hex, any case, any separators). The saved No is kept under the full id,
// so the person must be found by the id their KEYS give, not by the spelling the card came with.
const spellings: Array<[string, (fp: string) => string]> = [
  ['a 20-hex prefix', (fp) => fp.slice(0, 20)],
  ['upper case', (fp) => fp.toUpperCase()],
  ['colon-grouped upper case prefix', (fp) => (fp.slice(0, 32).toUpperCase().match(/.{2}/g) as string[]).join(':')],
];
for (const [label, spell] of spellings) {
  test(`S6 default on, a saved No, added by hand with the card's id as ${label} => still a CHOSEN private, hidden`, async () => {
    await setDefault('on'); await saveNo();
    await addContact(A(), { name: 'Bob', email: '', fingerprint: spell(bob.fingerprint), public_key: bob.publicKeyArmored, pq_kem_public_key: bob.pqKemPublicKey, pq_sig_public_key: bob.pqSigPublicKey, trust_level: 'unverified', metadata: { connection_method: 'manual' } } as never);
    assert.notEqual(spell(bob.fingerprint), bob.fingerprint, 'PRECONDITION: the card carries another spelling');
    assert.equal(await seen(), 'hidden', "a saved private ended up SHOWN: the card's own spelling was looked up, not the person's id");
    assert.equal(await choice(), 'private');
  });
}

for (const [def, want, vis] of [['unset', 'pending', 'hidden'], ['off', 'private', 'hidden'], ['on', 'shown', 'visible']] as const) {
  test(`S2 default ${def}, nothing saved, added by hand => ${want} (the default decides, as before)`, async () => {
    await setDefault(def);
    await byHand();
    assert.equal(await choice(), want); assert.equal(await seen(), vis);
  });
}

for (const def of ['unset', 'off', 'on'] as const) {
  test(`S2d default ${def}, nothing saved, a FILE adds them => pending, hidden (the file road never takes the default)`, async () => {
    await setDefault(def);
    await file();
    assert.equal(await choice(), 'pending'); assert.equal(await seen(), 'hidden');
  });
}

test('S2b default on, a saved YES (on) for them, added by hand => shown (the default; a saved Yes is not a No)', async () => {
  await setDefault('on'); await recordPendingVisibility(arrival(), true, 'none');
  await byHand();
  assert.equal(await choice(), 'shown'); assert.equal(await seen(), 'visible');
});

test('S2c default on, a saved No for SOMEBODY ELSE, added by hand => shown (only their own No counts)', async () => {
  await setDefault('on'); await recordPendingVisibility(arrivalOf(carol), false, 'none');
  await byHand();
  assert.equal(await choice(), 'shown');
});

test('S3a default on, the saved choices cannot be read, added by hand => pending, hidden (no answer is not a Yes)', async () => {
  await setDefault('on');
  await rawRow('put', pendingVisibilitySettingKey(A()), { key: pendingVisibilitySettingKey(A()), value: { iv: 'x', ciphertext: 'y' } });
  await byHand();
  assert.equal(await seen(), 'hidden', 'an unreadable record must never start somebody shown');
  assert.equal(await choice(), 'pending');
});

test('S3b default on, choices were LOST lately and there is no entry for them, added by hand => pending, hidden', async () => {
  await setDefault('on');
  await rawRow('put', pendingVisibilitySettingKey(A()), { key: pendingVisibilitySettingKey(A()), value: { iv: 'x', ciphertext: 'y' } });
  await recordPendingVisibility(arrivalOf(carol), false, 'damaged'); // moves the broken record aside and remembers that choices were lost
  assert.equal(await pendingVisibilityFor(arrival()), 'off-default', 'PRECONDITION: a lost choice could have been theirs');
  await byHand();
  assert.equal(await seen(), 'hidden', 'a lost No could have been theirs: not shown');
  assert.equal(await choice(), 'pending');
});

test('S3c default on, choices were LOST lately, then THEY saved a Yes, added by hand => shown (their own Yes counts; the loss only matters when there is no entry for them)', async () => {
  await setDefault('on');
  await rawRow('put', pendingVisibilitySettingKey(A()), { key: pendingVisibilitySettingKey(A()), value: { iv: 'x', ciphertext: 'y' } });
  await recordPendingVisibility(arrivalOf(carol), false, 'damaged');
  assert.equal(await pendingVisibilityFor(arrival()), 'off-default', 'PRECONDITION: a lost choice could have been theirs');
  await recordPendingVisibility(arrival(), true, 'off-default');
  assert.equal(await pendingVisibilityFor(arrival()), 'on', 'PRECONDITION: their own Yes is saved');
  await byHand();
  assert.equal(await choice(), 'shown'); assert.equal(await seen(), 'visible');
});

test('S5 default on, a saved No, then a FILE adds them => pending, as every file does (the No stays saved)', async () => {
  await setDefault('on'); await saveNo();
  await file();
  assert.equal(await choice(), 'pending'); assert.equal(await seen(), 'hidden');
  assert.equal(await pendingVisibilityFor(arrival()), 'off', 'the file does not take the saved No');
});

test('S4 default on: the owner saves a No in another tab after ANY read of the settings store the add makes => never shown beside that No', async () => {
  const key = pendingVisibilitySettingKey(A());
  let moments = 0; let hits = 0;
  for (let nth = 1; nth <= 14; nth++) {
    await beforeEachReset();
    await setDefault('on'); await saveNo();
    const noRow = await rawRow('take', key); assert.ok(noRow, 'PRECONDITION: the No row exists to copy (sealed under the key of THIS database)');
    await rawRow('delete', key); // the stamp will see NO saved No ...
    const r = await holdSettingsRead(nth, byHand, () => rawRow('put', key, noRow)); // ... and the other tab puts it back after read nth
    if (r.other === 'never started') break;
    moments++; assert.equal(r.other, 'done', `moment ${nth}: ${r.other}`);
    const c = await getContactByFingerprint(A(), bob.fingerprint);
    assert.ok(c, `moment ${nth}: the add returned ${r.end} and no contact exists`);
    if (readVisibility(c?.metadata) === 'visible') assert.fail(`moment ${nth}: SHOWN beside a saved No (add ${r.end})`);
    if (readKnowChoice(c?.metadata) === 'private') hits++;
  }
  assert.ok(moments >= 3, `only ${moments} moments swept`);
  assert.ok(hits >= 1, 'no moment ended as a chosen private: the sweep never reached the saved-choices read');
});

async function beforeEachReset(): Promise<void> {
  lockSession(); (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass'); await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase); await setActiveFingerprint(alice.fingerprint); await enqueueGateArrival(A(), arrival());
}
