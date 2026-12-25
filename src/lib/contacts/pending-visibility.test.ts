// The real calls behind the visibility switch on the Gate screens (admitWithVisibility, recordPendingVisibility, pendingVisibilityFor), on the real store: fake-indexeddb,
// real sealing.
//
// Run: npx tsx --test src/lib/contacts/pending-visibility.test.ts
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import { mintFixtureOwner } from '@/lib/identity/owner-keys-test-fixture';
import {
  initSessionKey, lockSession, storeIdentity, storeKey, storePQKeys, setActiveFingerprint, addContact, getContactByFingerprint, getAllContacts,
  enqueueGateArrival, loadGateArrivals, readPendingVisibilityRecord, pendingVisibilityPutOp, pendingVisibilitySettingKey,
  commitExtra, pendingVisibilityDamagedKey, PENDING_VISIBILITY_TTL_MS, addContactWithin, updateContactIfWithin, admitCleanupRows, type GateArrival,
} from '@/lib/identity/client-store';
import { admitWithVisibility, recordPendingVisibility, pendingVisibilityFor, verifiedFingerprintOf, PendingVisibilityUnreadable, VisibilityChoiceChanged } from './pending-visibility';
import { readVisibility, applyVisibility, readKnowChoice, withStartChoice } from './contact-visibility';
import { contactRefusalMessage } from './contact-refusal';

let alice: HybridRecipient; // the owner
let bob: HybridRecipient;
let carol: HybridRecipient;
before(async () => {
  [alice, bob, carol] = await Promise.all([mintHybridRecipient(), mintHybridRecipient(), mintHybridRecipient()]);
});

// ---- readwrite transaction counter (atomicity: one call = one readwrite transaction) ----
let RW = 0;
{
  const proto = (globalThis as unknown as { IDBDatabase: { prototype: { transaction: (s: string | string[], m?: string) => unknown } } }).IDBDatabase.prototype;
  const orig = proto.transaction;
  proto.transaction = function (this: unknown, s: string | string[], m?: string) { if (m === 'readwrite') RW++; return orig.call(this, s, m); };
}
// ---- fault injection: make put() on one store throw ----
let FAIL_PUT_STORE: string | null = null;
{
  const proto = (globalThis as unknown as { IDBObjectStore: { prototype: { put: (v: unknown, k?: unknown) => unknown; name: string } } }).IDBObjectStore.prototype;
  const orig = proto.put;
  proto.put = function (this: { name: string }, v: unknown, k?: unknown) {
    if (FAIL_PUT_STORE && this.name === FAIL_PUT_STORE) throw new DOMException('injected put failure', 'DataError');
    return orig.call(this, v, k);
  };
}

beforeEach(async () => {
  FAIL_PUT_STORE = null;
  lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass');
  await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase);
  await setActiveFingerprint(alice.fingerprint);
});

const arrivalOf = (p: HybridRecipient, over: Partial<GateArrival> = {}): GateArrival => ({
  fingerprint: p.fingerprint, displayName: 'Arrival', publicKeyArmored: p.publicKeyArmored,
  pqKemPublicKey: p.pqKemPublicKey, pqSigPublicKey: p.pqSigPublicKey,
  epoch: 0, inviteNonce: 'nonce-1', mintChannel: 'in_person', arrivedAt: new Date().toISOString(), direction: 'inbound_joiner', ...over,
});
const FIELDS = { name: 'Arrival', tags: [], notes: '' };
const cardOf = (p: HybridRecipient) => ({ fingerprint: p.fingerprint, publicKey: p.publicKeyArmored, pq: { pq_kem_public_key: p.pqKemPublicKey, pq_sig_public_key: p.pqSigPublicKey } });
const pendingMap = async () => { const r = await readPendingVisibilityRecord(alice.fingerprint); return r.state === 'ok' ? { ...r.map } : r.state; };
const gateFps = async () => (await loadGateArrivals(alice.fingerprint)).map((a) => a.fingerprint);
const contactOf = (p: HybridRecipient, visible: boolean) => ({
  name: 'Existing', email: '', fingerprint: p.fingerprint, public_key: p.publicKeyArmored, pq_kem_public_key: p.pqKemPublicKey,
  pq_sig_public_key: p.pqSigPublicKey, trust_level: 'known', epoch: 0, version: 0, metadata: applyVisibility({}, visible),
}) as never;
const addAsContact = (p: HybridRecipient, visible: boolean) => addContact(alice.fingerprint, contactOf(p, visible));
const changed = (e: unknown) => e instanceof VisibilityChoiceChanged && e.code === 'choice-changed';
const vis = async (p: HybridRecipient) => readVisibility((await getContactByFingerprint(alice.fingerprint, p.fingerprint))?.metadata);
async function putRawPendingRow(value: unknown) {
  // a row the lib did not seal (or sealed wrong): same key, any value
  const k = pendingVisibilitySettingKey(alice.fingerprint);
  const write = async () => ({ expects: [{ store: 'settings', key: k, expected: (await readPendingVisibilityRecord(alice.fingerprint)).row }], ops: [{ store: 'settings', value: { key: k, value } }] });
  assert.equal(await commitExtra(write), true);
}

// ---- absent / on / off / unreadable / expired ----
test('no record -> none; a saved choice reads back, on and off', async () => {
  assert.equal(await pendingVisibilityFor(arrivalOf(bob)), 'none');
  await recordPendingVisibility(cardOf(bob), false, 'none');
  assert.equal(await pendingVisibilityFor(arrivalOf(bob)), 'off');
  await recordPendingVisibility(cardOf(bob), true, 'off');
  assert.equal(await pendingVisibilityFor(arrivalOf(bob)), 'on');
});

test('a sealed record with a malformed entry is unreadable, not partial', async () => {
  await putRawPendingRow((await pendingVisibilityPutOp(alice.fingerprint, { [bob.fingerprint]: { v: 'maybe' as never, at: Date.now() } }, null) as { value: { value: unknown } }).value.value);
  assert.equal(await pendingMap(), 'unreadable');
  await assert.rejects(pendingVisibilityFor(arrivalOf(bob)));
});

test('locked session rejects every call', async () => {
  lockSession();
  await assert.rejects(pendingVisibilityFor(arrivalOf(bob)));
  await assert.rejects(recordPendingVisibility(cardOf(bob), false, 'none'));
  await assert.rejects(admitWithVisibility(arrivalOf(bob), false, FIELDS, 'none', { answered: true }));
});

test('expiry: an entry older than 30 days reads none; the next write drops it; a read never writes', async () => {
  const old = Date.now() - PENDING_VISIBILITY_TTL_MS - 60_000;
  await putRawPendingRow((await pendingVisibilityPutOp(alice.fingerprint, { [bob.fingerprint]: { v: 'off', at: old } }, null) as { value: { value: unknown } }).value.value);
  RW = 0;
  assert.equal(await pendingVisibilityFor(arrivalOf(bob)), 'none');
  assert.equal(RW, 0, 'a read wrote');
  assert.deepEqual(Object.keys(await pendingMap() as object), [bob.fingerprint]);
  await recordPendingVisibility(cardOf(carol), false, 'none');
  assert.deepEqual(Object.keys(await pendingMap() as object), [carol.fingerprint]);
});

// ---- keyed by a verified fingerprint ----
test('a choice for one person never applies to another', async () => {
  await recordPendingVisibility(cardOf(bob), false, 'none');
  assert.equal(await pendingVisibilityFor(arrivalOf(carol)), 'none');
});

test('a card whose fingerprint does not match its keys is refused and writes nothing', async () => {
  const forged = { ...cardOf(carol), fingerprint: bob.fingerprint };
  assert.equal(await verifiedFingerprintOf(forged), null);
  RW = 0;
  await assert.rejects(recordPendingVisibility(forged, false, 'none'), /does not match/);
  assert.equal(RW, 0);
  await assert.rejects(pendingVisibilityFor(arrivalOf(carol, { fingerprint: bob.fingerprint })), /does not match/);
  assert.equal(await pendingMap(), 'absent');
});

test('the saved choices do not name the peer (one sealed record per owner)', async () => {
  await recordPendingVisibility(cardOf(bob), false, 'none');
  const row = (await readPendingVisibilityRecord(alice.fingerprint)).row;
  assert.ok(!JSON.stringify(row).includes(bob.fingerprint));
  assert.ok(!JSON.stringify(row).includes(bob.fingerprint.slice(0, 16)));
});

// ---- admit: new contact ----
test('admit NEW, OFF: one readwrite transaction writes the contact (private, with the sheet fields), drops the arrival and the entry', async () => {
  await enqueueGateArrival(alice.fingerprint, arrivalOf(bob));
  await enqueueGateArrival(alice.fingerprint, arrivalOf(carol));
  await recordPendingVisibility(cardOf(bob), false, 'none');
  await recordPendingVisibility(cardOf(carol), true, 'none');
  RW = 0;
  await admitWithVisibility(arrivalOf(bob), false, { name: 'Bobby', tags: ['work'], notes: 'met at the fair' }, 'off', { answered: true });
  assert.equal(RW, 1, 'admit must be ONE readwrite transaction');
  const c = await getContactByFingerprint(alice.fingerprint, bob.fingerprint);
  assert.ok(c);
  assert.equal(readVisibility(c!.metadata), 'hidden');
  assert.equal(c!.name, 'Bobby');                                   // the sheet's fields are stored
  assert.deepEqual(c!.tags, ['work']);
  assert.equal(c!.notes, 'met at the fair');
  assert.deepEqual(await gateFps(), [carol.fingerprint]);
  assert.deepEqual(Object.keys(await pendingMap() as object), [carol.fingerprint]);
});

test('admit NEW, ON: visible', async () => {
  await enqueueGateArrival(alice.fingerprint, arrivalOf(bob));
  await admitWithVisibility(arrivalOf(bob), true, FIELDS, 'none', { answered: true });
  assert.equal(await vis(bob), 'visible');
});

test('the contacts put fails -> nothing stored, the arrival and the pending choice stay', async () => {
  await enqueueGateArrival(alice.fingerprint, arrivalOf(bob));
  await recordPendingVisibility(cardOf(bob), false, 'none');
  FAIL_PUT_STORE = 'contacts';
  await assert.rejects(admitWithVisibility(arrivalOf(bob), false, FIELDS, 'none', { answered: true }));
  FAIL_PUT_STORE = null;
  assert.equal(await getContactByFingerprint(alice.fingerprint, bob.fingerprint), null);
  assert.equal((await getAllContacts(alice.fingerprint)).length, 0);
  assert.deepEqual(await gateFps(), [bob.fingerprint]);
  assert.deepEqual(Object.keys(await pendingMap() as object), [bob.fingerprint]);
  assert.equal(await pendingVisibilityFor(arrivalOf(bob)), 'off');
});

test('the settings put fails -> no contact either (same transaction)', async () => {
  await enqueueGateArrival(alice.fingerprint, arrivalOf(bob));
  await recordPendingVisibility(cardOf(bob), false, 'none');
  FAIL_PUT_STORE = 'settings';
  await assert.rejects(admitWithVisibility(arrivalOf(bob), false, FIELDS, 'none', { answered: true }));
  FAIL_PUT_STORE = null;
  assert.equal(await getContactByFingerprint(alice.fingerprint, bob.fingerprint), null);
  assert.deepEqual(await gateFps(), [bob.fingerprint]);
  assert.equal(await pendingVisibilityFor(arrivalOf(bob)), 'off');
});

test('a refused admit (arrival fingerprint not bound to its keys) deletes nothing', async () => {
  await enqueueGateArrival(alice.fingerprint, arrivalOf(bob));
  await recordPendingVisibility(cardOf(bob), false, 'none');
  RW = 0;
  await assert.rejects(admitWithVisibility(arrivalOf(carol, { fingerprint: bob.fingerprint }), true, FIELDS, 'none', { answered: true }), /does not match/);
  assert.equal(RW, 0);
  assert.deepEqual(await gateFps(), [bob.fingerprint]);
  assert.equal(await pendingVisibilityFor(arrivalOf(bob)), 'off');
  assert.equal(await getContactByFingerprint(alice.fingerprint, bob.fingerprint), null);
});

// ---- existing contact, only more private ----
for (const expected of ['none', 'on', 'off', 'damaged'] as const) {
  test(`a contact stored private is never reopened from these screens, whatever the owner saw (${expected}): refused, nothing written, the arrival stays`, async () => {
    await addAsContact(bob, false);
    await enqueueGateArrival(alice.fingerprint, arrivalOf(bob));
    RW = 0;
    await assert.rejects(admitWithVisibility(arrivalOf(bob), true, FIELDS, expected, { answered: true }), changed);
    await assert.rejects(recordPendingVisibility(cardOf(bob), true, expected), changed);
    assert.equal(await vis(bob), 'hidden');
    assert.deepEqual(await gateFps(), [bob.fingerprint]);
    assert.equal(await pendingMap(), 'absent');
  });
}

test('existing stored ON + admit OFF -> private, in ONE transaction with the arrival removal', async () => {
  await addAsContact(bob, true);
  await enqueueGateArrival(alice.fingerprint, arrivalOf(bob));
  RW = 0;
  await admitWithVisibility(arrivalOf(bob), false, FIELDS, 'none', { answered: true });
  assert.equal(RW, 1);
  assert.equal(await vis(bob), 'hidden');
  assert.deepEqual(await gateFps(), []);
});

test('screen 3 OFF for an existing contact applies at once and writes no pending entry; ON never reopens', async () => {
  await addAsContact(bob, true);
  await recordPendingVisibility(cardOf(bob), false, 'none');
  assert.equal(await vis(bob), 'hidden');
  assert.equal(await pendingMap(), 'absent');
});

// F1: "private" for somebody the owner never answered must be WRITTEN as an answer. Pending and unasked both READ hidden, so a
// "nothing changes" test on the read alone loses the owner's No. The answer and the flag must both already say private before nothing is written.
for (const [label, md] of [
  ['pending', () => withStartChoice({}, 'pending')],
  ['unasked (no know_choice)', () => ({})],
  ['pending with the old flag false', () => ({ share_settings: { know_choice: 'pending', per_contact_private: false } })],
] as const) {
  for (const road of ['joiner screen', 'admit sheet'] as const) {
    test(`F1 ${label} + "private" on the ${road}: the owner's No is stored as an answer (know_choice private + flag), not dropped`, async () => {
      await addContact(alice.fingerprint, { ...(contactOf(bob, true) as object), metadata: md() } as never);
      assert.equal(await vis(bob), 'hidden', 'control: reads hidden before');
      if (road === 'joiner screen') await recordPendingVisibility(cardOf(bob), false, 'none');
      else { await enqueueGateArrival(alice.fingerprint, arrivalOf(bob)); await admitWithVisibility(arrivalOf(bob), false, FIELDS, 'none', { answered: true }); }
      const m = (await getContactByFingerprint(alice.fingerprint, bob.fingerprint))?.metadata;
      assert.equal(readKnowChoice(m), 'private', 'the answer is written');
      assert.equal((m as { share_settings: { per_contact_private: unknown } }).share_settings.per_contact_private, true, 'and the flag with it');
    });
  }
}

test('F1 control: shown + "private" still works, and private + "private" writes nothing (answer and flag already say it)', async () => {
  await addAsContact(bob, true);
  await recordPendingVisibility(cardOf(bob), false, 'none');
  assert.equal(readKnowChoice((await getContactByFingerprint(alice.fingerprint, bob.fingerprint))?.metadata), 'private');
  const row = await getContactByFingerprint(alice.fingerprint, bob.fingerprint);
  await recordPendingVisibility(cardOf(bob), false, 'none');
  assert.equal((await getContactByFingerprint(alice.fingerprint, bob.fingerprint))?.version, row?.version, 'no second write');
});

test('a contact who is already shown, and "show": nothing to change on the contact, and the arrival still leaves', async () => {
  await addAsContact(bob, true);
  await enqueueGateArrival(alice.fingerprint, arrivalOf(bob));
  await admitWithVisibility(arrivalOf(bob), true, FIELDS, 'on', { answered: true });
  assert.equal(await vis(bob), 'visible');
  assert.deepEqual(await gateFps(), []);
});

test('a forged arrival naming an EXISTING contact (other keys) is refused: no privacy flip, arrival kept', async () => {
  await addAsContact(bob, true);
  await enqueueGateArrival(alice.fingerprint, arrivalOf(bob));
  RW = 0;
  await assert.rejects(admitWithVisibility(arrivalOf(carol, { fingerprint: bob.fingerprint }), false, FIELDS, 'none', { answered: true }), /does not match/);
  assert.equal(RW, 0);
  assert.equal(await vis(bob), 'visible');
  assert.deepEqual(await gateFps(), [bob.fingerprint]);
});

for (const order of [[true, false], [false, true]] as const) {
  test(`race: two admits of the same arrival (${order.join(' then ')}) -> one contact, OFF wins, arrival gone`, async () => {
    await enqueueGateArrival(alice.fingerprint, arrivalOf(bob));
    await Promise.allSettled(order.map((v) => admitWithVisibility(arrivalOf(bob), v, FIELDS, 'none', { answered: true })));
    assert.equal((await getAllContacts(alice.fingerprint)).length, 1);
    assert.equal(await vis(bob), 'hidden');
    assert.deepEqual(await gateFps(), []);
  });
}

// ---- the extra rows are COMPARED at commit, not only written: a write between their read and the commit forces a retry ----
test('addContactWithin: an arrival enqueued after the extra read is not lost (the gate row is compared, the attempt retries)', async () => {
  await enqueueGateArrival(alice.fingerprint, arrivalOf(bob));
  let first = true;
  const { buildAdmitRecord } = await import('@/lib/trust/grow-gate');
  await addContactWithin(alice.fingerprint, buildAdmitRecord(arrivalOf(bob)), async (rec, snap) => {
    const x = await admitCleanupRows(alice.fingerprint, rec.fingerprint, Date.now(), undefined, snap);
    if (first) { first = false; await enqueueGateArrival(alice.fingerprint, arrivalOf(carol)); }
    return x;
  });
  assert.deepEqual(await gateFps(), [carol.fingerprint]);
});

test('updateContactIfWithin: the same holds on the existing-contact path', async () => {
  const c = await addAsContact(bob, true);
  await enqueueGateArrival(alice.fingerprint, arrivalOf(bob));
  let first = true;
  await updateContactIfWithin(c.id, (e) => ({ metadata: applyVisibility(e.metadata, false) }), async (snap) => {
    const x = await admitCleanupRows(alice.fingerprint, bob.fingerprint, Date.now(), undefined, snap);
    if (first) { first = false; await enqueueGateArrival(alice.fingerprint, arrivalOf(carol)); }
    return x;
  });
  assert.deepEqual(await gateFps(), [carol.fingerprint]);
  assert.equal(await vis(bob), 'hidden');
});

// ---- the typed reject: ONLY for a record that will not open ----
const isUnreadableReject = (e: unknown) => e instanceof PendingVisibilityUnreadable && (e as { code?: unknown }).code === 'pending-unreadable';

test('typed reject: locked, forged card and a failed write are NOT pending-unreadable', async () => {
  const notTyped = (e: unknown) => e instanceof Error && !isUnreadableReject(e);
  await assert.rejects(recordPendingVisibility({ ...cardOf(carol), fingerprint: bob.fingerprint }, false, 'none'), notTyped);
  FAIL_PUT_STORE = 'settings';
  await assert.rejects(recordPendingVisibility(cardOf(bob), false, 'none'), notTyped);
  FAIL_PUT_STORE = null;
  lockSession();
  await assert.rejects(recordPendingVisibility(cardOf(bob), false, 'none'), notTyped);
  await assert.rejects(pendingVisibilityFor(arrivalOf(bob)), notTyped);
});

// ---- "show" is compared inside the write with what the owner was looking at; "private" never is ----
for (const [stored, expected] of [[false, 'none'], [false, 'on'], [null, 'off'], [null, 'on'], [true, 'off'], [true, 'none']] as const) {
  test(`"show" tapped against "${expected}" while ${stored === null ? 'nothing' : stored ? '"on"' : '"off"'} is stored: refused, nothing written, on both screens`, async () => {
    await enqueueGateArrival(alice.fingerprint, arrivalOf(bob));
    if (stored !== null) await recordPendingVisibility(cardOf(bob), stored, 'none');
    const before = await pendingMap();
    await assert.rejects(recordPendingVisibility(cardOf(bob), true, expected), changed);
    await assert.rejects(admitWithVisibility(arrivalOf(bob), true, FIELDS, expected, { answered: true }), changed);
    assert.deepEqual(await pendingMap(), before);
    assert.equal(await getContactByFingerprint(alice.fingerprint, bob.fingerprint), null);
    assert.deepEqual(await gateFps(), [bob.fingerprint]);
  });
}
for (const expected of ['none', 'on', 'off', 'damaged'] as const) {
  test(`"private" is never refused, whatever the owner saw (${expected}) and whatever is stored by now`, async () => {
    await recordPendingVisibility(cardOf(bob), true, 'none');
    await recordPendingVisibility(cardOf(bob), false, expected);
    assert.equal(await pendingVisibilityFor(arrivalOf(bob)), 'off');
    await recordPendingVisibility(cardOf(carol), true, 'none');
    await enqueueGateArrival(alice.fingerprint, arrivalOf(carol));
    await admitWithVisibility(arrivalOf(carol), false, FIELDS, expected, { answered: true });
    assert.equal(await vis(carol), 'hidden');
  });
}
test('the comparison holds AT the commit: "private" stored after the admit read the choices is not overwritten by "show"', async () => {
  await enqueueGateArrival(alice.fingerprint, arrivalOf(bob));
  const proto = (globalThis as unknown as { IDBDatabase: { prototype: { transaction: (s: string | string[], m?: string) => unknown } } }).IDBDatabase.prototype;
  const orig = proto.transaction;
  const planted = ((await pendingVisibilityPutOp(alice.fingerprint, { [bob.fingerprint]: { v: 'off', at: Date.now() } }, null)) as { value: unknown }).value;
  let hits = 0;
  // the first write transaction that covers the contacts store is the admit's own: the other tab's "private" lands just before it opens
  proto.transaction = function (this: { transaction: unknown }, s: string | string[], m?: string) {
    if (m === 'readwrite' && [s].flat().includes('contacts') && hits++ === 0) {
      const tx = orig.call(this, ['settings'], 'readwrite') as IDBTransaction;
      tx.objectStore('settings').put(planted);
    }
    return orig.call(this, s, m);
  };
  try { await assert.rejects(admitWithVisibility(arrivalOf(bob), true, FIELDS, 'none', { answered: true }), changed); } finally { proto.transaction = orig; }
  assert.equal(hits, 1, 'CONTROL: the other write did land in between, and the second attempt stopped before writing');
  assert.equal(await getContactByFingerprint(alice.fingerprint, bob.fingerprint), null);
  assert.equal(await pendingVisibilityFor(arrivalOf(bob)), 'off');
});

// ---- the saved choices won't open: the one failed read with a way out ----
const DAMAGED = { iv: 'AAAA', ciphertext: 'AAAA', enc_version: 2 };
const kept = async () => {
  let row: unknown = null;
  await commitExtra(async () => ({ expects: [], ops: [] }));
  const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  try { row = await new Promise((res, rej) => { const q = db.transaction('settings', 'readonly').objectStore('settings').get(pendingVisibilityDamagedKey(alice.fingerprint)); q.onsuccess = () => res(q.result ?? null); q.onerror = () => rej(q.error); }); } finally { db.close(); }
  return row as { value?: unknown } | null;
};
test('damaged choices: the read rejects with its own code, and "show" needs an owner who was told', async () => {
  await putRawPendingRow(DAMAGED);
  await assert.rejects(pendingVisibilityFor(arrivalOf(bob)), isUnreadableReject);
  RW = 0;
  for (const expected of ['none', 'on', 'off'] as const) await assert.rejects(recordPendingVisibility(cardOf(bob), true, expected), changed);
  assert.equal(await pendingMap(), 'unreadable');
  assert.equal(await kept(), null);
});
for (const visible of [true, false]) {
  test(`damaged choices: the owner's own choice (${visible ? 'show' : 'private'}) is saved in a new record, and the damaged one is kept aside, unchanged`, async () => {
    await putRawPendingRow(DAMAGED);
    await recordPendingVisibility(cardOf(bob), visible, 'damaged');
    assert.equal(await pendingVisibilityFor(arrivalOf(bob)), visible ? 'on' : 'off');
    assert.deepEqual((await kept())?.value, DAMAGED);
  });
}
const lostRow = async (map: Record<string, { v: 'on' | 'off'; at: number }>, at: number) => putRawPendingRow((await pendingVisibilityPutOp(alice.fingerprint, map, at) as { value: { value: unknown } }).value.value);
test('after a loss, somebody without an entry starts at private for as long as a lost choice could have lived, then at "none" again; another save does not shorten that', async () => {
  await putRawPendingRow(DAMAGED);
  await recordPendingVisibility(cardOf(bob), true, 'damaged');
  assert.equal(await pendingVisibilityFor(arrivalOf(carol)), 'off-default', 'a lost "private" would read as "shown" without this');
  await recordPendingVisibility(cardOf(bob), false, 'on');
  assert.equal(await pendingVisibilityFor(arrivalOf(carol)), 'off-default');
  await lostRow({}, Date.now() - PENDING_VISIBILITY_TTL_MS + 60_000);
  assert.equal(await pendingVisibilityFor(arrivalOf(carol)), 'off-default');
  await lostRow({}, Date.now() - PENDING_VISIBILITY_TTL_MS - 60_000);
  assert.equal(await pendingVisibilityFor(arrivalOf(carol)), 'none');
});
test('after a loss, the private the owner confirms is a real choice: it outlives the loss', async () => {
  await lostRow({}, Date.now() - PENDING_VISIBILITY_TTL_MS + 60_000);
  await recordPendingVisibility(cardOf(carol), false, 'off-default');
  const r = await readPendingVisibilityRecord(alice.fingerprint);
  assert.ok(r.state === 'ok' && r.map[carol.fingerprint]?.v === 'off', 'the tap stored an entry');
  await lostRow(r.state === 'ok' ? { ...r.map } : {}, Date.now() - PENDING_VISIBILITY_TTL_MS - 60_000);
  assert.equal(await pendingVisibilityFor(arrivalOf(carol)), 'off');
  assert.equal(await pendingVisibilityFor(arrivalOf(bob)), 'none', 'CONTROL: the loss itself is over');
});
test('after a loss, "show" is saved when the owner saw that private was only the default, and refused when they saw something else', async () => {
  await lostRow({}, Date.now());
  for (const expected of ['none', 'on', 'off', 'damaged'] as const) await assert.rejects(recordPendingVisibility(cardOf(carol), true, expected), changed);
  await recordPendingVisibility(cardOf(carol), true, 'off-default');
  assert.equal(await pendingVisibilityFor(arrivalOf(carol)), 'on');
});
test('after a loss, admitting somebody keeps the memory of it', async () => {
  await putRawPendingRow(DAMAGED);
  await recordPendingVisibility(cardOf(bob), false, 'damaged');
  await enqueueGateArrival(alice.fingerprint, arrivalOf(bob));
  await admitWithVisibility(arrivalOf(bob), false, FIELDS, 'off', { answered: true });
  assert.equal(await pendingVisibilityFor(arrivalOf(carol)), 'off-default');
});
test('admitting over damaged choices needs an owner who was told, and leaves the damaged record where it is', async () => {
  await putRawPendingRow(DAMAGED);
  await enqueueGateArrival(alice.fingerprint, arrivalOf(bob));
  await assert.rejects(admitWithVisibility(arrivalOf(bob), true, FIELDS, 'none', { answered: true }), changed);
  await admitWithVisibility(arrivalOf(bob), true, FIELDS, 'damaged', { answered: true });
  assert.equal(await vis(bob), 'visible');
  assert.equal(await pendingMap(), 'unreadable');
});

// ---- going private for a contact also takes them off the server's list ----
test('private for somebody who already is a contact goes through the one function that also tells the server', async () => {
  // An owner stored the way the app stores one: the server call is signed with the owner's key, and a key row that can't be tied to its owner is refused.
  const o = await mintFixtureOwner('owner');
  await storeIdentity(o.fingerprint, o.identity);
  await storeKey(o.fingerprint, o.classical.privateKey, o.classical.passphrase);
  await storePQKeys(o.fingerprint, o.pq);
  await setActiveFingerprint(o.fingerprint);
  await addContact(o.fingerprint, contactOf(bob, true));
  const calls: string[] = [];
  const realFetch = globalThis.fetch, domain = process.env.NEXT_PUBLIC_SVRNTY_DOMAIN;
  process.env.NEXT_PUBLIC_SVRNTY_DOMAIN = 'dev.svrnty.is'; // the server's list talks only in a dev build
  const list = new Set([bob.fingerprint, carol.fingerprint]);
  globalThis.fetch = (async (u: unknown, init?: { method?: string }) => {
    calls.push(`${init?.method ?? 'GET'} ${String(u)}`);
    if (init?.method === 'DELETE') for (const fp of list) if (String(u).endsWith(fp)) list.delete(fp);
    return new Response(JSON.stringify({ allowed: [...list] }), { status: 200 });
  }) as typeof fetch;
  try {
    await recordPendingVisibility(cardOf(bob), false, 'on');
    for (let i = 0; i < 1000 && list.has(bob.fingerprint); i++) await new Promise((r) => setTimeout(r, 10));
  } finally { globalThis.fetch = realFetch; if (domain === undefined) delete process.env.NEXT_PUBLIC_SVRNTY_DOMAIN; else process.env.NEXT_PUBLIC_SVRNTY_DOMAIN = domain; }
  assert.equal(readVisibility((await getContactByFingerprint(o.fingerprint, bob.fingerprint))?.metadata), 'hidden');
  assert.ok(!list.has(bob.fingerprint), `still on the server's list: ${calls.join(', ') || 'no call at all'}`);
});

test('a card whose id does not match its keys is a refusal by all three calls, with the sentence the Gate already has for a changed card, and nothing is written', async () => {
  const mismatch = (e: unknown) => { assert.ok(contactRefusalMessage(e, 'import'), 'the Gate would say "try again" about a changed card'); return true; };
  const forged = arrivalOf(carol, { fingerprint: bob.fingerprint });
  RW = 0;
  await assert.rejects(pendingVisibilityFor(forged), mismatch);
  for (const visible of [true, false]) {
    await assert.rejects(recordPendingVisibility(forged, visible, 'none'), mismatch);
    await assert.rejects(admitWithVisibility(forged, visible, FIELDS, 'none', { answered: true }), mismatch);
  }
  assert.equal(RW, 0);
});

// ---- two tabs. The other tab's write lands between two reads of one call. ----
// The owner taps "private" in the joiner's step while another tab admits the same person as "shown". recordPendingVisibility looks for a contact once, then saves the choice.
const pendingKey = () => pendingVisibilitySettingKey(alice.fingerprint);
type Row = Record<string, unknown>;
async function rowsOf(): Promise<Record<string, Map<string, Row>>> {
  const d = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  try {
    const out: Record<string, Map<string, Row>> = {};
    for (const s of ['contacts', 'settings']) {
      const all = await new Promise<Row[]>((res, rej) => { const q = d.transaction(s, 'readonly').objectStore(s).getAll(); q.onsuccess = () => res(q.result as Row[]); q.onerror = () => rej(q.error); });
      out[s] = new Map(all.map((r) => [String(s === 'contacts' ? r.id : r.key), r]));
    }
    return out;
  } finally { d.close(); }
}
/** The exact rows the other tab's admit writes: it really runs, then the device is put back as it was. */
async function otherTabAdmitsShown(): Promise<(t: IDBTransaction) => void> {
  const before = await rowsOf();
  await admitWithVisibility(arrivalOf(bob), true, FIELDS, 'none', { answered: true });
  const after = await rowsOf();
  const apply = (from: typeof before, to: typeof before) => (t: IDBTransaction) => {
    for (const s of ['contacts', 'settings']) {
      for (const [k, v] of to[s]) if (JSON.stringify(from[s].get(k)) !== JSON.stringify(v)) t.objectStore(s).put(v);
      for (const k of from[s].keys()) if (!to[s].has(k)) t.objectStore(s).delete(k);
    }
  };
  const d = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  await new Promise<void>((res, rej) => { const t = d.transaction(['contacts', 'settings'], 'readwrite'); apply(after, before)(t); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  d.close();
  assert.equal(await getContactByFingerprint(alice.fingerprint, bob.fingerprint), null, 'put back: not a contact yet');
  return apply(before, after);
}
async function plantAfterPendingGet(nth: number, plant: (t: IDBTransaction, own: IDBTransaction) => void, run: () => Promise<unknown>) {
  const proto = (globalThis as unknown as { IDBObjectStore: { prototype: object } }).IDBObjectStore.prototype as unknown as Record<string, unknown>;
  const origGet = proto.get as (this: unknown, k: unknown) => IDBRequest;
  let n = 0, planted = false;
  proto.get = function (this: { name: string; transaction: IDBTransaction }, key: unknown) {
    const req = origGet.call(this, key);
    if (this.name === 'settings' && key === pendingKey() && ++n === nth) req.addEventListener('success', () => { planted = true; plant(this.transaction.db.transaction(['contacts', 'settings'], 'readwrite'), this.transaction); });
    return req;
  } as unknown;
  let outcome = 'resolved';
  try { await run(); } catch (e) { outcome = `rejected:${(e as { code?: string }).code ?? (e as Error).message}`; } finally { proto.get = origGet; }
  assert.ok(planted, 'CONTROL: the other tab wrote');
  return outcome;
}
test('two tabs, control: no other tab. "private" is saved for somebody who is not a contact', async () => {
  await enqueueGateArrival(alice.fingerprint, arrivalOf(bob));
  await recordPendingVisibility(cardOf(bob), false, 'none');
  assert.equal(((await pendingMap()) as Record<string, { v: string }>)[bob.fingerprint]?.v, 'off');
});
test('two tabs, control: the other tab admitted BEFORE the tap. "private" is applied to the contact', async () => {
  await enqueueGateArrival(alice.fingerprint, arrivalOf(bob));
  await admitWithVisibility(arrivalOf(bob), true, FIELDS, 'none', { answered: true });
  await recordPendingVisibility(cardOf(bob), false, 'none');
  assert.equal(await vis(bob), 'hidden');
});
// 1 = the first look, 2 = the one the new record is built from, 3 = the commit's own compare: the other tab's admit comes right after the save.
for (const nth of [1, 2, 3]) test(`two tabs: the other tab admits as "shown" right after read ${nth} of a "private" being saved: the contact is private`, async () => {
  await enqueueGateArrival(alice.fingerprint, arrivalOf(bob));
  const plant = await otherTabAdmitsShown();
  const outcome = await plantAfterPendingGet(nth, plant, () => recordPendingVisibility(cardOf(bob), false, 'none'));
  const now = await vis(bob);
  assert.ok(await getContactByFingerprint(alice.fingerprint, bob.fingerprint), 'CONTROL: the contact is there');
  assert.equal(outcome, 'resolved', '"private" is never refused');
  assert.equal(now, 'hidden', 'the owner was told "private" is saved');
  const left = await pendingMap();
  assert.ok(left === 'absent' || (typeof left === 'object' && !(bob.fingerprint in left)), 'no choice is left that nobody reads');
});
/** The other tab's "private" for somebody who isn't a contact yet, as a ready row. */
async function otherTabSavesPrivate(): Promise<(t: IDBTransaction) => void> {
  const op = (await pendingVisibilityPutOp(alice.fingerprint, { [bob.fingerprint]: { v: 'off', at: Date.now() } }, null)) as { value: unknown };
  return (t) => { t.objectStore('settings').put(op.value); };
}
// Reads of the choices in an admit: 1 = the first look, 2 = the one that is compared and pinned, then the commit's own compare. A write after that comes after the admit: see the other test.
for (const nth of [1, 2]) test(`two tabs: "private" saved by the other tab right after read ${nth} of the choices: a stale "show" is refused and nothing is written`, async () => {
  await enqueueGateArrival(alice.fingerprint, arrivalOf(bob));
  const outcome = await plantAfterPendingGet(nth, await otherTabSavesPrivate(), () => admitWithVisibility(arrivalOf(bob), true, FIELDS, 'none', { answered: true }));
  assert.equal(outcome, 'rejected:choice-changed');
  assert.equal(await getContactByFingerprint(alice.fingerprint, bob.fingerprint), null, 'no contact');
  assert.equal(((await pendingMap()) as Record<string, { v: string }>)[bob.fingerprint]?.v, 'off', '"private" is kept');
  assert.deepEqual(await gateFps(), [bob.fingerprint], 'the arrival is kept');
});
// Two moments for the lock: inside the write (the write itself is refused) and right after it (the choice IS saved, but a locked book would answer "not a contact").
for (const [when, lock] of [
  ['while "private" is being written', () => lockSession()],
  ['right after "private" was written', (own: IDBTransaction) => own.addEventListener('complete', () => lockSession())],
] as Array<[string, (own: IDBTransaction) => void]>) test(`two tabs: the other tab admits as "shown" and this tab locks ${when}: the call rejects, so the screen never says it is saved`, async () => {
  await enqueueGateArrival(alice.fingerprint, arrivalOf(bob));
  const plant = await otherTabAdmitsShown();
  const outcome = await plantAfterPendingGet(3, (t, own) => { plant(t); lock(own); }, () => recordPendingVisibility(cardOf(bob), false, 'none'));
  assert.match(outcome, /^rejected:/);
  await initSessionKey('session-pass');
  await recordPendingVisibility(cardOf(bob), false, 'none'); // the owner unlocks and taps again
  assert.equal(await vis(bob), 'hidden');
});
