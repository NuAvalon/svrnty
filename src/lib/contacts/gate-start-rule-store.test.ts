// The Gate's START RULE on the real store (fake-indexeddb, real sealing): an Admit the owner never answered writes NO answer from the screen, and the add takes the owner's DEFAULT in the
// same commit; an Admit the owner answered writes that answer. Whatever changes between the screen and the commit (the default, a saved choice, another tab's add) is compared in EVERY
// attempt: nothing is saved that the owner has not seen.
//
// Run: npx tsx --test src/lib/contacts/gate-start-rule-store.test.ts
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import {
  initSessionKey, lockSession, storeKey, setActiveFingerprint, enqueueGateArrival, loadGateArrivals, getContactByFingerprint, getAllContacts, writeVisibilityDefault, commitExtra,
  readPendingVisibilityRecord, pendingVisibilitySettingKey, addContact, type GateArrival,
} from '@/lib/identity/client-store';
import { admitWithVisibility, recordPendingVisibility } from './pending-visibility';
import { readKnowChoice, readKnowOrigin, readVisibility, applyVisibility } from './contact-visibility';
import { visibilityStart, settleVisibility, shownFrom, type GoVisibility, type SettleSteps } from './visibility-start';
import type { VisibilityDefaultLabel } from './visibility-default';

let alice: HybridRecipient;
let bob: HybridRecipient;
before(async () => { [alice, bob] = await Promise.all([mintHybridRecipient(), mintHybridRecipient()]); });
beforeEach(async () => {
  lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass');
  await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase);
  await setActiveFingerprint(alice.fingerprint);
  await enqueueGateArrival(alice.fingerprint, arrival());
});

const A = () => alice.fingerprint;
const arrival = (): GateArrival => ({
  fingerprint: bob.fingerprint, displayName: 'Arrival', publicKeyArmored: bob.publicKeyArmored, pqKemPublicKey: bob.pqKemPublicKey, pqSigPublicKey: bob.pqSigPublicKey,
  epoch: 0, inviteNonce: 'nonce-1', mintChannel: 'in_person', arrivedAt: new Date().toISOString(), direction: 'inbound_joiner',
});
const card = () => ({ fingerprint: bob.fingerprint, publicKey: bob.publicKeyArmored, pq: { pq_kem_public_key: bob.pqKemPublicKey, pq_sig_public_key: bob.pqSigPublicKey } });
const FIELDS = { name: 'Arrival', tags: [], notes: '' };
const held = async () => getContactByFingerprint(A(), bob.fingerprint);
const choice = async () => readKnowChoice((await held())?.metadata);
const flag = async () => ((await held())?.metadata as { share_settings?: { per_contact_private?: unknown } } | undefined)?.share_settings?.per_contact_private;
const gate = async () => (await loadGateArrivals(A())).map((a) => a.fingerprint);
const pendingMap = async () => { const r = await readPendingVisibilityRecord(A()); return r.state === 'ok' ? { ...r.map } : r.state; };
const putRawDefault = async (raw: unknown) => {
  const write = async () => ({ expects: [], ops: [{ store: 'settings', value: { key: `visibility_default:${A()}`, value: raw } }] });
  assert.equal(await commitExtra(write as never), true);
};
const setDefault = async (d: VisibilityDefaultLabel) => {
  if (d === 'on' || d === 'off') return writeVisibilityDefault(A(), { v: 1, value: d });
  if (d === 'unreadable') return putRawDefault('garbage');
  // 'not-set' = no record at all
};
const changed = (e: unknown) => (e as { code?: string }).code === 'choice-changed';
const unanswered = (defaultState: VisibilityDefaultLabel) => ({ answered: false, defaultState });
const DEFAULTS: VisibilityDefaultLabel[] = ['on', 'off', 'not-set', 'unreadable'];
const WANT: Record<VisibilityDefaultLabel, string> = { on: 'shown', off: 'private', 'not-set': 'pending', unreadable: 'pending' };

for (const d of DEFAULTS) {
  test(`G1 an Admit nobody answered takes the default in the same commit: default ${d} => ${WANT[d]}, saved by the owner road, and the arrival leaves`, async () => {
    await setDefault(d);
    await admitWithVisibility(arrival(), d === 'on', FIELDS, 'none', unanswered(d));
    assert.equal(await choice(), WANT[d]);
    assert.equal(readKnowOrigin((await held())?.metadata), 'owner');
    assert.deepEqual(await gate(), []);
    if (WANT[d] === 'pending') assert.equal(await flag(), undefined, 'pending writes no legacy flag, so it cannot pass for an old private mark');
    else assert.equal(await flag(), d === 'off');
  });
}

test('G2 PLANTED FAULT: the screen value must not be written on an untouched Admit. Default not set, the screen shows OFF: the person is PENDING, never "private"', async () => {
  await admitWithVisibility(arrival(), false, FIELDS, 'none', unanswered('not-set'));
  assert.equal(await choice(), 'pending');
  assert.notEqual(await choice(), 'private', 'the old path wrote the screen value as an answer the owner never gave');
  assert.equal(await flag(), undefined);
});

test('G3 the default changed between the screen and the tap: nothing is written, in both directions, and the arrival stays', async () => {
  for (const [shownAs, now] of [['not-set', 'on'], ['on', 'off'], ['off', 'on'], ['not-set', 'off'], ['on', 'not-set']] as const) {
    await setDefault(now);
    await assert.rejects(admitWithVisibility(arrival(), shownAs === 'on', FIELDS, 'none', unanswered(shownAs)), changed, `${shownAs} -> ${now}`);
    assert.equal(await held(), null, `${shownAs} -> ${now}: no contact`);
    assert.deepEqual(await gate(), [bob.fingerprint]);
    lockSession();
    (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
    await initSessionKey('session-pass');
    await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase);
    await setActiveFingerprint(alice.fingerprint);
    await enqueueGateArrival(A(), arrival());
  }
});

test('G3b not set on the screen and unreadable at the commit write the same value (pending) and show the same switch: that is not a changed choice', async () => {
  await setDefault('unreadable');
  await admitWithVisibility(arrival(), false, FIELDS, 'none', unanswered('not-set'));
  assert.equal(await choice(), 'pending');
});

test('G4 a saved choice that appears for an unanswered Admit (the stored one is compared too, whatever the screen value was): nothing is written', async () => {
  await recordPendingVisibility(card(), false, 'none'); // another tab saved "private" for this person
  await setDefault('on');
  await assert.rejects(admitWithVisibility(arrival(), true, FIELDS, 'none', unanswered('on')), changed);
  assert.equal(await held(), null);
  assert.deepEqual(await gate(), [bob.fingerprint]);
  assert.equal(((await pendingMap()) as Record<string, { v: string }>)[bob.fingerprint]?.v, 'off', 'the saved choice is untouched');
});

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
const applyRows = (from: Record<string, Map<string, Row>>, to: Record<string, Map<string, Row>>) => (t: IDBTransaction) => {
  for (const s of ['contacts', 'settings']) {
    for (const [k, v] of to[s]) if (JSON.stringify(from[s].get(k)) !== JSON.stringify(v)) t.objectStore(s).put(v);
    for (const k of from[s].keys()) if (!to[s].has(k)) t.objectStore(s).delete(k);
  }
};
/** The exact rows another tab's call writes: it really runs, then the device is put back as it was, and the rows are handed back to be planted later. */
async function otherTab(run: () => Promise<unknown>): Promise<(t: IDBTransaction) => void> {
  const before = await rowsOf();
  await run();
  const after = await rowsOf();
  const d = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  await new Promise<void>((res, rej) => { const t = d.transaction(['contacts', 'settings'], 'readwrite'); applyRows(after, before)(t); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  d.close();
  return applyRows(before, after);
}
/** Plants the other tab's rows right after read number `nth` of the saved choices (1 = the first look, 2 = the commit's own compare in the first attempt). */
async function plantAfterPendingGet(nth: number, plant: (t: IDBTransaction) => void, run: () => Promise<unknown>) {
  const proto = (globalThis as unknown as { IDBObjectStore: { prototype: object } }).IDBObjectStore.prototype as unknown as Record<string, unknown>;
  const origGet = proto.get as (this: unknown, k: unknown) => IDBRequest;
  const key = pendingVisibilitySettingKey(A());
  let n = 0, planted = false;
  proto.get = function (this: { name: string; transaction: IDBTransaction }, k: unknown) {
    const req = origGet.call(this, k);
    if (this.name === 'settings' && k === key && ++n === nth) req.addEventListener('success', () => { planted = true; plant(this.transaction.db.transaction(['contacts', 'settings'], 'readwrite')); });
    return req;
  } as unknown;
  let outcome = 'resolved';
  try { await run(); } catch (e) { outcome = `rejected:${(e as { code?: string }).code ?? (e as Error).message}`; } finally { proto.get = origGet; }
  assert.ok(planted, 'CONTROL: the other tab wrote');
  return outcome;
}

test('G5 the default flips BETWEEN two commit attempts: the second attempt compares the new default with the one the screen showed, and nothing is written', async () => {
  const plant = await otherTab(() => writeVisibilityDefault(A(), { v: 1, value: 'on' }));
  const outcome = await plantAfterPendingGet(2, plant, () => admitWithVisibility(arrival(), false, FIELDS, 'none', unanswered('not-set')));
  assert.equal(outcome, 'rejected:choice-changed');
  assert.equal(await held(), null);
  assert.deepEqual(await gate(), [bob.fingerprint]);
});

test('G6 another tab saves "private" for this person between the read and the commit of an unanswered Admit: nothing is written', async () => {
  const plant = await otherTab(() => recordPendingVisibility(card(), false, 'none'));
  await setDefault('on');
  const outcome = await plantAfterPendingGet(2, plant, () => admitWithVisibility(arrival(), true, FIELDS, 'none', unanswered('on')));
  assert.equal(outcome, 'rejected:choice-changed');
  assert.equal(await held(), null);
});

test('G7 another tab\'s add WINS an unanswered Admit: a person the screen did not show that way is left exactly as that tab saved them, with nothing written and the choice told', async () => {
  await setDefault('not-set');
  const plant = await otherTab(() => admitWithVisibility(arrival(), true, FIELDS, 'none', { answered: true })); // the other tab: an explicit "shown"
  await enqueueGateArrival(A(), arrival());
  const outcome = await plantAfterPendingGet(2, plant, () => admitWithVisibility(arrival(), false, FIELDS, 'none', unanswered('not-set')));
  assert.equal(outcome, 'rejected:choice-changed');
  assert.equal(await choice(), 'shown', 'the other tab\'s answer stands: nobody tapped "private" here');
  assert.equal(readVisibility((await held())?.metadata), 'visible');
});

test('G8 an existing contact and an unanswered Admit: the same as the screen = nothing to change and the arrival still leaves; different = choice-changed, nothing written', async () => {
  await addContact(A(), { name: 'E', email: '', fingerprint: bob.fingerprint, public_key: bob.publicKeyArmored, pq_kem_public_key: bob.pqKemPublicKey, pq_sig_public_key: bob.pqSigPublicKey, trust_level: 'known', epoch: 0, version: 0, metadata: applyVisibility({}, true) } as never);
  await assert.rejects(admitWithVisibility(arrival(), false, FIELDS, 'none', unanswered('off')), changed);
  assert.equal(await choice(), 'shown', 'not turned private by a tap nobody made');
  assert.deepEqual(await gate(), [bob.fingerprint]);
  const before = (await held())?.version;
  await admitWithVisibility(arrival(), true, FIELDS, 'none', unanswered('on'));
  assert.equal((await held())?.version, before, 'no write on the contact');
  assert.deepEqual(await gate(), [], 'the arrival is gone');
});

test('G9 an ANSWERED Admit writes the owner\'s answer as it always did, also with the default ON (never taken from the default)', async () => {
  await setDefault('on');
  await admitWithVisibility(arrival(), false, FIELDS, 'none', { answered: true });
  assert.equal(await choice(), 'private');
  assert.equal(await flag(), true);
});

test('G10 an unanswered Admit must say which default the screen showed: nothing else is accepted', async () => {
  await assert.rejects(admitWithVisibility(arrival(), true, FIELDS, 'none', { answered: false } as never), /defaultState/);
  assert.equal(await held(), null);
});

// ---- the whole flow, through the REAL reader and the real settle, as the Gate runs it ----
const gateSteps = (): SettleSteps => ({
  read: () => visibilityStart(A(), card()),
  still: async () => true,
  write: (go: GoVisibility) => admitWithVisibility(arrival(), go.on, FIELDS, go.expected, { answered: go.answered, defaultState: go.defaultState, kind: go.kind }),
});
const joinerSteps = (saves: GoVisibility[]): SettleSteps => ({
  read: () => visibilityStart(A(), card()),
  still: async () => true,
  write: async (go) => { saves.push(go); if (go.save) await recordPendingVisibility(card(), go.on, go.expected); },
});

test('F1 default ON, "private" saved earlier at the joiner\'s step, the Gate left alone: PRIVATE, never shown', async () => {
  await recordPendingVisibility(card(), false, 'none');
  await setDefault('on');
  const start = await visibilityStart(A(), card());
  assert.equal(start.expected, 'off');
  assert.deepEqual(await settleVisibility(shownFrom(start), gateSteps()), { step: 'done' });
  assert.equal(await choice(), 'private');
});

test('F2 default ON, the saved choices are damaged, the Gate left alone: PRIVATE (the earlier choice may have been private)', async () => {
  await commitExtra((async () => ({ expects: [], ops: [{ store: 'settings', value: { key: pendingVisibilitySettingKey(A()), value: 'garbage' } }] }) as never));
  await setDefault('on');
  const start = await visibilityStart(A(), card());
  assert.equal(start.expected, 'damaged');
  assert.deepEqual(await settleVisibility(shownFrom(start), gateSteps()), { step: 'done' });
  assert.equal(await choice(), 'private');
});

test('F3 default ON, "private" saved, its 30 days END between the screen and the tap, the Gate left alone: still PRIVATE', async () => {
  await recordPendingVisibility(card(), false, 'none');
  await setDefault('on');
  const start = await visibilityStart(A(), card());
  assert.equal(start.expected, 'off');
  const realNow = Date.now;
  Date.now = () => realNow() + 31 * 24 * 3600 * 1000;
  try { assert.deepEqual(await settleVisibility(shownFrom(start), gateSteps()), { step: 'done' }); } finally { Date.now = realNow; }
  assert.equal(await choice(), 'private', 'an answer that was on the screen is not turned into the default because it expired');
});

test('F4 not set on the screen, the owner turns the default ON before the tap, Gate untouched: the screen is shown again, nothing is written, and the second tap takes ON', async () => {
  const start = await visibilityStart(A(), card());
  assert.equal(start.defaultState, 'not-set');
  await writeVisibilityDefault(A(), { v: 1, value: 'on' });
  const end = await settleVisibility(shownFrom(start), gateSteps());
  assert.equal(end.step, 'show');
  assert.equal(await held(), null);
  if (end.step !== 'show') return;
  assert.equal(end.start.defaultState, 'on');
  assert.deepEqual(await settleVisibility(shownFrom(end.start), gateSteps()), { step: 'done' });
  assert.equal(await choice(), 'shown');
});

test('F5 the joiner left the switch alone on a device with no default, then the Gate left it alone: nothing is saved at the joiner\'s step and the person is PENDING', async () => {
  const saves: GoVisibility[] = [];
  const start = await visibilityStart(A(), card());
  assert.deepEqual(await settleVisibility(shownFrom(start), joinerSteps(saves)), { step: 'done' });
  assert.equal(saves.length, 1);
  assert.equal(saves[0].save, false, 'the joiner saves nothing for a switch nobody tapped');
  assert.equal(await pendingMap(), 'absent');
  const again = await visibilityStart(A(), card());
  assert.deepEqual(await settleVisibility(shownFrom(again), gateSteps()), { step: 'done' });
  assert.equal(await choice(), 'pending');
});

test('F6 the joiner TAPPED the switch (default ON, off): that is an answer, saved at the joiner\'s step, and the Gate keeps it', async () => {
  await setDefault('on');
  const saves: GoVisibility[] = [];
  const start = await visibilityStart(A(), card());
  assert.deepEqual(await settleVisibility({ ...shownFrom(start), on: false, touched: true }, joinerSteps(saves)), { step: 'done' });
  assert.equal(saves[0].save, true);
  assert.equal(saves[0].answered, true);
  assert.equal(((await pendingMap()) as Record<string, { v: string }>)[bob.fingerprint]?.v, 'off');
  const again = await visibilityStart(A(), card());
  assert.deepEqual(await settleVisibility(shownFrom(again), gateSteps()), { step: 'done' });
  assert.equal(await choice(), 'private');
});

test('F7 the default is unreadable and the Gate left alone: the screen says so, and the person is PENDING', async () => {
  await setDefault('unreadable');
  const start = await visibilityStart(A(), card());
  assert.equal(start.defaultState, 'unreadable');
  assert.equal(start.visible, false);
  assert.deepEqual(await settleVisibility(shownFrom(start), gateSteps()), { step: 'done' });
  assert.equal(await choice(), 'pending');
});

test('F8 default ON, nothing saved, the Gate left alone: SHOWN (the owner chose ON, and saw ON)', async () => {
  await setDefault('on');
  const start = await visibilityStart(A(), card());
  assert.equal(start.visible, true);
  assert.deepEqual(await settleVisibility(shownFrom(start), gateSteps()), { step: 'done' });
  assert.equal(await choice(), 'shown');
  assert.equal((await getAllContacts(A())).length, 1);
});
