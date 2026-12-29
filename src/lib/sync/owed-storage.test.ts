// src/lib/sync/owed-storage.test.ts
// W2 storage class: the owed row is owner-sealed, outside the held set and exports, ignored across an owner boundary,
// and deleted with the identity data. Uses the real IndexedDB sealing path.
// Run: node --import tsx --test src/lib/sync/owed-storage.test.ts
import 'fake-indexeddb/auto';
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  clearAll,
  deviceHoldsOwner,
  exportAll,
  initSessionKey,
  lockSession,
  readOwedUpdates,
  storeIdentity,
  storeKey,
  storePQKeys,
  updateOwedUpdates,
} from '../identity/client-store';
import { mintFixtureOwner, type FixtureOwner } from '../identity/owner-keys-test-fixture';
import { answerOwedPending, forgetOwedEntries, isClearRefusal, keepSendingOwed, prepareOwedSend, settleInitialOwedSend, stopSendingOwed, stopSendingOwedValues } from './owed-live';
import { OWED_MAX_PEOPLE, emptyOwedUpdatesRow } from '../contacts/owed-updates';
import { methodValueLimit } from '../contacts/method-send-delta';

const PASS = 'owed-storage-test-passphrase';
const OWNER_A = 'a'.repeat(64);
const OWNER_B = 'b'.repeat(64);
const OWNER_QUEUE_ONLY = 'c'.repeat(64);
const OWNER_UNPROVEN = 'd'.repeat(64);
const PERSON_1 = '1'.repeat(64);
const PERSON_2 = '2'.repeat(64);
const VALUE_1 = 'signal-value-that-must-not-export';
const VALUE_2 = 'fresh-owner-action';

const keyOf = (owner: string) => `owed_updates:${owner}`;

async function installProvenOwner(owner: FixtureOwner): Promise<void> {
  await storeIdentity(owner.fingerprint, owner.identity);
  await storeKey(owner.fingerprint, owner.classical.privateKey, owner.classical.passphrase);
  await storePQKeys(owner.fingerprint, owner.pq);
}

async function rawSetting<T = unknown>(key: string): Promise<T | null> {
  const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  try {
    return await new Promise<T | null>((res, rej) => {
      const q = db.transaction('settings', 'readonly').objectStore('settings').get(key);
      q.onsuccess = () => res((q.result ?? null) as T | null);
      q.onerror = () => rej(q.error);
    });
  } finally { db.close(); }
}

async function putRawSetting(row: { key: string; value: unknown }): Promise<void> {
  const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  try {
    await new Promise<void>((res, rej) => {
      const tx = db.transaction('settings', 'readwrite');
      tx.objectStore('settings').put(row);
      tx.oncomplete = () => res();
      tx.onerror = () => rej(tx.error);
    });
  } finally { db.close(); }
}

test('S1 the row is sealed at rest, outside the held set, and neither backup export carries a person or value', async () => {
  await initSessionKey(PASS);
  await storeIdentity(OWNER_A, { identity: { fingerprint: OWNER_A, name: 'owner', email: 'owner@example.com' } });
  const prepared = await prepareOwedSend(OWNER_A, { method: 'signal', value: VALUE_1, people: [PERSON_1], at: new Date(1_000).toISOString() });
  assert.equal(prepared.unreadable, false);
  assert.equal((await readOwedUpdates(OWNER_A)).state, 'ok');

  const raw = await rawSetting<{ key: string; value: unknown }>(keyOf(OWNER_A));
  assert.ok(raw?.value, 'control: the row exists');
  const rawText = JSON.stringify(raw);
  assert.equal(rawText.includes(VALUE_1), false, 'the value is sealed');
  assert.equal(rawText.includes(PERSON_1), false, 'the person id is sealed');
  assert.equal(await deviceHoldsOwner(OWNER_A), false, 'the work queue alone never makes the device hold the owner or refuse a restore');

  const exported = JSON.stringify([await exportAll(OWNER_A, false), await exportAll(OWNER_A, true)]);
  assert.equal(exported.includes(VALUE_1), false);
  assert.equal(exported.includes(PERSON_1), false);
  assert.equal(exported.includes('owed_updates'), false);
});

test('S2 a row copied from another owner does not open; it is ignored, the caller is told unreadable, and a new owner action starts empty', async () => {
  await initSessionKey(PASS);
  const proven = await mintFixtureOwner('owed-proven');
  await installProvenOwner(proven);
  await prepareOwedSend(OWNER_B, { method: 'signal', value: VALUE_1, people: [PERSON_1], at: new Date(2_000).toISOString() });
  const foreign = await rawSetting<{ key: string; value: unknown }>(keyOf(OWNER_B));
  assert.ok(foreign, 'control: foreign row exists');
  await putRawSetting({ key: keyOf(proven.fingerprint), value: foreign.value });

  const copied = await readOwedUpdates(proven.fingerprint);
  assert.equal(copied.state, 'unreadable', 'owner and row name are sealed in');
  const action = await prepareOwedSend(proven.fingerprint, { method: 'email', value: VALUE_2, people: [PERSON_2], at: new Date(3_000).toISOString() });
  assert.equal(action.unreadable, true, 'the screen can keep the unreadable line');
  const now = await readOwedUpdates(proven.fingerprint);
  assert.equal(now.state, 'ok');
  if (now.state === 'ok') {
    assert.deepEqual(now.value.people.map((p) => p.person), [PERSON_2], 'the copied person is never read as owed work');
    assert.equal(now.value.people[0].methods.email?.value, VALUE_2);
  }
  const iv = (foreign.value as { iv?: unknown }).iv;
  assert.equal(typeof iv, 'string', 'control: the copied bytes were sealed bytes');
  const aside = await rawSetting<{ key: string; value: unknown }>(`owed_updates_aside:${proven.fingerprint}:${String(iv)}`);
  assert.deepEqual(aside?.value, foreign.value, 'the exact copied bytes were set aside byte for byte before replacement');
  assert.notDeepEqual((await rawSetting<{ key: string; value: unknown }>(keyOf(proven.fingerprint)))?.value, foreign.value, 'the live row is the replacement, not the copied bytes');
});


test('S6 a Send above the shared cap is refused before anything is written', async () => {
  await initSessionKey(PASS);
  const people = Array.from({ length: OWED_MAX_PEOPLE + 1 }, (_, i) => i.toString(16).padStart(64, '0'));
  await assert.rejects(
    prepareOwedSend(OWNER_QUEUE_ONLY, { method: 'signal', value: VALUE_1, people, at: new Date(9_000).toISOString() }),
    /too many people/,
  );
  assert.equal((await readOwedUpdates(OWNER_QUEUE_ONLY)).state, 'absent', 'the refused Send wrote no row');
});


const heldRow = async (owner: string) => {
  const held = await readOwedUpdates(owner);
  if (held.state !== 'ok') assert.fail(`the row reads ${held.state}`);
  return held.value;
};

test('S8 a Send to 9,000 people is written and read back whole', async () => {
  await initSessionKey(PASS);
  const owner = 'e'.repeat(64);
  const people = Array.from({ length: 9_000 }, (_, i) => i.toString(16).padStart(64, '0'));
  await prepareOwedSend(owner, { method: 'signal', value: VALUE_1, people, at: new Date(9_000).toISOString() });
  assert.deepEqual((await heldRow(owner)).people.map((p) => p.person), people);
});

test('S9 the first batch leaves the right mark behind: refused, unanswered, never sent, in no set at all, and unanswered in an earlier Send of the same value', async () => {
  await initSessionKey(PASS);
  const owner = 'f'.repeat(64);
  const [refused, unanswered, notSent, accepted, unknown] = ['1', '2', '3', '4', '5'].map((c) => c.repeat(64));
  const input = { method: 'signal', value: VALUE_1, people: [refused, unanswered, notSent, accepted, unknown] };
  const skipped = new Set([notSent]);
  const marks = async () => Object.fromEntries((await heldRow(owner)).people.map((p) => [p.person[0], p.methods.signal.reached]));
  await prepareOwedSend(owner, { ...input, at: new Date(1_000).toISOString() });
  assert.deepEqual(await marks(), { 1: 'trying', 2: 'trying', 3: 'trying', 4: 'trying', 5: 'trying' }, 'stored before the first deposit');
  await settleInitialOwedSend(owner, { ...input, accepted: new Set([accepted]), refused: new Set([refused, unanswered]), unanswered: new Set([unanswered]), notSent: skipped });
  assert.deepEqual(await marks(), { 1: 'no', 2: 'maybe', 3: 'no', 5: 'maybe' }, 'nobody answered for the fifth: that is not a no');
  await prepareOwedSend(owner, { ...input, people: input.people.slice(0, 3), at: new Date(2_000).toISOString() });
  await settleInitialOwedSend(owner, { ...input, people: input.people.slice(0, 3), accepted: new Set(), refused: new Set([refused, unanswered]), unanswered: new Set(), notSent: skipped });
  assert.deepEqual(await marks(), { 1: 'no', 2: 'maybe', 3: 'no', 5: 'maybe' }, 'a clear refusal of the same value does not undo the earlier open try');
  await prepareOwedSend(owner, { ...input, value: VALUE_2, people: [unanswered], at: new Date(3_000).toISOString() });
  await settleInitialOwedSend(owner, { ...input, value: VALUE_2, people: [unanswered], accepted: new Set(), refused: new Set([unanswered]), unanswered: new Set() });
  assert.equal((await marks())[2], 'no', 'another value starts without it');
});

test('S10 the still-pending answers are stored for the counted people only; Stop removes only them; a locked app stores nothing', async () => {
  await initSessionKey(PASS);
  const owner = '9'.repeat(64);
  const later = '3'.repeat(64);
  const ask = { method: 'signal', value: VALUE_1, people: [PERSON_1, PERSON_2] };
  await prepareOwedSend(owner, { ...ask, people: [PERSON_1, PERSON_2, later], at: new Date(1_000).toISOString() });
  assert.deepEqual(await answerOwedPending(owner, { ...ask, choice: 'remind', nowMs: 0 }), { ok: true });
  assert.deepEqual((await heldRow(owner)).people.map((p) => p.methods.signal.asked?.choice), ['remind', 'remind', undefined]);
  lockSession();
  assert.deepEqual(await answerOwedPending(owner, { ...ask, choice: 'stop' }), { ok: false, reason: 'locked' });
  await initSessionKey(PASS);
  assert.equal((await heldRow(owner)).people.length, 3, 'nobody was stopped while locked');
  assert.deepEqual(await answerOwedPending(owner, { ...ask, choice: 'stop' }), { ok: true });
  assert.deepEqual((await heldRow(owner)).people.map((p) => p.person), [later]);
});

test('S11 only a 4xx other than 408 is a clear refusal', () => {
  for (const status of [400, 403, 413, 429]) assert.equal(isClearRefusal(status), true, String(status));
  for (const status of [0, 200, 302, 408, 500, 502, 503, 504, 'timeout', 'network-error']) assert.equal(isClearRefusal(status), false, String(status));
});

test('W/S7 the writer refuses a value or keep_for its reader would refuse, before anything is written', async () => {
  await initSessionKey(PASS);
  const longValue = 'x'.repeat(513);
  await assert.rejects(
    prepareOwedSend(OWNER_QUEUE_ONLY, { method: 'signal', value: longValue, people: [PERSON_1], at: new Date(10_000).toISOString() }),
    /reader would refuse/,
    'planted fault: an over-limit card value enters the row and makes all owed work unreadable',
  );
  assert.equal((await readOwedUpdates(OWNER_QUEUE_ONLY)).state, 'absent', 'the refused value wrote no row');

  await prepareOwedSend(OWNER_QUEUE_ONLY, { method: 'signal', value: VALUE_1, people: [PERSON_1], at: new Date(11_000).toISOString() });
  const signalLimit = methodValueLimit('signal');
  assert.ok(signalLimit, 'control: signal has a writer limit');
  const overMethodLimit = 'x'.repeat(signalLimit.limit + 1); // below the row reader's own 512 cap: the writer's method limit is what refuses it
  assert.deepEqual(
    await keepSendingOwed(OWNER_QUEUE_ONLY, { method: 'signal', owedValue: VALUE_1, cardValue: overMethodLimit }),
    { ok: false, reason: 'too-long' },
    'planted fault: a card value over its own method limit is written into keep_for',
  );
  assert.deepEqual(
    await keepSendingOwed(OWNER_QUEUE_ONLY, { method: 'signal', owedValue: VALUE_1, cardValue: longValue }),
    { ok: false, reason: 'too-long' },
    'an over-limit keep_for is refused before sealing',
  );
  const held = await readOwedUpdates(OWNER_QUEUE_ONLY);
  assert.equal(held.state, 'ok', 'the pre-existing valid row was not made unreadable');
  if (held.state === 'ok') assert.equal(held.value.people[0]?.methods.signal?.keep_for, undefined);

  lockSession();
  assert.deepEqual(
    await keepSendingOwed(OWNER_QUEUE_ONLY, { method: 'signal', owedValue: VALUE_1, cardValue: 'within-limit' }),
    { ok: false, reason: 'locked' },
    'a lock is reported as a lock, never as success',
  );
  await initSessionKey(PASS);

  await updateOwedUpdates(OWNER_QUEUE_ONLY)((held) => {
    const base = held.state === 'ok' ? held.value : emptyOwedUpdatesRow();
    const secondAt = new Date(12_000).toISOString();
    return {
      write: {
        ...base,
        people: [...base.people, {
          person: PERSON_2,
          methods: { signal: { value: VALUE_2, at: secondAt } },
          first_at: secondAt,
          ever_tried: false,
          tries: 0,
          counted_refusals: 0,
          next_try_at: null,
        }],
      },
      result: undefined,
    };
  });
  lockSession();
  assert.deepEqual(
    await stopSendingOwedValues(OWNER_QUEUE_ONLY, { method: 'signal', owedValues: [VALUE_1, VALUE_2] }),
    { ok: false, reason: 'locked' },
    'the one rest answer is refused as a lock',
  );
  await initSessionKey(PASS);
  const stillHeld = await readOwedUpdates(OWNER_QUEUE_ONLY);
  assert.equal(stillHeld.state, 'ok');
  if (stillHeld.state === 'ok') {
    assert.equal(stillHeld.value.people.find((p) => p.person === PERSON_1)?.methods.signal?.value, VALUE_1, 'the refused rest write did not remove the first value');
    assert.equal(stillHeld.value.people.find((p) => p.person === PERSON_2)?.methods.signal?.value, VALUE_2, 'the refused rest write did not remove the second value');
  }
  assert.deepEqual(await stopSendingOwedValues(OWNER_QUEUE_ONLY, { method: 'signal', owedValues: [VALUE_1, VALUE_2] }), { ok: true });
  const stopped = await readOwedUpdates(OWNER_QUEUE_ONLY);
  assert.equal(stopped.state, 'ok');
  if (stopped.state === 'ok') assert.equal(stopped.value.people.length, 0, 'control: one successful rest write removes every value it answered for');
});

test('S4 without a proven owner key the Send refuses; Forget, Keep and Stop leave unreadable bytes exactly alone', async () => {
  await initSessionKey(PASS);
  await prepareOwedSend(OWNER_B, { method: 'signal', value: VALUE_1, people: [PERSON_1], at: new Date(5_000).toISOString() });
  const foreign = await rawSetting<{ key: string; value: { iv?: unknown } }>(keyOf(OWNER_B));
  assert.ok(foreign, 'control: foreign row exists');
  await putRawSetting({ key: keyOf(OWNER_UNPROVEN), value: foreign.value });
  const before = await rawSetting(keyOf(OWNER_UNPROVEN));
  assert.equal((await readOwedUpdates(OWNER_UNPROVEN)).state, 'unreadable');

  assert.equal((await forgetOwedEntries(OWNER_UNPROVEN, { method: 'signal', value: VALUE_1, people: [PERSON_1] })).unreadable, true);
  await assert.rejects(
    updateOwedUpdates(OWNER_UNPROVEN)(() => ({ write: emptyOwedUpdatesRow(), result: true })),
    /outside a new Send/,
    'even a direct ordinary-row mutation cannot replace unreadable bytes',
  );
  await keepSendingOwed(OWNER_UNPROVEN, { method: 'signal', owedValue: VALUE_1, cardValue: 'anything' });
  await stopSendingOwed(OWNER_UNPROVEN, { method: 'signal', owedValue: VALUE_1 });
  assert.deepEqual(await rawSetting(keyOf(OWNER_UNPROVEN)), before, 'the non-Send actions did not overwrite the unreadable row');

  const action = await prepareOwedSend(OWNER_UNPROVEN, { method: 'email', value: VALUE_2, people: [PERSON_2], at: new Date(6_000).toISOString() });
  assert.equal(action.refused, 'uncheckable', 'a key this session has not proven cannot authorize replacement');
  assert.deepEqual(await rawSetting(keyOf(OWNER_UNPROVEN)), before, 'the refused Send wrote nothing');
  const iv = (foreign.value as { iv?: unknown }).iv;
  assert.equal(await rawSetting(`owed_updates_aside:${OWNER_UNPROVEN}:${String(iv)}`), null, 'nothing was set aside either');
});

test('S3 damaged bytes are empty with a line, never a restore stopper; clearAll deletes the row with the identity data', async () => {
  await initSessionKey(PASS);
  const proven = await mintFixtureOwner('owed-damaged');
  await installProvenOwner(proven);
  await putRawSetting({ key: keyOf(OWNER_QUEUE_ONLY), value: { enc_version: 999, iv: 'bad-queue-only', ciphertext: 'bad' } });
  assert.equal((await readOwedUpdates(OWNER_QUEUE_ONLY)).state, 'unreadable');
  assert.equal(await deviceHoldsOwner(OWNER_QUEUE_ONLY), false, 'damaged work-queue bytes never refuse a restore');
  await putRawSetting({ key: keyOf(proven.fingerprint), value: { enc_version: 999, iv: 'bad', ciphertext: 'bad' } });
  assert.equal((await readOwedUpdates(proven.fingerprint)).state, 'unreadable');
  const action = await prepareOwedSend(proven.fingerprint, { method: 'site', value: 'https://new.example', people: [PERSON_2], at: new Date(4_000).toISOString() });
  assert.equal(action.unreadable, true);
  assert.equal((await readOwedUpdates(proven.fingerprint)).state, 'ok');

  assert.ok(await rawSetting(keyOf(proven.fingerprint)), 'control: row present before clear');
  await clearAll('I understand this deletes all keys');
  assert.equal(await rawSetting(keyOf(proven.fingerprint)), null);
});

test('S5 a foreign key that merely opens under the session is not proof; the unreadable row is left exactly alone', async () => {
  await initSessionKey(PASS);
  const victim = await mintFixtureOwner('owed-victim');
  const attacker = await mintFixtureOwner('owed-attacker');
  await installProvenOwner(victim);
  // A row sealed for this device and labelled with the victim's store key, but containing another person's key material.
  await storeKey(victim.fingerprint, attacker.classical.privateKey, attacker.classical.passphrase);

  await prepareOwedSend(OWNER_B, { method: 'signal', value: VALUE_1, people: [PERSON_1], at: new Date(7_000).toISOString() });
  const foreign = await rawSetting<{ key: string; value: { iv?: unknown } }>(keyOf(OWNER_B));
  assert.ok(foreign, 'control: foreign row exists');
  await putRawSetting({ key: keyOf(victim.fingerprint), value: foreign.value });
  const before = await rawSetting(keyOf(victim.fingerprint));
  assert.equal((await readOwedUpdates(victim.fingerprint)).state, 'unreadable');

  const action = await prepareOwedSend(victim.fingerprint, { method: 'email', value: VALUE_2, people: [PERSON_2], at: new Date(8_000).toISOString() });
  assert.equal(action.refused, 'uncheckable', 'only a key proven to belong to the owner may authorize replacement');
  assert.deepEqual(await rawSetting(keyOf(victim.fingerprint)), before, 'the unproven Send wrote nothing');
  assert.equal(await rawSetting(`owed_updates_aside:${victim.fingerprint}:${String(foreign.value.iv)}`), null, 'nothing was set aside either');
});
