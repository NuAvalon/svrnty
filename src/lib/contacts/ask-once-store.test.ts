// The ask-once store: draw, answer, read-back, the server's list, "Not now". Real stores (fake-indexeddb, real sealing); only the server call and the failures are injected.
//   A1  draw: people with no answer are asked; somebody who answered, a person with a No saved at the Gate, and a blocked person are not
//   A2  Yes: every person in the set becomes shown in ONE commit and the result is SAVED, judged from the stored rows
//   A3  No with an exception: the exception is shown, the rest private
//   A4  a write that fails changes NOTHING and says so (ASK_SAVE_ERROR)
//   A5  somebody is blocked after the draw: never written, never opened on the server
//   A6  somebody answered after the draw (their own No): they keep it; the result says PARTIAL
//   A7  saved choices that cannot be read: nobody is drawn; a Yes (or a No with an exception) is refused and nothing is written; a plain No goes on
//   A8  the read-back fails: ASK_CHECK_ERROR, never SAVED; a private is still told to the server
//   A9  the server's allowed list follows the STORED record of each written person, once each
//   A10 "Not now" writes ONE settings row and nothing else; the question waits 72 hours; a row that is not a time means ask
//   A11 (source) the store file writes only through updateContactsWithin and the one "Not now" row
//   B1  an INCOMING poll write (sync arrival, a contact's update) while the answer holds the book: deferred, not run, not lost; it runs after
//   B2  a poll write already in flight when the answer starts: the answer WAITS for it, then writes
//   B3  a poll write held longer than the lock wait (10 s): the answer fails with ASK_SAVE_ERROR, nothing changed, and a later answer works
//   B4  another tab's Block (a safety write) during the answer: it does not wait for the answer; the blocked person is not written
//   B5  a NEW contact added during the answer: neither is lost
// Run: npx tsx --test src/lib/contacts/ask-once-store.test.ts
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import {
  initSessionKey, lockSession, storeKey, setActiveFingerprint, addContact, addContactFromFile, enqueueGateArrival, getContactByFingerprint, updateContact, updateContactsWithin, pendingVisibilitySettingKey, pendingVisibilityPutOp,
} from '@/lib/identity/client-store';
import { recordPendingVisibility } from '@/lib/contacts/pending-visibility';
import { readKnowChoice, readVisibility } from '@/lib/contacts/contact-visibility';
import { NOT_NOW_WAIT_MS } from './ask-once';
import { withSafetyWrite, pollWriteUnlessSafety, SAFETY_LOCK_WAIT_MS, type LockManagerLike } from './safety-write';
import { realAskOnceDeps, drawAskOnceNow, answerAskOnceNow, notNowAskOnce, askOnceDueNow, type AskOnceStoreDeps } from './ask-once-store';

let alice: HybridRecipient; let bob: HybridRecipient; let carol: HybridRecipient; let dave: HybridRecipient; let erin: HybridRecipient; let frank: HybridRecipient; let gina: HybridRecipient;
before(async () => { [alice, bob, carol, dave, erin, frank, gina] = await Promise.all([1, 2, 3, 4, 5, 6, 7].map(() => mintHybridRecipient())); });
const A = () => alice.fingerprint;
const body = (p: HybridRecipient) => ({ name: 'P', email: '', fingerprint: p.fingerprint, public_key: p.publicKeyArmored, pq_kem_public_key: p.pqKemPublicKey, pq_sig_public_key: p.pqSigPublicKey, trust_level: 'unverified' });
const byHand = (p: HybridRecipient) => addContact(A(), { ...body(p), metadata: { connection_method: 'manual' } } as never);
const fromFile = (p: HybridRecipient) => addContactFromFile(A(), { ...body(p), trust_level: 'known', epoch: 0, version: 0 } as never);
const arrivalOf = (p: HybridRecipient) => ({ fingerprint: p.fingerprint, displayName: 'x', publicKeyArmored: p.publicKeyArmored, pqKemPublicKey: p.pqKemPublicKey, pqSigPublicKey: p.pqSigPublicKey, epoch: 0, inviteNonce: 'n', mintChannel: 'in_person', arrivedAt: new Date().toISOString(), direction: 'inbound_joiner' });
const rowOf = async (p: HybridRecipient) => (await getContactByFingerprint(A(), p.fingerprint))!;
const choiceOf = async (p: HybridRecipient) => readKnowChoice((await rowOf(p)).metadata);
const seenOf = async (p: HybridRecipient) => readVisibility((await rowOf(p)).metadata);

// A contact from before the setting: no answer on the row.
const legacy = async (people: HybridRecipient[]) => {
  const ids = await Promise.all(people.map(async (p) => (await rowOf(p)).id));
  await updateContactsWithin(A(), (read) => new Map(read.rows.filter((r) => ids.includes(r.id)).map((r) => [r.id, { connection_method: 'manual' }] as const)));
};
// bob, carol, dave never answered; erin answered 'pending' (a stored value, not "never asked"); frank has a No saved at the Gate and never answered.
beforeEach(async () => {
  lockSession(); (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass'); await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase); await setActiveFingerprint(alice.fingerprint);
  await enqueueGateArrival(A(), arrivalOf(frank) as never);
  for (const p of [bob, carol, dave, erin]) await byHand(p);
  await fromFile(frank);
  await legacy([bob, carol, dave, frank]);
  // The No is written after the add on purpose: an add forgets the person's saved Gate switch in its own commit, so a contact that has one beside it is the state a device holds from before.
  await putSaved({ [frank.fingerprint]: { v: 'off', at: Date.now() } }, null);
});

const rawDb = () => new Promise<IDBDatabase>((ok, no) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
async function rawAll(store: string): Promise<Array<{ key?: string; id?: string }>> {
  const db = await rawDb();
  try { return await new Promise((ok, no) => { const q = db.transaction(store, 'readonly').objectStore(store).getAll(); q.onsuccess = () => ok(q.result); q.onerror = () => no(q.error); }); } finally { db.close(); }
}
async function rawPut(store: string, row: unknown): Promise<void> {
  const db = await rawDb();
  try { await new Promise<void>((ok, no) => { const tx = db.transaction(store, 'readwrite'); tx.objectStore(store).put(row); tx.oncomplete = () => ok(); tx.onerror = () => no(tx.error); }); } finally { db.close(); }
}
const keyOfPerson = (p: HybridRecipient) => p.fingerprint;
const drawnPeople = async (): Promise<{ set: Array<{ key: string; rowIds: readonly string[] }>; names: string[] }> => {
  const d = await drawAskOnceNow(A());
  assert.equal(d.kind, 'ASK');
  if (d.kind !== 'ASK') throw new Error('nothing drawn');
  const byId = new Map<string, string>();
  for (const p of [bob, carol, dave, erin, frank]) byId.set((await rowOf(p)).id, p.fingerprint);
  return { set: [...d.set], names: d.set.map((s) => byId.get(s.key)!) };
};
const recorder = () => { const calls: Array<{ senderFp: string; consent: { openVisibility: boolean; blocked: boolean; trusted: boolean; perContactPrivate: boolean } }> = []; const deps: AskOnceStoreDeps = { ...realAskOnceDeps, reconcile: (a) => { calls.push({ senderFp: a.senderFp, consent: a.consent as never }); } }; return { calls, deps }; };

test('A1 draw: bob, carol, dave are asked; erin (answered pending), frank (a No saved at the Gate) are not; a blocked person is not', async () => {
  await updateContact((await rowOf(dave)).id, { blocked: true } as never);
  const { names } = await drawnPeople();
  assert.deepEqual([...names].sort(), [bob.fingerprint, carol.fingerprint].sort());
});

test('A2 Yes: all of them shown in one commit, SAVED 3, read from the stored rows', async () => {
  const { set } = await drawnPeople();
  const { calls, deps } = recorder();
  assert.equal(set.length, 3);
  const r = await answerAskOnceNow(A(), set, 'yes', [], deps);
  assert.deepEqual(r, { kind: 'SAVED', saved: 3 });
  for (const p of [bob, carol, dave]) { assert.equal(await choiceOf(p), 'shown'); assert.equal(await seenOf(p), 'visible'); }
  assert.equal(await choiceOf(erin), 'pending', 'somebody outside the set was not written');
  assert.equal(calls.length, 3, 'each written person is told to the server once');
  assert.ok(calls.every((c) => c.consent.perContactPrivate === false), 'the consent is read from the STORED record: shown is not private');
});

test('A3 No with one exception: the exception is shown, the other two private', async () => {
  const { set, names } = await drawnPeople();
  const exceptionKey = set[names.indexOf(carol.fingerprint)].key;
  const r = await answerAskOnceNow(A(), set, 'no', [exceptionKey]);
  assert.deepEqual(r, { kind: 'SAVED', saved: 3 });
  assert.equal(await seenOf(carol), 'visible'); assert.equal(await choiceOf(carol), 'shown');
  for (const p of [bob, dave]) { assert.equal(await seenOf(p), 'hidden'); assert.equal(await choiceOf(p), 'private'); }
});

test('A4 the book is locked after the draw: the write is refused, NOTHING is changed, ASK_SAVE_ERROR, and the server is told nothing', async () => {
  const { set } = await drawnPeople(); const before = JSON.stringify(await rawAll('contacts'));
  const { calls, deps } = recorder();
  lockSession();
  assert.deepEqual(await answerAskOnceNow(A(), set, 'yes', [], deps), { kind: 'ASK_SAVE_ERROR' });
  assert.equal(JSON.stringify(await rawAll('contacts')), before);
  assert.equal(calls.length, 0);
  assert.deepEqual(await answerAskOnceNow(A(), set, 'yes', [], { ...deps, bulk: () => Promise.reject(new Error('disk full')) }), { kind: 'ASK_SAVE_ERROR' });
});

test('A5 carol is blocked after the draw: never written, never opened on the server; the others are SAVED', async () => {
  const { set } = await drawnPeople();
  await updateContact((await rowOf(carol)).id, { blocked: true } as never);
  const { calls, deps } = recorder();
  const r = await answerAskOnceNow(A(), set, 'yes', [], deps);
  assert.deepEqual(r, { kind: 'SAVED', saved: 2 });
  assert.equal(await choiceOf(carol), 'unasked'); assert.notEqual(await seenOf(carol), 'visible');
  assert.deepEqual(calls.map((c) => c.senderFp).sort(), [bob.fingerprint, dave.fingerprint].sort());
  assert.ok(calls.every((c) => !c.consent.blocked));
});

test('A6 dave said No himself after the draw: he keeps it, a Yes does not turn it into shown; the result is PARTIAL', async () => {
  const { set } = await drawnPeople();
  await recordPendingVisibility(arrivalOf(dave), false, 'none'); // a contact already: the No goes onto the contact
  assert.equal(await choiceOf(dave), 'private', 'PRECONDITION: dave answered');
  const r = await answerAskOnceNow(A(), set, 'yes', []);
  assert.deepEqual(r, { kind: 'ASK_PARTIAL', saved: 2, others: 1 });
  assert.equal(await seenOf(dave), 'hidden');
});

test('A6b a saved No (kept at the Gate) belongs to somebody who is in the set: a Yes leaves them hidden and unanswered, and the result says PARTIAL, never SAVED', async () => {
  const { set } = await drawnPeople(); const frankRow = await rowOf(frank);
  const withFrank = [...set, { key: frankRow.id, rowIds: [frankRow.id] }]; // as if his No had been saved after the question was drawn
  const r = await answerAskOnceNow(A(), withFrank, 'yes', []);
  assert.deepEqual(r, { kind: 'ASK_PARTIAL', saved: 3, others: 1 });
  assert.notEqual(await seenOf(frank), 'visible', 'shown beside his own saved No');
  assert.equal(await choiceOf(frank), 'unasked', 'his row was not written');
});

test('A7a saved choices that cannot be read: nobody is drawn (a saved No could be among them)', async () => {
  const key = pendingVisibilitySettingKey(A());
  await rawPut('settings', { key, value: { iv: 'x', ciphertext: 'y' } });
  assert.deepEqual(await drawAskOnceNow(A()), { kind: 'ASK_UNREADABLE' });
});

test('A7b the record becomes unreadable between the draw and the answer: a Yes is REFUSED and nothing is written; a No with an exception is refused too; a plain No goes on', async () => {
  const { set, names } = await drawnPeople();
  await rawPut('settings', { key: pendingVisibilitySettingKey(A()), value: { iv: 'x', ciphertext: 'y' } });
  const before = JSON.stringify(await rawAll('contacts'));
  assert.deepEqual(await answerAskOnceNow(A(), set, 'yes', []), { kind: 'ASK_REFUSED' });
  assert.deepEqual(await answerAskOnceNow(A(), set, 'no', [set[names.indexOf(bob.fingerprint)].key]), { kind: 'ASK_REFUSED' });
  assert.equal(JSON.stringify(await rawAll('contacts')), before, 'nothing written by a refused answer');
  const r = await answerAskOnceNow(A(), set, 'no', []);
  assert.equal(r.kind, 'SAVED'); assert.equal(await seenOf(bob), 'hidden'); assert.equal(await choiceOf(bob), 'private');
});

const DAY = 24 * 3600 * 1000;
const putSaved = async (map: Record<string, { v: 'on' | 'off'; at: number }>, lostAt: number | null) =>
  rawPut('settings', ((await pendingVisibilityPutOp(A(), map, lostAt)) as { value: unknown }).value);

for (const days of [31, 400]) {
  test(`A12-${days} a Gate No of ${days} days is still a No: frank is never drawn, and a Yes with him in the set writes nothing for him`, async () => {
    await putSaved({ [frank.fingerprint]: { v: 'off', at: Date.now() - days * DAY } }, null);
    const { set, names } = await drawnPeople();
    assert.ok(!names.includes(frank.fingerprint), 'an old No is not a reason to ask again');
    const frankRow = await rowOf(frank);
    const r = await answerAskOnceNow(A(), [...set, { key: frankRow.id, rowIds: [frankRow.id] }], 'yes', []);
    assert.deepEqual(r, { kind: 'ASK_PARTIAL', saved: 3, others: 1 });
    assert.notEqual(await seenOf(frank), 'visible', 'shown beside his own saved No');
    assert.equal(await choiceOf(frank), 'unasked', 'his row was not written');
  });
}

test('A13 saved choices that LOST entries: nobody is drawn; a Yes (or a No with an exception) drawn before the loss is refused and nothing is written; a plain No goes on', async () => {
  const { set, names } = await drawnPeople();
  await putSaved({}, Date.now() - 1000);
  assert.deepEqual(await drawAskOnceNow(A()), { kind: 'ASK_UNREADABLE' });
  const before = JSON.stringify(await rawAll('contacts'));
  assert.deepEqual(await answerAskOnceNow(A(), set, 'yes', []), { kind: 'ASK_REFUSED' });
  assert.deepEqual(await answerAskOnceNow(A(), set, 'no', [set[names.indexOf(bob.fingerprint)].key]), { kind: 'ASK_REFUSED' });
  assert.equal(JSON.stringify(await rawAll('contacts')), before, 'nothing written by a refused answer');
  assert.equal((await answerAskOnceNow(A(), set, 'no', [])).kind, 'SAVED');
});

test('A13b control: a loss older than the 30 day window does not stop the draw', async () => {
  await putSaved({ [frank.fingerprint]: { v: 'off', at: Date.now() } }, Date.now() - 31 * DAY);
  assert.equal((await drawAskOnceNow(A())).kind, 'ASK');
});

test('A8 the read-back fails: ASK_CHECK_ERROR (never SAVED), and the private ones are still told to the server', async () => {
  const { set } = await drawnPeople();
  const { calls, deps } = recorder(); let n = 0;
  const r = await answerAskOnceNow(A(), set, 'no', [], { ...deps, bulk: (o, d) => (++n === 2 ? Promise.reject(new Error('read failed')) : realAskOnceDeps.bulk(o, d)) });
  assert.deepEqual(r, { kind: 'ASK_CHECK_ERROR' });
  assert.equal(await choiceOf(bob), 'private', 'the write itself went through');
  assert.equal(calls.length, 3); assert.ok(calls.every((c) => !c.consent.openVisibility && !c.consent.trusted));
  // a Yes whose read-back fails tells the server nothing: "show" opens nothing here
  const yes = recorder(); n = 0;
  await legacy([bob, carol, dave]);
  const set2 = (await drawnPeople()).set;
  assert.deepEqual(await answerAskOnceNow(A(), set2, 'yes', [], { ...yes.deps, bulk: (o, d) => (++n === 2 ? Promise.reject(new Error('read failed')) : realAskOnceDeps.bulk(o, d)) }), { kind: 'ASK_CHECK_ERROR' });
  assert.equal(yes.calls.length, 0);
});

test('A9 the server is told what is STORED: one call per written person, from the stored record', async () => {
  const { set } = await drawnPeople();
  const { calls, deps } = recorder();
  await answerAskOnceNow(A(), set, 'no', [], deps);
  assert.deepEqual(calls.map((c) => c.senderFp).sort(), [bob, carol, dave].map(keyOfPerson).sort());
  assert.ok(calls.every((c) => c.consent.openVisibility === false), 'private opens nothing');
  assert.ok(calls.every((c) => c.consent.perContactPrivate === true), 'the consent is read from the STORED record: private is private');
});

test('A10 "Not now": the contacts are byte for byte as they were and the settings differ in ONE row; the question waits 72 hours', async () => {
  const contacts = JSON.stringify(await rawAll('contacts')); const settings = await rawAll('settings');
  assert.equal(await askOnceDueNow(A(), 1_000_000), true, 'never put off: asked');
  assert.deepEqual(await notNowAskOnce(A(), 1_000_000), { kind: 'NOT_NOW_SAVED' });
  assert.equal(JSON.stringify(await rawAll('contacts')), contacts);
  const after = await rawAll('settings');
  const was = new Map(settings.map((s) => [s.key, JSON.stringify(s)])); const changed = after.filter((s) => was.get(s.key) !== JSON.stringify(s)).map((s) => s.key);
  assert.deepEqual(changed, [`ask_once_not_now:${A()}`]);
  assert.equal(after.length, settings.length + 1);
  assert.equal(await askOnceDueNow(A(), 1_000_000 + NOT_NOW_WAIT_MS - 1), false);
  assert.equal(await askOnceDueNow(A(), 1_000_000 + NOT_NOW_WAIT_MS), true);
  assert.equal((await drawAskOnceNow(A())).kind, 'ASK', 'putting it off did not take anybody out of the set');
  await rawPut('settings', { key: `ask_once_not_now:${A()}`, value: 'soon' });
  assert.equal(await askOnceDueNow(A(), 1_000_001), true, 'a row that is not a time means ask');
  assert.deepEqual(await notNowAskOnce(A(), Number.NaN), { kind: 'ASK_SAVE_ERROR' }, 'a time that cannot be stored is said');
});

test('A11 (source) the store file writes only through updateContactsWithin and the one "Not now" row', () => {
  const src = readFileSync(new URL('./ask-once-store.ts', import.meta.url), 'utf8');
  for (const forbidden of ['updateContact(', 'setContactVisibility', 'txPut', 'removeContact', 'addContact', 'writeVisibilityDefault']) assert.ok(!src.includes(forbidden), `the store file must not use ${forbidden}`);
  const code = src.split('\n').filter((l) => !l.trim().startsWith('//')).join('\n');
  assert.equal(code.split('updateContactsWithin').length - 1, 2, 'imported once and named once in the real deps');
});

// ── INCOMING writes while the answer holds the book ──────────────────────────────────────────────────────────────────────────────────────────────────────────────
// Node has no navigator.locks, so a fake with the real rules (shared/exclusive, a queue, ifAvailable, abort) is installed for these tests only.
type Mode = 'shared' | 'exclusive';
class FakeLocks implements LockManagerLike {
  private held = new Map<string, Mode[]>(); private queue = new Map<string, Array<{ mode: Mode; grant: () => void }>>();
  private modes(n: string) { return this.held.get(n) ?? []; }
  private waiting(n: string) { return this.queue.get(n) ?? []; }
  private conflicts(n: string, m: Mode) { const h = this.modes(n); return m === 'exclusive' ? h.length > 0 : h.includes('exclusive'); }
  private take(n: string, m: Mode) { this.held.set(n, [...this.modes(n), m]); }
  private release(n: string, m: Mode) { const h = [...this.modes(n)]; h.splice(h.indexOf(m), 1); this.held.set(n, h); const q = this.waiting(n); while (q.length && !this.conflicts(n, q[0].mode)) { const w = q.shift()!; this.take(n, w.mode); w.grant(); } }
  async request(name: string, o: { mode?: Mode; ifAvailable?: boolean; signal?: AbortSignal }, cb: (lock: unknown) => Promise<unknown> | unknown): Promise<unknown> {
    const mode: Mode = o.mode ?? 'exclusive'; const free = this.waiting(name).length === 0 && !this.conflicts(name, mode);
    if (o.ifAvailable && !free) return cb(null);
    if (!free) await new Promise<void>((ok, no) => { const w = { mode, grant: ok }; this.queue.set(name, [...this.waiting(name), w]); o.signal?.addEventListener('abort', () => { const q = this.waiting(name); const i = q.indexOf(w); if (i >= 0) { q.splice(i, 1); no(Object.assign(new Error('aborted'), { name: 'AbortError' })); } }); });
    else this.take(name, mode);
    try { return await cb({ name }); } finally { this.release(name, mode); }
  }
}
async function withFakeLocks<T>(run: () => Promise<T>): Promise<T> {
  const nav = (globalThis as { navigator?: object }).navigator ?? ((globalThis as { navigator?: object }).navigator = {});
  Object.defineProperty(nav, 'locks', { value: new FakeLocks(), configurable: true });
  try { return await run(); } finally { delete (nav as { locks?: unknown }).locks; }
}
const settle = <T,>(p: Promise<T>, ms: number) => Promise.race([p.then((v) => ({ done: true as const, v })), new Promise<{ done: false }>((r) => setTimeout(() => r({ done: false }), ms))]);
const during = (hook: () => Promise<void>): AskOnceStoreDeps => { let first = true; return { ...realAskOnceDeps, bulk: (o, d) => realAskOnceDeps.bulk(o, async (read) => { if (first) { first = false; await hook(); } return d(read); }) }; };

test('B1 a poll write that comes while the answer holds the book is DEFERRED (not run, not lost); the same write runs once the answer is done', () => withFakeLocks(async () => {
  const { set } = await drawnPeople(); let polled: unknown = 'never'; let ran = 0;
  const r = await answerAskOnceNow(A(), set, 'yes', [], during(async () => { polled = await pollWriteUnlessSafety(async () => { ran++; }); }));
  assert.deepEqual(r, { kind: 'SAVED', saved: 3 });
  assert.deepEqual(polled, { deferred: true }, 'the poll write was told to try later');
  assert.equal(ran, 0, 'it did not run beside the answer');
  assert.deepEqual(await pollWriteUnlessSafety(async () => { ran++; return 'applied'; }), { deferred: false, value: 'applied' }, 'the next poll applies it');
  assert.equal(ran, 1);
}));

test('B2 a poll write already running when the answer starts: the answer WAITS for it, then writes (nothing lost)', () => withFakeLocks(async () => {
  const { set } = await drawnPeople(); let release!: () => void; const gate = new Promise<void>((r) => { release = r; });
  const poll = pollWriteUnlessSafety(() => gate); // holds the book, exclusive
  await new Promise((r) => setTimeout(r, 20));
  const before = JSON.stringify(await rawAll('contacts')); const t0 = Date.now();
  const answer = answerAskOnceNow(A(), set, 'yes', []);
  assert.equal((await settle(answer, 300)).done, false, 'still waiting for the poll write');
  assert.equal(JSON.stringify(await rawAll('contacts')), before, 'nothing written while it waits');
  release(); await poll;
  assert.deepEqual(await answer, { kind: 'SAVED', saved: 3 });
  assert.ok(Date.now() - t0 >= 300, 'the wait is the length of the poll write');
}));

test(`B3 a poll write held longer than the lock wait (${SAFETY_LOCK_WAIT_MS} ms): ASK_SAVE_ERROR, nothing changed, nothing told to the server; a later answer works`, { timeout: 60_000 }, () => withFakeLocks(async () => {
  const { set } = await drawnPeople(); let release!: () => void; const gate = new Promise<void>((r) => { release = r; });
  const poll = pollWriteUnlessSafety(() => gate); await new Promise((r) => setTimeout(r, 20));
  const before = JSON.stringify(await rawAll('contacts')); const { calls, deps } = recorder(); const t0 = Date.now();
  assert.deepEqual(await answerAskOnceNow(A(), set, 'yes', [], deps), { kind: 'ASK_SAVE_ERROR' });
  const waited = Date.now() - t0;
  assert.ok(waited >= SAFETY_LOCK_WAIT_MS - 200 && waited < SAFETY_LOCK_WAIT_MS + 3_000, `gave up at the lock wait, not before and not hanging: ${waited} ms`);
  assert.equal(JSON.stringify(await rawAll('contacts')), before); assert.equal(calls.length, 0);
  release(); await poll;
  assert.deepEqual(await answerAskOnceNow(A(), set, 'yes', []), { kind: 'SAVED', saved: 3 });
}));

test('B4 another tab Blocks carol (a safety write) during the answer: it does NOT wait for the answer, and carol is not written', () => withFakeLocks(async () => {
  const { set } = await drawnPeople(); const carolId = (await rowOf(carol)).id; let blocked = 'never';
  const r = await answerAskOnceNow(A(), set, 'yes', [], during(async () => {
    const done = await settle(withSafetyWrite(carolId, () => updateContact(carolId, { blocked: true } as never)), 5_000);
    blocked = done.done ? 'finished inside the answer' : 'waited for the answer';
  }));
  assert.equal(blocked, 'finished inside the answer');
  assert.deepEqual(r, { kind: 'SAVED', saved: 2 });
  assert.equal((await rowOf(carol)).blocked, true, 'the Block is kept'); assert.equal(await choiceOf(carol), 'unasked', 'carol was not written');
}));

test('B5 a NEW contact added during the answer: both are kept, the answer is read again, the new person is not in the set', () => withFakeLocks(async () => {
  const { set } = await drawnPeople();
  const r = await answerAskOnceNow(A(), set, 'yes', [], during(async () => { await byHand(gina); }));
  assert.deepEqual(r, { kind: 'SAVED', saved: 3 });
  assert.equal(await choiceOf(gina), 'pending', 'the new contact kept the answer it was added with');
  for (const p of [bob, carol, dave]) assert.equal(await choiceOf(p), 'shown');
}));
