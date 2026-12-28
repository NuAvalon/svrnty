// CUR-2 — method-history unit tests. the log is sealed at rest, so these run the real client-store against fake-indexeddb (a test double), with an unlocked
// session and an owner whose key record that session opens. The sealing, migration and lock rules themselves are pinned in src/lib/identity/owner-data.test.ts.
// Run: npx tsx --test src/components/identity/method-history.test.ts

import 'fake-indexeddb/auto';
import assert from 'node:assert/strict';
import { beforeEach, test } from 'node:test';
import { initSessionKey, lockSession, readOwedUpdates, storeKey } from '@/lib/identity/client-store';
import { prepareOwedSend, settleInitialOwedSend, stopSendingOwed } from '@/lib/sync/owed-live';
import { emptyOwedUpdatesRow, owedLiveCounts } from '@/lib/contacts/owed-updates';
import { mintFixtureOwner } from '@/lib/identity/owner-keys-test-fixture';
import { __resetOwnerDataForTests, loadOwnerRow, whenOwnerRowWritten } from '@/lib/identity/owner-data';
import {
  METHOD_HISTORY_ROW,
  appendMethodRevision,
  latestRevision,
  loadMethodHistory,
  requestRestorePrevious,
  revisionsForPeer,
  summarizeRevision,
  forgetRecipients,
  upsertOwedOutcomeRevision,
  acceptedAnswerPeopleForLiveCount,
} from './method-history';

const PASS = 'method-history-test-passphrase';
const PEER = 'bb'.repeat(20);
let n = 0;

function memStorage() {
  const map = new Map<string, string>();
  return {
    getItem: (k: string) => (map.has(k) ? map.get(k)! : null),
    setItem: (k: string, v: string) => {
      map.set(k, v);
    },
    removeItem: (k: string) => {
      map.delete(k);
    },
    clear: () => map.clear(),
  };
}

/** A fresh owner with a key record the session opens, its (empty) log loaded. */
async function owner(): Promise<string> {
  await initSessionKey(PASS);
  const o = `${(++n).toString(16).padStart(2, '0')}`.repeat(32).slice(0, 64);
  await storeKey(o, `pk-${o}`, PASS);
  await loadOwnerRow(METHOD_HISTORY_ROW, o);
  return o;
}

beforeEach(() => {
  lockSession();
  __resetOwnerDataForTests();
  (globalThis as unknown as { localStorage: ReturnType<typeof memStorage> }).localStorage = memStorage();
});

test('append + load method history', async () => {
  const OWNER = await owner();
  const a = appendMethodRevision(OWNER, {
    kind: 'email',
    value: 'old@x.co',
    recipientFingerprints: [PEER],
  });
  const b = appendMethodRevision(OWNER, {
    kind: 'email',
    value: 'new@x.co',
    previousValue: 'old@x.co',
    recipientFingerprints: [PEER],
  });
  assert.ok(a && b, 'both appends accepted');
  const list = loadMethodHistory(OWNER);
  assert.equal(list.length, 2);
  assert.equal(a.localVersion, 1);
  assert.equal(b.localVersion, 2);
  assert.equal(latestRevision(list)?.value, 'new@x.co');
  assert.match(summarizeRevision(b), /email/);
});

test('revisionsForPeer falls back to full log when none tagged', async () => {
  const OWNER = await owner();
  appendMethodRevision(OWNER, { kind: 'site', value: 'https://a.example' });
  const all = loadMethodHistory(OWNER);
  assert.equal(revisionsForPeer(all, PEER).length, 1);
});

test('restore-previous appends draft and honestly reports signing-not-live', async () => {
  const OWNER = await owner();
  appendMethodRevision(OWNER, {
    kind: 'email',
    value: 'one@x.co',
    recipientFingerprints: [PEER],
  });
  const second = appendMethodRevision(OWNER, {
    kind: 'email',
    value: 'two@x.co',
    previousValue: 'one@x.co',
    recipientFingerprints: [PEER],
  });
  assert.ok(second);
  const result = await requestRestorePrevious({
    ownerFingerprint: OWNER,
    revisionId: second.id,
  });
  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.reason, 'signing-not-live');
  const list = loadMethodHistory(OWNER);
  assert.equal(list.length, 3);
  assert.equal(list[2].value, 'one@x.co');
  assert.equal(list[2].status, 'local-only');
});

test('restore with no previous fails honestly', async () => {
  const OWNER = await owner();
  const only = appendMethodRevision(OWNER, { kind: 'phone', value: '+1' });
  assert.ok(only);
  const result = await requestRestorePrevious({
    ownerFingerprint: OWNER,
    revisionId: only.id,
  });
  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.reason, 'no-previous');
});


test('W2 forget who I told clears the exact change from both rows and leaves no name or recipient id behind', async () => {
  const OWNER = await owner();
  const PERSON = 'c'.repeat(64);
  await prepareOwedSend(OWNER, { method: 'email', value: 'new@x.co', people: [PERSON], at: new Date(1_000).toISOString() });
  const rev = appendMethodRevision(OWNER, { kind: 'email', value: 'new@x.co', recipientFingerprints: [PERSON] });
  assert.ok(rev);
  assert.equal(await forgetRecipients(OWNER, rev.id), true);
  await new Promise((resolve) => setTimeout(resolve, 50));
  const after = loadMethodHistory(OWNER).find((r) => r.id === rev.id);
  assert.deepEqual(after?.recipientFingerprints, []);
  assert.equal(after?.recipientsForgotten, true);
  const owed = await readOwedUpdates(OWNER);
  assert.equal(owed.state, 'ok');
  if (owed.state === 'ok') assert.equal(JSON.stringify(owed.value).includes(PERSON), false);
  assert.equal(JSON.stringify(loadMethodHistory(OWNER)).includes(PERSON), false);
  assert.equal(JSON.stringify(loadMethodHistory(OWNER)).includes('Alice Example'), false, 'no name was ever in either row');
});


test('W2-C forget clears the derived owed person when the contact row fingerprint is a different stored spelling/id', async () => {
  const OWNER = await owner();
  const person = await mintFixtureOwner('history-person');
  const storedFingerprint = 'e'.repeat(64);
  assert.notEqual(storedFingerprint, person.fingerprint, 'control: the stored fingerprint really is not the derived person id');
  const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  try {
    await new Promise<void>((res, rej) => {
      const tx = db.transaction('contacts', 'readwrite');
      tx.objectStore('contacts').put({
        id: crypto.randomUUID(),
        owner_fingerprint: OWNER,
        fingerprint: storedFingerprint,
        name: 'Legacy Stored Id',
        email: '',
        public_key: person.publicKey,
        pq_kem_public_key: person.identity.post_quantum.kem_public_key,
        pq_sig_public_key: person.identity.post_quantum.sig_public_key,
        trust_level: 'known',
        added_at: new Date().toISOString(),
      });
      tx.oncomplete = () => res();
      tx.onerror = () => rej(tx.error);
    });
  } finally { db.close(); }

  await prepareOwedSend(OWNER, { method: 'signal', value: '+1555', people: [person.fingerprint], at: new Date(2_000).toISOString() });
  const rev = appendMethodRevision(OWNER, { kind: 'signal', value: '+1555', recipientFingerprints: [storedFingerprint] });
  assert.ok(rev);
  const outcome = upsertOwedOutcomeRevision(OWNER, { kind: 'signal', value: '+1555', recipientFingerprints: [person.fingerprint], owedOutcome: { result: 'not-sent' } });
  const otherValue = upsertOwedOutcomeRevision(OWNER, { kind: 'signal', value: '+1666', recipientFingerprints: [person.fingerprint], owedOutcome: { result: 'not-sent' } });
  assert.ok(outcome && otherValue);
  assert.equal(await forgetRecipients(OWNER, rev.id), true);
  const owed = await readOwedUpdates(OWNER);
  assert.equal(owed.state, 'ok');
  if (owed.state === 'ok') assert.equal(owed.value.people.some((p) => p.person === person.fingerprint), false, 'the key-derived owed id is gone');
  const after = loadMethodHistory(OWNER).find((r) => r.id === rev.id);
  assert.deepEqual(after?.recipientFingerprints, []);
  const outcomeAfter = loadMethodHistory(OWNER).find((r) => r.id === outcome.id);
  assert.deepEqual(outcomeAfter?.recipientFingerprints, [], 'outcome lines of the same method and value are cleared too');
  const otherAfter = loadMethodHistory(OWNER).find((r) => r.id === otherValue.id);
  assert.deepEqual(otherAfter?.recipientFingerprints, [person.fingerprint], 'another value of the same method is untouched');
});



test('S/W2-C2 forget collects every history line of the same method+value, not only the tapped line', async () => {
  const OWNER = await owner();
  const x = 'a'.repeat(64);
  const y = 'b'.repeat(64);
  await prepareOwedSend(OWNER, { method: 'signal', value: '+1555', people: [x], at: new Date(3_000).toISOString() });
  await prepareOwedSend(OWNER, { method: 'signal', value: '+1555', people: [y], at: new Date(4_000).toISOString() });
  const firstSend = appendMethodRevision(OWNER, { kind: 'signal', value: '+1555', recipientFingerprints: [x] });
  const secondSend = appendMethodRevision(OWNER, { kind: 'signal', value: '+1555', recipientFingerprints: [y] });
  assert.ok(firstSend && secondSend);
  assert.equal(await forgetRecipients(OWNER, firstSend.id), true);
  const owed = await readOwedUpdates(OWNER);
  assert.equal(owed.state, 'ok');
  if (owed.state === 'ok') {
    assert.equal(owed.value.people.some((p) => p.person === x), false);
    assert.equal(owed.value.people.some((p) => p.person === y), false, 'planted fault: the second same-value Send stays owed after forgotten is shown');
  }
  for (const rev of loadMethodHistory(OWNER).filter((r) => r.kind === 'signal' && r.value === '+1555')) {
    assert.deepEqual(rev.recipientFingerprints, [], 'every line of that change is cleared');
  }
});

test('S/W2-C3 a book that cannot be read makes forget end not-forgotten rather than partially forgotten', async () => {
  const OWNER = await owner();
  const person = 'c'.repeat(64);
  await prepareOwedSend(OWNER, { method: 'signal', value: '+1555', people: [person], at: new Date(5_000).toISOString() });
  const rev = appendMethodRevision(OWNER, { kind: 'signal', value: '+1555', recipientFingerprints: [person] });
  assert.ok(rev);
  assert.equal(await whenOwnerRowWritten(METHOD_HISTORY_ROW, OWNER), true, 'control: the line is durable before the book fault starts');
  const idb = indexedDB as unknown as { open: typeof indexedDB.open };
  const originalOpen = idb.open;
  idb.open = (() => { throw new Error('book unavailable'); }) as typeof indexedDB.open;
  try {
    assert.equal(await forgetRecipients(OWNER, rev.id), false, 'planted fault: the swallowed book error still shows forgotten');
  } finally {
    idb.open = originalOpen;
  }
  const after = loadMethodHistory(OWNER).find((r) => r.id === rev.id);
  assert.deepEqual(after?.recipientFingerprints, [person], 'the history line was not cleared');
  const owed = await readOwedUpdates(OWNER);
  assert.equal(owed.state, 'ok');
  if (owed.state === 'ok') assert.equal(owed.value.people.some((p) => p.person === person), true, 'the owed row was not partially cleared');
});

test('W2-I fifty refusals leave one outcome line for the person and change, and a later answer replaces it', async () => {
  const OWNER = await owner();
  const PERSON = 'd'.repeat(64);
  for (let i = 0; i < 50; i += 1) {
    upsertOwedOutcomeRevision(OWNER, { kind: 'signal', value: '+1555', recipientFingerprints: [PERSON], owedOutcome: { result: 'not-sent' } });
  }
  await new Promise((resolve) => setTimeout(resolve, 50));
  let lines = loadMethodHistory(OWNER).filter((r) => r.kind === 'signal' && r.value === '+1555' && r.owedOutcome);
  assert.equal(lines.length, 1, 'refusals do not grow the history');
  assert.equal(lines[0].owedOutcome?.result, 'not-sent');
  upsertOwedOutcomeRevision(OWNER, { kind: 'signal', value: '+1555', recipientFingerprints: [PERSON], owedOutcome: { result: 'sent' } });
  await new Promise((resolve) => setTimeout(resolve, 50));
  lines = loadMethodHistory(OWNER).filter((r) => r.kind === 'signal' && r.value === '+1555' && r.owedOutcome);
  assert.equal(lines.length, 1, 'the later answer replaces the same unit, never adds a second line');
  assert.equal(lines[0].owedOutcome?.result, 'sent');
});


test('T/W2-H3 the first batch settles and records an outcome only while that exact row entry still exists', async () => {
  const OWNER = await owner();
  const person = 'f'.repeat(64);
  await prepareOwedSend(OWNER, { method: 'signal', value: '+1555', people: [person], at: new Date(6_000).toISOString() });
  const live = await settleInitialOwedSend(OWNER, { people: [person], method: 'signal', value: '+1555', accepted: new Set([person]), refused: new Set() });
  assert.deepEqual(live.accepted, [person], 'control: an exact owed entry accepts its outcome');

  await prepareOwedSend(OWNER, { method: 'signal', value: '+1555', people: [person], at: new Date(7_000).toISOString() });
  await stopSendingOwed(OWNER, { method: 'signal', owedValue: '+1555' }); // the same row-departure family as Forget
  const late = await settleInitialOwedSend(OWNER, { people: [person], method: 'signal', value: '+1555', accepted: new Set([person]), refused: new Set() });
  assert.deepEqual(late.accepted, [], 'planted fault: a late answer after the entry left is reported as an outcome');
  const owed = await readOwedUpdates(OWNER);
  assert.equal(owed.state, 'ok');
  if (owed.state === 'ok') assert.equal(owed.value.people.some((p) => p.person === person), false, 'the late answer never writes the id back');
});

test('U/W2-I2 a sent outcome is never replaced by a slower not-sent answer for the same value and person', async () => {
  const OWNER = await owner();
  const PERSON = 'e'.repeat(64);
  upsertOwedOutcomeRevision(OWNER, { kind: 'signal', value: '+1555', recipientFingerprints: [PERSON], owedOutcome: { result: 'sent' } });
  upsertOwedOutcomeRevision(OWNER, { kind: 'signal', value: '+1555', recipientFingerprints: [PERSON], owedOutcome: { result: 'not-sent' } });
  await new Promise((resolve) => setTimeout(resolve, 50));
  const lines = loadMethodHistory(OWNER).filter((r) => r.kind === 'signal' && r.value === '+1555' && r.owedOutcome);
  assert.equal(lines.length, 1);
  assert.equal(lines[0].owedOutcome?.result, 'sent', 'planted fault: the slower batch refusal rewrites a person who has it as not-sent');
});


test('R4-SENT-FINAL-GIVEUP a sent outcome is never replaced or counted by a later give-up', async () => {
  const OWNER = await owner();
  const A = 'a'.repeat(64);
  const B = 'b'.repeat(64);
  upsertOwedOutcomeRevision(OWNER, { kind: 'signal', value: '+1555', recipientFingerprints: [A], owedOutcome: { result: 'sent' } });
  upsertOwedOutcomeRevision(OWNER, { kind: 'signal', value: '+1555', recipientFingerprints: [A], owedOutcome: { result: 'give-up', people: 1 } });
  await new Promise((resolve) => setTimeout(resolve, 50));
  let lines = loadMethodHistory(OWNER).filter((r) => r.kind === 'signal' && r.value === '+1555' && r.owedOutcome);
  assert.equal(lines.length, 1, 'a give-up for only the sent person adds no contradictory line');
  assert.equal(lines[0].owedOutcome?.result, 'sent', 'planted fault: the give-up replaces the sent outcome');

  upsertOwedOutcomeRevision(OWNER, { kind: 'signal', value: '+1555', recipientFingerprints: [B], owedOutcome: { result: 'not-sent' } });
  const written = upsertOwedOutcomeRevision(OWNER, { kind: 'signal', value: '+1555', recipientFingerprints: [A, B], owedOutcome: { result: 'give-up', people: 2 } });
  assert.ok(written, 'the filtered give-up line is the revision returned to its writer');
  await new Promise((resolve) => setTimeout(resolve, 50));
  lines = loadMethodHistory(OWNER).filter((r) => r.kind === 'signal' && r.value === '+1555' && r.owedOutcome);
  const sent = lines.find((r) => r.owedOutcome?.result === 'sent');
  const giveUp = lines.find((r) => r.owedOutcome?.result === 'give-up');
  assert.ok(sent, 'the sent line remains');
  assert.deepEqual(sent?.recipientFingerprints, [A]);
  assert.ok(giveUp, 'the other person still receives the group outcome');
  assert.deepEqual(giveUp?.recipientFingerprints, [B], 'the person who has the value is not named as missing it');
  assert.equal(giveUp?.owedOutcome?.people, 1);
});

function writeBackAndForthRoad(ownerFingerprint: string, person: string): void {
  assert.ok(appendMethodRevision(ownerFingerprint, { kind: 'signal', value: '+1555', recipientFingerprints: [person] }));
  assert.ok(upsertOwedOutcomeRevision(ownerFingerprint, { kind: 'signal', value: '+1555', recipientFingerprints: [person], owedOutcome: { result: 'sent' } }));
  assert.ok(appendMethodRevision(ownerFingerprint, { kind: 'signal', value: '+1666', recipientFingerprints: [person] }));
  assert.ok(upsertOwedOutcomeRevision(ownerFingerprint, { kind: 'signal', value: '+1666', recipientFingerprints: [person], owedOutcome: { result: 'sent' } }));
  assert.ok(appendMethodRevision(ownerFingerprint, { kind: 'signal', value: '+1555', recipientFingerprints: [person] }));
}

test('R5-H-A-AGAIN a repeated value with no other value in between keeps sent final', async () => {
  const OWNER = await owner();
  const X = '1'.repeat(64);
  assert.ok(appendMethodRevision(OWNER, { kind: 'signal', value: '+1555', recipientFingerprints: [X] }));
  assert.ok(upsertOwedOutcomeRevision(OWNER, { kind: 'signal', value: '+1555', recipientFingerprints: [X], owedOutcome: { result: 'sent' } }));
  assert.ok(appendMethodRevision(OWNER, { kind: 'signal', value: '+1555', recipientFingerprints: [X] }));
  upsertOwedOutcomeRevision(OWNER, { kind: 'signal', value: '+1555', recipientFingerprints: [X], owedOutcome: { result: 'not-sent' } });
  const lines = loadMethodHistory(OWNER).filter((r) => r.kind === 'signal' && r.value === '+1555' && r.owedOutcome);
  assert.equal(lines.length, 1);
  assert.equal(lines[0].owedOutcome?.result, 'sent', 'control: without an intervening value the slow refusal still cannot rewrite sent');
});

test('R5-H-GIVEUP after A-B-A the fourteen-day give-up is written for the person again', async () => {
  const OWNER = await owner();
  const X = '2'.repeat(64);
  writeBackAndForthRoad(OWNER, X);
  upsertOwedOutcomeRevision(OWNER, { kind: 'signal', value: '+1555', recipientFingerprints: [X], owedOutcome: { result: 'not-sent' } });
  const written = upsertOwedOutcomeRevision(OWNER, { kind: 'signal', value: '+1555', recipientFingerprints: [X], owedOutcome: { result: 'give-up', people: 1 } });
  assert.ok(written, 'planted fault: the first A sent line still counts after B, so the give-up writer returns null');
  const lines = loadMethodHistory(OWNER).filter((r) => r.kind === 'signal' && r.value === '+1555' && r.owedOutcome);
  assert.equal(lines.length, 1, 'the give-up folds the refusal rather than growing a second answer');
  assert.equal(lines[0].owedOutcome?.result, 'give-up');
  assert.deepEqual(lines[0].recipientFingerprints, [X]);
});

test('R5-H-NOT-SENT after A-B-A the refusal of the second A is written', async () => {
  const OWNER = await owner();
  const X = '3'.repeat(64);
  writeBackAndForthRoad(OWNER, X);
  upsertOwedOutcomeRevision(OWNER, { kind: 'signal', value: '+1555', recipientFingerprints: [X], owedOutcome: { result: 'not-sent' } });
  const lines = loadMethodHistory(OWNER).filter((r) => r.kind === 'signal' && r.value === '+1555' && r.owedOutcome);
  assert.equal(lines.length, 1, 'the same person+value answer still shares one history line');
  assert.equal(lines[0].owedOutcome?.result, 'not-sent', 'planted fault: the overtaken first-A sent line suppresses the second-A refusal');
  assert.deepEqual(lines[0].recipientFingerprints, [X]);
});

test('R5-H-LIVE-COUNT after A-B-A the dialog count treats the person as waiting, not sent', async () => {
  const OWNER = await owner();
  const X = '4'.repeat(64);
  // Keep the overtaken sent line in the log, as a mixed stored/canonical audience can; the count itself must apply the road rule.
  assert.ok(appendMethodRevision(OWNER, { kind: 'signal', value: '+1555', recipientFingerprints: [X], owedOutcome: { result: 'sent' } }));
  assert.ok(appendMethodRevision(OWNER, { kind: 'signal', value: '+1666', recipientFingerprints: [X], owedOutcome: { result: 'sent' } }));
  assert.ok(appendMethodRevision(OWNER, { kind: 'signal', value: '+1555', recipientFingerprints: [X], owedOutcome: { result: 'not-sent' } }));
  const acceptedAnswerPeople = acceptedAnswerPeopleForLiveCount(loadMethodHistory(OWNER), 'signal', '+1555');
  assert.deepEqual(acceptedAnswerPeople, [], 'planted fault: the dialog counts every sent line for the value without looking for a later different value');
  const at = new Date(1_000).toISOString();
  const row = {
    ...emptyOwedUpdatesRow(),
    people: [{ person: X, methods: { signal: { value: '+1555', at } }, first_at: at, ever_tried: true, tries: 1, counted_refusals: 1, next_try_at: null }],
  };
  assert.deepEqual(
    owedLiveCounts({ row, method: 'signal', value: '+1555', people: [X], acceptedAnswerPeople, waitingPeople: [X], total: 1, initial: 1 }),
    { accepted: 0, waiting: 1, total: 1 },
    'the live count shows the person waiting, not sent',
  );
});

test('R6-I-ACCEPTED after A-B-A the accepted second A is filed after B and counts as sent', async () => {
  const OWNER = await owner();
  const X = '5'.repeat(64);
  writeBackAndForthRoad(OWNER, X);
  assert.ok(upsertOwedOutcomeRevision(OWNER, { kind: 'signal', value: '+1555', recipientFingerprints: [X], owedOutcome: { result: 'sent' } }));
  const history = loadMethodHistory(OWNER);
  const aOutcomeIndex = history.findIndex((r) => r.kind === 'signal' && r.value === '+1555' && r.owedOutcome?.result === 'sent');
  const bSendIndex = history.findIndex((r) => r.kind === 'signal' && r.value === '+1666' && r.owedOutcome?.result === 'sent');
  assert.ok(aOutcomeIndex >= 0, 'the accepted answer is in the log');
  assert.ok(bSendIndex >= 0, 'the middle value answer is in the log');
  assert.ok(aOutcomeIndex > bSendIndex, 'the second-A answer is filed at the end, not into the overtaken first-A line');
  assert.deepEqual(
    acceptedAnswerPeopleForLiveCount(history, 'signal', '+1555'),
    [X],
    'planted fault: the answer stays in the overtaken first-A position, so B still hides it and nobody counts as sent',
  );
});

test('R6-I-LATE-GIVEUP after the accepted second A a late give-up writes nothing over sent', async () => {
  const OWNER = await owner();
  const X = '6'.repeat(64);
  writeBackAndForthRoad(OWNER, X);
  assert.ok(upsertOwedOutcomeRevision(OWNER, { kind: 'signal', value: '+1555', recipientFingerprints: [X], owedOutcome: { result: 'sent' } }));
  const before = loadMethodHistory(OWNER);
  upsertOwedOutcomeRevision(OWNER, { kind: 'signal', value: '+1555', recipientFingerprints: [X], owedOutcome: { result: 'give-up', people: 1 } });
  const after = loadMethodHistory(OWNER);
  assert.deepEqual(after, before, 'planted fault: the late give-up replaces or removes the sent line');
  assert.equal(after.filter((r) => r.owedOutcome?.result === 'give-up').length, 0, 'no give-up line is added');
  assert.deepEqual(acceptedAnswerPeopleForLiveCount(after, 'signal', '+1555'), [X], 'the sent answer still counts');
});

function writeTwoAcceptedValuesRoad(ownerFingerprint: string, person: string): void {
  assert.ok(appendMethodRevision(ownerFingerprint, { kind: 'signal', value: '+1555', recipientFingerprints: [person] }));
  assert.ok(upsertOwedOutcomeRevision(ownerFingerprint, { kind: 'signal', value: '+1555', recipientFingerprints: [person], owedOutcome: { result: 'sent' } }));
  assert.ok(appendMethodRevision(ownerFingerprint, { kind: 'signal', value: '+1666', recipientFingerprints: [person] }));
  assert.ok(upsertOwedOutcomeRevision(ownerFingerprint, { kind: 'signal', value: '+1666', recipientFingerprints: [person], owedOutcome: { result: 'sent' } }));
}

function valueOutcomeIndex(history: ReturnType<typeof loadMethodHistory>, value: string): number {
  return history.findIndex((r) => r.kind === 'signal' && r.value === value && r.owedOutcome !== undefined);
}

test('R7-J-LATE-ACCEPTED after A and B are accepted a late accepted answer for the first A still leaves the person sent for B', async () => {
  const OWNER = await owner();
  const X = '7'.repeat(64);
  writeTwoAcceptedValuesRoad(OWNER, X);
  assert.ok(upsertOwedOutcomeRevision(OWNER, { kind: 'signal', value: '+1555', recipientFingerprints: [X], owedOutcome: { result: 'sent' } }));
  const history = loadMethodHistory(OWNER);
  assert.ok(valueOutcomeIndex(history, '+1555') < valueOutcomeIndex(history, '+1666'), 'planted fault: the late first-A answer is moved after B although no newer A send stands there');
  assert.deepEqual(
    acceptedAnswerPeopleForLiveCount(history, 'signal', '+1666'),
    [X],
    'the person still counts as sent for B, the newest value they hold',
  );
});

test('R7-J-LATE-REFUSED after A and B are accepted a late refused answer for the first A still leaves the person sent for B', async () => {
  const OWNER = await owner();
  const X = '8'.repeat(64);
  writeTwoAcceptedValuesRoad(OWNER, X);
  assert.ok(upsertOwedOutcomeRevision(OWNER, { kind: 'signal', value: '+1555', recipientFingerprints: [X], owedOutcome: { result: 'not-sent' } }));
  const history = loadMethodHistory(OWNER);
  assert.ok(valueOutcomeIndex(history, '+1555') < valueOutcomeIndex(history, '+1666'), 'planted fault: the late first-A refusal is moved after B although no newer A send stands there');
  assert.deepEqual(
    acceptedAnswerPeopleForLiveCount(history, 'signal', '+1666'),
    [X],
    'the person still counts as sent for B, the newest value they hold',
  );
});

test('R7-J-GIVEUP-AFTER-LATE-ACCEPTED a give-up for B writes nothing and leaves the B sent line', async () => {
  const OWNER = await owner();
  const X = '9'.repeat(64);
  writeTwoAcceptedValuesRoad(OWNER, X);
  assert.ok(upsertOwedOutcomeRevision(OWNER, { kind: 'signal', value: '+1555', recipientFingerprints: [X], owedOutcome: { result: 'sent' } }));
  const before = loadMethodHistory(OWNER);
  upsertOwedOutcomeRevision(OWNER, { kind: 'signal', value: '+1666', recipientFingerprints: [X], owedOutcome: { result: 'give-up', people: 1 } });
  const after = loadMethodHistory(OWNER);
  assert.deepEqual(after, before, 'planted fault: the B give-up is written over the B sent line');
  assert.equal(after.filter((r) => r.owedOutcome?.result === 'give-up').length, 0, 'no B give-up line is added');
  assert.deepEqual(acceptedAnswerPeopleForLiveCount(after, 'signal', '+1666'), [X], 'the B sent answer still counts');
});

test('R7-J-GIVEUP-AFTER-LATE-REFUSED a give-up for B after a late first-A refusal writes nothing and leaves the B sent line', async () => {
  const OWNER = await owner();
  const X = 'a'.repeat(64);
  writeTwoAcceptedValuesRoad(OWNER, X);
  assert.ok(upsertOwedOutcomeRevision(OWNER, { kind: 'signal', value: '+1555', recipientFingerprints: [X], owedOutcome: { result: 'not-sent' } }));
  const before = loadMethodHistory(OWNER);
  upsertOwedOutcomeRevision(OWNER, { kind: 'signal', value: '+1666', recipientFingerprints: [X], owedOutcome: { result: 'give-up', people: 1 } });
  const after = loadMethodHistory(OWNER);
  assert.deepEqual(after, before, 'planted fault: the B give-up is written over the B sent line after the late refusal');
  assert.equal(after.filter((r) => r.owedOutcome?.result === 'give-up').length, 0, 'no B give-up line is added');
  assert.deepEqual(acceptedAnswerPeopleForLiveCount(after, 'signal', '+1666'), [X], 'the B sent answer still counts');
});

test('W2-I-GIVEUP a later give-up replaces the earlier refusal line instead of leaving both', async () => {
  const OWNER = await owner();
  const A = 'a'.repeat(64);
  const B = 'b'.repeat(64);
  upsertOwedOutcomeRevision(OWNER, { kind: 'signal', value: '+1555', recipientFingerprints: [A], owedOutcome: { result: 'not-sent' } });
  upsertOwedOutcomeRevision(OWNER, { kind: 'signal', value: '+1555', recipientFingerprints: [A, B], owedOutcome: { result: 'give-up', people: 2 } });
  await new Promise((resolve) => setTimeout(resolve, 50));
  const lines = loadMethodHistory(OWNER).filter((r) => r.kind === 'signal' && r.value === '+1555' && r.owedOutcome);
  assert.equal(lines.length, 1, 'the give-up is the replacement answer, not an additional line');
  assert.equal(lines[0].owedOutcome?.result, 'give-up');
  assert.deepEqual(lines[0].recipientFingerprints, [A, B]);
  assert.equal(lines.filter((r) => r.recipientFingerprints.includes(A)).length, 1, 'one line per person and change');
});
