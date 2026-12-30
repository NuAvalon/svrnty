// Run: npx tsx --test src/lib/identity/meet-answer-damaged.test.ts
// The damaged-row exit of the meeting-answer waiting list: one unreadable row is set aside and reported, the others still go;
// a lock in the middle of the read is NOT damage (the whole list throws, nothing is set aside); Block/Remove delete the
// readable answers of the person and report the row they couldn't read.
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  deleteMeetAnswerWaitingForGiver,
  initSessionKey,
  listMeetAnswerWaiting,
  lockSession,
  putMeetAnswerWaitingIfAbsent,
  readMeetAnswerWaiting,
  type MeetAnswerWaitingRecord,
} from './client-store';
import { sendWaitingMeetAnswers, realMeetAnswerDeps, type MeetAnswerDeps } from '../sync/send-meet-answer';

const PASS = 'a passphrase for the damaged meeting answer tests';
const owner = 'a1'.repeat(32);
const giver = 'b2'.repeat(32);
const otherGiver = 'c3'.repeat(32);
const box1 = `mbx2_${'d4'.repeat(32)}`;
const box2 = `mbx2_${'e5'.repeat(32)}`;
const box3 = `mbx2_${'f6'.repeat(32)}`;
// fake-indexeddb persists across the tests of one file, so every test uses its own mailboxes.
const t2box1 = `mbx2_${'11'.repeat(32)}`;
const t2box2 = `mbx2_${'22'.repeat(32)}`;
const t3box1 = `mbx2_${'33'.repeat(32)}`;
const t3box2 = `mbx2_${'44'.repeat(32)}`;
const t3box3 = `mbx2_${'55'.repeat(32)}`;
const t5box1 = `mbx2_${'66'.repeat(32)}`;
const t5box2 = `mbx2_${'77'.repeat(32)}`;
const t5box3 = `mbx2_${'88'.repeat(32)}`;
const keyDigest = '07'.repeat(32);

function rec(over: Partial<MeetAnswerWaitingRecord> = {}): MeetAnswerWaitingRecord {
  return { v: 1, giver, box: box1, key_digest: keyDigest, sealed: JSON.stringify({ v: 2, alg: 'x', epk: 'e', kem_ct: 'k', ct: 'c' }), expires: 1_800_000_000_000, ...over };
}

async function rawPut(key: string, value: unknown): Promise<void> {
  const db = await new Promise<IDBDatabase>((res, rej) => {
    const r = indexedDB.open('svrnty', 5);
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
  try {
    await new Promise<void>((res, rej) => {
      const q = db.transaction('settings', 'readwrite').objectStore('settings').put({ key, value });
      q.onsuccess = () => res();
      q.onerror = () => rej(q.error);
    });
  } finally {
    db.close();
  }
}

async function rawGet(key: string): Promise<unknown> {
  const db = await new Promise<IDBDatabase>((res, rej) => {
    const r = indexedDB.open('svrnty', 5);
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
  try {
    return await new Promise((res, rej) => {
      const q = db.transaction('settings', 'readonly').objectStore('settings').get(key);
      q.onsuccess = () => res(q.result ?? null);
      q.onerror = () => rej(q.error);
    });
  } finally {
    db.close();
  }
}

/** Overwrite one waiting row with bytes that cannot open: the shape of a damaged record, not a wrong passphrase. */
async function damage(ownerFp: string, box: string): Promise<void> {
  await rawPut(`meet_answer:${ownerFp}:${box}`, { iv: 'AAAAAAAAAAAAAAAA', ciphertext: 'AAAAAAAAAAAAAAAA', enc_version: 1 });
}

/** fake-indexeddb persists across the tests of one file: every test starts from an empty waiting-answer collection. */
async function wipeMeetAnswerRows(): Promise<void> {
  const db = await new Promise<IDBDatabase>((res, rej) => {
    const r = indexedDB.open('svrnty', 5);
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
  try {
    await new Promise<void>((res, rej) => {
      const store = db.transaction('settings', 'readwrite').objectStore('settings');
      const q = store.getAllKeys();
      q.onsuccess = () => {
        const keys = (q.result as IDBValidKey[]).filter((k) => typeof k === 'string' && k.startsWith('meet_answer:'));
        for (const k of keys) store.delete(k);
        res();
      };
      q.onerror = () => rej(q.error);
    });
  } finally {
    db.close();
  }
}

test('one damaged row among three: the two good ones still go, the damaged row is set aside, reported, never sent and never deleted', async () => {
  lockSession();
  await initSessionKey(PASS);
  await wipeMeetAnswerRows();
  await putMeetAnswerWaitingIfAbsent(owner, rec({ box: box1 }));
  await putMeetAnswerWaitingIfAbsent(owner, rec({ box: box2 }));
  await putMeetAnswerWaitingIfAbsent(owner, rec({ box: box3 }));
  await damage(owner, box2);

  const postedBoxes: string[] = [];
  const deps: MeetAnswerDeps = {
    ...realMeetAnswerDeps,
    giverState: async () => 'sendable',
    fetchImpl: async (_url, init) => {
      postedBoxes.push(JSON.parse(String(init?.body)).mailbox_id as string);
      return new Response('{}', { status: 200 });
    },
    relayBase: '/test-relay',
    now: () => 1_700_000_000_000,
  };
  const counts = await sendWaitingMeetAnswers(owner, deps);
  assert.equal(counts.sent, 2, 'the two good answers are sent even though one row is damaged');
  assert.deepEqual(postedBoxes.sort(), [box1, box3].sort(), 'only the readable rows are posted');
  assert.equal(postedBoxes.includes(box2), false, 'the damaged row is never sent on a guess');

  const list = await listMeetAnswerWaiting(owner);
  assert.deepEqual(list, { rows: [], damaged: [box2] }, 'the damaged row is reported by mailbox after the good ones went');
  assert.ok(await rawGet(`meet_answer:${owner}:${box2}`), 'the damaged row is never deleted by itself');
  lockSession();
});

test('the damaged row is reported beside the rows that read, before any send runs', async () => {
  lockSession();
  await initSessionKey(PASS);
  await wipeMeetAnswerRows();
  await putMeetAnswerWaitingIfAbsent(owner, rec({ box: t2box1 }));
  await putMeetAnswerWaitingIfAbsent(owner, rec({ box: t2box2 }));
  await damage(owner, t2box2);
  const list = await listMeetAnswerWaiting(owner);
  assert.equal(list.rows.length, 1);
  assert.equal(list.rows[0]?.box, t2box1);
  assert.deepEqual(list.damaged, [t2box2]);
  assert.ok(await readMeetAnswerWaiting(owner, t2box1), 'the good row reads normally');
  lockSession();
});

test('a lock in the middle of the read: the whole list throws and nothing is set aside', async () => {
  lockSession();
  await initSessionKey(PASS);
  await wipeMeetAnswerRows();
  await putMeetAnswerWaitingIfAbsent(owner, rec({ box: t3box1 }));
  await putMeetAnswerWaitingIfAbsent(owner, rec({ box: t3box2 }));
  await putMeetAnswerWaitingIfAbsent(owner, rec({ box: t3box3 }));

  const subtle = crypto.subtle as unknown as { decrypt: typeof crypto.subtle.decrypt };
  const original = subtle.decrypt.bind(crypto.subtle);
  let calls = 0;
  subtle.decrypt = (async (...args: Parameters<typeof crypto.subtle.decrypt>) => {
    calls += 1;
    if (calls === 2) {
      lockSession(); // the lock lands in the middle of the read: the first row opened, the rest cannot be judged
      throw new Error('key gone');
    }
    return original(...args);
  }) as typeof crypto.subtle.decrypt;
  try {
    await assert.rejects(listMeetAnswerWaiting(owner), /Session locked/, 'a lock is not a damaged row: the whole list still throws');
  } finally {
    subtle.decrypt = original;
  }
  // Nothing was set aside: every row is still exactly where it was, the good ones included.
  lockSession();
  await initSessionKey(PASS);
  const list = await listMeetAnswerWaiting(owner);
  assert.equal(list.rows.length, 3, 'all three rows are still there and readable after the session opens again');
  assert.deepEqual(list.damaged, []);
  lockSession();
});

test('a locked session at the start still throws the whole list and reports nothing', async () => {
  lockSession();
  await initSessionKey(PASS);
  await wipeMeetAnswerRows();
  await putMeetAnswerWaitingIfAbsent(owner, rec({ box: box1 }));
  lockSession();
  await assert.rejects(listMeetAnswerWaiting(owner), /Session locked/);
  await assert.rejects(deleteMeetAnswerWaitingForGiver(owner, giver), /Session locked/);
});

test('a Block with a damaged row present: the person\'s readable answers are still deleted and the unreadable row is reported, never deleted', async () => {
  lockSession();
  await initSessionKey(PASS);
  await wipeMeetAnswerRows();
  await putMeetAnswerWaitingIfAbsent(owner, rec({ box: t5box1 }));
  await putMeetAnswerWaitingIfAbsent(owner, rec({ box: t5box2 }));
  await putMeetAnswerWaitingIfAbsent(owner, rec({ giver: otherGiver, box: t5box3 }));
  await damage(owner, t5box2);

  const report = await deleteMeetAnswerWaitingForGiver(owner, giver);
  assert.equal(report.deleted, 1, 'the readable answer of this giver is deleted even though another row is damaged');
  assert.deepEqual(report.unreadable, [t5box2], 'the row the Block could not read is reported');

  assert.equal(await rawGet(`meet_answer:${owner}:${t5box1}`), null, 'the readable row of the blocked giver is gone');
  assert.ok(await rawGet(`meet_answer:${owner}:${t5box2}`), 'the damaged row is never deleted by itself');
  assert.ok(await readMeetAnswerWaiting(owner, t5box3), 'the other giver\'s answer is untouched');
  const list = await listMeetAnswerWaiting(owner);
  assert.deepEqual(list.damaged, [t5box2]);
  assert.deepEqual(list.rows.map((r) => r.box), [t5box3]);
  lockSession();
});
