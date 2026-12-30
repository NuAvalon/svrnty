// Run: npx tsx --test src/lib/identity/meet-answer-waiting.test.ts
// The owner-sealed, device-only waiting record of a meeting answer: exact shape, one per invite mailbox, no plaintext, restore/passphrase accounting.
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import {
  deleteMeetAnswerWaiting,
  deleteMeetAnswerWaitingForGiver,
  initSessionKey,
  listMeetAnswerWaiting,
  lockSession,
  putMeetAnswerWaitingIfAbsent,
  readMeetAnswerWaiting,
  sessionOpensOwner,
  snapshotOwnerRows,
  type MeetAnswerWaitingRecord,
} from './client-store';

const PASS = 'a passphrase for the meeting answer tests';
const owner = 'a1'.repeat(32);
const giver = 'b2'.repeat(32);
const otherGiver = 'c3'.repeat(32);
const box = `mbx2_${'d4'.repeat(32)}`;
const otherBox = `mbx2_${'e5'.repeat(32)}`;
const keyDigest = 'f6'.repeat(32);

function rec(over: Partial<MeetAnswerWaitingRecord> = {}): MeetAnswerWaitingRecord {
  return { v: 1, giver, box, key_digest: keyDigest, sealed: JSON.stringify({ v: 2, alg: 'x', epk: 'e', kem_ct: 'k', ct: 'c' }), expires: 1_800_000_000_000, ...over };
}

async function rawRow(key: string): Promise<unknown> {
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

test('the waiting record is sealed under the owner, exact, idempotent, listed and deleted', async () => {
  lockSession();
  await initSessionKey(PASS);
  const first = await putMeetAnswerWaitingIfAbsent(owner, rec());
  assert.deepEqual(first, rec());
  const replacement = await putMeetAnswerWaitingIfAbsent(owner, rec({ sealed: '{"v":2,"different":true}' }));
  assert.deepEqual(replacement, first, 'the same invite reuses the first exact bytes');
  assert.deepEqual(await readMeetAnswerWaiting(owner, box), first);
  assert.deepEqual(await listMeetAnswerWaiting(owner), { rows: [first], damaged: [] });

  const raw = await rawRow(`meet_answer:${owner}:${box}`) as { value?: { iv?: string; ciphertext?: string; enc_version?: number } };
  assert.equal(typeof raw?.value?.iv, 'string');
  assert.equal(typeof raw?.value?.ciphertext, 'string');
  assert.equal(JSON.stringify(raw).includes(first.sealed), false, 'the answer bytes are never plaintext at rest');
  assert.equal(await sessionOpensOwner(owner), true, 'the collection row counts in the held-set opening check');
  const snap = await snapshotOwnerRows(owner);
  assert.equal(snap['meet-answer-waiting-rows']?.n, 1, 'the restore snapshot sees this collection explicitly');

  await deleteMeetAnswerWaiting(owner, box);
  assert.equal(await readMeetAnswerWaiting(owner, box), null);
  lockSession();
  await assert.rejects(putMeetAnswerWaitingIfAbsent(owner, rec({ box: otherBox })), /Session locked/);
});

test('giver deletion is selective: Block/Remove cleanup takes that giver only', async () => {
  lockSession();
  await initSessionKey(PASS);
  await putMeetAnswerWaitingIfAbsent(owner, rec());
  await putMeetAnswerWaitingIfAbsent(owner, rec({ giver: otherGiver, box: otherBox }));
  await deleteMeetAnswerWaitingForGiver(owner, giver);
  assert.equal(await readMeetAnswerWaiting(owner, box), null);
  assert.ok(await readMeetAnswerWaiting(owner, otherBox));
  await deleteMeetAnswerWaitingForGiver(owner, otherGiver);
  assert.deepEqual(await listMeetAnswerWaiting(owner), { rows: [], damaged: [] });
});

test('malformed waiting records are never written', async () => {
  lockSession();
  await initSessionKey(PASS);
  const bad = [
    rec({ v: 2 as never }),
    rec({ giver: 'G' }),
    rec({ box: 'mbx_' + 'a'.repeat(64) }),
    rec({ key_digest: 'G' }),
    rec({ sealed: '' }),
    rec({ expires: 1.5 }),
    { ...rec(), extra: true } as MeetAnswerWaitingRecord,
  ];
  for (const row of bad) await assert.rejects(putMeetAnswerWaitingIfAbsent(owner, row), /nothing was written/);
  assert.deepEqual(await listMeetAnswerWaiting(owner), { rows: [], damaged: [] });
});

test('the collection is not part of export or backup assembly', () => {
  const storeSrc = readFileSync(new URL('./client-store.ts', import.meta.url), 'utf8');
  const exportStart = storeSrc.indexOf('export async function exportAll(');
  const exportEnd = storeSrc.indexOf('/**', exportStart);
  const exportBody = storeSrc.slice(exportStart, exportEnd);
  assert.doesNotMatch(exportBody, /meet_answer|MeetAnswerWaiting|listMeetAnswer/);
  const vaultSrc = readFileSync(new URL('../sync/vault.ts', import.meta.url), 'utf8');
  assert.doesNotMatch(vaultSrc, /meet_answer|MeetAnswerWaiting|listMeetAnswer/);
});
