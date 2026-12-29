// The real encrypted-note compare-and-write and waiting-id index used by the retry queue.
// Run: npx tsx --test src/lib/messaging/retry-store-cas.test.ts
import 'fake-indexeddb/auto';
import { before, test } from 'node:test';
import assert from 'node:assert/strict';
import {
  deleteThread,
  getNote,
  initNotesStore,
  listWaitingStoredNotes,
  notesStoreGeneration,
  notesStoreOwner,
  putNote,
  putNoteIfUnchangedSinceRead,
  putThread,
  rebuildWaitingNoteIds,
} from './store';
import type { NoteRecord, NoteThread } from './types';

const OWNER = '7'.repeat(64);
const NOW = new Date().toISOString();
const thread: NoteThread = { thread_id: 't1', kind: 'direct', participants: [], created_at: NOW, last_activity_at: NOW, retention: { expires_at: null } } as NoteThread;
function note(id: string, over: Partial<NoteRecord> = {}): NoteRecord {
  return {
    note_id: id, thread_id: 't1', direction: 'outbound', from_fingerprint: OWNER, to_fingerprints: ['b'.repeat(64)], sent_at: NOW,
    body: 'x', participant_kind: 'human', retention: { expires_at: null }, wire_type: 'svrnty-note-v0', relay: 'waiting',
    retry: { sealed_blob: 'bytes', mailbox_id: 'box' }, ...over,
  } as NoteRecord;
}

before(async () => {
  await initNotesStore('pw', OWNER, { reconcile: false });
  await putThread(thread);
});

test('CAS1 the real store writes only over the exact encrypted read, never over a moved or deleted row', async () => {
  const first = note('cas1');
  await putNote(first);
  const read = await getNote('cas1');
  assert.ok(read);
  const owner = notesStoreOwner();
  assert.equal(owner, OWNER);
  const generation = notesStoreGeneration();

  const moved = { ...read, body: 'somebody else wrote first' };
  await putNote(moved);
  assert.equal(await putNoteIfUnchangedSinceRead({ ...read, relay: 'taken' }, read, OWNER, generation), false, 'a stale planned write loses');
  assert.equal((await getNote('cas1'))?.body, 'somebody else wrote first', 'the meanwhile write is preserved');

  const fresh = await getNote('cas1');
  assert.ok(fresh);
  assert.equal(await putNoteIfUnchangedSinceRead({ ...fresh, relay: 'taken' }, fresh, OWNER, generation), true, 'the exact current read can be written');
  assert.equal((await getNote('cas1'))?.relay, 'taken');

  await deleteThread('t1');
  assert.equal(await getNote('cas1'), null);
  const deletedRead = fresh;
  assert.equal(await putNoteIfUnchangedSinceRead({ ...deletedRead, relay: 'taken' }, deletedRead, OWNER, generation), false, 'a deleted row is not created again');
  assert.equal(await getNote('cas1'), null);
  await putThread(thread);
});

test('CAS2 the compare-and-write is outbound-only: an inbound note is refused before any encrypted-row write', async () => {
  const inbound = note('inbound-cas', { direction: 'inbound', from_fingerprint: 'b'.repeat(64), to_fingerprints: [OWNER], relay: undefined, retry: undefined });
  await putNote(inbound);
  const read = await getNote('inbound-cas');
  assert.ok(read);
  assert.equal(await putNoteIfUnchangedSinceRead({ ...read, body: 'rewritten' }, read, OWNER, notesStoreGeneration()), false);
  assert.equal(await putNoteIfUnchangedSinceRead({ ...read, direction: 'outbound', body: 'rewritten' }, read, OWNER, notesStoreGeneration()), false, 'an inbound row cannot be rewritten even into an outbound-shaped one');
  assert.equal((await getNote('inbound-cas'))?.body, 'x', 'the inbound row is untouched');
});

test('IDX1 the waiting-id memory is rebuilt once and then maintained by ordinary and compare-and-write note mutations', async () => {
  await putNote(note('plain', { relay: 'taken', retry: undefined }));
  await rebuildWaitingNoteIds();
  assert.deepEqual((await listWaitingStoredNotes()).map((n) => n.note_id), [], 'control: no waiting rows');

  await putNote(note('w1'));
  assert.deepEqual((await listWaitingStoredNotes()).map((n) => n.note_id), ['w1'], 'a new waiting write is indexed without a full rescan');

  const read = await getNote('w1');
  assert.ok(read);
  assert.equal(await putNoteIfUnchangedSinceRead({ ...read, relay: 'taken' }, read, OWNER, notesStoreGeneration()), true);
  assert.deepEqual((await listWaitingStoredNotes()).map((n) => n.note_id), [], 'a terminal compare-and-write drops the id');

  await putNote(note('w2'));
  assert.deepEqual((await listWaitingStoredNotes()).map((n) => n.note_id), ['w2']);
  await deleteThread('t1');
  assert.deepEqual(await listWaitingStoredNotes(), [], 'deleting the conversation drops the id');
  await putThread(thread);
});
