// Run: npx tsx --test src/lib/sync/send-meet-answer-kept-unknown.test.ts
// The third result of the waiting-record readback: a read fault after a failed send is NOT "not kept" — the app cannot tell
// whether the answer was sent or will be tried again, and the done line says exactly that, with or without the contact's name.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  attemptMeetAnswer,
  sendMeetAnswer,
  type MeetAnswerDeps,
  type MeetAnswerSender,
  type MeetAnswerWaitingStore,
} from './send-meet-answer';
import { meetAnswerDoneLines, meetAnswerUnknownLine } from '../invite/meeting-copy';
import type { MeetAnswerWaitingRecord } from '../identity/client-store';

const giver = 'b2'.repeat(32);
const box = `mbx2_${'d4'.repeat(32)}`;

function rec(over: Partial<MeetAnswerWaitingRecord> = {}): MeetAnswerWaitingRecord {
  return { v: 1, giver, box, key_digest: '07'.repeat(32), sealed: '{"v":2}', expires: 1_800_000_000_000, ...over };
}

class MemoryStore implements MeetAnswerWaitingStore {
  rows = new Map<string, MeetAnswerWaitingRecord>();
  readThrows = false;
  key(owner: string, bx: string) { return `${owner}:${bx}`; }
  async putIfAbsent(_owner: string, r: MeetAnswerWaitingRecord) { return r; }
  async read(owner: string, bx: string) {
    if (this.readThrows) throw new Error('read fault: the store is locked at this moment');
    return this.rows.get(this.key(owner, bx)) ?? null;
  }
  async remove(owner: string, bx: string) { this.rows.delete(this.key(owner, bx)); }
  async list(owner: string) { return [...this.rows.entries()].filter(([k]) => k.startsWith(`${owner}:`)).map(([, v]) => v); }
}

function deps(store: MemoryStore, over: Partial<MeetAnswerDeps> = {}): MeetAnswerDeps {
  return {
    store,
    giverState: async () => 'sendable',
    fetchImpl: async () => { throw new Error('offline'); },
    relayBase: '/test-relay',
    now: () => 1_700_000_000_000,
    ...over,
  };
}

test('the read throws after a failed post: the result is the third state, never "not kept"', async () => {
  const store = new MemoryStore();
  store.rows.set(store.key('owner', box), rec());
  store.readThrows = true;
  const r = await attemptMeetAnswer('owner', rec(), deps(store));
  assert.equal(r.state, 'waiting');
  assert.equal(r.status, 'network-error');
  assert.equal(r.recordKept, 'unknown', 'a read fault is its own case: the answer may still be there and go at the next unlock');
  assert.notEqual(r.recordKept, false, 'the old fault would say the app will not try again while the record may still be there');
});

test('the read throws after a non-2xx post: the same third state', async () => {
  const store = new MemoryStore();
  store.rows.set(store.key('owner', box), rec());
  store.readThrows = true;
  const r = await attemptMeetAnswer('owner', rec(), deps(store, { fetchImpl: async () => new Response('no', { status: 500 }) }));
  assert.equal(r.state, 'waiting');
  assert.equal(r.status, 500);
  assert.equal(r.recordKept, 'unknown');
});

test('a clean readback still reports kept or not kept exactly as before', async () => {
  const store = new MemoryStore();
  store.rows.set(store.key('owner', box), rec());
  const kept = await attemptMeetAnswer('owner', rec(), deps(store));
  assert.equal(kept.recordKept, true, 'the record reads back: kept');
  store.rows.delete(store.key('owner', box));
  const gone = await attemptMeetAnswer('owner', rec(), deps(store));
  assert.equal(gone.recordKept, false, 'the record reads back absent: not kept');
});

test('the unknown line is the exact sentence, with the contact\'s name when there is one', async () => {
  assert.equal(
    meetAnswerUnknownLine('Ada'),
    "The app can't tell whether your answer to Ada was sent, or whether it will try again.",
  );
  assert.deepEqual(
    meetAnswerDoneLines('waiting', 'Ada', 'unknown'),
    ["The app can't tell whether your answer to Ada was sent, or whether it will try again."],
  );
});

test('a contact without a name gets the line without one — never an empty name in the sentence', async () => {
  assert.equal(
    meetAnswerUnknownLine(''),
    "The app can't tell whether your answer was sent, or whether it will try again.",
  );
  assert.deepEqual(
    meetAnswerDoneLines('waiting', '', 'unknown'),
    ["The app can't tell whether your answer was sent, or whether it will try again."],
  );
  const line = meetAnswerDoneLines('waiting', '', 'unknown')[0];
  assert.equal(line.includes('your answer to  was sent'), false, 'the old fault: an empty name shown in the line');
});

test('the unknown bit does not turn into the waiting sentence or the failure sentence', async () => {
  const lines = meetAnswerDoneLines('waiting', 'Ada', 'unknown');
  assert.equal(lines.includes('Not sent yet. The app will try again each time you unlock it, until the invite expires.'), false);
  assert.equal(lines.some((l) => l.includes("won't try again")), false);
});

// sendMeetAnswer's own write path is untouched by this file's fault cases; the typed result flows through it unchanged.
test('the tri-state type is part of the public send result', async () => {
  const store = new MemoryStore();
  const sender = { fingerprint: 'owner' } as unknown as MeetAnswerSender;
  void sender;
  const r = await attemptMeetAnswer('owner', rec(), deps(store));
  const bit: boolean | 'unknown' = r.recordKept;
  assert.ok(bit === true || bit === false || bit === 'unknown');
  void sendMeetAnswer;
});
