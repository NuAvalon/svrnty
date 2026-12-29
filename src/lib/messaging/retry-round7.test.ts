// Acceptance time, base-step reset after a take, retryable refusals, and Drop handoff repair.
// Run: npx tsx --test src/lib/messaging/retry-round7.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import type { NoteRecord } from './types';
import {
  RETRY_BASE_MS,
  RetryPacer,
  dropWaitingNote,
  runWaitingRetryOnce,
  type WaitingRetryPorts,
} from './retry-queue';
import { terminalRelayRefusal, waitingRelayRefusal } from './retry-policy';
import { mayGoAgain } from './send-again';
import { storedNoteStatus } from '../../components/notes/notes-status';
import { RELAY_ENVELOPE_HOLD_MS } from '../relay/relay-hold';

const MIN = 60_000;
const DAY = 24 * 60 * MIN;
const peer = 'b'.repeat(64);
const T0 = 1_800_000_000_000;
const iso = (ms: number) => new Date(ms).toISOString();

function retryKeys() {
  return { peer_public_key_armored: 'k', peer_pq_kem_public_key: 'kem', peer_pq_sig_public_key: 'sig' };
}

function note(over: Partial<NoteRecord> = {}): NoteRecord {
  return {
    note_id: over.note_id ?? `n_${Math.random().toString(16).slice(2)}`,
    thread_id: 'thr',
    direction: 'outbound',
    from_fingerprint: 'a'.repeat(64),
    to_fingerprints: [peer],
    sent_at: iso(T0),
    body: 'body',
    participant_kind: 'human',
    retention: { expires_at: null },
    wire_type: 'svrnty-note-v0',
    relay: 'waiting',
    receipt_key: 'ab'.repeat(32),
    retry: {
      sealed_blob: 'c2VhbGVk',
      mailbox_id: 'box',
      tries: 0,
      step: 0,
      ...retryKeys(),
    },
    ...over,
  } as NoteRecord;
}

function rig(rows: NoteRecord[], opts: { statuses?: number[]; now?: number; random?: () => number; admitted?: boolean } = {}) {
  const db = rows.map((n) => structuredClone(n));
  const writes: NoteRecord[] = [];
  const posts: Array<{ mailbox: string; blob: string }> = [];
  const statuses = [...(opts.statuses ?? [429])];
  let now = opts.now ?? Date.parse(rows[0]?.sent_at ?? new Date().toISOString());
  const ports: WaitingRetryPorts = {
    now: () => now,
    random: opts.random ?? (() => 1),
    listNotes: async () => db.map((n) => structuredClone(n)),
    writeNote: async (n, expected) => {
      const at = db.findIndex((x) => x.note_id === n.note_id);
      if (at < 0) return false;
      if (expected && JSON.stringify(db[at]) !== JSON.stringify(expected)) return false;
      db[at] = structuredClone(n);
      writes.push(structuredClone(n));
      return true;
    },
    readNote: async (id) => structuredClone(db.find((x) => x.note_id === id) ?? null),
    loadRecipientGate: async () => () => opts.admitted !== false,
    readContact: async () => ({ publicKeyArmored: 'k', pqKemPublicKey: 'kem', pqSigPublicKey: 'sig' }),
    seal: async (n) => ({ blob: `sealed-${n.note_id}`, mailbox_id: 'box' }),
    post: async (mailbox, blob) => {
      posts.push({ mailbox, blob });
      return statuses.length ? statuses.shift()! : 429;
    },
    pacer: new RetryPacer(),
  };
  return { db, writes, posts, ports, advance: (ms: number) => { now += ms; }, now: () => now, setNow: (ms: number) => { now = ms; } };
}

function waitMs(n: NoteRecord, fromMs: number): number {
  return Date.parse(n.retry!.next_try_at!) - fromMs;
}

test('R7-ACCEPTANCE-TIME: a waiting note taken on day 31 stores acceptance in the taken write and both clocks use it', async () => {
  const acceptedAt = T0 + 31 * DAY;
  const h = rig([note({ note_id: 'accepted-late' })], { now: acceptedAt, statuses: [200], random: () => 1 });
  await runWaitingRetryOnce(h.ports);
  const row = h.db[0];
  assert.equal(row.relay, 'taken');
  assert.equal(row.send_again_taken_at, iso(acceptedAt), 'the acceptance time is the queue try acceptance, not the original writing time');

  const takenWrite = h.writes.find((n) => n.note_id === row.note_id && n.relay === 'taken');
  assert.ok(takenWrite, 'the taken row is written');
  assert.equal(takenWrite.send_again_taken_at, iso(acceptedAt), 'the time is present in the same write that marks the row taken');

  assert.equal(storedNoteStatus(row, { nowMs: acceptedAt + 1, agentContact: false }), 'sent-unconfirmed', 'the status clock starts at acceptance');
  assert.equal(mayGoAgain(row, peer, acceptedAt + 1), true, "the friend's send-again clock also starts at acceptance");

  const withoutAcceptance = { ...row };
  delete withoutAcceptance.send_again_taken_at;
  assert.equal(storedNoteStatus(withoutAcceptance, { nowMs: acceptedAt + 1, agentContact: false }), 'no-confirmation', 'control: the written date alone is past the hold');
  assert.equal(mayGoAgain(withoutAcceptance, peer, acceptedAt + 1), false, 'control: the written date alone is too old to send again');
  assert.equal(RELAY_ENVELOPE_HOLD_MS, 30 * DAY);
});

test('R7-TAKE-RESETS-STEP-ZERO: after a take, a next note refused once waits one base step, not its old try count', async () => {
  const head = note({
    note_id: 'head',
    sent_at: iso(T0),
    retry: { sealed_blob: 'h', mailbox_id: 'box', step: 9, tries: 3, ...retryKeys() },
  });
  const next = note({
    note_id: 'next',
    sent_at: iso(T0 + 1000),
    retry: { sealed_blob: 'n', mailbox_id: 'box', tries: 1, ...retryKeys() }, // itself refused once; no person step survives the take
  });
  const h = rig([head, next], { statuses: [200, 429], random: () => 1 });
  await runWaitingRetryOnce(h.ports);

  assert.equal(h.db[0].relay, 'taken');
  assert.equal(h.posts.length, 2, 'the take lets the next head try in the same sweep');
  const resetWrite = h.writes.find((n) => n.note_id === 'next' && n.relay === 'waiting' && n.retry?.step === 0 && n.retry.tries === 1);
  assert.ok(resetWrite, 'the take writes step zero to the next waiting row before that row is tried');

  const row = h.db[1];
  assert.equal(row.relay, 'waiting');
  assert.equal(row.retry?.tries, 2, 'the next note has now been refused once more');
  assert.equal(row.retry?.step, 1, 'step zero plus this refusal is the first/base step');
  assert.equal(waitMs(row, h.now()), RETRY_BASE_MS, 'the wait is one base step, not two minutes from the old try count');
});

test('R7-RETRY-REFUSALS: 403/404 and other non-terminal 4xx keep waiting; only 400/413 end as Not sent', async () => {
  assert.equal(terminalRelayRefusal(400), true);
  assert.equal(terminalRelayRefusal(413), true);
  for (const status of [401, 403, 404, 418, 429, 499]) {
    assert.equal(terminalRelayRefusal(status), false, `${status} is not terminal`);
    assert.equal(waitingRelayRefusal(status), true, `${status} is a waiting refusal`);
    const h = rig([note({ note_id: `retry-${status}` })], { statuses: [status], random: () => 1 });
    await runWaitingRetryOnce(h.ports);
    assert.equal(h.db[0].relay, 'waiting', `${status} leaves the retry row waiting`);
    assert.match(h.db[0].retry?.next_try_at ?? '', /^\d{4}-\d{2}-\d{2}T/, `${status} schedules the next try`);
    assert.equal(h.db[0].retry?.step, 1, `${status} advances the schedule by one step`);
  }
  assert.equal(waitingRelayRefusal(429), true, '429 remains a waiting refusal');
  assert.equal(waitingRelayRefusal(408), false, '408 is unclear rather than a definite refusal');

  const gateStopped = rig([note({ note_id: 'gate-stopped' })], { admitted: false });
  await runWaitingRetryOnce(gateStopped.ports);
  assert.equal(gateStopped.db[0].relay, 'not-sent', 'the recipient check still stops a note when the recipient is no longer allowed');
  assert.equal(gateStopped.posts.length, 0, 'the gate stop happens before any POST');

  for (const status of [400, 413]) {
    const h = rig([note({ note_id: `terminal-${status}` })], { statuses: [status], random: () => 1 });
    await runWaitingRetryOnce(h.ports);
    assert.equal(h.db[0].relay, 'not-sent', `${status} ends the note`);
    assert.equal(h.db[0].retry, undefined);
  }
});

test('R7-DROP-HANDOFF-RETRY: a failed handoff write is retried once and preserves the person step', async () => {
  const floor = { asked_at: iso(T0), choice: 'keep' as const, ask_again_at: iso(T0 + 7 * DAY) };
  const head = note({
    note_id: 'drop-head',
    retry: { sealed_blob: 'h', mailbox_id: 'box', step: 7, floor, tries: 4, ...retryKeys() },
  });
  const next = note({ note_id: 'drop-next', sent_at: iso(T0 + 1000), retry: undefined });
  const h = rig([head, next]);
  const baseWrite = h.ports.writeNote;
  let handoffWrites = 0;
  h.ports.writeNote = async (n, expected) => {
    if (n.note_id === 'drop-next' && n.retry?.step === 7) {
      handoffWrites++;
      if (handoffWrites === 1) throw new Error('handoff write failed');
    }
    return baseWrite(n, expected);
  };

  assert.equal(await dropWaitingNote(h.db[0], { listNotes: h.ports.listNotes, writeNote: h.ports.writeNote }), true);
  assert.equal(h.db[0].relay, 'not-sent', 'the drop itself stays durable');
  assert.equal(handoffWrites, 2, 'the handoff is retried exactly once after the first failure');
  assert.equal(h.db[1].retry?.step, 7);
  assert.deepEqual(h.db[1].retry?.floor, floor);
});

test('R7-NO-TIMED-NOT-DELIVERED-EXPORT: retry-queue no longer exports or defines terminalNotDelivered', () => {
  const src = readFileSync(new URL('./retry-queue.ts', import.meta.url), 'utf8');
  assert.doesNotMatch(src, /terminalNotDelivered/);
});
