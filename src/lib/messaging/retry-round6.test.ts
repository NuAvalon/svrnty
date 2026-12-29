// Exponential person-queue backoff with fresh jitter, no automatic give-up, floor choices and Drop.
// Run: npx tsx --test src/lib/messaging/retry-round6.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { NoteRecord } from './types';
import {
  RETRY_ASK_AGAIN_DAYS,
  RETRY_BASE_MS,
  RETRY_FLOOR_MS,
  RETRY_JITTER_MIN,
  RETRY_REMIND_DAYS,
  answerRetryFloorAsk,
  dropWaitingNote,
  retryFloorAskVisible,
  retryStepMs,
  runWaitingRetryOnce,
  type WaitingRetryPorts,
  RetryPacer,
} from './retry-queue';
import { mayGoAgain } from './send-again';
import { sendNotDeliveredAgainOnce } from '../../components/notes/send-again-once';

const MIN = 60_000;
const DAY = 24 * 60 * MIN;
const peer = 'b'.repeat(64);

function note(over: Partial<NoteRecord> = {}): NoteRecord {
  return {
    note_id: over.note_id ?? `n_${Math.random().toString(16).slice(2)}`,
    thread_id: 'thr',
    direction: 'outbound',
    from_fingerprint: 'a'.repeat(64),
    to_fingerprints: [peer],
    sent_at: new Date(1_800_000_000_000).toISOString(),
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
      peer_public_key_armored: 'k',
      peer_pq_kem_public_key: 'kem',
      peer_pq_sig_public_key: 'sig',
    },
    ...over,
  } as NoteRecord;
}

function rig(rows: NoteRecord[], opts: { statuses?: number[]; now?: number; random?: () => number; admitted?: boolean } = {}) {
  const db = rows.map((n) => structuredClone(n));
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
  return { db, posts, ports, advance: (ms: number) => { now += ms; }, now: () => now, setNow: (ms: number) => { now = ms; } };
}

function waitMs(n: NoteRecord, fromMs: number): number {
  return Date.parse(n.retry!.next_try_at!) - fromMs;
}

test('R6-WHEN: waits double from base to the floor, then stay at the floor', async () => {
  const h = rig([note({ note_id: 'n' })], { random: () => 1 });
  const waits: number[] = [];
  for (let i = 0; i < 14; i++) {
    const before = h.now();
    await runWaitingRetryOnce(h.ports);
    const row = h.db[0];
    assert.equal(row.relay, 'waiting');
    waits.push(waitMs(row, before));
    h.advance(waits.at(-1)!);
  }
  assert.equal(waits[0], RETRY_BASE_MS);
  assert.equal(waits[1], RETRY_BASE_MS * 2);
  assert.equal(waits[2], RETRY_BASE_MS * 4);
  const firstFloor = waits.findIndex((w) => w === RETRY_FLOOR_MS);
  assert.ok(firstFloor > 0, 'the floor is reached');
  assert.ok(waits.slice(firstFloor).every((w) => w === RETRY_FLOOR_MS), 'every later wait stays at the floor');
});

test('R6-JITTER: every wait is freshly jittered inside [min,1] times its step and one note does not reuse one factor', async () => {
  const draws = [0, 0.5, 0.25, 0.75];
  const used: number[] = [];
  const h = rig([note({ note_id: 'n' })], {
    random: () => {
      const d = draws.length ? draws.shift()! : 0.9;
      used.push(d);
      return d;
    },
  });
  const waits: number[] = [];
  for (let i = 0; i < 4; i++) {
    const before = h.now();
    await runWaitingRetryOnce(h.ports);
    waits.push(waitMs(h.db[0], before));
    h.advance(waits.at(-1)!);
  }
  assert.deepEqual(used.slice(0, 4), [0, 0.5, 0.25, 0.75], 'one fresh factor is drawn for each wait');
  for (let i = 0; i < waits.length; i++) {
    const step = retryStepMs(i);
    assert.ok(waits[i] >= Math.ceil(step * RETRY_JITTER_MIN), `wait ${i} is not below the jitter minimum`);
    assert.ok(waits[i] <= step, `wait ${i} is not above its step`);
  }
  assert.notEqual(waits[0] / RETRY_BASE_MS, waits[1] / (RETRY_BASE_MS * 2), 'two waits of one note draw different factors');
});

test('R6-NO-STOP: a note far past the old five days is still waiting, never not-delivered', async () => {
  const h = rig([note({ note_id: 'old' })]);
  h.advance(30 * DAY);
  await runWaitingRetryOnce(h.ports);
  assert.equal(h.db[0].relay, 'waiting');
  assert.notEqual(h.db[0].relay, 'not-delivered');
  assert.ok(h.db[0].retry, 'the retry state survives');
});

test('R6-FLOOR-ASK: the first floor wait asks; Keep and Remind set their own next-ask delays', async () => {
  const highStep = 20;
  const h = rig([note({ note_id: 'floor', retry: { sealed_blob: 'x', mailbox_id: 'box', step: highStep, tries: 1, peer_public_key_armored: 'k', peer_pq_kem_public_key: 'kem', peer_pq_sig_public_key: 'sig' } })]);
  await runWaitingRetryOnce(h.ports);
  const row = h.db[0];
  assert.ok(row.retry?.floor?.asked_at, 'reaching the floor records the ask');
  assert.equal(retryFloorAskVisible(row, h.now()), true);

  const kept = answerRetryFloorAsk(row, 'keep', h.now());
  assert.equal(kept.retry?.floor?.choice, 'keep');
  assert.equal(Date.parse(kept.retry!.floor!.ask_again_at!) - h.now(), RETRY_ASK_AGAIN_DAYS * DAY);
  assert.equal(retryFloorAskVisible(kept, h.now()), false);
  assert.equal(retryFloorAskVisible(kept, h.now() + RETRY_ASK_AGAIN_DAYS * DAY), true);

  const reminded = answerRetryFloorAsk(row, 'remind', h.now());
  assert.equal(Date.parse(reminded.retry!.floor!.ask_again_at!) - h.now(), RETRY_REMIND_DAYS * DAY);
});

test('R6-DROP: Drop deletes bytes and receipt key, keeps the row exactly not-sent, and a recipient request sends nothing', async () => {
  const row = note({ note_id: 'drop' });
  const h = rig([row]);
  const dropped = await dropWaitingNote(h.db[0], { listNotes: h.ports.listNotes, writeNote: h.ports.writeNote });
  assert.equal(dropped, true);
  assert.equal(h.db[0].relay, 'not-sent');
  assert.equal(h.db[0].dropped_waiting, true);
  assert.equal(h.db[0].retry, undefined, 'the sealed bytes are gone with the retry state');
  assert.equal(h.db[0].receipt_key, undefined, 'the receipt key is deleted');
  assert.equal(h.db[0].send_again_sealed, undefined, 'no older sealed copy survives either');
  assert.equal(mayGoAgain(h.db[0], peer, h.now()), false, 'a recipient request cannot send a dropped not-sent note');
});

test('R6-HANDOFF: Drop hands step and asked state to the next note; the last note leaves no stored person step', async () => {
  const floor = { asked_at: new Date(1_800_000_000_000).toISOString(), choice: 'keep' as const, ask_again_at: new Date(1_800_000_100_000).toISOString() };
  const head = note({ note_id: 'head', sent_at: new Date(1_800_000_000_000).toISOString(), retry: { sealed_blob: 'h', mailbox_id: 'box', step: 7, floor, tries: 3, peer_public_key_armored: 'k', peer_pq_kem_public_key: 'kem', peer_pq_sig_public_key: 'sig' } });
  const next = note({ note_id: 'next', sent_at: new Date(1_800_000_001_000).toISOString(), retry: undefined });
  const h = rig([head, next]);
  assert.equal(await dropWaitingNote(h.db[0], { listNotes: h.ports.listNotes, writeNote: h.ports.writeNote }), true);
  assert.equal(h.db[1].retry?.step, 7);
  assert.deepEqual(h.db[1].retry?.floor, floor);

  assert.equal(await dropWaitingNote(h.db[1], { listNotes: h.ports.listNotes, writeNote: h.ports.writeNote }), true);
  assert.ok(!h.db.some((n) => n.relay === 'waiting' && n.retry?.step !== undefined), 'after the last waiting note is dropped no stored value names the person step');
});

test('R6-TAKEN-RESET: a taken head hands no step, so the next note starts again at base', async () => {
  const head = note({ note_id: 'head', sent_at: new Date(1_800_000_000_000).toISOString(), retry: { sealed_blob: 'h', mailbox_id: 'box', step: 9, tries: 3, peer_public_key_armored: 'k', peer_pq_kem_public_key: 'kem', peer_pq_sig_public_key: 'sig' } });
  const next = note({ note_id: 'next', sent_at: new Date(1_800_000_001_000).toISOString(), retry: undefined });
  const h = rig([head, next], { statuses: [200, 429] });
  await runWaitingRetryOnce(h.ports);
  assert.equal(h.db[0].relay, 'taken');
  assert.equal(h.db[1].relay, 'waiting');
  assert.equal(h.db[1].retry?.step, 1, 'the next note starts at the base step, not the old person step');
  assert.ok(waitMs(h.db[1], h.now()) <= RETRY_BASE_MS);
});

test('R6-RESEAL: a key change or restarted chat reseals but keeps waiting with step and asked state unchanged', async () => {
  const floor = { asked_at: new Date(1_800_000_000_000).toISOString() };
  const row = note({ note_id: 'rekey', retry: { sealed_blob: 'old', mailbox_id: 'box', step: 6, floor, tries: 2, peer_public_key_armored: 'old-key', peer_pq_kem_public_key: 'kem', peer_pq_sig_public_key: 'sig' } });
  const h = rig([row], { statuses: [429] });
  await runWaitingRetryOnce(h.ports);
  assert.equal(h.db[0].relay, 'waiting');
  assert.equal(h.db[0].retry?.sealed_blob, 'sealed-rekey', 'the bytes are sealed afresh for the changed keys');
  assert.equal(h.db[0].retry?.step, 7, 'the step continues after this refusal rather than resetting');
  assert.deepEqual(h.db[0].retry?.floor, floor, 'the asked state survives the reseal');
});


test('R6-RULE8-FLOOR: a note stopped by the recipient check at the floor shows no still-pending line or choices', async () => {
  const row = note({ note_id: 'rule8-floor', retry: { sealed_blob: 'x', mailbox_id: 'box', step: 20, floor: { asked_at: new Date(1_800_000_000_000).toISOString() }, tries: 2, peer_public_key_armored: 'k', peer_pq_kem_public_key: 'kem', peer_pq_sig_public_key: 'sig' } });
  const h = rig([row], { admitted: false });
  await runWaitingRetryOnce(h.ports);
  assert.equal(h.db[0].relay, 'not-sent');
  assert.equal(h.db[0].retry, undefined);
  assert.equal(retryFloorAskVisible(h.db[0], h.now()), false);
});

test('R6-FAR-FUTURE: a next try more than one floor step ahead counts as due now', async () => {
  const row = note({ note_id: 'far' });
  row.retry!.next_try_at = new Date(Date.parse(row.sent_at) + RETRY_FLOOR_MS + 1).toISOString();
  const h = rig([row], { now: Date.parse(row.sent_at) });
  await runWaitingRetryOnce(h.ports);
  assert.equal(h.posts.length, 1, 'the far-future row is tried instead of sitting silent');
});


test('R6-SEND-AGAIN-AFTER-DROP: the same note is sent once more, sealed afresh with fresh receipt material', async () => {
  const dropped = note({ note_id: 'dropped-send-again', relay: 'not-sent', retry: undefined, receipt_key: undefined, dropped_waiting: true });
  let stored = structuredClone(dropped);
  let sent: NoteRecord | undefined;
  const result = await sendNotDeliveredAgainOnce(dropped, {
    writeIfUnchanged: async (next, expected) => {
      if (JSON.stringify(stored) !== JSON.stringify(expected)) return false;
      stored = structuredClone(next);
      return true;
    },
    reload: async () => undefined,
    readNote: async () => structuredClone(stored),
    sendAgain: async (n) => {
      sent = structuredClone(n);
      return { outcome: 'taken' };
    },
    now: () => 1_800_000_010_000,
  });
  assert.equal(result, 'sent');
  assert.ok(sent, 'the send port is used');
  assert.equal(sent.note_id, dropped.note_id);
  assert.equal(sent.thread_id, dropped.thread_id);
  assert.equal(sent.sent_at, dropped.sent_at);
  assert.equal(sent.body, dropped.body);
  assert.match(String(sent.receipt_key), /^[0-9a-f]{64}$/, 'fresh receipt material is made because Drop deleted the old key');
  assert.equal(stored.relay, 'taken');
});

test('R6-IN-AIR-TAKE-WINS: Drop while a try is in the air loses to a relay take', async () => {
  const row = note({ note_id: 'air', retry: { sealed_blob: 'c2VhbGVk', mailbox_id: 'box', tries: 2, step: 2, peer_public_key_armored: 'k', peer_pq_kem_public_key: 'kem', peer_pq_sig_public_key: 'sig' } });
  const next = note({ note_id: 'air-next', sent_at: new Date(1_800_000_100_000).toISOString(), retry: undefined });
  const h = rig([row, next]);
  const post = h.ports.post;
  h.ports.post = async () => {
    const dropped = await dropWaitingNote(h.db[0], { listNotes: h.ports.listNotes, writeNote: h.ports.writeNote });
    assert.equal(dropped, true, 'the sender drop commits while the POST is in the air');
    return 200;
  };
  await runWaitingRetryOnce(h.ports);
  assert.equal(h.db[0].relay, 'taken', 'the taken row wins over the dropped state');
  assert.notEqual(h.db[0].relay, 'not-sent');
  assert.equal(h.db[1].retry?.step, 0, 'the relay take still resets the person step to base even after the in-air drop handoff');
  assert.equal(h.db[1].retry?.floor, undefined);
  h.ports.post = post;
});
