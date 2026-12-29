// Sweep isolation, unlock scan ordering, relay-base sharing and send-again outcome/copy pins.
// Run: npx tsx --test src/lib/messaging/retry-round3.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { runWaitingRetryOnce, type WaitingRetryPorts } from './retry-queue';
import { initNotesStore, lockNotesStore, putNote, putThread, rebuildWaitingNoteIds } from './store';
import type { NoteRecord, NoteThread } from './types';
import { NOTES_COPY } from '../../components/notes/notes-copy';
import { sendAgainNotSentLine } from '../../components/notes/notes-status';

function note(over: Partial<NoteRecord> = {}): NoteRecord {
  return {
    note_id: over.note_id ?? `note_${crypto.randomUUID()}`,
    thread_id: 'thr_1',
    direction: 'outbound',
    from_fingerprint: 'a'.repeat(64),
    to_fingerprints: ['b'.repeat(64)],
    sent_at: new Date().toISOString(),
    body: 'waiting body',
    participant_kind: 'human',
    retention: { expires_at: null },
    wire_type: 'svrnty-note-v0',
    relay: 'waiting',
    ...over,
  } as NoteRecord;
}

test('R3-S one failed row write ends only that person queue; another person still gets swept', async () => {
  const badPeer = 'b'.repeat(64);
  const goodPeer = 'c'.repeat(64);
  const bad = note({ note_id: 'bad-write', to_fingerprints: [badPeer], retry: { sealed_blob: 'bad', mailbox_id: 'box-bad', tries: 1, peer_public_key_armored: 'k', peer_pq_kem_public_key: 'kem', peer_pq_sig_public_key: 'sig' } });
  const good = note({ note_id: 'good-write', to_fingerprints: [goodPeer], retry: { sealed_blob: 'good', mailbox_id: 'box-good', tries: 1, peer_public_key_armored: 'k', peer_pq_kem_public_key: 'kem', peer_pq_sig_public_key: 'sig' } });
  const rows = new Map<string, NoteRecord>([[bad.note_id, structuredClone(bad)], [good.note_id, structuredClone(good)]]);
  const writes: string[] = [];
  let posts = 0;
  await runWaitingRetryOnce({
    now: Date.now,
    listNotes: async () => [...rows.values()].map((n) => structuredClone(n)),
    writeNote: async (next) => {
      writes.push(next.note_id);
      if (next.note_id === bad.note_id) throw new Error('store write failed');
      rows.set(next.note_id, structuredClone(next));
      return true;
    },
    loadRecipientGate: async () => () => true,
    readContact: async () => ({ publicKeyArmored: 'k', pqKemPublicKey: 'kem', pqSigPublicKey: 'sig' }),
    seal: async () => ({ blob: 'unused', mailbox_id: 'unused' }),
    post: async () => { posts++; return 429; },
    pacer: new (await import('./retry-queue')).RetryPacer(),
  } satisfies WaitingRetryPorts);
  assert.equal(posts, 1, 'the other person still posts');
  assert.ok(writes.includes(good.note_id), 'the other person row is written');
  assert.equal(rows.get(good.note_id)?.relay, 'waiting');
  assert.equal(rows.get(bad.note_id)?.relay, 'waiting', 'the failed row is left for the next sweep');
});

test('R3-T the first unlock scan is not duplicated: the retry loop starts only after the waiting-id rebuild ends', async () => {
  const owner = '8'.repeat(64);
  const thread: NoteThread = { thread_id: 'scan-thread', kind: 'direct', participants: [], created_at: new Date().toISOString(), last_activity_at: new Date().toISOString(), retention: { expires_at: null } } as NoteThread;
  await initNotesStore('pw', owner, { reconcile: false });
  await putThread(thread);
  for (let i = 0; i < 12; i++) {
    await putNote(note({ note_id: `scan-${i}`, thread_id: 'scan-thread', relay: 'taken', retry: undefined }));
  }
  await rebuildWaitingNoteIds();
  lockNotesStore();

  const realNavigator = globalThis.navigator;
  Object.defineProperty(globalThis, 'navigator', {
    value: { onLine: true, locks: { request: async (_name: string, _opts: unknown, cb: (lock: unknown) => Promise<unknown>) => cb({}) } },
    configurable: true,
  });
  const proto = (globalThis as typeof globalThis & { IDBIndex?: typeof IDBIndex }).IDBIndex?.prototype;
  assert.ok(proto, 'fake-indexeddb exposes IDBIndex');
  const original = proto.getAll;
  let opened = 0;
  proto.getAll = function patchedGetAll(...args: Parameters<IDBIndex['getAll']>): IDBRequest<unknown[]> {
    const req = original.apply(this, args) as IDBRequest<unknown[]>;
    const storeName = (this as unknown as { objectStore?: { name?: string } }).objectStore?.name;
    if (storeName === 'notes') req.addEventListener('success', () => { opened += Array.isArray(req.result) ? req.result.length : 0; });
    return req;
  };
  try {
    await initNotesStore('pw', owner, { reconcile: false });
    const deadline = Date.now() + 2_000;
    while (opened < 12 && Date.now() < deadline) await new Promise((r) => setTimeout(r, 10));
    assert.equal(opened >= 12, true, 'the unlock rebuild scanned the seeded notes');
    await new Promise((r) => setTimeout(r, 150)); // let a wrongly-concurrent first loop tick reveal itself
    assert.ok(opened < 18, `opened ${opened} note rows for 12 notes; rebuild plus first tick must stay below 1.5x`);
  } finally {
    proto.getAll = original;
    Object.defineProperty(globalThis, 'navigator', { value: realNavigator, configurable: true });
    lockNotesStore();
  }

  const src = readFileSync(join(__dirname, 'store.ts'), 'utf8');
  const rebuild = src.indexOf('void rebuildWaitingNoteIds()');
  const finallyStart = src.indexOf('.finally(() => {', rebuild);
  const loop = src.indexOf('startWaitingRetryLoop(ownerFingerprint)', finallyStart);
  assert.ok(rebuild >= 0 && finallyStart > rebuild && loop > finallyStart, 'the loop start is inside the rebuild-settled continuation');
});

test('R3-U first sends and retry sends share one relay-base constant', () => {
  const queue = readFileSync(join(__dirname, 'retry-queue.ts'), 'utf8');
  const live = readFileSync(join(__dirname, 'retry-live.ts'), 'utf8');
  const transport = readFileSync(join(__dirname, 'transport.ts'), 'utf8');
  assert.match(queue, /export const DEFAULT_RELAY_BASE = '\/api\/relay'/);
  assert.match(live, /\`\$\{DEFAULT_RELAY_BASE\}\/envelope\`/);
  assert.match(transport, /args\.relayBase \?\? DEFAULT_RELAY_BASE/);
  assert.equal((live.match(/\/api\/relay\/envelope/g) ?? []).length, 0, 'no second literal envelope path in the retry poster');
});

test('R3-OQ static copy path: a failed Send again never parks the row text as a draft, and its lines do not say the text is in the box', () => {
  const inbox = readFileSync(join(__dirname, '../../components/notes/NotesInbox.tsx'), 'utf8');
  const helper = inbox.indexOf('if (opts.again) {');
  assert.ok(helper > 0);
  const block = inbox.slice(helper, inbox.indexOf('\n        }', helper));
  assert.doesNotMatch(block, /keepText\(/, 'the existing note row is the saved copy; no draft box copy is made');
  assert.match(block, /sendAgainNotSentLine\(opts\.again\)/, 'the definite-no line is asked of the note');
  assert.match(block, /NOTES_COPY\.sendUnconfirmed/, 'the unclear line has no in-the-box wording');
  assert.match(inbox, /sendAgainOutcome\(result\)/, 'the send result is classified before it reaches the consume helper');
  assert.match(inbox, /result === 'offline'\) setError\(sendAgainNotSentLine\(n\)\)/, 'the offline definite no asks the same function');
  assert.equal(sendAgainNotSentLine({}), NOTES_COPY.notSent, 'without the mark it is the existing saved-on-device line');
  for (const line of [sendAgainNotSentLine({}), sendAgainNotSentLine({ maybe_taken: true }), NOTES_COPY.sendUnconfirmed]) assert.doesNotMatch(line, /\bbox\b|\bbelow\b/i, line);
});
