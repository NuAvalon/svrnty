// Focused tests for the race, deadline, ordering, reset-compare, pacing and fail-closed queue rules.
// Run: npx tsx --test src/lib/messaging/retry-round2.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { markWaitingReseal, RetryPacer, runWaitingRetryOnce, type WaitingRetryPorts } from './retry-queue';
import type { NoteRecord } from './types';

const MIN = 60_000;
const DAY = 24 * 60 * MIN;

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

function retryKeys() {
  return {
    peer_public_key_armored: 'k',
    peer_pq_kem_public_key: 'kem',
    peer_pq_sig_public_key: 'sig',
  };
}

/** A tiny compare-and-write row store. It models the real store's rule: only the exact object a write was planned from may be overwritten. */
class CasRows {
  private rows = new Map<string, { note: NoteRecord; version: number }>();
  private readVersions = new WeakMap<NoteRecord, number>();
  constructor(initial: NoteRecord[]) {
    for (const n of initial) this.rows.set(n.note_id, { note: structuredClone(n), version: 1 });
  }
  list(): NoteRecord[] {
    return [...this.rows.values()].map((r) => {
      const copy = structuredClone(r.note);
      this.readVersions.set(copy, r.version);
      return copy;
    });
  }
  write(next: NoteRecord, expected: NoteRecord): boolean {
    const row = this.rows.get(next.note_id);
    const expectedVersion = this.readVersions.get(expected);
    if (!row || expectedVersion === undefined || row.version !== expectedVersion) return false;
    row.version++;
    row.note = structuredClone(next);
    this.readVersions.set(next, row.version);
    return true;
  }
  mutate(id: string, fn: (n: NoteRecord) => void): void {
    const row = this.rows.get(id);
    if (!row) return;
    const copy = structuredClone(row.note);
    fn(copy);
    row.note = copy;
    row.version++;
  }
  delete(id: string): void {
    if (this.rows.delete(id)) {
      // Version is gone with the row: no expected read can ever match it again.
    }
  }
  read(id: string): NoteRecord | null {
    const row = this.rows.get(id);
    if (!row) return null;
    const copy = structuredClone(row.note);
    this.readVersions.set(copy, row.version);
    return copy;
  }
  get(id: string): NoteRecord | undefined {
    return this.read(id) ?? undefined;
  }
}

function basePorts(db: CasRows, now: () => number = Date.now): WaitingRetryPorts {
  return {
    now,
    listNotes: async () => db.list(),
    writeNote: async (next, expected) => expected ? db.write(next, expected) : false,
    readNote: async (id) => db.read(id),
    loadRecipientGate: async () => () => true,
    readContact: async () => ({ publicKeyArmored: 'k', pqKemPublicKey: 'kem', pqSigPublicKey: 'sig' }),
    seal: async () => ({ blob: 'fresh', mailbox_id: 'box' }),
    post: async () => 429,
    pacer: new RetryPacer(),
  };
}

test('R2-A1 a session reset during the POST is never overwritten by the 429 answer, and the old bytes do not come back', async () => {
  const n = note({ note_id: 'race', retry: { sealed_blob: 'old-bytes', mailbox_id: 'box', tries: 1, ...retryKeys() } });
  const db = new CasRows([n]);
  let posts = 0;
  await runWaitingRetryOnce({
    ...basePorts(db),
    post: async () => {
      posts++;
      db.mutate('race', (row) => {
        row.retry = { ...row.retry!, sealed_blob: undefined, reseal: true };
      });
      return 429;
    },
  });
  const row = db.get('race')!;
  assert.equal(posts, 1);
  assert.equal(row.retry?.reseal, true, 'the reset mark survives the answer write');
  assert.equal(row.retry?.sealed_blob, undefined, 'the old bytes are not resurrected');
  assert.equal(row.retry?.tries, 2, 'the durable pre-POST increment is the state the reset raced with');
});

test('R2-A2 a delivered receipt during the POST wins over the relay answer and still graduates the row cleanly', async () => {
  const n = note({ note_id: 'receipt-race', retry: { sealed_blob: 'old-bytes', mailbox_id: 'box', tries: 1, ...retryKeys() } });
  const db = new CasRows([n]);
  await runWaitingRetryOnce({
    ...basePorts(db),
    post: async () => {
      db.mutate('receipt-race', (row) => { row.delivered = true; });
      return 200;
    },
  });
  const row = db.get('receipt-race')!;
  assert.equal(row.delivered, true, 'the receipt write was preserved');
  assert.equal(row.relay, 'taken', 'the terminal 200 result is written over the current row, not the stale one');
  assert.equal(row.retry, undefined);
});

test('R2-A3 a note deleted or terminal while the POST is in flight is never recreated', async () => {
  for (const status of [200, 429] as const) {
    const n = note({ note_id: `gone-${status}`, retry: { sealed_blob: 'old-bytes', mailbox_id: 'box', tries: 1, ...retryKeys() } });
    const db = new CasRows([n]);
    await runWaitingRetryOnce({
      ...basePorts(db),
      post: async () => {
        db.delete(`gone-${status}`);
        return status;
      },
    });
    assert.equal(db.get(`gone-${status}`), undefined, `a ${status} answer cannot recreate a deleted row`);
  }
});



test('R2-A5 a receipt during a 429 still wins, and an unrelated meanwhile write is preserved while the backoff answer is applied', async () => {
  const receipt = note({ note_id: 'receipt-429', retry: { sealed_blob: 'old-bytes', mailbox_id: 'box', tries: 1, ...retryKeys() } });
  const db1 = new CasRows([receipt]);
  await runWaitingRetryOnce({
    ...basePorts(db1),
    post: async () => {
      db1.mutate('receipt-429', (row) => { row.delivered = true; });
      return 429;
    },
  });
  assert.equal(db1.get('receipt-429')?.relay, 'taken', 'the verified receipt decides the row, not the mailbox-full answer');
  assert.equal(db1.get('receipt-429')?.retry, undefined);

  const edited = note({ note_id: 'edited-429', retry: { sealed_blob: 'old-bytes', mailbox_id: 'box', tries: 1, ...retryKeys() } });
  const db2 = new CasRows([edited]);
  await runWaitingRetryOnce({
    ...basePorts(db2),
    post: async () => {
      db2.mutate('edited-429', (row) => { row.body = 'kept meanwhile text'; });
      return 429;
    },
  });
  const row = db2.get('edited-429')!;
  assert.equal(row.body, 'kept meanwhile text', 'the meanwhile write was not overwritten');
  assert.equal(row.relay, 'waiting');
  assert.equal(row.retry?.sealed_blob, 'old-bytes', 'the same posted bytes remain while the note waits');
  assert.equal(row.retry?.tries, 2);
  assert.ok(row.retry?.next_try_at, 'the 429 answer was applied to the current row');
});


test('R2-A6 a 2xx after a meanwhile reset still ends the relay wait on the current row, preserving every meanwhile field', async () => {
  const n = note({ note_id: 'reset-200', retry: { sealed_blob: 'old-bytes', mailbox_id: 'box', tries: 1, ...retryKeys() } });
  const db = new CasRows([n]);
  await runWaitingRetryOnce({
    ...basePorts(db),
    post: async () => {
      db.mutate('reset-200', (row) => {
        row.body = 'reset meanwhile text';
        row.retry = { ...row.retry!, sealed_blob: undefined, reseal: true };
      });
      return 200;
    },
  });
  const row = db.get('reset-200')!;
  assert.equal(row.relay, 'taken');
  assert.equal(row.retry, undefined, 'the reseal marker and old retry state leave with the ended wait');
  assert.equal(row.body, 'reset meanwhile text');
});

test('R2-A7 a 2xx after the row meanwhile reached a terminal state still writes only taken and drops retry bytes', async () => {
  const n = note({ note_id: 'terminal-200', retry: { sealed_blob: 'old-bytes', mailbox_id: 'box', tries: 1, ...retryKeys() } });
  const db = new CasRows([n]);
  await runWaitingRetryOnce({
    ...basePorts(db),
    post: async () => {
      db.mutate('terminal-200', (row) => {
        row.body = 'terminal meanwhile text';
        row.relay = 'not-delivered';
        delete row.retry;
      });
      return 200;
    },
  });
  const row = db.get('terminal-200')!;
  assert.equal(row.relay, 'taken');
  assert.equal(row.retry, undefined);
  assert.equal(row.body, 'terminal meanwhile text');
});

test('R2-A4 markWaitingReseal reads again after a lost compare: the meanwhile write survives and the old bytes still leave', async () => {
  const n = note({ note_id: 'mark-race', retry: { sealed_blob: 'old-bytes', mailbox_id: 'box', tries: 1, ...retryKeys() } });
  const db = new CasRows([n]);
  let first = true;
  const marked = await markWaitingReseal('b'.repeat(64), {
    listNotes: async () => db.list(),
    readNote: async (id) => db.read(id),
    writeNote: async (next, expected) => {
      if (first) {
        first = false;
        db.mutate('mark-race', (row) => { row.body = 'a concurrent edit'; });
        return false;
      }
      return expected ? db.write(next, expected) : false;
    },
  });
  assert.equal(marked, 1);
  const row = db.get('mark-race')!;
  assert.equal(row.body, 'a concurrent edit', 'the meanwhile write was not overwritten');
  assert.equal(row.retry?.reseal, true);
  assert.equal(row.retry?.sealed_blob, undefined);
});

test('R2-B a relay POST that never answers is bounded by the retry timeout, not by the browser default', async () => {
  const n = note({ retry: { sealed_blob: 'old-bytes', mailbox_id: 'box', tries: 1, ...retryKeys() } });
  const db = new CasRows([n]);
  const started = Date.now();
  await runWaitingRetryOnce({
    ...basePorts(db),
    postTimeoutMs: 5,
    post: async () => new Promise<number>(() => {}),
  });
  assert.ok(Date.now() - started < 1000, 'the sweep returned promptly');
  const row = db.get(n.note_id)!;
  assert.equal(row.relay, 'waiting');
  assert.equal(row.retry?.tries, 2);
  const live = readFileSync(join(__dirname, 'retry-live.ts'), 'utf8');
  assert.match(live, /postTimeoutMs: POST_TIMEOUT_MS/, 'the live port passes the same bound into the runner');
  const queue = readFileSync(join(__dirname, 'retry-queue.ts'), 'utf8');
  assert.match(queue, /POST_TIMEOUT_MS = 30_000/, 'the bound is thirty seconds');
});

test('R2-C one unreadable contact row stops only its own note; the next peer is still tried', async () => {
  const first = note({ note_id: 'bad-contact', retry: { sealed_blob: 'a', mailbox_id: 'box-a', tries: 1, ...retryKeys() } });
  const second = note({ note_id: 'good-contact', to_fingerprints: ['c'.repeat(64)], retry: { sealed_blob: 'b', mailbox_id: 'box-b', tries: 1, ...retryKeys() } });
  const db = new CasRows([first, second]);
  const posts: string[] = [];
  await runWaitingRetryOnce({
    ...basePorts(db),
    readContact: async (fp) => {
      if (fp === 'b'.repeat(64)) throw new Error('contact row unreadable');
      return { publicKeyArmored: 'k', pqKemPublicKey: 'kem', pqSigPublicKey: 'sig' };
    },
    post: async (mailbox) => { posts.push(mailbox); return 200; },
  });
  assert.deepEqual(posts, ['box-b']);
  assert.equal(db.get('bad-contact')?.relay, 'waiting');
  assert.equal(db.get('good-contact')?.relay, 'taken');
});

test('R2-D Delivered ends a waiting row locally: no POST, relay taken, retry state dropped', async () => {
  const oldEnough = new Date(Date.now() - 6 * DAY).toISOString();
  const n = note({ sent_at: oldEnough, delivered: true, retry: { sealed_blob: 'old-bytes', mailbox_id: 'box', tries: 1, sealed_at: oldEnough, ...retryKeys() } });
  const db = new CasRows([n]);
  let posts = 0;
  await runWaitingRetryOnce({ ...basePorts(db), post: async () => { posts++; return 200; } });
  assert.equal(posts, 0);
  const row = db.get(n.note_id)!;
  assert.equal(row.relay, 'taken');
  assert.equal(row.retry, undefined);
  assert.equal(row.delivered, true, 'even past the give-up deadline, a verified delivery is never rewritten as not-delivered');
});

test('R2-E a far-future per-note schedule does not starve the queue: the minute pacing still allows due work', async () => {
  const now = Date.now();
  const n = note({ retry: { next_try_at: new Date(now + DAY + 1).toISOString(), tries: 1, ...retryKeys() } });
  const db = new CasRows([n]);
  let contacts = 0;
  let posts = 0;
  await runWaitingRetryOnce({
    ...basePorts(db, () => now),
    readContact: async () => { contacts++; return { publicKeyArmored: 'k', pqKemPublicKey: 'kem', pqSigPublicKey: 'sig' }; },
    post: async () => { posts++; return 429; },
  });
  assert.equal(contacts, 1, 'a next-try farther than the longest step counts as due after a clock is put right');
  assert.equal(posts, 1);
  const pacer = new RetryPacer();
  assert.equal(pacer.tryUse(now + DAY), true, 'a post stamped by the ahead clock is recorded');
  assert.deepEqual([0, 1, 2, 3].map(() => pacer.tryUse(now)), [true, true, true, true], 'but it is dropped once the clock is right again');
  assert.equal(pacer.tryUse(now), false, 'the four real posts in this minute still pace the sweep');
});

test('R2-F the retry compares the public session keys before reusing bytes; a changed or absent session reseals, an unchanged one does not', async () => {
  const markers = { dhPublicKey: 'dh-old', kemPublicKey: 'kem-old' };
  const n = note({ retry: { sealed_blob: 'old-bytes', mailbox_id: 'box', tries: 1, ...retryKeys(), ratchet_dh_public_key: 'dh-old', ratchet_kem_public_key: 'kem-old' } });
  const db = new CasRows([n]);
  let session: { dhPublicKey?: string; kemPublicKey?: string } | null = { ...markers };
  let seals = 0;
  let clock = Date.now();
  const ports: WaitingRetryPorts = {
    ...basePorts(db, () => clock),
    readSession: async () => session,
    seal: async () => { seals++; return { blob: `fresh-${seals}`, mailbox_id: 'box', session: markers }; },
  };
  await runWaitingRetryOnce(ports);
  assert.equal(seals, 0, 'same public session keys: the bytes may be reused');
  assert.equal(db.get(n.note_id)?.retry?.sealed_blob, 'old-bytes');

  session = { dhPublicKey: 'dh-new', kemPublicKey: 'kem-old' };
  clock += 2 * MIN;
  await runWaitingRetryOnce(ports);
  assert.equal(seals, 1, 'a changed session key forces a fresh seal');
  assert.equal(db.get(n.note_id)?.retry?.sealed_blob, 'fresh-1');

  seals = 0;
  session = null;
  db.mutate(n.note_id, (row) => { row.retry = { ...row.retry!, sealed_blob: 'fresh-1' }; });
  clock += 10 * MIN;
  await runWaitingRetryOnce(ports);
  assert.equal(seals, 1, 'an absent session also forces a fresh seal');

  const direct = readFileSync(join(__dirname, 'direct-session.ts'), 'utf8');
  const reset = direct.slice(direct.indexOf('export async function resetRatchetSession'));
  const resetBody = reset.slice(0, reset.indexOf('\n}'));
  assert.ok(resetBody.indexOf('markWaitingReseal(peerFingerprint)') < resetBody.indexOf('io.remove(peerFingerprint)'), 'the bytes are marked for deletion before the session row is removed');
});

test('R2-ORDER a definite refusal terminalizes the head and lets the next waiting note take its turn', async () => {
  const now = Date.now();
  const first = note({ note_id: 'first-refused', sent_at: new Date(now - 2000).toISOString(), retry: { sealed_blob: 'a', mailbox_id: 'box-a', tries: 1, ...retryKeys() } });
  const second = note({ note_id: 'second-waiting', sent_at: new Date(now - 1000).toISOString() });
  const db = new CasRows([first, second]);
  const posts: string[] = [];
  await runWaitingRetryOnce({
    ...basePorts(db, () => now),
    seal: async (n) => ({ blob: `sealed-${n.note_id}`, mailbox_id: `box-${n.note_id}` }),
    post: async (mailbox) => { posts.push(mailbox); return posts.length === 1 ? 400 : 200; },
  });
  assert.deepEqual(posts, ['box-a', 'box-second-waiting']);
  assert.equal(db.get('first-refused')?.relay, 'not-sent');
  assert.equal(db.get('second-waiting')?.relay, 'taken');
});

test('R2-H a not-yet-due older head stops the person queue, and the younger note waits rather than expiring', async () => {
  const now = Date.now();
  const head = note({
    note_id: 'head',
    sent_at: new Date(now - 6 * DAY).toISOString(),
    retry: { sealed_at: new Date(now - 60_000).toISOString(), next_try_at: new Date(now + 30_000).toISOString(), tries: 1, ...retryKeys() },
  });
  const oldAt = new Date(now - 5 * DAY - 60_000).toISOString();
  const younger = note({ note_id: 'younger', sent_at: oldAt, retry: { sealed_at: oldAt, tries: 1, ...retryKeys() } });
  const db = new CasRows([head, younger]);
  let posts = 0;
  await runWaitingRetryOnce({ ...basePorts(db, () => now), post: async () => { posts++; return 429; } });
  assert.equal(posts, 0, 'the future-scheduled head stopped the work queue');
  assert.equal(db.get('head')?.relay, 'waiting');
  assert.equal(db.get('younger')?.relay, 'waiting', 'there is no automatic expiry behind the head');
  assert.ok(db.get('younger')?.retry, 'the younger row keeps its retry state');
});

test('R2-I static shape: the retry scan reads only indexed waiting rows, and every note mutation invalidates that index', () => {
  const store = readFileSync(join(__dirname, 'store.ts'), 'utf8');
  for (const needle of ['_waitingNoteIds', '_waitingNoteIds = null', '_noteMutationVersion', 'rememberWaitingWrite(note);', 'listWaitingStoredNotes']) assert.ok(store.includes(needle), needle);
  const live = readFileSync(join(__dirname, 'retry-live.ts'), 'utf8');
  assert.match(live, /listNotes:[\s\S]{0,180}listWaitingStoredNotes\(\)/, 'the live retry scan uses the indexed reader');
  assert.match(store, /putNoteIfUnchangedSinceRead\(note: NoteRecord, expected: NoteRecord, owner: string, generation: number\)/, 'the compare-and-write port is explicit');
});

test('R2-J static order: admission is first, the waiting-queue question is before the v2 pre-flight, ratchet, seal and POST', () => {
  const src = readFileSync(join(__dirname, 'transport.ts'), 'utf8');
  const body = src.slice(src.indexOf('async function sendNoteToPeerStaged'));
  const admit = body.indexOf('args.admit(args.peerFingerprint)');
  const queue = body.indexOf('earlierWaitingForPeer(args, args.peerFingerprint)');
  const preflight = body.indexOf('preflight = await route');
  const ratchet = body.indexOf('chooseWireBody(');
  const post = body.indexOf('const posted = fetchImpl');
  assert.ok(admit >= 0 && queue > admit && preflight > queue && ratchet > preflight && post > ratchet, `bad order: ${[admit, queue, preflight, ratchet, post].join(',')}`);
  assert.equal((src.match(/earlierWaitingForPeer\(/g) ?? []).length, 2, 'the queue predicate is one function with one call site');
});

test('R2-L a fresh send behind the queue is stored waiting without a POST, and without sealing bytes early', async () => {
  const src = readFileSync(join(__dirname, 'transport.ts'), 'utf8');
  const block = src.slice(src.indexOf('if (!again && await earlierWaitingForPeer'));
  const end = block.indexOf('\n  }', 0);
  const early = block.slice(0, end);
  assert.match(early, /relay: 'waiting'/, 'the queued row is explicitly waiting');
  assert.doesNotMatch(early, /retry:|sealed_blob|chooseWireBody|signNoteWire|sealNoteTo|fetchImpl/, 'no bytes, keys, signature, seal or POST happen before its turn');
});


test('R2-M a not-yet-due head returns before the address book or contact row is loaded', async () => {
  const now = Date.now();
  const n = note({ retry: { sealed_blob: 'old-bytes', mailbox_id: 'box', next_try_at: new Date(now + 30_000).toISOString(), tries: 1, ...retryKeys() } });
  const db = new CasRows([n]);
  let gateLoads = 0;
  let contactReads = 0;
  await runWaitingRetryOnce({
    ...basePorts(db, () => now),
    loadRecipientGate: async () => { gateLoads++; return () => true; },
    readContact: async () => { contactReads++; return { publicKeyArmored: 'k', pqKemPublicKey: 'kem', pqSigPublicKey: 'sig' }; },
  });
  assert.equal(gateLoads, 0);
  assert.equal(contactReads, 0);
  assert.equal(db.get(n.note_id)?.relay, 'waiting');
});

test('R2-LIVE-L without Web Locks the live lock port does not run the sweep body at all', async () => {
  const { liveWaitingRetryPorts } = await import('./retry-live');
  const ports = liveWaitingRetryPorts('a'.repeat(64), (async () => new Response('{}', { status: 200 })) as typeof fetch);
  let ran = false;
  const locks = (globalThis.navigator as Navigator & { locks?: unknown } | undefined)?.locks;
  if (!locks) {
    await ports.withLock!('test-lock', async () => { ran = true; });
    assert.equal(ran, false, 'no cross-tab lock means no try');
  } else {
    assert.ok(locks, 'this Node runtime unexpectedly has Web Locks; the static no-lock branch is pinned below');
  }
  const src = readFileSync(join(__dirname, 'retry-live.ts'), 'utf8');
  assert.match(src, /if \(!locks\) return undefined; \/\/ without Web Locks there is no cross-tab exclusion, so the live path does not try at all/);
  assert.match(src, /withLock: withWebLock/, 'the live path always supplies the cross-tab lock port rather than falling back to the in-memory lock');
});
