// src/lib/messaging/retry-queue.test.ts
// Relay-429 retry behaviour. Real note sealing/opening is used in the reader-open tests; storage and the relay are faked.
// Run: npx tsx --test src/lib/messaging/retry-queue.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { mintHeadlessAgent } from '../identity/headless-mint';
import { openLivingBookHybrid } from '../crypto/living-book-sleeve';
import { deriveMailboxFp } from '../crypto/mailbox-envelope';
import { sendNoteToPeer, sealStoredNoteForRetry, type SendNoteToPeerArgs } from './transport';
import { isTripleRatchetBody, openDirectNote, openDirectNoteStaged, resetRatchetSession, sealDirectNote } from './direct-session';
import { x25519 } from '@noble/curves/ed25519.js';
import { generateKEMKeypair } from '../crypto/pq';
import type { RatchetIdentity, RatchetPeer } from '../crypto/message-ratchet';
import { memIO } from './ratchet-test-io';
import type { NoteRecord, NoteThread } from './types';
import {
  RETRY_LOCK_NAME,
  RETRY_PER_MINUTE,
  RetryPacer,
  markWaitingReseal,
  retryBackoffMs,
  runWaitingRetryOnce,
  type RetryContactKeys,
  type WaitingRetryPorts,
} from './retry-queue';
import { mayGoAgain } from './send-again';
import { storedNoteStatus } from '../../components/notes/notes-status';
import { NOTES_COPY } from '../../components/notes/notes-copy';

type Minted = Awaited<ReturnType<typeof mintHeadlessAgent>>;
const idOf = (a: Minted) => a.introduction.card.identity as unknown as { fingerprint: string; public_key: string; pq_kem_public_key: string; pq_sig_public_key: string };

const ratchetIdentity = (): RatchetIdentity => {
  const x25519Sec = x25519.utils.randomSecretKey();
  const kem = generateKEMKeypair();
  return { x25519Sec, x25519Pub: x25519.getPublicKey(x25519Sec), mlkem1024Sec: kem.secretKey, mlkem1024Pub: kem.publicKey };
};
const ratchetPeerOf = (id: RatchetIdentity): RatchetPeer => ({ x25519Pub: id.x25519Pub, mlkem1024Pub: id.mlkem1024Pub });

const MIN = 60_000;
const DAY = 24 * 60 * MIN;

function baseNote(over: Partial<NoteRecord> = {}): NoteRecord {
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

function replaceObject(target: object, source: object): void {
  for (const k of Object.keys(target)) delete (target as Record<string, unknown>)[k];
  Object.assign(target, source);
}

function noteStore() {
  const notes: NoteRecord[] = [];
  const threads: NoteThread[] = [];
  const writes: NoteRecord[] = [];
  return {
    notes,
    threads,
    writes,
    putNote: async (n: NoteRecord) => {
      const copy = structuredClone(n);
      writes.push(copy);
      const at = notes.findIndex((x) => x.note_id === n.note_id);
      if (at >= 0) notes[at] = copy;
      else notes.push(copy);
    },
    listThreads: async () => threads,
    putThread: async (t: NoteThread) => {
      const at = threads.findIndex((x) => x.thread_id === t.thread_id);
      if (at >= 0) threads[at] = structuredClone(t);
      else threads.push(structuredClone(t));
    },
    listNotes: async () => notes.map((n) => structuredClone(n)),
  };
}

async function integration() {
  const [sender, peer] = [await mintHeadlessAgent({ throwaway: true }), await mintHeadlessAgent({ throwaway: true })];
  const sid = idOf(sender), pid = idOf(peer);
  const peerFp = 'b'.repeat(64);
  const contact: RetryContactKeys = {
    publicKeyArmored: pid.public_key,
    pqKemPublicKey: pid.pq_kem_public_key,
    pqSigPublicKey: pid.pq_sig_public_key,
  };
  const senderRatchet = ratchetIdentity();
  const peerRatchet = ratchetIdentity();
  const senderSess = memIO();
  const peerSess = memIO();
  // Make ratchet capability OBSERVED for real before the first note: one frame each way through the real chat encryption.
  const hello = await sealDirectNote(peerFp, 'ratchet setup', senderRatchet, ratchetPeerOf(peerRatchet), senderSess.io);
  assert.ok(hello);
  assert.equal(await openDirectNote(sid.fingerprint, hello, peerRatchet, ratchetPeerOf(senderRatchet), peerSess.io), 'ratchet setup');
  const back = await sealDirectNote(sid.fingerprint, 'ratchet setup back', peerRatchet, ratchetPeerOf(senderRatchet), peerSess.io);
  assert.ok(back);
  assert.equal(await openDirectNote(peerFp, back, senderRatchet, ratchetPeerOf(peerRatchet), senderSess.io), 'ratchet setup back');
  const store = noteStore();
  const posts: Array<{ mailbox: string; blob: string; status: number }> = [];
  let now = Date.now();
  let admitted = true;
  let row: RetryContactKeys | null = contact;
  const statuses: number[] = [];
  const postStatus = () => statuses.length ? statuses.shift()! : 429;

  async function send(body: string, over: Partial<SendNoteToPeerArgs> = {}) {
    const result = await sendNoteToPeer({
      admit: () => admitted,
      sender: { fingerprint: sid.fingerprint, participant_kind: 'human' },
      senderPublicKeyArmored: sid.public_key,
      senderPrivateKeyArmored: sender.secret_material.classicalPrivateKey,
      passphrase: sender.secret_material.classicalKpass,
      senderPqKemPublicKey: sid.pq_kem_public_key,
      senderPqSigPublicKey: sid.pq_sig_public_key,
      peerFingerprint: peerFp,
      peerPublicKeyArmored: pid.public_key,
      peerPqKemPublicKey: pid.pq_kem_public_key,
      peerPqSigPublicKey: pid.pq_sig_public_key,
      ownerRatchet: senderRatchet,
      peerRatchet: ratchetPeerOf(peerRatchet),
      body,
      fetchImpl: (async (_u: string, init: RequestInit) => {
        const payload = JSON.parse(String(init.body)) as { mailbox_id: string; blob: string };
        const status = postStatus();
        posts.push({ mailbox: payload.mailbox_id, blob: payload.blob, status });
        return new Response('x', { status });
      }) as typeof fetch,
      io: { ratchet: senderSess.io, putNote: store.putNote, listThreads: store.listThreads, putThread: store.putThread, listNotes: store.listNotes },
      ...over,
    });
    now = Date.now();
    return result;
  }

  const ports: WaitingRetryPorts = {
    now: () => now,
    listNotes: store.listNotes,
    writeNote: async (n) => { await store.putNote(n); return true; },
    loadRecipientGate: async () => () => admitted,
    readContact: async () => row,
    readSession: async () => {
      const cur = await senderSess.io.read(peerFp);
      return cur.state === 'ok' ? {
        ...(cur.snapshot.myDhPk ? { dhPublicKey: cur.snapshot.myDhPk } : {}),
        ...(cur.snapshot.myKemPk ? { kemPublicKey: cur.snapshot.myKemPk } : {}),
      } : null;
    },
    seal: async (note, keys) => sealStoredNoteForRetry({
      note,
      senderPublicKeyArmored: sid.public_key,
      senderPrivateKeyArmored: sender.secret_material.classicalPrivateKey,
      passphrase: sender.secret_material.classicalKpass,
      senderPqKemPublicKey: sid.pq_kem_public_key,
      senderPqSigPublicKey: sid.pq_sig_public_key,
      peerFingerprint: peerFp,
      peerPublicKeyArmored: keys.publicKeyArmored ?? '',
      peerPqKemPublicKey: keys.pqKemPublicKey,
      ownerRatchet: senderRatchet,
      peerRatchet: ratchetPeerOf(peerRatchet),
      ratchet: senderSess.io,
    }),
    post: async (mailbox, blob) => {
      const status = postStatus();
      posts.push({ mailbox, blob, status });
      return status;
    },
    pacer: new RetryPacer(),
  };

  async function wireBody(blob: string): Promise<string> {
    const m = peer.secret_material;
    const opened = await openLivingBookHybrid(blob, { x25519Sec: m.x25519Sec, mlkem1024Sec: m.mlkem1024Sec }, deriveMailboxFp(m.x25519Pub, m.mlkem1024Pub));
    assert.ok(opened, 'the reader opens the sealed letter');
    return (JSON.parse(new TextDecoder().decode(opened)) as { body: string }).body;
  }

  async function openBody(blob: string): Promise<string> {
    const bodyText = await wireBody(blob);
    assert.ok(isTripleRatchetBody(bodyText), 'the test rig really uses the chat encryption, never only the outer seal');
    const staged = await openDirectNoteStaged(sid.fingerprint, bodyText, peerRatchet, ratchetPeerOf(senderRatchet), peerSess.io, () => true);
    assert.ok(staged, 'the reader opens the inner chat encryption too');
    await staged.commit();
    return staged.plaintext;
  }

  return {
    sender, peer, sid, pid, peerFp, contact, store, posts, ports,
    senderRatchet, peerRatchet, senderSess, peerSess,
    send,
    openBody,
    wireBody,
    statuses,
    setNow: (ms: number) => { now = ms; },
    advance: (ms: number) => { now += ms; },
    now: () => now,
    setAdmitted: (v: boolean) => { admitted = v; },
    setRow: (v: RetryContactKeys | null) => { row = v; },
  };
}

test('T1/T8: retryable refusals wait; a later retry posts the same bytes, the reader opens one letter, and the row can still prove delivery', async () => {
  const h = await integration();
  h.statuses.push(429);
  const logLines: string[] = [];
  const patchConsole = () => ['log', 'info', 'warn', 'error', 'debug'].map((k) => {
    const original = (console as unknown as Record<string, unknown>)[k];
    (console as unknown as Record<string, unknown>)[k] = (...parts: unknown[]) => logLines.push(parts.map(String).join(' '));
    return [k, original] as const;
  });
  const restoreConsole = (originals: ReadonlyArray<readonly [string, unknown]> ) => {
    for (const [k, fn] of originals) (console as unknown as Record<string, unknown>)[k] = fn;
  };
  let originals = patchConsole();
  let first!: Awaited<ReturnType<typeof h.send>>;
  try {
    first = await h.send('first letter');
  } finally {
    restoreConsole(originals);
  }
  assert.deepEqual(logLines, [], 'T18: the first 429 writes no log line');
  assert.equal(first.waiting, true);
  assert.equal(first.deposited, false);
  assert.equal(h.store.notes[0].relay, 'waiting');
  assert.match(String(h.store.notes[0].receipt_key), /^[0-9a-f]{64}$/, 'the receipt key stays inside the encrypted record');
  const firstBlob = h.posts[0].blob;

  for (const status of [400, 413]) {
    const f = await integration();
    f.statuses.push(status);
    const r = await f.send('final refusal');
    assert.equal(r.waiting, undefined);
    assert.equal(f.store.notes[0].relay, 'not-sent');
    assert.equal(f.store.notes[0].retry, undefined);
  }

  for (const retryStatus of [403, 404]) {
    const other4xx = await integration();
    other4xx.statuses.push(429);
    await other4xx.send('still a waiting answer');
    other4xx.advance(MIN);
    other4xx.statuses.push(retryStatus);
    await runWaitingRetryOnce(other4xx.ports);
    assert.equal(other4xx.store.notes[0].relay, 'waiting', `${retryStatus} keeps the retry waiting`);
    assert.match(other4xx.store.notes[0].retry?.next_try_at ?? '', /^\d{4}-\d{2}-\d{2}T/, `${retryStatus} schedules the next try`);
  }

  h.advance(MIN);
  h.statuses.push(200);
  originals = patchConsole();
  try {
    await runWaitingRetryOnce(h.ports);
  } finally {
    for (const [k, fn] of originals) (console as unknown as Record<string, unknown>)[k] = fn;
  }
  assert.deepEqual(logLines, [], 'T18: a retry writes no log line at all');
  assert.equal(h.posts.length, 2);
  assert.equal(h.posts[1].blob, firstBlob, 'the retry reuses the first sealed bytes byte-for-byte');
  assert.equal(await h.openBody(h.posts[1].blob), 'first letter');
  assert.equal(h.store.notes[0].relay, 'taken');
  assert.equal(h.store.notes[0].retry, undefined);
  assert.ok(h.store.notes[0].receipt_key, 'the key survives taken so a verified receipt can graduate the row to Delivered');
});

test('T2: 100 tries reuse one sealed copy; when it gets in, the next queued note is sealed and opens too', async () => {
  const h = await integration();
  h.statuses.push(429);
  await h.send('oldest');
  await h.send('next');
  assert.equal(h.store.notes.length, 2);
  assert.equal(h.store.notes[1].retry, undefined, 'the younger note is plaintext waiting, not sealed');
  const originalBlob = h.posts[0].blob;
  let tries = 1;
  while (tries < 100) {
    h.advance(retryBackoffMs(tries));
    await runWaitingRetryOnce(h.ports);
    tries++;
  }
  assert.equal(h.posts.length, 100);
  assert.ok(h.posts.every((p) => p.blob === originalBlob), 'all 100 tries are the same sealed bytes');

  h.advance(retryBackoffMs(tries));
  h.statuses.push(200, 200);
  await runWaitingRetryOnce(h.ports);
  assert.equal(h.store.notes[0].relay, 'taken');
  assert.equal(h.store.notes[1].relay, 'taken');
  assert.equal(await h.openBody(h.posts.at(-2)!.blob), 'oldest');
  assert.equal(await h.openBody(h.posts.at(-1)!.blob), 'next');
  assert.notEqual(h.posts.at(-1)!.blob, originalBlob, 'the next note gets its own one sealed copy only after the oldest is in');
});

test('T3/T7: the row is written before the POST, and terminal legacy rows still keep only the Send again copy they are allowed to keep', async () => {
  const writes: string[] = [];
  const events: string[] = [];
  let now = Date.now();
  const note = baseNote({
    sent_at: new Date(now - 30 * DAY).toISOString(),
    receipt_key: 'ab'.repeat(32),
    retry: {
      sealed_blob: 'c2VhbGVk',
      mailbox_id: 'box',
      first_try_at: new Date(now - DAY).toISOString(),
      sealed_at: new Date(now - 23 * 60 * MIN).toISOString(),
      tries: 1,
      step: 1,
      peer_public_key_armored: 'k',
      peer_pq_kem_public_key: 'kem',
      peer_pq_sig_public_key: 'sig',
    },
  });
  const stored = structuredClone(note);
  const ports: WaitingRetryPorts = {
    now: () => now,
    listNotes: async () => [structuredClone(stored)],
    writeNote: async (n) => {
      writes.push(JSON.stringify(n));
      events.push('write');
      replaceObject(stored, structuredClone(n));
      return true;
    },
    loadRecipientGate: async () => () => true,
    readContact: async () => ({ publicKeyArmored: 'k', pqKemPublicKey: 'kem', pqSigPublicKey: 'sig' }),
    seal: async () => ({ blob: 'c2VhbGVk', mailbox_id: 'box' }),
    post: async () => { events.push('post'); return 429; },
  };
  await runWaitingRetryOnce(ports);
  assert.deepEqual(events, ['write', 'post', 'write'], 'write-before-POST and write-after-POST');
  assert.equal(JSON.parse(writes[0]).relay, 'waiting');

  // There is no give-up deadline at all: even a row five days old and older remains waiting.
  now += 30 * DAY;
  await runWaitingRetryOnce(ports);
  assert.equal(stored.relay, 'waiting');
  assert.notEqual(stored.relay, 'not-delivered');

});

test('T4: two tabs take the one named lock, so one try means one POST', async () => {
  let active = 0, maxActive = 0, posts = 0;
  const note = baseNote({
    retry: { sealed_blob: 'x', mailbox_id: 'box', tries: 1, peer_public_key_armored: 'k', peer_pq_kem_public_key: 'kem', peer_pq_sig_public_key: 'sig' },
  });
  const stored = structuredClone(note);
  let locked = false;
  const ports: WaitingRetryPorts = {
    now: () => Date.now(),
    listNotes: async () => [structuredClone(stored)],
    writeNote: async (n) => { replaceObject(stored, structuredClone(n)); return true; },
    loadRecipientGate: async () => () => true,
    readContact: async () => ({ publicKeyArmored: 'k', pqKemPublicKey: 'kem', pqSigPublicKey: 'sig' }),
    seal: async () => ({ blob: 'x', mailbox_id: 'box' }),
    post: async () => { posts++; await new Promise((r) => setTimeout(r, 20)); return 429; },
    withLock: async (name, run) => {
      assert.equal(name, RETRY_LOCK_NAME);
      while (locked) await new Promise((r) => setTimeout(r, 1));
      locked = true;
      active++; maxActive = Math.max(maxActive, active);
      try { return await run(); } finally { active--; locked = false; }
    },
  };
  await Promise.all([runWaitingRetryOnce(ports), runWaitingRetryOnce(ports)]);
  assert.equal(maxActive, 1);
  assert.equal(posts, 1, 'the second tab sees the first tab\'s written backoff and does not post the same try again');
});

test('T5: a fresh no from the gate, a removed row, and each of the three recipient-key changes stop or reseal before bytes are reused', async () => {
  for (const change of ['blocked', 'removed', 'classical', 'kem', 'sig'] as const) {
    const h = await integration();
    h.statuses.push(429);
    await h.send('keyed letter');
    const oldBlob = h.posts[0].blob;
    h.advance(MIN);
    if (change === 'blocked') h.setAdmitted(false);
    else if (change === 'removed') h.setRow(null);
    else {
      const other = await mintHeadlessAgent({ throwaway: true });
      const oid = idOf(other);
      h.setRow({
        publicKeyArmored: change === 'classical' ? oid.public_key : h.contact.publicKeyArmored,
        pqKemPublicKey: change === 'kem' ? oid.pq_kem_public_key : h.contact.pqKemPublicKey,
        pqSigPublicKey: change === 'sig' ? oid.pq_sig_public_key : h.contact.pqSigPublicKey,
      });
      h.statuses.push(429);
    }
    await runWaitingRetryOnce(h.ports);
    if (change === 'blocked' || change === 'removed') {
      assert.equal(h.store.notes[0].relay, 'not-sent', change);
      assert.equal(h.store.notes[0].retry, undefined);
      assert.equal(h.posts.length, 1, 'the kept bytes were never used after the fresh no');
    } else {
      assert.equal(h.store.notes[0].relay, 'waiting', change);
      assert.equal(h.posts.length, 2);
      assert.notEqual(h.posts[1].blob, oldBlob, `${change}: a changed recipient key deletes the old bytes and seals again`);
    }
  }
});

test('T6/T16: three notes to one person go in order, and a new note never passes a waiting one', async () => {
  const h = await integration();
  h.statuses.push(429);
  await h.send('one');
  const second = await h.send('two');
  const third = await h.send('three');
  assert.equal(second.waiting, true);
  assert.equal(third.waiting, true);
  assert.equal(h.posts.length, 1, 'the two younger notes were never posted before their turn');
  h.advance(MIN);
  h.statuses.push(429);
  await runWaitingRetryOnce(h.ports);
  assert.equal(h.posts.length, 2, 'the head retried alone');
  assert.equal(h.store.notes[1].retry, undefined, 'a refused head does not let the second note be sealed');
  assert.equal(h.store.notes[2].retry, undefined, 'or the third');
  // Make the written order explicit even when the test clock gives two rows the same millisecond.
  const base = Date.now() - 10_000;
  h.store.notes.forEach((n, i) => { n.sent_at = new Date(base + i * 1000).toISOString(); });
  h.advance(2 * MIN);
  h.statuses.push(200, 200, 200);
  await runWaitingRetryOnce(h.ports);
  assert.deepEqual(h.store.notes.map((n) => n.relay), ['taken', 'taken', 'taken']);
  assert.deepEqual(await Promise.all(h.posts.slice(-3).map((p) => h.openBody(p.blob))), ['one', 'two', 'three']);
});

test('T9/T10/T14/T15/T18: bytes stay inside the sealed record, old rows read as before, reset strips bytes, waiting cannot send-again, and retry code logs no ids', async () => {
  assert.equal(storedNoteStatus({ direction: 'outbound' }), 'saved', 'T10: a missing relay state is exactly the old saved row');
  assert.equal(storedNoteStatus({ direction: 'outbound', relay: 'unknown-future-state' }), 'saved', 'an unknown state reads as it does today');
  assert.equal(NOTES_COPY.waiting, 'Waiting. Your phone tries again while the app is open.');
  assert.equal(NOTES_COPY.waitingInfo, "Messages that can't get through right away wait on this phone and are tried again while the app is open. While it's closed, they wait too.");

  const paceClock = Date.now();
  const pacer = new RetryPacer();
  assert.deepEqual([0, 1, 2, 3, 4].map(() => pacer.tryUse(paceClock)), [true, true, true, true, false], 'RETRY_PER_MINUTE is enforced inside one minute');
  assert.equal(RETRY_PER_MINUTE, 4);
  assert.equal(pacer.tryUse(paceClock + MIN), true, 'and the minute window slides open again');

  const waiting = baseNote({ sent_at: new Date().toISOString(), retry: { sealed_blob: 'x', mailbox_id: 'box' } });
  assert.equal(mayGoAgain(waiting, waiting.to_fingerprints[0], Date.now()), false, 'T15: a send-again request naming a waiting note sends nothing');
  assert.equal(mayGoAgain({ ...waiting, relay: 'unknown-future-state' as never }, waiting.to_fingerprints[0], Date.now()), false, 'and only taken/absent relay state may go that way');
  assert.equal(mayGoAgain({ ...waiting, relay: 'taken' as const, retry: undefined }, waiting.to_fingerprints[0], Date.now()), true, 'a taken note still may');

  const notes = [waiting];
  const writes: NoteRecord[] = [];
  const marked = await markWaitingReseal(waiting.to_fingerprints[0], {
    listNotes: async () => notes,
    writeNote: async (n) => { writes.push(structuredClone(n)); return true; },
  });
  assert.equal(marked, 1);
  assert.equal(writes[0].retry?.reseal, true);
  assert.equal(writes[0].retry?.sealed_blob, undefined, 'T14: session-reset deletes the kept bytes before the reseal');

  const root = join(__dirname, '..', '..', '..');
  const offenders: string[] = [];
  const walk = (dir: string): string[] => readdirSync(dir).flatMap((name) => {
    const f = join(dir, name);
    return statSync(f).isDirectory() ? walk(f) : [f];
  });
  for (const file of walk(join(root, 'src')).filter((f) => !/\.test\.tsx?$/.test(f))) {
    const rel = relative(root, file);
    const src = readFileSync(file, 'utf8');
    if (!rel.startsWith('src/lib/messaging') && !rel.startsWith('src/components/notes') && /sealed_blob/.test(src)) offenders.push(`${rel}: retry bytes named outside the allowed note row machinery`);
    if ((rel.endsWith('src/lib/messaging/retry-queue.ts') || rel.endsWith('src/lib/messaging/retry-live.ts')) && /console\.(log|info|warn|error|debug)/.test(src)) offenders.push(`${rel}: retry path writes a log line`);
  }
  const storeSrc = readFileSync(join(root, 'src/lib/messaging/store.ts'), 'utf8');
  assert.match(storeSrc, /type NoteRow = \{ note_id: string; thread_id: string; enc: EncryptedBlob \};/, 'T9: the plaintext IndexedDB row has exactly the id, thread id and ciphertext envelope');
  const exportAllAt = readFileSync(join(root, 'src/lib/identity/client-store.ts'), 'utf8');
  const exportStart = exportAllAt.indexOf('export async function exportAll(');
  const exportBody = exportAllAt.slice(exportStart, exportAllAt.indexOf('\n}\n', exportStart));
  assert.doesNotMatch(exportBody, /listNotes|listAllStoredNotes|NoteRecord|svrnty-notes|retry-queue/, 'T9: backups and exports cannot reach the notes rows at all');

  assert.deepEqual(offenders, [], 'T9/T18: no export/backup/log surface carries bytes, names, values, text or ids');
});


test('T14: reset, replacement and start all mean the kept bytes are deleted and the next try opens from a fresh seal', async () => {
  const h = await integration();
  h.statuses.push(429);
  await h.send('restart letter');
  const oldBlob = h.posts[0].blob;

  // Use the REAL reset. This memory test rig has no unlocked notes-store owner, so the quick mark inside reset cannot
  // reach these fake rows: the pass/fail evidence here is the before-every-try session comparison, not the quick way.
  const removed = await resetRatchetSession(h.sid.fingerprint, h.peerFp, h.senderSess.io);
  assert.equal(removed, true);
  assert.equal(await resetRatchetSession(h.pid.fingerprint, h.sid.fingerprint, h.peerSess.io), true, 'the reader side of this restarted chat starts anew too');
  assert.equal(h.store.notes[0].retry?.sealed_blob, oldBlob, 'the fake test row itself is intentionally untouched by the quick mark');
  // Observe the restarted chat in both directions, exactly as the integration setup does, so the retry really uses the chat encryption again.
  const helloAgain = await sealDirectNote(h.peerFp, 'ratchet restart setup', h.senderRatchet, ratchetPeerOf(h.peerRatchet), h.senderSess.io);
  assert.ok(helloAgain);
  assert.equal(await openDirectNote(h.sid.fingerprint, helloAgain, h.peerRatchet, ratchetPeerOf(h.senderRatchet), h.peerSess.io), 'ratchet restart setup');
  const backAgain = await sealDirectNote(h.sid.fingerprint, 'ratchet restart back', h.peerRatchet, ratchetPeerOf(h.senderRatchet), h.peerSess.io);
  assert.ok(backAgain);
  assert.equal(await openDirectNote(h.peerFp, backAgain, h.senderRatchet, ratchetPeerOf(h.peerRatchet), h.senderSess.io), 'ratchet restart back');

  h.advance(MIN);
  h.statuses.push(200);
  await runWaitingRetryOnce(h.ports);
  assert.equal(h.posts.length, 2);
  assert.notEqual(h.posts[1].blob, oldBlob, 'the retry does not keep or reuse the pre-reset bytes');
  assert.equal(await h.openBody(h.posts[1].blob), 'restart letter', 'the reader adopts the genuinely restarted session and opens the new seal');
  const oldInner = await h.wireBody(oldBlob);
  assert.equal(await openDirectNote(h.sid.fingerprint, oldInner, h.peerRatchet, ratchetPeerOf(h.senderRatchet), h.peerSess.io), null, 'the pre-reset bytes are useless after the restart');
  assert.equal(h.store.notes[0].relay, 'taken');

  const direct = readFileSync(join(__dirname, 'direct-session.ts'), 'utf8');
  const resetBody = direct.slice(direct.indexOf('export async function resetRatchetSession'));
  assert.match(resetBody.slice(0, resetBody.indexOf('\n}')), /markWaitingReseal\(peerFingerprint\)/, 'resetRatchetSession takes the same restart path');
  const poll = readFileSync(join(__dirname, '..', 'sync', 'live-book-poll.ts'), 'utf8');
  const replaced = poll.slice(poll.indexOf('onSessionReplaced:'), poll.indexOf('onSessionStarted:'));
  const started = poll.slice(poll.indexOf('onSessionStarted:'), poll.indexOf('onFrameOpened:'));
  assert.match(replaced, /markWaitingReseal\(fp\)/, 'onSessionReplaced takes the same restart path');
  assert.match(started, /markWaitingReseal\(fp\)/, 'onSessionStarted takes the same restart path');
});

test('T13: ten silent days do not expire the queue; when the box opens, the oldest letter opens at the reader', async () => {
  const h = await integration();
  const base = Date.now() - 10 * DAY;
  h.statuses.push(429);
  await h.send('hour 0');
  for (let i = 1; i < 240; i++) await h.send(`hour ${i}`);
  assert.equal(h.store.notes.length, 240);
  assert.equal(h.posts.length, 1, 'only the oldest was ever sealed/posted while the box refused');
  h.store.notes.forEach((n, i) => {
    n.sent_at = new Date(base + i * 60 * MIN).toISOString();
    if (n.retry?.sealed_at) {
      n.retry.sealed_at = new Date(base).toISOString();
      n.retry.first_try_at = new Date(base).toISOString();
      n.retry.next_try_at = new Date(base + MIN).toISOString();
    }
  });
  h.setNow(base + 10 * DAY + 1);
  h.statuses.push(200);
  await runWaitingRetryOnce(h.ports);
  const firstLive = h.store.notes.find((n) => n.relay === 'taken');
  assert.ok(firstLive, 'the oldest letter gets in');
  assert.equal(h.store.notes.filter((n) => n.relay === 'not-delivered').length, 0, 'it never gives up by itself');
  assert.ok(h.store.notes.filter((n) => n.relay === 'waiting').length > 100, 'the rest of the queue is still waiting');
  const successfulPosts = h.posts.filter((p) => p.status === 200);
  assert.equal(successfulPosts.length, 1);
  assert.equal(await h.openBody(successfulPosts[0].blob), firstLive.body);

  // A note written long before is still eligible after a later seal; there is no written-date deadline to outlive.
  const late = await integration();
  late.statuses.push(429);
  await late.send('sealed long after writing');
  await late.send('still behind');
  assert.equal(late.store.notes.length, 2);
  const start = late.now();
  const head = late.store.notes[0];
  head.sent_at = new Date(start - 30 * DAY).toISOString();
  head.retry!.sealed_at = new Date(start).toISOString();
  head.retry!.first_try_at = new Date(start).toISOString();
  head.retry!.next_try_at = new Date(start).toISOString();
  late.statuses.push(429);
  await runWaitingRetryOnce(late.ports);
  assert.equal(late.store.notes[0].relay, 'waiting');
  assert.equal(late.store.notes[1].retry, undefined, 'a refused head does not seal the note behind it');
  const lateBlob = late.posts.at(-1)!.blob;
  late.advance(31 * MIN);
  late.statuses.push(200);
  await runWaitingRetryOnce(late.ports);
  const lateTaken = late.store.notes[0];
  assert.equal(lateTaken.relay, 'taken', 'the very old written date does not expire the note');
  const successfulLatePost = late.posts.find((p) => p.status === 200 && p.blob === lateBlob);
  assert.ok(successfulLatePost, 'the same bytes are posted after the old written date');
  assert.equal(await late.openBody(successfulLatePost.blob), 'sealed long after writing');
});

test('T17: if the app locks between POST and answer, the answer writes nothing; the stored pre-POST row is what the next unlock continues from', async () => {
  const stored = baseNote({
    retry: { sealed_blob: 'x', mailbox_id: 'box', tries: 1, peer_public_key_armored: 'k', peer_pq_kem_public_key: 'kem', peer_pq_sig_public_key: 'sig' },
  });
  let writes = 0;
  let locked = false;
  const before = structuredClone(stored);
  const ports: WaitingRetryPorts = {
    now: () => Date.now(),
    listNotes: async () => [structuredClone(stored)],
    writeNote: async (n) => {
      writes++;
      if (locked) return false;
      replaceObject(stored, structuredClone(n));
      return true;
    },
    loadRecipientGate: async () => () => true,
    readContact: async () => ({ publicKeyArmored: 'k', pqKemPublicKey: 'kem', pqSigPublicKey: 'sig' }),
    seal: async () => ({ blob: 'x', mailbox_id: 'box' }),
    post: async () => { locked = true; return 200; },
  };
  await runWaitingRetryOnce(ports);
  assert.equal(writes, 2, 'one write before the POST; the answer write was refused after the lock');
  assert.equal(stored.relay, 'waiting');
  assert.notEqual(stored.relay, 'taken');
  assert.equal(stored.retry?.tries, 2, 'the durable pre-POST row is the continuation state');
  assert.equal(before.retry?.tries, 1);

  // If the answer itself cannot commit, the sweep must not treat the head as taken and move on to the next note.
  const younger = baseNote({ note_id: 'younger', sent_at: new Date(Date.parse(stored.sent_at) + 1000).toISOString() });
  let advanced = false;
  const two = [structuredClone(stored), younger];
  locked = false;
  await runWaitingRetryOnce({
    ...ports,
    listNotes: async () => two.map((n) => structuredClone(n)),
    seal: async () => { advanced = true; return { blob: 'young', mailbox_id: 'box' }; },
  });
  assert.equal(advanced, false, 'an unwritten answer never lets the next waiting note pass the durable head');

  const live = readFileSync(join(__dirname, 'retry-live.ts'), 'utf8');
  const portsBody = live.slice(live.indexOf('export function liveWaitingRetryPorts'));
  assert.ok(portsBody.indexOf('const generation = notesStoreGeneration()') < portsBody.indexOf('writeNote:'), 'the generation is captured before the try, not when its answer returns');
  assert.match(portsBody, /putNoteIfUnchangedSinceRead\(note, expected, ownerFingerprint, generation\)/, 'and the answer write uses that pre-try generation');
});


test('R2-J behavior: when the waiting-note scan cannot be read, a fresh send fails closed as not-sent before sealing or posting', async () => {
  const h = await integration();
  const throwingIo = {
    ratchet: h.senderSess.io,
    putNote: h.store.putNote,
    listThreads: h.store.listThreads,
    putThread: h.store.putThread,
    listNotes: async () => { throw new Error('notes store unreadable'); },
  };
  await assert.rejects(
    h.send('must not pass the queue', { io: throwingIo }),
    (e: unknown) => e instanceof Error && 'kind' in e && (e as { kind?: unknown }).kind === 'not-sent',
  );
  assert.equal(h.posts.length, 0, 'nothing was posted');
  assert.equal(h.store.notes.length, 0, 'no local row was written');
  assert.equal(h.store.writes.length, 0, 'and nothing was sealed or saved');
});
