// src/lib/messaging/send-again-request.test.ts
// A restored phone's request, end to end on the friend's side: REAL note signing, sealing, ratchet and accept code; the REAL encrypted settings store (in-memory
// IndexedDB) for the floor and the counts; notes, threads and ratchet rows in memory; the relay is a function.
//   R1 the whole story   R2 it is not stored, and the floor stands in   R3 the floor can't be written: nothing committed, tried again   R4 closed between the two steps
//   R5 replays, crossed and unusable requests are passed over, not lost messages   R6 frozen and strangers   R7 without the port it is an ordinary note
//   R8 the floor and the counts under two tabs   R9 the row and the receipt key of a letter sent again
// Run: npx tsx --test src/lib/messaging/send-again-request.test.ts
import 'fake-indexeddb/auto';
import { before, test } from 'node:test';
import assert from 'node:assert/strict';
import { x25519 } from '@noble/curves/ed25519.js';
import { generateKEMKeypair } from '../crypto/pq';
import { openLivingBookHybrid } from '../crypto/living-book-sleeve';
import { deriveMailboxFp } from '../crypto/mailbox-envelope';
import type { RatchetIdentity, RatchetPeer } from '../crypto/message-ratchet';
import { mintHeadlessAgent } from '../identity/headless-mint';
import { getAdoptFloor, raiseAdoptFloor } from './adopt-floor-store';
import { adoptFloorKey } from './adopt-floor';
import { sealDirectNote, openDirectNoteStagedTyped, type StagedOpen } from './direct-session';
import { NOTE_WIRE_TYPE } from './domains';
import { signNoteWire } from './note-auth';
import { memIO } from './ratchet-test-io';
import { runSendAgain, type SendAgainPorts } from './send-again';
import { buildAdoptFirstFrame } from './session-adopt-policy';
import { initNotesStore, putEncryptedSetting, updateEncryptedSetting } from './store';
import { acceptInboundNote, sendNoteToPeer } from './transport';
import type { NoteRecord, NoteThread, NoteWireV0 } from './types';
import { liveSendAgainPorts } from '../sync/send-again-live';
import { sendNotDeliveredAgainOnce } from '../../components/notes/send-again-once';

const OWNER = '9'.repeat(64);
before(async () => { await initNotesStore('pw', OWNER, { reconcile: false }); });

const ident = (): RatchetIdentity => {
  const x25519Sec = x25519.utils.randomSecretKey();
  const kem = generateKEMKeypair();
  return { x25519Sec, x25519Pub: x25519.getPublicKey(x25519Sec), mlkem1024Sec: kem.secretKey, mlkem1024Pub: kem.publicKey };
};
const peerOf = (id: RatchetIdentity): RatchetPeer => ({ x25519Pub: id.x25519Pub, mlkem1024Pub: id.mlkem1024Pub });
const NOW = Date.now();
const at = (ms: number) => new Date(NOW + ms).toISOString();

type Minted = Awaited<ReturnType<typeof mintHeadlessAgent>>;
type Id = { fingerprint: string; public_key: string; pq_kem_public_key: string; pq_sig_public_key: string };
interface Party { m: Minted; id: Id; fp: string; ratchet: RatchetIdentity; sess: ReturnType<typeof memIO>; notes: Map<string, NoteRecord>; threads: Map<string, NoteThread> }
async function party(): Promise<Party> {
  const m = await mintHeadlessAgent({ throwaway: true });
  const id = m.introduction.card.identity as unknown as Id;
  return { m, id, fp: id.fingerprint, ratchet: ident(), sess: memIO(), notes: new Map(), threads: new Map() };
}
const sign = (from: Party, w: NoteWireV0) => signNoteWire(w, from.id.public_key, from.m.secret_material.classicalPrivateKey, from.m.secret_material.classicalKpass, from.id.pq_kem_public_key, from.id.pq_sig_public_key);

/** Test fixture for the legacy terminal row shape the user-spent Send again path accepts. Production no longer derives it from the waiting queue. */
function legacyTerminalRow(row: NoteRecord): NoteRecord {
  const retry = row.retry;
  const next: NoteRecord = { ...row, relay: 'not-delivered' };
  delete next.retry;
  if (retry?.reseal !== true && retry?.sealed_blob && retry.mailbox_id) {
    next.send_again_sealed = {
      sealed_blob: retry.sealed_blob,
      mailbox_id: retry.mailbox_id,
      ...(retry.sealed_at ? { sealed_at: retry.sealed_at } : {}),
      ...(retry.peer_public_key_armored ? { peer_public_key_armored: retry.peer_public_key_armored } : {}),
      ...(retry.peer_pq_kem_public_key ? { peer_pq_kem_public_key: retry.peer_pq_kem_public_key } : {}),
      ...(retry.peer_pq_sig_public_key ? { peer_pq_sig_public_key: retry.peer_pq_sig_public_key } : {}),
      ...(retry.ratchet_dh_public_key ? { ratchet_dh_public_key: retry.ratchet_dh_public_key } : {}),
      ...(retry.ratchet_kem_public_key ? { ratchet_kem_public_key: retry.ratchet_kem_public_key } : {}),
    };
  }
  return next;
}

/** `from` sends for real; what the relay was handed comes back opened with the recipient's keys. */
async function send(from: Party, to: Party, body: string, again?: NoteRecord, status = 200): Promise<{ wire: NoteWireV0; r: Awaited<ReturnType<typeof sendNoteToPeer>>; blob: string }> {
  let blob = '';
  const r = await sendNoteToPeer({
    admit: () => true, sender: { fingerprint: from.fp, participant_kind: 'human' }, senderPublicKeyArmored: from.id.public_key,
    senderPrivateKeyArmored: from.m.secret_material.classicalPrivateKey, passphrase: from.m.secret_material.classicalKpass,
    senderPqKemPublicKey: from.id.pq_kem_public_key, senderPqSigPublicKey: from.id.pq_sig_public_key,
    peerFingerprint: to.fp, peerPublicKeyArmored: to.id.public_key, peerPqKemPublicKey: to.id.pq_kem_public_key,
    body, again, ownerRatchet: from.ratchet, peerRatchet: peerOf(to.ratchet),
    fetchImpl: (async (_u: string, i: RequestInit) => { blob = (JSON.parse(String(i.body)) as { blob: string }).blob; return new Response('{}', { status }); }) as typeof fetch,
    io: { ratchet: from.sess.io, putNote: async (n) => { from.notes.set(n.note_id, n); }, listThreads: async () => [...from.threads.values()], listNotes: async () => [], putThread: async (t) => { from.threads.set(t.thread_id, t); } },
  });
  const s = to.m.secret_material;
  const opened = await openLivingBookHybrid(blob, { x25519Sec: s.x25519Sec, mlkem1024Sec: s.mlkem1024Sec }, deriveMailboxFp(s.x25519Pub, s.mlkem1024Pub));
  assert.ok(opened);
  return { wire: JSON.parse(new TextDecoder().decode(opened)) as NoteWireV0, r, blob };
}

/** The request as the restored phone writes it: a signed note whose body opens a chat from ITS storage, naming the letters. */
async function request(from: Party, to: Party, id: string, missing: unknown, sentAt = at(-1000), sess = from.sess): Promise<NoteWireV0> {
  const body = (await sealDirectNote(to.fp, 'please send again', from.ratchet, peerOf(to.ratchet), sess.io))!;
  return sign(from, { type: NOTE_WIRE_TYPE, note_id: id, thread_id: 'thr-req', from_fingerprint: from.fp, sent_at: sentAt, body, participant_kind: 'human', missing } as NoteWireV0);
}

interface Got { r: NoteRecord | null; drops: string[]; accepted: unknown[][]; passed: number; order: string[]; created: number }
async function receive(rcv: Party, snd: Party, wire: NoteWireV0, o: { raise?: (fp: string, t: string) => Promise<boolean>; admitted?: boolean; frozen?: boolean; noPort?: boolean; commitFails?: boolean } = {}): Promise<Got> {
  const g: Got = { r: null, drops: [], accepted: [], passed: 0, order: [], created: 0 };
  g.r = await acceptInboundNote({
    wire, isAdmitted: async () => o.admitted ?? !o.frozen, isFrozen: async () => !!o.frozen, onDrop: (x) => g.drops.push(x),
    io: {
      putNote: async (n: NoteRecord) => { rcv.notes.set(n.note_id, n); }, putThread: async (t: NoteThread) => { rcv.threads.set(t.thread_id, t); },
      listThreads: async () => [...rcv.threads.values()], getNote: async (n: string) => rcv.notes.get(n) ?? null, countHeldFrom: async () => 0,
    } as never,
    openRatchet: async (fp, body, ctx) => {
      const s = await openDirectNoteStagedTyped(fp, body, rcv.ratchet, peerOf(snd.ratchet), rcv.sess.io, buildAdoptFirstFrame({
        ownFingerprint: rcv.fp, peerFingerprint: fp, sentAt: ctx.sentAt, adoptedFloorAt: () => getAdoptFloor(fp), now: () => NOW,
        storedSentAts: async () => [...rcv.notes.values()].filter((n) => n.direction === 'inbound').map((n) => n.sent_at),
      }));
      if ('failed' in s) return s;
      const st = s as StagedOpen;
      return { ...st, commit: async () => { if (o.commitFails) throw new Error('app closed'); g.order.push('commit'); await st.commit(); } };
    },
    onCreated: () => { g.created++; },
    onSessionStarted: async (fp, t) => { await raiseAdoptFloor(fp, t); },
    resendRequest: o.noPort ? undefined : {
      raiseFloor: o.raise ?? (async (fp, t) => { g.order.push('floor'); return raiseAdoptFloor(fp, t); }),
      accepted: (...a) => { g.accepted.push(a); }, passed: () => { g.passed++; },
    },
  });
  return g;
}
const session = (p: Party, peer: Party) => JSON.stringify(p.sess.rows.get(peer.fp));

/** A chat with changing keys starts from Alice's first frame (a plain first note would start none), and Bob answers in it. */
async function chat() {
  const alice = await party(), bob = await party();
  const body = (await sealDirectNote(bob.fp, 'hello', alice.ratchet, peerOf(bob.ratchet), alice.sess.io))!;
  assert.ok((await receive(bob, alice, await sign(alice, { type: NOTE_WIRE_TYPE, note_id: 'hello', thread_id: 'thr', from_fingerprint: alice.fp, sent_at: at(-60_000), body, participant_kind: 'human' }))).r);
  const back = await send(bob, alice, 'hello back');
  assert.notEqual(back.wire.body, 'hello back', 'setup: the text travels inside the chat');
  assert.ok((await receive(alice, bob, back.wire)).r);
  return { alice, bob };
}

/** Alice and Bob have a chat with changing keys. Alice's phone is restored: her chat keys are gone, and two letters Bob wrote meanwhile don't open there. */
async function restored() {
  const { alice, bob } = await chat();
  alice.sess = memIO(); alice.notes = new Map(); alice.threads = new Map(); // the backup carries no chat keys (and here, no notes)
  const lost = [await send(bob, alice, 'letter one'), await send(bob, alice, 'letter two')];
  for (const l of lost) assert.equal((await receive(alice, bob, l.wire)).r, null, 'setup: the letter does not open after the restore');
  return { alice, bob, lost };
}

test('R1 the whole story: the request opens a new chat, the two letters go once more, and open under their old ids, times, thread and text', async () => {
  const { alice, bob, lost } = await restored();
  const ids = lost.map((l) => l.wire.note_id);
  const g = await receive(bob, alice, await request(alice, bob, 'req1', [...ids, 'note_unknown']));
  assert.deepEqual(g.accepted, [[alice.fp, [...ids, 'note_unknown']]]);
  const wires: NoteWireV0[] = [];
  const ports = liveSendAgainPorts({ fingerprint: OWNER, publicKeyArmored: '' }, undefined, {
    pause: async () => {}, getNote: async (id) => bob.notes.get(id) ?? null,
    send: async (n) => { const s = await send(bob, alice, 'not read', n); wires.push(s.wire); return s.r.deposited ? 'taken' : 'refused'; },
  });
  assert.equal(await runSendAgain(alice.fp, g.accepted[0][1], ports), 2);
  for (const w of wires) assert.ok((await receive(alice, bob, w)).r);
  for (const [i, l] of lost.entries()) {
    const got = alice.notes.get(l.wire.note_id)!;
    assert.deepEqual([got.body, got.sent_at, got.thread_id], [`letter ${['one', 'two'][i]}`, l.wire.sent_at, l.wire.thread_id]);
    assert.equal(wires[i].receipt_key, l.wire.receipt_key, 'the old receipt key: her "delivered" is one Bob can check');
  }
  assert.equal(await runSendAgain(alice.fp, ids, { ...ports, now: () => Date.now() + 2 * 3_600_000 }), 0, 'taken once = never again');
});


test('R4-3/R4-5 Send again really reposts the already-sealed letter: same id, time and bytes, no ratchet step, and the friend opens it once', async () => {
  const { alice, bob } = await chat();
  const first = await send(bob, alice, 'letter after the busy relay', undefined, 429);
  const row = bob.notes.get(first.wire.note_id)!;
  assert.equal(row.relay, 'waiting');
  assert.equal(row.retry?.sealed_blob, first.blob, 'the waiting row carries the exact bytes the relay refused');

  // The terminal row is what the retry queue writes when the wait gives up: retry scheduling leaves, the sealed letter stays.
  const terminal = legacyTerminalRow(row);
  assert.equal(terminal.relay, 'not-delivered');
  assert.equal(terminal.send_again_sealed?.sealed_blob, first.blob, 'the terminal write moves the exact sealed bytes to the one user try');
  assert.equal(terminal.send_again_sealed?.mailbox_id, row.retry?.mailbox_id);
  assert.equal('retry' in terminal, false);
  bob.notes.set(row.note_id, terminal);

  const ratchetBefore = session(bob, alice);
  const refusedAgain = await send(bob, alice, 'this text is not read for a repost', terminal, 429);
  assert.equal(refusedAgain.r.deposited, false);
  assert.equal(refusedAgain.r.refusedStatus, 429);
  assert.equal(refusedAgain.blob, first.blob, 'a refused Send again still posts the same bytes');
  assert.equal(session(bob, alice), ratchetBefore, 'the refused repost uses no ratchet step');
  const again = await send(bob, alice, 'this text is not read for a repost', terminal, 200);
  assert.equal(again.r.deposited, true);
  assert.equal(again.blob, first.blob, 'Send again posts the already-sealed bytes byte-for-byte');
  assert.equal(session(bob, alice), ratchetBefore, 'the repost uses no step of the chat ratchet');
  assert.equal(again.wire.note_id, first.wire.note_id);
  assert.equal(again.wire.sent_at, first.wire.sent_at);
  assert.equal(again.wire.receipt_key, row.receipt_key);

  const opened = await receive(alice, bob, again.wire);
  assert.equal(opened.created, 1);
  assert.equal(opened.r?.note_id, first.wire.note_id);
  assert.equal(opened.r?.sent_at, first.wire.sent_at);
  assert.equal(opened.r?.body, 'letter after the busy relay');
  const notesAfterFirst = alice.notes.size;
  const redelivery = await receive(alice, bob, again.wire);
  assert.equal(redelivery.created, 0, 'the same letter is not created twice');
  assert.equal(alice.notes.size, notesAfterFirst);

  const mismatched: NoteRecord = {
    ...terminal,
    send_again_sealed: { ...terminal.send_again_sealed!, peer_pq_kem_public_key: 'rotated-key' },
  };
  const beforeMismatch = session(bob, alice);
  const resealed = await send(bob, alice, 'this text is not read for a repost', mismatched, 200);
  assert.notEqual(resealed.blob, first.blob, 'bytes sealed to a key that is no longer the contact key are not reused');
  assert.notEqual(session(bob, alice), beforeMismatch, 'only that invalid copy falls back to a fresh seal');
});


test('R5-1a seventy refused Send again taps with missing or stale bytes seal at most once and post one body', async () => {
  for (const kind of ['missing', 'stale'] as const) {
    const { alice, bob } = await chat();
    const first = await send(bob, alice, 'letter kept for the user try', undefined, 429);
    const row = bob.notes.get(first.wire.note_id)!;
    const terminal = legacyTerminalRow(row);
    if (kind === 'missing') delete terminal.send_again_sealed;
    else terminal.send_again_sealed = { ...terminal.send_again_sealed!, peer_pq_kem_public_key: 'rotated-key' };

    let current: NoteRecord = terminal;
    const blobs: string[] = [];
    const ports = {
      writeIfUnchanged: async (next: NoteRecord, expected: NoteRecord) => {
        if (expected !== current) return false;
        current = next;
        return true;
      },
      readNote: async () => current,
      reload: async () => {},
      sendAgain: async (original: NoteRecord) => {
        const s = await send(bob, alice, 'this text is not read for a user try', original, 429);
        blobs.push(s.blob);
        return { outcome: 'definite-no' as const, sendAgainSealed: s.r.sendAgainSealed };
      },
    };

    let ratchetChanges = 0;
    let before = session(bob, alice);
    for (let tap = 0; tap < 70; tap++) {
      assert.equal(await sendNotDeliveredAgainOnce(current, ports), 'not-sent', `${kind} tap ${tap + 1}`);
      const now = session(bob, alice);
      if (now !== before) ratchetChanges++;
      before = now;
    }
    assert.equal(blobs.length, 70, kind);
    assert.equal(new Set(blobs).size, 1, `${kind}: every refused tap posts the same body`);
    assert.ok(ratchetChanges <= 1, `${kind}: at most one ratchet step, got ${ratchetChanges}`);
    assert.equal(current.send_again_used, undefined, `${kind}: a definite no leaves the button available`);
  }
});

test('R2 a request is not a message: nothing stored, floor before commit; the same request again does not rewind the chat', async () => {
  const { alice, bob } = await restored();
  const before = bob.notes.size, threads = bob.threads.size;
  const req = await request(alice, bob, 'req1', []);
  const g = await receive(bob, alice, req);
  assert.equal(g.r, null); assert.deepEqual(g.drops, []); assert.equal(g.accepted.length, 1);
  assert.deepEqual(g.order, ['floor', 'commit']);
  assert.deepEqual([bob.notes.size, bob.threads.size], [before, threads]);
  assert.equal(await getAdoptFloor(alice.fp), req.sent_at);
  const s = session(bob, alice);
  const again = await receive(bob, alice, req);
  assert.deepEqual([again.accepted.length, again.passed, again.drops], [0, 1, []], 'passed over, and no "a message could not be opened"');
  assert.equal(session(bob, alice), s);
});

for (const frozen of [false, true]) test(`R2b the friend resets the chat by hand and the same old request comes again (frozen=${frozen}): no chat is put back, and the friend's next letter opens`, async () => {
  const { alice, bob } = await restored();
  const req = await request(alice, bob, 'req1', ['x'], at(-9000));
  assert.equal((await receive(bob, alice, req)).accepted.length, 1);
  assert.ok((await receive(alice, bob, (await send(bob, alice, 'answer')).wire)).r);
  assert.ok((await receive(bob, alice, (await send(alice, bob, 'and back')).wire)).r);
  bob.sess = memIO();
  const g = await receive(bob, alice, req, { frozen });
  assert.deepEqual([g.accepted.length, g.passed, g.drops, g.order], frozen ? [0, 0, ['not-in-book'], ['floor']] : [0, 1, [], ['floor']]);
  assert.equal(session(bob, alice), undefined);
  assert.ok((await receive(alice, bob, (await send(bob, alice, 'after')).wire)).r);
  bob.sess = memIO();
  assert.equal((await receive(bob, alice, await request(alice, bob, 'req2', ['x'], at(-10), memIO()))).accepted.length, 1, 'a newer request still opens one');
});

test('R3 the floor cannot be written: the chat is untouched, nothing is accepted, the throw goes out (tried again), and then it works', async () => {
  const { alice, bob } = await restored();
  const req = await request(alice, bob, 'req1', []);
  const s = session(bob, alice);
  await assert.rejects(receive(bob, alice, req, { raise: async () => { throw new Error('store locked'); } }), /store locked/);
  assert.equal(session(bob, alice), s);
  assert.equal((await receive(bob, alice, req)).accepted.length, 1);
});

test('R4 the app closes between floor and commit: that request is over, the chat did not rewind, and the next day\'s one opens', async () => {
  const { alice, bob } = await restored();
  const req = await request(alice, bob, 'req1', [], at(-5000));
  const s = session(bob, alice);
  await assert.rejects(receive(bob, alice, req, { commitFails: true }), /app closed/);
  assert.equal((await receive(bob, alice, req)).passed, 1);
  assert.equal(session(bob, alice), s);
  assert.equal((await receive(bob, alice, await request(alice, bob, 'req2', [], at(-1000), memIO()))).accepted.length, 1);
});

test('R5 a request inside the running chat raises the floor too; an unusable or future time, or a body outside a chat, commits nothing', async () => {
  const { alice, bob } = await restored();
  await receive(bob, alice, await request(alice, bob, 'req1', [], at(-9000)));
  const inChat = await request(alice, bob, 'req2', ['x'], at(-3000));
  assert.equal((await receive(bob, alice, inChat)).accepted.length, 1);
  assert.equal(await getAdoptFloor(alice.fp), inChat.sent_at);
  for (const t of ['', 'yesterday', at(10 * 60_000)]) {
    const s = session(bob, alice);
    const g = await receive(bob, alice, await request(alice, bob, 'reqX', ['x'], t));
    assert.deepEqual([g.accepted.length, g.passed, g.order], [0, 1, []], t);
    assert.equal(session(bob, alice), s);
  }
  const plain = await sign(alice, { type: NOTE_WIRE_TYPE, note_id: 'reqP', thread_id: 't', from_fingerprint: alice.fp, sent_at: at(-10), body: 'plain', participant_kind: 'human', missing: ['x'] });
  const g = await receive(bob, alice, plain);
  assert.deepEqual([g.accepted.length, g.passed], [0, 1]);
});

test('R6 frozen: the chat stays in step, nothing is accepted; a stranger or a changed list never gets that far', async () => {
  const { alice, bob } = await restored();
  const req = await request(alice, bob, 'req1', ['x']);
  const f = await receive(bob, alice, req, { frozen: true });
  assert.deepEqual([f.accepted.length, f.drops, f.order], [0, ['not-in-book'], ['floor', 'commit']]);
  const req2 = await request(alice, bob, 'req2', ['x'], at(-500));
  assert.deepEqual((await receive(bob, alice, req2, { admitted: false })).drops, ['not-in-book']);
  assert.deepEqual((await receive(bob, alice, { ...req2, missing: ['y'] })).drops, ['unverified'], 'the list is signed');
  const without: NoteWireV0 = { ...req2 };
  delete without.missing;
  assert.deepEqual((await receive(bob, alice, without)).drops, ['unverified']);
});

test('R7 without the port (the version without a screen) a request is an ordinary note, stored and shown', async () => {
  const { alice, bob } = await restored();
  const g = await receive(bob, alice, await request(alice, bob, 'req1', ['x']), { noPort: true });
  assert.equal(g.r?.body, 'please send again');
  assert.ok(bob.notes.has('req1'));
});

test('R8 two tabs: a slower, older raise never lowers the floor, and two raises of one count both land', async () => {
  const fp = 'e'.repeat(64);
  for (let i = 0; i < 20; i++) await Promise.all([raiseAdoptFloor(fp, at(-20_000 + i * 2)), raiseAdoptFloor(fp, at(-20_000 + i * 2 + 1))]);
  assert.equal(await getAdoptFloor(fp), at(-20_000 + 39));
  const key = `send_again:${fp}`;
  await Promise.all(Array.from({ length: 5 }, () => updateEncryptedSetting<{ n: number }>(key, (c) => ({ n: (c?.n ?? 0) + 1 }))));
  let n = 0;
  await updateEncryptedSetting<{ n: number }>(key, (c) => { n = c!.n; return null; });
  assert.equal(n, 5);
  await putEncryptedSetting(adoptFloorKey(fp)!, { junk: true });
  assert.equal(await raiseAdoptFloor(fp, at(-100)), true, 'a floor row that is not one is replaced, as before');
});

test('R8b a send-again row that cannot be read sends nothing', async () => {
  const fp = 'd'.repeat(64);
  await putEncryptedSetting(`send_again:${fp}`, { junk: true });
  const sent: string[] = [];
  const ports: SendAgainPorts = liveSendAgainPorts({ fingerprint: OWNER, publicKeyArmored: '' }, undefined, {
    getNote: async (id) => ({ note_id: id, direction: 'outbound', to_fingerprints: [fp], sent_at: at(-1000) }) as NoteRecord,
    send: async (n) => { sent.push(n.note_id); return 'taken'; },
  });
  assert.equal(await runSendAgain(fp, ['a'], ports), 0);
  assert.deepEqual(sent, []);
  const other = liveSendAgainPorts({ fingerprint: '8'.repeat(64), publicKeyArmored: '' });
  await assert.rejects(other.getNote('a'), /not open for this owner/);
});

test('R9 sent again: the row and its thread are not written; a Delivered letter goes without a receipt key and no new one is made', async () => {
  const { alice, bob } = await chat();
  const first = await send(bob, alice, 'text');
  const row = bob.notes.get(first.wire.note_id)!;
  const withKey = await send(bob, alice, 'ignored', row);
  assert.equal(withKey.wire.receipt_key, row.receipt_key, 'the letter carries the receipt key the row holds');
  assert.equal(withKey.wire.receipt_nonce, row.receipt_nonce);
  const delivered: NoteRecord = { ...row, delivered: true };
  delete delivered.receipt_key;
  bob.notes.set(row.note_id, delivered);
  const threads = JSON.stringify([...bob.threads]);
  const s = await send(bob, alice, 'ignored', delivered);
  assert.equal('receipt_key' in s.wire, false);
  assert.deepEqual([s.wire.note_id, s.wire.sent_at, s.wire.receipt_nonce], [row.note_id, row.sent_at, row.receipt_nonce]);
  assert.equal(bob.notes.get(row.note_id), delivered);
  assert.equal(JSON.stringify([...bob.threads]), threads);
  const refused = await send(bob, alice, '', row, 429);
  assert.equal(refused.r.refusedStatus, 429);
  assert.equal(bob.notes.get(row.note_id), delivered, 'a refusal is not written over the row either');
});
