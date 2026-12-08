// src/lib/messaging/outbox-deliver.test.ts
// lab-outbox-transport-impl-001 (pq-groups-ring spec §4/§6):
//   T1  client-envelope-ID — 16B hex, deterministic per (sender, note, epoch): a retry mints the SAME id.
//   T2  transport.deliver() seam — http-relay keeps today's status-class mapping byte-for-byte
//       (2xx delivered / 4xx refused / 5xx+throw+timeout unconfirmed) and carries the CID on the wire.
//   T3  durable outbox — a retry delivers IDENTICAL bytes under an identical CID (zero dupes under retry).
//   T4  D1 bootstrap — two fresh clients, both advertising ratchet_v1, NO prior session: the lower
//       fingerprint initiates, the higher accepts the first frame and replies ratcheted. No deadlock.
//   T5  send-path wiring — sendNoteToPeer puts a CID on the wire and the outbox row's bytes are
//       verbatim what the transport carried.
// Run: npx tsx --test src/lib/messaging/outbox-deliver.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
// node<19 test workers lack the global WebCrypto — back it (a no-op where it already exists).
if (typeof globalThis.crypto === 'undefined' || typeof globalThis.crypto.getRandomValues !== 'function') {
  (globalThis as { crypto?: unknown }).crypto = webcrypto;
}
import { x25519 } from '@noble/curves/ed25519.js';
import { generateKEMKeypair } from '../crypto/pq';
import type { RatchetIdentity, RatchetPeer } from '../crypto/message-ratchet';
import { mintHeadlessAgent } from '../identity/headless-mint';
import { clientEnvelopeId, httpRelayTransport, CID_EPOCH_MS, type NoteTransport, type PreparedDeposit, type DeliveryReceipt } from './deliver';
import { memOutboxIO, recordPrepared, recordReceipt, drainOutbox, OUTBOX_MAX_ATTEMPTS, type OutboxRecord } from './outbox';
import { chooseWireBody, openDirectNote, sealDirectNote, isTripleRatchetBody, RatchetSessionUnreadableError } from './direct-session';
import { sendNoteToPeer, NoteSendError } from './transport';
import { memIO } from './ratchet-test-io';
import type { NoteRecord } from './types';
import { isAllowedSettingsRowKey } from './settings-row-keys';

function ratchetIdentity(): RatchetIdentity {
  const x25519Sec = x25519.utils.randomSecretKey();
  const kem = generateKEMKeypair();
  return { x25519Sec, x25519Pub: x25519.getPublicKey(x25519Sec), mlkem1024Sec: kem.secretKey, mlkem1024Pub: kem.publicKey };
}
const peerOf = (id: RatchetIdentity): RatchetPeer => ({ x25519Pub: id.x25519Pub, mlkem1024Pub: id.mlkem1024Pub });

const prepared = (over: Partial<PreparedDeposit> = {}): PreparedDeposit => ({
  mailbox_id: 'mb-1',
  bytes: 'SEALED-BYTES-v1',
  client_envelope_id: 'ab'.repeat(16),
  note_id: 'note-1',
  thread_id: 'th-1',
  peer_fingerprint: 'fp-them',
  prepared_at: 1_700_000_000_000,
  ...over,
});

// ── T1 client-envelope-ID ───────────────────────────────────────────────────────────────────────

test('T1 client-envelope-ID: 16 bytes hex, deterministic in an epoch, different across epochs and notes', async () => {
  const t = 1_700_000_000_000;
  const a = await clientEnvelopeId('fp-me', 'note-1', t);
  const b = await clientEnvelopeId('fp-me', 'note-1', t + 1000); // same epoch
  assert.equal(a, b, 'a retry inside the epoch mints the SAME id');
  assert.match(a, /^[0-9a-f]{32}$/, '16 bytes, lowercase hex');
  const c = await clientEnvelopeId('fp-me', 'note-1', t + CID_EPOCH_MS);
  assert.notEqual(a, c, 'a different epoch is a different id');
  const d = await clientEnvelopeId('fp-me', 'note-2', t);
  assert.notEqual(a, d, 'a different note is a different id');
  const e = await clientEnvelopeId('fp-other', 'note-1', t);
  assert.notEqual(a, e, 'a different sender is a different id');
});

// ── T2 transport.deliver() seam (http-relay keeps today's semantics verbatim) ─────────────────

const deliverArgs = (impl: (u: string, i: RequestInit) => Promise<Response>, timeoutMs = 5000) =>
  httpRelayTransport({ relayBase: '/api/relay', fetchImpl: impl as typeof fetch, timeoutMs });

test('T2 http-relay adapter: 2xx→delivered, 4xx→refused, 5xx/throw/timeout→unconfirmed; CID rides the POST body', async () => {
  const p = prepared();
  let seen: Record<string, unknown> | null = null;
  const ok = await deliverArgs(async (_u, i) => {
    seen = JSON.parse(String(i.body));
    return new Response('{"ok":true}', { status: 200 });
  }).deliver(p);
  assert.equal(ok.status, 'delivered');
  assert.equal(ok.transport, 'http-relay');
  assert.equal(seen!['mailbox_id'], p.mailbox_id, 'the deposit keeps the mailbox_id field');
  assert.equal(seen!['blob'], p.bytes, 'the deposit keeps the exact sealed bytes as `blob`');
  assert.equal(seen!['client_envelope_id'], p.client_envelope_id, 'the CID rides alongside (wire-additive; pre-dedupe relays ignore it)');

  const refused = await deliverArgs(async () => new Response('{"err":"cap"}', { status: 429 })).deliver(p);
  assert.equal(refused.status, 'refused', 'a 4xx is a DEFINITE refusal — the relay stored nothing');
  const five = await deliverArgs(async () => new Response('', { status: 502 })).deliver(p);
  assert.equal(five.status, 'unconfirmed', 'a 5xx can arrive AFTER the relay stored it');
  const threw = await deliverArgs(async () => { throw new Error('network down'); }).deliver(p);
  assert.equal(threw.status, 'unconfirmed', 'a throw is unconfirmed — the relay may hold it');
  const hung = await deliverArgs(() => new Promise<Response>(() => {}), 25).deliver(p);
  assert.equal(hung.status, 'unconfirmed', 'a hang is bounded into unconfirmed');
});

// ── T3 durable outbox: identical bytes + identical CID on every retry (zero dupes) ────────────

/** A transport spy: records every deposit it is handed; scripted statuses. */
function spyTransport(...script: DeliveryReceipt['status'][]): NoteTransport & { calls: PreparedDeposit[] } {
  const calls: PreparedDeposit[] = [];
  let i = 0;
  return {
    name: 'spy',
    calls,
    deliver: async (p) => {
      calls.push({ ...p });
      const status = script[Math.min(i++, script.length - 1)];
      return { status, transport: 'spy' };
    },
  };
}

test('T3 outbox: prepared→delivering→terminal transitions; every retry is byte- and CID-identical', async () => {
  const io = memOutboxIO();
  const p = prepared();
  const row = await recordPrepared(io, p);
  assert.equal(row.state, 'prepared');
  assert.equal(row.attempt_count, 0);
  const again = await recordPrepared(io, p);
  assert.equal((await io.list()).length, 1, 're-preparing the same CID is idempotent — no second row');
  assert.equal(again.prepared_at, row.prepared_at);

  const spy = spyTransport('unconfirmed', 'unconfirmed', 'delivered');
  // First drain: transport answers unconfirmed → row parks as retryable, identical bytes went out.
  let now = p.prepared_at + 1;
  let out = await drainOutbox(io, spy, { nowMs: () => now });
  assert.deepEqual(out, [{ client_envelope_id: p.client_envelope_id, outcome: 'unconfirmed' }]);
  // Second drain inside the backoff window → nothing moves.
  out = await drainOutbox(io, spy, { nowMs: () => now + 1 });
  assert.deepEqual(out, []);
  assert.equal(spy.calls.length, 1, 'backoff holds the row — no early retry');
  // Past the backoff window → retry delivers VERBATIM bytes under the SAME CID.
  now += 60_000;
  out = await drainOutbox(io, spy, { nowMs: () => now });
  assert.equal(spy.calls.length, 2);
  assert.equal(spy.calls[1].bytes, p.bytes, 'retry carries the exact sealed bytes — never re-sealed');
  assert.equal(spy.calls[1].client_envelope_id, p.client_envelope_id, 'retry carries the same CID — relay dedupe makes this free');
  // A delivered row leaves the retry set entirely.
  now += 60_000 * 60;
  out = await drainOutbox(io, spy, { nowMs: () => now });
  assert.equal(spy.calls.length, 3);
  assert.equal((await io.get(p.client_envelope_id))!.state, 'delivered');
  out = await drainOutbox(io, spy, { nowMs: () => now + 1 });
  assert.equal(spy.calls.length, 3, 'a delivered row is never re-delivered');
});

test('T3b outbox guards: mtu holds a deposit the pipe cannot carry; attempts past cap park', async () => {
  const io = memOutboxIO();
  const big = prepared({ client_envelope_id: 'cc'.repeat(16), bytes: 'x'.repeat(4096) });
  await recordPrepared(io, big);
  const narrow = spyTransport('delivered');
  narrow.caps = { mtu: 1024 };
  let out = await drainOutbox(io, narrow, { nowMs: () => big.prepared_at + 1 });
  assert.deepEqual(out, [{ client_envelope_id: big.client_envelope_id, outcome: 'held-back' }]);
  assert.equal(narrow.calls.length, 0, 'the deposit waits for a wider pipe — never truncated, never failed');

  const exhausted: OutboxRecord = { ...(await recordPrepared(io, prepared({ client_envelope_id: 'dd'.repeat(16) }))), attempt_count: OUTBOX_MAX_ATTEMPTS, state: 'unconfirmed' };
  await io.put(exhausted);
  out = await drainOutbox(io, spyTransport('delivered'), { nowMs: () => big.prepared_at + 1 });
  assert.equal(out.find((o) => o.client_envelope_id === exhausted.client_envelope_id)!.outcome, 'parked', 'past the attempt cap the row surfaces as parked — never silently dropped');
});

// ── T4 D1 bootstrap: two fresh clients, both advertised — no deadlock ─────────────────────────

const ALICE = 'a-alice'; // lower fingerprint — the deterministic initiator
const BOB = 'z-bob';     // higher fingerprint — passive until a first frame arrives

test('T4 D1 fix: advertised peers bootstrap a ratchet session from ZERO prior frames', async () => {
  const [aliceId, bobId] = [ratchetIdentity(), ratchetIdentity()];
  const aliceIO = memIO(), bobIO = memIO();

  // Alice (lower fp) sends first: advertised capability + no session + lower fp ⇒ SHE initiates.
  const a1 = await chooseWireBody(
    { body: 'hi bob', peerFingerprint: BOB, canDeposit: true, ownerRatchet: aliceId, peerRatchet: peerOf(bobId), peerAdvertisedRatchetV1: true, selfFingerprint: ALICE },
    aliceIO.io,
  );
  assert.equal(a1.ratcheted, true, 'the lower fingerprint initiates immediately — no observed-frame wait');
  assert.ok(isTripleRatchetBody(a1.wireBody), 'the wire body is a real tr-v1 frame');

  // Bob (higher fp), same instant, also no session: he stays PASSIVE (plain) — one initiator, no race.
  const b1 = await chooseWireBody(
    { body: 'hi alice', peerFingerprint: ALICE, canDeposit: true, ownerRatchet: bobId, peerRatchet: peerOf(aliceId), peerAdvertisedRatchetV1: true, selfFingerprint: BOB },
    bobIO.io,
  );
  assert.equal(b1.ratcheted, false, 'the higher fingerprint does not race a second initiation');

  // Bob opens Alice's frame — acceptFirst installs his session (recvCk set).
  const opened = await openDirectNote(ALICE, a1.wireBody, bobId, peerOf(aliceId), bobIO.io);
  assert.equal(opened, 'hi bob', 'the passive side opens the first frame — the session exists');
  assert.equal(bobIO.rows.get(ALICE)!.state === 'ok' && (bobIO.rows.get(ALICE) as { snapshot: { recvCk: unknown } }).snapshot.recvCk !== null, true, 'opening the frame armed recvCk');

  // Bob's NEXT send ratchets — the pair is live; the deadlock class (both-plain-forever) is gone.
  const b2 = await chooseWireBody(
    { body: 'got you', peerFingerprint: ALICE, canDeposit: true, ownerRatchet: bobId, peerRatchet: peerOf(aliceId), peerAdvertisedRatchetV1: true, selfFingerprint: BOB },
    bobIO.io,
  );
  assert.equal(b2.ratcheted, true, 'after acceptFirst the responder ratchets (observed gate now open)');
  assert.equal(await openDirectNote(BOB, b2.wireBody, aliceId, peerOf(bobId), aliceIO.io), 'got you', 'and the initiator opens the reply — recvCk arms on her side too');
});

test('T4b gates hold: unadvertised peer stays plain; an unreadable row still throws; in-flight initiator session keeps ratcheting', async () => {
  const [me, them] = [ratchetIdentity(), ratchetIdentity()];
  // Standing D1 gate unchanged: no advertisement, no session ⇒ plain.
  const plain = await chooseWireBody(
    { body: 'x', peerFingerprint: BOB, canDeposit: true, ownerRatchet: me, peerRatchet: peerOf(them), selfFingerprint: ALICE },
    memIO().io,
  );
  assert.equal(plain.ratcheted, false, 'absent advertisement = not-capable: observed-gate only');
  // Unreadable row still refuses (R3-class).
  const bad = memIO(); bad.rows.set(BOB, { state: 'unreadable' } as never);
  await assert.rejects(
    chooseWireBody({ body: 'x', peerFingerprint: BOB, canDeposit: true, ownerRatchet: me, peerRatchet: peerOf(them), peerAdvertisedRatchetV1: true, selfFingerprint: ALICE }, bad.io),
    (e) => e instanceof RatchetSessionUnreadableError,
    'an unreadable session row still throws — never ratchets over corruption',
  );
  // An initiator-only session (recvCk null) under advertisement keeps ratcheting (not stranded plain).
  const inflight = memIO();
  await sealDirectNote(BOB, 'seed', me, peerOf(them), inflight.io); // creates an initiator session (recvCk null)
  const cont = await chooseWireBody(
    { body: 'x', peerFingerprint: BOB, canDeposit: true, ownerRatchet: me, peerRatchet: peerOf(them), peerAdvertisedRatchetV1: true, selfFingerprint: ALICE },
    inflight.io,
  );
  assert.equal(cont.ratcheted, true, 'an in-flight initiator session continues ratcheting under advertisement');
});

// ── T5 send-path wiring: CID on the wire + outbox holds verbatim bytes ─────────────────────────

test('T5 sendNoteToPeer: the POST carries client_envelope_id; an unconfirmed send leaves a verbatim retry row', async () => {
  const [sender, peer] = [await mintHeadlessAgent({ throwaway: true }), await mintHeadlessAgent({ throwaway: true })];
  const idOf = (a: Awaited<ReturnType<typeof mintHeadlessAgent>>) =>
    a.introduction.card.identity as unknown as { fingerprint: string; public_key: string; pq_kem_public_key: string; pq_sig_public_key: string };
  const me = ratchetIdentity(), them = ratchetIdentity();
  const outbox = memOutboxIO();
  const bodies: Record<string, unknown>[] = [];
  const stored: NoteRecord[] = [];
  const fetchImpl = (async (_u: string, i: RequestInit) => {
    bodies.push(JSON.parse(String(i.body)));
    return new Response('', { status: 500 }); // gateway-style: may have stored it
  }) as typeof fetch;
  try {
    await sendNoteToPeer({
      admit: () => true,
      sender: { fingerprint: idOf(sender).fingerprint, participant_kind: 'human' },
      senderPublicKeyArmored: idOf(sender).public_key,
      senderPrivateKeyArmored: sender.secret_material.classicalPrivateKey,
      passphrase: sender.secret_material.classicalKpass,
      senderPqKemPublicKey: idOf(sender).pq_kem_public_key,
      senderPqSigPublicKey: idOf(sender).pq_sig_public_key,
      peerFingerprint: 'fp-them',
      peerPublicKeyArmored: idOf(peer).public_key,
      peerPqKemPublicKey: idOf(peer).pq_kem_public_key,
      body: 'outbox me',
      ownerRatchet: me,
      peerRatchet: peerOf(them),
      fetchImpl,
      io: { ratchet: memIO().io, putNote: async (n: NoteRecord) => { stored.push(n); }, listThreads: async () => [], putThread: async () => {}, outbox },
    });
    assert.fail('a 500 must surface unconfirmed');
  } catch (e) {
    assert.ok(e instanceof NoteSendError && e.kind === 'unconfirmed', `expected unconfirmed, got ${String(e)}`);
  }
  const posted = bodies[0];
  assert.equal(typeof posted['client_envelope_id'], 'string', 'the wire deposit carries the CID');
  const row = await outbox.get(String(posted['client_envelope_id']));
  assert.ok(row, 'the send left a durable outbox row keyed by that CID');
  assert.equal(row!.state, 'unconfirmed');
  assert.equal(row!.bytes, posted['blob'], 'the row holds the EXACT bytes the POST carried — a retry is verbatim');

  // Drain it through a spy: identical bytes + identical CID, and a 2xx flips it delivered.
  const spy = spyTransport('delivered');
  const out = await drainOutbox(outbox, spy, { nowMs: () => Date.now() + 60_000 * 60 });
  assert.deepEqual(out, [{ client_envelope_id: row!.client_envelope_id, outcome: 'delivered' }]);
  assert.equal(spy.calls[0].bytes, posted['blob'], 'retry bytes ≡ original POST bytes');
  assert.equal(spy.calls[0].client_envelope_id, posted['client_envelope_id'], 'retry CID ≡ original CID — relay dedupe prevents the duplicate');
});

test('T5b the outbox rows live under an allowlisted settings prefix (never near the salt row)', () => {
  assert.equal(isAllowedSettingsRowKey(`note_outbox:${'ab'.repeat(16)}`), true, 'CID-keyed outbox rows are allowed');
  assert.equal(isAllowedSettingsRowKey('note_outbox:'), false, 'a bare prefix is not a row');
});
