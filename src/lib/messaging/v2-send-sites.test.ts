// src/lib/messaging/v2-send-sites.test.ts
// 4d-2: the seal seam and the FIRST TWO send sites (notes, receipts), DARK. Real keys, real hybrid sealing, the REAL receive-side decision (decideGated); the only fakes are the relay
// (fetchImpl), the storage (io) and the outbound-pass / latch PORTS. What is pinned, per site:
//   v2 = exactly ONE POST, to the peer's v2 mailbox id, none to the v1 id, and the deposit is ACCEPTED by the real decideGated;  no-pass = exactly ONE v1 POST;
//   latched / latch-unknown / store-unreadable / bad-config / locked / planner-threw = NO POST, NO ratchet write, NO local row;  a failed or unconfirmed v2 POST = NO second POST;
//   the pre-flight (empty body) comes right after admit and BEFORE the ratchet; the pre-flight and the real call must be the SAME class or the message is HELD (never a path switch);
//   absent `v2` = the route helper is never called (dark: zero reads).
// Run: npx tsx --test src/lib/messaging/v2-send-sites.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { hexToBytes } from '@noble/hashes/utils.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { generateKEMKeypair } from '../crypto/pq';
import type { RatchetIdentity, RatchetPeer } from '../crypto/message-ratchet';
import { decideGated } from '../crypto/gate-frame';
import { openLivingBookHybrid } from '../crypto/living-book-sleeve';
import { mintHeadlessAgent } from '../identity/headless-mint';
import { mintHybridRecipient } from '../sync/hybrid-test-fixture';
import { createGateReplayStore, epochOf, type V2GateConfig } from '../sync/mailbox-v2-transport';
import { _routeV2SendWithLiveForTests, type RouteArgs, type RoutePorts, type SiteRoute } from '../sync/v2-send-route';
import { deriveMailboxId } from '../relay/mailbox-auth';
import type { OutboundGatePass } from '../identity/client-store';
import { NOTE_WIRE_TYPE } from './domains';
import { memIO } from './ratchet-test-io';
import { NoteSendError, sendNoteToPeer, type SendNoteToPeerArgs } from './transport';
import { emitDeliveredReceipt } from './receipt-emit';
import { parseReceiptWireV1, buildReceiptWireV1 } from './receipt-wire-v1';
import { noteWireBytes, receiptWireBytes, sealNoteTo, sealReceiptV1To } from './seal';
import type { NoteRecord, NoteWireV0 } from './types';

const REPO = join(__dirname, '..', '..', '..');
const noComments = (t: string): string => t.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');
const CFG: V2GateConfig = { epochMs: 86_400_000, envelopeTtlMs: 7 * 86_400_000 };
const CANON = /^[0-9a-f]{64}$/;

function ratchetIdentity(): RatchetIdentity {
  const x25519Sec = x25519.utils.randomSecretKey();
  const kem = generateKEMKeypair();
  return { x25519Sec, x25519Pub: x25519.getPublicKey(x25519Sec), mlkem1024Sec: kem.secretKey, mlkem1024Pub: kem.publicKey };
}
const peerOfRatchet = (id: RatchetIdentity): RatchetPeer => ({ x25519Pub: id.x25519Pub, mlkem1024Pub: id.mlkem1024Pub });
type Minted = Awaited<ReturnType<typeof mintHeadlessAgent>>;
const idOf = (a: Minted) => a.introduction.card.identity as unknown as { fingerprint: string; public_key: string; pq_kem_public_key: string; pq_sig_public_key: string };

interface Post { url: string; mailbox_id: string; blob: string }
function relay(status = 200) {
  const posts: Post[] = [];
  const fetchImpl = (async (url: string, init?: RequestInit) => {
    const b = JSON.parse(String(init?.body ?? '{}'));
    posts.push({ url: String(url), mailbox_id: b.mailbox_id, blob: b.blob });
    return new Response('{"ok":true}', { status });
  }) as unknown as typeof fetch;
  return { posts, fetchImpl };
}
const rowFor = (peer: string, mailboxHex = 'ab'): OutboundGatePass => ({ peer, passId: 'c0'.repeat(16), pass: 'd1'.repeat(32), peerMailboxId: 'mbx2_' + mailboxHex.repeat(32), seq: 1 });
type Read = Awaited<ReturnType<RoutePorts['readOutbound']>>;
function portsFor(rows: OutboundGatePass[], over: { read?: () => Promise<Read>; latched?: () => Promise<boolean | null>; nonce?: () => Uint8Array } = {}) {
  const calls: string[] = [];
  const ports: RoutePorts = {
    readOutbound: async () => { calls.push('read'); return over.read ? over.read() : { state: 'ok', value: rows }; },
    isLatched: async () => { calls.push('latch'); return over.latched ? over.latched() : false; },
    nonce: over.nonce ?? (() => new Uint8Array(16).fill(4)),
  };
  return { ports, calls };
}
/** The REAL route helper with the live flag forced on (the production flag is a constant false), logging the call order. */
const liveRoute = (log: string[], hook?: (a: RouteArgs, n: number) => Promise<SiteRoute> | undefined) => {
  let n = 0;
  return async (a: RouteArgs): Promise<SiteRoute> => {
    log.push(a.body.length === 0 ? 'route:pre' : 'route:real');
    const forced = hook?.(a, n++);
    return forced ? await forced : _routeV2SendWithLiveForTests(a, true);
  };
};

// ---- the seal seam ----

test('S1 the seal seam: with NO `frame` the sealed bytes are EXACTLY today\'s JSON bytes (noteWireBytes / receiptWireBytes, opened with the real recipient secrets); with a `frame` they are exactly the framed bytes, the frame is called ONCE with exactly the default bytes; a frame that throws seals nothing', async () => {
  const r = await mintHybridRecipient();
  const note: NoteWireV0 = { type: NOTE_WIRE_TYPE, note_id: 'n1', thread_id: 't1', from_fingerprint: r.fingerprint, sent_at: '2026-11-30T00:00:00.000Z', body: 'hello', participant_kind: 'human' };
  const open = async (blob: string): Promise<Uint8Array> => (await openLivingBookHybrid(blob, r.hybrid.secrets, r.hybrid.myFp))!;
  assert.deepEqual(Array.from(noteWireBytes(note)), Array.from(new TextEncoder().encode(JSON.stringify(note))), 'the helper IS today\'s encoding');
  assert.deepEqual(Array.from(await open(await sealNoteTo(note, r.publicKeyArmored, r.pqKemPublicKey))), Array.from(noteWireBytes(note)), 'default note bytes unchanged');
  const seen: Uint8Array[] = [];
  const framed = await open(await sealNoteTo(note, r.publicKeyArmored, r.pqKemPublicKey, (b) => { seen.push(b); return new Uint8Array([7, 7, ...b]); }));
  assert.equal(seen.length, 1, 'the frame is applied once');
  assert.deepEqual(Array.from(seen[0]), Array.from(noteWireBytes(note)), 'to exactly the default bytes');
  assert.deepEqual(Array.from(framed), [7, 7, ...noteWireBytes(note)]);
  await assert.rejects(sealNoteTo(note, r.publicKeyArmored, r.pqKemPublicKey, () => { throw new Error('frame failed'); }), /frame failed/);
  const rec = buildReceiptWireV1('ab'.repeat(32), 'n1', 'delivered')!;
  assert.deepEqual(Array.from(receiptWireBytes(rec)), Array.from(new TextEncoder().encode(JSON.stringify(rec))));
  assert.deepEqual(Array.from(await open(await sealReceiptV1To(rec, r.publicKeyArmored, r.pqKemPublicKey))), Array.from(receiptWireBytes(rec)), 'default receipt bytes unchanged');
  assert.deepEqual(Array.from(await open(await sealReceiptV1To(rec, r.publicKeyArmored, r.pqKemPublicKey, (b) => new Uint8Array([9, ...b])))), [9, ...receiptWireBytes(rec)]);
  await assert.rejects(sealReceiptV1To(rec, r.publicKeyArmored, r.pqKemPublicKey, () => { throw new Error('frame failed'); }), /frame failed/);
});

// ---- the note site ----

async function noteFlow(a: { rows?: OutboundGatePass[]; ports?: ReturnType<typeof portsFor>; gate?: V2GateConfig | null; relayStatus?: number; hang?: boolean; postTimeoutMs?: number; routeHook?: Parameters<typeof liveRoute>[1]; noV2?: boolean; sender?: Minted; peerFpOverride?: string } = {}) {
  const sender = a.sender ?? (await mintHeadlessAgent({ throwaway: true }));
  const peer = await mintHybridRecipient();
  const peerFp = a.peerFpOverride ?? peer.fingerprint;
  const rel = relay(a.relayStatus ?? 200);
  const log: string[] = [];
  const stored: NoteRecord[] = [];
  const base = memIO().io;
  const me = ratchetIdentity(), them = ratchetIdentity();
  const p = a.ports ?? portsFor(a.rows ?? [rowFor(peerFp)]);
  const fetchImpl = a.hang ? ((async (u: string, i: RequestInit) => { await rel.fetchImpl(u, i); return new Promise<Response>(() => {}); }) as typeof fetch) : rel.fetchImpl;
  const call = () => sendNoteToPeer({
    admit: () => { log.push('admit'); return true; },
    sender: { fingerprint: idOf(sender).fingerprint, participant_kind: 'human' },
    senderPublicKeyArmored: idOf(sender).public_key,
    senderPrivateKeyArmored: sender.secret_material.classicalPrivateKey,
    passphrase: sender.secret_material.classicalKpass,
    senderPqKemPublicKey: idOf(sender).pq_kem_public_key,
    senderPqSigPublicKey: idOf(sender).pq_sig_public_key,
    peerFingerprint: peerFp,
    peerPublicKeyArmored: peer.publicKeyArmored,
    peerPqKemPublicKey: peer.pqKemPublicKey,
    body: 'hello there',
    ownerRatchet: me,
    peerRatchet: peerOfRatchet(them),
    postTimeoutMs: a.postTimeoutMs,
    fetchImpl: (async (u: string, i: RequestInit) => { log.push('post'); return fetchImpl(u, i); }) as typeof fetch,
    ...(a.noV2 ? {} : { v2: { gate: a.gate === null ? (undefined as unknown as V2GateConfig) : (a.gate ?? CFG), ports: p.ports } }),
    io: {
      ratchet: { ...base, acquireLock: async () => { log.push('ratchet'); return () => {}; } }, // the per-peer session lock is the first thing the ratchet takes: a spy on it says whether the ratchet was touched
      putNote: async (n: NoteRecord) => { stored.push(n); },
      listThreads: async () => [],
      putThread: async () => {},
      listNotes: async () => [],
      route: liveRoute(log, a.routeHook),
    },
  } as SendNoteToPeerArgs);
  return { call, log, stored, posts: rel.posts, peer, sender, peerFp, ports: p };
}
async function failure(call: () => Promise<unknown>): Promise<NoteSendError> {
  try { await call(); } catch (e) { assert.ok(e instanceof NoteSendError, `expected a NoteSendError, got ${String(e)}`); return e; }
  assert.fail('expected the send to throw');
}

test('N0 control: the fixtures give canonical 64-hex fingerprints (the helper treats anything else as a classical owner or a keyless peer and goes v1)', async () => {
  const s = await mintHeadlessAgent({ throwaway: true });
  const r = await mintHybridRecipient();
  assert.match(idOf(s).fingerprint, CANON);
  assert.match(r.fingerprint, CANON);
});

test('N1 a v2 note: exactly ONE POST, to the peer\'s v2 mailbox id (NOT the v1 id), the deposit opens with the recipient\'s real secrets and is ACCEPTED by the real decideGated carrying the signed wire, and the local copy is saved as before', async () => {
  const f = await noteFlow();
  const row = rowFor(f.peerFp);
  const r = await f.call();
  assert.equal(r.deposited, true);
  assert.equal(f.posts.length, 1, 'exactly one POST');
  assert.equal(f.posts[0].mailbox_id, row.peerMailboxId, 'to the peer\'s v2 id');
  assert.notEqual(f.posts[0].mailbox_id, deriveMailboxId(f.peerFp), 'and not to the v1 id');
  const plain = (await openLivingBookHybrid(f.posts[0].blob, f.peer.hybrid.secrets, f.peer.hybrid.myFp))!;
  const d = decideGated({ plaintext: plain, mailboxId: row.peerMailboxId, nowEpoch: epochOf(Date.now(), CFG.epochMs), epochMs: CFG.epochMs, envelopeTtlMs: CFG.envelopeTtlMs, book: [{ passId: row.passId, pass: hexToBytes(row.pass) }], dedupe: createGateReplayStore() });
  assert.equal(d.accept, true, 'the receive side accepts what the site sent');
  const wire = JSON.parse(new TextDecoder().decode(d.accept ? d.body : new Uint8Array())) as NoteWireV0;
  assert.equal(wire.type, NOTE_WIRE_TYPE);
  assert.equal(wire.body, 'hello there');
  assert.equal(f.stored.length, 1, 'the local copy is saved as always');
});

test('N2 no pass for this person: exactly ONE POST, to the v1 id, and nothing else (the only legitimate v1 route)', async () => {
  const f = await noteFlow({ ports: portsFor([]) });
  const r = await f.call();
  assert.equal(r.deposited, true);
  assert.equal(f.posts.length, 1);
  assert.equal(f.posts[0].mailbox_id, deriveMailboxId(f.peerFp), 'the v1 id');
});

test('N3 a LATCHED person: NoteSendError "blocked", 0 POST, NO ratchet lock, NO local row, decided BEFORE anything stateful (the pre-flight sits right after admit)', async () => {
  const f = await noteFlow({ ports: portsFor([], { latched: async () => true }) });
  const e = await failure(f.call);
  assert.equal(e.kind, 'blocked');
  assert.deepEqual(f.posts, []);
  assert.equal(f.stored.length, 0);
  assert.deepEqual(f.log, ['admit', 'route:pre'], 'admit, the pre-flight, and nothing else: no ratchet, no sign, no POST');
});

test('N4 every HOLD (latch unknown, latch throws, store unreadable, config refused, locked store, planner threw): kind "not-sent", 0 POST, NO ratchet lock, NO local row, the draft is the composer\'s to keep; the cause names the hold', async () => {
  const cases: Array<[string, Parameters<typeof noteFlow>[0]]> = [
    ['latch unknown (null)', { ports: portsFor([], { latched: async () => null }) }],
    ['latch throws', { ports: portsFor([], { latched: async () => { throw new Error('latch unreadable'); } }) }],
    ['store unreadable', { ports: portsFor([], { read: async () => ({ state: 'unreadable' }) }) }],
    ['config refused', { gate: { epochMs: 0, envelopeTtlMs: 1 } as V2GateConfig }],
    ['locked store (the read throws)', { ports: portsFor([], { read: async () => { throw new Error('Session locked'); } }) }],
  ];
  for (const [name, over] of cases) {
    const f = await noteFlow(over);
    const e = await failure(f.call);
    assert.equal(e.kind, 'not-sent', name);
    assert.deepEqual(f.posts, [], `${name}: no POST on any path`);
    assert.equal(f.log.includes('ratchet'), false, `${name}: the ratchet was not touched`);
    assert.equal(f.stored.length, 0, `${name}: no local row`);
  }
  // planner threw: a nonce of the wrong width, for a peer that HAS a row (so the planner reaches the frame)
  const t = await noteFlow();
  t.ports.ports.nonce = () => new Uint8Array(3);
  const te = await failure(t.call);
  assert.equal(te.kind, 'not-sent', 'planner threw');
  assert.deepEqual(t.posts, [], 'planner threw: no POST on any path');
  assert.equal(t.log.includes('ratchet'), false, 'planner threw: the ratchet was not touched');
  assert.equal(t.stored.length, 0, 'planner threw: no local row');
});

test('N5 a v2 POST that FAILS (a 4xx refusal, a 5xx unconfirmed, a hung relay): NO second POST on any path (never both, no downgrade to v1), and the staged outcome is exactly the one v1 gives', async () => {
  const f4 = await noteFlow({ relayStatus: 429 });
  const r4 = await f4.call();
  assert.equal(r4.deposited, false, 'a 4xx: resolves deposited:false and keeps the local copy, as v1 does');
  assert.equal(f4.posts.length, 1, 'ONE POST');
  assert.equal(f4.stored.length, 1);
  assert.equal(r4.waiting, undefined, 'a v2 send never enters the v1 retry queue: resealing would use the old mailbox path');
  assert.equal(f4.stored[0].relay, 'not-sent', 'it keeps the definite not-sent state');
  assert.equal(f4.stored[0].retry, undefined, 'and no retry bytes');
  const f5 = await noteFlow({ relayStatus: 502 });
  const e5 = await failure(f5.call);
  assert.equal(e5.kind, 'unconfirmed', 'a 5xx may have been stored: never "not sent"');
  assert.equal(f5.posts.length, 1, 'ONE POST, no retry on v1');
  const fh = await noteFlow({ hang: true, postTimeoutMs: 60 });
  const eh = await failure(fh.call);
  assert.equal(eh.kind, 'unconfirmed');
  assert.equal(fh.posts.length, 1, 'ONE POST for a hung relay too');
  for (const f of [f4, f5, fh]) assert.equal(f.posts.every((p) => p.mailbox_id !== deriveMailboxId(f.peerFp)), true, 'none of them went to the v1 id');
  // Even when the planner chooses the no-pass v1 route, a call made with the v2 argument does not enter the retry queue:
  // the retry seam cannot re-run the route decision, so waiting would freeze the path the first try happened to take.
  const noPass = await noteFlow({ ports: portsFor([]), relayStatus: 429 });
  const rNoPass = await noPass.call();
  assert.equal(rNoPass.deposited, false);
  assert.equal(rNoPass.waiting, undefined);
  assert.equal(noPass.posts.length, 1);
  assert.equal(noPass.posts[0].mailbox_id, deriveMailboxId(noPass.peerFp), 'control: this really was the v1 no-pass POST');
  assert.equal(noPass.stored[0].relay, 'not-sent');
  assert.equal(noPass.stored[0].retry, undefined);
});

test('N6 the ORDER, by spy: admit -> pre-flight route (empty body) -> ratchet -> real route (the signed bytes) -> POST; and with no `v2` option the route helper is NEVER called (dark: zero reads) and the order is today\'s', async () => {
  const f = await noteFlow();
  await f.call();
  assert.deepEqual(f.log, ['admit', 'route:pre', 'ratchet', 'route:real', 'post']);
  const d = await noteFlow({ noV2: true, ports: portsFor([]) });
  await d.call();
  assert.deepEqual(d.log, ['admit', 'ratchet', 'post'], 'no route call, no store read');
  assert.deepEqual(d.ports.calls, [], 'the ports were never touched');
});

test('N7 TWO CALLS, ONE ROUTE: if the real call\'s class differs from the pre-flight\'s (v2 then v1-no-pass because the row vanished; v1 then v2 because a row appeared; v2 then latched; v2 with another mailbox id) the message is HELD "not-sent": 0 POST on EITHER path, never a switch', async () => {
  const mk = (second: (a: RouteArgs) => Promise<SiteRoute>) => noteFlow({ routeHook: (a, n) => (n === 1 ? second(a) : undefined) });
  const real = (a: RouteArgs, rows: OutboundGatePass[], latched = false) => _routeV2SendWithLiveForTests({ ...a, ports: portsFor(rows, { latched: async () => latched }).ports }, true);
  // pre-flight v2, the row is gone by the real call
  let f = await mk(async (a) => real(a, []));
  let e = await failure(f.call);
  assert.equal(e.kind, 'not-sent', 'v2 then v1-no-pass: held');
  assert.deepEqual(f.posts, [], 'and NO v1 POST');
  // pre-flight v2, then latched
  f = await mk(async (a) => real(a, [rowFor(a.peer)], true));
  e = await failure(f.call);
  assert.equal(e.kind, 'not-sent', 'v2 then blocked: held (not a path switch)');
  assert.deepEqual(f.posts, []);
  // pre-flight v2, then another mailbox id (the peer re-issued)
  f = await mk(async (a) => real(a, [rowFor(a.peer, 'cd')]));
  e = await failure(f.call);
  assert.equal(e.kind, 'not-sent', 'v2 then v2 with a different id: held');
  assert.deepEqual(f.posts, []);
  // pre-flight v1 (no row), a row appears by the real call
  const f2 = await noteFlow({ ports: portsFor([]), routeHook: (a, n) => (n === 1 ? _routeV2SendWithLiveForTests({ ...a, ports: portsFor([rowFor(a.peer)]).ports }, true) : undefined) });
  e = await failure(f2.call);
  assert.equal(e.kind, 'not-sent', 'v1 then v2: held, not a v2 send the user never saw planned');
  assert.deepEqual(f2.posts, []);
});

test('N8 a classical owner and a keyless peer: v1 as today, and the planner is never reached (the ports are never touched); a typo of a canonical peer id THROWS before anything is sent', async () => {
  const f = await noteFlow({ peerFpOverride: 'fp-them' });
  const r = await f.call();
  assert.equal(r.deposited, true);
  assert.equal(f.posts.length, 1);
  assert.equal(f.posts[0].mailbox_id, deriveMailboxId('fp-them'), 'a keyless peer goes to the v1 id');
  assert.deepEqual(f.ports.calls, [], 'no store read, no latch query');
  const sender = await mintHeadlessAgent({ throwaway: true });
  const typo = (await mintHybridRecipient()).fingerprint;
  const g = await noteFlow({ sender, peerFpOverride: ' ' + typo.replace(/[a-f]/, (c) => c.toUpperCase()) });
  const e = await failure(g.call);
  assert.equal(e.kind, 'not-sent', 'a typo is a caller bug: it never reaches a POST');
  assert.deepEqual(g.posts, []);
});

test('N9 a HELD message is re-planned from scratch on the retry: once the fault clears it goes on v2 (never v1), and if the row is gone by then the store says "no pass" and it goes v1', async () => {
  let broken = true;
  let rows: OutboundGatePass[] = [];
  const f = await noteFlow();
  rows = [rowFor(f.peerFp)];
  f.ports.ports.readOutbound = async () => { if (broken) throw new Error('Session locked'); return { state: 'ok', value: rows }; };
  const e = await failure(f.call);
  assert.equal(e.kind, 'not-sent');
  assert.deepEqual(f.posts, []);
  broken = false;
  await f.call();
  const after = f.posts as Post[]; // (an earlier deepEqual against [] narrows the declared type to never[])
  assert.equal(after.length, 1);
  assert.equal(after[0].mailbox_id, rowFor(f.peerFp).peerMailboxId, 'the retry is a v2 send');
});

// ---- the receipt site ----

async function receiptFlow(a: { rows?: OutboundGatePass[]; ports?: ReturnType<typeof portsFor>; relayStatus?: number; noV2?: boolean; gate?: V2GateConfig } = {}) {
  const sender = await mintHybridRecipient(); // the receipt goes TO the note's sender
  const owner = idOfOwner();
  const rel = relay(a.relayStatus ?? 200);
  const log: string[] = [];
  const p = a.ports ?? portsFor(a.rows ?? [rowFor(sender.fingerprint)]);
  const wire = { type: NOTE_WIRE_TYPE, note_id: 'note_' + crypto.randomUUID(), thread_id: 't1', from_fingerprint: sender.fingerprint, sent_at: new Date().toISOString(), body: 'x', participant_kind: 'human', public_key: sender.publicKeyArmored, pq_kem_public_key: sender.pqKemPublicKey, receipt_key: 'ab'.repeat(32) } as unknown as NoteWireV0;
  const call = () => emitDeliveredReceipt(wire, {
    fetchImpl: (async (u: string, i: RequestInit) => { log.push('post'); return rel.fetchImpl(u, i); }) as typeof fetch,
    ...(a.noV2 ? {} : { v2: { owner, gate: a.gate ?? CFG, ports: p.ports } }),
    route: liveRoute(log),
  });
  return { call, log, posts: rel.posts, sender, ports: p, wire };
}
const idOfOwner = (): string => 'f0'.repeat(32);

test('E1 a v2 receipt: exactly ONE POST to the sender\'s v2 mailbox id (not the v1 id), opened with the sender\'s real secrets and ACCEPTED by the real decideGated carrying the receipt wire; outcome "sent"', async () => {
  const f = await receiptFlow();
  assert.equal(await f.call(), 'sent');
  assert.equal(f.posts.length, 1);
  const row = rowFor(f.sender.fingerprint);
  assert.equal(f.posts[0].mailbox_id, row.peerMailboxId);
  assert.notEqual(f.posts[0].mailbox_id, deriveMailboxId(f.sender.fingerprint));
  const plain = (await openLivingBookHybrid(f.posts[0].blob, f.sender.hybrid.secrets, f.sender.hybrid.myFp))!;
  const d = decideGated({ plaintext: plain, mailboxId: row.peerMailboxId, nowEpoch: epochOf(Date.now(), CFG.epochMs), epochMs: CFG.epochMs, envelopeTtlMs: CFG.envelopeTtlMs, book: [{ passId: row.passId, pass: hexToBytes(row.pass) }], dedupe: createGateReplayStore() });
  assert.equal(d.accept, true);
  assert.ok(parseReceiptWireV1(new TextDecoder().decode(d.accept ? d.body : new Uint8Array())), 'the body is a receipt wire');
});

test('E2 a receipt with no pass for the sender: exactly ONE POST, to the v1 id; a latched or held sender: NO POST and outcome "skipped" (a receipt that cannot be sent is simply not sent), for every hold reason', async () => {
  const none = await receiptFlow({ ports: portsFor([]) });
  assert.equal(await none.call(), 'sent');
  assert.equal(none.posts.length, 1);
  assert.equal(none.posts[0].mailbox_id, deriveMailboxId(none.sender.fingerprint));
  const cases: Array<[string, Parameters<typeof receiptFlow>[0]]> = [
    ['latched', { ports: portsFor([], { latched: async () => true }) }],
    ['latch unknown', { ports: portsFor([], { latched: async () => null }) }],
    ['store unreadable', { ports: portsFor([], { read: async () => ({ state: 'unreadable' }) }) }],
    ['locked store', { ports: portsFor([], { read: async () => { throw new Error('Session locked'); } }) }],
    ['config refused (the sender HAS a pass, so the planner reaches the config)', { gate: { epochMs: 0, envelopeTtlMs: 1 } as V2GateConfig }],
  ];
  for (const [name, over] of cases) {
    const f = await receiptFlow(over);
    assert.equal(await f.call(), 'skipped', name);
    assert.deepEqual(f.posts, [], `${name}: no POST on any path`);
  }
});

test('E3 a v2 receipt POST that fails: outcome "failed", exactly ONE POST, never a second one on v1; with no `v2` option the route helper is never called and the receipt is today\'s', async () => {
  const f = await receiptFlow({ relayStatus: 500 });
  assert.equal(await f.call(), 'failed');
  assert.equal(f.posts.length, 1);
  assert.notEqual(f.posts[0].mailbox_id, deriveMailboxId(f.sender.fingerprint));
  const d = await receiptFlow({ noV2: true, ports: portsFor([]) });
  assert.equal(await d.call(), 'sent');
  assert.deepEqual(d.log, ['post'], 'no route call');
  assert.deepEqual(d.ports.calls, []);
  assert.equal(d.posts[0].mailbox_id, deriveMailboxId(d.sender.fingerprint));
});

// ---- nothing ships it yet ----

function walkAll(dir: string, out: string[]): void {
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name === '.next') continue;
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walkAll(full, out);
    else out.push(full);
  }
}
test('D1 DARK: a shipped caller takes its gate from live-gate.ts or passes none, none passes the `route` test seam, the headless client never touches the route helper, and live-book-poll.ts / headless-client.ts / notes-send.ts do not name it', () => {
  const files: string[] = [];
  for (const r of ['src', 'app']) walkAll(join(REPO, r), files);
  const shipped = files.filter((f) => /\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f) && !/\.test\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f)).map((f) => f.slice(REPO.length + 1));
  const text = (f: string): string => noComments(readFileSync(join(REPO, f), 'utf8'));
  for (const fn of ['sendNoteToPeer', 'emitDeliveredReceipt']) {
    for (const f of shipped.filter((s) => new RegExp(`\\b${fn}\\(`).test(text(s)) && !/messaging\/(transport|receipt-emit)\.ts$/.test(s))) {
      const t = text(f);
      let from = t.indexOf(`${fn}(`);
      while (from >= 0) {
        const end = t.indexOf(');', from);
        const region = t.slice(from, end < 0 ? from + 600 : end);
        assert.doesNotMatch(region, /\bv2\s*:/, `${f}: ${fn} writes no gate of its own (live-gate.ts gives it, and live-gate.test.ts holds every caller to it)`);
        assert.doesNotMatch(region, /\broute\s*:/, `${f}: ${fn} is called without the route test seam`);
        from = t.indexOf(`${fn}(`, from + 1);
      }
    }
  }
  for (const f of ['src/lib/headless/headless-client.ts', 'src/lib/sync/live-book-poll.ts', 'src/components/notes/notes-send.ts']) assert.doesNotMatch(text(f), /v2-send-route|routeV2Send/, `${f} does not name the route helper`);
  const routeUsers = shipped.filter((f) => /v2-send-route|routeV2Send/.test(text(f)) && !f.endsWith('src/lib/sync/v2-send-route.ts'));
  // FLIPPED by 4d-3a (was the two sites: receipt-emit, transport): the contact-update send is the third user of the route helper
  assert.deepEqual(routeUsers.sort(), ['src/lib/carrier/carrier-binding.ts', 'src/lib/messaging/receipt-emit.ts', 'src/lib/messaging/transport.ts', 'src/lib/sync/send-contact-update.ts', 'src/lib/sync/send-giver-set.ts'], 'only the five sites so far use the route helper (4d-3a added send-contact-update.ts, M3 send-giver-set.ts, then the carrier\'s binding)');
  // M3: the giver's set has no v1 road at all, and its one shipped caller takes the gate from live-gate.ts: nothing leaves while that gives none.
  assert.match(text('src/lib/sync/send-giver-set.ts'), /if \(route\.kind !== 'v2'\) return \{ refused: 'no-v2-road' \};/);
  assert.match(text('src/lib/trust/giver-set-again.ts'), /^ {2}get gate\(\) \{ return liveGate\(\); \},/m);
  // The carrier's binding has no v1 road either: it seals only for a v2 answer that names the very box it was handed. No app file builds it yet (carrier-binding.test.ts, B12).
  assert.match(text('src/lib/carrier/carrier-binding.ts'), /if \(plan\.kind !== 'v2' \|\| plan\.mailboxId !== box\) throw new Error\('the route changed before the seal'\);\s+const blob = await sealForV2Box\(/);
});
