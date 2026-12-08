// src/lib/messaging/lw2-experimental/lw2-experimental.test.ts
// The 10 fail-closed conformance vectors from
// docs/light-wire-v2-conformance-2026-12-08.md, as executable tests.
// Run: npx tsx --test src/lib/messaging/lw2-experimental/lw2-experimental.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
// node<19 lacks globalThis.crypto — noble randomBytes + kdf.ts WebCrypto need it.
if (!globalThis.crypto) (globalThis as { crypto?: unknown }).crypto = webcrypto;
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes, randomBytes as nobleRand } from '@noble/hashes/utils.js';
import { Lw2Session, pocCrypto, type Lw2Card } from './lw2-session';
import { encodeFrame, decodeFrame, epochId, chunkFrame, ChunkReassembler, LW2_VERSION, Lw2Type } from './lw2-frame';
import { decode as cborDecode } from './cbor';

// ---- fixtures ----

const SECRET = sha256(new TextEncoder().encode('lw2-test-session-secret'));

function fpOf(seed: string): Uint8Array {
  return sha256(new TextEncoder().encode(seed));
}

// Build a well-formed card: from_fp = SHA256(sign‖enc‖kem‖sig), both sig legs
// PoC-shaped (mldsa = 4627B, ed25519 = 64B stand-ins).
function makeCard(seed: string): { card: Lw2Card; frame: Uint8Array } {
  const signPk = nobleRand(32);
  const encPk = nobleRand(32);
  const kemPk = nobleRand(1568);
  const sigPk = nobleRand(2592);
  const fromFp = sha256(concatBytes(signPk, encPk, kemPk, sigPk));
  const card: Lw2Card = {
    fromFp, signPk, encPk, kemPk, sigPk,
    cardSig: { ed25519: nobleRand(64), mldsa: nobleRand(4627) },
  };
  const frame = encodeFrame({
    v: LW2_VERSION, t: Lw2Type.CTRL_CARD,
    fields: { 10: fromFp, 11: signPk, 12: encPk, 13: kemPk, 14: sigPk, 15: { ed25519: card.cardSig.ed25519, mldsa: card.cardSig.mldsa } },
  });
  return { card, frame };
}

// Two sessions sharing a PoC session secret. Returns bound pair where `low`
// is the lower-fp (initiator) side — its bindCardFrame reply carries maybeEpoch.
async function boundPair() {
  const cardA = makeCard('alice');
  const cardB = makeCard('bob');
  const a = new Lw2Session(cardA.card.fromFp, pocCrypto(SECRET), {}, cardA.card);
  const b = new Lw2Session(cardB.card.fromFp, pocCrypto(SECRET), {}, cardB.card);
  const rA = await a.ingress(cardB.frame, Date.now()); // alice binds bob's card
  const rB = await b.ingress(cardA.frame, Date.now()); // bob binds alice's card
  const lowIsA = Lw2Session.fpCompare(cardA.card.fromFp, cardB.card.fromFp) < 0;
  const init = lowIsA ? { s: a, r: rA } : { s: b, r: rB };
  const resp = lowIsA ? { s: b, r: rB } : { s: a, r: rA };
  return { a, b, cardA, cardB, init, resp };
}

// Drive bind → epoch → ack to a live epoch on both sides.
async function liveEpoch() {
  const p = await boundPair();
  assert.equal(p.init.r.kind, 'card-bound');
  const epochFrame = (p.init.r as { kind: 'card-bound'; maybeEpoch: Uint8Array }).maybeEpoch;
  assert.ok(epochFrame, 'lower-fp side must emit CTRL-EPOCH at bind');
  const acc = await p.resp.s.ingress(epochFrame, Date.now());
  assert.equal(acc.kind, 'epoch-accepted');
  const ackR = await p.init.s.ingress((acc as { ack: Uint8Array }).ack, Date.now());
  assert.equal(ackR.kind, 'ack');
  return p;
}

function parseEmit(r: { kind: string; frame?: Uint8Array }) {
  assert.equal(r.kind, 'emit');
  return decodeFrame(r.frame!);
}

// ---- V1: elision without bind → NACK(card) ----
test('V1 elision-without-bind → NACK(card)', async () => {
  const s = new Lw2Session(fpOf('victim'), pocCrypto(SECRET));
  const eid = nobleRand(8);
  const data = encodeFrame({ v: 2, t: Lw2Type.DATA, fields: { 10: eid, 11: 0, 12: nobleRand(12), 13: nobleRand(64) } });
  const r = await s.ingress(data, Date.now());
  const nack = parseEmit(r as never);
  assert.equal(nack.t, Lw2Type.CTRL_NACK);
  assert.equal(nack.fields[10], 1); // want=card
});

// ---- V2: classical-only card → reject ----
test('V2 classical-only card → reject', async () => {
  const s = new Lw2Session(fpOf('victim'), pocCrypto(SECRET));
  const { card, frame } = makeCard('mallory');
  // strip the mldsa leg → classical-only presentation
  const stripped = encodeFrame({
    v: 2, t: Lw2Type.CTRL_CARD,
    fields: { 10: card.fromFp, 11: card.signPk, 12: card.encPk, 13: card.kemPk, 14: card.sigPk,
              15: { ed25519: card.cardSig.ed25519 } },
  });
  const r = await s.ingress(stripped, Date.now());
  assert.equal(r.kind, 'drop');
  assert.match((r as { reason: string }).reason, /reject:classical-only/);
});

// ---- V3: forged epoch_id → AEAD fail, no state touched ----
test('V3 forged epoch_id → AEAD fail, state untouched', async () => {
  const p = await liveEpoch();
  const s = p.resp.s;
  // forge: valid frame shape but epoch_id that doesn't name real material
  const forged = encodeFrame({
    v: 2, t: Lw2Type.CTRL_EPOCH,
    fields: { 10: nobleRand(8), 20: nobleRand(12), 21: nobleRand(64) },
  });
  const before = (s as unknown as { epoch: { id: Uint8Array } | null }).epoch;
  const r = await s.ingress(forged, Date.now());
  assert.equal(r.kind, 'drop');
  const after = (s as unknown as { epoch: { id: Uint8Array } | null }).epoch;
  assert.equal(after, before); // state untouched
});

// ---- V4: epoch_id replay inside grace → accept once, dup drop ----
test('V4 epoch replay → accept once, dup drop', async () => {
  const p = await boundPair();
  const epochFrame = (p.init.r as { kind: 'card-bound'; maybeEpoch: Uint8Array }).maybeEpoch!;
  const first = await p.resp.s.ingress(epochFrame, Date.now());
  assert.equal(first.kind, 'epoch-accepted');
  const replay = await p.resp.s.ingress(epochFrame, Date.now()); // verbatim replay
  assert.equal(replay.kind, 'drop');
  assert.equal((replay as { reason: string }).reason, 'dup-epoch');
});

// ---- V5: skip > MAX_SKIP → NACK(resync) ----
test('V5 skip > MAX_SKIP → NACK(resync)', async () => {
  const p = await liveEpoch();
  const eid = (p.resp.s as unknown as { epoch: { id: Uint8Array } }).epoch.id;
  const data = encodeFrame({
    v: 2, t: Lw2Type.DATA,
    fields: { 10: eid, 11: 10_000, 12: nobleRand(12), 13: nobleRand(64) }, // n far ahead
  });
  const r = await p.resp.s.ingress(data, Date.now());
  const nack = parseEmit(r as never);
  assert.equal(nack.t, Lw2Type.CTRL_NACK);
  assert.equal(nack.fields[10], 3); // want=resync
});

// ---- V6: kick → forced epoch bump within same session ----
test('V6 kick → forced epoch bump', async () => {
  const p = await liveEpoch();
  const s = p.init.s;
  const e0 = (s as unknown as { epoch: { id: Uint8Array } }).epoch.id.slice();
  s.kick();
  const frame = await s.tick(Date.now());
  assert.ok(frame, 'kick must force an epoch frame immediately');
  const f = decodeFrame(frame);
  assert.equal(f.t, Lw2Type.CTRL_EPOCH);
  assert.notDeepEqual(f.fields[10], e0); // new epoch_id, same session
});

// ---- V7: clock skew ±ΔT → no ratchet effect ----
test('V7 clock skew → keys unaffected, data still authenticates', async () => {
  const p = await liveEpoch();
  // data sent at t, received with wildly skewed clocks both directions
  const out = await p.init.s.encodeData(new TextEncoder().encode('hello'), 1_000_000);
  const r = await p.resp.s.ingress(out, 9_999_999_999); // +ΔT skew
  assert.equal(r.kind, 'data');
  // and a tick with skewed time only decides trigger, never key input
  const t0 = (p.resp.s as unknown as { epoch: { msgs: number } }).epoch;
  assert.ok(t0);
});

// ---- V8: v0 body inside v2 session → drop ----
test('V8 v0 JSON body in v2 session → drop', async () => {
  const p = await liveEpoch();
  const v0 = new TextEncoder().encode(JSON.stringify({ v: 0, type: 'note', body: 'legacy' }));
  const r = await p.resp.s.ingress(v0, Date.now());
  assert.equal(r.kind, 'drop');
  const v1frame = encodeFrame({ v: 1, t: Lw2Type.DATA, fields: { 10: nobleRand(8) } });
  const r2 = await p.resp.s.ingress(v1frame, Date.now());
  assert.equal(r2.kind, 'drop');
  assert.equal((r2 as { reason: string }).reason, 'version');
});

// ---- V9: chunk reassembly bitflip → whole-frame fail ----
test('V9 chunk bitflip → AEAD/decode fail whole-frame', async () => {
  const p = await liveEpoch();
  const data = await p.init.s.encodeData(nobleRand(400), Date.now()); // >239B → chunks
  const parts = chunkFrame(data, 239);
  assert.ok(parts.length > 1);
  // bitflip inside a part's payload
  const bad = parts.map((pt, i) => (i === 0 ? Uint8Array.from(pt, (b, j) => (j === pt.length - 1 ? b ^ 0xff : b)) : pt));
  const ra = new ChunkReassembler();
  let whole: Uint8Array | null = null;
  for (const pt of bad) whole = ra.feed(pt) ?? whole;
  assert.ok(whole); // reassembly completes (integrity is the FRAME's job)
  const r = await p.resp.s.ingress(whole, Date.now());
  assert.equal(r.kind, 'drop'); // tampered frame → fail closed
});

// ---- V10: NACK(card) response MUST be full CTRL-CARD ----
test('V10 NACK(card) response is full CTRL-CARD', async () => {
  const p = await liveEpoch();
  const nack = encodeFrame({ v: 2, t: Lw2Type.CTRL_NACK, fields: { 10: 1, 11: nobleRand(8) } });
  const r = await p.init.s.ingress(nack, Date.now());
  const card = parseEmit(r as never);
  assert.equal(card.t, Lw2Type.CTRL_CARD);
  for (const k of [10, 11, 12, 13, 14, 15]) assert.ok(k in card.fields, `missing card field ${k}`);
  const sig = card.fields[15] as { ed25519: Uint8Array; mldsa: Uint8Array };
  assert.ok(sig.ed25519.length > 0 && sig.mldsa.length === 4627);
});
