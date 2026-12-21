// src/lib/messaging/lw2-experimental/lw2-experimental.test.ts
// Fail-closed conformance vectors V1-V24 plus amendment regressions, as executable tests.
// Run: npx vitest run src/lib/messaging/lw2-experimental/lw2-experimental.test.ts

import { test } from 'vitest';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
// node<19 lacks globalThis.crypto — noble randomBytes + kdf.ts WebCrypto need it.
if (!globalThis.crypto) (globalThis as { crypto?: unknown }).crypto = webcrypto;
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes, randomBytes as nobleRand } from '@noble/hashes/utils.js';
import { Lw2Session, pocCrypto, type Lw2Card } from './lw2-session';
import { encodeFrame, decodeFrame, epochId, airTag, encodeDataFrameFlat, decodeDataFrameFlat, chunkFrame, ChunkReassembler, LW2_VERSION, Lw2Type } from './lw2-frame';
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
  // C5 amendment: DATA is flat on the air — the elision probe uses the real shape.
  const data = encodeDataFrameFlat(nobleRand(8), 0, nobleRand(12), nobleRand(64));
  const r = await s.ingress(data, Date.now());
  const nack = parseEmit(r as never);
  assert.equal(nack.t, Lw2Type.CTRL_NACK);
  assert.equal(nack.fields[10], 1); // want=card
});


// ---- chunk-budget regression: encoded CHUNK frames never exceed the bearer mtu ----
test('chunkFrame respects exact mtu budgets and reassembles byte-for-byte', () => {
  for (const [mtu, payloadLen] of [[182, 4_000], [244, 5_500], [512, 13_000]] as const) {
    const frameBytes = nobleRand(payloadLen);
    const parts = chunkFrame(frameBytes, mtu);
    assert.ok(parts.length >= 24, `mtu ${mtu}: expected multi-digit chunk indices, got ${parts.length}`);
    for (const part of parts) assert.ok(part.length <= mtu, `mtu ${mtu}: chunk is ${part.length}B`);
    const reassembler = new ChunkReassembler();
    let whole: Uint8Array | null = null;
    for (const part of parts) whole = reassembler.feed(part);
    assert.deepEqual(Array.from(whole!), Array.from(frameBytes));
  }
  assert.throws(() => chunkFrame(nobleRand(32), 24), /mtu too small/);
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
  const st = p.resp.s as unknown as { epoch: { id: Uint8Array; byMe: boolean } };
  const eid = st.epoch.id;
  // C7: the skip check sits behind the airtag match — a valid probe needs the
  // true tag for the peer's send direction (resp side receives 'init'-dir frames).
  const dir = st.epoch.byMe ? 'resp' : 'init';
  const data = encodeDataFrameFlat(airTag(eid, dir), 10_000, nobleRand(12), nobleRand(64));
  const r = await p.resp.s.ingress(data, Date.now());
  // R7-durable: the resync request is a SECURED envelope now, not plaintext —
  // and the strongest check is end-to-end: the peer must accept it and mint.
  const outer = parseEmit(r as never);
  assert.equal(outer.t, Lw2Type.CTRL_SEC);
  const mint = await p.init.s.ingress((r as { frame: Uint8Array }).frame, Date.now());
  assert.equal(mint.kind, 'emit');
  assert.equal(decodeFrame((mint as { frame: Uint8Array }).frame).t, Lw2Type.CTRL_EPOCH);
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

// ---- C5/C7 amendment vectors (Athena review 2026-12-12) ----

// V11: flat DATA roundtrip; CBOR-shaped DATA refused; tampered flat header refused
test('V11 flat-DATA roundtrip + CBOR DATA refused + header tamper refused', async () => {
  const p = await liveEpoch();
  const out = await p.init.s.encodeData(new TextEncoder().encode('flat path'), Date.now());
  // wire shape really is flat: v/t prefix, not a CBOR map header
  assert.equal(out[0], 0x02);
  assert.equal(out[1], 0x03);
  assert.ok(decodeDataFrameFlat(out), 'flat decode');
  const r = await p.resp.s.ingress(out, Date.now());
  assert.equal(r.kind, 'data');
  assert.equal(new TextDecoder().decode((r as { plaintext: Uint8Array }).plaintext), 'flat path');
  // CBOR-shaped DATA is a pre-amendment artifact — never admitted
  const st = p.resp.s as unknown as { epoch: { id: Uint8Array } };
  const cborData = encodeFrame({ v: 2, t: Lw2Type.DATA, fields: { 10: st.epoch.id, 11: 1, 12: nobleRand(12), 13: nobleRand(64) } });
  const rc = await p.resp.s.ingress(cborData, Date.now());
  assert.equal(rc.kind, 'drop');
  assert.equal((rc as { reason: string }).reason, 'data-must-be-flat');
  // header tamper: flip the type byte — no longer a flat DATA frame, drops closed
  const tampered = Uint8Array.from(out);
  tampered[1] = 0x07;
  const rt = await p.resp.s.ingress(tampered, Date.now());
  assert.equal(rt.kind, 'drop');
});

// V12: airtag unlinkability — per-frame wire carries NO raw epoch_id; tags differ by direction/epoch
test('V12 on-air tag: no raw epoch_id on wire, tag rotates with epoch', async () => {
  const p = await liveEpoch();
  const st = p.init.s as unknown as { epoch: { id: Uint8Array } };
  const eid = st.epoch.id;
  const out1 = await p.init.s.encodeData(new TextEncoder().encode('m1'), Date.now());
  const out2 = await p.init.s.encodeData(new TextEncoder().encode('m2'), Date.now());
  // raw epoch_id bytes appear NOWHERE in either frame
  const contains = (hay: Uint8Array, needle: Uint8Array) => {
    outer: for (let i = 0; i + needle.length <= hay.length; i++) {
      for (let j = 0; j < needle.length; j++) if (hay[i + j] !== needle[j]) continue outer;
      return true;
    }
    return false;
  };
  assert.ok(!contains(out1, eid), 'epoch_id leaked in frame 1');
  assert.ok(!contains(out2, eid), 'epoch_id leaked in frame 2');
  // both frames carry the same within-epoch airtag (honest residual: within-epoch
  // linkability remains) — but it is NOT the epoch_id
  const tag1 = decodeDataFrameFlat(out1)!.tag;
  assert.deepEqual(Array.from(decodeDataFrameFlat(out2)!.tag), Array.from(tag1));
  assert.notDeepEqual(Array.from(tag1), Array.from(eid));
  assert.deepEqual(Array.from(tag1), Array.from(airTag(eid, 'init')));
  // direction separation: resp tag differs from init tag for same epoch
  assert.notDeepEqual(Array.from(airTag(eid, 'resp')), Array.from(tag1));
  // epoch bump rotates the tag
  (p.init.s as unknown as { kick(): void }).kick();
  const bump = await p.init.s.tick(Date.now());
  assert.ok(bump);
  const out3 = await p.init.s.encodeData(new TextEncoder().encode('m3'), Date.now());
  assert.notDeepEqual(Array.from(decodeDataFrameFlat(out3)!.tag), Array.from(tag1));
});

// V13 (C6): skip MAX_SKIP+1 → refused with NO state change
test('V13 skip beyond cap mutates no state', async () => {
  const p = await liveEpoch();
  const s = p.resp.s as unknown as {
    epoch: { id: Uint8Array; recvN: Set<number>; lastN: number; byMe: boolean };
    ingress(b: Uint8Array, n: number): Promise<{ kind: string }>;
  };
  const eid = s.epoch.id.slice();
  const dir = s.epoch.byMe ? 'resp' : 'init';
  // deliver one legitimate frame so lastN/recvN are non-trivial
  const good = await p.init.s.encodeData(new TextEncoder().encode('baseline'), Date.now());
  const rg = await s.ingress(good, Date.now());
  assert.equal(rg.kind, 'data');
  const lastN0 = s.epoch.lastN;
  const recvN0 = new Set(s.epoch.recvN);
  // probe: valid tag, n far beyond the skip cap
  const probe = encodeDataFrameFlat(airTag(eid, dir), lastN0 + 32 + 1, nobleRand(12), nobleRand(64));
  const rp = await s.ingress(probe, Date.now() + 2_000); // beyond nack cooldown
  assert.equal(rp.kind, 'emit'); // NACK(resync) — but state untouched
  assert.equal(s.epoch.lastN, lastN0, 'lastN mutated');
  assert.equal(s.epoch.recvN.size, recvN0.size, 'recvN mutated');
  for (const n of recvN0) assert.ok(s.epoch.recvN.has(n));
  assert.deepEqual(Array.from(s.epoch.id), Array.from(eid), 'epoch mutated');
  // proof of no corruption: the NEXT legitimate frame still decrypts
  const good2 = await p.init.s.encodeData(new TextEncoder().encode('after'), Date.now());
  const r2 = await s.ingress(good2, Date.now());
  assert.equal(r2.kind, 'data');
});

// V14 (C3): card-serve budget — bounded serves per window, silent beyond, refill after cooldown
test('V14 NACK(card) serve budget enforced + refills', async () => {
  const p = await liveEpoch();
  const s = p.init.s;
  const nack = encodeFrame({ v: 2, t: Lw2Type.CTRL_NACK, fields: { 10: 1, 11: nobleRand(8) } });
  const t0 = 1_000_000;
  // budget = 2 by default: first two serves emit full cards (V10 shape)
  for (const i of [0, 1]) {
    const r = await s.ingress(nack, t0 + i);
    assert.equal(r.kind, 'emit', `serve ${i} should emit`);
    assert.equal(decodeFrame((r as { frame: Uint8Array }).frame).t, Lw2Type.CTRL_CARD);
  }
  // third inside the same window → silent drop
  const r3 = await s.ingress(nack, t0 + 2);
  assert.equal(r3.kind, 'drop');
  assert.equal((r3 as { reason: string }).reason, 'card-serve-budget');
  // after the cooldown window the budget refills
  const r4 = await s.ingress(nack, t0 + 300_001);
  assert.equal(r4.kind, 'emit');
});

// V15 (C3): NACK emission cooldown — garbage spray yields at most one NACK per window
test('V15 NACK emission cooldown under garbage spray', async () => {
  const p = await liveEpoch();
  const s = p.resp.s;
  const t0 = 2_000_000;
  const garbage = encodeDataFrameFlat(nobleRand(8), 0, nobleRand(12), nobleRand(64)); // wrong tag
  const r1 = await s.ingress(garbage, t0);
  assert.equal(r1.kind, 'emit'); // first mismatch → NACK(epoch)
  const r2 = await s.ingress(encodeDataFrameFlat(nobleRand(8), 0, nobleRand(12), nobleRand(64)), t0 + 10);
  assert.equal(r2.kind, 'drop'); // inside cooldown → silent
  assert.equal((r2 as { reason: string }).reason, 'nack-cooldown');
  const r3 = await s.ingress(encodeDataFrameFlat(nobleRand(8), 0, nobleRand(12), nobleRand(64)), t0 + 1_001);
  assert.equal(r3.kind, 'emit'); // cooldown elapsed → NACK again
});

// ---- Flint v1-review vectors (note via athena 2026-12-13, R1/R2/R3/R4/R8/R9/R11) ----

// V16 (R2): replaying an OLDER epoch after a newer one is a rollback — dropped, state untouched
test('V16 epoch rollback replay refused', async () => {
  const p = await liveEpoch();
  const s = p.resp.s as unknown as { epoch: { id: Uint8Array; ctr: number } };
  const firstId = s.epoch.id.slice();
  // init rotates to a newer epoch; resp accepts it
  (p.init.s as unknown as { kick(): void }).kick();
  const newer = await p.init.s.tick(Date.now());
  assert.ok(newer);
  const acc = await p.resp.s.ingress(newer, Date.now());
  assert.equal(acc.kind, 'epoch-accepted');
  assert.notDeepEqual(Array.from(s.epoch.id), Array.from(firstId));
  // now replay the ORIGINAL epoch frame at resp — must be refused
  const orig = (p.init.r as { kind: 'card-bound'; maybeEpoch: Uint8Array }).maybeEpoch!;
  const rb = await p.resp.s.ingress(orig, Date.now());
  assert.equal(rb.kind, 'drop');
  assert.match((rb as { reason: string }).reason, /dup-epoch|epoch-rollback/);
});

// V17 (R8): NACK(2) resend is byte-identical to the original and lands on a fresh receiver
test('V17 epoch resend is verbatim and recovers a missed epoch', async () => {
  const p = await boundPair();
  const orig = (p.init.r as { kind: 'card-bound'; maybeEpoch: Uint8Array }).maybeEpoch!;
  // receiver never sees the original; sender gets NACK(2) asking for it
  const nack = encodeFrame({ v: 2, t: Lw2Type.CTRL_NACK, fields: { 10: 2, 11: nobleRand(8) } });
  const r = await p.init.s.ingress(nack, Date.now());
  assert.equal(r.kind, 'emit');
  const resent = (r as { frame: Uint8Array }).frame;
  assert.deepEqual(Array.from(resent), Array.from(orig), 'resend must be byte-identical');
  // and it must actually land on the receiver that missed it
  const acc = await p.resp.s.ingress(resent, Date.now());
  assert.equal(acc.kind, 'epoch-accepted');
});

// V18 (R11): a valid card of a DIFFERENT identity cannot rebind the session
test('V18 foreign card rebind refused', async () => {
  const p = await liveEpoch();
  const mallory = makeCard('mallory'); // well-formed, both legs, valid fp — wrong identity
  const r = await p.resp.s.ingress(mallory.frame, Date.now());
  assert.equal(r.kind, 'drop');
  assert.equal((r as { reason: string }).reason, 'reject:rebind-fp');
});

// V19 (R4): CTRL-EPOCH ciphertext rewrapped as DATA n=0 must not open
test('V19 epoch-ciphertext type confusion refused', async () => {
  const p = await boundPair();
  const epochFrame = (p.init.r as { kind: 'card-bound'; maybeEpoch: Uint8Array }).maybeEpoch!;
  const ef = decodeFrame(epochFrame);
  const eid = ef.fields[10] as Uint8Array;
  const nonce = ef.fields[20] as Uint8Array;
  const ct = ef.fields[21] as Uint8Array;
  // receiver adopts the epoch first (live epoch state)
  const acc = await p.resp.s.ingress(epochFrame, Date.now());
  assert.equal(acc.kind, 'epoch-accepted');
  // attacker rewraps the epoch ciphertext as DATA n=0 under the airtag
  const tag = airTag(eid, 'init');
  const rewrapped = encodeDataFrameFlat(tag, 0, nonce, ct);
  const r = await p.resp.s.ingress(rewrapped, Date.now() + 2000);
  assert.equal(r.kind, 'drop');
  assert.equal((r as { reason: string }).reason, 'aead-fail');
});

// V20 (R1): receiving high-n does not move my send counter; my sends do not widen the skip cap
test('V20 send/recv counters independent', async () => {
  const p = await liveEpoch();
  const respE = (p.resp.s as unknown as { epoch: { sendN: number; lastN: number; byMe: boolean; id: Uint8Array } }).epoch;
  // peer (init) sends several messages — receiver lastN advances
  for (let i = 0; i < 5; i++) {
    const d = await p.init.s.encodeData(new TextEncoder().encode('m' + i), Date.now());
    const r = await p.resp.s.ingress(d, Date.now());
    assert.equal(r.kind, 'data');
  }
  assert.equal(respE.lastN, 4, 'recv high-water should be 4');
  assert.equal(respE.sendN, -1, 'send counter must NOT have moved');
  // now receiver sends its first message — n must start at 0, not 5
  const out = await p.resp.s.encodeData(new TextEncoder().encode('reply'), Date.now());
  const flat = decodeDataFrameFlat(out)!;
  assert.equal(flat.n, 0);
});

// V21 (R3): concurrent rotation glare — lower-fp epoch wins, sessions converge on one epoch
test('V21 glare: concurrent rotation converges on lower-fp epoch', async () => {
  const p = await liveEpoch();
  // both sides rotate at the same time
  (p.init.s as unknown as { kick(): void }).kick();
  (p.resp.s as unknown as { kick(): void }).kick();
  const fInit = await p.init.s.tick(Date.now());
  const fResp = await p.resp.s.tick(Date.now());
  assert.ok(fInit && fResp);
  // cross-deliver
  const rAtResp = await p.resp.s.ingress(fInit!, Date.now());
  const rAtInit = await p.init.s.ingress(fResp!, Date.now());
  // exactly one side accepts; the other refuses under the glare tie-break
  const kinds = [rAtResp.kind, rAtInit.kind].sort();
  assert.deepEqual(kinds, ['drop', 'epoch-accepted']);
  // after the loser adopts, both share the same epoch id
  const idInit = (p.init.s as unknown as { epoch: { id: Uint8Array } }).epoch.id;
  const idResp = (p.resp.s as unknown as { epoch: { id: Uint8Array } }).epoch.id;
  assert.deepEqual(Array.from(idInit), Array.from(idResp));
});

// V22 (R7-receive): inbound NACK(3) epoch-minting is budgeted — spray cannot force unbounded rotation
test('V22 NACK(3): plaintext refused, secured mint budget enforced + refills', async () => {
  const p = await liveEpoch();
  const s = p.init.s;
  const t0 = 3_000_000;
  // R7-durable property 1: a PLAINTEXT NACK(3) never mints — it is dropped.
  const plain = encodeFrame({ v: 2, t: Lw2Type.CTRL_NACK, fields: { 10: 3, 11: nobleRand(8) } });
  const rp = await s.ingress(plain, t0);
  assert.equal(rp.kind, 'drop');
  assert.equal((rp as { reason: string }).reason, 'unsecured-ctrl');
  // build real secured NACK(3)s via the peer's own skip path
  const mkSecNack3 = async (t: number): Promise<Uint8Array> => {
    const st = p.resp.s as unknown as { epoch: { id: Uint8Array; byMe: boolean } };
    const dir = st.epoch.byMe ? 'resp' : 'init';
    const probe = encodeDataFrameFlat(airTag(st.epoch.id, dir), 10_000, nobleRand(12), nobleRand(64));
    const rr = await p.resp.s.ingress(probe, t);
    assert.equal(rr.kind, 'emit');
    return (rr as { frame: Uint8Array }).frame;
  };
  // budget = 2 per window over VERIFIED frames: first two mint epochs.
  // Reality modeling: each minted epoch is DELIVERED to the peer before the
  // next round — post-rotation the peer's control only authenticates once it
  // has adopted the new epoch (the unsecured gap is exactly why plaintext
  // NACK(2) recovery stays open, V24).
  for (const i of [0, 1]) {
    const sec = await mkSecNack3(t0 + i * 2_000);
    const r = await s.ingress(sec, t0 + i * 2_000);
    assert.equal(r.kind, 'emit', `mint ${i} should emit`);
    assert.equal(decodeFrame((r as { frame: Uint8Array }).frame).t, Lw2Type.CTRL_EPOCH);
    const adopt = await p.resp.s.ingress((r as { frame: Uint8Array }).frame, t0 + i * 2_000);
    assert.equal(adopt.kind, 'epoch-accepted');
  }
  // third inside the same window → budget drop
  const sec3 = await mkSecNack3(t0 + 4_000);
  const r3 = await s.ingress(sec3, t0 + 4_000);
  assert.equal(r3.kind, 'drop');
  assert.equal((r3 as { reason: string }).reason, 'epoch-mint-budget');
  // refill after the window
  const sec4 = await mkSecNack3(t0 + 300_001);
  const r4 = await s.ingress(sec4, t0 + 300_001);
  assert.equal(r4.kind, 'emit');
  assert.equal(decodeFrame((r4 as { frame: Uint8Array }).frame).t, Lw2Type.CTRL_EPOCH);
});

// V23 (R7-durable): plaintext ACK post-bind cannot zero the resend budget; verified ACK can
test('V23 forged plaintext ACK refused, verified ACK zeroes attachLeft', async () => {
  const p = await boundPair();
  const epochFrame = (p.init.r as { kind: 'card-bound'; maybeEpoch: Uint8Array }).maybeEpoch!;
  // attach budget is live after epoch creation
  const stI = p.init.s as unknown as { attachLeft: number };
  assert.ok(stI.attachLeft > 0);
  // forgery: plaintext ACK
  const forged = encodeFrame({ v: 2, t: Lw2Type.CTRL_ACK, fields: { 10: nobleRand(8) } });
  const rf = await p.init.s.ingress(forged, Date.now());
  assert.equal(rf.kind, 'drop');
  assert.equal((rf as { reason: string }).reason, 'unsecured-ctrl');
  assert.ok(stI.attachLeft > 0, 'forged ACK must not zero the resend budget');
  // genuine path: peer accepts epoch and its ACK is secured — the budget zeroes
  const acc = await p.resp.s.ingress(epochFrame, Date.now());
  assert.equal(acc.kind, 'epoch-accepted');
  const ra = await p.init.s.ingress((acc as { ack: Uint8Array }).ack, Date.now());
  assert.equal(ra.kind, 'ack');
  assert.equal(stI.attachLeft, 0);
});

// V24 (R7-durable): plaintext NACK(2) still recovers — the documented bootstrapping exception
test('V24 plaintext NACK(2) recovery preserved (bootstrapping exception)', async () => {
  const p = await boundPair();
  const orig = (p.init.r as { kind: 'card-bound'; maybeEpoch: Uint8Array }).maybeEpoch!;
  const nack2 = encodeFrame({ v: 2, t: Lw2Type.CTRL_NACK, fields: { 10: 2, 11: nobleRand(8) } });
  const r = await p.init.s.ingress(nack2, Date.now());
  assert.equal(r.kind, 'emit');
  assert.deepEqual(Array.from((r as { frame: Uint8Array }).frame), Array.from(orig));
});
