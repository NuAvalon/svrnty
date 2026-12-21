// src/lib/messaging/lw2-experimental/epoch-drip.test.ts
// Dual-epoch + clean-room epoch-drip carrier tests. Experimental PoC only.

import { test } from 'vitest';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
if (!globalThis.crypto) (globalThis as { crypto?: unknown }).crypto = webcrypto;
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes, randomBytes as nobleRand } from '@noble/hashes/utils.js';
import { Lw2Session, pocCrypto, LW2_TRANSPORT_PROFILES, type Lw2Card, type Lw2EpochCfg, type Ingress } from './lw2-session';
import { encodeFrame, LW2_VERSION, Lw2Type } from './lw2-frame';
import {
  DEFAULT_SLICE_BYTES,
  MAX_DRIP_EPOCH_BYTES,
  EpochDripSender,
  EpochDripReceiver,
  encodeDripPayload,
  decodeDripPayload,
  type DripPayload,
  type EpochSlice,
} from './epoch-drip';

const SECRET = sha256(new TextEncoder().encode('lw2-epoch-drip-test-secret'));
const TE = new TextEncoder();
const T0 = 1_700_000_000_000;

function makeCard(): { card: Lw2Card; frame: Uint8Array } {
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

async function boundPair(cfg: Partial<Lw2EpochCfg> = {}) {
  const cardA = makeCard();
  const cardB = makeCard();
  const a = new Lw2Session(cardA.card.fromFp, pocCrypto(SECRET), cfg, cardA.card);
  const b = new Lw2Session(cardB.card.fromFp, pocCrypto(SECRET), cfg, cardB.card);
  const rA = await a.ingress(cardB.frame, T0);
  const rB = await b.ingress(cardA.frame, T0);
  const lowIsA = Lw2Session.fpCompare(cardA.card.fromFp, cardB.card.fromFp) < 0;
  return {
    init: lowIsA ? { s: a, r: rA } : { s: b, r: rB },
    resp: lowIsA ? { s: b, r: rB } : { s: a, r: rA },
  };
}

async function liveDualEpoch(cfg: Partial<Lw2EpochCfg> = {}) {
  const p = await boundPair({ dualEpoch: true, ...cfg });
  assert.equal(p.init.r.kind, 'card-bound');
  const epochFrame = (p.init.r as { kind: 'card-bound'; maybeEpoch: Uint8Array }).maybeEpoch;
  assert.ok(epochFrame);
  const acc = await p.resp.s.ingress(epochFrame, T0);
  assert.equal(acc.kind, 'epoch-accepted');
  const ackR = await p.init.s.ingress((acc as { ack: Uint8Array }).ack, T0);
  assert.equal(ackR.kind, 'ack');
  assert.ok(p.init.s.activeEpochId());
  assert.equal(p.init.s.pendingEpochId(), null);
  return p;
}

function bytesOf(b: Uint8Array): number[] {
  return Array.from(b);
}

function userMsg(i: number): Uint8Array {
  const out = new Uint8Array(40);
  out.fill(120);
  out.set(TE.encode(`msg-${i}`).slice(0, 40));
  return out;
}

function asData(r: Ingress): { plaintext: Uint8Array; epoch_id: Uint8Array; n: number } {
  assert.equal(r.kind, 'data');
  return r as { plaintext: Uint8Array; epoch_id: Uint8Array; n: number };
}

test('dual epoch keeps active epoch usable while unacknowledged successor is pending', async () => {
  const p = await liveDualEpoch();
  const active0 = p.init.s.activeEpochId()!;
  const respActive0 = p.resp.s.activeEpochId()!;
  assert.deepEqual(bytesOf(active0), bytesOf(respActive0));

  p.init.s.kick();
  const epochFrame = await p.init.s.tick(T0 + 1_000);
  assert.ok(epochFrame);
  const pending = p.init.s.pendingEpochId()!;
  assert.notDeepEqual(bytesOf(pending), bytesOf(active0));
  assert.deepEqual(bytesOf(p.init.s.activeEpochId()!), bytesOf(active0));

  // Even if this CTRL_EPOCH is dropped completely, ordinary outbound DATA remains
  // on the old active epoch and the receiver opens it without an airtag miss.
  const plaintext = userMsg(1);
  const data = await p.init.s.encodeData(plaintext, T0 + 2_000);
  const opened = asData(await p.resp.s.ingress(data, T0 + 2_000));
  assert.deepEqual(bytesOf(opened.plaintext), bytesOf(plaintext));
  assert.deepEqual(bytesOf(opened.epoch_id), bytesOf(active0));

  // The in-flight successor is not duplicated merely because tick runs again.
  assert.equal(await p.init.s.tick(T0 + 3_000), null);
  assert.deepEqual(bytesOf(p.init.s.pendingEpochId()!), bytesOf(pending));

  // Delivering the epoch and its authenticated secured ACK promotes atomically.
  const acc = await p.resp.s.ingress(epochFrame, T0 + 4_000);
  assert.equal(acc.kind, 'epoch-accepted');
  const ackR = await p.init.s.ingress((acc as { ack: Uint8Array }).ack, T0 + 4_000);
  assert.equal(ackR.kind, 'ack');
  assert.deepEqual(bytesOf(p.init.s.activeEpochId()!), bytesOf(pending));
  assert.equal(p.init.s.pendingEpochId(), null);

  const nextPlain = userMsg(2);
  const nextData = await p.init.s.encodeData(nextPlain, T0 + 5_000);
  const openedNext = asData(await p.resp.s.ingress(nextData, T0 + 5_000));
  assert.deepEqual(bytesOf(openedNext.plaintext), bytesOf(nextPlain));
  assert.deepEqual(bytesOf(openedNext.epoch_id), bytesOf(pending));
});

test('pending epoch DATA opens verify-before-mutate and promotes only after AEAD success', async () => {
  const p = await liveDualEpoch();
  const active0 = p.init.s.activeEpochId()!;
  p.init.s.kick();
  const epochFrame = await p.init.s.tick(T0 + 1_000);
  assert.ok(epochFrame);
  const pending = p.init.s.pendingEpochId()!;
  const acc = await p.resp.s.ingress(epochFrame, T0 + 2_000);
  assert.equal(acc.kind, 'epoch-accepted');

  const plaintext = userMsg(77);
  const good = await p.resp.s.encodeData(plaintext, T0 + 3_000);
  const tampered = good.slice();
  tampered[tampered.length - 1] ^= 1;
  const bad = await p.init.s.ingress(tampered, T0 + 3_000);
  assert.equal(bad.kind, 'drop');
  assert.equal((bad as { reason: string }).reason, 'aead-fail');
  assert.deepEqual(bytesOf(p.init.s.activeEpochId()!), bytesOf(active0), 'AEAD failure mutated active epoch');
  assert.deepEqual(bytesOf(p.init.s.pendingEpochId()!), bytesOf(pending), 'AEAD failure cleared pending epoch');

  const opened = asData(await p.init.s.ingress(good, T0 + 4_000));
  assert.deepEqual(bytesOf(opened.plaintext), bytesOf(plaintext));
  assert.deepEqual(bytesOf(opened.epoch_id), bytesOf(pending));
  assert.deepEqual(bytesOf(p.init.s.activeEpochId()!), bytesOf(pending));
  assert.equal(p.init.s.pendingEpochId(), null);
});

test('lora transport profile does not spuriously renew across four 6h-spaced check-ins', async () => {
  const p = await liveDualEpoch({ ...LW2_TRANSPORT_PROFILES.lora });
  for (const hours of [0, 6, 12, 18]) {
    assert.equal(await p.init.s.tick(T0 + hours * 3_600_000), null, `unexpected renewal at +${hours}h`);
  }
  assert.equal(p.init.s.pendingEpochId(), null);
});

interface DripRunResult {
  epochFrame: Uint8Array;
  pendingId: Uint8Array;
  assembled: Uint8Array;
  maxDripFrameBytes: number;
  maxAnyFrameBytes: number;
  transmittedSlices: number;
  sawGap: boolean;
  nacksApplied: number;
  repeatedOnlyDropped: boolean;
  sender: Lw2Session;
  receiver: Lw2Session;
  dripSender: EpochDripSender;
  oldActiveId: Uint8Array;
  initialTransmitted: number;
  decryptedSliceUsers: number;
}

async function runDripExchange(opts: { lossEvery?: number; firstOneWayMessages?: number } = {}): Promise<DripRunResult> {
  const p = await liveDualEpoch({ ...LW2_TRANSPORT_PROFILES.ble });
  const sender = p.init.s;
  const receiver = p.resp.s;
  const oldActiveId = sender.activeEpochId()!;
  sender.kick();
  const epochFrame = await sender.tick(T0 + 10_000);
  assert.ok(epochFrame);
  const pendingId = sender.pendingEpochId()!;
  assert.equal(epochFrame.length, 3_241);

  const dripSender = new EpochDripSender();
  const dripReceiver = new EpochDripReceiver();
  dripSender.startEpoch(pendingId, epochFrame, DEFAULT_SLICE_BYTES);
  assert.equal(dripSender.totalSlices(), 51);

  let now = T0 + 20_000;
  let outboundPackets = 0;
  let transmittedSlices = 0;
  let initialTransmitted = 0;
  let maxDripFrameBytes = 0;
  let maxAnyFrameBytes = 0;
  let sawGap = false;
  let nacksApplied = 0;
  let assembled: Uint8Array | null = null;
  let repeatedOnlyDropped = true;
  let decryptedSliceUsers = 0;
  let userIndex = 0;
  const droppedSeqs = new Set<number>();
  const transmittedSeqs = new Set<number>();

  async function deliverReceiverReply(nackPayload: DripPayload['nack'], epochAck?: Uint8Array): Promise<void> {
    const replyUser = userMsg(5_000 + userIndex);
    const replyPayload = encodeDripPayload({ userData: replyUser, ...(nackPayload ? { nack: nackPayload } : {}), ...(epochAck ? { epochAck } : {}) });
    const replyFrame = await receiver.encodeData(replyPayload, now++);
    maxAnyFrameBytes = Math.max(maxAnyFrameBytes, replyFrame.length);
    assert.ok(replyFrame.length <= 200, `reply frame ${replyFrame.length}B exceeds LoRa packet budget`);
    const opened = asData(await sender.ingress(replyFrame, now));
    const decoded = decodeDripPayload(opened.plaintext);
    assert.deepEqual(bytesOf(decoded.userData), bytesOf(replyUser));
    if (decoded.nack) nacksApplied += dripSender.applyNack(decoded.nack);
    if (decoded.epochAck) {
      const ackIngress = await sender.ingress(decoded.epochAck, now);
      assert.equal(ackIngress.kind, 'ack');
      assert.equal(dripSender.onEpochAck(pendingId), true);
    }
  }

  async function sendOneOutbound(): Promise<boolean> {
    const slice = dripSender.nextSlice();
    if (slice) {
      transmittedSlices++;
      if (transmittedSeqs.has(slice.seq) && !droppedSeqs.has(slice.seq)) repeatedOnlyDropped = false;
      transmittedSeqs.add(slice.seq);
      if (transmittedSeqs.size <= 51 && !droppedSeqs.has(slice.seq)) initialTransmitted++;
    }
    outboundPackets++;
    const user = userMsg(userIndex++);
    const payload = encodeDripPayload({ userData: user, ...(slice ? { slice } : {}) });
    const frame = await sender.encodeData(payload, now++);
    if (slice) maxDripFrameBytes = Math.max(maxDripFrameBytes, frame.length);
    maxAnyFrameBytes = Math.max(maxAnyFrameBytes, frame.length);
    assert.ok(frame.length <= 200, `DATA frame ${frame.length}B exceeds LoRa packet budget`);

    const dropped = opts.lossEvery !== undefined && outboundPackets % opts.lossEvery === 0;
    if (dropped) {
      if (slice) droppedSeqs.add(slice.seq);
      return false;
    }
    const opened = asData(await receiver.ingress(frame, now));
    if (slice) {
      assert.deepEqual(bytesOf(opened.epoch_id), bytesOf(oldActiveId), 'pre-promotion user traffic must remain on active epoch');
    }
    const decoded = decodeDripPayload(opened.plaintext);
    assert.deepEqual(bytesOf(decoded.userData), bytesOf(user));
    if (decoded.slice) {
      decryptedSliceUsers++;
      const ing = dripReceiver.ingestSlice(decoded.slice);
      assert.equal(ing.accepted, true);
      sawGap ||= ing.gapDetected;
      assembled = dripReceiver.tryAssemble(pendingId);
    }
    return true;
  }

  const oneWay = opts.firstOneWayMessages ?? 0;
  for (let i = 0; i < oneWay; i++) await sendOneOutbound();

  for (let rounds = 0; rounds < 160 && !assembled; rounds++) {
    const delivered = await sendOneOutbound();
    if (delivered) {
      const nack = dripReceiver.buildNack(pendingId);
      await deliverReceiverReply(nack ?? undefined);
    }
  }

  assert.ok(assembled, 'epoch drip did not complete');
  assert.deepEqual(bytesOf(assembled), bytesOf(epochFrame));
  assert.equal(repeatedOnlyDropped, true, 'retransmission contained a slice that was not selectively NACKed as dropped');
  return {
    epochFrame, pendingId, assembled, maxDripFrameBytes, maxAnyFrameBytes, transmittedSlices,
    sawGap, nacksApplied, repeatedOnlyDropped, sender, receiver, dripSender, oldActiveId, initialTransmitted, decryptedSliceUsers,
  };
}

async function finishAssembledEpoch(r: DripRunResult, label: string): Promise<void> {
  const acc = await r.receiver.ingress(r.assembled, T0 + 200_000);
  assert.equal(acc.kind, 'epoch-accepted');
  const ack = (acc as { ack: Uint8Array }).ack;

  // Piggyback the receiver's authenticated CTRL_SEC ACK inside a normal carrier reply.
  const replyUser = userMsg(9_000);
  const ackCarrier = encodeDripPayload({ userData: replyUser, epochAck: ack });
  const ackFrame = await r.receiver.encodeData(ackCarrier, T0 + 201_000);
  assert.ok(ackFrame.length <= 200, `${label}: ACK carrier frame ${ackFrame.length}B exceeds LoRa packet budget`);
  const openedAck = asData(await r.sender.ingress(ackFrame, T0 + 201_000));
  const decoded = decodeDripPayload(openedAck.plaintext);
  assert.deepEqual(bytesOf(decoded.userData), bytesOf(replyUser));
  assert.ok(decoded.epochAck);
  const ackIngress = await r.sender.ingress(decoded.epochAck!, T0 + 202_000);
  assert.equal(ackIngress.kind, 'ack');
  assert.equal(r.dripSender.onEpochAck(r.pendingId), true, `${label}: drip sender did not clear on ACK`);
  assert.equal(r.dripSender.isActive(), false);
  assert.deepEqual(bytesOf(r.sender.activeEpochId()!), bytesOf(r.pendingId));
  assert.equal(r.sender.pendingEpochId(), null);

  // The next sender-originated message encrypts under the NEW epoch.
  const next = userMsg(52);
  const frame = await r.sender.encodeData(encodeDripPayload({ userData: next }), T0 + 203_000);
  assert.ok(frame.length <= 200, `${label}: post-promotion frame ${frame.length}B exceeds LoRa packet budget`);
  const opened = asData(await r.receiver.ingress(frame, T0 + 203_000));
  assert.deepEqual(bytesOf(decodeDripPayload(opened.plaintext).userData), bytesOf(next));
  assert.deepEqual(bytesOf(opened.epoch_id), bytesOf(r.pendingId));
}

test('piggybacked epoch drip with 0% loss fits LoRa packets, assembles, ACKs, and promotes', async () => {
  const r = await runDripExchange();
  assert.equal(r.transmittedSlices, 51);
  assert.equal(r.decryptedSliceUsers, 51, 'every slice-carrying 40B user message must decrypt');
  assert.equal(r.sawGap, false);
  assert.equal(r.maxDripFrameBytes, 163);
  console.log(`EPOCH_DRIP_MEASURE userData=40B slice=${DEFAULT_SLICE_BYTES}B maxDripDataFrame=${r.maxDripFrameBytes}B epochFrame=${r.epochFrame.length}B slices=51`);

  await finishAssembledEpoch(r, '0% loss');
});

test('20% deterministic loss uses selective NACK retransmission under 65 total slice transmissions', async () => {
  const r = await runDripExchange({ lossEvery: 5 });
  assert.equal(r.sawGap, true, 'dropped slices must expose a receive gap');
  assert.ok(r.nacksApplied > 0, 'selective NACK must requeue missing slices');
  assert.equal(r.initialTransmitted, 51);
  assert.ok(r.transmittedSlices < 65, `transmitted ${r.transmittedSlices} slices — too close to whole-epoch resend`);
  assert.ok(r.transmittedSlices > 51, 'lossy run should require retransmission');
  await finishAssembledEpoch(r, '20% loss');
  console.log(`EPOCH_DRIP_LOSS_MEASURE transmittedSlices=${r.transmittedSlices} retransmitted=${r.transmittedSlices - 51} maxDripDataFrame=${r.maxDripFrameBytes}B`);
});

test('one-way traffic decrypts on active epoch and later selective NACK completes the drip', async () => {
  const p = await liveDualEpoch({ ...LW2_TRANSPORT_PROFILES.ble });
  const sender = p.init.s;
  const receiver = p.resp.s;
  const oldActive = sender.activeEpochId()!;
  sender.kick();
  const epochFrame = await sender.tick(T0 + 10_000);
  assert.ok(epochFrame);
  const pendingId = sender.pendingEpochId()!;
  const dripSender = new EpochDripSender();
  const dripReceiver = new EpochDripReceiver();
  dripSender.startEpoch(pendingId, epochFrame, DEFAULT_SLICE_BYTES);

  let now = T0 + 20_000;
  let receivedOneWay = 0;
  for (let i = 0; i < 25; i++) {
    const slice = dripSender.nextSlice();
    assert.ok(slice);
    const user = userMsg(100 + i);
    const frame = await sender.encodeData(encodeDripPayload({ userData: user, slice }), now++);
    assert.ok(frame.length <= 200);
    if ((i + 1) % 5 === 0) continue; // one-way loss: no feedback yet
    const opened = asData(await receiver.ingress(frame, now));
    assert.deepEqual(bytesOf(opened.epoch_id), bytesOf(oldActive), 'one-way message moved off active epoch');
    const decoded = decodeDripPayload(opened.plaintext);
    assert.deepEqual(bytesOf(decoded.userData), bytesOf(user));
    assert.equal(dripReceiver.ingestSlice(decoded.slice!).accepted, true);
    receivedOneWay++;
  }
  assert.equal(receivedOneWay, 20);

  // The peer finally answers. Its compact selective NACK names only missing slices.
  const nack = dripReceiver.buildNack(pendingId);
  assert.ok(nack);
  assert.ok(nack!.missing.length <= 16);
  const replyUser = userMsg(500);
  const replyFrame = await receiver.encodeData(encodeDripPayload({ userData: replyUser, nack }), now++);
  const openedReply = asData(await sender.ingress(replyFrame, now));
  const decodedReply = decodeDripPayload(openedReply.plaintext);
  const requeued = dripSender.applyNack(decodedReply.nack!);
  assert.ok(requeued >= 3, `expected dropped one-way slices to requeue, got ${requeued}`);

  let assembled = dripReceiver.tryAssemble(pendingId);
  for (let round = 0; round < 120 && !assembled; round++) {
    const slice = dripSender.nextSlice();
    const user = userMsg(600 + round);
    const frame = await sender.encodeData(encodeDripPayload({ userData: user, ...(slice ? { slice } : {}) }), now++);
    const opened = asData(await receiver.ingress(frame, now));
    const decoded = decodeDripPayload(opened.plaintext);
    if (decoded.slice) {
      assert.equal(dripReceiver.ingestSlice(decoded.slice).accepted, true);
      assembled = dripReceiver.tryAssemble(pendingId);
    }
    if (!assembled) {
      const nextNack = dripReceiver.buildNack(pendingId);
      const backFrame = await receiver.encodeData(encodeDripPayload({ userData: userMsg(700 + round), ...(nextNack ? { nack: nextNack } : {}) }), now++);
      const openedBack = asData(await sender.ingress(backFrame, now));
      const back = decodeDripPayload(openedBack.plaintext);
      if (back.nack) dripSender.applyNack(back.nack);
    }
  }
  assert.ok(assembled, 'epoch did not complete after selective resync');
  assert.deepEqual(bytesOf(assembled!), bytesOf(epochFrame));
});

test('drip codec round-trips compound payloads and fail-closed malformed/truncated input', () => {
  const epochId = nobleRand(8);
  const payload: DripPayload = {
    userData: userMsg(42),
    slice: { epochId, seq: 2, total: 7, data: nobleRand(64) },
    nack: { epochId, receivedCount: 3, total: 7, missing: [0, 4, 6] },
    epochAck: nobleRand(72),
  };
  const encoded = encodeDripPayload(payload);
  const decoded = decodeDripPayload(encoded);
  assert.deepEqual(bytesOf(decoded.userData), bytesOf(payload.userData));
  assert.deepEqual(decoded.slice!.seq, 2);
  assert.deepEqual(decoded.nack!.missing, [0, 4, 6]);
  assert.deepEqual(bytesOf(decoded.epochAck!), bytesOf(payload.epochAck!));

  assert.throws(() => decodeDripPayload(encoded.slice(0, encoded.length - 1)), /truncated/);
  assert.throws(() => decodeDripPayload(new Uint8Array([0x08, 0, 0])), /unknown drip flags/);
  assert.throws(() => decodeDripPayload(concatBytes(encoded, new Uint8Array([0]))), /trailing bytes/);
});

test('drip receiver fail-closed bounds, inconsistency, oversize, and duplicate idempotency', () => {
  const epochId = nobleRand(8);
  const rx = new EpochDripReceiver();
  const badEpoch: EpochSlice = { epochId: nobleRand(7), seq: 0, total: 1, data: nobleRand(1) };
  assert.equal(rx.ingestSlice(badEpoch).accepted, false);
  assert.equal(rx.ingestSlice({ epochId, seq: 1, total: 1, data: nobleRand(1) }).accepted, false);
  assert.equal(rx.ingestSlice({ epochId, seq: 0, total: 0, data: nobleRand(1) }).accepted, false);
  assert.equal(rx.ingestSlice({ epochId, seq: 0, total: 2, data: new Uint8Array(0) }).accepted, false);

  const first: EpochSlice = { epochId, seq: 0, total: 2, data: nobleRand(10) };
  const a1 = rx.ingestSlice(first);
  assert.equal(a1.accepted, true);
  assert.equal(a1.receivedCount, 1);
  const dup = rx.ingestSlice(first);
  assert.equal(dup.accepted, true);
  assert.equal(dup.receivedCount, 1, 'duplicate seq must be idempotent');
  assert.equal(rx.ingestSlice({ epochId, seq: 1, total: 3, data: nobleRand(1) }).accepted, false, 'inconsistent total');

  const overId = nobleRand(8);
  assert.equal(rx.ingestSlice({ epochId: overId, seq: 0, total: 2, data: nobleRand(10_000) }).accepted, true);
  assert.equal(rx.ingestSlice({ epochId: overId, seq: 1, total: 2, data: nobleRand(MAX_DRIP_EPOCH_BYTES - 10_000 + 1) }).accepted, false, 'oversized assembled epoch admitted');

  const tx = new EpochDripSender();
  assert.throws(() => tx.startEpoch(overId, nobleRand(MAX_DRIP_EPOCH_BYTES + 1)), /exceeds drip cap/);

  tx.startEpoch(epochId, nobleRand(8), 4); // two slices
  assert.equal(tx.nextSlice()!.seq, 0);
  assert.equal(tx.applyNack({ epochId: nobleRand(8), receivedCount: 0, total: 2, missing: [1] }), 0, 'wrong epoch id requeued');
  assert.equal(tx.applyNack({ epochId, receivedCount: 0, total: 3, missing: [1] }), 0, 'inconsistent total requeued');
  assert.equal(tx.applyNack({ epochId, receivedCount: 0, total: 2, missing: [0, 0, 99, -1] }), 1, 'only the valid missing seq may requeue');
  assert.equal(tx.applyNack({ epochId, receivedCount: 0, total: 2, missing: [0] }), 0, 'already queued seq must not duplicate');
  assert.equal(tx.applyNack({ epochId, receivedCount: 0, total: 2, missing: [1] }), 0, 'still-queued normal seq must not duplicate');
  assert.equal(tx.nextSlice()!.seq, 0, 'NACKed missing slice is prioritized');
  assert.equal(tx.onEpochAck(nobleRand(8)), false);
  assert.equal(tx.onEpochAck(epochId), true);
  assert.equal(tx.isActive(), false);
});
