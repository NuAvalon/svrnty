import { test } from 'vitest';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
if (!globalThis.crypto) (globalThis as { crypto?: unknown }).crypto = webcrypto;
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes, randomBytes as nobleRand } from '@noble/hashes/utils.js';
import { Lw2Session, pocCrypto, type Lw2Card, type Lw2EpochCfg, type Lw2SessionSnapshot } from './lw2-session';
import { encodeFrame, LW2_VERSION, Lw2Type } from './lw2-frame';
import { EpochDripReceiver, EpochDripSender, encodeDripPayload, decodeDripPayload } from './epoch-drip';

const SECRET = sha256(new TextEncoder().encode('lw2-security-review-test-secret'));
const TE = new TextEncoder();
const T0 = 1_700_000_000_000;

function hexOf(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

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

function cardSnapshot(card: Lw2Card) {
  return {
    fromFpHex: hexOf(card.fromFp),
    signPkHex: hexOf(card.signPk),
    encPkHex: hexOf(card.encPk),
    kemPkHex: hexOf(card.kemPk),
    sigPkHex: hexOf(card.sigPk),
    cardSig: { ed25519Hex: hexOf(card.cardSig.ed25519), mldsaHex: hexOf(card.cardSig.mldsa) },
  };
}

async function livePair(cfg: Partial<Lw2EpochCfg> = {}) {
  const cardA = makeCard();
  const cardB = makeCard();
  const a = new Lw2Session(cardA.card.fromFp, pocCrypto(SECRET), { dualEpoch: true, ...cfg }, cardA.card);
  const b = new Lw2Session(cardB.card.fromFp, pocCrypto(SECRET), { dualEpoch: true, ...cfg }, cardB.card);
  const rA = await a.ingress(cardB.frame, T0);
  const rB = await b.ingress(cardA.frame, T0);
  const lowIsA = Lw2Session.fpCompare(cardA.card.fromFp, cardB.card.fromFp) < 0;
  const init = lowIsA ? { s: a, r: rA } : { s: b, r: rB };
  const resp = lowIsA ? { s: b, r: rB } : { s: a, r: rA };
  assert.equal(init.r.kind, 'card-bound');
  const epochFrame = (init.r as { kind: 'card-bound'; maybeEpoch: Uint8Array }).maybeEpoch;
  assert.ok(epochFrame);
  const acc = await resp.s.ingress(epochFrame, T0);
  assert.equal(acc.kind, 'epoch-accepted');
  const ack = await init.s.ingress((acc as { ack: Uint8Array }).ack, T0);
  assert.equal(ack.kind, 'ack');
  return { init, resp };
}

function expectRestoreRefused(state: unknown): void {
  const restored = Lw2Session.tryRestore(state, pocCrypto(SECRET));
  assert.equal(restored.ok, false, 'unsafe snapshot restored');
  assert.throws(() => Lw2Session.fromState(state, pocCrypto(SECRET)), /invalid session snapshot/);
}

function epochIdForIndex(i: number): Uint8Array {
  const out = new Uint8Array(8);
  out[6] = Math.floor((i + 1) / 256);
  out[7] = (i + 1) % 256;
  return out;
}

test('glare replay of losing epoch remains duplicate after rotation interval', async () => {
  const p = await livePair({ deltaTms: 60_000, nackCooldownMs: 0 });
  const rotateAt = T0 + 10_000;
  p.init.s.kick();
  p.resp.s.kick();
  const winningFrame = await p.init.s.tick(rotateAt);
  const losingFrame = await p.resp.s.tick(rotateAt);
  assert.ok(winningFrame);
  assert.ok(losingFrame);

  const accepted = await p.resp.s.ingress(winningFrame, rotateAt + 1);
  assert.equal(accepted.kind, 'epoch-accepted');
  assert.equal(p.resp.s.exportState().pendingEpoch, null);
  assert.equal(p.resp.s.exportState().lastEpochFrameBytesHex, hexOf(winningFrame));
  const glare = await p.init.s.ingress(losingFrame, rotateAt + 1);
  assert.equal(glare.kind, 'drop');
  assert.equal((glare as { reason: string }).reason, 'glare-mine-wins');
  const ackResult = await p.init.s.ingress((accepted as { ack: Uint8Array }).ack, rotateAt + 2);
  assert.equal(ackResult.kind, 'ack');
  const convergedEpoch = p.init.s.activeEpochId()!;
  assert.deepEqual(Array.from(p.resp.s.activeEpochId()!), Array.from(convergedEpoch));

  const replay = await p.init.s.ingress(losingFrame, rotateAt + 60_001);
  assert.equal(replay.kind, 'drop', 'losing glare epoch was accepted after the rotation interval');
  assert.match((replay as { reason: string }).reason, /dup-epoch/);
  assert.deepEqual(Array.from(p.init.s.activeEpochId()!), Array.from(convergedEpoch));

  const forward = await p.init.s.encodeData(TE.encode('forward-after-glare'), rotateAt + 60_002);
  const openedForward = await p.resp.s.ingress(forward, rotateAt + 60_002);
  assert.equal(openedForward.kind, 'data');
  const backward = await p.resp.s.encodeData(TE.encode('backward-after-glare'), rotateAt + 60_003);
  const openedBackward = await p.init.s.ingress(backward, rotateAt + 60_003);
  assert.equal(openedBackward.kind, 'data');
});

test('snapshot restore refuses foreign and internally inconsistent peer cards', async () => {
  const p = await livePair();
  const base = clone(p.init.s.exportState());
  assert.equal(Lw2Session.tryRestore(clone(base), pocCrypto(SECRET)).ok, true, 'valid snapshot must restore');
  assert.ok(base.peerCard);

  const foreign = makeCard().card;
  expectRestoreRefused({ ...base, peerCard: cardSnapshot(foreign) });
  expectRestoreRefused({
    ...base,
    peerCard: { ...base.peerCard, signPkHex: hexOf(foreign.signPk) },
  });
});

test('snapshot restore refuses unsafe configuration values', async () => {
  const p = await livePair();
  const base = clone(p.init.s.exportState());
  const cases = [
    { ...base.cfg, maxSkip: 1e9 },
    { ...base.cfg, maxSkip: 0 },
    { ...base.cfg, deltaTms: 0 },
    { ...base.cfg, maxMsgs: 0 },
  ];
  for (const cfg of cases) expectRestoreRefused({ ...base, cfg });
});

test('snapshot restore refuses out-of-range counters and malformed epoch memory', async () => {
  const p = await livePair();
  const base = clone(p.init.s.exportState());
  assert.ok(base.epoch);
  const validHex = (i: number) => i.toString(16).padStart(16, '0');
  const cases: Lw2SessionSnapshot[] = [
    { ...base, attachLeft: base.cfg.kResend + 1 },
    { ...base, attachLeft: -1 },
    { ...base, cardServesLeft: base.cfg.cardServeBudget + 1 },
    { ...base, epoch: { ...base.epoch!, msgs: base.cfg.maxMsgs + 1 } },
    { ...base, seenEpochIds: ['not-hex'] },
    { ...base, seenEpochIds: ['ABCDEF0123456789'] },
    { ...base, seenEpochIds: Array.from({ length: 17 }, (_, i) => validHex(i)) },
  ];
  for (const state of cases) expectRestoreRefused(state);
});

test('snapshot restore refuses successor slots when dual epoch is disabled', async () => {
  const p = await livePair();
  const base = clone(p.init.s.exportState());
  assert.ok(base.epoch);
  const cfg = { ...base.cfg, dualEpoch: false };
  expectRestoreRefused({ ...base, cfg, pendingEpoch: { ...base.epoch! } });
  expectRestoreRefused({ ...base, cfg, previousEpoch: { ...base.epoch! } });
});

test('previous epoch opens at grace cap and is expired one millisecond later', async () => {
  const graceMs = 5_000;
  const p = await livePair({ deltaTms: graceMs, nackCooldownMs: 0 });
  const sender = p.init.s;
  const receiver = p.resp.s;
  const oldEpoch = sender.activeEpochId()!;
  sender.kick();
  const epochFrame = await sender.tick(T0 + 10_000);
  assert.ok(epochFrame);
  const acceptedAt = T0 + 20_000;
  const acc = await receiver.ingress(epochFrame, acceptedAt);
  assert.equal(acc.kind, 'epoch-accepted');
  assert.deepEqual(Array.from(receiver.previousEpochId()!), Array.from(oldEpoch));

  const withinFrame = await sender.encodeData(TE.encode('within-grace'), acceptedAt);
  const lateFrame = await sender.encodeData(TE.encode('after-grace'), acceptedAt);
  const within = await receiver.ingress(withinFrame, acceptedAt + graceMs);
  assert.equal(within.kind, 'data', 'old-epoch DATA must open at the inclusive grace boundary');
  assert.deepEqual(Array.from(receiver.previousEpochId()!), Array.from(oldEpoch));

  const late = await receiver.ingress(lateFrame, acceptedAt + graceMs + 1);
  assert.equal(late.kind, 'drop', 'old-epoch DATA opened after the grace cap');
  assert.equal((late as { reason: string }).reason, 'previous-epoch-expired');
  assert.equal(receiver.previousEpochId(), null, 'expired previous epoch remains installed');
});

test('drip receiver bounds concurrent incomplete buffers and completed epoch memory', () => {
  const rx = new EpochDripReceiver();
  for (let i = 0; i < 12; i++) {
    const result = rx.ingestSlice({ epochId: epochIdForIndex(i), seq: 0, total: 2, data: nobleRand(4) });
    assert.equal(result.accepted, true);
  }
  assert.ok(rx.exportState().buffers.length <= 8, 'incomplete drip buffers are unbounded');

  const completeRx = new EpochDripReceiver();
  const firstId = epochIdForIndex(100);
  const lastId = epochIdForIndex(139);
  for (let i = 100; i < 140; i++) {
    const epochId = epochIdForIndex(i);
    assert.equal(completeRx.ingestSlice({ epochId, seq: 0, total: 1, data: nobleRand(4) }).complete, true);
    assert.ok(completeRx.tryAssemble(epochId));
  }
  const completed = completeRx.exportState().completed;
  assert.ok(completed.length <= 32, 'completed drip memory is unbounded');
  assert.equal(completed.includes(hexOf(firstId)), false, 'oldest completed entry was not evicted first');
  assert.equal(completed.includes(hexOf(lastId)), true, 'newest completed entry missing');
});

test('drip control bytes are acted on only after authenticated DATA opens', async () => {
  const p = await livePair({ nackCooldownMs: 0 });
  const sender = p.init.s;
  const receiver = p.resp.s;
  const tx = new EpochDripSender();
  const rx = new EpochDripReceiver();
  const dripEpoch = epochIdForIndex(200);
  tx.startEpoch(dripEpoch, nobleRand(80), 16);
  const slice = tx.nextSlice()!;
  const payload = encodeDripPayload({
    userData: TE.encode('authenticated-carrier'),
    slice,
    nack: { epochId: dripEpoch, receivedCount: 0, total: slice.total, missing: [0] },
    epochAck: nobleRand(24),
  });
  const beforeTx = JSON.stringify(tx.exportState());
  const beforeRx = JSON.stringify(rx.exportState());

  const frame = await sender.encodeData(payload, T0 + 40_000);
  const tampered = frame.slice();
  tampered[tampered.length - 1] ^= 1;
  const tamperResult = await receiver.ingress(tampered, T0 + 40_001);
  assert.equal(tamperResult.kind, 'drop');
  assert.equal((tamperResult as { reason: string }).reason, 'aead-fail');
  assert.equal(JSON.stringify(tx.exportState()), beforeTx, 'tampered ciphertext mutated drip sender state');
  assert.equal(JSON.stringify(rx.exportState()), beforeRx, 'tampered ciphertext mutated drip receiver state');

  const direct = await receiver.ingress(payload, T0 + 40_002);
  assert.equal(direct.kind, 'drop', 'unauthenticated drip bytes were accepted as a session frame');
  assert.equal(JSON.stringify(tx.exportState()), beforeTx, 'unauthenticated bytes mutated drip sender state');
  assert.equal(JSON.stringify(rx.exportState()), beforeRx, 'unauthenticated bytes mutated drip receiver state');

  const opened = await receiver.ingress(frame, T0 + 40_003);
  assert.equal(opened.kind, 'data');
  const decoded = decodeDripPayload((opened as { plaintext: Uint8Array }).plaintext);
  assert.ok(decoded.slice);
  assert.ok(decoded.nack);
  assert.ok(decoded.epochAck);
  assert.equal(rx.ingestSlice(decoded.slice!).accepted, true);
  assert.ok(tx.applyNack(decoded.nack!) > 0);
  assert.notEqual(JSON.stringify(rx.exportState()), beforeRx, 'authenticated slice did not mutate receiver state');
  assert.notEqual(JSON.stringify(tx.exportState()), beforeTx, 'authenticated NACK did not mutate sender state');
});
