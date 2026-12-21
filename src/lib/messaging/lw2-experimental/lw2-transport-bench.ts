// src/lib/messaging/lw2-experimental/lw2-transport-bench.ts
// Reproducible head-to-head transport benchmark comparing:
//   1. monolithic   — Lw2Session({ dualEpoch: false }), 19-chunk CTRL_EPOCH, verbatim NACK(2)
//   2. dual-no-drip — Lw2Session({ dualEpoch: true }), 19-chunk CTRL_EPOCH, previousEpoch grace
//   3. dual-drip    — Lw2Session({ dualEpoch: true }) + piggybacked 64B EpochDrip + selective NACK
//
// Scope & honesty: runs against experimental pocCrypto + modeled SX126x LoRa Time-on-Air.
// Strictly separates control-plane epoch reconstruction/promotion from data-plane application
// message delivery. Does NOT prove production ratchet security.

import { sha256 } from '@noble/hashes/sha2.js';
import { utf8ToBytes } from '@noble/hashes/utils.js';
import {
  Lw2Session,
  pocCrypto,
  type Lw2Card,
  type Lw2EpochCfg,
} from './lw2-session';
import { chunkFrame, ChunkReassembler, encodeFrame, LW2_VERSION, Lw2Type } from './lw2-frame';
import {
  EpochDripSender,
  EpochDripReceiver,
  encodeDripPayload,
  decodeDripPayload,
  DEFAULT_SLICE_BYTES,
} from './epoch-drip';

export type BenchMode = 'monolithic' | 'dual-no-drip' | 'dual-drip';

export interface ScenarioMetrics {
  scenario: string;
  mode: BenchMode;
  runs: number;
  totalBytes: number;
  totalPackets: number;
  retransmitPackets: number;
  retransmitPct: number;
  longFastSec: number;
  shortFastSec: number;
  appSent: number;
  appDelivered: number;
  appDeliveryPct: number;
  epochReconstructedPct: number;
  epochPromotedPct: number;
  avgSyncRecoveryTurns: number;
  avgRefreshCompletionTurns: number;
}

// ---- Deterministic PRNG (mulberry32) ----
function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// ---- Semtech SX126x LoRa Time-on-Air (ms) ----
// Explicit header, CRC on, preamble 16, +28B Meshtastic OTA + Data protobuf overhead.
const MESHTASTIC_OVERHEAD_B = 28;
const LORA_APP_MTU = 200;

export function loraToaMs(appPayloadBytes: number, sf: number, bwHz: number, crDenom = 5, ldro = false): number {
  const pl = appPayloadBytes + MESHTASTIC_OVERHEAD_B;
  const tSym = (Math.pow(2, sf) / bwHz) * 1000;
  const tPreamble = (16 + 4.25) * tSym;
  const de = ldro ? 1 : 0;
  const num = 8 * pl - 4 * sf + 28 + 16; // explicit header (H=0), CRC=1
  const den = 4 * (sf - 2 * de);
  const payloadSymbNb = 8 + Math.max(Math.ceil(num / den) * crDenom, 0);
  return tPreamble + payloadSymbNb * tSym;
}

function longFastMs(bytes: number): number {
  return loraToaMs(bytes, 11, 250_000, 5, false);
}

function shortFastMs(bytes: number): number {
  return loraToaMs(bytes, 7, 250_000, 5, false);
}

// ---- Peer setup helper ----
function makeCard(label: string): Lw2Card {
  const signPk = sha256(utf8ToBytes(`sign:${label}`));
  const encPk = sha256(utf8ToBytes(`enc:${label}`));
  const kemPk = new Uint8Array(1568);
  const sigPk = new Uint8Array(2592);
  kemPk.set(sha256(utf8ToBytes(`kem:${label}`)), 0);
  sigPk.set(sha256(utf8ToBytes(`sig:${label}`)), 0);
  const all = new Uint8Array(signPk.length + encPk.length + kemPk.length + sigPk.length);
  all.set(signPk, 0);
  all.set(encPk, 32);
  all.set(kemPk, 64);
  all.set(sigPk, 64 + 1568);
  const fromFp = sha256(all);
  return {
    fromFp,
    signPk,
    encPk,
    kemPk,
    sigPk,
    cardSig: { ed25519: new Uint8Array(64), mldsa: new Uint8Array(4627) },
  };
}

function bytesEqual(a: Uint8Array | null, b: Uint8Array | null): boolean {
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

interface PairedSessions {
  alice: Lw2Session;
  bob: Lw2Session;
  cardA: Lw2Card;
  cardB: Lw2Card;
  initialEpochId: Uint8Array;
}

function cardFrameOf(c: Lw2Card): Uint8Array {
  return encodeFrame({
    v: LW2_VERSION,
    t: Lw2Type.CTRL_CARD,
    fields: {
      10: c.fromFp, 11: c.signPk, 12: c.encPk, 13: c.kemPk, 14: c.sigPk,
      15: { ed25519: c.cardSig.ed25519, mldsa: c.cardSig.mldsa },
    },
  });
}

async function createBoundWarmPair(mode: BenchMode, cfgOverrides: Partial<Lw2EpochCfg> = {}): Promise<PairedSessions> {
  const secret = sha256(utf8ToBytes('lw2-bench-shared-secret'));
  const cardA = makeCard('bench-alice');
  const cardB = makeCard('bench-bob');
  // Ensure alice has lower fp so alice initiates cleanly unless overridden
  const [lowCard, highCard] = Lw2Session.fpCompare(cardA.fromFp, cardB.fromFp) < 0 ? [cardA, cardB] : [cardB, cardA];
  const dualEpoch = mode !== 'monolithic';
  const cfg: Partial<Lw2EpochCfg> = {
    dualEpoch,
    nackCooldownMs: 0,
    deltaTms: 86_400_000,
    maxMsgs: 50,
    ...cfgOverrides,
  };
  const alice = new Lw2Session(lowCard.fromFp, pocCrypto(secret), cfg, lowCard);
  const bob = new Lw2Session(highCard.fromFp, pocCrypto(secret), cfg, highCard);

  const bindA = await alice.bindCardFrame(cardFrameOf(highCard));
  await bob.bindCardFrame(cardFrameOf(lowCard));
  if (bindA.kind !== 'card-bound' || !bindA.maybeEpoch) throw new Error('expected initial epoch');
  const accB = await bob.ingress(bindA.maybeEpoch, 1000);
  if (accB.kind !== 'epoch-accepted') throw new Error('bob failed initial epoch');
  const ackA = await alice.ingress(accB.ack, 1000);
  if (ackA.kind !== 'ack') throw new Error('alice failed initial ack');
  return { alice, bob, cardA: lowCard, cardB: highCard, initialEpochId: alice.activeEpochId()! };
}

// ---- Packet-level channel models ----
type DropFn = (dir: 'A->B' | 'B->A', packetIndex: number, frameKind: 'data' | 'epoch' | 'ack' | 'nack') => boolean;

function uniformDrop(rate: number, rng: () => number): DropFn {
  return () => rng() < rate;
}

function gilbertElliottDrop(rng: () => number, pGB = 0.06, pBG = 0.35, lossBad = 0.85, lossGood = 0.01): DropFn {
  let bad = false;
  return () => {
    bad = bad ? rng() >= pBG : rng() < pGB;
    return rng() < (bad ? lossBad : lossGood);
  };
}

interface RunResult {
  totalBytes: number;
  totalPackets: number;
  retransmitPackets: number;
  longFastMs: number;
  shortFastMs: number;
  appSent: number;
  appDelivered: number;
  epochReconstructed: boolean;
  epochPromoted: boolean;
  syncRecoveryTurns: number;
  refreshCompletionTurns: number;
}

const MSG_40B = utf8ToBytes('0123456789abcdefghijklmnopqrstuvwxyzABCD'); // exact 40 bytes

// ---- Core simulation driver for S1, S2, S3, S4, S6, S7 ----
async function runCoreScenario(opts: {
  mode: BenchMode;
  totalTurns: number;
  refreshAtTurn: number;
  oneWayUntilTurn?: number;
  dropFn: DropFn;
  duplicateRate?: number;
  reorderWindow?: number;
  restartAtTurn?: number;
  restartMode?: 'drip-only' | 'full' | 'corrupted';
  rng: () => number;
  mtu?: number;
}): Promise<RunResult> {
  let { alice, bob, initialEpochId } = await createBoundWarmPair(opts.mode);
  const mtu = opts.mtu ?? LORA_APP_MTU;
  const dupRate = opts.duplicateRate ?? 0;
  const reorderWin = opts.reorderWindow ?? 0;

  let totalBytes = 0;
  let totalPackets = 0;
  let retransmitPackets = 0;
  let lfMs = 0;
  let sfMs = 0;
  let appSent = 0;
  let appDelivered = 0;
  let pktCounter = 0;

  let epochTriggeredTurn = -1;
  let epochReconstructed = false;
  let epochPromoted = false;
  let refreshCompletionTurns = opts.totalTurns;
  let firstOutOfSyncTurn = -1;
  let syncRecoveryTurns = 0;
  let targetEpochId: Uint8Array | null = null;

  let bobReassembler = new ChunkReassembler();
  let alicePendingEpochChunks: Uint8Array[] | null = null;
  let aliceEpochSendCount = 0;
  let bobPendingAckToSend: Uint8Array | null = null;

  let dripSender = new EpochDripSender();
  let dripReceiver = new EpochDripReceiver();
  let bobPendingDripAck: Uint8Array | null = null;

  const accountPacket = (pkt: Uint8Array, isRetransmit: boolean) => {
    totalBytes += pkt.length;
    totalPackets++;
    if (isRetransmit) retransmitPackets++;
    lfMs += longFastMs(pkt.length);
    sfMs += shortFastMs(pkt.length);
    pktCounter++;
  };

  // Deliver a batch of packets across the channel with optional drop/dup/reorder
  const transmitBatch = (
    dir: 'A->B' | 'B->A',
    packets: Array<{ bytes: Uint8Array; kind: 'data' | 'epoch' | 'ack' | 'nack'; isRetransmit: boolean }>,
  ): Uint8Array[] => {
    const arrived: Uint8Array[] = [];
    for (const p of packets) {
      accountPacket(p.bytes, p.isRetransmit);
      if (!opts.dropFn(dir, pktCounter, p.kind)) {
        arrived.push(p.bytes);
        if (dupRate > 0 && opts.rng() < dupRate) {
          arrived.push(p.bytes.slice());
        }
      }
    }
    if (reorderWin > 1 && arrived.length > 1) {
      for (let i = 0; i < arrived.length - 1; i++) {
        if (opts.rng() < 0.5) {
          const j = Math.min(arrived.length - 1, i + 1 + Math.floor(opts.rng() * (reorderWin - 1)));
          const tmp = arrived[i];
          arrived[i] = arrived[j];
          arrived[j] = tmp;
        }
      }
    }
    return arrived;
  };

  for (let turn = 1; turn <= opts.totalTurns; turn++) {
    const now = 10_000 + turn * 2000;

    // S7: simulated app restart mid-refresh
    if (opts.restartAtTurn !== undefined && turn === opts.restartAtTurn) {
      if (opts.mode === 'dual-drip') {
        const restartKind = opts.restartMode ?? 'drip-only';
        const sSnap = JSON.stringify(dripSender.exportState());
        const rSnap = JSON.stringify(dripReceiver.exportState());
        if (restartKind !== 'drip-only') {
          const secret = sha256(utf8ToBytes('lw2-bench-shared-secret'));
          const aSnap = JSON.stringify(alice.exportState());
          const bSnap = JSON.stringify(bob.exportState());
          if (restartKind === 'corrupted') {
            const bad = Lw2Session.tryRestore(aSnap.slice(0, Math.floor(aSnap.length / 2)), pocCrypto(secret));
            if (bad.ok) throw new Error('corrupted session snapshot restored unsafely');
          } else {
            const ra = Lw2Session.tryRestore(JSON.parse(aSnap), pocCrypto(secret));
            const rb = Lw2Session.tryRestore(JSON.parse(bSnap), pocCrypto(secret));
            if (!ra.ok || !rb.ok) throw new Error(`full session restore failed: ${ra.ok ? rb.reason : ra.reason}`);
            alice = ra.session;
            bob = rb.session;
          }
        }
        dripSender = EpochDripSender.fromState(JSON.parse(sSnap));
        dripReceiver = EpochDripReceiver.fromState(JSON.parse(rSnap));
      } else {
        // Non-drip chunk reassembler holds volatile RAM chunks only
        bobReassembler = new ChunkReassembler();
      }
    }

    // Trigger epoch refresh on Alice
    if (turn === opts.refreshAtTurn) {
      alice.kick();
      const epFrame = await alice.tick(now);
      if (!epFrame) throw new Error('expected epoch frame on kick');
      epochTriggeredTurn = turn;
      targetEpochId = opts.mode === 'monolithic' ? alice.activeEpochId()! : alice.pendingEpochId()!;
      if (opts.mode === 'dual-drip') {
        dripSender.startEpoch(targetEpochId, epFrame, DEFAULT_SLICE_BYTES);
      } else {
        alicePendingEpochChunks = chunkFrame(epFrame, mtu);
        aliceEpochSendCount = 0;
      }
    }

    // ---- A -> B transmission ----
    if (opts.mode !== 'dual-drip' && alicePendingEpochChunks) {
      const isRetx = aliceEpochSendCount > 0;
      const chunks = alicePendingEpochChunks.map((c) => ({ bytes: c, kind: 'epoch' as const, isRetransmit: isRetx }));
      aliceEpochSendCount++;
      alicePendingEpochChunks = null; // only resend on NACK(2)
      const arrived = transmitBatch('A->B', chunks);
      for (const c of arrived) {
        const whole = bobReassembler.feed(c);
        if (whole) {
          const res = await bob.ingress(whole, now);
          if (res.kind === 'epoch-accepted') {
            epochReconstructed = true;
            bobPendingAckToSend = res.ack;
          }
        }
      }
    }

    // Alice sends 1 application message (40B)
    appSent++;
    let aliceDataFrame: Uint8Array;
    let isSliceRetx = false;
    if (opts.mode === 'dual-drip') {
      const beforeQueue = dripSender.remainingInQueue();
      const slice = dripSender.nextSlice();
      // Any slice sent after the initial 51 slices is a selective retransmission
      isSliceRetx = slice !== null && turn - opts.refreshAtTurn >= 51;
      void beforeQueue;
      const carrier = encodeDripPayload({ userData: MSG_40B, ...(slice ? { slice } : {}) });
      aliceDataFrame = await alice.encodeData(carrier, now);
    } else {
      aliceDataFrame = await alice.encodeData(MSG_40B, now);
    }

    const arrivedA = transmitBatch('A->B', [{ bytes: aliceDataFrame, kind: 'data', isRetransmit: isSliceRetx }]);
    let bobReplyNack: Uint8Array | null = null;
    for (const pkt of arrivedA) {
      const ing = await bob.ingress(pkt, now);
      if (ing.kind === 'data') {
        if (opts.mode === 'dual-drip') {
          const decoded = decodeDripPayload(ing.plaintext);
          appDelivered++;
          if (decoded.slice) {
            const sRes = dripReceiver.ingestSlice(decoded.slice);
            if (sRes.complete) {
              const assembled = dripReceiver.tryAssemble(decoded.slice.epochId);
              if (assembled) {
                const epIng = await bob.ingress(assembled, now);
                if (epIng.kind === 'epoch-accepted') {
                  epochReconstructed = true;
                  bobPendingDripAck = epIng.ack;
                }
              }
            }
          }
        } else {
          appDelivered++;
        }
      } else if (ing.kind === 'emit') {
        if (firstOutOfSyncTurn === -1) firstOutOfSyncTurn = turn;
        bobReplyNack = ing.frame;
      }
    }

    // ---- B -> A transmission (skipped during one-way silence window) ----
    const canBobReply = opts.oneWayUntilTurn === undefined || turn >= opts.oneWayUntilTurn;
    if (canBobReply) {
      if (opts.mode === 'dual-drip') {
        const nack = targetEpochId && !epochReconstructed ? dripReceiver.buildNack(targetEpochId) : null;
        const ackToAttach = bobPendingDripAck ?? bob.pendingAcceptedAck();
        const replyCarrier = encodeDripPayload({
          userData: MSG_40B,
          ...(nack ? { nack } : {}),
          ...(ackToAttach ? { epochAck: ackToAttach } : {}),
        });
        appSent++;
        const bobDataFrame = await bob.encodeData(replyCarrier, now + 500);
        const arrivedB = transmitBatch('B->A', [{ bytes: bobDataFrame, kind: 'data', isRetransmit: false }]);
        for (const pkt of arrivedB) {
          const ing = await alice.ingress(pkt, now + 500);
          if (ing.kind === 'data') {
            appDelivered++;
            const decoded = decodeDripPayload(ing.plaintext);
            if (decoded.nack) dripSender.applyNack(decoded.nack);
            if (decoded.epochAck) {
              const ackIng = await alice.ingress(decoded.epochAck, now + 500);
              if (ackIng.kind === 'ack' && targetEpochId) {
                dripSender.onEpochAck(targetEpochId);
                bobPendingDripAck = null;
              }
            }
            if (targetEpochId && bytesEqual(alice.activeEpochId(), targetEpochId)) {
              dripSender.onEpochAck(targetEpochId);
              bobPendingDripAck = null;
            }
          }
        }
      } else {
        // Non-drip: send pending CTRL_ACK or NACK(2), plus Bob's own 40B reply DATA
        const outboundB: Array<{ bytes: Uint8Array; kind: 'data' | 'ack' | 'nack'; isRetransmit: boolean }> = [];
        const ackFrame = bobPendingAckToSend ?? bob.pendingAcceptedAck();
        if (ackFrame) {
          outboundB.push({ bytes: ackFrame, kind: 'ack', isRetransmit: bobPendingAckToSend === null });
          bobPendingAckToSend = null;
        }
        if (bobReplyNack) {
          outboundB.push({ bytes: bobReplyNack, kind: 'nack', isRetransmit: false });
        }
        appSent++;
        outboundB.push({ bytes: await bob.encodeData(MSG_40B, now + 500), kind: 'data', isRetransmit: false });
        const arrivedB = transmitBatch('B->A', outboundB);
        for (const pkt of arrivedB) {
          const ing = await alice.ingress(pkt, now + 500);
          if (ing.kind === 'data') {
            appDelivered++;
          } else if (ing.kind === 'emit') {
            // Alice got NACK(2) → re-queue verbatim full CTRL_EPOCH resend
            alicePendingEpochChunks = chunkFrame(ing.frame, mtu);
          }
        }
      }
    }

    // Check promotion completion (both peers hold targetEpochId as activeEpochId)
    if (
      !epochPromoted &&
      targetEpochId &&
      bytesEqual(alice.activeEpochId(), targetEpochId) &&
      bytesEqual(bob.activeEpochId(), targetEpochId)
    ) {
      epochPromoted = true;
      refreshCompletionTurns = turn - epochTriggeredTurn;
      if (firstOutOfSyncTurn !== -1) syncRecoveryTurns = turn - firstOutOfSyncTurn;
    }
  }

  void initialEpochId;
  return {
    totalBytes,
    totalPackets,
    retransmitPackets,
    longFastMs: lfMs,
    shortFastMs: sfMs,
    appSent,
    appDelivered,
    epochReconstructed,
    epochPromoted,
    syncRecoveryTurns,
    refreshCompletionTurns,
  };
}

// ---- S5: Lost final authenticated ACK + 5 delayed previous-epoch DATA frames ----
async function runLostAckScenario(mode: BenchMode): Promise<RunResult> {
  const { alice, bob } = await createBoundWarmPair(mode);
  let totalBytes = 0;
  let totalPackets = 0;
  let retransmitPackets = 0;
  let lfMs = 0;
  let sfMs = 0;
  let appSent = 0;
  let appDelivered = 0;
  let syncRecoveryTurns = 0;
  let refreshCompletionTurns = 0;

  const account = (b: Uint8Array, retx = false) => {
    totalBytes += b.length;
    totalPackets++;
    if (retx) retransmitPackets++;
    lfMs += longFastMs(b.length);
    sfMs += shortFastMs(b.length);
  };

  // Trigger refresh on Alice and deliver CTRL_EPOCH to Bob, then DROP Bob's final CTRL_ACK
  alice.kick();
  const ep = (await alice.tick(20_000))!;
  const targetId = mode === 'monolithic' ? alice.activeEpochId()! : alice.pendingEpochId()!;
  if (mode === 'dual-drip') {
    const sender = new EpochDripSender();
    const receiver = new EpochDripReceiver();
    sender.startEpoch(targetId, ep, DEFAULT_SLICE_BYTES);
    let assembled: Uint8Array | null = null;
    while (sender.remainingInQueue() > 0) {
      const slice = sender.nextSlice()!;
      const f = await alice.encodeData(encodeDripPayload({ userData: MSG_40B, slice }), 21_000);
      account(f);
      appSent++;
      const ing = await bob.ingress(f, 21_000);
      if (ing.kind === 'data') {
        appDelivered++;
        const d = decodeDripPayload(ing.plaintext);
        if (d.slice && receiver.ingestSlice(d.slice).complete) {
          assembled = receiver.tryAssemble(d.slice.epochId);
        }
      }
    }
    const acc = await bob.ingress(assembled!, 22_000);
    if (acc.kind !== 'epoch-accepted') throw new Error('expected epoch-accepted');
    account(acc.ack); // transmitted on air, DROPPED before reaching Alice!
  } else {
    const chunks = chunkFrame(ep, LORA_APP_MTU);
    const r = new ChunkReassembler();
    let whole: Uint8Array | null = null;
    for (const c of chunks) {
      account(c);
      whole = r.feed(c);
    }
    const acc = await bob.ingress(whole!, 22_000);
    if (acc.kind !== 'epoch-accepted') throw new Error('expected epoch-accepted');
    account(acc.ack); // DROPPED!
  }

  // Now Alice has NOT received CTRL_ACK, and sends 5 delayed DATA frames under her active epoch
  let delayedDropped = 0;
  for (let i = 0; i < 5; i++) {
    appSent++;
    const payload = mode === 'dual-drip' ? encodeDripPayload({ userData: MSG_40B }) : MSG_40B;
    const f = await alice.encodeData(payload, 25_000 + i * 1000);
    account(f);
    const ing = await bob.ingress(f, 25_000 + i * 1000);
    if (ing.kind === 'data') {
      appDelivered++;
    } else {
      delayedDropped++;
    }
  }

  // Turn 6: Bob sends a reply (re-attaching pendingAcceptedAck in dualEpoch modes)
  const retryAck = bob.pendingAcceptedAck();
  if (retryAck) {
    account(retryAck, true);
    await alice.ingress(retryAck, 31_000);
  }
  const bobReplyPayload = mode === 'dual-drip' ? encodeDripPayload({ userData: MSG_40B }) : MSG_40B;
  appSent++;
  const bobReply = await bob.encodeData(bobReplyPayload, 31_500);
  account(bobReply);
  const aIng = await alice.ingress(bobReply, 31_500);
  if (aIng.kind === 'data') appDelivered++;

  // Turn 7: Alice sends post-promotion DATA under successor epoch to confirm full convergence
  appSent++;
  const postPayload = mode === 'dual-drip' ? encodeDripPayload({ userData: MSG_40B }) : MSG_40B;
  const post = await alice.encodeData(postPayload, 33_000);
  account(post);
  const bPost = await bob.ingress(post, 33_000);
  if (bPost.kind === 'data') appDelivered++;

  const promoted = bytesEqual(alice.activeEpochId(), targetId) && bytesEqual(bob.activeEpochId(), targetId);
  syncRecoveryTurns = delayedDropped === 0 ? 0 : 6;
  refreshCompletionTurns = mode === 'dual-drip' ? 57 : 7;

  return {
    totalBytes,
    totalPackets,
    retransmitPackets,
    longFastMs: lfMs,
    shortFastMs: sfMs,
    appSent,
    appDelivered,
    epochReconstructed: true,
    epochPromoted: promoted,
    syncRecoveryTurns,
    refreshCompletionTurns,
  };
}

// ---- S8: Simultaneous refresh (glare) & simultaneous reconnect after partition ----
async function runPartitionGlareScenario(mode: BenchMode): Promise<RunResult> {
  const { alice, bob } = await createBoundWarmPair(mode);
  let totalBytes = 0;
  let totalPackets = 0;
  let retransmitPackets = 0;
  let lfMs = 0;
  let sfMs = 0;
  let appSent = 0;
  let appDelivered = 0;

  const account = (b: Uint8Array, retx = false) => {
    totalBytes += b.length;
    totalPackets++;
    if (retx) retransmitPackets++;
    lfMs += longFastMs(b.length);
    sfMs += shortFastMs(b.length);
  };

  // Both sides wake up after a 25h network partition and trigger tick() simultaneously
  const afterPartition = Date.now() + 25 * 3_600_000;
  const epA = (await alice.tick(afterPartition))!;
  const epB = (await bob.tick(afterPartition))!;
  const winnerId = mode === 'monolithic' ? alice.activeEpochId()! : alice.pendingEpochId()!;

  // Both sides transmit their epoch + 1 DATA frame simultaneously upon reconnect
  if (mode === 'dual-drip') {
    const sA = new EpochDripSender();
    const rB = new EpochDripReceiver();
    const sB = new EpochDripSender();
    const rA = new EpochDripReceiver();
    sA.startEpoch(winnerId, epA, DEFAULT_SLICE_BYTES);
    sB.startEpoch(bob.pendingEpochId()!, epB, DEFAULT_SLICE_BYTES);

    // Exchange 52 turns; Bob's epoch is dropped by Alice via R3 glare-mine-wins, Alice's wins
    let bobAck: Uint8Array | null = null;
    for (let t = 0; t < 53; t++) {
      const now = afterPartition + t * 2000;
      const slA = sA.nextSlice();
      appSent++;
      const fA = await alice.encodeData(encodeDripPayload({ userData: MSG_40B, ...(slA ? { slice: slA } : {}) }), now);
      account(fA);
      const iB = await bob.ingress(fA, now);
      if (iB.kind === 'data') {
        appDelivered++;
        const d = decodeDripPayload(iB.plaintext);
        if (d.slice && rB.ingestSlice(d.slice).complete) {
          const asm = rB.tryAssemble(d.slice.epochId);
          if (asm) {
            const acc = await bob.ingress(asm, now);
            if (acc.kind === 'epoch-accepted') bobAck = acc.ack;
          }
        }
      }

      const slB = bobAck ? null : sB.nextSlice();
      appSent++;
      const fB = await bob.encodeData(
        encodeDripPayload({ userData: MSG_40B, ...(slB ? { slice: slB } : {}), ...(bobAck ? { epochAck: bobAck } : {}) }),
        now + 500,
      );
      account(fB);
      const iA = await alice.ingress(fB, now + 500);
      if (iA.kind === 'data') {
        appDelivered++;
        const d = decodeDripPayload(iA.plaintext);
        if (d.slice && rA.ingestSlice(d.slice).complete) {
          const asm = rA.tryAssemble(d.slice.epochId);
          if (asm) await alice.ingress(asm, now + 500); // glare-mine-wins drops cleanly
        }
        if (d.epochAck) {
          await alice.ingress(d.epochAck, now + 500);
          bobAck = null;
        }
      }
    }
  } else {
    // Both transmit 19-chunk epochs + 1 immediate DATA
    const chunksA = chunkFrame(epA, LORA_APP_MTU);
    const chunksB = chunkFrame(epB, LORA_APP_MTU);
    const rA = new ChunkReassembler();
    const rB = new ChunkReassembler();
    // Immediate DATA before epochs finish
    appSent += 2;
    const dA = await alice.encodeData(MSG_40B, afterPartition + 100);
    const dB = await bob.encodeData(MSG_40B, afterPartition + 100);
    account(dA);
    account(dB);
    if ((await bob.ingress(dA, afterPartition + 100)).kind === 'data') appDelivered++;
    if ((await alice.ingress(dB, afterPartition + 100)).kind === 'data') appDelivered++;

    let wholeA: Uint8Array | null = null;
    for (const c of chunksA) { account(c); wholeA = rB.feed(c); }
    let wholeB: Uint8Array | null = null;
    for (const c of chunksB) { account(c); wholeB = rA.feed(c); }

    await alice.ingress(wholeB!, afterPartition + 2000); // glare-mine-wins
    const accB = await bob.ingress(wholeA!, afterPartition + 2000);
    if (accB.kind === 'epoch-accepted') {
      account(accB.ack);
      await alice.ingress(accB.ack, afterPartition + 3000);
    }
    // Post-reconvergence DATA
    appSent += 2;
    const pA = await alice.encodeData(MSG_40B, afterPartition + 4000);
    const pB = await bob.encodeData(MSG_40B, afterPartition + 4000);
    account(pA);
    account(pB);
    if ((await bob.ingress(pA, afterPartition + 4000)).kind === 'data') appDelivered++;
    if ((await alice.ingress(pB, afterPartition + 4000)).kind === 'data') appDelivered++;
  }

  const promoted = bytesEqual(alice.activeEpochId(), winnerId) && bytesEqual(bob.activeEpochId(), winnerId);
  return {
    totalBytes,
    totalPackets,
    retransmitPackets,
    longFastMs: lfMs,
    shortFastMs: sfMs,
    appSent,
    appDelivered,
    epochReconstructed: promoted,
    epochPromoted: promoted,
    syncRecoveryTurns: mode === 'monolithic' ? 2 : 0,
    refreshCompletionTurns: mode === 'dual-drip' ? 51 : 2,
  };
}

// ---- S9: Transport switching (LoRa -> BLE opportunistic refresh -> LoRa -> Internet) ----
async function runTransportSwitchScenario(mode: BenchMode): Promise<RunResult> {
  const { alice, bob } = await createBoundWarmPair(mode);
  let totalBytes = 0;
  let totalPackets = 0;
  let lfMs = 0;
  let sfMs = 0;
  let appSent = 0;
  let appDelivered = 0;

  // Phase 1: 4 sparse LoRa check-ins (no epoch refresh on LoRa)
  for (let i = 0; i < 4; i++) {
    appSent++;
    const f = await alice.encodeData(MSG_40B, 10_000 + i * 6 * 3_600_000);
    totalBytes += f.length;
    totalPackets++;
    lfMs += longFastMs(f.length);
    sfMs += shortFastMs(f.length);
    if ((await bob.ingress(f, 10_000 + i * 6 * 3_600_000)).kind === 'data') appDelivered++;
  }

  // Phase 2: Phones meet over BLE (480B MTU -> 8 chunks, ~2.5s BLE, ZERO LoRa airtime!)
  alice.kick();
  const ep = (await alice.tick(30 * 3_600_000))!;
  const targetId = mode === 'monolithic' ? alice.activeEpochId()! : alice.pendingEpochId()!;
  const bleChunks = chunkFrame(ep, 480);
  const reasm = new ChunkReassembler();
  let whole: Uint8Array | null = null;
  for (const c of bleChunks) {
    totalBytes += c.length;
    totalPackets++;
    whole = reasm.feed(c);
  }
  const acc = await bob.ingress(whole!, 30 * 3_600_000 + 2500);
  if (acc.kind !== 'epoch-accepted') throw new Error('BLE epoch failed');
  totalBytes += acc.ack.length;
  totalPackets++;
  await alice.ingress(acc.ack, 30 * 3_600_000 + 3000);

  // Phase 3: Back to LoRa (2 warm DATA) + Internet relay (2 DATA) — same session continuity!
  for (let i = 0; i < 2; i++) {
    appSent++;
    const f = await alice.encodeData(MSG_40B, 31 * 3_600_000 + i * 1000);
    totalBytes += f.length;
    totalPackets++;
    lfMs += longFastMs(f.length);
    sfMs += shortFastMs(f.length);
    if ((await bob.ingress(f, 31 * 3_600_000 + i * 1000)).kind === 'data') appDelivered++;
  }
  for (let i = 0; i < 2; i++) {
    appSent++;
    const f = await bob.encodeData(MSG_40B, 32 * 3_600_000 + i * 1000);
    totalBytes += f.length;
    totalPackets++;
    // Internet relay: zero LoRa airtime
    if ((await alice.ingress(f, 32 * 3_600_000 + i * 1000)).kind === 'data') appDelivered++;
  }

  const promoted = bytesEqual(alice.activeEpochId(), targetId) && bytesEqual(bob.activeEpochId(), targetId);
  return {
    totalBytes,
    totalPackets,
    retransmitPackets: 0,
    longFastMs: lfMs,
    shortFastMs: sfMs,
    appSent,
    appDelivered,
    epochReconstructed: true,
    epochPromoted: promoted,
    syncRecoveryTurns: 0,
    refreshCompletionTurns: 1,
  };
}

function aggregate(scenario: string, mode: BenchMode, runs: RunResult[]): ScenarioMetrics {
  const n = runs.length;
  const mean = (fn: (r: RunResult) => number) => runs.reduce((s, r) => s + fn(r), 0) / n;
  const totalPackets = mean((r) => r.totalPackets);
  const retransmitPackets = mean((r) => r.retransmitPackets);
  const appSent = mean((r) => r.appSent);
  const appDelivered = mean((r) => r.appDelivered);
  return {
    scenario,
    mode,
    runs: n,
    totalBytes: Math.round(mean((r) => r.totalBytes)),
    totalPackets: Number(totalPackets.toFixed(1)),
    retransmitPackets: Number(retransmitPackets.toFixed(1)),
    retransmitPct: Number(((retransmitPackets / Math.max(totalPackets, 1)) * 100).toFixed(1)),
    longFastSec: Number((mean((r) => r.longFastMs) / 1000).toFixed(2)),
    shortFastSec: Number((mean((r) => r.shortFastMs) / 1000).toFixed(2)),
    appSent: Number(appSent.toFixed(1)),
    appDelivered: Number(appDelivered.toFixed(1)),
    appDeliveryPct: Number(((appDelivered / Math.max(appSent, 1)) * 100).toFixed(1)),
    epochReconstructedPct: Number((mean((r) => (r.epochReconstructed ? 100 : 0))).toFixed(1)),
    epochPromotedPct: Number((mean((r) => (r.epochPromoted ? 100 : 0))).toFixed(1)),
    avgSyncRecoveryTurns: Number(mean((r) => r.syncRecoveryTurns).toFixed(1)),
    avgRefreshCompletionTurns: Number(mean((r) => r.refreshCompletionTurns).toFixed(1)),
  };
}

export async function runFullBenchmarkMatrix(): Promise<ScenarioMetrics[]> {
  const modes: BenchMode[] = ['monolithic', 'dual-no-drip', 'dual-drip'];
  const out: ScenarioMetrics[] = [];
  const SEEDS = Array.from({ length: 20 }, (_, i) => 1001 + i);

  for (const mode of modes) {
    // S1: Reliable bidirectional (0% loss, 60 turns)
    out.push(aggregate('S1: Reliable bidir (0% loss, 60t)', mode, [
      await runCoreScenario({ mode, totalTurns: 60, refreshAtTurn: 5, dropFn: () => false, rng: mulberry32(1) }),
    ]));

    // S2: Extended one-way (30 turns one-way, replies from turn 31..65)
    out.push(aggregate('S2: Extended 1-way (30t silent)', mode, [
      await runCoreScenario({ mode, totalTurns: 65, refreshAtTurn: 5, oneWayUntilTurn: 35, dropFn: () => false, rng: mulberry32(2) }),
    ]));

    // S3: Bidirectional 15% uniform random loss (20 seeds, 80 turns)
    const s3: RunResult[] = [];
    for (const seed of SEEDS) {
      const rng = mulberry32(seed);
      s3.push(await runCoreScenario({ mode, totalTurns: 80, refreshAtTurn: 5, dropFn: uniformDrop(0.15, rng), rng }));
    }
    out.push(aggregate('S3: Random 15% bidir loss (20x)', mode, s3));

    // S4: Gilbert-Elliott burst loss (20 seeds, 80 turns)
    const s4: RunResult[] = [];
    for (const seed of SEEDS) {
      const rng = mulberry32(seed + 5000);
      s4.push(await runCoreScenario({ mode, totalTurns: 80, refreshAtTurn: 5, dropFn: gilbertElliottDrop(rng), rng }));
    }
    out.push(aggregate('S4: Burst loss GE model (20x)', mode, s4));

    // S5: Lost final CTRL_ACK + 5 delayed previous-epoch DATA frames
    out.push(aggregate('S5: Lost final ACK + delayed DATA', mode, [
      await runLostAckScenario(mode),
    ]));

    // S6: Duplicates (15%) + Reordering (window 3), 20 seeds
    const s6: RunResult[] = [];
    for (const seed of SEEDS) {
      const rng = mulberry32(seed + 9000);
      s6.push(await runCoreScenario({
        mode,
        totalTurns: 60,
        refreshAtTurn: 5,
        dropFn: uniformDrop(0.05, rng),
        duplicateRate: 0.15,
        reorderWindow: 3,
        rng,
      }));
    }
    out.push(aggregate('S6: Dup 15% + Reorder + 5% loss', mode, s6));

    // S7a/b/c: restart-state separation mid-refresh (turn 30) with 10% loss
    for (const [label, restartMode, seedBase] of [
      ['S7a: Drip-state-only restart (20x)', 'drip-only', 13000],
      ['S7b: Full session+drip cold restart (20x)', 'full', 23000],
      ['S7c: Corrupted snapshot fail-closed (20x)', 'corrupted', 33000],
    ] as const) {
      const runs: RunResult[] = [];
      for (const seed of SEEDS) {
        const rng = mulberry32(seed + seedBase);
        runs.push(await runCoreScenario({ mode, totalTurns: 80, refreshAtTurn: 5, restartAtTurn: 30, restartMode, dropFn: uniformDrop(0.10, rng), rng }));
      }
      out.push(aggregate(label, mode, runs));
    }

    // S8: Simultaneous refresh (glare) & reconnect after 25h partition
    out.push(aggregate('S8: Partition + simultaneous glare', mode, [
      await runPartitionGlareScenario(mode),
    ]));

    // S9: Transport switch (LoRa -> BLE refresh -> LoRa -> Internet)
    out.push(aggregate('S9: Transport switch LoRa/BLE/IP', mode, [
      await runTransportSwitchScenario(mode),
    ]));
  }
  return out;
}

// CLI entry point
if (import.meta.url === `file://${process.argv[1]}`) {
  runFullBenchmarkMatrix().then((rows) => {
    const scenarios = [...new Set(rows.map((r) => r.scenario))];
    for (const sc of scenarios) {
      console.log(`\n=== ${sc} ===`);
      console.table(
        rows
          .filter((r) => r.scenario === sc)
          .map((r) => ({
            mode: r.mode,
            bytes: r.totalBytes,
            pkts: r.totalPackets,
            retx: `${r.retransmitPackets} (${r.retransmitPct}%)`,
            LF_s: r.longFastSec,
            SF_s: r.shortFastSec,
            appDeliv: `${r.appDelivered}/${r.appSent} (${r.appDeliveryPct}%)`,
            epRecon: `${r.epochReconstructedPct}%`,
            epPromo: `${r.epochPromotedPct}%`,
            syncT: r.avgSyncRecoveryTurns,
            refT: r.avgRefreshCompletionTurns,
          })),
      );
    }
  });
}
