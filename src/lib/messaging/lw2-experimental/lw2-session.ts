// src/lib/messaging/lw2-experimental/lw2-session.ts
// LW2 session state machine — spec §3-§5, §8.5. PoC-grade: all cryptographic
// operations are delegated to an injected Lw2Crypto provider. The shipped
// provider (pocCrypto) is a LABELED stand-in for the fleet TripleRatchet —
// honest wiring lands with Autobots/Flint review, never from this module.

import { sha256 } from '@noble/hashes/sha2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { concatBytes } from '@noble/hashes/utils.js';
import { aesGcmEncrypt, aesGcmDecrypt, randomBytes } from '@/lib/crypto/kdf';
import { encodeFrame, decodeFrame, epochId, airTag, encodeDataFrameFlat, decodeDataFrameFlat, LW2_VERSION, Lw2Type, type Lw2Frame } from './lw2-frame';


function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

// ---- crypto seam (fleet-owned real impl lands separately) ----
export interface Lw2Crypto {
  seal(key: Uint8Array, nonce: Uint8Array, pt: Uint8Array, aad: Uint8Array): Promise<Uint8Array>;
  open(key: Uint8Array, nonce: Uint8Array, ct: Uint8Array, aad: Uint8Array): Promise<Uint8Array | null>;
  // Per-epoch message key, direction-scoped RELATIVE TO THE EPOCH CREATOR:
  // the creator's sends use 'init', the responder's use 'resp' — each side's
  // send key equals the other's recv key. PoC derives HKDF(secret‖epoch‖dir‖n);
  // production = fleet chain ratchet. Keys never time-derived (spec §4 g2).
  messageKey(epoch_id: Uint8Array, n: number, dir: 'init' | 'resp' | 'ctrl'): Uint8Array;
  // Card sig verification — BOTH legs required by caller; provider judges each.
  verifyCardSig(card: Lw2Card): Promise<{ ed25519: boolean; mldsa: boolean }>;
}

export function pocCrypto(sessionSecret: Uint8Array): Lw2Crypto {
  const info = new TextEncoder().encode('svrnty:lw2:poc-msgkey');
  return {
    seal: (k, nonce, pt, aad) => aesGcmEncrypt(k, nonce, pt, aad),
    open: async (k, nonce, ct, aad) => {
      try {
        return await aesGcmDecrypt(k, nonce, ct, aad);
      } catch {
        return null; // AEAD fail closed — never throw across the boundary
      }
    },
    messageKey: (epoch_id, n, dir) => {
      const nB = new Uint8Array(4);
      new DataView(nB.buffer).setUint32(0, n);
      return hkdf(sha256, sessionSecret, concatBytes(epoch_id, new TextEncoder().encode(dir), nB), info, 32);
    },
    verifyCardSig: async (card) => ({
      // PoC: legs judged present-and-well-formed; real sign/verify wiring is
      // Autobots' (roll-frame.ts digest-sig pattern). Length checks only.
      ed25519: card.cardSig.ed25519.length === 64 || card.cardSig.ed25519.length >= 32,
      mldsa: card.cardSig.mldsa.length === 4627,
    }),
  };
}

// ---- card ----
export interface Lw2Card {
  fromFp: Uint8Array;
  signPk: Uint8Array;
  encPk: Uint8Array;
  kemPk: Uint8Array;
  sigPk: Uint8Array;
  cardSig: { ed25519: Uint8Array; mldsa: Uint8Array };
  prekeyCt?: Uint8Array;
}

export type Ingress =
  | { kind: 'data'; plaintext: Uint8Array; epoch_id: Uint8Array; n: number }
  | { kind: 'epoch-accepted'; epoch_id: Uint8Array; ack: Uint8Array }
  | { kind: 'card-bound'; fp: Uint8Array; maybeEpoch: Uint8Array | null }
  | { kind: 'nack'; want: number }
  | { kind: 'ack' }
  | { kind: 'drop'; reason: string }
  | { kind: 'emit'; frame: Uint8Array }; // NACK etc to send

export interface Lw2EpochCfg {
  deltaTms: number;   // ΔT — 1h internet / 6-24h LoRa
  maxMsgs: number;    // K — default 50
  maxSkip: number;    // MAX_SKIP
  deltaTInitMs: number; // ΔT_init deadlock detector — default 5min
  kResend: number;    // default 3
  cardServeBudget: number;   // C3: full-card serves per cooldown window — default 2
  cardServeCooldownMs: number; // C3: budget refill window — default ΔT_init
  nackCooldownMs: number;    // C3: min interval between same-want NACK emissions — default 1s
  dualEpoch?: boolean;       // experimental: hold one unacknowledged successor beside the active epoch
}

export type Lw2Config = Lw2EpochCfg;

export const DEFAULT_EPOCH_CFG: Lw2EpochCfg = {
  deltaTms: 3600_000,
  maxMsgs: 50,
  maxSkip: 32,
  deltaTInitMs: 300_000,
  kResend: 3,
  cardServeBudget: 2,
  cardServeCooldownMs: 300_000,
  nackCooldownMs: 1_000,
  dualEpoch: false,
};

export const MAX_PREV_GRACE_MS = 60 * 60 * 1000;

const MAX_SEEN_EPOCH_IDS = 16;
const MAX_NACK_EPOCH_MINTS = 2;

export const LW2_TRANSPORT_PROFILES = {
  ble: { deltaTms: 3_600_000, maxMsgs: 50, dualEpoch: true },
  lora: { deltaTms: 86_400_000, maxMsgs: 50, dualEpoch: true },
  loraSparse: { deltaTms: 7 * 86_400_000, maxMsgs: 50, dualEpoch: true },
} as const;

export interface Lw2EpochSlotSnapshot { idHex: string; since: number; msgs: number; recvN: number[]; lastN: number; sendN: number; byMe: boolean; ctr: number; }
export interface Lw2CardSnapshot { fromFpHex: string; signPkHex: string; encPkHex: string; kemPkHex: string; sigPkHex: string; cardSig: { ed25519Hex: string; mldsaHex: string }; prekeyCtHex?: string }
export interface Lw2SessionSnapshot { v: 1; experimental: true; myFpHex: string; cfg: Lw2EpochCfg; peerCard: Lw2CardSnapshot | null; peerCanonical: boolean; pinnedPeerFpHex: string | null; epoch: Lw2EpochSlotSnapshot | null; pendingEpoch: Lw2EpochSlotSnapshot | null; previousEpoch: Lw2EpochSlotSnapshot | null; previousEpochInstalledAt: number | null; lastAcceptedAckFrameHex: string | null; epochCtr: number; peerEpochCtr: number; seenEpochIds: string[]; lastEpochFrameBytesHex: string | null; kicked: boolean; boundAt: number | null; attachLeft: number; cardServesLeft: number; cardServeWindowStart: number; nackLastEmittedAt: Record<number, number>; nackEpochMintsLeft: number; nackEpochMintWindowStart: number; }

function snapHex(b: Uint8Array): string { return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join(''); }
function badSnap(reason: string): never { throw new Error(`lw2: invalid session snapshot: ${reason}`); }
function snapBytes(v: unknown, name: string, len?: number): Uint8Array {
  if (typeof v !== 'string' || v.length % 2 || !/^[0-9a-f]*$/.test(v)) badSnap(`${name} hex`);
  const out = new Uint8Array(v.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(v.slice(i * 2, i * 2 + 2), 16);
  if (len !== undefined && out.length !== len) badSnap(`${name} length`);
  return out;
}
function snapNum(v: unknown, name: string, min = 0): number {
  if (typeof v !== 'number' || !Number.isFinite(v) || !Number.isInteger(v) || v < min) badSnap(name);
  return v;
}
function cardToSnap(c: Lw2Card): Lw2CardSnapshot {
  return { fromFpHex: snapHex(c.fromFp), signPkHex: snapHex(c.signPk), encPkHex: snapHex(c.encPk), kemPkHex: snapHex(c.kemPk), sigPkHex: snapHex(c.sigPk), cardSig: { ed25519Hex: snapHex(c.cardSig.ed25519), mldsaHex: snapHex(c.cardSig.mldsa) }, ...(c.prekeyCt ? { prekeyCtHex: snapHex(c.prekeyCt) } : {}) };
}
function cardFromSnap(c: Lw2CardSnapshot): Lw2Card {
  if (!c || typeof c !== 'object' || !c.cardSig) badSnap('peerCard');
  return { fromFp: snapBytes(c.fromFpHex, 'peerCard.fromFp', 32), signPk: snapBytes(c.signPkHex, 'peerCard.signPk'), encPk: snapBytes(c.encPkHex, 'peerCard.encPk'), kemPk: snapBytes(c.kemPkHex, 'peerCard.kemPk'), sigPk: snapBytes(c.sigPkHex, 'peerCard.sigPk'), cardSig: { ed25519: snapBytes(c.cardSig.ed25519Hex, 'peerCard.ed25519'), mldsa: snapBytes(c.cardSig.mldsaHex, 'peerCard.mldsa') }, ...(c.prekeyCtHex !== undefined ? { prekeyCt: snapBytes(c.prekeyCtHex, 'peerCard.prekeyCt') } : {}) };
}
function epochToSnap(e: NonNullable<Lw2Session['epoch']>): Lw2EpochSlotSnapshot {
  return { idHex: snapHex(e.id), since: e.since, msgs: e.msgs, recvN: Array.from(e.recvN).sort((a, b) => a - b), lastN: e.lastN, sendN: e.sendN, byMe: e.byMe, ctr: e.ctr };
}
function cardFingerprint(card: Lw2Card): Uint8Array {
  return sha256(concatBytes(card.signPk, card.encPk, card.kemPk, card.sigPk));
}

function snapBoundedNum(v: unknown, name: string, min: number, max: number): number {
  const n = snapNum(v, name, min);
  if (n > max) badSnap(name);
  return n;
}

function cfgSnapshotValue(obj: Lw2EpochCfg, key: keyof Omit<Lw2EpochCfg, 'dualEpoch'>, min: number, max: number): number {
  return snapBoundedNum(obj[key], `cfg.${String(key)}`, min, max);
}

function validatedSnapshotCfg(raw: Lw2EpochCfg): Lw2EpochCfg {
  if (typeof raw.dualEpoch !== 'boolean') badSnap('cfg.dualEpoch');
  return {
    deltaTms: cfgSnapshotValue(raw, 'deltaTms', 1, 7 * 86_400_000),
    maxMsgs: cfgSnapshotValue(raw, 'maxMsgs', 1, 1_024),
    maxSkip: cfgSnapshotValue(raw, 'maxSkip', 1, 256),
    deltaTInitMs: cfgSnapshotValue(raw, 'deltaTInitMs', 1, 86_400_000),
    kResend: cfgSnapshotValue(raw, 'kResend', 0, 16),
    cardServeBudget: cfgSnapshotValue(raw, 'cardServeBudget', 0, 16),
    cardServeCooldownMs: cfgSnapshotValue(raw, 'cardServeCooldownMs', 1, 86_400_000),
    nackCooldownMs: cfgSnapshotValue(raw, 'nackCooldownMs', 0, 60_000),
    dualEpoch: raw.dualEpoch,
  };
}

function epochFromSnap(e: Lw2EpochSlotSnapshot | null, name: string, maxMsgs: number): Lw2Session['epoch'] {
  if (e === null) return null;
  if (!e || typeof e !== 'object') badSnap(name);
  if (!Array.isArray(e.recvN)) badSnap(`${name}.recvN`);
  const recvN = new Set<number>();
  for (const n of e.recvN) { snapNum(n, `${name}.recvN[]`); recvN.add(n); }
  if (typeof e.byMe !== 'boolean') badSnap(`${name}.byMe`);
  const msgs = snapBoundedNum(e.msgs, `${name}.msgs`, 0, maxMsgs);
  return { id: snapBytes(e.idHex, `${name}.id`, 8), since: snapNum(e.since, `${name}.since`), msgs, recvN, lastN: snapNum(e.lastN, `${name}.lastN`, -1), sendN: snapNum(e.sendN, `${name}.sendN`, -1), byMe: e.byMe, ctr: snapNum(e.ctr, `${name}.ctr`) };
}

export class Lw2Session {
  readonly myFp: Uint8Array;
  private crypto: Lw2Crypto;
  private cfg: Lw2EpochCfg;
  private myCard: Lw2Card | null; // own card — served verbatim on NACK(card) (V10)
  private peerCard: Lw2Card | null = null;
  private peerCanonical = false; // canonical-once-canonical-always (inv 4)
  // R1 amendment: send and receive counters are SEPARATE — receiving a high-n
  // frame must not move my send counter, and my sends must not widen the
  // receive skip cap. R2: epochCtr is the monotone epoch counter (sealed inner
  // field 14); peerEpochCtr is the highest counter accepted from the peer.
  // R8: lastEpochFrameBytes keeps the original wire bytes for verbatim resend.
  private epoch: {
    id: Uint8Array; since: number; msgs: number;
    recvN: Set<number>; lastN: number; sendN: number;
    byMe: boolean; ctr: number;
  } | null = null;
  private pendingEpoch: {
    id: Uint8Array; since: number; msgs: number;
    recvN: Set<number>; lastN: number; sendN: number;
    byMe: boolean; ctr: number;
  } | null = null;
  private previousEpoch: {
    id: Uint8Array; since: number; msgs: number;
    recvN: Set<number>; lastN: number; sendN: number;
    byMe: boolean; ctr: number;
  } | null = null;
  private previousEpochInstalledAt: number | null = null;
  private lastAcceptedAckFrame: Uint8Array | null = null;
  private epochCtr = 0;           // my monotone creation counter
  private peerEpochCtr = -1;      // highest peer counter accepted (R2 monotone rule)
  private seenEpochIds: string[] = []; // bounded replay memory (R2)
  private lastEpochFrameBytes: Uint8Array | null = null; // verbatim resend (R8)
  private kicked = false;
  private boundAt: number | null = null;
  private attachLeft = 0; // K_resend attach budget after epoch send
  // C3 amendment (Athena review 2026-12-12): NACK(card) is an unauthenticated
  // small-request → large-response (~9KB card) amplification surface. Card
  // serves are budgeted per cooldown window; when the budget is empty the
  // NACK is dropped silently. This is a rate-limit mitigation, NOT
  // authentication — the residual (control plane is unauthenticated
  // pre-session) is spec-v2 work, see README.
  private cardServesLeft: number;
  private cardServeWindowStart = 0;
  private nackLastEmittedAt: { [want: number]: number } = {};
  // R7-receive (Flint, 2026-12-13): a received NACK(3) mints a fresh epoch —
  // unauthenticated rotation-forcing burns keys and churns state. Bounded per
  // window. Rate-limit, not authentication: the durable fix is MAC'd control.
  private nackEpochMintsLeft: number = 2;
  private nackEpochMintWindowStart = 0;

  // R11: once pinned, the peer fp is immutable for the session — a valid card
  // of a DIFFERENT identity can never rebind. Pin at construction when the
  // expected peer is known; otherwise the first valid bind pins.
  private pinnedPeerFp: Uint8Array | null;

  constructor(myFp: Uint8Array, crypto: Lw2Crypto, cfg: Partial<Lw2EpochCfg> = {}, myCard: Lw2Card | null = null, expectedPeerFp: Uint8Array | null = null) {
    this.myFp = myFp;
    this.crypto = crypto;
    this.cfg = { ...DEFAULT_EPOCH_CFG, ...cfg };
    this.myCard = myCard;
    this.cardServesLeft = this.cfg.cardServeBudget;
    this.pinnedPeerFp = expectedPeerFp;
  }

  static fpCompare(a: Uint8Array, b: Uint8Array): number {
    for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] - b[i];
    return a.length - b.length;
  }

  // §8.5.2: lower canonical fp initiates.
  iInitiate(peerFp: Uint8Array): boolean {
    return Lw2Session.fpCompare(this.myFp, peerFp) < 0;
  }

  activeEpochId(): Uint8Array | null {
    return this.epoch ? this.epoch.id.slice() : null;
  }

  pendingEpochId(): Uint8Array | null {
    return this.pendingEpoch ? this.pendingEpoch.id.slice() : null;
  }

  previousEpochId(): Uint8Array | null {
    return this.previousEpoch ? this.previousEpoch.id.slice() : null;
  }

  pendingAcceptedAck(): Uint8Array | null {
    return this.previousEpoch && this.lastAcceptedAckFrame ? this.lastAcceptedAckFrame.slice() : null;
  }

  kick(): void {
    this.kicked = true; // forced epoch bump within same session (V6)
  }

  private rememberEpochId(eid: Uint8Array): void {
    const key = snapHex(eid);
    if (!this.seenEpochIds.includes(key)) this.seenEpochIds.push(key);
    if (this.seenEpochIds.length > MAX_SEEN_EPOCH_IDS) this.seenEpochIds.shift();
  }

  private expirePreviousEpoch(now: number): Lw2Session['previousEpoch'] {
    if (!this.previousEpoch || this.previousEpochInstalledAt === null) return null;
    const graceMs = Math.min(this.cfg.deltaTms, MAX_PREV_GRACE_MS);
    if (now <= this.previousEpochInstalledAt + graceMs) return null;
    const expired = this.previousEpoch;
    this.previousEpoch = null;
    this.previousEpochInstalledAt = null;
    this.lastAcceptedAckFrame = null;
    return expired;
  }

  // ---- card bind: fail closed, both legs, fp recompute, canonical-once ----
  async bindCardFrame(bytes: Uint8Array): Promise<Ingress> {
    let f: Lw2Frame;
    try {
      f = decodeFrame(bytes);
    } catch {
      return { kind: 'drop', reason: 'malformed' };
    }
    if (f.v !== LW2_VERSION || f.t !== Lw2Type.CTRL_CARD) return { kind: 'drop', reason: 'not-card' };
    const fl = f.fields;
    const fromFp = fl[10] as Uint8Array;
    const card: Lw2Card = {
      fromFp,
      signPk: fl[11] as Uint8Array,
      encPk: fl[12] as Uint8Array,
      kemPk: fl[13] as Uint8Array,
      sigPk: fl[14] as Uint8Array,
      cardSig: fl[15] as { ed25519: Uint8Array; mldsa: Uint8Array },
      prekeyCt: fl[16] as Uint8Array | undefined,
    };
    // classical-only card (missing PQ legs) → reject whole (V2, inv 2+4)
    if (
      !(card.signPk instanceof Uint8Array) || !(card.encPk instanceof Uint8Array) ||
      !(card.kemPk instanceof Uint8Array) || !(card.sigPk instanceof Uint8Array) ||
      !card.cardSig || !(card.cardSig.ed25519 instanceof Uint8Array) || !(card.cardSig.mldsa instanceof Uint8Array)
    ) {
      return { kind: 'drop', reason: 'reject:classical-only-card' };
    }
    if (this.peerCanonical && (card.kemPk.length === 0 || card.sigPk.length === 0))
      return { kind: 'drop', reason: 'reject:downgrade' };
    // fp recompute: from_fp MUST equal SHA-256(sign‖enc‖kem‖sig)
    const recomputed = cardFingerprint(card);
    if (!bytesEqual(recomputed, card.fromFp))
      return { kind: 'drop', reason: 'reject:fp-mismatch' };
    const legs = await this.crypto.verifyCardSig(card);
    if (!legs.ed25519 || !legs.mldsa) return { kind: 'drop', reason: 'reject:sig-leg' };
    // R11: rebind resistance — a card naming a different fp than the pinned
    // peer is dropped even when every sig leg verifies. First valid bind pins.
    if (this.pinnedPeerFp && !bytesEqual(card.fromFp, this.pinnedPeerFp))
      return { kind: 'drop', reason: 'reject:rebind-fp' };
    if (!this.pinnedPeerFp) this.pinnedPeerFp = card.fromFp.slice();
    this.peerCard = card;
    this.peerCanonical = true;
    if (this.boundAt === null) this.boundAt = Date.now();
    // §8.5.4 deadlock detector: if I am the lower-fp side, I owe a CTRL-EPOCH.
    const maybeEpoch = this.iInitiate(card.fromFp) ? await this.makeEpochFrame(Date.now()) : null;
    return { kind: 'card-bound', fp: card.fromFp, maybeEpoch };
  }

  private async makeEpochFrame(now: number): Promise<Uint8Array> {
    const kemPk = randomBytes(1568);
    const kemCt = randomBytes(1568);
    const eid = epochId(kemCt, kemPk);
    // R2: monotone creation counter sealed INSIDE the epoch inner (field 14) —
    // rollback/replay of an older epoch is detectable against peerEpochCtr.
    const ctr = ++this.epochCtr;
    const inner = encodeFrame({
      v: LW2_VERSION,
      t: Lw2Type.CTRL_EPOCH,
      fields: { 11: randomBytes(32), 12: kemPk, 13: kemCt, 14: ctr, 15: Math.floor(now / 1000) }, // 15: seconds — u32-safe in the CBOR subset
    });
    // R4: control frames open under a SEPARATE key label ('ctrl') and a
    // structured AAD naming frame type + epoch — a control ciphertext can
    // never re-wrap as DATA n=0 (distinct key AND distinct AAD).
    const nonce = randomBytes(12);
    const key = this.crypto.messageKey(eid, 0, 'ctrl');
    const aad = concatBytes(new Uint8Array([Lw2Type.CTRL_EPOCH]), eid);
    const ct = await this.crypto.seal(key, nonce, inner, aad);
    const minted = { id: eid, since: now, msgs: 0, recvN: new Set<number>(), lastN: -1, sendN: -1, byMe: true, ctr };
    if (this.cfg.dualEpoch && this.epoch) this.pendingEpoch = minted;
    else this.epoch = minted;
    this.attachLeft = this.cfg.kResend;
    this.kicked = false;
    const frame = encodeFrame({
      v: LW2_VERSION,
      t: Lw2Type.CTRL_EPOCH,
      fields: { 10: eid, 20: nonce, 21: ct },
    });
    this.lastEpochFrameBytes = frame; // R8: verbatim resend material
    return frame;
  }

  // §4 trigger: ΔT ‖ K ‖ kick → emit CTRL-EPOCH (else null). Local-only; never key input.
  async tick(now: number): Promise<Uint8Array | null> {
    this.expirePreviousEpoch(now);
    if (this.cfg.dualEpoch && this.pendingEpoch) return null;
    if (!this.peerCard || !this.epoch) {
      // deadlock detector (§8.5.4): bound card, no epoch, ΔT_init elapsed, lower fp → emit
      if (
        this.peerCard && this.boundAt !== null && !this.epoch &&
        now - this.boundAt >= this.cfg.deltaTInitMs && this.iInitiate(this.peerCard.fromFp)
      ) {
        return this.makeEpochFrame(now);
      }
      return null;
    }
    if (this.kicked || now - this.epoch.since >= this.cfg.deltaTms || this.epoch.msgs >= this.cfg.maxMsgs)
      return this.makeEpochFrame(now);
    return null;
  }

  // ---- egress DATA — C5/C7: flat binary layout, on-air airtag, no CBOR, no raw epoch_id ----
  async encodeData(plaintext: Uint8Array, now: number): Promise<Uint8Array> {
    if (!this.epoch) throw new Error('lw2: no epoch');
    const e = this.epoch;
    const n = ++e.sendN; // R1: send counter is independent of the receive high-water mark
    e.msgs++;
    const nonce = randomBytes(12);
    const dir = e.byMe ? 'init' : 'resp';
    const key = this.crypto.messageKey(e.id, n, dir);
    // AAD binds the airtag as well as the epoch_id — a tag transplant across
    // epochs/directions fails AEAD even if the epoch_id somehow collided.
    const tag = airTag(e.id, dir);
    const ct = await this.crypto.seal(key, nonce, plaintext, concatBytes(e.id, tag));
    return encodeDataFrameFlat(tag, n, nonce, ct);
  }

  // ---- ingress ----
  async ingress(bytes: Uint8Array, now: number): Promise<Ingress> {
    const expiredPrevious = this.expirePreviousEpoch(now);
    // C5: the DATA hot path is flat, never CBOR — dispatch on the fixed
    // two-byte prefix before any CBOR parse happens. CBOR-encoded DATA frames
    // (pre-amendment shape) fall through to decodeFrame and are dropped as
    // 'type' — the codec no longer admits them on the hot path.
    const flat = decodeDataFrameFlat(bytes);
    if (flat) return this.handleDataFlat(flat, now, expiredPrevious);
    let f: Lw2Frame;
    try {
      f = decodeFrame(bytes);
    } catch {
      return { kind: 'drop', reason: 'malformed' };
    }
    // V8: non-v2 frame inside a v2 session → drop, no mixed-mode parse
    if (f.v !== LW2_VERSION) return { kind: 'drop', reason: 'version' };

    switch (f.t) {
      case Lw2Type.CTRL_CARD:
        return this.bindCardFrame(bytes);
      case Lw2Type.CTRL_NACK:
        return this.handleNack(f, now);
      case Lw2Type.CTRL_ACK:
        // R7-durable: a plaintext ACK post-bind proves nothing — a forgery
        // zeroed the resend budget in the pre-amendment machine. Refuse it;
        // the secured envelope is the only accepted shape.
        return { kind: 'drop', reason: 'unsecured-ctrl' };
      case Lw2Type.CTRL_SEC:
        return this.handleSecCtrl(f, now);
      case Lw2Type.CTRL_EPOCH:
        return this.handleEpoch(f, now, bytes);
      case Lw2Type.DATA:
        // C5: CBOR-shaped DATA is a pre-amendment artifact — never admitted.
        return { kind: 'drop', reason: 'data-must-be-flat' };
      default:
        return { kind: 'drop', reason: 'type' };
    }
  }

  // V1: elision without bind → NACK(card), never accept/verify/relay-ask.
  private requireBound(now: number): Ingress | null {
    if (!this.peerCard) {
      const f = this.nackFrame(1, now);
      return f.length ? { kind: 'emit', frame: f } : { kind: 'drop', reason: 'nack-cooldown' };
    }
    return null;
  }

  // C3: NACK emissions are cooldown-limited per want-kind — an unauthenticated
  // peer spraying garbage must not turn this session into a NACK fountain.
  // Within the cooldown the frame returned is empty and callers drop silently.
  private nackFrame(want: number, now = 0, unmatchedTag: Uint8Array | null = null): Uint8Array {
    const last = this.nackLastEmittedAt[want];
    if (last !== undefined && now - last < this.cfg.nackCooldownMs) return new Uint8Array(0);
    this.nackLastEmittedAt[want] = now;
    const fields: { [k: number]: number | Uint8Array } = { 10: want, 11: this.epoch?.id ?? new Uint8Array(8) };
    // R9/C7: name the tag we could not place — the sender can recognise its
    // own epoch's airtag even though neither side puts raw epoch ids in DATA.
    if (unmatchedTag) fields[12] = unmatchedTag;
    return encodeFrame({
      v: LW2_VERSION,
      t: Lw2Type.CTRL_NACK,
      fields,
    });
  }

  // Emit the NACK when the cooldown admitted one, else drop silently.
  private emitNack(want: number, now: number, unmatchedTag: Uint8Array | null = null): Ingress {
    const f = this.nackFrame(want, now, unmatchedTag);
    return f.length ? { kind: 'emit', frame: f } : { kind: 'drop', reason: 'nack-cooldown' };
  }

  // R7-durable (Flint v1, 2026-12-13): post-bind control frames that change
  // state (ACK, NACK(3)) are AEAD-secured under the current epoch's 'ctrl'
  // key — the same separation R4 established. NACK(2) is deliberately NOT in
  // this set: it is the recovery path for a receiver who is an epoch behind
  // and therefore CANNOT authenticate under the sender's current epoch — it
  // stays plaintext-and-budgeted, and the expensive response (epoch resend)
  // is budgeted instead. NACK(1) pre-bind is unauthenticatable by definition.
  private async secCtrlFrame(innerType: Lw2Type, innerFields: { [k: number]: number | Uint8Array }): Promise<Uint8Array> {
    if (!this.epoch) throw new Error('lw2: secured control requires an epoch');
    const eid = this.epoch.id;
    const inner = encodeFrame({ v: LW2_VERSION, t: innerType, fields: innerFields });
    const nonce = randomBytes(12);
    const key = this.crypto.messageKey(eid, 0, 'ctrl');
    const aad = concatBytes(new Uint8Array([innerType]), eid);
    const ct = await this.crypto.seal(key, nonce, inner, aad);
    return encodeFrame({ v: LW2_VERSION, t: Lw2Type.CTRL_SEC, fields: { 10: eid, 20: nonce, 21: ct } });
  }

  // Open a CTRL_SEC envelope against the active epoch or the one in-flight successor.
  private async openSecCtrl(f: Lw2Frame): Promise<{ inner: Lw2Frame; matchedPending: boolean } | null> {
    const eid = f.fields[10] as Uint8Array;
    const nonce = f.fields[20] as Uint8Array;
    const ct = f.fields[21] as Uint8Array;
    if (!(eid instanceof Uint8Array) || !(nonce instanceof Uint8Array) || !(ct instanceof Uint8Array)) return null;
    const matchesActive = !!this.epoch && bytesEqual(eid, this.epoch.id);
    const matchesPending = !!this.pendingEpoch && bytesEqual(eid, this.pendingEpoch.id);
    const matchesPrevious = !!this.cfg.dualEpoch && !!this.previousEpoch && bytesEqual(eid, this.previousEpoch.id);
    if (!matchesActive && !matchesPending && !matchesPrevious) return null;
    // inner type is not known before opening — trial AAD over the securable types
    for (const t of [Lw2Type.CTRL_ACK, Lw2Type.CTRL_NACK]) {
      const aad = concatBytes(new Uint8Array([t]), eid);
      const pt = await this.crypto.open(this.crypto.messageKey(eid, 0, 'ctrl'), nonce, ct, aad);
      if (pt === null) continue;
      try {
        const inner = decodeFrame(pt);
        if (inner.t === t) return { inner, matchedPending: matchesPending };
      } catch { /* try next */ }
    }
    return null;
  }

  // Verified-control ingress: only ACK and NACK are securable; anything else
  // inside the envelope is dropped. A verified ACK zeroes the resend budget —
  // the state change now requires possession of the epoch's control key.
  private async handleSecCtrl(f: Lw2Frame, now: number): Promise<Ingress> {
    const opened = await this.openSecCtrl(f);
    if (!opened) return { kind: 'drop', reason: 'sec-ctrl-auth-fail' };
    const inner = opened.inner;
    if (inner.t === Lw2Type.CTRL_ACK) {
      if (opened.matchedPending && this.pendingEpoch) {
        this.epoch = this.pendingEpoch;
        this.pendingEpoch = null;
      }
      this.attachLeft = 0; // peer holds epoch state — now authenticated
      return { kind: 'ack' };
    }
    if (inner.t === Lw2Type.CTRL_NACK) return this.handleNack(inner, now, true);
    return { kind: 'drop', reason: 'sec-ctrl-type' };
  }

  private async handleNack(f: Lw2Frame, now: number, verified = false): Promise<Ingress> {
    const want = f.fields[10] as number;
    if (want === 1) {
      // C3: card serves are budgeted per cooldown window. The requester is
      // unauthenticated; an unbounded serve is a small-request/large-response
      // amplification oracle. Budget exhausted → silent drop, no signal.
      if (now - this.cardServeWindowStart >= this.cfg.cardServeCooldownMs) {
        this.cardServeWindowStart = now;
        this.cardServesLeft = this.cfg.cardServeBudget;
      }
      if (this.cardServesLeft <= 0) return { kind: 'drop', reason: 'card-serve-budget' };
      this.cardServesLeft--;
      // V10: when served, response MUST be a full CTRL-CARD — never partial.
      return { kind: 'emit', frame: this.myCardFrame() };
    }
    if (want === 2 && this.epoch) {
      // R9: recovery is about MY CURRENT epoch, whatever the receiver is on —
      // the pre-amendment staleness comparison (against the receiver's epoch
      // id, itself the wrong value per R9) made NACK(2) dead. Verbatim resend.
      if (!this.lastEpochFrameBytes) return { kind: 'drop', reason: 'no-epoch-to-resend' };
      return { kind: 'emit', frame: await this.makeEpochFrameResend() };
    }
    if (want === 3) {
      // R7-durable: rotation-forcing requires a verified envelope now.
      if (!verified) return { kind: 'drop', reason: 'unsecured-ctrl' };
      if (now - this.nackEpochMintWindowStart >= this.cfg.cardServeCooldownMs) {
        this.nackEpochMintWindowStart = now;
        this.nackEpochMintsLeft = 2;
      }
      if (this.nackEpochMintsLeft <= 0) return { kind: 'drop', reason: 'epoch-mint-budget' };
      this.nackEpochMintsLeft--;
      return { kind: 'emit', frame: await this.makeEpochFrame(now) };
    }
    return { kind: 'nack', want };
  }

  // R8: resend is VERBATIM — the original wire bytes. Rebuilding fresh inner
  // material under the old epoch id fails the receiver's epoch-id recomputation
  // (the id names the original kem material), so NACK(2) recovery only works
  // when the bytes are identical.
  private async makeEpochFrameResend(): Promise<Uint8Array> {
    if (!this.lastEpochFrameBytes) throw new Error('lw2: no epoch frame to resend');
    return this.lastEpochFrameBytes;
  }

  // Full-card response — ALWAYS the complete local card, never partial (V10).
  private myCardFrame(): Uint8Array {
    if (!this.myCard) throw new Error('lw2: no local card configured');
    const c = this.myCard;
    return encodeFrame({
      v: LW2_VERSION,
      t: Lw2Type.CTRL_CARD,
      fields: {
        10: c.fromFp, 11: c.signPk, 12: c.encPk, 13: c.kemPk, 14: c.sigPk,
        15: { ed25519: c.cardSig.ed25519, mldsa: c.cardSig.mldsa },
      },
    });
  }

  private async handleEpoch(f: Lw2Frame, now: number, wireBytes: Uint8Array): Promise<Ingress> {
    const unbound = this.requireBound(now);
    if (unbound) return unbound;
    const eid = f.fields[10] as Uint8Array;
    const nonce = f.fields[20] as Uint8Array;
    const ct = f.fields[21] as Uint8Array;
    if (!(eid instanceof Uint8Array) || !(nonce instanceof Uint8Array) || !(ct instanceof Uint8Array))
      return { kind: 'drop', reason: 'malformed-epoch' };
    // R4: control opens under the separate 'ctrl' key label + structured AAD.
    // V3: forged epoch_id → AEAD fail, no state touched.
    const aad = concatBytes(new Uint8Array([Lw2Type.CTRL_EPOCH]), eid);
    const pt = await this.crypto.open(this.crypto.messageKey(eid, 0, 'ctrl'), nonce, ct, aad);
    if (pt === null) return { kind: 'drop', reason: 'aead-fail' };
    let inner: Lw2Frame;
    try {
      inner = decodeFrame(pt);
    } catch {
      return { kind: 'drop', reason: 'aead-fail' };
    }
    if (inner.t !== Lw2Type.CTRL_EPOCH) return { kind: 'drop', reason: 'aead-fail' };
    const kemPk = inner.fields[12] as Uint8Array;
    const kemCt = inner.fields[13] as Uint8Array;
    const ctr = inner.fields[14] as number;
    // epoch_id MUST name the material: recompute (§4) — a forged id that opens
    // but doesn't match derivation is still rejected.
    if (!(kemPk instanceof Uint8Array) || !(kemCt instanceof Uint8Array) ||
        !bytesEqual(epochId(kemCt, kemPk), eid))
      return { kind: 'drop', reason: 'epoch-id-mismatch' };
    // V4/R2: replay resistance — the current id AND every seen id is a dup.
    const eidKey = snapHex(eid);
    if (this.seenEpochIds.includes(eidKey)) return { kind: 'drop', reason: 'dup-epoch' };
    // R2: monotone rule — a counter at-or-below the highest accepted is a
    // rollback attempt; drop before any state moves.
    if (typeof ctr !== 'number' || ctr <= this.peerEpochCtr)
      return { kind: 'drop', reason: 'epoch-rollback' };
    // R3 glare: per-creator counters are NOT comparable across creators, so
    // the tie-break cannot use ctr equality. Deterministic resolution both
    // sides compute identically: the LOWER-fp side's epoch wins. The higher-fp
    // side always yields (abandons its own concurrent rotation); the lower-fp
    // side refuses the incoming epoch only while its own self-created epoch is
    // still fresh (< ΔT — beyond that it would have rotated anyway, so the
    // peer's rotation is legitimate progress, not glare).
    const ownRotation = this.pendingEpoch ?? (this.epoch?.byMe ? this.epoch : null);
    if (ownRotation && this.pinnedPeerFp &&
        Lw2Session.fpCompare(this.myFp, this.pinnedPeerFp) < 0 &&
        now - ownRotation.since < this.cfg.deltaTms) {
      this.rememberEpochId(eid);
      return { kind: 'drop', reason: 'glare-mine-wins' };
    }
    if (this.pendingEpoch) {
      this.pendingEpoch = null;
      this.lastEpochFrameBytes = null;
    }
    this.peerEpochCtr = ctr;
    this.rememberEpochId(eid);
    if (this.cfg.dualEpoch && this.epoch) {
      this.previousEpoch = this.epoch;
      this.previousEpochInstalledAt = now;
    }
    this.epoch = { id: eid, since: now, msgs: 0, recvN: new Set(), lastN: -1, sendN: -1, byMe: false, ctr };
    const ack = await this.secCtrlFrame(Lw2Type.CTRL_ACK, { 10: eid });
    if (this.cfg.dualEpoch) this.lastAcceptedAckFrame = ack.slice();
    this.lastEpochFrameBytes = wireBytes.slice();
    return { kind: 'epoch-accepted', epoch_id: eid, ack };
  }

  // C5/C7 flat DATA ingress. State-machine semantics preserved verbatim from
  // the pre-amendment vectors: V1 elision, V4 replay, V5 skip cap, V3 AEAD.
  // C6 amendment: n is u32-decoded by the flat codec (integer, non-negative by
  // construction); the skip-beyond-cap path mutates NO state — no recvN write,
  // no lastN write, no epoch write — before refusal.
  private async handleDataFlat(f: { tag: Uint8Array; n: number; nonce: Uint8Array; ct: Uint8Array }, now: number, expiredPrevious: Lw2Session['previousEpoch']): Promise<Ingress> {
    const unbound = this.requireBound(now);
    if (unbound) return unbound; // V1
    if (!this.epoch) return this.emitNack(2, now);
    const e = this.epoch;
    const dir = e.byMe ? 'resp' : 'init'; // peer's send direction
    // C7: match the on-air airtag, never a raw epoch_id. A mismatch is
    // indistinguishable from garbage or a stale epoch — NACK(epoch), no state.
    const expected = airTag(e.id, dir);
    if (!bytesEqual(f.tag, expected)) {
      if (this.cfg.dualEpoch && this.pendingEpoch) {
        const pending = this.pendingEpoch;
        const pendingDir = pending.byMe ? 'resp' : 'init';
        const pendingExpected = airTag(pending.id, pendingDir);
        if (bytesEqual(f.tag, pendingExpected)) {
          if (pending.recvN.has(f.n)) return { kind: 'drop', reason: 'dup' };
          if (f.n > pending.lastN + this.cfg.maxSkip) return { kind: 'drop', reason: 'skip-cap' };
          const pendingPt = await this.crypto.open(
            this.crypto.messageKey(pending.id, f.n, pendingDir),
            f.nonce,
            f.ct,
            concatBytes(pending.id, f.tag),
          );
          if (pendingPt === null) return { kind: 'drop', reason: 'aead-fail' };
          this.epoch = pending;
          this.pendingEpoch = null;
          pending.recvN.add(f.n);
          pending.lastN = Math.max(pending.lastN, f.n);
          return { kind: 'data', plaintext: pendingPt, epoch_id: pending.id, n: f.n };
        }
      }
      if (this.cfg.dualEpoch && this.previousEpoch) {
        const prev = this.previousEpoch;
        const prevDir = prev.byMe ? 'resp' : 'init';
        const prevExpected = airTag(prev.id, prevDir);
        if (bytesEqual(f.tag, prevExpected)) {
          if (prev.recvN.has(f.n)) return { kind: 'drop', reason: 'dup' };
          if (f.n > prev.lastN + this.cfg.maxSkip) return { kind: 'drop', reason: 'skip-cap' };
          const prevPt = await this.crypto.open(
            this.crypto.messageKey(prev.id, f.n, prevDir),
            f.nonce,
            f.ct,
            concatBytes(prev.id, f.tag),
          );
          if (prevPt === null) return { kind: 'drop', reason: 'aead-fail' };
          prev.recvN.add(f.n);
          prev.lastN = Math.max(prev.lastN, f.n);
          return { kind: 'data', plaintext: prevPt, epoch_id: prev.id, n: f.n };
        }
      }
      if (expiredPrevious) {
        const expiredDir = expiredPrevious.byMe ? 'resp' : 'init';
        if (bytesEqual(f.tag, airTag(expiredPrevious.id, expiredDir))) {
          return { kind: 'drop', reason: 'previous-epoch-expired' };
        }
      }
      return this.emitNack(2, now, f.tag);
    }
    // V5: skip cap — refusal is state-free (C6 vector V13).
    if (f.n > e.lastN + this.cfg.maxSkip) {
      // R7-durable: resync requests are secured so the peer can trust them.
      const last = this.nackLastEmittedAt[3];
      if (last !== undefined && now - last < this.cfg.nackCooldownMs) return { kind: 'drop', reason: 'nack-cooldown' };
      this.nackLastEmittedAt[3] = now;
      return { kind: 'emit', frame: await this.secCtrlFrame(Lw2Type.CTRL_NACK, { 10: 3, 11: e.id }) };
    }
    // V4: replay inside grace → dup drop (accept-once already delivered)
    if (e.recvN.has(f.n)) return { kind: 'drop', reason: 'dup' };
    const pt = await this.crypto.open(this.crypto.messageKey(e.id, f.n, dir), f.nonce, f.ct, concatBytes(e.id, f.tag));
    if (pt === null) return { kind: 'drop', reason: 'aead-fail' }; // V3/V9 analog
    if (this.cfg.dualEpoch && this.previousEpoch) {
      this.previousEpoch = null;
      this.previousEpochInstalledAt = null;
      this.lastAcceptedAckFrame = null;
    }
    e.recvN.add(f.n);
    e.lastN = Math.max(e.lastN, f.n);
    return { kind: 'data', plaintext: pt, epoch_id: e.id, n: f.n };
  }

  exportState(): Lw2SessionSnapshot {
    return {
      v: 1, experimental: true, myFpHex: snapHex(this.myFp), cfg: { ...this.cfg }, peerCard: this.peerCard ? cardToSnap(this.peerCard) : null,
      peerCanonical: this.peerCanonical, pinnedPeerFpHex: this.pinnedPeerFp ? snapHex(this.pinnedPeerFp) : null,
      epoch: this.epoch ? epochToSnap(this.epoch) : null, pendingEpoch: this.pendingEpoch ? epochToSnap(this.pendingEpoch) : null, previousEpoch: this.previousEpoch ? epochToSnap(this.previousEpoch) : null,
      previousEpochInstalledAt: this.previousEpochInstalledAt, lastAcceptedAckFrameHex: this.lastAcceptedAckFrame ? snapHex(this.lastAcceptedAckFrame) : null,
      epochCtr: this.epochCtr, peerEpochCtr: this.peerEpochCtr, seenEpochIds: this.seenEpochIds.slice(), lastEpochFrameBytesHex: this.lastEpochFrameBytes ? snapHex(this.lastEpochFrameBytes) : null,
      kicked: this.kicked, boundAt: this.boundAt, attachLeft: this.attachLeft, cardServesLeft: this.cardServesLeft, cardServeWindowStart: this.cardServeWindowStart,
      nackLastEmittedAt: { ...this.nackLastEmittedAt }, nackEpochMintsLeft: this.nackEpochMintsLeft, nackEpochMintWindowStart: this.nackEpochMintWindowStart,
    };
  }

  static fromState(raw: unknown, crypto: Lw2Crypto, myCard: Lw2Card | null = null): Lw2Session {
    if (typeof raw === 'string') {
      try { raw = JSON.parse(raw); } catch { badSnap('json parse'); }
    }
    const st = raw as Lw2SessionSnapshot;
    if (!st || typeof st !== 'object' || Array.isArray(st)) badSnap('root object');
    if (st.v !== 1) badSnap('version');
    if (st.experimental !== true) badSnap('experimental');
    if (!st.cfg || typeof st.cfg !== 'object') badSnap('cfg');
    if (typeof st.peerCanonical !== 'boolean' || typeof st.kicked !== 'boolean') badSnap('boolean flags');
    if (!Array.isArray(st.seenEpochIds) || st.seenEpochIds.length > MAX_SEEN_EPOCH_IDS) badSnap('seenEpochIds');
    if (st.seenEpochIds.some((x) => typeof x !== 'string' || !/^[0-9a-f]{16}$/.test(x))) badSnap('seenEpochIds');
    if (new Set(st.seenEpochIds).size !== st.seenEpochIds.length) badSnap('seenEpochIds');
    if (!st.nackLastEmittedAt || typeof st.nackLastEmittedAt !== 'object') badSnap('nackLastEmittedAt');
    const cfg = validatedSnapshotCfg(st.cfg);
    const pinnedPeerFp = st.pinnedPeerFpHex === null ? null : snapBytes(st.pinnedPeerFpHex, 'pinnedPeerFp', 32);
    const restoredPeerCard = st.peerCard === null ? null : cardFromSnap(st.peerCard);
    if (restoredPeerCard) {
      if (!bytesEqual(cardFingerprint(restoredPeerCard), restoredPeerCard.fromFp)) badSnap('peerCard fingerprint');
      if (!pinnedPeerFp || !bytesEqual(restoredPeerCard.fromFp, pinnedPeerFp)) badSnap('peerCard pinned fingerprint');
    }
    if (!cfg.dualEpoch && (st.pendingEpoch !== null || st.previousEpoch !== null)) badSnap('dual epoch slots');
    const out = new Lw2Session(snapBytes(st.myFpHex, 'myFp', 32), crypto, cfg, myCard, pinnedPeerFp);
    out.peerCard = restoredPeerCard;
    out.peerCanonical = st.peerCanonical;
    out.epoch = epochFromSnap(st.epoch, 'epoch', cfg.maxMsgs) as never;
    out.pendingEpoch = epochFromSnap(st.pendingEpoch, 'pendingEpoch', cfg.maxMsgs) as never;
    out.previousEpoch = epochFromSnap(st.previousEpoch, 'previousEpoch', cfg.maxMsgs) as never;
    out.lastAcceptedAckFrame = st.lastAcceptedAckFrameHex === null ? null : snapBytes(st.lastAcceptedAckFrameHex, 'lastAcceptedAckFrame');
    out.epochCtr = snapNum(st.epochCtr, 'epochCtr'); out.peerEpochCtr = snapNum(st.peerEpochCtr, 'peerEpochCtr', -1);
    out.seenEpochIds = st.seenEpochIds.slice(); out.lastEpochFrameBytes = st.lastEpochFrameBytesHex === null ? null : snapBytes(st.lastEpochFrameBytesHex, 'lastEpochFrameBytes');
    out.kicked = st.kicked; out.boundAt = st.boundAt === null ? null : snapNum(st.boundAt, 'boundAt');
    out.attachLeft = snapBoundedNum(st.attachLeft, 'attachLeft', 0, cfg.kResend);
    out.cardServesLeft = snapBoundedNum(st.cardServesLeft, 'cardServesLeft', 0, cfg.cardServeBudget);
    out.cardServeWindowStart = snapNum(st.cardServeWindowStart, 'cardServeWindowStart');
    out.nackLastEmittedAt = {}; for (const [k, v] of Object.entries(st.nackLastEmittedAt)) out.nackLastEmittedAt[Number(k)] = snapNum(v, 'nackLastEmittedAt[]');
    out.nackEpochMintsLeft = snapBoundedNum(st.nackEpochMintsLeft, 'nackEpochMintsLeft', 0, MAX_NACK_EPOCH_MINTS);
    out.nackEpochMintWindowStart = snapNum(st.nackEpochMintWindowStart, 'nackEpochMintWindowStart');
    out.previousEpochInstalledAt = st.previousEpochInstalledAt === null ? null : snapNum(st.previousEpochInstalledAt, 'previousEpochInstalledAt');
    if ((out.previousEpoch === null) !== (out.previousEpochInstalledAt === null)) badSnap('previousEpochInstalledAt');
    return out;
  }

  static tryRestore(raw: unknown, crypto: Lw2Crypto, myCard: Lw2Card | null = null): { ok: true; session: Lw2Session } | { ok: false; reason: string } {
    try { return { ok: true, session: Lw2Session.fromState(raw, crypto, myCard) }; }
    catch (err) { return { ok: false, reason: err instanceof Error ? err.message : String(err) }; }
  }
}
