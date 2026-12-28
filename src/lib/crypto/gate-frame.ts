// src/lib/crypto/gate-frame.ts
// The blinded mailbox gate: the FRAME that rides inside the sealed message, and the decision a client makes about it. Pure and dark: every input is passed in (the decrypted
// bytes, the owner's mailbox id, the epoch, the book of passes, a store for replay records), nothing is read from the outside, nothing is stored here, nothing imports it yet.
//
// The frame sits IN FRONT of the body, at a fixed width, inside the sealed plaintext (so the seal's own authentication covers it):
//   version 0x01 (1) | pass id (16) | epoch (8, big endian) | msg nonce (16) | inner MAC (32)   = 73 bytes, then the body
// The pass id is the owner's own label for the pair: 16 random bytes the owner's book made when it made the pass. It is inside the seal, so the relay never sees it.
//
// The client is the authority; the relay is only a filter and may be wrong or hostile. A message is shown only if its inner MAC verifies under the pass the label names.
// The order is fixed, and nothing unauthenticated drives a later step:
//   1. parse the frame, strictly: no frame, a short frame, another version, or an epoch beyond a safe integer is a DROP, never "treat as ungated"
//   2. look the label up in the book: absent, never assigned or removed (a block) is a DROP before any MAC is computed
//   3. verify the MAC under THAT pass only (one MAC per message, in constant time; never a walk over the book)
//   4. check the epoch against the window: now minus the envelope's life, up to one epoch ahead for clock skew (the epoch is only trusted after step 3)
//   5. claim the replay key (pass id, message nonce) in the store, in one step (only a message that passed 3 and 4 can take a slot)
// The replay record is kept until the window can no longer admit that epoch, so an old replay is refused by the window, not by a record that was forgotten.
//
// THE BOOK is the caller's view of the LIVE passes only: a spare (unassigned) pass and a blocked pass must NOT be in it. This function does no state filtering and reads
// nothing of an entry but its id and its pass; to block someone, take the entry out of the list. Ids are unique in the book (the pass store's invariant); if one were
// repeated, the first entry is the one tried.
//
// Programmer errors (no epoch length, a bad time, a missing book or store) THROW. Everything an attacker controls is a drop with a reason; parse never throws.
// No function here changes an input; the body it returns is a copy.

import { bytesToHex } from '@noble/hashes/utils.js';
import { gateInnerMac, verifyGateInnerMac, GATE_NONCE_BYTES, GATE_TAG_BYTES } from './gate-token';

export const GATE_FRAME_VERSION = 1;
export const GATE_PASS_ID_BYTES = 16;
export const GATE_FRAME_BYTES = 1 + GATE_PASS_ID_BYTES + 8 + GATE_NONCE_BYTES + GATE_TAG_BYTES;

const OFF_ID = 1;
const OFF_EPOCH = OFF_ID + GATE_PASS_ID_BYTES;
const OFF_NONCE = OFF_EPOCH + 8;
const OFF_MAC = OFF_NONCE + GATE_NONCE_BYTES;

export type FrameDropReason = 'no-frame' | 'short-frame' | 'bad-version' | 'bad-epoch';
export type GateDropReason = FrameDropReason | 'unknown-pass' | 'no-match' | 'epoch-window' | 'duplicate';

export type FrameParse =
  | { ok: true; passId: Uint8Array; epoch: number; msgNonce: Uint8Array; mac: Uint8Array; body: Uint8Array }
  | { ok: false; reason: FrameDropReason };

/** Split a decrypted plaintext into the frame and the body. Never throws, whatever it is given. */
export function parseGateFrame(plaintext: unknown): FrameParse {
  if (!(plaintext instanceof Uint8Array) || plaintext.length === 0) return { ok: false, reason: 'no-frame' };
  if (plaintext.length < GATE_FRAME_BYTES) return { ok: false, reason: 'short-frame' };
  if (plaintext[0] !== GATE_FRAME_VERSION) return { ok: false, reason: 'bad-version' };
  const epoch = new DataView(plaintext.buffer, plaintext.byteOffset + OFF_EPOCH, 8).getBigUint64(0, false);
  if (epoch > BigInt(Number.MAX_SAFE_INTEGER)) return { ok: false, reason: 'bad-epoch' };
  return {
    ok: true,
    passId: plaintext.slice(OFF_ID, OFF_EPOCH),
    epoch: Number(epoch),
    msgNonce: plaintext.slice(OFF_NONCE, OFF_MAC),
    mac: plaintext.slice(OFF_MAC, GATE_FRAME_BYTES),
    body: plaintext.slice(GATE_FRAME_BYTES),
  };
}

/** The sealed plaintext a sender builds: the frame, then the body. The MAC is computed here under the pass. */
export function buildGatedPlaintext(pass: Uint8Array, passId: Uint8Array, mailboxId: string, epoch: number, msgNonce: Uint8Array, body: Uint8Array): Uint8Array {
  if (!(passId instanceof Uint8Array) || passId.length !== GATE_PASS_ID_BYTES) throw new Error(`pass id must be exactly ${GATE_PASS_ID_BYTES} bytes`);
  const mac = gateInnerMac(pass, mailboxId, epoch, msgNonce, body);
  const out = new Uint8Array(GATE_FRAME_BYTES + body.length);
  out[0] = GATE_FRAME_VERSION;
  out.set(passId, OFF_ID);
  new DataView(out.buffer).setBigUint64(OFF_EPOCH, BigInt(epoch), false);
  out.set(msgNonce, OFF_NONCE);
  out.set(mac, OFF_MAC);
  out.set(body, GATE_FRAME_BYTES);
  return out;
}

function wholeMs(what: string, v: unknown): number {
  if (typeof v !== 'number' || !Number.isSafeInteger(v) || v <= 0) throw new Error(`${what} must be a positive whole number of milliseconds`);
  return v;
}

/** How many epochs back a message can still be admitted: the envelope's life, rounded up to whole epochs. */
export function windowEpochs(epochMs: number, envelopeTtlMs: number): number {
  return Math.ceil(wholeMs('envelope life', envelopeTtlMs) / wholeMs('epoch length', epochMs));
}

export interface GateBookEntry {
  /** The owner's label for the pair: 32 lowercase hex characters (16 random bytes). */
  passId: string;
  pass: Uint8Array;
}

/** The replay records. claim() is ONE step: true if the key is new (or its record has expired), false if a live record holds it. */
export interface GateDedupeStore {
  claim(key: string, nowEpoch: number, keepUntilEpoch: number): boolean;
}

export type GateDecision = { accept: true; passId: string; body: Uint8Array } | { accept: false; reason: Exclude<GateDropReason, 'epoch-window'> } | { accept: false; reason: 'epoch-window'; passId: string /* whose it is: the MAC was right */ };

export function decideGated(args: {
  plaintext: unknown;
  mailboxId: string;
  nowEpoch: number;
  epochMs: number;
  envelopeTtlMs: number;
  book: readonly GateBookEntry[];
  dedupe: GateDedupeStore;
}): GateDecision {
  const { plaintext, mailboxId, nowEpoch, epochMs, envelopeTtlMs, book, dedupe } = args;
  const back = windowEpochs(epochMs, envelopeTtlMs);
  if (typeof nowEpoch !== 'number' || !Number.isSafeInteger(nowEpoch) || nowEpoch < 0) throw new Error('current epoch must be a whole number, 0 or more');
  if (!Array.isArray(book)) throw new Error('the book of passes is required');
  if (!dedupe || typeof dedupe.claim !== 'function') throw new Error('the replay store is required');

  const frame = parseGateFrame(plaintext);
  if (!frame.ok) return { accept: false, reason: frame.reason };

  const idHex = bytesToHex(frame.passId);
  const entry = book.find((e) => e !== null && typeof e === 'object' && e.passId === idHex);
  if (!entry) return { accept: false, reason: 'unknown-pass' };

  if (!verifyGateInnerMac(entry.pass, mailboxId, frame.epoch, frame.msgNonce, frame.body, frame.mac)) return { accept: false, reason: 'no-match' };

  if (frame.epoch < Math.max(0, nowEpoch - back) || frame.epoch > nowEpoch + 1) return { accept: false, reason: 'epoch-window', passId: idHex };

  if (!dedupe.claim(`${idHex}.${bytesToHex(frame.msgNonce)}`, nowEpoch, frame.epoch + back + 1)) return { accept: false, reason: 'duplicate' };

  return { accept: true, passId: idHex, body: frame.body };
}
