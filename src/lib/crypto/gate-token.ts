// src/lib/crypto/gate-token.ts
// The blinded mailbox gate: the PURE primitives. No storage, no network, no clock, no importer yet.
//
// A PASS is 32 fresh random bytes shared by one pair of contacts. It is never derived from anything public (a fingerprint, an id, a card), so nobody who
// only sees public values can compute a token.
//   token  t = HMAC-SHA256(pass, token-domain || mailbox id (32 bytes) || epoch (8 bytes, big endian))      what a sender presents to the relay
//   stored   = SHA-256(stored-domain || t)                                                                  what the relay keeps: a leaked copy cannot be presented
//   inner  m = HMAC-SHA256(pass, inner-domain || mailbox id || epoch || msg_nonce (16) || SHA-256(body))     rides INSIDE the sealed message, under the pass the relay never sees
// The relay sees t at every deposit, so a token alone proves nothing to the OWNER's client: only m, which the relay cannot compute, does (the client is the authority,
// the relay is a filter). Each of the three is bound to a different domain string, so the three values can never be equal or stand in for one another.
// Every input has a fixed width, so the concatenation is unambiguous with no length prefixes. Anything malformed is refused (the throwing functions throw; verify
// returns false and never throws).
//
// The epoch LENGTH is an open decision of the owner of the product: gateEpochMs() refuses until it is made. epochAt takes the length as an argument.
// No function here keeps, returns or changes an input (the caller zeroes its own pass when it is done).

import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { ctEqual } from './ct-equal';

export const GATE_TOKEN_DOMAIN = 'svrnty:gate:v1';
export const GATE_STORED_DOMAIN = 'svrnty:gate-stored:v1';
export const GATE_INNER_DOMAIN = 'svrnty:gate-inner:v1';
export const GATE_PASS_BYTES = 32;
export const GATE_NONCE_BYTES = 16;
export const GATE_TAG_BYTES = 32;
const MAILBOX_ID_V2 = /^mbx2_[0-9a-f]{64}$/;

function bytesOf(what: string, v: unknown, length: number): Uint8Array {
  if (!(v instanceof Uint8Array) || v.length !== length) throw new Error(`${what} must be exactly ${length} bytes`);
  return v;
}

/** The 32 bytes behind a v2 mailbox id. Only the v2 shape is accepted (the gate is for new identities). */
function mailboxIdBytes(mailboxId: unknown): Uint8Array {
  if (typeof mailboxId !== 'string' || !MAILBOX_ID_V2.test(mailboxId)) throw new Error('mailbox id must be a v2 mailbox id');
  return hexToBytes(mailboxId.slice(5));
}

function epochBytes(epoch: unknown): Uint8Array {
  if (typeof epoch !== 'number' || !Number.isSafeInteger(epoch) || epoch < 0) throw new Error('epoch must be an integer in 0..2^53-1');
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(epoch), false);
  return out;
}

/** A fresh pass for one pair. Takes no input, so no public value can feed it. */
export function newGatePass(): Uint8Array {
  const b = new Uint8Array(GATE_PASS_BYTES);
  crypto.getRandomValues(b);
  return b;
}

/** A fresh per-message nonce, chosen by the sender and sealed inside the message. */
export function newMsgNonce(): Uint8Array {
  const b = new Uint8Array(GATE_NONCE_BYTES);
  crypto.getRandomValues(b);
  return b;
}

/** The token a sender presents for this mailbox in this epoch. */
export function gateToken(pass: Uint8Array, mailboxId: string, epoch: number): Uint8Array {
  return hmac(sha256, bytesOf('pass', pass, GATE_PASS_BYTES), concatBytes(utf8ToBytes(GATE_TOKEN_DOMAIN), mailboxIdBytes(mailboxId), epochBytes(epoch)));
}

/** What the relay stores for a token. */
export function gateStored(token: Uint8Array): Uint8Array {
  return sha256(concatBytes(utf8ToBytes(GATE_STORED_DOMAIN), bytesOf('token', token, GATE_TAG_BYTES)));
}

/** The MAC that rides inside the sealed message: it binds the pass, the mailbox, the epoch, the message nonce and the body. */
export function gateInnerMac(pass: Uint8Array, mailboxId: string, epoch: number, msgNonce: Uint8Array, body: Uint8Array): Uint8Array {
  if (!(body instanceof Uint8Array)) throw new Error('body must be bytes');
  return hmac(
    sha256,
    bytesOf('pass', pass, GATE_PASS_BYTES),
    concatBytes(utf8ToBytes(GATE_INNER_DOMAIN), mailboxIdBytes(mailboxId), epochBytes(epoch), bytesOf('msg nonce', msgNonce, GATE_NONCE_BYTES), sha256(body)),
  );
}

/** True only for the exact MAC. Compared in constant time; anything malformed is false, never a throw. */
export function verifyGateInnerMac(pass: Uint8Array, mailboxId: string, epoch: number, msgNonce: Uint8Array, body: Uint8Array, presented: Uint8Array): boolean {
  try {
    if (!(presented instanceof Uint8Array)) return false;
    return ctEqual(gateInnerMac(pass, mailboxId, epoch, msgNonce, body), presented);
  } catch {
    return false;
  }
}

/** Not chosen yet. The length of an epoch decides how fast a block takes effect and how often an owner uploads; it is the owner of the product's call. */
const GATE_EPOCH_MS: number | null = null;

export function gateEpochMs(): number {
  if (GATE_EPOCH_MS === null) throw new Error('the gate epoch length is not chosen yet (an open decision)');
  return GATE_EPOCH_MS;
}

/** The epoch number a time falls in: floor(now / length). Both are whole numbers of milliseconds. */
export function epochAt(nowMs: number, epochMs: number): number {
  if (typeof nowMs !== 'number' || !Number.isSafeInteger(nowMs) || nowMs < 0) throw new Error('time must be a whole number of milliseconds, 0 or more');
  if (typeof epochMs !== 'number' || !Number.isSafeInteger(epochMs) || epochMs <= 0) throw new Error('epoch length must be a positive whole number of milliseconds');
  return Math.floor(nowMs / epochMs);
}
