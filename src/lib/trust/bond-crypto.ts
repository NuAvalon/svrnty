// src/lib/trust/bond-crypto.ts
/**
 * Trust, second phase (two phones that matched confirm it to each other): the byte crypto. PURE: no store, no I/O, no curve operation.
 *
 * Two people have each tapped Trust and their phones have found out, privately, that it is mutual. Each phone then adds 32 bytes of fresh
 * randomness, both derive one bond key, and each proves to the other that it holds it. This module is only the arithmetic of that exchange:
 *
 *   transcriptHash = SHA-256("svrnty:trust-transcript:v1" || LP(fp_initiator) || LP(fp_responder) || u32 g || runId || shared)
 *   bond key       = HKDF-SHA256(ikm  = LP(pairKey) || LP(r_lo) || LP(r_hi), no salt,
 *                                info = LP("svrnty:bond-key:v1") || LP(fp_lo) || LP(fp_hi) || LP(transcriptHash) || LP(runId) || u64 g, 32 bytes)
 *   confirm_X      = HMAC-SHA256(bond key, LP("svrnty:bond-confirm:v1") || LP(fp_X) || u64 g)
 *
 * initiator = the phone whose update started the matching run, responder = the phone that acknowledged it. The transcript hash names the two
 * people by ROLE (initiator first); the bond key names them by STRING ORDER of their ids (lo, hi), and r_lo is the randomness of the person
 * whose id is fp_lo, whatever role that phone had. So both phones derive the same key from their own point of view.
 * g is the pair's break counter; runId (32 bytes) names the run; shared (32 bytes) is the value the two phones matched on.
 * An id is the person's fingerprint as 64 lower-case hex characters, and LP(fp) is the length prefix of those 64 characters.
 * Integers are big-endian.
 *
 * DENIABLE: nothing here is signed. A confirm is a MAC under a key both people hold, so either of them could have made it.
 *
 * MESSAGE: the whole 81-byte body of one cell.
 *   type u8 | rid 16 | a 32 | b 32          rid = the first 16 bytes of runId
 *   0 FILLER       nothing to say           everything after the type byte is random
 *   1 KEY          a = r of the initiator   b random
 *   2 KEY_CONFIRM  a = r of the responder   b = confirm of the responder
 *   3 CONFIRM      a = confirm of the initiator, b random
 *   4 BREAK        rid, a and b random
 *   5, 6           reserved: read as FILLER, never written
 * Every byte a message does not use is fresh random, so all five look alike and none can be told from a filler without opening the cell.
 *
 * Run: npx tsx --test src/lib/trust/bond-crypto.test.ts
 */
import { hkdf } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { ctEqual } from '../crypto/ct-equal';
import { u64be } from '../crypto/lp-tlv';
import { FILL_BODY_LEN, fillBody, lpBin, lpStr } from './trust-fill';

export const TRANSCRIPT_LABEL = 'svrnty:trust-transcript:v1';
export const BOND_KEY_LABEL = 'svrnty:bond-key:v1';
export const BOND_CONFIRM_LABEL = 'svrnty:bond-confirm:v1';

/** Every message is exactly one cell body. */
export const BOND_MSG_LEN = FILL_BODY_LEN;
export const BOND_RID_LEN = 16;
export const BOND_RANDOM_LEN = 32;
/** The largest break counter this module computes with. */
export const BOND_G_MAX = 2 ** 31;

const RUN_ID_LEN = 32;
const SHARED_LEN = 32;
const PAIR_KEY_LEN = 32;
const HASH_LEN = 32;
const BOND_KEY_LEN = 32;
const CONFIRM_LEN = 32;

const OFF_RID = 1;
const OFF_A = OFF_RID + BOND_RID_LEN; // 17
const OFF_B = OFF_A + 32; // 49

const CANONICAL = /^[0-9a-f]{64}$/;

function needId(fp: string, what: string): void {
  if (typeof fp !== 'string' || !CANONICAL.test(fp)) throw new Error(`bond-crypto: ${what} is not a 64-hex id`);
}

/** Two different people: with one id twice there is no lo and no hi, and no initiator distinct from the responder. */
function needPair(a: string, b: string): void {
  needId(a, 'the first id');
  needId(b, 'the second id');
  if (a === b) throw new Error('bond-crypto: the two ids are the same');
}

function needBytes(b: Uint8Array, len: number, what: string): void {
  if (!(b instanceof Uint8Array) || b.length !== len) throw new Error(`bond-crypto: ${what} is not ${len} bytes`);
}

function needG(g: number): void {
  if (!Number.isInteger(g) || g < 0 || g > BOND_G_MAX) throw new Error('bond-crypto: bad break counter');
}

/** A copy of b[from, to) as a plain byte array, whatever kind of byte array `b` is (some kinds hand out views when sliced). */
function copyOf(b: Uint8Array, from: number, to: number): Uint8Array {
  return new Uint8Array(b.subarray(from, to));
}

function u32be(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, false); // big-endian
  return b;
}

/** 32 fresh bytes from the platform CSPRNG: one phone's contribution to one bond key. Never reused. */
export function newBondRandom(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(BOND_RANDOM_LEN));
}

/** The tag a message carries to name its run: the first 16 bytes of the run id. */
export function bondRid(runId: Uint8Array): Uint8Array {
  needBytes(runId, RUN_ID_LEN, 'the run id');
  return copyOf(runId, 0, BOND_RID_LEN);
}

/**
 * The transcript hash of one matching run, by role. The two fixed-width fields (runId, shared) are checked for their length, so no two
 * different inputs give the same bytes to hash. THROWS on malformed input.
 */
export function transcriptHash(t: { fpInitiator: string; fpResponder: string; g: number; runId: Uint8Array; shared: Uint8Array }): Uint8Array {
  needPair(t.fpInitiator, t.fpResponder);
  needG(t.g);
  needBytes(t.runId, RUN_ID_LEN, 'the run id');
  needBytes(t.shared, SHARED_LEN, 'the shared value');
  return sha256(concatBytes(utf8ToBytes(TRANSCRIPT_LABEL), lpStr(t.fpInitiator), lpStr(t.fpResponder), u32be(t.g), t.runId, t.shared));
}

/** What the transcript hash reads from a match: the other person, the break counter, the run, the matched value, and this phone's role. */
export interface TranscriptMatch {
  peer: string;
  g: number;
  runId: Uint8Array;
  shared: Uint8Array;
  role: 'initiator' | 'responder';
}

/** The transcript hash of a match as THIS phone saw it: the initiator's id goes first, whichever phone computes it. */
export function transcriptHashOf(m: TranscriptMatch, fpMe: string): Uint8Array {
  if (m.role !== 'initiator' && m.role !== 'responder') throw new Error('bond-crypto: unknown role');
  const iStarted = m.role === 'initiator';
  return transcriptHash({ fpInitiator: iStarted ? fpMe : m.peer, fpResponder: iStarted ? m.peer : fpMe, g: m.g, runId: m.runId, shared: m.shared });
}

/** The bond key, 32 bytes. The same on both phones: the ids and the two r values are ordered by id, never by role. THROWS on malformed input. */
export function deriveBondKey(a: {
  pairKey: Uint8Array;
  fpMine: string;
  fpPeer: string;
  rMine: Uint8Array;
  rPeer: Uint8Array;
  runId: Uint8Array;
  transcriptHash: Uint8Array;
  g: number;
}): Uint8Array {
  needBytes(a.pairKey, PAIR_KEY_LEN, 'the pair key');
  needPair(a.fpMine, a.fpPeer);
  needBytes(a.rMine, BOND_RANDOM_LEN, 'my random value');
  needBytes(a.rPeer, BOND_RANDOM_LEN, 'the other random value');
  needBytes(a.runId, RUN_ID_LEN, 'the run id');
  needBytes(a.transcriptHash, HASH_LEN, 'the transcript hash');
  needG(a.g);
  const mineIsLo = a.fpMine < a.fpPeer;
  const [fpLo, fpHi] = mineIsLo ? [a.fpMine, a.fpPeer] : [a.fpPeer, a.fpMine];
  const [rLo, rHi] = mineIsLo ? [a.rMine, a.rPeer] : [a.rPeer, a.rMine];
  const ikm = concatBytes(lpBin(a.pairKey), lpBin(rLo), lpBin(rHi));
  const info = concatBytes(lpStr(BOND_KEY_LABEL), lpStr(fpLo), lpStr(fpHi), lpBin(a.transcriptHash), lpBin(a.runId), u64be(a.g));
  return hkdf(sha256, ikm, undefined, info, BOND_KEY_LEN);
}

/** The confirm value of the person `fpSender` under a bond key, 32 bytes. THROWS on malformed input. */
export function bondConfirm(kAB: Uint8Array, fpSender: string, g: number): Uint8Array {
  needBytes(kAB, BOND_KEY_LEN, 'the bond key');
  needId(fpSender, 'the sender id');
  needG(g);
  return hmac(sha256, kAB, concatBytes(lpStr(BOND_CONFIRM_LABEL), lpStr(fpSender), u64be(g)));
}

/**
 * Check a received confirm against the one `fpSender` must have sent. The caller passes the OTHER person's id: a phone's own confirm sent
 * back to it does not pass. Compared in constant time; anything malformed is `false`, never a throw.
 */
export function verifyBondConfirm(kAB: Uint8Array, fpSender: string, g: number, confirm: Uint8Array): boolean {
  try {
    if (!(confirm instanceof Uint8Array)) return false;
    return ctEqual(bondConfirm(kAB, fpSender, g), confirm);
  } catch {
    return false;
  }
}

export type BondMsg =
  | { type: 0 }
  | { type: 1; rid: Uint8Array; r: Uint8Array }
  | { type: 2; rid: Uint8Array; r: Uint8Array; confirm: Uint8Array }
  | { type: 3; rid: Uint8Array; confirm: Uint8Array }
  | { type: 4 };

/**
 * One message as a cell body: always 81 bytes. It starts as a fresh filler, so every byte the message does not use is random.
 * THROWS on a field of the wrong length or an unknown type: nothing short, padded or half-written is ever returned.
 */
export function encodeBondMsg(m: BondMsg): Uint8Array {
  const out = fillBody();
  switch (m.type) {
    case 0:
      return out;
    case 1:
      needBytes(m.rid, BOND_RID_LEN, 'the run tag');
      needBytes(m.r, BOND_RANDOM_LEN, 'the random value');
      out.set(m.rid, OFF_RID);
      out.set(m.r, OFF_A);
      break;
    case 2:
      needBytes(m.rid, BOND_RID_LEN, 'the run tag');
      needBytes(m.r, BOND_RANDOM_LEN, 'the random value');
      needBytes(m.confirm, CONFIRM_LEN, 'the confirm');
      out.set(m.rid, OFF_RID);
      out.set(m.r, OFF_A);
      out.set(m.confirm, OFF_B);
      break;
    case 3:
      needBytes(m.rid, BOND_RID_LEN, 'the run tag');
      needBytes(m.confirm, CONFIRM_LEN, 'the confirm');
      out.set(m.rid, OFF_RID);
      out.set(m.confirm, OFF_A);
      break;
    case 4:
      break;
    default:
      throw new Error('bond-crypto: unknown message type');
  }
  out[0] = m.type;
  return out;
}

/**
 * Read a cell body. NEVER throws. Anything that is not exactly 81 bytes (short, long, or a message with bytes after it), a reserved type
 * (5, 6) and an unknown type all read as a filler, which the caller drops. The fields are copies: a later change to `b` does not reach them.
 */
export function decodeBondMsg(b: Uint8Array): BondMsg {
  try {
    if (!(b instanceof Uint8Array) || b.length !== BOND_MSG_LEN) return { type: 0 };
    switch (b[0]) {
      case 1:
        return { type: 1, rid: copyOf(b, OFF_RID, OFF_A), r: copyOf(b, OFF_A, OFF_B) };
      case 2:
        return { type: 2, rid: copyOf(b, OFF_RID, OFF_A), r: copyOf(b, OFF_A, OFF_B), confirm: copyOf(b, OFF_B, BOND_MSG_LEN) };
      case 3:
        return { type: 3, rid: copyOf(b, OFF_RID, OFF_A), confirm: copyOf(b, OFF_A, OFF_B) };
      case 4:
        return { type: 4 };
      case 5: // reserved
      case 6: // reserved
      default:
        return { type: 0 };
    }
  } catch {
    return { type: 0 };
  }
}
