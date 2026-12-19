// src/lib/trust/psi-section.ts
// The Know section of the roll frame: ONE fixed-size region that holds a PSI initiate, a PSI respond, or cover.
//
//   region (KNOW_REGION_BYTES = 4,153 at N = 64)
//     kind u8 (0 cover | 1 initiate | 2 respond)
//     session id (16)
//     expiry u32be: a ROLL NUMBER (not a wall clock), header roll <= expiry <= header roll + 2, else the region is cover
//     flags u32be: no bit is allowed yet (ALLOWED_FLAGS_MASK = 0); any set bit makes the region cover
//     share field (32): opaque to this codec; the consumer decides what it means. It is carried in EVERY region, cover included, and is random in a
//       region that carries nothing, so a region with a meaning cannot be told from one without.
//     body (2 * N * 32):
//       initiate = N own points | N filler points
//       respond  = N own points | N re-blinded points
//       cover    = 2 * N filler points
//
// Every point is a 32-byte x25519 output, built by the same function whether it is real, padding or filler, so a region of one kind cannot be
// told from another by its points. This file is a PURE codec: it knows nothing about contacts, sessions, rolls or the network, it imports only
// the curve and byte helpers, and it never touches Node's Buffer (it runs in the browser bundle).
//
// DECODE IS TOTAL. A region that is wrong in ANY way (length, kind, flags, expiry, a refused point, a duplicate) decodes to
// { kind: 'cover', reason }: it never throws, so the frame around it still lands. ENCODE throws on bad input, because the sender controls its own inputs.
import { x25519 } from '@noble/curves/ed25519.js';
import { hexToBytes, randomBytes } from '@noble/hashes/utils.js';

/** A source of random bytes. Production uses the platform's; tests pass a deterministic one. */
export type Rng = (n: number) => Uint8Array;

export const PSI_N = 64;
export const POINT_BYTES = 32;
export const SESSION_ID_BYTES = 16;
export const SHARE_FIELD_BYTES = 32;
export const KNOW_HEADER_BYTES = 1 + SESSION_ID_BYTES + 4 + 4 + SHARE_FIELD_BYTES;
export const KNOW_REGION_BYTES = KNOW_HEADER_BYTES + 2 * PSI_N * POINT_BYTES;
/** A section is valid for this many rolls past the roll of the frame that carries it. */
export const EXPIRY_MAX_AHEAD_ROLLS = 2;
/** The flag bits a decoder accepts. None yet: a set bit is cover, so a later version can give a bit a meaning without a silent mismatch. */
export const ALLOWED_FLAGS_MASK = 0;

const KIND_COVER = 0;
const KIND_INITIATE = 1;
const KIND_RESPOND = 2;
const U32_MAX = 0xffffffff;
const OFF_KIND = 0;
const OFF_SESSION = 1;
const OFF_EXPIRY = 17;
const OFF_FLAGS = 21;
const OFF_SHARE = 25;

export type CoverReason = 'declared' | 'length' | 'kind' | 'flags' | 'expiry' | 'point' | 'duplicate';
/** `shareField` is a copy of the 32 header bytes, present whenever the header itself is usable (right length, known kind, no refused flag), cover included. */
export type KnowSection =
  | { kind: 'cover'; reason: CoverReason; shareField: Uint8Array | null }
  | { kind: 'initiate'; sessionId: Uint8Array; expiryRoll: number; shareField: Uint8Array; own: Uint8Array[] }
  | { kind: 'respond'; sessionId: Uint8Array; expiryRoll: number; shareField: Uint8Array; own: Uint8Array[]; reblinded: Uint8Array[] };

// --- Points -----------------------------------------------------------------------------------------------------------------------------------

// The canonical u-coordinates of the small-order points of Curve25519 (order 1, 2, 4, 8). A point of small order carries no secret and
// would make a blinded value a constant, so none is ever accepted.
const SMALL_ORDER: ReadonlyArray<Uint8Array> = [
  '00'.repeat(32),
  '01' + '00'.repeat(31),
  'e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800',
  '5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157',
  'ec' + 'ff'.repeat(30) + '7f',
].map((h) => hexToBytes(h));

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/** u < p = 2^255 - 19, with the top bit clear (the canonical little-endian encoding). */
function isCanonical(p: Uint8Array): boolean {
  if (p[31] & 0x80) return false;
  if (p[31] < 0x7f) return true;
  for (let i = 30; i >= 1; i--) if (p[i] < 0xff) return true;
  return p[0] < 0xed;
}

/** A usable point: 32 bytes, canonical, and not of small order. */
export function isAcceptablePoint(p: unknown): boolean {
  if (!(p instanceof Uint8Array) || p.length !== POINT_BYTES) return false;
  if (!isCanonical(p)) return false;
  for (const s of SMALL_ORDER) if (sameBytes(p, s)) return false;
  return true;
}

/**
 * A point that looks like a real one: x25519(random secret, random u). A real point is x25519(secret, H(fp)) with H(fp) an arbitrary
 * u-coordinate, so the two have the same distribution, including the fact that about half of them lie on the curve's twist.
 */
export function dummyPoint(rng: Rng = randomBytes): Uint8Array {
  for (let attempt = 0; attempt < 16; attempt++) {
    let out: Uint8Array;
    try {
      out = x25519.getSharedSecret(rng(32), rng(32));
    } catch {
      continue; // a degenerate u is refused by the curve library: draw again
    }
    if (isAcceptablePoint(out)) return out;
  }
  throw new Error('psi-section: could not draw an acceptable point');
}

function randomBelow(n: number, rng: Rng): number {
  const limit = 65536 - (65536 % n);
  for (;;) {
    const b = rng(2);
    const v = (b[0] << 8) | b[1];
    if (v < limit) return v % n;
  }
}

/** Pad a set of real points up to exactly PSI_N with dummy points and shuffle, so the real count cannot be read from the section. */
export function padToN(real: Uint8Array[], rng: Rng = randomBytes): Uint8Array[] {
  if (real.length > PSI_N) throw new Error('psi-section: more than PSI_N points');
  const seen = new Set<string>();
  const out: Uint8Array[] = [];
  const add = (p: Uint8Array) => {
    const key = hex(p);
    if (seen.has(key)) throw new Error('psi-section: duplicate point');
    seen.add(key);
    out.push(p.slice());
  };
  for (const p of real) {
    if (!isAcceptablePoint(p)) throw new Error('psi-section: a refused point');
    add(p);
  }
  while (out.length < PSI_N) {
    const d = dummyPoint(rng);
    if (!seen.has(hex(d))) add(d);
  }
  for (let i = out.length - 1; i > 0; i--) {
    const j = randomBelow(i + 1, rng);
    const t = out[i];
    out[i] = out[j];
    out[j] = t;
  }
  return out;
}

function hex(b: Uint8Array): string {
  let s = '';
  for (let i = 0; i < b.length; i++) s += (b[i] < 16 ? '0' : '') + b[i].toString(16);
  return s;
}

// --- Encode -----------------------------------------------------------------------------------------------------------------------------------

export interface EncodeBase {
  sessionId: Uint8Array;
  expiryRoll: number;
  /** 32 bytes, opaque here. Random when it carries nothing. */
  shareField: Uint8Array;
  /** Must stay inside ALLOWED_FLAGS_MASK (none today). */
  flags?: number;
}

function checkSet(set: Uint8Array[], count: number, name: string, unique: boolean): void {
  if (!Array.isArray(set) || set.length !== count) throw new Error(`psi-section: ${name} must hold exactly ${count} points`);
  const seen = new Set<string>();
  for (const p of set) {
    if (!isAcceptablePoint(p)) throw new Error(`psi-section: ${name} holds a refused point`);
    if (unique) {
      const key = hex(p);
      if (seen.has(key)) throw new Error(`psi-section: ${name} holds a duplicate point`);
      seen.add(key);
    }
  }
}

function writeHeader(out: Uint8Array, kind: number, a: EncodeBase): void {
  if (!(a.sessionId instanceof Uint8Array) || a.sessionId.length !== SESSION_ID_BYTES) throw new Error('psi-section: session id must be 16 bytes');
  if (!Number.isInteger(a.expiryRoll) || a.expiryRoll < 0 || a.expiryRoll > U32_MAX) throw new Error('psi-section: expiry must be a u32');
  const flags = a.flags ?? 0;
  if (!Number.isInteger(flags) || flags < 0 || flags > U32_MAX || ((flags & ~ALLOWED_FLAGS_MASK) >>> 0) !== 0) throw new Error('psi-section: a flag bit that is not allowed');
  if (!(a.shareField instanceof Uint8Array) || a.shareField.length !== SHARE_FIELD_BYTES) throw new Error('psi-section: the share field must be 32 bytes');
  const dv = new DataView(out.buffer, out.byteOffset, out.byteLength);
  out[OFF_KIND] = kind;
  out.set(a.sessionId, OFF_SESSION);
  dv.setUint32(OFF_EXPIRY, a.expiryRoll);
  dv.setUint32(OFF_FLAGS, flags);
  out.set(a.shareField, OFF_SHARE);
}

function writePoints(out: Uint8Array, start: number, ...sets: Uint8Array[][]): void {
  let off = start;
  for (const set of sets) for (const p of set) {
    out.set(p, off);
    off += POINT_BYTES;
  }
}

export function encodeInitiate(a: EncodeBase & { own: Uint8Array[]; filler: Uint8Array[] }): Uint8Array {
  checkSet(a.own, PSI_N, 'own', true);
  checkSet(a.filler, PSI_N, 'filler', false);
  const out = new Uint8Array(KNOW_REGION_BYTES);
  writeHeader(out, KIND_INITIATE, a);
  writePoints(out, KNOW_HEADER_BYTES, a.own, a.filler);
  return out;
}

export function encodeRespond(a: EncodeBase & { own: Uint8Array[]; reblinded: Uint8Array[] }): Uint8Array {
  checkSet(a.own, PSI_N, 'own', true);
  checkSet(a.reblinded, PSI_N, 'reblinded', true);
  const mine = new Set(a.own.map(hex));
  if (a.reblinded.some((p) => mine.has(hex(p)))) throw new Error('psi-section: a point is in both sets');
  const out = new Uint8Array(KNOW_REGION_BYTES);
  writeHeader(out, KIND_RESPOND, a);
  writePoints(out, KNOW_HEADER_BYTES, a.own, a.reblinded);
  return out;
}

export function encodeCover(a: EncodeBase & { filler: Uint8Array[] }): Uint8Array {
  checkSet(a.filler, 2 * PSI_N, 'filler', false);
  const out = new Uint8Array(KNOW_REGION_BYTES);
  writeHeader(out, KIND_COVER, a);
  writePoints(out, KNOW_HEADER_BYTES, a.filler);
  return out;
}

// --- Decode (total) ---------------------------------------------------------------------------------------------------------------------------

const cover = (reason: CoverReason, shareField: Uint8Array | null = null): KnowSection => ({ kind: 'cover', reason, shareField });

function readSet(bytes: Uint8Array, from: number): Uint8Array[] {
  const out: Uint8Array[] = [];
  for (let i = 0; i < PSI_N; i++) out.push(bytes.slice(from + i * POINT_BYTES, from + (i + 1) * POINT_BYTES));
  return out;
}

/** Every point acceptable and no two equal. */
function cleanSet(set: Uint8Array[]): CoverReason | null {
  const seen = new Set<string>();
  for (const p of set) {
    if (!isAcceptablePoint(p)) return 'point';
    const key = hex(p);
    if (seen.has(key)) return 'duplicate';
    seen.add(key);
  }
  return null;
}

/**
 * Read one Know region from a frame whose header roll is `headerRoll`. Never throws: anything wrong is `{ kind: 'cover' }`.
 * The returned points are copies, so changing the input afterwards changes nothing here.
 */
export function decodeKnowRegion(bytes: Uint8Array, headerRoll: number): KnowSection {
  if (!(bytes instanceof Uint8Array) || bytes.length !== KNOW_REGION_BYTES) return cover('length');
  const kind = bytes[OFF_KIND];
  if (kind !== KIND_COVER && kind !== KIND_INITIATE && kind !== KIND_RESPOND) return cover('kind');
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const flags = dv.getUint32(OFF_FLAGS);
  if (((flags & ~ALLOWED_FLAGS_MASK) >>> 0) !== 0) return cover('flags');
  // From here the header is usable, so the share field is returned with every outcome, a declared cover included.
  const shareField = bytes.slice(OFF_SHARE, OFF_SHARE + SHARE_FIELD_BYTES);
  if (kind === KIND_COVER) return cover('declared', shareField);
  if (!Number.isInteger(headerRoll) || headerRoll < 0 || headerRoll > U32_MAX) return cover('expiry', shareField);
  const expiryRoll = dv.getUint32(OFF_EXPIRY);
  if (expiryRoll < headerRoll || expiryRoll > headerRoll + EXPIRY_MAX_AHEAD_ROLLS) return cover('expiry', shareField);
  const sessionId = bytes.slice(OFF_SESSION, OFF_SESSION + SESSION_ID_BYTES);
  const own = readSet(bytes, KNOW_HEADER_BYTES);
  const badOwn = cleanSet(own);
  if (badOwn) return cover(badOwn, shareField);
  if (kind === KIND_INITIATE) return { kind: 'initiate', sessionId, expiryRoll, shareField, own };
  const reblinded = readSet(bytes, KNOW_HEADER_BYTES + PSI_N * POINT_BYTES);
  const badRb = cleanSet(reblinded);
  if (badRb) return cover(badRb, shareField);
  const mine = new Set(own.map(hex));
  if (reblinded.some((p) => mine.has(hex(p)))) return cover('duplicate', shareField);
  return { kind: 'respond', sessionId, expiryRoll, shareField, own, reblinded };
}
