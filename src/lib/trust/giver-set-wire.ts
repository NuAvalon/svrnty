// src/lib/trust/giver-set-wire.ts
// The GIVER's set as it travels to the joiner: one fixed-size body, sealed in the same hybrid mailbox envelope as every other deposit. After the giver's own Admit
// committed the joiner's set, this is how the joiner gets the giver's pass: which of the joiner's sets it answers, the pass the giver issued to the joiner (its id,
// the pass, its sequence), the giver's v2 mailbox id, the relay origin the giver is on, and both fingerprints. Pure: no I/O, no store.
//
// AUTHENTICATION IS A MAC, NOT A SIGNATURE. The joiner made the set's pair key and the giver got it only in the joiner's answer, so a tag that verifies under THAT
// set's key proves the sender holds that set (admitted that Grow). Either end could have made the tag, so it proves nothing to a third party.
//
//   K_mac = HKDF-SHA256(ikm = the set's pair key, salt = none, info = utf8("svrnty:giver-set-mac:v1"), L = 32)
//   mac   = HMAC-SHA256(K_mac, utf8(the body's nine fields as JSON, in the order below, without `mac` and `pad`))
//
// Both fingerprints are inside the MAC, so a body re-deposited to a third person, or renamed to another sender, does not verify.
//
// THE RELAY ORIGIN is the giver's own: scheme, host and port of the relay the giver's app talks to, in exactly one spelling (isRelayOrigin). It is inside the
// seal (the relay does not read it) and inside the MAC (nobody but a holder of the set can change it). This module only carries it: what a receiver does with a
// set from another relay is the accept's rule.
//
// SHAPE (inside the seal; the relay sees only the envelope). One JSON object, keys in exactly this order, exactly GIVER_SET_WIRE_BYTES bytes of ASCII:
//   type, set_pass_id, giver_pass_id, giver_pass, giver_pass_seq, giver_mailbox_id, relay_origin, giver_fingerprint, joiner_fingerprint, mac, pad
// `type` comes first and carries the version. `pad` is '0' characters up to the fixed size, the size the joiner's answer pads its envelope to, so the length says
// nothing about the sequence's digits or the origin's length. NOT CLAIMED: that the relay cannot tell this message from a joiner's answer. That answer's sealed body is its padded
// envelope PLUS a signature, so it is longer on the wire (measured: 28,926 characters against 13,274 here). The reader checks the length BEFORE it parses anything, then every field's exact width (for the origin: its one spelling), then that the body is byte for byte
// what the writer would have produced (no extra key, no other order, no trailing byte). An unknown type or version is refused exactly like a malformed body: null.
//
// The pass and the pair key never appear in an error message: a build error names the FIELD only.

import { hkdf } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { ctEqual } from '@/lib/crypto/ct-equal';
import { JOINER_PAD_FLOOR } from './joiner-response';

/** Wire discriminator inside the sealed body. Not routed by this build's receive path yet: until it is, a body of this type is a quiet non-message there. */
export const GIVER_SET_V1_TYPE = 'svrnty-giver-set-v1';
export const GIVER_SET_MAC_DOMAIN = 'svrnty:giver-set-mac:v1';
/** Every body is exactly this many bytes: the floor the joiner's answer pads its envelope to. */
export const GIVER_SET_WIRE_BYTES = JOINER_PAD_FLOOR;

const HEX32 = /^[0-9a-f]{32}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const MAILBOX_V2 = /^mbx2_[0-9a-f]{64}$/;
const U32_MAX = 0xffff_ffff;
/** The longest relay origin a body carries. */
export const RELAY_ORIGIN_MAX = 255;
const ORIGIN_CHARS = /^https?:\/\/[a-z0-9.:[\]-]+$/;

/**
 * Is this a relay origin in the ONE spelling a body carries: scheme, host and port exactly as URL.origin gives them (http or https, lower case, the port only
 * when it is not the scheme's own), at most RELAY_ORIGIN_MAX characters? No path, no trailing slash, no user, no query. Never throws.
 */
export function isRelayOrigin(x: unknown): x is string {
  if (typeof x !== 'string' || x.length > RELAY_ORIGIN_MAX || !ORIGIN_CHARS.test(x)) return false;
  try {
    return new URL(x).origin === x;
  } catch {
    return false;
  }
}

/**
 * This device's own relay origin, from the function its caller passes: no module here knows where the app is served from, so the caller says. Null when there
 * is none, when it is not in the one spelling, or when the source throws. An unknown origin is never a match: nothing is sent with it or compared with it.
 */
export function ownRelayOrigin(source: () => string | null): string | null {
  try {
    const origin = source();
    return isRelayOrigin(origin) ? origin : null;
  } catch {
    return null;
  }
}

/** What the message says, in the store's spellings. */
export interface GiverSetBody {
  /** The id of the JOINER's pass this answers: which of the joiner's sets (32 lower-case hex). */
  setPassId: string;
  /** The giver's pass for the joiner: its id (32 lower-case hex), the pass (64 lower-case hex) and its issue sequence (0..2^32-1). */
  giverPassId: string;
  giverPass: string;
  giverPassSeq: number;
  /** The giver's v2 mailbox id: 'mbx2_' + 64 lower-case hex. */
  giverMailboxId: string;
  /** The relay origin the GIVER is on, in the one spelling isRelayOrigin takes (for example 'https://relay.example'). */
  relayOrigin: string;
  /** Both people, as canonical ids (64 lower-case hex). */
  giverFingerprint: string;
  joinerFingerprint: string;
}

/** A parsed body and its tag (64 lower-case hex). Nothing in it is authenticated until giverSetMacOk says so under the named set's key. */
export interface GiverSetWire extends GiverSetBody {
  mac: string;
}

/** Thrown at BUILD time for a field the sender got wrong. Carries the field's NAME, never its value (it may be the pass or the pair key). */
export class GiverSetBuildError extends Error {
  constructor(public readonly field: string) {
    super(`giver set build refused (field ${field})`);
    this.name = 'GiverSetBuildError';
  }
}

/** The name of the first bad field, or null. The one strict check, used by the writer and the reader alike. */
function bodyProblem(b: GiverSetBody): string | null {
  if (typeof b.setPassId !== 'string' || !HEX32.test(b.setPassId)) return 'setPassId';
  if (typeof b.giverPassId !== 'string' || !HEX32.test(b.giverPassId)) return 'giverPassId';
  if (typeof b.giverPass !== 'string' || !HEX64.test(b.giverPass)) return 'giverPass';
  if (typeof b.giverPassSeq !== 'number' || !Number.isInteger(b.giverPassSeq) || b.giverPassSeq < 0 || b.giverPassSeq > U32_MAX) return 'giverPassSeq';
  if (typeof b.giverMailboxId !== 'string' || !MAILBOX_V2.test(b.giverMailboxId)) return 'giverMailboxId';
  if (!isRelayOrigin(b.relayOrigin)) return 'relayOrigin';
  if (typeof b.giverFingerprint !== 'string' || !HEX64.test(b.giverFingerprint)) return 'giverFingerprint';
  if (typeof b.joinerFingerprint !== 'string' || !HEX64.test(b.joinerFingerprint)) return 'joinerFingerprint';
  return null;
}

/** The nine fields the tag covers, in wire order. */
function macFields(b: GiverSetBody): Record<string, unknown> {
  return {
    type: GIVER_SET_V1_TYPE,
    set_pass_id: b.setPassId,
    giver_pass_id: b.giverPassId,
    giver_pass: b.giverPass,
    giver_pass_seq: b.giverPassSeq,
    giver_mailbox_id: b.giverMailboxId,
    relay_origin: b.relayOrigin,
    giver_fingerprint: b.giverFingerprint,
    joiner_fingerprint: b.joinerFingerprint,
  };
}

function tagFor(b: GiverSetBody, pairKey: Uint8Array): Uint8Array {
  const k = hkdf(sha256, pairKey, undefined, utf8ToBytes(GIVER_SET_MAC_DOMAIN), 32);
  return hmac(sha256, k, utf8ToBytes(JSON.stringify(macFields(b))));
}

/** The body as the fixed-size string, given its tag. */
function serialize(b: GiverSetBody, mac: string): string {
  const unpadded = JSON.stringify({ ...macFields(b), mac, pad: '' });
  return JSON.stringify({ ...macFields(b), mac, pad: '0'.repeat(GIVER_SET_WIRE_BYTES - unpadded.length) });
}

/**
 * Build the body under the set's pair key (64 lower-case hex): exactly GIVER_SET_WIRE_BYTES ASCII characters. THROWS GiverSetBuildError naming the bad field.
 */
export function encodeGiverSet(body: GiverSetBody, pairKeyHex: string): string {
  const bad = bodyProblem(body);
  if (bad !== null) throw new GiverSetBuildError(bad);
  if (typeof pairKeyHex !== 'string' || !HEX64.test(pairKeyHex)) throw new GiverSetBuildError('pairKey');
  return serialize(body, bytesToHex(tagFor(body, hexToBytes(pairKeyHex))));
}

/**
 * The inner-wire type gate: exactly this shape and size, or null (never throws). The length is checked first, before anything is parsed, so an oversize or a
 * truncated body costs nothing. Another type, a later version, an extra or missing key, another key order, a wrong width, a pad that is not all '0' and a
 * trailing byte are all the same answer.
 */
export function parseGiverSetWire(innerUtf8: string): GiverSetWire | null {
  if (typeof innerUtf8 !== 'string' || innerUtf8.length !== GIVER_SET_WIRE_BYTES) return null;
  try {
    const o = JSON.parse(innerUtf8) as Record<string, unknown>;
    if (!o || typeof o !== 'object' || Array.isArray(o)) return null;
    const body: GiverSetBody = {
      setPassId: o.set_pass_id as string,
      giverPassId: o.giver_pass_id as string,
      giverPass: o.giver_pass as string,
      giverPassSeq: o.giver_pass_seq as number,
      giverMailboxId: o.giver_mailbox_id as string,
      relayOrigin: o.relay_origin as string,
      giverFingerprint: o.giver_fingerprint as string,
      joinerFingerprint: o.joiner_fingerprint as string,
    };
    if (bodyProblem(body) !== null) return null;
    if (typeof o.mac !== 'string' || !HEX64.test(o.mac)) return null;
    // THE ONE RULE for everything else: byte for byte what the writer produces from these fields. So the type and version, the keys and their order, the pad
    // (all '0', the exact count) and the spelling of the number are each exactly one value; anything else differs here and is refused.
    if (serialize(body, o.mac) !== innerUtf8) return null;
    return { ...body, mac: o.mac };
  } catch {
    return null;
  }
}

/** The same gate over the opened bytes: the byte length is checked before anything is decoded. */
export function parseGiverSetBytes(inner: Uint8Array): GiverSetWire | null {
  if (!(inner instanceof Uint8Array) || inner.length !== GIVER_SET_WIRE_BYTES) return null;
  return parseGiverSetWire(new TextDecoder().decode(inner));
}

/** Does the tag verify under THIS set's pair key (64 lower-case hex)? Constant-time compare; any malformed input is false, never a throw. */
export function giverSetMacOk(wire: GiverSetWire, pairKeyHex: string): boolean {
  try {
    if (typeof pairKeyHex !== 'string' || !HEX64.test(pairKeyHex) || bodyProblem(wire) !== null || !HEX64.test(wire.mac)) return false;
    return ctEqual(tagFor(wire, hexToBytes(pairKeyHex)), hexToBytes(wire.mac));
  } catch {
    return false;
  }
}
