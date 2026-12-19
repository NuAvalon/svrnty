// src/lib/sync/roll-frame/roll-frame.ts
//
// The ROLL FRAME codec. One typed frame, the same size for every sender, recipient, roll and content, so the
// relay learns only that a frame was deposited. This file is the codec and its crypto binding: build (sign), seal,
// open (size, seal + gate, strict parse, recipient == me) and verify. It writes no state and calls no network.
// The receive pipeline around it (sender in my book and not blocked, my live pass for the sender, the roll window,
// each section consumer's parse/plan, one commitIfUnchanged) is the receive seam, built on top of this.
//
// WIRE (encoded blob, what the relay stores and counts): exactly ROLL_FRAME_BYTES = 32,766 characters of ASCII JSON,
// the existing living-book hybrid sleeve (X25519 + ML-KEM-1024 -> AES-256-GCM) over a FIXED-length plaintext:
//
//   plaintext (PLAINTEXT_BYTES) = gate part (GATE_FRAME_BYTES, crypto/gate-frame.ts) || frame body
//   frame body (FRAME_BODY_BYTES) = LP(sig.classical) || LP(sig.pq_signature) || header || card || table || psi || zeros
//
// CARRIER: the recipient's v2 mailbox and nothing else. The send planner (v2-send-plan.ts) puts the gate part in front
// of the body; a route without one has no plaintext, and sealRollFrame refuses a plaintext without a gate part. The
// receiver opens with the gate session's opener, which strips it. An opener that skips the gate hands back
// PLAINTEXT_BYTES instead of FRAME_BODY_BYTES, so its frame is refused.
//
//   header  HEADER_BYTES   u8 version(1) || u32be roll || u32be roll seq || sender fp(32) || recipient fp(32)
//                          || u32be CARD_SECTION_BYTES || u32be TABLE_BYTES || u32be PSI_SECTION_BYTES
//                          || pass(32) || pass id(16) || u32be pass seq || sender's v2 mailbox id(32, the hex after 'mbx2_')
//   card    CARD_SECTION_BYTES   u32be len || card delta || zeros     (len <= CARD_DELTA_MAX, on encode AND parse)
//   table   TABLE_BYTES = 150 x 32   trust-line slots, or random cover
//   psi     PSI_SECTION_BYTES = Know part + trust sub-record, each real or cover, supplied by the PSI producer
//   zeros   whatever the signature leaves of SIG_BUDGET; must be zeros on parse (the one unsigned region)
//
// Every section has a fixed length, so the plaintext length is constant and the sealed length is constant by
// construction (sealed = 2,330 + 4 * ceil((n + 16) / 3), measured on dev e03c0e39): no pad search, and no length that
// depends on content. 32,768 itself is unreachable: every sealed length is 2 (mod 4).
//
// SIGNATURE: digest = SHA-256( LP("svrnty:roll-frame:v1") || LP(header) || LP(card)
// || LP(table) || LP(psi) ) over the bytes exactly as carried (cover and fill included); the existing hybrid
// signWithEnvelope signs hex(digest) under DOMAIN_ROLL_FRAME, so its attached classical leg embeds only 64 hex
// characters, never the sections. Verify recomputes the digest from the received sections; a digest is never read from
// the frame. The PQ half is REQUIRED: verifyWithEnvelope alone accepts a classical-only signature, so the frame
// refuses one itself (at assemble, at parse and at verify).

import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, concatBytes, hexToBytes, randomBytes } from '@noble/hashes/utils.js';
import { lpBin, lpStr } from '../../crypto/lp-tlv';
import { signWithEnvelope, verifyWithEnvelope, type EnvelopeSignature } from '../../crypto/sign-envelope';
import { GATE_FRAME_BYTES, GATE_PASS_ID_BYTES, parseGateFrame } from '../../crypto/gate-frame';
import { sealLivingBookHybrid } from '../../crypto/living-book-sleeve';
import { deriveMailboxFp } from '../../crypto/mailbox-envelope';
import { base64ToUint8 } from '../../crypto/pq';
import { encPubFromArmoredPublicKey } from '../../identity/fingerprint';
import { isMailboxIdV2, MAILBOX_ID_V2_PREFIX } from '../../relay/mailbox-auth-v2';
import { asMailboxEnvelopePackage, type EnvelopeOpener } from '../hybrid-dual-read';
import { DOMAIN_ROLL_FRAME } from '../../format/envelope';

// --- Constants (pin 18) ---
/** The encoded blob's exact size. 2 (mod 4), like every sealed length; under the 32 KiB label. */
export const ROLL_FRAME_BYTES = 32_766;
/** The plaintext that seals to exactly ROLL_FRAME_BYTES: (n + 16) is a multiple of 3, so the base64 has no '='. */
export const PLAINTEXT_BYTES = 22_811;
/** The plaintext without the gate part: what buildRollFrameBody returns and what the gate hands back. */
export const FRAME_BODY_BYTES = PLAINTEXT_BYTES - GATE_FRAME_BYTES;
export const HEADER_BYTES = 169;
export const TABLE_SLOT_BYTES = 32;
export const TABLE_SLOTS = 150;
export const TABLE_BYTES = TABLE_SLOTS * TABLE_SLOT_BYTES;
/**
 * The Know part of the PSI section: the size of a BUILT Know region at N = 64 (1 + 16 + 8 + 32 + 64 x 32 + 64 x 32: the
 * 25-byte header, the 32-byte share field, two point sets). Owned by the PSI wire: initiate and cover are padded UP to it.
 */
export const KNOW_PSI_BYTES = 4_153;
/**
 * The trust sub-record: a fixed reserve for the two-person trust exchange, present in EVERY frame, real or cover.
 * Its final form may shrink it before the first real send (free); growing it after that needs a new VERSION.
 */
export const TRUST_SUBRECORD_BYTES = 128;
/**
 * The PSI section: exactly one Know message and exactly one trust sub-record, each real or cover, at fixed positions.
 * Any change moves this one constant, and so the card cap, in one place.
 */
export const PSI_SECTION_BYTES = KNOW_PSI_BYTES + TRUST_SUBRECORD_BYTES;
/** The armored classical leg: 488 B measured on 200 signatures (dev e03c0e39), plus 64 B of room. */
export const CLASSICAL_SIG_MAX = 552;
/** base64 of an ML-DSA-87 signature (4,627 B). */
export const PQ_SIG_CHARS = 6_172;
export const SIG_BUDGET = 4 + CLASSICAL_SIG_MAX + 4 + PQ_SIG_CHARS;
/** Whatever is left: the card section. Derived, so it moves with PSI_SECTION_BYTES and the signature budget. */
export const CARD_SECTION_BYTES = FRAME_BODY_BYTES - SIG_BUDGET - HEADER_BYTES - TABLE_BYTES - PSI_SECTION_BYTES;
/** The largest card delta a frame can carry (the card cap, enforced at encode and at parse). */
export const CARD_DELTA_MAX = CARD_SECTION_BYTES - 4;

const VERSION = 1;
const HEX64 = /^[0-9a-f]{64}$/;
const PASS_ID_HEX = /^[0-9a-f]{32}$/;
const U32_MAX = 0xffff_ffff;
const OFF = { version: 0, roll: 1, rollSeq: 5, sender: 9, recipient: 41, card: 73, table: 77, psi: 81, pass: 85, passId: 117, passSeq: 133, mailbox: 137 } as const;

// --- Types ---
export interface RollFrameHeader {
  version: 1;
  /** roll number, floor((t - epoch) / T); a u32. */
  roll: number;
  /**
   * The sender's build counter WITHIN this roll, strictly increasing from build to build (the scheduled frame, then
   * each frame pulled forward by a break). Per build, not per recipient: every recipient of one build sees the same
   * value. Receivers order a sender's frames on (roll, rollSeq). The builder sets max(last + 1, seconds since the roll
   * began), so a restored device never repeats a lower value inside the same roll. The codec only carries it.
   */
  rollSeq: number;
  /** 64 lowercase hex. */
  senderFp: string;
  recipientFp: string;
  /** The sender's current pass FOR THIS RECIPIENT (32 B). Opaque to the codec. */
  pass: Uint8Array;
  /** The sender's label for that pass: 16 bytes as 32 lowercase hex. The recipient presents it with the pass. */
  passId: string;
  passSeq: number;
  /**
   * The sender's v2 mailbox id, 'mbx2_' + 64 lowercase hex (deriveMailboxIdV2). NOT the id of their sealing key
   * (deriveMailboxFp): nobody polls that one, so a frame naming it would make every answer vanish.
   */
  mailboxId: string;
}

export interface RollFrameSigner {
  classicalPrivateKeyArmored: string;
  passphrase: string;
  /** Required: a roll frame is always hybrid-signed. */
  pqSigningSecretKey: Uint8Array;
}

export interface RollFrameRecipient {
  armoredPublicKey: string;
  pqKemPublicKeyB64: string;
}

export interface RollFrameOpener {
  /** The GATE SESSION's opener (GateSession.wrap): opens the seal, applies the gate, returns the body or null. */
  open: EnvelopeOpener;
  /** My identity fingerprint, 64 lowercase hex: the header's recipient must equal it. */
  myFp: string;
}

export interface RollFrameSenderKeys {
  /** The sender's HELD classical public key (from my book, never from the frame). */
  classicalArmoredPub: string;
  /** The sender's HELD ML-DSA-87 public key. */
  dsaPublic: Uint8Array;
  /** The sender's HELD ML-KEM-1024 public key: with the classical key it gives the sealing-key id a header must not name. */
  pqKemPublicKeyB64: string;
}

/** What a frame body is assembled from. */
export interface RollFrameParts {
  signature: EnvelopeSignature;
  header: RollFrameHeader;
  cardSection: Uint8Array;
  table: Uint8Array;
  psi: Uint8Array;
}

/** A parsed frame body: every section exactly as carried, including the header's raw bytes (what the digest covers). */
export interface ParsedRollFrame extends RollFrameParts {
  headerBytes: Uint8Array;
}

export interface OpenedRollFrame extends ParsedRollFrame {
  /** The card delta out of the card section (length-checked against CARD_DELTA_MAX). */
  cardDelta: Uint8Array;
}

// --- Header ---
function hexField(name: string, v: string): Uint8Array {
  if (typeof v !== 'string' || !HEX64.test(v)) throw new Error(`roll frame: ${name} must be 64 lowercase hex`);
  return hexToBytes(v);
}

function u32Field(name: string, v: number): number {
  if (!Number.isInteger(v) || v < 0 || v > U32_MAX) throw new Error(`roll frame: ${name} must be a u32`);
  return v;
}

/** Encode a header. Throws on any bad field (the sender controls its own inputs). */
export function encodeHeader(h: RollFrameHeader): Uint8Array {
  if (h.version !== VERSION) throw new Error('roll frame: version must be 1');
  if (!(h.pass instanceof Uint8Array) || h.pass.length !== 32) throw new Error('roll frame: pass must be 32 bytes');
  if (typeof h.passId !== 'string' || !PASS_ID_HEX.test(h.passId)) throw new Error('roll frame: passId must be 32 lowercase hex');
  if (!isMailboxIdV2(h.mailboxId)) throw new Error('roll frame: mailboxId must be a v2 mailbox id (mbx2_ + 64 lowercase hex)');
  const out = new Uint8Array(HEADER_BYTES);
  const dv = new DataView(out.buffer);
  out[OFF.version] = VERSION;
  dv.setUint32(OFF.roll, u32Field('roll', h.roll));
  dv.setUint32(OFF.rollSeq, u32Field('rollSeq', h.rollSeq));
  out.set(hexField('senderFp', h.senderFp), OFF.sender);
  out.set(hexField('recipientFp', h.recipientFp), OFF.recipient);
  dv.setUint32(OFF.card, CARD_SECTION_BYTES);
  dv.setUint32(OFF.table, TABLE_BYTES);
  dv.setUint32(OFF.psi, PSI_SECTION_BYTES);
  out.set(h.pass, OFF.pass);
  out.set(hexToBytes(h.passId), OFF.passId);
  dv.setUint32(OFF.passSeq, u32Field('passSeq', h.passSeq));
  out.set(hexToBytes(h.mailboxId.slice(MAILBOX_ID_V2_PREFIX.length)), OFF.mailbox);
  return out;
}

/** Strict parse: exact length, version 1, and the section sizes equal this version's constants. Else null. */
export function parseHeader(b: Uint8Array): RollFrameHeader | null {
  if (b.length !== HEADER_BYTES || b[OFF.version] !== VERSION) return null;
  const dv = new DataView(b.buffer, b.byteOffset, b.length);
  if (dv.getUint32(OFF.card) !== CARD_SECTION_BYTES || dv.getUint32(OFF.table) !== TABLE_BYTES || dv.getUint32(OFF.psi) !== PSI_SECTION_BYTES) {
    return null;
  }
  return {
    version: VERSION,
    roll: dv.getUint32(OFF.roll),
    rollSeq: dv.getUint32(OFF.rollSeq),
    senderFp: bytesToHex(b.subarray(OFF.sender, OFF.sender + 32)),
    recipientFp: bytesToHex(b.subarray(OFF.recipient, OFF.recipient + 32)),
    pass: b.slice(OFF.pass, OFF.pass + 32),
    passId: bytesToHex(b.subarray(OFF.passId, OFF.passId + GATE_PASS_ID_BYTES)),
    passSeq: dv.getUint32(OFF.passSeq),
    mailboxId: MAILBOX_ID_V2_PREFIX + bytesToHex(b.subarray(OFF.mailbox, OFF.mailbox + 32)),
  };
}

// --- Card section ---
/** u32be len || delta || zeros, exactly CARD_SECTION_BYTES. Throws on a delta over CARD_DELTA_MAX (never cut). */
export function encodeCardSection(delta: Uint8Array): Uint8Array {
  if (delta.length > CARD_DELTA_MAX) throw new Error(`roll frame: card delta ${delta.length} B is over the cap ${CARD_DELTA_MAX} B`);
  const out = new Uint8Array(CARD_SECTION_BYTES);
  new DataView(out.buffer).setUint32(0, delta.length);
  out.set(delta, 4);
  return out;
}

/** Strict: exact section length, len <= CARD_DELTA_MAX, every fill byte zero. Returns a copy of the delta, or null. */
export function parseCardSection(s: Uint8Array): Uint8Array | null {
  if (s.length !== CARD_SECTION_BYTES) return null;
  const len = new DataView(s.buffer, s.byteOffset, s.length).getUint32(0);
  if (len > CARD_DELTA_MAX) return null;
  for (let i = 4 + len; i < s.length; i++) if (s[i] !== 0) return null;
  return s.slice(4, 4 + len);
}

// --- Digest ---
export function rollFrameDigest(header: Uint8Array, cardSection: Uint8Array, table: Uint8Array, psi: Uint8Array): Uint8Array {
  return sha256(concatBytes(lpStr(DOMAIN_ROLL_FRAME), lpBin(header), lpBin(cardSection), lpBin(table), lpBin(psi)));
}

// --- Frame body ---
const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: true });

/** The fixed-length frame body. Throws on a classical-only signature or a leg outside its size (sender side). */
export function assembleFrameBody(p: RollFrameParts): Uint8Array {
  const pq = p.signature.pq_signature;
  if (typeof pq !== 'string' || pq.length === 0) throw new Error('roll frame: PQ signature half is required');
  const cl = enc.encode(p.signature.classical);
  const pqb = enc.encode(pq);
  if (cl.length === 0 || cl.length > CLASSICAL_SIG_MAX) throw new Error(`roll frame: classical signature ${cl.length} B outside 1..${CLASSICAL_SIG_MAX}`);
  if (pqb.length !== PQ_SIG_CHARS) throw new Error(`roll frame: PQ signature must be ${PQ_SIG_CHARS} B, got ${pqb.length}`);
  if (p.cardSection.length !== CARD_SECTION_BYTES) throw new Error('roll frame: card section size');
  if (p.table.length !== TABLE_BYTES) throw new Error('roll frame: table section size');
  if (p.psi.length !== PSI_SECTION_BYTES) throw new Error('roll frame: psi section size');
  const out = new Uint8Array(FRAME_BODY_BYTES); // the tail stays zero
  out.set(concatBytes(lpBin(cl), lpBin(pqb), encodeHeader(p.header), p.cardSection, p.table, p.psi));
  return out;
}

/**
 * Strict parse of a frame body (the gate part already stripped), for recipient `myFp`. Null on: a wrong length; a classical leg outside
 * 1..CLASSICAL_SIG_MAX or not UTF-8; a PQ leg not exactly PQ_SIG_CHARS; a bad header; a header recipient that is not
 * me (R1, first half: the sender-in-my-book half is the receive seam's); a non-zero byte after the sections.
 */
export function parseFrameBody(pt: Uint8Array, myFp: string): ParsedRollFrame | null {
  if (pt.length !== FRAME_BODY_BYTES) return null;
  const dv = new DataView(pt.buffer, pt.byteOffset, pt.length);
  const clLen = dv.getUint32(0);
  if (clLen === 0 || clLen > CLASSICAL_SIG_MAX) return null;
  let at = 4 + clLen;
  const pqLen = dv.getUint32(at);
  if (pqLen !== PQ_SIG_CHARS) return null;
  at += 4;
  let classical: string, pq: string;
  try {
    classical = dec.decode(pt.subarray(4, 4 + clLen));
    pq = dec.decode(pt.subarray(at, at + pqLen));
  } catch {
    return null;
  }
  at += pqLen;
  const headerBytes = pt.slice(at, at + HEADER_BYTES);
  const header = parseHeader(headerBytes);
  if (!header || header.recipientFp !== myFp) return null;
  at += HEADER_BYTES;
  const cardSection = pt.slice(at, at + CARD_SECTION_BYTES);
  at += CARD_SECTION_BYTES;
  const table = pt.slice(at, at + TABLE_BYTES);
  at += TABLE_BYTES;
  const psi = pt.slice(at, at + PSI_SECTION_BYTES);
  at += PSI_SECTION_BYTES;
  for (let i = at; i < pt.length; i++) if (pt[i] !== 0) return null;
  return { signature: { classical, pq_signature: pq }, header, headerBytes, cardSection, table, psi };
}

/**
 * Seal the planner's plaintext (gate part, then the frame body) to a recipient with the living-book sleeve; the blob
 * must come out exactly ROLL_FRAME_BYTES. A plaintext without a gate part is refused: a frame has no ungated road.
 */
export async function sealRollFrame(pt: Uint8Array, to: RollFrameRecipient): Promise<string> {
  if (pt.length !== PLAINTEXT_BYTES) throw new Error('roll frame: plaintext size (the gate part, then the frame body)');
  if (!parseGateFrame(pt).ok) throw new Error('roll frame: the gate part is required');
  const blob = await sealLivingBookHybrid(pt, to.armoredPublicKey, to.pqKemPublicKeyB64);
  if (blob.length !== ROLL_FRAME_BYTES || enc.encode(blob).length !== ROLL_FRAME_BYTES) {
    throw new Error(`roll frame: sealed ${blob.length} B, expected ${ROLL_FRAME_BYTES}`); // never deposit an odd size
  }
  return blob;
}

// --- Build / open / verify ---
export interface BuildRollFrameBodyArgs {
  header: RollFrameHeader;
  /** The canonical card delta (may be empty). Over CARD_DELTA_MAX throws; it is never cut. */
  cardDelta: Uint8Array;
  /** TABLE_BYTES of slots, or null for random cover. */
  table: Uint8Array | null;
  /**
   * PSI_SECTION_BYTES, always supplied by the PSI producer, real or cover. It is never filled here: it carries curve
   * points, and random bytes are not a valid cover for them (a recipient could tell), so the producer builds cover
   * with the same functions as a real message.
   */
  psi: Uint8Array;
  signer: RollFrameSigner;
}

/** Sign once over the digest. The result is exactly FRAME_BODY_BYTES: the body the send planner puts its gate part in front of. */
export async function buildRollFrameBody(a: BuildRollFrameBodyArgs): Promise<Uint8Array> {
  // Section sizes and the PQ half are enforced once, by assembleFrameBody (a classical-only signer yields no PQ half).
  const headerBytes = encodeHeader(a.header);
  const cardSection = encodeCardSection(a.cardDelta);
  const table = a.table ? a.table.slice() : randomBytes(TABLE_BYTES);
  if (!(a.psi instanceof Uint8Array)) throw new Error('roll frame: the psi section is required (its producer builds real or cover)');
  const psi = a.psi.slice();
  const signature = await signWithEnvelope(
    DOMAIN_ROLL_FRAME,
    bytesToHex(rollFrameDigest(headerBytes, cardSection, table, psi)),
    a.signer.classicalPrivateKeyArmored,
    a.signer.passphrase,
    a.signer.pqSigningSecretKey,
  );
  return assembleFrameBody({ signature, header: a.header, cardSection, table, psi });
}

/**
 * Receive steps 1-3 and R1's first half: exact encoded size, open the seal through the gate, strict parse, recipient == me.
 * Null on any failure; never throws on hostile input. The signature is NOT checked here: call verifyRollFrame with
 * the sender's HELD keys (looked up by header.senderFp in my book) before trusting anything in the result.
 */
export async function openRollFrame(blob: string, me: RollFrameOpener): Promise<OpenedRollFrame | null> {
  if (typeof blob !== 'string' || blob.length !== ROLL_FRAME_BYTES || enc.encode(blob).length !== ROLL_FRAME_BYTES) return null;
  const pkg = asMailboxEnvelopePackage(blob);
  if (!pkg) return null;
  let body: Uint8Array | null;
  try {
    body = await me.open(pkg);
  } catch {
    return null;
  }
  if (!body) return null;
  const parts = parseFrameBody(body, me.myFp);
  if (!parts) return null;
  const cardDelta = parseCardSection(parts.cardSection);
  if (!cardDelta) return null;
  return { ...parts, cardDelta };
}

/** What verify hands back: every field re-derived from the SIGNED bytes, the only thing a caller should act on. */
export interface VerifiedRollFrame {
  header: RollFrameHeader;
  cardDelta: Uint8Array;
  table: Uint8Array;
  psi: Uint8Array;
}

/**
 * Hybrid verify on the RECOMPUTED digest over the bytes exactly as carried (the header's raw bytes, never a
 * re-encoding of the parsed fields), with the PQ half required. On success it returns the header and the card delta
 * RE-PARSED from those signed bytes, so a caller has one source of truth and can't act on a field verify didn't
 * cover. It also refuses (null) a header object that no longer encodes to the carried bytes, and a header whose
 * mailbox id is the id of the sender's own SEALING key (computed here from the keys I hold for them). Null on any
 * failure; never throws.
 */
export async function verifyRollFrame(f: ParsedRollFrame, sender: RollFrameSenderKeys): Promise<VerifiedRollFrame | null> {
  try {
    // Copy everything the caller passed BEFORE the first await, and use only the copies from here on: a caller that
    // changes its own buffers, header object, signature or key while verify is pending must not get back values
    // other than the ones that were digested and checked.
    const headerBytes = f.headerBytes.slice();
    const cardSection = f.cardSection.slice();
    const table = f.table.slice();
    const psi = f.psi.slice();
    const signature = { ...f.signature };
    if (typeof signature.pq_signature !== 'string' || signature.pq_signature.length === 0) return null;
    if (!(sender.dsaPublic instanceof Uint8Array) || sender.dsaPublic.length === 0) return null;
    const dsaPublic = sender.dsaPublic.slice();
    const { classicalArmoredPub, pqKemPublicKeyB64 } = sender;
    const again = encodeHeader(f.header); // throws on a malformed object: caught, null
    if (again.length !== headerBytes.length || again.some((b, i) => b !== headerBytes[i])) return null;
    const digest = rollFrameDigest(headerBytes, cardSection, table, psi);
    if (!(await verifyWithEnvelope(DOMAIN_ROLL_FRAME, bytesToHex(digest), signature, classicalArmoredPub, dsaPublic))) {
      return null;
    }
    const sealingKeyId = deriveMailboxFp(await encPubFromArmoredPublicKey(classicalArmoredPub), base64ToUint8(pqKemPublicKeyB64));
    const header = parseHeader(headerBytes);
    if (header?.mailboxId === MAILBOX_ID_V2_PREFIX + sealingKeyId) return null;
    const cardDelta = parseCardSection(cardSection); // the receive-side card cap and zero fill: parse doesn't check them
    if (!header || !cardDelta) return null;
    return { header, cardDelta, table, psi };
  } catch {
    return null;
  }
}
