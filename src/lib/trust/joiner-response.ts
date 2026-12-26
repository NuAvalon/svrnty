// src/lib/trust/joiner-response.ts
// R1 pending-joiner RETURN-CHANNEL crypto — the KNOWN-tier handshake that closes the one-directional
// Grow asymmetry. This is the crypto standalone; the caller wires the deposit
// (JoinerCeremony persistEdge), the consume (live-book-poll), and the 3-state machine around it.
//
// THE BUG THIS FIXES. Alice (giver) shares a Grow card via a relay code / QR. Bob (joiner) imports it
// and adds Alice — but the flow is ONE-DIRECTIONAL: Alice never learns Bob added her, so the edge is
// not mutual, so the already-live contact.update wire (0.4) has no Bob-edge to propagate along ("no
// connect → no send"). This module is the RETURN CHANNEL: after Bob adds Alice, Bob
// signs a self-asserted identity claim and deposits it (per-peer-encrypted) to Alice's mailbox; Alice
// verifies it and surfaces Bob as KNOWN. Now the edge is mutual and methods flow both ways over 0.4.
//
// THE TRUST TIER — KNOWN (the authoritative 3-state model KNOWN→VERIFIED→TRUSTED).
// A joiner-response yields KNOWN: added-but-UNVERIFIED, self-asserted TOFU. We do NOT — and cannot —
// authenticate WHO Bob is against anything we already hold (we've never met Bob). What we CAN and DO
// enforce is that the claim is SELF-CONSISTENT and SOLICITED:
//   (a) SELF-CONSISTENT — joiner_fingerprint === H(joiner_public_key) (Invariant-1, fingerprintMatchesKey)
//       AND the envelope signature verifies against joiner_public_key. Bob proves possession of the
//       private key behind the fingerprint+name he claims. (This is TOFU: trust the key on first use.)
//   (b) SOLICITED — invite_nonce is one of the giver's OWN OUTSTANDING relay codes (the caller's
//       `acceptNonce` oracle). Without this an open mailbox is an unsolicited-contact (spam) firehose:
//       anyone could deposit "add me". The nonce proves the sender used THIS giver's invite.
//       MULTI-USE, NOT single-use: a Grow link is shared with N people, so ONE code legitimately yields
//       N joiner-responses. So the code is NEVER "consumed" on first use — the oracle is a MEMBERSHIP
//       test (code ∈ outstanding-and-unexpired), and anti-replay/anti-spam is per-(code, joinerFp): the
//       oracle receives BOTH the nonce and the (claimed) joiner fingerprint so the caller's store can
//       (i) accept each distinct joiner at most once per code and (ii) cap distinct joiners per code
//       (GROW_INVITE_CAP). Same-joiner replay of a captured blob is dropped by that per-(code,joinerFp)
//       dedup AND is idempotent at apply (contacts dedup by fingerprint). KNOWN-tier property
//       (documented, not a flaw): whoever holds a live, uncapped invite code can connect as KNOWN —
//       codes are high-entropy + expiring; VERIFIED still requires an out-of-band human check, TRUSTED
//       requires a mutual pass exchange and the owner's own grant (see trust/effective-trust.ts).
//   (c) NOT REPLAYABLE ACROSS GIVERS — giver_fingerprint is signed and checked === our own fp, so a
//       copied blob re-deposited to a different giver's mailbox is rejected there.
//
// IDENTITY-ONLY BY DESIGN. The envelope carries the joiner's identity (fp, epoch, key, optional PQ sig
// key, name) — NOT their contact methods. Once the edge is mutual, the giver holds the joiner's card
// and the 0.4 contact.update wire carries methods both ways. Keeping methods out of here means the
// joiner-response inherits NO field-firewall surface — the entire method-poisoning surface stays on
// the one already-hardened path (contact-update.ts), not duplicated here.
// #1105 M1 adds ONE exception, still no contact method: after the joiner's own Admit the response may carry the joiner's gate pass for
// the giver and the pair key K (JoinerCarriedPass). All five fields or none, exact widths, signed with the rest, accepted only from the
// hybrid leg. K is the envelope's first secret: never logged, never in an error message, never copied into the plaintext Gate map.
//
// CORRECT-BY-CONSTRUCTION. Like contact-update-sign.ts and identity-card-sign.ts, this reuses the SAME
// three primitives every verifier reads and re-implements none of them: the domain tag
// DOMAIN_JOINER_RESPONSE (domain separation — a joiner-response sig can't verify as a contact-update /
// identity-card), the signing input joinerResponseSigningInput (canonicalize — byte-drift impossible),
// and the 0.1 envelope sign/verify (suite bound INSIDE the signature → anti-downgrade for free). The
// E2E envelope mirrors contact-update-envelope.ts (classical openpgp, opaque to the relay, recipient-
// only decrypt). fingerprintMatchesKey is the shared Invariant-1 check (case-robust, never throws).
//
// FAIL-CLOSED / SILENT-DROP (I-1/I-2). verifyJoinerResponse returns PendingJoiner | JoinerReplay | null
// for every verdict about the mail itself: the mailbox is an OPEN channel that also carries contact-updates
// and outright noise, so a non-matching or malformed blob must drop silently (no reason leak to a depositor,
// no crash on garbage) — exactly the null-on-any-failure contract of openpgpEnvelopeDecryptor. The one deliberate
// throw is JoinerOracleUnavailableError AFTER authenticity has been proven: a genuine reply is held for retry when
// the local code oracle cannot open, while unauthenticated mail is still dropped. There is no way to obtain a
// PendingJoiner except through the full check, and `acceptNonce` is a REQUIRED argument, so the solicited-gate
// cannot be skipped by an eager caller.

import { isMintedInviteCode } from '@/lib/invite/minted-code';
import {
  DOMAIN_JOINER_RESPONSE,
  joinerResponseSigningInput,
  type JoinerResponseEnvelope,
} from '../format/envelope';
import { signWithEnvelope, verifyWithEnvelope, type EnvelopeSignature } from '../crypto/sign-envelope';
import { canonicalAuthorityPin } from '../identity/authority-pin';
import { derivedIdIfKeyMatches, KEM_PUB_LEN } from '../identity/fingerprint';
import { base64ToUint8 } from '../crypto/pq';
import { DISPLAY_NAME_MAX_LEN, normalizeOutgoingValue } from './contact-update';
import {
  sealLivingBookHybrid,
  openLivingBookHybrid,
  resolveHybrid,
  type HybridSecretsSource,
} from '../crypto/living-book-sleeve';
import { asMailboxEnvelopePackage } from '@/lib/sync/hybrid-dual-read';
import {
  readPrivateKey,
  decryptKey,
  readMessage,
  decrypt,
} from 'openpgp';
import type { UnlockCycle } from '@/lib/crypto/unlock-cycle';

/** A joiner-response as it travels: the envelope plus its detached envelope signature (opaque on the wire). */
export interface SignedJoinerResponse {
  envelope: JoinerResponseEnvelope;
  signature: EnvelopeSignature;
}

/**
 * The verified, self-asserted joiner surfaced to the giver as KNOWN. Shaped to seed the giver's
 * contact record directly: {fingerprint, epoch, classicalPublicKeyArmored: publicKeyArmored,
 * pqSigningPublicKey} is exactly a KnownContactIdentity (with version seeded to 0 by the caller), and
 * `inviteNonce` is handed back so the caller can mark it consumed (single-use).
 */
export interface PendingJoiner {
  fingerprint: string;
  epoch: number;
  publicKeyArmored: string;
  pqSigningPublicKey?: Uint8Array;
  /** ML-KEM-1024 pubkey (§5 canonical-fp leg). Bound into the joiner's canonical fingerprint, so the
   *  giver's Gate-admit re-check (fingerprintMatchesKey via addContact) needs it — dropping it refuses a
   *  canonical joiner with "fingerprint↔key binding failed". Present for any joiner that passed verify
   *  (fingerprintMatchesKey is canonical-only → both PQ legs are required to reach this return). */
  pqKemPublicKey?: Uint8Array;
  /** The joiner's own next-authority pin, from the signed envelope (canonical 64 lowercase hex; absent when the joiner sent none). The Gate keeps it on the arrival. */
  authorityPin?: string;
  displayName: string;
  inviteNonce: string;
  ts: string;
  /**
   * #1105 M1: the joiner's pass for the giver and the pair key K, present only when the response carried all five fields AND opened on the
   * hybrid leg. Holds a SECRET: never copy it into the Gate map or any log; the giver keeps it in the owner-sealed held answers until its own Admit.
   */
  carriedPass?: JoinerCarriedPass;
}

/** #1105 M1: what the joiner hands the giver at the joiner's Admit. Exactly the store spellings, so the giver stores them without re-encoding. */
export interface JoinerCarriedPass {
  /** 32 B, 64 lower-case hex. */
  pass: string;
  /** 16 B, 32 lower-case hex. */
  passId: string;
  /** Integer 0..2^32-1. */
  seq: number;
  /** 'mbx2_' + 64 lower-case hex. */
  mailboxId: string;
  /** K: 32 B, 64 lower-case hex. */
  pairKey: string;
}

const CARRIED_KEYS = ['pass', 'passId', 'seq', 'mailboxId', 'pairKey'] as const;
const CARRIED_ENVELOPE_FIELDS = ['joiner_gate_pass', 'joiner_pass_id', 'joiner_pass_seq', 'joiner_mailbox_id', 'pair_key'] as const;
const U32_MAX = 0xffff_ffff;

/** The one strict check of a carried pass, used by the builder and the receiver alike. Returns the NAME of the first bad field (never its value), or null. */
function carriedPassProblem(c: unknown): string | null {
  if (!isPlainObject(c)) return 'shape';
  const keys = Object.keys(c);
  if (keys.length !== CARRIED_KEYS.length || !CARRIED_KEYS.every((k) => keys.includes(k))) return 'shape';
  const r = c as Record<string, unknown>;
  if (typeof r.pass !== 'string' || !/^[0-9a-f]{64}$/.test(r.pass)) return 'pass';
  if (typeof r.passId !== 'string' || !/^[0-9a-f]{32}$/.test(r.passId)) return 'passId';
  if (typeof r.seq !== 'number' || !Number.isInteger(r.seq) || r.seq < 0 || r.seq > U32_MAX) return 'seq';
  if (typeof r.mailboxId !== 'string' || !/^mbx2_[0-9a-f]{64}$/.test(r.mailboxId)) return 'mailboxId';
  if (typeof r.pairKey !== 'string' || !/^[0-9a-f]{64}$/.test(r.pairKey)) return 'pairKey';
  return null;
}

/** The five envelope fields as a carried pass: 'none' (all absent), the pass (all five present and valid), or 'bad' (a partial set or any bad value). */
export function carriedFromEnvelope(e: Record<string, unknown>): 'none' | 'bad' | JoinerCarriedPass {
  if (CARRIED_ENVELOPE_FIELDS.every((k) => e[k] === undefined)) return 'none';
  // Any one present: all five must be, each exact. A missing one reads as undefined and fails its own check below.
  const c = { pass: e.joiner_gate_pass, passId: e.joiner_pass_id, seq: e.joiner_pass_seq, mailboxId: e.joiner_mailbox_id, pairKey: e.pair_key };
  return carriedPassProblem(c) === null ? (c as JoinerCarriedPass) : 'bad';
}

/**
 * Row-local oracle outage: the issued-code store that decides whether this reply was solicited could not be opened on this device.
 * This is deliberately distinct from a bad or unsolicited reply, which is terminal. The consume loop treats it as retryable so the
 * envelope waits while the rest of the mailbox keeps moving.
 */
export class JoinerOracleUnavailableError extends Error {
  constructor() {
    super('joiner accept oracle unavailable');
    this.name = 'JoinerOracleUnavailableError';
  }
}

/** Thrown at BUILD time (send side) when a caller tries to build a structurally invalid response —
 *  fail loud for the SENDER, who controls its own inputs (contrast verify, which drops silently). */
export class JoinerResponseSignError extends Error {
  constructor(
    public readonly reason:
      | 'bad-joiner-fingerprint'
      | 'bad-joiner-epoch'
      | 'bad-joiner-public-key'
      | 'bad-joiner-name'
      | 'bad-giver-fingerprint'
      | 'bad-invite-nonce'
      | 'bad-pq-key'
      | 'bad-authority-pin'
      | 'bad-carried-pass',
    detail?: string,
  ) {
    super(detail ? `joiner-response build refused (${reason}): ${detail}` : `joiner-response build refused (${reason})`);
    this.name = 'JoinerResponseSignError';
  }
}

export interface BuildJoinerResponseArgs {
  /** The joiner's durable, genesis-derived fingerprint (the sender of the response). */
  joinerFp: string;
  /** The joiner's current key epoch — the giver records it as the future contact.update floor. */
  joinerEpoch: number;
  /** The joiner's armored classical public key — the giver adds it AND the signature verifies against it. */
  joinerPubKeyArmored: string;
  /** base64(ML-DSA-87 pubkey); pass iff signing hybrid. Bound by the classical signature (anti-swap). */
  joinerPqSigPublicKey?: string;
  /** base64(ML-KEM-1024 pubkey, 1568B); §5 canonical-fp binding — thread with the sig key so the giver
   *  recomputes the 64-hex canonical id (SHA256(sign‖enc‖kem‖sig)) and Invariant-1 matches a canonical joiner. */
  joinerPqKemPublicKey?: string;
  /** The joiner's own next-authority pin (64 lowercase hex). Pass iff the identity has one; OMITTED from the envelope when absent. */
  joinerNextAuthorityCommitment?: string;
  /** The joiner's self-asserted display name (KNOWN = unverified; may be empty). */
  joinerName: string;
  /** The giver's durable fingerprint — binds the response to its intended recipient. */
  giverFp: string;
  /** The giver's relay code the joiner used — the solicited-gate proof. */
  inviteNonce: string;
  /** ISO-8601 UTC; audit/display ONLY. Inject for deterministic tests. */
  ts?: string;
  /** #1105 M1: the joiner's pass for the giver + K, all five or nothing. Pass ONLY after the joiner's own Admit committed them. */
  carriedPass?: JoinerCarriedPass;
}

function isNonEmptyString(v: unknown): v is string {
  return typeof v === 'string' && v.length > 0;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/**
 * Build a well-formed JoinerResponseEnvelope, enforcing the structural rules the verifier relies on.
 * The optional PQ sig key is OMITTED (not set undefined/null) when absent — canonical serialization
 * rejects null, so sign and verify must both operate on an object that simply lacks the key.
 */
export function buildJoinerResponseEnvelope(args: BuildJoinerResponseArgs): JoinerResponseEnvelope {
  if (!isNonEmptyString(args.joinerFp)) throw new JoinerResponseSignError('bad-joiner-fingerprint');
  if (!Number.isSafeInteger(args.joinerEpoch) || args.joinerEpoch < 0)
    throw new JoinerResponseSignError('bad-joiner-epoch', String(args.joinerEpoch));
  if (!isNonEmptyString(args.joinerPubKeyArmored)) throw new JoinerResponseSignError('bad-joiner-public-key');
  if (typeof args.joinerName !== 'string') throw new JoinerResponseSignError('bad-joiner-name');
  if (!isNonEmptyString(args.giverFp)) throw new JoinerResponseSignError('bad-giver-fingerprint');
  if (!isNonEmptyString(args.inviteNonce)) throw new JoinerResponseSignError('bad-invite-nonce');
  if (args.joinerPqSigPublicKey !== undefined && !isNonEmptyString(args.joinerPqSigPublicKey))
    throw new JoinerResponseSignError('bad-pq-key', 'present but empty');
  if (args.joinerPqKemPublicKey !== undefined && !isNonEmptyString(args.joinerPqKemPublicKey))
    throw new JoinerResponseSignError('bad-pq-key', 'kem present but empty');
  if (args.joinerNextAuthorityCommitment !== undefined && !canonicalAuthorityPin(args.joinerNextAuthorityCommitment))
    throw new JoinerResponseSignError('bad-authority-pin', 'not 64 lowercase hex');
  if (args.carriedPass !== undefined) {
    const bad = carriedPassProblem(args.carriedPass);
    if (bad !== null) throw new JoinerResponseSignError('bad-carried-pass', `field ${bad}`); // the field's NAME only: the value may be K
  }

  const env: JoinerResponseEnvelope = {
    joiner_fingerprint: args.joinerFp,
    joiner_epoch: args.joinerEpoch,
    joiner_public_key: args.joinerPubKeyArmored,
    joiner_display_name: capJoinerName(normalizeOutgoingValue('display_name', args.joinerName)),
    giver_fingerprint: args.giverFp,
    invite_nonce: args.inviteNonce,
    ts: args.ts ?? new Date().toISOString(),
  };
  if (args.joinerPqSigPublicKey !== undefined) env.joiner_pq_sig_public_key = args.joinerPqSigPublicKey;
  if (args.joinerPqKemPublicKey !== undefined) env.joiner_pq_kem_public_key = args.joinerPqKemPublicKey;
  if (args.joinerNextAuthorityCommitment !== undefined) env.joiner_next_authority_commitment = args.joinerNextAuthorityCommitment;
  if (args.carriedPass !== undefined) {
    const c = args.carriedPass; // copied field by field: the envelope never aliases the caller's object
    env.joiner_gate_pass = c.pass;
    env.joiner_pass_id = c.passId;
    env.joiner_pass_seq = c.seq;
    env.joiner_mailbox_id = c.mailboxId;
    env.pair_key = c.pairKey;
  }
  env.pad = padFor(env);
  return env;
}

const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;
/**
 * The joiner's name, at most DISPLAY_NAME_MAX_LEN UTF-16 units (the contact-update rule), never cut inside a surrogate pair, and with any lone surrogate
 * replaced by U+FFFD. An uncapped name steps the padded answer up a size (a name-length leak to the relay). Used at the SENDER
 * (before padding) and at the RECEIVER (on what it hands on). The cap also bounds the worst case in bytes: 3 per unit (a '"' or '\\' escapes to 2,
 * a lone surrogate would escape to 6, hence the replacement), so the padded answer never leaves JOINER_PAD_FLOOR (test P2).
 */
export function capJoinerName(name: string): string {
  let n = name.slice(0, DISPLAY_NAME_MAX_LEN);
  const last = n.charCodeAt(n.length - 1);
  if (n.length === DISPLAY_NAME_MAX_LEN && last >= 0xd800 && last <= 0xdbff && name.length > DISPLAY_NAME_MAX_LEN) n = n.slice(0, -1); // the cut fell inside a pair
  return n.replace(LONE_SURROGATE, '\ufffd');
}

/** The longest the five carried fields can be once serialized (seq at its widest, 10 digits). Reserved in EVERY envelope, filled by the fields or by padding. */
const CARRIED_RESERVE = JSON.stringify({ joiner_gate_pass: '0'.repeat(64), joiner_pass_id: '0'.repeat(32), joiner_pass_seq: 4294967295, joiner_mailbox_id: 'mbx2_' + '0'.repeat(64), pair_key: '0'.repeat(64) }).length - 2;
/** The smallest padded envelope, and the step above it: an envelope is padded to the next step at or above this floor. */
export const JOINER_PAD_FLOOR = 8192; // holds with the name cap below; was 12,288
export const JOINER_PAD_STEP = 1024;

/**
 * The padding for this envelope: '0' characters, so that the serialized envelope (pad included) has the SAME number of UTF-8 BYTES with and without a carried set.
 * Bytes, not string length: the relay and the giver's mailbox count blob bytes, and a name with non-ASCII characters is longer in
 * UTF-8 than in UTF-16 units. Its size depends only on the fields that are not the set (they are the same either way): the set's bytes are reserved in every
 * envelope (CARRIED_RESERVE, all ASCII), and the total is rounded up to a step at or above JOINER_PAD_FLOOR. Never reads a value of the set, only how long it is.
 * NOT COVERED: the SIGNATURE around the envelope varies by a few bytes at random (measured: 4 bytes, ~2.5 % of answers, the same with and without a set).
 */
const UTF8 = new TextEncoder();
/** How many bytes a string takes in UTF-8: what a sealed blob carries. */
function utf8Bytes(x: string): number { return UTF8.encode(x).length; }

/** Exported for the meeting-mailbox answer, which adds fields to this envelope and pads it again. */
export function padFor(env: JoinerResponseEnvelope): string {
  // eslint-disable-next-line @typescript-eslint/no-unused-vars -- dropping the old pad is the point: the new one is computed without it
  const { pad: _ignored, ...rest } = env;
  const carriedKeys = new Set<string>(CARRIED_ENVELOPE_FIELDS);
  const base: Record<string, unknown> = {};
  const set: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(rest)) (carriedKeys.has(k) ? set : base)[k] = v;
  const baseLen = utf8Bytes(JSON.stringify(base));
  const setLen = Object.keys(set).length === 0 ? 0 : JSON.stringify(set).length - 2 + 1; // the fields and the comma that joins them to the rest
  const padOverhead = ',"pad":""'.length;
  const target = Math.max(JOINER_PAD_FLOOR, Math.ceil((baseLen + 1 + CARRIED_RESERVE + padOverhead) / JOINER_PAD_STEP) * JOINER_PAD_STEP);
  return '0'.repeat(target - baseLen - setLen - padOverhead);
}

/**
 * Sign a JoinerResponseEnvelope → a SignedJoinerResponse. EXACT mirror of the verify path (same
 * DOMAIN_JOINER_RESPONSE + joinerResponseSigningInput). Passing pqSigningSecretKey selects the hybrid
 * suite (the signature carries pq_signature; the suite is bound inside → stripping it fails verify).
 * NOTE: signs whatever envelope it is given — build via buildJoinerResponseEnvelope (or the combined
 * buildJoinerResponse) for the structural guarantees. If hybrid, joiner_pq_sig_public_key MUST be in
 * the envelope or the recipient cannot verify the PQ half.
 */
export async function signJoinerResponse(
  envelope: JoinerResponseEnvelope,
  joinerPrivateKeyArmored: string,
  passphrase: string,
  pqSigningSecretKey?: Uint8Array,
): Promise<SignedJoinerResponse> {
  const signature = await signWithEnvelope(
    DOMAIN_JOINER_RESPONSE,
    joinerResponseSigningInput(envelope),
    joinerPrivateKeyArmored,
    passphrase,
    pqSigningSecretKey,
  );
  return { envelope, signature };
}

/**
 * The common send path: build (with structural guarantees) AND sign in one call. This is the function
 * the joiner side (JoinerCeremony persistEdge) calls after adding the giver.
 */
export async function buildJoinerResponse(
  args: BuildJoinerResponseArgs,
  joinerPrivateKeyArmored: string,
  passphrase: string,
  pqSigningSecretKey?: Uint8Array,
): Promise<SignedJoinerResponse> {
  return signJoinerResponse(
    buildJoinerResponseEnvelope(args),
    joinerPrivateKeyArmored,
    passphrase,
    pqSigningSecretKey,
  );
}

/**
 * Send side: encrypt a signed joiner-response to the GIVER → opaque blob. The relay stores it opaquely
 * (custody §4 / I-1); only the giver's keys open it. Mirrors encryptContactUpdateTo: HYBRID ONLY, no new
 * key material, and a THROW (never a classical fallback) when the giver's ML-KEM key is missing.
 */
export async function encryptJoinerResponseTo(
  signed: SignedJoinerResponse,
  giverPublicKeyArmored: string,
  giverPqKemB64?: string,
): Promise<string> {
  // HYBRID ONLY (HNDL): wraps the ALREADY-SIGNED response with the giver's ML-KEM-1024 pubkey. Without that key this THROWS (like sealNoteTo):
  // buildJoinerResponseDeposit already skips a giver with no pq_kem, so this is the loud backstop for a caller bug, never a silent
  // classical send. Tests that need a classical blob use seal-classical-fixture.ts (no app code may import it).
  if (!giverPqKemB64) {
    throw new Error('encryptJoinerResponseTo: refusing to seal without the giver ML-KEM key (no classical downgrade)');
  }
  return sealLivingBookHybrid(new TextEncoder().encode(JSON.stringify(signed)), giverPublicKeyArmored, giverPqKemB64);
}

/** Narrow structural check on a decrypted candidate — must have the shape of a joiner-response
 *  BEFORE any field logic. A contact-update blob (or noise) fails here → the caller's null (this is
 *  also how a mixed mailbox is demultiplexed: the wrong type structurally mismatches). */
export function isWellFormed(signed: unknown): signed is SignedJoinerResponse {
  if (!isPlainObject(signed)) return false;
  const { envelope, signature } = signed as Record<string, unknown>;
  if (!isPlainObject(envelope)) return false;
  const e = envelope as Record<string, unknown>;
  if (!isNonEmptyString(e.joiner_fingerprint)) return false;
  if (typeof e.joiner_epoch !== 'number' || !Number.isSafeInteger(e.joiner_epoch) || e.joiner_epoch < 0)
    return false;
  if (!isNonEmptyString(e.joiner_public_key)) return false;
  if (typeof e.joiner_display_name !== 'string') return false;
  if (!isNonEmptyString(e.giver_fingerprint)) return false;
  if (!isNonEmptyString(e.invite_nonce) || !isMintedInviteCode(e.invite_nonce)) return false; // not the shape of a code the relay mints: not a code (never reaches an issued-code lookup)
  if (typeof e.ts !== 'string') return false;
  // Optional PQ key: if present it must be a non-empty string (never null — canonical would reject it).
  if (e.joiner_pq_sig_public_key !== undefined && !isNonEmptyString(e.joiner_pq_sig_public_key)) return false;
  // §5 canonical-fp binding: optional ML-KEM pubkey. If present it must be a non-empty base64 string at
  // the FIPS length (1568B) — fail-LOUD on a malformed/wrong-length kem at the structural boundary
  // (defense-in-depth over fingerprintMatchesKey's downstream length gate).
  if (e.joiner_pq_kem_public_key !== undefined) {
    if (!isNonEmptyString(e.joiner_pq_kem_public_key)) return false;
    try {
      if (atob(e.joiner_pq_kem_public_key).length !== KEM_PUB_LEN) return false;
    } catch {
      return false; // undecodable base64 ⇒ reject
    }
  }
  // The joiner's own pin: optional, but if present it must be canonical (64 lowercase hex), else the whole response is dropped here, like the KEM key.
  if (e.joiner_next_authority_commitment !== undefined && !canonicalAuthorityPin(e.joiner_next_authority_commitment)) return false;
  // #1105 M1: the carried pass is all five fields or none, each exact; a partial set or any bad value drops the WHOLE response.
  if (carriedFromEnvelope(e) === 'bad') return false;
  if (!isPlainObject(signature)) return false;
  if (typeof (signature as Record<string, unknown>).classical !== 'string') return false;
  return true;
}

/**
 * The joiner-response inner-wire type-gate, exported as a `WireParser` for the SINGLE dual-read chokepoint
 * (src/lib/sync/hybrid-dual-read.ts: makeHybridOpener(openEnv, parseJoinerResponseWire)): JSON-parse the
 * inner bytes and accept ONLY a well-formed SignedJoinerResponse (isWellFormed), null otherwise. Reproduces
 * decryptJoinerBlob's EXACT gate (both its paths call this) so a hybrid-opened joiner-response demuxes
 * identically to the classical path (no-cross-swallow preserved byte-for-byte).
 *
 * SCOPE: this is the DECRYPT/type-gate ONLY. Unlike the note/affirm/contact openers, joiner's consume
 * step (verifyJoinerResponse) FUSES decrypt+solicited-nonce+Invariant-1+signature and returns a
 * PendingJoiner (not a SignedJoinerResponse) — so the chokepoint cannot wrap verifyJoinerResponse the way
 * it wraps the plain openers. The chokepoint reuses THIS parser for the hybrid opener; wiring the dual-read
 * INTO verifyJoinerResponse (replacing its giver.hybrid branch with an injected opener) is a follow-up that
 * must touch the verify/nonce coupling, so it is intentionally left in place here.
 */
export function parseJoinerResponseWire(innerUtf8: string): SignedJoinerResponse | null {
  try {
    const parsed = JSON.parse(innerUtf8) as unknown;
    return isWellFormed(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

/** Decrypt an opaque blob to a SignedJoinerResponse candidate, or null on ANY failure (not-for-us /
 *  corrupt / wrong key / not-JSON / wrong-shape). Mirrors openpgpEnvelopeDecryptor. The type gate is the
 *  exported {@link parseJoinerResponseWire}, shared by both the hybrid and classical paths. */
async function decryptJoinerBlob(
  blob: string,
  giverPrivateKeyArmored: string,
  passphrase: string,
  hybrid?: HybridSecretsSource,
  cycle?: UnlockCycle,
  onOpenLeg?: (leg: 'hybrid' | 'classical') => void,
): Promise<{ signed: SignedJoinerResponse; leg: 'hybrid' | 'classical' } | null> {
  // #720: which leg OPENED the blob, so the removal of the classical fallback can wait for evidence. Counts only; it can never change what opens.
  const saw = (leg: 'hybrid' | 'classical') => {
    try {
      onOpenLeg?.(leg);
    } catch {
      /* a counter fault must never change what opens */
    }
  };
  // DUAL-READ: PQ-hybrid FIRST when my mailbox secrets are supplied. A non-hybrid/armored blob → null from
  // openLivingBookHybrid → fall through to OpenPGP; parseJoinerResponseWire is the type gate either way (a
  // non-joiner hybrid pkg fails it → null → the consume joiner-verify falls through, preserving no-cross-swallow).
  // Only a hybrid-SHAPED blob resolves the (lazy) secrets, so a classical blob never pays the derivation.
  if (hybrid && !cycle?.ended && asMailboxEnvelopePackage(blob) != null) { // a dead poll cycle opens nothing on the hybrid leg either (S14 on N10)
    try {
      const h = await resolveHybrid(hybrid);
      const pt = h && !cycle?.ended ? await openLivingBookHybrid(blob, h.secrets, h.myFp) : null;
      if (pt) {
        const parsed = JSON.parse(new TextDecoder().decode(pt)) as unknown;
        if (!isWellFormed(parsed)) return null;
        saw('hybrid');
        return { signed: parsed, leg: 'hybrid' };
      }
    } catch {
      return null;
    }
  }
  try {
    const decryptionKeys = cycle ? await cycle.key() : await decryptKey({ privateKey: await readPrivateKey({ armoredKey: giverPrivateKeyArmored }), passphrase });
    const message = await readMessage({ armoredMessage: blob });
    const { data } = await decrypt({ message, decryptionKeys });
    const text = typeof data === 'string' ? data : await streamToText(data);
    const out = parseJoinerResponseWire(text);
    if (out) saw('classical');
    return out ? { signed: out, leg: 'classical' } : null;
  } catch {
    return null;
  }
}

/** The giver's solicited-gate oracle, FIVE answers. 'turned-away' = this claimed joiner was blocked when they answered this code before, and their place on it is counted: a genuine reply goes on to the Gate, which asks the block list; one that fails a check is nothing, never a notice. true = an outstanding code with room and this claimed joiner not yet accepted on it; 'already-accepted' = this claimed joiner was accepted on this code before (asked FIRST by the shipped oracle, independent of expiry and cap); 'spent' = the code EXISTS on this device but is used up (accepted + released places at its cap) or past its window, and this claimed joiner is not on it; false = UNKNOWN (no such code here: the generic path, unchanged). */
export type JoinerOracle = (nonce: string, joinerFp: string) => boolean | 'already-accepted' | 'turned-away' | 'spent';

/**
 * A reply that was not a new, accepted joiner but is not nothing either. `duplicate`: AUTHENTICATED (fingerprint-to-key binding and signature passed) redelivery of a reply already accepted: names the joiner. `forged`: it claimed an
 * already-accepted pair but failed the key binding or signature. `failed-check`: the code was outstanding but the key binding or signature failed. The last two name ONLY the code: nothing about the claimed joiner was authenticated.
 */
export type JoinerReplay =
  /** `again`: the whole answer, only when it carries a set. While the person still waits at the Gate, a newer set from the same invite takes the older one's place. */
  | { replay: 'duplicate'; fingerprint: string; inviteNonce: string; again?: PendingJoiner }
  | { replay: 'forged'; inviteNonce: string }
  | { replay: 'failed-check'; inviteNonce: string }
  /** The signature is proven here, so the person is known. The intake asks the block list before it counts the reply. */
  | { replay: 'spent'; inviteNonce: string; fingerprint: string };

/** True for a NEW verified joiner (a PendingJoiner), false for a replay class or null. */
export const isPendingJoiner = (r: PendingJoiner | JoinerReplay | null | undefined): r is PendingJoiner => !!r && !('replay' in r);

/**
 * CONSUME side: verify an inbound joiner-response and return the KNOWN joiner — or null (silent drop).
 * THIS IS THE ONLY WAY to obtain a {@link PendingJoiner}; every gate must pass. Order:
 *   1. decrypt to our key (unavoidably first — the blob is E2E to the giver); wrong-recipient → null
 *   2. structural well-formedness (in decrypt); a contact-update/noise blob → null
 *   3. giver-binding: envelope.giver_fingerprint === our own fp (no cross-giver replay)
 *   4. Invariant-1: fingerprintMatchesKey(joiner_fp, joiner_public_key)
 *   5. suite floor (opts.requirePq) then the envelope SIGNATURE against joiner_public_key (TOFU)
 *   6. solicited-gate: acceptNonce(invite_nonce) — the caller's issued+unconsumed oracle
 * The signature runs before the oracle because the oracle's failure mode is security-significant: only a reply already
 * proven to be the joiner's own signed reply may be held for retry when the local code row cannot be read. The signature
 * also confirms the giver_fingerprint/invite_nonce fields the gate then uses, so a tampered field fails.
 *
 * ANTI-REPLAY / MULTI-USE is the caller's to complete: after a NON-null return, record the pair
 * (result.inviteNonce, result.fingerprint) as accepted in the issued-code store (do the acceptNonce
 * check + record atomically to close the TOCTOU). The CODE is NEVER consumed (a Grow link is multi-use);
 * only the (code, joiner) pair is — so joiners #2..N on a shared link still connect, while a replayed
 * blob from an already-accepted joiner is dropped at the solicited-gate next time.
 *
 * @param acceptNonce REQUIRED. `(nonce, joinerFp) => boolean | 'already-accepted' | 'spent'`: true iff `nonce` is one of OUR
 *   outstanding (issued, unexpired, under GROW_INVITE_CAP) relay codes AND this `joinerFp` has not
 *   already been accepted on it. Receives the CLAIMED joiner fingerprint; a false claim only hurts the claimant,
 *   because the key binding and signature have already required a self-consistent, validly-signed identity.
 *   Required (not optional) so the solicited-gate can never be skipped by an eager caller.
 */
export async function verifyJoinerResponse(
  blob: string,
  giver: { fingerprint: string; privateKeyArmored: string; passphrase: string; hybrid?: HybridSecretsSource; cycle?: UnlockCycle; onOpenLeg?: (leg: 'hybrid' | 'classical') => void },
  acceptNonce: JoinerOracle,
  opts: { requirePq?: boolean } = {},
): Promise<PendingJoiner | JoinerReplay | null> {
  const opened = await decryptJoinerBlob(blob, giver.privateKeyArmored, giver.passphrase, giver.hybrid, giver.cycle, giver.onOpenLeg);
  if (!opened) return null;
  const { envelope, signature } = opened.signed;

  // #1105 M1: the carried pass holds K, a secret no app path ever seals classically (encryptJoinerResponseTo is hybrid-only). So it is
  // accepted ONLY from the hybrid leg: a classical blob that carries it is dropped whole (cheap, before any signature work).
  const carried = carriedFromEnvelope(envelope as unknown as Record<string, unknown>);
  if (carried === 'bad') return null; // unreachable after isWellFormed; kept so this function never relies on the order of its helpers
  if (carried !== 'none' && opened.leg !== 'hybrid') return null;

  // 3) Giver-binding — the response must be addressed to US. Case-insensitive like fingerprintMatchesKey.
  if (envelope.giver_fingerprint.toUpperCase() !== giver.fingerprint.toUpperCase()) return null;

  // 4) Authenticity BEFORE the solicited-gate may affect the verdict. Recompute the key binding and verify the signature
  //    first: until both pass, this is only joiner-shaped mail, and a local code-row outage must never make it retryable.
  //    The oracle is consulted after that check. It is THREE-way: true (outstanding, under cap, not accepted yet),
  //    'already-accepted' (this claimed joiner was accepted on this code before: a redelivery, or a forgery of one) or false
  //    (spent, expired, never issued, or anything else). Only 'already-accepted', 'spent' and true go on; the verdict on
  //    'already-accepted' and on 'spent' is made only after authenticity is known, never from the unauthenticated claim.
  const derivedId = await derivedIdIfKeyMatches(envelope.joiner_fingerprint, envelope.joiner_public_key, {
    kem_public_key: envelope.joiner_pq_kem_public_key,
    sig_public_key: envelope.joiner_pq_sig_public_key,
  });
  let authentic = derivedId !== null;

  // Suite floor + signature (TOFU: verified against the key IN the envelope). requirePq rejects a
  // classical-only response; otherwise classical-only is accepted (transition-era v1 joiners).
  if (opts.requirePq && !signature.pq_signature) authentic = false;

  let pqSigningPublicKey: Uint8Array | undefined;
  if (envelope.joiner_pq_sig_public_key !== undefined) {
    try {
      pqSigningPublicKey = base64ToUint8(envelope.joiner_pq_sig_public_key);
    } catch {
      authentic = false; // malformed PQ key → cannot verify → drop
    }
  }
  // A hybrid signature with NO PQ key in the envelope cannot be verified — fail closed.
  if (signature.pq_signature && !pqSigningPublicKey) authentic = false;

  // §5: surface the KEM pubkey too. It's bound into the canonical fingerprint (the recompute above required it) and the
  // GIVER's Gate-admit re-checks the SAME canonical binding via addContact — which needs BOTH PQ legs, else a canonical
  // joiner is refused.
  let pqKemPublicKey: Uint8Array | undefined;
  if (envelope.joiner_pq_kem_public_key !== undefined) {
    try {
      pqKemPublicKey = base64ToUint8(envelope.joiner_pq_kem_public_key);
    } catch {
      authentic = false; // malformed KEM → cannot verify the binding it claims → drop
    }
  }

  if (authentic) {
    try {
      authentic = await verifyWithEnvelope(
        DOMAIN_JOINER_RESPONSE,
        joinerResponseSigningInput(envelope),
        signature,
        envelope.joiner_public_key,
        pqSigningPublicKey,
      );
    } catch {
      authentic = false;
    }
  }

  // 5) Solicited-gate — only after the authenticity check above. A row-local outage is retryable ONLY for mail already
  //    proven to be the joiner's signed reply. For unsigned or wrongly-signed mail the same outage is nothing: drop it,
  //    never hold attacker-shaped bytes in the mailbox because a local row failed to open.
  let gate: ReturnType<JoinerOracle> = false;
  try {
    gate = acceptNonce(envelope.invite_nonce, envelope.joiner_fingerprint);
  } catch (e) {
    if (e instanceof JoinerOracleUnavailableError) {
      if (authentic) throw e; // a verified reply is retryable, not a verdict
      return null; // unauthenticated mail is never held on a store fault it did not cause
    }
    return null; // any other throwing oracle is treated as reject (fail-closed)
  }

  if (!authentic) {
    // A failure is CLASSED only where the oracle says the reply names a live or previously-accepted code. It names only the
    // code, never a person: nothing about the claimed joiner is authenticated. On a spent link junk stays null.
    if (gate === true) return { replay: 'failed-check', inviteNonce: envelope.invite_nonce };
    if (gate === 'already-accepted') return { replay: 'forged', inviteNonce: envelope.invite_nonce };
    return null;
  }
  if (derivedId === null) return null; // unreachable once authentic is true; keeps the type exact
  if (gate !== true && gate !== 'already-accepted' && gate !== 'turned-away' && gate !== 'spent') return null;
  let replayed = gate === 'already-accepted';
  let spent = gate === 'spent';

  // On 'spent' the reply is genuine and the link has no room or has expired: counted on the link, nobody is brought to the Gate. On 'already-accepted' this is a genuine REDELIVERY: say so, and hand back nothing to accept again.
  // The oracle was asked with the claimed spelling. Ask it again with the derived id (only when the two differ): the same person under another spelling is a redelivery, not a second place and not a reply to a full link.
  if (derivedId !== envelope.joiner_fingerprint) {
    try {
      const own = acceptNonce(envelope.invite_nonce, derivedId);
      if (own === 'already-accepted') {
        replayed = true;
        spent = false;
      } else if (own === 'turned-away') spent = false; // they have a place on this link already
    } catch (e) {
      if (e instanceof JoinerOracleUnavailableError) throw e; // same row-local outage on the canonical-id recheck
      return null; // any other throwing oracle is treated as reject (fail-closed)
    }
  }
  if (spent) return { replay: 'spent', inviteNonce: envelope.invite_nonce, fingerprint: derivedId };
  const authorityPin = canonicalAuthorityPin(envelope.joiner_next_authority_commitment);
  const answer: PendingJoiner = {
    fingerprint: derivedId,
    epoch: envelope.joiner_epoch,
    publicKeyArmored: envelope.joiner_public_key,
    ...(pqSigningPublicKey ? { pqSigningPublicKey } : {}),
    ...(pqKemPublicKey ? { pqKemPublicKey } : {}),
    ...(authorityPin ? { authorityPin } : {}),
    displayName: capJoinerName(envelope.joiner_display_name), // a sender without the cap (older client): cut here, never refused (the answer still lets them in)
    inviteNonce: envelope.invite_nonce,
    ts: envelope.ts,
    ...(carried !== 'none' ? { carriedPass: { ...carried } } : {}),
  };
  if (replayed) return { replay: 'duplicate', fingerprint: derivedId, inviteNonce: envelope.invite_nonce, ...(answer.carriedPass ? { again: answer } : {}) };
  return answer;
}

async function streamToText(data: unknown): Promise<string> {
  const maybe = data as { getReader?: () => ReadableStreamDefaultReader };
  if (typeof maybe?.getReader !== 'function') return String(data);
  const reader = maybe.getReader();
  const dec = new TextDecoder();
  let out = '';
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    out += typeof value === 'string' ? value : dec.decode(value as BufferSource, { stream: true });
  }
  return out;
}
