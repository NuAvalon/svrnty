// src/lib/relay/mailbox-auth-v2.ts
// #721 D1 + D2 (Flint design v2 a494590d + addendum A, contract b436ba7e): an UNLINKABLE mailbox address and its owner proof.
//
// v1 (mailbox-auth.ts) derives the mailbox id from the identity fingerprint and proves ownership with an identity-signed bundle that
// carries the fingerprint and identity key, so the relay (or anyone holding the public card) can tie every poll, ack and deposit to a
// person. v2 removes both links:
//   D1  mailbox_id = 'mbx2_' + sha256(LP('svrnty:mailbox-id:v2') ‖ LP(ed25519_pub) ‖ LP(ml_dsa87_pub)) over a RANDOM hybrid
//       signing key that is not the identity key, not the device-mailbox (seal) key, and NEVER on the card (R1: two keys, two jobs).
//       Given only a card, nobody can compute or recognise the id.
//   D2  poll / ack / claim are signed by that key under 'svrnty:mailbox-owner:v2', over LP(domain) ‖ LP(op) ‖ LP(canonical claim).
//       The bundle has no fingerprint, identity key or identity signature field at all; unknown keys are refused.
// Both halves must verify (Ed25519 AND ML-DSA-87, the identity's PQ parameter set). Like v1, the client signer and the server
// verifier live in THIS module so the wire encoding cannot drift. Verifiers return false, never throw.
//
// Three changes to the verifier:
//   C1  a request is accepted ONCE. After BOTH signatures verify, the (mailbox_id, nonce) is claimed in the owner replay cache for the
//       freshness window (the same cache and expiry as v1). Verification is therefore STATEFUL: each route calls it once per request.
//       The limits are the cache's own: per process and in memory (a restart forgets), and it fails open when full (logged).
//   C2  the owner bundle is ONE binary blob, ONE base64url: version | ed_pub | dsa_pub | nonce | ts | sig | pq_sig = 7,340 B, 9,787
//       chars (it was JSON of base64url fields, base64url'd again: 13,160). Exactly one form is accepted: the exact length, the one
//       version byte, the strict alphabet without padding, and the CANONICAL spelling (the last char has 2 unused bits, so 4 strings
//       decode to the same bytes). There is no fallback to the old JSON form (this verifier is dark behind RELAY_OWNER_V2_ENABLED).
//       The version byte is ALSO signed: the first field after the domain, so it cannot be changed without the signatures failing.
//   C3  the 'read' op (the owner reads its own tag-set record, step 2): the VERIFIER only, no route yet.

import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, concatBytes, randomBytes } from '@noble/hashes/utils.js';
import { canonicalize } from '@/lib/format/canonical';
import { lpBin, lpStr, u64be } from '@/lib/crypto/lp-tlv';
import { mailboxConfig } from './mailbox-config';
import { claimOwnerNonce, isOwnerNonceSeen } from './owner-replay-cache';

export const DOMAIN_MAILBOX_ID_V2 = 'svrnty:mailbox-id:v2';
export const DOMAIN_MAILBOX_OWNER_V2 = 'svrnty:mailbox-owner:v2';
/** A separate header from v1's, so a v1 bundle can never be read as a v2 one (and vice-versa). */
export const OWNER_AUTH_V2_HEADER = 'x-svrnty-owner-auth-v2';
export const MAILBOX_ID_V2_PREFIX = 'mbx2_';

export type OwnerOpV2 = 'poll' | 'ack' | 'claim' | 'read' | 'live';
const OPS: ReadonlySet<string> = new Set<OwnerOpV2>(['poll', 'ack', 'claim', 'read', 'live']);

export const ED_PUB_LEN = 32;
export const ED_SIG_LEN = 64;
export const DSA_PUB_LEN = 2592; // ML-DSA-87
export const DSA_SIG_LEN = 4627;
const NONCE_LEN = 16;
const TS_LEN = 8; // u64 big-endian, like the other fixed-width epochs
/** The one wire version. It is signed (first field after the domain), so it cannot be rewritten without breaking both signatures. */
export const OWNER_BUNDLE_VERSION_V2 = 2;
/** version(1) | ed_pub(32) | dsa_pub(2592) | nonce(16) | ts(8) | sig(64) | pq_sig(4627) = 7,340 B (9,787 base64url chars). */
export const OWNER_BUNDLE_LEN_V2 = 1 + ED_PUB_LEN + DSA_PUB_LEN + NONCE_LEN + TS_LEN + ED_SIG_LEN + DSA_SIG_LEN;

/** The mailbox AUTH keypair. Vault-held next to device_mailbox (#721 I2); never on the card, never sent except the public half in a bundle. */
export interface MailboxAuthKeypair {
  edSecretKey: Uint8Array;
  edPublicKey: Uint8Array;
  dsaSecretKey: Uint8Array;
  dsaPublicKey: Uint8Array;
}
export type MailboxAuthPublic = Pick<MailboxAuthKeypair, 'edPublicKey' | 'dsaPublicKey'>;

/** Fresh random keys: nothing about the identity goes in, so the id below is independent of it (and survives identity rotation, R2b). */
export function generateMailboxAuthKeypair(): MailboxAuthKeypair {
  const edSecretKey = ed25519.utils.randomSecretKey();
  const dsa = ml_dsa87.keygen(randomBytes(32));
  return { edSecretKey, edPublicKey: ed25519.getPublicKey(edSecretKey), dsaSecretKey: dsa.secretKey, dsaPublicKey: dsa.publicKey };
}

export function deriveMailboxIdV2(pub: MailboxAuthPublic): string {
  if (pub.edPublicKey.length !== ED_PUB_LEN || pub.dsaPublicKey.length !== DSA_PUB_LEN) throw new Error('mailbox auth key: wrong length');
  return MAILBOX_ID_V2_PREFIX + bytesToHex(sha256(concatBytes(lpStr(DOMAIN_MAILBOX_ID_V2), lpBin(pub.edPublicKey), lpBin(pub.dsaPublicKey))));
}

const ID_V2 = /^mbx2_[0-9a-f]{64}$/;
export function isMailboxIdV2(id: unknown): id is string {
  return typeof id === 'string' && ID_V2.test(id);
}

// The claim the owner signs: the same shapes as v1 (poll/claim/read/live bind {mailbox_id, nonce, ts}; ack also binds the exact envelope_ids).
function claimJson(op: OwnerOpV2, mailboxId: string, nonce: string, ts: number, envelopeIds?: string[]): string {
  return op === 'ack'
    ? canonicalize({ mailbox_id: mailboxId, envelope_ids: envelopeIds ?? [], nonce, ts })
    : canonicalize({ mailbox_id: mailboxId, nonce, ts });
}
/**
 * The exact bytes both halves sign: LP('svrnty:mailbox-owner:v2') ‖ LP(version byte) ‖ LP(op) ‖ LP(canonical claim). Exported as the
 * reference for every other implementation (the Python cells, for one); a known-answer test pins it byte for byte. The version byte is
 * the first field after the domain: the bytes changed from the earlier form, so an external signer must follow.
 *
 * VERSIONING: while exactly one version is accepted, signing over this module's constant and refusing any other byte in decodeBundle are
 * equivalent. When a second version exists, the message MUST bind the version byte actually DECODED from the bundle (pass it in), never
 * this constant, or a bundle could be downgraded.
 */
export function ownerSignedMessageV2(op: OwnerOpV2, mailboxId: string, nonce: string, ts: number, envelopeIds?: string[]): Uint8Array {
  return concatBytes(
    lpStr(DOMAIN_MAILBOX_OWNER_V2),
    lpBin(Uint8Array.of(OWNER_BUNDLE_VERSION_V2)),
    lpStr(op),
    lpStr(claimJson(op, mailboxId, nonce, ts, envelopeIds)),
  );
}

/** The decoded wire bundle: ONE base64url blob in {@link OWNER_AUTH_V2_HEADER} (layout at {@link OWNER_BUNDLE_LEN_V2}). Nothing else can ride along. */
interface OwnerAuthV2Bundle {
  ed_pub: Uint8Array;
  dsa_pub: Uint8Array;
  nonce: string; // 32 lowercase hex chars (the 16 wire bytes): the claim JSON carries it as a string
  ts: number;
  sig: Uint8Array;
  pq_sig: Uint8Array;
}

// --- cross-env base64url (browser client + Node server both run this module) ---
function bytesToB64url(b: Uint8Array): string {
  let bin = '';
  for (const x of b) bin += String.fromCharCode(x);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64urlToBytes(s: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error('not base64url');
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/'));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/**
 * Exactly one form is accepted: the strict base64url alphabet (so no padding and no standard-alphabet spelling), exactly
 * {@link OWNER_BUNDLE_LEN_V2} bytes (so no trailing byte), the one version byte, and the CANONICAL spelling. 7,340 mod 3 = 2 leaves 2
 * unused bits in the last char, so 4 header strings would decode to the same bytes; anything that keys on, dedupes on or logs the header
 * string would see 4 different requests. The re-encode below refuses the other 3. No fallback to the old JSON form.
 */
function decodeBundle(header: string | null): OwnerAuthV2Bundle | null {
  if (!header) return null;
  try {
    const raw = b64urlToBytes(header);
    if (raw.length !== OWNER_BUNDLE_LEN_V2) return null;
    if (raw[0] !== OWNER_BUNDLE_VERSION_V2) return null;
    if (bytesToB64url(raw) !== header) return null;
    let at = 1;
    const take = (n: number) => raw.slice(at, (at += n));
    const ed_pub = take(ED_PUB_LEN);
    const dsa_pub = take(DSA_PUB_LEN);
    const nonce = bytesToHex(take(NONCE_LEN));
    const tsBytes = take(TS_LEN);
    const sig = take(ED_SIG_LEN);
    const pq_sig = take(DSA_SIG_LEN);
    const ts = new DataView(tsBytes.buffer, tsBytes.byteOffset, TS_LEN).getBigUint64(0, false);
    if (ts > BigInt(Number.MAX_SAFE_INTEGER)) return null;
    return { ed_pub, dsa_pub, nonce, ts: Number(ts), sig, pq_sig };
  } catch {
    return null;
  }
}

// ── CLIENT: sign a poll / ack / claim for THIS key's own mailbox ──

export function signOwnerRequestV2(args: {
  keypair: MailboxAuthKeypair;
  op: OwnerOpV2;
  now: number;
  envelopeIds?: string[];
}): { mailboxId: string; headers: Record<string, string> } {
  const mailboxId = deriveMailboxIdV2(args.keypair);
  const nonceBytes = randomBytes(NONCE_LEN);
  const nonce = bytesToHex(nonceBytes);
  const msg = ownerSignedMessageV2(args.op, mailboxId, nonce, args.now, args.envelopeIds);
  const bundle = concatBytes(
    Uint8Array.of(OWNER_BUNDLE_VERSION_V2),
    args.keypair.edPublicKey,
    args.keypair.dsaPublicKey,
    nonceBytes,
    u64be(args.now),
    ed25519.sign(msg, args.keypair.edSecretKey),
    ml_dsa87.sign(msg, args.keypair.dsaSecretKey),
  );
  return { mailboxId, headers: { [OWNER_AUTH_V2_HEADER]: bytesToB64url(bundle) } };
}

// ── SERVER: verify a request is from the owner of THIS v2 mailbox. Before any store access (I-4), never throws. ──
// STATEFUL since the one-time claim was added: a request that verifies is CLAIMED, so it verifies once. Call it once per request, and only when the answer is used.

export async function verifyOwnerRequestV2(
  request: Request,
  op: OwnerOpV2,
  mailboxId: string,
  now: number,
  envelopeIds?: string[],
): Promise<boolean> {
  try {
    if (!OPS.has(op) || !isMailboxIdV2(mailboxId)) return false;
    const b = decodeBundle(request.headers.get(OWNER_AUTH_V2_HEADER));
    if (!b) return false;
    // (1) freshness, the same window as v1.
    if (Math.abs(now - b.ts) > mailboxConfig().ownerAuthWindowMs) return false;
    // (2) the presented key must derive THIS mailbox id.
    const pub = { edPublicKey: b.ed_pub, dsaPublicKey: b.dsa_pub };
    if (deriveMailboxIdV2(pub) !== mailboxId) return false;
    // (2b) one-time use, as in v1: an already-used (mailbox, nonce) is refused before the two costly signature checks below.
    if (isOwnerNonceSeen(mailboxId, b.nonce, now)) return false;
    // (3) possession of BOTH halves over exactly this request, under the op.
    const msg = ownerSignedMessageV2(op, mailboxId, b.nonce, b.ts, envelopeIds);
    if (!ed25519.verify(b.sig, msg, pub.edPublicKey)) return false;
    if (!ml_dsa87.verify(b.pq_sig, msg, pub.dsaPublicKey)) return false;
    // (4) ONE use: claim the nonce AFTER both signatures, so a stranger (the id and the keys are public) cannot fill the cache. Same
    // expiry as v1: the last millisecond of the freshness window. A replay, in any op, on this mailbox, is refused at (2b); this claim checks it again.
    return claimOwnerNonce(mailboxId, b.nonce, b.ts + mailboxConfig().ownerAuthWindowMs, now);
  } catch {
    return false;
  }
}
