// src/lib/invite/meeting.ts
// The one-time meeting mailbox of an invite: the FORMATS, giver's half. Pure and dark: no storage, no network, no clock, nothing imports it yet.
//
// Each invite draws one secret, the meeting root. Everything the invite needs comes from it alone, each under its own label: the mailbox's signing
// keys (so its id), the keys an answer is sealed to, and the token that revokes the link. No name goes in, so none of it can be tied to a person,
// and once the root is gone nobody can poll the mailbox or open what is left in it.
//
// The link carries the giver's card and a MEET block. The giver signs the block with both halves, so nobody can keep the true card and swap the mailbox
// or the keys: a pair key travels sealed to those keys, so forging the block must be as hard as opening the seal.

import { x25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { deriveMailboxAuthKeypairV2 } from '@/lib/crypto/mailbox-auth-seed';
import { base64ToUint8, uint8ToBase64 } from '@/lib/crypto/pq';
import { signDetached, verifyDetached } from '@/lib/crypto/detached-envelope';
import { canonicalize } from '@/lib/format/canonical';
import { DOMAIN_INVITE_MEET, type IdentityCard } from '@/lib/format/envelope';
import { canonicalPubsFromArmoredPublicKey } from '@/lib/identity/fingerprint';
import { classifyDetachedCard, detachedCard, type ClassifyOptions, type ImportDisposition, type SignedIdentityCard } from '@/lib/identity/identity-card-sign';
import { attachments, type CarriedFirst, type DocumentFields } from '@/lib/identity/identity-document-carry';
import { deriveMailboxIdV2, isMailboxIdV2, type MailboxAuthKeypair } from '@/lib/relay/mailbox-auth-v2';

export const INVITE_PACKAGE_TYPE = 'svrnty-invite-v1';
export const MAX_RELAY_ORIGIN_LENGTH = 128;
const ROOT_BYTES = 32;
const MLKEM_PUBLIC_BYTES = 1568;
const MLDSA_SECRET_BYTES = 4896;

export interface MeetingKeys {
  /** Signs the polls of this mailbox. */
  auth: MailboxAuthKeypair;
  /** The mailbox id. */
  box: string;
  sealX25519: { secretKey: Uint8Array; publicKey: Uint8Array };
  sealMlkem: { secretKey: Uint8Array; publicKey: Uint8Array };
  /** Shown to the relay to delete the link; the relay holds only its hash. */
  revokeToken: Uint8Array;
}

/** A fresh root for one invite. It takes no input, so nothing public can feed it. */
export function newMeetingRoot(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(ROOT_BYTES));
}

/** All keys of one invite. The caller owns the result and wipes it with {@link wipeMeetingKeys}. */
export function deriveMeetingKeys(root: Uint8Array): MeetingKeys {
  if (!(root instanceof Uint8Array) || root.length !== ROOT_BYTES) throw new Error(`the meeting root must be exactly ${ROOT_BYTES} bytes`);
  const leg = (label: string, length: number) => hkdf(sha256, root, undefined, utf8ToBytes(label), length);
  const auth = deriveMailboxAuthKeypairV2(root, 0);
  const x = leg('svrnty:meet-seal:v1:x25519', 32);
  const kemSeed = leg('svrnty:meet-seal:v1:mlkem', 64);
  try {
    return {
      auth,
      box: deriveMailboxIdV2(auth),
      sealX25519: { secretKey: x, publicKey: x25519.getPublicKey(x) },
      sealMlkem: ml_kem1024.keygen(kemSeed),
      revokeToken: leg('svrnty:invite-revoke:v1', 32),
    };
  } finally {
    kemSeed.fill(0);
  }
}

export function wipeMeetingKeys(k: MeetingKeys): void {
  for (const b of [k.auth.edSecretKey, k.auth.dsaSecretKey, k.sealX25519.secretKey, k.sealMlkem.secretKey, k.revokeToken]) b.fill(0);
}

const LOOPBACK = /^(localhost|127\.0\.0\.1|\[::1\])$/;

/** Scheme, host and port of a base URL in one spelling, or null. Two phones share a relay only if these are equal. Plain http: this machine only, for tests. */
export function relayOriginOf(baseUrl: string): string | null {
  try {
    const u = new URL(baseUrl);
    if (u.protocol !== 'https:' && !(u.protocol === 'http:' && LOOPBACK.test(u.hostname))) return null;
    if (u.username || u.password) return null;
    return u.origin.length <= MAX_RELAY_ORIGIN_LENGTH ? u.origin : null;
  } catch {
    return null;
  }
}

export interface MeetFields {
  giver_fingerprint: string; // the canonical id, 64 lower-case hex
  box: string; // the meeting mailbox, a v2 id
  seal_x25519: string; // 64 lower-case hex
  seal_mlkem1024: string; // base64 of 1,568 bytes
  relay_origin: string; // the relay the mailbox is on
  expires: number; // ms since 1970; the same number closes the code
}
export interface MeetBlock extends MeetFields {
  sig: string;
  pq_sig: string; // ML-DSA-87, base64
}
export interface InvitePackage extends Partial<DocumentFields> {
  type: typeof INVITE_PACKAGE_TYPE;
  /** The giver's signed card, not judged here: the caller classifies it as it does any imported card. */
  card: SignedIdentityCard;
  meet: MeetBlock;
}

const MEET_KEYS = ['box', 'expires', 'giver_fingerprint', 'pq_sig', 'relay_origin', 'seal_mlkem1024', 'seal_x25519', 'sig'];
const HEX_32 = /^[0-9a-f]{64}$/;

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const hasExactly = (v: Record<string, unknown>, sorted: string[]) => Object.keys(v).sort().join() === sorted.join();

/** Exactly the ML-KEM public key's length, in the one spelling our encoder writes. */
function isMlkemPublic(v: unknown): boolean {
  if (typeof v !== 'string') return false;
  try {
    const b = base64ToUint8(v);
    return b.length === MLKEM_PUBLIC_BYTES && uint8ToBase64(b) === v;
  } catch {
    return false;
  }
}

function meetFieldsAreExact(m: Record<string, unknown>): boolean {
  return typeof m.giver_fingerprint === 'string' && HEX_32.test(m.giver_fingerprint)
    && isMailboxIdV2(m.box)
    && typeof m.seal_x25519 === 'string' && HEX_32.test(m.seal_x25519)
    && isMlkemPublic(m.seal_mlkem1024)
    && typeof m.relay_origin === 'string' && relayOriginOf(m.relay_origin) === m.relay_origin
    && typeof m.expires === 'number' && Number.isSafeInteger(m.expires) && m.expires > 0;
}

/** The bytes the giver signs: every field but the two signature halves. */
export function meetSigningInput(meet: MeetFields): string {
  return canonicalize(meet, { exclude: ['sig', 'pq_sig'] });
}

export interface BothHalvesSigner {
  privateKeyArmored: string;
  passphrase: string;
  /**
   * The real ML-DSA-87 secret. NOT what pqSigningSecretForSend gives: that is nothing for a normal identity, on purpose, and what it signed would be
   * classical only and refused by every reader of these formats.
   */
  pqSigningSecret: Uint8Array;
}

/** Sign with both halves or throw: never a classical-only signature. */
export async function signBothHalves(domain: string, signingInput: string, signer: BothHalvesSigner): Promise<{ classical: string; pq_signature: string }> {
  if (!(signer.pqSigningSecret instanceof Uint8Array) || signer.pqSigningSecret.length !== MLDSA_SECRET_BYTES) {
    throw new Error('the ML-DSA-87 signing secret is missing; nothing was signed');
  }
  const { classical, pq_signature } = await signDetached(domain, signingInput, signer.privateKeyArmored, signer.passphrase, signer.pqSigningSecret);
  if (!pq_signature) throw new Error('not signed with both halves');
  return { classical, pq_signature };
}

export async function buildMeetBlock(
  a: { giverFingerprint: string; keys: MeetingKeys; relayOrigin: string; expires: number },
  signer: BothHalvesSigner,
): Promise<MeetBlock> {
  const fields: MeetFields = {
    giver_fingerprint: a.giverFingerprint,
    box: a.keys.box,
    seal_x25519: bytesToHex(a.keys.sealX25519.publicKey),
    seal_mlkem1024: uint8ToBase64(a.keys.sealMlkem.publicKey),
    relay_origin: a.relayOrigin,
    expires: a.expires,
  };
  if (!meetFieldsAreExact(fields as unknown as Record<string, unknown>)) throw new Error('the meet block has a field that is not exact; nothing was signed');
  const { classical, pq_signature } = await signBothHalves(DOMAIN_INVITE_MEET, meetSigningInput(fields), signer);
  return { ...fields, sig: classical, pq_sig: pq_signature };
}

/** What the '#' key of a link opens, or null. A bare card is null: it is not an invite. */
export function parseInvitePackage(text: string): InvitePackage | null {
  let p: unknown;
  try {
    p = JSON.parse(text);
  } catch {
    return null;
  }
  if (!isObject(p) || p.type !== INVITE_PACKAGE_TYPE) return null;
  const keys = ['card', 'meet', 'type'];
  if ('identity_first' in p || 'identity_first_sig' in p) keys.splice(1, 0, 'identity_first', 'identity_first_sig');
  if (!hasExactly(p, keys)) return null;
  if (!isObject(p.card) || !isObject(p.meet) || !hasExactly(p.meet, MEET_KEYS)) return null;
  if (!meetFieldsAreExact(p.meet) || typeof p.meet.sig !== 'string' || p.meet.sig === '' || typeof p.meet.pq_sig !== 'string' || p.meet.pq_sig === '') return null;
  return p as unknown as InvitePackage;
}

export type MeetVerdict = 'ok' | 'not-the-giver' | 'bad-signature' | 'other-server' | 'expired';

/**
 * May the joiner answer this invite? `giver` is what the VERIFIED card gave: its two signing keys, and the id DERIVED from its keys, never an id it claims.
 * The signature comes before the relay and the time, so what those two say to the person is the giver's word and not a stranger's.
 */
export async function verifyMeetBlock(
  meet: MeetBlock,
  giver: { fingerprint: string; publicKeyArmored: string; pqSigningPublicKey: Uint8Array },
  here: { relayOrigin: string; now: number },
): Promise<MeetVerdict> {
  if (meet.giver_fingerprint !== giver.fingerprint) return 'not-the-giver';
  // Read again here, not only in the parser: a classical-only block is refused whoever calls this.
  if (typeof meet.pq_sig !== 'string' || meet.pq_sig === '') return 'bad-signature';
  let signed = false;
  try {
    signed = await verifyDetached(DOMAIN_INVITE_MEET, meetSigningInput(meet), { classical: meet.sig, pq_signature: meet.pq_sig }, giver.publicKeyArmored, giver.pqSigningPublicKey);
  } catch {
    signed = false;
  }
  if (!signed) return 'bad-signature';
  if (meet.relay_origin !== here.relayOrigin) return 'other-server';
  return meet.expires > here.now ? 'ok' : 'expired';
}

export async function buildInvitePackage(card: IdentityCard, meet: MeetBlock, signer: BothHalvesSigner, document?: CarriedFirst): Promise<InvitePackage> {
  return { type: INVITE_PACKAGE_TYPE, meet, ...attachments(document),
    card: await detachedCard(card, signer.privateKeyArmored, signer.passphrase, document) };
}

export type InviteVerdict = { card: ImportDisposition } | { refused: 'bad-card' | Exclude<MeetVerdict, 'ok'> };

/** The whole invite, or why not. The card comes first: what the block says about the relay and the time counts only under the giver's verified keys. */
export async function verifyInvitePackage(pkg: InvitePackage, here: { relayOrigin: string; now: number }, options: ClassifyOptions = {}): Promise<InviteVerdict> {
  try {
    if (!parseInvitePackage(JSON.stringify(pkg))) return { refused: 'bad-card' };
    const card = await classifyDetachedCard(pkg.card, pkg, options);
    if (!card.importClassical || !card.pq) return { refused: 'bad-card' };
    // The id the card's keys give, never the one it claims.
    const { fingerprint } = await canonicalPubsFromArmoredPublicKey(pkg.card.identity.public_key, card.pq.pq_kem_public_key, card.pq.pq_sig_public_key);
    const verdict = await verifyMeetBlock(pkg.meet, { fingerprint, publicKeyArmored: pkg.card.identity.public_key,
      pqSigningPublicKey: base64ToUint8(card.pq.pq_sig_public_key) }, here);
    return verdict === 'ok' ? { card } : { refused: verdict };
  } catch {
    return { refused: 'bad-card' };
  }
}
