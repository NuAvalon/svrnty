// src/lib/identity/key-bind.ts
// does the key material stored under an owner belong to that owner?
//
// The TARGET is always the store key the rows sit under (the owner's fingerprint), never a fingerprint carried inside the material.
// The canonical id is SHA256(sign || enc || kem || sig): a preimage of four public keys. So the publics of the row under test, put
// together with the OTHER half's publics from any stored source (the other key row, or the identity row), hash to the store key only
// when every one of the four is the owner's own. The other half's source may be attacker-written: it cannot make a foreign key bind,
// because it would have to supply publics that, with the foreign key's, hash to the owner's id.
//
// Two legs per row:
//   PUBLIC leg (no decryption): the row's own publics + the other half's publics -> canonical id == store key.
//   SECRET leg: the row's secrets match the row's own publics (which the public leg already bound): the classical key decrypts with the
//     passphrase stored beside it, signs a probe that verifies under its own public, and opens a probe encrypted to its own encryption
//     subkey (openpgp's validate() checks only the signing packet, so it is not relied on); ML-DSA signs a probe that verifies under the bundle's public; ML-KEM decapsulates what was encapsulated to
//     the bundle's public. Catches "the owner's publics + another key's secrets" (denial-only, but it must never be used).
// Every openpgp step runs at a date the KEY itself carries (bindDateOf), never at the device clock: binding asks whose key it is, not whether the date is right.
// Nothing here reads storage, keeps state or throws for a refusal: every outcome is a typed result.

import { readKey, readPrivateKey, decryptKey, createMessage, sign as pgpSign, verify as pgpVerify, readSignature, encrypt as pgpEncrypt, decrypt as pgpDecrypt, readMessage, enums, type Key, type SignaturePacket } from 'openpgp';
import { deriveCanonicalFingerprintHex, normalizeFingerprintHex, signPubFromOpenPgpPublic, encPubFromArmoredPublicKey } from './fingerprint';
import { sign as pqSign, verify as pqVerify, encapsulate as pqEncapsulate, decapsulate as pqDecapsulate, base64ToUint8 } from '../crypto/pq';

/** Why stored key material does not belong to its owner. 'unreadable': not in a shape svrnty writes, or the other half's publics are nowhere to be found (it can't be checked, so it is refused). */
export type KeyBindRefusal = 'unreadable' | 'other-identity' | 'secret-mismatch';
export type KeyBindResult = { binds: true } | { binds: false; reason: KeyBindRefusal };

/** The classical half as the keys row stores it. */
export type ClassicalMaterial = { privateKey: unknown; passphrase: unknown };
/** The PQ half as the pq_keys row stores it (serializeKeypairBundle's shape). */
export type PqMaterial = unknown;
/** The PQ publics as base64 (from a pq_keys row, or from the identity row's post_quantum block). */
export type PqPublicsB64 = { kem: unknown; sig: unknown };

const REFUSE = (reason: KeyBindRefusal): KeyBindResult => ({ binds: false, reason });
const BINDS: KeyBindResult = { binds: true };
const PROBE = new TextEncoder().encode('svrnty-key-bind-probe-v1');

/** Owners minted before canonical ids (40 hex, before 09-06) have no canonical id to bind against: a stated bound, never a lockout.
 *  Fail closed on case: a 64-hex store key in EITHER case is bound (compared after normalising), so an upper-case key can never skip the check. */
export function ownerIsCanonical(owner: unknown): boolean {
  return typeof owner === 'string' && /^[0-9a-fA-F]{64}$/.test(owner);
}

function bytesOfB64(v: unknown): Uint8Array | null {
  if (typeof v !== 'string' || v.length === 0) return null;
  try { return base64ToUint8(v); } catch { return null; }
}

type PqFields = { sigPub: unknown; sigSec: unknown; kemPub: unknown; kemSec: unknown };
/** A pq row's fields in either shape the app's readers accept (encrypt-decrypt-keys parseStoredPqBundle): serializeKeypairBundle's nested
 *  {signing:{publicKey,secretKey}, kem:{...}} (what every writer stores), or the vault bundle's flat pq_* names. */
function pqFieldsOf(pq: PqMaterial): PqFields | null {
  if (!pq || typeof pq !== 'object') return null;
  const o = pq as Record<string, unknown>;
  const s = o.signing && typeof o.signing === 'object' ? (o.signing as Record<string, unknown>) : null;
  const k = o.kem && typeof o.kem === 'object' ? (o.kem as Record<string, unknown>) : null;
  return {
    sigPub: s?.publicKey ?? o.pq_signing_public_key, sigSec: s?.secretKey ?? o.pq_signing_secret_key,
    kemPub: k?.publicKey ?? o.pq_kem_public_key, kemSec: k?.secretKey ?? o.pq_kem_secret_key,
  };
}

/** The PQ publics a pq_keys row carries, as base64, or null when it carries none (either shape). */
export function pqPublicsOfBundle(pq: PqMaterial): PqPublicsB64 | null {
  const f = pqFieldsOf(pq);
  if (!f || typeof f.sigPub !== 'string' || typeof f.kemPub !== 'string') return null;
  return { kem: f.kemPub, sig: f.sigPub };
}

/** An armored OpenPGP key's PUBLIC part, from a private or a public armor. Never decrypts. */
async function publicKeyOfArmor(armored: string) {
  try { return (await readPrivateKey({ armoredKey: armored })).toPublic(); } catch { return readKey({ armoredKey: armored }); }
}

/** Whether `sig` is a signature the key's OWN primary made over `data`, checked at the signature's own date (never the device clock). */
async function ownSignatureHolds(sig: SignaturePacket, primary: Key['keyPacket'], data: object): Promise<boolean> {
  try { await sig.verify(primary, sig.signatureType as enums.signature, data, sig.created as Date); return true; } catch { return false; }
}

const CERTIFICATION_TYPES: number[] = [enums.signature.certGeneric, enums.signature.certPersona, enums.signature.certCasual, enums.signature.certPositive];

/**
 * The ONE date the binding steps run at: the latest creation date the key itself carries, over its primary packet, the self-signatures that VERIFY against that primary
 * (certifications, direct-key, subkey bindings). openpgp refuses a key whose packet or self-signature is newer than the date it is asked about, so the device clock would refuse a
 * genuine key on a device whose date is behind, and the key's creation date alone would refuse one re-certified later. A signature that doesn't verify, a revocation,
 * an unknown type or a subkey with no verified binding gives no date, so a packet appended without the key's secret can't move it. The date never decides whose key it is, and it is used only here: never for a send, never shown.
 */
async function bindDateOf(key: Key): Promise<Date> {
  const primary = key.keyPacket;
  const dates: Date[] = [primary.created]; // never a subkey packet's own date: appending a subkey needs no secret. Its verified binding is at least as new
  const take = async (sig: SignaturePacket, types: number[], data: object) => {
    if (types.includes(sig.signatureType as number) && (await ownSignatureHolds(sig, primary, data))) dates.push(sig.created as Date);
  };
  for (const sig of (key as Key & { directSignatures?: SignaturePacket[] }).directSignatures ?? []) await take(sig, [enums.signature.key], { key: primary });
  for (const u of key.users ?? []) for (const sig of u.selfCertifications ?? []) await take(sig, CERTIFICATION_TYPES, { userID: u.userID, userAttribute: u.userAttribute, key: primary });
  for (const k of key.subkeys ?? []) for (const sig of k.bindingSignatures ?? []) await take(sig, [enums.signature.subkeyBinding], { key: primary, bind: k.keyPacket });
  return new Date(Math.max(...dates.map((d) => d.getTime())));
}

/**
 * PUBLIC leg. Never decrypts. `owner` is the store key. `classicalArmored` is the armored classical key (private or public), `pqPublics`
 * the ML-KEM + ML-DSA publics. Binds only when the canonical id minted from the four publics equals the owner.
 */
export async function publicsBindTo(owner: string, classicalArmored: unknown, pqPublics: PqPublicsB64 | null): Promise<KeyBindResult> {
  if (!ownerIsCanonical(owner)) return REFUSE('unreadable');
  if (typeof classicalArmored !== 'string' || !pqPublics) return REFUSE('unreadable');
  const kem = bytesOfB64(pqPublics.kem), sig = bytesOfB64(pqPublics.sig);
  if (!kem || !sig) return REFUSE('unreadable');
  let derived: string;
  try {
    const pub = await publicKeyOfArmor(classicalArmored);
    derived = deriveCanonicalFingerprintHex(signPubFromOpenPgpPublic(pub as never), await encPubFromArmoredPublicKey(pub.armor(), await bindDateOf(pub)), kem, sig);
  } catch {
    return REFUSE('unreadable');
  }
  return derived === normalizeFingerprintHex(owner) ? BINDS : REFUSE('other-identity');
}

/** SECRET leg, classical row. Run only after the public leg bound. Any failure (wrong stored passphrase, a signing or an encryption secret that isn't its public's) is 'secret-mismatch'. */
export async function classicalSecretMatches(classical: ClassicalMaterial): Promise<KeyBindResult> {
  if (typeof classical?.privateKey !== 'string' || typeof classical?.passphrase !== 'string') return REFUSE('unreadable');
  try {
    const locked = await readPrivateKey({ armoredKey: classical.privateKey });
    const unlocked = locked.isDecrypted() ? locked : await decryptKey({ privateKey: locked, passphrase: classical.passphrase });
    const date = await bindDateOf(unlocked); // never the device clock
    const pub = unlocked.toPublic();
    const sig = await pgpSign({ message: await createMessage({ binary: PROBE }), signingKeys: unlocked, detached: true, format: 'armored', date });
    const v = await pgpVerify({ message: await createMessage({ binary: PROBE }), signature: await readSignature({ armoredSignature: sig as string }), verificationKeys: pub, date });
    await v.signatures[0].verified; // throws when it does not verify
    const sealed = await pgpEncrypt({ message: await createMessage({ binary: PROBE }), encryptionKeys: pub, format: 'binary', date });
    const { data } = await pgpDecrypt({ message: await readMessage({ binaryMessage: sealed as Uint8Array }), decryptionKeys: unlocked, format: 'binary', date });
    const back = data as Uint8Array;
    return back.length === PROBE.length && back.every((b, i) => b === PROBE[i]) ? BINDS : REFUSE('secret-mismatch');
  } catch {
    return REFUSE('secret-mismatch');
  }
}

/** SECRET leg, PQ row. Run only after the public leg bound. */
export function pqSecretsMatch(pq: PqMaterial): KeyBindResult {
  const f = pqFieldsOf(pq);
  const sigPub = bytesOfB64(f?.sigPub), sigSec = bytesOfB64(f?.sigSec);
  const kemPub = bytesOfB64(f?.kemPub), kemSec = bytesOfB64(f?.kemSec);
  if (!sigPub || !sigSec || !kemPub || !kemSec) return REFUSE('unreadable');
  try {
    if (!pqVerify(PROBE, pqSign(PROBE, sigSec), sigPub)) return REFUSE('secret-mismatch');
    const { ciphertext, sharedSecret } = pqEncapsulate(kemPub);
    const back = pqDecapsulate(ciphertext, kemSec);
    if (back.length !== sharedSecret.length) return REFUSE('secret-mismatch');
    let d = 0;
    for (let i = 0; i < back.length; i++) d |= back[i] ^ sharedSecret[i];
    return d === 0 ? BINDS : REFUSE('secret-mismatch');
  } catch {
    return REFUSE('secret-mismatch');
  }
}
