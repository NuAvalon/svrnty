// src/lib/crypto/mailbox-auth-seed.ts
// The mailbox AUTH keypair derived from the owner's secret, with GENERATIONS.
//
// Three levels, so a device that keeps only one level cannot reach the next:
//   master secret (32 B, the seed phrase; zeroed after mint, never persisted)
//     -> root_g   = HKDF(master, 'svrnty:mailbox-root:v2:gen-' + g)         the ONLY secret a device keeps, one per generation
//     with a vault secret S (vault-secret.ts) the root is HKDF(salt S, master, 'svrnty:mailbox-root:v3:gen-' + g): the words alone don't make it
//       -> keypair(counter) = Ed25519 + ML-DSA-87 from HKDF(root_g, 'svrnty:mailbox-key:v2:counter-' + n + ':ed' | ':dsa')
//
// Lost and locked restores keep the current generation. Generation zero is also
// held by a stolen phone, so an unlocked or uncertain loss requires rotation
// (until part B, start a new identity). Seed-only generation zero works ONLY
// until generations advance. Part B must publish the current generation or
// recover it from the contact index, or a restore will reach a dead mailbox.
//
// Conditions: the input is the SECRET only (never a fingerprint, card or public key); a separate HKDF domain from the
// identity keys and the rotation authority ('svrnty:rotation-authority:v1'); the two legs (ed, dsa) differ so one seed never reveals the
// other key. The salt is absent unless there is a vault secret. No function here keeps, returns or changes its input.
// A move of an identity onto a new root (part B) takes generation = held + 1, never 0 again: two roots must never share a generation.

import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { utf8ToBytes } from '@noble/hashes/utils.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import type { MailboxAuthKeypair } from '@/lib/relay/mailbox-auth-v2';
import { saltFromVaultSecret } from './vault-secret';

export const MAILBOX_ROOT_DOMAIN_V2 = 'svrnty:mailbox-root:v2';
/** The root made from the words AND a vault secret. The keys under a root keep their domain. */
export const MAILBOX_ROOT_DOMAIN_V3 = 'svrnty:mailbox-root:v3';
export const MAILBOX_KEY_DOMAIN_V2 = 'svrnty:mailbox-key:v2';
/** Counters and generations are integers in 0..2^31-1 (fits every int the stores and the wire use). */
export const MAX_MAILBOX_INDEX = 2 ** 31 - 1;
const SECRET_LEN = 32;

function checkIndex(what: string, n: unknown): number {
  if (typeof n !== 'number' || !Number.isInteger(n) || n < 0 || n > MAX_MAILBOX_INDEX) {
    throw new Error(`${what} must be an integer in 0..${MAX_MAILBOX_INDEX}`);
  }
  return n;
}

function check32(what: string, b: unknown): Uint8Array {
  if (!(b instanceof Uint8Array) || b.length !== SECRET_LEN) throw new Error(`${what} must be exactly ${SECRET_LEN} bytes`);
  return b;
}

const leg = (ikm: Uint8Array, info: string, salt?: Uint8Array): Uint8Array => hkdf(sha256, ikm, salt, utf8ToBytes(info), 32);

/** root_g for generation g, always from the MASTER secret. Call once at mint (g = 0) while the master is in hand, then zero the master. */
export function mailboxRootFromMasterSecret(masterSecret: Uint8Array, generation: number, vaultSecret?: Uint8Array): Uint8Array {
  check32('master secret', masterSecret);
  checkIndex('generation', generation);
  const salt = saltFromVaultSecret(vaultSecret);
  return leg(masterSecret, `${salt ? MAILBOX_ROOT_DOMAIN_V3 : MAILBOX_ROOT_DOMAIN_V2}:gen-${generation}`, salt);
}

/** The mailbox AUTH keypair at `counter` under root_g. The counter bump (routine rotation) needs only the root, never the phrase. */
export function deriveMailboxAuthKeypairV2(mailboxRoot: Uint8Array, counter: number): MailboxAuthKeypair {
  check32('mailbox root', mailboxRoot);
  checkIndex('counter', counter);
  const edSecretKey = leg(mailboxRoot, `${MAILBOX_KEY_DOMAIN_V2}:counter-${counter}:ed`);
  const dsa = ml_dsa87.keygen(leg(mailboxRoot, `${MAILBOX_KEY_DOMAIN_V2}:counter-${counter}:dsa`));
  return { edSecretKey, edPublicKey: ed25519.getPublicKey(edSecretKey), dsaSecretKey: dsa.secretKey, dsaPublicKey: dsa.publicKey };
}

/** Rotation only. A failed scan must never rotate onto the genesis root. */
export function generationAfterPhraseEntry(knownGenerations: readonly number[]): number {
  if (!Array.isArray(knownGenerations)) throw new Error('known generations must be an array');
  let max = -1;
  for (const g of knownGenerations) {
    checkIndex('known generation', g);
    if (g >= MAX_MAILBOX_INDEX) throw new Error('generation range exhausted');
    if (g > max) max = g;
  }
  return Math.max(max + 1, 1); // the floor: rotation never uses 0
}
