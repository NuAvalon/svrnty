// src/lib/crypto/mailbox-auth-seed.ts
// The mailbox AUTH keypair derived from the owner's secret, with GENERATIONS.
//
// Three levels, so a device that keeps only one level cannot reach the next:
//   master secret (32 B, the seed phrase; zeroed after mint, never persisted)
//     -> root_g   = HKDF(master, 'svrnty:mailbox-root:v2:gen-' + g)         the ONLY secret a device keeps, one per generation
//       -> keypair(counter) = Ed25519 + ML-DSA-87 from HKDF(root_g, 'svrnty:mailbox-key:v2:counter-' + n + ':ed' | ':dsa')
//
// Why generations: with ONE stored root, an abuser who takes an UNLOCKED phone could derive the
// mailbox key the victim moves to after restoring with her phrase, and watch it or ACK-delete her mail. root_g is always derived from
// the MASTER, never from another root, so a holder of root_g can derive nothing of generation g+1. The routine 30-day mailbox clock is
// a counter bump UNDER root_g (no phrase); EVERY phrase entry moves to generation g+1.
// STATED LIMIT: a stolen UNLOCKED device yields every mailbox key of ITS generation until the owner enters the phrase once.
//
// Conditions: the input is the SECRET only (never a fingerprint, card or public key); a separate HKDF domain from the
// identity and the rotation authority ('svrnty:rotation-authority:v1'); the two legs (ed, dsa) differ so one seed never reveals the
// other key. The salt is absent, as in the repo's other HKDF uses. No function here keeps, returns or changes its input.
//
// PURE: no storage, no wiring. Persisting root_g and wiring mint are separate changes; NO restore path may call this until the restore change (a test pins it).
// The restore rule below is a pure function so the restore change has one definition of "restore => a new generation".

import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { utf8ToBytes } from '@noble/hashes/utils.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import type { MailboxAuthKeypair } from '@/lib/relay/mailbox-auth-v2';

export const MAILBOX_ROOT_DOMAIN_V2 = 'svrnty:mailbox-root:v2';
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

const leg = (ikm: Uint8Array, info: string): Uint8Array => hkdf(sha256, ikm, undefined, utf8ToBytes(info), 32);

/** root_g for generation g, always from the MASTER secret. Call once at mint (g = 0) while the master is in hand, then zero the master. */
export function mailboxRootFromMasterSecret(masterSecret: Uint8Array, generation: number): Uint8Array {
  check32('master secret', masterSecret);
  checkIndex('generation', generation);
  return leg(masterSecret, `${MAILBOX_ROOT_DOMAIN_V2}:gen-${generation}`);
}

/** The mailbox AUTH keypair at `counter` under root_g. The counter bump (routine rotation) needs only the root, never the phrase. */
export function deriveMailboxAuthKeypairV2(mailboxRoot: Uint8Array, counter: number): MailboxAuthKeypair {
  check32('mailbox root', mailboxRoot);
  checkIndex('counter', counter);
  const edSecretKey = leg(mailboxRoot, `${MAILBOX_KEY_DOMAIN_V2}:counter-${counter}:ed`);
  const dsa = ml_dsa87.keygen(leg(mailboxRoot, `${MAILBOX_KEY_DOMAIN_V2}:counter-${counter}:dsa`));
  return { edSecretKey, edPublicKey: ed25519.getPublicKey(edSecretKey), dsaSecretKey: dsa.secretKey, dsaPublicKey: dsa.publicKey };
}

/**
 * The generation a phrase entry (a restore, or an explicit "upgrade mailbox") moves to: one more than the highest generation known, and
 * NEVER 0. Generation 0 is the MINT generation, the root a stolen phone holds: a phrase entry is by definition not mint, so it must not
 * land there even when the known list is EMPTY (a scan that found nothing, a missing book, a scan error would otherwise hand the survivor
 * the abuser's root through the failure path). So an empty list gives 1, and a lying or empty scan cannot push a restore back onto root_0.
 * NEVER one already known, so the mailbox id always changes. Where the known generations come from (the book, or the seed-only scan) is
 * decided by later changes; this is only the rule.
 */
export function generationAfterPhraseEntry(knownGenerations: readonly number[]): number {
  if (!Array.isArray(knownGenerations)) throw new Error('known generations must be an array');
  let max = -1;
  for (const g of knownGenerations) {
    checkIndex('known generation', g);
    if (g >= MAX_MAILBOX_INDEX) throw new Error('generation range exhausted');
    if (g > max) max = g;
  }
  return Math.max(max + 1, 1); // the floor: 0 is mint only
}
