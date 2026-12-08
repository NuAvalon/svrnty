// src/lib/sync/contact-update-envelope.ts
// DEMO-CLASSICAL reference E2E envelope for return-channel contact.updates. The sender encrypts a
// SignedContactUpdate to the RECIPIENT's public key (openpgp); the relay stores the armored ciphertext
// OPAQUELY (it cannot read it — custody §4 / I-1); only the recipient's private key decrypts. Reuses
// the existing openpgp identity keys — no new key material.
//
// ⚠ CRYPTO CHOICE: classical openpgp E2E — simplest, reuses the
// identity keys, and honestly "the relay can't read your contacts" (opaque blob, recipient-only decrypt;
// authenticity is the inner SignedContactUpdate). The NAMED UPGRADE is a hybrid-PQ envelope for "PQ on
// the wire". The swap is zero-caller-change AT THE CALLER (the EnvelopeDecryptor is injected) — but the
// hybrid decryptor IMPL must still be WRITTEN: crypto/hybrid.ts has the KEM primitives
// (hybridEncapsulate / hybridDecapsulate / deriveHybridSecret) + signing, NOT an encrypt-to-recipient
// wrapper — so the upgrade = write [encapsulate → derive → AES-GCM the payload → package] + the matching
// decryptor, then swap the injection. Not a one-line flag-flip; that's the artifact for the separate
// "PQ on the wire" claim graduation.

import { readPrivateKey, decryptKey, readMessage, decrypt } from 'openpgp';
import type { SignedContactUpdate } from '@/lib/trust/contact-update';
import type { EnvelopeDecryptor } from './consume-mailbox';
import type { UnlockCycle } from '@/lib/crypto/unlock-cycle';
import { sealLivingBookHybrid } from '@/lib/crypto/living-book-sleeve';

/**
 * The contact-update inner-wire type-gate, exported as a `WireParser` for the SINGLE dual-read chokepoint
 * (src/lib/sync/hybrid-dual-read.ts: makeHybridOpener(openEnv, parseContactUpdateWire)). The contact-update
 * path is the consume CATCH-ALL, so there is NO inner type-tag to check here — shape (envelope.fingerprint)
 * is checked downstream by consumeOne; this returns the parsed object as-is (null only on non-JSON),
 * reproducing the EXACT current opener behaviour so no-cross-swallow is byte-identical.
 */
export function parseContactUpdateWire(innerUtf8: string): SignedContactUpdate | null {
  try {
    return JSON.parse(innerUtf8) as SignedContactUpdate;
  } catch {
    return null;
  }
}

/**
 * Sender side: encrypt a signed contact.update to the recipient → opaque blob. HYBRID ONLY (HNDL): the ALREADY-SIGNED SignedContactUpdate is
 * wrapped with the reject-classical mailbox envelope using the recipient's ML-KEM-1024 pubkey. Without that key this THROWS (like sealNoteTo):
 * the send composer buildContactUpdateDeposits already skips such a recipient, so this is the loud backstop for a caller bug, never a silent
 * classical send. Tests that need a classical blob use seal-classical-fixture.ts, which no app code may import.
 */
export async function encryptContactUpdateTo(
  signed: SignedContactUpdate,
  recipientPublicKeyArmored: string,
  recipientPqKemB64?: string,
  frame?: (body: Uint8Array) => Uint8Array,
): Promise<string> {
  if (!recipientPqKemB64) {
    throw new Error('encryptContactUpdateTo: refusing to seal without a recipient ML-KEM key (no classical downgrade)');
  }
  const body = contactUpdateWireBytes(signed);
  return sealLivingBookHybrid(frame ? frame(body) : body, recipientPublicKeyArmored, recipientPqKemB64);
}

/** The bytes encryptContactUpdateTo seals: the signed update as JSON. Single-sourced so a v2 send frames EXACTLY the bytes a v1 send seals. `frame` (optional, DARK) is applied once to these bytes; the default is the identity. */
export function contactUpdateWireBytes(signed: SignedContactUpdate): Uint8Array {
  return new TextEncoder().encode(JSON.stringify(signed));
}

/**
 * Recipient side: an {@link EnvelopeDecryptor} bound to the owner's private key. Returns null on ANY
 * failure (not-for-us / corrupt / wrong key / not-JSON) so the caller drops it silently (I-1/I-2).
 * Classical-ONLY: the PQ-hybrid dual-read now lives in the SINGLE chokepoint (dualReadOpener over
 * makeHybridOpener(openEnv, parseContactUpdateWire)) composed by the consume deps builders — this opener
 * is its classical fallback. The contact-update path is the consume catch-all, so shape
 * (envelope.fingerprint) is checked by consumeOne — mirrored here by returning the parsed object as-is.
 */
export function openpgpEnvelopeDecryptor(
  recipientPrivateKeyArmored: string,
  passphrase: string,
  cycle?: UnlockCycle,
): EnvelopeDecryptor {
  // lab-perf-longpoll-impl-001 (spec win 2, OP-SCOPED UNLOCK): without a cycle the
  // private key was decrypted once PER BLOB — a full-mailbox poll re-ran the KDF
  // per envelope. Unlock once lazily per decryptor instance (= the op scope; the
  // decrypted key lives no longer than this closure — the cycle path is unchanged).
  let keyPromise: ReturnType<typeof decryptKey> | undefined;
  const unlockedKey = () => {
    if (cycle) return cycle.key();
    if (!keyPromise) {
      const p = (async () =>
        decryptKey({ privateKey: await readPrivateKey({ armoredKey: recipientPrivateKeyArmored }), passphrase }))();
      keyPromise = p;
      p.catch(() => { if (keyPromise === p) keyPromise = undefined; }); // failed unlock → next blob retries
    }
    return keyPromise;
  };
  return async (blob: string): Promise<SignedContactUpdate | null> => {
    try {
      const decryptionKeys = await unlockedKey();
      const message = await readMessage({ armoredMessage: blob });
      const { data } = await decrypt({ message, decryptionKeys });
      const text = typeof data === 'string' ? data : await streamToText(data);
      return parseContactUpdateWire(text);
    } catch {
      return null;
    }
  };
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
