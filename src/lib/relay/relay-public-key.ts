// The copy of the owner's identity key that goes to a relay.
//
// An identity's OpenPGP key is made with the name and email the owner typed (browser-identity.ts). The relay
// needs the key only to check the owner's signature and the fingerprint binding, and neither reads the user id:
// the canonical fingerprint hashes the raw sign / enc / kem / sig public keys (fingerprint.ts), and a signature
// is checked against the key material. So the relay gets the SAME key re-issued under one neutral user id that
// every owner shares: same primary key, same subkey, same fingerprint, no name, no email.
//
// The self-signatures are dated at the key's own creation time, so they are no newer than they were at sign-up
// (a relay clock behind the device's sees the same dates as before). The stored identity is never changed; only
// the copy on the wire is.
import { reformatKey, readKey, readPrivateKey, decryptKey, type PrivateKey } from 'openpgp';
import type { UnlockCycle } from '@/lib/crypto/unlock-cycle';

/** The one user id every relay copy carries. It names no one. */
export const RELAY_NEUTRAL_USER_ID = { name: 'svrnty' } as const;

// Public data only (the armored PUBLIC key in, a public key out): no passphrase and no secret is a map key or a value.
// Bounded, so a long-lived tab that switches identities cannot grow it without limit.
const MAX_CACHED = 8;
const cache = new Map<string, Promise<string>>();

async function reissue(decrypted: PrivateKey): Promise<string> {
  const { publicKey } = await reformatKey({
    privateKey: decrypted,
    userIDs: [RELAY_NEUTRAL_USER_ID],
    date: decrypted.getCreationTime(),
    format: 'armored',
  });
  return publicKey;
}

/**
 * The armored public key to put in an owner-auth bundle for a relay. Fails closed: if the re-issue cannot be
 * made, it throws, and the caller sends nothing (never the stored key with the name inside).
 */
export async function relayPublicKeyFor(args: {
  publicKeyArmored: string;
  privateKeyArmored: string;
  passphrase: string;
  cycle?: UnlockCycle;
}): Promise<string> {
  const hit = cache.get(args.publicKeyArmored);
  if (hit) return hit;
  const p = (async () => {
    const decrypted = args.cycle
      ? await args.cycle.key()
      : await decryptKey({ privateKey: await readPrivateKey({ armoredKey: args.privateKeyArmored }), passphrase: args.passphrase });
    const stored = await readKey({ armoredKey: args.publicKeyArmored });
    // The private key handed in must be the one behind the stored public key, or the relay copy would name a different key.
    if (decrypted.getFingerprint() !== stored.getFingerprint()) throw new Error('relay key: private key does not match the public key');
    const out = await reissue(decrypted);
    if ((await readKey({ armoredKey: out })).getFingerprint() !== stored.getFingerprint()) throw new Error('relay key: fingerprint changed');
    return out;
  })();
  cache.set(args.publicKeyArmored, p);
  p.catch(() => {
    if (cache.get(args.publicKeyArmored) === p) cache.delete(args.publicKeyArmored); // never cache a failure
  });
  while (cache.size > MAX_CACHED) cache.delete(cache.keys().next().value as string);
  return p;
}

/** Test hook: forget every cached relay copy. */
export function _clearRelayPublicKeyCache(): void {
  cache.clear();
}
