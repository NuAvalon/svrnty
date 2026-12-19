// src/lib/identity/owner-keys-test-fixture.ts: TEST-ONLY. A real owner minted the way genesis mints one (browser-identity.ts generateIdentity), for unit tests
// that store and load an owner's key rows. Every key row must bind to the canonical id it sits under, so a test can no longer store a
// placeholder string as a key under a made-up 64-hex id. Imported by tests only; nothing in the app imports it.
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import { mintCanonicalFingerprint } from './fingerprint';
import { generatePQKeypairBundle, serializeKeypairBundle, publicKeyToBase64 } from '../crypto/pq';

export type FixtureOwner = {
  fingerprint: string;
  /** What genesis stores in the keys row (storeKey's two arguments). */
  classical: { privateKey: string; passphrase: string };
  publicKey: string;
  /** What genesis stores in the pq_keys row (storePQKeys's argument). */
  pq: ReturnType<typeof serializeKeypairBundle>;
  /** The identity row's data, as genesis writes it (storeIdentity's argument), with the publics the canonical id commits to. */
  identity: { identity: { name: string; email: string; fingerprint: string; public_key: string }; post_quantum: { sig_algorithm: 'ML-DSA-87'; sig_public_key: string; kem_algorithm: 'ML-KEM-1024'; kem_public_key: string } };
};

let seq = 0;
export async function mintFixtureOwner(name = `owner${++seq}`): Promise<FixtureOwner> {
  const passphrase = `fixture-${name}-${Math.random().toString(36).slice(2)}`;
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime (genesis passes the same).
    curve: 'ed25519', userIDs: [{ name, email: `${name}@fixture.test` }], passphrase, format: 'armored',
  });
  const bundle = generatePQKeypairBundle();
  const unlocked = await decryptKey({ privateKey: await readPrivateKey({ armoredKey: privateKey }), passphrase });
  const { fingerprint } = await mintCanonicalFingerprint({ decryptedIdentityKey: unlocked, kemPublicKey: bundle.kem.publicKey, sigPublicKey: bundle.signing.publicKey });
  return {
    fingerprint,
    classical: { privateKey, passphrase },
    publicKey,
    pq: serializeKeypairBundle(bundle),
    identity: {
      identity: { name, email: `${name}@fixture.test`, fingerprint, public_key: publicKey },
      post_quantum: { sig_algorithm: 'ML-DSA-87', sig_public_key: publicKeyToBase64(bundle.signing.publicKey), kem_algorithm: 'ML-KEM-1024', kem_public_key: publicKeyToBase64(bundle.kem.publicKey) },
    },
  };
}
