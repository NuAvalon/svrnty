// Shared by both sign-up adapters and seed-only recovery. The caller owns and
// wipes masterSecret. Only the operational keys go into the encrypted bundle.
import { serializeKeypairBundle } from '../crypto/pq';
import type { PrivateKeyBundle } from '../crypto/recovery';
import { deriveIdentityKeyMaterial, encodeSeedDocument, openPgpIdentityKeyFromRaw } from './seed-keys';

export async function seedGenesis(masterSecret: Uint8Array) {
  const material = deriveIdentityKeyMaterial(masterSecret, 0);
  try {
    const { first, firstKeys } = encodeSeedDocument(masterSecret, material);
    const passphrase = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))));
    const { privateKeyArmored: privateKey, publicKeyArmored: publicKey } =
      await openPgpIdentityKeyFromRaw(material, { passphrase });
    const pq = serializeKeypairBundle({
      signing: { algorithm: 'ML-DSA-87', ...material.sig },
      kem: { algorithm: 'ML-KEM-1024', ...material.kem },
    });
    const { fingerprint } = material;
    const keyBundle: PrivateKeyBundle = {
      classical_private_key: privateKey,
      classical_passphrase: passphrase,
      pq_signing_secret_key: pq.signing.secretKey,
      pq_kem_secret_key: pq.kem.secretKey,
      pq_signing_public_key: pq.signing.publicKey,
      pq_kem_public_key: pq.kem.publicKey,
      identity_fingerprint: fingerprint,
      durable_epoch: 0,
      durable_fingerprint: fingerprint,
      seed_derived: true,
      mailbox_generation: 0,
      mailbox_counter: 0,
    };
    return { publicKey, privateKey, passphrase, fingerprint, pq, keyBundle, first, firstKeys };
  } finally {
    material.sign.secret.fill(0);
    material.enc.secret.fill(0);
    material.sig.secretKey.fill(0);
    material.kem.secretKey.fill(0);
  }
}
