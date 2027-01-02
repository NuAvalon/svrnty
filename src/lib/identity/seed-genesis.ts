// Shared by both sign-up adapters and seed-only recovery. The caller owns and
// wipes masterSecret and the vault secret. Only the operational keys go into the encrypted bundle.
import { serializeKeypairBundle } from '../crypto/pq';
import { decryptVault, type KeyVault, type PrivateKeyBundle } from '../crypto/recovery';
import { equalBytes } from '@noble/curves/utils.js';
import { vaultSecretField, vaultSecretOf } from '../crypto/vault-secret';
import { deriveIdentityKeyMaterial, deriveKeyPassphrase, encodeSeedDocument, openPgpIdentityKeyFromRaw } from './seed-keys';

/**
 * Both sign-ups ask this before their first write: the envelope just made, opened with the words' secret, gives back this very second secret, and the two
 * make this fingerprint. It is the last moment at which somebody has both; with a wrong one in the envelope the words could never bring the identity back.
 */
export async function assertSignUpCanComeBack(vault: KeyVault, masterSecret: Uint8Array, vaultSecret: Uint8Array, fingerprint: string): Promise<void> {
  const back = vaultSecretOf(await decryptVault(vault, masterSecret));
  try {
    if (!back || !equalBytes(back, vaultSecret)) throw new Error('The recovery envelope does not hold the second secret of this identity');
    const again = deriveIdentityKeyMaterial(masterSecret, 0, back);
    again.sign.secret.fill(0);
    again.enc.secret.fill(0);
    again.kem.secretKey.fill(0);
    again.sig.secretKey.fill(0);
    if (again.fingerprint !== fingerprint) throw new Error('The words and the second secret do not make this identity');
  } finally {
    back?.fill(0);
  }
}

/** With a vault secret the keys need both, and the bundle carries it INSTEAD of the four secret keys: who has the words makes them again from it. The person's document keeps its id: only its everyday keys are these ones. */
export async function seedGenesis(masterSecret: Uint8Array, vaultSecret?: Uint8Array) {
  const material = deriveIdentityKeyMaterial(masterSecret, 0, vaultSecret);
  try {
    const { first, firstKeys } = encodeSeedDocument(masterSecret, material);
    const passphrase = vaultSecret ? deriveKeyPassphrase(masterSecret, 0, vaultSecret) : btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))));
    const { privateKeyArmored: privateKey, publicKeyArmored: publicKey } =
      await openPgpIdentityKeyFromRaw(material, { passphrase });
    const pq = serializeKeypairBundle({
      signing: { algorithm: 'ML-DSA-87', ...material.sig },
      kem: { algorithm: 'ML-KEM-1024', ...material.kem },
    });
    const { fingerprint } = material;
    const keyBundle: PrivateKeyBundle = {
      ...(vaultSecret ? { vault_secret: vaultSecretField(vaultSecret) } : {
        classical_private_key: privateKey,
        classical_passphrase: passphrase,
        pq_signing_secret_key: pq.signing.secretKey,
        pq_kem_secret_key: pq.kem.secretKey,
      }),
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
