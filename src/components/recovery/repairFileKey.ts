// src/components/recovery/repairFileKey.ts
// The key that locks the backups of an identity with a second secret (crypto/file-key.ts) is missing or damaged on this phone. The recovery words make it again, together
// with the second secret in the envelope that is on this phone. Before the one write: the words open that envelope, and the two make THIS identity.

import { seedPhraseToMasterSecret, decryptVault } from '@/lib/crypto/recovery';
import { vaultSecretOf } from '@/lib/crypto/vault-secret';
import { keepFileKey } from '@/lib/crypto/file-key';
import { assertSignUpCanComeBack } from '@/lib/identity/seed-genesis';
import { readEnvelopeHere, storeFileKey } from '@/lib/identity/client-store';

/** Throws, with nothing written, when the words, the envelope here and this identity don't fit together. */
export async function repairFileKey(fingerprint: string, words: string): Promise<void> {
  const masterSecret = seedPhraseToMasterSecret(words);
  let vaultSecret: Uint8Array | undefined;
  try {
    const envelope = await readEnvelopeHere(fingerprint);
    if (!envelope) throw new Error('No recovery envelope on this phone');
    vaultSecret = vaultSecretOf(await decryptVault(envelope, masterSecret));
    if (!vaultSecret) throw new Error('This identity has no second secret, so its backups have no such key');
    await assertSignUpCanComeBack(envelope, masterSecret, vaultSecret, fingerprint);
    await keepFileKey(masterSecret, vaultSecret, (fileKey) => storeFileKey(fingerprint, fileKey));
  } finally {
    masterSecret.fill(0);
    vaultSecret?.fill(0);
  }
}
