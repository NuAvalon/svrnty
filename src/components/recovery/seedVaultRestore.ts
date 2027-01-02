// Both seed routes restore keys only. Contacts and preferences need the vault body.
import type { DeviceMailboxPublic } from '@/lib/identity/device-mailbox';
import { seedGenesis } from '@/lib/identity/seed-genesis';
import { deriveIdentityKeyMaterial, encodeSeedDocument } from '@/lib/identity/seed-keys';
import { madeFromWords, WORDS_AND_SECRET } from '@/lib/identity/keys-from';
import { vaultSecretOf } from '@/lib/crypto/vault-secret';
import { keepFileKey } from '@/lib/crypto/file-key';
import { isTwoHalfKeysLive } from '@/lib/claim-gates';
import { mailboxRootFromMasterSecret, MAX_MAILBOX_INDEX } from '@/lib/crypto/mailbox-auth-seed';
import { equalBytes } from '@noble/curves/utils.js';
import { readPrivateKey, decryptKey, type PrivateKey } from 'openpgp';
import { RestoreThrow } from '@/lib/crypto/coded-error';
import { extractRecoveryVault } from '@/lib/sync/vault';
import { createKeyVault, decryptVault, isLegacyHexPhrase, seedPhraseToMasterSecret, type KeyVault, type PrivateKeyBundle } from '@/lib/crypto/recovery';
import { durableFromSeedBundle } from '@/lib/identity/restore-durable';
import { RELAY_NEUTRAL_USER_ID } from '@/lib/relay/relay-public-key';
import {
  type FirstDocument,
  assertOwnDocumentBeforeRestore,
  storeOwnDocument,
  storeIdentity,
  storePQKeys,
  renewInstall,
  loadIdentity,
  storeMailboxAuthRootFromWords,
  storeFileKey,
  loadMailboxAuthRoot,
  assertMailboxRootBeforeRestore,
  initDeviceMailboxAtGenesis,
  markDeliveryDefaultUnknown,
  storeKey,
  storeVault,
  setActiveFingerprint,
  initSessionKey,
  assertRestoreKeepsOwnerDomain,
} from '@/lib/identity/client-store';
import {
  reconstructCanonicalIdentityForRestore,
  deriveNextAuthorityCommitment,
} from '@/lib/identity/fingerprint';

export type SeedVaultRestoreResult = {
  identity: {
    version: string;
    created_at: string;
    identity: {
      name: string;
      email: string;
      fingerprint: string;
      public_key: string;
    };
    verification: {
      status: 'unverified';
      method: null;
      verified_at: null;
    };
    device_mailbox?: DeviceMailboxPublic;
    post_quantum: Awaited<ReturnType<typeof reconstructCanonicalIdentityForRestore>>['post_quantum'];
    next_authority_commitment: string;
    durable: { fingerprint: string; epoch: number; next_authority_commitment: string };
    metadata: {
      client_version: string;
      key_type: string;
      key_usage: string[];
      restored_via: 'seed-phrase-v4';
    };
  };
  fingerprint: string;
  pqSecretsRecovered: boolean;
};

export type RecoveryAnswer = 'lost_locked' | 'compromised';

export class NotYetSupported extends Error {
  constructor() {
    super('Compromised-device recovery requires rotation.');
    this.name = 'NotYetSupported';
  }
}

export class NeedsBackupFile extends Error {
  constructor() {
    super('This recovery code needs your backup file.');
    this.name = 'NeedsBackupFile';
  }
}

/**
 * Is the identity this device holds one from before the seed release? Decided from what is stored here and from the typed words, never from the backup file:
 * stored, readable and without the seed mark, and the words do not derive this very fingerprint. Not stored or unreadable is "no": a different mailbox root is then refused.
 */
async function isOlderIdentityHere(fingerprint: string, masterSecret: Uint8Array): Promise<boolean> {
  let stored: object | null;
  try {
    stored = await loadIdentity(fingerprint);
  } catch {
    return false;
  }
  if (!stored || madeFromWords(stored)) return false;
  const m = deriveIdentityKeyMaterial(masterSecret, 0);
  try {
    return m.fingerprint !== fingerprint;
  } finally {
    m.sign.secret.fill(0);
    m.enc.secret.fill(0);
    m.kem.secretKey.fill(0);
    m.sig.secretKey.fill(0);
  }
}

/** `twoHalfKeys`: the switch, handed in by tests. */
export async function restoreIdentityFromSeed(
  phrase: string, newPassphrase: string, answer: RecoveryAnswer, twoHalfKeys: boolean = isTwoHalfKeysLive(),
): Promise<SeedVaultRestoreResult> {
  return restoreSeed(null, phrase, newPassphrase, answer, twoHalfKeys);
}

export async function restoreIdentityFromSeedVault(
  data: ArrayBuffer, phrase: string, newPassphrase: string, answer: RecoveryAnswer,
): Promise<SeedVaultRestoreResult> {
  if (!(data instanceof ArrayBuffer)) throw new NeedsBackupFile();
  return restoreSeed(data, phrase, newPassphrase, answer, false); // reading a file with the second secret isn't switched
}

async function restoreSeed(
  data: ArrayBuffer | null, phrase: string, newPassphrase: string, answer: RecoveryAnswer, twoHalfKeys: boolean,
): Promise<SeedVaultRestoreResult> {
  // Generation zero is also held by the stolen phone. Never reuse it for an
  // unlocked or uncertain loss. Until part B that case needs a new identity.
  if (answer !== 'lost_locked') throw new NotYetSupported();
  if (typeof newPassphrase !== 'string' || newPassphrase.length < 12) {
    throw new Error('Set a device passphrase (at least 12 characters) to protect your recovered keys at rest.');
  }
  const legacy = isLegacyHexPhrase(phrase);
  // The words can't tell whether their identity has a second secret. Alone they would quietly make OTHER keys, so with such identities about they are not enough.
  if (!data && (legacy || twoHalfKeys)) throw new NeedsBackupFile();
  let unlocked: PrivateKey | undefined;
  let vaultSecret: Uint8Array | undefined;
  const _ms = seedPhraseToMasterSecret(phrase);
  try {
    let kv: KeyVault;
    let document: FirstDocument | undefined;
    let bundle: PrivateKeyBundle;
    if (data) {
      kv = extractRecoveryVault(data);
      bundle = await decryptVault(kv, _ms);
      // Only the words can seal the bundle, so it decides what the keys are made from; never a row, never the file's identity.
      vaultSecret = vaultSecretOf(bundle);
      if (vaultSecret) {
        // Such an envelope holds no keys: the words and the second secret make them. Whatever it says about a secret key is not used.
        const { privateKey, passphrase, pq, fingerprint: made } = await seedGenesis(_ms, vaultSecret);
        if (made !== bundle.identity_fingerprint) throw new RestoreThrow('seed-backup-identity-mismatch', 'Seed and backup identity mismatch');
        bundle = { ...bundle, classical_private_key: privateKey, classical_passphrase: passphrase, pq_signing_secret_key: pq.signing.secretKey, pq_kem_secret_key: pq.kem.secretKey };
      }
    } else {
      const genesis = await seedGenesis(_ms);
      document = { first: genesis.first, firstKeys: genesis.firstKeys };
      bundle = genesis.keyBundle;
      kv = (await createKeyVault(bundle, 3, 5, genesis.fingerprint, _ms, { createShards: false })).vault;
    }
    const { classical_private_key: armoredKey, classical_passphrase: keyPassphrase } = bundle;
    if (!armoredKey || !keyPassphrase) throw new RestoreThrow('vault-recovery-unreadable', 'The recovery envelope holds neither keys nor a second secret.');
    // Legacy files carry typed user IDs. New keys carry only the neutral ID.
    const locked = await readPrivateKey({ armoredKey });
    unlocked = locked.isDecrypted()
      ? locked
      : await decryptKey({
          privateKey: locked,
          passphrase: keyPassphrase,
        });
    const publicKeyObj = unlocked.toPublic();
    const publicKey = publicKeyObj.armor();
    const primary = await unlocked.getPrimaryUser();
    // A seed bundle carries the owner's typed name; a legacy file carries it in the key's user id. The neutral id is never a name.
    const keyName = primary.user?.userID?.name?.trim();
    const fromKey = keyName && keyName !== RELAY_NEUTRAL_USER_ID.name ? keyName : '';
    const name = (typeof bundle.display_name === 'string' ? bundle.display_name.trim() : '') || fromKey || 'Recovered identity';
    const email = (typeof bundle.display_email === 'string' ? bundle.display_email.trim() : '') || (fromKey ? primary.user?.userID?.email?.trim() || '' : '');

    if (!bundle.pq_kem_secret_key || !bundle.pq_signing_secret_key) {
      throw new RestoreThrow('identity-older-format', 'This backup uses an older identity format from before post-quantum identities and cannot be restored on this version yet.');
    }

    // Bind the unlocked keys to the authenticated claim before touching storage.
    const { fingerprint, post_quantum } = await reconstructCanonicalIdentityForRestore({
      decryptedIdentityKey: unlocked,
      pqKemPublicKeyB64: bundle.pq_kem_public_key,
      pqSigPublicKeyB64: bundle.pq_signing_public_key,
      pqKemSecretKeyB64: bundle.pq_kem_secret_key,
      pqSigSecretKeyB64: bundle.pq_signing_secret_key,
      claimedFingerprint: bundle.identity_fingerprint ?? '',
    });

    const durable = durableFromSeedBundle(bundle, fingerprint);
    const derived = bundle.seed_derived === true || !legacy || vaultSecret !== undefined;
    if (data && derived) {
      const expected = deriveIdentityKeyMaterial(_ms, 0, vaultSecret);
      try {
        if (expected.fingerprint !== durable.fingerprint || expected.fingerprint !== fingerprint) {
          throw new RestoreThrow('seed-backup-identity-mismatch', 'Seed and backup identity mismatch');
        }
        if (!legacy) document = encodeSeedDocument(_ms, expected);
      } finally {
        expected.sign.secret.fill(0);
        expected.enc.secret.fill(0);
        expected.kem.secretKey.fill(0);
        expected.sig.secretKey.fill(0);
      }
    }
    // Seed only: generation 0 is current ONLY until part B advances it.
    // Part B must supply current generation discovery or this mailbox will be dead.
    // The same holds for the counter: the vault made at sign-up records counter 0, so the first change that moves the counter needs the same finder.
    const generation = bundle.mailbox_generation ?? 0;
    const counter = bundle.mailbox_counter ?? 0;
    if (![generation, counter].every(n => Number.isInteger(n) && n >= 0 && n <= MAX_MAILBOX_INDEX)) {
      throw new RestoreThrow('invalid-mailbox-index', 'Invalid mailbox generation or counter');
    }
    const next_authority_commitment = deriveNextAuthorityCommitment(_ms, durable.nextCommitmentEpoch);
    const identity: SeedVaultRestoreResult['identity'] = {
      ...(derived ? { seed_derived: true as const } : {}),
      version: '1.0',
      created_at: new Date().toISOString(),
      identity: {
        name,
        email,
        fingerprint,
        public_key: publicKey,
      },
      verification: {
        status: 'unverified' as const,
        method: null,
        verified_at: null,
      },
      post_quantum,
      // T2.4 + C1: the authority pin for durable.epoch + 1, so this identity's NEXT rotation verifies (see re-derive above).
      next_authority_commitment,
      durable: { fingerprint: durable.fingerprint, epoch: durable.epoch, next_authority_commitment },
      metadata: {
        client_version: '0.2.0',
        key_type: 'ED25519+ML-DSA-87+ML-KEM-1024',
        key_usage: ['identity', 'signing', 'key-encapsulation'],
        restored_via: 'seed-phrase-v4' as const,
      },
    };

    // Never write this owner under a different passphrase than the rows already here. This path always re-derives the session,
    // so the typed passphrase is the only one that counts.
    await assertRestoreKeepsOwnerDomain(fingerprint, newPassphrase, 'always-derives');
    if (document) await assertOwnDocumentBeforeRestore(fingerprint, newPassphrase, document);

    // An identity with a second secret is never an older one, whatever a file did to the row's marks: the words alone never give its fingerprint.
    const older = vaultSecret ? false : await isOlderIdentityHere(fingerprint, _ms);
    const root = mailboxRootFromMasterSecret(_ms, generation, vaultSecret);
    try {
      // An identity from before the seed release may hold a random root (client-store: ensureMailboxAuthRootsOnUnlock). Its contacts write to that mailbox, so the held root stays.
      await assertMailboxRootBeforeRestore(fingerprint, newPassphrase, generation, root, older);
      await initSessionKey(newPassphrase);
      if (document) await storeOwnDocument(fingerprint, document);

      // Keep the current counter and recheck in case another tab inserted a root during unlock.
      const added = await storeMailboxAuthRootFromWords(fingerprint, { root, generation, counter });
      if (added === 'exists') {
        const held = await loadMailboxAuthRoot(fingerprint);
        try {
          if (!held || (!older && (held.generation !== generation || !equalBytes(held.root, root)))) {
            throw new RestoreThrow('mailbox-generation-mismatch', 'Mailbox generation mismatch');
          }
        } finally {
          held?.root.fill(0);
        }
      }
    } finally {
      root.fill(0);
    }
    if (derived) identity.device_mailbox = await initDeviceMailboxAtGenesis(fingerprint, _ms, vaultSecret);
    await renewInstall(fingerprint);
    await storePQKeys(fingerprint, {
      signing: { algorithm: 'ML-DSA-87', publicKey: post_quantum.sig_public_key, secretKey: bundle.pq_signing_secret_key },
      kem: { algorithm: 'ML-KEM-1024', publicKey: post_quantum.kem_public_key, secretKey: bundle.pq_kem_secret_key },
    });
    await storeKey(fingerprint, armoredKey, keyPassphrase);
    await storeVault(fingerprint, kv);
    await storeIdentity(fingerprint, identity, vaultSecret ? WORDS_AND_SECRET : 'words');
    // Last, as at sign-up: a phone that holds the file key holds this identity whole. Stopped before it, the words are asked for again and complete it.
    if (vaultSecret) await keepFileKey(_ms, vaultSecret, (fileKey) => storeFileKey(fingerprint, fileKey));
    // R2a: a seed-only restore does not carry the delivery-receipt choice, so it is UNKNOWN here: the owner is asked once and no receipts go out until they answer.
    await markDeliveryDefaultUnknown(fingerprint);
    await setActiveFingerprint(fingerprint);

    return { identity, fingerprint, pqSecretsRecovered: true };
  } finally {
    _ms.fill(0);
    vaultSecret?.fill(0);
    // OpenPGP.js 6.1.1 provides this on PrivateKey but omits it from the declarations.
    (unlocked as (PrivateKey & { clearPrivateParams(): void }) | undefined)?.clearPrivateParams();
  }
}
