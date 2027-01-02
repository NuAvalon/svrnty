// The words alone, and the words with a v4 file, restore keys only. The words with a v5 file (sync/vault-v5.ts) restore everything: it opens with them, without its password.
import type { DeviceMailboxPublic } from '@/lib/identity/device-mailbox';
import { seedGenesis } from '@/lib/identity/seed-genesis';
import { deriveIdentityKeyMaterial, encodeSeedDocument } from '@/lib/identity/seed-keys';
import { madeFromWords, WORDS_AND_SECRET } from '@/lib/identity/keys-from';
import { vaultSecretOf } from '@/lib/crypto/vault-secret';
import { keepFileKey } from '@/lib/crypto/file-key';
import { OlderFileForThisIdentity } from '@/lib/crypto/recovery-envelope';
import { envelopeOfV5, FileLockRefused, isV5File, openV5 } from '@/lib/sync/vault-v5';
import { readV5Body } from '@/lib/sync/vault-v5-body';
import { contactRecordToEdge } from '@/lib/trust/contact-edge';
import { ownerHasVerified } from '@/lib/trust/trust-recipe';
import { isTwoHalfKeysLive } from '@/lib/claim-gates';
import { mailboxRootFromMasterSecret, MAX_MAILBOX_INDEX } from '@/lib/crypto/mailbox-auth-seed';
import { equalBytes } from '@noble/curves/utils.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { readPrivateKey, decryptKey, type PrivateKey } from 'openpgp';
import { RestoreThrow, type RestoreThrowCode } from '@/lib/crypto/coded-error';
import { extractRecoveryVault } from '@/lib/sync/vault';
import { createKeyVault, decryptVault, isLegacyHexPhrase, recoverFromShardsReported, seedPhraseToMasterSecret, type KeyVault, type PrivateKeyBundle, type RecoveryReport, type Shard } from '@/lib/crypto/recovery';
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
  madeAtOf,
  restoreCarriedMailboxRoot,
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
  assertFileKeyBeforeRestore,
  bringListsBack,
  getAllContacts,
  type ListsReport,
} from '@/lib/identity/client-store';
import {
  fingerprintMatchesKey,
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
  /** A v5 file brought the lists back too. Without it only the keys came back. */
  lists?: ListsReport & { verifiedByFile: number };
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

const textOr = (x: unknown, or: string): string => (typeof x === 'string' && x.trim() ? x.trim() : or);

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

/**
 * A v5 file and enough recovery pieces: they give the secret behind the words, and from there it is the same road. `leftOut` names the pieces that didn't fit; it is never dropped.
 * No screen calls it: the one that does needs a sentence for each refusal first (recovery-wiring.test.ts holds that).
 */
export async function restoreIdentityFromPieces(
  data: ArrayBuffer, pieces: Shard[], newPassphrase: string, answer: RecoveryAnswer,
): Promise<SeedVaultRestoreResult & { leftOut: RecoveryReport['left_out'] }> {
  const { masterSecret, left_out: leftOut } = await recoverFromShardsReported(envelopeOfV5(data), pieces);
  if (!masterSecret) throw new RestoreThrow('vault-recovery-unreadable', 'A v5 file whose envelope holds no second secret.');
  return { ...await restoreSeed(data, masterSecret, newPassphrase, answer, false), leftOut };
}

async function restoreSeed(
  data: ArrayBuffer | null, words: string | Uint8Array, newPassphrase: string, answer: RecoveryAnswer, twoHalfKeys: boolean,
): Promise<SeedVaultRestoreResult> {
  if (typeof words === 'string') return restoreWith(data, words, () => seedPhraseToMasterSecret(words), newPassphrase, answer, twoHalfKeys);
  try { return await restoreWith(data, null, () => words, newPassphrase, answer, twoHalfKeys); } finally { words.fill(0); }
}

async function restoreWith(
  data: ArrayBuffer | null, phrase: string | null, secretOf: () => Uint8Array, newPassphrase: string, answer: RecoveryAnswer, twoHalfKeys: boolean,
): Promise<SeedVaultRestoreResult> {
  // Generation zero is also held by the stolen phone. Never reuse it for an
  // unlocked or uncertain loss. Until part B that case needs a new identity.
  if (answer !== 'lost_locked') throw new NotYetSupported();
  if (typeof newPassphrase !== 'string' || newPassphrase.length < 12) {
    throw new Error('Set a device passphrase (at least 12 characters) to protect your recovered keys at rest.');
  }
  const legacy = phrase !== null && isLegacyHexPhrase(phrase);
  // The words can't tell whether their identity has a second secret. Alone they would quietly make OTHER keys, so with such identities about they are not enough.
  if (!data && (legacy || twoHalfKeys)) throw new NeedsBackupFile();
  let unlocked: PrivateKey | undefined;
  let vaultSecret: Uint8Array | undefined;
  let fileRoot: Uint8Array | undefined;
  const v5 = data !== null && isV5File(data);
  // A v5 file opens with recovery WORDS, so it gets their sentences. Any other error goes on as it is.
  const saidOfWords = (code: RestoreThrowCode, words: RestoreThrowCode) => (e: unknown): Promise<never> =>
    Promise.reject(v5 && (e as { code?: unknown } | null)?.code === code ? new RestoreThrow(words, 'The recovery words do not fit.') : e);
  const _ms = await (async () => secretOf())().catch(saidOfWords('recovery-code-malformed', 'recovery-words-malformed'));
  try {
    let kv: KeyVault;
    let document: FirstDocument | undefined;
    let bundle: PrivateKeyBundle;
    if (data) {
      kv = v5 ? envelopeOfV5(data) : extractRecoveryVault(data);
      bundle = await decryptVault(kv, _ms).catch(saidOfWords('recovery-code-wrong', 'recovery-words-wrong'));
      // Only the words can seal the bundle, so it decides what the keys are made from; never a row, never the file's identity.
      vaultSecret = vaultSecretOf(bundle);
      if (v5 && !vaultSecret) throw new RestoreThrow('vault-recovery-unreadable', 'A v5 file whose envelope holds no second secret.');
      // An older file with a second secret: no app ever made one.
      if (!v5 && vaultSecret) throw new OlderFileForThisIdentity();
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

    // The LOCK over the whole file, with the key the words and the second secret make, and only then the body. Its keys have to be the ones just made.
    const body = v5 ? readV5Body(await keepFileKey(_ms, vaultSecret!, (fileKey) => openV5(data, fileKey))) : undefined;
    if (body === null || (body && (body.fingerprint !== fingerprint || !(await fingerprintMatchesKey(fingerprint, body.identity.identity.public_key, {
      kem_public_key: body.identity.post_quantum?.kem_public_key, sig_public_key: body.identity.post_quantum?.sig_public_key,
    }))))) throw new FileLockRefused();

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
    // The mailbox's address is made from both numbers, and only the envelope's are sealed under the words: a body with another number would send this phone to a mailbox nobody writes to.
    // Nothing moves the counter today, so no genuine file differs. The change that first moves it has to say here how a later number is proved. A file without links names no place (readV5Body).
    const at = body?.members.mailbox_at;
    if (at && (at.generation !== generation || at.counter !== counter)) throw new FileLockRefused();
    const next_authority_commitment = deriveNextAuthorityCommitment(_ms, durable.nextCommitmentEpoch);
    const identity: SeedVaultRestoreResult['identity'] = {
      ...(derived ? { seed_derived: true as const } : {}),
      version: '1.0',
      // The envelope is from the sign-up; the body has today's name. Nothing of it goes under a signature or into the keys.
      created_at: typeof body?.identity.created_at === 'string' && Number.isFinite(Date.parse(body.identity.created_at)) ? body.identity.created_at : new Date().toISOString(),
      identity: {
        name: textOr(body?.identity.identity.name, name),
        email: textOr(body?.identity.identity.email, email),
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
    if (vaultSecret) await keepFileKey(_ms, vaultSecret, (fileKey) => assertFileKeyBeforeRestore(fingerprint, newPassphrase, fileKey));
    if (document) await assertOwnDocumentBeforeRestore(fingerprint, newPassphrase, document);

    // An identity with a second secret is never an older one, whatever a file did to the row's marks: the words alone never give its fingerprint.
    const older = vaultSecret ? false : await isOlderIdentityHere(fingerprint, _ms);
    const root = mailboxRootFromMasterSecret(_ms, generation, vaultSecret);
    try {
      // An identity from before the seed release may hold a random root (client-store: ensureMailboxAuthRootsOnUnlock). Its contacts write to that mailbox, so the held root stays.
      await assertMailboxRootBeforeRestore(fingerprint, newPassphrase, generation, root, older);
      await initSessionKey(newPassphrase);
      if (document) await storeOwnDocument(fingerprint, document);

      if (body) fileRoot = root.slice(); // it goes in LAST, after the links: a phone that collects mail without its passes has each letter refused and deleted at the relay
      else {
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
    let lists: SeedVaultRestoreResult['lists'];
    if (body && fileRoot) {
      const report = await bringListsBack(fingerprint, { trustGraph: body.trustGraph, sync: body.sync, keys: body.members }, {
        mailboxRoot: { generation, counter, root: bytesToHex(fileRoot) }, seedDerived: true, envelopeHere: true,
      });
      // No links in the file: they are gone for good, and no later unlock makes a root for this identity. So it goes in now, in one commit with the mark that says so: with the
      // mark letters under an unknown pass are held, and new links work. Links that were REFUSED leave it out: the same file can still bring them.
      if (report.links.state === 'missing' && report.mailboxRoot === 'missing') {
        report.mailboxRoot = await restoreCarriedMailboxRoot(fingerprint, { generation, counter, root: bytesToHex(fileRoot) }, madeAtOf(body.sync), undefined, 'missing');
      }
      const carried = (body.trustGraph as { contacts?: unknown }).contacts;
      const inFile = new Set((Array.isArray(carried) ? carried : []).map((c: { fingerprint?: unknown } | null) => c?.fingerprint));
      const book = await getAllContacts(fingerprint).catch(() => []); // the lists are in: a failed count must not fail the restore
      lists = { ...report, verifiedByFile: book.filter((c) => inFile.has(c.fingerprint) && ownerHasVerified(contactRecordToEdge(c))).length };
    }
    // Last, as at sign-up: a phone that holds the file key holds this identity whole. Stopped before it, the words are asked for again and complete it.
    if (vaultSecret) await keepFileKey(_ms, vaultSecret, (fileKey) => storeFileKey(fingerprint, fileKey));
    // R2a: a seed-only restore does not carry the delivery-receipt choice, so it is UNKNOWN here: the owner is asked once and no receipts go out until they answer. A v5 file carries it.
    if (!body) await markDeliveryDefaultUnknown(fingerprint);
    await setActiveFingerprint(fingerprint);

    return { identity, fingerprint, pqSecretsRecovered: true, ...(lists ? { lists } : {}) };
  } finally {
    _ms.fill(0);
    vaultSecret?.fill(0);
    fileRoot?.fill(0);
    // OpenPGP.js 6.1.1 provides this on PrivateKey but omits it from the declarations.
    (unlocked as (PrivateKey & { clearPrivateParams(): void }) | undefined)?.clearPrivateParams();
  }
}
