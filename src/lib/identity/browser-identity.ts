// src/lib/identity/browser-identity.ts
// Browser-compatible identity manager — uses IndexedDB via client-store
// Drop-in replacement for SoverentityIdentity (core.ts) without fs/homedir

import { equalBytes } from '@noble/curves/utils.js';
import { assertSignUpCanComeBack, seedGenesis } from './seed-genesis';
import { deriveNextAuthorityCommitment } from './fingerprint';
import {
  deserializeKeypairBundle,
  type PQKeypairBundle,
} from '@/lib/crypto/pq';
import {
  createKeyVault,
  generateMasterSecret,
  type KeyVault,
  type Shard,
} from '@/lib/crypto/recovery';
import {
  storeIdentity,
  storeOwnDocument, type FirstDocument,
  renewInstall,
  assertOlderFileFits,
  assertRestoreKeepsOwnerDomain,
  markDeliveryRestored,
  loadIdentity,
  storeKey,
  loadKey,
  storePQKeys,
  loadPQKeys,
  storeVault,
  loadVault,
  initDeviceMailboxAtGenesis,
  storeMailboxAuthRoot,
  storeFileKey,
  setActiveFingerprint,
  getActiveFingerprint,
  hasIdentity,
  exportAll,
  importAll,
  initSessionKey,
  isSessionUnlocked,
  lockSession,
  writeVisibilityDefaultIfAbsent,
  type SovereignBackup,
} from './client-store';
// piece-2: run-once-at-mint hook registry. commitIdentity fires registered genesis hooks (e.g. the
// spine's empty-suppression-record init) synchronously in the mint flow — see identity-genesis-hooks.ts.
import { runGenesisHooks } from './identity-genesis-hooks';
import { mintMailboxAuth } from './mailbox-auth-mint';
import { newVaultSecret } from '../crypto/vault-secret';
import { isTwoHalfKeysLive } from '../claim-gates';
import type { DeviceMailboxPublic } from './device-mailbox';
import {
  encryptBackup,
  decryptBackup,
  isEncryptedSvrntyFile,
  type EncryptedSvrntyFile,
} from '@/lib/crypto/encrypted-backup';
import { marksSecret, withKeysFrom, WORDS_AND_SECRET } from './keys-from';
import { KeysInNoFile } from '../crypto/recovery-envelope';
import { keepFileKey } from '../crypto/file-key';

interface UserID {
  name: string;
  email: string;
}

interface IdentityData {
  seed_derived?: true;
  /** What the keys are made from; missing = the words alone (keys-from.ts). */
  keys_from?: typeof WORDS_AND_SECRET;
  version: string;
  created_at: string;
  identity: {
    name: string;
    email: string;
    fingerprint: string;
    public_key: string;
  };
  verification: {
    status: 'unverified' | 'verified';
    method: string | null;
    verified_at: string | null;
    proof?: string;
  };
  metadata: {
    client_version: string;
    key_type: string;
    key_usage: string[];
  };
  post_quantum?: {
    sig_algorithm: 'ML-DSA-87';
    sig_public_key: string;
    kem_algorithm: 'ML-KEM-1024';
    kem_public_key: string;
  };
  /** Epoch+1 authority-key hash — minted at genesis while masterSecret is in-hand. */
  next_authority_commitment?: string;
  durable?: {
    fingerprint: string;
    epoch: number;
    next_authority_commitment: string;
  };
  /** piece-2: PUBLIC device-mailbox block (onion seal-target), cached on the wrapper so the card builder
   *  can carry it. Secrets live in the encrypted device_mailbox store, never here. Absent pre-feature. */
  device_mailbox?: DeviceMailboxPublic;
}

interface ExportData {
  identity: IdentityData;
  exported_at: string;
  private_key?: string;
  passphrase?: string;
}

export const CONFIRM_WORD_COUNT = 3;
export type TypedWord = { index: number; word: string };
export class WordMismatch extends Error {}
export class ActiveIdentityChanged extends Error {}

export function wordMismatchMessage(positions: readonly number[]) {
  const numbers = new Intl.ListFormat('en-GB').format(positions.map(i => String(i + 1)));
  return `That doesn't match. Enter words ${numbers} again.`;
}

/** `twoHalfKeys`: the switch, handed in by tests. */
type GenesisOptions = { shamirThreshold?: number; shamirShares?: number; twoHalfKeys?: boolean };
type GenesisKeys = Pick<Awaited<ReturnType<typeof seedGenesis>>, 'privateKey' | 'passphrase' | 'pq'>;

function confirmationPositions(length: number): readonly number[] {
  if (length < CONFIRM_WORD_COUNT) throw new Error('Insufficient recovery words.');
  const pool = Array.from({ length }, (_, i) => i);
  const indices = [];
  while (indices.length < CONFIRM_WORD_COUNT) {
    const [draw] = crypto.getRandomValues(new Uint32Array(1));
    if (draw >= 2 ** 32 - (2 ** 32 % pool.length)) continue;
    indices.push(pool.splice(draw % pool.length, 1)[0]);
  }
  return Object.freeze(indices.sort((a, b) => a - b));
}

export interface PendingIdentity {
  readonly activeAtStart: string | null;
  saved: 'no' | 'maybe' | 'open';
  readonly fingerprint: string;
  readonly identity: IdentityData;
  readonly positions: readonly number[];
  readonly masterSecret: Uint8Array;
  /** The second half of the keys, when this sign-up makes them from both. Wiped with the words' secret. */
  readonly vaultSecret?: Uint8Array;
  readonly keyBytes: Uint8Array;
  readonly shards: Shard[];
  readonly vault: KeyVault;
  seedPhrase: string;
  state: 'pending' | 'committing' | 'closed';
}

// Keep the prepared document off the importable identity and the returned vault.
const preparedDocuments = new WeakMap<Uint8Array, FirstDocument>();

function wipe(pending: PendingIdentity) {
  pending.masterSecret.fill(0);
  pending.vaultSecret?.fill(0);
  pending.keyBytes.fill(0);
  preparedDocuments.delete(pending.keyBytes);
  pending.seedPhrase = '';
  pending.state = 'closed';
}

// English BIP39 words fit in eight bytes. Compare every slot at fixed width,
// including the length so trailing NULs and overlong input cannot match.
function wordBytes(word: string) {
  const bytes = new Uint8Array(9);
  const normalized = word.normalize('NFKD').trim().toLowerCase();
  bytes[0] = Math.min(normalized.length, bytes.length);
  new TextEncoder().encodeInto(normalized, bytes.subarray(1));
  return bytes;
}

/** wordBytes compares eight bytes. A longer word would match another with the same start, so such a phrase is refused before it is shown. */
export function assertWordsComparable(words: readonly string[]) {
  if (words.some(w => new TextEncoder().encode(w).length > 8)) throw new Error('Recovery words are longer than the check can compare.');
}

function checkWords(pending: PendingIdentity, typed: readonly TypedWord[]) {
  const words = pending.seedPhrase.split(' ');
  let mismatch = Number(typed.length !== CONFIRM_WORD_COUNT);
  for (const index of pending.positions) {
    const actual = wordBytes(typed.find(t => t.index === index)?.word ?? '');
    const expected = wordBytes(words[index]);
    mismatch |= Number(!equalBytes(actual, expected));
    actual.fill(0);
    expected.fill(0);
  }
  if (mismatch) throw new WordMismatch(wordMismatchMessage(pending.positions));
}

export class BrowserIdentity {
  // Compatibility for non-interactive callers. Browser sign-up uses the two steps directly.
  async generateIdentity(user: UserID, options?: GenesisOptions & { unlockPassphrase?: string }) {
    const pending = await this.prepareIdentity(user, options);
    const words = pending.seedPhrase.split(' ');
    return this.commitIdentity(pending, pending.positions.map(index => ({ index, word: words[index] })), options?.unlockPassphrase);
  }

  async prepareIdentity({ name, email }: UserID, options?: GenesisOptions): Promise<PendingIdentity> {
    const activeAtStart = await getActiveFingerprint();
    let vaultSecret: Uint8Array | undefined;
    const masterSecret = generateMasterSecret();
    try {
      if (options?.twoHalfKeys ?? isTwoHalfKeysLive()) vaultSecret = newVaultSecret();
      const { publicKey, privateKey, passphrase, fingerprint, pq, keyBundle, first, firstKeys } = await seedGenesis(masterSecret, vaultSecret);
      // The typed name and email travel inside the encrypted bundle, so a restore from the words and the file gives them back.
      keyBundle.display_name = name;
      keyBundle.display_email = email;
      const threshold = options?.shamirThreshold ?? 3;
      const totalShares = options?.shamirShares ?? 5;
      const { vault, shards, seedPhrase } = await createKeyVault(
        keyBundle, threshold, totalShares, fingerprint, masterSecret, { createShards: false },
      );
      if (vaultSecret) await assertSignUpCanComeBack(vault, masterSecret, vaultSecret, fingerprint);
      assertWordsComparable(seedPhrase.split(' '));
      const identity: IdentityData = {
        seed_derived: true,
        version: '0.2.0',
        created_at: new Date().toISOString(),
        identity: {
          name,
          email,
          fingerprint,
          public_key: publicKey,
        },
        verification: {
          status: 'unverified',
          method: null,
          verified_at: null
        },
        metadata: {
          client_version: '0.2.0',
          key_type: 'ED25519+ML-DSA-87+ML-KEM-1024',
          key_usage: ['identity', 'signing', 'key-encapsulation']
        },
        post_quantum: {
          sig_algorithm: 'ML-DSA-87',
          sig_public_key: pq.signing.publicKey,
          kem_algorithm: 'ML-KEM-1024',
          kem_public_key: pq.kem.publicKey,
        },
      };
      const next_authority_commitment = deriveNextAuthorityCommitment(masterSecret, 1);
      identity.next_authority_commitment = next_authority_commitment;
      identity.durable = { fingerprint, epoch: 0, next_authority_commitment };
      const positions = confirmationPositions(seedPhrase.split(' ').length);
      const keyBytes = new TextEncoder().encode(JSON.stringify({ privateKey, passphrase, pq }));
      preparedDocuments.set(keyBytes, { first, firstKeys });
      return {
        activeAtStart, saved: 'no',
        identity, fingerprint, seedPhrase, shards, vault, masterSecret, state: 'pending',
        ...(vaultSecret ? { vaultSecret } : {}),
        positions,
        keyBytes,
      };
    } catch (error) {
      masterSecret.fill(0);
      vaultSecret?.fill(0);
      throw error;
    }
  }

  discardIdentity(pending: PendingIdentity) {
    // Once claimed, commit owns the buffers through the last mailbox derivation.
    if (pending.state === 'pending') wipe(pending);
  }

  async commitIdentity(pending: PendingIdentity, typed: readonly TypedWord[], unlockPassphrase?: string) {
    if (pending.state !== 'pending') throw new Error('Sign-up is no longer pending.');
    checkWords(pending, typed);
    pending.state = 'committing';
    try {
      const { identity, fingerprint, seedPhrase, shards, vault, masterSecret, vaultSecret } = pending;
      const document = preparedDocuments.get(pending.keyBytes);
      if (!document) throw new Error('Missing prepared document');
      const { privateKey, passphrase, pq }: GenesisKeys = JSON.parse(new TextDecoder().decode(pending.keyBytes));
      // Serialize concurrent sign-ups across tabs where Web Locks are available.
      // Read inside the lock so a waiting tab sees the previous commit.
      const persist = async () => {
        if (await getActiveFingerprint() !== pending.activeAtStart) throw new ActiveIdentityChanged();
        if (unlockPassphrase) await initSessionKey(unlockPassphrase);
        // From the first write of this identity on, something of it may be on the device, also when that write
        // reports a failure. Only activation confirms a reload can open it.
        pending.saved = 'maybe';
        // The mailbox root first: with both halves a missing one ends the sign-up, because nobody could make it later, and then no key lies here yet.
        // Without the second half it is as before, a legacy mailbox.
        const minted = await mintMailboxAuth(masterSecret, (rec) => storeMailboxAuthRoot(fingerprint, rec), vaultSecret);
        if (vaultSecret && minted !== 'rooted') throw new Error('No mailbox root could be stored');
        await storeKey(fingerprint, privateKey, passphrase);
        await storePQKeys(fingerprint, pq);
        identity.device_mailbox = await initDeviceMailboxAtGenesis(fingerprint, masterSecret, vaultSecret);
        await storeVault(fingerprint, vault);
        await renewInstall(fingerprint);
        await storeOwnDocument(fingerprint, document);
        await storeIdentity(fingerprint, identity, vaultSecret ? WORDS_AND_SECRET : 'words');
        // The file key last: where it lies, the identity it stands for lies whole.
        if (vaultSecret) await keepFileKey(masterSecret, vaultSecret, (fileKey) => storeFileKey(fingerprint, fileKey));
        await setActiveFingerprint(fingerprint);
        pending.saved = 'open';
        await runGenesisHooks(fingerprint);
        await writeVisibilityDefaultIfAbsent(fingerprint, { v: 1, value: 'on' }).catch(() => false);
        // With the mark the row has, so the screen knows the kind before the first reload.
        return { identity: withKeysFrom(identity, null, vaultSecret ? WORDS_AND_SECRET : 'words'), fingerprint, seedPhrase, shards, vault };
      };
      const locks = globalThis.navigator?.locks;
      return await (locks ? locks.request('svrnty:signup', persist) : persist());
    } finally {
      wipe(pending);
    }
  }

  async loadIdentityData(fingerprint: string): Promise<IdentityData | null> {
    return loadIdentity(fingerprint);
  }

  async getActiveIdentity(): Promise<IdentityData | null> {
    const fp = await getActiveFingerprint();
    if (!fp) return null;
    return loadIdentity(fp);
  }

  async getActiveFingerprint(): Promise<string | null> {
    return getActiveFingerprint();
  }

  async hasIdentity(): Promise<boolean> {
    return hasIdentity();
  }

  async verifyIdentifier({ fingerprint, type }: {
    fingerprint: string;
    type: string;
    value: string;
  }): Promise<IdentityData> {
    const identity = await loadIdentity(fingerprint);
    if (!identity) throw new Error('Identity not found');

    identity.verification = {
      status: 'verified',
      method: type,
      verified_at: new Date().toISOString()
    };

    await storeIdentity(fingerprint, identity);
    return identity;
  }

  async exportIdentity(fingerprint: string, includePrivate: boolean = false): Promise<ExportData> {
    const identity = await loadIdentity(fingerprint);
    if (!identity) throw new Error('Identity not found');

    const exportData: ExportData = {
      identity,
      exported_at: new Date().toISOString()
    };

    if (includePrivate) {
      if (marksSecret(identity)) throw new KeysInNoFile();
      const keys = await loadKey(fingerprint);
      if (keys) {
        exportData.private_key = keys.privateKey;
        exportData.passphrase = keys.passphrase;
      }
    }

    return exportData;
  }

  async importIdentity(importData: ExportData): Promise<IdentityData> {
    const { identity } = importData;
    const fingerprint = identity.identity.fingerprint;

    await assertOlderFileFits(fingerprint, identity);
    await assertRestoreKeepsOwnerDomain(fingerprint, '', 'keeps-open-session');
    await renewInstall(fingerprint);
    await storeIdentity(fingerprint, identity);
    await markDeliveryRestored(fingerprint); // task #714 R2a: a restore: the Delivery-receipt choice is unknown here (asked once, none until answered)

    if (importData.private_key && importData.passphrase) {
      await storeKey(fingerprint, importData.private_key, importData.passphrase);
    }

    await setActiveFingerprint(fingerprint);
    return identity;
  }

  // ── Session key management (F1: encrypt keys at rest) ──────────

  /** Unlock the session — derive encryption key from passphrase. */
  async unlockSession(passphrase: string): Promise<void> {
    return initSessionKey(passphrase);
  }

  /** Lock the session — clear encryption key from memory. */
  lockSession(): void {
    lockSession();
  }

  /** Check if the session is unlocked. */
  isUnlocked(): boolean {
    return isSessionUnlocked();
  }

  async loadKeyData(fingerprint: string): Promise<{ privateKey: string; passphrase: string } | null> {
    return loadKey(fingerprint);
  }

  async loadPQKeyData(fingerprint: string): Promise<PQKeypairBundle | null> {
    const serialized = await loadPQKeys(fingerprint);
    if (!serialized) return null;
    return deserializeKeypairBundle(serialized);
  }

  async loadVaultData(fingerprint: string): Promise<KeyVault | null> {
    return loadVault(fingerprint);
  }

  // Full sovereign backup (identity + keys + contacts)
  async exportSovereignBackup(fingerprint: string, includePrivateKeys: boolean = true): Promise<SovereignBackup> {
    return exportAll(fingerprint, includePrivateKeys);
  }

  async importSovereignBackup(backup: SovereignBackup): Promise<string> {
    const report = await importAll(backup);
    return report.fingerprint;
  }

  // ── Encrypted .svrnty file operations ────────────────────────────

  /**
   * Export identity as an Argon2id-encrypted .svrnty file.
   * This is the RECOMMENDED export path — private keys are never in plaintext.
   */
  async exportEncryptedBackup(
    fingerprint: string,
    passphrase: string,
  ): Promise<EncryptedSvrntyFile> {
    const backup = await exportAll(fingerprint, true);
    return encryptBackup(backup, passphrase);
  }

  /**
   * Import from an encrypted .svrnty file.
   */
  async importEncryptedBackup(
    file: EncryptedSvrntyFile,
    passphrase: string,
  ): Promise<string> {
    const backup = await decryptBackup(file, passphrase);
    const report = await importAll(backup);
    return report.fingerprint;
  }

  /**
   * Import from either encrypted or plaintext backup (auto-detect).
   */
  async importFromFile(fileContents: string, passphrase?: string): Promise<string> {
    const parsed = JSON.parse(fileContents);

    if (isEncryptedSvrntyFile(parsed)) {
      if (!passphrase) {
        throw new Error('This .svrnty file is encrypted — passphrase required');
      }
      return this.importEncryptedBackup(parsed, passphrase);
    }

    // Legacy plaintext backup
    const report = await importAll(parsed as SovereignBackup);
    return report.fingerprint;
  }
}

// Singleton for convenience
let _instance: BrowserIdentity | null = null;
export function getBrowserIdentity(): BrowserIdentity {
  if (!_instance) _instance = new BrowserIdentity();
  return _instance;
}
