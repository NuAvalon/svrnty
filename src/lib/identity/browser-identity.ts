// src/lib/identity/browser-identity.ts
// Browser-compatible identity manager — uses IndexedDB via client-store
// Drop-in replacement for SoverentityIdentity (core.ts) without fs/homedir

import { seedGenesis } from './seed-genesis';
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
  renewInstall,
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
// piece-2: run-once-at-mint hook registry. generateIdentity fires registered genesis hooks (e.g. the
// spine's empty-suppression-record init) synchronously in the mint flow — see identity-genesis-hooks.ts.
import { runGenesisHooks } from './identity-genesis-hooks';
import { mintMailboxAuth } from './mailbox-auth-mint';
import type { DeviceMailboxPublic } from './device-mailbox';
import {
  encryptBackup,
  decryptBackup,
  isEncryptedSvrntyFile,
  type EncryptedSvrntyFile,
} from '@/lib/crypto/encrypted-backup';

interface UserID {
  name: string;
  email: string;
}

interface IdentityData {
  seed_derived?: true;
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

export class BrowserIdentity {
  /**
   * Generate a new sovereign identity.
   * If unlockPassphrase is provided, private keys are encrypted at rest in IndexedDB.
   * Without it, an unlocked session is required.
   */
  async generateIdentity({ name, email }: UserID, options?: {
    shamirThreshold?: number;
    shamirShares?: number;
    unlockPassphrase?: string;
  }): Promise<{
    identity: IdentityData;
    fingerprint: string;
    seedPhrase: string;
    shards: Shard[];
    vault: KeyVault;
  }> {
    // Initialize session encryption if passphrase provided
    if (options?.unlockPassphrase) {
      await initSessionKey(options.unlockPassphrase);
    }

    const masterSecret = generateMasterSecret();
    try {
      const { publicKey, privateKey, passphrase, fingerprint, pq, keyBundle } = await seedGenesis(masterSecret);
      // The typed name and email travel inside the encrypted bundle, so a restore from the words and the file gives them back.
      keyBundle.display_name = name;
      keyBundle.display_email = email;
      const threshold = options?.shamirThreshold ?? 3;
      const totalShares = options?.shamirShares ?? 5;
      const { vault, shards, seedPhrase } = await createKeyVault(
        keyBundle, threshold, totalShares, fingerprint, masterSecret, { createShards: false },
      );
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
      await storeKey(fingerprint, privateKey, passphrase);
      await storePQKeys(fingerprint, pq);
      await mintMailboxAuth(masterSecret, (rec) => storeMailboxAuthRoot(fingerprint, rec));
      identity.device_mailbox = await initDeviceMailboxAtGenesis(fingerprint, masterSecret);
      await storeVault(fingerprint, vault);
      await renewInstall(fingerprint);
      await storeIdentity(fingerprint, identity);
      await setActiveFingerprint(fingerprint);
      await runGenesisHooks(fingerprint);
      await writeVisibilityDefaultIfAbsent(fingerprint, { v: 1, value: 'on' }).catch(() => false);
      return { identity, fingerprint, seedPhrase, shards, vault };
    } finally {
      masterSecret.fill(0);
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
