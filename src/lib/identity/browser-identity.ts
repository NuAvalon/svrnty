// src/lib/identity/browser-identity.ts
// Browser-compatible identity manager — uses IndexedDB via client-store
// Drop-in replacement for SoverentityIdentity (core.ts) without fs/homedir

// Chunked btoa — avoids stack overflow for large Uint8Arrays (>~8KB spread limit)
function uint8ToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import { deriveNextAuthorityCommitment, mintCanonicalFingerprint } from './fingerprint';
import {
  generatePQKeypairBundle,
  serializeKeypairBundle,
  deserializeKeypairBundle,
  publicKeyToBase64,
  type PQKeypairBundle,
} from '@/lib/crypto/pq';
import {
  createKeyVault,
  type KeyVault,
  type Shard,
  type PrivateKeyBundle,
} from '@/lib/crypto/recovery';
import {
  storeIdentity,
  markDeliveryRestored,
  loadIdentity,
  storeKey,
  loadKey,
  storePQKeys,
  loadPQKeys,
  storeVault,
  loadVault,
  storeShards,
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
   * Without it, keys are stored unencrypted (legacy behavior).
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

    // Generate random passphrase for PGP key (internal, not user-facing)
    const passphraseBytes = new Uint8Array(32);
    crypto.getRandomValues(passphraseBytes);
    const passphrase = btoa(String.fromCharCode(...passphraseBytes));

    // Generate PGP key pair (classical)
    const { privateKey, publicKey } = await generateKey({
      type: 'ecc',
      curve: 'ed25519',
      userIDs: [{ name, email }],
      passphrase,
      format: 'armored'
    });

    // Generate post-quantum keys BEFORE minting the fingerprint — the identity id
    // commits to all four public keys (sign ‖ enc ‖ kem ‖ sig).
    const pqBundle = generatePQKeypairBundle();

    const locked = await readPrivateKey({ armoredKey: privateKey });
    const unlocked = locked.isDecrypted()
      ? locked
      : await decryptKey({ privateKey: locked, passphrase });
    const { fingerprint } = await mintCanonicalFingerprint({
      decryptedIdentityKey: unlocked,
      kemPublicKey: pqBundle.kem.publicKey,
      sigPublicKey: pqBundle.signing.publicKey,
    });

    const identity: IdentityData = {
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
        sig_public_key: publicKeyToBase64(pqBundle.signing.publicKey),
        kem_algorithm: 'ML-KEM-1024',
        kem_public_key: publicKeyToBase64(pqBundle.kem.publicKey),
      },
    };

    // Store everything in IndexedDB
    await storeKey(fingerprint, privateKey, passphrase);
    await storePQKeys(fingerprint, serializeKeypairBundle(pqBundle));

    // Create key vault with Shamir shards
    const threshold = options?.shamirThreshold ?? 3;
    const totalShares = options?.shamirShares ?? 5;

    const keyBundle: PrivateKeyBundle = {
      classical_private_key: privateKey,
      classical_passphrase: passphrase,
      pq_signing_secret_key: uint8ToBase64(pqBundle.signing.secretKey),
      pq_kem_secret_key: uint8ToBase64(pqBundle.kem.secretKey),
      // Carry the PQ PUBLIC keys too, so seed/vault RESTORE can reconstruct the canonical fp
      // SHA256(sign‖enc‖kem‖sig) — @noble exposes no ML-DSA secret→public, so the pub must be stored.
      pq_signing_public_key: uint8ToBase64(pqBundle.signing.publicKey),
      pq_kem_public_key: uint8ToBase64(pqBundle.kem.publicKey),
      // Carried INSIDE the encrypted bundle (not the plaintext KeyVault) so SEED restore has a
      // claim to check its recompute against — the recovery envelope stays identity-blind. (#110)
      identity_fingerprint: fingerprint,
      // #532 C1: a genesis bundle: epoch 0, and the durable id is this first fingerprint.
      durable_epoch: 0,
      durable_fingerprint: fingerprint,
    };

    const { vault, shards, seedPhrase, masterSecret } = await createKeyVault(
      keyBundle, threshold, totalShares, fingerprint
    );
    // The master secret is zeroed in the finally below on EVERY path: a throw from a derive or a store must not leave it in memory.
    // Nothing may sit between createKeyVault and this try.
    try {
      // ORDER INVARIANT: derive the next-epoch authority pin BEFORE masterSecret.fill(0).
      const next_authority_commitment = deriveNextAuthorityCommitment(masterSecret, 1);
      identity.next_authority_commitment = next_authority_commitment;
      identity.durable = { fingerprint, epoch: 0, next_authority_commitment };

      // Mailbox auth: derive the mailbox AUTH root for generation 0 BEFORE masterSecret.fill(0) below (the same ORDER INVARIANT), and persist it create-if-absent.
      // The helper never throws and never touches masterSecret; a failed write is typed 'no-root', counted and quiet, and the mint continues on the v1 mailbox.
      // The result is NOT stored on the identity wrapper (it is exported in the backup and feeds the signed card).
      await mintMailboxAuth(masterSecret, (rec) => storeMailboxAuthRoot(fingerprint, rec));

      // Store vault in IndexedDB
      await storeVault(fingerprint, vault);

      // Persist the shards so they can be torn off and given to contacts later.
      // Previously these were returned and then discarded at the create call-site
      // (SoverentityFrontend.tsx), so social recovery was minted-but-unusable.
      await storeShards(fingerprint, { threshold, total: totalShares, shards });
    } finally {
      // Zero master secret
      masterSecret.fill(0);
    }

    // piece-2: generate + vault-persist the long-lived device mailbox (onion receive keys) and cache its
    // PUBLIC block on the identity wrapper so the signed card can carry the seal-target. ONCE, at genesis,
    // session already unlocked (storeKey above would have thrown otherwise). Secrets stay in the encrypted
    // device_mailbox store; only these public keys + content-fp are published (via the signed card).
    identity.device_mailbox = await initDeviceMailboxAtGenesis(fingerprint);

    // Store identity
    await storeIdentity(fingerprint, identity);
    await setActiveFingerprint(fingerprint);

    // piece-2: fire run-once genesis hooks SYNCHRONOUSLY in the mint flow (positive genesis EVENT, not a
    // flag read). The spine hangs its empty-suppression-record init here; on `main` this is a no-op. Must
    // run AFTER the identity is persisted so a hook keyed to the fingerprint sees a committed identity.
    await runGenesisHooks(fingerprint);

    // a NEW identity has nobody to protect yet and the default is ON. Only if absent, so it never undoes an answer, and a failed write is not a failed mint:
    // an ABSENT default reads as private, which is the safe side. Nothing that brings an identity IN (importIdentity, importAll, a vault or seed restore) writes it.
    await writeVisibilityDefaultIfAbsent(fingerprint, { v: 1, value: 'on' }).catch(() => false);

    return { identity, fingerprint, seedPhrase, shards, vault };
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
