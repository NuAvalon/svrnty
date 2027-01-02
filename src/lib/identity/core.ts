import { deriveDeviceMailboxKeypair, serializeMailboxKeypair } from '../crypto/mailbox-keys';
import { mailboxPublicOf, type DeviceMailboxPublic } from './device-mailbox';
import { createMessage, encrypt, readKey, decrypt, readMessage, readPrivateKey, decryptKey } from 'openpgp';
import { newInstall } from './install';

import { assertSignUpCanComeBack, seedGenesis } from './seed-genesis';
import { deriveNextAuthorityCommitment } from './fingerprint';
import { readFile } from 'fs/promises';
import { ensurePrivateDir, writePrivateFile } from './private-files';
import { join } from 'path';
import { homedir } from 'os';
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
import { marksSecret, withKeysFrom, WORDS_AND_SECRET, type KeysFrom } from './keys-from';
import { KeysInNoFile } from '../crypto/recovery-envelope';
import { keepFileKey } from '../crypto/file-key';
import { newVaultSecret } from '../crypto/vault-secret';
import { isTwoHalfKeysLive } from '../claim-gates';

interface IdentityOptions {
  storageDir?: string;
}

interface UserID {
  name: string;
  email: string;
}

interface IdentityData {
  seed_derived?: true;
  /** What the keys are made from; missing = the words alone (keys-from.ts). */
  keys_from?: typeof WORDS_AND_SECRET;
  device_mailbox?: DeviceMailboxPublic;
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
  /** Post-quantum public keys (v0.2.0+) */
  post_quantum?: {
    sig_algorithm: 'ML-DSA-87';
    sig_public_key: string;      // base64
    kem_algorithm: 'ML-KEM-1024';
    kem_public_key: string;      // base64
  };
  /** Epoch+1 authority-key hash — minted at genesis while masterSecret is in-hand. */
  next_authority_commitment?: string;
  durable?: {
    fingerprint: string;
    epoch: number;
    next_authority_commitment: string;
  };
}

interface KeyData {
  privateKey: string;
  passphrase: string;
}

interface ExportData {
  identity: IdentityData;
  exported_at: string;
  private_key?: string;
  passphrase?: string;
}

export class SoverentityIdentity {
  private storageDir: string;
  private initialized: Promise<void>;

  constructor(options: IdentityOptions = {}) {
    this.storageDir = options.storageDir || join(homedir(), '.soverentity');
    this.initialized = this.initialize();
  }

  private async initialize(): Promise<void> {
    await ensurePrivateDir(this.storageDir);
  }

  async generateIdentity({ name, email }: UserID, options?: {
    /** Legacy caller option, ignored for seed-derived identities. */
    shamirThreshold?: number;
    /** Legacy caller option, ignored for seed-derived identities. */
    shamirShares?: number;
    /** The switch, handed in by tests. */
    twoHalfKeys?: boolean;
  }): Promise<{
    identity: IdentityData;
    fingerprint: string;
    /** Recovery seed phrase — show ONCE, user writes down. Do NOT store. */
    seedPhrase: string;
    /** Empty for seed-derived identities */
    shards: Shard[];
    /** Key vault — stored locally, encrypted */
    vault: KeyVault;
  }> {
    await this.initialized;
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
      await this.storeKey(fingerprint, { privateKey, passphrase });
      await writePrivateFile(join(this.storageDir, `${fingerprint}.pq.key`), JSON.stringify(pq));
      await this.storeVault(fingerprint, vault);
      const receive = deriveDeviceMailboxKeypair(masterSecret, 0, vaultSecret);
      identity.device_mailbox = mailboxPublicOf(receive);
      const serialized = serializeMailboxKeypair(receive);
      receive.x25519Sec.fill(0);
      receive.mlkem1024Sec.fill(0);
      if (vaultSecret) await keepFileKey(masterSecret, vaultSecret, (fileKey) => this.storeDevice(fingerprint, publicKey, serialized, fileKey));
      else await this.storeDevice(fingerprint, publicKey, serialized);
      await writePrivateFile(join(this.storageDir, `${fingerprint}.document`), JSON.stringify({
        v: 1, first: Buffer.from(first).toString('base64'), firstKeys: Buffer.from(firstKeys).toString('base64'),
      }));
      await this.storeIdentity(fingerprint, identity, vaultSecret ? WORDS_AND_SECRET : 'words');
      return { identity, fingerprint, seedPhrase, shards, vault };
    } finally {
      masterSecret.fill(0);
      vaultSecret?.fill(0);
    }
  }

  // The filesystem adapter has no browser session. Seal device-local data
  // to the identity, separately from the exportable identity and recovery vault.
  private async storeDevice(fp: string, armoredKey: string, receive?: ReturnType<typeof serializeMailboxKeypair>, fileKey?: Uint8Array) {
    const message = await createMessage({ text: JSON.stringify({ install: newInstall(), receive, ...(fileKey ? { file_key: Buffer.from(fileKey).toString('hex') } : {}) }) });
    const sealed = await encrypt({ message, encryptionKeys: await readKey({ armoredKey }) });
    await writePrivateFile(join(this.storageDir, `${fp}.device`), sealed);
  }

  async loadDevice(fp: string) {
    const key = await this.loadKey(fp);
    const privateKey = await readPrivateKey({ armoredKey: key.privateKey });
    const message = await readMessage({ armoredMessage: await readFile(join(this.storageDir, `${fp}.device`), 'utf8') });
    const { data } = await decrypt({ message, decryptionKeys: await decryptKey({ privateKey, passphrase: key.passphrase }) });
    return JSON.parse(data) as { install: ReturnType<typeof newInstall>; receive?: ReturnType<typeof serializeMailboxKeypair>; file_key?: string };
  }

  async verifyIdentifier({
    fingerprint,
    type,
    value
  }: {
    fingerprint: string;
    type: string;
    value: string;
  }): Promise<IdentityData> {
    await this.initialized;
    try {
      // Load the identity
      const identity = await this.loadIdentity(fingerprint);
  
      // Verify the key exists
      await this.loadKey(fingerprint);
  
      // Use the stored email from the identity
      const storedEmail = identity.identity.email;
  
      // Update identity verification
      identity.verification = {
        status: 'verified',
        method: type,
        verified_at: new Date().toISOString()
      };
  
      await this.storeIdentity(fingerprint, identity);
      return identity;
    } catch (error) {
      console.error('Failed to verify identifier:', error);
      throw error;
    }
  }
  
  async exportIdentity(fingerprint: string, includePrivate: boolean = false): Promise<ExportData> {
    await this.initialized;
    try {
      const identity = await this.loadIdentity(fingerprint);
      const exportData: ExportData = {
        identity,
        exported_at: new Date().toISOString()
      };

      if (includePrivate) {
        if (marksSecret(identity)) throw new KeysInNoFile();
        const keys = await this.loadKey(fingerprint);
        exportData.private_key = keys.privateKey;
        exportData.passphrase = keys.passphrase;
      }

      return exportData;
    } catch (error) {
      console.error('Failed to export identity:', error);
      throw error;
    }
  }

  async importIdentity(importData: ExportData): Promise<IdentityData> {
    await this.initialized;
    try {
      const { identity } = importData;
      const fingerprint = identity.identity.fingerprint;

      await this.storeDevice(fingerprint, identity.identity.public_key);
      await this.storeIdentity(fingerprint, identity);

      if (importData.private_key && importData.passphrase) {
        await this.storeKey(fingerprint, {
          privateKey: importData.private_key,
          passphrase: importData.passphrase
        });
      }

      return identity;
    } catch (error) {
      console.error('Failed to import identity:', error);
      throw error;
    }
  }

// Add to the public interface
async loadIdentityData(fingerprint: string): Promise<IdentityData> {
  return this.loadIdentity(fingerprint);
}

  // Private helper methods
  private async storeKey(fingerprint: string, { privateKey, passphrase }: KeyData): Promise<void> {
    const keyPath = join(this.storageDir, `${fingerprint}.key`);
    await writePrivateFile(keyPath, JSON.stringify({ privateKey, passphrase }));
  }

  async loadKey(fingerprint: string): Promise<KeyData> {
    try {
      const keyPath = join(this.storageDir, `${fingerprint}.key`);
      const data = await readFile(keyPath, 'utf8');
      return JSON.parse(data);
    } catch (error) {
      console.error(`Failed to load key for fingerprint ${fingerprint}:`, error);
      throw new Error(`Failed to load key: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  async loadPQKeys(fingerprint: string): Promise<PQKeypairBundle | null> {
    try {
      const pqKeyPath = join(this.storageDir, `${fingerprint}.pq.key`);
      const data = await readFile(pqKeyPath, 'utf8');
      return deserializeKeypairBundle(JSON.parse(data));
    } catch {
      // v1 identities don't have PQ keys — return null
      return null;
    }
  }

  private async storeVault(fingerprint: string, vault: KeyVault): Promise<void> {
    const vaultPath = join(this.storageDir, `${fingerprint}.vault`);
    await writePrivateFile(vaultPath, JSON.stringify(vault, null, 2));
  }

  async loadVault(fingerprint: string): Promise<KeyVault | null> {
    try {
      const vaultPath = join(this.storageDir, `${fingerprint}.vault`);
      const data = await readFile(vaultPath, 'utf8');
      return JSON.parse(data);
    } catch {
      return null;
    }
  }

  // The same rule as in the browser's store: the record that is here keeps its answer unless a sign-up decides (keys-from.ts).
  private async storeIdentity(fingerprint: string, identity: IdentityData, decided?: KeysFrom): Promise<void> {
    const identityPath = join(this.storageDir, `${fingerprint}.json`);
    const text = await readFile(identityPath, 'utf8').catch((e: NodeJS.ErrnoException) => { if (e.code === 'ENOENT') return null; throw e; });
    const here: IdentityData | null = text === null ? null : JSON.parse(text); // a file that doesn't parse stops the write: what it said about its keys isn't known
    await writePrivateFile(identityPath, JSON.stringify(withKeysFrom(identity, here, decided), null, 2));
  }

  private async loadIdentity(fingerprint: string): Promise<IdentityData> {
    const identityPath = join(this.storageDir, `${fingerprint}.json`);
    const data = await readFile(identityPath, 'utf8');
    return JSON.parse(data);
  }
}

