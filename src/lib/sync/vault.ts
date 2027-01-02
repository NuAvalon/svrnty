// src/lib/sync/vault.ts
// Unified vault format — one encrypted file, everything inside.
// Like KeePass .kdbx but for sovereign identity + trust graph.
//
// ── .svrnty v3 (lane 0.10, 2026-08-16) ───────────────────────────────
// File format:
//   MAGIC (8 bytes): "SVRNTY\x00\x03"
//   HEADER_LEN (4 bytes): uint32 big-endian
//   HEADER (variable): JSON, cleartext — CRYPTO PARAMS ONLY (KeePass model):
//       { format, version:3, kdf:{argon2id salt+params}, iv }
//   BODY: AES-256-GCM ciphertext (+tag). AAD = MAGIC ‖ HEADER bytes.
//
// What changed from v2 and WHY:
//  • Body KDF is the SINGLE Argon2id path (crypto/kdf.ts), not the old
//    PBKDF2-600k in sync/backup.ts. One derivation to audit — "kill dual KDF".
//    Argon2id (t=3, m=64MB, p=1) is memory-hard and strictly stronger than the
//    retired PBKDF2-600k floor.
//  • The cleartext header is MINIMIZED to crypto params only. The old v2 header
//    leaked the owner's real name, fingerprint hint, contact count, device id,
//    and a plaintext "safe word" — all readable and FORGEABLE before any
//    passphrase. That data now lives in the ENCRYPTED body. A pre-passphrase
//    reader learns only "this is a svrnty v3 vault" (TYPE, not IDENTITY).
//  • The safe word is shown only AFTER a successful decrypt — where GCM has
//    authenticated it. Recognition ritual preserved; its timing fixed. A
//    cleartext safe word could be forged to phish "yes that's my vault"; an
//    authenticated one cannot.
//  • AAD binds MAGIC ‖ header (which carries version + kdf params + iv), so any
//    tamper — safe-word forge, version rollback, KDF downgrade, salt/iv swap —
//    fails decryption instead of being silently trusted.
//
// ── CLEAN-BREAK on v2 ──────────────────
// We drop the v2 PBKDF2 read AND write entirely. This is safe ONLY because
// svrnty is PRE-LAUNCH:
//   • Vault export is local-download-only (no cloud upload is wired), so there
//     are no uninventoriable v2 files stored off-device.
//   • The 18 live identities run on the legacy Python relay — a different path,
//     NOT .svrnty vault files.
//   • The only possible holders of a v2 vault file are team/testers, whose
//     identities are LIVE in IndexedDB and therefore RE-EXPORTABLE under v3.
// So there is no irreversible-data-loss population, and keeping a v2 read path
// would just mean a PBKDF2 code path to audit forever. If a v2 file is ever
// presented we refuse it with an ACTIONABLE message (re-export from the live
// identity). If svrnty ever ships to real users who saved v2 backups, restore a
// QUARANTINED read-only v2 path keyed on the magic byte — never a v2 WRITE path.
//
// ── .svrnty v4 (recovery dual-envelope, 2026-08-29) ──────────────────
// File format:
//   MAGIC (8 bytes): "SVRNTY\x00\x04"
//   HEADER_LEN (4 bytes): uint32 big-endian
//   HEADER (variable): JSON, cleartext — CRYPTO PARAMS ONLY (as v3), version:4
//   BODY_LEN (4 bytes): uint32 big-endian — exact length of the passphrase body
//   BODY: AES-256-GCM(passphrase) of VaultContents. AAD = MAGIC ‖ HEADER.
//   RECOVERY (rest of file): the `recovery` KeyVault, already master-encrypted
//       (encryptVault = AES-256-GCM under the 32-byte master secret = the seed),
//       stored OUTSIDE the passphrase layer so it is extractable with NO
//       passphrase. Empty (0 bytes) when no recovery vault was configured.
//
// WHY v4 (the recovery-after-loss fix):
//  • v3 buried the recovery KeyVault INSIDE the passphrase body. Reaching it
//    required the passphrase — so "lost passphrase → recover with seed/guardians"
//    was architecturally IMPOSSIBLE (you could never get to the KeyVault). A
//    "recover without your passphrase" button on v3 would be a FALSE PROMISE.
//  • v4 carries the SAME KeyVault a second time, master-encrypted, OUTSIDE the
//    passphrase layer. extractRecoveryVault(data) reads it with no passphrase;
//    recoverFromSeedPhrase / recoverFromShards then reconstruct the identity.
//  • SAFE: the recovery envelope is AES-256-GCM under a 32-byte CSPRNG master
//    secret (= the seed). An attacker with the .svrnty still cannot open it
//    without the seed, and a seed-holder ALREADY controls the identity — so
//    "openable by seed, no passphrase" grants an attacker-with-the-seed nothing
//    new. The passphrase double-lock on the recovery vault was redundant, not
//    load-bearing. Daily unlock is unchanged (passphrase + AAD-bound GCM).
//  • The recovery envelope, like the v3 header, reveals TYPE not IDENTITY: it is
//    ciphertext + iv + tag + a SHA-256 of a full-entropy secret + the M-of-N
//    counts. No name / fingerprint / safe-word. (Residual: master_secret_hash is
//    stable, so two backups of the SAME identity are linkable to each other — a
//    minor metadata leak, not a deanonymization; accepted vs. the far greater
//    harm of an unrecoverable identity. master_secret_hash cannot be stripped —
//    decryptVault needs it to reject a wrong reconstruction. Flagged for follow-up.)
//  • The daily BODY is now length-prefixed (BODY_LEN) so the recovery envelope
//    can follow it. Tampering BODY_LEN fails CLOSED: the daily path fails the GCM
//    tag, the recovery path fails master_secret_hash — neither loads a wrong key.
//
// ── MIGRATION v3 → v4 ────────────────────────────────────────────────
// unpackVault still READS v3 (passphrase daily unlock) so existing backups open.
// packVault now WRITES v4 on every export. A v3 file has NO recovery envelope, so
// extractRecoveryVault refuses it with an actionable "re-export to enable seed
// recovery" message. Users must re-export once to gain passphrase-free recovery.

import type { CarriedGate } from '../identity/gate-backup';
import type { CarriedLinks } from '../identity/links-backup';
import { RestoreThrow } from '../crypto/coded-error';
import {
  type Argon2Params,
  defaultArgon2Params,
  aesGcmEncrypt,
  aesGcmDecrypt,
  assertParamsWithinLimits,
  assertPassphraseStrength,
  toBase64,
  fromBase64,
  randomBytes,
  SALT_LENGTH,
  IV_LENGTH,
} from '../crypto/kdf';
import { deriveKeyArgon2idOffThread } from '../crypto/kdf-offthread';
import type { TrustGraph } from '../trust/types';
import type { KeyVault } from '../crypto/recovery';
import { isKeyVaultLike } from '../crypto/recovery-envelope';

// --- Magic bytes ---
const MAGIC_V4 = new Uint8Array([0x53, 0x56, 0x52, 0x4e, 0x54, 0x59, 0x00, 0x04]); // "SVRNTY\0\4"
/** "SVRNTY\0\5": made and opened in vault-v5.ts. */
export const MAGIC_V5 = new Uint8Array([0x53, 0x56, 0x52, 0x4e, 0x54, 0x59, 0x00, 0x05]);
const MAGIC_V3 = new Uint8Array([0x53, 0x56, 0x52, 0x4e, 0x54, 0x59, 0x00, 0x03]); // "SVRNTY\0\3", read-only (migration)
const MAGIC_V2 = new Uint8Array([0x53, 0x56, 0x52, 0x4e, 0x54, 0x59, 0x00, 0x02]); // legacy, refused
const MAGIC_LEN = 8;
const HEADER_LEN_SIZE = 4;
const BODY_LEN_SIZE = 4; // v4: uint32 BE length of the passphrase body, before the recovery envelope

// --- Types ---

/**
 * v3 cleartext header — crypto params ONLY. Everything identity-bearing lives in
 * the encrypted VaultContents and is authenticated by GCM before it is shown.
 */
export interface VaultHeader {
  format: 'svrnty-vault';
  version: 3 | 4 | 5; // v4 = dual-envelope (recovery outside the passphrase layer); v3 read-only; v5 = no keys in it (vault-v5.ts), only told apart here
  kdf: Argon2Params; // argon2id salt + params (needed to derive the key)
  iv: string; // base64 — AES-GCM IV (needed to decrypt)
}

import type { BeaconKeyRecord } from '../identity/beacon-key-record';
export interface VaultContents {
  identity: VaultIdentity;
  keys: VaultKeys;
  trustGraph: TrustGraph;
  settings: VaultSettings;
  recovery: unknown | null; // KeyVault (Shamir shards metadata)
  sync: VaultSync;
}

export interface VaultIdentity {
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
  /** #532 C1: carried verbatim from the stored identity (exportAll), inside the GCM body. Optional: absent on identities minted before
   *  the authority pin. A restore must keep them as given; never re-derive or default them to genesis. */
  next_authority_commitment?: string;
  durable?: {
    fingerprint: string;
    epoch: number;
    next_authority_commitment: string;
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
}

export interface VaultKeys {
  /** Owner bindings carried only inside the passphrase body. */
  proven_identities?: { v: 1; list: { did: string; current_fp: string; root: string }[] };
  proven_identities_left_out?: true;
  classical: {
    privateKey: string;
    passphrase: string;
  };
  pq: unknown | null; // serialized PQ keypair bundle
  /** #588: the identity's beacon key record (x + generation + jitter secret). OPTIONAL and additive: an old backup has none, an old client ignores it. */
  beacon?: BeaconKeyRecord;
  /** The passes other people issued TO this identity (one per person). OPTIONAL and additive: an old backup has none, an old client ignores it. Strictly validated on restore. */
  gate_outbound?: Array<{ peer: string; passId: string; pass: string; peerMailboxId: string; seq: number }>;
  /** The rest of every link, as ONE member (identity/links-backup.ts). OPTIONAL and additive; strictly validated on restore. */
  links?: CarriedLinks;
  /** Set when the links could not all be read, so neither they nor the root are here: "no links in this file" is then not "never linked". */
  links_left_out?: true;
  /** People whose invite ended without an answer (ids only), for the line on their page. */
  ended_invites?: string[];
  /** Who waits at the Gate, and the open invites, as ONE member (identity/gate-backup.ts). OPTIONAL and additive; strictly validated on restore. */
  gate?: CarriedGate;
  /** Set when they could not all be read, so none of it is here. */
  gate_left_out?: true;
  /** The waiting people's first-identity documents, as a member of its own BESIDE gate (never inside it). OPTIONAL and additive; strictly validated on restore. */
  gate_documents?: unknown;
  /** The mailbox auth root. Restored last, and never without the links. */
  mailbox_auth?: { generation: number; counter: number; root: string };
  /** The device mailbox, so a restored card names the mailbox contacts already know. */
  device_mailbox?: { x25519_pk: string; x25519_sk: string; mlkem1024_pk: string; mlkem1024_sk: string };
}

export interface VaultSettings {
  defaultDecayDays: number; // default: 730 (2 years)
  safeWord: string; // stored in the ENCRYPTED body; shown only after decrypt
  cloudSync?: {
    provider: 'local-file' | 'google-drive' | 'dropbox' | 'icloud' | 'webdav' | null;
    autoSync: boolean;
    lastSync: string | null;
    remoteFileId?: string; // provider-specific file ID
    webdavUrl?: string; // for WebDAV only
  };
}

export interface Tombstone {
  id: string; // ID of deleted entry
  deletedAt: string;
  deletedBy: string; // device ID
}

export interface MergeRecord {
  timestamp: string;
  deviceId: string;
  entriesAdded: number;
  entriesUpdated: number;
  entriesDeleted: number;
}

export interface VaultSync {
  deviceId: string;
  lastModified: string;
  tombstones: Tombstone[];
  mergeHistory: MergeRecord[];
}

// --- Vault Creation ---

/**
 * Generate a unique device ID for sync tracking.
 */
export function generateDeviceId(): string {
  const bytes = randomBytes(8);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Create a new vault from identity data.
 */
export function createVaultContents(
  identity: VaultIdentity,
  keys: VaultKeys,
  trustGraph: TrustGraph,
  settings: Partial<VaultSettings> = {},
  recovery: unknown | null = null,
): VaultContents {
  const deviceId = generateDeviceId();

  return {
    identity,
    keys,
    trustGraph,
    settings: {
      defaultDecayDays: settings.defaultDecayDays ?? 730,
      safeWord: settings.safeWord ?? '',
      cloudSync: settings.cloudSync ?? undefined,
    },
    recovery,
    sync: {
      deviceId,
      lastModified: new Date().toISOString(),
      tombstones: [],
      mergeHistory: [],
    },
  };
}

// --- Internal helpers ---

function magicMatches(bytes: Uint8Array, magic: Uint8Array): boolean {
  if (bytes.length < magic.length) return false;
  for (let i = 0; i < magic.length; i++) {
    if (bytes[i] !== magic[i]) return false;
  }
  return true;
}

/** MAGIC ‖ headerBytes — the AAD that binds header (version + params) to the body.
 *  The magic is passed in so v3 (MAGIC_V3) and v4 (MAGIC_V4) bind their own version. */
function buildAad(magic: Uint8Array, headerBytes: Uint8Array): Uint8Array {
  const aad = new Uint8Array(MAGIC_LEN + headerBytes.length);
  aad.set(magic, 0);
  aad.set(headerBytes, MAGIC_LEN);
  return aad;
}

/** Write a big-endian uint32 at offset. */
function writeUint32BE(buf: Uint8Array, offset: number, value: number): void {
  buf[offset] = (value >>> 24) & 0xff;
  buf[offset + 1] = (value >>> 16) & 0xff;
  buf[offset + 2] = (value >>> 8) & 0xff;
  buf[offset + 3] = value & 0xff;
}

/** Read a big-endian uint32 at offset. */
function readUint32BE(buf: Uint8Array, offset: number): number {
  return (
    ((buf[offset] << 24) |
      (buf[offset + 1] << 16) |
      (buf[offset + 2] << 8) |
      buf[offset + 3]) >>>
    0
  );
}

/** Read the big-endian uint32 header length that follows the magic. */
function readHeaderLen(bytes: Uint8Array): number {
  return readUint32BE(bytes, MAGIC_LEN);
}

/**
 * Serialize the recovery KeyVault for the v4 recovery envelope. Returns 0 bytes
 * when no recovery vault is configured (recovery === null) — a valid v4 file with
 * no seed/guardian recovery. The KeyVault is ALREADY master-encrypted; we only
 * relocate it outside the passphrase layer, we do not re-encrypt it.
 */
function serializeRecoveryEnvelope(recovery: unknown | null): Uint8Array {
  if (!isKeyVaultLike(recovery)) return new Uint8Array(0);
  return new TextEncoder().encode(JSON.stringify(recovery));
}

/**
 * Refuse a v2 (or unknown) file with an actionable message. See the CLEAN-BREAK
 * note at the top: pre-launch, the fix for a stranded v2 file is to re-export
 * from the live identity, not to keep a legacy PBKDF2 reader forever.
 */
function refuseLegacyOrUnknown(bytes: Uint8Array): never {
  if (magicMatches(bytes, MAGIC_V2)) {
    throw new RestoreThrow(
      'vault-legacy-v2',
      'This is a legacy v2 vault, no longer supported. Open your identity and ' +
        'export a fresh vault to upgrade it to the current format.',
    );
  }
  throw new RestoreThrow('vault-not-a-vault', 'Not a valid .svrnty vault file');
}

// --- Vault Serialization ---

/**
 * Pack a vault into a .svrnty v4 file (ArrayBuffer).
 * Layout: MAGIC ‖ HEADER_LEN ‖ HEADER ‖ BODY_LEN ‖ BODY ‖ RECOVERY.
 * Header = crypto params only (cleartext). Body = Argon2id + AES-256-GCM, header
 * bound as AAD. RECOVERY = the recovery KeyVault, master-encrypted, carried
 * OUTSIDE the passphrase layer so recover-after-loss works (see the v4 note up
 * top). packVault always writes v4; unpackVault still reads v3 for migration.
 */
/**
 * The vault could not be opened with this passphrase (the AES-GCM check failed): a wrong passphrase, or a file that was altered. The ONLY vault error that
 * means "wrong passphrase"; callers decide on `code`, never on the message text.
 */
export class VaultCouldNotOpen extends Error {
  readonly code = 'vault-could-not-open' as const;
  constructor() { super('Could not open vault — wrong passphrase or the file was altered'); this.name = 'VaultCouldNotOpen'; }
}
/** The file's format or version is one this build does not read. Not a password problem. */
export class VaultUnsupportedFormat extends Error {
  readonly code = 'vault-unsupported' as const;
  constructor(message: string) { super(message); this.name = 'VaultUnsupportedFormat'; }
}

export async function packVault(contents: VaultContents, passphrase: string, signal?: AbortSignal): Promise<ArrayBuffer> {
  assertPassphraseStrength(passphrase); // F3 — reject weak passphrases on write

  // Update lastModified
  contents.sync.lastModified = new Date().toISOString();

  // Fresh salt + IV per export (no nonce reuse).
  const salt = randomBytes(SALT_LENGTH);
  const iv = randomBytes(IV_LENGTH);
  const kdf = defaultArgon2Params(salt);

  // Minimal cleartext header.
  const header: VaultHeader = {
    format: 'svrnty-vault',
    version: 4,
    kdf,
    iv: toBase64(iv),
  };
  const headerBytes = new TextEncoder().encode(JSON.stringify(header));
  const aad = buildAad(MAGIC_V4, headerBytes);

  // Derive + encrypt body (contents holds the identity, keys, safe word, and a
  // copy of the recovery KeyVault — the daily-unlock path is unchanged).
  const key = await deriveKeyArgon2idOffThread(passphrase, salt, kdf, undefined, undefined, signal);
  const bodyBytes = await aesGcmEncrypt(
    key,
    iv,
    new TextEncoder().encode(JSON.stringify(contents)),
    aad,
  );
  key.fill(0);

  // ★ v4 recovery envelope: the SAME recovery KeyVault, carried a second time
  // OUTSIDE the passphrase body so it can be extracted with no passphrase. It is
  // already master-encrypted (encryptVault). Empty when no recovery is configured.
  const recoveryBytes = serializeRecoveryEnvelope(contents.recovery);

  // Pack: MAGIC(8) + HEADER_LEN(4) + HEADER + BODY_LEN(4) + BODY + RECOVERY(rest)
  const totalLen =
    MAGIC_LEN +
    HEADER_LEN_SIZE +
    headerBytes.length +
    BODY_LEN_SIZE +
    bodyBytes.length +
    recoveryBytes.length;
  const result = new Uint8Array(totalLen);

  let offset = 0;
  result.set(MAGIC_V4, offset);
  offset += MAGIC_LEN;

  writeUint32BE(result, offset, headerBytes.length);
  offset += HEADER_LEN_SIZE;

  result.set(headerBytes, offset);
  offset += headerBytes.length;

  writeUint32BE(result, offset, bodyBytes.length);
  offset += BODY_LEN_SIZE;

  result.set(bodyBytes, offset);
  offset += bodyBytes.length;

  result.set(recoveryBytes, offset);

  return result.buffer;
}

/**
 * Read the cleartext header from a .svrnty v3/v4 file WITHOUT the passphrase.
 * Headers carry only crypto params — there is nothing identity-bearing to
 * preview. Use this only to confirm "this is a svrnty vault" (and which version)
 * before prompting for the passphrase. A v2/unknown file is refused with an
 * actionable message.
 */
export function readVaultHeader(data: ArrayBuffer): VaultHeader {
  const bytes = new Uint8Array(data);
  // Nothing else of a v5 file is used before its lock is checked, and that takes the words. So its header isn't read here.
  if (magicMatches(bytes, MAGIC_V5)) return { format: 'svrnty-vault', version: 5 } as VaultHeader;

  if (!magicMatches(bytes, MAGIC_V4) && !magicMatches(bytes, MAGIC_V3)) {
    refuseLegacyOrUnknown(bytes);
  }

  const headerLen = readHeaderLen(bytes);
  const headerStart = MAGIC_LEN + HEADER_LEN_SIZE;
  const headerBytes = bytes.slice(headerStart, headerStart + headerLen);
  // The platform's JSON error is not shown to anyone: a header that does not parse is a file that is not a vault this app can read.
  let header: { format?: unknown; version?: unknown };
  try {
    header = JSON.parse(new TextDecoder().decode(headerBytes));
  } catch {
    throw new RestoreThrow('vault-not-a-vault', 'Not a valid .svrnty vault file — unreadable header');
  }

  if (header.format !== 'svrnty-vault' || (header.version !== 3 && header.version !== 4)) {
    throw new VaultUnsupportedFormat(`Unsupported vault format: ${header.format} v${header.version}`);
  }

  return header as VaultHeader;
}

/**
 * Decrypt and unpack a .svrnty v3 or v4 vault file (the daily passphrase path).
 * Throws on a wrong passphrase, a corrupted file, or ANY tamper on the header
 * (the header is AAD-bound to the body). v4 length-prefixes the body (a recovery
 * envelope follows it); v3's body runs to EOF. The v4 recovery envelope is NOT
 * read here — it is extracted passphrase-free via extractRecoveryVault.
 */
export async function unpackVault(
  data: ArrayBuffer,
  passphrase: string,
): Promise<{ header: VaultHeader; contents: VaultContents }> {
  const bytes = new Uint8Array(data);

  const isV4 = magicMatches(bytes, MAGIC_V4);
  const isV3 = magicMatches(bytes, MAGIC_V3);
  if (!isV4 && !isV3) {
    refuseLegacyOrUnknown(bytes);
  }
  const magic = isV4 ? MAGIC_V4 : MAGIC_V3;

  const headerLen = readHeaderLen(bytes);
  const headerStart = MAGIC_LEN + HEADER_LEN_SIZE;
  const headerBytes = bytes.slice(headerStart, headerStart + headerLen);
  const header = JSON.parse(new TextDecoder().decode(headerBytes)) as VaultHeader;

  const expectedVersion = isV4 ? 4 : 3;
  if (header.format !== 'svrnty-vault' || header.version !== expectedVersion) {
    throw new VaultUnsupportedFormat(`Unsupported vault format: ${header.format} v${header.version}`);
  }

  // F1: clamp/reject hostile KDF params BEFORE deriveKey — import is the
  // untrusted surface; a param-bomb would OOM/hang the browser on restore.
  assertParamsWithinLimits(header.kdf);

  const salt = fromBase64(header.kdf.salt);
  const iv = fromBase64(header.iv);

  // v4 length-prefixes the body (BODY_LEN) so the recovery envelope can follow it;
  // v3's body runs to EOF. A tampered BODY_LEN fails closed at the GCM tag below.
  let bodyBytes: Uint8Array;
  if (isV4) {
    const bodyLenOffset = headerStart + headerLen;
    const bodyLen = readUint32BE(bytes, bodyLenOffset);
    const bodyStart = bodyLenOffset + BODY_LEN_SIZE;
    bodyBytes = bytes.slice(bodyStart, bodyStart + bodyLen);
  } else {
    bodyBytes = bytes.slice(headerStart + headerLen);
  }

  // AAD must be byte-identical to pack time: MAGIC ‖ the exact header bytes.
  const aad = buildAad(magic, headerBytes);

  const key = await deriveKeyArgon2idOffThread(passphrase, salt, header.kdf);
  try {
    const plaintext = await aesGcmDecrypt(key, iv, bodyBytes, aad);
    const contents = JSON.parse(new TextDecoder().decode(plaintext)) as VaultContents;
    return { header, contents };
  } catch {
    // Wrong passphrase, corrupted body, or tampered header. Never surface a
    // safe word here — there is nothing authenticated to show.
    throw new VaultCouldNotOpen();
  } finally {
    key.fill(0);
  }
}

// --- Recovery Envelope (passphrase-free) ---

/**
 * Extract the recovery KeyVault from a .svrnty v4 file WITHOUT the passphrase.
 * This is the passphrase-free half of the dual envelope — it enables
 * recover-after-loss: lost passphrase → recover via seed phrase or guardian
 * shards. The returned KeyVault is still master-encrypted; it yields the private
 * keys only to recoverFromSeedPhrase(kv, phrase) or recoverFromShards(kv, shards),
 * which supply the master secret. Do NOT pass a passphrase here — by design this
 * path needs none.
 *
 * v3 files carry no recovery envelope; they are refused with an actionable
 * message (re-export to a v4 backup to enable passphrase-free recovery).
 */
export function extractRecoveryVault(data: ArrayBuffer): KeyVault {
  const bytes = new Uint8Array(data);

  if (magicMatches(bytes, MAGIC_V3)) {
    throw new RestoreThrow(
      'vault-v3-no-recovery',
      'This backup predates seed recovery (v3). It can be restored only with ' +
        'its passphrase. Open your identity and re-export to enable ' +
        'passphrase-free recovery.',
    );
  }
  if (!magicMatches(bytes, MAGIC_V4)) {
    refuseLegacyOrUnknown(bytes);
  }

  // Layout: MAGIC(8) HEADER_LEN(4) HEADER BODY_LEN(4) BODY RECOVERY(rest).
  // Bounds-check every step — a truncated/hostile file must fail closed, never
  // read past the buffer or return a partial envelope.
  if (bytes.length < MAGIC_LEN + HEADER_LEN_SIZE) {
    throw new RestoreThrow('vault-truncated', 'Corrupted .svrnty file — truncated header');
  }
  const headerLen = readHeaderLen(bytes);
  const bodyLenOffset = MAGIC_LEN + HEADER_LEN_SIZE + headerLen;
  if (bytes.length < bodyLenOffset + BODY_LEN_SIZE) {
    throw new RestoreThrow('vault-truncated', 'Corrupted .svrnty file — truncated body length');
  }
  const bodyLen = readUint32BE(bytes, bodyLenOffset);
  const recoveryStart = bodyLenOffset + BODY_LEN_SIZE + bodyLen;
  if (bytes.length < recoveryStart) {
    throw new RestoreThrow('vault-truncated', 'Corrupted .svrnty file — truncated body');
  }

  const recoveryBytes = bytes.slice(recoveryStart);
  if (recoveryBytes.length === 0) {
    throw new RestoreThrow(
      'vault-no-recovery',
      'This backup has no recovery vault — seed/guardian recovery was not set ' +
        'up for this identity.',
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(recoveryBytes));
  } catch {
    throw new RestoreThrow('vault-recovery-unreadable', 'The recovery vault in this backup is unreadable (corrupted).');
  }
  if (!isKeyVaultLike(parsed)) {
    throw new RestoreThrow('vault-recovery-unreadable', 'The recovery vault in this backup is malformed.');
  }
  return parsed;
}

// --- Vault Download (browser) ---

/**
 * Download a vault as a .svrnty file in the browser.
 */
export function downloadVault(data: ArrayBuffer, name?: string) {
  const filename = name || `vault-${new Date().toISOString().slice(0, 10)}.svrnty`;
  const blob = new Blob([data], { type: 'application/octet-stream' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  // The anchor MUST be in the DOM before click() — Firefox / Safari / mobile NO-OP a download from a
  // detached anchor (Chrome tolerates it). Every OTHER export helper in this app appendChilds (own-vcard,
  // SecureImportExportDialogs); downloadVault was the lone exception, which is why the vault backup
  // showed its spinner and then gave no file on a non-Chrome / mobile browser. Defer remove +
  // revoke a tick so a synchronous revokeObjectURL cannot cancel the download before the browser has
  // read the (large, Argon2id-packed) vault blob.
  document.body.appendChild(a);
  a.click();
  setTimeout(() => {
    a.remove();
    URL.revokeObjectURL(url);
  }, 1500);
}

/**
 * Read a vault file from a File input (browser).
 */
export async function readVaultFile(file: File): Promise<ArrayBuffer> {
  return file.arrayBuffer();
}
