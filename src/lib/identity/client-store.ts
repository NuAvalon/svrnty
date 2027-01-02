// src/lib/identity/client-store.ts
// Client-side IndexedDB storage for sovereign identity
// Replaces server-side fs operations — all data stays in the user's browser

// C2 / Invariant-1: the crypto this storage layer takes is binding checks only —
// a fail-closed fingerprint↔key binding check so no caller can persist a forged contact,
// and the same rule for the owner's OWN key rows: stored key material must bind to the store key it sits under.
import { canonicalClaimMatches, derivedIdIfKeyMatches, fingerprintMatchesKey } from './fingerprint';
import { withCardVersionLock, type LockManagerLike } from './card-version-lock';
import { ownerIsCanonical, publicsBindTo, classicalSecretMatches, pqSecretsMatch, pqPublicsOfBundle, type ClassicalMaterial, type KeyBindRefusal, type PqPublicsB64 } from './key-bind';
import { canonicalPersonId } from '../trust/person-id';
import { restoreWritesVerdict, tagRestoreWrites, type OwnerSnapshot } from './restore-writes';
import { canonicalAuthorityPin } from './authority-pin';
import { DEVICE_PASSWORD_MIN } from './device-password';
import { KeyFileDoesNotMatch, KeyFileDeviceRowDoesNotMatch, RestoreFormatUnrecognized } from './restore-errors';
import { LINKS_NOT_BACK_LINE, restoreVaultContacts, type VaultContactsReport } from '../contacts/restore-report';
import { RestoreThrow } from '../crypto/coded-error';
import { keyRecordOpens, restoreDomainDecision, restoreDomainPartial, RestoreDomainRefused, type RestoreKeyUse } from './restore-domain';
// Type-only (erased at compile — no runtime import, no cycle): the shape importVaultContents persists.
import type { VaultContents } from '../sync/vault';
import { createSealedCarrierStores, type CarrierKV, type CarrierSealer, type SealedCarrierStores } from '../carrier/carrier-store';
import { carrierRelinkReading } from '../carrier/update-carrier';
import { holdIndexKey, holdRowAad, holdRowPrefix, type HoldDeps, type HoldSealer, type HoldWritePlan } from './identity-hold-store';
import type { CarrierKeyDeps } from '../carrier/carrier-keys';
// enc-b crypto seam (Flint ◆5701/◆5702, KB#89159): per-contact encryption. deriveContactCryptoKeys
// returns ONLY the two HMAC subkeys {index, manifest}; contact-record AES reuses _sessionKey (below).
import { withTextFields } from '../contacts/contact-text';
import { CONTACT_ENC_VERSION, decryptOwnerKit, OWNER_KIT_ENC_VERSION, type OwnerKitStore, deriveContactCryptoKeys, deriveOwnerIndexKey, deriveKnowRowIdKey, deriveCarrierRowIdKey, deriveHoldRowIdKey, deriveGateDocumentRowIdKey, encryptContactRecord, decryptContactRecord, encryptHeldShardRecord, decryptHeldShardRecord, HELD_SHARD_ENC_VERSION, blindFingerprint, computeManifestMAC, verifyManifestMAC, type ContactCryptoKeys, type ManifestEntry } from './contact-crypto';
import { KEY_EPOCH_UNREADABLE_COPY, keyRefusalReasonProves } from './key-epoch-copy';
import { isSuppressionRecord, type SuppressionRecord } from '../trust/suppression';
import type { CarriedSuppression } from '../trust/suppression-carry';
import { confirmPendingGlobalOff, makeUpdate, UPDATE_MAX_ATTEMPTS, parsePendingGlobalOff, parseRemovedList, recordRemoval, removalRefusal, restoreSuppression, setOwnerGlobalVisible, suppressionCarryStatus, suppressionToCarry, type CarryStatus, type ConfirmOutcome, type PendingGlobalOff, type VisibilityOutcome, type RestorePorts, type RestoreReport, type SealedRead, type Update } from '../trust/suppression-restore';
import type { Decision } from '../trust/suppression-restore';
import { parseDeliveryDefault, restrictOnly, type DeliveryDefault, type DeliveryDefaultRead, type DeliveryDefaultValue } from '../trust/delivery-receipt-setting';
import { parseVisibilityDefault, startKnowChoice, type KnowChoice, type VisibilityDefault, type VisibilityDefaultRead } from '../contacts/visibility-default';
import { isHeldAffirmatives, type HeldAffirmatives } from '../trust/held-affirmatives';
import { acceptTable, advanceRoll, litLines, type AcceptOutcome, type HeldTable, type LitLine, type MatcherState } from '../trust/trust-line-matcher';
import { dropSender, parseTables, serializeTables } from '../trust/trust-line-record';
import { mergeCarriedGate, parseCarriedGateDocuments, type CarriedGate, type CarriedGateDocuments, type GateLists, type WaitingFate } from './gate-backup';
import { mergeCarriedLinks, NO_LINKS, type CarriedLinks, type LinkLists, type LinksMergeReport } from './links-backup';
import { parseRestoredFromOldBackup, type RestoredFromOldBackup } from './restored-from-old-backup';
import { parseOwedUpdatesRow, removeOwedPeople, type OwedUpdatesRow } from '../contacts/owed-updates';
import { isBeaconSeeds, type BeaconSeeds } from './beacon-seeds';
import { isBeaconKeyRecord, newBeaconKeyRecord, type BeaconKeyRecord } from './beacon-key-record';
import { parseCarriedSuppression, refusedPersonsWithoutRow } from '../trust/suppression-carry';
import { type ExactLatch, BeaconRowShapeError, createBeaconStore, createBeaconLatch, beaconRowPrefixes, beaconRowAad, isPairRecord, type BeaconKV, type Sealer } from '../trust/beacon-ports';
import { createKnowSessionStore, type KnowKV, type KnowSealer, type KnowRecord, type KnowSessionStore } from '../trust/know-session-store';
import { createSealedKnowTableStore, type KnowTableStore } from '../trust/know-table-store';
import { KNOW_VIEWER_COUNT_FAMILY, createSealedKnowViewerStore, knowViewerCleanRow, knowViewerClearPass, knowViewerLeave, knowViewerPassStart, knowViewerRowKeys, knowViewerSendRows, type KnowViewerLeaveDeps, type KnowViewerSend, type KnowViewerStore } from '../trust/know-viewer-store';
import { madeFromWords, marksSecret, withKeysFrom, type KeysFrom } from './keys-from';
import { FILE_KEY_LEN } from '../crypto/file-key';
import { BackupWithoutEnvelope, BackupWithoutFileKey, isKeyVaultLike, KeysInNoFile, OlderFileForThisIdentity } from '../crypto/recovery-envelope';
import type { KeyVault } from '../crypto/recovery';
import type { KnowViewerRow } from '../trust/know-viewer-plan';
import { KNOW_LAP_AAD, KNOW_LAP_FAMILY, KNOW_OWED_AAD, KNOW_OWED_FAMILY, knowInputOwner, lapBody, owedBody, parseLap, parseOwed, type KnowLap, type KnowOwed } from '../trust/know-owed';
import { isKnowLive } from '../trust/know-live';
import { blockedPersonIndex, derivedIdOfStoredRow, blocksByPrefixOnly, personIdsOfRow, rowBlocksPerson, unblockRowIds } from '../trust/admit-person';
import { CLAIM_CAP, createGateClaimStore, ClaimSaltCorrupt, type ClaimDeps, type ClaimRows, type ClaimSalt, type GateClaimStore } from '../sync/gate-claim-store';
import { createInboxQueue, queueSealedAs, queueStateKey, type InboxQueue, type QueuePorts } from '../sync/inbox-queue';
import { dropRemoved, type RemovedDrop } from '../trust/readd-removed';
import { relatchFromRecord, repairBlockedButUnsuppressed, relatchReport, RELATCH_ERROR, BlocksIncompleteError, latchTargets, type RepairOutcome, type RelatchReport } from '../trust/block-latch';
import { isBeaconConfirmed, withConfirmed, createConfirmedPort, type BeaconConfirmed, type PairGateFn, type GateReporter, type ConfirmedPortWithFaults } from '../trust/beacon-confirmed';
import { beaconPairId } from '../trust/beacon-pair-id';
import type { BeaconStorePort, LatchPort } from '../crypto/beacon-client';
import { withSafetyWrite, SAFETY_BOOK_LOCK } from '@/lib/contacts/safety-write';
import { UnreadableContactRows } from '@/lib/contacts/unreadable-rows';
import { casUpdateWith, casRetry, sameStoredRow, ContactConflictError, type CasIO, type Expect, type StoredRow } from './contact-cas';
import { readFirst, readFirstKeys } from './identity-chain';
import { trustGrantRefused, oldMarkStandsInOwnBackup, ownerVerifyPersistPatch, carryStamp, currentFingerprintOf, VerificationKeyChanged, type OwnerLocalVerify } from '../trust/trust-recipe';
import { stripOwnerMadeState, carriesOwnerStamp, ownerStampChanged, withoutVerifyAndTrust } from '../trust/owner-made-state';
import { assertFingerprintUnchanged, ContactUpdateRefused, keepSamePerson } from './contact-identity';
import { isExactBlockUpdate } from '../contacts/block-exception';
import { answersBefore, beforeAdd, idFromKeys, personRowOf, spellingOf, whoAnswers, type PersonRow } from '../contacts/person-lookup';
import { collectLegacy, joinLegacy, removeAllOwnerDataPlaintext, type OwnerRowRules } from './owner-data-legacy';
import { SET_ASIDE_RULES, type SetAsideRow } from './owner-data-rows';
import { blockPatch } from '../contacts/metadata-patches';
import { AddBlockedError, AdmitBlockedError, BlockListUnreadableError, BlockNotListableError } from '../trust/block-list-error';
export { AddBlockedError, AdmitBlockedError, BlockListUnreadableError, BlockNotListableError };
import { admitContact } from '../trust/admit-contact';
import { newInstall } from './install';
import { DbUpgradeBlocked } from '../db-upgrade-blocked';
import { newGatePass } from '../crypto/gate-token';
// ★★ TRUSTED-DEFINITION CONSISTENCY (#158853): the §G sweep derives "trusted" from the ONE shared
// reveal predicate so sweep ≡ clamp ≡ disable ≡ reveal by construction (edgeTrusted is a pure fn —
// no browser coupling, safe to import here).
import { edgeTrusted } from '../trust/contact-edge';
import { nextCardVersion } from '../trust/card-version';
import { scrubAffirmWireMutual } from '../trust/affirm-wire-purge';
// piece-2 device-mailbox lifecycle: the card-borne receiver keypair (generated once at genesis,
// vault-persisted, secrets never leave the device). mailbox-keys is a leaf crypto util (like the
// fingerprint import above). device-mailbox is PURE helpers (no back-import of this file → no cycle);
// we take only its public-block builder (runtime) + its public-block type (erased).
import {
  generateMailboxKeypair,
  deriveDeviceMailboxKeypair,
  serializeMailboxKeypair,
  deserializeMailboxKeypair,
  toPublicKeys,
  toSecretKeys,
  type MailboxKeypair,
} from '../crypto/mailbox-keys';
import { deriveMailboxFp, type MailboxPublicKeys, type MailboxSecretKeys } from '../crypto/mailbox-envelope';
import { mailboxPublicOf, validateMailboxPublic, type DeviceMailboxPublic, type StoredMailbox } from './device-mailbox';
import { backupShardsProblem } from './backup-shards-shape';
import { equalBytes } from '@noble/curves/utils.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { RELAY_ENVELOPE_HOLD_MS } from '../relay/relay-hold';
import { parseInviteBook, type InviteBook } from '../invite/invite-book';
import type { InviteStore, MeetingRecord } from '../invite/mint-invite';
import { KEYS_KEPT_AFTER_END_MS, MAX_HELD_INVITES } from '../invite/mint-invite';
import { MIN_PASSPHRASE_LENGTH } from '../crypto/kdf';
import { KNOW_CHOICE_KEY, KNOW_ORIGIN_KEY, SHOWS_ME_KEY, readKnowChoice, readKnowOrigin, readVisibility, readsLegacyPrivate, applyVisibility, withStartChoice, withKnowOrigin, withAddOrigin } from '../contacts/contact-visibility';

const DB_NAME = 'svrnty';
// v4: device_mailbox store (piece-2). One record per identity (keyed by fingerprint), holding the
// vault-encrypted serialized mailbox keypair — the long-lived onion receive keys. Additive: a v3→v4
// upgrade only CREATES the new store (existing stores untouched), and a pre-feature identity lazily
// gets a mailbox on next unlock (ensureDeviceMailboxesOnUnlock).
// v5: mailbox_auth store. One record per identity (keyed by fingerprint): the mailbox AUTH ROOT of the current generation plus the generation
// and the counter, sealed at rest like device_mailbox. Additive: a v4→v5 upgrade only CREATES the new store (existing stores untouched). The root is written ONCE at
// mint (create-if-absent) and is read by nobody yet; it is excluded from every export, import, heal and restore (see mailbox-auth-store.test.ts).
const DB_VERSION = 5;

// ── Session key management (F1 fix: encrypt keys at rest in IndexedDB) ──
// The session key is a non-extractable CryptoKey held in memory.
// It's derived from the user's passphrase via PBKDF2 (600K iterations SHA-256).
// Lost on tab close/refresh — user must re-enter passphrase to unlock.

let _sessionKey: CryptoKey | null = null;
// enc-b HMAC subkeys: index = blinded-fp keyed-PRF; manifest = book-integrity MAC. Derived at
// initSessionKey (from the passphrase + salt-b), cleared on lock. Contact AES reuses _sessionKey.
let _contactKeys: ContactCryptoKeys | null = null;
// each owner's OWN index key (deriveOwnerIndexKey), derived from _contactKeys when first needed and cleared with it. Used only for an owner
// whose marker (index_v2:<owner>) is written; before that the owner's rows stay on the shared _contactKeys.indexKey (see indexKeyFor).
let _ownerIndexKeys = new Map<string, Promise<CryptoKey>>();
// each owner's Know session row-id key (deriveKnowRowIdKey), derived when first needed and cleared with the index keys.
let _knowRowIdKeys = new Map<string, Promise<CryptoKey>>();
// each owner's carrier tag key (deriveCarrierRowIdKey), the same way.
let _carrierRowIdKeys = new Map<string, Promise<CryptoKey>>();
// each owner's identity hold row-id key (deriveHoldRowIdKey), the same way.
let _holdRowIdKeys = new Map<string, Promise<CryptoKey>>();
// each owner's Gate waiting-document row-id key (deriveGateDocumentRowIdKey), the same way.
let _gateDocumentRowIdKeys = new Map<string, Promise<CryptoKey>>();

// ── the device's key epoch ─────────────────────────────────────────────────────────────────────────────────────────────────────
// The settings row `key_epoch` is read ONCE, at unlock, and kept exactly as read: null = the row is absent (epoch 0, every device today), an object = the row. Every write
// of this context to the svrnty database puts that row in its compare set (rwTx / sealedCommit), so a write sealed under keys that a re-key has since replaced can never
// commit. undefined = never read = locked: it is NEVER taken for "absent". Nothing in this file writes the row.
let _keyEpochRow = undefined as StoredRow | undefined;
const KEY_EPOCH_KEY = 'key_epoch';

/** The device's key_epoch row is present but is not exactly {key:'key_epoch', value: n}, n a safe integer >= 1. The unlock refuses; the message is the neutral lock-screen line. */
export class KeyEpochUnreadable extends Error {
  readonly code = 'key-epoch-unreadable' as const;
  constructor() { super(KEY_EPOCH_UNREADABLE_COPY); this.name = 'KeyEpochUnreadable'; }
}
/** The device's key epoch changed since this context unlocked, so this context's keys are stale. Nothing was written, and retrying in the same context cannot help. */
export class KeyEpochMoved extends Error {
  readonly code = 'key-epoch-moved' as const;
  constructor() { super('the device key epoch changed since this session unlocked; nothing was written'); this.name = 'KeyEpochMoved'; }
}

function parseKeyEpochRow(row: Record<string, unknown> | undefined | null): StoredRow {
  if (row === undefined || row === null) return null;
  const keys = Object.keys(row);
  const v = row.value;
  if (keys.length === 2 && row.key === KEY_EPOCH_KEY && typeof v === 'number' && Number.isSafeInteger(v) && v >= 1) return row as StoredRow;
  throw new KeyEpochUnreadable();
}

// ── the session snapshot ─────────────────────────────────────────────────────────────────────────────────────────────────────
// What one sealed operation is judged by. It is taken ONCE, at the start of the operation, in one synchronous step: the key it seals with, the salt the sealed record
// names, and the epoch row it will be compared under, all from the same unlock. The operation seals EVERY row of its commit with this snapshot and hands the same object
// to the write, so a payload sealed in one session can never be written under another. A lock, or a later unlock, REVOKES the snapshot it ends: a write that carries a
// revoked snapshot is refused as locked (a lock does not move the epoch, so the epoch compare alone would let it in). 'rekey' is the reason a re-key will give.
export interface SessionSnapshot {
  readonly key: CryptoKey;
  readonly salt: Uint8Array;
  readonly epochRow: StoredRow;
  revoked: false | 'lock' | 'rekey';
}
let _snapshot: SessionSnapshot | null = null;

/** The live snapshot of this context. Locked (no key, no epoch row read, or a revoked snapshot) THROWS: an epoch that was never read is never taken for "absent". */
function sealSnapshot(): SessionSnapshot {
  const snap = _snapshot;
  if (!snap || snap.revoked || _keyEpochRow === undefined || snap.epochRow !== _keyEpochRow) throw new Error('Session locked — call initSessionKey() first');
  return snap;
}

/** End the live snapshot: every operation that holds it is refused from now on. */
function revokeSnapshot(reason: 'lock' | 'rekey'): void {
  if (_snapshot && !_snapshot.revoked) _snapshot.revoked = reason;
}

/** A write may land only under a snapshot that is still live. None carried = locked, never "absent"; a lock = locked; a re-key = the epoch moved. */
function assertLive(snap: SessionSnapshot | undefined): asserts snap is SessionSnapshot {
  if (!snap) throw new Error('Session locked — a sealed write must carry the snapshot it was sealed under');
  if (snap.revoked === 'rekey') throw new KeyEpochMoved();
  if (snap.revoked) throw new Error('Session locked — the session this write was sealed in has ended; nothing was written');
}

/**
 * The epoch question a sealed commit asks, asked on its own and writing nothing: for a road that signs or sends before (or without) a sealed write. Locked or ended = refused
 * as locked; the epoch row on disk is no longer the one this session unlocked under (another tab re-keyed) = KeyEpochMoved.
 */
export async function assertKeysUnchanged(): Promise<void> {
  assertLive(_snapshot ?? undefined);
  const snap = sealSnapshot();
  const row = (await txGet<Record<string, unknown>>('settings', KEY_EPOCH_KEY)) ?? null;
  if (!sameStoredRow(row as StoredRow, snap.epochRow)) throw new KeyEpochMoved();
}

/** The compare-set entry for a snapshot's epoch. It carries the snapshot, so a commit that is handed only its compare set can still refuse a revoked one. */
export type EpochExpect = Expect & { readonly snap: SessionSnapshot };
function epochExpectOf(snap: SessionSnapshot): EpochExpect {
  return { store: 'settings', key: KEY_EPOCH_KEY, expected: snap.epochRow, snap };
}
function isEpochExpect(e: Expect): e is EpochExpect {
  return e.store === 'settings' && e.key === KEY_EPOCH_KEY && 'snap' in e;
}

// ── session-lock hooks (P1#1 cross-identity notes-leak fix, Flint co-verify #169668) ─────────
// Session-scoped keys held OUTSIDE this module — notably the notes store's passphrase-derived
// _notesKey — must be dropped whenever the session LOCKS or the active identity SWITCHES, else B
// inherits A's still-loaded key and reads A's plaintext notes. The holder REGISTERS inward
// (messaging → client-store) so identity-core never imports a feature module (that direction caused
// a tsc cycle). Fired from BOTH lockSession AND setActiveFingerprint — the latter is the TRUE
// universal switch chokepoint (menu-switch, restore, AND import-activation route through it;
// lockSession alone misses restore + import).
const _sessionLockHooks: Array<() => void> = [];
export function onSessionLock(fn: () => void): void {
  _sessionLockHooks.push(fn);
}
// Moved by EVERY lock and EVERY identity switch. An unlock/switch notice is stamped with it when it is fired and DROPPED if it has moved by the time the notice would be
// delivered: a notice that was already on its way when the owner changed must not load the owner who is no longer active.
let _notifyEpoch = 0;
function fireSessionLockHooks(): void {
  _notifyEpoch += 1;
  for (const h of _sessionLockHooks) {
    try { h(); } catch { /* a hook must never block the lock/switch */ }
  }
}

// The other half: told which owner is now active after an UNLOCK, or after an identity switch while the session is unlocked. The trust mirror registers here to load
// itself (nothing else loaded it, so every reader read "untrusted"). Same inward registration as onSessionLock, so this file imports no feature module.
// Fired AFTER the key is set and never awaited: a hook that throws, rejects or never answers can neither fail nor delay an unlock, and the hooks after it still run.
const _sessionUnlockHooks: Array<(owner: string | null) => unknown> = [];
export function onSessionUnlock(fn: (owner: string | null) => unknown): void {
  _sessionUnlockHooks.push(fn);
}
function fireSessionUnlockHooks(ownerFp?: string | null): void {
  const epoch = _notifyEpoch;
  void (async () => {
    let owner: string | null = ownerFp ?? null;
    if (owner === null) {
      try { owner = await getActiveFingerprint(); } catch { owner = null; }
    }
    // A lock or a switch came in while this notice was reading who is active: it is stale, and delivering it would load an owner who is no longer the active one.
    if (epoch !== _notifyEpoch || !_sessionKey) return;
    for (const h of _sessionUnlockHooks) {
      try {
        const r = h(owner);
        if (r && typeof (r as { then?: unknown }).then === 'function') (r as Promise<unknown>).then(undefined, () => { /* a rejecting hook is ignored */ });
      } catch { /* a hook must never block the unlock/switch */ }
    }
  })();
}

// The facts "trusted" is decided from live in three owner-sealed lists: the owner's grants, the passes held FROM people, the passes ISSUED to people. The in-memory mirror that
// answers "is this person trusted" (trust/effective-trust.ts) registers here and is told, with the owner, after a write to any of the three has COMMITTED (never for a refused or
// empty write). The holder registers inward so this file imports no feature module.
const _trustEvidenceHooks: Array<(ownerFingerprint: string) => void> = [];
export function onTrustEvidenceChange(fn: (ownerFingerprint: string) => void): void {
  _trustEvidenceHooks.push(fn);
}
export function fireTrustEvidenceChange(ownerFingerprint: string): void {
  for (const h of _trustEvidenceHooks) {
    try { h(ownerFingerprint); } catch { /* a hook must never fail a write that already committed */ }
  }
}
/** An update that tells the trust-evidence hooks AFTER a write decision has committed. A decision with no write commits nothing and fires nothing; a throw fires nothing. */
function notifyingUpdate<T>(ownerFingerprint: string, update: Update<T>): Update<T> {
  return async <R,>(decide: (held: SealedRead<T>) => Decision<T, R>): Promise<R> => {
    let wrote = false;
    const result = await update((held) => {
      const d = decide(held);
      wrote = 'write' in d; // the last attempt is the one that commits, so the last value is the right one
      return d;
    });
    if (wrote) fireTrustEvidenceChange(ownerFingerprint);
    return result;
  };
}

const PBKDF2_ITERATIONS = 600_000;
const ENC_VERSION = 1; // Encrypted record format version

interface EncryptedKeyRecord {
  fingerprint: string;
  enc_version: number;
  salt: string;    // base64, PBKDF2 salt
  iv: string;      // base64, AES-GCM nonce
  ciphertext: string; // base64, AES-GCM encrypted {privateKey, passphrase}
}

function toBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

function fromBase64(b64: string): Uint8Array {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

async function deriveSessionKey(passphrase: string, salt: Uint8Array): Promise<CryptoKey> {
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false, // non-extractable
    ['encrypt', 'decrypt']
  );
}

/**
 * enc-b HMAC-master salt = option (b), Flint-locked: SHA-256('svrnty/enc-b/hmac-master-salt/v1' ‖
 * key_encryption_salt). Distinct from key_encryption_salt (domain separation between the AES
 * _sessionKey and the HMAC-master), inherits its per-install randomness, no new stored state.
 */
async function deriveHmacMasterSalt(keSalt: Uint8Array): Promise<Uint8Array> {
  const label = new TextEncoder().encode('svrnty/enc-b/hmac-master-salt/v1');
  const preimage = new Uint8Array(label.length + keSalt.length);
  preimage.set(label, 0);
  preimage.set(keSalt, label.length);
  return new Uint8Array(await crypto.subtle.digest('SHA-256', preimage));
}

/**
 * Initialize the session key from a user passphrase.
 * Call once per session (on identity creation or unlock).
 * The derived CryptoKey is held in memory — lost on tab close.
 */
export async function initSessionKey(passphrase: string): Promise<void> {
  // First, before the key changes: the old verified set must never meet a new, unverified key.
  _unlockVerifiedOwners = new Set();
  _ownerIndexKeys = new Map();
  _knowRowIdKeys = new Map();
  _carrierRowIdKeys = new Map();
  _holdRowIdKeys = new Map();
  _gateDocumentRowIdKeys = new Map();
  // Check if we have an existing salt stored for this browser
  const setting = await txGet<{ key: string; value: string }>('settings', 'key_encryption_salt');
  // The device key epoch, read in the same step as the salt and BEFORE anything is written: a row that is not exactly what a re-key writes refuses the unlock (and leaves
  // this context locked), so the first-unlock salt below is never created on a device whose epoch row cannot be used.
  let epochRow: StoredRow;
  try {
    epochRow = parseKeyEpochRow(await txGet<Record<string, unknown>>('settings', KEY_EPOCH_KEY));
  } catch (e) {
    lockSession();
    console.error('[key-epoch] the device key_epoch row is not usable; the unlock was refused and nothing was changed');
    throw e;
  }
  let saltValue = setting?.value;
  if (!saltValue) {
    // First unlock on this device. Another tab can be here at the same moment, so the salt is written only if there is none, and the one used is the one the row holds afterwards:
    // every tab derives its key from the same salt.
    const fresh = toBase64(crypto.getRandomValues(new Uint8Array(32)));
    await txPutIfAbsent('settings', 'key_encryption_salt', { key: 'key_encryption_salt', value: fresh }, { plain: true });
    saltValue = (await txGet<{ key: string; value: string }>('settings', 'key_encryption_salt'))?.value;
  }
  if (!saltValue) {
    // Never derive a key from an empty salt.
    lockSession();
    throw new Error('The device salt could not be read back; the unlock was refused.');
  }
  const salt = fromBase64(saltValue);
  const derived = await deriveSessionKey(passphrase, salt);
  // One synchronous step: the snapshot this unlock replaces is revoked BEFORE the new one is published, and a context never holds keys without the epoch they were derived under.
  revokeSnapshot('lock');
  _sessionKey = derived;
  _keyEpochRow = epochRow;
  _snapshot = { key: derived, salt, epochRow, revoked: false };
  // enc-b: derive the two HMAC subkeys {index, manifest} from the passphrase via the salt-(b)
  // HMAC-master. Contact-record AES reuses _sessionKey (◆5701) — no separate AES key derived here.
  _contactKeys = await deriveContactCryptoKeys(passphrase, await deriveHmacMasterSalt(salt), PBKDF2_ITERATIONS);
  // Before any migration below: decides which owners those migrations may touch.
  _unlockVerifiedOwners = await ownersVerifiedBySession();
  // enc-b B5: on every unlock, heal any legacy plaintext-at-rest contacts to encrypted, then establish
  // (first run / post-upgrade) or verify the per-owner book manifest. Best-effort + resumable — it
  // never throws into the unlock path (a hiccup just leaves work for next unlock; a manifest MISMATCH
  // sets a corrupt flag for the recovery UI rather than raising).
  await migrateAndVerifyContactsOnUnlock();
  // move each verified owner's blinded indexes and pair-id rows to the owner's own index key (once; all or nothing per owner). After the heal
  // above (it reads decrypted fingerprints) and before the block repair below (which then writes under whichever key the marker names).
  await migrateIndexKeysOnUnlock();
  // piece-1 #111-legacy sweep (Archie do-no-harm #158835): clear open_visibility on every NON-trusted
  // contact so B1's `&& e.trusted` drop has zero transitional-reveal. Must run WITH the mask-drop. Best-effort.
  await migratePerContactPrivacyOnUnlock();
  // #593 affirm-wire removal: one-time idempotent PURGE of the device-held mutual-trust taint written by
  // the removed affirm-wire (mutual.{they_trust_me,reciprocal,last_affirm_at}). Best-effort, logged.
  await purgeAffirmWireMutualTaintOnUnlock();
  // enc-b Blocker-C (eager half): proactively heal plaintext-fallback identity-store records (keys/
  // pq_keys/vaults/shards) so never-read-post-unlock stragglers (esp. shards) don't sit plaintext.
  await eagerMigrateIdentityStoresOnUnlock();
  // Seal each verified holder's legacy plaintext held pieces (the shards other people entrusted to this device). Best-effort, never throws into unlock.
  await healHeldShardsOnUnlock();
  // piece-2: lazily ensure every identity has a device mailbox (heals pre-v4 identities). Best-effort,
  // never throws into unlock; regenerates only on genuine absence, never on a decrypt-fail (see fn).
  await ensureDeviceMailboxesOnUnlock();
  // Give an identity made before the seed release its mailbox auth root, once. Best-effort, never throws into unlock.
  await ensureMailboxAuthRootsOnUnlock();
  // Complete a Block whose record write did not finish, and latch every person the record or the removed list names that has no latch yet (a crash between a restore and its
  // rebuild leaves exactly that). Best-effort, never throws into unlock.
  await repairBlocksOnUnlock();
  // contacts-at-rest (#828): seal each verified owner's legacy Gate queue and issued-code bag before the first poll cycle,
  // deleting exactly that owner's clear-row slice in the same compare-and-commit. Best-effort per owner.
  await migrateAtRestStoresOnUnlock();
  // Last of all, once the key is set and every unlock step has run: tell the registered holders (the trust mirror) which owner is now active. Not awaited.
  fireSessionUnlockHooks();
  // The Know clearing pass for each verified owner, in the background (never in the awaited repair list: it may open every viewer row).
  for (const owner of _unlockVerifiedOwners) clearKnowViewerGoneSoon(owner);
}

/**
 * Owners whose existing encrypted records open under the current session key. initSessionKey doesn't validate the passphrase, so this
 * is what stands between a mistyped passphrase and a write: anything that heals plaintext or creates a record at unlock runs only for
 * these owners. An owner with no encrypted rows can't be verified and stays as it was; a key lost under a typo can't be recovered.
 */
let _unlockVerifiedOwners: Set<string> = new Set();
/** Did this session's unlock verify the owner (their encrypted records open under the key)? Read-only; the update carrier starts only for these. */
export function isOwnerVerifiedBySession(owner: string): boolean {
  return _sessionKey !== null && _unlockVerifiedOwners.has(owner);
}

const OWNER_KEY_STORES = ['keys', 'pq_keys', 'vaults', 'shards', 'device_mailbox', 'mailbox_auth'];
const MAX_CONTACT_SAMPLES = 3;

/** A recovery kit row (vault, own shards) in the owner-bound form: sealed with its store and its owner in the AAD. Only these two stores have it. Read here, written by a later release. */
function isOwnerBoundKit(store: string, record: unknown): record is { iv: string; ciphertext: string } {
  return (store === 'vaults' || store === 'shards') && (record as { enc_version?: unknown } | null | undefined)?.enc_version === OWNER_KIT_ENC_VERSION;
}

/** Open this owner's row in this key store, in whichever form it is sealed, and throw away what it holds. Throws the engine's own error, so a caller can tell "wrong key" from a fault. */
async function tryOwnerRow(store: string, owner: string, record: unknown, key: CryptoKey): Promise<void> {
  if (isOwnerBoundKit(store, record)) { await decryptOwnerKit(key, store as OwnerKitStore, owner, record); return; }
  const r = record as { iv: string; ciphertext: string };
  await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromBase64(r.iv) }, key, fromBase64(r.ciphertext));
}

/** Does this key open this owner's row in this key store, in whichever form it is sealed? Reads only; any failure is false. */
async function ownerRowOpens(store: string, owner: string, record: unknown, key: CryptoKey): Promise<boolean> {
  if (!isOwnerBoundKit(store, record)) return keyRecordOpens(record, key, ENC_VERSION);
  try { await decryptOwnerKit(key, store as OwnerKitStore, owner, record); return true; } catch { return false; }
}

/**
 * The ONE list of what can verify an owner under a passphrase: the owner's row in each key store, and up to MAX_CONTACT_SAMPLES sealed contact rows. Each entry says whether this version
 * can try it at all (a missing row, a legacy unencrypted one, or one in a form this version cannot open is not tryable: "nothing it can check") and whether it opens under `key`.
 * Reads are lazy and one entry at a time, so a caller that stops at the first row that opens reads no further. Reads only; a read error is thrown to the caller.
 * The unlock check and the question "why was a held piece refused?" both walk THIS list, so they cannot drift apart.
 */
function ownerVerifyChecks(owner: string, contactRows: Array<Record<string, unknown>>, key: CryptoKey): Array<{ tryable(): Promise<boolean>; opens(): Promise<boolean> }> {
  const sources: Array<{ tryable(): Promise<boolean>; opens(): Promise<boolean> }> = [];
  for (const store of OWNER_KEY_STORES) {
    // A root left by an interrupted restore binds the passphrase but cannot by itself verify an unlock.
    if (store === 'mailbox_auth') continue;
    let row: Promise<unknown> | null = null;
    const read = () => (row ??= txGet<unknown>(store, owner));
    sources.push({
      tryable: async () => {
        const r = (await read()) as { enc_version?: unknown; iv?: unknown; ciphertext?: unknown } | null | undefined;
        return !!r && (r.enc_version === ENC_VERSION || isOwnerBoundKit(store, r)) && typeof r.iv === 'string' && typeof r.ciphertext === 'string';
      },
      opens: async () => ownerRowOpens(store, owner, await read(), key),
    });
  }
  for (const rec of contactRows.filter((r) => r.enc_version && typeof r.ciphertext === 'string' && openedWithKey(r)).slice(0, MAX_CONTACT_SAMPLES)) {
    sources.push({
      tryable: async () => true,
      opens: async () => {
        try {
          await decryptContactIfNeeded(rec);
          return true;
        } catch {
          return false; /* wrong key for this row */
        }
      },
    });
  }
  return sources;
}

async function sessionVerifiesOwner(owner: string, contactRows: Array<Record<string, unknown>>): Promise<boolean> {
  const key = _sessionKey;
  if (!key) return false;
  for (const source of ownerVerifyChecks(owner, contactRows, key)) {
    // The walk holds ONE key. A yes counts only while that key is still the open one: a lock, or another unlock publishing its own key, in the middle of the walk would otherwise make this a yes for a key that is no longer open.
    if (await source.opens()) return _sessionKey === key;
  }
  return false;
}

/**
 * The unlock's own proof, asked again for ONE owner: an identity made, restored or imported after the unlock had no row to open then, so the unlock could not verify it.
 * True = a sealed KEY record of this owner opens under the open key, and the owner counts as verified from here on. Contact rows are not asked: one that was saved after a
 * mistyped passphrase is sealed under the typo and would prove it. Nothing else can make it true, and it writes nothing itself. A lock or another unlock in between: false, nobody is added. A read that fails throws.
 */
export async function proveOwnerInSession(owner: string): Promise<boolean> {
  if (isOwnerVerifiedBySession(owner)) return true;
  if (!isSessionUnlocked()) return false;
  const snap = sealSnapshot();
  if (!(await sessionVerifiesOwner(owner, []))) return false; // key records only
  try { assertLive(snap); } catch { return false; }
  _unlockVerifiedOwners.add(owner); // in the same step as the check above
  return true;
}

/** Reads only, and never throws into unlock: any failure means nobody is verified, so nothing is written. */
async function ownersVerifiedBySession(): Promise<Set<string>> {
  const verified = new Set<string>();
  try {
    const contacts = await txGetAll<Record<string, unknown>>('contacts');
    const owners = new Set<string>((await listIdentities()).map((i) => i.fingerprint));
    for (const c of contacts) if (typeof c?.owner_fingerprint === 'string') owners.add(c.owner_fingerprint);
    for (const owner of owners) {
      if (await sessionVerifiesOwner(owner, contacts.filter((c) => c?.owner_fingerprint === owner))) verified.add(owner);
    }
    const unverified = owners.size - verified.size;
    if (unverified > 0) console.info(`[enc-b] ${unverified} owner(s) could not be verified on this unlock; left as they were`);
  } catch {
    verified.clear();
  }
  return verified;
}

/**
 * WHY a held piece was refused, asked after HeldShardHolderNotOpen so the screen can say a true thing. Walks the SAME list as the unlock check (ownerVerifyChecks):
 *  - 'nothing-to-check': nothing in the list can be tried for this owner, so no passphrase can verify them on this device, whatever is typed;
 *  - 'a-record-opens': something in the list opens under the open session now (the unlock's own check had failed, e.g. a read fault, and a new try would verify them);
 *  - 'none-opens': tryable records exist and none opens (a typed mistake, or another identity's passphrase).
 * A read error is thrown (never turned into an answer). It adds nobody to the verified set and writes nothing: it only picks a line.
 */
export async function pieceRefusalCause(owner: string): Promise<'nothing-to-check' | 'a-record-opens' | 'none-opens'> {
  if (!_sessionKey) throw new HeldShardLocked();
  const rows = await txGetByIndex<Record<string, unknown>>('contacts', 'owner', owner);
  let tryable = 0;
  for (const source of ownerVerifyChecks(owner, rows, _sessionKey)) {
    if (!(await source.tryable())) continue;
    tryable += 1;
    if (await source.opens()) return 'a-record-opens';
  }
  return tryable === 0 ? 'nothing-to-check' : 'none-opens';
}

const _sessionStamps = new WeakMap<SessionSnapshot, object>();
/** A token for the session that is open now, or null when locked. Same token = same unlock: a lock or a later unlock gives another. It carries nothing of the session. */
export function openSessionStamp(): object | null {
  const snap = _snapshot;
  if (!_sessionKey || !snap || snap.revoked) return null;
  let stamp = _sessionStamps.get(snap);
  if (!stamp) { stamp = Object.freeze({}); _sessionStamps.set(snap, stamp); }
  return stamp;
}

/** Check if the session is unlocked (key available in memory). */
export function isSessionUnlocked(): boolean {
  return _sessionKey !== null;
}

/**
 * The carrier stores Linked may read, keyed by the owner they were built for. `not-expected` is the default: no carrier start has said the
 * reading exists, so the relink fact says nothing. `expected` with no stores for the asked owner means the reading cannot be done.
 */
export type LinkedCarrierStoresHolder =
  | { readonly state: 'not-expected' }
  | { readonly state: 'expected'; readonly owner: null }
  | { readonly state: 'expected'; readonly owner: string; readonly stores: SealedCarrierStores; readonly heldRowIds: (peer: string) => Promise<string[]> };

let _linkedCarrierStoresHolder: LinkedCarrierStoresHolder = { state: 'not-expected' };

/** Filled by the app's carrier start: first expected-empty, then with this owner's stores. Tests may return it to not-expected. */
export function setLinkedCarrierStoresHolder(holder: LinkedCarrierStoresHolder): void {
  if (holder.state === 'not-expected') {
    _linkedCarrierStoresHolder = { state: 'not-expected' };
  } else if (holder.owner === null) {
    _linkedCarrierStoresHolder = { state: 'expected', owner: null };
  } else {
    if (!holder.stores || typeof holder.heldRowIds !== 'function' || typeof holder.stores.store?.getRelink !== 'function' || typeof holder.stores.store?.getRow !== 'function') {
      throw new Error('linked carrier stores: a malformed store holder');
    }
    _linkedCarrierStoresHolder = { state: 'expected', owner: holder.owner, stores: holder.stores, heldRowIds: holder.heldRowIds };
  }
}

function linkedCarrierStoresFor(ownerFingerprint: string): { stores: SealedCarrierStores; heldRowIds: (peer: string) => Promise<string[]> } | null {
  const holder = _linkedCarrierStoresHolder;
  if (holder.state === 'not-expected') return null;
  if (holder.owner !== ownerFingerprint) throw new Error('linked carrier stores expected, but none are filled for this owner');
  return { stores: holder.stores, heldRowIds: holder.heldRowIds };
}

/** Lock the session — clear the key from memory. */
export function lockSession(): void {
  revokeSnapshot('lock'); // the same synchronous step as clearing the key: no operation that holds the snapshot can write after this
  _snapshot = null;
  _sessionKey = null;
  _keyEpochRow = undefined;
  _contactKeys = null;
  _ownerIndexKeys = new Map();
  _knowRowIdKeys = new Map();
  _carrierRowIdKeys = new Map();
  _holdRowIdKeys = new Map();
  _gateDocumentRowIdKeys = new Map();
  _unlockVerifiedOwners = new Set();
  _keyBindChecked = new Map();
  if (_linkedCarrierStoresHolder.state === 'expected') _linkedCarrierStoresHolder = { state: 'expected', owner: null }; // a lock empties it, but the expectation stands
  fireSessionLockHooks(); // P1#1: drop the notes-store key (+ any registered session-scoped key) on lock
}

async function encryptKeyData(data: { privateKey: string; passphrase: string }, snap: SessionSnapshot): Promise<Omit<EncryptedKeyRecord, 'fingerprint'>> {
  assertLive(snap); // the key AND the salt come from the snapshot: a lock or a later unlock cannot change either under a seal that is already running
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const plaintext = new TextEncoder().encode(JSON.stringify(data));
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, snap.key, plaintext)
  );
  return {
    enc_version: ENC_VERSION,
    salt: toBase64(snap.salt),
    iv: toBase64(iv),
    ciphertext: toBase64(ciphertext),
  };
}

/**
 * Thrown by decryptKeyData ONLY when the AES-GCM check on the key record rejects: the one place that knows the passphrase failed. It carries the same message text as before and is still an
 * Error, so no catcher on the text can behave differently; a screen recognises it by its code. A payload that opens but will not parse is NOT this error (a damaged record is not a wrong passphrase).
 */
export class KeyRecordWrongPassphrase extends Error {
  readonly code = 'key-record-wrong-passphrase';
  constructor() {
    super('Decryption failed — wrong passphrase');
    this.name = 'KeyRecordWrongPassphrase';
  }
}

async function decryptKeyData(record: EncryptedKeyRecord, key = _sessionKey): Promise<{ privateKey: string; passphrase: string }> {
  if (!key) throw new Error('Session locked — call initSessionKey() first');
  const iv = fromBase64(record.iv);
  const ciphertext = fromBase64(record.ciphertext);
  let decrypted: Uint8Array;
  try {
    decrypted = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ciphertext));
  } catch {
    throw new KeyRecordWrongPassphrase();
  }
  try {
    return JSON.parse(new TextDecoder().decode(decrypted));
  } catch {
    // It opened but will not parse: a damaged record, not a wrong passphrase. The text is the old one, the typed error is NOT used.
    throw new Error('Decryption failed — wrong passphrase');
  }
}

/**
 * Thrown when an owner-bound kit row doesn't open: the session's key is another passphrase's, the row was sealed for another identity or another store, or it is damaged. The row alone can't say
 * which, so this names no cause. Never read as "no kit", and never called a wrong passphrase.
 */
export class OwnerKitDoesNotOpen extends Error {
  readonly code = 'owner-kit-does-not-open';
  constructor(readonly store: OwnerKitStore) {
    super('This device\'s recovery record does not open for this identity.');
    this.name = 'OwnerKitDoesNotOpen';
  }
}

/** The contents of an owner-bound kit row. Nothing is written: the row stays as it is. A row that opens but won't parse is damaged: the parser's own error is never let out, because its text can quote the contents. */
async function openOwnerKit(store: OwnerKitStore, owner: string, record: { iv: string; ciphertext: string }): Promise<unknown> {
  if (!_sessionKey) throw new Error('Session locked — call initSessionKey() first');
  let body: string;
  try { body = await decryptOwnerKit(_sessionKey, store, owner, record); } catch { throw new OwnerKitDoesNotOpen(store); }
  try { return JSON.parse((JSON.parse(body) as { privateKey: string }).privateKey); } catch { throw new OwnerKitDoesNotOpen(store); }
}

interface IdentityRecord {
  fingerprint: string;
  data: any; // IdentityData
  created_at: string;
}

interface KeyRecord {
  fingerprint: string;
  privateKey: string;
  passphrase: string;
}

interface PQKeyRecord {
  fingerprint: string;
  bundle: any; // serialized PQ keypair bundle
}

interface VaultRecord {
  fingerprint: string;
  vault: any; // KeyVault
}

export interface ContactRecord {
  did?: string;
  current_fp?: string;
  id: string;
  fingerprint: string;
  name: string;
  email: string;
  public_key: string;
  // ── Post-quantum keys (0.12 pq-carry) ───────────────────────────────────────
  // Stored ONLY from a card whose signature verified against the fp-bound classical key
  // (fail-closed §4 branch 4). A card with no/invalid signature drops these (branches 2/3) —
  // an unauthenticated pq_kem is NEVER stored. Both are projected → TrustEdge.peer_pq_*.
  pq_sig_public_key?: string;   // ML-DSA base64
  pq_kem_public_key?: string;   // ML-KEM base64 — the HNDL-protected encryption key
  // ── delivery receipts (task #714 R2a): this contact's override of the global default, read AT SEND. Absent = follow the global. ──
  delivery_receipts?: 'on' | 'off';
  // ── piece-2 device-mailbox (onion seal-target) ──────────────────────────────
  // The peer's PUBLIC device-mailbox block (fp + x25519/ml-kem pubkeys, hex). Stored ONLY from a card
  // whose signature VERIFIED (classifyImportedCard branch 4) — a seal-target is as MITM-sensitive as
  // pq_kem, so a no/invalid-signature card drops it (emit under-reveals). Read via peerDeviceMailbox().
  // A block from an app that took it from its sealed row carries `sealed: true`; one without is kept and never sealed to.
  device_mailbox?: StoredMailbox;
  // ── #787 the contact's authority pin ────────────────────────────────────────────────────────────────────────────────
  // The 64-hex next_authority_commitment the contact's signed card carried at import. Stored ONLY from a card whose signature VERIFIED
  // (classifyImportedCard branch 4), and FIRST WRITE WINS: a later card with a different pin never replaces it (the import raises the loud
  // alarm instead). Nothing reads it yet: it is kept so a later relay move or key rotation can be checked against it.
  next_authority_commitment?: string;
  // ── the contact's beacon key (mutual-trust wire, DARK) ──────────────────────────────────────
  // The contact's beacon PUBLIC key and its generation, from a card whose signature VERIFIED (classifyImportedCard branch 4, which also checks the key and
  // the generation rules). Stored for every contact whatever their trust level: a stored key enables nothing by itself. A held key is never replaced at
  // intake (a newer generation waits for the release-first path); see beacon-contact-key.ts. Carried ONLY by the encrypted backup: it is on no contact-book
  // export allowlist, plain or sealed.
  beacon_public_key?: string;
  beacon_key_generation?: number;
  // The id of the identity whose SIGNED card the held key came from: the FULL id (64 lowercase hex) the card's keys hash to, written together with the key and only when it is the
  // id this row's own keys hash to (beacon-contact-key.ts). A key without it is not trusted to have come from that person's card. An untrusted plaintext backup never carries it.
  beacon_key_signer?: string;
  trust_level: string;
  added_at: string;
  metadata?: any;

  // ── 0.14 verify bookkeeping ──────────────────────────
  // epoch/version mirror the wire identity_epoch/revision a verified contact.update
  // carried (written by applyVerifiedContactUpdate). Peer-authored wire data — the
  // monotonic/replay floors read them; safe to carry.
  epoch?: number;
  version?: number;

  // ── LOCAL-ONLY decay clock (guardrail A) ────────────────────
  // last_interaction is DERIVED LOCALLY (the receiver's own witnessed-receipt: apply
  // sets it = now on a VerifiedContactUpdate). It is NEVER signed and MUST NEVER enter
  // an outbound payload to a peer or the relay — leaking it would turn a private decay
  // clock into a third-party activity oracle. Audited clean 2026-08-17: the only
  // peer/relay outbound (Ceremony.buildCardPackage) sends a closed
  // {fingerprint,display_name,public_key,email} from OWN identity; contact.update can't
  // carry it (not allowlisted); owner's-own vault/file export is own-data, not a peer
  // broadcast. Any NEW outbound path must exclude this field.
  last_interaction?: string;

  [key: string]: any;
}

// ── Social-recovery shard types (the "tear") ─────────────────────

/** Relay payload discriminator for a shard entrusted to a contact. Single
 *  source of truth shared by the give side (ShardGiveDialog) and the receive
 *  side (app/c/[code]) — a mismatch would misroute a shard into contact-import. */
export const SHARD_CUSTODY_TYPE = 'svrnty-shard-custody';
// A shard is one piece of an M-of-N Shamir split of the master secret
// (see lib/crypto/recovery.ts). Structurally mirrored here to keep
// client-store dependency-light (no crypto import).

/** One recipient a shard was given to. */
interface ShardCustody {
  contact_id: string;
  name: string;
  fingerprint: string;
}

/** A shard I hold for MY OWN identity, plus who (if anyone) I gave it to. */
interface StoredShard {
  index: number;
  data: string;                 // base64 shard bytes
  identity_fingerprint: string; // whose vault this reconstructs (mine)
  threshold: number;
  given_to?: ShardCustody;
  given_at?: string;
}

/** All shards for one of my identities. */
interface ShardsData {
  threshold: number;
  total: number;
  shards: StoredShard[];
}

/** A shard someone else entrusted to me (I am the custodian). What the store hands out; at rest it is a SealedHeldShardRow. */
interface HeldShardRecord {
  id: string;
  holder_fingerprint: string;   // me (the custodian)
  owner_fingerprint: string;    // whose recovery this shard belongs to
  owner_name: string;
  shard: any;                   // the raw Shard object from the giver
  threshold: number;
  total: number;
  received_at: string;
}

/**
 * A held piece AT REST. Only the row id and the holder stay plaintext (the id is the key; the holder feeds the 'holder' index and is this device's own identity,
 * already plaintext in `identities`). Everything else (who gave it, the raw Shamir share of their master secret, threshold, total, time) is sealed under the
 * session key, bound to (id, holder) in the held-piece AAD domain.
 */
interface SealedHeldShardRow {
  id: string;
  holder_fingerprint: string;
  enc_version: number;
  iv: string;
  ciphertext: string;
}

/** Keeping a piece needs the session: a locked device never writes one in plaintext. Nothing was written. */
export class HeldShardLocked extends Error {
  readonly code = 'held-shard-locked' as const;
  constructor() { super('Session locked — a held recovery piece is never stored unsealed; nothing was written'); this.name = 'HeldShardLocked'; }
}
/**
 * This session does not open the identity the piece would be kept for, so a row sealed now could never open for it. Nothing was written.
 * anyOpen = the session opens SOME identity on this device (the passphrase typed was another identity's), as opposed to none (a wrong passphrase).
 */
export class HeldShardHolderNotOpen extends Error {
  readonly code = 'held-shard-holder-not-open' as const;
  constructor(readonly anyOpen: boolean) { super('the open session does not verify the holder of this piece; nothing was written'); this.name = 'HeldShardHolderNotOpen'; }
}

function openDB(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);

    request.onupgradeneeded = (event) => {
      const db = (event.target as IDBOpenDBRequest).result;

      if (!db.objectStoreNames.contains('identities')) {
        db.createObjectStore('identities', { keyPath: 'fingerprint' });
      }
      if (!db.objectStoreNames.contains('keys')) {
        db.createObjectStore('keys', { keyPath: 'fingerprint' });
      }
      if (!db.objectStoreNames.contains('pq_keys')) {
        db.createObjectStore('pq_keys', { keyPath: 'fingerprint' });
      }
      if (!db.objectStoreNames.contains('vaults')) {
        db.createObjectStore('vaults', { keyPath: 'fingerprint' });
      }
      if (!db.objectStoreNames.contains('contacts')) {
        const contactStore = db.createObjectStore('contacts', { keyPath: 'id' });
        contactStore.createIndex('fingerprint', 'fingerprint', { unique: true });
        contactStore.createIndex('owner', 'owner_fingerprint', { unique: false });
      }
      if (!db.objectStoreNames.contains('settings')) {
        db.createObjectStore('settings', { keyPath: 'key' });
      }
      // v3: social-recovery shards. `shards` = MY vault's shards (one record per
      // identity, keyed by fingerprint) with per-shard give-custody. `held_shards`
      // = shards OTHERS entrusted to me (the receiving side of "the tear").
      if (!db.objectStoreNames.contains('shards')) {
        db.createObjectStore('shards', { keyPath: 'fingerprint' });
      }
      if (!db.objectStoreNames.contains('held_shards')) {
        const heldStore = db.createObjectStore('held_shards', { keyPath: 'id' });
        heldStore.createIndex('holder', 'holder_fingerprint', { unique: false });
      }
      // v4: device_mailbox — MY long-lived onion receive keypair (one per identity, keyed by
      // fingerprint). The serialized keypair is key material → encrypted at rest like the vault
      // (storeDeviceMailbox is Blocker-C fail-closed). Public keys + content-fp are published via the
      // SIGNED identity card, never a relay index (/mailbox/register stays unwired — blind-binding gate).
      if (!db.objectStoreNames.contains('device_mailbox')) {
        db.createObjectStore('device_mailbox', { keyPath: 'fingerprint' });
      }
      // v5: mailbox_auth — MY mailbox AUTH root (generation, counter, root), one record per identity keyed by fingerprint, sealed at rest like the vault.
      // NEVER carried by a backup or a vault export, never healed or regenerated on unlock: a root exists only if it was derived from the master secret.
      if (!db.objectStoreNames.contains('mailbox_auth')) {
        db.createObjectStore('mailbox_auth', { keyPath: 'fingerprint' });
      }
    };

    request.onsuccess = () => {
      const db = request.result;
      // If another tab opens a newer DB version, yield this connection so its
      // upgrade isn't blocked (paired with onblocked below).
      db.onversionchange = () => { db.close(); };
      resolve(db);
    };
    request.onerror = () => reject(request.error);
    // Without this, a version upgrade blocked by another open connection hangs
    // open() forever — freezing the app at its "RESOLVING…" loading state.
    // Settling the promise lets the caller degrade gracefully instead.
    request.onblocked = () => reject(new DbUpgradeBlocked());
  });
}

async function txGet<T>(storeName: string, key: string): Promise<T | null> {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, 'readonly');
    const store = tx.objectStore(storeName);
    const request = store.get(key);
    request.onsuccess = () => resolve(request.result ?? null);
    request.onerror = () => reject(request.error);
    tx.oncomplete = () => db.close();
  });
}

/**
 * The ONE place a readwrite transaction on the svrnty database is opened. `onDisk`: ask the browser to report "complete" only once the data is on disk (by default it may say so
 * earlier). For a write whose only other copy lies in ANOTHER store and is deleted right after: a power cut must not be able to take both. A browser without the setting ignores it.
 */
function rwTx(db: IDBDatabase, stores: string | string[], onDisk = false): IDBTransaction {
  return db.transaction(stores, 'readwrite', onDisk ? { durability: 'strict' } : undefined);
}

/** A write that opts out of the epoch compare (a deliberate, named exception), or one that carries the snapshot it was sealed under. There is no default. */
/** What a guarded write tells its transaction's abort handler: the epoch moved, or the write itself threw (a put that refuses its key or value throws synchronously, inside a request callback). */
type GuardState = { moved: boolean; thrown?: unknown };
type PlainOpt = { plain: true };
type SealedOpt = { snap: SessionSnapshot };
type WriteOpt = PlainOpt | SealedOpt;
const storesOf = (names: string[], opts: WriteOpt): string[] => ('plain' in opts ? [...new Set(names)] : [...new Set([...names, 'settings'])]);

/**
 * Inside a readwrite transaction that also spans `settings`: read the key_epoch row, compare it with the one this context holds, and run `write` only if they are the same.
 * A moved epoch aborts the transaction (state.moved tells the abort handler to reject with KeyEpochMoved). A write that opts out (`plain`) runs at once: only the
 * device salt, the identities, the active-identity pointer and a few plaintext flags and counters opt out. (Held pieces are sealed and carry the snapshot: they do not opt out.)
 */
function guarded(tx: IDBTransaction, opts: WriteOpt, state: GuardState, write: () => void): void {
  if ('plain' in opts) { write(); return; }
  assertLive(opts.snap);
  const want = opts.snap.epochRow;
  const req = tx.objectStore('settings').get(KEY_EPOCH_KEY);
  req.onsuccess = () => {
    if (!sameStoredRow((req.result ?? null) as StoredRow, want)) { state.moved = true; tx.abort(); return; }
    // A lock can land INSIDE this open transaction, after the early check above and before this callback: a revoked snapshot's write is never issued (a write already issued completes, as it always did).
    // The write runs in a callback, where a synchronous throw would abort the transaction and be lost: keep it, abort, and let the abort handler reject with it.
    try { assertLive(opts.snap); write(); } catch (e) { state.thrown = e; tx.abort(); }
  };
}

async function txPut<T>(storeName: string, value: T, opts: WriteOpt): Promise<void> {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const state: GuardState = { moved: false };
    try {
      const tx = rwTx(db, storesOf([storeName], opts));
      tx.oncomplete = () => { db.close(); resolve(); };
      tx.onabort = () => { db.close(); reject(state.moved ? new KeyEpochMoved() : state.thrown ?? tx.error ?? new Error('transaction aborted')); };
      tx.onerror = () => { db.close(); reject(tx.error); };
      guarded(tx, opts, state, () => { tx.objectStore(storeName).put(value); });
    } catch (e) { db.close(); reject(e); }
  });
}

/** Put `value` under `key` ONLY IF no row exists, in one readwrite transaction (no await between the get and the put). Returns whether it wrote. */
async function txPutIfAbsent(storeName: string, key: string, value: unknown, opts: WriteOpt): Promise<boolean> {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const state: GuardState = { moved: false };
    let wrote = false;
    try {
      const tx = rwTx(db, storesOf([storeName], opts));
      tx.oncomplete = () => { db.close(); resolve(wrote); };
      tx.onabort = () => { db.close(); reject(state.moved ? new KeyEpochMoved() : state.thrown ?? tx.error ?? new Error('transaction aborted')); };
      tx.onerror = () => { db.close(); reject(tx.error); };
      guarded(tx, opts, state, () => {
        const os = tx.objectStore(storeName);
        const existing = os.get(key);
        existing.onsuccess = () => {
          if (existing.result === undefined) {
            os.put(value);
            wrote = true;
          }
        };
      });
    } catch (e) { db.close(); reject(e); }
  });
}

/** Atomic create-if-absent: a single readwrite transaction whose `add` fails with ConstraintError if the key exists. Resolves 'exists' for that case
 * (never overwrites), rejects on any other failure. Two tabs racing to create the same record: exactly one 'added'. */
async function txAdd<T>(storeName: string, value: T, opts: WriteOpt): Promise<'added' | 'exists'> {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const state: GuardState = { moved: false };
    let exists = false;
    try {
      const tx = rwTx(db, storesOf([storeName], opts));
      tx.oncomplete = () => { db.close(); resolve(exists ? 'exists' : 'added'); };
      tx.onabort = () => { db.close(); reject(state.moved ? new KeyEpochMoved() : state.thrown ?? tx.error ?? new Error('transaction aborted')); };
      tx.onerror = () => { db.close(); reject(tx.error); };
      guarded(tx, opts, state, () => {
        const req = tx.objectStore(storeName).add(value);
        req.onerror = (ev) => {
          if (req.error && req.error.name === 'ConstraintError') { exists = true; ev.preventDefault(); ev.stopPropagation(); }
        };
      });
    } catch (e) { db.close(); reject(e); }
  });
}

async function txDelete(storeName: string, key: string, opts: WriteOpt): Promise<void> {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const state: GuardState = { moved: false };
    try {
      const tx = rwTx(db, storesOf([storeName], opts));
      tx.oncomplete = () => { db.close(); resolve(); };
      tx.onabort = () => { db.close(); reject(state.moved ? new KeyEpochMoved() : state.thrown ?? tx.error ?? new Error('transaction aborted')); };
      tx.onerror = () => { db.close(); reject(tx.error); };
      guarded(tx, opts, state, () => { tx.objectStore(storeName).delete(key); });
    } catch (e) { db.close(); reject(e); }
  });
}

async function txGetAll<T>(storeName: string): Promise<T[]> {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, 'readonly');
    const store = tx.objectStore(storeName);
    const request = store.getAll();
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
    tx.oncomplete = () => db.close();
  });
}

async function txGetByIndex<T>(storeName: string, indexName: string, key: string): Promise<T[]> {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, 'readonly');
    const store = tx.objectStore(storeName);
    const index = store.index(indexName);
    const request = index.getAll(key);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
    tx.oncomplete = () => db.close();
  });
}

// One operation of a multi-store atomic write (commitIfUnchanged / sealedCommit): put/delete across several stores in ONE IndexedDB transaction, so a
// contact record and its book-manifest commit together or not at all. FOOTGUN: an IDB txn auto-commits as soon as the microtask queue drains with no pending
// IDB request, so callers compute the manifest MAC and gather every entry BEFORE the commit; the commit body does synchronous puts/deletes only.
// (The unconditional multi-store writer is gone: its last caller, the manifest establish, is a compare-and-commit expecting no row.)
type TxOp = { store: string; value: unknown } | { store: string; delete: string };


// ── Identity operations ──────────────────────────────────────────

/**
 * `decided`: what the keys are made from, said by the two roads that know it (a sign-up; a restore in which the words opened the envelope).
 * Everybody else leaves it out, and the row that is here keeps its answer (keys-from.ts). The rule sits here, in the one transaction that reads
 * and writes the row, so no import road can get round it and no second tab gets in between.
 */
export async function storeIdentity(fingerprint: string, data: any, decided?: KeysFrom): Promise<void> {
  const db = await openDB();
  const isNew = await new Promise<boolean>((resolve, reject) => {
    let fresh = false;
    let thrown: unknown;
    try {
      const tx = rwTx(db, 'identities');
      tx.oncomplete = () => { db.close(); resolve(fresh); };
      // A request that fails ends up here too. Not in `onerror`: that comes first, when the transaction doesn't know its error yet.
      tx.onabort = () => { db.close(); reject(thrown ?? tx.error ?? new Error('transaction aborted')); };
      const store = tx.objectStore('identities');
      const read = store.get(fingerprint);
      read.onsuccess = () => {
        // A throw in here would only abort the transaction: keep it, so the caller hears the real reason.
        try {
          const here = read.result as IdentityRecord | undefined;
          fresh = here === undefined;
          store.put({
            fingerprint,
            data: withKeysFrom(data, here?.data, decided),
            // A record already here keeps its created_at when the data carries none, so writing the same identity again leaves the same row.
            created_at: data.created_at || here?.created_at || new Date().toISOString(),
          });
        } catch (e) { thrown = e; tx.abort(); }
      };
    } catch (e) { db.close(); reject(e); }
  });
  // S22: an identity first stored on this device while unlocked is BORN on its own index key: the same all-or-nothing move as at unlock, over
  // an owner that holds no rows yet (its key-set compare still aborts if any row appeared). Best effort and not counted; a miss is moved at the next unlock.
  if (isNew && _contactKeys) await migrateIndexKeysForOwner(fingerprint, { count: false }).catch(() => undefined);
}

/**
 * Raise only card_version on the stored identity, in ONE IndexedDB readwrite transaction. The row is read and written in that transaction,
 * so an email or any other identity field saved by another writer in between is never put back. Null = no readable stored identity.
 * The rule for the number (card-version.ts) lives here, in that one transaction, so every road that sends takes it and two tabs never get the same one.
 */
export async function bumpIdentityCardVersion(fingerprint: string, nowMs: number = Date.now()): Promise<IdentityRecord['data'] | null> {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    let updated: IdentityRecord['data'] | null = null;
    try {
      const tx = rwTx(db, 'identities');
      tx.oncomplete = () => { db.close(); resolve(updated); };
      tx.onabort = () => { db.close(); reject(tx.error ?? new Error('transaction aborted')); };
      tx.onerror = () => { db.close(); reject(tx.error); };
      const store = tx.objectStore('identities');
      const read = store.get(fingerprint);
      read.onsuccess = () => {
        const row = read.result as IdentityRecord | undefined;
        if (!row?.data?.identity?.fingerprint) return;
        const version = nextCardVersion(row.data.card_version, nowMs);
        updated = { ...row.data, card_version: version };
        store.put({ ...row, data: updated });
      };
    } catch (e) { db.close(); reject(e); }
  });
}

/** Is an identity made from its words here? A record that can't be read counts as one: then a file alone never decides against it. */
async function rowHereFromWords(fingerprint: string): Promise<boolean> {
  return txGet<IdentityRecord>('identities', fingerprint)
    .then((row) => Boolean(row) && (!row?.data?.identity?.fingerprint || madeFromWords(row.data)), () => true);
}

/**
 * For every road that takes in a file of an older kind (.svrnty v3 and v4, the plain formats), before its first write: an identity whose keys need the second secret comes back
 * from its words and a v5 file only. A mark in the file says so, or the row here, or a file-key row: only such an identity has one, also when its own row has lost the mark.
 * A read that fails throws: nobody can tell then, so the restore stops before its first write.
 */
export async function assertOlderFileFits(fingerprint: string, ...inFile: unknown[]): Promise<void> {
  const marked = (x: unknown): boolean => x !== null && typeof x === 'object' && marksSecret(x);
  if (inFile.some(marked)) throw new OlderFileForThisIdentity();
  const data = (await txGet<IdentityRecord>('identities', fingerprint))?.data;
  if (marked(data)) throw new OlderFileForThisIdentity();
  if (await txGet('settings', fileKeySettingKey(fingerprint))) throw new OlderFileForThisIdentity();
}

export async function loadIdentity(fingerprint: string): Promise<any | null> {
  const record = await txGet<IdentityRecord>('identities', fingerprint);
  const data = record?.data ?? null;
  // Guard against corrupt records missing required fields
  if (data && !data.identity?.fingerprint) return null;
  return data;
}

export async function getActiveFingerprint(): Promise<string | null> {
  const setting = await txGet<{ key: string; value: string }>('settings', 'active_fingerprint');
  return setting?.value ?? null;
}

export async function setActiveFingerprint(fingerprint: string): Promise<void> {
  // P1#1: EVERY identity switch routes through here (menu-switch, restore, import-activation) — drop the
  // prior identity's session-scoped keys (the notes-store _notesKey) FIRST so B never inherits A's loaded
  // key and reads A's plaintext. This is the TRUE switch chokepoint (lockSession alone misses restore + import).
  fireSessionLockHooks();
  const epoch = _notifyEpoch;
  await txPut('settings', { key: 'active_fingerprint', value: fingerprint }, { plain: true });
  // A switch while unlocked has no unlock of its own: the new owner's holders load now, but only if no later lock or switch came in while this one was writing.
  // Locked: nothing to load, the next unlock does it.
  if (_sessionKey && epoch === _notifyEpoch) fireSessionUnlockHooks(fingerprint);
}

// ── Piece-2 mutual-block: durable owner-local SUPPRESSION record (§F2/§F3, spec KB#92246) ──────────
// F's emit-side "whom I've gone private to" set {global, groups, persons(durable_id)} (suppression.ts).
// Encrypted at rest via the SAME AAD-bound contact-crypto path, domain-separated by a RESERVED id — so a
// suppression blob can't be transplanted onto a contact row or another owner (the GCM tag binds id+owner).
// Owner-local, NEVER on the wire (§C firewall). person entries are rotation-stable durable_ids → the set
// survives key-rotation / mailbox-rebuild / relay-transfer (it's F's vault data, not key-derived).
const SUPPRESSION_RECORD_ID = 'piece2:suppression'; // reserved AAD id (contacts use random UUIDs — never this)
function suppressionSettingKey(ownerFingerprint: string): string {
  return `suppression:${ownerFingerprint}`;
}

/**
 * Read F's durable suppression record. ★ FAIL-CLOSED (§F3): returns null on ANY doubt — session locked,
 * record ABSENT, decrypt/tag failure, or a malformed/legacy shape. The emit path treats null as SUPPRESS-ALL
 * (emit to no one) — we never un-suppress a survivor because the store couldn't be read. A genuinely
 * never-suppressed user is made discoverable by an EXPLICIT empty record (setSuppressionRecord, written at
 * unlock/genesis — emit-path integration), NOT by this returning an empty set on absence.
 */
export async function getSuppressionRecord(ownerFingerprint: string): Promise<SuppressionRecord | null> {
  if (!_sessionKey) return null; // locked ⇒ fail-closed
  try {
    const row = await txGet<{ key: string; value: { iv: string; ciphertext: string; enc_version?: number } }>(
      'settings', suppressionSettingKey(ownerFingerprint),
    );
    if (!row?.value) return null; // absent ⇒ fail-closed (the store can't tell never-had from lost)
    const rec = await decryptContactRecord<unknown>(_sessionKey, SUPPRESSION_RECORD_ID, ownerFingerprint, row.value);
    return isSuppressionRecord(rec) ? rec : null; // malformed ⇒ fail-closed
  } catch {
    return null; // decrypt/tag failure ⇒ fail-closed
  }
}

/** Persist F's suppression record, encrypted at rest (fail-closed: throws if locked — never write plaintext). */
export async function setSuppressionRecord(ownerFingerprint: string, rec: SuppressionRecord): Promise<void> {
  if (!_sessionKey) throw new Error('Session locked — refusing to store suppression record unencrypted (§C/enc-b fail-closed)');
  const snap = sealSnapshot();
  const payload = await encryptContactRecord(snap.key, SUPPRESSION_RECORD_ID, ownerFingerprint, rec);
  await txPut('settings', { key: suppressionSettingKey(ownerFingerprint), value: payload }, { snap });
}

// ── Restoring the owner's suppression: two more sealed records, and the export, restore, record-a-Remove and confirm entry points ──────────────────────
// The logic is in ../trust/suppression-restore.ts (pure, tested over in-memory ports); this is the storage under it. Two records, the same pattern as above (the `settings` store,
// encryptContactRecord under a reserved AAD id, the owner as authenticated data), both listed in OWNER_SEALED_SETTINGS:
//  - the REMOVED list: durable ids of contacts the owner removed. A Remove deletes the contact and its latch row keeps only a one-way pair id, so without this list nothing could rebuild a
//    latch after a restore. Only Removes recorded AFTER it exists are in it; an earlier one cannot be recovered.
//  - the PENDING marker: left by a restore onto a device with no suppression record when the backup said global off; the person's confirmation consumes it.
// A carried record is read ONLY from the passphrase-authenticated vault (importVaultContentsReport), never from a plaintext file, and exportAll never carries it.
// EVERY change to the suppression record or the removed list is ONE compare-and-swap (updateSealed): read the stored row, decide on it, and commit only if the row is still exactly what was
// read, else decide again. Never read-then-replace: a write that lands in between (a second tab, a Remove) would be overwritten by the stale result, and that loosens.
const REMOVED_RECORD_ID = 'piece2:removed'; // reserved AAD id
function removedSettingKey(ownerFingerprint: string): string {
  return `removed_contacts:${ownerFingerprint}`;
}
const SUPPRESSION_PENDING_RECORD_ID = 'piece2:suppression-pending'; // reserved AAD id
function suppressionPendingSettingKey(ownerFingerprint: string): string {
  return `suppression_pending:${ownerFingerprint}`;
}
const RESTORED_FROM_OLD_BACKUP_RECORD_ID = 'owner:restored-from-old-backup'; // reserved AAD id
function restoredFromOldBackupSettingKey(ownerFingerprint: string): string {
  return `restored_from_old_backup:${ownerFingerprint}`;
}
const OWED_UPDATES_RECORD_ID = 'owner:owed-updates'; // reserved AAD id. Owner-local retry state; never a contact row and never on the wire.
function owedUpdatesSettingKey(ownerFingerprint: string): string {
  return `owed_updates:${ownerFingerprint}`;
}

export type SealedRow = { key: string; value: { iv: string; ciphertext: string; enc_version?: number } };

/** A stored settings row as ok / absent / unreadable (locked, a decrypt or tag failure, or a shape its strict parser refuses). A row that cannot be read is never taken for "absent". */
async function decodeSealed<T>(row: SealedRow | null, ownerFingerprint: string, recordId: string, parse: (x: unknown) => T | null): Promise<SealedRead<T>> {
  if (!_sessionKey) return { state: 'unreadable' };
  try {
    if (!row?.value) return row ? { state: 'absent', emptied: true } : { state: 'absent' };
    const parsed = parse(await decryptContactRecord<unknown>(_sessionKey, recordId, ownerFingerprint, row.value));
    return parsed === null ? { state: 'unreadable' } : { state: 'ok', value: parsed };
  } catch {
    return { state: 'unreadable' };
  }
}

async function readSealed<T>(ownerFingerprint: string, settingKey: string, recordId: string, parse: (x: unknown) => T | null): Promise<SealedRead<T>> {
  try {
    return await decodeSealed(await txGet<SealedRow>('settings', settingKey), ownerFingerprint, recordId, parse);
  } catch {
    return { state: 'unreadable' };
  }
}

export const readRemovedList = (ownerFingerprint: string): Promise<SealedRead<string[]>> =>
  readSealed(ownerFingerprint, removedSettingKey(ownerFingerprint), REMOVED_RECORD_ID, parseRemovedList);
export const readPendingGlobalOff = (ownerFingerprint: string): Promise<SealedRead<PendingGlobalOff>> =>
  readSealed(ownerFingerprint, suppressionPendingSettingKey(ownerFingerprint), SUPPRESSION_PENDING_RECORD_ID, parsePendingGlobalOff);

// One seal function per record, each with its own direct call, so the sealed-record list test can see which reserved id every write uses.
async function sealSuppression(ownerFingerprint: string, rec: SuppressionRecord, snap: SessionSnapshot): Promise<unknown> {
  if (!_sessionKey) throw new Error('Session locked — refusing to store suppression record unencrypted (§C/enc-b fail-closed)');
  return encryptContactRecord(snap.key, SUPPRESSION_RECORD_ID, ownerFingerprint, rec);
}
async function sealRemoved(ownerFingerprint: string, list: string[], snap: SessionSnapshot): Promise<unknown> {
  if (!_sessionKey) throw new Error('Session locked — refusing to store the removed list unencrypted (fail-closed)');
  return encryptContactRecord(snap.key, REMOVED_RECORD_ID, ownerFingerprint, list);
}

export interface SealedRowDeps<T> {
  settingKey: string;
  readRow(): Promise<SealedRow | null>;
  openDb(): Promise<IDBDatabase>;
  decode(row: SealedRow | null): Promise<SealedRead<T>>;
  seal(value: T, snap: SessionSnapshot): Promise<unknown>;
  /** The snapshot this operation seals and commits under. REQUIRED: a caller cannot forget it. It is taken BEFORE the value is sealed, and the same object seals the value and fixes the epoch the commit compares. */
  snapshot(): SessionSnapshot;
  /** See rwTx: the commit counts only once it is on disk. */
  onDisk?: boolean;
}

/**
 * The storage under the atomic update (makeUpdate, in ../trust/suppression-restore.ts, is the loop): `read` returns the stored row as the token and its decoded state; `commit` seals the new
 * value and writes it only if the row is STILL exactly the token (commitIfUnchanged: the compare and the write are one transaction, the same commit the contact writes use). A row that could
 * not be read is never overwritten. The dependencies are injected so the glue can be tested against a fake database.
 */
export function sealedRowUpdate<T>(deps: SealedRowDeps<T>): Update<T> {
  return makeUpdate<T>({
    read: async () => {
      const row = await deps.readRow();
      return { token: row, held: await deps.decode(row) };
    },
    commit: async (token, value, includeBlockedContacts) => {
      const snap = deps.snapshot(); // ONE snapshot for the whole operation: BEFORE sealing, and the same object seals the value and fixes the epoch the commit compares
      if (includeBlockedContacts) {
        // Restore and genesis keep decodeSealed's legacy treatment of an empty value.
        // Block and Remove require the row itself to be absent before creating a list.
        if (token !== null) throw new BlockListUnreadableError();
        const prefix = suppressionSettingKey('');
        if (!isSuppressionRecord(value) || !deps.settingKey.startsWith(prefix)) throw new Error('Invalid block list creation');
        const owner = deps.settingKey.slice(prefix.length);
        // The manifest detects additions and deletions. Flag updates leave it unchanged,
        // so compare every raw row returned by the same read that supplied the flags.
        const key = contactManifestSettingKey(owner);
        const manifest: Expect = { store: 'settings', key, expected: await txGet<StoredRow>('settings', key) };
        const pins: Expect[] = [];
        const rows = await getAllContacts(owner, pins);
        const complete = await withFlaggedPeople(value, rows);
        const payload = await sealSuppression(owner, complete, snap);
        const checks: Expect[] = [
          { store: 'settings', key: deps.settingKey, expected: token as StoredRow },
          manifest,
          ...pins,
          epochExpectOf(snap),
        ];
        const put = { store: 'settings', value: { key: deps.settingKey, value: payload } };
        return sealedCommit(await deps.openDb(), checks, [put], deps.onDisk);
      }
      const payload = await deps.seal(value, snap);
      return sealedCommit(await deps.openDb(), [{ store: 'settings', key: deps.settingKey, expected: token as StoredRow }, epochExpectOf(snap)], [{ store: 'settings', value: { key: deps.settingKey, value: payload } }], deps.onDisk);
    },
  }, UPDATE_MAX_ATTEMPTS);
}

function updateSealed<T>(ownerFingerprint: string, settingKey: string, recordId: string, parse: (x: unknown) => T | null, seal: (value: T, snap: SessionSnapshot) => Promise<unknown>): Update<T> {
  return sealedRowUpdate<T>({
    settingKey,
    readRow: () => txGet<SealedRow>('settings', settingKey),
    openDb: openDB,
    decode: (row) => decodeSealed(row, ownerFingerprint, recordId, parse),
    seal,
    snapshot: sealSnapshot,
  });
}

/** Read the owner's owed contact-method update queue. Absent is the empty queue; an unreadable row stays distinct and is never read as owed work. */
export const readOwedUpdates = (ownerFingerprint: string): Promise<SealedRead<OwedUpdatesRow>> =>
  readSealed(ownerFingerprint, owedUpdatesSettingKey(ownerFingerprint), OWED_UPDATES_RECORD_ID, parseOwedUpdatesRow);

/** The one atomic update of the owed-updates queue: compare-and-swap, never read-then-replace. This ordinary mutation path never replaces unreadable bytes; only updateOwedUpdatesForSend may do that after the key/byte proof. */
export const updateOwedUpdates = (ownerFingerprint: string): Update<OwedUpdatesRow> => {
  const update = updateSealed<OwedUpdatesRow>(ownerFingerprint, owedUpdatesSettingKey(ownerFingerprint), OWED_UPDATES_RECORD_ID, parseOwedUpdatesRow, async (v, snap) => {
    if (!_sessionKey) throw new Error('Session locked — refusing to store owed updates unencrypted (fail-closed)');
    return encryptContactRecord(snap.key, OWED_UPDATES_RECORD_ID, ownerFingerprint, v);
  });
  return async <R,>(decide: (held: SealedRead<OwedUpdatesRow>) => Decision<OwedUpdatesRow, R>): Promise<R> =>
    update<R>((held) => {
      const decision = decide(held);
      if (held.state === 'unreadable' && 'write' in decision) throw new Error('Refusing to overwrite unreadable owed updates outside a new Send');
      if ('write' in decision && parseOwedUpdatesRow(decision.write) === null) throw new Error('Refusing to write an owed-updates row its reader would refuse');
      return decision;
    });
};

/** The per-row rules for setting an unreadable sealed row aside. One line per row that may do it; every other row is never overwritten unreadable. */
export const OWED_UPDATE_SET_ASIDE_RULES = [
  'owed-updates: only a new Send may set aside exact unreadable sealed bytes after the owner key is proven; Forget, Keep sending and Stop sending never do.',
] as const;

/** The owed row could not be judged well enough to replace it: locked, a session/key change during the read, no proven owner key, or no exact sealed bytes. */
export class OwedRowNotCheckable extends Error {
  readonly code = 'owed-row-not-checkable' as const;
  constructor() { super('The list of updates still to send could not be opened here. Nothing was queued.'); this.name = 'OwedRowNotCheckable'; }
}

function exactSealedBytes(row: SealedRow | null): boolean {
  return !!row?.value && typeof row.value.iv === 'string' && typeof row.value.ciphertext === 'string';
}

/** Where exact unreadable owed-row bytes are set aside before a new Send replaces them. The iv is unique for practical purposes and makes repeat replacement idempotent. */
function owedUpdatesAsideKey(ownerFingerprint: string, row: SealedRow): string {
  return `owed_updates_aside:${ownerFingerprint}:${row.value.iv}`;
}

function setAsideSealedRow(ownerFingerprint: string, row: SealedRow): TxOp {
  return { store: 'settings', value: { key: owedUpdatesAsideKey(ownerFingerprint, row), value: JSON.parse(JSON.stringify(row.value)) } };
}

/**
 * The ONE owed-row update a new Send uses. It differs from ordinary queue mutations in exactly one way: exact sealed bytes that were judged
 * unreadable under the proven owner key may be set aside and replaced. The judgement and the compare token belong to the same attempt; a lost
 * compare retries and judges the newer bytes. Ordinary forget/keep/stop mutations never use this function.
 */
export async function updateOwedUpdatesForSend<R>(ownerFingerprint: string, decide: (held: SealedRead<OwedUpdatesRow>) => Decision<OwedUpdatesRow, R>): Promise<R> {
  const key = owedUpdatesSettingKey(ownerFingerprint);
  for (let attempt = 1; attempt <= UPDATE_MAX_ATTEMPTS; attempt += 1) {
    let snap: SessionSnapshot;
    try {
      snap = sealSnapshot(); // BEFORE the read/decision/commit of this attempt: one session judges all three
    } catch {
      throw new OwedRowNotCheckable();
    }
    const decodeWithSnap = async (row: SealedRow | null): Promise<SealedRead<OwedUpdatesRow>> => {
      try {
        if (!row?.value) return row ? { state: 'absent', emptied: true } : { state: 'absent' };
        const parsed = parseOwedUpdatesRow(await decryptContactRecord<unknown>(snap.key, OWED_UPDATES_RECORD_ID, ownerFingerprint, row.value));
        return parsed === null ? { state: 'unreadable' } : { state: 'ok', value: parsed };
      } catch {
        return { state: 'unreadable' };
      }
    };
    let row: SealedRow | null;
    try {
      row = await txGet<SealedRow>('settings', key);
    } catch {
      throw new OwedRowNotCheckable();
    }
    const held = await decodeWithSnap(row);
    if (held.state === 'unreadable') {
      if (!exactSealedBytes(row)) throw new OwedRowNotCheckable();
      if (!(await provenOwnerKeyOpens(ownerFingerprint))) throw new OwedRowNotCheckable();
      if (!_sessionKey || snap.revoked !== false) throw new OwedRowNotCheckable();
      // Decode the exact bytes again only after the owner key has been proven. They must still be bytes that do not open.
      const judged = await decodeWithSnap(row);
      if (judged.state !== 'unreadable' || snap.revoked !== false) throw new OwedRowNotCheckable();
    }
    const decision = decide(held);
    if (!('write' in decision)) return decision.result;
    if (parseOwedUpdatesRow(decision.write) === null) throw new Error('Refusing to write an owed-updates row its reader would refuse');
    const payload = await encryptContactRecord(snap.key, OWED_UPDATES_RECORD_ID, ownerFingerprint, decision.write);
    const expects: Expect[] = [{ store: 'settings', key, expected: row as StoredRow }, epochExpectOf(snap)];
    const put = { store: 'settings', value: { key, value: payload } } as TxOp;
    // The exact unreadable bytes are set aside first in the same commit; the replacement lands only if the row is still those bytes.
    const ops: TxOp[] = held.state === 'unreadable' && row !== null ? [setAsideSealedRow(ownerFingerprint, row), { store: 'settings', delete: key }, put] : [put];
    if (await sealedCommit(await openDB(), expects, ops)) return decision.result;
  }
  throw new Error('The owed updates changed too often while a send was being queued; nothing was written');
}

/**
 * Rows for taking one person out of the owed-updates queue, built to join the SAME compare-and-commit as a Block or Remove.
 * An unreadable queue row is pinned but never overwritten here (only a new Send may replace it); absent/no-entry writes nothing but is still pinned.
 */
export async function owedPersonLeaveRows(ownerFingerprint: string, peer: string, snap: SessionSnapshot): Promise<ContactWriteExtra> {
  const person = canonicalPersonId(peer);
  if (!person) return { expects: [], ops: [] };
  const key = owedUpdatesSettingKey(ownerFingerprint);
  const row = (await txGet<SealedRow>('settings', key)) ?? null;
  const expects: Expect[] = [{ store: 'settings', key, expected: row as StoredRow }];
  const held = await decodeSealed(row, ownerFingerprint, OWED_UPDATES_RECORD_ID, parseOwedUpdatesRow);
  if (held.state !== 'ok' || !held.value.people.some((p) => p.person === person)) return { expects, ops: [] };
  const next = removeOwedPeople(held.value, [person]);
  const payload = await encryptContactRecord(snap.key, OWED_UPDATES_RECORD_ID, ownerFingerprint, next);
  return { expects, ops: [{ store: 'settings', value: { key, value: payload } }] };
}

async function writePendingGlobalOff(ownerFingerprint: string, marker: PendingGlobalOff): Promise<void> {
  if (!_sessionKey) throw new Error('Session locked — refusing to store the restore marker unencrypted (fail-closed)');
  const snap = sealSnapshot();
  const payload = await encryptContactRecord(snap.key, SUPPRESSION_PENDING_RECORD_ID, ownerFingerprint, marker);
  await txPut('settings', { key: suppressionPendingSettingKey(ownerFingerprint), value: payload }, { snap });
}

async function clearPendingGlobalOff(ownerFingerprint: string): Promise<void> {
  await txDelete('settings', suppressionPendingSettingKey(ownerFingerprint), { snap: sealSnapshot() });
}

// ── The "restored from an older backup" marker (restored-from-old-backup.ts has the rules) ─────────────────────────────────────────────────────────
// ONE sealed owner row. Written by the restore of an older-format file and by nothing else; cleared by the finished export of the new backup and by nothing else.
// exportAll and the vault payload never carry it.
export const readRestoredFromOldBackup = (ownerFingerprint: string): Promise<SealedRead<RestoredFromOldBackup>> =>
  readSealed(ownerFingerprint, restoredFromOldBackupSettingKey(ownerFingerprint), RESTORED_FROM_OLD_BACKUP_RECORD_ID, parseRestoredFromOldBackup);

export async function writeRestoredFromOldBackup(ownerFingerprint: string, marker: RestoredFromOldBackup): Promise<void> {
  if (!_sessionKey) throw new Error('Session locked — refusing to store the restored-from-older-backup marker unencrypted (fail-closed)');
  const snap = sealSnapshot();
  const payload = await encryptContactRecord(snap.key, RESTORED_FROM_OLD_BACKUP_RECORD_ID, ownerFingerprint, marker);
  await txPut('settings', { key: restoredFromOldBackupSettingKey(ownerFingerprint), value: payload }, { snap });
}

export async function clearRestoredFromOldBackup(ownerFingerprint: string): Promise<void> {
  await txDelete('settings', restoredFromOldBackupSettingKey(ownerFingerprint), { snap: sealSnapshot() });
}

/**
 * The ONE atomic update of the owner's suppression record. The restore and the Block / Unblock actions all change the record through it, never by read-then-replace: a write that lands
 * between a read and a commit (a second tab, a restore) is kept, because the commit only happens if the record is still what was read.
 */
export const updateSuppressionRecord = (ownerFingerprint: string): Update<SuppressionRecord> =>
  updateSealed<SuppressionRecord>(ownerFingerprint, suppressionSettingKey(ownerFingerprint), SUPPRESSION_RECORD_ID, (x) => (isSuppressionRecord(x) ? x : null), (v, snap) => sealSuppression(ownerFingerprint, v, snap));

function createRestorePorts(ownerFingerprint: string): RestorePorts {
  return {
    updateSuppression: updateSuppressionRecord(ownerFingerprint),
    updateRemoved: updateSealed<string[]>(ownerFingerprint, removedSettingKey(ownerFingerprint), REMOVED_RECORD_ID, parseRemovedList, (v, snap) => sealRemoved(ownerFingerprint, v, snap)),
    readPending: () => readPendingGlobalOff(ownerFingerprint),
    writePending: (marker) => writePendingGlobalOff(ownerFingerprint, marker),
    clearPending: () => clearPendingGlobalOff(ownerFingerprint),
  };
}

/**
 * The export side, for the SEALED vault only (VaultExportDialog). All or nothing: an unreadable record or an unreadable removed list is not carried (undefined), and so is anything the strict
 * parser would refuse. exportAll never calls this: the plaintext export must not be able to carry a list of people someone removed.
 */
export async function exportSuppressionCarry(ownerFingerprint: string): Promise<CarriedSuppression | undefined> {
  return suppressionToCarry(await getSuppressionRecord(ownerFingerprint), await readRemovedList(ownerFingerprint));
}

/**
 * Whether the sealed vault will carry the owner's blocks, for the export screen to say so BEFORE the file is saved. Unlike exportSuppressionCarry it tells "nothing to carry" (never blocked or removed
 * anyone) from "left out" (an unreadable record or list, a list over the cap): only the second needs a notice. A locked session reads as unreadable, so it is left out.
 */
export async function readSuppressionCarryStatus(ownerFingerprint: string): Promise<CarryStatus> {
  const record = await readSealed<SuppressionRecord>(ownerFingerprint, suppressionSettingKey(ownerFingerprint), SUPPRESSION_RECORD_ID, (x) => (isSuppressionRecord(x) ? x : null));
  return suppressionCarryStatus(record, await readRemovedList(ownerFingerprint));
}

/**
 * How many entries in the owner's block list the sealed vault sets aside (an old entry that is not a person id) that match NO contact in the same backup, for the export screen to say so BEFORE the
 * file is saved. The rows are the ones exportAll puts in the backup (getAllContacts) that the restore will accept, and the count is the carry's own splitter (suppression-carry.ts), so the notice and the file cannot disagree. An
 * unreadable record counts 0 here: that case is the left-out notice's (readSuppressionCarryStatus), not this one's.
 */
export async function readRefusedBlockCount(ownerFingerprint: string): Promise<number> {
  const record = await readSealed<SuppressionRecord>(ownerFingerprint, suppressionSettingKey(ownerFingerprint), SUPPRESSION_RECORD_ID, (x) => (isSuppressionRecord(x) ? x : null));
  if (record.state !== 'ok') return 0;
  const rows = await getAllContacts(ownerFingerprint);
  // Only a row the RESTORE will accept covers an entry: addContact refuses a keyed row whose fingerprint does not bind to its key (the same call as there), and a keyless row loses its fingerprint. A row
  // that would not come back leaves its person unblocked on the new device, so its entry is counted like one with no row.
  const covering: string[] = [];
  for (const c of rows) {
    const pk = (c.public_key || '').trim();
    let covers = false;
    try { covers = pk !== '' && await fingerprintMatchesKey(c.fingerprint, pk, { kem_public_key: c.pq_kem_public_key, sig_public_key: c.pq_sig_public_key }); } catch { covers = false; } // a check that throws is "does not cover", never "covers"
    if (covers) covering.push(c.fingerprint);
  }
  return refusedPersonsWithoutRow(record.value, covering);
}

/**
 * The restore side: apply what the passphrase-authenticated vault carried (anything: it is parsed strictly). Best-effort, because a failure leaves the device as dark as it was, which is the safe
 * state, and a restore must not fail over it. Null means it threw.
 */
export async function restoreCarriedSuppression(ownerFingerprint: string, carried: unknown, backupAt: unknown): Promise<RestoreReport | null> {
  try {
    return await restoreSuppression(carried, { backupAt, restoredAt: new Date().toISOString() }, createRestorePorts(ownerFingerprint));
  } catch (e) {
    console.warn('[restore] suppression record not applied (the device stays private)', e);
    return null;
  }
}

/**
 * Record one Remove. It THROWS when it cannot be recorded (an unreadable list, a full list, a malformed id), so the caller's Remove fails and writes no latch: a Remove that leaves no durable id is
 * the loss this list exists to stop. NOT CALLED YET: no Remove path reaches the beacon latch today, so whoever wires one must call this FIRST, before the latch write.
 */
export async function recordRemovedContact(ownerFingerprint: string, durableId: string): Promise<void> {
  const refusal = removalRefusal(await recordRemoval(createRestorePorts(ownerFingerprint).updateRemoved, durableId));
  if (refusal !== null) throw new Error(refusal);
}

/** Take one id off the removed list. Its one caller is the owner's own private "Keep them" button in the contact book (ContactManagement.keepRemovedPerson; see readd-removed.ts); never an import, a restore, a sync, the manual add form or addContact. */
export function dropRemovedForOwner(ownerFingerprint: string, durableId: string): Promise<RemovedDrop> {
  return dropRemoved(createRestorePorts(ownerFingerprint).updateRemoved, durableId.trim().toLowerCase());
}

// ── Block and Remove set the beacon latch; the suppression record and the latches are repaired at unlock and before every export ─────────────────────────────────
// DARK: nothing here sends a request. `blockLatchPortsFor` is the ONE place a screen gets the latch from. It writes the same LOCAL latch createBeaconWire writes while the wire is OFF
// (beacon-wire.ts, removeAtTap). When the beacon client gets its first importer, THIS is what moves to wire.client.removeAtTap (a go-live gate), so Block and Remove also withdraw.

/**
 * The LAST step of a Block or Remove: the person's outbound pass AND the owner's sealed grant of trust are both taken away. Each is attempted whatever the other did, so one storage fault
 * never leaves the other behind; a failure of either is reported (the Block or Remove is then told it did not finish, and the unlock sweeps complete both). The grant has to go with the
 * ending: a latch can be cleared later, and a grant left behind would then make the person read trusted again without anyone deciding.
 */
async function dropPersonsPassAndTrust(ownerFingerprint: string, durableId: string): Promise<void> {
  let failure: unknown;
  try { await deleteOutboundGatePass(ownerFingerprint, durableId); } catch (e) { failure = e; }
  try { await revokeTrust(ownerFingerprint, durableId); } catch (e) { failure = failure ?? e; }
  if (failure !== undefined) throw failure;
}

/** What a Block / Remove screen needs: the pair id of a contact (the unlocked session), this owner's latch, and the drop of that person's outbound pass and sealed grant of trust (the LAST step of a Block or Remove). */
export function blockLatchPortsFor(ownerFingerprint: string): { pairIdFor: (durableId: string) => Promise<string>; latch: LatchPort; dropOutbound: (durableId: string) => Promise<void> } {
  const view = indexViewFor(ownerFingerprint); // the pair id and the latch rows of one Block / Remove are under ONE pinned key
  return { pairIdFor: view.pairIdFor, latch: createBeaconPorts(ownerFingerprint, view).latch, dropOutbound: (durableId) => dropPersonsPassAndTrust(ownerFingerprint, durableId) };
}

/**
 * Is this person LATCHED right now? The LIVE beacon latch, ANY kind (removed or frozen): block is a vanish however the latch got there, so a send to a latched person is refused. The send
 * planner asks this at SEND time. An unreadable latch or pair id THROWS (the planner turns a throw into "unknown", which holds the message); a peer that is not a canonical durable id
 * is refused and never looked up loosely.
 */
export async function isPeerLatched(
  ownerFingerprint: string,
  peer: string,
  ports: { pairIdFor: (durableId: string) => Promise<string>; kindOf: (pairId: string, source: 'local') => Promise<unknown> } = latchReadPorts(ownerFingerprint),
): Promise<boolean> {
  if (typeof peer !== 'string' || !CANONICAL_PEER_ID.test(peer)) throw new Error('not a canonical person id; the latch is not looked up loosely');
  return (await ports.kindOf(await ports.pairIdFor(peer), 'local')) !== null;
}

/**
 * Is this person latched on EITHER side right now: my own Block or Remove (local), or a row saying they removed me (remote), any kind? This is what "trusted" asks: a bond one side has
 * ended is not mutual. It reads only rows already on THIS device (never a request to the other side), and a Block on the other side writes no row here, so it cannot become a tell for one.
 * isPeerLatched above stays local-only: it is the send gate. Same refusals: a peer that is not a canonical durable id is refused; an unreadable latch or pair id THROWS.
 */
export async function isPeerLatchedAnySource(
  ownerFingerprint: string,
  peer: string,
  ports: { pairIdFor: (durableId: string) => Promise<string>; exactKindOf: (pairId: string, source: 'local' | 'remote') => Promise<unknown> } = latchReadPorts(ownerFingerprint),
  unlocked: () => boolean = isSessionUnlocked,
): Promise<boolean> {
  if (typeof peer !== 'string' || !CANONICAL_PEER_ID.test(peer)) throw new Error('not a canonical person id; the latch is not looked up loosely');
  // Each side is read EXACTLY: a row that doesn't open is 'unreadable' and throws, a failed store read throws. The send gate (isPeerLatched) reads
  // loosely instead, where 'removed' is the safe answer to a doubt; here a doubt must not pass for a latch, or Know forgets a person on one bad read.
  // One certain latch settles it: a side that didn't open can't make a latched person less latched. Only with no certain side does a row
  // that didn't open throw, and then the session is asked first: a locked session opens nothing, so that is the lock, not this row.
  const pairId = await ports.pairIdFor(peer);
  let latched = false;
  let unreadable = false;
  for (const source of ['local', 'remote'] as const) {
    const kind = await ports.exactKindOf(pairId, source);
    if (kind === 'unreadable') unreadable = true;
    else if (kind !== null) latched = true;
  }
  if (!latched && unreadable) {
    if (!unlocked()) throw new AtRestLockedError('latch');
    throw new LatchUnreadableError();
  }
  return latched;
}

/** Each contact's durable id and whether it is BLOCKED, by the same rule admitContact applies everywhere else (the blocked flag, top level or in metadata). */
async function blockedContactsOf(ownerFingerprint: string): Promise<Array<{ durableId: string; blocked: boolean }>> {
  const rows = await getAllContacts(ownerFingerprint);
  // blocked per PERSON: a twin row of a blocked person reads blocked too (isBlockedPerson), so the repair never treats them as open.
  const blockedOf = blockedPersonIndex(rows);
  return rows.map((c) => ({ durableId: String((c as { fingerprint?: unknown }).fingerprint ?? ''), blocked: blockedOf(c) }));
}

/**
 * Forward repair: a contact whose blocked flag is set but who is not in the suppression record is added to it (atomic, adds only, never writes an unreadable or absent record).
 * Runs at unlock and BEFORE every sealed export; 'error' means the repair write itself failed, and the export must REFUSE.
 */
export async function repairSuppressionRecord(ownerFingerprint: string): Promise<RepairOutcome> {
  return (await repairBlockedButUnsuppressed({ contacts: () => blockedContactsOf(ownerFingerprint), updateSuppression: updateSuppressionRecord(ownerFingerprint) })).outcome;
}

/** The export's gate: the forward repair, and the export REFUSES (throws) when the repair write itself failed. An unreadable or absent record is not a refusal here (the left-out notice covers it). */
export async function repairSuppressionOrRefuse(ownerFingerprint: string): Promise<void> {
  if ((await repairSuppressionRecord(ownerFingerprint)) === 'error') throw new BlocksIncompleteError();
}

/** Reverse pass: every person in the suppression record and every removed id that has no latch gets one (tighten only). Counts only. */
export async function relatchBlocksForOwner(ownerFingerprint: string): ReturnType<typeof relatchFromRecord> {
  const { pairIdFor, latch } = blockLatchPortsFor(ownerFingerprint);
  return relatchFromRecord({
    // Same three-way read as the export's status look: an ABSENT record is no persons (nothing to latch), an UNREADABLE one is null (partial), never confused.
    readPersons: async () => {
      const r = await readSealed<SuppressionRecord>(ownerFingerprint, suppressionSettingKey(ownerFingerprint), SUPPRESSION_RECORD_ID, (x) => (isSuppressionRecord(x) ? x : null));
      return r.state === 'ok' ? [...r.value.persons] : r.state === 'absent' ? [] : null;
    },
    readRemoved: async () => {
      const r = await readRemovedList(ownerFingerprint);
      return r.state === 'ok' ? r.value : r.state === 'absent' ? [] : null;
    },
    readBookIds: async () => (await getAllContacts(ownerFingerprint)).map((x) => String((x as { fingerprint?: unknown }).fingerprint ?? '')).filter(Boolean),
    pairIdFor,
    latch,
  });
}

/**
 * Finish invite-code releases whose durable intent is already in the Block/Remove records. This is the row-local repair path:
 * a corrupt issued-code row never stops the Remove or Block itself, and the release is retried here once that row opens again.
 * Counts only, never an id.
 */
async function releaseLatchedJoinersForOwner(ownerFingerprint: string): Promise<{ outcome: 'nothing-to-do' | 'released' | 'partial' | 'unreadable'; released: number; failed: number }> {
  const record = await readSealed<SuppressionRecord>(ownerFingerprint, suppressionSettingKey(ownerFingerprint), SUPPRESSION_RECORD_ID, (x) => (isSuppressionRecord(x) ? x : null)).catch(() => ({ state: 'unreadable' }) as SealedRead<SuppressionRecord>);
  const removed = await readRemovedList(ownerFingerprint).catch(() => ({ state: 'unreadable' }) as SealedRead<string[]>);
  const rows = await getAllContacts(ownerFingerprint).catch(() => null);
  const book = rows?.map((x) => String((x as { fingerprint?: unknown }).fingerprint ?? '')).filter(Boolean) ?? null;
  if (record.state === 'unreadable' && removed.state === 'unreadable') return { outcome: 'unreadable', released: 0, failed: 0 };
  let failed = (record.state === 'unreadable' || removed.state === 'unreadable' || book === null ? 1 : 0);
  // A blocked contact is itself durable evidence of the owner's intent. On a tree where the genesis empty suppression record was never written,
  // the record can be absent while the flag is in place; the release must still retry from the flag, exactly as the forward block repair keys on it.
  const blocked = rows ? blockedPersonIndex(rows) : () => false;
  const blockedIds = rows?.filter((c) => blocked(c)).map((x) => String((x as { fingerprint?: unknown }).fingerprint ?? '')).filter(Boolean) ?? [];
  const targets = latchTargets({
    persons: [...(record.state === 'ok' ? [...record.value.persons] : []), ...blockedIds],
    // Same rule as the re-latch: when the book cannot be read, a re-added contact must not be stripped by the append-only removed list.
    removed: book === null ? [] : removed.state === 'ok' ? removed.value : [],
    bookIds: book ?? [],
  }).ids;
  const onList = new Set([...(record.state === 'ok' ? [...record.value.persons] : []), ...blockedIds].map((id) => canonicalPersonId(id) ?? id));
  let released = 0;
  for (const id of targets) {
    try {
      released += await releaseAcceptedJoiner(ownerFingerprint, id, onList.has(canonicalPersonId(id) ?? id));
    } catch {
      failed += 1;
    }
  }
  if (failed > 0) return { outcome: 'partial', released, failed };
  return { outcome: released > 0 ? 'released' : 'nothing-to-do', released, failed: 0 };
}

/** At unlock, for every owner this session verifies: the forward repair, then the reverse pass. Best effort, never throws into unlock; the log carries counts only, never an id. */
async function repairBlocksOnUnlock(): Promise<void> {
  for (const owner of _unlockVerifiedOwners) {
    // The Gate-document sweep has its own guard: an earlier latch repair that fails must never skip it.
    try {
      const gateDocuments = await sweepGateDocumentsForOwner(owner).catch(() => ({ outcome: 'error' as const, swept: 0 }));
      console.info(`[beacon-latch] unlock repair: gate documents ${gateDocuments.outcome} (${gateDocuments.swept} swept)`);
    } catch { /* counts only; unlock must go on */ }
    try {
      const record = await repairSuppressionRecord(owner).catch(() => 'error' as const);
      const latches = await relatchBlocksForOwner(owner);
      console.info(`[beacon-latch] unlock repair: record ${record}; latches ${latches.outcome} (${latches.latched} set, ${latches.failed} failed)`);
      const outbound = await dropLatchedOutboundForOwner(owner).catch(() => ({ outcome: 'error' as const, dropped: 0 }));
      console.info(`[beacon-latch] unlock repair: outbound passes ${outbound.outcome} (${outbound.dropped} dropped)`);
      const grants = await revokeLatchedTrustForOwner(owner).catch(() => ({ outcome: 'error' as const, dropped: 0 }));
      console.info(`[beacon-latch] unlock repair: trust grants ${grants.outcome} (${grants.dropped} dropped)`);
      const contradicted = await revokeGrantsTheRecordContradicts(owner).catch(() => ({ outcome: 'error' as const, dropped: 0 }));
      console.info(`[beacon-latch] unlock repair: trust grants against records ${contradicted.outcome} (${contradicted.dropped} dropped)`);
      const waiting = await endWaitingSetsForOwner(owner).catch(() => ({ outcome: 'error' as const, ended: 0 }));
      console.info(`[beacon-latch] unlock repair: waiting links ${waiting.outcome} (${waiting.ended} ended)`);
      const joinerReleases = await releaseLatchedJoinersForOwner(owner).catch(() => ({ outcome: 'error' as const, released: 0, failed: 1 }));
      console.info(`[beacon-latch] unlock repair: invite releases ${joinerReleases.outcome} (${joinerReleases.released} retried, ${joinerReleases.failed} failed)`);
    } catch {
      console.warn('[beacon-latch] unlock repair did not finish; the device stays as private as it was');
    }
  }
}

/** The person's confirmation after a restore: switch global OFF. Needs the marker a restore left; see confirmPendingGlobalOff. */
export const confirmGlobalOffAfterRestore = (ownerFingerprint: string): Promise<ConfirmOutcome> => confirmPendingGlobalOff(createRestorePorts(ownerFingerprint));

/** The owner's own choice from the settings panel, any time: show up (global OFF) or stay out (global ON). Only the global flag changes; see setOwnerGlobalVisible. Its one caller is the trust-map setting in the Lenses & vault panel. */
export const setOwnerGlobalVisibleForOwner = (ownerFingerprint: string, visible: boolean): Promise<VisibilityOutcome> => setOwnerGlobalVisible(createRestorePorts(ownerFingerprint), visible);

/** What the settings panel shows: the stored choice, or 'absent' (no record saved on this device) or 'unreadable' (a record that cannot be opened or understood), told apart because the words differ. Neither offers a switch: a write would be a guess, and the writer refuses both. */
export async function readOwnerGlobalVisibility(ownerFingerprint: string): Promise<'visible' | 'hidden' | 'absent' | 'unreadable'> {
  const r = await readSealed<SuppressionRecord>(ownerFingerprint, suppressionSettingKey(ownerFingerprint), SUPPRESSION_RECORD_ID, (x) => (isSuppressionRecord(x) ? x : null));
  if (r.state === 'absent') return 'absent';
  if (r.state === 'unreadable') return 'unreadable';
  return r.value.global ? 'hidden' : 'visible';
}

// ── Piece-2 mutual-block: VIEWER-SIDE held-affirmatives store ──────────────────────────────────────
// Anna's received+verified affirmatives {signer durable_id → {validUntil,epoch}} (held-affirmatives.ts).
// The reveal AND-gate (trust map) READS this; the receive-path (next layer, over Athena's /onion transport)
// WRITES it. Encrypted at rest via the same AAD-bound path (reserved domain id). Owner-local; derived from
// wire-received payloads but never re-serialized outbound.
const HELD_AFFIRMS_RECORD_ID = 'piece2:held-affirms'; // reserved AAD id
function heldAffirmsSettingKey(ownerFingerprint: string): string {
  return `held_affirms:${ownerFingerprint}`;
}

/**
 * Read Anna's held-affirmatives map. ★ FAIL-CLOSED (§F3): null on ANY doubt (locked / absent / decrypt-fail
 * / malformed). The reveal gate treats null as "surface nothing transitive" (affirmGateCircle(_, null, _) =
 * []) — under-reveal, never surface on a guess. Absent is simply "no affirmatives held yet" → the gate
 * surfaces nothing, which is the correct DARK-until-receive state; returning null here is equivalent for the
 * gate (both ⇒ surface nothing), so absent→null is safe (unlike suppression, where absent vs empty differs).
 */
export async function getHeldAffirmatives(ownerFingerprint: string): Promise<HeldAffirmatives | null> {
  if (!_sessionKey) return null;
  try {
    const row = await txGet<{ key: string; value: { iv: string; ciphertext: string; enc_version?: number } }>(
      'settings', heldAffirmsSettingKey(ownerFingerprint),
    );
    if (!row?.value) return null;
    const map = await decryptContactRecord<unknown>(_sessionKey, HELD_AFFIRMS_RECORD_ID, ownerFingerprint, row.value);
    return isHeldAffirmatives(map) ? map : null;
  } catch {
    return null;
  }
}

/** Persist Anna's held-affirmatives map, encrypted at rest (fail-closed: throws if locked). Receive-path only. */
export async function setHeldAffirmatives(ownerFingerprint: string, map: HeldAffirmatives): Promise<void> {
  if (!_sessionKey) throw new Error('Session locked — refusing to store held-affirmatives unencrypted (§C/enc-b fail-closed)');
  const snap = sealSnapshot();
  const payload = await encryptContactRecord(snap.key, HELD_AFFIRMS_RECORD_ID, ownerFingerprint, map);
  await txPut('settings', { key: heldAffirmsSettingKey(ownerFingerprint), value: payload }, { snap });
}

// ── Delivery-receipt setting (task #714 R2a): the GLOBAL default, a sealed per-owner record ───────────────────────
// Same pattern as the suppression and held-affirmatives records: the `settings` store, encryptContactRecord under a reserved AAD id, so the
// blob cannot be moved onto a contact row or another owner. Not the identity row (plaintext at rest) and not localStorage (no owner scope, and
// clearing site data would silently turn Off back into On).
const DELIVERY_RECORD_ID = 'piece2:delivery-receipts'; // reserved AAD id (contacts use random UUIDs, never this)
function deliverySettingKey(ownerFingerprint: string): string {
  return `delivery_receipts:${ownerFingerprint}`;
}

/** Read the record. ★ FAIL-CLOSED: locked, a decrypt/tag failure or a malformed shape is 'unreadable' (the caller sends nothing); no row is 'absent'. */
export async function readDeliveryDefault(ownerFingerprint: string): Promise<DeliveryDefaultRead> {
  if (!_sessionKey) return { state: 'unreadable' };
  try {
    const row = await txGet<{ key: string; value: { iv: string; ciphertext: string; enc_version?: number } }>('settings', deliverySettingKey(ownerFingerprint));
    if (!row?.value) return { state: 'absent' };
    return parseDeliveryDefault(await decryptContactRecord<unknown>(_sessionKey, DELIVERY_RECORD_ID, ownerFingerprint, row.value));
  } catch {
    return { state: 'unreadable' };
  }
}

/** Replace the record (the owner's own choice, or answering the one-time question). Throws when locked: never stored unencrypted. */
export async function writeDeliveryDefault(ownerFingerprint: string, rec: DeliveryDefault): Promise<void> {
  if (!_sessionKey) throw new Error('Session locked — refusing to store the delivery-receipt setting unencrypted (fail-closed)');
  const snap = sealSnapshot();
  const payload = await encryptContactRecord(snap.key, DELIVERY_RECORD_ID, ownerFingerprint, rec);
  await txPut('settings', { key: deliverySettingKey(ownerFingerprint), value: payload }, { snap });
}

/**
 * Write `rec` only if NO record exists yet. Used by restores (which mark 'unknown') and by the migration below, so a late migration can never
 * overwrite a marker or an answer. Returns whether it wrote.
 */
export async function writeDeliveryDefaultIfAbsent(ownerFingerprint: string, rec: DeliveryDefault): Promise<boolean> {
  if (!_sessionKey) throw new Error('Session locked — refusing to store the delivery-receipt setting unencrypted (fail-closed)');
  const snap = sealSnapshot();
  const payload = await encryptContactRecord(snap.key, DELIVERY_RECORD_ID, ownerFingerprint, rec);
  return txPutIfAbsent('settings', deliverySettingKey(ownerFingerprint), { key: deliverySettingKey(ownerFingerprint), value: payload }, { snap });
}

/**
 * The read a SEND uses. An ABSENT record here is an identity that existed before this setting did (a restore marks 'unknown' first), and prod
 * already sends receipts for it, so it is switched to 'on' ONCE and flagged for a one-time notice. Written only-if-absent, then read back, so a
 * concurrent writer wins. Anything unreadable stays unreadable.
 */
export async function readDeliveryDefaultMigrating(ownerFingerprint: string): Promise<DeliveryDefaultRead> {
  const first = await readDeliveryDefault(ownerFingerprint);
  if (first.state !== 'absent') return first;
  try {
    // A restore path that could not seal a marker (no session yet) left the plaintext flag: that identity was restored here, so its choice is unknown.
    const restored = await txGet<{ key: string; value: string }>('settings', deliveryRestoredFlagKey(ownerFingerprint));
    await writeDeliveryDefaultIfAbsent(ownerFingerprint, restored ? { v: 1, value: 'unknown' } : { v: 1, value: 'on', notice_pending: true });
    if (restored) await txDelete('settings', deliveryRestoredFlagKey(ownerFingerprint), { plain: true }).catch(() => {});
  } catch {
    return { state: 'unreadable' };
  }
  return readDeliveryDefault(ownerFingerprint);
}

function deliveryRestoredFlagKey(ownerFingerprint: string): string {
  return `delivery_receipts_restored:${ownerFingerprint}`;
}

/**
 * For a restore path that has NO session key to seal with: leave a plaintext flag ("this identity was restored on this device", nothing
 * secret in it). The first send's migration reads it and records 'unknown' instead of 'on'. Never throws on a locked session.
 */
export async function markDeliveryRestored(ownerFingerprint: string): Promise<void> {
  await txPut('settings', { key: deliveryRestoredFlagKey(ownerFingerprint), value: '1' }, { plain: true });
}

/** A restore's marker: the choice is not known on this device, so the owner is asked once and nothing is sent until they answer. */
export async function markDeliveryDefaultUnknown(ownerFingerprint: string): Promise<void> {
  await writeDeliveryDefaultIfAbsent(ownerFingerprint, { v: 1, value: 'unknown' });
}

// ── Meeting-answer waiting record: ONE sealed, device-only record per invite mailbox ──────────────
// The joiner's answer is written here BEFORE its first POST. Later unlock/open/foreground events POST the same sealed
// bytes again until the relay takes them, the invite expires, or the giver is blocked/removed; then this record is deleted.
// It lives in `settings` under encryptContactRecord with the mailbox in its AAD id. It is never in an export or backup.
export interface MeetAnswerWaitingRecord {
  v: 1;
  /** The giver's canonical fingerprint (the person who must not have been blocked or removed). */
  giver: string;
  /** The invite's one-time v2 mailbox id. Also part of the settings key and the encryption AAD. */
  box: string;
  /** Digest of the invite's two one-time sealing public keys; a mailbox id alone never authorizes these bytes. */
  key_digest: string;
  /** The exact v2 envelope JSON to POST again (never rebuilt on a resend). */
  sealed: string;
  /** Expiry in milliseconds since 1970, from the invite's signed block. */
  expires: number;
}

const MEET_ANSWER_RECORD_ID_PREFIX = 'meet:answer:';
const MEET_ANSWER_SETTING_PREFIX = 'meet_answer:';
const HEX64 = /^[0-9a-f]{64}$/;
const MAILBOX_V2 = /^mbx2_[0-9a-f]{64}$/;

function meetAnswerRecordId(box: string): string {
  return `${MEET_ANSWER_RECORD_ID_PREFIX}${box}`;
}
function meetAnswerSettingKey(ownerFingerprint: string, box: string): string {
  return `${MEET_ANSWER_SETTING_PREFIX}${ownerFingerprint}:${box}`;
}
function meetAnswerSettingPrefix(ownerFingerprint: string): string {
  return `${MEET_ANSWER_SETTING_PREFIX}${ownerFingerprint}:`;
}

function meetAnswerBoxFromSettingKey(ownerFingerprint: string, key: string): string | null {
  const prefix = meetAnswerSettingPrefix(ownerFingerprint);
  return key.startsWith(prefix) && MAILBOX_V2.test(key.slice(prefix.length)) ? key.slice(prefix.length) : null;
}

function parseMeetAnswerWaitingRecord(value: unknown): MeetAnswerWaitingRecord | null {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return null;
  const r = value as Record<string, unknown>;
  if (Object.keys(r).sort().join() !== 'box,expires,giver,key_digest,sealed,v') return null;
  if (r.v !== 1) return null;
  if (typeof r.giver !== 'string' || !HEX64.test(r.giver)) return null;
  if (typeof r.box !== 'string' || !MAILBOX_V2.test(r.box)) return null;
  if (typeof r.key_digest !== 'string' || !HEX64.test(r.key_digest)) return null;
  if (typeof r.sealed !== 'string' || r.sealed.length === 0 || r.sealed.length > 160_000) return null;
  if (typeof r.expires !== 'number' || !Number.isSafeInteger(r.expires) || r.expires <= 0) return null;
  return value as MeetAnswerWaitingRecord;
}

function assertMeetAnswerWaitingRecord(rec: MeetAnswerWaitingRecord): void {
  if (parseMeetAnswerWaitingRecord(rec) !== rec) throw new Error('the meeting-answer waiting record is not exact; nothing was written');
}

/** Read one waiting answer. Absent is null; locked, undecryptable or malformed THROWS (never mistaken for absent). */
export async function readMeetAnswerWaiting(ownerFingerprint: string, box: string): Promise<MeetAnswerWaitingRecord | null> {
  if (!_sessionKey) throw new Error('Session locked');
  const row = await txGet<{ key: string; value: { iv: string; ciphertext: string; enc_version?: number } }>('settings', meetAnswerSettingKey(ownerFingerprint, box));
  if (!row?.value) return null;
  const plain = await decryptContactRecord<unknown>(_sessionKey, meetAnswerRecordId(box), ownerFingerprint, row.value);
  const rec = parseMeetAnswerWaitingRecord(plain);
  if (!rec || rec.box !== box) throw new Error('the meeting-answer waiting record is unreadable');
  return rec;
}

/**
 * Write the waiting record only if this invite has none, then return the record that must be sent. A link opened again
 * after a crash therefore reuses the SAME sealed bytes instead of making a second waiting answer.
 */
export async function putMeetAnswerWaitingIfAbsent(ownerFingerprint: string, rec: MeetAnswerWaitingRecord): Promise<MeetAnswerWaitingRecord> {
  if (!_sessionKey) throw new Error('Session locked — refusing to store a meeting answer unencrypted');
  assertMeetAnswerWaitingRecord(rec);
  const snap = sealSnapshot();
  const payload = await encryptContactRecord(snap.key, meetAnswerRecordId(rec.box), ownerFingerprint, rec);
  await txAdd('settings', { key: meetAnswerSettingKey(ownerFingerprint, rec.box), value: payload }, { snap });
  const stored = await readMeetAnswerWaiting(ownerFingerprint, rec.box);
  if (!stored) throw new Error('the meeting-answer waiting record could not be read back; nothing was sent');
  return stored;
}

/** The waiting answers of this owner, split into the rows that read and the rows set aside. */
export interface MeetAnswerWaitingList {
  rows: MeetAnswerWaitingRecord[];
  /** Mailboxes whose rows would not read: set aside — never sent on a guess, and never deleted by this read. */
  damaged: string[];
}

/**
 * Every waiting answer of this owner that can be read, with each unreadable row set aside and reported by mailbox instead of
 * stopping the rest. A damaged row is never sent on a guess and never deleted by this read. A LOCKED session is not a damaged
 * row: if the session is locked when the read starts or becomes locked at any point inside it, the whole list still throws
 * and nothing is set aside.
 */
export async function listMeetAnswerWaiting(ownerFingerprint: string): Promise<MeetAnswerWaitingList> {
  if (!_sessionKey) throw new Error('Session locked');
  const prefix = meetAnswerSettingPrefix(ownerFingerprint);
  const rows = await txGetAll<{ key?: unknown; value?: { iv: string; ciphertext: string; enc_version?: number } }>('settings');
  const out: MeetAnswerWaitingRecord[] = [];
  const damaged: string[] = [];
  for (const row of rows) {
    if (typeof row.key !== 'string' || !row.key.startsWith(prefix)) continue;
    const box = row.key.slice(prefix.length);
    if (!row.value || !MAILBOX_V2.test(box)) {
      if (!_sessionKey) throw new Error('Session locked');
      damaged.push(box);
      continue;
    }
    try {
      const rec = parseMeetAnswerWaitingRecord(await decryptContactRecord<unknown>(_sessionKey, meetAnswerRecordId(box), ownerFingerprint, row.value));
      if (!rec || rec.box !== box) {
        if (!_sessionKey) throw new Error('Session locked');
        damaged.push(box);
        continue;
      }
      out.push(rec);
    } catch {
      if (!_sessionKey) throw new Error('Session locked');
      damaged.push(box);
    }
  }
  return { rows: out, damaged };
}

/** Delete the waiting record after a 2xx, after expiry, or when the giver is blocked/removed. */
export async function deleteMeetAnswerWaiting(ownerFingerprint: string, box: string): Promise<void> {
  if (!_sessionKey) throw new Error('Session locked');
  await txDelete('settings', meetAnswerSettingKey(ownerFingerprint, box), { snap: sealSnapshot() });
}

/** What a Block/Remove cleanup of one giver's waiting answers did, and what it could not read. */
export interface MeetAnswerGiverCleanup {
  /** Readable waiting answers of this giver that were deleted. */
  deleted: number;
  /** Mailboxes set aside because their rows would not read: never deleted unreadable, reported so the caller knows the row it couldn't read. */
  unreadable: string[];
}

/**
 * Deletion used by Block/Remove: every READABLE waiting answer of this giver is deleted even when other rows are damaged,
 * and the rows that could not be read are reported. A locked session still throws before anything is deleted.
 */
export async function deleteMeetAnswerWaitingForGiver(ownerFingerprint: string, giverFingerprint: string): Promise<MeetAnswerGiverCleanup> {
  const list = await listMeetAnswerWaiting(ownerFingerprint);
  let deleted = 0;
  for (const row of list.rows) {
    if (row.giver !== giverFingerprint) continue;
    await deleteMeetAnswerWaiting(ownerFingerprint, row.box);
    deleted += 1;
  }
  return { deleted, unreadable: list.damaged };
}

// An install belongs to the owner on THIS device only. Keep it off the
// plaintext identity wrapper and out of every export, including the vault.
const INSTALL_RECORD_ID = 'piece2:install';
function installSettingKey(fp: string): string {
  return `install:${fp}`;
}

export async function renewInstall(fp: string): Promise<void> {
  if (!_sessionKey) throw new Error('Session locked');
  const snap = sealSnapshot();
  const value = await encryptContactRecord(snap.key, INSTALL_RECORD_ID, fp, newInstall());
  await txPut('settings', { key: installSettingKey(fp), value }, { snap });
}

export async function getInstall(fp: string): Promise<ReturnType<typeof newInstall> | null> {
  if (!_sessionKey) throw new Error('Session locked');
  const snap = sealSnapshot();
  const row = await txGet<{ value: { iv: string; ciphertext: string; enc_version: number } }>('settings', installSettingKey(fp));
  if (!row) return null;
  const rec = await decryptContactRecord<ReturnType<typeof newInstall>>(snap.key, INSTALL_RECORD_ID, fp, row.value);
  if (snap.revoked) throw new Error('Session locked');
  if (typeof rec.id !== 'string' || !/^[0-9a-f]{32}$/.test(rec.id) ||
      typeof rec.installedAt !== 'string' || !Number.isFinite(Date.parse(rec.installedAt))) {
    throw new Error('Invalid install');
  }
  return rec;
}

// ── Visibility default: the GLOBAL default a person added from now on starts with, a sealed per-owner record ───────────────────
// Same pattern as the delivery-receipt default above: the `settings` store, encryptContactRecord under a reserved AAD id. It only ever feeds the Gate start rule
// (startKnowChoice), which copies it into the new contact's own know_choice in the SAME write that creates the contact; changing it never rewrites a contact that exists.
// In NO export and NO backup, and NO restore or import writes it: ABSENT reads as private, so a restored device needs no mark and nothing migrates absent to 'on'. Its only
// writers are the owner's own tap and (when a new identity is meant to start 'on') generateIdentity, through the if-absent write.
const VISIBILITY_DEFAULT_RECORD_ID = 'piece2:visibility-default'; // reserved AAD id (contacts use random UUIDs, never this)
function visibilityDefaultSettingKey(ownerFingerprint: string): string {
  return `visibility_default:${ownerFingerprint}`;
}

/** Read the record. ★ FAIL-CLOSED: locked, a decrypt/tag failure or a malformed shape is 'unreadable'; no row is 'absent'. Absent and unreadable both start a new person private. A read never writes. */
export async function readVisibilityDefault(ownerFingerprint: string): Promise<VisibilityDefaultRead> {
  try {
    return (await readVisibilityDefaultWithRow(ownerFingerprint)).read;
  } catch {
    return { state: 'unreadable' };
  }
}

/** The read AND the stored row it was made from (null = no row), so a write can be committed only while the row is still that one. A row that cannot be fetched is thrown, not reported as absent. */
async function readVisibilityDefaultWithRow(ownerFingerprint: string): Promise<{ read: VisibilityDefaultRead; row: StoredRow | null }> {
  if (!_sessionKey) return { read: { state: 'unreadable' }, row: null };
  const row = await txGet<{ key: string; value: { iv: string; ciphertext: string; enc_version?: number } }>('settings', visibilityDefaultSettingKey(ownerFingerprint));
  try {
    if (!row) return { read: { state: 'absent' }, row: null };
    if (!row.value) return { read: { state: 'unreadable' }, row: row as unknown as StoredRow }; // a row is there, so the commit must expect THAT row, not "none"
    return { read: parseVisibilityDefault(await decryptContactRecord<unknown>(_sessionKey, VISIBILITY_DEFAULT_RECORD_ID, ownerFingerprint, row.value)), row: row as unknown as StoredRow };
  } catch {
    return { read: { state: 'unreadable' }, row: row as unknown as StoredRow };
  }
}

/** Replace the record (the owner's own choice). Throws when locked: never stored unencrypted. */
export async function writeVisibilityDefault(ownerFingerprint: string, rec: VisibilityDefault): Promise<void> {
  if (!_sessionKey) throw new Error('Session locked — refusing to store the visibility default unencrypted (fail-closed)');
  const snap = sealSnapshot();
  const payload = await encryptContactRecord(snap.key, VISIBILITY_DEFAULT_RECORD_ID, ownerFingerprint, rec);
  await txPut('settings', { key: visibilityDefaultSettingKey(ownerFingerprint), value: payload }, { snap });
}

/** Write `rec` only if NO record exists yet (a new identity's starting value), so it can never overwrite the owner's answer. Returns whether it wrote. */
export async function writeVisibilityDefaultIfAbsent(ownerFingerprint: string, rec: VisibilityDefault): Promise<boolean> {
  if (!_sessionKey) throw new Error('Session locked — refusing to store the visibility default unencrypted (fail-closed)');
  const snap = sealSnapshot();
  const payload = await encryptContactRecord(snap.key, VISIBILITY_DEFAULT_RECORD_ID, ownerFingerprint, rec);
  return txPutIfAbsent('settings', visibilityDefaultSettingKey(ownerFingerprint), { key: visibilityDefaultSettingKey(ownerFingerprint), value: payload }, { snap });
}

// The ask-once question's "Not now": ONE plain settings row holding the time (ms) of the last tap. It says nothing about any person, so it is not sealed; it is the only thing "Not now" writes.
function askOnceNotNowSettingKey(ownerFingerprint: string): string {
  return `ask_once_not_now:${ownerFingerprint}`;
}
/** null = never tapped; 'unreadable' = a row is there that is not a time (or the store did not answer): the question is asked at the next start (askOnceDue). Never rejects. */
export async function readAskOnceNotNow(ownerFingerprint: string): Promise<number | null | 'unreadable'> {
  try {
    const row = await txGet<{ key: string; value?: unknown }>('settings', askOnceNotNowSettingKey(ownerFingerprint));
    if (!row) return null;
    return typeof row.value === 'number' && Number.isFinite(row.value) ? row.value : 'unreadable';
  } catch {
    return 'unreadable';
  }
}
export async function writeAskOnceNotNow(ownerFingerprint: string, at: number): Promise<void> {
  if (!Number.isFinite(at)) throw new Error('ask-once: "Not now" needs a time');
  await txPut('settings', { key: askOnceNotNowSettingKey(ownerFingerprint), value: at }, { plain: true });
}

// ── Lenses v1.3: the SEALED recipient→lens grant book (contract review-1 item 6) ────────────────
// The grant book is the owner's contact fingerprints + which face each person gets + what each was
// sent — a ranking of their relationships. It must be sealed at rest: the same AAD-bound
// contact-crypto path, a reserved domain id, the `settings` store (which exportAll never reads).
// Owner-local, NEVER on the wire. Stated bound: an unlocked phone shows all of it.
const LENS_BOOK_RECORD_ID = 'lenses:grant-book'; // reserved AAD id (contacts use random UUIDs, never this)
function lensBookSettingKey(ownerFingerprint: string): string {
  return `lens_book:${ownerFingerprint}`;
}

/**
 * Read the serialized grant book. ABSENT vs UNREADABLE are different verdicts (lenses R2a / at-rest
 * A4): only a genuinely ABSENT record reads as null (the caller treats that as an empty book —
 * zero methods go, updates hold — which is exactly the "no record" rule). A locked session, a
 * decrypt/tag failure (a wrong passphrase reads as one), a non-string payload and a store error
 * all THROW — the caller marks the book unreadable and read-only, so a transient fault can never
 * stand in as an empty book that a later save would overwrite.
 */
export async function readLensGrantBook(ownerFingerprint: string): Promise<string | null> {
  if (!_sessionKey) throw new Error('lens grant book unreadable: session locked');
  const row = await txGet<{ key: string; value: { iv: string; ciphertext: string; enc_version?: number } }>(
    'settings', lensBookSettingKey(ownerFingerprint),
  );
  if (!row?.value) return null;
  const rec = await decryptContactRecord<unknown>(_sessionKey, LENS_BOOK_RECORD_ID, ownerFingerprint, row.value);
  if (typeof rec !== 'string') throw new Error('lens grant book unreadable: decrypted payload is not a book');
  return rec;
}

/** Persist the serialized grant book, encrypted at rest (fail-closed: throws if locked — never plaintext). */
export async function writeLensGrantBook(ownerFingerprint: string, raw: string): Promise<void> {
  if (!_sessionKey) throw new Error('Session locked — refusing to store the lens grant book unencrypted (fail-closed)');
  const snap = sealSnapshot();
  const payload = await encryptContactRecord(snap.key, LENS_BOOK_RECORD_ID, ownerFingerprint, raw);
  await txPut('settings', { key: lensBookSettingKey(ownerFingerprint), value: payload }, { snap });
}

/**
 * The lens book as ROWS for a commit that also writes something else (the joiner's Accept: the contact, the set and the lens grant land in ONE
 * transaction). Reads the stored row, hands its serialized book (null when ABSENT) to `next`, and returns the new sealed row plus an Expect pinning the row
 * exactly as read, so a lens write that lands in between makes the whole commit retry, never a lost grant. A present row that cannot be opened THROWS (lenses
 * R2a: an unreadable book is never written over), as does a locked session; `next` throwing writes nothing. The serialized form and the parsing rules belong to
 * lens-grants.ts; this only seals what it is given, under the same reserved id writeLensGrantBook uses, so readLensGrantBook reads it back.
 */
export async function lensBookRows(ownerFingerprint: string, next: (raw: string | null) => string, boundSnap?: SessionSnapshot): Promise<ContactWriteExtra> {
  if (!_sessionKey) throw new Error('Session locked — refusing to touch the lens grant book (fail-closed)');
  const key = lensBookSettingKey(ownerFingerprint);
  const row = (await txGet<SealedRow>('settings', key)) ?? null;
  const read = await decodeSealed<string>(row, ownerFingerprint, LENS_BOOK_RECORD_ID, (x) => (typeof x === 'string' ? x : null));
  if (read.state === 'unreadable') throw new Error('the lens grant book is unreadable; refusing to write over it');
  const raw = next(read.state === 'ok' ? read.value : null);
  if (typeof raw !== 'string' || raw.length === 0) throw new Error('the new lens grant book is empty; nothing was written');
  const snap = boundSnap ?? sealSnapshot();
  return {
    expects: [{ store: 'settings', key, expected: row as StoredRow }],
    ops: [{ store: 'settings', value: { key, value: await encryptContactRecord(snap.key, LENS_BOOK_RECORD_ID, ownerFingerprint, raw) } }],
  };
}

// ── #588 piece B: one-time BEACON deposit seeds (DARK; nothing calls these yet) ────────────────────────────────
// The one-time Ed25519 seeds the client needs to sign a later poll/withdraw for a deposit it made. A seed is a secret: encrypted at rest through the
// SAME AAD-bound path as the records above (a reserved id, so a blob can't be transplanted onto a contact row or another owner), owner-local, never on
// the wire, NOT in the .svrnty backup (packVault takes an explicit contents object; after a restore the client re-deposits).
const BEACON_SEEDS_RECORD_ID = 'piece588:beacon-seeds'; // reserved AAD id
function beaconSeedsSettingKey(ownerFingerprint: string): string {
  return `beacon_seeds:${ownerFingerprint}`;
}

/** The seed map exists but cannot be opened (damaged, sealed under another passphrase, not a valid map). It is NEVER read as empty and NEVER overwritten: every
 * caller that needs a seed fails closed, and the owner is told (see beacon-secrets.ts, which surfaces it once and offers an explicit repair). */
export class BeaconSeedsUnreadable extends Error {
  readonly code = 'unreadable' as const;
  constructor(message = 'beacon seeds: a stored row cannot be opened; refusing to overwrite it') { super(message); this.name = 'BeaconSeedsUnreadable'; }
}
/** The session is locked: nothing can be read or written (fail-closed). Not a damaged map: unlocking is the whole remedy. */
export class BeaconSeedsLocked extends Error {
  readonly code = 'locked' as const;
  constructor(message = 'Session locked — refusing to touch beacon seeds (fail-closed)') { super(message); this.name = 'BeaconSeedsLocked'; }
}

/**
 * STRICT read of the seed map: an ABSENT row is the empty map ({}), a row that exists but cannot be opened THROWS BeaconSeedsUnreadable, a locked session
 * THROWS BeaconSeedsLocked. Use this, never getBeaconSeeds, for anything that decides on what it read: getBeaconSeeds answers null for absent AND unreadable.
 */
export async function readBeaconSeeds(ownerFingerprint: string): Promise<BeaconSeeds> {
  if (!_sessionKey) throw new BeaconSeedsLocked();
  const row = await txGet<{ key: string; value: { iv: string; ciphertext: string; enc_version?: number } }>('settings', beaconSeedsSettingKey(ownerFingerprint));
  if (!row) return {};
  if (!row.value) throw new BeaconSeedsUnreadable('beacon seeds: a stored row is not readable; refusing to overwrite it');
  let m: unknown;
  try { m = await decryptContactRecord<unknown>(_sessionKey, BEACON_SEEDS_RECORD_ID, ownerFingerprint, row.value); }
  catch { throw new BeaconSeedsUnreadable(); }
  if (!isBeaconSeeds(m)) throw new BeaconSeedsUnreadable('beacon seeds: a stored row is not a valid seed map; refusing to overwrite it');
  return m;
}

/** Read the seed map. FAIL-CLOSED: null on ANY doubt (locked / absent / decrypt-fail / malformed). null is AMBIGUOUS (absent vs unreadable): do NOT decide on it, and do not write after it; use readBeaconSeeds (strict) or updateBeaconSeeds. No application code calls this (a static test pins that). */
export async function getBeaconSeeds(ownerFingerprint: string): Promise<BeaconSeeds | null> {
  if (!_sessionKey) return null;
  try {
    const row = await txGet<{ key: string; value: { iv: string; ciphertext: string; enc_version?: number } }>(
      'settings', beaconSeedsSettingKey(ownerFingerprint),
    );
    if (!row?.value) return null;
    const map = await decryptContactRecord<unknown>(_sessionKey, BEACON_SEEDS_RECORD_ID, ownerFingerprint, row.value);
    return isBeaconSeeds(map) ? map : null;
  } catch {
    return null;
  }
}

/**
 * THE EXPLICIT REPAIR for an unreadable seed map: replaces whatever is stored (readable or not) with an empty map. It DESTROYS every held one-time seed, which
 * is why nothing calls it automatically: the owner chooses it, after being told what it destroys (see beacon-secrets.ts). Consequence of the loss, so the
 * copy stays honest: a deposit whose seed is gone can no longer be polled or withdrawn by this client; it lapses at the end of its epoch (plus the grace
 * window), and the next renewal makes a new one. Refuses when locked.
 */
export async function destroyBeaconSeedsAndStartOver(ownerFingerprint: string): Promise<void> {
  if (!_sessionKey) throw new BeaconSeedsLocked('Session locked — refusing to reset beacon seeds (fail-closed)');
  const snap = sealSnapshot();
  const payload = await encryptContactRecord(snap.key, BEACON_SEEDS_RECORD_ID, ownerFingerprint, {});
  await txPut('settings', { key: beaconSeedsSettingKey(ownerFingerprint), value: payload }, { snap });
}

/**
 * TEST CONTROL ONLY. A BLIND put of the whole map: two tabs lose each other's updates, and a caller that read "no seeds" from the ambiguous getBeaconSeeds
 * overwrites every held one-time seed. No application code may call it (a static test pins that): use updateBeaconSeeds. It stays, renamed, only so the
 * browser spec can show what the blind version does (its control). It still encrypts before it writes and refuses when locked.
 */
export async function setBeaconSeedsUnsafeForTest(ownerFingerprint: string, map: BeaconSeeds): Promise<void> {
  if (!_sessionKey) throw new Error('Session locked — refusing to store beacon seeds unencrypted (fail-closed)');
  if (!isBeaconSeeds(map)) throw new Error('refusing to store a malformed beacon seed map');
  const snap = sealSnapshot();
  const payload = await encryptContactRecord(snap.key, BEACON_SEEDS_RECORD_ID, ownerFingerprint, map);
  await txPut('settings', { key: beaconSeedsSettingKey(ownerFingerprint), value: payload }, { snap });
}

/**
 * ATOMIC read-modify-write of the seed map. setBeaconSeeds is a blind put (two tabs lose updates) and getBeaconSeeds answers null for BOTH "absent" and "present but unreadable",
 * so a caller that reads null as "no seeds yet" and writes would destroy every held one-time seed. This is the only safe way to change the map:
 *  - ABSENT row: an empty map is the starting point (the one allowed case).
 *  - a row that exists but cannot be opened, or is not a valid seed map: THROWS and writes nothing. It is never read as empty and never overwritten.
 *  - the write commits only if the row is still exactly the one that was read (commitIfUnchanged compares inside one transaction); a lost race re-reads and retries.
 * `mutate` gets the current map (a fresh object) and returns the next one; it must not touch storage. Returns the committed map.
 */
export async function updateBeaconSeeds(ownerFingerprint: string, mutate: (cur: BeaconSeeds) => BeaconSeeds): Promise<BeaconSeeds> {
  if (!_sessionKey) throw new BeaconSeedsLocked('Session locked — refusing to update beacon seeds (fail-closed)');
  const key = beaconSeedsSettingKey(ownerFingerprint);
  for (let attempt = 0; attempt < 8; attempt++) {
    const snap = sealSnapshot(); // ONE snapshot per attempt: the read, the seal and the commit are all judged by it
    const row = await txGet<{ key: string; value: { iv: string; ciphertext: string; enc_version?: number } }>('settings', key);
    let cur: BeaconSeeds = {};
    if (row) {
      if (!row.value) throw new BeaconSeedsUnreadable('beacon seeds: a stored row is not readable; refusing to overwrite it');
      let m: unknown;
      try { m = await decryptContactRecord<unknown>(snap.key, BEACON_SEEDS_RECORD_ID, ownerFingerprint, row.value); }
      catch { throw new BeaconSeedsUnreadable(); }
      if (!isBeaconSeeds(m)) throw new BeaconSeedsUnreadable('beacon seeds: a stored row is not a valid seed map; refusing to overwrite it');
      cur = m;
    }
    const next = mutate({ ...cur });
    if (!isBeaconSeeds(next)) throw new Error('refusing to store a malformed beacon seed map');
    const payload = await encryptContactRecord(snap.key, BEACON_SEEDS_RECORD_ID, ownerFingerprint, next);
    const won = await sealedCommit(await openDB(), [{ store: 'settings', key, expected: row ?? null }, epochExpectOf(snap)], [{ store: 'settings', value: { key, value: payload } }]);
    if (won) return next;
  }
  throw new Error('beacon seeds: could not commit the update');
}

// ── #822 (a) S2b-1: the CONFIRMED pairs (DARK; nothing calls the writer except the live ceremony) ─────────────────────────────────
// Which pairs this device has confirmed by a LIVE exchange (see beacon-confirmed.ts for the one rule). DEVICE-LOCAL pairing state: sealed like the seeds (a reserved AAD
// id), owner-local, never on the wire, NEVER in any export and NEVER restored: a restored device starts with nothing confirmed.
const BEACON_CONFIRMED_RECORD_ID = 'piece822:beacon-confirmed'; // reserved AAD id
function beaconConfirmedSettingKey(ownerFingerprint: string): string {
  return `beacon_confirmed:${ownerFingerprint}`;
}
/** The confirmed row exists but cannot be opened. It is NEVER read as empty and NEVER overwritten. */
export class BeaconConfirmedUnreadable extends Error {
  readonly code = 'unreadable' as const;
  constructor(message = 'beacon confirmed: a stored row cannot be opened; refusing to overwrite it') { super(message); this.name = 'BeaconConfirmedUnreadable'; }
}
/** The session is locked: nothing can be read or written (fail-closed). */
export class BeaconConfirmedLocked extends Error {
  readonly code = 'locked' as const;
  constructor(message = 'Session locked — refusing to touch the confirmed pairs (fail-closed)') { super(message); this.name = 'BeaconConfirmedLocked'; }
}

/** STRICT read: an ABSENT row is the empty map; a row that exists but cannot be opened THROWS; a locked session THROWS. */
export async function readBeaconConfirmed(ownerFingerprint: string): Promise<BeaconConfirmed> {
  if (!_sessionKey) throw new BeaconConfirmedLocked();
  const row = await txGet<{ key: string; value: { iv: string; ciphertext: string; enc_version?: number } }>('settings', beaconConfirmedSettingKey(ownerFingerprint));
  if (!row) return {};
  if (!row.value) throw new BeaconConfirmedUnreadable('beacon confirmed: a stored row is not readable; refusing to overwrite it');
  let m: unknown;
  try { m = await decryptContactRecord<unknown>(_sessionKey, BEACON_CONFIRMED_RECORD_ID, ownerFingerprint, row.value); }
  catch { throw new BeaconConfirmedUnreadable(); }
  if (!isBeaconConfirmed(m)) throw new BeaconConfirmedUnreadable('beacon confirmed: a stored row is not a valid map; refusing to overwrite it');
  return m;
}

/** ATOMIC read-modify-write of the confirmed map (the same shape as updateBeaconSeeds): an absent row starts empty; an unreadable one THROWS and writes nothing. */
async function updateBeaconConfirmed(ownerFingerprint: string, mutate: (cur: BeaconConfirmed) => BeaconConfirmed, bound: () => Promise<Expect[]> = async () => []): Promise<BeaconConfirmed> {
  if (!_sessionKey) throw new BeaconConfirmedLocked('Session locked — refusing to update the confirmed pairs (fail-closed)');
  const key = beaconConfirmedSettingKey(ownerFingerprint);
  for (let attempt = 0; attempt < 8; attempt++) {
    const snap = sealSnapshot(); // ONE snapshot per attempt: the read, the seal and the commit are all judged by it
    const row = await txGet<{ key: string; value: { iv: string; ciphertext: string; enc_version?: number } }>('settings', key);
    let cur: BeaconConfirmed = {};
    if (row) {
      if (!row.value) throw new BeaconConfirmedUnreadable('beacon confirmed: a stored row is not readable; refusing to overwrite it');
      let m: unknown;
      try { m = await decryptContactRecord<unknown>(snap.key, BEACON_CONFIRMED_RECORD_ID, ownerFingerprint, row.value); }
      catch { throw new BeaconConfirmedUnreadable(); }
      if (!isBeaconConfirmed(m)) throw new BeaconConfirmedUnreadable('beacon confirmed: a stored row is not a valid map; refusing to overwrite it');
      cur = m;
    }
    const next = mutate({ ...cur });
    if (!isBeaconConfirmed(next)) throw new Error('refusing to store a malformed confirmed map');
    const payload = await encryptContactRecord(snap.key, BEACON_CONFIRMED_RECORD_ID, ownerFingerprint, next);
    const won = await sealedCommit(await openDB(), [{ store: 'settings', key, expected: row ?? null }, ...(await bound()), epochExpectOf(snap)], [{ store: 'settings', value: { key, value: payload } }]);
    if (won) return next;
  }
  throw new Error('beacon confirmed: could not commit the update');
}

// ── owner-scoped index keys, the migration marker, and the index VIEW every beacon reader and writer goes through ───────────────────────
// An owner's rows are on the SHARED index key until its marker `index_v2:<owner>` is written (by migrateIndexKeysOnUnlock, in the same transaction
// that moves every row), and on the owner's OWN key after. The key is chosen by reading the marker FRESH at each use, never from a state cached at
// unlock, so a tab unlocked before another tab migrated follows the marker too. Two rules make a race with the migration fail closed (S15):
//  - every WRITE that stores a blinded index or a pair-id-keyed row puts the marker row it computed under into its compare set: if the migration
//    landed meanwhile, nothing is written and the write runs again (or refuses);
//  - every beacon READ re-reads the marker after reading and THROWS if it moved: the latch reads a throw as 'removed', the store throws. A read
//    that computed an old pair id never answers "no latch" for a person whose latch just moved.
const INDEX_V2_PREFIX = 'index_v2:';
export function indexV2MarkerKey(ownerFingerprint: string): string {
  return `${INDEX_V2_PREFIX}${ownerFingerprint}`;
}
const INDEX_V2_MARKER_VALUE = 2;
const isIndexV2Marker = (row: StoredRow): boolean => row !== null && row.value === INDEX_V2_MARKER_VALUE && Object.keys(row).length === 2;

/** The owner's index key moved (its migration landed) while a read or write was computed under the old one. Nothing was decided on it. */
export class IndexKeyMoved extends Error {
  readonly code = 'index-key-moved' as const;
  constructor() { super('the owner\'s index key changed during this operation; nothing was decided, try again'); this.name = 'IndexKeyMoved'; }
}

async function ownerOwnIndexKey(ownerFingerprint: string): Promise<CryptoKey> {
  const keys = _contactKeys;
  if (!keys) throw new BeaconConfirmedLocked();
  let p = _ownerIndexKeys.get(ownerFingerprint);
  if (!p) {
    const map = _ownerIndexKeys;
    p = deriveOwnerIndexKey(keys, ownerFingerprint);
    map.set(ownerFingerprint, p);
    p.catch(() => map.delete(ownerFingerprint));
  }
  return p;
}

/** The owner's index key as its marker says NOW, with the marker row exactly as read (for the caller's compare set). Locked = throws. A marker row
 * that is not the one this file writes THROWS: an unknown state is never read as "not migrated" (that would write under the old key). */
export async function indexKeyFor(ownerFingerprint: string): Promise<{ key: CryptoKey; marker: StoredRow; v2: boolean }> {
  const keys = _contactKeys;
  if (!keys) throw new BeaconConfirmedLocked();
  const marker = ((await txGet<Record<string, unknown>>('settings', indexV2MarkerKey(ownerFingerprint))) ?? null) as StoredRow;
  if (marker === null) return { key: keys.indexKey, marker, v2: false };
  if (!isIndexV2Marker(marker)) throw new Error('index marker: the stored row is not readable; refusing to choose a key');
  return { key: await ownerOwnIndexKey(ownerFingerprint), marker, v2: true };
}

function indexMarkerExpect(ownerFingerprint: string, marker: StoredRow): Expect {
  return { store: 'settings', key: indexV2MarkerKey(ownerFingerprint), expected: marker };
}

async function indexMarkerUnchanged(ownerFingerprint: string, marker: StoredRow): Promise<boolean> {
  return sameStoredRow(((await txGet<Record<string, unknown>>('settings', indexV2MarkerKey(ownerFingerprint))) ?? null) as StoredRow, marker);
}

/**
 * ONE operation's view of an owner's index key: pinned at its first use, so every pair id it computes and every row it reads or writes are under the
 * SAME key. Build one per operation (a Block, a send check, a key intake), never one for the life of a tab.
 */
export interface IndexView {
  readonly owner: string;
  pairIdFor(durableId: string): Promise<string>;
  /** The marker row this view is pinned to (pins it on first use). */
  expects(): Promise<Expect[]>;
  /** Throws IndexKeyMoved when the marker is no longer the one this view is pinned to. */
  check(): Promise<void>;
}

export function indexViewFor(ownerFingerprint: string): IndexView {
  let pinned: Promise<{ key: CryptoKey; marker: StoredRow }> | null = null;
  const pin = () => {
    if (!pinned) {
      const p = indexKeyFor(ownerFingerprint);
      pinned = p;
      p.catch(() => { if (pinned === p) pinned = null; }); // a failed pin (locked, unreadable marker) is not remembered
    }
    return pinned;
  };
  return {
    owner: ownerFingerprint,
    async pairIdFor(durableId) {
      return beaconPairId((await pin()).key, durableId);
    },
    async expects() {
      return [indexMarkerExpect(ownerFingerprint, (await pin()).marker)];
    },
    async check() {
      if (!(await indexMarkerUnchanged(ownerFingerprint, (await pin()).marker))) throw new IndexKeyMoved();
    },
  };
}

/** The LOCAL id of the pair with this contact for THIS owner (the blinded id every beacon row is keyed by), under the owner's key as its marker says
 * now. Needs the unlocked session. For a read or write that follows, use ONE indexViewFor(owner) for both, so they cannot straddle a migration. */
export async function beaconPairIdFor(ownerFingerprint: string, contactFingerprint: string): Promise<string> {
  return indexViewFor(ownerFingerprint).pairIdFor(contactFingerprint);
}

/**
 * The generation of the beacon key this device holds for the contact whose pair id is `pairId`, or undefined. The pair id is a one-way blinded id, so the contact is found by computing each
 * contact's own pair id and comparing (a contact whose fingerprint is not a durable id has no pair and is skipped). Needs the unlocked session; a locked or failing read throws, which the confirmed
 * port turns into "not confirmed". DARK: only the confirmed port asks.
 */
async function heldBeaconGenerationOf(ownerFingerprint: string, pairId: string, view: IndexView = indexViewFor(ownerFingerprint)): Promise<number | undefined> {
  for (const c of await getAllContacts(ownerFingerprint)) {
    let id: string;
    try {
      id = await view.pairIdFor(c.fingerprint);
    } catch (e) {
      if (e instanceof BeaconConfirmedLocked) throw e;
      continue;
    }
    if (id !== pairId) continue;
    const g = c.beacon_key_generation;
    return typeof g === 'number' && Number.isSafeInteger(g) ? g : undefined;
  }
  return undefined;
}

/** The port the beacon client asks "is this pair confirmed?" through: the pair must be in the confirmed row AND confirmed at the generation of the key held NOW; ANY doubt answers false. */
export function createBeaconConfirmedPort(ownerFingerprint: string, gate: PairGateFn, report?: GateReporter): ConfirmedPortWithFaults {
  return createConfirmedPort(() => readBeaconConfirmed(ownerFingerprint), (pairId) => heldBeaconGenerationOf(ownerFingerprint, pairId), gate, report);
}

/** Mark this contact's pair confirmed at this generation. The ONLY writer: called from the live ceremony, never from an import, a file or the wire. */
export async function markBeaconPairConfirmed(ownerFingerprint: string, contactFingerprint: string, generation: number): Promise<void> {
  const view = indexViewFor(ownerFingerprint);
  const pairId = await view.pairIdFor(contactFingerprint);
  await updateBeaconConfirmed(ownerFingerprint, (cur) => withConfirmed(cur, pairId, generation), () => view.expects()); // never written under a pair id the migration just retired
}

// ── #588 D1/D2: the identity's beacon key record (x + generation + jitter secret) — IDENTITY STATE, DARK ─────────────────────
// ONE value per identity, lazily created the first time trust is needed (never at genesis), encrypted at rest on the same AAD-bound path as the seeds,
// carried in the backup as keys.beacon (optional, additive), STRICTLY validated on restore, and never overwritten once held.
const BEACON_KEY_RECORD_ID = 'piece588:beacon-key'; // reserved AAD id
function beaconKeySettingKey(ownerFingerprint: string): string {
  return `beacon_key:${ownerFingerprint}`;
}

/** What a read of the record found. 'none' = no row is held (no trust key was ever needed); this is knowable while locked, since looking for the row needs no
 * key. 'unreadable' = a row IS held but cannot be opened (locked session, decrypt-fail, malformed), or the look itself failed (storage error): the honest answer
 * on ANY doubt about a row that may exist. Only 'held' carries a record. */
export type BeaconKeyRead = { state: 'none' } | { state: 'held'; record: BeaconKeyRecord } | { state: 'unreadable' };

export async function readBeaconKeyRecord(ownerFingerprint: string): Promise<BeaconKeyRead> {
  try {
    // Whether a row exists is knowable WITHOUT the session key: this is a raw read, only the decrypt needs the key. So a locked session with no row
    // is 'none' (nothing is held, nothing can be lost) and only a row we cannot open is 'unreadable'. An identity whose keys are not encrypted at rest
    // never gets a session key, and must not be told a trust key it never had "could not be read".
    const row = await txGet<{ key: string; value: { iv: string; ciphertext: string; enc_version?: number } }>(
      'settings', beaconKeySettingKey(ownerFingerprint),
    );
    if (!row?.value) return { state: 'none' };
    if (!_sessionKey) return { state: 'unreadable' };
    const rec = await decryptContactRecord<unknown>(_sessionKey, BEACON_KEY_RECORD_ID, ownerFingerprint, row.value);
    return isBeaconKeyRecord(rec) ? { state: 'held', record: rec } : { state: 'unreadable' };
  } catch {
    return { state: 'unreadable' };
  }
}

/** Read the record. FAIL-CLOSED: null on ANY doubt (locked / absent / decrypt-fail / malformed). Callers that must tell "absent" from "unreadable" (the
 * backup export) use readBeaconKeyRecord. */
export async function getBeaconKeyRecord(ownerFingerprint: string): Promise<BeaconKeyRecord | null> {
  const r = await readBeaconKeyRecord(ownerFingerprint);
  return r.state === 'held' ? r.record : null;
}

/** The record, creating it if (and only if) none is held. Atomic: two tabs racing both end up with the SAME record. Throws when locked, and when a record
 * is held but cannot be read (it is never overwritten). */
export async function ensureBeaconKeyRecord(ownerFingerprint: string, nowMs: number = Date.now()): Promise<BeaconKeyRecord> {
  if (!_sessionKey) throw new Error('Session locked — refusing to create the beacon key unencrypted (fail-closed)');
  const held = await getBeaconKeyRecord(ownerFingerprint);
  if (held) return held;
  const rec = await newBeaconKeyRecord(nowMs);
  const snap = sealSnapshot();
  const payload = await encryptContactRecord(snap.key, BEACON_KEY_RECORD_ID, ownerFingerprint, rec);
  const r = await txAdd('settings', { key: beaconKeySettingKey(ownerFingerprint), value: payload }, { snap });
  if (r === 'exists') {
    const winner = await getBeaconKeyRecord(ownerFingerprint);
    if (winner) return winner;
    throw new Error('a beacon key record is already held but cannot be read; refusing to overwrite it');
  }
  return rec;
}

/** The RESTORE path: strictly validate a record from a backup and store it ONLY if none is held. 'invalid' = not a valid record (nothing written). */
export async function importBeaconKeyRecord(ownerFingerprint: string, candidate: unknown): Promise<'added' | 'exists' | 'invalid'> {
  if (!isBeaconKeyRecord(candidate)) return 'invalid';
  if (!_sessionKey) throw new Error('Session locked — refusing to store the beacon key unencrypted (fail-closed)');
  const snap = sealSnapshot();
  const payload = await encryptContactRecord(snap.key, BEACON_KEY_RECORD_ID, ownerFingerprint, candidate);
  return txAdd('settings', { key: beaconKeySettingKey(ownerFingerprint), value: payload }, { snap });
}

// ── The owner's BOOK of issued passes (the blinded mailbox gate) ──────────────────────────────────────────────────────────────────────────────────────────
// A pass is a secret that lets one person write to the owner, so the whole list is ONE sealed owner record in the settings store, the same pattern as the removed list: a reserved AAD
// id, the owner as authenticated data, fail-closed when locked, listed in OWNER_SEALED_SETTINGS, never read by exportAll. The passphrase-sealed vault
// carries it with the pair keys (links-backup.ts), so a restore keeps every link. Every change is ONE compare-and-swap (updateSealed),
// so a pass id is unique by construction and a re-issue of everything is atomic. These are the INBOUND passes: the ones the owner ISSUED. Nothing calls them yet.
const GATE_PASSES_RECORD_ID = 'gate:issued-passes'; // reserved AAD id
function gatePassesSettingKey(ownerFingerprint: string): string {
  return `gate_passes:${ownerFingerprint}`;
}

const GATE_SEQ_MAX = 0xffffffff; // 2^32-1

export interface IssuedGatePass {
  /** The owner's label for the pair: 16 random bytes as 32 lowercase hex characters. Unique in the book. */
  passId: string;
  /** 32 random bytes as 64 lowercase hex characters. */
  pass: string;
  /** Who it was issued to (their fingerprint). Never leaves this record. */
  peer: string;
  /** The issue sequence this pass was sent with, 0..2^32-1: carried in the signed pass payload so the person never lowers a pass (see nextGatePassSeq). Not secret. */
  seq: number;
}

/** The sealed record: the passes, and ONE high-water mark for the whole book (the last sequence issued). It names nobody, so it is not a tombstone, and a remove never touches it. */
export interface GateBook {
  hwm: number;
  passes: IssuedGatePass[];
}

/** A person in the pass lists is the canonical durable id: 64 lower-case hex, exactly what the latch and the book key on (so no entry is ever missed by a later exact compare). */
const CANONICAL_PEER_ID = /^[0-9a-f]{64}$/;

/** The strict reader of the record. Exact fields, exact widths, lower-case hex, an integer sequence in 0..2^32-1, unique ids; anything else is null (the record is then UNREADABLE, never partly used). */
export function parseGatePasses(x: unknown): IssuedGatePass[] | null {
  if (!Array.isArray(x)) return null;
  const out: IssuedGatePass[] = [];
  const seen = new Set<string>();
  for (const e of x as unknown[]) {
    if (!e || typeof e !== 'object' || Array.isArray(e)) return null;
    const r = e as Record<string, unknown>;
    if (Object.keys(r).length !== 4) return null;
    const { passId, pass, peer, seq } = r;
    if (typeof passId !== 'string' || !/^[0-9a-f]{32}$/.test(passId)) return null;
    if (typeof pass !== 'string' || !/^[0-9a-f]{64}$/.test(pass)) return null;
    if (typeof peer !== 'string' || !CANONICAL_PEER_ID.test(peer)) return null; // W1: the canonical durable id, the one domain the latch and the book share
    if (typeof seq !== 'number' || !Number.isInteger(seq) || seq < 0 || seq > GATE_SEQ_MAX) return null;
    if (seen.has(passId)) return null;
    seen.add(passId);
    out.push({ passId, pass, peer, seq });
  }
  return out;
}

/** The strict reader of the whole record: exactly {hwm, passes}; hwm an integer 0..2^32-1; the passes as parseGatePasses reads them. Anything else is null. */
export function parseGateBook(x: unknown): GateBook | null {
  if (!x || typeof x !== 'object' || Array.isArray(x)) return null;
  const r = x as Record<string, unknown>;
  if (Object.keys(r).length !== 2) return null;
  const { hwm, passes } = r;
  if (typeof hwm !== 'number' || !Number.isInteger(hwm) || hwm < 0 || hwm > GATE_SEQ_MAX) return null;
  const list = parseGatePasses(passes);
  if (!list) return null;
  return { hwm, passes: list };
}

async function sealGatePasses(ownerFingerprint: string, book: GateBook, snap: SessionSnapshot): Promise<unknown> {
  if (!_sessionKey) throw new Error('Session locked — refusing to store the pass book unencrypted (fail-closed)');
  return encryptContactRecord(snap.key, GATE_PASSES_RECORD_ID, ownerFingerprint, book);
}

const readGateBook = (ownerFingerprint: string): Promise<SealedRead<GateBook>> => readSealed(ownerFingerprint, gatePassesSettingKey(ownerFingerprint), GATE_PASSES_RECORD_ID, parseGateBook);

/** The passes of the record (not the high-water mark). Absent / unreadable as the record is. */
export async function readIssuedGatePasses(ownerFingerprint: string): Promise<SealedRead<IssuedGatePass[]>> {
  const r = await readGateBook(ownerFingerprint);
  return r.state === 'ok' ? { state: 'ok', value: r.value.passes } : r;
}

/** The high-water mark: the last sequence this owner issued, 0 for a book never written. Locked or an unreadable record THROWS (never taken for 0). */
export async function readGateHighWater(ownerFingerprint: string): Promise<number> {
  requireUnlockedBook();
  const r = await readGateBook(ownerFingerprint);
  if (r.state === 'unreadable') throw new Error('the pass book is unreadable; refusing to treat it as empty');
  return r.state === 'absent' ? 0 : r.value.hwm;
}

const updateGatePasses = (ownerFingerprint: string): Update<GateBook> =>
  notifyingUpdate(ownerFingerprint, updateSealed<GateBook>(ownerFingerprint, gatePassesSettingKey(ownerFingerprint), GATE_PASSES_RECORD_ID, parseGateBook, (v, snap) => sealGatePasses(ownerFingerprint, v, snap)));

function requireUnlockedBook(): void {
  if (!_sessionKey) throw new Error('Session locked — refusing to touch the pass book. Call initSessionKey() first.');
}

/** A fresh random id (16 bytes as hex) that is not in `taken`, from `idSource` (a test seam) or the platform CSPRNG. Bounded; throws instead of looping. */
function freshPassId(taken: ReadonlySet<string>, idSource?: () => Uint8Array): string {
  for (let tries = 0; tries < 8; tries += 1) {
    const raw = idSource ? idSource() : crypto.getRandomValues(new Uint8Array(16));
    const id = bytesToHex(raw);
    if (/^[0-9a-f]{32}$/.test(id) && !taken.has(id)) return id;
  }
  throw new Error('could not draw a unique pass id; nothing was written');
}

/**
 * The LIVE passes, as the gate decision wants them: the id and the pass bytes and NOTHING else (no person, no state). Absent = no passes. Locked or an unreadable record THROWS: an
 * unreadable book is never taken for an empty one.
 */
export async function listLiveGatePasses(ownerFingerprint: string): Promise<Array<{ passId: string; pass: Uint8Array }>> {
  requireUnlockedBook();
  const r = await readIssuedGatePasses(ownerFingerprint);
  if (r.state === 'unreadable') throw new Error('the pass book is unreadable; refusing to treat it as empty');
  if (r.state === 'absent') return [];
  return r.value.map((e) => ({ passId: e.passId, pass: hexToBytes(e.pass) }));
}

/**
 * The next issue sequence: max(the book's high-water mark + 1, unix seconds now). ONE counter for the whole book, so a person removed and re-admitted (in the same
 * second, or after the clock was set back, or after it was once set forward) still lands above everything issued before, and nothing per person is remembered. The clock is cut at
 * GATE_SEQ_LINE. Past the top it THROWS: a number used twice would leave it to the pass ids which set wins.
 */
function nextGatePassSeq(hwm: number, nowSeconds: number): number {
  const next = Math.max(hwm + 1, Math.min(Math.floor(nowSeconds), GATE_SEQ_LINE));
  if (next > GATE_SEQ_MAX) throw new Error('the pass sequence is exhausted; nothing was written');
  return next;
}

// ── Which of two sets for one person wins (plan v10, CROSSED_INVITES_RULE_v3) ──
// Two people can accept each other's invites, and letters arrive late. Both phones must end on the SAME set without asking each other, so the order comes from four values both
// hold once a set is complete: the two pass numbers and the two pass ids. The highest rank is the current set, whatever arrives when. The numbers of a complete set never change.
/** This device's own clock is cut here (2097): a clock that runs far ahead can't use the numbers up. */
const GATE_SEQ_LINE = 0xf0000000;
/** A number from the other side is taken up to here whatever this device holds, or up to RANK_ROOM above the rank it holds for the person; so nobody can plant the top number. */
const GATE_SEQ_TAKEN = GATE_SEQ_LINE + 0x100000;
const RANK_ROOM = 64;
/** At most this many waiting and this many leaving sets per person; the oldest goes first, with its pass. */
export const SETS_PER_STATE = 4;
interface PassNumber { passId: string; seq: number }
/** Is the set (a1, a2) above the set (b1, b2)? The higher number, then the higher id, then the lower id: the same answer on both phones, whichever side each one is. */
export function setOutranks(a1: PassNumber, a2: PassNumber, b1: PassNumber, b2: PassNumber): boolean {
  const rank = (x: PassNumber, y: PassNumber): [number, string, string] => [Math.max(x.seq, y.seq), x.passId > y.passId ? x.passId : y.passId, x.passId > y.passId ? y.passId : x.passId];
  const a = rank(a1, a2);
  const b = rank(b1, b2);
  for (let i = 0; i < 3; i += 1) if (a[i] !== b[i]) return a[i] > b[i];
  return false;
}
/** The pass of the CURRENT set among the passes issued to this person: the newest one that no waiting or leaving set names. */
const currentIssued = (passes: IssuedGatePass[], sets: SecondSetEntry[], peer: string): IssuedGatePass | undefined =>
  [...passes].reverse().find((p) => p.peer === peer && !sets.some((e) => e.passId === p.passId));
/** The highest number of the current set, 0 when none is held. */
const currentTop = (passes: IssuedGatePass[], out: OutboundGatePass[], sets: SecondSetEntry[], peer: string): number =>
  Math.max(currentIssued(passes, sets, peer)?.seq ?? 0, out.find((e) => e.peer === peer)?.seq ?? 0);
const numberTaken = (seq: number, top: number): boolean => seq <= GATE_SEQ_TAKEN || seq <= top + RANK_ROOM;
/** The number of a new set's pass: the book's next one, raised above the person's current set. The raise stays with this person: `hwm` is the book's own next number. */
function nextSetSeq(hwm: number, top: number, nowSeconds: number): { seq: number; hwm: number } {
  const own = nextGatePassSeq(hwm, nowSeconds);
  const seq = Math.max(own, top + 1);
  if (seq > GATE_SEQ_MAX) throw new Error('the pass sequence is exhausted; nothing was written');
  return { seq, hwm: own };
}
/** Over the cap the oldest waiting and leaving sets of this person go, each with its pass. */
function capSets(sets: SecondSetEntry[], passes: IssuedGatePass[], peer: string): { sets: SecondSetEntry[]; passes: IssuedGatePass[] } {
  const over = (state: SecondSetEntry['state']) => sets.filter((e) => e.peer === peer && e.state === state).slice(0, -SETS_PER_STATE);
  const gone = [...over('waiting'), ...over('leaving')];
  return gone.length === 0 ? { sets, passes } : { sets: sets.filter((e) => !gone.includes(e)), passes: passes.filter((p) => !gone.some((e) => e.passId === p.passId)) };
}
const realNowSeconds = (): number => Math.floor(Date.now() / 1000);

// ── A waiting set ends by age ──
/** The longest an invite may live. The joiner isn't told when an invite expires, so their phone counts from its own Accept with this. */
export const LONGEST_INVITE_S = 30 * 24 * 60 * 60;
/** How long a waiting set can still be answered: the invite's life, then as long as the mailbox holds the giver's letter. */
export const WAITING_SET_LIFE_S = LONGEST_INVITE_S + RELAY_ENVELOPE_HOLD_MS / 1000;
export const isWaitingSetOver = (e: Pick<SecondSetEntry, 'state' | 'until'>, nowSeconds: number): boolean => e.state === 'waiting' && e.until !== undefined && nowSeconds >= e.until;
/**
 * Both lists without the waiting sets that are over, each gone WITH its pass: a pass no set names counts as the current one, so nobody may leave out a set alone. A waiting set without a
 * date gets one (it never ends at once), and a date further away than a whole life (made while the clock ran ahead) is pulled down to it. The same two arrays when nothing changes.
 */
export function endWaitingSets(sets: SecondSetEntry[], passes: IssuedGatePass[], nowSeconds: number): { sets: SecondSetEntry[]; passes: IssuedGatePass[]; ended: SecondSetEntry[] } {
  const latest = nowSeconds + WAITING_SET_LIFE_S;
  const ended = sets.filter((e) => isWaitingSetOver(e, nowSeconds));
  const dated = (e: SecondSetEntry): boolean => e.state !== 'waiting' || (e.until !== undefined && e.until <= latest);
  if (ended.length === 0 && sets.every(dated)) return { sets, passes, ended };
  return {
    sets: sets.filter((e) => !ended.includes(e)).map((e) => (dated(e) ? e : { ...e, until: latest })),
    passes: ended.length === 0 ? passes : passes.filter((p) => !ended.some((e) => e.peer === p.peer && e.passId === p.passId)),
    ended,
  };
}

/** The shared body of issuing a pass. PRIVATE: the optional id source and clock are test seams and must never be reachable from the shipped entry point. */
async function issueGatePassWith(ownerFingerprint: string, peerFingerprint: string, idSource?: () => Uint8Array, nowSeconds?: number): Promise<{ passId: string; seq: number }> {
  requireUnlockedBook();
  if (typeof peerFingerprint !== 'string' || peerFingerprint.length === 0) throw new Error('a pass is issued to a person: the fingerprint is required');
  const pass = bytesToHex(newGatePass());
  return updateGatePasses(ownerFingerprint)((held) => {
    if (held.state === 'unreadable') throw new Error('the pass book is unreadable; refusing to write over it');
    const list = held.state === 'ok' ? held.value.passes : [];
    const passId = freshPassId(new Set(list.map((e) => e.passId)), idSource);
    const seq = nextGatePassSeq(held.state === 'ok' ? held.value.hwm : 0, nowSeconds ?? realNowSeconds());
    return { write: { hwm: seq, passes: [...list, { passId, pass, peer: peerFingerprint, seq }] }, result: { passId, seq } };
  });
}

/** Issue a fresh pass to one person. The new id is a fresh random value drawn INSIDE the compare-and-swap and checked against the book, so it can never repeat; the sequence is the next of the book's one counter (nextGatePassSeq). */
export async function issueGatePass(ownerFingerprint: string, peerFingerprint: string): Promise<{ passId: string; seq: number }> {
  return issueGatePassWith(ownerFingerprint, peerFingerprint);
}

/** TESTS ONLY: issue with a chosen source of ids, to exercise the repeat and the stuck-source cases. No shipped file may reference this (a test pins it). */
export async function _issueGatePassWithIdSourceForTests(ownerFingerprint: string, peerFingerprint: string, idSource: () => Uint8Array): Promise<{ passId: string; seq: number }> {
  return issueGatePassWith(ownerFingerprint, peerFingerprint, idSource);
}

/** TESTS ONLY: issue at a chosen clock (unix seconds), to exercise the time floor, the backwards clock and the cap. No shipped file may reference this (a test pins it). */
export async function _issueGatePassWithClockForTests(ownerFingerprint: string, peerFingerprint: string, nowSeconds: number): Promise<{ passId: string; seq: number }> {
  return issueGatePassWith(ownerFingerprint, peerFingerprint, undefined, nowSeconds);
}

/** A block: take out every pass issued to one person. Returns how many were removed. One update. */
export async function removeGatePassesOfPeer(ownerFingerprint: string, peerFingerprint: string): Promise<number> {
  requireUnlockedBook();
  return updateGatePasses(ownerFingerprint)((held) => {
    if (held.state === 'unreadable') throw new Error('the pass book is unreadable; refusing to write over it');
    if (held.state === 'absent') return { result: 0 };
    const kept = held.value.passes.filter((e) => e.peer !== peerFingerprint);
    const removed = held.value.passes.length - kept.length;
    return removed === 0 ? { result: 0 } : { write: { hwm: held.value.hwm, passes: kept }, result: removed };
  });
}

/**
 * Re-issue EVERYTHING in one update: every person who held any pass gets exactly ONE fresh pass with a fresh id, and EVERY one of them gets the SAME sequence S, the next of the book's
 * one counter (nextGatePassSeq), with the mark set to S. One shared value, because a spread of values (one more for each person) would let each person read their rank off their
 * sequence, and so the size of the contact book. A receiver compares sequences only within its own pair, S is above the old mark and so above anything any person held, and the next
 * issue is at least S + 1. The cap is checked once, up front, so the call cannot run out part-way: it throws and writes nothing. Every old pass and id is gone in the same commit. The
 * caller then tells each person. Returns the new {person, id, seq} list. An empty book writes nothing.
 * NOT FOR LINKS THAT HAVE A PAIR KEY (plan v10, rule 7): the numbers of a complete set are frozen on both phones, and new ones here would make the two count another rank. No app code calls it.
 */
async function replaceAllGatePassesWith(ownerFingerprint: string, nowSeconds?: number): Promise<Array<{ peer: string; passId: string; seq: number }>> {
  requireUnlockedBook();
  const now = nowSeconds ?? realNowSeconds();
  return updateGatePasses(ownerFingerprint)((held) => {
    if (held.state === 'unreadable') throw new Error('the pass book is unreadable; refusing to write over it');
    if (held.state === 'absent' || held.value.passes.length === 0) return { result: [] };
    const taken = new Set(held.value.passes.map((e) => e.passId)); // a new id is never an old one
    const peers = [...new Set(held.value.passes.map((e) => e.peer))];
    const seq = nextGatePassSeq(held.value.hwm, now);
    const fresh: IssuedGatePass[] = [];
    for (const peer of peers) {
      const passId = freshPassId(taken);
      taken.add(passId);
      fresh.push({ passId, pass: bytesToHex(newGatePass()), peer, seq });
    }
    return { write: { hwm: seq, passes: fresh }, result: fresh.map((f) => ({ peer: f.peer, passId: f.passId, seq: f.seq })) };
  });
}

export async function replaceAllGatePasses(ownerFingerprint: string): Promise<Array<{ peer: string; passId: string; seq: number }>> {
  return replaceAllGatePassesWith(ownerFingerprint);
}

/** TESTS ONLY: re-issue everything at a chosen clock (unix seconds). No shipped file may reference this (a test pins it). */
export async function _replaceAllGatePassesWithClockForTests(ownerFingerprint: string, nowSeconds: number): Promise<Array<{ peer: string; passId: string; seq: number }>> {
  return replaceAllGatePassesWith(ownerFingerprint, nowSeconds);
}

// ── The owner's OUTBOUND passes (the ones other people issued TO the owner) ──────────────────────────────────────────────────────────────────────────────
// What the owner presents to write to a person who gates their mailbox: that person's pass, its id, and their v2 mailbox id. ONE owner-sealed record, ONE entry per person (a
// re-issue REPLACES it in one compare-and-swap, so the old pass is gone). Unlike the inbound book these are NOT recoverable from the recovery phrase (the other person chose them), so
// the passphrase-authenticated vault carries the list (VaultKeys.gate_outbound, optional and additive); exportAll and every other export never do. Nothing calls them yet.
const GATE_OUTBOUND_RECORD_ID = 'gate:outbound-passes'; // reserved AAD id
function gateOutboundSettingKey(ownerFingerprint: string): string {
  return `gate_outbound:${ownerFingerprint}`;
}

export interface OutboundGatePass {
  /** The person who issued it (their fingerprint). One entry per person. */
  peer: string;
  /** Their label for the pair: 16 bytes as 32 lowercase hex characters. */
  passId: string;
  /** The pass: 32 bytes as 64 lowercase hex characters. */
  pass: string;
  /** Their v2 mailbox id: 'mbx2_' and 64 lowercase hex characters. */
  peerMailboxId: string;
  /** The issuer's per-pair issue sequence (0..2^32-1), minted by THEM, +1 on every new pass they give this owner. A restore or a set never goes lower. Not secret. */
  seq: number;
}

/** The strict reader of the list. Exact fields, exact widths, lower-case hex, a v2 mailbox id, one entry per person; anything else is null (never partly used). */
export function parseOutboundGatePasses(x: unknown): OutboundGatePass[] | null {
  if (!Array.isArray(x)) return null;
  const out: OutboundGatePass[] = [];
  const seen = new Set<string>();
  for (const e of x as unknown[]) {
    if (!e || typeof e !== 'object' || Array.isArray(e)) return null;
    const r = e as Record<string, unknown>;
    if (Object.keys(r).length !== 5) return null;
    const { peer, passId, pass, peerMailboxId, seq } = r;
    if (typeof peer !== 'string' || !CANONICAL_PEER_ID.test(peer)) return null; // W1: the canonical durable id, the one domain the latch and the book share
    if (typeof passId !== 'string' || !/^[0-9a-f]{32}$/.test(passId)) return null;
    if (typeof pass !== 'string' || !/^[0-9a-f]{64}$/.test(pass)) return null;
    if (typeof peerMailboxId !== 'string' || !/^mbx2_[0-9a-f]{64}$/.test(peerMailboxId)) return null;
    if (typeof seq !== 'number' || !Number.isInteger(seq) || seq < 0 || seq > 0xffffffff) return null;
    if (seen.has(peer)) return null;
    seen.add(peer);
    out.push({ peer, passId, pass, peerMailboxId, seq });
  }
  return out;
}

async function sealOutboundGatePasses(ownerFingerprint: string, list: OutboundGatePass[], snap: SessionSnapshot): Promise<unknown> {
  if (!_sessionKey) throw new Error('Session locked — refusing to store the outbound passes unencrypted (fail-closed)');
  return encryptContactRecord(snap.key, GATE_OUTBOUND_RECORD_ID, ownerFingerprint, list);
}

export const readOutboundGatePasses = (ownerFingerprint: string): Promise<SealedRead<OutboundGatePass[]>> =>
  readSealed(ownerFingerprint, gateOutboundSettingKey(ownerFingerprint), GATE_OUTBOUND_RECORD_ID, parseOutboundGatePasses);

const updateOutboundGatePasses = (ownerFingerprint: string): Update<OutboundGatePass[]> =>
  notifyingUpdate(ownerFingerprint, updateSealed<OutboundGatePass[]>(ownerFingerprint, gateOutboundSettingKey(ownerFingerprint), GATE_OUTBOUND_RECORD_ID, parseOutboundGatePasses, (v, snap) => sealOutboundGatePasses(ownerFingerprint, v, snap)));

/** One person's pass, or null when none is held. Locked or an unreadable record THROWS: an unreadable list is never taken for an empty one. */
export async function getOutboundGatePass(ownerFingerprint: string, peerFingerprint: string): Promise<OutboundGatePass | null> {
  requireUnlockedBook();
  const r = await readOutboundGatePasses(ownerFingerprint);
  if (r.state === 'unreadable') throw new Error('the outbound passes are unreadable; refusing to treat them as empty');
  if (r.state === 'absent') return null;
  return r.value.find((e) => e.peer === peerFingerprint) ?? null;
}

/**
 * Keep this person's pass: ONE update that REPLACES any entry the person already had (the old pass and id are gone) and leaves everyone else. NEVER LOWER: a lower issue sequence than the
 * one held, or the same sequence with a different pass, THROWS and writes nothing (the same pass again is a no-op). A bad entry is refused before anything is read. THE LATCH GATES THIS WAY IN:
 * `isLatched` is REQUIRED (no default, so forgetting it cannot fail open) and is asked ONCE for exactly this person, after the entry is checked; true, an unknown answer (null) and a throw all
 * REFUSE and write nothing. The latch is read just before the update, not inside it: a block that lands in between is cleaned by the drop that a block ends with and by the unlock sweep.
 */
export async function setOutboundGatePass(ownerFingerprint: string, entry: OutboundGatePass, isLatched: (peer: string) => Promise<boolean | null>): Promise<void> {
  requireUnlockedBook();
  if (!parseOutboundGatePasses([entry])) throw new Error('not a valid outbound pass; nothing was written');
  if (typeof isLatched !== 'function') throw new Error('the latch check is required; nothing was written');
  let latched: boolean | null;
  try {
    latched = await isLatched(entry.peer);
  } catch {
    latched = null;
  }
  if (latched !== false) throw new Error(latched === true ? 'this person is latched (blocked or removed); nothing was written' : 'whether this person is latched cannot be known; nothing was written');
  await updateOutboundGatePasses(ownerFingerprint)((held) => {
    if (held.state === 'unreadable') throw new Error('the outbound passes are unreadable; refusing to write over them');
    const list = held.state === 'ok' ? held.value : [];
    const mine = list.find((e) => e.peer === entry.peer);
    if (mine && mine.seq > entry.seq) throw new Error('an older pass than the one held; nothing was written');
    if (mine && mine.seq === entry.seq) {
      if (mine.pass === entry.pass && mine.passId === entry.passId && mine.peerMailboxId === entry.peerMailboxId) return { result: undefined };
      throw new Error('a different pass with the same sequence as the one held; nothing was written');
    }
    return { write: [...list.filter((e) => e.peer !== entry.peer), { ...entry }], result: undefined };
  });
}

/**
 * Delete ONE person's pass (a live block or remove ends with this; so does the unlock sweep): one update that removes only that row. A person with no row, or no list at all, is a no-op
 * that writes NOTHING. An unreadable list THROWS (it is never "nothing to delete" and never written over); a locked session throws; a peer that is not a canonical durable id is refused,
 * never matched loosely.
 */
export async function deleteOutboundGatePass(ownerFingerprint: string, peer: string): Promise<void> {
  requireUnlockedBook();
  if (typeof peer !== 'string' || !CANONICAL_PEER_ID.test(peer)) throw new Error('not a canonical person id; nothing was deleted');
  await updateOutboundGatePasses(ownerFingerprint)((held) => {
    if (held.state === 'unreadable') throw new Error('the outbound passes are unreadable; refusing to delete from them');
    if (held.state !== 'ok' || !held.value.some((e) => e.peer === peer)) return { result: undefined };
    return { write: held.value.filter((e) => e.peer !== peer), result: undefined };
  });
}

/** THE one rule for dropping latched people's rows from a list, pure: the rows to keep and how many were dropped. The restore (held rows) and the unlock sweep both call it. */
function withoutLatched(list: readonly OutboundGatePass[], latched: ReadonlySet<string>): { kept: OutboundGatePass[]; dropped: number } {
  const kept = list.filter((e) => !latched.has(e.peer));
  return { kept, dropped: list.length - kept.length };
}

/**
 * The UNLOCK SWEEP: delete the row of every person the stored records latch (the restore's own rule, latchedPeersForRestore over the device's records alone), in one update. It completes a
 * Block or Remove whose drop failed. An UNKNOWN latch set deletes NOTHING (reported as such): it is never read as "everyone" and never as "nobody". An unreadable list is reported and never
 * written over. Counts only, never an id.
 */
export type OutboundSweepReport = { outcome: 'dropped' | 'nothing-to-drop' | 'unknown' | 'unreadable'; dropped: number };
export async function dropLatchedOutboundForOwner(ownerFingerprint: string): Promise<OutboundSweepReport> {
  requireUnlockedBook();
  const latched = await latchedPeersForRestore(ownerFingerprint, undefined);
  if (latched === null) return { outcome: 'unknown', dropped: 0 };
  const report = (outcome: OutboundSweepReport['outcome'], dropped = 0): OutboundSweepReport => ({ outcome, dropped });
  return updateOutboundGatePasses(ownerFingerprint)((held) => {
    if (held.state === 'unreadable') return { result: report('unreadable') };
    if (held.state !== 'ok') return { result: report('nothing-to-drop') };
    const { kept, dropped } = withoutLatched(held.value, latched);
    return dropped === 0 ? { result: report('nothing-to-drop') } : { write: kept, result: report('dropped', dropped) };
  });
}

/**
 * The UNLOCK SWEEP for trust: take away the sealed grant of every person the stored records latch (the same set, by the same rule, as the outbound sweep above), in one update. It completes a
 * Block or Remove whose revoke failed. An UNKNOWN latch set revokes NOTHING (reported as such): it is never read as "everyone" and never as "nobody". An unreadable grants record is
 * reported and never written over (it already reads as no grants at all). Counts only, never an id.
 */
export async function revokeLatchedTrustForOwner(ownerFingerprint: string): Promise<OutboundSweepReport> {
  requireUnlockedBook();
  const latched = await latchedPeersForRestore(ownerFingerprint, undefined);
  if (latched === null) return { outcome: 'unknown', dropped: 0 };
  const report = (outcome: OutboundSweepReport['outcome'], dropped = 0): OutboundSweepReport => ({ outcome, dropped });
  if (latched.size === 0) return report('nothing-to-drop');
  return updateTrustGrants(ownerFingerprint)<OutboundSweepReport>((held) => {
    if (held.state === 'unreadable') return { result: report('unreadable') };
    if (held.state !== 'ok') return { result: report('nothing-to-drop') };
    const kept = held.value.filter((g) => !latched.has(g));
    const dropped = held.value.length - kept.length;
    return dropped === 0 ? { result: report('nothing-to-drop') } : { write: kept, result: report('dropped', dropped) };
  });
}

/**
 * The unlock sweep for a Trust tap that failed half-way. The tap makes the owner's sealed grant BEFORE it writes the contact record; if a lock or a fault lands between the two, the roll-back
 * cannot undo the grant (a locked store refuses the revoke), and a grant is left behind a contact whose record says not trusted. This takes such grants away, on POSITIVE evidence only: a
 * contact record that can be read and says not trusted (no trusted flag, and a level that is neither trusted nor verified). A record that cannot be read, or no record at all, revokes
 * NOTHING (an unreadable book is reported as unknown, never read as "nobody is trusted"); an unreadable grants record is reported and never written over. The record reader is injectable
 * for the tests. Counts only, never an id.
 */
export async function revokeGrantsTheRecordContradicts(
  ownerFingerprint: string,
  readContacts: () => Promise<unknown[]> = () => getAllContacts(ownerFingerprint),
): Promise<OutboundSweepReport> {
  requireUnlockedBook();
  const report = (outcome: OutboundSweepReport['outcome'], dropped = 0): OutboundSweepReport => ({ outcome, dropped });
  let rows: unknown[];
  try { rows = await readContacts(); } catch { return report('unknown'); }
  const contradicted = new Set<string>();
  for (const row of rows) {
    const c = (row ?? {}) as { fingerprint?: unknown; trusted?: unknown; trust_level?: unknown };
    const fp = canonicalPersonId(c.fingerprint) ?? '';
    if (!CANONICAL_PEER_ID.test(fp)) continue;
    const saysTrusted = c.trusted === true || c.trust_level === 'trusted' || c.trust_level === 'verified';
    if (!saysTrusted) contradicted.add(fp);
  }
  if (contradicted.size === 0) return report('nothing-to-drop');
  return updateTrustGrants(ownerFingerprint)<OutboundSweepReport>((held) => {
    if (held.state === 'unreadable') return { result: report('unreadable') };
    if (held.state !== 'ok') return { result: report('nothing-to-drop') };
    const kept = held.value.filter((g) => !contradicted.has(g));
    const dropped = held.value.length - kept.length;
    return dropped === 0 ? { result: report('nothing-to-drop') } : { write: kept, result: report('dropped', dropped) };
  });
}

/**
 * What a restore did with the carried outbound passes. 'missing' = contacts came back but the vault had no member (an older vault: those people must send a new pass).
 * Every person in the member is counted once: added + replaced + kept. `refusedLower` and `conflicts` are the two reasons a person is KEPT as held.
 */
export interface OutboundRestoreReport {
  state: 'none' | 'missing' | 'restored' | 'refused';
  /** People this device held nothing for: added. */
  added: number;
  /** People whose HELD pass had a lower sequence than the carried one: replaced by the newer. */
  replaced: number;
  /** People left exactly as held (a higher or equal sequence held). */
  kept: number;
  /** Of `kept`: the carried pass had a LOWER sequence than the held one (the older pass was refused). */
  refusedLower: number;
  /** Of `kept`: the SAME sequence but a different pass. Never resolved silently: the held one stays and this is reported. */
  conflicts: number;
  /** People the restore will LATCH (blocked or removed): no pass is stored for them, so a restored device holds no way to write to someone the owner blocked. A count only, never a fingerprint. */
  skippedLatched: number;
  /** Rows this device ALREADY HELD for a person the restore will latch: dropped in the same update (a held row must not survive a restore that says the person is blocked). A count only. */
  droppedHeldLatched: number;
}
const NO_OUTBOUND_CHANGE: Omit<OutboundRestoreReport, 'state'> = { added: 0, replaced: 0, kept: 0, refusedLower: 0, conflicts: 0, skippedLatched: 0, droppedHeldLatched: 0 };

/**
 * Who the re-latch will latch, for the outbound restore, which runs BEFORE the re-latch and so cannot read the live latches. Built from the backup's own CARRIED record (strictly parsed)
 * AND the stored record and removed list (the carried record has been applied by then, and the device may hold more): a UNION, so a failed apply cannot let a blocked person through.
 * The RULE is block-latch.ts's latchTargets, the one the re-latch itself uses. Returns null when the answer cannot be known (a carried record that is present but does not parse, a stored
 * record, removed list or book that cannot be read): the caller refuses the whole member rather than store anything unfiltered.
 */
export async function latchedPeersForRestore(ownerFingerprint: string, carriedSuppression: unknown): Promise<Set<string> | null> {
  const persons: string[] = [];
  const removed: string[] = [];
  if (carriedSuppression !== undefined && carriedSuppression !== null) {
    const carried = parseCarriedSuppression(carriedSuppression);
    if (carried === null) return null;
    persons.push(...carried.persons);
    removed.push(...carried.removed);
  }
  const record = await readSealed<SuppressionRecord>(ownerFingerprint, suppressionSettingKey(ownerFingerprint), SUPPRESSION_RECORD_ID, (x) => (isSuppressionRecord(x) ? x : null));
  if (record.state === 'unreadable') return null;
  if (record.state === 'ok') persons.push(...record.value.persons);
  const stored = await readRemovedList(ownerFingerprint);
  if (stored.state === 'unreadable') return null;
  if (stored.state === 'ok') removed.push(...stored.value);
  const bookIds = await getAllContacts(ownerFingerprint)
    .then((all) => all.map((x) => String((x as { fingerprint?: unknown }).fingerprint ?? '')).filter(Boolean))
    .catch(() => null);
  if (bookIds === null) return null; // the re-latch skips removed ids when the book is unreadable; here that is "unknown", and unknown refuses
  return latchTargets({ persons, removed, bookIds }).ids;
}

/**
 * Apply the vault's outbound member. STRICT: the whole list is parsed first and ANY bad entry refuses the whole member (reported, nothing written). BLOCKED PEOPLE GET NO PASS: `latched` is
 * who the re-latch will latch (latchedPeersForRestore), a block means vanish, and a stored pass is the means to write to that person; each such entry is skipped and counted, and a
 * `latched` of null (unknown) refuses the whole member, never stores it unfiltered. It is a REQUIRED argument with no default, so forgetting it cannot fail open. NEVER LOWER, per person, by the
 * issuer's sequence: a person not held is added; a HIGHER carried sequence replaces the held pass; a LOWER one is refused; the same sequence with the same pass is a no-op and with a
 * different pass is kept as held and reported as a conflict. One update, so a second restore changes nothing. An unreadable record on this device THROWS (it is never written over);
 * the caller treats a throw as best-effort.
 */
export async function restoreCarriedOutboundPasses(ownerFingerprint: string, carried: unknown, contactCount: number, latched: ReadonlySet<string> | null): Promise<OutboundRestoreReport> {
  requireUnlockedBook();
  if (carried === undefined) return { state: contactCount > 0 ? 'missing' : 'none', ...NO_OUTBOUND_CHANGE };
  const parsed = parseOutboundGatePasses(carried);
  if (!parsed || latched === null) return { state: 'refused', ...NO_OUTBOUND_CHANGE };
  const list = parsed.filter((e) => !latched.has(e.peer)); // the reader is strict (W1), so the key domain is the latch domain by construction
  const skippedLatched = parsed.length - list.length;
  return updateOutboundGatePasses(ownerFingerprint)((held) => {
    if (held.state === 'unreadable') throw new Error('the outbound passes are unreadable; refusing to write over them');
    const { kept: have, dropped } = withoutLatched(held.state === 'ok' ? held.value : [], latched);
    const heldBy = new Map(have.map((e) => [e.peer, e] as const));
    const report: OutboundRestoreReport = { state: 'restored', ...NO_OUTBOUND_CHANGE, skippedLatched, droppedHeldLatched: dropped };
    const next = new Map(heldBy);
    for (const e of list) {
      const mine = heldBy.get(e.peer);
      if (!mine) { next.set(e.peer, e); report.added += 1; }
      else if (e.seq > mine.seq) { next.set(e.peer, e); report.replaced += 1; }
      else {
        report.kept += 1;
        if (e.seq < mine.seq) report.refusedLower += 1;
        else if (e.pass !== mine.pass || e.passId !== mine.passId || e.peerMailboxId !== mine.peerMailboxId) report.conflicts += 1;
      }
    }
    return report.added + report.replaced + dropped === 0 ? { result: report } : { write: [...next.values()], result: report };
  });
}

// The first documents are checked once. Only their proven binding and state
// hash live here. Only the owner's passphrase vault can restore this record.
const PROVEN_IDENTITIES_RECORD_ID = 'contacts:proven-identities';
const provenIdentitiesSettingKey = (owner: string) => `proven_identities:${owner}`;
type ProvenIdentity = { did: string; current_fp: string; root: string };

export function parseProvenIdentities(input: unknown): ProvenIdentity[] | null {
  if (!Array.isArray(input)) return null;
  const dids = new Set<string>(), people = new Set<string>();
  const out: ProvenIdentity[] = [];
  for (const item of input) {
    if (!item || typeof item !== 'object' || Array.isArray(item) ||
        Object.keys(item).length !== 3 || !['did', 'current_fp', 'root'].every(k => Object.hasOwn(item, k))) return null;
    const { did, current_fp, root } = item;
    if (![did, current_fp, root].every(v => typeof v === 'string' && CANONICAL_PEER_ID.test(v))) return null;
    if (did === current_fp || dids.has(did) || people.has(current_fp)) return null;
    dids.add(did);
    people.add(current_fp);
    out.push({ did, current_fp, root });
  }
  return out;
}

// A missing row is empty. Even a present row with a missing payload is damage.
async function readIdentities(owner: string, pins?: Expect[]): Promise<ProvenIdentity[] | null> {
  const key = provenIdentitiesSettingKey(owner);
  const row = await txGet<SealedRow>('settings', key);
  pins?.push({ store: 'settings', key, expected: row });
  if (!row) return [];
  const held = await decodeSealed(row, owner, PROVEN_IDENTITIES_RECORD_ID, parseProvenIdentities);
  return held.state === 'ok' ? held.value : null;
}

// The list and the sealed rows it describes come from the same transaction.
type IdentityMembers = Pick<VaultContents['keys'], 'proven_identities' | 'proven_identities_left_out'>;
export async function readVaultBook(owner: string): Promise<{ contacts: ContactRecord[]; identityMembers: IdentityMembers }> {
  let rows: Record<string, unknown>[], setting: SealedRow | null;
  try {
    [rows, setting] = await txGetTogether([
      { store: 'contacts', index: 'owner', key: owner },
      { store: 'settings', key: provenIdentitiesSettingKey(owner) },
    ]) as [Record<string, unknown>[], SealedRow | null];
  } catch {
    return { contacts: await getAllContacts(owner, undefined, 'stored'), identityMembers: { proven_identities_left_out: true } };
  }
  const used = await rowsInUse(owner, rows);
  const contacts = await Promise.all(used.map(decryptContactIfNeeded));
  const identityMembers: IdentityMembers = {};
  if (setting) {
    const held = await decodeSealed(setting, owner, PROVEN_IDENTITIES_RECORD_ID, parseProvenIdentities);
    if (held.state !== 'ok') identityMembers.proven_identities_left_out = true;
    else if (held.value.length) identityMembers.proven_identities = { v: 1, list: held.value };
  }
  return { contacts, identityMembers };
}

type IdentityCounts = NonNullable<VaultContactsReport['provenIdentities']>;
const noIdentities: IdentityCounts = { restored: 0, held: 0, leftOut: 0, refused: 0, missing: 0 };
async function restoreIdentities(owner: string, keys: Partial<VaultContents['keys']> | undefined): Promise<IdentityCounts> {
  const member = keys?.proven_identities;
  if (member === undefined) return { ...noIdentities, missing: 1 };
  const list = member && member.v === 1 && Object.keys(member).length === 2 && keys.proven_identities_left_out === undefined
    ? parseProvenIdentities(member.list) : null;
  if (!list) return { ...noIdentities, refused: 1 };
  const self = spellingOf(owner);
  const snap = sealSnapshot();
  for (let attempt = 0; attempt < UPDATE_MAX_ATTEMPTS; attempt++) {
    const expects: Expect[] = [];
    const held = await readIdentities(owner, expects);
    if (!held) break;
    const byDid = new Map(held.map(e => [e.did, e]));
    const byKey = new Map(held.map(e => [e.current_fp, e]));
    const added: ProvenIdentity[] = [];
    const counts = { ...noIdentities };
    for (const e of list) {
      const prior = byDid.get(e.did) ?? byKey.get(e.current_fp);
      if (prior && prior.did === e.did && prior.current_fp === e.current_fp && prior.root === e.root) counts.held++;
      else if (prior || e.did === self || e.current_fp === self) counts.leftOut++;
      else added.push(e);
    }
    if (!added.length) return counts;
    assertLive(snap);
    const op = await sealIdentities(owner, [...held, ...added], snap);
    if (await sealedCommit(await openDB(), [epochExpectOf(snap), ...expects], [op])) return { ...counts, restored: added.length };
  }
  return { ...noIdentities, leftOut: list.length };
}

// Same rule as removal, with no row excluded. Never replace a damaged list.
async function tidyIdentities(owner: string) {
  const memory = _people;
  const snap = sealSnapshot();
  const expects: Expect[] = [];
  const entries = await readIdentities(owner, expects);
  if (!entries?.length) return;
  const pins: Expect[] = [];
  const book = await getAllContacts(owner, pins, 'stored');
  const change = await retainedIdentities(owner, entries, book, pins, snap, memory, expects);
  if (change.ops.length) await sealedCommit(await openDB(), [epochExpectOf(snap), ...change.expects], change.ops);
}

async function identityMap(owner: string, pins?: Expect[], strict = false) {
  const entries = await readIdentities(owner, pins).catch(error => {
    if (pins || strict) throw error; // a commit cannot proceed without a compare
    return null;
  });
  // Strict: a list that is there but does not open or parse throws; no list at all is an empty one, as on the default road.
  if (strict && entries === null) throw new Error('the identity list cannot be read');
  return new Map(entries?.map(entry => [entry.current_fp, entry]));
}

async function openContact(raw: Record<string, unknown>, identities: ReadonlyMap<string, ProvenIdentity>, memory: PeopleMemory) {
  const row = await decryptContactIfNeeded(raw);
  await joinIdentity(raw, row, identities, memory);
  return row;
}

async function joinIdentity(raw: Record<string, unknown>, row: ContactRecord, identities: ReadonlyMap<string, ProvenIdentity>, memory: PeopleMemory | null) {
  if (!identities.size) return;
  const who = await rememberedPerson(raw, row, memory);
  const held = who.binds && identities.get(who.person);
  if (held) {
    row.did = held.did;
    row.current_fp = held.current_fp;
  }
}

// `memory` is taken by the caller in its FIRST step, before anything is awaited: a lock or a switch on the way replaces _people, and what is
// worked out after it goes into the old map, which nothing reads any more. null = use what is remembered, add nothing.
async function rememberedPerson(raw: Record<string, unknown>, row: ContactRecord, memory: PeopleMemory | null) {
  const key = `${row.owner_fingerprint}|${row.id}`;
  const known = (memory ?? _people).get(key);
  if (known && sameStoredRow(known.row, raw)) return known.who;
  const who = await personRowOf(row.id, row);
  memory?.set(key, { row: raw, who });
  return who;
}

async function identityOp(owner: string, entries: ProvenIdentity[], people: PersonRow[], snap: SessionSnapshot): Promise<TxOp> {
  const present = new Set(people.filter(p => p.binds).map(p => p.person));
  const remaining = entries.filter(e => present.has(e.current_fp));
  return sealIdentities(owner, remaining, snap);
}

async function sealIdentities(owner: string, remaining: ProvenIdentity[], snap: SessionSnapshot): Promise<TxOp> {
  const value = await encryptContactRecord(snap.key, PROVEN_IDENTITIES_RECORD_ID, owner, remaining);
  return { store: 'settings', value: { key: provenIdentitiesSettingKey(owner), value } };
}

// Use the very envelopes that will be compared, including on old books.
async function peopleInBook(book: ContactRecord[], pins: Expect[], memory: PeopleMemory | null, removed?: string) {
  const byId = new Map(book.map(row => [row.id, row]));
  const people: PersonRow[] = [];
  for (const pin of pins) {
    if (pin.store !== 'contacts' || pin.key === removed || !pin.expected) continue;
    people.push(await rememberedPerson(pin.expected, byId.get(pin.key)!, memory));
  }
  return people;
}

/**
 * What a Remove owes the list. The list row is always compared, so a recording that lands on the way is seen. It is written only when an entry has to leave
 * (no remaining row's own keys give its id) or when it can't be read. Compared beside it: only the rows that keep an entry here. An edit of anybody else must not stop a Remove.
 * So a contact without keys that is linked to exactly these keys during the Remove loses its DID. That never gives one, and the first document can be recorded again.
 */
async function identitiesAfterRemoval(owner: string, id: string, book: ContactRecord[], pins: Expect[], snap: SessionSnapshot, memory: PeopleMemory): Promise<ContactWriteExtra> {
  const expects: Expect[] = [];
  const entries = await readIdentities(owner, expects);
  if (entries?.length === 0) return { expects, ops: [] };
  return retainedIdentities(owner, entries, book, pins, snap, memory, expects, id);
}

async function retainedIdentities(owner: string, entries: ProvenIdentity[] | null, book: ContactRecord[], pins: Expect[], snap: SessionSnapshot, memory: PeopleMemory, expects: Expect[], id?: string): Promise<ContactWriteExtra> {
  const listed = new Set(entries?.map(e => e.current_fp));
  const keeping = (await peopleInBook(book, entries ? pins : [], memory, id)).filter(p => p.binds && listed.has(p.person));
  const kept = new Set(keeping.map(p => p.person));
  if (entries && entries.every(e => kept.has(e.current_fp))) return { expects, ops: [] };
  const rows = new Set(keeping.map(p => p.id));
  expects.push(...pins.filter(pin => pin.store === 'contacts' && rows.has(pin.key)));
  return { expects, ops: [await identityOp(owner, entries ?? [], keeping, snap)] };
}

type RecordIdentityResult = 'recorded' | 'same' | 'conflict' | 'no-contact' | { refused: string; heldId?: string };

export interface FirstDocument { first: Uint8Array; firstKeys: Uint8Array }

function checkedIdentity({ first, firstKeys }: FirstDocument): ProvenIdentity | { refused: string } {
  if (!(first instanceof Uint8Array) || !(firstKeys instanceof Uint8Array)) return { refused: 'bytes' };
  const doc = readFirst(first);
  if (!doc.ok) return { refused: doc.reason };
  const keys = readFirstKeys(firstKeys, doc.value);
  if (!keys.ok) return { refused: keys.reason };
  return { did: bytesToHex(doc.value.did), current_fp: bytesToHex(doc.value.fingerprint), root: bytesToHex(doc.value.stateHash) };
}

export type IdentityCollision = 'held-did' | 'held-number' | 'own-did';
type IdentityDecision = Exclude<RecordIdentityResult, 'recorded'> |
  { collision: IdentityCollision; heldId?: string } | { next: ProvenIdentity[]; answer: { id: string } };

async function decideIdentity(owner: string, entry: ProvenIdentity, people: PersonRow[], expects: Expect[],
  adding?: { id: string; standing: BlockStanding }): Promise<IdentityDecision> {
  const { did, current_fp: currentId, root } = entry;
  if (currentId === spellingOf(owner)) return { refused: 'self' };
  const answer = whoAnswers(people, currentId);
  if (answer?.blocked) return 'no-contact';
  const standing = adding?.standing ?? await blockStanding(owner, currentId);
  if (standing.kind === 'on-list' || standing.latch === 'frozen') return 'no-contact';
  if (standing.latch === 'unreadable' || (standing.kind === 'cannot-tell' && !standing.noList)) return { refused: 'unreadable-blocks' };
  if (did === spellingOf(owner)) return { collision: 'own-did' };
  if (!answer || !people.some(p => p.binds && p.person === currentId && p.id === answer.id)) return 'no-contact';
  if (!adding) expects.push(...standing.pins);
  const entries = await readIdentities(owner, expects);
  if (!entries) return { refused: 'unreadable' };
  // A new row cannot make an orphan into a prior claim.
  const carriers = new Map(people.filter(p => p.binds && p.id !== adding?.id).map(p => [p.person, p.id]));
  const held = entries.filter(e => carriers.has(e.current_fp));
  const numbered = held.find(e => e.did === currentId);
  if (numbered) return { collision: 'held-number', heldId: carriers.get(numbered.current_fp) };
  const other = held.find(e => e.did === did && e.current_fp !== currentId);
  if (other) return { collision: 'held-did', heldId: carriers.get(other.current_fp) };
  const previous = held.find(e => e.current_fp === currentId);
  if (previous) return previous.did === did && previous.root === root ? 'same' : 'conflict';
  return { next: [...held, entry], answer };
}

// Only a card can ask for this write. A collision stops the add, while a block or
// an unreadable list leaves the ordinary contact and its manifest to commit alone.
async function identityForAdd(record: ContactRecord, entry: ProvenIdentity, remaining: PersonRow[],
  standing: BlockStanding, expects: Expect[], snap: SessionSnapshot, admit?: AdmitDocumentSource): Promise<TxOp[]> {
  const owner = record.owner_fingerprint;
  const people = [...remaining, await personRowOf(record.id, record)];
  const decision = await decideIdentity(owner, entry, people, expects, { id: record.id, standing });
  if (typeof decision === 'string' || 'refused' in decision) {
    admit?.decided?.({ kind: 'none' });
    return [];
  }
  if ('collision' in decision) {
    if (admit) throw new AdmitIdentityCollisionError(decision.collision, decision.heldId);
    throw new ContactRefused(decision.collision, 'Identity conflict', decision.heldId);
  }
  admit?.decided?.({ kind: 'recorded' });
  return [await identityOp(owner, decision.next, people, snap)];
}

let recordFirstIdentityBeforeWriteForTests: (() => Promise<void>) | null = null;
/** Test seam: runs after an identity decision and before its write is built, on every recordFirstIdentity attempt. */
export function setRecordFirstIdentityBeforeWriteForTests(hook: (() => Promise<void>) | null): void {
  recordFirstIdentityBeforeWriteForTests = hook;
}

export async function recordFirstIdentity(owner: string, first: Uint8Array, firstKeys: Uint8Array): Promise<RecordIdentityResult> {
  const entry = checkedIdentity({ first, firstKeys });
  if ('refused' in entry) return entry;
  const currentId = entry.current_fp;
  const session = sealSnapshot();
  const manifest = contactManifestSettingKey(owner);
  for (let attempt = 0; attempt < UPDATE_MAX_ATTEMPTS; attempt++) {
    assertLive(session);
    const memory = _people;
    const expects: Expect[] = [{ store: 'settings', key: manifest, expected: await txGet<StoredRow>('settings', manifest) }];
    let book: ContactRecord[];
    try { book = await getAllContacts(owner, expects, 'stored'); }
    catch { assertLive(session); return { refused: 'unreadable-contact' }; }
    const people = await peopleInBook(book, expects, memory);
    const decision = await decideIdentity(owner, entry, people, expects);
    if (typeof decision === 'string' || 'refused' in decision) return decision;
    if ('collision' in decision) return { refused: decision.collision, ...(decision.heldId !== undefined ? { heldId: decision.heldId } : {}) };
    const { next, answer } = decision;
    if (recordFirstIdentityBeforeWriteForTests) await recordFirstIdentityBeforeWriteForTests();
    const extra = async (snap: SessionSnapshot) => {
      assertLive(session);
      return { expects, ops: [await identityOp(owner, next, people, snap)] };
    };
    // A null patch skips the entire CAS, including extra. Compare the same raw
    // book on both roads so a Verify in that gap forces a fresh decision.
    try {
      const contact = book.find(row => row.id === answer.id)!;
      if (carriesOwnerStamp(contact)) {
        const result = await casWithin(ownerVerifyCasIO, answer.id, (row) => carryStamp(row, currentId), extra);
        if (result.applied) return 'recorded';
      }
      if (await commitExtra(extra)) return 'recorded';
    } catch (error) {
      if (!(error instanceof ContactConflictError) && !(error instanceof Error && error.message === 'Contact not found')) throw error;
    }
  }
  throw new ContactConflictError('record identity', UPDATE_MAX_ATTEMPTS);
}


// ── The waiting person's FIRST-identity document rows ─────────────────────────────────────────────────────────────────────────────────────────────
// One sealed settings row per person waiting at the Gate. The row id is `gate_document:<owner>:<rowId>`, rowId = HMAC(the owner's own Gate-document row-id
// key, the person's canonical id). That key is derived from indexBase/indexSalt under its own label (never the index key), so the index migration never moves
// these rows. The whole row key is the AAD, so the sealed bytes cannot be moved to another person or owner. The collection is row-local operational Gate state:
// it rides only the passphrase-sealed vault beside `gate`, never a plaintext export.
export type AdmitIdentityOutcome =
  | { kind: 'recorded' }
  | { kind: 'none' }
  | { kind: 'collision'; collision: IdentityCollision; heldId?: string };

/** The named refusal of an Admit of somebody new whose document collides with an identity already held. Nothing of the Admit was written. */
export class AdmitIdentityCollisionError extends Error {
  readonly code = 'admit-identity-collision' as const;
  constructor(public readonly collision: IdentityCollision, public readonly heldId?: string) {
    super('the identity in the answer collides with one already held; the person was not admitted');
    this.name = 'AdmitIdentityCollisionError';
  }
}

interface GateDocumentValue { v: 1; first: string; firstKeys: string }

/** The strict reader of one plaintext document row: exactly {v:1,first,firstKeys}, both base64 strings. Anything else is unreadable, never partly used. */
export function parseGateDocumentValue(x: unknown): GateDocumentValue | null {
  if (!x || typeof x !== 'object' || Array.isArray(x)) return null;
  const r = x as Record<string, unknown>;
  if (Object.keys(r).sort().join() !== 'first,firstKeys,v') return null;
  if (r.v !== 1 || typeof r.first !== 'string' || typeof r.firstKeys !== 'string') return null;
  try {
    if (toBase64(fromBase64(r.first)) !== r.first || toBase64(fromBase64(r.firstKeys)) !== r.firstKeys) return null;
  } catch { return null; }
  return { v: 1, first: r.first, firstKeys: r.firstKeys };
}

// Local to this device. This row is neither an owner key nor proof of a passphrase.
const ownDocumentKey = (owner: string) => `own_document:${owner}`;
type OwnDocument = FirstDocument & { did: string; stateHash: string };

export class OwnDocumentConflict extends Error {
  constructor() {
    super('The recovery words and the document on this device identify different roots.');
    this.name = 'OwnDocumentConflict';
  }
}

function checkOwnDocument(owner: string, doc: FirstDocument): OwnDocument | null {
  const checked = checkedIdentity(doc);
  if ('refused' in checked || checked.current_fp !== owner) return null;
  return { first: doc.first, firstKeys: doc.firstKeys, did: checked.did, stateHash: checked.root };
}

async function openOwnDocument(owner: string, row: StoredRow, key: CryptoKey): Promise<OwnDocument | null> {
  if (!row || row.key !== ownDocumentKey(owner) || typeof row.value !== 'string') return null;
  try {
    const payload = JSON.parse(row.value);
    if (payload?.enc_version !== CONTACT_ENC_VERSION || typeof payload.iv !== 'string' ||
        typeof payload.ciphertext !== 'string' || Object.keys(payload).length !== 3) return null;
    const value = parseGateDocumentValue(await decryptContactRecord(key, ownDocumentKey(owner), owner, payload));
    if (!value) return null;
    return checkOwnDocument(owner, { first: fromBase64(value.first), firstKeys: fromBase64(value.firstKeys) });
  } catch {
    return null;
  }
}

/** The owner's own first document, as this device holds it. 'unreadable' isn't always damage: an owner who isn't the active one reads so too, however sound the row is. */
export async function ownDocument(owner: string): Promise<'none' | 'locked' | 'unreadable' | OwnDocument> {
  try {
    const row = await txGet<StoredRow>('settings', ownDocumentKey(owner));
    if (row === null) return 'none';
    if (!_sessionKey) return 'locked';
    const snap = sealSnapshot();
    const doc = await openOwnDocument(owner, row, snap.key);
    if (await getActiveFingerprint() !== owner || snap.revoked) return _sessionKey ? 'unreadable' : 'locked';
    return doc ?? 'unreadable';
  } catch {
    return 'unreadable';
  }
}

async function sealOwnDocument(owner: string, doc: FirstDocument, snap: SessionSnapshot) {
  const key = ownDocumentKey(owner);
  const body = { v: 1, first: toBase64(doc.first), firstKeys: toBase64(doc.firstKeys) };
  return { key, value: await holdSealer(owner, () => snap).seal(key, body) };
}

function requireSameDocument(held: OwnDocument, doc: OwnDocument) {
  if (held.did !== doc.did || held.stateHash !== doc.stateHash) throw new OwnDocumentConflict();
}

// Check before session initialization can write migrations. Check again at the write.
export async function assertOwnDocumentBeforeRestore(owner: string, passphrase: string, document: FirstDocument) {
  const doc = checkOwnDocument(owner, document);
  if (!doc) throw new Error('Invalid first document for this identity');
  const row = await txGet<StoredRow>('settings', ownDocumentKey(owner));
  if (!row) return;
  if (_sessionKey) {
    const current = await openOwnDocument(owner, row, _sessionKey);
    if (current) requireSameDocument(current, doc);
  }
  const salt = (await txGet<{ value: string }>('settings', 'key_encryption_salt'))?.value;
  if (!salt) return;
  const held = await openOwnDocument(owner, row, await keyPerSalt(passphrase)(salt));
  if (held) requireSameDocument(held, doc);
}

async function documentForReseal(owner: string) {
  const key = ownDocumentKey(owner);
  const row = await txGet<StoredRow>('settings', key);
  if (!row) return { key, row, doc: null };
  if (!_sessionKey) throw new LegacyDeviceRefused('does-not-open');
  const snap = sealSnapshot();
  const doc = await openOwnDocument(owner, row, snap.key);
  assertLive(snap);
  if (!doc) throw new LegacyDeviceRefused('unreadable-record');
  return { key, row, doc };
}

// Call only with the public output of seed preparation, never with imported fields.
export async function storeOwnDocument(owner: string, document: FirstDocument): Promise<void> {
  const doc = checkOwnDocument(owner, { first: document.first.slice(), firstKeys: document.firstKeys.slice() });
  if (!doc) throw new Error('Invalid first document for this identity');
  const snap = sealSnapshot();
  const key = ownDocumentKey(owner);
  const row = await txGet<StoredRow>('settings', key);
  const held = await openOwnDocument(owner, row, snap.key);
  assertLive(snap);
  if (held) {
    requireSameDocument(held, doc);
    return;
  }
  const value = await sealOwnDocument(owner, doc, snap);
  const written = await sealedCommit(await openDB(), [
    { store: 'settings', key, expected: row }, epochExpectOf(snap),
  ], [{ store: 'settings', value }]);
  if (!written) throw new Error('The identity document changed during the write');
}

function gateDocumentRowPrefix(ownerFingerprint: string): string {
  return `gate_document:${ownerFingerprint}:`;
}

async function gateDocumentRowIdKey(ownerFingerprint: string): Promise<CryptoKey> {
  const keys = _contactKeys;
  if (!keys) throw new Error('Session locked — refusing to derive a Gate document row id. Call initSessionKey() first.');
  let p = _gateDocumentRowIdKeys.get(ownerFingerprint);
  if (!p) {
    const map = _gateDocumentRowIdKeys;
    p = deriveGateDocumentRowIdKey(keys, ownerFingerprint);
    map.set(ownerFingerprint, p);
    p.catch(() => map.delete(ownerFingerprint));
  }
  return p;
}

/** The full settings key of one person's waiting-document row. Capitals and separators in `peer` canonicalize to the same person. Throws when locked. */
export async function gateDocumentRowKey(ownerFingerprint: string, peer: string): Promise<string> {
  const person = canonicalPersonId(peer);
  if (!person) throw new Error('not a canonical person id; no Gate document row');
  const mac = await crypto.subtle.sign('HMAC', await gateDocumentRowIdKey(ownerFingerprint), new TextEncoder().encode(person));
  return `${gateDocumentRowPrefix(ownerFingerprint)}${bytesToHex(new Uint8Array(mac))}`;
}

/** The document is cryptographically good and about exactly this canonical person. */
function firstDocumentForPerson(document: FirstDocument | null | undefined, person: string): boolean {
  if (!document) return false;
  const checked = checkedIdentity(document);
  return !('refused' in checked) && checked.current_fp === person;
}

async function sealGateDocument(ownerFingerprint: string, key: string, document: FirstDocument, snap: SessionSnapshot): Promise<TxOp> {
  if (!_sessionKey) throw new Error('Session locked — refusing to store a Gate document row unencrypted (fail-closed)');
  const value: GateDocumentValue = { v: 1, first: toBase64(document.first), firstKeys: toBase64(document.firstKeys) };
  // The identity-hold sealer is the one existing row-key-AAD sealer in this store; reusing it keeps every collection's encryption path classified by the static tests.
  const blob = await holdSealer(ownerFingerprint, () => snap).seal(key, value);
  return { store: 'settings', value: { key, value: blob } };
}

let gateAnswerDocumentReadForTests: ((read: GateDocumentRowRead, person: string) => Promise<void>) | null = null;
/** Test seam: runs immediately after a verified answer reads its Gate-document row, inside that answer's attempt. */
export function setGateAnswerDocumentReadForTests(hook: ((read: GateDocumentRowRead, person: string) => Promise<void>) | null): void {
  gateAnswerDocumentReadForTests = hook;
}

export interface GateDocumentRowRead {
  key: string;
  /** The exact stored row read, null when absent. This is what every delete or overwrite pins. */
  row: StoredRow | null;
  /** Present only when the row opens, parses strictly, and its document is good for this person. */
  document?: FirstDocument;
}

/** Read one waiting-document row. Absent, damaged, wrongly sealed, malformed and cryptographically bad are told apart from LOCKED: the first four yield no document; locked throws. */
export async function readGateDocumentRow(ownerFingerprint: string, peer: string): Promise<GateDocumentRowRead> {
  const person = canonicalPersonId(peer);
  if (!person) throw new Error('not a canonical person id; no Gate document row');
  if (!_sessionKey) throw new Error('Session locked — cannot read a Gate document row');
  const key = await gateDocumentRowKey(ownerFingerprint, person);
  const row = ((await txGet<StoredRow>('settings', key)) ?? null) as StoredRow | null;
  if (!row || typeof (row as { value?: unknown }).value !== 'string') return { key, row };
  try {
    const plain = parseGateDocumentValue(await holdSealer(ownerFingerprint, pinnedSnapshot()).open(key, (row as { value: string }).value));
    if (!plain) return { key, row };
    const document = { first: fromBase64(plain.first), firstKeys: fromBase64(plain.firstKeys) };
    return firstDocumentForPerson(document, person) ? { key, row, document } : { key, row };
  } catch (e) {
    if (e instanceof KeyEpochMoved || !_sessionKey) throw e;
    return { key, row };
  }
}

/** What one Admit attempt chose: the document to use (the card's first when good, otherwise the Gate's), and the exact Gate row bytes read in that same attempt. */
export interface AdmitDocumentRead {
  document?: FirstDocument;
  /** True when `document` is the card document that won precedence, false when it came from the Gate row. */
  fromCard?: boolean;
  gateRow: { key: string; row: StoredRow | null };
}

/** The per-attempt document source handed to the add. `decided` hears the outcome of the identity decision made in that attempt. */
export interface AdmitDocumentSource {
  read(person: string, snap: SessionSnapshot): Promise<AdmitDocumentRead>;
  decided?(outcome: AdmitIdentityOutcome): void;
}

/** The document choice for an Admit: a good card document counts first; when the card has none or a bad one, a good document at the Gate counts. The Gate row is returned either way. */
export function makeAdmitDocumentSource(ownerFingerprint: string, card?: FirstDocument | null): AdmitDocumentSource {
  return {
    async read(person) {
      const gateRow = await readGateDocumentRow(ownerFingerprint, person);
      const canonical = canonicalPersonId(person) as string;
      const cardGood = firstDocumentForPerson(card, canonical);
      const document = cardGood ? card as FirstDocument : gateRow.document;
      return { ...(document ? { document, fromCard: cardGood } : {}), gateRow: { key: gateRow.key, row: gateRow.row } };
    },
  };
}

/** The pin and delete of exactly the row bytes read. A null row is pinned too, so one written between the look and the commit is never deleted unseen. */
function gateDocumentDeleteRows(key: string, row: StoredRow | null): ContactWriteExtra {
  return {
    expects: [{ store: 'settings', key, expected: row }],
    ops: row ? [{ store: 'settings', delete: key }] : [],
  };
}

/** Read and pin/delete a person's waiting-document row when no caller already carries the exact read. */
async function readGateDocumentDeleteRows(ownerFingerprint: string, peer: string): Promise<ContactWriteExtra> {
  // A legacy Gate id need not be a canonical person id. Such an id can never have a document row (the writer canonicalizes first), so cleanup has nothing to pin or delete for it.
  if (!canonicalPersonId(peer)) return { expects: [], ops: [] };
  const read = await readGateDocumentRow(ownerFingerprint, peer);
  return gateDocumentDeleteRows(read.key, read.row);
}

/** Rows whose person no longer waits are swept once after an unlock. If the Gate record itself cannot be read, nothing is swept. Each delete is in ONE commit that pins both Gate rows
 * and every document row it deletes: an answer landing between the look and the delete loses the commit, never its document.
 */
let gateDocumentSweepBeforeCommitForTests: ((rows: ReadonlyArray<{ key: string; row: StoredRow | null }>, ownerFingerprint: string) => Promise<void>) | null = null;
/** Test seam: runs after the sweep has read the rows it will delete and before it writes their compare-and-commit. */
export function setGateDocumentSweepBeforeCommitForTests(hook: ((rows: ReadonlyArray<{ key: string; row: StoredRow | null }>, ownerFingerprint: string) => Promise<void>) | null): void {
  gateDocumentSweepBeforeCommitForTests = hook;
}

export async function sweepGateDocumentsForOwner(ownerFp: string): Promise<{ outcome: 'swept' | 'nothing-to-do' | 'unreadable'; swept: number }> {
  let outcome: 'swept' | 'nothing-to-do' | 'unreadable' = 'nothing-to-do';
  let swept = 0;
  await casRetry('gate-documents-sweep', async () => {
    outcome = 'nothing-to-do';
    swept = 0;
    const snap = sealSnapshot();
    const gateKey = atrestGateSettingKey(ownerFp);
    const gateRow = (await txGet<Record<string, unknown>>('settings', gateKey)) ?? null;
    const legacyGateRow = (await txGet<Record<string, unknown>>('settings', GROW_GATE_ARRIVALS_KEY)) ?? null;
    let bag: Record<string, GateArrival>;
    try {
      bag = (await readGateBagForWrite(ownerFp, gateRow, legacyGateRow)).bag;
    } catch (e) {
      if (e instanceof AtRestUnreadableError) { outcome = 'unreadable'; return true; }
      throw e;
    }
    const waitingRows = new Set<string>();
    for (const id of Object.keys(bag)) {
      const person = canonicalPersonId(id);
      if (person) waitingRows.add(await gateDocumentRowKey(ownerFp, person));
    }
    const rows: Array<{ key: string; row: StoredRow | null }> = [];
    for (const key of (await txKeysWithPrefix('settings', gateDocumentRowPrefix(ownerFp))).slice().sort()) {
      if (waitingRows.has(key)) continue;
      rows.push({ key, row: ((await txGet<StoredRow>('settings', key)) ?? null) as StoredRow | null });
    }
    swept = rows.length;
    if (rows.length === 0) return true;
    if (gateDocumentSweepBeforeCommitForTests) await gateDocumentSweepBeforeCommitForTests(rows, ownerFp);
    outcome = 'swept';
    return sealedCommit(await openDB(), [
      { store: 'settings', key: gateKey, expected: gateRow },
      { store: 'settings', key: GROW_GATE_ARRIVALS_KEY, expected: legacyGateRow },
      ...rows.map(({ key, row }) => ({ store: 'settings' as const, key, expected: row })),
      epochExpectOf(snap),
    ], rows.map(({ key }) => ({ store: 'settings' as const, delete: key })));
  });
  return { outcome, swept };
}

// ── The owner's PAIR KEYS (K: one secret per person, made at the joiner's Admit, carried once in the joiner-response) ───────────────────────────────────
// #1105 M1b. ONE owner-sealed record, ONE entry per person, listed in OWNER_SEALED_SETTINGS. K is a long-lived pair secret, so: never in exportAll, the plaintext
// or encrypted backup, an import or a contact.update; only the passphrase-sealed vault carries it, together with the passes of the same
// link (links-backup.ts). FIRST K WINS per person: a different K for a person who already has one is a CONFLICT that
// writes nothing and is returned for the caller to report; the same K again writes nothing. A Remove / Block deletes the person's K in the same commit as both
// passes (Flint 611, M4), so a re-Grow can store a fresh one. Every change is ONE compare-and-swap (updateSealed). Nothing calls these yet.
const PAIR_KEYS_RECORD_ID = 'trust:pair-keys'; // reserved AAD id
function pairKeysSettingKey(ownerFingerprint: string): string {
  return `pair_keys:${ownerFingerprint}`;
}

export interface PairKeyEntry {
  /** The person (their canonical durable id, 64 lower-case hex). */
  peer: string;
  /** K: 32 bytes as 64 lower-case hex. */
  key: string;
}

const PAIR_KEY_HEX = /^[0-9a-f]{64}$/;

/** The strict reader of the list: exactly {peer, key}, a canonical person id, 64 lower-case hex, one entry per person; anything else is null (never partly used). */
export function parsePairKeys(x: unknown): PairKeyEntry[] | null {
  if (!Array.isArray(x)) return null;
  const out: PairKeyEntry[] = [];
  const seen = new Set<string>();
  for (const e of x as unknown[]) {
    if (!e || typeof e !== 'object' || Array.isArray(e)) return null;
    const r = e as Record<string, unknown>;
    if (Object.keys(r).length !== 2) return null;
    const { peer, key } = r;
    if (typeof peer !== 'string' || !CANONICAL_PEER_ID.test(peer)) return null;
    if (typeof key !== 'string' || !PAIR_KEY_HEX.test(key)) return null;
    if (seen.has(peer)) return null;
    seen.add(peer);
    out.push({ peer, key });
  }
  return out;
}

async function sealPairKeys(ownerFingerprint: string, list: PairKeyEntry[], snap: SessionSnapshot): Promise<unknown> {
  if (!_sessionKey) throw new Error('Session locked — refusing to store the pair keys unencrypted (fail-closed)');
  return encryptContactRecord(snap.key, PAIR_KEYS_RECORD_ID, ownerFingerprint, list);
}

export const readPairKeys = (ownerFingerprint: string): Promise<SealedRead<PairKeyEntry[]>> =>
  readSealed(ownerFingerprint, pairKeysSettingKey(ownerFingerprint), PAIR_KEYS_RECORD_ID, parsePairKeys);

const updatePairKeys = (ownerFingerprint: string): Update<PairKeyEntry[]> =>
  updateSealed<PairKeyEntry[]>(ownerFingerprint, pairKeysSettingKey(ownerFingerprint), PAIR_KEYS_RECORD_ID, parsePairKeys, (v, snap) => sealPairKeys(ownerFingerprint, v, snap));

function requireCanonicalPeer(peer: unknown): asserts peer is string {
  if (typeof peer !== 'string' || !CANONICAL_PEER_ID.test(peer)) throw new Error('not a canonical person id; nothing was changed');
}

/** One person's K, or null when none is held. Locked or an unreadable record THROWS: an unreadable record is never "no key". */
export async function getPairKey(ownerFingerprint: string, peer: string): Promise<string | null> {
  requireUnlockedBook();
  requireCanonicalPeer(peer);
  const r = await readPairKeys(ownerFingerprint);
  if (r.state === 'unreadable') throw new Error('the pair keys are unreadable; refusing to treat them as empty');
  if (r.state === 'absent') return null;
  return r.value.find((e) => e.peer === peer)?.key ?? null;
}

/**
 * Keep this person's K. FIRST K WINS: 'stored' (new), 'same' (this exact K is already held; nothing written) or 'conflict' (a DIFFERENT K is held; nothing written,
 * the held one stays, the caller reports it). A bad person or key is refused before anything is read, and the error never carries the key.
 */
export async function setPairKey(ownerFingerprint: string, peer: string, key: string): Promise<'stored' | 'same' | 'conflict'> {
  requireUnlockedBook();
  requireCanonicalPeer(peer);
  if (typeof key !== 'string' || !PAIR_KEY_HEX.test(key)) throw new Error('not a pair key (32 bytes as 64 lower-case hex); nothing was written');
  return updatePairKeys(ownerFingerprint)<'stored' | 'same' | 'conflict'>((held) => {
    if (held.state === 'unreadable') throw new Error('the pair keys are unreadable; refusing to write over them');
    const list = held.state === 'ok' ? held.value : [];
    const mine = list.find((e) => e.peer === peer);
    if (mine) return { result: mine.key === key ? 'same' : 'conflict' };
    return { write: [...list, { peer, key }], result: 'stored' };
  });
}

/**
 * Delete an UNREADABLE pair-keys row, the store's reset pattern (as resetTrustLineTables): only while unlocked (a locked session reads every row as unreadable), and only if
 * the row is still exactly the unreadable one that was read, so a good row written in between is never erased. Any other state is left alone.
 */
async function resetUnreadablePairKeys(ownerFingerprint: string): Promise<'reset' | 'not-unreadable' | 'raced'> {
  const key = pairKeysSettingKey(ownerFingerprint);
  const row = await txGet<SealedRow>('settings', key);
  if (!row) return 'not-unreadable';
  if (!_sessionKey) throw new Error('Session locked — refusing to reset the pair keys (fail-closed)');
  const snap = sealSnapshot(); // BEFORE the decision is made on the row: the read, the decision and the commit are judged by one session
  const held = await decodeSealed(row, ownerFingerprint, PAIR_KEYS_RECORD_ID, parsePairKeys);
  if (held.state !== 'unreadable') return 'not-unreadable';
  const won = await sealedCommit(await openDB(), [{ store: 'settings', key, expected: row as StoredRow }, epochExpectOf(snap)], [{ store: 'settings', delete: key }]);
  return won ? 'reset' : 'raced';
}

/**
 * Delete ONE person's K (the M4 Remove / Block reset): 'deleted'; or 'absent' (no K for them, or no record at all) which writes NOTHING. Locked throws; a person id
 * that is not canonical is refused, never matched loosely.
 * An UNREADABLE record is RESET, never a refusal (Flint 635, Archie 636): Remove / Block must never be stoppable by our own storage fault. The unreadable row is
 * deleted (resetUnreadablePairKeys: exact row, one compare-and-swap) and 'reset' is returned, so the caller shows a visible notice: every K is lost and those trust
 * lines stay dark until a re-Grow (fails closed), while a blocked person staying reachable would fail open. Reading and storing still refuse an unreadable record
 * and never write over it.
 */
export async function deletePairKey(ownerFingerprint: string, peer: string): Promise<'deleted' | 'absent' | 'reset'> {
  requireUnlockedBook();
  requireCanonicalPeer(peer);
  for (let attempt = 1; attempt <= UPDATE_MAX_ATTEMPTS; attempt += 1) {
    const r = await updatePairKeys(ownerFingerprint)<'deleted' | 'absent' | 'unreadable'>((held) => {
      if (held.state === 'unreadable') return { result: 'unreadable' };
      if (held.state !== 'ok' || !held.value.some((e) => e.peer === peer)) return { result: 'absent' };
      return { write: held.value.filter((e) => e.peer !== peer), result: 'deleted' };
    });
    if (r !== 'unreadable') return r;
    if ((await resetUnreadablePairKeys(ownerFingerprint)) === 'reset') return 'reset';
    // 'not-unreadable' or 'raced': the row changed in between; decide again on the newer row.
  }
  throw new Error('The pair keys changed too often while one was being deleted; nothing was written');
}

// ── The owner's SECOND SETS (plan v8 "Two sets for a while") ────────────────────────────────────────────────────────────────────────────────────
// A set is one unit: a pass the owner issued to a person, its id, and the pair key K that goes with it. The pass book can hold two passes for one person; the pair-key list
// can't (FIRST K WINS, setPairKey stays as it is). So a set that isn't the person's current one lives here: ONE owner-sealed record, at most SETS_PER_STATE waiting and as many leaving per person, with the
// set's pass id (its pass and seq are in the pass book), its K, and 'waiting' (made at this owner's own Accept, not yet proved by a frame from the other side) or 'leaving'
// (an older or a losing set: it goes on receiving until an ordinary frame under the current set has come). Listed in OWNER_SEALED_SETTINGS; never in exportAll, a plain backup or an import; the passphrase-sealed vault
// carries it with the rest of the link (links-backup.ts). K is never logged and never put in an error message.
const SECOND_SETS_RECORD_ID = 'trust:second-sets'; // reserved AAD id
function secondSetsSettingKey(ownerFingerprint: string): string {
  return `second_sets:${ownerFingerprint}`;
}

export interface SecondSetEntry {
  /** The person (canonical durable id, 64 lower-case hex). */
  peer: string;
  /** The id of the pass in the pass book that belongs to this set (32 lower-case hex). */
  passId: string;
  /** K of this set: 32 bytes as 64 lower-case hex. */
  key: string;
  state: 'waiting' | 'leaving';
  /** Only on a waiting set, only `true`: before this Accept the sheet said that the link is made anew. When the set completes, the Verify stamp and the Trust grant go in the same commit. */
  anew?: true;
  /** Only on a waiting set, only `true`: the giver's proven answer to it came from another svrnty server, so it wasn't taken. The contact's page says so while this set waits. */
  elsewhere?: true;
  /** Only on a waiting set: the invite it was made for. The same invite accepted again carries this same set; another invite gets a set of its own. */
  invite?: string;
  /** Only on a waiting set: the other side has admitted a LATER set that I joined (its letter came), and this is the id of my pass in that one. The first ordinary frame under the current
   *  set ends this one, if the named set is current, leaving or gone by then. */
  endsAt?: string;
  /** Only on a waiting set: from this second (whole seconds since 1970) it is over and nothing completes it (endWaitingSets). None = made before sets had an age; the sweep writes one. */
  until?: number;
}

/** The strict reader: exactly {peer, passId, key, state}, plus `anew`, `elsewhere` (only `true`), `invite`, `endsAt` and `until` on a waiting set, exact widths, no pass named twice, at most
 *  SETS_PER_STATE of each state per person; anything else is null (the record is then unreadable, never partly used). Every writer asks it first (sealSecondSets). */
export function parseSecondSets(x: unknown): SecondSetEntry[] | null {
  if (!Array.isArray(x)) return null;
  const out: SecondSetEntry[] = [];
  const seen = new Set<string>();
  for (const e of x as unknown[]) {
    if (!e || typeof e !== 'object' || Array.isArray(e)) return null;
    const r = e as Record<string, unknown>;
    const { peer, passId, key, state } = r;
    const marks = (['anew', 'elsewhere'] as const).filter((k) => k in r);
    const texts = (['invite', 'endsAt'] as const).filter((k) => k in r);
    const extra = [...marks, ...texts, ...('until' in r ? ['until'] : [])];
    if (Object.keys(r).length !== 4 + extra.length || marks.some((k) => r[k] !== true) || (extra.length > 0 && state !== 'waiting')) return null;
    if ('until' in r && !(Number.isSafeInteger(r.until) && (r.until as number) > 0)) return null;
    if ('invite' in r && !isInviteId(r.invite)) return null;
    if ('endsAt' in r && !(typeof r.endsAt === 'string' && /^[0-9a-f]{32}$/.test(r.endsAt))) return null;
    if (typeof peer !== 'string' || !CANONICAL_PEER_ID.test(peer)) return null;
    if (typeof passId !== 'string' || !/^[0-9a-f]{32}$/.test(passId)) return null;
    if (typeof key !== 'string' || !PAIR_KEY_HEX.test(key)) return null;
    if (state !== 'waiting' && state !== 'leaving') return null;
    if (seen.has(passId) || out.filter((o) => o.peer === peer && o.state === state).length >= SETS_PER_STATE) return null;
    seen.add(passId);
    out.push({ peer, passId, key, state, ...Object.fromEntries(extra.map((k) => [k, r[k]])) });
  }
  return out;
}

const isInviteId = (x: unknown): x is string => typeof x === 'string' && x.length > 0 && x.length <= 256;
async function sealSecondSets(ownerFingerprint: string, list: SecondSetEntry[], snap: SessionSnapshot): Promise<unknown> {
  if (parseSecondSets(list) === null) throw new Error('not a second-set list its own reader accepts; nothing was written');
  if (!_sessionKey) throw new Error('Session locked — refusing to store the second sets unencrypted (fail-closed)');
  return encryptContactRecord(snap.key, SECOND_SETS_RECORD_ID, ownerFingerprint, list);
}

/** TESTS ONLY: a pass book at a chosen mark (the clock is cut at GATE_SEQ_LINE, so no clock reaches the top). */
export async function _writeGateBookForTests(ownerFingerprint: string, book: GateBook): Promise<void> {
  const snap = sealSnapshot();
  await commitExtra(async () => ({ expects: [], ops: [{ store: 'settings', value: { key: gatePassesSettingKey(ownerFingerprint), value: await sealGatePasses(ownerFingerprint, book, snap) } }] }));
}
/** TESTS ONLY: write the sealed second-set record as given (strict reader first). Nothing in the app writes 'leaving' before M2; tests plant it here. */
export async function _writeSecondSetsForTests(ownerFingerprint: string, list: SecondSetEntry[]): Promise<void> {
  requireUnlockedBook();
  if (parseSecondSets(list) === null) throw new Error('not a valid second-set list');
  const snap = sealSnapshot();
  if (!(await sealedCommit(await openDB(), [epochExpectOf(snap)], [{ store: 'settings', value: { key: secondSetsSettingKey(ownerFingerprint), value: await sealSecondSets(ownerFingerprint, list, snap) } }]))) throw new Error('the second sets were not written');
}

export const readSecondSets = (ownerFingerprint: string): Promise<SealedRead<SecondSetEntry[]>> =>
  readSealed(ownerFingerprint, secondSetsSettingKey(ownerFingerprint), SECOND_SETS_RECORD_ID, parseSecondSets);

/** What the joiner makes BEFORE the commit (plan v8 R3: making them takes time). The pass id and seq are drawn inside the commit, from the book it pins. */
export interface FreshJoinerSet {
  /** 32 random bytes as 64 lower-case hex. */
  pass: string;
  /** K: 32 random bytes as 64 lower-case hex. */
  key: string;
}

/** A fresh pass and K from the platform CSPRNG. Nothing is stored. */
export function makeFreshJoinerSet(): FreshJoinerSet {
  return { pass: bytesToHex(newGatePass()), key: bytesToHex(crypto.getRandomValues(new Uint8Array(32))) };
}

/** The set a commit decided on: the fresh one, or the one already waiting for this person (`reused`). */
export interface JoinerSetDecision {
  passId: string;
  pass: string;
  seq: number;
  key: string;
  reused: boolean;
}

/**
 * The rows of the joiner's set for ONE person, to be committed in the same transaction as the contact (admitWithVisibility's `more`). Both rows read here are pinned:
 * the commit lands only if neither changed since.
 * - `invite` names the invite this Accept answers. A set already waiting FOR THAT INVITE, whose pass is still in the book, is the answer again: the same set, with a new
 *   end date (two taps and two tabs make one set the same way). A set that is over is not found here: it goes first, and the invite gets a fresh one.
 * - Another invite (or none named) gets a fresh set: the pass goes into the book, K into the second-set record as 'waiting'. Older waiting sets STAY and go on receiving: the other
 *   side may have admitted one of them already (plan v10; v8 sent the same set again, and a pair could then never link anew). A waiting entry whose pass is gone (a Block) goes.
 * - The new pass's number is above the person's current set (nextSetSeq), so the new set wins on both phones.
 * `saidAnew`: the sheet told the owner, before this Accept, that the link is made anew. It is kept with that waiting set (also with one that waits already for this invite), and it goes with the set.
 * An unreadable book or record THROWS: nothing is written over it. `decided` is called in every attempt; the last call is the set of the attempt that committed.
 */
export async function joinerSetRows(ownerFingerprint: string, peer: string, fresh: FreshJoinerSet, decided: (d: JoinerSetDecision) => void, nowSeconds?: number, boundSnap?: SessionSnapshot, saidAnew = false, invite: string | null = null): Promise<ContactWriteExtra> {
  requireUnlockedBook();
  requireCanonicalPeer(peer);
  if (!/^[0-9a-f]{64}$/.test(fresh.pass) || !PAIR_KEY_HEX.test(fresh.key)) throw new Error('not a fresh set (pass and key are 32 bytes as 64 lower-case hex); nothing was written');
  if (invite !== null && !isInviteId(invite)) throw new Error('not an invite id; nothing was written');
  const bookKey = gatePassesSettingKey(ownerFingerprint);
  const outKey = gateOutboundSettingKey(ownerFingerprint);
  const setsKey = secondSetsSettingKey(ownerFingerprint);
  const bookRow = (await txGet<SealedRow>('settings', bookKey)) ?? null;
  const outRow = (await txGet<SealedRow>('settings', outKey)) ?? null;
  const setsRow = (await txGet<SealedRow>('settings', setsKey)) ?? null;
  const book = await decodeSealed(bookRow, ownerFingerprint, GATE_PASSES_RECORD_ID, parseGateBook);
  const out = await decodeSealed(outRow, ownerFingerprint, GATE_OUTBOUND_RECORD_ID, parseOutboundGatePasses);
  const sets = await decodeSealed(setsRow, ownerFingerprint, SECOND_SETS_RECORD_ID, parseSecondSets);
  if (book.state === 'unreadable') throw new Error('the pass book is unreadable; refusing to write over it');
  if (out.state === 'unreadable') throw new Error('the passes from others are unreadable; nothing was written');
  if (sets.state === 'unreadable') throw new Error('the second sets are unreadable; refusing to write over them');
  const expects: Expect[] = [
    { store: 'settings', key: bookKey, expected: bookRow as StoredRow },
    { store: 'settings', key: outKey, expected: outRow as StoredRow },
    { store: 'settings', key: setsKey, expected: setsRow as StoredRow },
  ];
  const now = nowSeconds ?? realNowSeconds();
  const until = now + WAITING_SET_LIFE_S;
  const storedPasses = book.state === 'ok' ? book.value.passes : [];
  // This person's sets that are over go FIRST: the same invite after its set's end gets a fresh pass and key, never the old ones back. Other people's are the sweep's, which leaves their mark.
  const storedSets = sets.state === 'ok' ? sets.value : [];
  const over = endWaitingSets(storedSets.filter((e) => e.peer === peer), storedPasses, now);
  const list = storedSets.filter((e) => !over.ended.includes(e));
  const passes = over.passes;
  const passOf = (e: SecondSetEntry) => passes.find((p) => p.passId === e.passId && p.peer === peer);
  const snap = boundSnap ?? sealSnapshot();
  const mine = invite === null ? undefined : list.find((e) => e.peer === peer && e.state === 'waiting' && e.invite === invite);
  const held = mine && passOf(mine);
  if (mine && held) {
    decided({ passId: held.passId, pass: held.pass, seq: held.seq, key: mine.key, reused: true });
    // The answer goes out again, so its letter can come that much later. Two taps in the same second write nothing.
    if (mine.until === until && (!saidAnew || mine.anew) && passes === storedPasses) return { expects, ops: [] };
    const marked = list.map((e): SecondSetEntry => (e === mine ? { ...mine, ...(saidAnew ? { anew: true as const } : {}), until } : e));
    const ops: TxOp[] = [{ store: 'settings', value: { key: setsKey, value: await sealSecondSets(ownerFingerprint, marked, snap) } }];
    if (passes !== storedPasses) ops.push({ store: 'settings', value: { key: bookKey, value: await sealGatePasses(ownerFingerprint, { hwm: (book as { value: GateBook }).value.hwm, passes }, snap) } });
    return { expects, ops };
  }
  const passId = freshPassId(new Set(passes.map((e) => e.passId)));
  const { seq, hwm } = nextSetSeq(book.state === 'ok' ? book.value.hwm : 0, currentTop(passes, out.state === 'ok' ? out.value : [], list, peer), now);
  const next = capSets(
    [...list.filter((e) => e.peer !== peer || e.state !== 'waiting' || passOf(e)), { peer, passId, key: fresh.key, state: 'waiting', ...(saidAnew ? { anew: true as const } : {}), ...(invite === null ? {} : { invite }), until }],
    [...passes, { passId, pass: fresh.pass, peer, seq }], peer,
  );
  decided({ passId, pass: fresh.pass, seq, key: fresh.key, reused: false });
  return {
    expects,
    ops: [
      { store: 'settings', value: { key: bookKey, value: await sealGatePasses(ownerFingerprint, { hwm, passes: next.passes }, snap) } },
      { store: 'settings', value: { key: setsKey, value: await sealSecondSets(ownerFingerprint, next.sets, snap) } },
    ],
  };
}

/**
 * Read back after the commit: is exactly this set stored for this person, waiting (the second-set entry names this pass id and K, and the book holds this pass
 * id, pass and seq for them)? The joiner carries a set only when this is true, so the giver never gets a pass the joiner didn't store (plan v8 M1j).
 * Locked or an unreadable record THROWS.
 */
export async function joinerSetIsStored(ownerFingerprint: string, peer: string, d: Pick<JoinerSetDecision, 'passId' | 'pass' | 'seq' | 'key'>): Promise<boolean> {
  requireUnlockedBook();
  requireCanonicalPeer(peer);
  const book = await readGateBook(ownerFingerprint);
  const sets = await readSecondSets(ownerFingerprint);
  if (book.state === 'unreadable' || sets.state === 'unreadable') throw new Error('the pass book or the second sets are unreadable');
  if (book.state !== 'ok' || sets.state !== 'ok') return false;
  if (!sets.value.some((e) => e.peer === peer && e.state === 'waiting' && e.passId === d.passId && e.key === d.key)) return false;
  return book.value.passes.some((p) => p.passId === d.passId && p.peer === peer && p.pass === d.pass && p.seq === d.seq);
}

/** Does a set WAIT for this person (made at the owner's own Accept, not yet proved)? Locked or an unreadable record THROWS; a caller that shows a state reads that as 'none'. */
export async function hasWaitingSet(ownerFingerprint: string, peer: string): Promise<boolean> {
  requireUnlockedBook();
  requireCanonicalPeer(peer);
  const sets = await readSecondSets(ownerFingerprint);
  if (sets.state === 'unreadable') throw new Error('the second sets are unreadable');
  return sets.state === 'ok' && sets.value.some((e) => e.peer === peer && e.state === 'waiting');
}

/** This person's waiting and leaving sets, oldest first: { passId, key, state }. For the carrier's INBOUND path: a frame that came in on such a set's pass is judged with THAT key, never
 *  with the current one (plan v8 "A set is one unit"). Locked or an unreadable record THROWS; K never appears in the error. */
export async function secondSetsFor(ownerFingerprint: string, peer: string): Promise<Array<{ passId: string; key: string; state: 'waiting' | 'leaving' }>> {
  requireUnlockedBook();
  requireCanonicalPeer(peer);
  const sets = await readSecondSets(ownerFingerprint);
  if (sets.state === 'unreadable') throw new Error('the second sets are unreadable');
  return sets.state === 'ok' ? sets.value.filter((x) => x.peer === peer).map((e) => ({ passId: e.passId, key: e.key, state: e.state })) : [];
}

// ── M4: a Remove or a Block takes the person's WHOLE set in the SAME commit (plan v8:142 "Both passes, the pair key and a waiting or leaving set go with the person. A new Grow
// afterwards makes a new key."). One builder for both: removeContact adds it to its delete, the Block adds it to its flag write (blockContactWithSets), so a stale K can never meet
// a pass issued after an Unblock (K-2): the K, every pass this owner issued to them, the pass they issued to this owner, and any waiting or leaving set leave together or not at all.

/**
 * The rows that take ONE person's set out, to be committed in the same transaction as the Remove's delete or the Block's flag (`ContactWriteExtra`). Each of the seven records is
 * read once here and pinned, ALSO when it is absent or does not hold the person (compared, nothing written): the commit lands only if none changed since, so a pass issued or a set
 * started for this person between the read and the commit makes the commit retry and take it too. Locked THROWS before anything is decided (a locked session reads every record as
 * unreadable). The id is cleaned by canonicalPersonId first (capitals, colons, spaces); one that is still not a person id (a keyless contact) gives no rows.
 * An UNREADABLE record is RESET (its exact row deleted in the same commit), never a refusal: a Remove or a Block must never be stoppable by our own storage fault (as
 * deletePairKey). Every one of these records fails closed when lost (no K: the line stays dark until a re-Grow; no pass: nobody gets in on it). THE BOUND: such a record is deleted WHOLE,
 * so every OTHER person's entries in it go too (they re-pair or are issued a new pass); a record this build cannot read includes one written by a newer build, so an OLDER
 * build meeting a newer format of one of these records resets them at its first Block or Remove. `reset` names the lost
 * records; with no `reset`, one console line counts them (record kinds only, never a person id or a key).
 */
export async function personSetsLeaveRows(ownerFingerprint: string, peer: string, reset?: (records: string[]) => void, boundSnap?: SessionSnapshot): Promise<ContactWriteExtra & { took: boolean; counted: boolean }> {
  requireUnlockedBook();
  const person = canonicalPersonId(peer); // the same person however the contact was saved (capitals, colons, spaced groups)
  if (person === null) return { expects: [], ops: [], took: false, counted: false };
  const snap = boundSnap ?? sealSnapshot(); // an unbound caller fixes one before any read; a composed commit hands the attempt's own
  const expects: Expect[] = [];
  const ops: TxOp[] = [];
  const lost: string[] = [];
  const one = async <T>(name: string, key: string, recordId: string, parse: (x: unknown) => T | null, without: (v: T) => T | null, seal: (v: T) => Promise<unknown>): Promise<void> => {
    const row = (await txGet<SealedRow>('settings', key)) ?? null;
    const held = await decodeSealed(row, ownerFingerprint, recordId, parse);
    if (held.state === 'absent') { expects.push({ store: 'settings', key, expected: null }); return; } // pinned absent: one written meanwhile makes the commit retry
    if (held.state === 'unreadable') {
      expects.push({ store: 'settings', key, expected: row as StoredRow });
      ops.push({ store: 'settings', delete: key });
      lost.push(name);
      return;
    }
    const next = without(held.value);
    if (next === null) { expects.push({ store: 'settings', key, expected: row as StoredRow }); return; } // the person is not in it: nothing written, but pinned
    expects.push({ store: 'settings', key, expected: row as StoredRow });
    ops.push({ store: 'settings', value: { key, value: await seal(next) } });
  };
  await one('pass-book', gatePassesSettingKey(ownerFingerprint), GATE_PASSES_RECORD_ID, parseGateBook,
    (b) => (b.passes.some((e) => e.peer === person) ? { hwm: b.hwm, passes: b.passes.filter((e) => e.peer !== person) } : null), // the mark stays: a later issue never goes lower
    (b) => sealGatePasses(ownerFingerprint, b, snap));
  await one('outbound-passes', gateOutboundSettingKey(ownerFingerprint), GATE_OUTBOUND_RECORD_ID, parseOutboundGatePasses,
    (l) => (l.some((e) => e.peer === person) ? l.filter((e) => e.peer !== person) : null),
    (l) => sealOutboundGatePasses(ownerFingerprint, l, snap));
  await one('pair-keys', pairKeysSettingKey(ownerFingerprint), PAIR_KEYS_RECORD_ID, parsePairKeys,
    (l) => (l.some((e) => e.peer === person) ? l.filter((e) => e.peer !== person) : null),
    (l) => sealPairKeys(ownerFingerprint, l, snap));
  await one('second-sets', secondSetsSettingKey(ownerFingerprint), SECOND_SETS_RECORD_ID, parseSecondSets,
    (l) => (l.some((e) => e.peer === person) ? l.filter((e) => e.peer !== person) : null),
    (l) => sealSecondSets(ownerFingerprint, l, snap));
  await one('unanswered-sets', unansweredSetsSettingKey(ownerFingerprint), UNANSWERED_SETS_RECORD_ID, parseUnansweredSets,
    (l) => (l.some((e) => e.peer === person) ? l.filter((e) => e.peer !== person) : null),
    (l) => sealUnansweredSets(ownerFingerprint, l, snap));
  await one('ended-invites', endedInvitesSettingKey(ownerFingerprint), ENDED_INVITES_RECORD_ID, parseEndedInvites,
    (l) => (l.includes(person) ? l.filter((e) => e !== person) : null),
    (l) => sealEndedInvites(ownerFingerprint, l, snap));
  await one('held-answers', heldAnswersSettingKey(ownerFingerprint), HELD_ANSWERS_RECORD_ID, parseHeldAnswers,
    (l) => (l.some((e) => e.peer === person) ? l.filter((e) => e.peer !== person) : null),
    (l) => sealHeldAnswers(ownerFingerprint, l, snap));
  // `took`: one of the records above changed (what the trust-evidence mirror reads); the viewer rows and the counter below never count.
  const took = ops.length > 0;
  // The sender's viewer rows (know-viewer-store.ts, device only): the counter goes up with the person in its gone list and only the person's own row goes; no other row is
  // opened (each is cleaned at its next send or by the clearing pass). Only a lost COUNTER sends every viewer row, by key.
  const viewers = await knowViewerLeave(knowViewerDeps(ownerFingerprint, snap), person);
  for (const pin of viewers.pins) expects.push({ store: 'settings', key: pin.key, expected: pin.row === null ? null : { key: pin.key, value: pin.row.value } as StoredRow });
  for (const w of viewers.writes) ops.push(w.blob === undefined ? { store: 'settings', delete: w.key } : { store: 'settings', value: { key: w.key, value: w.blob } });
  for (let i = 0; i < viewers.reset; i++) lost.push('know-viewer');
  if (viewers.count) { // the owner's counter moves with every Remove and Block: a send pinned to its old value loses (know-viewer-store.ts)
    expects.push({ store: 'settings', key: viewers.count.key, expected: viewers.count.row === null ? null : { key: viewers.count.key, value: viewers.count.row.value } as StoredRow });
    ops.push({ store: 'settings', value: { key: viewers.count.key, value: viewers.count.blob } });
  }
  expects.push(epochExpectOf(snap)); // the reads above, pinned or not, were judged by this session
  if (reset) reset(lost);
  else if (lost.length > 0) console.warn(`[contacts] a Remove or Block reset ${lost.length} unreadable record(s): ${lost.join(', ')}`);
  // `counted`: the viewer counter moved (every Remove or Block of a person), so the clearing pass has something to look at after the commit.
  return { expects, ops, took, counted: viewers.count !== null };
}

// ── The held answers (the giver's side) ──────────────────────────────────────────────────────────────────────────────────────
// A person waits at the Gate, and their answer carried a set: their pass for me, its id and number, their mailbox, and K. It is kept HERE until my Admit, so a lock or a reload in between
// loses nothing. ONE owner-sealed record, at most one entry per person, listed in OWNER_SEALED_SETTINGS. Never in the Gate entry, a plain export, a log, an error or a report; the
// passphrase-sealed vault carries it, so that a person who waits through a restore still gets the link they offered.
// It leaves in the same commit as the Admit, the Dismiss, a Block or Remove, and a newer answer that takes its place.
// UNREADABLE while the session is open (a damaged row): read as "no set", and the next write starts the record afresh. It never stops an Admit, a Dismiss or a Block. The cost: those who
// waited are admitted without a link, and a new invite makes one. A LOCKED session is never "unreadable": every writer throws before it decides anything.
const HELD_ANSWERS_RECORD_ID = 'gate:held-answers'; // reserved AAD id
function heldAnswersSettingKey(ownerFingerprint: string): string {
  return `held_answers:${ownerFingerprint}`;
}
export interface HeldAnswer {
  peer: string;
  /** The nonce of the invite this answer came by: the one on the person's Gate entry. */
  invite: string;
  /** Their pass for me, its id and number, their v2 mailbox, and K. */
  passId: string;
  pass: string;
  seq: number;
  mailboxId: string;
  pairKey: string;
  /** My own pass for them, made when the answer came. The Admit gives out this one, so letting them in again after a backup from before the first Admit came back gives them the pass they
   *  already have: the numbers of a complete set never change, and their phone would go on writing under it. Not in the pass book before the Admit, so it opens nothing. Absent = made at the Admit. */
  mine?: MadePass;
}
/** A pass that is made but not given out: its id, the pass and its number. */
export interface MadePass { passId: string; pass: string; seq: number }
function parseMadePass(x: unknown): MadePass | null {
  if (!x || typeof x !== 'object' || Array.isArray(x) || Object.keys(x).length !== 3) return null;
  const { passId, pass, seq } = x as Record<string, unknown>;
  if (typeof passId !== 'string' || !/^[0-9a-f]{32}$/.test(passId) || typeof pass !== 'string' || !/^[0-9a-f]{64}$/.test(pass)) return null;
  return Number.isSafeInteger(seq) && (seq as number) >= 0 && (seq as number) <= GATE_SEQ_MAX ? { passId, pass, seq: seq as number } : null;
}
/** The strict reader: exactly these fields (`mine` can be absent), one entry per person; anything else is null (never partly used). */
export function parseHeldAnswers(x: unknown): HeldAnswer[] | null {
  if (!Array.isArray(x)) return null;
  const out: HeldAnswer[] = [];
  const seen = new Set<string>();
  for (const e of x as unknown[]) {
    if (!e || typeof e !== 'object' || Array.isArray(e)) return null;
    const r = e as Record<string, unknown>;
    const hasMine = 'mine' in r;
    if (Object.keys(r).length !== (hasMine ? 8 : 7)) return null;
    const { peer, invite, passId, pass, seq, mailboxId, pairKey } = r;
    const mine = hasMine ? parseMadePass(r.mine) : undefined;
    if (mine === null) return null;
    if (typeof peer !== 'string' || !CANONICAL_PEER_ID.test(peer) || seen.has(peer)) return null;
    if (typeof invite !== 'string' || invite.length === 0 || invite.length > 256) return null;
    if (typeof passId !== 'string' || !/^[0-9a-f]{32}$/.test(passId)) return null;
    if (typeof pass !== 'string' || !/^[0-9a-f]{64}$/.test(pass)) return null;
    if (!Number.isSafeInteger(seq) || (seq as number) < 0) return null;
    if (typeof mailboxId !== 'string' || !/^mbx2_[0-9a-f]{64}$/.test(mailboxId)) return null;
    if (typeof pairKey !== 'string' || !/^[0-9a-f]{64}$/.test(pairKey)) return null;
    seen.add(peer);
    out.push({ peer, invite, passId, pass, seq: seq as number, mailboxId, pairKey, ...(mine ? { mine } : {}) });
  }
  return out;
}
async function sealHeldAnswers(ownerFingerprint: string, list: HeldAnswer[], snap: SessionSnapshot): Promise<unknown> {
  if (parseHeldAnswers(list) === null) throw new Error('not a held-answer list its own reader accepts; nothing was written');
  if (!_sessionKey) throw new Error('Session locked — refusing to store the held answers unencrypted (fail-closed)');
  return encryptContactRecord(snap.key, HELD_ANSWERS_RECORD_ID, ownerFingerprint, list);
}
export const readHeldAnswers = (ownerFingerprint: string): Promise<SealedRead<HeldAnswer[]>> =>
  readSealed(ownerFingerprint, heldAnswersSettingKey(ownerFingerprint), HELD_ANSWERS_RECORD_ID, parseHeldAnswers);

// ── Sets sent, not yet answered (the giver's side) ─────────────────────────────────────────────────────────────────────────────────────────────
// After an Admit the giver's set has to reach the joiner, and the relay may lose it. So the Admit's commit writes a mark here, and the set is sent again on app events until the
// first frame arrives that is gated by the pass issued IN that set (nobody else can have that pass, so the frame proves the set arrived). ONE owner-sealed record, at most one entry
// per person, listed in OWNER_SEALED_SETTINGS; in no export. Only the giver's Admit writes an entry: the joiner's lists look the same, and without the mark both ends would send.
const UNANSWERED_SETS_RECORD_ID = 'trust:unanswered-sets'; // reserved AAD id
function unansweredSetsSettingKey(ownerFingerprint: string): string {
  return `unanswered_sets:${ownerFingerprint}`;
}
export interface UnansweredSet {
  peer: string;
  /** The id of the pass I issued in that set (32 lower-case hex). */
  passId: string;
  /** When the relay last accepted a copy (ms), or null when none was accepted yet. */
  sentAt: number | null;
  /** How many copies the relay accepted. */
  copies: number;
}
/** The strict reader: exactly {peer, passId, sentAt, copies}, one entry per person; anything else is null (never partly used). */
export function parseUnansweredSets(x: unknown): UnansweredSet[] | null {
  if (!Array.isArray(x)) return null;
  const out: UnansweredSet[] = [];
  const seen = new Set<string>();
  for (const e of x as unknown[]) {
    if (!e || typeof e !== 'object' || Array.isArray(e)) return null;
    const r = e as Record<string, unknown>;
    if (Object.keys(r).length !== 4) return null;
    const { peer, passId, sentAt, copies } = r;
    if (typeof peer !== 'string' || !CANONICAL_PEER_ID.test(peer) || seen.has(peer)) return null;
    if (typeof passId !== 'string' || !/^[0-9a-f]{32}$/.test(passId)) return null;
    if (sentAt !== null && !(Number.isSafeInteger(sentAt) && (sentAt as number) >= 0)) return null;
    if (!Number.isSafeInteger(copies) || (copies as number) < 0 || (copies === 0) !== (sentAt === null)) return null;
    seen.add(peer);
    out.push({ peer, passId, sentAt: sentAt as number | null, copies: copies as number });
  }
  return out;
}
async function sealUnansweredSets(ownerFingerprint: string, list: UnansweredSet[], snap: SessionSnapshot): Promise<unknown> {
  if (!_sessionKey) throw new Error('Session locked — refusing to store the unanswered sets unencrypted (fail-closed)');
  return encryptContactRecord(snap.key, UNANSWERED_SETS_RECORD_ID, ownerFingerprint, list);
}
export const readUnansweredSets = (ownerFingerprint: string): Promise<SealedRead<UnansweredSet[]>> =>
  readSealed(ownerFingerprint, unansweredSetsSettingKey(ownerFingerprint), UNANSWERED_SETS_RECORD_ID, parseUnansweredSets);

/** One compare-and-swap change of the record. `change` answers null for "nothing to write". An unreadable record THROWS: nothing is written over it. */
async function changeUnansweredSets(ownerFingerprint: string, change: (list: UnansweredSet[]) => UnansweredSet[] | null): Promise<void> {
  requireUnlockedBook();
  const key = unansweredSetsSettingKey(ownerFingerprint);
  await casRetry('unanswered-sets', () => commitExtra(async (snap) => {
    const row = (await txGet<SealedRow>('settings', key)) ?? null;
    const held = await decodeSealed(row, ownerFingerprint, UNANSWERED_SETS_RECORD_ID, parseUnansweredSets);
    if (held.state === 'unreadable') throw new Error('the unanswered sets are unreadable; refusing to write over them');
    const next = held.state === 'ok' ? change(held.value) : null;
    const expects: Expect[] = [{ store: 'settings', key, expected: row as StoredRow }];
    return next === null ? { expects, ops: [] } : { expects, ops: [{ store: 'settings', value: { key, value: await sealUnansweredSets(ownerFingerprint, next, snap) } }] };
  }));
}
/** The relay accepted a copy of this set. A mark that went or changed meanwhile (answered, or another set) is not brought back. */
export const markSetDelivered = (ownerFingerprint: string, peer: string, passId: string, at: number): Promise<void> =>
  changeUnansweredSets(ownerFingerprint, (l) => (l.some((e) => e.peer === peer && e.passId === passId) ? l.map((e) => (e.peer === peer && e.passId === passId ? { ...e, sentAt: at, copies: e.copies + 1 } : e)) : null));

// ── M2: the GIVER's Admit commits the joiner's carried set (plan v8 "M2" + "A second Grow") ────────────────────────────────────────────────────────────────
// CONSUMED ANSWERS: which (invite nonce, joiner) answers this owner has already admitted a set from. ONE owner-sealed record, a few entries per person, listed in
// OWNER_SEALED_SETTINGS; like the second sets, in the passphrase-sealed vault only, never in exportAll or an import (the vault brings the issued codes back, so an old answer would be known
// again and this record has to come with them). It is the second layer, INSIDE the Admit's commit: an answer already used never reaches a road.
const CONSUMED_ANSWERS_RECORD_ID = 'gate:consumed-answers'; // reserved AAD id
const CONSUMED_PER_PERSON = 4;
const REPLACED_PER_PERSON = 12;
function consumedAnswersSettingKey(ownerFingerprint: string): string {
  return `consumed_answers:${ownerFingerprint}`;
}
export interface ConsumedAnswer {
  peer: string;
  /** The invite nonce an ADMITTED answer came by, as the Gate held it. Absent on an answer that a newer one replaced while the person waited: that one blocks by its set only,
   *  because the newer answer may have come by the same invite. */
  nonce?: string;
  /** The set the answer carried (the id of the joiner's pass). One set is admitted once, by whatever invite it comes again. Absent on an entry from before plan v10. */
  set?: string;
}
/** The strict reader: exactly {peer, nonce} and at most `set` (a pass id), a canonical person id, a non-empty nonce of at most 256 chars; anything else is null (never partly used). */
export function parseConsumedAnswers(x: unknown): ConsumedAnswer[] | null {
  if (!Array.isArray(x)) return null;
  const out: ConsumedAnswer[] = [];
  for (const e of x) {
    if (!e || typeof e !== 'object') return null;
    const r = e as Record<string, unknown>;
    const hasSet = 'set' in r;
    const hasNonce = 'nonce' in r;
    if ((!hasSet && !hasNonce) || Object.keys(r).length !== 1 + (hasSet ? 1 : 0) + (hasNonce ? 1 : 0)) return null;
    if (typeof r.peer !== 'string' || !CANONICAL_PEER_ID.test(r.peer)) return null;
    if (hasSet && !(typeof r.set === 'string' && /^[0-9a-f]{32}$/.test(r.set))) return null;
    if (hasNonce && !(typeof r.nonce === 'string' && r.nonce.length > 0 && r.nonce.length <= 256)) return null;
    out.push({ peer: r.peer, ...(hasNonce ? { nonce: r.nonce as string } : {}), ...(hasSet ? { set: r.set as string } : {}) });
  }
  return out;
}
/** The list with one more entry. Admitted and replaced answers have their own room per person, so neither can push the other out; the oldest of its own kind goes first. */
function withUsedAnswer(list: ConsumedAnswer[], entry: ConsumedAnswer): ConsumedAnswer[] {
  const admitted = entry.nonce !== undefined;
  const kin = (e: ConsumedAnswer) => e.peer === entry.peer && (e.nonce !== undefined) === admitted;
  const room = admitted ? CONSUMED_PER_PERSON : REPLACED_PER_PERSON;
  return [...list.filter((e) => !kin(e)), ...list.filter(kin).slice(-(room - 1)), entry];
}
async function sealConsumedAnswers(ownerFingerprint: string, list: ConsumedAnswer[], snap: SessionSnapshot): Promise<unknown> {
  return encryptContactRecord(snap.key, CONSUMED_ANSWERS_RECORD_ID, ownerFingerprint, list);
}

/** Why a person was admitted without the link their answer offered: person and reason only, never anything of the set. */
export type NoLinkReason = 'latched' | 'unreadable' | 'refused' | 'leftover'; // 'leftover': a pair key stands here for somebody who is not in the book; a new invite does not repair that one
/**
 * giverSetRows cannot make this link, and a second tap would not change that. Nothing was written. `expects` pins what the refusal was read from, so a caller that goes on without the link
 * (heldSetAdmitRows) is decided again when any of it changes. `latch`: the person is latched here, or the latch could not be read, so whether they are BLOCKED has to be asked.
 */
export class GiverSetCannot extends Error {
  constructor(message: string, readonly why: NoLinkReason, readonly expects: Expect[] = [], readonly latch = false) { super(message); this.name = 'GiverSetCannot'; }
}
/** An answer whose (invite nonce, joiner) was already admitted: refused before any road, nothing written. The screen says "this answer was already used". */
export class AnswerAlreadyUsed extends GiverSetCannot {
  constructor(expects: Expect[] = []) { super('this answer was already used; nothing was written', 'refused', expects); this.name = 'AnswerAlreadyUsed'; }
}

/** The carried set as the giver's Gate holds it (structurally trust/joiner-response's JoinerCarriedPass; not imported, so the store pulls in no trust module). */
export interface GiverCarriedSet { pass: string; passId: string; seq: number; mailboxId: string; pairKey: string }
/** Which road the commit took: 'no-set' (the hold was lost: the contact only), 'new' (no K held), 'same' (this K is already held), 'new-leaving' (a new set; the old one leaves). */
export type GiverSetDecision = 'no-set' | 'new' | 'same' | 'new-leaving';

/**
 * The rows of the GIVER's set for ONE person, committed in the same transaction as the contact (admitWithVisibility's `more`, at the owner's own Admit tap). Every row read
 * here is PINNED: the active identity, the person's local latch, the pass book, the outbound passes, the pair keys, the second sets and the consumed answers; a change to any of them makes the commit retry.
 * Refused, nothing written (THROWS): a locked session, an owner who isn't the active identity (R1), a person who isn't canonical or is LATCHED (read inside the attempt), any
 * unreadable record, an answer already used (AnswerAlreadyUsed), and road d for a person whose stored contact key differs from the answer's key. The ones a second tap cannot cure are
 * GiverSetCannot: the Admit goes on without the link (heldSetAdmitRows).
 * Roads, by what the giver holds for this person (plan v8 "A second Grow"):
 *  - carried null: 'no-set'. Nothing is read, pinned or written (every admit while the pass exchange is dark takes this road); the derived state reads 'none'.
 *  - no K held: 'new'. A fresh pass issued to them (fresh id, the book's next seq), their pass as my outbound entry, K.
 *  - the same K held: 'same'. Only the consumed mark is written.
 *  - another K held: 'new-leaving'. The current set (the pass I issued for it + its K) becomes LEAVING beside any older leaving one; K and the outbound entry are REPLACED (after the
 *    owner's own tap: setPairKey and setOutboundGatePass stay strict); a fresh pass is issued to them, with a number above the set it replaces (plan v10, rule 3).
 *  - a set admitted before, by whatever invite: 'same', also when it is no longer the current one (rule 6). A number out of range THROWS (numberTaken).
 * `standing`: the Admit's own answer about a Block, already pinned by the caller. With it the latch is not asked a second time: a 'removed' latch that this Admit lifts doesn't stop the set. Without it any latch refuses.
 * A 'waiting' entry for this person (I am also THEIR joiner) is left alone. K and passes appear in no error, log or report. `decided` is called in every attempt.
 */
export async function giverSetRows(
  ownerFingerprint: string,
  arrival: { fingerprint: string; inviteNonce: string; publicKeyArmored: string },
  carried: GiverCarriedSet | null,
  decided: (d: GiverSetDecision) => void,
  nowSeconds?: number,
  boundSnap?: SessionSnapshot,
  standing?: BlockStanding,
  /** The pass made for them when their answer came (HeldAnswer.mine). Used unless it can't be the newest set here any more. */
  made?: MadePass,
): Promise<ContactWriteExtra> {
  // No set held (road a, and EVERY admit while the pass exchange is dark): nothing to read, pin or write, so the admit behaves exactly as before M2.
  if (carried === null) {
    decided('no-set');
    return { expects: [], ops: [] };
  }
  requireUnlockedBook();
  const peer = arrival.fingerprint;
  requireCanonicalPeer(peer);
  if (typeof arrival.inviteNonce !== 'string' || !arrival.inviteNonce || arrival.inviteNonce.length > 256) throw new Error('the answer carries no usable invite nonce; nothing was written');
  if (!(/^[0-9a-f]{64}$/.test(carried.pass) && /^[0-9a-f]{32}$/.test(carried.passId) && Number.isSafeInteger(carried.seq) && carried.seq >= 0 && carried.seq <= 0xffffffff
    && /^mbx2_[0-9a-f]{64}$/.test(carried.mailboxId) && PAIR_KEY_HEX.test(carried.pairKey))) throw new Error('not a carried set; nothing was written');
  // R1: the owner the screen shows must still be the active identity, compared in the same commit.
  const activeRow = (await txGet<{ key: string; value: string }>('settings', 'active_fingerprint')) ?? null;
  if (!activeRow || activeRow.value !== ownerFingerprint) throw new Error('the open identity is not this owner; nothing was written');
  // The person's LOCAL latch row (beacon_latch:<owner>:local:<pair>, beacon-ports.ts LATCH_PREFIX) is pinned too: a Block that lands during the attempt makes the commit retry,
  // and the retry reads the latch again and refuses.
  const activeExpect: Expect = { store: 'settings', key: 'active_fingerprint', expected: activeRow as unknown as StoredRow };
  let latchExpect: Expect;
  let latched: boolean;
  if (standing) {
    if (standing.latch === 'unreadable' || !standing.latchPin) throw new GiverSetCannot('the latch of this person is unreadable; nothing was written', 'unreadable', [activeExpect], true);
    latchExpect = standing.latchPin;
    latched = standing.latch === 'frozen' || (standing.latch === 'removed' && standing.kind !== 'clear');
  } else try {
    const latchRowKey = `beacon_latch:${ownerFingerprint}:local:${await beaconPairIdFor(ownerFingerprint, peer)}`;
    latchExpect = { store: 'settings', key: latchRowKey, expected: ((await txGet<StoredRow>('settings', latchRowKey)) ?? null) as StoredRow };
    latched = await isPeerLatched(ownerFingerprint, peer);
  } catch {
    requireUnlockedBook(); // locked meanwhile is a refusal, never "unreadable"
    throw new GiverSetCannot('the latch of this person is unreadable; nothing was written', 'unreadable', [activeExpect], true);
  }
  if (latched) throw new GiverSetCannot('this person is latched (blocked or removed); nothing was written', 'latched', [activeExpect, latchExpect], true);
  const keys = {
    book: gatePassesSettingKey(ownerFingerprint), out: gateOutboundSettingKey(ownerFingerprint), pair: pairKeysSettingKey(ownerFingerprint),
    sets: secondSetsSettingKey(ownerFingerprint), used: consumedAnswersSettingKey(ownerFingerprint), unanswered: unansweredSetsSettingKey(ownerFingerprint),
  };
  const rows = {
    book: (await txGet<SealedRow>('settings', keys.book)) ?? null, out: (await txGet<SealedRow>('settings', keys.out)) ?? null,
    pair: (await txGet<SealedRow>('settings', keys.pair)) ?? null, sets: (await txGet<SealedRow>('settings', keys.sets)) ?? null,
    used: (await txGet<SealedRow>('settings', keys.used)) ?? null, unanswered: (await txGet<SealedRow>('settings', keys.unanswered)) ?? null,
  };
  const book = await decodeSealed(rows.book, ownerFingerprint, GATE_PASSES_RECORD_ID, parseGateBook);
  const out = await decodeSealed(rows.out, ownerFingerprint, GATE_OUTBOUND_RECORD_ID, parseOutboundGatePasses);
  const pair = await decodeSealed(rows.pair, ownerFingerprint, PAIR_KEYS_RECORD_ID, parsePairKeys);
  const sets = await decodeSealed(rows.sets, ownerFingerprint, SECOND_SETS_RECORD_ID, parseSecondSets);
  const used = await decodeSealed(rows.used, ownerFingerprint, CONSUMED_ANSWERS_RECORD_ID, parseConsumedAnswers);
  const unanswered = await decodeSealed(rows.unanswered, ownerFingerprint, UNANSWERED_SETS_RECORD_ID, parseUnansweredSets);
  const expects: Expect[] = [
    activeExpect,
    latchExpect,
    ...(Object.keys(keys) as Array<keyof typeof keys>).map((k): Expect => ({ store: 'settings', key: keys[k], expected: rows[k] as StoredRow })),
  ];
  for (const r of [book, out, pair, sets, used, unanswered]) if (r.state === 'unreadable') {
    requireUnlockedBook();
    throw new GiverSetCannot('a pass record is unreadable; refusing to write over it', 'unreadable', expects);
  }
  const usedList = used.state === 'ok' ? used.value : [];
  if (usedList.some((e) => e.peer === peer && e.nonce === arrival.inviteNonce)) throw new AnswerAlreadyUsed(expects);
  const passes = book.state === 'ok' ? book.value.passes : [];
  const outList = out.state === 'ok' ? out.value : [];
  const pairList = pair.state === 'ok' ? pair.value : [];
  const setList = sets.state === 'ok' ? sets.value : [];
  const heldK = pairList.find((e) => e.peer === peer)?.key ?? null;
  // A caller riding in a larger compare-and-commit passes that attempt's snapshot; a direct write makes its own here.
  const snap = boundSnap ?? sealSnapshot();
  const nextUsed = withUsedAnswer(usedList, { peer, nonce: arrival.inviteNonce, set: carried.passId });
  const usedOp: TxOp = { store: 'settings', value: { key: keys.used, value: await sealConsumedAnswers(ownerFingerprint, nextUsed, snap) } };
  // The set this phone holds, or one it admitted before (it may have lost to a newer one since): nothing changes, and an old set never comes back.
  if (heldK === carried.pairKey || usedList.some((e) => e.peer === peer && e.set === carried.passId)) {
    decided('same');
    return { expects, ops: [usedOp] };
  }
  const top = currentTop(passes, outList, setList, peer);
  if (!numberTaken(carried.seq, top)) throw new GiverSetCannot('the answer carries a number out of range; nothing was written', 'refused', expects);
  let nextSets = setList;
  if (heldK !== null) {
    // K is replaced only for the person whose stored contact key IS the answer's key.
    const stored = await getContactByFingerprint(ownerFingerprint, peer);
    if (!stored) throw new GiverSetCannot('a pair key is left behind for a person who is not in the book; the stored key cannot be compared; nothing was written', 'leftover', expects);
    if (stored.public_key !== arrival.publicKeyArmored) throw new GiverSetCannot("the answer's key is not this contact's stored key; nothing was written", 'refused', expects);
    // The set that was current goes on receiving beside any older one: what they sent under it may still be on its way.
    const current = currentIssued(passes, setList, peer);
    if (current) nextSets = [...setList, { peer, passId: current.passId, key: heldK, state: 'leaving' }];
  }
  const mark = book.state === 'ok' ? book.value.hwm : 0;
  // Above every number in the book for this person, a waiting or leaving set's too: a new pass always ranks above what they were given before.
  const highest = Math.max(top, ...passes.filter((e) => e.peer === peer).map((e) => e.seq));
  const ready = made && made.seq > highest && !passes.some((e) => e.passId === made.passId) ? made : null;
  const passId = ready ? ready.passId : freshPassId(new Set(passes.map((e) => e.passId)));
  const { seq, hwm } = ready ? { seq: ready.seq, hwm: Math.max(mark, ready.seq) } : nextSetSeq(mark, top, nowSeconds ?? realNowSeconds());
  const capped = capSets(nextSets, [...passes, { passId, pass: ready ? ready.pass : bytesToHex(newGatePass()), peer, seq }], peer);
  const nextBook: GateBook = { hwm, passes: capped.passes };
  const nextOut: OutboundGatePass[] = [...outList.filter((e) => e.peer !== peer), { peer, passId: carried.passId, pass: carried.pass, peerMailboxId: carried.mailboxId, seq: carried.seq }];
  const nextPair: PairKeyEntry[] = [...pairList.filter((e) => e.peer !== peer), { peer, key: carried.pairKey }];
  // This set is not answered yet: it is sent, and sent again, until a frame arrives under the pass issued here. It replaces the mark of an older set for this person.
  const nextUnanswered: UnansweredSet[] = [...(unanswered.state === 'ok' ? unanswered.value.filter((e) => e.peer !== peer) : []), { peer, passId, sentAt: null, copies: 0 }];
  decided(heldK === null ? 'new' : 'new-leaving');
  const ops: TxOp[] = [
    { store: 'settings', value: { key: keys.book, value: await sealGatePasses(ownerFingerprint, nextBook, snap) } },
    { store: 'settings', value: { key: keys.out, value: await sealOutboundGatePasses(ownerFingerprint, nextOut, snap) } },
    { store: 'settings', value: { key: keys.pair, value: await sealPairKeys(ownerFingerprint, nextPair, snap) } },
    { store: 'settings', value: { key: keys.unanswered, value: await sealUnansweredSets(ownerFingerprint, nextUnanswered, snap) } },
    usedOp,
  ];
  if (capped.sets !== setList) ops.push({ store: 'settings', value: { key: keys.sets, value: await sealSecondSets(ownerFingerprint, capped.sets, snap) } });
  return { expects, ops };
}

// ── The links in the backup ───────────────────────────────────────────────────────────────────────────────────────
// The passphrase-sealed vault carries every link whole: the issued passes and their mark, the pair keys and the second sets as ONE member (`links`), beside `gate_outbound`, and the
// mailbox auth root. Never in exportAll, never in the vault's header, never in the recovery envelope. The rule for putting a person's set back is links-backup.ts.

/** The strict reader of the `links` member. Exact fields, each list by its own strict reader; anything else is null and the whole member is refused. */
export function parseCarriedLinks(x: unknown): CarriedLinks | null {
  if (!x || typeof x !== 'object' || Array.isArray(x)) return null;
  const r = x as Record<string, unknown>;
  if (Object.keys(r).length !== 5 || r.v !== 1) return null;
  const book = parseGateBook({ hwm: r.hwm, passes: r.issued });
  const pair = parsePairKeys(r.pair);
  const second = parseSecondSets(r.second);
  if (!book || !pair || !second) return null;
  return { v: 1, hwm: book.hwm, issued: book.passes, pair, second };
}

/** Several rows of several stores as of ONE moment: one read transaction, so a write that lands meanwhile is in all of them or in none. */
async function txGetTogether(wanted: ReadonlyArray<{ store: string; key: string; index?: string }>): Promise<unknown[]> {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const out: unknown[] = wanted.map(() => null);
    const tx = db.transaction([...new Set(wanted.map((w) => w.store))], 'readonly');
    wanted.forEach((w, i) => {
      const store = tx.objectStore(w.store);
      const req = w.index ? store.index(w.index).getAll(w.key) : store.get(w.key);
      req.onsuccess = () => { out[i] = req.result ?? null; };
    });
    tx.oncomplete = () => { db.close(); resolve(out); };
    tx.onerror = () => { db.close(); reject(tx.error); };
    tx.onabort = () => { db.close(); reject(tx.error ?? new Error('transaction aborted')); };
  });
}

/** The mailbox auth root as the vault carries it. */
export interface CarriedMailboxAuth { generation: number; counter: number; root: string }

/** The link members of the vault's keys. `links_left_out` = this device could not read them all, so none of them is in this backup; a restore must then not read "no links" out of it. */
export interface VaultLinkMembers {
  links?: CarriedLinks;
  links_left_out?: true;
  /** People whose invite ended without an answer, for the line on their page. Outside `links`, whose reader takes exactly its own fields. */
  ended_invites?: string[];
  gate_outbound?: OutboundGatePass[];
  mailbox_auth?: CarriedMailboxAuth;
  device_mailbox?: ReturnType<typeof serializeMailboxKeypair>;
  /** Who waits at the Gate, and the open invites (identity/gate-backup.ts). Read in the same moment as the links, so an Admit that lands meanwhile is in the file whole or not at all. */
  gate?: CarriedGate;
  /** Who waits, the saved choices or the codes could not be read: none of it is in this backup. */
  gate_left_out?: true;
  /** The waiting people's first-identity documents, as a member of its own BESIDE `gate`. */
  gate_documents?: CarriedGateDocuments;
}

/**
 * What the passphrase-sealed vault carries of this owner's links, read as of one moment. One unreadable record leaves out the links AND the root: a root without its passes would
 * let the restored phone collect mail it can only destroy. For the vault export alone; every value in here is a secret.
 */
export async function readLinksForVault(ownerFingerprint: string): Promise<VaultLinkMembers> {
  requireUnlockedBook();
  const [bookRow, outRow, pairRow, setsRow, rootRow, ...gateRows] = await txGetTogether([
    { store: 'settings', key: gatePassesSettingKey(ownerFingerprint) }, { store: 'settings', key: gateOutboundSettingKey(ownerFingerprint) },
    { store: 'settings', key: pairKeysSettingKey(ownerFingerprint) }, { store: 'settings', key: secondSetsSettingKey(ownerFingerprint) },
    { store: 'mailbox_auth', key: ownerFingerprint }, ...gateSettingKeys(ownerFingerprint).map((key) => ({ store: 'settings', key })),
  ]) as [SealedRow | null, SealedRow | null, SealedRow | null, SealedRow | null, EncryptedKeyRecord | null, ...Array<SealedRow | null>];
  const book = await decodeSealed(bookRow, ownerFingerprint, GATE_PASSES_RECORD_ID, parseGateBook);
  const out = await decodeSealed(outRow, ownerFingerprint, GATE_OUTBOUND_RECORD_ID, parseOutboundGatePasses);
  const pair = await decodeSealed(pairRow, ownerFingerprint, PAIR_KEYS_RECORD_ID, parsePairKeys);
  const sets = await decodeSealed(setsRow, ownerFingerprint, SECOND_SETS_RECORD_ID, parseSecondSets);
  let root: CarriedMailboxAuth | null = null;
  let readable = [book, out, pair, sets].every((r) => r.state !== 'unreadable');
  if (rootRow) {
    try {
      if (rootRow.enc_version !== ENC_VERSION) throw new Error('mailbox_auth record malformed');
      const held = parseMailboxAuthRoot((await decryptKeyData(rootRow)).privateKey);
      root = { generation: held.generation, counter: held.counter, root: bytesToHex(held.root) };
      held.root.fill(0);
    } catch { readable = false; }
  }
  const members: VaultLinkMembers = {};
  const mailbox = await loadDeviceMailbox(ownerFingerprint).catch(() => null); // unreadable = left out; a restore then makes a new one, as before
  if (mailbox) members.device_mailbox = serializeMailboxKeypair(mailbox);
  const marks = await readEndedInvites(ownerFingerprint).catch(() => null); // unreadable = left out
  if (marks?.state === 'ok' && marks.value.length > 0) members.ended_invites = marks.value;
  Object.assign(members, await gateMemberOf(ownerFingerprint, gateRows));
  if (!readable) return { ...members, links_left_out: true }; // the passes from other people too: without the key and my own passes they are half a link
  if (out.state === 'ok' && out.value.length > 0) members.gate_outbound = out.value;
  const passes = book.state === 'ok' ? book.value : { hwm: 0, passes: [] };
  const alive = endWaitingSets(sets.state === 'ok' ? sets.value : [], passes.passes, realNowSeconds());
  return {
    ...members,
    links: { v: 1, hwm: passes.hwm, issued: alive.passes, pair: pair.state === 'ok' ? pair.value : [], second: alive.sets },
    ...(root ? { mailbox_auth: root } : {}),
  };
}

/** 'other-mailbox' = this phone uses another mailbox than the backup's, so no link went in: its people write to the backup's. `rootReplaced` = the unused root here gave way to the backup's. */
export type LinksRestoreReport = { state: 'restored' | 'missing' | 'refused' | 'other-mailbox'; rootReplaced?: true } & LinksMergeReport;
const NO_LINKS_CHANGE: LinksMergeReport = { restored: 0, same: 0, conflicts: 0, latched: 0, noContact: 0 };

/**
 * Put the vault's links back: ONE commit over the four records for all people, each person's set whole or not at all (mergeCarriedLinks). STRICT: one bad entry in either member
 * refuses both; so does a `latched` of null (who is blocked cannot be known). What this device holds for a person the restore will latch is dropped from the outbound list, as
 * before. An unreadable record here THROWS: it is never written over.
 * `mailbox` = the backup's root. When this phone holds ANOTHER one, the links would come back under a mailbox their people don't write to. If the held one never gave out a pass and
 * the identity is not seed-derived (the unlock step made it: ensureMailboxAuthRootsOnUnlock), the backup's replaces it, with the mark, in this same commit; else no link goes in.
 */
export async function restoreCarriedLinks(
  ownerFingerprint: string, carried: unknown, carriedOutbound: unknown, latched: ReadonlySet<string> | null,
  mailbox?: { root: unknown; madeAt: string | null; seedDerived: boolean },
): Promise<LinksRestoreReport> {
  requireUnlockedBook();
  if (carried === undefined) return { state: 'missing', ...NO_LINKS_CHANGE };
  const links = parseCarriedLinks(carried);
  const outbound = carriedOutbound === undefined ? [] : parseOutboundGatePasses(carriedOutbound);
  if (!links || !outbound || latched === null) return { state: 'refused', ...NO_LINKS_CHANGE };
  const alive = endWaitingSets(links.second, links.issued, realNowSeconds()); // a backup can be older than the sets it carries may live
  const back: LinkLists = { book: { hwm: links.hwm, passes: alive.passes }, outbound, pair: links.pair, second: alive.sets };
  const keys = [gatePassesSettingKey(ownerFingerprint), gateOutboundSettingKey(ownerFingerprint), pairKeysSettingKey(ownerFingerprint), secondSetsSettingKey(ownerFingerprint)];
  const backRoot = parseCarriedMailboxAuth(mailbox?.root); // malformed or none = nothing to compare; restoreCarriedMailboxRoot reports it
  try {
    for (let attempt = 1; attempt <= UPDATE_MAX_ATTEMPTS; attempt += 1) {
      const snap = sealSnapshot();
      const known = new Set((await getAllContacts(ownerFingerprint)).map((c) => String((c as { fingerprint?: unknown }).fingerprint ?? '')));
      const markKey = restoreMarkSettingKey(ownerFingerprint);
      const read = await txGetTogether([...keys, markKey].map((key) => ({ store: 'settings', key })).concat({ store: 'mailbox_auth', key: ownerFingerprint }));
      const rows = read.slice(0, 4) as Array<SealedRow | null>;
      const rootRow = read[5] as EncryptedKeyRecord | null;
      const book = await decodeSealed(rows[0], ownerFingerprint, GATE_PASSES_RECORD_ID, parseGateBook);
      const out = await decodeSealed(rows[1], ownerFingerprint, GATE_OUTBOUND_RECORD_ID, parseOutboundGatePasses);
      const pair = await decodeSealed(rows[2], ownerFingerprint, PAIR_KEYS_RECORD_ID, parsePairKeys);
      const sets = await decodeSealed(rows[3], ownerFingerprint, SECOND_SETS_RECORD_ID, parseSecondSets);
      for (const r of [book, out, pair, sets]) if (r.state === 'unreadable') throw new Error('a link record is unreadable; refusing to write over it');
      const stored: LinkLists = {
        book: book.state === 'ok' ? book.value : NO_LINKS.book, outbound: out.state === 'ok' ? out.value : [],
        pair: pair.state === 'ok' ? pair.value : [], second: sets.state === 'ok' ? sets.value : [],
      };
      const anotherRoot = backRoot !== null && rootRow !== null && !(await isSameRoot(rootRow, backRoot)); // an unreadable root THROWS
      const replace = anotherRoot && !mailbox!.seedDerived && stored.book.hwm === 0 && stored.book.passes.length === 0;
      const kept = anotherRoot && !replace;
      const { next, report } = mergeCarriedLinks({ ...stored, outbound: withoutLatched(stored.outbound, latched).kept }, kept ? NO_LINKS : back, latched, known);
      // A backup without a single link loses nothing under another mailbox.
      const done: LinksRestoreReport = {
        state: kept && back.book.passes.length + back.outbound.length + back.pair.length + back.second.length > 0 ? 'other-mailbox' : 'restored', ...(replace ? { rootReplaced: true as const } : {}), ...report,
      };
      const changed = (a: unknown, b: unknown): boolean => JSON.stringify(a) !== JSON.stringify(b);
      const ops: TxOp[] = [];
      if (changed(stored.book, next.book)) ops.push({ store: 'settings', value: { key: keys[0], value: await sealGatePasses(ownerFingerprint, next.book, snap) } });
      if (changed(stored.outbound, next.outbound)) ops.push({ store: 'settings', value: { key: keys[1], value: await sealOutboundGatePasses(ownerFingerprint, next.outbound, snap) } });
      if (changed(stored.pair, next.pair)) ops.push({ store: 'settings', value: { key: keys[2], value: await sealPairKeys(ownerFingerprint, next.pair, snap) } });
      if (changed(stored.second, next.second)) ops.push({ store: 'settings', value: { key: keys[3], value: await sealSecondSets(ownerFingerprint, next.second, snap) } });
      const expects: Expect[] = keys.map((key, i) => ({ store: 'settings', key, expected: rows[i] as unknown as StoredRow }));
      if (backRoot) expects.push({ store: 'mailbox_auth', key: ownerFingerprint, expected: rootRow as unknown as StoredRow }); // the root this was decided on
      if (replace) {
        ops.push(await sealedRootOp(ownerFingerprint, backRoot, snap), await sealedMarkOp(ownerFingerprint, { v: 1, restored_at: realNowSeconds(), made_at: mailbox!.madeAt, links: 'restored' }, true, snap));
        expects.push({ store: 'settings', key: markKey, expected: read[4] as StoredRow });
      }
      if (ops.length === 0) return done;
      if (await sealedCommit(await openDB(), [...expects, epochExpectOf(snap)], ops)) {
        fireTrustEvidenceChange(ownerFingerprint);
        return done;
      }
    }
    throw new Error('The link records changed too often during the restore; nothing was written');
  } finally {
    backRoot?.root.fill(0);
  }
}

async function isSameRoot(row: EncryptedKeyRecord, other: MailboxAuthRootRecord): Promise<boolean> {
  if (row.enc_version !== ENC_VERSION) throw new Error('mailbox_auth record malformed (missing enc_version)');
  const held = parseMailboxAuthRoot((await decryptKeyData(row)).privateKey);
  try { return held.generation === other.generation && equalBytes(held.root, other.root); } finally { held.root.fill(0); }
}
/** The write of a root, for a commit that has decided it may go in. */
async function sealedRootOp(ownerFingerprint: string, rec: MailboxAuthRootRecord, snap: SessionSnapshot): Promise<TxOp> {
  const sealed = await encryptKeyData({ privateKey: JSON.stringify({ generation: rec.generation, counter: rec.counter, root: bytesToHex(rec.root) }), passphrase: '' }, snap);
  return { store: 'mailbox_auth', value: { fingerprint: ownerFingerprint, ...sealed } };
}
/** The write of a mark beside the one held now (nextRestoreMark); an unreadable one is replaced. The caller's commit expects the row it read before. */
async function sealedMarkOp(ownerFingerprint: string, mark: RestoreMark, rootHere: boolean, snap: SessionSnapshot): Promise<TxOp> {
  const prev = await readRestoreMark(ownerFingerprint);
  const next = nextRestoreMark(prev.state === 'ok' ? prev.value : null, mark, rootHere);
  return { store: 'settings', value: { key: restoreMarkSettingKey(ownerFingerprint), value: await encryptContactRecord(snap.key, RESTORE_MARK_RECORD_ID, ownerFingerprint, next) } };
}

// The restore mark: when this device last took an identity from a backup, when that backup was made, and what it said about links. The Gate panel shows it for a while: links made
// after ANY backup are not in it, and nobody else can tell the owner.
const RESTORE_MARK_RECORD_ID = 'links:restore-mark'; // reserved AAD id
function restoreMarkSettingKey(ownerFingerprint: string): string {
  return `restore_mark:${ownerFingerprint}`;
}
/**
 * `links`: 'restored' = they came back; 'missing' = the backup says there were some, but they are not in it or could not be used; 'old-file' = a file from before backups carried links,
 * which cannot say; 'words-only' = the recovery phrase alone brought the mailbox back, and no file yet. `made_at` = the backup's own date (ISO), null when there is none.
 */
export interface RestoreMark { v: 1; restored_at: number; made_at: string | null; links: 'restored' | 'missing' | 'old-file' | 'words-only' }
const MARK_ORDER: ReadonlyArray<RestoreMark['links']> = ['words-only', 'old-file', 'missing', 'restored'];
/**
 * The mark after one more restore. The one that says more stays, and between two alike the later backup date, because what both files held is here now. While no mailbox root is
 * here a loss is not forgotten: the unlock step reads it before it makes a new one.
 */
export function nextRestoreMark(prev: RestoreMark | null, next: RestoreMark, rootHere: boolean): RestoreMark {
  if (!prev) return next;
  const by = MARK_ORDER.indexOf(next.links) - MARK_ORDER.indexOf(prev.links);
  const keepPrev = by < 0 || (prev.links === 'missing' && !rootHere) || (by === 0 && Date.parse(prev.made_at ?? '') > (next.made_at === null ? -Infinity : Date.parse(next.made_at)));
  return keepPrev ? { ...prev, restored_at: next.restored_at } : next;
}
export function parseRestoreMark(x: unknown): RestoreMark | null {
  if (!x || typeof x !== 'object' || Array.isArray(x)) return null;
  const r = x as Record<string, unknown>;
  if (Object.keys(r).length !== 4 || r.v !== 1 || (r.links !== 'restored' && r.links !== 'missing' && r.links !== 'old-file' && r.links !== 'words-only')) return null;
  if (r.made_at !== null && !(typeof r.made_at === 'string' && Number.isFinite(Date.parse(r.made_at)))) return null;
  if (typeof r.restored_at !== 'number' || !Number.isInteger(r.restored_at) || r.restored_at < 0) return null;
  return { v: 1, restored_at: r.restored_at, made_at: r.made_at as string | null, links: r.links };
}
export const readRestoreMark = (ownerFingerprint: string): Promise<SealedRead<RestoreMark>> =>
  readSealed(ownerFingerprint, restoreMarkSettingKey(ownerFingerprint), RESTORE_MARK_RECORD_ID, parseRestoreMark);

/**
 * Is this phone still inside the time in which mail sent before its restore can be waiting at the relay (the relay's own hold)? Then a letter under a pass this book does not have
 * is held, not refused. A mark that cannot be read counts as recent, with no
 * end: holding loses nothing, the poll bounds what is held (HELD_UNKNOWN_MAX, HELD_UNKNOWN_MAX_BYTES), and the relay's own expiry ends each letter. The next restore writes a new mark.
 */
export async function restoreIsRecent(ownerFingerprint: string, nowMs: number = Date.now()): Promise<boolean> {
  const mark = await readRestoreMark(ownerFingerprint);
  if (mark.state === 'absent') return false;
  return mark.state === 'unreadable' || nowMs < mark.value.restored_at * 1000 + RELAY_ENVELOPE_HOLD_MS;
}

function parseCarriedMailboxAuth(x: unknown): MailboxAuthRootRecord | null {
  if (!x || typeof x !== 'object' || Array.isArray(x) || Object.keys(x).length !== 3) return null;
  try { return parseMailboxAuthRoot(JSON.stringify(x)); } catch { return null; }
}

/**
 * THE LAST STEP of a restore: the mailbox auth root, create-if-absent, with the restore mark in the same commit. The caller runs it only after the links are back: a phone that can
 * collect mail but has no passes would have each letter refused and deleted at the relay. 'kept' = this device already holds this very root; 'refused' = it holds another one, or the
 * member is malformed: nothing is written and the held root stays. `links` 'missing': the words with a file that lost its links (seedVaultRestore), where nothing else would bring the root.
 */
export async function restoreCarriedMailboxRoot(ownerFingerprint: string, carried: unknown, madeAt: string | null, nowSeconds: number = realNowSeconds(), links: 'restored' | 'missing' = 'restored'): Promise<'restored' | 'kept' | 'refused' | 'missing'> {
  requireUnlockedBook();
  if (carried === undefined) return 'missing';
  const back = parseCarriedMailboxAuth(carried);
  if (!back) return 'refused';
  try {
    for (let attempt = 1; attempt <= UPDATE_MAX_ATTEMPTS; attempt += 1) {
      const snap = sealSnapshot();
      const held = await loadMailboxAuthRoot(ownerFingerprint); // present but unreadable THROWS
      if (held) {
        const same = held.generation === back.generation && equalBytes(held.root, back.root);
        held.root.fill(0);
        return same ? 'kept' : 'refused';
      }
      const markKey = restoreMarkSettingKey(ownerFingerprint);
      const markRow = (await txGet<StoredRow>('settings', markKey)) ?? null;
      const won = await sealedCommit(await openDB(), [
        { store: 'mailbox_auth', key: ownerFingerprint, expected: null as unknown as StoredRow }, { store: 'settings', key: markKey, expected: markRow as StoredRow }, epochExpectOf(snap),
      ], [
        await sealedRootOp(ownerFingerprint, back, snap),
        await sealedMarkOp(ownerFingerprint, { v: 1, restored_at: nowSeconds, made_at: madeAt, links }, true, snap),
      ]);
      if (won) return 'restored';
    }
    throw new Error('The mailbox root changed too often during the restore; nothing was written');
  } finally {
    back.root.fill(0);
  }
}

/**
 * The recovery phrase brought the mailbox root back: add it, create-if-absent. On a phone that did not have this identity the mark 'words-only' goes in with it, in ONE commit: the mailbox
 * is live again, but no pass is here, so its letters must be held and the owner told. Where the identity is already here, its contacts and links are too, and there is nothing to say.
 */
export async function storeMailboxAuthRootFromWords(ownerFingerprint: string, rec: MailboxAuthRootRecord): Promise<'added' | 'exists'> {
  if (await loadIdentity(ownerFingerprint)) return storeMailboxAuthRoot(ownerFingerprint, rec);
  const snap = sealSnapshot(); // throws when locked
  const markKey = restoreMarkSettingKey(ownerFingerprint);
  for (let attempt = 1; attempt <= UPDATE_MAX_ATTEMPTS; attempt += 1) {
    const [markRow, rootRow] = await txGetTogether([{ store: 'settings', key: markKey }, { store: 'mailbox_auth', key: ownerFingerprint }]);
    if (rootRow) return 'exists';
    const won = await sealedCommit(await openDB(), [
      { store: 'mailbox_auth', key: ownerFingerprint, expected: null as unknown as StoredRow }, { store: 'settings', key: markKey, expected: markRow as StoredRow }, epochExpectOf(snap),
    ], [
      await sealedRootOp(ownerFingerprint, rec, snap),
      await sealedMarkOp(ownerFingerprint, { v: 1, restored_at: realNowSeconds(), made_at: null, links: 'words-only' }, true, snap),
    ]);
    if (won) return 'added';
  }
  throw new Error('The mailbox root changed too often during the restore; nothing was written');
}

/**
 * The mark of a file restore whose root did not go in with one: none was in the file, or it is here already (the words brought it). Written when somebody's links came back, when an
 * earlier restore left a mark, or when no root is here. A phone that lost nothing gets none from its own backup.
 */
async function markFileRestore(ownerFingerprint: string, links: RestoreMark['links'], madeAt: string | null, cameBack: boolean): Promise<void> {
  const rootHere = (await loadMailboxAuthRoot(ownerFingerprint).then((r) => { r?.root.fill(0); return r !== null; }, () => true)); // unreadable = here
  if (!cameBack && rootHere && (await readRestoreMark(ownerFingerprint)).state === 'absent') return;
  const snap = sealSnapshot();
  const markKey = restoreMarkSettingKey(ownerFingerprint);
  for (let attempt = 1; attempt <= UPDATE_MAX_ATTEMPTS; attempt += 1) {
    const row = ((await txGet<StoredRow>('settings', markKey)) ?? null) as StoredRow;
    const op = await sealedMarkOp(ownerFingerprint, { v: 1, restored_at: realNowSeconds(), made_at: madeAt, links }, rootHere, snap);
    if (await sealedCommit(await openDB(), [{ store: 'settings', key: markKey, expected: row }, epochExpectOf(snap)], [op])) return;
  }
  throw new Error('The restore mark changed too often; nothing was written');
}

/** What a vault says about links. Every backup since this rule writes the `links` field, empty or not, so no field means an older app made the file; a root without the field, or passes from others without it, is a loss. */
function linksInFile(keys: { links?: unknown; links_left_out?: unknown; mailbox_auth?: unknown; gate_outbound?: unknown[] } | undefined, state: LinksRestoreReport['state']): RestoreMark['links'] {
  if (state === 'restored' || state === 'other-mailbox') return 'restored'; // the file had them; the screen says why they are not here
  if (state === 'refused' || keys?.links_left_out !== undefined || keys?.mailbox_auth !== undefined || (keys?.gate_outbound?.length ?? 0) > 0) return 'missing';
  return 'old-file';
}

const WORDS_ONLY_LINE = 'Your 24 words brought back your identity, but not your contacts or links. Restoring your most recent backup file can bring those back. '
  + 'Without one, people will need to link with you again.';

/** The line a person sees for a while after a restore. */
export function restoredLinksLine(mark: RestoreMark): string {
  if (mark.links === 'words-only') return WORDS_ONLY_LINE;
  if (mark.links === 'missing') return LINKS_NOT_BACK_LINE;
  if (mark.made_at === null) return 'This backup is from an older version of svrnty. Anyone you linked with after you made it will need to link with you again.';
  const day = new Date(mark.made_at).toLocaleDateString(undefined, { day: 'numeric', month: 'long', year: 'numeric' });
  return `This backup was made on ${day}. Anyone you linked with after that will need to link with you again.`;
}

/** The line for this owner now, or null: only while the restore is recent (restoreIsRecent). Locked reads as nothing to show. `live` = isPassExchangeLive(). */
export async function readRestoredLinksLine(ownerFingerprint: string, live: boolean): Promise<string | null> {
  if (!live) return null; // nobody can be linked yet; the mark is written all the same, so the line is there from the first day links exist
  const mark = await readRestoreMark(ownerFingerprint);
  if (mark.state !== 'ok' || !(await restoreIsRecent(ownerFingerprint))) return null;
  return mark.value.links === 'missing' && mailboxRootLost(ownerFingerprint) ? null : restoredLinksLine(mark.value); // a lost mailbox has its own line, MAILBOX_ROOT_LOST_COPY
}

/**
 * The device mailbox, create-if-absent: on an empty phone the restored card then names the mailbox the owner's contacts already know. A malformed one is refused.
 * NOT HERE YET: a phone that was unlocked before this restore has made its own, and keeps it, also where the unused auth root gives way to the backup's. It may be on a card somebody
 * already has, and no record tells. Nothing opens mail with this key today: the letters of the Gate do not use it, and the one
 * reader that would (affirm-sync.ts startAffirmSync, the onion receive) is not started anywhere. Before it goes on, this needs its own rule.
 */
async function restoreCarriedDeviceMailbox(ownerFingerprint: string, carried: unknown): Promise<void> {
  if (carried === undefined) return;
  const kp = deserializeMailboxKeypair(carried as Parameters<typeof deserializeMailboxKeypair>[0]); // throws on a wrong length
  const snap = sealSnapshot();
  const encrypted = await encryptKeyData({ privateKey: JSON.stringify(serializeMailboxKeypair(kp)), passphrase: '' }, snap);
  await txAdd('device_mailbox', { fingerprint: ownerFingerprint, ...encrypted }, { snap });
}

// ── The giver's set on its way to the joiner, and the joiner taking it ──────────────────────────────────────────────────────────────────────────────────────
// After the giver's Admit committed a joiner's set, the giver tells the joiner: "this set of yours is admitted, and here is my pass for you". The joiner takes
// that message in ONE commit (giverSetAcceptRows). Nothing here is called by a shipped path yet.

/** What the giver's message is built from, read from the sealed lists at the moment of sending. `pairKey` is K: it goes into the MAC only, never into a log or an error. */
export interface GiverSetToSend {
  /** The id of the joiner's pass I hold (my outbound entry for them): it names the set. */
  setPassId: string;
  /** My pass for them, from the pass book: the newest one that is not a second (waiting or leaving) set's. */
  passId: string;
  pass: string;
  seq: number;
  pairKey: string;
}

/**
 * The set to send to this person, or null when the three lists do not all name them (no committed set: nothing to send). Read now, from the sealed records, never from
 * memory: a second call reads again. Locked or an unreadable record THROWS (never "no set").
 */
export async function giverSetToSend(ownerFingerprint: string, peer: string): Promise<GiverSetToSend | null> {
  requireUnlockedBook();
  requireCanonicalPeer(peer);
  const book = await readGateBook(ownerFingerprint);
  const out = await readOutboundGatePasses(ownerFingerprint);
  const pair = await readPairKeys(ownerFingerprint);
  const sets = await readSecondSets(ownerFingerprint);
  for (const r of [book, out, pair, sets]) if (r.state === 'unreadable') throw new Error('a pass record is unreadable; nothing is sent from it');
  const theirs = out.state === 'ok' ? out.value.find((e) => e.peer === peer) : undefined;
  const key = pair.state === 'ok' ? pair.value.find((e) => e.peer === peer)?.key : undefined;
  const mine = book.state === 'ok' ? currentIssued(book.value.passes, sets.state === 'ok' ? sets.value : [], peer) : undefined;
  if (!theirs || !key || !mine) return null;
  return { setPassId: theirs.passId, passId: mine.passId, pass: mine.pass, seq: mine.seq, pairKey: key };
}

/** The giver's message as the joiner's store takes it: who sent it, which of MY sets it names (the id of the pass I issued for that set), and their pass for me. */
export interface GiverSetMessage {
  peer: string;
  setPassId: string;
  passId: string;
  pass: string;
  seq: number;
  mailboxId: string;
}

/** What a commit did: 'completed' (the waiting set became the current one), 'lost' (it completed, but the current set ranks above it: it only receives), 'stored' (the pass that was missing on the
 *  current set was filled in), 'unchanged' (the current set, as it was). */
export type GiverSetTaken = 'completed' | 'lost' | 'stored' | 'unchanged';

/** A message that is refused for what it is or for who sent it. Nothing was written. The reason never carries a pass or a key. */
export class GiverSetRefused extends Error {
  constructor(public readonly why: 'not-active-identity' | 'not-a-contact' | 'blocked' | 'latched' | 'unknown-set' | 'bad-mac' | 'number-out-of-range') {
    super(`the giver's set was refused (${why}); nothing was written`);
    this.name = 'GiverSetRefused';
  }
}

/** The giver's proven answer to this waiting set came from another server: kept on the set, so the contact's page can say it. A set that went or completed meanwhile gets nothing. */
export async function markWaitingSetElsewhere(ownerFingerprint: string, peer: string, passId: string): Promise<void> {
  requireUnlockedBook();
  const key = secondSetsSettingKey(ownerFingerprint);
  await casRetry('set-elsewhere', () => commitExtra(async (snap) => {
    const row = (await txGet<SealedRow>('settings', key)) ?? null;
    const held = await decodeSealed(row, ownerFingerprint, SECOND_SETS_RECORD_ID, parseSecondSets);
    if (held.state === 'unreadable') throw new Error('the second sets are unreadable; refusing to write over them');
    const expects: Expect[] = [{ store: 'settings', key, expected: row as StoredRow }];
    const mine = held.state === 'ok' ? held.value.find((e) => e.peer === peer && e.passId === passId && e.state === 'waiting' && !e.elsewhere) : undefined;
    if (held.state !== 'ok' || !mine) return { expects, ops: [] };
    return { expects, ops: [{ store: 'settings', value: { key, value: await sealSecondSets(ownerFingerprint, held.value.map((e) => (e === mine ? { ...mine, elsewhere: true as const } : e)), snap) } }] };
  }));
}

// ── "This invite has ended" ──
// People whose waiting set ended by age: the contact's page can say it, instead of looking as if nothing had ever been answered. Owner-sealed, person ids only, at most ENDED_INVITES_MAX, the
// oldest out. The sweep adds and clears; a Block or Remove takes the person out in its own commit; the passphrase-sealed vault carries it as a member of its own. A mark alone claims nothing:
// whoever shows it asks inviteHasEnded, which looks at the person's sets of that moment.
const ENDED_INVITES_RECORD_ID = 'trust:ended-invites'; // reserved AAD id
export const ENDED_INVITES_MAX = 200;
function endedInvitesSettingKey(ownerFingerprint: string): string {
  return `ended_invites:${ownerFingerprint}`;
}
export function parseEndedInvites(x: unknown): string[] | null {
  if (!Array.isArray(x) || x.length > ENDED_INVITES_MAX || new Set(x).size !== x.length) return null;
  return x.every((e) => typeof e === 'string' && CANONICAL_PEER_ID.test(e)) ? [...(x as string[])] : null;
}
async function sealEndedInvites(ownerFingerprint: string, list: string[], snap: SessionSnapshot): Promise<unknown> {
  if (parseEndedInvites(list) === null) throw new Error('not a list of ended invites; nothing was written');
  if (!_sessionKey) throw new Error('Session locked — refusing to store the ended invites unencrypted (fail-closed)');
  return encryptContactRecord(snap.key, ENDED_INVITES_RECORD_ID, ownerFingerprint, list);
}
export const readEndedInvites = (ownerFingerprint: string): Promise<SealedRead<string[]>> =>
  readSealed(ownerFingerprint, endedInvitesSettingKey(ownerFingerprint), ENDED_INVITES_RECORD_ID, parseEndedInvites);
/** TESTS ONLY: write the sealed list as given (the strict reader is asked by the seal). */
export async function _writeEndedInvitesForTests(ownerFingerprint: string, list: string[]): Promise<void> {
  requireUnlockedBook();
  const snap = sealSnapshot();
  await txPut('settings', { key: endedInvitesSettingKey(ownerFingerprint), value: await sealEndedInvites(ownerFingerprint, list, snap) }, { snap });
}
/** Has this person a link, or an invite still waiting for an answer? Then nothing has "ended" for them. */
const hasLiveSet = (sets: SecondSetEntry[], passes: IssuedGatePass[], pair: PairKeyEntry[], peer: string): boolean =>
  sets.some((e) => e.peer === peer) || (pair.some((e) => e.peer === peer) && currentIssued(passes, sets, peer) !== undefined);
/** In the contacts, not blocked, not latched. Any doubt THROWS or is false. */
async function mayCarryMark(ownerFingerprint: string, peer: string): Promise<boolean> {
  const contact = await getContactByFingerprint(ownerFingerprint, peer);
  return !!contact && admitContact(contact) && !(await isPeerLatched(ownerFingerprint, peer));
}
/** For the contact's page: is there a mark, and is it true now? False when locked or unreadable: nothing is claimed then. */
export async function inviteHasEnded(ownerFingerprint: string, peer: string): Promise<boolean> {
  try {
    requireUnlockedBook();
    const [marks, sets, book, pair] = [await readEndedInvites(ownerFingerprint), await readSecondSets(ownerFingerprint), await readGateBook(ownerFingerprint), await readPairKeys(ownerFingerprint)];
    if (marks.state !== 'ok' || !marks.value.includes(peer) || [sets, book, pair].some((x) => x.state === 'unreadable')) return false;
    if (hasLiveSet(sets.state === 'ok' ? sets.value : [], book.state === 'ok' ? book.value.passes : [], pair.state === 'ok' ? pair.value : [], peer)) return false;
    return await mayCarryMark(ownerFingerprint, peer);
  } catch {
    return false;
  }
}
/** After a restore's merge: the marks of the backup, and of the sets in it that were over by then. The conditions are asked against what this device holds now. Malformed = none. Best effort. */
export async function restoreEndedInvites(ownerFingerprint: string, carried: unknown, carriedLinks: unknown): Promise<void> {
  const links = parseCarriedLinks(carriedLinks);
  const ended = links ? endWaitingSets(links.second, links.issued, realNowSeconds()).ended.filter((e) => !e.elsewhere).map((e) => e.peer) : []; // an answer from another server did come
  const more = [...new Set([...(parseEndedInvites(carried) ?? []), ...ended])];
  if (more.length > 0) await endWaitingSetsForOwner(ownerFingerprint, undefined, more);
}

export type WaitingSweepReport = { outcome: 'ended' | 'dated' | 'nothing-to-do' | 'unreadable'; ended: number };
/**
 * The sweep: waiting sets that are over go with their passes, in one commit that pins both rows, and a set without a usable date gets one. Runs at unlock and before each mailbox round, so what
 * is stored is always whole and no reader has to look at a date. An unreadable record is reported and never written over. Counts only.
 */
export async function endWaitingSetsForOwner(ownerFingerprint: string, nowSeconds?: number, alsoEnded: readonly string[] = []): Promise<WaitingSweepReport> {
  requireUnlockedBook();
  const passBookKey = gatePassesSettingKey(ownerFingerprint);
  const setsKey = secondSetsSettingKey(ownerFingerprint);
  const pairKey = pairKeysSettingKey(ownerFingerprint);
  const marksKey = endedInvitesSettingKey(ownerFingerprint);
  let report: WaitingSweepReport = { outcome: 'nothing-to-do', ended: 0 };
  await casRetry('waiting-sets-age', () => commitExtra(async (snap) => {
    const setsRow = (await txGet<SealedRow>('settings', setsKey)) ?? null;
    const bookRow = (await txGet<SealedRow>('settings', passBookKey)) ?? null;
    const sets = await decodeSealed(setsRow, ownerFingerprint, SECOND_SETS_RECORD_ID, parseSecondSets);
    const book = await decodeSealed(bookRow, ownerFingerprint, GATE_PASSES_RECORD_ID, parseGateBook);
    const expects: Expect[] = [
      { store: 'settings', key: setsKey, expected: setsRow as StoredRow },
      { store: 'settings', key: passBookKey, expected: bookRow as StoredRow },
    ];
    report = { outcome: sets.state === 'unreadable' || book.state === 'unreadable' ? 'unreadable' : 'nothing-to-do', ended: 0 };
    if (report.outcome === 'unreadable') return { expects, ops: [] };
    const passes = book.state === 'ok' ? book.value.passes : [];
    const held = sets.state === 'ok' ? sets.value : [];
    const next = endWaitingSets(held, passes, nowSeconds ?? realNowSeconds());
    if (next.sets !== held) report = { outcome: next.ended.length > 0 ? 'ended' : 'dated', ended: next.ended.length };
    const ops: TxOp[] = next.sets === held ? [] : [{ store: 'settings', value: { key: setsKey, value: await sealSecondSets(ownerFingerprint, next.sets, snap) } }];
    if (next.passes !== passes && book.state === 'ok') ops.push({ store: 'settings', value: { key: passBookKey, value: await sealGatePasses(ownerFingerprint, { hwm: book.value.hwm, passes: next.passes }, snap) } });
    // The marks, in the same commit. An unreadable list, or a doubt about a person, costs the mark and never stops the sweep.
    const marksRow = (await txGet<SealedRow>('settings', marksKey)) ?? null;
    const pairRow = (await txGet<SealedRow>('settings', pairKey)) ?? null;
    const marks = await decodeSealed(marksRow, ownerFingerprint, ENDED_INVITES_RECORD_ID, parseEndedInvites);
    const pair = await decodeSealed(pairRow, ownerFingerprint, PAIR_KEYS_RECORD_ID, parsePairKeys);
    if (marks.state !== 'unreadable' && pair.state !== 'unreadable') {
      const was = marks.state === 'ok' ? marks.value : [];
      const fresh: string[] = [];
      for (const peer of new Set([...next.ended.filter((e) => !e.elsewhere).map((e) => e.peer), ...alsoEnded])) if (!was.includes(peer) && await mayCarryMark(ownerFingerprint, peer).catch(() => false)) fresh.push(peer);
      const now = [...was, ...fresh].filter((peer) => !hasLiveSet(next.sets, next.passes, pair.state === 'ok' ? pair.value : [], peer)).slice(-ENDED_INVITES_MAX);
      if (now.length !== was.length || now.some((peer, k) => peer !== was[k])) {
        expects.push({ store: 'settings', key: marksKey, expected: marksRow as StoredRow }, { store: 'settings', key: pairKey, expected: pairRow as StoredRow });
        ops.push({ store: 'settings', value: { key: marksKey, value: await sealEndedInvites(ownerFingerprint, now, snap) } });
      }
    }
    return { expects, ops };
  }));
  if (report.ended > 0) fireTrustEvidenceChange(ownerFingerprint); // passes left the book
  return report;
}

/** Not an error to report: the waiting set's `anew` mark says the other road of the commit is needed (true = the one that also ends Verify and Trust). Nothing was written. */
export class GiverSetOtherRoad extends Error {
  constructor(public readonly anew: boolean) {
    super('the set needs the other road; nothing was written');
    this.name = 'GiverSetOtherRoad';
  }
}

/**
 * The rows of taking the giver's set, for ONE commit (commitExtra). Every row read here is PINNED (the active identity, the sender's local latch, the pass book, the outbound
 * passes, the pair keys, the second sets, the marks), so a change to any of them makes the commit retry and decide again. In this order:
 *  1. The owner must be the active identity, and the sender a contact who is neither blocked nor latched (removed or frozen), judged now.
 *  2. The named set must be one I hold for the sender, by the id of the pass I issued for it: the WAITING one, or the CURRENT one (a pass in the book for them that is not a
 *     second set's, while a pair key is held). `macOk` is asked ONCE, with THAT set's key and no other: a set is one unit.
 *  3. On a WAITING set: it is complete now, so its rank is known (setOutranks). ABOVE my current set, or with none: their pass becomes my outbound entry, the set's key REPLACES the
 *     pair key, the old current set becomes a leaving one, waiting sets older than this one get `endsAt`, and my own "not answered" mark for them goes. BELOW: this set becomes a leaving
 *     one, waiting sets older than it get `endsAt` too, and nothing else changes ('lost'). The other phone compares the same four numbers, so both end on the same set (plan v10).
 *  4. On the CURRENT set: NOTHING changes; the numbers of a complete set are frozen. Only a pass from them that is missing here is filled in ('stored').
 *  5. A waiting set marked `anew` is taken only with `ending` (the commit that also ends Verify and Trust), and every other one only without: else GiverSetOtherRoad.
 * Refusals THROW GiverSetRefused; a locked session, a malformed message and an unreadable record throw a plain Error. Nothing is written in either case, and no
 * error carries a pass or a key. `decided` is called in every attempt; the last call is the one that committed.
 */
export async function giverSetAcceptRows(
  ownerFingerprint: string,
  m: GiverSetMessage,
  macOk: (setKey: string) => boolean,
  decided: (d: GiverSetTaken) => void,
  /** True only inside endVerifyAndTrustWithin, whose commit takes the stamp and the grant off. */
  ending = false,
): Promise<ContactWriteExtra> {
  requireUnlockedBook();
  const peer = m.peer;
  requireCanonicalPeer(peer);
  const entry: OutboundGatePass = { peer, passId: m.passId, pass: m.pass, peerMailboxId: m.mailboxId, seq: m.seq };
  if (!parseOutboundGatePasses([entry]) || typeof m.setPassId !== 'string' || !/^[0-9a-f]{32}$/.test(m.setPassId)) throw new Error("not a giver's set; nothing was written");
  const activeRow = (await txGet<{ key: string; value: string }>('settings', 'active_fingerprint')) ?? null;
  if (!activeRow || activeRow.value !== ownerFingerprint) throw new GiverSetRefused('not-active-identity');
  const latchRowKey = `beacon_latch:${ownerFingerprint}:local:${await beaconPairIdFor(ownerFingerprint, peer)}`;
  const latchRow = (await txGet<StoredRow>('settings', latchRowKey)) ?? null;
  const contact = await getContactByFingerprint(ownerFingerprint, peer);
  if (!contact) throw new GiverSetRefused('not-a-contact');
  if (!admitContact(contact)) throw new GiverSetRefused('blocked');
  if (await isPeerLatched(ownerFingerprint, peer)) throw new GiverSetRefused('latched');
  const keys = {
    book: gatePassesSettingKey(ownerFingerprint), out: gateOutboundSettingKey(ownerFingerprint),
    pair: pairKeysSettingKey(ownerFingerprint), sets: secondSetsSettingKey(ownerFingerprint), unanswered: unansweredSetsSettingKey(ownerFingerprint),
  };
  const rows = {
    book: (await txGet<SealedRow>('settings', keys.book)) ?? null, out: (await txGet<SealedRow>('settings', keys.out)) ?? null,
    pair: (await txGet<SealedRow>('settings', keys.pair)) ?? null, sets: (await txGet<SealedRow>('settings', keys.sets)) ?? null,
    unanswered: (await txGet<SealedRow>('settings', keys.unanswered)) ?? null,
  };
  const book = await decodeSealed(rows.book, ownerFingerprint, GATE_PASSES_RECORD_ID, parseGateBook);
  const out = await decodeSealed(rows.out, ownerFingerprint, GATE_OUTBOUND_RECORD_ID, parseOutboundGatePasses);
  const pair = await decodeSealed(rows.pair, ownerFingerprint, PAIR_KEYS_RECORD_ID, parsePairKeys);
  const sets = await decodeSealed(rows.sets, ownerFingerprint, SECOND_SETS_RECORD_ID, parseSecondSets);
  const unanswered = await decodeSealed(rows.unanswered, ownerFingerprint, UNANSWERED_SETS_RECORD_ID, parseUnansweredSets);
  for (const r of [book, out, pair, sets, unanswered]) if (r.state === 'unreadable') throw new Error('a pass record is unreadable; refusing to write over it');
  const expects: Expect[] = [
    { store: 'settings', key: 'active_fingerprint', expected: activeRow as unknown as StoredRow },
    { store: 'settings', key: latchRowKey, expected: latchRow as StoredRow },
    ...(Object.keys(keys) as Array<keyof typeof keys>).map((k) => ({ store: 'settings', key: keys[k], expected: rows[k] as StoredRow })),
  ];
  const passes = book.state === 'ok' ? book.value.passes : [];
  const outList = out.state === 'ok' ? out.value : [];
  const pairList = pair.state === 'ok' ? pair.value : [];
  const setList = sets.state === 'ok' ? sets.value : [];
  const waiting = setList.find((e) => e.peer === peer && e.state === 'waiting' && e.passId === m.setPassId);
  const minePass = passes.find((p) => p.passId === m.setPassId && p.peer === peer);
  const heldK = pairList.find((e) => e.peer === peer)?.key ?? null;
  const current = currentIssued(passes, setList, peer);
  const onCurrent = heldK !== null && current?.passId === m.setPassId;
  if (!minePass || (!waiting && !onCurrent)) throw new GiverSetRefused('unknown-set');
  if (waiting && isWaitingSetOver(waiting, realNowSeconds())) throw new GiverSetRefused('unknown-set'); // also before any sweep; the current set has no age
  if (macOk(waiting ? waiting.key : (heldK as string)) !== true) throw new GiverSetRefused('bad-mac');
  // Asked only after the tag verified: nobody else can make this device choose a road.
  const anew = waiting?.anew === true;
  if (anew !== ending) throw new GiverSetOtherRoad(anew);
  if (!numberTaken(m.seq, currentTop(passes, outList, setList, peer))) throw new GiverSetRefused('number-out-of-range');
  const snap = sealSnapshot();
  const outOp = async (): Promise<TxOp> => ({ store: 'settings', value: { key: keys.out, value: await sealOutboundGatePasses(ownerFingerprint, [...outList.filter((e) => e.peer !== peer), entry], snap) } });
  const held = outList.find((e) => e.peer === peer);
  if (!waiting) {
    // The numbers of a complete set are frozen: both phones rank it by them. Only a pass that is missing here is filled in.
    if (held) {
      decided('unchanged');
      return { expects, ops: [] };
    }
    decided('stored');
    return { expects, ops: [await outOp()] };
  }
  const setsOp = async (next: SecondSetEntry[]): Promise<TxOp[]> => {
    const capped = capSets(next, passes, peer);
    const op: TxOp[] = [{ store: 'settings', value: { key: keys.sets, value: await sealSecondSets(ownerFingerprint, capped.sets, snap) } }];
    if (capped.passes !== passes) op.push({ store: 'settings', value: { key: keys.book, value: await sealGatePasses(ownerFingerprint, { hwm: (book as { value: GateBook }).value.hwm, passes: capped.passes }, snap) } });
    return op;
  };
  const leaves = (passId: string, key: string): SecondSetEntry => ({ peer, passId, key, state: 'leaving' });
  // The giver admitted this set, so my answers from before it are used up there, whether this set wins or loses here: waiting sets older than it end with it.
  const at = setList.indexOf(waiting);
  const others = setList.flatMap((e, i): SecondSetEntry[] => (e === waiting ? [] : [e.peer === peer && e.state === 'waiting' && i < at ? { ...e, endsAt: waiting.passId } : e]));
  // Whichever loses goes on receiving until an ordinary frame under the winner has come (giverSetAnswered): this letter can overtake older frames.
  if (heldK !== null && current && held && !setOutranks(minePass, m, current, held)) {
    decided('lost');
    return { expects, ops: await setsOp([...others, leaves(waiting.passId, waiting.key)]) };
  }
  const ops: TxOp[] = [
    await outOp(),
    { store: 'settings', value: { key: keys.pair, value: await sealPairKeys(ownerFingerprint, [...pairList.filter((e) => e.peer !== peer), { peer, key: waiting.key }], snap) } },
    ...(await setsOp(heldK !== null && current ? [...others, leaves(current.passId, heldK)] : others)),
  ];
  // A set I gave and that lost isn't sent again.
  if (unanswered.state === 'ok' && unanswered.value.some((e) => e.peer === peer)) {
    ops.push({ store: 'settings', value: { key: keys.unanswered, value: await sealUnansweredSets(ownerFingerprint, unanswered.value.filter((e) => e.peer !== peer), snap) } });
  }
  decided('completed');
  return { expects, ops };
}

/**
 * The rows for "an ordinary frame arrived under MY pass `passId`" (never the giver's letter: it can overtake frames that are still on their way). If that pass is the one of my CURRENT
 * set for its person, they have that set, so every leaving set of theirs goes with its pass, and so does every waiting set whose `endsAt` names a set that is current, leaving
 * or gone (earlier ones than a set I joined and they admitted). A frame under any other set proves nothing about the current one: no row. The active identity, the pass book and the second sets are pinned either way. Locked, an owner who is
 * not the active identity, or an unreadable record THROWS. `decided` says whether a pass leaves the book.
 */
export async function leavingSetRetireRows(ownerFingerprint: string, passId: string, decided: (retired: boolean) => void): Promise<ContactWriteExtra> {
  requireUnlockedBook();
  const activeRow = (await txGet<{ key: string; value: string }>('settings', 'active_fingerprint')) ?? null;
  if (!activeRow || activeRow.value !== ownerFingerprint) throw new Error('the open identity is not this owner; nothing was written');
  const keys = { book: gatePassesSettingKey(ownerFingerprint), sets: secondSetsSettingKey(ownerFingerprint) };
  const rows = { book: (await txGet<SealedRow>('settings', keys.book)) ?? null, sets: (await txGet<SealedRow>('settings', keys.sets)) ?? null };
  const book = await decodeSealed(rows.book, ownerFingerprint, GATE_PASSES_RECORD_ID, parseGateBook);
  const sets = await decodeSealed(rows.sets, ownerFingerprint, SECOND_SETS_RECORD_ID, parseSecondSets);
  for (const r of [book, sets]) if (r.state === 'unreadable') throw new Error('a pass record is unreadable; refusing to write over it');
  const expects: Expect[] = [
    { store: 'settings', key: 'active_fingerprint', expected: activeRow as unknown as StoredRow },
    ...(Object.keys(keys) as Array<keyof typeof keys>).map((k) => ({ store: 'settings', key: keys[k], expected: rows[k] as StoredRow })),
  ];
  const passes = book.state === 'ok' ? book.value.passes : [];
  const setList = sets.state === 'ok' ? sets.value : [];
  const peer = passes.find((p) => p.passId === passId)?.peer;
  const current = peer !== undefined && currentIssued(passes, setList, peer)?.passId === passId;
  const leaving = setList.filter((e) => e.peer === peer && e.state === 'leaving').map((e) => e.passId);
  // A waiting set ends with the set its `endsAt` names: that one is current now, or it was itself replaced or lost before a frame came (it is leaving, or already gone).
  const over = (id: string) => id === passId || leaving.includes(id) || !passes.some((p) => p.passId === id);
  const gone = current ? setList.filter((e) => e.peer === peer && (e.state === 'leaving' || (e.endsAt !== undefined && over(e.endsAt)))) : [];
  if (gone.length === 0) {
    decided(false);
    return { expects, ops: [] };
  }
  const snap = sealSnapshot();
  const ops: TxOp[] = [{ store: 'settings', value: { key: keys.sets, value: await sealSecondSets(ownerFingerprint, setList.filter((e) => !gone.includes(e)), snap) } }];
  const kept = passes.filter((p) => !gone.some((e) => e.passId === p.passId));
  if (kept.length !== passes.length) ops.push({ store: 'settings', value: { key: keys.book, value: await sealGatePasses(ownerFingerprint, { hwm: (book as { value: GateBook }).value.hwm, passes: kept }, snap) } });
  decided(kept.length !== passes.length);
  return { expects, ops };
}

/**
 * An ORDINARY frame gated by one of MY passes arrived and was dealt with (never the giver's letter). In ONE commit: the mark "not answered" of the set that pass was issued in goes (the
 * pass travels nowhere else, so the person has that set), and, when it is my current set, the sets it replaced go with their passes (leavingSetRetireRows). Everything is read and pinned
 * inside the commit: a newer Admit that lands meanwhile makes it decide again, and then the older pass proves nothing about the newer set. Tells the trust mirror when a pass left the book.
 */
export async function giverSetAnswered(ownerFingerprint: string, passId: string): Promise<void> {
  requireUnlockedBook();
  const key = unansweredSetsSettingKey(ownerFingerprint);
  let retired = false;
  await casRetry('set-answered', () => commitExtra(async (snap) => {
    retired = false;
    const row = (await txGet<SealedRow>('settings', key)) ?? null;
    const held = await decodeSealed(row, ownerFingerprint, UNANSWERED_SETS_RECORD_ID, parseUnansweredSets);
    if (held.state === 'unreadable') throw new Error('the unanswered sets are unreadable; refusing to write over them');
    const pin: Expect = { store: 'settings', key, expected: row as StoredRow };
    const mark = held.state === 'ok' ? held.value.find((e) => e.passId === passId) : undefined;
    const old = await leavingSetRetireRows(ownerFingerprint, passId, (d) => { retired = d; });
    if (held.state !== 'ok' || !mark) return { expects: [...old.expects, pin], ops: old.ops };
    return { expects: [...old.expects, pin], ops: [...old.ops, { store: 'settings', value: { key, value: await sealUnansweredSets(ownerFingerprint, held.value.filter((e) => e !== mark), snap) } }] };
  }));
  if (retired) fireTrustEvidenceChange(ownerFingerprint);
}

// ── Trust grants: the owner's own "I trust this person", and who holds a pass ────────────────────────────────────────────────────────────────────────────────
// Trust only for mutual contacts. A person counts as trusted only when THREE sealed facts all name them (trust/effective-trust.ts holds the one decision): this record, a pass
// FROM them, and a pass issued TO them. This record is ONE owner-sealed list of canonical person ids (AAD id reserved, owner as authenticated data, fail-closed when locked, listed in
// OWNER_SEALED_SETTINGS), never a field on a contact row: a plaintext file, an import or an update can carry a row, so nothing on a row can mean "trusted". It is in NO export, NO
// backup and NOT in the vault: a restore comes back without it and Trust is given again (it fails closed). Nothing here writes a grant except grantTrust, which refuses unless the
// two pass lists, read at THAT moment, both name the person.
const TRUST_GRANTS_RECORD_ID = 'trust:grants'; // reserved AAD id
function trustGrantsSettingKey(ownerFingerprint: string): string {
  return `trust_grants:${ownerFingerprint}`;
}

/** The strict reader: an array of canonical person ids, no repeat; anything else is null (the record is then UNREADABLE, never partly used). */
export function parseTrustGrants(x: unknown): string[] | null {
  if (!Array.isArray(x)) return null;
  const out: string[] = [];
  const seen = new Set<string>();
  for (const e of x as unknown[]) {
    if (typeof e !== 'string' || !CANONICAL_PEER_ID.test(e) || seen.has(e)) return null;
    seen.add(e);
    out.push(e);
  }
  return out;
}

async function sealTrustGrants(ownerFingerprint: string, list: string[], snap: SessionSnapshot): Promise<unknown> {
  if (!_sessionKey) throw new Error('Session locked — refusing to store the trust grants unencrypted (fail-closed)');
  return encryptContactRecord(snap.key, TRUST_GRANTS_RECORD_ID, ownerFingerprint, list);
}

export const readTrustGrants = (ownerFingerprint: string): Promise<SealedRead<string[]>> =>
  readSealed(ownerFingerprint, trustGrantsSettingKey(ownerFingerprint), TRUST_GRANTS_RECORD_ID, parseTrustGrants);

const updateTrustGrants = (ownerFingerprint: string): Update<string[]> =>
  notifyingUpdate(ownerFingerprint, updateSealed<string[]>(ownerFingerprint, trustGrantsSettingKey(ownerFingerprint), TRUST_GRANTS_RECORD_ID, parseTrustGrants, (v, snap) => sealTrustGrants(ownerFingerprint, v, snap)));

/** The people the owner has chosen to trust. Absent is []; locked or an unreadable record THROWS: an unreadable list is never taken for an empty one. */
export async function listTrustGrants(ownerFingerprint: string): Promise<string[]> {
  requireUnlockedBook();
  const r = await readTrustGrants(ownerFingerprint);
  if (r.state === 'unreadable') throw new Error('the trust grants are unreadable; refusing to treat them as empty');
  return r.state === 'ok' ? [...r.value] : [];
}

/** Who has given the owner a pass (the passes HELD from people, one per person): their ids only, never a pass. Absent is []; locked or unreadable THROWS. */
export async function listOutboundGatePassPeers(ownerFingerprint: string): Promise<string[]> {
  requireUnlockedBook();
  const r = await readOutboundGatePasses(ownerFingerprint);
  if (r.state === 'unreadable') throw new Error('the outbound passes are unreadable; refusing to treat them as empty');
  return r.state === 'ok' ? r.value.map((e) => e.peer) : [];
}

/** Who the owner has issued a pass to: their ids only, never a pass, each once. Every pass in the book is LIVE (an issued pass has no revoked or expired state: a removal deletes the row), so
 * a person listed here holds one. Absent is []; locked or unreadable THROWS. */
export async function listIssuedGatePassPeers(ownerFingerprint: string): Promise<string[]> {
  requireUnlockedBook();
  const r = await readIssuedGatePasses(ownerFingerprint);
  if (r.state === 'unreadable') throw new Error('the pass book is unreadable; refusing to treat it as empty');
  return r.state === 'ok' ? [...new Set(r.value.map((e) => e.peer))] : [];
}

/** Who one issued pass was issued to, by its id: the person's id only, never the pass. No such pass, or no book: null. Locked or unreadable THROWS. */
export async function peerOfIssuedGatePass(ownerFingerprint: string, passId: string): Promise<string | null> {
  requireUnlockedBook();
  const r = await readIssuedGatePasses(ownerFingerprint);
  if (r.state === 'unreadable') throw new Error('the pass book is unreadable; refusing to treat it as empty');
  return r.state === 'ok' ? (r.value.find((e) => e.passId === passId)?.peer ?? null) : null;
}

/** The four facts LINKED reads. Injected only by tests; the default reads the sealed records. */
export interface LinkedPorts {
  /** My own Block or Remove, or their removal of me: any latch on this device. Throws when it can't be read. */
  latched(peer: string): Promise<boolean>;
  /** True only when the carrier's state for this pair is relink: they cannot reach each other on their current keys. Throws when it can't be read. */
  relink(peer: string): Promise<boolean>;
  /** Their pass + v2 mailbox, held by me. Throws when it can't be read. */
  hasOutbound(peer: string): Promise<boolean>;
  /** Everyone I have issued a live pass to. Throws when it can't be read. */
  issuedPeers(): Promise<string[]>;
}

/** The relink fact, read ONE way for both sets of ports. */
async function relinkReadingFor(ownerFingerprint: string, peer: string): Promise<boolean> {
  const held = linkedCarrierStoresFor(ownerFingerprint);
  if (held === null) return false; // no carrier start has said this reading exists: it says nothing
  return carrierRelinkReading(peer, held.stores.store, held.heldRowIds, (row) => held.stores.store.getRow(row));
}

const linkedPortsFor = (ownerFingerprint: string): LinkedPorts => ({
  latched: (peer) => isPeerLatchedAnySource(ownerFingerprint, peer),
  relink: (peer) => relinkReadingFor(ownerFingerprint, peer),
  hasOutbound: async (peer) => (await getOutboundGatePass(ownerFingerprint, peer)) !== null,
  issuedPeers: () => listIssuedGatePassPeers(ownerFingerprint),
});

/**
 * The four facts LINKED reads, for ONE pass over many people (a read of the whole book): each of the two pass lists is read once, at the first ask, and each person's latch
 * and relink fact once, so a caller that asks linkedOrThrow and then the latch for the same person reads that latch one time. The rule itself is still linkedOrThrow; this
 * only changes how often the records behind it are opened. Build one per pass and let it go with it: what it holds is as old as its first ask, and nothing in it is ever
 * written back. A read that fails is kept as a failure for that pass, so it throws at every ask and never turns into an answer.
 */
export function linkedPortsForMany(ownerFingerprint: string): LinkedPorts {
  const latches = new Map<string, Promise<boolean>>();
  const relinks = new Map<string, Promise<boolean>>();
  let outbound: Promise<Set<string>> | null = null;
  let issued: Promise<string[]> | null = null;
  return {
    latched(peer) {
      let p = latches.get(peer);
      if (!p) {
        p = isPeerLatchedAnySource(ownerFingerprint, peer);
        latches.set(peer, p);
      }
      return p;
    },
    relink(peer) {
      let p = relinks.get(peer);
      if (!p) {
        p = relinkReadingFor(ownerFingerprint, peer);
        relinks.set(peer, p);
      }
      return p;
    },
    async hasOutbound(peer) {
      outbound ??= listOutboundGatePassPeers(ownerFingerprint).then((peers) => new Set(peers));
      return (await outbound).has(peer);
    },
    issuedPeers() {
      issued ??= listIssuedGatePassPeers(ownerFingerprint);
      // A copy per ask, as the single ports give: a caller that changes its list changes nobody else's answer in this pass.
      return issued.then((peers) => peers.slice());
    },
  };
}

/**
 * LINKED: the owner and this person have an established channel. The ONE authoritative reading, from the sealed records at the time of the call (never the in-memory mirror):
 * not latched on either side, AND their outbound row is held (I can reach them), AND I have issued them a live pass (they can reach me). Keyed by the canonical fingerprint only,
 * never a name or an alias. Locked, unreadable, a non-canonical id or any throw reads NOT linked. The latch is read first, so a blocked or removed person is never linked
 * however their lists stand. This is what may gate a reveal (a hand-added contact's visibility, Know's mutual input, a line's eligibility); the pass-exchange display
 * reading is the screen's words over two of these facts and never gates anything. Linked is not Verify: Trust stays behind Verify before Trust.
 */
export async function isLinked(ownerFingerprint: string, peer: string, ports: LinkedPorts = linkedPortsFor(ownerFingerprint)): Promise<boolean> {
  try {
    return await linkedOrThrow(ownerFingerprint, peer, ports);
  } catch {
    return false;
  }
}

/**
 * The same reading as isLinked, the rule written ONCE, for a caller that must tell "not linked" from "could not be read": a read that fails THROWS here instead of answering false.
 * isLinked is this inside a catch. A caller that would act on "not linked" (drop a person from a table it sends, forget what it holds of them) uses this one, so a locked session
 * or an unreadable record stops it instead of reading as an answer. A non-canonical id is still plainly not linked: nothing is read for it.
 */
export async function linkedOrThrow(ownerFingerprint: string, peer: string, ports: LinkedPorts = linkedPortsFor(ownerFingerprint)): Promise<boolean> {
  if (typeof peer !== 'string' || !CANONICAL_PEER_ID.test(peer)) return false;
  if ((await ports.latched(peer)) !== false) return false;
  if ((await ports.relink(peer)) !== false) return false;
  if ((await ports.hasOutbound(peer)) !== true) return false;
  return (await ports.issuedPeers()).includes(peer);
}

export type GrantTrustResult = { ok: true; changed: boolean } | { ok: false; reason: 'bad-peer' | 'not-mutual' };

/**
 * Give Trust to one person. ONLY while the two pass lists, read now from the sealed records (never from the in-memory mirror, which is for readers), both name the person; otherwise
 * { ok:false } and NOTHING is written or sent. A person id that is not canonical is refused before any read. The same grant again writes nothing. Locked, or an unreadable pass list or
 * grants record, THROWS (an unreadable list is not "not mutual", and an unreadable record is never written over). The two pass reads and the grants write are separate steps, so a pass
 * dropped in between can leave a grant that no pass backs: it reads untrusted (the decision needs all three) and stays untrusted until the pair is mutual AND granted again at read time.
 */
export async function grantTrust(ownerFingerprint: string, peer: string): Promise<GrantTrustResult> {
  requireUnlockedBook();
  if (typeof peer !== 'string' || !CANONICAL_PEER_ID.test(peer)) return { ok: false, reason: 'bad-peer' };
  const theirs = await listOutboundGatePassPeers(ownerFingerprint);
  const mine = await listIssuedGatePassPeers(ownerFingerprint);
  if (!theirs.includes(peer) || !mine.includes(peer)) return { ok: false, reason: 'not-mutual' };
  return updateTrustGrants(ownerFingerprint)<GrantTrustResult>((held) => {
    if (held.state === 'unreadable') throw new Error('the trust grants are unreadable; refusing to write over them');
    const list = held.state === 'ok' ? held.value : [];
    if (list.includes(peer)) return { result: { ok: true, changed: false } };
    return { write: [...list, peer], result: { ok: true, changed: true } };
  });
}

/**
 * Delete the UNREADABLE grants row (the store's reset pattern, as the pair keys' and resetTrustLineTables): only while unlocked (a locked session reads every row as unreadable), and only
 * if the row is still exactly the unreadable one that was read, so a good row written in between is never erased. Any other state is left alone.
 */
async function resetUnreadableTrustGrants(ownerFingerprint: string): Promise<'reset' | 'not-unreadable' | 'raced'> {
  const key = trustGrantsSettingKey(ownerFingerprint);
  const row = await txGet<SealedRow>('settings', key);
  if (!row) return 'not-unreadable';
  if (!_sessionKey) throw new Error('Session locked — refusing to reset the trust grants (fail-closed)');
  const snap = sealSnapshot(); // BEFORE the decision is made on the row: the read, the decision and the commit are judged by one session
  const held = await decodeSealed(row, ownerFingerprint, TRUST_GRANTS_RECORD_ID, parseTrustGrants);
  if (held.state !== 'unreadable') return 'not-unreadable';
  const won = await sealedCommit(await openDB(), [{ store: 'settings', key, expected: row as StoredRow }, epochExpectOf(snap)], [{ store: 'settings', delete: key }]);
  return won ? 'reset' : 'raced';
}

/**
 * Take Trust back from one person: 'revoked', or 'absent' (never granted, not a person id, or no record), which writes nothing. NEVER gated by the evidence: Break, Block and Remove must
 * always work, mutual or not. An UNREADABLE record is RESET, never a refusal: dropping every grant fails closed (nobody reads as trusted until Trust is given again), while a revoke
 * that our own storage fault could stop would not. Locked throws.
 */
export async function revokeTrust(ownerFingerprint: string, peer: string): Promise<'revoked' | 'absent'> {
  requireUnlockedBook();
  if (typeof peer !== 'string' || !CANONICAL_PEER_ID.test(peer)) return 'absent';
  for (let attempt = 1; attempt <= UPDATE_MAX_ATTEMPTS; attempt += 1) {
    const r = await updateTrustGrants(ownerFingerprint)<'revoked' | 'absent' | 'unreadable'>((held) => {
      if (held.state === 'unreadable') return { result: 'unreadable' };
      if (held.state !== 'ok' || !held.value.includes(peer)) return { result: 'absent' };
      return { write: held.value.filter((g) => g !== peer), result: 'revoked' };
    });
    if (r !== 'unreadable') return r;
    if ((await resetUnreadableTrustGrants(ownerFingerprint)) === 'reset') {
      fireTrustEvidenceChange(ownerFingerprint);
      return 'revoked';
    }
    // 'not-unreadable' or 'raced': the row changed in between; decide again on the newer row.
  }
  throw new Error('the trust grants changed too often while they were being revoked; nothing was written');
}

// ── The owner's OWN contact data, sealed at rest ─────────────────────────────────────────────────────────────────────
// Three records that sat in plaintext localStorage before (svrnty.method-history.v1:<fp>, svrnty.owner-card.<hex>, svrnty.local-methods.<hex>): the method history (every value the
// owner changed, the value before it, and who they told), the owner card (every method plus the lenses: the faces kept apart per audience) and the signal / site drafts.
// The same pattern as the records above: the `settings` store, a reserved AAD id per record and the owner as authenticated data, so a ciphertext moved onto another of these rows,
// or onto another owner, does not open (it reads as unreadable, never as the other record). Owner-local, never on the wire, never read by exportAll, and in NO backup: the
// plaintext they replace was in none either. The in-memory copy, the migration and the save rules live in ./owner-data.ts; every write is one updateSealed over the held row.
const METHOD_HISTORY_RECORD_ID = 'owner:method-history'; // reserved AAD id
const OWNER_CARD_RECORD_ID = 'owner:owner-card'; // reserved AAD id
const LOCAL_METHODS_RECORD_ID = 'owner:local-methods'; // reserved AAD id
const ATREST_CODES_RECORD_ID = 'atrest:codes'; // reserved AAD id (contacts use random UUIDs — never this)
const ATREST_GATE_RECORD_ID = 'atrest:gate'; // reserved AAD id
function atrestCodesSettingKey(ownerFingerprint: string): string {
  return `${ATREST_CODES_RECORD_ID}:${ownerFingerprint}`;
}
function atrestGateSettingKey(ownerFingerprint: string): string {
  return `${ATREST_GATE_RECORD_ID}:${ownerFingerprint}`;
}
function methodHistorySettingKey(ownerFingerprint: string): string {
  return `method_history:${ownerFingerprint}`;
}
function ownerCardSettingKey(ownerFingerprint: string): string {
  return `owner_card:${ownerFingerprint}`;
}
function localMethodsSettingKey(ownerFingerprint: string): string {
  return `local_methods:${ownerFingerprint}`;
}

export type OwnerDataRow = 'method-history' | 'owner-card' | 'local-methods';

// One seal function per record, each with its own direct call (the sealed-record list test reads them). The key is the one of the operation's snapshot, and `stillCurrent` is
// checked in the same synchronous step the snapshot was taken in, so a write decided under one session never seals under a key that replaced it. A lock or a later unlock
// after that step revokes the snapshot, and the commit refuses it.
async function sealMethodHistory(ownerFingerprint: string, value: unknown, snap: SessionSnapshot, stillCurrent: () => boolean): Promise<unknown> {
  if (!_sessionKey) throw new Error('Session locked — refusing to store the method history unencrypted (fail-closed)');
  if (!stillCurrent()) throw new Error('owner data: the session changed before this write; nothing was written');
  return encryptContactRecord(snap.key, METHOD_HISTORY_RECORD_ID, ownerFingerprint, value);
}
async function sealOwnerCard(ownerFingerprint: string, value: unknown, snap: SessionSnapshot, stillCurrent: () => boolean): Promise<unknown> {
  if (!_sessionKey) throw new Error('Session locked — refusing to store the owner card unencrypted (fail-closed)');
  if (!stillCurrent()) throw new Error('owner data: the session changed before this write; nothing was written');
  return encryptContactRecord(snap.key, OWNER_CARD_RECORD_ID, ownerFingerprint, value);
}
async function sealLocalMethods(ownerFingerprint: string, value: unknown, snap: SessionSnapshot, stillCurrent: () => boolean): Promise<unknown> {
  if (!_sessionKey) throw new Error('Session locked — refusing to store the method drafts unencrypted (fail-closed)');
  if (!stillCurrent()) throw new Error('owner data: the session changed before this write; nothing was written');
  return encryptContactRecord(snap.key, LOCAL_METHODS_RECORD_ID, ownerFingerprint, value);
}

const OWNER_DATA_ROWS: Record<OwnerDataRow, { recordId: string; settingKey: (ownerFingerprint: string) => string; seal: (ownerFingerprint: string, value: unknown, snap: SessionSnapshot, stillCurrent: () => boolean) => Promise<unknown> }> = {
  'method-history': { recordId: METHOD_HISTORY_RECORD_ID, settingKey: methodHistorySettingKey, seal: sealMethodHistory },
  'owner-card': { recordId: OWNER_CARD_RECORD_ID, settingKey: ownerCardSettingKey, seal: sealOwnerCard },
  'local-methods': { recordId: LOCAL_METHODS_RECORD_ID, settingKey: localMethodsSettingKey, seal: sealLocalMethods },
};

/** Read one of the owner's own records: ok / absent / unreadable (locked, a decrypt or tag failure, or a value `parse` refuses). Unreadable is never absent. */
/**
 * The ONE form of the owner used for these three rows (setting key, authenticated data, proof check): lower-case hex, as identity fingerprints are minted. Callers have
 * passed the fingerprint in different spellings (the old history keys used it raw), so every spelling of one owner must reach one row: never two half-rows that cannot
 * open as each other. The one rule for a person's id (person-id.ts), plus the 40-hex ids of owners minted before canonical ids: without them those owners could never open
 * their own card. Anything else is no owner ('': nothing is read or written), never cleaned into one.
 */
export function ownerDataOwner(ownerFingerprint: string): string {
  const id = canonicalPersonId(ownerFingerprint);
  if (id) return id;
  const old = (ownerFingerprint || '').replace(/[\s:\-_.]/g, '').toLowerCase();
  return /^[0-9a-f]{40}$/.test(old) ? old : '';
}

export function readOwnerDataRow<T>(ownerFingerprint: string, row: OwnerDataRow, parse: (x: unknown) => T | null): Promise<SealedRead<T>> {
  const r = OWNER_DATA_ROWS[row];
  const owner = ownerDataOwner(ownerFingerprint);
  if (!owner) return Promise.resolve({ state: 'unreadable' } as SealedRead<T>);
  return readSealed(owner, r.settingKey(owner), r.recordId, parse);
}

/**
 * One of the owner's own records PINNED as read, for a commit that writes other rows (nothing is written to this record). `check` sees what is stored
 * (ok / absent / unreadable) and throws to refuse; the Expect makes the whole commit retry if the record changes before it lands. Locked or no owner THROWS.
 */
export async function pinOwnerDataRow<T>(ownerFingerprint: string, row: OwnerDataRow, parse: (x: unknown) => T | null, check: (read: SealedRead<T>) => void): Promise<ContactWriteExtra> {
  if (!_sessionKey) throw new Error('Session locked — refusing to read the owner record (fail-closed)');
  const r = OWNER_DATA_ROWS[row];
  const owner = ownerDataOwner(ownerFingerprint);
  if (!owner) throw new Error('owner data: no owner');
  const key = r.settingKey(owner);
  const stored = (await txGet<SealedRow>('settings', key)) ?? null;
  check(await decodeSealed(stored, owner, r.recordId, parse));
  return { expects: [{ store: 'settings', key, expected: stored as StoredRow }], ops: [] };
}

/** The atomic read-modify-write over one of the owner's own records (updateSealed: a lost comparison decides again on the newer row; an unreadable row is never overwritten). */
export function updateOwnerDataRow<T>(ownerFingerprint: string, row: OwnerDataRow, parse: (x: unknown) => T | null, stillCurrent: () => boolean, onDisk = false): Update<T> {
  const r = OWNER_DATA_ROWS[row];
  const owner = ownerDataOwner(ownerFingerprint);
  if (!owner) throw new Error('owner data: no owner');
  const settingKey = r.settingKey(owner);
  // updateSealed's own parts, plus `onDisk` (only the one-time move out of the plaintext keys asks for it).
  return sealedRowUpdate<T>({
    settingKey,
    readRow: () => txGet<SealedRow>('settings', settingKey),
    openDb: openDB,
    decode: (row) => decodeSealed(row, owner, r.recordId, parse),
    seal: (value, snap) => r.seal(owner, value, snap, stillCurrent),
    snapshot: sealSnapshot,
    onDisk,
  });
}

/**
 * May the open session write sealed records for this owner? Only when the owner's own SEALED KEY RECORD opens under the session key now. Nothing else counts: a contact row, a
 * vault or a shard that opens shows that somebody sealed that row under this key, not that the key is the owner's. A key that cannot open the owner's key record must never seal
 * their data: the owner's own passphrase could not open it later, and the plaintext it replaced would be gone. Reads only; false on any error.
 */
export async function sessionMayWriteOwner(ownerFingerprint: string): Promise<boolean> {
  const owner = ownerDataOwner(ownerFingerprint);
  const key = _sessionKey;
  if (!key || !owner) return false;
  // The same answer for every spelling of one owner: checked under the canonical form, and under the form given when it differs (a key record stored under an older
  // spelling). Either way it is a record of THIS owner that must open under the session key.
  const forms = owner === ownerFingerprint ? [owner] : [owner, ownerFingerprint];
  try {
    for (const f of forms) {
      const row = await txGet<unknown>('keys', f);
      if (row && (await ownerRowOpens('keys', f, row, key))) return _sessionKey === key; // a lock or another unlock during the check makes it a no
    }
    return false;
  } catch {
    return false;
  }
}

// ── The owner's OPEN INVITES (invite/mint-invite.ts has the order of the steps, invite/invite-book.ts the shape) ─────────────────────────────────────────
// ONE owner-sealed record: every open invite with its meeting root, and the notes of the ones taken back. Listed in OWNER_SEALED_SETTINGS. The roots are secrets: in no
// plaintext or encrypted backup, export, log or error.
const OPEN_INVITES_RECORD_ID = 'invite:open'; // reserved AAD id
function openInvitesSettingKey(ownerFingerprint: string): string {
  return `open_invites:${ownerFingerprint}`;
}
async function sealOpenInvites(ownerFingerprint: string, book: InviteBook, snap: SessionSnapshot): Promise<unknown> {
  if (!(await sessionMayWriteOwner(ownerFingerprint))) throw new AtRestLockedError(OPEN_INVITES_RECORD_ID); // a mistyped passphrase must not seal a root its owner could never open
  return encryptContactRecord(snap.key, OPEN_INVITES_RECORD_ID, ownerFingerprint, book);
}
const INVITE_COMMIT_TRIES = 8;

/**
 * The invite store of one owner. Every change is ONE commit, compared with what was read; a lost race is decided again on the new rows. An unreadable record throws and is
 * never written over. publish, setCap and close also change the issued-code row, in the same commit, so a code never accepts for an invite this device does not hold.
 */
export function inviteStoreFor(ownerFingerprint: string, now: () => number = Date.now): InviteStore {
  const key = openInvitesSettingKey(ownerFingerprint);
  const requireUnlocked = (): void => {
    if (!_sessionKey) throw new Error('Session locked — refusing to touch the open invites. Call initSessionKey() first.');
  };
  const readBook = async (row: SealedRow | null): Promise<InviteBook> => {
    const held = await decodeSealed(row, ownerFingerprint, OPEN_INVITES_RECORD_ID, parseInviteBook);
    if (held.state === 'unreadable') throw new Error('the open invites are unreadable; nothing was read or written');
    return held.state === 'ok' ? held.value : { open: [], notes: [] };
  };
  const read = async (): Promise<InviteBook> => {
    requireUnlocked();
    return readBook(await txGet<SealedRow>('settings', key));
  };
  /** `decide` edits the book, and the codes of this owner when `withCodes`, and says whether to write. It runs once per attempt, on the rows of that attempt. */
  const change = async (withCodes: boolean, decide: (book: InviteBook, codes: Record<string, IssuedCodeEntry>) => boolean): Promise<boolean> => {
    requireUnlocked();
    let row: SealedRow | null = null;
    let book: InviteBook = { open: [], notes: [] };
    const load = async (): Promise<void> => {
      row = (await txGet<SealedRow>('settings', key)) ?? null;
      book = await readBook(row);
    };
    const decided = (codes: Record<string, IssuedCodeEntry>): boolean => {
      if (!decide(book, codes)) return false;
      if (!parseInviteBook(book)) throw new Error('not an invite record; nothing was written'); // never store what the reader would refuse
      return true;
    };
    const write = async (snap: SessionSnapshot): Promise<{ expects: Expect[]; ops: TxOp[] }> => ({
      expects: [{ store: 'settings', key, expected: row as StoredRow }],
      ops: [{ store: 'settings', value: { key, value: await sealOpenInvites(ownerFingerprint, book, snap) } }],
    });
    if (withCodes) {
      // The code row has one write path; the invite record joins its commit, so both rows land or neither does.
      let wrote = false;
      await updateIssuedCodeMap(ownerFingerprint, (map) => {
        const codes: Record<string, IssuedCodeEntry> = Object.hasOwn(map, ownerFingerprint) ? map[ownerFingerprint] : Object.create(null);
        wrote = decided(codes);
        if (wrote) map[ownerFingerprint] = codes;
        return wrote;
      }, { before: load, extra: write });
      return wrote;
    }
    for (let i = 0; i < INVITE_COMMIT_TRIES; i++) {
      const snap = sealSnapshot(); // before the reads: reads, decision and commit are judged by one session
      await load();
      if (!decided({})) return false;
      const { expects, ops } = await write(snap);
      if (await sealedCommit(await openDB(), [...expects, epochExpectOf(snap)], ops)) return true;
    }
    throw new Error('the open invites kept changing; nothing was written');
  };
  return {
    begin: (rec, root, at, max) => change(false, (book) => {
      if (book.open.filter((r) => r.expires > at).length >= max || book.open.length + book.notes.length >= MAX_HELD_INVITES) return false;
      book.open.push({ ...rec, root: bytesToHex(root) });
      return true;
    }),
    publish: async (box, code) => {
      const done = await change(true, (book, codes) => {
        const rec = book.open.find((r) => r.box === box);
        // A code this owner already has a row for belongs to another invite: its people and its end must not pass to this one.
        if (!rec || rec.code !== null || Object.hasOwn(codes, code)) return false;
        rec.code = code;
        codes[code] = { acceptUntil: rec.expires, accepted: [], cap: rec.cap, channel: rec.channel };
        return true;
      });
      if (!done) throw new Error('no such invite, or its code is taken; nothing was written');
    },
    list: async () => (await read()).open.map((held): MeetingRecord => {
      const rec: MeetingRecord & { root?: string } = { ...held };
      delete rec.root; // a list never carries the secret
      return rec;
    }),
    getRoot: async (box) => {
      const rec = (await read()).open.find((r) => r.box === box);
      return rec ? hexToBytes(rec.root) : null;
    },
    setCap: (box, cap, at) => change(true, (book, codes) => {
      const rec = book.open.find((r) => r.box === box);
      if (!rec || rec.code === null || rec.channel === 'in_person' || rec.expires <= at || !Object.hasOwn(codes, rec.code)) return false;
      rec.cap = cap;
      codes[rec.code] = { ...codes[rec.code], cap };
      return true;
    }),
    close: (box, note) => change(true, (book, codes) => {
      const i = book.open.findIndex((r) => r.box === box);
      if (i < 0) return false;
      const [rec] = book.open.splice(i, 1);
      book.notes.push({ ...note });
      // The row stays, with who joined by it: only its window ends.
      if (rec.code !== null && Object.hasOwn(codes, rec.code)) codes[rec.code] = { ...codes[rec.code], acceptUntil: Math.min(codes[rec.code].acceptUntil, now()) };
      return true;
    }),
    drop: (box) => change(false, (book) => {
      const i = book.open.findIndex((r) => r.box === box);
      // Decided on the rows of THIS commit: a record that got its code since the caller looked is an open invite now, and only its age may end it here.
      if (i < 0 || (book.open[i].code !== null && book.open[i].expires + KEYS_KEPT_AFTER_END_MS > now())) return false;
      book.open.splice(i, 1);
      return true;
    }),
    notes: async () => (await read()).notes,
    forgetNote: async (code) => {
      await change(false, (book) => {
        const i = book.notes.findIndex((n) => n.code === code);
        if (i >= 0) book.notes.splice(i, 1);
        return i >= 0;
      });
    },
  };
}

/**
 * Why one of the owner's own records can't be used, told by its BYTES (S113). 'wont-open': it was read and does not open under this session's key; AES-GCM gives the same answer
 * every time, but it can't say whether the bytes were damaged or sealed under another passphrase, so no name and no line here says "damaged". 'not-understood': it opens and the
 * strict reader refuses it, or its format version is one this app doesn't know. 'read-failed': the read itself failed, which says nothing about the record.
 */
export type OwnerRowWhy = 'wont-open' | 'not-understood' | 'read-failed';

async function judgeOwnerRow<T>(key: CryptoKey, row: SealedRow | null, owner: string, recordId: string, parse: (x: unknown) => T | null): Promise<{ held: SealedRead<T>; why: OwnerRowWhy | null }> {
  if (!row) return { held: { state: 'absent' }, why: null };
  if (!row.value) return { held: { state: 'absent', emptied: true }, why: null };
  const no = (why: OwnerRowWhy) => ({ held: { state: 'unreadable' } as SealedRead<T>, why });
  const { enc_version: version, iv, ciphertext } = row.value as { enc_version?: unknown; iv?: unknown; ciphertext?: unknown };
  if (version !== undefined && version !== CONTACT_ENC_VERSION) return no('not-understood'); // the version FIRST: an unknown format may have no iv at all
  if (typeof iv !== 'string' || typeof ciphertext !== 'string') return no('wont-open');
  let opened: unknown;
  try {
    opened = await decryptContactRecord<unknown>(key, recordId, owner, row.value);
  } catch (e) {
    return no(e instanceof SyntaxError ? 'not-understood' : 'wont-open'); // a SyntaxError comes from the JSON inside, after the tag was right
  }
  try {
    const value = parse(opened);
    return value === null ? no('not-understood') : { held: { state: 'ok', value }, why: null };
  } catch {
    return no('not-understood');
  }
}

/** readOwnerDataRow, plus why it can't be used and the raw row that was judged (setOwnerRowAside acts only while the record is still exactly that row). Locked: unreadable, no reason. */
export async function readOwnerDataRowJudged<T>(ownerFingerprint: string, row: OwnerDataRow, parse: (x: unknown) => T | null): Promise<{ held: SealedRead<T>; why: OwnerRowWhy | null; judged: SealedRow | null }> {
  const r = OWNER_DATA_ROWS[row];
  const owner = ownerDataOwner(ownerFingerprint);
  const key = _sessionKey;
  if (!owner || !key) return { held: { state: 'unreadable' }, why: null, judged: null };
  let stored: SealedRow | null;
  try {
    stored = (await txGet<SealedRow>('settings', r.settingKey(owner))) ?? null;
  } catch {
    return { held: { state: 'unreadable' }, why: 'read-failed', judged: null };
  }
  return { ...(await judgeOwnerRow(key, stored, owner, r.recordId, parse)), judged: stored };
}

// A record that was set aside: the old value, byte for byte, under its own name. NOT in OWNER_SEALED_SETTINGS (a record that can't be opened there blocks every restore), in no
// export and no backup. It still opens under the key it was sealed with, with the live record's reserved id.
function setAsideSettingKey(row: SetAsideRow, owner: string): string {
  return `set_aside:${row}:${owner}`;
}
const maySetAside = (row: string): row is SetAsideRow => Object.prototype.hasOwnProperty.call(SET_ASIDE_RULES, row);

/**
 * How it ended. 'refused': this row may not be set aside, or it isn't one that won't open. 'old-copy': an old plaintext copy is there that can't be read or joined, and it may be the
 * only one left. 'already': one was set aside before and is still kept. 'changed': the record or the old copy is no longer the one that was judged. Only 'done' wrote anything.
 */
export type SetAsideOutcome = 'done' | 'refused' | 'old-copy' | 'already' | 'changed';

/**
 * S113, the way out, only ever by the owner's own tap: keep a record that won't open under another name and start a new sealed one, in ONE transaction. Never only removed: without a
 * sealed record the one-time move out of plaintext would run again and take in whatever stands there. What the new record starts with is worked out HERE (the row's empty value, or the
 * readable old plaintext copy; for the card with new lens ids) and is never handed in, so this is no second way to write past the save rules. The record is judged again here: a caller can't declare one unopenable.
 * Locked THROWS; keys changed in another tab = KeyEpochMoved, nothing written.
 */
export async function setOwnerRowAside(ownerFingerprint: string, row: SetAsideRow, judgedRow: SealedRow): Promise<SetAsideOutcome> {
  if (!maySetAside(row)) return 'refused';
  const snap = sealSnapshot(); // ONE snapshot: the judging, the seal and the commit
  const owner = ownerDataOwner(ownerFingerprint);
  if (!owner) return 'refused';
  if (!(await sessionMayWriteOwner(owner))) {
    assertLive(snap); // a lock during the check also makes it a no: that is "locked", not a verdict on the owner
    return 'refused';
  }
  const r = OWNER_DATA_ROWS[row];
  const rules = SET_ASIDE_RULES[row] as OwnerRowRules<unknown>;
  const key = r.settingKey(owner);
  const asideKey = setAsideSettingKey(row, owner);
  const stored = (await txGet<SealedRow>('settings', key)) ?? null;
  if (!stored || !sameStoredRow(stored as StoredRow, judgedRow as StoredRow)) return 'changed';
  if ((await judgeOwnerRow(snap.key, stored, owner, r.recordId, rules.parse)).why !== 'wont-open') return 'refused';
  if (await txGet('settings', asideKey)) return 'already';
  const old = collectLegacy(rules, owner);
  if (!old.allRead || old.values.length !== old.names.length) return 'old-copy'; // a copy its own reader refuses is not an empty one: it may be the only one left
  const start = old.values.length === 0 ? rules.empty() : joinLegacy(rules, old.values);
  if (start === null) return 'old-copy';
  const sealed = await r.seal(owner, rules.startOver ? rules.startOver(start) : start, snap, () => !snap.revoked);
  const now = collectLegacy(rules, owner); // localStorage is outside the transaction: looked at again right before it
  if (!now.allRead || JSON.stringify([now.names, now.values]) !== JSON.stringify([old.names, old.values])) return 'changed';
  const won = await sealedCommit(
    await openDB(),
    [{ store: 'settings', key, expected: stored as StoredRow }, { store: 'settings', key: asideKey, expected: null }, epochExpectOf(snap)],
    [{ store: 'settings', value: { key: asideKey, value: stored.value } }, { store: 'settings', value: { key, value: sealed } }],
    true, // on disk: the plaintext copy lies in another store and goes on the next load
  );
  return won ? 'done' : 'changed';
}

/** The set-aside record kept for this row, as it is stored, or null. Throws when it can't be read: "couldn't look" is never "none". */
export async function getSetAsideRow(ownerFingerprint: string, row: SetAsideRow): Promise<SealedRow | null> {
  const owner = ownerDataOwner(ownerFingerprint);
  if (!owner || !maySetAside(row)) return null;
  return (await txGet<SealedRow>('settings', setAsideSettingKey(row, owner))) ?? null;
}

/**
 * Delete the set-aside record, for good. Only while unlocked, and only by the owner's own tap. `asked` is the record the question was about: the transaction compares it with the
 * one that is there, so a record put there meanwhile by another window is never deleted by an answer that wasn't about it. False = changed or gone, nothing deleted.
 */
export async function deleteSetAsideRow(ownerFingerprint: string, row: SetAsideRow, asked: SealedRow): Promise<boolean> {
  const owner = ownerDataOwner(ownerFingerprint);
  if (!owner || !maySetAside(row) || !asked) throw new Error('owner data: no such set-aside record');
  const key = setAsideSettingKey(row, owner);
  return sealedCommit(await openDB(), [{ store: 'settings', key, expected: asked as StoredRow }, epochExpectOf(sealSnapshot())], [{ store: 'settings', delete: key }]);
}

/**
 * Stronger proof for the one owed-row replacement exception: the session must open the owner's classical key record AND that record must bind to the owner.
 * An encrypted row that merely opens proves only that somebody sealed it under this device key; it does not prove that it is this owner's key.
 */
async function provenOwnerKeyOpens(ownerFingerprint: string): Promise<boolean> {
  const owner = ownerDataOwner(ownerFingerprint);
  const key = _sessionKey;
  if (!owner || !key) return false;
  const forms = owner === ownerFingerprint ? [owner] : [owner, ownerFingerprint];
  try {
    for (const f of forms) {
      const row = await txGet<StoredKeyRow>('keys', f);
      if (!row) continue;
      const contents = row.enc_version === ENC_VERSION
        ? await decryptKeyData(row as EncryptedKeyRecord)
        : { privateKey: row.privateKey, passphrase: row.passphrase };
      await assertKeyRowBinds('keys', f, row, contents, 'before-use');
      if (_sessionKey !== key) return false; // a lock or another unlock during the check makes it a no
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

/**
 * EVERY owner-sealed record in `settings`: a payload under the session key, a reserved id, and the owner as authenticated data. This list is the one place
 * that names them: the restore's passphrase check opens each one that is present, and its before/after snapshot compares each one. A new sealed record MUST be
 * added here; a static test fails when an encryptContactRecord(_sessionKey, <ID>, ...) call site uses an id that is not listed.
 *
 * THE BEACON ROWS, CLASSIFIED for the go-live gate. None of them is in the backup, so on a fresh device each starts empty. CACHE = rebuilt or re-earned with nothing
 * weakened. TIGHTENING = it records a stop, so losing it silently loosens. Read from the code; no restore-a-removed-pair test pins this yet (that is the gate's job).
 *  - latch rows (beacon_latch:<owner>:local|remote:<pair>, sealed with a caller-chosen AAD, not listed above because they are a collection): TIGHTENING. A 'removed' latch is the
 *    Remove / Block stop, and a Remove made while the switch is off is recorded here too (the local latch, beacon-wire.ts). Every row is opened by the restore check below.
 *  - pair rows (beacon_pair:<owner>:<pair>, same collection rule): MIXED, so treat as TIGHTENING. pendingWithdraws (a deposit still owed a withdrawal), spentEpochs (an epoch
 *    whose slot was withdrawn is never deposited again) and the deletion tombstones are stops; refusedEpochs, firstMatchEpoch and observedMatch are caches or facts, not stops.
 *  - 'beacon-seeds': not a tightening itself but the secret that SIGNS a later withdraw. Without it a deposit already made cannot be withdrawn from this device; after a
 *    restore the client re-deposits (beacon-seeds.ts). Whether the relay still holds such a deposit, and for how long, is not checked here.
 *  - 'beacon-key': this device's own key material, neither. The restore path imports it only when none is held (importBeaconKeyRecord).
 *  - 'beacon-confirmed': a permission, not a stop. Absent means no request is made for the pair, so losing it is safe (the pair has to be confirmed again).
 *  - 'removed-contacts': TIGHTENING. The durable ids of contacts the owner removed, the only thing a restore can rebuild a Remove latch from (a latch row holds a one-way pair id and a kind).
 *    It travels in the passphrase-authenticated vault only, and only Removes recorded after it existed are in it.
 *  - 'suppression-pending': not a stop. Left by a restore when the backup said global off and this device had no record; losing it means the person is never asked and stays private.
 *  - 'restored-from-old-backup': not a stop. A reminder left by the restore of an older-format file; losing it means the owner is not reminded to make a new backup (the restore screen already warned).
 *    It is never in a backup file: a restore of the new backup must not come back with the reminder set.
 *  - 'trust-grants': TIGHTENING. The owner's own "I trust this person"; trust also needs a pass from them and a pass issued to them. Losing it means nobody reads as trusted until Trust is given again.
 *    It is in NO export, NO backup and NOT in the vault.
 *  - 'second-sets': not a stop. A set made at the owner's own Accept and not yet proved (or one kept until the new one is). Losing it means that pair isn't mutual until a new
 *    Grow (fails closed). It is in the passphrase-sealed vault only, with the other link records (readLinksForVault).
 *  - 'method-history', 'owner-card', 'local-methods': the owner's own contact data, not a stop. Never in a backup (the plaintext they replaced was in none), so a fresh
 *    device starts without them, as before.
 *  - 'pending-visibility': TIGHTENING. The joiner's on/off choice for people not yet in the book; losing an 'off' means that arrival starts at the owner's default, which can be ON. Entries
 *    expire after 30 days. It is in the passphrase-sealed vault only, with the people who wait (readLinksForVault).
 *  - 'visibility-default': TIGHTENING. Whether a person added from now on starts shown or private (only 'on' starts shown). Losing it reads as absent, which is private, so no restore
 *    marks it. It is in NO export, NO backup and NOT in the vault.
 *  - 'atrest-codes', 'atrest-gate': owner-local contact data, not a stop. The issued-code bag is how a redelivery is recognised and the Gate bag is who is still waiting.
 *    Both are in the passphrase-sealed vault only (readLinksForVault) and come back beside what this device holds (restoreCarriedGate). They are row-local operational state here: an
 *    unreadable one never stops the restore check or the rest of the device.
 *  - 'gate-document' rows: one per waiting person, a COLLECTION outside this singleton list but accounted here with them. Row-local operational Gate state like atrest-gate; carried
 *    only by the passphrase-sealed vault as keys.gate_documents, never by exportAll or a plaintext backup.
 */
const PENDING_VISIBILITY_RECORD_ID = 'piece2:pending-visibility'; // reserved AAD id (contacts use random UUIDs, never this)
// The index of the identity hold rows (identity-hold-store.ts): which row ids exist and how many unchecked copies each holds. A device record: in NO export, NO backup;
// the vault's carriage of the records is its own change. Unreadable = every person's record is unreadable, never "nobody has one".
const IDENTITY_HOLD_INDEX_RECORD_ID = 'hold:identity-index'; // reserved AAD id (contacts use random UUIDs, never this)
function identityHoldIndexSettingKey(ownerFingerprint: string): string {
  return holdIndexKey(ownerFingerprint);
}
// W, the key that locks this identity's backup files (crypto/file-key.ts). It opens every backup the identity ever made, without the password: in NO export, NO backup.
const FILE_KEY_RECORD_ID = 'backup:file-key'; // reserved AAD id (contacts use random UUIDs, never this)
function fileKeySettingKey(ownerFingerprint: string): string {
  return `file_key:${ownerFingerprint}`;
}
export const OWNER_SEALED_SETTINGS: ReadonlyArray<{ name: string; recordId: string; settingKey: (ownerFingerprint: string) => string }> = [
  { name: 'install', recordId: INSTALL_RECORD_ID, settingKey: installSettingKey },
  { name: 'suppression', recordId: SUPPRESSION_RECORD_ID, settingKey: suppressionSettingKey },
  { name: 'held-affirms', recordId: HELD_AFFIRMS_RECORD_ID, settingKey: heldAffirmsSettingKey },
  { name: 'delivery-default', recordId: DELIVERY_RECORD_ID, settingKey: deliverySettingKey },
  { name: 'lens-book', recordId: LENS_BOOK_RECORD_ID, settingKey: lensBookSettingKey },
  { name: 'beacon-seeds', recordId: BEACON_SEEDS_RECORD_ID, settingKey: beaconSeedsSettingKey },
  { name: 'beacon-key', recordId: BEACON_KEY_RECORD_ID, settingKey: beaconKeySettingKey },
  { name: 'beacon-confirmed', recordId: BEACON_CONFIRMED_RECORD_ID, settingKey: beaconConfirmedSettingKey },
  { name: 'removed-contacts', recordId: REMOVED_RECORD_ID, settingKey: removedSettingKey },
  { name: 'suppression-pending', recordId: SUPPRESSION_PENDING_RECORD_ID, settingKey: suppressionPendingSettingKey },
  { name: 'restored-from-old-backup', recordId: RESTORED_FROM_OLD_BACKUP_RECORD_ID, settingKey: restoredFromOldBackupSettingKey },
  { name: 'gate-passes', recordId: GATE_PASSES_RECORD_ID, settingKey: gatePassesSettingKey },
  { name: 'gate-outbound-passes', recordId: GATE_OUTBOUND_RECORD_ID, settingKey: gateOutboundSettingKey },
  { name: 'proven-identities', recordId: PROVEN_IDENTITIES_RECORD_ID, settingKey: provenIdentitiesSettingKey },
  { name: 'pair-keys', recordId: PAIR_KEYS_RECORD_ID, settingKey: pairKeysSettingKey },
  { name: 'second-sets', recordId: SECOND_SETS_RECORD_ID, settingKey: secondSetsSettingKey },
  { name: 'unanswered-sets', recordId: UNANSWERED_SETS_RECORD_ID, settingKey: unansweredSetsSettingKey },
  { name: 'ended-invites', recordId: ENDED_INVITES_RECORD_ID, settingKey: endedInvitesSettingKey },
  { name: 'held-answers', recordId: HELD_ANSWERS_RECORD_ID, settingKey: heldAnswersSettingKey },
  { name: 'consumed-answers', recordId: CONSUMED_ANSWERS_RECORD_ID, settingKey: consumedAnswersSettingKey },
  { name: 'restore-mark', recordId: RESTORE_MARK_RECORD_ID, settingKey: restoreMarkSettingKey },
  { name: 'trust-grants', recordId: TRUST_GRANTS_RECORD_ID, settingKey: trustGrantsSettingKey },
  { name: 'method-history', recordId: METHOD_HISTORY_RECORD_ID, settingKey: methodHistorySettingKey },
  { name: 'owner-card', recordId: OWNER_CARD_RECORD_ID, settingKey: ownerCardSettingKey },
  { name: 'local-methods', recordId: LOCAL_METHODS_RECORD_ID, settingKey: localMethodsSettingKey },
  { name: 'pending-visibility', recordId: PENDING_VISIBILITY_RECORD_ID, settingKey: pendingVisibilitySettingKey },
  { name: 'visibility-default', recordId: VISIBILITY_DEFAULT_RECORD_ID, settingKey: visibilityDefaultSettingKey },
  { name: 'atrest-codes', recordId: ATREST_CODES_RECORD_ID, settingKey: atrestCodesSettingKey },
  { name: 'atrest-gate', recordId: ATREST_GATE_RECORD_ID, settingKey: atrestGateSettingKey },
  { name: 'identity-hold-index', recordId: IDENTITY_HOLD_INDEX_RECORD_ID, settingKey: identityHoldIndexSettingKey },
  { name: 'open-invites', recordId: OPEN_INVITES_RECORD_ID, settingKey: openInvitesSettingKey },
  { name: 'file-key', recordId: FILE_KEY_RECORD_ID, settingKey: fileKeySettingKey },
];

const parseFileKey = (x: unknown): string | null => (typeof x === 'string' && /^[0-9a-f]{64}$/.test(x) ? x : null);

/**
 * Keep W, sealed. Only a sign-up and a restore by the words can make it, and the same words and second secret always make the same one, so writing it again
 * repairs a damaged row. Fail-closed when locked. The caller wipes what it handed in.
 */
export async function storeFileKey(ownerFingerprint: string, fileKey: Uint8Array): Promise<void> {
  if (!_sessionKey) throw new Error('Session locked — refusing to store the file key unencrypted (fail-closed)');
  if (!(fileKey instanceof Uint8Array) || fileKey.length !== FILE_KEY_LEN) throw new TypeError(`Expected a file key of exactly ${FILE_KEY_LEN} bytes`);
  const snap = sealSnapshot();
  const payload = await encryptContactRecord(snap.key, FILE_KEY_RECORD_ID, ownerFingerprint, bytesToHex(fileKey));
  await txPut('settings', { key: fileKeySettingKey(ownerFingerprint), value: payload }, { snap });
}

/** Before a restore with the words writes anything: a file key that is here and opens has to be the one the words make. It is never written over by another. */
export async function assertFileKeyBeforeRestore(ownerFingerprint: string, passphrase: string, fileKey: Uint8Array): Promise<void> {
  const row = await txGet<SealedRow>('settings', fileKeySettingKey(ownerFingerprint));
  const salt = (await txGet<{ value: string }>('settings', 'key_encryption_salt'))?.value;
  if (!row?.value || !salt) return;
  let held: string | null;
  try { held = parseFileKey(await decryptContactRecord<unknown>(await deriveSessionKey(passphrase, fromBase64(salt)), FILE_KEY_RECORD_ID, ownerFingerprint, row.value)); }
  catch { return; } // damaged: the words have just made the right one, and writing it is the repair
  if (held !== null && held !== bytesToHex(fileKey)) throw new RestoreThrow('seed-backup-identity-mismatch', 'Another file key is held for this identity');
}

/**
 * W, or null when none is here. It THROWS when that can't be told, never read as "none": BackupWithoutFileKey for a row that is here and doesn't open with the
 * session open, and another error for a locked session or a failed read, which pass by themselves. The caller wipes it.
 */
export async function loadFileKey(ownerFingerprint: string): Promise<Uint8Array | null> {
  const row = await txGet<SealedRow>('settings', fileKeySettingKey(ownerFingerprint));
  const read = await decodeSealed(row, ownerFingerprint, FILE_KEY_RECORD_ID, parseFileKey);
  if (!_sessionKey) throw new Error('Session locked: the file key cannot be read');
  if (read.state === 'unreadable') throw new BackupWithoutFileKey();
  return read.state === 'ok' ? hexToBytes(read.value) : null;
}

export async function listIdentities(): Promise<IdentityRecord[]> {
  return txGetAll('identities');
}

// ── The viewer's trust-line tables: a sealed CACHE, not an owner record ──────────────────────────────────────────────────────────────────────────────────
// Each contact's newest trust-line slot table for this owner, held only while it can still match (trust-line-matcher.ts W1-W3). It is a CACHE of what other people sent, not a
// decision of the owner's, so it is listed in OWNER_SEALED_CACHES and NOT in OWNER_SEALED_SETTINGS:
//  - the restore's held set never enumerates it, so a leftover row under another passphrase's salt can never refuse a restore (it reads as unreadable and is reset, below);
//  - exportAll and the vault never carry it: tables never leave this sealed store;
//  - an UNREADABLE row is reset, never kept forever: resetTrustLineTables deletes it in ONE compare-and-swap on the exact unreadable row, only while the session is unlocked. Lines are dark
//    until each contact's next table. Two resets within 2 rolls set the owner notice (readTrustLineResetNotice). The reset marker is a PLAINTEXT row holding only the last two reset
//    roll numbers: it must stay readable in exactly the failure it detects (sealed rows that no longer open).
// Every other change is ONE compare-and-swap through updateSealed. The read filters the held tables to the senders the caller says are currently admitted and not blocked or removed,
// THEN computes the lit lines: a blocked sender's table that is still held lights nothing. Nothing calls these yet.
const TRUST_LINE_TABLES_RECORD_ID = 'trust:line-tables'; // reserved AAD id
function trustLineTablesSettingKey(ownerFingerprint: string): string {
  return `trust_line_tables:${ownerFingerprint}`;
}
function trustLineResetsSettingKey(ownerFingerprint: string): string {
  return `trust_line_resets:${ownerFingerprint}`;
}

/** Sealed caches: rows sealed like the owner records but deliberately outside the held set, exports and backups. ONE key per owner: ONLY the trust-line tables; never add an owner decision here.
 * The Know session rows are a cache COLLECTION (one row per peer), so they are accounted for by name instead (see createKnowSessionPorts). */
export const OWNER_SEALED_CACHES: ReadonlyArray<{ name: string; recordId: string; settingKey: (ownerFingerprint: string) => string }> = [
  { name: 'trust-line-tables', recordId: TRUST_LINE_TABLES_RECORD_ID, settingKey: trustLineTablesSettingKey },
];

async function sealTrustLineTables(ownerFingerprint: string, state: MatcherState, snap: SessionSnapshot): Promise<unknown> {
  if (!_sessionKey) throw new Error('Session locked — refusing to store trust-line tables unencrypted (fail-closed)');
  return encryptContactRecord(snap.key, TRUST_LINE_TABLES_RECORD_ID, ownerFingerprint, serializeTables(state));
}

const updateTrustLineTables = (ownerFingerprint: string): Update<MatcherState> =>
  updateSealed<MatcherState>(ownerFingerprint, trustLineTablesSettingKey(ownerFingerprint), TRUST_LINE_TABLES_RECORD_ID, parseTables, (v, snap) => sealTrustLineTables(ownerFingerprint, v, snap));

function requireUnlockedTables(): void {
  if (!_sessionKey) throw new Error('Session locked — refusing to touch the trust-line tables. Call initSessionKey() first.');
}

/** Accept one sender's table (W1). 'unreadable' = the stored row can't be read: nothing is written; the caller may resetTrustLineTables. Locked throws. */
export async function acceptTrustLineTable(ownerFingerprint: string, sender: string, table: HeldTable, currentRoll: number): Promise<AcceptOutcome | 'unreadable'> {
  requireUnlockedTables();
  return updateTrustLineTables(ownerFingerprint)<AcceptOutcome | 'unreadable'>((held) => {
    if (held.state === 'unreadable') return { result: 'unreadable' };
    const r = acceptTable(held.state === 'ok' ? held.value : new Map(), sender, table, currentRoll);
    return r.outcome === 'accepted' ? { write: r.state, result: r.outcome } : { result: r.outcome };
  });
}

/** Roll advance (W3): delete every table older than current-1. Returns the senders whose tables went, or 'unreadable'. Locked throws. */
export async function advanceTrustLineRoll(ownerFingerprint: string, currentRoll: number): Promise<string[] | 'unreadable'> {
  requireUnlockedTables();
  return updateTrustLineTables(ownerFingerprint)<string[] | 'unreadable'>((held) => {
    if (held.state === 'unreadable') return { result: 'unreadable' };
    if (held.state === 'absent') return { result: [] };
    const r = advanceRoll(held.value, currentRoll);
    return r.deleted.length ? { write: r.state, result: r.deleted } : { result: [] };
  });
}

/** Cleanup when the owner removes or blocks a sender: drop that sender's held table. The read already ignores it (see readTrustLines). Locked throws. */
export async function dropTrustLineSender(ownerFingerprint: string, sender: string): Promise<boolean | 'unreadable'> {
  requireUnlockedTables();
  return updateTrustLineTables(ownerFingerprint)<boolean | 'unreadable'>((held) => {
    if (held.state === 'unreadable') return { result: 'unreadable' };
    if (held.state === 'absent') return { result: false };
    const r = dropSender(held.value, sender);
    return r.dropped ? { write: r.state, result: true } : { result: false };
  });
}

/** The lines lit for the owner now, recomputed on every read from the held tables of `allowedSenders` only (currently admitted, not blocked, not removed). No lit line is ever stored. */
export async function readTrustLines(ownerFingerprint: string, currentRoll: number, allowedSenders: ReadonlySet<string>): Promise<SealedRead<LitLine[]>> {
  if (!(allowedSenders instanceof Set)) throw new Error('readTrustLines: allowedSenders must be a Set');
  const r = await readSealed(ownerFingerprint, trustLineTablesSettingKey(ownerFingerprint), TRUST_LINE_TABLES_RECORD_ID, parseTables);
  if (r.state !== 'ok') return r.state === 'absent' ? { state: 'ok', value: [] } : r;
  const visible = new Map([...r.value].filter(([sender]) => allowedSenders.has(sender)));
  return { state: 'ok', value: litLines(visible, currentRoll) };
}

/** TEST SEAM: the held tables as stored (opened), so a test can search the OPENED record for a slot that must be gone. Not for app code. */
export async function _readTrustLineTablesForTests(ownerFingerprint: string): Promise<SealedRead<MatcherState>> {
  return readSealed(ownerFingerprint, trustLineTablesSettingKey(ownerFingerprint), TRUST_LINE_TABLES_RECORD_ID, parseTables);
}

type ResetMarker = { resets: number[] };
const U32 = (x: unknown): x is number => typeof x === 'number' && Number.isInteger(x) && x >= 0 && x <= 0xffffffff;
async function readResetMarker(ownerFingerprint: string): Promise<{ row: unknown; rolls: number[] | null }> {
  const row = await txGet<{ key: string; value?: unknown }>('settings', trustLineResetsSettingKey(ownerFingerprint));
  const v = row?.value as ResetMarker | undefined;
  if (!row) return { row: null, rolls: [] };
  const ok = !!v && typeof v === 'object' && Object.keys(v).length === 1 && Array.isArray(v.resets) && v.resets.length <= 2 && v.resets.every(U32);
  return { row, rolls: ok ? v!.resets : null };
}
const loudResets = (rolls: number[] | null, currentRoll: number): boolean =>
  rolls === null || (rolls.length === 2 && rolls[1]! - rolls[0]! <= 2 && currentRoll - rolls[1]! <= 2);

export type TrustLineResetOutcome = 'reset' | 'not-unreadable' | 'locked' | 'raced';

/**
 * Delete an UNREADABLE tables row: only while unlocked (a locked session reads every row as unreadable), and only if the row is still exactly the unreadable one that was read, so a
 * good row written in between is never erased. Then record the reset roll (the last two) for the repeat notice. Any other state is left alone.
 */
export async function resetTrustLineTables(ownerFingerprint: string, currentRoll: number): Promise<TrustLineResetOutcome> {
  if (!U32(currentRoll)) throw new Error('resetTrustLineTables: currentRoll must be a u32');
  if (!_sessionKey) return 'locked';
  const snap = sealSnapshot(); // BEFORE the decision is made on the row: the read, the decision and the commit are judged by one session
  const key = trustLineTablesSettingKey(ownerFingerprint);
  const row = await txGet<SealedRow>('settings', key);
  if (!row) return 'not-unreadable';
  const held = await decodeSealed(row, ownerFingerprint, TRUST_LINE_TABLES_RECORD_ID, parseTables);
  if (held.state !== 'unreadable' || !_sessionKey) return held.state === 'unreadable' ? 'locked' : 'not-unreadable';
  // The delete and the marker are ONE transaction: a reset is never counted without happening, or the reverse.
  const marker = await readResetMarker(ownerFingerprint);
  // A malformed marker is loud, and a reset must not quiet it: it becomes two resets at this roll, loud for the next 2 rolls.
  const resets = marker.rolls === null ? [currentRoll, currentRoll] : [...marker.rolls, currentRoll].slice(-2);
  const won = await sealedCommit(
    await openDB(),
    [{ store: 'settings', key, expected: row as StoredRow }, { store: 'settings', key: trustLineResetsSettingKey(ownerFingerprint), expected: marker.row as StoredRow }, epochExpectOf(snap)],
    [{ store: 'settings', delete: key }, { store: 'settings', value: { key: trustLineResetsSettingKey(ownerFingerprint), value: { resets } } }],
  );
  return won ? 'reset' : 'raced';
}

/** The repeat notice: true while the tables were reset twice within 2 rolls and the latest is within 2 rolls of now (or the marker itself is malformed). The owner sees one notice while true. */
export async function readTrustLineResetNotice(ownerFingerprint: string, currentRoll: number): Promise<boolean> {
  if (!U32(currentRoll)) throw new Error('readTrustLineResetNotice: currentRoll must be a u32');
  return loudResets((await readResetMarker(ownerFingerprint)).rolls, currentRoll);
}

// ── Key operations ──────────────────────────────────────────────

export async function storeKey(fingerprint: string, privateKey: string, passphrase: string): Promise<void> {
  // Blocker-C fail-closed: never write key material as plaintext at rest. The caller MUST
  // initSessionKey() first — genesis (passphrase-mandatory) and every recovery/import path
  // establishes it. Mirrors the contacts fail-closed (addContact); a locked session throws
  // instead of silently falling back to plaintext.
  if (!_sessionKey) {
    throw new Error('Session locked — refusing to store key material as plaintext (Blocker-C fail-closed). Call initSessionKey() first.');
  }
  const snap = sealSnapshot();
  const encrypted = await encryptKeyData({ privateKey, passphrase }, snap);
  await txPut('keys', { fingerprint, ...encrypted }, { snap });
}

export async function loadKey(fingerprint: string): Promise<{ privateKey: string; passphrase: string } | null> {
  return loadKeyChecked(fingerprint, 'before-use');
}

// ── an owner's own key rows must bind to the store key they sit under ──────────
// A row is used, sealed or healed only after it binds. PUBLIC leg (no decryption, ~6 ms): every read, cached per session on the row's exact bytes.
// SECRET leg: before the first USE in a session (the exported loadKey / loadPQKeys), and before a plaintext row is sealed; cached the same way.
// The unlock's own heal reads with 'public-only' (it does not use the key). A refusal is a typed throw (KeyRecordDoesNotBind) and a per-owner flag;
// the row is never returned and never sealed, and it is KEPT on disk (only the person decides what to do with it).
// Owners minted before canonical ids (40 hex, before 09-06) have nothing to bind against: read as before (a stated bound).

/** Thrown when an owner's stored key material does not belong to that owner. The screen recognises it by its code (row 381 (a)). */
export class KeyRecordDoesNotBind extends Error {
  readonly code = 'key-record-does-not-bind';
  constructor(readonly store: 'keys' | 'pq_keys', readonly reason: KeyBindRefusal) {
    super('This device\'s key record does not belong to this identity.');
    this.name = 'KeyRecordDoesNotBind';
  }
}

/**
 * Thrown when a key row can't be checked YET: the other half's row is sealed and the session is locked, and no readable source completed the id.
 * Nothing is proven, so it is still refused (never returned, used or sealed) but it is NOT "doesn't belong": no flag, its own code. It is checked at the unlock.
 */
export class KeyRecordNotYetCheckable extends Error {
  readonly code = 'key-record-not-yet-checkable';
  constructor(readonly store: 'keys' | 'pq_keys') {
    super('This device\'s key record can\'t be checked while the session is locked.');
    this.name = 'KeyRecordNotYetCheckable';
  }
}

type BindLeg = 'public-only' | 'before-use';
let _keyBindChecked = new Map<string, true>(); // `${leg}|${store}|${owner}|${sha of the stored row}`: binds already proved this session (refusals are never cached)

async function storedRowDigest(row: unknown): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify(row))));
  return toBase64(d);
}

function keyIntegritySettingKey(ownerFingerprint: string): string {
  return `key_integrity:${ownerFingerprint}`;
}

/** Best effort: a flag nobody can read must never stop the refusal itself. Written only for a refusal whose reason PROVES something: a row that just couldn't be checked leaves no flag and never
 *  overwrites one. A later genuine bind never clears it (it is evidence that a planted row was here). */
async function flagKeyRecordRefused(ownerFingerprint: string, store: 'keys' | 'pq_keys', reason: KeyBindRefusal): Promise<void> {
  if (!keyRefusalReasonProves(reason)) return;
  try { await txPut('settings', { key: keyIntegritySettingKey(ownerFingerprint), value: { v: 1, store, reason } }, { plain: true }); } catch { /* the throw that follows is the refusal */ }
}

/** The per-owner key flag the last refusal wrote, or null. A record, never what a screen shows (the screen follows the refusal it got). */
export async function readKeyIntegrityFlag(ownerFingerprint: string): Promise<{ store: 'keys' | 'pq_keys'; reason: KeyBindRefusal } | null> {
  const row = await txGet<{ value?: { v?: unknown; store?: unknown; reason?: unknown } }>('settings', keyIntegritySettingKey(ownerFingerprint));
  const v = row?.value;
  if (!v || v.v !== 1 || (v.store !== 'keys' && v.store !== 'pq_keys') || typeof v.reason !== 'string') return null;
  return { store: v.store, reason: v.reason as KeyBindRefusal };
}

const LOCKED_HALF = Symbol('sealed while the session is locked');
/** The read itself failed, with what it threw: not "nothing there", the row may exist and complete the owner's id. */
class ReadFault { constructor(readonly error: unknown) {} }

/** A keys or pq_keys row as it comes off the disk, sealed or legacy plaintext. Nothing about it is proven, so every field is unknown. */
type StoredKeyRow = { enc_version?: unknown; salt?: unknown; iv?: unknown; ciphertext?: unknown; privateKey?: unknown; passphrase?: unknown; bundle?: unknown };
/** The identity row's two blocks of publics. */
type IdentityRowPublics = { post_quantum?: { kem_public_key?: unknown; sig_public_key?: unknown }; identity?: { public_key?: unknown } };

/** The CONTENTS of a stored key row without binding or healing it: plaintext as-is, sealed only when the session opens it (LOCKED_HALF while locked), a ReadFault when the read failed, else null.
 *  Used only as the OTHER half's source. */
async function rawKeyRowContents(store: 'keys' | 'pq_keys', fingerprint: string): Promise<unknown> {
  let rec: StoredKeyRow | null;
  try { rec = await txGet<StoredKeyRow>(store, fingerprint); } catch (e) { return new ReadFault(e); }
  if (!rec) return null;
  if (rec.enc_version === ENC_VERSION) {
    if (!_sessionKey) return LOCKED_HALF;
    try {
      const d = await decryptKeyData(rec as EncryptedKeyRecord);
      return store === 'keys' ? d : JSON.parse(d.privateKey);
    } catch { return null; }
  }
  return store === 'keys' ? { privateKey: rec.privateKey, passphrase: rec.passphrase } : rec.bundle ?? null;
}

/** The identity row's data, null when there is none, a ReadFault when the read failed. */
async function identityRowOf(fingerprint: string): Promise<IdentityRowPublics | ReadFault | null> {
  try { return (await txGet<{ data?: IdentityRowPublics }>('identities', fingerprint))?.data ?? null; } catch (e) { return new ReadFault(e); }
}

/** The other half's publics, from every stored source. `locked`: one is sealed and the session is locked. `fault`: one couldn't be read. Either could still complete the owner's id, so a miss proves nothing. */
type OtherHalf<T> = { sources: T[]; locked: boolean; fault: ReadFault | null };

const firstFault = (...reads: unknown[]): ReadFault | null => reads.find((r): r is ReadFault => r instanceof ReadFault) ?? null;

/** Every stored source of the PQ publics (the pq row, then the identity row). Any one that, with the classical row's publics, mints the owner's id proves the classical row. */
async function pqPublicSources(fingerprint: string): Promise<OtherHalf<PqPublicsB64 | null>> {
  const row = await rawKeyRowContents('pq_keys', fingerprint);
  const identity = await identityRowOf(fingerprint);
  const fromRow = row === LOCKED_HALF || row instanceof ReadFault ? null : pqPublicsOfBundle(row);
  const pqBlock = identity instanceof ReadFault ? null : identity?.post_quantum;
  return {
    sources: [fromRow, pqBlock ? { kem: pqBlock.kem_public_key, sig: pqBlock.sig_public_key } : null],
    locked: row === LOCKED_HALF, fault: firstFault(row, identity),
  };
}

/** Every stored source of the classical public key (the keys row, then the identity row's armored public key). */
async function classicalPublicSources(fingerprint: string): Promise<OtherHalf<unknown>> {
  const row = await rawKeyRowContents('keys', fingerprint);
  const identity = await identityRowOf(fingerprint);
  const fromRow = row === LOCKED_HALF || row instanceof ReadFault ? null : (row as { privateKey?: unknown } | null);
  return {
    sources: [fromRow?.privateKey, identity instanceof ReadFault ? null : identity?.identity?.public_key],
    locked: row === LOCKED_HALF, fault: firstFault(row, identity),
  };
}

/**
 * Refuse (typed throw + flag) unless `contents`, the decoded contents of `row` in `store`, binds to `fingerprint`. `leg` 'before-use' adds the secret leg.
 * A source that couldn't be READ, with nothing else binding, rethrows that read's own error: the caller answers as it does when the key's own row can't be read (a retry can help).
 * The public leg binds if ANY stored source of the other half's publics completes the owner's id (see key-bind.ts: a source can never make a foreign key bind).
 */
async function assertKeyRowBinds(store: 'keys' | 'pq_keys', fingerprint: string, row: unknown, contents: unknown, leg: BindLeg): Promise<void> {
  if (!ownerIsCanonical(fingerprint)) return; // pre-canonical owner: the stated bound
  const digest = await storedRowDigest(row);
  const pubKey = `public-only|${store}|${fingerprint}|${digest}`;
  if (!_keyBindChecked.has(pubKey)) {
    let reason: KeyBindRefusal = 'unreadable';
    let bound = false;
    let otherHalfLocked = false;
    let otherHalfFault: ReadFault | null = null;
    if (store === 'keys') {
      const other = await pqPublicSources(fingerprint);
      otherHalfLocked = other.locked;
      otherHalfFault = other.fault;
      for (const pqPubs of other.sources) {
        const r = await publicsBindTo(fingerprint, (contents as ClassicalMaterial | null)?.privateKey, pqPubs);
        if (r.binds) { bound = true; break; }
        if (r.reason === 'other-identity') reason = 'other-identity';
      }
    } else {
      const pqPubs = pqPublicsOfBundle(contents);
      const other = await classicalPublicSources(fingerprint);
      otherHalfLocked = other.locked;
      otherHalfFault = other.fault;
      for (const classical of other.sources) {
        const r = await publicsBindTo(fingerprint, classical, pqPubs);
        if (r.binds) { bound = true; break; }
        if (r.reason === 'other-identity') reason = 'other-identity';
      }
    }
    if (!bound && otherHalfLocked) throw new KeyRecordNotYetCheckable(store); // the sealed half could still complete the id: nothing is proven until the unlock
    if (!bound && otherHalfFault) throw otherHalfFault.error; // a source couldn't be read, so nothing is proven: refused, no flag, and a plain fault, never a refusal that says to restore a backup
    if (!bound) { await flagKeyRecordRefused(fingerprint, store, reason); throw new KeyRecordDoesNotBind(store, reason); }
    _keyBindChecked.set(pubKey, true);
  }
  if (leg !== 'before-use') return;
  const secKey = `before-use|${store}|${fingerprint}|${digest}`;
  if (_keyBindChecked.has(secKey)) return;
  const r = store === 'keys' ? await classicalSecretMatches(contents as ClassicalMaterial) : pqSecretsMatch(contents);
  if (!r.binds) { await flagKeyRecordRefused(fingerprint, store, r.reason); throw new KeyRecordDoesNotBind(store, r.reason); }
  _keyBindChecked.set(secKey, true);
}

async function loadKeyChecked(fingerprint: string, leg: BindLeg): Promise<{ privateKey: string; passphrase: string } | null> {
  const record = await txGet<any>('keys', fingerprint);
  if (!record) return null;

  // Detect encrypted vs legacy unencrypted records
  if (record.enc_version === ENC_VERSION) {
    // Encrypted record — decrypt, then bind before anything returns it
    const contents = await decryptKeyData(record as EncryptedKeyRecord);
    await assertKeyRowBinds('keys', fingerprint, record, contents, leg);
    return contents;
  }

  // Legacy unencrypted record: bind it first (a row that does not bind is never sealed and never returned).
  const contents = { privateKey: record.privateKey, passphrase: record.passphrase };
  await assertKeyRowBinds('keys', fingerprint, record, contents, leg);
  // Auto-migrate: re-encrypt if session key is available. Sealing is a write of key material: the secret leg runs first, whatever the caller's leg.
  if (_sessionKey && _unlockVerifiedOwners.has(fingerprint) && record.privateKey) {
    await assertKeyRowBinds('keys', fingerprint, record, contents, 'before-use');
    const snap = sealSnapshot();
    const encrypted = await encryptKeyData({ privateKey: record.privateKey, passphrase: record.passphrase }, snap);
    await txPut('keys', { fingerprint, ...encrypted }, { snap });
  }

  return contents;
}

// ── the key file's restore (svrnty-keys): every check BEFORE initSessionKey or any write ──────────
// The export has carried pq_keys since March; the restore used to drop them, so a key restored from the file alone had no other half and every use refused it.
// Nothing here writes, the settings salt included: the device's rows are opened with a key derived from the passphrase and the row's OWN salt, never with the
// session (which may not exist yet). assertRestoreKeepsOwnerDomain has already refused unless this passphrase opens every sealed row the device holds for the owner.

/** What the key file's restore may write once its checks pass: the key row always; the file's post-quantum row only when the device holds none. */
export type KeyFileRestorePlan = { storePQ: boolean };

/** A key row's contents under `passphrase`: plaintext as it stands, sealed opened with deriveSessionKey(passphrase, the row's salt), null when there is no row.
 *  A sealed row this passphrase doesn't open falls back to the open session; if neither opens it, the restore can't check it and refuses (a plain error, never "doesn't match"). Reads only. */
async function keyRowContentsUnderPassphrase(store: 'keys' | 'pq_keys', fingerprint: string, passphrase: string): Promise<unknown> {
  const rec = await txGet<StoredKeyRow>(store, fingerprint);
  if (!rec) return null;
  if (rec.enc_version !== ENC_VERSION) return store === 'keys' ? { privateKey: rec.privateKey, passphrase: rec.passphrase } : rec.bundle ?? null;
  if (typeof rec.salt === 'string' && typeof rec.iv === 'string' && typeof rec.ciphertext === 'string') {
    try {
      const key = await deriveSessionKey(passphrase, fromBase64(rec.salt));
      const plain = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromBase64(rec.iv) }, key, fromBase64(rec.ciphertext)));
      const d = JSON.parse(new TextDecoder().decode(plain));
      return store === 'keys' ? d : JSON.parse(d.privateKey);
    } catch { /* not under this passphrase: the open session may hold it */ }
  }
  const viaSession = await rawKeyRowContents(store, fingerprint);
  if (viaSession instanceof ReadFault) throw viaSession.error;
  if (viaSession === LOCKED_HALF || viaSession === null) throw new Error('A key record this device holds for this identity could not be opened to check the file against it; nothing was saved.');
  return viaSession;
}

/**
 * Decide a key file's restore before anything is written. Call after assertRestoreKeepsOwnerDomain and BEFORE initSessionKey.
 *  - A payload without a private key (our export never writes one) is not a backup this app recognises: RestoreFormatUnrecognized.
 *  - The file against its own fingerprint: with pq_keys, its classical key + its post-quantum publics must make the owner's id and both secret halves must
 *    match their publics; without pq_keys, its classical secret must match. Else KeyFileDoesNotMatch (L1).
 *  - Without pq_keys, if the device holds this owner's post-quantum publics (its pq row or the identity row), the file's key must bind to one of them: L1 again.
 *    A device with no other half at all: the key is saved and can't be checked until a full backup (point 3, the stated bound).
 *  - With pq_keys, a post-quantum row already on the device must bind with the file's key; else KeyFileDeviceRowDoesNotMatch (L2). It is never overwritten:
 *    storePQ is true only when the device holds no pq row.
 * Owners minted before canonical ids have nothing to bind against: the key is saved as before and the file's pq_keys are not (a stated bound, as assertKeyRowBinds).
 */
export async function checkKeyFileRestore(fingerprint: string, file: { privateKey?: unknown; passphrase?: unknown; pq_keys?: unknown }, passphrase: string): Promise<KeyFileRestorePlan> {
  await assertOlderFileFits(fingerprint, file);
  if (typeof file?.privateKey !== 'string' || file.privateKey.length === 0) throw new RestoreFormatUnrecognized();
  const filePq = file.pq_keys;
  if (filePq !== undefined && (filePq === null || typeof filePq !== 'object')) throw new RestoreFormatUnrecognized();
  if (!ownerIsCanonical(fingerprint)) return { storePQ: false };
  const classical = { privateKey: file.privateKey, passphrase: typeof file.passphrase === 'string' ? file.passphrase : '' };
  if (!(await classicalSecretMatches(classical)).binds) throw new KeyFileDoesNotMatch();
  if (filePq !== undefined) {
    if (!(await publicsBindTo(fingerprint, file.privateKey, pqPublicsOfBundle(filePq))).binds) throw new KeyFileDoesNotMatch();
    if (!pqSecretsMatch(filePq).binds) throw new KeyFileDoesNotMatch();
  }
  const devicePq = await keyRowContentsUnderPassphrase('pq_keys', fingerprint, passphrase);
  if (filePq !== undefined) {
    if (devicePq === null) return { storePQ: true };
    if (!(await publicsBindTo(fingerprint, file.privateKey, pqPublicsOfBundle(devicePq))).binds) throw new KeyFileDeviceRowDoesNotMatch();
    return { storePQ: false };
  }
  const identity = await identityRowOf(fingerprint);
  if (identity instanceof ReadFault) throw identity.error;
  const pqBlock = identity?.post_quantum;
  const sources = [devicePq === null ? null : pqPublicsOfBundle(devicePq), pqBlock ? { kem: pqBlock.kem_public_key, sig: pqBlock.sig_public_key } : null];
  if (devicePq === null && !pqBlock) return { storePQ: false };
  for (const pqPubs of sources) {
    if (pqPubs && (await publicsBindTo(fingerprint, file.privateKey, pqPubs)).binds) return { storePQ: false };
  }
  throw new KeyFileDoesNotMatch();
}

/**
 * Which form the stored key row of `fingerprint` is in, and nothing else: 'encrypted' | 'legacy' | 'malformed' | 'missing'. It returns only the label, never the row or a field of it, so a
 * screen can tell "this device holds a sealed key record" from "it does not" without being handed key material. It wraps the one private definition of a key row's form.
 */
export async function readKeyRecordForm(fingerprint: string): Promise<'encrypted' | 'legacy' | 'malformed' | 'missing'> {
  const row = await txGet<Record<string, unknown>>('keys', fingerprint);
  if (!row) return 'missing';
  return keyRecordForm('keys', row);
}

/**
 * Non-destructively verify a passphrase against the at-rest key record — WITHOUT touching the
 * live session key. Derives a candidate key from `passphrase` + the record's stored salt and
 * attempts to AES-GCM-decrypt the record; a successful GCM auth proves `passphrase` is the real
 * vault passphrase (the one whose PBKDF2 output encrypted this record).
 *
 * Use this to confirm a re-typed passphrase before acting on it (e.g. biometric device-unlock
 * wraps the typed passphrase for later replay). Do NOT validate by comparing against
 * loadKey().passphrase: that plaintext field can diverge from the live unlock passphrase
 * (restore/import paths store '', and a passphrase change re-keys the record without rewriting
 * the field). Fail-closed: returns false for a missing, legacy-unencrypted, or malformed record,
 * or on any decrypt failure. Non-destructive: never mutates _sessionKey.
 */
export async function verifyPassphrase(fingerprint: string, passphrase: string): Promise<boolean> {
  const record = await txGet<any>('keys', fingerprint);
  if (
    !record ||
    record.enc_version !== ENC_VERSION ||
    typeof record.salt !== 'string' ||
    typeof record.iv !== 'string' ||
    typeof record.ciphertext !== 'string'
  ) {
    return false; // no encrypted-at-rest record to verify against (fail-closed)
  }
  try {
    const candidateKey = await deriveSessionKey(passphrase, fromBase64(record.salt));
    await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: fromBase64(record.iv) },
      candidateKey,
      fromBase64(record.ciphertext),
    );
    return true; // GCM auth passed → passphrase is the vault passphrase
  } catch {
    return false; // wrong passphrase (GCM auth fail) or any error
  }
}

// ── A device whose key record is still the old plaintext form ──────────────
// The old key row ({fingerprint, privateKey, passphrase}, no enc_version) predates sealing at rest. Nothing on such a device can check a passphrase for the owner, so
// loadKey not throwing proves nothing and the unlock heal never runs for it (an owner is verified only when a SEALED record of it opens). deviceKeyState says which case
// a device is in; sealLegacyDevice is the one-time way out for the only case where no passphrase exists anywhere; openMixedDevice is the way in for the case where one does.

/** 'sealed': the key record is sealed (the ordinary lock screen). 'legacy-only': the key is plaintext and NOTHING of the owner is under any passphrase. 'mixed': the key is
 *  plaintext but something of the owner is sealed, malformed, or could not be read (a passphrase may already exist). 'none': no key record. Any doubt is 'mixed'. */
export type DeviceKeyState = 'sealed' | 'legacy-only' | 'mixed' | 'none';

const BIOMETRIC_DB_NAME_FOR_STATE = 'svrnty-biometric'; // biometric-seam.ts BIOMETRIC_DB_NAME; pinned equal by the test
const BIOMETRIC_STORE_FOR_STATE = 'wrapped_blobs'; // biometric-seam.ts BIOMETRIC_STORE
const notesDbNameOf = (fingerprint: string) => `svrnty-notes-${fingerprint}`; // messaging/store.ts per-identity notes DB; pinned equal by the test

/** The names of every IndexedDB database this origin holds, or null when the browser cannot list them (the caller then fails closed). */
async function listDatabaseNames(): Promise<Set<string> | null> {
  const f = indexedDB as unknown as { databases?: () => Promise<Array<{ name?: string }>> };
  if (typeof f.databases !== 'function') return null;
  try { return new Set((await f.databases()).map((d) => d.name).filter((n): n is string => typeof n === 'string')); } catch { return null; }
}

/** Whether the biometric database holds a wrapped blob for this owner. Opened ONLY when the list already names it (an open of a missing database would create it); throws when unreadable. */
async function biometricBlobExists(fingerprint: string): Promise<boolean> {
  const db = await new Promise<IDBDatabase>((resolve, reject) => {
    const r = indexedDB.open(BIOMETRIC_DB_NAME_FOR_STATE);
    r.onupgradeneeded = () => { r.transaction?.abort(); }; // it vanished after the list: create nothing
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
    r.onblocked = () => reject(new DbUpgradeBlocked()); // never hang the start screen behind another connection; the caller reads a throw as 'mixed'
  });
  try {
    if (!db.objectStoreNames.contains(BIOMETRIC_STORE_FOR_STATE)) return false;
    return await new Promise<boolean>((res, rej) => {
      const q = db.transaction(BIOMETRIC_STORE_FOR_STATE, 'readonly').objectStore(BIOMETRIC_STORE_FOR_STATE).get(fingerprint);
      q.onsuccess = () => res(q.result !== undefined);
      q.onerror = () => rej(q.error);
    });
  } finally { db.close(); }
}

/** The form of each held piece kept for this holder (sealed at rest since held pieces were sealed): sealed -> 'encrypted'; the pre-sealing plaintext shape -> 'legacy' (healed by the set step); anything else -> 'malformed'. Reads only. */
async function heldPieceForms(holderFingerprint: string): Promise<HeldForm[]> {
  return (await txGetByIndex<Record<string, unknown>>('held_shards', 'holder', holderFingerprint)).map((r): HeldForm => {
    if (isLegacyHeldShard(r)) return 'legacy';
    return r?.enc_version === HELD_SHARD_ENC_VERSION && typeof r.iv === 'string' && typeof r.ciphertext === 'string' ? 'encrypted' : 'malformed';
  });
}

/**
 * The places an owner's data can be under a passphrase that readHeldSet does not cover, each classified by FORM like readHeldSet does. A member that is not 'legacy'
 * makes a plaintext-key owner 'mixed'. Exported for the pins only: a new object store or database must be accounted for here, in the held set, or as not owner-sealed.
 */
export const LEGACY_DEVICE_EXTRAS: ReadonlyArray<{ name: string; forms: (fingerprint: string, databases: Set<string>) => Promise<HeldForm[]> }> = [
  // Held pieces: sealed -> a passphrase exists; the pre-sealing plaintext shape -> legacy (healed by the set step); anything else -> malformed.
  { name: 'held_shards', forms: (fp) => heldPieceForms(fp) },
  // The per-identity notes database: its key is derived from a passphrase, so its existence alone means one exists.
  { name: 'notes-db', forms: async (fp, databases) => (databases.has(notesDbNameOf(fp)) ? ['encrypted'] : []) },
  // A biometric blob wraps a passphrase that must keep working.
  { name: 'biometric', forms: async (fp, databases) => (databases.has(BIOMETRIC_DB_NAME_FOR_STATE) && (await biometricBlobExists(fp)) ? ['encrypted'] : []) },
];

/**
 * What this device holds for `fingerprint`, for the unlock paths. Built on readHeldSet (THE ONE DEFINITION of what a device holds for an owner) plus LEGACY_DEVICE_EXTRAS.
 * NOT counted, following the code's own rules: the contact manifest (readHeldSet excludes it; sealLegacyDevice rebuilds it), OWNER_SEALED_CACHES and the Know session rows (reset when unreadable),
 * and the gate-claim rows (switched off: live-book-poll opts.v2.state.persisted). Reads only, needs no session, never throws: a read that fails is 'mixed'.
 */
export async function deviceKeyState(fingerprint: string): Promise<DeviceKeyState> {
  try {
    const keyRow = await txGet<Record<string, unknown>>('keys', fingerprint);
    if (!keyRow) return 'none';
    const keyForm = keyRecordForm('keys', keyRow);
    if (keyForm === 'encrypted') return 'sealed';
    if (keyForm === 'malformed') return 'mixed';
    if ((await readHeldSet(fingerprint)).some((r) => r.form !== 'legacy' && r.rowLocal !== true)) return 'mixed';
    const databases = await listDatabaseNames();
    if (!databases) return 'mixed'; // cannot see the other databases: a passphrase may exist there
    for (const extra of LEGACY_DEVICE_EXTRAS) {
      if ((await extra.forms(fingerprint, databases)).some((f) => f !== 'legacy')) return 'mixed';
    }
    return 'legacy-only';
  } catch {
    return 'mixed';
  }
}

/**
 * The set step or the mixed unlock refused, and the session is locked. Every reason but one means nothing of this step stands on the device:
 *  'passphrase-too-short', 'not-legacy-only', 'not-mixed', 'does-not-open', 'unreadable-record', 'nothing-to-check': refused before any write;
 *  'changed': the device changed under the step (its compare-and-commit lost, or another writer replaced the sealed row right after it and the commit removed no manifest);
 *  'read-back': the sealed row did not open (or could not be read) and the exact plaintext row was put back.
 *  'changed-after-seal' is the one where it is NOT known: the step's commit landed, then either another writer replaced the row after the commit had removed a stray
 *  manifest, or the put-back of an unopenable row lost its compare or failed. The passphrase just set did not take; the key row now is the step's own (opens under no
 *  passphrase) or another writer's (its passphrase may open it). The screen says so and routes by what deviceKeyState reads then.
 */
export class LegacyDeviceRefused extends Error {
  readonly code = 'legacy-device-refused' as const;
  constructor(readonly reason: 'not-legacy-only' | 'not-mixed' | 'passphrase-too-short' | 'changed' | 'read-back' | 'changed-after-seal' | 'does-not-open' | 'unreadable-record' | 'nothing-to-check') {
    super(`refused (${reason}); nothing was written and the session is locked`);
    this.name = 'LegacyDeviceRefused';
  }
}

/**
 * The key is sealed and opens either way. finished = every plaintext row of the owner is sealed now (false: a heal did not complete; the next unlock heals the rest).
 * open = the session is still open and verifies the owner, so the action that was waiting may run; false = a lock, a switch or a failed proof landed after the key was
 * sealed: the session is locked (when it was this step's own) and the screen must go to its lock / passphrase view, never run the waiting action.
 */
export interface LegacyDeviceResult { finished: boolean; open: boolean }

/**
 * After a PROOF that this session opens the owner (its key row, freshly sealed, opens; or every sealed record it holds opens): add the owner to the verified set in the
 * same synchronous step as the snapshot check (a lock or another unlock in between refuses here), then run the heals that the unlock ran BEFORE the owner was verified,
 * explicitly, for this owner only. A heal that throws is not swallowed: the result says 'not finished'. The outcome is read back, not assumed from the calls.
 * The verified set is in memory only and cleared by lockSession and initSessionKey; nothing here is exported, so no caller can mark an owner without a proof.
 */
async function markVerifiedAndHealOwner(fingerprint: string, snap: SessionSnapshot): Promise<LegacyDeviceResult> {
  assertLive(snap);
  _unlockVerifiedOwners.add(fingerprint);
  let finished = true;
  const step = async (what: string, run: () => Promise<unknown>) => {
    try { await run(); } catch (e) {
      finished = false;
      console.warn(`[legacy-device] ${what} not finished (tried again at the next unlock)`, (e as { name?: unknown })?.name); // the class name only: never the message
    }
  };
  await step('key', () => loadKeyChecked(fingerprint, 'public-only')); // seals a still-plaintext key row (the mixed path) once it binds; a no-op on a sealed one
  await step('pq keys', () => loadPQKeysChecked(fingerprint, 'public-only'));
  await step('vault', () => loadVault(fingerprint));
  await step('shards', () => loadShards(fingerprint));
  await step('contacts', async () => {
    if ((await healOwnerBook(fingerprint)) === 'lost') throw new Error('a contact changed while it was being sealed');
  });
  await step('held pieces', () => healHeldShardsForHolder(fingerprint));
  await step('contact manifest', async () => {
    const book = await getAllContacts(fingerprint);
    if (book.length > 0 || (await hasUnprotectedContactRows(fingerprint))) await establishOrVerifyContactManifest(fingerprint, book); // as the unlock does: an owner with no contacts has no manifest to keep
  });
  await step('at-rest stores', () => migrateAtRestStoresForOwners([fingerprint])); // the mixed/legacy path is the owner's unlock too: its Gate and codes move in this same verification breath
  if (!finished) return { finished, open: true };
  try {
    const unusedRows = await hasUnprotectedContactRows(fingerprint); // never sealed, so never left over
    const leftLegacy = (await readHeldSet(fingerprint)).some((r) => r.form === 'legacy' && !(r.kind === 'contact' && unusedRows)) || (await heldPieceForms(fingerprint)).includes('legacy');
    return { finished: !leftLegacy, open: true };
  } catch {
    return { finished: false, open: true }; // the outcome could not be read: never claimed finished
  }
}

/**
 * The one-time "set a passphrase for this device" step, ONLY for a 'legacy-only' owner (nothing of it is under any passphrase, so nothing can be orphaned):
 *  1. refuse unless 'legacy-only' and the passphrase meets the genesis minimum; 2. unlock under the new passphrase; 3. seal the key row in ONE compare-and-commit that
 *  expects the plaintext row exactly as classified (a second tab, a restore, any write in between: nothing is written, refused); 4. read it back by DECRYPTING it under
 *  the new session key; when it does not open, write the exact plaintext row back and refuse (never a key sealed under a key nobody holds); 5. verify the owner by that
 *  proof and heal everything else it holds, then rebuild the contact manifest over the book as found.
 * A refusal locks the session; every reason but 'changed-after-seal' leaves nothing of this step on the device (see LegacyDeviceRefused). Once the key is sealed and
 * opens it never refuses: it returns finished/open (a lock or switch that lands after the seal gives open:false; the key stays sealed and opens).
 */
export async function sealLegacyDevice(fingerprint: string, newPassphrase: string): Promise<LegacyDeviceResult> {
  let snap: SessionSnapshot;
  try {
    if (typeof newPassphrase !== 'string' || newPassphrase.length < MIN_PASSPHRASE_LENGTH) throw new LegacyDeviceRefused('passphrase-too-short');
    const keyRow = await txGet<Record<string, unknown>>('keys', fingerprint);
    // A manifest of a legacy-only owner can only be a stray one (a MAC under keys no passphrase here holds): it would fail at the next unlock and raise a false integrity alarm.
    // It is REMOVED in the key's own commit (the book is re-anchored as found: trust on first use, like the key), and established again below, or at the next unlock.
    const manifestKey = contactManifestSettingKey(fingerprint);
    const stray = await txGet<Record<string, unknown>>('settings', manifestKey);
    if (!keyRow || keyRecordForm('keys', keyRow) !== 'legacy' || (await deviceKeyState(fingerprint)) !== 'legacy-only') throw new LegacyDeviceRefused('not-legacy-only');
    const prior = await documentForReseal(fingerprint);
    await initSessionKey(newPassphrase);
    snap = sealSnapshot();
    const replacement = prior.doc && await sealOwnDocument(fingerprint, prior.doc, snap);
    const sealed = { fingerprint, ...(await encryptKeyData({ privateKey: keyRow.privateKey as string, passphrase: keyRow.passphrase as string }, snap)) };
    const sealExpects: Expect[] = [{ store: 'keys', key: fingerprint, expected: keyRow as StoredRow }, { store: 'settings', key: manifestKey, expected: (stray ?? null) as StoredRow }, epochExpectOf(snap)];
    const sealOps: TxOp[] = [{ store: 'keys', value: sealed }, ...(stray ? [{ store: 'settings', delete: manifestKey }] : [])];
    sealExpects.push({ store: 'settings', key: prior.key, expected: prior.row });
    if (replacement) sealOps.push({ store: 'settings', value: replacement });
    if (!(await sealedCommit(await openDB(), sealExpects, sealOps))) throw new LegacyDeviceRefused('changed');
    // Read back what the commit wrote. When it is not byte for byte that row, another writer replaced it in between (a restore in another tab): theirs stands as it is
    // and nothing more is written. A read that fails is treated as "does not open".
    let written: Record<string, unknown> | null = null;
    let readFailed = false;
    try { written = await txGet<Record<string, unknown>>('keys', fingerprint); } catch { readFailed = true; }
    if (!readFailed && !sameStoredRow(written as StoredRow, sealed as StoredRow)) throw new LegacyDeviceRefused(stray ? 'changed-after-seal' : 'changed');
    if (readFailed || !(await keyRecordOpens(written, snap.key, ENC_VERSION))) {
      // Put back EXACTLY what the commit changed (the plaintext key, prior document and stray manifest), expecting EXACTLY the row the commit wrote: never the row
      // just read, which could be another writer's. A plain compare-and-commit: what it writes back is the old plaintext, under no session key, so a lock or a switch
      // that landed meanwhile must not stop it. When it loses its compare (another writer, a manifest written meanwhile), or fails, what the device holds is not known.
      let restored = false;
      try {
        restored = await plainCommit(await openDB(), [{ store: 'keys', key: fingerprint, expected: sealed as StoredRow }, { store: 'settings', key: manifestKey, expected: null },
            { store: 'settings', key: prior.key, expected: replacement }],
          [{ store: 'keys', value: keyRow }, ...(prior.row ? [{ store: 'settings', value: prior.row }] : []), ...(stray ? [{ store: 'settings', value: stray }] : [])]);
      } catch { restored = false; }
      throw new LegacyDeviceRefused(restored ? 'read-back' : 'changed-after-seal');
    }
  } catch (e) {
    lockSession();
    throw e;
  }
  // POINT OF NO RETURN: the key is sealed under the new passphrase and opens. Nothing below refuses (pinned): every outcome is a result.
  return finishAfterSeal(fingerprint, snap);
}

/**
 * The set step after its point of no return: verify the owner by the sealed key's proof, then heal. Never throws: a lock, a switch or a failed proof that lands here
 * returns open:false (the screen goes to its lock view; the key stays sealed and opens), and only a session that is still this step's own is locked.
 */
async function finishAfterSeal(fingerprint: string, snap: SessionSnapshot): Promise<LegacyDeviceResult> {
  let verified = false;
  try { verified = await sessionVerifiesOwner(fingerprint, await txGetByIndex<Record<string, unknown>>('contacts', 'owner', fingerprint)); } catch { verified = false; }
  if (!verified) { if (!snap.revoked) lockSession(); return { finished: false, open: false }; }
  try {
    return await markVerifiedAndHealOwner(fingerprint, snap);
  } catch {
    if (!snap.revoked) lockSession(); // the snapshot check refused the mark: this step's session is gone or replaced; never lock a session that isn't ours
    return { finished: false, open: false };
  }
}

/**
 * The unlock for a 'mixed' owner, after the screen has called initSessionKey with the typed passphrase. loadKey not throwing is no proof here (the key row is plaintext):
 * the unlock is accepted ONLY when the open session decrypts EVERY sealed record the device holds for the owner (sessionOpensOwner, at least one). Then the owner is
 * verified by that proof and healed, the plaintext key row included. A wrong passphrase, or an owner held under two passphrases, refuses: locked, nothing written.
 * 'sealed' is accepted on the same proof: the unlock's own verify can already have healed the key (a sealed device mailbox or contact opened), so by the time the screen
 * asks the owner is no longer mixed. 'legacy-only' (the set step's case) and 'none' are refused.
 * BOUND: an owner with nothing in the held set the session could open (its only passphrase-held data is outside it: the notes database, a biometric blob, a sealed held
 * piece, the mailbox auth root; or the browser cannot list its databases) is refused under every passphrase as 'nothing-to-check', its own class: never "wrong passphrase".
 * Restore is the way out. A malformed held record refuses as 'does-not-open' (the same line the sealed path keeps for a malformed key row).
 */
export async function openMixedDevice(fingerprint: string): Promise<LegacyDeviceResult> {
  try {
    if (!_sessionKey) throw new LegacyDeviceRefused('does-not-open');
    const snap = sealSnapshot();
    const state = await deviceKeyState(fingerprint);
    if (state !== 'mixed' && state !== 'sealed') throw new LegacyDeviceRefused('not-mixed');
    // No passphrase can be judged here, so neither refusal is "wrong passphrase". FIRST, a held record svrnty can't read ('malformed': damaged, or another version) refuses
    // as 'unreadable-record', whether or not a sealed record is also held: the opening loop refuses on it without trying any passphrase. THEN, nothing the session could open
    // is held (every held record is plaintext; what made it 'mixed' is outside the held set, or the browser cannot list its databases): 'nothing-to-check'.
    const held = await readHeldSet(fingerprint);
    if (held.some((r) => r.form === 'malformed' && r.rowLocal !== true)) throw new LegacyDeviceRefused('unreadable-record');
    if (!held.some((r) => r.form === 'encrypted' && r.rowLocal !== true)) throw new LegacyDeviceRefused('nothing-to-check');
    if (!(await sessionOpensOwner(fingerprint))) throw new LegacyDeviceRefused('does-not-open');
    return await markVerifiedAndHealOwner(fingerprint, snap);
  } catch (e) {
    lockSession();
    throw e;
  }
}

/**
 * The ONE rule an unlock screen applies after initSessionKey(typed), by what the device holds for the owner (the main screen, the joiner, the export confirmation and
 * /msg call it):
 *  'sealed' -> loadKey decrypts the key row (a wrong passphrase throws the typed refusal); 'mixed' -> openMixedDevice (the store decides, and seals the key on success);
 *  'legacy-only' -> nothing can be proved: the session is locked and the caller shows the set step; 'none' -> loadKey as before (no key row: nothing to open).
 * Throws on a refusal, with the session locked (openMixedDevice and the typed key refusal both leave it locked; a loadKey throw is locked here).
 */
export async function proveUnlockFor(fingerprint: string): Promise<'opened' | 'needs-set-step'> {
  const state = await deviceKeyState(fingerprint);
  if (state === 'legacy-only') { lockSession(); return 'needs-set-step'; }
  if (state === 'mixed') { await openMixedDevice(fingerprint); return 'opened'; }
  try { await loadKeyChecked(fingerprint, 'public-only'); } catch (e) { lockSession(); throw e; } // the unlock proves the passphrase and the binding; the secret leg runs at first use
  return 'opened';
}

// ── Checking a passphrase without using it ──────────────────────────────

export type PassphraseCheck = 'ok' | 'wrong' | 'fault' | 'unreadable' | 'unreadable-record' | 'nothing-to-check' | 'needs-passphrase' | 'skipped-plaintext';

/** One sealed record under one key: it opened, its integrity check refused the key ('wrong', WebCrypto's OperationError), or it could not be tried ('fault'). */
async function tryRecord(attempt: () => Promise<unknown>): Promise<'ok' | 'wrong' | 'fault'> {
  try { await attempt(); return 'ok'; } catch (e) { return (e as { name?: unknown } | null)?.name === 'OperationError' ? 'wrong' : 'fault'; }
}

/**
 * Is this the passphrase this device's records of `fingerprint` are sealed under? It derives on the side, tries the sealed records and throws the key away. It never writes, and
 * never sets, replaces or clears the open session: a typed passphrase must not become the live key before it has proved itself, or a save in that moment is sealed under it.
 * Never throws: what can't be tried is 'fault', never 'wrong'. 'ok' says nothing about the OPEN session, which may belong to another unlock: the caller checks that.
 *  no key record -> 'skipped-plaintext'; a plaintext key and nothing sealed -> 'needs-passphrase'; an unusable key_epoch row -> 'unreadable'; a sealed key record decides alone;
 *  a plaintext key beside sealed records: every one of them has to open ('unreadable-record' and 'nothing-to-check' as in openMixedDevice).
 */
export async function checkPassphraseFor(fingerprint: string, passphrase: string): Promise<PassphraseCheck> {
  try {
    const state = await deviceKeyState(fingerprint);
    if (state === 'none') return 'skipped-plaintext';
    if (state === 'legacy-only') return 'needs-passphrase';
    try { parseKeyEpochRow(await txGet<Record<string, unknown>>('settings', KEY_EPOCH_KEY)); } catch (e) { if (e instanceof KeyEpochUnreadable) return 'unreadable'; throw e; }
    const derived = new Map<string, Promise<CryptoKey>>(); // one derivation per salt
    const keyUnder = (salt: string): Promise<CryptoKey> => {
      let key = derived.get(salt);
      if (!key) { key = deriveSessionKey(passphrase, fromBase64(salt)); derived.set(salt, key); }
      return key;
    };
    if (state === 'sealed') {
      const row = await txGet<Record<string, unknown>>('keys', fingerprint);
      if (!row || keyRecordForm('keys', row) !== 'encrypted') return 'fault'; // it changed since the state was read
      const key = await keyUnder(row.salt as string);
      return await tryRecord(() => tryOwnerRow('keys', fingerprint, row, key));
    }
    const held = await readHeldSet(fingerprint);
    if (held.some((r) => r.form === 'malformed' && r.rowLocal !== true)) return 'unreadable-record';
    const sealed = held.filter((r) => r.form === 'encrypted' && r.rowLocal !== true);
    if (sealed.length === 0) return 'nothing-to-check';
    const deviceSalt = (await txGet<{ value?: string }>('settings', 'key_encryption_salt'))?.value;
    for (const record of sealed) {
      const salt = record.keySource === 'record-salt' ? record.salt : deviceSalt;
      if (!salt) return 'unreadable-record';
      const key = await keyUnder(salt);
      const found = await tryRecord(() => (record.attempt ?? record.open)(key));
      if (found !== 'ok') return found;
    }
    return 'ok';
  } catch {
    return 'fault';
  }
}

// ── Restore key-domain guard ──────────────────────────────

/** One record this device holds for an owner, and where the key that opens it comes from. */
/**
 * What state a held record is in. 'encrypted': in the current format, every field an opener needs is there. 'legacy': the old UNENCRYPTED form, positively identified (no
 * enc_version AND the old plaintext shape): under no passphrase, so nothing can be orphaned and unlock heals it. 'malformed': anything else: an enc_version that is present but
 * not the current one, an encrypted record missing a field, a row with no recognisable shape. A malformed record is never skipped: the checks refuse.
 */
type HeldForm = 'encrypted' | 'legacy' | 'malformed';

/** One record this device holds for an owner, and where the key that opens it comes from. */
interface HeldRecord {
  kind: 'key' | 'contact' | 'sealed' | 'beacon' | 'hold' | 'gate-document';
  /** Row-local invite state: enumerated so the shape is accounted for, but excluded from key-domain blocking until backup carriage is designed. */
  rowLocal?: true;
  /** This is the identity's own key row (the `keys` store), not one of the other key stores. */
  identityKey?: boolean;
  /** 'record-salt': the key is derived with the salt written in the record itself. 'settings-salt': it is the session key (the device's `key_encryption_salt`). */
  keySource: 'record-salt' | 'settings-salt';
  /** For 'record-salt' records, that salt. */
  salt?: string;
  form: HeldForm;
  /** Opens it with this key: false or a throw means "does not open". Only called when the form is 'encrypted'. */
  open: (key: CryptoKey) => Promise<boolean>;
  /** The same, but every failure is the engine's own error. Set where `open` answers false for all of them (the key stores). */
  attempt?: (key: CryptoKey) => Promise<void>;
}

/** The field that identifies a key store's old plaintext form (loadKey, loadPQKeys, loadVault, loadShards). device_mailbox has none: it was born encrypted, so a record there without the current enc_version is corrupt. */
const LEGACY_KEY_SHAPE: Record<string, ((r: Record<string, unknown>) => boolean) | undefined> = {
  keys: (r) => typeof r.privateKey === 'string',
  pq_keys: (r) => typeof r.bundle === 'object' && r.bundle !== null,
  vaults: (r) => typeof r.vault === 'object' && r.vault !== null,
  shards: (r) => typeof r.shards_data === 'object' && r.shards_data !== null,
  device_mailbox: undefined,
  mailbox_auth: undefined,
};

function keyRecordForm(store: string, r: Record<string, unknown>): HeldForm {
  if (r.enc_version === ENC_VERSION || isOwnerBoundKit(store, r)) return typeof r.salt === 'string' && typeof r.iv === 'string' && typeof r.ciphertext === 'string' ? 'encrypted' : 'malformed';
  if (r.enc_version !== undefined) return 'malformed'; // present, but not the current version
  return LEGACY_KEY_SHAPE[store]?.(r) ? 'legacy' : 'malformed'; // no enc_version: legacy only when the old plaintext shape is positively there
}

function contactRowForm(r: Record<string, unknown>): HeldForm {
  if (r.enc_version === CONTACT_ENC_VERSION) return typeof r.iv === 'string' && typeof r.ciphertext === 'string' ? 'encrypted' : 'malformed';
  if (r.enc_version !== undefined) return 'malformed';
  return ['fingerprint', 'name', 'email', 'public_key'].every((f) => typeof r[f] === 'string') ? 'legacy' : 'malformed';
}

/** A sealed payload ({ iv, ciphertext, enc_version }) of a settings record or a beacon row: there is no old plaintext form for these, so it is encrypted or malformed. */
function sealedPayloadForm(p: { iv?: unknown; ciphertext?: unknown; enc_version?: unknown } | null | undefined): HeldForm {
  if (!p || typeof p.iv !== 'string' || typeof p.ciphertext !== 'string') return 'malformed';
  return p.enc_version === undefined || p.enc_version === CONTACT_ENC_VERSION ? 'encrypted' : 'malformed';
}

/**
 * THE ONE DEFINITION of what a device holds for an owner. Three questions are answered from it and from nothing else, so they cannot disagree about what counts:
 * deviceHoldsOwner (is the set non-empty), passphraseOpensEveryHeldKeyRecord (does this passphrase open every encrypted member) and sessionOpensOwner (does the open
 * session). A record type added here is seen by all three; one left out is a hole (held, never checked) or a dead end (checked, never openable) for all three.
 * Members: the key stores, the contact rows, every OWNER_SEALED_SETTINGS record, every beacon pair and latch row and every identity hold row (collections: each row is a member).
 * NOT a member: the contact book manifest. It is a MAC over the book, not a record that can be opened, and nothing is orphaned by it (every contact write rewrites it);
 * counting it would hold a device with nothing to open, and the restore would then refuse under every passphrase, the right one included.
 * Reads only.
 */
async function readHeldSet(fingerprint: string): Promise<HeldRecord[]> {
  const held: HeldRecord[] = [];
  for (const store of OWNER_KEY_STORES) {
    const record = await txGet<{ enc_version?: number; salt?: unknown; iv?: unknown; ciphertext?: unknown }>(store, fingerprint);
    if (!record) continue;
    held.push({ kind: 'key', identityKey: store === 'keys', keySource: 'record-salt', salt: typeof record.salt === 'string' ? record.salt : undefined, form: keyRecordForm(store, record as Record<string, unknown>), open: (key) => ownerRowOpens(store, fingerprint, record, key), attempt: (key) => tryOwnerRow(store, fingerprint, record, key) });
  }
  // Contacts and every owner-sealed settings record are under the session key (the settings salt), not under a record's own salt. Key rows under B beside a contact or a
  // sealed record (a blocklist, the receipts default, ...) under A is the two-passphrase state, and a restore that wrote more rows there would read as "stopped partway"
  // on every re-run, or leave a record unreadable for good.
  for (const rec of await txGetByIndex<any>('contacts', 'owner', fingerprint)) {
    if (!rec) continue;
    held.push({ kind: 'contact', keySource: 'settings-salt', form: contactRowForm(rec), open: async (key) => { await decryptContactRecord(key, rec.id, rec.owner_fingerprint, { enc_version: rec.enc_version, iv: rec.iv, ciphertext: rec.ciphertext }); return true; } });
  }
  for (const sealed of OWNER_SEALED_SETTINGS) {
    const row = await txGet<{ key: string; value?: { iv?: unknown; ciphertext?: unknown; enc_version?: number } }>('settings', sealed.settingKey(fingerprint));
    if (!row) continue;
    const value = row.value;
    const rowLocal = sealed.recordId === ATREST_CODES_RECORD_ID || sealed.recordId === ATREST_GATE_RECORD_ID ? true as const : undefined;
    held.push({ kind: 'sealed', keySource: 'settings-salt', form: sealedPayloadForm(value), ...(rowLocal ? { rowLocal } : {}), open: async (key) => { await decryptContactRecord(key, sealed.recordId, fingerprint, { enc_version: value!.enc_version, iv: value!.iv as string, ciphertext: value!.ciphertext as string }); return true; } });
  }
  // Meeting-answer waiting rows are a device-only COLLECTION: one sealed settings row per invite mailbox. Each must count as held, or a restore under
  // another passphrase would leave an answer it cannot open that a later event could mistake for absent. The mailbox in the settings key is also its AAD.
  for (const key of await txKeysWithPrefix('settings', meetAnswerSettingPrefix(fingerprint))) {
    const row = await txGet<{ key: string; value?: { iv?: unknown; ciphertext?: unknown; enc_version?: number } }>('settings', key);
    const box = meetAnswerBoxFromSettingKey(fingerprint, key);
    if (!row) continue;
    const aad = box === null ? null : meetAnswerRecordId(box);
    const form: HeldForm = aad === null ? 'malformed' : sealedPayloadForm(row.value);
    held.push({ kind: 'sealed', keySource: 'settings-salt', form, open: async (k) => { await decryptContactRecord(k, aad!, fingerprint, { enc_version: row.value!.enc_version, iv: row.value!.iv as string, ciphertext: row.value!.ciphertext as string }); return true; } });
  }
  // The beacon pair and latch rows (beacon-ports.ts) are COLLECTIONS, so each row is a member, not one per collection. A pair id is derived from the passphrase, so a restore
  // that changed the passphrase-derived keys on a device holding them would orphan every row (the lookups find nothing, read "no latch", and a Block would silently stop
  // applying). They count by themselves: a device with latch rows and NO contacts (a Remove deletes the contact and keeps the latch) is held.
  for (const prefix of beaconRowPrefixes(fingerprint)) {
    for (const key of await txKeysWithPrefix('settings', prefix)) {
      const row = await txGet<{ key: string; value?: unknown }>('settings', key);
      if (!row) continue;
      const aad = beaconRowAad(fingerprint, key);
      const raw = row.value;
      let payload: { iv?: unknown; ciphertext?: unknown; enc_version?: number } | null = null;
      if (aad !== null && typeof raw === 'string') { try { payload = JSON.parse(raw); } catch { payload = null; } }
      const form: HeldForm = aad === null ? 'malformed' : sealedPayloadForm(payload);
      held.push({ kind: 'beacon', keySource: 'settings-salt', form, open: async (k) => { await decryptContactRecord(k, aad!, fingerprint, { enc_version: payload!.enc_version, iv: payload!.iv as string, ciphertext: payload!.ciphertext as string }); return true; } });
    }
  }
  // The identity hold rows (identity-hold-store.ts) are a COLLECTION too: each person's row is a member. Its row id and its seal key both come from the passphrase, so a
  // restore under another one on a device holding them would leave every row unfindable, and "no record" would read as "this person never changed keys".
  for (const key of await txKeysWithPrefix('settings', holdRowPrefix(fingerprint))) {
    const row = await txGet<{ key: string; value?: unknown }>('settings', key);
    if (!row) continue;
    const holdAad = holdRowAad(fingerprint, key);
    const raw = row.value;
    let payload: { iv?: unknown; ciphertext?: unknown; enc_version?: number } | null = null;
    if (holdAad !== null && typeof raw === 'string') { try { payload = JSON.parse(raw); } catch { payload = null; } }
    const form: HeldForm = holdAad === null ? 'malformed' : sealedPayloadForm(payload);
    held.push({ kind: 'hold', keySource: 'settings-salt', form, open: async (k) => { await decryptContactRecord(k, holdAad!, fingerprint, { enc_version: payload!.enc_version, iv: payload!.iv as string, ciphertext: payload!.ciphertext as string }); return true; } });
  }
  // The waiting-document rows are a collection too, and row-local like the Gate itself: one damaged row is operational invite state and never refuses a restore or an unlock.
  for (const key of await txKeysWithPrefix('settings', gateDocumentRowPrefix(fingerprint))) {
    const row = await txGet<{ key: string; value?: unknown }>('settings', key);
    if (!row) continue;
    const raw = row.value;
    let payload: { iv?: unknown; ciphertext?: unknown; enc_version?: number } | null = null;
    if (typeof raw === 'string') { try { payload = JSON.parse(raw); } catch { payload = null; } }
    const form = sealedPayloadForm(payload);
    held.push({ kind: 'gate-document', keySource: 'settings-salt', form, rowLocal: true, open: async (k) => { await decryptContactRecord(k, key, fingerprint, { enc_version: payload!.enc_version, iv: payload!.iv as string, ciphertext: payload!.ciphertext as string }); return true; } });
  }
  return held;
}

/**
 * Does this device hold this owner, for the passphrase-domain decisions? The held set has at least one member that is not LEGACY (an encrypted one, or a malformed one that
 * the checks must refuse). Presence only: no decryption, no writes. A device holding the owner ONLY in the old unencrypted form is not held: nothing on it is under a
 * passphrase, so nothing can be orphaned, it needs the device-password floor like a fresh one, and unlock heals its rows. A device whose KEYS were cleared but whose settings
 * rows were not (the state a partial wipe leaves) is held and gets the passphrase check.
 * BOUND: on such a device a restore refuses when the passphrase differs or the settings salt is gone, until the latches travel in the backup or are rebuilt fail-closed.
 */
export async function deviceHoldsOwner(fingerprint: string): Promise<boolean> {
  return (await readHeldSet(fingerprint)).some((r) => r.form !== 'legacy' && r.rowLocal !== true);
}

const digestOf = async (value: unknown): Promise<string> =>
  toBase64(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify(value)))));

/** Read-only. Throws when any store cannot be read: the caller treats a snapshot it could not take as "unknown", never as "unchanged". */
export async function snapshotOwnerRows(fingerprint: string): Promise<OwnerSnapshot> {
  const out: OwnerSnapshot = {};
  const put = async (place: string, rows: unknown[]) => { out[place] = { n: rows.length, d: await digestOf(rows) }; };
  for (const store of ['identities', ...OWNER_KEY_STORES]) {
    const row = await txGet<unknown>(store, fingerprint);
    await put(store, row ? [row] : []);
  }
  const contacts = (await txGetByIndex<{ id?: string }>('contacts', 'owner', fingerprint)).slice().sort((a, b) => String(a.id).localeCompare(String(b.id)));
  await put('contacts', contacts);
  const manifest = await txGet<unknown>('settings', contactManifestSettingKey(fingerprint));
  await put('contact-manifest', manifest ? [manifest] : []);
  for (const sealed of OWNER_SEALED_SETTINGS) {
    const row = await txGet<unknown>('settings', sealed.settingKey(fingerprint));
    await put(`sealed:${sealed.name}`, row ? [row] : []);
  }
  // Meeting-answer waiting rows are a COLLECTION too. A restore never writes them; the snapshot sees their exact keys and sealed values.
  const meetRows: unknown[] = [];
  for (const key of (await txKeysWithPrefix('settings', meetAnswerSettingPrefix(fingerprint))).slice().sort()) meetRows.push({ key, value: (await txGet<{ value?: unknown }>('settings', key))?.value });
  await put('meet-answer-waiting-rows', meetRows);
  // The beacon pair and latch rows are COLLECTIONS: one entry per prefix, the count and the digest of the key-sorted key + value rows. A restore never writes them, so an
  // entry that did not change is a runtime check of "a restore does not touch a Block", not only a test assertion; one that did change is read like any other place.
  const [pairPrefix, latchPrefix] = beaconRowPrefixes(fingerprint);
  for (const [place, prefix] of [['beacon-pair-rows', pairPrefix], ['beacon-latch-rows', latchPrefix]] as const) {
    const keys = prefix ? (await txKeysWithPrefix('settings', prefix)).slice().sort() : [];
    const rows: unknown[] = [];
    for (const key of keys) rows.push({ key, value: (await txGet<{ value?: unknown }>('settings', key))?.value });
    await put(place, rows);
  }
  // The identity hold rows, the same way: a restore never writes them (the vault's carriage is its own change).
  const holdRows: unknown[] = [];
  for (const key of (await txKeysWithPrefix('settings', holdRowPrefix(fingerprint))).slice().sort()) holdRows.push({ key, value: (await txGet<{ value?: unknown }>('settings', key))?.value });
  await put('identity-hold-rows', holdRows);
  // The waiting-document rows, the same way. They are a collection of their own: a restore may write them through `gate_documents`, and a change is accounted as such.
  const documentRows: unknown[] = [];
  for (const key of (await txKeysWithPrefix('settings', gateDocumentRowPrefix(fingerprint))).slice().sort()) documentRows.push({ key, value: (await txGet<{ value?: unknown }>('settings', key))?.value });
  await put('gate-document-rows', documentRows);
  return out;
}

/**
 * Does the OPEN session decrypt every encrypted record this device holds for the owner (the held set, with the session key in place of a derived one)? Whether a record
 * opens is decided by decrypting it, not by comparing salts. A device with no key record is judged on the records it does hold. Non-destructive and fail-closed.
 */
export async function sessionOpensOwner(fingerprint: string): Promise<boolean> {
  const sessionKey = _sessionKey;
  if (!sessionKey) return false;
  return (await openHeldRecords(fingerprint, async () => sessionKey)).every;
}

/**
 * Does this passphrase open EVERY encrypted record this device holds for the owner (the held set: keys, pq_keys, vaults, shards, device_mailbox, the contact rows, every
 * OWNER_SEALED_SETTINGS record, and EVERY beacon pair and latch row)? Not "the keys record": a restore that died half way can leave records with no `keys` row, and a
 * device holding the owner under TWO passphrases must not accept a restore under either one (it would write more rows beside rows it cannot open). A record still in the
 * old unencrypted form is under no passphrase, so it is skipped, not failed; a malformed encrypted record fails. At least one encrypted record must exist. Reads only.
 */
export async function passphraseOpensEveryHeldKeyRecord(fingerprint: string, passphrase: string): Promise<boolean> {
  return (await openHeldRecords(fingerprint, keyPerSalt(passphrase))).every;
}

/** A passphrase's key for a record's salt. Records written in one session share a salt: derive once per salt. */
function keyPerSalt(passphrase: string): (salt: string) => Promise<CryptoKey> {
  const derived = new Map<string, CryptoKey>();
  return async (salt) => {
    let key = derived.get(salt);
    if (!key) { key = await deriveSessionKey(passphrase, fromBase64(salt)); derived.set(salt, key); }
    return key;
  };
}

/** What one key opens of what the device holds for an owner. Both answers come from ONE read of the held set and one source of keys, so they describe the same moment. */
interface HeldOpening {
  /** Every encrypted record opens, and there is at least one. */
  every: boolean;
  /** The identity's own key row (the `keys` store) really decrypts. False when it is missing, in the old unencrypted form, or malformed. */
  identityKey: boolean;
}
const OPENS_NOTHING: HeldOpening = { every: false, identityKey: false };

/** The ONE opening loop over the held set: `keyFor(salt)` is where the key comes from (a passphrase derivation, or the open session). It stops at the first record that does not open; the identity's own key row is then judged by itself, not by its place in the order. */
async function openHeldRecords(fingerprint: string, keyFor: (salt: string) => Promise<CryptoKey>): Promise<HeldOpening> {
  const held = await readHeldSet(fingerprint);
  let settingsSalt: string | undefined;
  const opens = async (rec: HeldRecord): Promise<boolean> => {
    if (rec.form !== 'encrypted') return false;
    let salt = rec.salt;
    if (rec.keySource === 'settings-salt') {
      if (settingsSalt === undefined) settingsSalt = (await txGet<{ key: string; value?: string }>('settings', 'key_encryption_salt'))?.value ?? '';
      salt = settingsSalt;
    }
    if (!salt) return false;
    try { return await rec.open(await keyFor(salt)); } catch { return false; }
  };
  let opened = 0;
  for (const rec of held) {
    if (rec.form === 'legacy' || rec.rowLocal === true) continue;
    if (!(await opens(rec))) {
      const own = held.find((r) => r.identityKey === true);
      return { every: false, identityKey: own !== undefined && own !== rec && (await opens(own)) };
    }
    opened++;
  }
  return { every: opened > 0, identityKey: opened > 0 && held.some((r) => r.identityKey === true && r.form === 'encrypted') };
}

/**
 * Call after the owner's fingerprint is derived and BEFORE any initSessionKey or write. Throws RestoreDomainRefused when this restore
 * would put the owner's records under a different passphrase than the ones already here. Reads only.
 * initSessionKey itself is deliberately not the guard: a second identity under another passphrase is legitimate.
 */
export async function assertRestoreKeepsOwnerDomain(fingerprint: string, passphrase: string, use: RestoreKeyUse): Promise<void> {
  const held = await deviceHoldsOwner(fingerprint);
  const sessionKey = _sessionKey;
  const unlocked = sessionKey !== null;
  const bySession = held && sessionKey ? await openHeldRecords(fingerprint, async () => sessionKey) : OPENS_NOTHING;
  const byPassphrase = held && passphrase ? await openHeldRecords(fingerprint, keyPerSalt(passphrase)) : OPENS_NOTHING;
  const decision = restoreDomainDecision(use, { held, unlocked, sessionOpens: bySession.every, passphraseOpens: byPassphrase.every });
  if (decision === 'refuse') throw new RestoreDomainRefused(use, restoreDomainPartial(use, unlocked, { session: bySession.identityKey, passphrase: byPassphrase.identityKey }));
}

// ── PQ key operations ────────────────────────────────────────────

export async function storePQKeys(fingerprint: string, bundle: any): Promise<void> {
  // Blocker-C fail-closed: never write PQ key material as plaintext at rest (see storeKey).
  if (!_sessionKey) {
    throw new Error('Session locked — refusing to store PQ key material as plaintext (Blocker-C fail-closed). Call initSessionKey() first.');
  }
  const snap = sealSnapshot();
  const encrypted = await encryptKeyData({ privateKey: JSON.stringify(bundle), passphrase: '' }, snap);
  await txPut('pq_keys', { fingerprint, ...encrypted }, { snap });
}

export async function loadPQKeys(fingerprint: string): Promise<any | null> {
  return loadPQKeysChecked(fingerprint, 'before-use');
}

async function loadPQKeysChecked(fingerprint: string, leg: BindLeg): Promise<unknown> {
  const record = await txGet<any>('pq_keys', fingerprint);
  if (!record) return null;

  if (record.enc_version === ENC_VERSION) {
    const decrypted = await decryptKeyData(record as EncryptedKeyRecord);
    const bundle = JSON.parse(decrypted.privateKey);
    await assertKeyRowBinds('pq_keys', fingerprint, record, bundle, leg);
    return bundle;
  }

  // Legacy unencrypted: bind first, then auto-migrate if session key available (the secret leg runs before the seal)
  const bundle = record.bundle ?? null;
  if (bundle === null) return null;
  await assertKeyRowBinds('pq_keys', fingerprint, record, bundle, leg);
  if (_sessionKey && _unlockVerifiedOwners.has(fingerprint) && record.bundle) {
    await assertKeyRowBinds('pq_keys', fingerprint, record, bundle, 'before-use');
    const snap = sealSnapshot();
    const encrypted = await encryptKeyData({ privateKey: JSON.stringify(bundle), passphrase: '' }, snap);
    await txPut('pq_keys', { fingerprint, ...encrypted }, { snap });
  }

  return bundle;
}

// ── Vault operations ─────────────────────────────────────────────

export async function storeVault(fingerprint: string, vault: any): Promise<void> {
  // Blocker-C fail-closed: never write vault key material as plaintext at rest (see storeKey).
  if (!_sessionKey) {
    throw new Error('Session locked — refusing to store vault key material as plaintext (Blocker-C fail-closed). Call initSessionKey() first.');
  }
  const snap = sealSnapshot();
  const encrypted = await encryptKeyData({ privateKey: JSON.stringify(vault), passphrase: '' }, snap);
  await txPut('vaults', { fingerprint, ...encrypted }, { snap });
}

export async function loadVault(fingerprint: string): Promise<any | null> {
  const record = await txGet<any>('vaults', fingerprint);
  if (!record) return null;
  if (isOwnerBoundKit('vaults', record)) return openOwnerKit('vaults', fingerprint, record);

  if (record.enc_version === ENC_VERSION) {
    const decrypted = await decryptKeyData(record as EncryptedKeyRecord);
    return JSON.parse(decrypted.privateKey);
  }

  // Legacy unencrypted — auto-migrate if session key available
  if (_sessionKey && _unlockVerifiedOwners.has(fingerprint) && record.vault) {
    const snap = sealSnapshot();
    const encrypted = await encryptKeyData({ privateKey: JSON.stringify(record.vault), passphrase: '' }, snap);
    await txPut('vaults', { fingerprint, ...encrypted }, { snap });
  }

  return record.vault ?? null;
}

/**
 * The recovery envelope this device holds, or null when there is none: no row, one that doesn't decrypt, or one that holds something else. It THROWS when
 * that can't be told: a failed read, or a locked session. One bad read taken as "none" would let a file put a dead envelope over a good one.
 * Reads only. Whether what is sealed inside is right only the words can say.
 */
export async function readEnvelopeHere(fingerprint: string): Promise<KeyVault | null> {
  const record = await txGet<{ vault?: unknown; enc_version?: unknown }>('vaults', fingerprint);
  const key = _sessionKey;
  if (!key) throw new Error('Session locked — call initSessionKey() first');
  if (!record) return null;
  let held: unknown = record.vault; // a row from before rows were sealed
  const sealed = isOwnerBoundKit('vaults', record) || record.enc_version === ENC_VERSION;
  // The engine's own error: this key doesn't open the row, or its text is no base64. Anything else is a fault and says nothing about the row.
  if (sealed) {
    try { await tryOwnerRow('vaults', fingerprint, record, key); }
    catch (e) { if (['OperationError', 'InvalidCharacterError'].includes((e as { name?: string } | null)?.name ?? '')) return null; throw e; }
  }
  try {
    if (isOwnerBoundKit('vaults', record)) held = JSON.parse((JSON.parse(await decryptOwnerKit(key, 'vaults', fingerprint, record)) as { privateKey: string }).privateKey);
    else if (sealed) held = JSON.parse((await decryptKeyData(record as unknown as EncryptedKeyRecord, key)).privateKey);
  } catch { return null; } // it opens, and holds something that doesn't parse
  return isKeyVaultLike(held) ? held : null;
}

// ── Device-mailbox operations (piece-2 onion receive keys) ───────
// MY long-lived mailbox keypair: generated once at genesis, vault-persisted (secrets never leave the
// device), published as PUBLIC keys inside the SIGNED identity card. Key material → encrypted at rest
// exactly like the vault (Blocker-C fail-closed: refuse rather than write plaintext). The store is NEW
// in DB v4, so there is NO legacy-plaintext record to migrate — a record that is present but not
// enc_version is corrupt and THROWS (never silently treated as absent, which would regenerate-overwrite).

/** Persist (encrypted) the serialized mailbox keypair for one of my identities. Fail-closed when locked. */
export async function storeDeviceMailbox(
  fingerprint: string,
  serialized: ReturnType<typeof serializeMailboxKeypair>,
): Promise<void> {
  // Blocker-C fail-closed: the mailbox SECRET keys are key material → never plaintext at rest (see storeKey).
  if (!_sessionKey) {
    throw new Error('Session locked — refusing to store device-mailbox key material as plaintext (Blocker-C fail-closed). Call initSessionKey() first.');
  }
  const snap = sealSnapshot();
  const encrypted = await encryptKeyData({ privateKey: JSON.stringify(serialized), passphrase: '' }, snap);
  await txPut('device_mailbox', { fingerprint, ...encrypted }, { snap });
}

/**
 * Load the mailbox keypair for `fingerprint`. Returns null ONLY when the record is genuinely ABSENT
 * (no identity-mint ran this feature yet → caller lazy-inits). THROWS when a record exists but cannot be
 * decrypted or is malformed — the caller MUST NOT treat that as absent (regenerating on a transient
 * decrypt-fail would churn mailbox_fp + orphan undelivered mail; worse, silently discard recoverable key
 * material). Fail-closed: null ⇒ absent (safe to init); throw ⇒ present-but-unreadable (surface, don't overwrite).
 */
export async function loadDeviceMailbox(fingerprint: string): Promise<MailboxKeypair | null> {
  const record = await txGet<any>('device_mailbox', fingerprint);
  if (!record) return null; // genuinely absent
  if (record.enc_version !== ENC_VERSION) {
    // No legacy-plaintext form ever existed for this v4 store → a non-enc record is corrupt, not legacy.
    throw new Error('device_mailbox record malformed (missing enc_version) — refusing to treat as absent');
  }
  const decrypted = await decryptKeyData(record as EncryptedKeyRecord); // throws on decrypt-fail
  return deserializeMailboxKeypair(JSON.parse(decrypted.privateKey));    // throws on malformed length
}

/**
 * MY own device mailbox — the RECEIVE side (secrets to open onion-delivered mail) + the seal-target I
 * publish — for `fingerprint` (default: the active identity). null when no identity is active or the
 * mailbox is absent (heals on next unlock via ensureDeviceMailboxesOnUnlock). Propagates a decrypt-fail
 * throw from loadDeviceMailbox (surface, don't silently churn). The onion RECEIVE accessor Apollo's
 * emit/receive layer consumes (KB#92278).
 */
export async function getMyDeviceMailbox(
  fingerprint?: string,
): Promise<{ secrets: MailboxSecretKeys; publicKeys: MailboxPublicKeys; fp: string } | null> {
  const fp = (fingerprint || (await getActiveFingerprint()) || '').trim();
  if (!fp) return null;
  const kp = await loadDeviceMailbox(fp);
  if (!kp) return null;
  return {
    secrets: toSecretKeys(kp),
    publicKeys: toPublicKeys(kp),
    fp: deriveMailboxFp(kp.x25519Pub, kp.mlkem1024Pub),
  };
}

/** Only legacy, absent-row healing lacks the master secret and uses random keys. */
export async function initDeviceMailboxAtGenesis(fingerprint: string, masterSecret?: Uint8Array, vaultSecret?: Uint8Array): Promise<DeviceMailboxPublic> {
  const kp = masterSecret ? deriveDeviceMailboxKeypair(masterSecret, 0, vaultSecret) : generateMailboxKeypair();
  try {
    await storeDeviceMailbox(fingerprint, serializeMailboxKeypair(kp));
    return mailboxPublicOf(toPublicKeys(kp));
  } finally {
    kp.x25519Sec.fill(0);
    kp.mlkem1024Sec.fill(0);
  }
}

/**
 * Cache the public mailbox block on the identity wrapper. The identity row is one blob, so the read and write stay inside
 * the card-version lock: a send that bumps card_version cannot land in the gap and then be put back by this cache write.
 */
export async function cacheDeviceMailboxPublicBlock(fingerprint: string, pub: DeviceMailboxPublic, io?: {
  load?: typeof loadIdentity;
  store?: typeof storeIdentity;
  locks?: LockManagerLike;
}): Promise<boolean> {
  return withCardVersionLock(fingerprint, async () => {
    const data = await (io?.load ?? loadIdentity)(fingerprint);
    if (!data) return false;
    data.device_mailbox = pub;
    await (io?.store ?? storeIdentity)(fingerprint, data);
    return true;
  }, io?.locks);
}

// ── mailbox_auth: the mailbox AUTH root at rest ──
// The root of the CURRENT generation, with the generation and the counter. It is a SECRET: sealed at rest exactly like the vault (fail-closed when locked), written
// CREATE-IF-ABSENT (a second write can never overwrite a root: a blind put at generation 0 over a record already moved to a later generation would hand back the
// root a stolen phone holds), never repaired or replaced on unlock (an identity from before the seed release gets its first one there: ensureMailboxAuthRootsOnUnlock). The move to a later generation is a SEPARATE explicit,
// monotonic function (a later change), not built here. Same shape as MailboxAuthRecord in mailbox-auth-mint.ts, kept apart so this file does not import the mint helper.
export interface MailboxAuthRootRecord {
  generation: number;
  counter: number;
  root: Uint8Array;
}

/** Persist (sealed) the mailbox AUTH root for one of my identities, create-if-absent. Fail-closed when locked: refuses rather than write plaintext. */
export async function storeMailboxAuthRoot(fingerprint: string, rec: MailboxAuthRootRecord): Promise<'added' | 'exists'> {
  if (!_sessionKey) {
    throw new Error('Session locked — refusing to store the mailbox auth root as plaintext (Blocker-C fail-closed). Call initSessionKey() first.');
  }
  const snap = sealSnapshot();
  const encrypted = await encryptKeyData({ privateKey: JSON.stringify({ generation: rec.generation, counter: rec.counter, root: bytesToHex(rec.root) }), passphrase: '' }, snap);
  return txAdd('mailbox_auth', { fingerprint, ...encrypted }, { snap });
}

/**
 * Load the mailbox AUTH root. Locked => THROWS (no read). Returns null ONLY when the record is genuinely ABSENT. THROWS when a record exists but cannot be decrypted or is
 * malformed: the caller must never treat that as absent. A plain load never writes and never changes the generation or the counter.
 */
export async function loadMailboxAuthRoot(fingerprint: string): Promise<MailboxAuthRootRecord | null> {
  if (!_sessionKey) throw new Error('Session locked — refusing to read the mailbox auth root. Call initSessionKey() first.');
  const record = await txGet<{ enc_version?: unknown }>('mailbox_auth', fingerprint);
  if (!record) return null; // genuinely absent
  if (record.enc_version !== ENC_VERSION) {
    throw new Error('mailbox_auth record malformed (missing enc_version) — refusing to treat as absent');
  }
  const decrypted = await decryptKeyData(record as unknown as EncryptedKeyRecord); // throws on decrypt-fail
  return parseMailboxAuthRoot(decrypted.privateKey);
}

// Restore can inspect an existing row without publishing a session or creating a device salt.
// `keepHeld` (an identity that is not seed-derived): the held root must still open, but it may differ from the one the words give. Unlock may have given it a random one.
export async function assertMailboxRootBeforeRestore(
  fingerprint: string, passphrase: string, generation: number, root: Uint8Array, keepHeld = false,
): Promise<void> {
  const record = await txGet<EncryptedKeyRecord>('mailbox_auth', fingerprint);
  if (!record) return;
  const salt = (await txGet<{ value: string }>('settings', 'key_encryption_salt'))?.value;
  if (!salt || record.salt !== salt || record.enc_version !== ENC_VERSION) {
    throw new RestoreThrow('mailbox-generation-mismatch', 'Mailbox generation mismatch');
  }
  const key = await deriveSessionKey(passphrase, fromBase64(salt));
  const held = parseMailboxAuthRoot((await decryptKeyData(record, key)).privateKey);
  try {
    if (!keepHeld && (held.generation !== generation || !equalBytes(held.root, root))) {
      throw new RestoreThrow('mailbox-generation-mismatch', 'Mailbox generation mismatch');
    }
  } finally {
    held.root.fill(0);
  }
}

function parseMailboxAuthRoot(privateKey: string): MailboxAuthRootRecord {
  const p = JSON.parse(privateKey);
  const isIndex = (n: unknown): n is number => typeof n === 'number' && Number.isInteger(n) && n >= 0 && n <= 2147483647;
  if (!p || !isIndex(p.generation) || !isIndex(p.counter) || typeof p.root !== 'string' || !/^[0-9a-f]{64}$/.test(p.root)) {
    throw new Error('mailbox_auth record malformed — refusing to use it');
  }
  return { generation: p.generation, counter: p.counter, root: hexToBytes(p.root) };
}

/**
 * On unlock, lazily ensure every identity has a device mailbox — heals PRE-FEATURE identities (minted
 * before v4) by generating one and stamping its public block onto the IdentityData wrapper. Best-effort:
 * NEVER throws into the unlock path. Regenerates ONLY on genuine ABSENCE (loadDeviceMailbox===null); on a
 * decrypt-fail/malformed throw it SKIPS (never overwrites possibly-recoverable key material, never churns
 * mailbox_fp on a transient fault). A regenerated mailbox changes mailbox_fp → peers under-reveal to the
 * stale card until a re-exchange (fail-closed liveness fallback; NEVER a re-expose). Does NOT touch any
 * suppression record (that is the spine's genesis-FLOW-only init — a separate store, separate concern).
 */
async function ensureDeviceMailboxesOnUnlock(): Promise<void> {
  if (!_sessionKey) return; // guard; never called locked
  let identities: IdentityRecord[];
  try {
    identities = await listIdentities();
  } catch {
    return;
  }
  for (const idRec of identities) {
    const fp = idRec.fingerprint;
    if (!_unlockVerifiedOwners.has(fp)) continue;
    try {
      const existing = await loadDeviceMailbox(fp); // null = absent; throw = present-but-unreadable
      if (existing) continue; // already has a readable mailbox — nothing to do
      // Absent → lazy-init: generate, persist, and cache the public block on the identity wrapper.
      // The card takes its block from the sealed row, never from that copy (own-card.ts).
      const pub = await initDeviceMailboxAtGenesis(fp);
      try {
        await cacheDeviceMailboxPublicBlock(fp, pub);
      } catch (e) {
        // The secret is persisted; only the public-block cache failed → card build omits until next
        // unlock heals it (under-reveal, fail-closed). Non-fatal.
        console.warn('[device-mailbox] public-block cache write skipped', fp, e);
      }
    } catch (e) {
      // present-but-unreadable (decrypt-fail/malformed) → do NOT overwrite; surface for recovery.
      console.warn('[device-mailbox] ensure skipped (present but unreadable — not overwriting)', fp, e);
    }
  }
}

// Owners whose mailbox auth root is gone although they have already given passes out. In memory only; every unlock decides it again.
const _mailboxRootLost = new Set<string>();

/** The line a person sees when their mailbox root is gone. */
export const MAILBOX_ROOT_LOST_COPY =
  "This device lost the key to the mailbox your linked contacts write to, so their messages can't be collected here. Restoring your most recent backup file may bring it back. If it doesn't, your contacts will need to link with you again.";

/** True when the last unlock found that this owner has given passes out but holds no mailbox auth root. */
export function mailboxRootLost(ownerFingerprint: string): boolean {
  return _mailboxRootLost.has(ownerFingerprint);
}

/**
 * An identity made before the seed release has no mailbox auth root. At unlock it gets a random one, once, at generation 0 and counter 0. Random, not derived from the identity key:
 * a leaked identity key must not open the mailbox. Never touched here:
 *  - a root that is held, readable or not (loadMailboxAuthRoot throws on an unreadable one, and the write below only ever adds);
 *  - an owner who has already given passes out, or who was restored from a backup its links were missing from: their root was LOST. A new one would hide that their contacts write to the old mailbox, so it is reported instead;
 *  - a seed-derived identity: its root comes from its words, and a random one here would make the restore from those words refuse.
 * Two tabs unlocking at once may both draw a root; the store keeps the first, and nobody uses the drawn copy: readers load the stored one.
 */
async function ensureMailboxAuthRootsOnUnlock(): Promise<void> {
  if (!_sessionKey) return; // guard; never called locked
  let identities: IdentityRecord[];
  try {
    identities = await listIdentities();
  } catch {
    return;
  }
  for (const { fingerprint: fp } of identities) {
    if (!_unlockVerifiedOwners.has(fp)) continue;
    try {
      const held = await loadMailboxAuthRoot(fp); // null = absent; throw = present but unreadable
      if (held) {
        held.root.fill(0);
        _mailboxRootLost.delete(fp);
        continue;
      }
      const mark = await readRestoreMark(fp);
      if ((await readGateHighWater(fp)) > 0 || (mark.state !== 'absent' && !(mark.state === 'ok' && mark.value.links !== 'missing'))) {
        _mailboxRootLost.add(fp);
        console.warn('[mailbox-auth] this identity has had links but no mailbox root is held; none was made');
        continue;
      }
      _mailboxRootLost.delete(fp);
      const data = await loadIdentity(fp);
      if (!data || madeFromWords(data)) continue; // a root of its own would not be the one the words (and S) make
      const root = crypto.getRandomValues(new Uint8Array(32));
      try {
        await storeMailboxAuthRoot(fp, { generation: 0, counter: 0, root });
      } finally {
        root.fill(0);
      }
    } catch (e) {
      console.warn('[mailbox-auth] the unlock step was skipped for one identity; nothing was overwritten', e);
    }
  }
}

// ── Shard operations (social recovery — "the tear") ──────────────
// My own shards are key material → encrypted at rest like the vault.
// Blocker-C fail-closed: refuses rather than writing plaintext pre-unlock
// (same guarantee as keys/pq_keys/vaults).

/** Persist all shards for one of my identities (stops the create-time discard). */
export async function storeShards(fingerprint: string, shardsData: ShardsData): Promise<void> {
  // Blocker-C fail-closed: my own shards are key material → never plaintext at rest (see storeKey).
  if (!_sessionKey) {
    throw new Error('Session locked — refusing to store shard key material as plaintext (Blocker-C fail-closed). Call initSessionKey() first.');
  }
  const snap = sealSnapshot();
  const encrypted = await encryptKeyData({ privateKey: JSON.stringify(shardsData), passphrase: '' }, snap);
  await txPut('shards', { fingerprint, ...encrypted }, { snap });
}

export async function loadShards(fingerprint: string): Promise<ShardsData | null> {
  const record = await txGet<any>('shards', fingerprint);
  if (!record) return null;
  if (isOwnerBoundKit('shards', record)) return openOwnerKit('shards', fingerprint, record) as Promise<ShardsData | null>;

  if (record.enc_version === ENC_VERSION) {
    const decrypted = await decryptKeyData(record as EncryptedKeyRecord);
    return JSON.parse(decrypted.privateKey);
  }

  // Legacy unencrypted — auto-migrate if session key available
  if (_sessionKey && _unlockVerifiedOwners.has(fingerprint) && record.shards_data) {
    const snap = sealSnapshot();
    const encrypted = await encryptKeyData({ privateKey: JSON.stringify(record.shards_data), passphrase: '' }, snap);
    await txPut('shards', { fingerprint, ...encrypted }, { snap });
  }

  return record.shards_data ?? null;
}

/**
 * Record that a shard was torn off and given to a contact.
 * Returns the updated ShardsData. Throws if the identity has no shards
 * or the index is unknown.
 */
export async function markShardGiven(
  fingerprint: string,
  shardIndex: number,
  contact: ShardCustody,
): Promise<ShardsData> {
  const data = await loadShards(fingerprint);
  if (!data) throw new Error('No shards found for this identity');
  const shard = data.shards.find(s => s.index === shardIndex);
  if (!shard) throw new Error(`Shard #${shardIndex} not found`);
  shard.given_to = contact;
  shard.given_at = new Date().toISOString();
  await storeShards(fingerprint, data);
  return data;
}

// ── Held pieces (shards OTHER people entrusted to me) ─────────────
// A held piece is a RAW Shamir share of the giver's master secret, plus who gave it. Sealed at rest: the disks of enough keepers of one person must not rebuild that
// person's identity, and one disk must not show who trusts whom with their recovery. Never exported, never in a backup (exportAll / importAll do not name the store).

/** The sealed fields of a held piece: everything but the row id and the holder. */
type HeldShardContents = Omit<HeldShardRecord, 'id' | 'holder_fingerprint'>;

function heldContentsOf(r: HeldShardRecord): HeldShardContents {
  return { owner_fingerprint: r.owner_fingerprint, owner_name: r.owner_name, shard: r.shard, threshold: r.threshold, total: r.total, received_at: r.received_at };
}

// One seal function per record (see sealSuppression): the held piece, under the snapshot it is written with.
async function sealHeldShard(record: HeldShardRecord, snap: SessionSnapshot): Promise<SealedHeldShardRow> {
  assertLive(snap);
  const payload = await encryptHeldShardRecord(snap.key, record.id, record.holder_fingerprint, heldContentsOf(record));
  return { id: record.id, holder_fingerprint: record.holder_fingerprint, ...payload };
}

/**
 * The STRICT legacy shape: a row written before held pieces were sealed. No enc_version, and every field of a HeldShardRecord present with its type. Anything else
 * (an unknown version, a half row, a field of the wrong type) is NOT taken for plaintext: the heal leaves it as it is and the reader counts it.
 */
function isLegacyHeldShard(r: unknown): r is HeldShardRecord {
  if (!r || typeof r !== 'object') return false;
  const o = r as Record<string, unknown>;
  return !('enc_version' in o) && !('ciphertext' in o) && !('iv' in o)
    && typeof o.id === 'string' && typeof o.holder_fingerprint === 'string' && typeof o.owner_fingerprint === 'string' && typeof o.owner_name === 'string'
    && !!o.shard && typeof o.shard === 'object' && typeof o.threshold === 'number' && typeof o.total === 'number' && typeof o.received_at === 'string';
}

/**
 * Keep a piece someone entrusted to me (the receiving side of the tear), sealed. Refuses, writing nothing:
 *  - locked: HeldShardLocked (never a plaintext fallback);
 *  - a holder this session did not verify at unlock: HeldShardHolderNotOpen (a row sealed under a key that does not open the holder could never open for them).
 * The write carries the session snapshot it was sealed under, so a lock or a re-key between the seal and the write refuses it.
 */
export async function storeHeldShard(
  holderFingerprint: string,
  held: Omit<HeldShardRecord, 'id' | 'holder_fingerprint' | 'received_at'>,
): Promise<HeldShardRecord> {
  if (!_sessionKey) throw new HeldShardLocked();
  if (!_unlockVerifiedOwners.has(holderFingerprint)) throw new HeldShardHolderNotOpen(_unlockVerifiedOwners.size > 0);
  const snap = sealSnapshot(); // ONE snapshot: it seals the row and fixes the epoch the write compares
  const record: HeldShardRecord = {
    owner_fingerprint: held.owner_fingerprint,
    owner_name: held.owner_name,
    shard: held.shard,
    threshold: held.threshold,
    total: held.total,
    id: crypto.randomUUID(),
    holder_fingerprint: holderFingerprint,
    received_at: new Date().toISOString(),
  };
  await txPut('held_shards', await sealHeldShard(record, snap), { snap });
  return record;
}

/**
 * The pieces I hold for others, opened. A row that does not open (locked, another passphrase, moved to another id or holder, an unknown version or shape) is
 * SKIPPED and COUNTED in `unreadable`, never deleted and never taken for absent.
 */
export async function readHeldShards(holderFingerprint: string): Promise<{ held: HeldShardRecord[]; unreadable: number }> {
  const rows = await txGetByIndex<Record<string, unknown>>('held_shards', 'holder', holderFingerprint);
  const held: HeldShardRecord[] = [];
  let unreadable = 0;
  const key = _sessionKey;
  for (const row of rows) {
    if (!key || typeof row?.id !== 'string' || typeof row.iv !== 'string' || typeof row.ciphertext !== 'string') { unreadable += 1; continue; }
    try {
      const c = await decryptHeldShardRecord<HeldShardContents>(key, row.id, holderFingerprint, row as { iv: string; ciphertext: string; enc_version?: number });
      held.push({ id: row.id, holder_fingerprint: holderFingerprint, owner_fingerprint: c.owner_fingerprint, owner_name: c.owner_name, shard: c.shard, threshold: c.threshold, total: c.total, received_at: c.received_at });
    } catch {
      unreadable += 1;
    }
  }
  return { held, unreadable };
}

/** List the pieces I hold for others (the ones this session opens). No caller today; kept correct for a future hand-back path. */
export async function getHeldShards(holderFingerprint: string): Promise<HeldShardRecord[]> {
  return (await readHeldShards(holderFingerprint)).held;
}

/**
 * Seal one verified holder's legacy plaintext pieces, all in ONE transaction: each plaintext row is REPLACED by its sealed row under the same id (never dropped),
 * and only if every one of them, and the key epoch, is still exactly as read. A lost compare writes nothing and is tried again at the next unlock.
 * Returns how many rows it sealed, and how many rows of this holder it left as they were (not the strict legacy shape and not sealed by this session).
 */
async function healHeldShardsForHolder(holderFingerprint: string): Promise<{ sealed: number; left: number }> {
  const rows = await txGetByIndex<Record<string, unknown>>('held_shards', 'holder', holderFingerprint);
  const legacy: HeldShardRecord[] = [];
  for (const r of rows) if (isLegacyHeldShard(r)) legacy.push(r);
  const isSealedShape = (r: Record<string, unknown>) => r?.enc_version === HELD_SHARD_ENC_VERSION && typeof r.iv === 'string' && typeof r.ciphertext === 'string';
  const left = rows.filter((r) => !isLegacyHeldShard(r) && !isSealedShape(r)).length;
  if (legacy.length === 0) return { sealed: 0, left };
  const snap = sealSnapshot();
  const puts: TxOp[] = [];
  for (const r of legacy) puts.push({ store: 'held_shards', value: await sealHeldShard(r, snap) });
  const expects: Expect[] = legacy.map((r) => ({ store: 'held_shards', key: r.id, expected: r as unknown as StoredRow }));
  const ok = await sealedCommit(await openDB(), [...expects, epochExpectOf(snap)], puts);
  return { sealed: ok ? legacy.length : 0, left };
}

/** At unlock: heal each VERIFIED holder's legacy plaintext pieces. A holder this session did not verify keeps its rows until it unlocks. Best-effort: never throws into unlock. */
async function healHeldShardsOnUnlock(): Promise<void> {
  if (!_sessionKey) return; // guard; never called locked
  let identities: IdentityRecord[];
  try {
    identities = await listIdentities();
  } catch {
    return;
  }
  for (const idRec of identities) {
    const fp = idRec.fingerprint;
    if (!_unlockVerifiedOwners.has(fp)) continue;
    try {
      const { sealed, left } = await healHeldShardsForHolder(fp);
      if (sealed > 0) console.info(`[held-shards] sealed ${sealed} legacy piece(s) at rest`);
      if (left > 0) console.info(`[held-shards] ${left} held row(s) of an unknown shape left as they were`);
    } catch (e) {
      console.warn('[held-shards] heal skipped (tried again at the next unlock)', (e as { name?: unknown })?.name); // the class name only: never the message
    }
  }
}

// ── Contact operations ───────────────────────────────────────────

// ── Contact book-integrity manifest (enc-b B4) ───────────────────
// A per-owner HMAC over {(id, version)…, count} (contact-crypto.serializeManifest) catches book-level
// tampering that per-record AES-GCM tags miss: delete, truncation, rollback, insert/reorder. Stored as
// a keyed record in `settings` under `contact_manifest:${owner}`, written in the SAME tx as every
// contact mutation (add/update/remove) via the compare-and-commit (sealedCommit), so the record and its manifest never diverge
// across a crash. The manifest subkey is per-identity (deriveContactCryptoKeys) and never leaves memory.
// `version` lives INSIDE the encrypted contact body, so entries are gathered by decrypting the owner's
// book (getAllContacts) BEFORE the write tx — never mid-tx (an await inside an IndexedDB transaction auto-commits it).
function contactManifestSettingKey(ownerFingerprint: string): string {
  return `contact_manifest:${ownerFingerprint}`;
}

function toManifestEntry(c: ContactRecord): ManifestEntry {
  return { id: c.id, version: typeof c.version === 'number' ? c.version : 0 };
}

/**
 * Build the settings-store write op carrying the book manifest for `ownerFingerprint` over the given
 * POST-mutation entries. Async (HMAC) — call BEFORE opening the write tx, then hand the returned op to
 * sealedCommit alongside the record put/delete. Fail-closed: needs the unlocked manifest subkey.
 */
async function buildContactManifestOp(ownerFingerprint: string, entries: ManifestEntry[]): Promise<TxOp> {
  if (!_contactKeys) {
    throw new Error('Session locked — cannot compute contact manifest (enc-b fail-closed)');
  }
  const mac = await computeManifestMAC(_contactKeys.manifestKey, entries, entries.length);
  return { store: 'settings', value: { key: contactManifestSettingKey(ownerFingerprint), value: mac } };
}

// A stored contact has its own key fields. Only projected edges use peer aliases.
// Only the separate owner-sealed list can supply did and current_fp.
// metadata.sample_fingerprint stood in for a number on demo contacts that are gone; nothing writes it any more.
const EXCLUDED_CONTACT_FIELDS = [
  'first', 'firstKeys', 'identity_first', 'identity_first_sig', 'identity_first_hash',
  'did', 'current_fp', 'proven_identities', 'peer_fingerprint', 'peer_public_key', 'peer_pq_kem_public_key', 'peer_pq_sig_public_key',
] as const;

// Every contact row passes here, written or read, so what a screen draws as text (name, email, groups, notes, details) is text, also in a row stored earlier.
function withoutForeignIdentityFields<T extends object>(given: T): T {
  const row = withTextFields(given);
  const held = (row as { metadata?: unknown }).metadata;
  const standIn = !!held && typeof held === 'object' && 'sample_fingerprint' in held;
  if (!standIn && !EXCLUDED_CONTACT_FIELDS.some(field => field in row)) return row;
  const clean: T & Partial<Record<typeof EXCLUDED_CONTACT_FIELDS[number] | 'metadata', unknown>> = { ...row };
  for (const field of EXCLUDED_CONTACT_FIELDS) delete clean[field];
  if (standIn) {
    const metadata: Record<string, unknown> = { ...held };
    delete metadata.sample_fingerprint;
    clean.metadata = metadata as typeof clean.metadata;
  }
  return clean;
}

/**
 * Encrypt a logical ContactRecord into its at-rest envelope (fail-closed — throws if locked).
 * Envelope = { id, owner_fingerprint (plaintext: keyPath / 'owner' index / AAD), fingerprint = the
 * BLINDED index HMAC(indexKey, realFp) [omitted when keyless — skips the UNIQUE index],
 * enc_version/iv/ciphertext = AES-GCM(body, AAD id+owner) }. The body is the full record minus the
 * plaintext envelope keys; the real fingerprint stays inside the ciphertext.
 */
async function buildStoredContact(record: ContactRecord, snap: SessionSnapshot): Promise<{ row: Record<string, unknown>; expects: Expect[] }> {
  if (!_sessionKey || !_contactKeys) {
    throw new Error('Session locked — refusing to store a contact unencrypted (enc-b fail-closed)');
  }
  // The caller's snapshot (taken BEFORE its manifest MAC was built) seals this row, and its epoch joins the compare set returned below.
  const { id, owner_fingerprint, ...body } = withoutForeignIdentityFields(record);
  const payload = await encryptContactRecord(snap.key, id, owner_fingerprint, body);
  const stored: Record<string, unknown> = { id, owner_fingerprint, ...payload };
  // S15: the index is computed under the owner's key AS THE MARKER SAYS NOW, and the marker row read joins the caller's compare set, so a
  // write computed under the old key is never committed after the owner's migration landed (it runs again, under the new key).
  const ik = await indexKeyFor(owner_fingerprint);
  const rawFp = (record.fingerprint || '').trim();
  if (rawFp) stored.fingerprint = await blindFingerprint(ik.key, rawFp);
  return { row: stored, expects: [indexMarkerExpect(owner_fingerprint, ik.marker), epochExpectOf(snap)] };
}

/** The row for one operation that has no manifest of its own to build first (the CAS, the unlock heal): one snapshot, taken here, for the seal and for the commit that follows. */
function buildStoredContactNow(record: ContactRecord): Promise<{ row: Record<string, unknown>; expects: Expect[] }> {
  return buildStoredContact(record, sealSnapshot());
}

/**
 * addContact REFUSED this row on purpose (its fingerprint does not bind to its key, or it would land trusted without a verification). Typed so a caller can
 * tell a row that was refused from a write that FAILED: only the first is a row to skip and count.
 */
export class ContactRefused extends Error {
  readonly code = 'contact-refused' as const;
  constructor(public readonly reason: 'binding' | 'verify-before-trust' | 'owner-stamp' | 'hand-not-linked' | IdentityCollision, message: string, public readonly heldId?: string) { super(message); this.name = 'ContactRefused'; }
}

/** The hand-add found the person already in the book: nothing was added and nothing about them was changed (the dialog's switch never reaches an existing row). `existing` is the row found. */
export class ContactAlreadyHere extends Error {
  readonly code = 'already-here' as const;
  constructor(public readonly existing: ContactRecord) { super('hand-add: the person is already a contact; nothing was added or changed'); this.name = 'ContactAlreadyHere'; }
}

export async function addContact(ownerFingerprint: string, contact: Omit<ContactRecord, 'id' | 'added_at' | 'owner_fingerprint'>): Promise<ContactRecord> {
  return addContactChecked(ownerFingerprint, contact, false);
}

/** For a screen that may write to an entry which is there already, instead of adding one (a card of somebody in the contacts): refused like the add itself when the block list or a blocked entry names them.
 *  Asked before anything is written. A list that can't be asked stops nobody who is here already, and a new person is asked about again inside the add's own commit.
 *  Who it is comes from the card's KEYS, never from the id as it is written there: the look-up accepts spellings that no block list knows. Keys that give no id are refused, not passed over. */
export async function refuseIfBlocked(ownerFingerprint: string, card: Parameters<typeof idFromKeys>[0]): Promise<void> {
  const person = await idFromKeys(card);
  if (person === null) throw new ContactRefused('binding', 'the card\'s keys give no id; nothing was asked and nothing was written');
  if ((await blockStanding(ownerFingerprint, person)).kind === 'on-list') throw new AddBlockedError('on-list', person);
}

/**
 * The hand-add dialog's add. A person added by hand starts PRIVATE and unanswered ('pending'), whatever the owner's default says, exactly as a file's contacts do: the dialog shows no
 * switch and hands nothing, so the start rule never runs for them and no default is read. The road is marked 'hand'. A person who is already a contact (found at the commit, including
 * one another tab added first) refuses as ContactAlreadyHere: the add leaves their row exactly as it is. Somebody on the owner's block list, or with a blocked entry, is refused as AddBlockedError until the owner
 * unblocks them; so is a new person the list can't be asked about who was blocked or removed on this device before. When the list can't be asked and nothing says so, they are added and `unasked` hears why.
 */
export async function addContactByHand(ownerFingerprint: string, contact: Omit<ContactRecord, 'id' | 'added_at' | 'owner_fingerprint'>, unasked?: (why: 'cannot-tell' | 'no-list') => void, document?: FirstDocument): Promise<ContactRecord> {
  let here = false;
  let last = null as BlockStanding | null;
  const record = await addContactChecked(ownerFingerprint, { ...contact, metadata: withKnowOrigin(withStartChoice(contact.metadata, 'pending'), 'hand') as ContactRecord['metadata'] }, false, undefined, undefined, undefined, () => { here = true; }, async (person) => (last = await blockStanding(ownerFingerprint, person)), document);
  if (here) throw new ContactAlreadyHere(record);
  if (last?.kind === 'cannot-tell') unasked?.(last.noList ? 'no-list' : 'cannot-tell');
  return record;
}

/**
 * The add for somebody who arrives in a FILE (a contacts file, a book import, a phone book, a plaintext restore). A file never supplies the owner's answer and is never started from the default:
 * whatever it carries for know_choice is replaced by 'pending' (private everywhere, not an answer, and not "from before the setting"), even when the default is ON. Every other key, including a
 * legacy private mark the file carries, is kept. (a file-borne contact is never SHOWN and never saved without a value; whether it should follow the default later is the owner's to be asked.)
 */
export async function addContactFromFile(ownerFingerprint: string, contact: Omit<ContactRecord, 'id' | 'added_at' | 'owner_fingerprint'>): Promise<ContactRecord> {
  return addContactChecked(ownerFingerprint, { ...contact, metadata: withKnowOrigin(withStartChoice(contact.metadata, 'pending'), 'file') as ContactRecord['metadata'] }, false);
}

/** How many go into one commit: enough that the book is read a few times and not once per person, few enough that a tab stays responsive. */
export const KEYLESS_GROUP = 250;

/**
 * addContactFromFile for many people WITHOUT keys (a phone's address book), in groups of KEYLESS_GROUP: one read of the book, one manifest and one commit per group. A person with no key has no
 * fingerprint, so nobody can be "here already", no block list names them and no index holds them; every gate that does apply is asked of each one, by the same functions as the single add.
 * A group is written whole or not at all, and the groups before it stay. Anybody who carries a key or a fingerprint is refused here: those go one by one through addContactFromFile.
 * `done` is called after each group with how many are written so far.
 */
export async function addKeylessContactsFromFile(ownerFingerprint: string, contacts: ReadonlyArray<Omit<ContactRecord, 'id' | 'added_at' | 'owner_fingerprint'>>, done?: (written: number) => void): Promise<number> {
  assertUnlockedForContactWrite('addContact');
  const records = contacts.map((contact): ContactRecord => {
    if ((contact.public_key || '').trim() || (contact.fingerprint || '').trim()) throw new Error('addKeylessContactsFromFile: a contact with a key goes through addContactFromFile');
    if (carriesOwnerStamp(contact)) throw new ContactRefused('owner-stamp', 'owner-stamp: refusing to store a contact that carries a verification; only the owner\'s own Verify tap writes one');
    const record: ContactRecord = {
      ...withoutForeignIdentityFields(contact),
      id: crypto.randomUUID(),
      owner_fingerprint: ownerFingerprint,
      added_at: new Date().toISOString(),
      metadata: withAddOrigin(withKnowOrigin(withStartChoice(contact.metadata, 'pending'), 'file')) as ContactRecord['metadata'],
    } as unknown as ContactRecord;
    delete (record as { fingerprint?: string }).fingerprint;
    delete (record as { public_key?: string }).public_key;
    if (trustGrantRefused(false, claimsTrust(record), record as Parameters<typeof trustGrantRefused>[2])) {
      throw new ContactRefused('verify-before-trust', 'verify-before-trust: refusing to create a trusted contact without owner verification (in-person / other-channel). [pt5 survivor-safety gate]');
    }
    return record;
  });
  if (records.length === 0) return 0;
  const manifestKey = contactManifestSettingKey(ownerFingerprint);
  await healBeforeWrite(ownerFingerprint);
  for (let from = 0; from < records.length; from += KEYLESS_GROUP) {
    const group = records.slice(from, from + KEYLESS_GROUP);
    await casRetry(group[0].id, async () => {
      const snap = sealSnapshot(); // FIRST in the attempt, as in the single add
      const manifestBefore = await txGet<Record<string, unknown>>('settings', manifestKey);
      const manifest = await buildContactManifestOp(ownerFingerprint, [...(await storedEntries(ownerFingerprint)), ...group.map(toManifestEntry)]);
      const stored = await Promise.all(group.map((record) => buildStoredContact(record, snap)));
      return sealedCommit(
        await openDB(),
        [...group.map((record) => ({ store: 'contacts', key: record.id, expected: null }) as Expect), { store: 'settings', key: manifestKey, expected: manifestBefore }, ...stored[0].expects],
        [...stored.map((s) => ({ store: 'contacts', value: s.row }) as TxOp), manifest],
      );
    });
    done?.(from + group.length);
  }
  return records.length;
}

/**
 * The ONE add that keeps a stamp the record carries: the owner's own sealed-vault restore, after it proved the identity's secret keys. A stamp
 * rides a vault by design. Every other caller of addContact that hands a stamp is refused (a stamp is written only by the owner's Verify tap).
 * The ratchet test counts the callers of this name: exactly one, inside restoreFromVault.
 * Nobody is left out because of a mark: see the trust step in addContactChecked. `backAsKnown` is called when THIS restore stored somebody as known whom the backup
 * called trusted; never for somebody who was already on the device (the device's own entry wins, and the backup says nothing about it). `blockTightened` is called when somebody
 * who was here and open is blocked now, because the backup says so (withBlockOfBackup).
 */
export async function addContactFromProvenRestore(ownerFingerprint: string, contact: Omit<ContactRecord, 'id' | 'added_at' | 'owner_fingerprint'>, backAsKnown?: () => void, blockTightened?: () => void): Promise<ContactRecord> {
  return addContactChecked(ownerFingerprint, contact, true, backAsKnown, blockTightened);
}

/**
 * Somebody who is in the book already keeps their entry. But if the owner's OWN backup says blocked, so does that entry from now on: a backup can hold one person twice, and a Block
 * must not get lost with the second one. It only ever tightens. Null = the entry was removed in between, so there is nobody to block: look again.
 * Not for the general add: a Block in somebody else's file must never reach a contact the owner already has.
 */
async function withBlockOfBackup(ownerFingerprint: string, here: ContactRecord, fromBackup: ContactRecord): Promise<ContactRecord | null> {
  if (admitContact(fromBackup) || !admitContact(here)) return here;
  try {
    let setsWrote = false; // M4: a Block from the owner's backup takes the person's set in the same commit, like a tapped one
    let counted = false; // its own flag: a person with none of the records still moved the viewer counter
    await updateContactIfWithin(here.id, (fresh) => blockPatch(fresh, true), async (snap) => {
      const sets = await personSetsLeaveRows(ownerFingerprint, (await idOfEntry(here)) ?? here.fingerprint, undefined, snap);
      setsWrote = sets.took;
      counted = sets.counted;
      return sets;
    });
    if (setsWrote) fireTrustEvidenceChange(ownerFingerprint);
    if (counted) clearKnowViewerGoneSoon(ownerFingerprint);
  } catch (e) {
    if (await getContact(here.id, ownerFingerprint)) throw e;
    return null;
  }
  return getContact(here.id, ownerFingerprint);
}

/**
 * Rows a caller writes in the SAME transaction as a contact write: each `expects` row must still be what the caller read, or nothing at all is written.
 * `ops` must NOT write to the 'contacts' store: addContactChecked reads any ConstraintError as "a concurrent add of the same person won" (the unique fingerprint index), so a
 * contacts write here could be mistaken for that race and dropped. Today the one caller writes 'settings' only.
 */
export type ContactWriteExtra = { expects: Expect[]; ops: TxOp[] };

/**
 * addContact, plus `extra` rows committed in the same transaction as the new contact and its manifest. `extra` runs once per attempt, after every gate on the record has
 * passed, and is handed the record as it will be stored (its fingerprint is the key-bound one). `created` is false when a concurrent add of the same person won: that
 * record is returned and `extra` was NOT written.
 */
export interface AddContactWithinOptions {
  /** The Admit's per-attempt document source. Its Gate row bytes are read inside the attempt that uses them. */
  document?: AdmitDocumentSource;
  /** The SAME block-list answer the Admit is judged by. Never a second question of the document's own. */
  askBlockList?: (person: string) => Promise<BlockStanding>;
}

export async function addContactWithin(
  ownerFingerprint: string,
  contact: Omit<ContactRecord, 'id' | 'added_at' | 'owner_fingerprint'>,
  extra: (record: ContactRecord, snap: SessionSnapshot) => Promise<ContactWriteExtra>,
  options?: AddContactWithinOptions,
): Promise<{ record: ContactRecord; created: boolean; identity?: AdmitIdentityOutcome }> {
  let newId: string | null = null;
  let identity: AdmitIdentityOutcome | undefined;
  const source: AdmitDocumentSource | undefined = options?.document ? {
    read: (person: string, snap: SessionSnapshot) => {
      identity = undefined; // a retried attempt must never inherit the outcome of one whose pin lost
      return options.document!.read(person, snap);
    },
    decided: (outcome: AdmitIdentityOutcome) => { identity = outcome; options.document!.decided?.(outcome); },
  } : undefined;
  const record = await addContactChecked(ownerFingerprint, contact, false, undefined, undefined, (r, snap) => { newId = r.id; return extra(r, snap); }, undefined, options?.askBlockList, undefined, source);
  return { record, created: record.id === newId, ...(source && identity ? { identity } : {}) };
}

/**
 * The saved Gate switch of one person, by every spelling the add knows (the id the keys give and the card's own), as the rows that remove it. The record is read here and pinned, so a write to it between
 * the read and the commit makes the attempt run again. A record that will not open is left exactly as it is; nobody else's entry (old or not) and the loss mark are touched.
 */
async function forgetGateEntry(ownerFp: string, keys: ReadonlyArray<string | null | undefined>, snap?: SessionSnapshot): Promise<ContactWriteExtra> {
  const ids = keys.filter((k): k is string => typeof k === 'string' && k !== '');
  if (ids.length === 0) return { expects: [], ops: [] };
  const rec = await readPendingVisibilityRecord(ownerFp);
  const expects: Expect[] = [{ store: 'settings', key: pendingVisibilitySettingKey(ownerFp), expected: rec.row }];
  if (rec.state !== 'ok' || !ids.some((k) => k in rec.map)) return { expects, ops: [] };
  const kept: PendingVisibilityMap = Object.assign(Object.create(null) as PendingVisibilityMap, rec.map);
  for (const k of ids) delete kept[k];
  return { expects, ops: [await pendingVisibilityPutOp(ownerFp, kept, rec.lostAt, snap)] };
}

/** Does a record about to be ADDED call the person trusted, in any of the three spellings? Both adds ask this, and both refuse it without the owner's own verification. */
function claimsTrust(record: ContactRecord): boolean {
  return record.trust_level === 'trusted' || record.trust_level === 'verified' || (record as { trusted?: boolean }).trusted === true;
}

type NewContact = Omit<ContactRecord, 'id' | 'added_at' | 'owner_fingerprint'>;

/**
 * The first half of what an add decides about the record ALONE, without the book: a stamp only from the owner's own restore, keys that fit the fingerprint, whose keys they are, and the record as
 * it would be filed. Both adds ask it (addContactChecked and addPlainFromProvenRestore), so nothing can be allowed on one road and refused on the other. A refusal throws.
 */
async function draftOfAdd(ownerFingerprint: string, contact: NewContact, keepStamp: boolean, document?: FirstDocument) {
  // An in-app caller that hands a stamp is a programming fault, refused loudly (hostile input is dropped by its intake before it gets here).
  if (!keepStamp && carriesOwnerStamp(contact)) {
    throw new ContactRefused('owner-stamp', 'owner-stamp: refusing to store a contact that carries a verification; only the owner\'s own Verify tap writes one');
  }
  // Invariant-1: a fingerprint exists only with a bound key.
  // Keyless rows MUST NOT carry a fingerprint (even a placeholder).
  const pk = (contact.public_key || '').trim();
  if (!pk) {
    contact = { ...contact, fingerprint: '', public_key: '' };
  } else if (!(await fingerprintMatchesKey(contact.fingerprint, pk, {
    kem_public_key: contact.pq_kem_public_key,
    sig_public_key: contact.pq_sig_public_key,
  }))) {
    // C2 / Invariant-1: fail-closed when a key is present —
    // refuse mismatched attacker-key + victim-fingerprint pairs.
    throw new ContactRefused('binding', 'fingerprint↔key binding failed — refusing to store a contact whose fingerprint does not match its public key');
  }
  // The person these keys belong to: what the add asks the book for, whatever spelling it came with.
  const person = pk ? await idFromKeys(contact) : null;
  const checked = document && checkedIdentity(document);
  // readFirstKeys binds the signed key bytes to this same four-key digest.
  const entry = checked && !('refused' in checked) && checked.current_fp === person ? checked : undefined;
  if (entry) contact = { ...contact, fingerprint: entry.current_fp };
  const record: ContactRecord = {
    ...withoutForeignIdentityFields(contact),
    id: crypto.randomUUID(),
    owner_fingerprint: ownerFingerprint,
    added_at: new Date().toISOString(),
  };
  // A NEW person is filed under the id their KEYS give, never under the spelling they came with (`contact.fingerprint` keeps that one for the questions below that ask by spelling).
  // The owner's own restore puts a row back as it was: the Verify stamp names the spelling the row had, and under another one it would no longer count.
  if (person && !keepStamp) record.fingerprint = person;
  // Keyless/gray contacts (vCard import) have no fingerprint. buildStoredContact omits the (blinded)
  // fingerprint field for keyless records → they skip the UNIQUE index (IndexedDB skips ABSENT keys),
  // so multiple grays coexist. Normalize the logical record the same way (absent fp/pk = keyless).
  if (!record.fingerprint) delete (record as { fingerprint?: string }).fingerprint;
  if (!(record.public_key || '').trim()) delete (record as { public_key?: string }).public_key;
  return { contact, person, entry, record };
}

/** The second half: trust, the Block it carries, and whether it may be shown. `asStored` = the record with what the add itself writes into it. `weakened` = back as known although the backup said trusted. */
async function judgeAdd(ownerFingerprint: string, record: ContactRecord, keepStamp: boolean, asStored: (r: ContactRecord) => ContactRecord): Promise<{ record: ContactRecord; weakened: boolean }> {
  // pt5 verify-before-trust (SINK gate, CREATE path — mirrors updateContact's promotion gate): never
  // CREATE a contact already-trusted without a real owner-verification, so no path (add OR update)
  // reaches trusted-unverified. Normal adds are unverified → unaffected; a verified add (e.g. in-person
  // sample) passes. Fail-closed.
  // The ONE softer road is the owner's own proven backup (keepStamp): it puts back what the owner had, so nobody is left out because of a mark. A block in it means what the
  // app's own Block means (no trust, not open to them). Trust whose mark is from before marks named a key comes back with that mark untouched; trust with no mark, or with
  // one for another key, comes back as known, and the caller is told.
  let weakened = false;
  const carriedBlock = record as { blocked?: unknown; metadata?: { blocked?: unknown } };
  if (keepStamp && (carriedBlock.blocked === true || carriedBlock.metadata?.blocked === true)) record = { ...record, ...blockPatch(record, true) };
  const addTrusted = claimsTrust(record);
  if (trustGrantRefused(false, addTrusted, record as Parameters<typeof trustGrantRefused>[2])) {
    if (!keepStamp) {
      throw new ContactRefused('verify-before-trust', 'verify-before-trust: refusing to create a trusted contact without owner verification (in-person / other-channel). [pt5 survivor-safety gate]');
    }
    if (!oldMarkStandsInOwnBackup(record as Parameters<typeof oldMarkStandsInOwnBackup>[0])) { record = stripOwnerMadeState(record).clean; weakened = true; }
  }
  // Whoever comes back without trust comes back not open to them, at once: the same rule the unlock sweep applies, so there is no gap until the next unlock.
  if (keepStamp) record = { ...record, ...clearOpenVisibilityIfUntrusted(record) };
  // A person added straight to the book (by hand or from a card) stays private until the two phones are LINKED. A new row that would land shown is refused;
  // the owner's own proven backup is never refused (nobody is lost to a restore): it puts the person back private instead.
  if (readKnowOrigin(asStored(record).metadata) === 'hand' && readVisibility(asStored(record).metadata) === 'visible' && !(await isLinked(ownerFingerprint, record.fingerprint))) {
    if (!keepStamp) throw new ContactRefused('hand-not-linked', 'hand-not-linked: refusing to show a contact added by hand before your phones are linked');
    record = { ...record, metadata: applyVisibility(record.metadata, false) as ContactRecord['metadata'] };
  }
  return { record, weakened };
}

/** One entry of the owner's own backup as it goes into the book, decided from the owner's list of proven identities as it was read for THIS attempt. */
async function restoredAs(ownerFingerprint: string, draft: Awaited<ReturnType<typeof draftOfAdd>>, identities: Awaited<ReturnType<typeof identityMap>>): Promise<{ record: ContactRecord; weakened: boolean }> {
  const held = draft.person && identities.get(draft.person);
  const record = draft.person && held ? { ...draft.record, did: held.did, current_fp: held.current_fp, ...carryStamp(draft.record, draft.person) } : draft.record;
  return judgeAdd(ownerFingerprint, record, true, (r) => r);
}

async function addContactChecked(ownerFingerprint: string, contact: Omit<ContactRecord, 'id' | 'added_at' | 'owner_fingerprint'>, keepStamp: boolean, backAsKnown?: () => void, blockTightened?: () => void, extra?: (record: ContactRecord, snap: SessionSnapshot) => Promise<ContactWriteExtra>, foundHere?: () => void, askBlockList?: (person: string) => Promise<BlockStanding>, document?: FirstDocument, admitDocument?: AdmitDocumentSource): Promise<ContactRecord> {
  // enc-b fail-closed: never persist a contact unencrypted. Every add-path must be
  // post-unlock; if locked, refuse (do NOT fall back to plaintext — that was the Blocker-C mistake).
  if (!_sessionKey || !_contactKeys) {
    throw new Error('Session locked — addContact refuses to store plaintext (enc-b fail-closed)');
  }
  // Everything that can be said about the record alone is decided in draftOfAdd and judgeAdd, the same two the group add asks.
  const draft = await draftOfAdd(ownerFingerprint, contact, keepStamp, document);
  const { person, entry } = draft;
  contact = draft.contact;
  let already: ContactRecord | null = null;
  // START RULE: a NEW contact is never saved without a know_choice. Only a record that carries none and does not come from the owner's own restore is stamped; the value is copied from the sealed
  // global default READ INSIDE each commit attempt and compared there, so a default picked in between makes the attempt run again. A person who is here already (`already`) is never touched.
  const stampStart = !keepStamp && readKnowChoice(contact.metadata) === 'unasked';
  let startChoice: KnowChoice = 'private';
  let tightened = false; // the backup's Block reached an entry that was open
  let record = draft.record;
  let weakened = false;
  // The road is written in the same commit as the contact: 'owner' for every add the app makes itself, 'file' for the file road (marked before it gets here). The owner's own restore passes what it holds through.
  const sealed = (r: ContactRecord): ContactRecord => {
    let metadata: unknown = r.metadata;
    if (stampStart) metadata = withStartChoice(metadata, startChoice);
    if (!keepStamp) metadata = withAddOrigin(metadata);
    return metadata === r.metadata ? r : { ...r, metadata: metadata as ContactRecord['metadata'] };
  };
  if (!keepStamp) ({ record } = await judgeAdd(ownerFingerprint, record, false, sealed));
  // enc-b B4: recompute the book manifest over the POST-insert set (existing owner contacts + this new
  // record) and write it in the SAME tx as the record. Decrypt-all + MAC happen BEFORE the tx (the
  // auto-commit footgun). A ConstraintError aborts BOTH puts → the book and manifest stay consistent.
  // The manifest is built from a read of the whole book, so it is compared at commit time like an update's: it is read BEFORE the book, and the
  // write goes through only if it is still what was read (and the new id is still absent); otherwise the book is read again (up to the cap).
  const manifestKey = contactManifestSettingKey(ownerFingerprint);
  await healBeforeWrite(ownerFingerprint);
  try {
    await casRetry(record.id, async () => {
      const snap = sealSnapshot(); // FIRST in the attempt: the manifest MAC, the row seal and the commit are all judged by this one snapshot
      const identityPins: Expect[] = [];
      if (keepStamp) {
        // Decide afresh on a retry. The commit compares the list that justified this stamp.
        ({ record, weakened } = await restoredAs(ownerFingerprint, draft, person ? await identityMap(ownerFingerprint, identityPins) : new Map()));
      }
      const manifestBefore = await txGet<Record<string, unknown>>('settings', manifestKey);
      // The hand road asks the owner's block list, in every attempt, and what it read is pinned below. A Block is said before "already here"; a doubt only stops somebody who would be NEW.
      const standing = person && askBlockList ? await askBlockList(person) : null;
      const admitRead = person && admitDocument ? await admitDocument.read(person, snap) : null;
      const admitChecked = admitRead?.document ? checkedIdentity(admitRead.document) : undefined;
      const admitEntry = admitChecked && !('refused' in admitChecked) && admitChecked.current_fp === person ? admitChecked : undefined;
      if (admitRead) identityPins.push({ store: 'settings', key: admitRead.gateRow.key, expected: admitRead.gateRow.row });
      if (person && standing?.kind === 'on-list') throw new AddBlockedError('on-list', person);
      if (person) {
        // Is the person here already? Asked in every attempt, so an add that lost to another tab's add of the same person finds them. A row with unreadable keys is not "here already":
        // the keys get a row of their own, blocked if that one is.
        const { people } = await peopleOf(ownerFingerprint, await rowsInUse(ownerFingerprint, await txGetByIndex<Record<string, unknown>>('contacts', 'owner', ownerFingerprint)));
        const here = beforeAdd(people, person, spellingOf(contact.fingerprint));
        const found = here.existing ? await getContactByFingerprint(ownerFingerprint, person) : null;
        if (found) { already = keepStamp ? await withBlockOfBackup(ownerFingerprint, found, record) : found; tightened = already !== null && already !== found; return already !== null; } // null: gone in between, look again
        if (here.blocked) record = { ...record, ...blockPatch(record, true) };
      }
      if (person && standing?.kind === 'cannot-tell' && standing.latch !== 'none') throw new AddBlockedError(standing.noList ? 'no-list' : 'cannot-tell', person);
      const startExpects: Expect[] = [];
      if (stampStart) {
        const d = await readVisibilityDefaultWithRow(ownerFingerprint);
        startExpects.push({ store: 'settings', key: visibilityDefaultSettingKey(ownerFingerprint), expected: d.row });
        // The default alone decides. The saved Gate switches are the Gate screen's own state and are NOT read here: a person who is added by any other road starts at the default.
        startChoice = startKnowChoice(d.read);
      }
      // Whoever is added by any road but the owner's own restore (and but the Gate's Admit, which cleans up its own rows through `extra`) leaves no saved Gate switch behind: it is read, pinned and removed in THIS attempt's commit.
      const forgotten: ContactWriteExtra = !keepStamp && !extra ? await forgetGateEntry(ownerFingerprint, [person, contact.fingerprint], snap) : { expects: [], ops: [] };
      const bookPins: Expect[] = [];
      // Only the document decision needs to retain the opened rows and compare their seals.
      const book = (entry || admitEntry) ? await getAllContacts(ownerFingerprint, bookPins, 'stored') : null;
      const priorEntries = book ? book.map(toManifestEntry) : await storedEntries(ownerFingerprint);
      const postAddEntries = [
        ...priorEntries,
        { id: record.id, version: typeof record.version === 'number' ? record.version : 0 },
      ];
      const addManifestOp = await buildContactManifestOp(ownerFingerprint, postAddEntries);
      // A row that is not used must not stop the person from being added again: one that sits on their index slot or carries their fingerprint is deleted in this commit.
      // If it says "blocked" under their name, the new contact starts blocked: that can only tighten, and Unblock is the way out.
      let stored = await buildStoredContact(sealed(record), snap); // per attempt: the index follows the owner's marker as read for THIS attempt (S15)
      const held = await txGetByIndex<Record<string, unknown>>('contacts', 'owner', ownerFingerprint);
      const plain = held.filter((r) => !openedWithKey(r));
      const unused = plain.length > 0 && record.fingerprint && (await bookWasEverSealed(ownerFingerprint, held)) ? plain : [];
      // Named = it carries their id or the spelling they came with, or its keys give their id.
      const named: typeof unused = [];
      for (const r of unused) if ([person, spellingOf(contact.fingerprint)].includes(spellingOf(r.fingerprint)) || (await idFromKeys(r)) === person) named.push(r);
      const gone = unused.filter((r) => named.includes(r) || r.fingerprint === stored.row.fingerprint);
      if (named.some((r) => r.blocked === true || (r.metadata as { blocked?: unknown } | undefined)?.blocked === true)) {
        record = { ...record, ...blockPatch(record, true) };
        stored = await buildStoredContact(sealed(record), snap);
      }
      const index = await freeIndexFor(ownerFingerprint, stored.row, record, new Set(gone.map((r) => String(r.id))));
      const x = extra ? await extra(sealed(record), snap) : { expects: [], ops: [] };
      let identityOps: TxOp[] = [];
      const additionEntry = entry ?? admitEntry;
      if (additionEntry && standing && book) {
        identityPins.push(...bookPins);
        const removed = new Set(gone.map(r => String(r.id)));
        const remaining = (await peopleInBook(book, bookPins, null)).filter(p => !removed.has(p.id));
        identityOps = await identityForAdd(record, additionEntry, remaining, standing, identityPins, snap, admitEntry ? admitDocument : undefined);
      }
      return sealedCommit(
        await openDB(),
        [{ store: 'contacts', key: record.id, expected: null }, { store: 'settings', key: manifestKey, expected: manifestBefore }, ...(standing?.pins ?? []), ...startExpects, ...identityPins, ...gone.map((r) => ({ store: 'contacts', key: String(r.id), expected: r as StoredRow }) as Expect), ...index.expects, ...stored.expects, ...x.expects, ...forgotten.expects],
        [...gone.map((r) => ({ store: 'contacts', delete: String(r.id) }) as TxOp), ...index.ops, { store: 'contacts', value: stored.row }, addManifestOp, ...identityOps, ...x.ops, ...forgotten.ops],
      );
    });
  } catch (e) {
    // Idempotent per person (fix at the source, not per-caller): two concurrent add-paths for the same joiner (interval poll vs Galaxy pull-to-refresh; a future websocket live-add) can
    // each find nobody, then both insert. The manifest compare makes the second one look again, and then it finds the first. The UNIQUE index can still catch one that slips in between the
    // look at the index and the commit → ConstraintError. Rather than surface it, return the record that WON the race.
    if (record.fingerprint && (e as { name?: string } | null)?.name === 'ConstraintError') {
      let existing = await getContactByFingerprint(ownerFingerprint, record.fingerprint);
      if (existing && keepStamp) {
        const kept = await withBlockOfBackup(ownerFingerprint, existing, record);
        if (kept && kept !== existing) blockTightened?.();
        existing = kept;
      }
      if (existing) foundHere?.(); // the add that won is somebody else's: this one wrote nothing
      if (existing) return existing;
    }
    throw e; // any other failure (or missing existing) → preserve the fail-closed contract
  }
  if (already) { if (tightened) blockTightened?.(); foundHere?.(); return already; }
  if (weakened) backAsKnown?.(); // only here: the row written above is this restore's own, not one the device already held
  return sealed(record);
}

/** How many entries of a backup are looked at together, for one commit. */
export const KEYED_GROUP = 100;

/**
 * addContactFromProvenRestore for a group of entries at once: one read of the book, one manifest, one commit. It takes only the PLAIN ones and leaves everybody else alone.
 * The answer has one place per entry, in the same order: null = NOT taken and nothing written about them, so the caller hands them to addContactFromProvenRestore, in file order, before the next group.
 * PLAIN = the keys fit the fingerprint (or there are none at all), nobody in the book and no earlier entry of the group is the same person, nothing here blocks them, and their place in the index is free
 * and wanted by no earlier entry of the group. The difficult ones (somebody twice, somebody who is here, a Block to merge, a taken place) keep the road and the code they have.
 * It never throws. Whatever goes wrong (a lock, one record that can't be sealed, a unique place taken in between), the group is not written and all of it is left: one bad entry never takes others with it, and
 * the single add then says what is wrong with whom. So a ConstraintError here never means "somebody else added them", as it does there.
 */
export async function addPlainFromProvenRestore(ownerFingerprint: string, contacts: readonly unknown[]): Promise<Array<{ backAsKnown: boolean } | null>> {
  const nobody = contacts.map(() => null);
  let answers: Array<{ backAsKnown: boolean } | null> = nobody;
  try {
    assertUnlockedForContactWrite('addContact');
    // An entry that is refused for itself writes nothing on any road: it is nobody's double and takes nobody's place.
    const drafts = await Promise.all(contacts.map((contact) => draftOfAdd(ownerFingerprint, contact as NewContact, true).catch(() => null)));
    const manifestKey = contactManifestSettingKey(ownerFingerprint);
    await healBeforeWrite(ownerFingerprint);
    await casRetry('a group of a restore', async () => {
      const snap = sealSnapshot(); // FIRST in the attempt, as in the single add
      const manifestBefore = await txGet<Record<string, unknown>>('settings', manifestKey);
      const held = await txGetByIndex<Record<string, unknown>>('contacts', 'owner', ownerFingerprint);
      if (!held.every(openedWithKey)) return true; // a row that is not used can carry a Block or a place: the single add knows what to do with it
      const { people, closed } = await peopleOf(ownerFingerprint, held);
      if (closed.length > 0) return true;
      const pins: Expect[] = [];
      const identities = drafts.some((d) => d?.person) ? await identityMap(ownerFingerprint, pins) : new Map();
      const index = await indexKeyFor(ownerFingerprint);
      const persons = new Set<string>(), places = new Set<string>();
      const group: Array<{ at: number; record: ContactRecord; weakened: boolean }> = [];
      for (const [at, draft] of drafts.entries()) {
        if (!draft) continue;
        const { person } = draft;
        const spelled = (draft.record.fingerprint || '').trim();
        const place = spelled ? await blindFingerprint(index.key, spelled) : null;
        const second = (person !== null && persons.has(person)) || (place !== null && places.has(place));
        if (person !== null) persons.add(person); // taken or not: whoever comes later in the file comes later
        if (place !== null) places.add(place);
        if (second || (person === null && draft.record.public_key)) continue;
        if (person !== null) {
          const here = beforeAdd(people, person, spellingOf(draft.contact.fingerprint));
          if (here.existing || here.blocked) continue;
        }
        if (place !== null && (await txGetByIndex('contacts', 'fingerprint', place)).length > 0) continue;
        group.push({ at, ...(await restoredAs(ownerFingerprint, draft, identities)) });
      }
      if (group.length === 0) return true;
      const manifest = await buildContactManifestOp(ownerFingerprint, [...(await storedEntries(ownerFingerprint)), ...group.map((g) => toManifestEntry(g.record))]);
      const stored = await Promise.all(group.map((g) => buildStoredContact(g.record, snap)));
      // Every row brings the same two compares (the index marker, the epoch). One that differs is kept beside the first: then the commit fails and the attempt runs again.
      const shared: Expect[] = [indexMarkerExpect(ownerFingerprint, index.marker)];
      for (const e of stored.flatMap((x) => x.expects)) if (!shared.some((h) => h.store === e.store && h.key === e.key && sameStoredRow(h.expected, e.expected))) shared.push(e);
      const done = await sealedCommit(
        await openDB(),
        [...group.map((g) => ({ store: 'contacts', key: g.record.id, expected: null }) as Expect), { store: 'settings', key: manifestKey, expected: manifestBefore }, ...pins, ...shared],
        [...stored.map((x) => ({ store: 'contacts', value: x.row }) as TxOp), manifest],
      );
      if (done) {
        answers = [...nobody];
        for (const g of group) answers[g.at] = { backAsKnown: g.weakened };
      }
      return done;
    });
    return answers;
  } catch (e) {
    console.warn('[restore] a group was not written; its people are added one by one:', (e as Error)?.message);
    return nobody;
  }
}

/**
 * An update to a contact: a patch, or a SYNCHRONOUS function from the record updateContact holds NOW to a patch.
 * The function form is for any write that builds a value from a nested field (metadata, tags, a history list): it runs on the record read
 * inside this call, so it cannot write back a copy captured earlier (a dialog opened minutes ago, a list loaded before a loop).
 */
export { ContactConflictError };
export type ContactUpdate = Partial<ContactRecord> | ((existing: ContactRecord) => Partial<ContactRecord>);

/**
 * The merge updateContact performs, pure so it can be tested without IndexedDB: `{ ...existing, ...patch, id: existing.id }`. A function
 * updater is called once with `existing`. It must be synchronous: if it returns a Promise (or anything that is not a plain object) this
 * throws, because an `await` inside would reopen the window between the read and the write that the function form exists to close.
 */
export function mergeContactUpdate(existing: ContactRecord, updates: ContactUpdate): ContactRecord {
  const patch = typeof updates === 'function' ? updates(existing) : updates;
  if (patch === null || typeof patch !== 'object' || Array.isArray(patch) || typeof (patch as { then?: unknown }).then === 'function') {
    throw new Error('updateContact: the updater must synchronously return a plain patch object (not a Promise)');
  }
  return { ...existing, ...patch, id: existing.id };
}

/**
 * The gates a finished contact record must pass before it is stored. They run on every attempt of a write, on the record that attempt
 * decided from. Throws to refuse.
 */
export async function finalizeContactUpdate(existing: ContactRecord, next: ContactRecord, opts?: { stampEntry?: boolean }): Promise<ContactRecord> {
  // #724: a row's fingerprint is its identity; trust + visibility hang off the row, so an update may never replace it.
  next = withoutForeignIdentityFields(next);
  assertFingerprintUnchanged(existing.fingerprint, next.fingerprint);
  const pk = (next.public_key || '').trim();
  // Invariant-1 back-stop: no key ⇒ no fingerprint (impossible to construct keyless fp).
  if (!pk) {
    // No road takes the key off a contact: a row without one could be given somebody else's next, and would keep the name and the notes.
    if ((existing.public_key || '').trim()) throw new ContactUpdateRefused('identity-immutable', 'contact identity is immutable: refusing to take the key off this contact');
    next.public_key = '';
    delete (next as { fingerprint?: string }).fingerprint;
  } else {
    let bound = false;
    let failure: { thrown: unknown } | null = null;
    try { bound = await fingerprintMatchesKey(next.fingerprint, pk, { kem_public_key: next.pq_kem_public_key, sig_public_key: next.pq_sig_public_key }); } catch (e) { failure = { thrown: e }; }
    // A row whose fingerprint does not bind to its key (stored by an older build) is not updated, with ONE exception: exactly the Block patch applied to the row this write read (existing is the
    // compare-and-swap's own read). A Block only tightens, and refusing it protects nobody. A check that THROWS counts as a failed one for that exception, and for every other write the thrown
    // error reaches the caller as it always did (never the binding refusal text for a fault). See block-exception.ts.
    if (!bound && !isExactBlockUpdate(existing, next)) {
      if (failure) throw failure.thrown;
      throw new ContactUpdateRefused('binding', 'fingerprint↔key binding failed — refusing to update a contact whose fingerprint does not match its public key');
    }
    if (bound) next = await keepSamePerson(existing, next, idFromKeys);
  }
  // The owner's verification is written by ONE entry (ownerVerifyContact, which sets stampEntry). Any other write that adds, removes or changes a
  // stamp (equality on its named fields) is a programming fault and is refused loudly.
  if (!opts?.stampEntry && ownerStampChanged(existing, next)) {
    throw new ContactUpdateRefused('owner-stamp', 'owner-stamp: refusing to change a contact\'s verification; only the owner\'s own Verify tap writes one');
  }
  // Hand-added (by hand or from a card): the mark is sticky, so a merge, an import or a restore that lost it keeps 'hand'; and such a contact is not made SHOWN
  // until the two phones are linked. One already shown stays as it is: losing the link later changes nothing either way.
  if (readKnowOrigin(existing.metadata) === 'hand') {
    if (readKnowOrigin(next.metadata) !== 'hand') next.metadata = withKnowOrigin(next.metadata, 'hand') as ContactRecord['metadata'];
    if (readVisibility(existing.metadata) !== 'visible' && readVisibility(next.metadata) === 'visible' && !(await isLinked(existing.owner_fingerprint, existing.fingerprint))) {
      throw new ContactUpdateRefused('hand-not-linked', 'hand-not-linked: refusing to show a contact added by hand before your phones are linked');
    }
  }
  // pt5 verify-before-trust (survivor-safety SINK gate — Flint seal-criteria #158146 / Archie #92153):
  // block the unverified/known → trusted PROMOTION unless a REAL owner-verification backs it. Every
  // promotion path (bulk-select Trust, TrustMap toggle, card dialog, import-update, future) funnels
  // through updateContact, so gating here is by-construction — no caller can bypass. Reads the REAL
  // owner-verify (trustGrantRefused → ownerHasVerified: a stamp for THIS key, in_person|other_channel), NEVER the top-level
  // trusted-since stamp. Fail-closed. Non-regression: only the TRANSITION is gated (re-saving an already-
  // trusted contact, or un-trusting, passes). Going from Known to Trusted takes a deliberate step of its own.
  const wasTrusted = existing.trust_level === 'trusted' || existing.trust_level === 'verified' || (existing as { trusted?: boolean }).trusted === true;
  const nowTrusted = next.trust_level === 'trusted' || next.trust_level === 'verified' || (next as { trusted?: boolean }).trusted === true;
  // Losing the keys ends verification, even if the same keys are linked later.
  if (!pk && existing.public_key && carriesOwnerStamp(existing)) {
    next = { ...next, ...withoutVerifyAndTrust(next) };
  }
  // Only the CAS read can supply the identity used for a promotion.
  if (pk && existing.did) next = { ...next, did: existing.did, current_fp: existing.current_fp };
  if (trustGrantRefused(wasTrusted, nowTrusted, next as Parameters<typeof trustGrantRefused>[2])) {
    throw new ContactUpdateRefused('verify-before-trust', 'verify-before-trust: refusing to promote a contact to trusted without owner verification (in-person / other-channel). Verify first. [pt5 survivor-safety gate]');
  }
  return withoutForeignIdentityFields(next);
}

/**
 * Write `ops` in one transaction, but only if every `expects` row is still exactly what the caller read. The reads happen INSIDE the
 * transaction and the decision is made in the request callbacks (never across an awaited non-IndexedDB promise), so the transaction cannot
 * auto-commit between the compare and the writes. Resolves false, having written nothing, when any row differs. Takes the database as a
 * parameter so it can be tested against a small in-memory fake.
 */
export function commitIfUnchanged(db: IDBDatabase, expects: Expect[], ops: TxOp[], lost?: Expect[], onDisk = false): Promise<boolean> {
  const stores = [...new Set([...expects.map((e) => e.store), ...ops.map((o) => o.store)])];
  const carried = expects.find(isEpochExpect)?.snap;
  return new Promise((resolve, reject) => {
    const tx = rwTx(db, stores, onDisk);
    let firstError: unknown = null;
    let conflict = false;
    let waiting = expects.length;
    const settle = () => {
      if (conflict) { tx.abort(); return; } // nothing has been written; onabort resolves false
      // A lock can land inside this open transaction, after the early check and before the writes are issued here: a revoked snapshot's writes are never issued.
      if (carried) { try { assertLive(carried); } catch (e) { firstError = firstError ?? e; tx.abort(); return; } }
      for (const op of ops) {
        try {
          const store = tx.objectStore(op.store);
          const req = 'delete' in op ? store.delete(op.delete) : store.put(op.value);
          // The FIRST error is the real one: once a write fails the transaction aborts, and every request still pending reports an AbortError after it.
          req.onerror = () => { firstError = firstError ?? req.error; };
        } catch (e) {
          firstError = firstError ?? e;
          try { tx.abort(); } catch { db.close(); reject(firstError); }
          return;
        }
      }
    };
    for (const e of expects) {
      const req = tx.objectStore(e.store).get(e.key);
      req.onsuccess = () => {
        if (!sameStoredRow((req.result ?? null) as StoredRow, e.expected)) { conflict = true; lost?.push(e); } // which compares failed, decided in THIS transaction
        if (--waiting === 0) settle();
      };
      req.onerror = () => { firstError = firstError ?? req.error; };
    }
    if (expects.length === 0) settle();
    tx.oncomplete = () => { db.close(); resolve(true); };
    tx.onabort = () => {
      db.close();
      if (conflict && firstError === null) resolve(false);
      // A disk that turns out to be full while writes are still open: those report an AbortError first, and the reason stands only on the transaction.
      else reject(isDiskFull(tx.error) ? tx.error : firstError ?? tx.error ?? new Error('transaction aborted'));
    };
    tx.onerror = () => { firstError = firstError ?? tx.error; };
  });
}

/**
 * Every compare-and-commit this context makes goes through one of these two. sealedCommit puts the device key epoch (as this context read it at unlock) in the compare
 * set, so a write sealed under keys that a re-key has since replaced cannot commit. A lost compare is then asked WHY: if the epoch moved, this whole context is stale and
 * the answer is a typed refusal that retrying cannot fix (KeyEpochMoved), never an ordinary lost race. plainCommit is the deliberate exception: a plaintext counter that
 * holds no sealed data.
 */
async function sealedCommit(db: IDBDatabase, expects: Expect[], ops: TxOp[], onDisk = false, lost: Expect[] = []): Promise<boolean> {
  // The epoch compare rides in the compare set the caller built from its snapshot. None there = no snapshot carried = locked; a revoked one = refused before a transaction opens.
  // `lost`: a caller that must know which of its rows had moved hands in the list.
  const snap = expects.find(isEpochExpect)?.snap;
  assertLive(snap);
  requireOldRowOfDeletes(expects, ops);
  const owed = isKnowLive() ? await knowOwedOps(expects, ops, snap) : []; // sealed before the transaction opens
  if (await commitIfUnchanged(db, expects, owed.length > 0 ? [...ops, ...owed] : ops, lost, onDisk)) return true;
  // The same transaction says WHICH compares failed: if the epoch row was one of them, this whole context is stale (a typed refusal, not a lost race to retry).
  if (lost.some((e) => e.store === 'settings' && e.key === KEY_EPOCH_KEY)) throw new KeyEpochMoved();
  return false;
}

/** A deleted contact row says whose it was only through the old row in the compare set: without it the mark below would go to nobody. A caller that forgets it fails here, with Know on or off. */
function requireOldRowOfDeletes(expects: Expect[], ops: TxOp[]): void {
  for (const op of ops) {
    if (op.store === 'contacts' && 'delete' in op && !expects.some((e) => e.store === 'contacts' && e.key === op.delete)) throw new Error('a contact row is deleted only by a commit that compares it');
  }
}

/** What a viewer's list takes from one contact row (know-fill.ts readRows): who, blocked, hidden or shown; and the keys, by which the identity list's DID is joined (no contact row holds a DID itself). */
async function knowAnswerOf(stored: unknown): Promise<string> {
  const c = await decryptContactIfNeeded(stored);
  return JSON.stringify([c.fingerprint, !admitContact(c), readVisibility(c.metadata), c.public_key, c.pq_kem_public_key, c.pq_sig_public_key].map((v) => v ?? null));
}

/** Whether this write of the contacts store changes what a list takes from the row. Compared with the row the commit itself compares; none there, or one that doesn't open = yes. */
async function knowAnswerMoves(expects: Expect[], op: TxOp): Promise<boolean> {
  if ('delete' in op) return true;
  const key = (op.value as { id?: unknown }).id;
  const before = expects.find((e) => e.store === 'contacts' && e.key === key)?.expected;
  if (!before) return true;
  try { return (await knowAnswerOf(before)) !== (await knowAnswerOf(op.value)); } catch { return true; }
}

/**
 * THE ONE PLACE that says "everybody is owed a Know run" (know-owed.ts): the marks this commit has to carry, one per owner it changes a list for. In the same
 * transaction as the change, so neither can land without the other, and written blind: no act loses its commit, or is refused, because of the mark. The walk's
 * own rows are of no input family, so clearing a mark never makes one.
 */
async function knowOwedOps(expects: Expect[], ops: TxOp[], snap: SessionSnapshot): Promise<TxOp[]> {
  const owners = new Set<string>();
  for (const op of ops) {
    if (op.store === 'settings') {
      const owner = knowInputOwner(String('delete' in op ? op.delete : (op.value as { key?: unknown }).key));
      if (owner) owners.add(owner);
    } else if (op.store === 'contacts') {
      const key = 'delete' in op ? op.delete : (op.value as { id?: unknown }).id;
      const row = 'delete' in op ? expects.find((e) => e.store === 'contacts' && e.key === key)?.expected : op.value;
      const owner = (row as { owner_fingerprint?: unknown } | null | undefined)?.owner_fingerprint;
      if (typeof owner === 'string' && owner && !owners.has(owner) && (await knowAnswerMoves(expects, op))) owners.add(owner);
    }
  }
  return Promise.all([...owners].map(async (owner) => ({ store: 'settings', value: { key: KNOW_OWED_FAMILY + owner, value: await sealKnowOwed(owner, true, snap) } })));
}

/** Sealed by the Know sealer, under the commit's own snapshot. */
function sealKnowOwed(owner: string, owed: boolean, snap: SessionSnapshot): Promise<string> {
  return knowSessionSealer(owner, () => snap).seal(KNOW_OWED_AAD + owner, owedBody({ owed, mark: bytesToHex(crypto.getRandomValues(new Uint8Array(16))) }));
}

function plainCommit(db: IDBDatabase, expects: Expect[], ops: TxOp[]): Promise<boolean> {
  // The legacy removal can now include a sealed identity list.
  if (expects.some(isEpochExpect)) return sealedCommit(db, expects, ops);
  return commitIfUnchanged(db, expects, ops);
}

const contactCasIO: CasIO<ContactRecord> = {
  readRaw: async (id) => {
    const raw = await txGet<Record<string, unknown>>('contacts', id);
    if (!raw || openedWithKey(raw)) return raw;
    const owner = String(raw.owner_fingerprint);
    await healBeforeWrite(owner);
    const now = await txGet<Record<string, unknown>>('contacts', id);
    return openedWithKey(now) ? now : (undefined as never);
  },
  manifestKey: contactManifestSettingKey,
  readManifest: (owner) => txGet<Record<string, unknown>>('settings', contactManifestSettingKey(owner)),
  decrypt: (raw) => decryptContactIfNeeded(raw),
  join: async (raw, existing) => {
    const pins: Expect[] = [];
    await joinIdentity(raw, existing, await identityMap(existing.owner_fingerprint, pins), null);
    return pins;
  },
  finalize: (existing, next) => finalizeContactUpdate(existing, next),
  encrypt: async (next) => (await buildStoredContactNow(next)).row,
  encryptBound: async (next) => {
    const { row, expects } = await buildStoredContactNow(next);
    const index = await freeIndexFor(next.owner_fingerprint, row, next);
    return { row, expects: [...index.expects, ...expects], ops: index.ops };
  },
  // enc-b B4: the manifest over the post-update set (this id's version replaced), written in the SAME tx as the record.
  manifestOp: async (owner, next) => {
    const entries = (await storedEntries(owner)).map((e) => (e.id === next.id ? toManifestEntry(next) : e));
    return buildContactManifestOp(owner, entries);
  },
  commit: async (expects, ops) => sealedCommit(await openDB(), expects, ops),
};

// The same store, with the one gate that lets a stamp change. Verify writes a stamp, relinking removes one, and recording can only move an exact match.
const ownerVerifyCasIO: CasIO<ContactRecord> = {
  ...contactCasIO,
  finalize: (existing, next) => finalizeContactUpdate(existing, next, { stampEntry: true }),
};

function assertUnlockedForContactWrite(what: string): void {
  // enc-b fail-closed: re-encrypting an update needs the session; refuse when locked.
  if (!_sessionKey || !_contactKeys) {
    throw new Error(`Session locked — ${what} refuses to store plaintext (enc-b fail-closed)`);
  }
}

/**
 * Update a contact by compare-and-swap (see contact-cas.ts): the update is decided on the record read at the start of each attempt and is
 * written only if neither that record nor the book manifest changed meanwhile; otherwise it is decided again on the newer record, up to
 * CAS_MAX_ATTEMPTS, then ContactConflictError (nothing written). A function update MUST be pure: it can run once per attempt.
 */
export async function updateContact(id: string, updates: ContactUpdate): Promise<void> {
  assertUnlockedForContactWrite('updateContact');
  await casUpdateWith(contactCasIO, id, (existing) => mergeContactUpdate(existing, updates));
}

/**
 * Like updateContact, for a decision that may be "do not write": `decide` returns the patch, or null when the record it was given does
 * not call for a write (nothing is written and it is not a conflict). `applied` tells which. `decide` is subject to the same purity rule.
 */
/**
 * THE owner's Verify: record that the owner checked the contact's key. It takes NO stamp. The stamp is built here, inside the compare-and-swap,
 * from the HELD record's own fingerprint. The compared number is only checked, never written.
 * Each retry checks it again. A keyless row cannot be verified (it has no key). This is the
 * only write that may add or change a stamp; the ratchet test counts its callers (the two Verify screens).
 */
export async function ownerVerifyContact(id: string, method: OwnerLocalVerify['method'], compared: string): Promise<void> {
  assertUnlockedForContactWrite('ownerVerifyContact');
  const input = typeof compared === 'string' ? compared.trim().toLowerCase() : undefined;
  await casUpdateWith(ownerVerifyCasIO, id, (fresh) => {
    const current = currentFingerprintOf(fresh);
    // Compare in the held spelling, keeping it intact for a refusal or retry.
    const compared = typeof current === 'string' && current.trim().toLowerCase() === input ? current : input;
    if (current !== compared) throw new VerificationKeyChanged(current);
    return mergeContactUpdate(fresh, ownerVerifyPersistPatch(fresh.metadata, method, current, fresh) as unknown as Partial<ContactRecord>);
  });
}

export async function updateContactIf(
  id: string,
  decide: (existing: ContactRecord) => Partial<ContactRecord> | null,
): Promise<{ applied: boolean }> {
  assertUnlockedForContactWrite('updateContactIf');
  const r = await casUpdateWith(contactCasIO, id, (existing) => {
    const patch = decide(existing);
    return patch === null ? null : mergeContactUpdate(existing, patch);
  });
  return { applied: r.applied };
}

/**
 * updateContactIf, plus `extra` rows committed in the same transaction as the contact write. `extra` runs once per attempt, just before the commit. When `decide` returns
 * null nothing is written, `extra` included: the caller commits its own rows then.
 */
export async function updateContactIfWithin(
  id: string,
  decide: (existing: ContactRecord) => Partial<ContactRecord> | null,
  extra: (snap: SessionSnapshot) => Promise<ContactWriteExtra>,
): Promise<{ applied: boolean }> {
  assertUnlockedForContactWrite('updateContactIfWithin');
  return casWithin(contactCasIO, id, decide, extra);
}

/** The body of updateContactIfWithin over the store it is given (contactCasIO, or the one that lets a stamp change). */
async function casWithin(
  base: CasIO<ContactRecord>,
  id: string,
  decide: (existing: ContactRecord) => Partial<ContactRecord> | null,
  extra: (snap: SessionSnapshot) => Promise<ContactWriteExtra>,
): Promise<{ applied: boolean }> {
  let attemptSnap: SessionSnapshot | undefined;
  const io: CasIO<ContactRecord> = {
    ...base,
    encryptBound: async (next) => {
      attemptSnap = sealSnapshot(); // FIRST for this attempt's seal: the extra rows below are sealed under exactly this object too
      const { row, expects } = await buildStoredContact(next, attemptSnap);
      const index = await freeIndexFor(next.owner_fingerprint, row, next);
      return { row, expects: [...index.expects, ...expects], ops: index.ops };
    },
    // The contact's own compare set comes first: it carries the snapshot the row was sealed under, and that one judges the whole commit.
    commit: async (expects, ops) => {
      const x = await extra(attemptSnap as SessionSnapshot);
      const owed = blockedWrite
        ? await owedPersonLeaveRows(blockedWrite.owner, (await derivedIdOfStoredRow(blockedWrite.row)) ?? '', attemptSnap as SessionSnapshot)
        : { expects: [], ops: [] };
      return sealedCommit(await openDB(), [...expects, ...x.expects, ...owed.expects], [...ops, ...x.ops, ...owed.ops]);
    },
  };
  let blockedWrite: { owner: string; row: ContactRecord } | null = null;
  const r = await casUpdateWith(io, id, (existing) => {
    blockedWrite = null;
    const patch = decide(existing);
    const next = patch === null ? null : mergeContactUpdate(existing, patch);
    blockedWrite = next !== null && existing.blocked !== true && next.blocked === true ? { owner: existing.owner_fingerprint, row: existing } : null;
    return next;
  });
  return { applied: r.applied };
}

/**
 * The link with this person is made anew: in ONE commit the Verify stamp comes off, the row's own word of Trust goes, the Trust grant goes, and `extra` (the rows of the new set) lands. The owner
 * was told so before they accepted. A grants record that cannot be read is deleted, as revokeTrust does: nobody then reads as trusted. If `extra` throws, or any row moved, nothing is written.
 * Returns the contact's id: the caller tells the screens.
 */
export async function endVerifyAndTrustWithin(ownerFingerprint: string, peer: string, extra: (snap: SessionSnapshot) => Promise<ContactWriteExtra>): Promise<string> {
  assertUnlockedForContactWrite('endVerifyAndTrustWithin');
  requireCanonicalPeer(peer);
  const contact = await getContactByFingerprint(ownerFingerprint, peer);
  if (!contact) throw new GiverSetRefused('not-a-contact');
  const key = trustGrantsSettingKey(ownerFingerprint);
  await casWithin(ownerVerifyCasIO, contact.id, (c) => withoutVerifyAndTrust(c), async (snap) => {
    const more = await extra(snap);
    const row = (await txGet<SealedRow>('settings', key)) ?? null;
    const held = await decodeSealed(row, ownerFingerprint, TRUST_GRANTS_RECORD_ID, parseTrustGrants);
    const ops: TxOp[] = held.state === 'unreadable' ? [{ store: 'settings', delete: key }]
      : held.state === 'ok' && held.value.includes(peer) ? [{ store: 'settings', value: { key, value: await sealTrustGrants(ownerFingerprint, held.value.filter((g) => g !== peer), snap) } }]
      : [];
    return { expects: [...more.expects, { store: 'settings', key, expected: row as StoredRow }], ops: [...more.ops, ...ops] };
  });
  return contact.id;
}

/** Commit an extra on its own, judged by the session that is open now. False = a row changed meanwhile and nothing was written. */
export async function commitExtra(build: (snap: SessionSnapshot) => Promise<ContactWriteExtra>): Promise<boolean> {
  const snap = sealSnapshot(); // FIRST: what is read and sealed below may land only in this session
  const x = await build(snap);
  return sealedCommit(await openDB(), [epochExpectOf(snap), ...x.expects], x.ops);
}

/**
 * True if this identity's private key record is AES-GCM encrypted at rest
 * (requires initSessionKey before loadKey will succeed).
 */
export async function hasEncryptedKeys(fingerprint: string): Promise<boolean> {
  const record = await txGet<any>('keys', fingerprint);
  return !!(record && record.enc_version === ENC_VERSION);
}

/**
 * Read-only, PRE-UNLOCK-SAFE passphrase-epoch for the biometric device-unlock seam
 * (biometric-seam.ts). ADD-ONLY: touches no passphrase/recovery control flow — it is a
 * pure read of the at-rest key envelope (mirrors hasEncryptedKeys: raw txGet, no session
 * required, never returns plaintext).
 *
 * Returns a SHA-256 fingerprint of the ENCRYPTED key envelope (enc_version|salt|iv|
 * ciphertext) for `fingerprint`. This value changes IFF the key material is re-encrypted —
 * i.e. on passphrase-change / recovery-restore / vault re-key, all of which re-write the
 * `keys` record via storeKey — and is STABLE across ordinary lock/unlock cycles (a plain
 * unlock never rewrites the record). The biometric seam stamps it into the wrapped blob at
 * enroll and compares at unlock; a mismatch (or null) means the wrapped passphrase is STALE
 * and the blob MUST be invalidated (force re-enroll). Never leaves the device.
 *
 * Returns null when no key record exists OR the record is not encrypted-at-rest (legacy
 * plaintext): both are treated by the caller as "invalidate / cannot back a device-unlock".
 * The digest reveals nothing beyond what already sits in IndexedDB (it hashes ciphertext,
 * not the passphrase) — it is NOT a passphrase oracle.
 */
export async function getKeyEnvelopeFingerprint(fingerprint: string): Promise<string | null> {
  const record = await txGet<any>('keys', fingerprint);
  if (!record || record.enc_version !== ENC_VERSION) return null;
  const canonical = `v${record.enc_version}|${record.salt}|${record.iv}|${record.ciphertext}`;
  const digest = new Uint8Array(
    await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical)),
  );
  return toBase64(digest);
}

/**
 * THE owner's Unblock: every row of the person is opened again in ONE commit, or none is. A person counts as blocked while any of their rows is, so a row whose keys don't fit the id it
 * carries has to be cleared too, or they would stay blocked for good. No other write may do that to such a row, and that is why this is an entry of its own and not an exception in
 * finalizeContactUpdate: a restore, an import or a synced change would reach it there, and an old backup could lift a Block. It takes no patch. What a row gets is decided here, from the
 * row as it is at this moment: the flag goes, and trust and open visibility are off, as a Block leaves them. Keys, spelling and index value stay. If anything read here changed
 * meanwhile, nothing is written and it is decided again on the new rows. The ratchet test counts the callers (the two Unblock taps).
 */
export async function unblockPerson(ownerFingerprint: string, id: string): Promise<void> {
  assertUnlockedForContactWrite('unblockPerson');
  await healBeforeWrite(ownerFingerprint);
  const manifestKey = contactManifestSettingKey(ownerFingerprint);
  await casRetry(id, async () => {
    const snap = sealSnapshot(); // FIRST in the attempt: the manifest MAC, the row seals and the commit are judged by one snapshot
    const manifestBefore = await txGet<Record<string, unknown>>('settings', manifestKey);
    const raws = await rowsInUse(ownerFingerprint, await txGetByIndex<Record<string, unknown>>('contacts', 'owner', ownerFingerprint));
    const book = await Promise.all(raws.map(decryptContactIfNeeded));
    const clicked = book.find((c) => c.id === id);
    if (!clicked) throw new Error('Contact not found');
    const hers = new Set(await unblockRowIds(book, clicked));
    const expects: Expect[] = [{ store: 'settings', key: manifestKey, expected: manifestBefore }, epochExpectOf(snap)];
    const ops: TxOp[] = [];
    for (const [i, held] of book.entries()) {
      if (!hers.has(held.id)) continue;
      expects.push({ store: 'contacts', key: held.id, expected: raws[i] as StoredRow }); // a row that is open already is compared too: it may have been blocked meanwhile
      if (admitContact(held)) continue;
      const shut = { ...held, ...blockPatch(held, true) };
      const { row, expects: more } = await buildStoredContact({ ...shut, ...blockPatch(shut, false) }, snap);
      delete row.fingerprint;
      if (raws[i].fingerprint !== undefined) row.fingerprint = raws[i].fingerprint; // the index value it has: an Unblock can't run into another row's
      expects.push(...more);
      ops.push({ store: 'contacts', value: row });
    }
    if (ops.length === 0) return true; // nobody to open
    ops.push(await buildContactManifestOp(ownerFingerprint, book.map(toManifestEntry)));
    return sealedCommit(await openDB(), expects, ops);
  });
}

/** What one attempt of updateContactsWithin read, all of it in that attempt: the owner's rows (decrypted, book order), and which of them have a "private" saved at the Gate. */
export interface BulkRead {
  readonly rows: ContactRecord[];
  /** True when a "private" is saved for the person this row belongs to (by the id the row's keys give, and by the spelling it carries). */
  savedNo(row: { id: string }): boolean; // answered by the row's id (the rows of THIS attempt), so any shape that carries one can ask
  /** The saved choices could not be opened, or lost entries within the window: no person has a No here, and the caller must not take that for "none". */
  readonly savedUnreadable: boolean;
}

/**
 * ONE commit for many rows of the owner's book, or none. `decide` gets the rows and the saved choices as they are in THIS attempt and returns row id -> the whole new metadata; it may run once
 * per attempt, so it must be pure apart from what it returns. What differs from updateContact's compare-and-swap: the rows are decrypted, decided and sealed OUTSIDE the write transaction,
 * as there; but every row read is compared at commit (not only the patched ones), so a block or an answer another tab wrote after the read makes the attempt run again, and so is the saved-choices
 * row and the book manifest. A row goes through finalizeContactUpdate like any update. The book lock is taken SHARED once around the whole call, never nested. Five lost attempts =
 * ContactConflictError with nothing written; another identity open, or a locked session, = nothing written. The ratchet test counts the callers (one).
 */
export async function updateContactsWithin(
  ownerFingerprint: string,
  decide: (read: BulkRead) => Map<string, unknown> | Promise<Map<string, unknown>>,
): Promise<{ written: string[]; attempts: number }> {
  assertUnlockedForContactWrite('updateContactsWithin');
  return withSafetyWrite('ask-once', async () => {
    await healBeforeWrite(ownerFingerprint);
    const manifestKey = contactManifestSettingKey(ownerFingerprint);
    let written: string[] = [];
    const attempts = await casRetry('ask-once', async () => {
      const snap = sealSnapshot(); // FIRST in the attempt: the manifest MAC, the row seals and the commit are judged by one snapshot
      const memory = _people;
      const manifestBefore = await txGet<Record<string, unknown>>('settings', manifestKey);
      const raws = await rowsInUse(ownerFingerprint, await txGetByIndex<Record<string, unknown>>('contacts', 'owner', ownerFingerprint));
      const identityPins: Expect[] = [];
      const identities = await identityMap(ownerFingerprint, identityPins);
      const book = await Promise.all(raws.map(raw => openContact(raw, identities, memory)));
      const saved = await readPendingVisibilityRecord(ownerFingerprint);
      // A saved No is read here WITHOUT the 30 day window, but only per read: any later write to the saved choices drops entries older than 30 days. An entry is removed by the Gate's Admit and No, by the hand add and by every file add; the owner's sealed-vault restore and a hand add of somebody already a contact leave it (an entry left that way can only keep somebody OUT of a bulk Yes); one that is there keeps the person out of the draw and out of a Yes.
      const off = new Set(saved.state === 'ok' ? Object.entries(saved.map).filter(([, e]) => e.v === 'off').map(([k]) => k) : []);
      const noRows = new Set<string>();
      if (off.size > 0) for (const r of book) {
        const person = (r.public_key || '').trim() ? await idFromKeys(r) : null;
        if ((r.fingerprint && off.has(r.fingerprint)) || (person && off.has(person))) noRows.add(r.id);
      }
      const patches = await decide({ rows: book, savedNo: (row) => noRows.has(row.id), savedUnreadable: saved.state === 'unreadable' || (saved.state === 'ok' && pendingChoicesLost(saved.lostAt, Date.now())) });
      for (const id of patches.keys()) if (!book.some((r) => r.id === id)) throw new Error('updateContactsWithin: a patch for a row that is not in the book; nothing was written');
      if (patches.size === 0) { written = []; return true; }
      // Last look before the writes: another identity opened since the read means these rows are not the ones this call was started for.
      if ((await getActiveFingerprint()) !== ownerFingerprint) throw new Error('updateContactsWithin: another identity is open now; nothing was written');
      const expects: Expect[] = [{ store: 'settings', key: manifestKey, expected: manifestBefore }, epochExpectOf(snap), ...identityPins, { store: 'settings', key: pendingVisibilitySettingKey(ownerFingerprint), expected: saved.row }];
      const ops: TxOp[] = [];
      const ids: string[] = [];
      for (const [i, held] of book.entries()) {
        expects.push({ store: 'contacts', key: held.id, expected: raws[i] as StoredRow }); // every row the decision read: a change to any of them loses the attempt
        if (!patches.has(held.id)) continue;
        const next = await finalizeContactUpdate(held, mergeContactUpdate(held, { metadata: patches.get(held.id) } as Partial<ContactRecord>));
        const { row, expects: more } = await buildStoredContact(next, snap);
        const index = await freeIndexFor(ownerFingerprint, row, next);
        expects.push(...index.expects, ...more);
        ops.push(...index.ops, { store: 'contacts', value: row });
        ids.push(held.id);
      }
      ops.push(await buildContactManifestOp(ownerFingerprint, book.map(toManifestEntry))); // versions stay: a metadata patch does not bump them
      const ok = await sealedCommit(await openDB(), expects, ops);
      if (ok) written = ids;
      return ok;
    });
    return { written, attempts };
  });
}

async function withFlaggedPeople(record: SuppressionRecord, rows: ContactRecord[]): Promise<SuppressionRecord> {
  const persons = new Set(record.persons);
  for (const row of rows) {
    if (admitContact(row)) continue;
    const person = await derivedIdOfStoredRow(row);
    if (person) persons.add(person);
  }
  return { ...record, persons: [...persons] };
}

/**
 * What a Remove owes the block list, or null when no entry of this person carries the flag. Throws when the block can't be kept: the list is unreadable, or the entry has no full id. `rowPins` are the raw rows the book was read from; `read` are the ones the answer rests on: the
 * person's flagged entries, or the whole book when the list has to be made (it then names everybody flagged). Never more than that: an edit of somebody else must not stop a Remove.
 */
async function removalBlock(owner: string, rows: ContactRecord[], gone: ContactRecord, snap: SessionSnapshot, rowPins: Expect[]): Promise<{ pin: Expect; read: Expect[]; row?: { key: string; value: unknown } } | null> {
  if (await blocksByPrefixOnly(gone)) throw new BlockNotListableError();
  // Both ids of a row whose keys and filed id name two people: it keeps both out while it is here, and nobody can unblock it once it is gone.
  const blocked: string[] = [];
  const flagged = new Set<string>();
  for (const person of await personIdsOfRow(gone)) {
    const by: string[] = [];
    for (const row of rows) if (await rowBlocksPerson(row, person)) by.push(row.id);
    if (by.length > 0) blocked.push(person);
    for (const id of by) flagged.add(id);
  }
  if (blocked.length === 0) return null;
  const read = rowPins.filter((e) => e.store === 'contacts' && flagged.has(e.key));
  const key = suppressionSettingKey(owner);
  const raw = await txGet<SealedRow>('settings', key);
  const pin: Expect = { store: 'settings', key, expected: raw };
  const held = await decodeSealed(raw, owner, SUPPRESSION_RECORD_ID, x => isSuppressionRecord(x) ? x : null);
  if (held.state === 'absent' && raw !== null) throw new BlockListUnreadableError();
  if (held.state === 'unreadable') throw new BlockListUnreadableError();
  const listed = new Set(held.state === 'ok' ? held.value.persons.map(p => canonicalPersonId(p)) : []);
  const missing = blocked.filter(p => !listed.has(p));
  if (missing.length === 0) return { pin, read };
  const next = held.state === 'absent'
    ? await withFlaggedPeople({ global: true, groups: [], persons: missing }, rows)
    : { ...held.value, persons: [...held.value.persons, ...missing] };
  return { pin, read: held.state === 'absent' ? rowPins : read, row: { key, value: await sealSuppression(owner, next, snap) } };
}

// A plaintext delete cannot carry a sealed put. Write the list first, then
// compare the resulting row again with the book when deleting the contact.
async function preparePlainRemoval(owner: string, id: string, owedPerson?: string): Promise<ContactWriteExtra | 'retry'> {
  const snap = sealSnapshot();
  const memory = _people;
  const key = contactManifestSettingKey(owner);
  if (await txGet<StoredRow>('settings', key)) return 'retry';
  const book: Expect[] = [];
  const rows = await getAllContacts(owner, book, 'stored');
  const gone = rows.find(row => row.id === id);
  const gonePin = book.find(pin => pin.store === 'contacts' && pin.key === id);
  if (!gone || !gonePin) return 'retry'; // deleted meanwhile, or no longer in use because another writer sealed the book: the caller looks which
  if (openedWithKey(gonePin.expected)) return 'retry';
  const pins: Expect[] = [{ store: 'settings', key, expected: null }, gonePin];
  const change = await removalBlock(owner, rows, gone, snap, book);
  if (change) {
    pins.push(...change.read.filter(pin => pin !== gonePin));
    if (change.row) {
      const won = await sealedCommit(await openDB(), [...pins, change.pin, epochExpectOf(snap)], [{ store: 'settings', value: change.row }]);
      if (!won) return 'retry';
    }
    pins.push(change.row ? { ...change.pin, expected: change.row } : change.pin);
  }
  const left = await identitiesAfterRemoval(owner, id, rows, book, snap, memory);
  const expects = [...pins, ...left.expects];
  const ops: TxOp[] = [{ store: 'contacts', delete: id }, ...left.ops];
  if (owedPerson && !(await anotherEntryOfSamePerson(rows, gone))) {
    const owed = await owedPersonLeaveRows(owner, owedPerson, snap);
    expects.push(...owed.expects);
    ops.push(...owed.ops);
  }
  return { expects: [...expects, epochExpectOf(snap)], ops };
}

/** releaseJoinerFp: the person also leaves every issued-code row. personSetsOf: the person's whole set (both passes, K, a waiting or leaving set) leaves in the same commit (M4,
 *  personSetsLeaveRows). Both are skipped while ANOTHER entry of the same person stays: an entry was removed, not the person. */
type RemoveContactOpts = { releaseJoinerFp?: string; personSetsOf?: string };
type RemoveContactResult = { inviteDeferred: boolean };
export async function removeContact(id: string, opts?: RemoveContactOpts): Promise<RemoveContactResult> {
  // enc-b B4: delete the record AND rewrite the book manifest over the post-remove set in ONE tx, so a
  // removal can't leave a stale manifest that would false-alarm as corruption on the next unlock.
  const rec = await txGet<{ owner_fingerprint?: string }>('contacts', id);
  if (!rec) return { inviteDeferred: false }; // idempotent: nothing to remove
  if (!_sessionKey || !_contactKeys) {
    // Removal is a post-unlock user action; recomputing the manifest needs the session. Fail-closed
    // (consistent with add/update) rather than delete-without-manifest and trip a false corruption flag.
    throw new Error('Session locked — removeContact needs the session to update the book manifest (enc-b fail-closed)');
  }
  const owner = rec.owner_fingerprint ?? '';
  const owedPerson = opts?.personSetsOf;
  if ((await healOwnerBook(owner).catch(() => 'lost' as const)) === 'lost') {
    for (let attempt = 0; attempt < UPDATE_MAX_ATTEMPTS; attempt++) {
      if (!await txGet('contacts', id)) return { inviteDeferred: false }; // already gone: removing is idempotent
      const removal = await preparePlainRemoval(owner, id, owedPerson);
      if (removal === 'retry' || !await plainCommit(await openDB(), removal.expects, removal.ops)) continue;
      // Pair sets on an old book still leave in a separate commit after the delete.
      if (opts?.personSetsOf) {
        const leftSet = await commitExtra((snap) => personSetsLeaveRows(owner, opts.personSetsOf!, undefined, snap)).then((ok) => { if (ok) fireTrustEvidenceChange(owner); return !ok; }, () => true);
        if (leftSet) console.warn('[contacts] a Remove on a book that could not be sealed left the person\'s set in place');
        if (!leftSet) clearKnowViewerGoneSoon(owner); // that commit moved the viewer counter (for an id that is not a person, the pass reads one row and stops)
      }
      return { inviteDeferred: false };
    }
    throw new Error('the contacts of this device could not be sealed just now');
  }
  // Compared at commit time like an update: the manifest and the record are read first, and the delete goes through only if both are unchanged.
  let setsWrote = false; // M4: the attempt that commits says whether the person's sealed lists changed; the mirror hears of it after the commit
  let counted = false; // its own flag, set by the attempt that commits: a person with none of the records still moved the viewer counter
  let inviteDeferred = false; // only the attempt whose compare commits may report the row-local deferral
  await casRetry(id, async () => {
    setsWrote = false;
    counted = false;
    let deferredThisAttempt = false;
    const snap = sealSnapshot(); // FIRST in the attempt: the manifest MAC and the commit are judged by one snapshot
    const memory = _people;
    const raw = await txGet<Record<string, unknown>>('contacts', id);
    if (!raw) return true; // already gone: removing is idempotent
    if ((raw.owner_fingerprint ?? '') !== owner) throw new Error('Contact owner changed during removal');
    const manifestKey = contactManifestSettingKey(owner);
    const manifestBefore = await txGet<StoredRow>('settings', manifestKey);
    const pins: Expect[] = [];
    const bookNow = await getAllContacts(owner, pins, 'stored');
    const goneContact = bookNow.find((c) => c.id === id);
    // The deleted row is compared as the book read it, so the flag that was judged is the flag that goes.
    const gonePin: Expect = pins.find((e) => e.store === 'contacts' && e.key === id) ?? { store: 'contacts', key: id, expected: raw };
    const expected: Expect[] = [gonePin, { store: 'settings', key: manifestKey, expected: manifestBefore }, epochExpectOf(snap)];
    const change = goneContact ? await removalBlock(owner, bookNow, goneContact, snap, pins) : null;
    const left = await identitiesAfterRemoval(owner, id, bookNow, pins, snap, memory);
    expected.push(...left.expects);
    const postRemoveEntries = bookNow.filter((c) => c.id !== id).map(toManifestEntry);
    const removeManifestOp = await buildContactManifestOp(owner, postRemoveEntries);
    const ops: TxOp[] = [{ store: 'contacts', delete: id }, removeManifestOp, ...left.ops];
    if (change) {
      expected.push(change.pin, ...change.read.filter((e) => e !== gonePin));
      if (change.row) ops.push({ store: 'settings', value: change.row });
    }
    const samePersonStays = goneContact !== undefined ? await anotherEntryOfSamePerson(bookNow, goneContact) : false;
    const keepPerson = goneContact !== undefined && (opts?.releaseJoinerFp || opts?.personSetsOf) ? samePersonStays : false;
    // M4: the person's whole set leaves in this commit (all or nothing with the delete; every record pinned, so a concurrent Grow or issue makes this retry, never lose).
    if (opts?.personSetsOf && !keepPerson) {
      const sets = await personSetsLeaveRows(owner, opts.personSetsOf, undefined, snap);
      expected.push(...sets.expects);
      ops.push(...sets.ops);
      setsWrote = sets.took;
      counted = sets.counted;
    }
    // The person leaves every issued-code row in the SAME commit as their delete: all or nothing, and compared at commit time like the rest, so a concurrent accept or issue makes this retry, never lose.
    if (opts?.releaseJoinerFp) {
      // The row names a person by the id their keys give; the caller hands over the spelling the contact was saved under. Both go, so a contact saved in capitals or with colons leaves nothing behind. But while ANOTHER
      // entry of the same person (the same id from readable keys) stays in the book, nothing is released: they removed an entry, not the person, and their reply again must still be a redelivery. An entry whose keys can't be read is not another entry.
      if (!keepPerson) {
        // contacts-at-rest: the sealed issued-code write is computed under THIS attempt's snapshot and lands in THIS commit.
        // Its rows are pinned even when nobody is released: "nobody was on a code" is a decision those bytes decided too.
        const rows = await issuedCodeReleaseRows(owner, await joinerIdsToRelease(opts.releaseJoinerFp, goneContact ? [goneContact] : []), snap, change !== null);
        if (rows.unreadable) deferredThisAttempt = true;
        expected.push(...rows.expects);
        ops.push(...rows.ops);
      }
    }
    if (owedPerson && !samePersonStays) {
      const owed = await owedPersonLeaveRows(owner, owedPerson, snap);
      expected.push(...owed.expects);
      ops.push(...owed.ops);
    }
    const committed = await sealedCommit(await openDB(), expected, ops);
    if (committed) inviteDeferred = deferredThisAttempt;
    return committed;
  }).catch((error: unknown) => {
    if (error instanceof ContactConflictError) throw new ContactConflictError('removal', error.attempts);
    throw error;
  });
  if (setsWrote) fireTrustEvidenceChange(owner); // a pass or the outbound list left in that commit: the trust-evidence mirror reads them again
  if (counted) clearKnowViewerGoneSoon(owner);
  return { inviteDeferred };
}

/**
 * Decrypt a stored contact to the full in-memory ContactRecord. Backward-compatible: encrypted
 * records (enc_version present) are AES-GCM-decrypted under _sessionKey (AAD = id+owner); legacy
 * plaintext records pass through unchanged. At rest the `fingerprint` field holds the BLINDED index;
 * the decrypted body carries the real fingerprint, which wins on the merge below.
 */
async function decryptContactIfNeeded(rec: any): Promise<ContactRecord> {
  if (openedWithKey(rec)) {
    if (!_sessionKey) throw new Error('Session locked — cannot decrypt contact');
    const body = await decryptContactRecord<ContactRecord>(
      _sessionKey,
      rec.id,
      rec.owner_fingerprint,
      { enc_version: rec.enc_version, iv: rec.iv, ciphertext: rec.ciphertext },
    );
    return withoutForeignIdentityFields({ ...body, id: rec.id, owner_fingerprint: rec.owner_fingerprint });
  }
  return withoutForeignIdentityFields({ ...rec } as ContactRecord);
}

/**
 * Does this contact row count as sealed? It has to carry the mark AND a ciphertext. This looks only at the row. The key is tried in decryptContactIfNeeded, which asks the same
 * question first, so a row is never counted as sealed and then handed back as it stands. The mark alone (enc_version) says nothing: anybody can write it into a plaintext row.
 * A row with both whose ciphertext does not open throws there.
 */
function openedWithKey(r: Record<string, unknown> | null | undefined): boolean {
  return !!r?.enc_version && !!r.ciphertext;
}
/**
 * Was anything of this owner's book ever sealed? Then every plaintext-shape row in it was put there by something that holds no key: this app has not written one since
 * contacts are sealed, and the heal seals a whole old book in one commit. Such a row is never used and never sealed. Only a book with no sealed row and no manifest is an old one.
 */
async function bookWasEverSealed(owner: string, rows: Array<Record<string, unknown>>): Promise<boolean> {
  return rows.some(openedWithKey) || !!(await txGet<unknown>('settings', contactManifestSettingKey(owner)));
}
/** The rows of one owner that count. */
async function rowsInUse<T extends Record<string, unknown>>(owner: string, rows: T[]): Promise<T[]> {
  if (rows.every(openedWithKey)) return rows;
  return (await bookWasEverSealed(owner, rows)) ? rows.filter(openedWithKey) : rows;
}
/**
 * Seal a whole old book and write its first manifest, in ONE commit, only for an owner this session verifies. 'planted': the book was sealed before, its plaintext rows
 * stay as they are, unused. 'lost': an old book that could not be sealed now (another writer, or the owner is not verified); nothing was written, every row is as it was.
 */
async function healOwnerBook(owner: string): Promise<'nothing' | 'sealed' | 'planted' | 'lost'> {
  for (let attempt = 0; attempt < 2; attempt++) {
    const rows = await txGetByIndex<Record<string, unknown>>('contacts', 'owner', owner);
    const unsealed = rows.filter((r) => !openedWithKey(r));
    if (unsealed.length === 0) return 'nothing';
    if (await bookWasEverSealed(owner, rows)) return attempt === 0 ? 'planted' : 'lost'; // it was an old book a moment ago: somebody else wrote in between, so this is not finished
    // The proof of the unlock, or the same proof asked now: a restore may have written the owner's key row since. One session from the proof to the commit.
    const snap = _sessionKey ? sealSnapshot() : null;
    if (!snap || !(_unlockVerifiedOwners.has(owner) || (await sessionVerifiesOwner(owner, rows)))) return 'lost';
    // Everybody is taken along, a contact without a key too. Only a row without a text id is left out (no contact of this app has one). Any failure below stops the whole heal, so nobody is lost to a passing fault.
    const plain = unsealed.filter((r) => typeof r.id === 'string');
    if (plain.length === 0) return 'nothing';
    const expects = new Map<string, Expect>([[`settings|${contactManifestSettingKey(owner)}`, { store: 'settings', key: contactManifestSettingKey(owner), expected: null } as Expect]]);
    const ops: TxOp[] = [], entries: ManifestEntry[] = []; let strippedRows = 0, strippedFields = 0;
    for (const rec of plain) {
      const { clean: stripped0, stripped } = stripOwnerMadeState(rec);
      let clean = stripped0;
      // The same rule as every add: a person added straight to the book is never sealed shown before the two phones are linked (it is sealed private instead).
      const md = (clean as { metadata?: unknown }).metadata;
      if (readKnowOrigin(md) === 'hand' && readVisibility(md) === 'visible' && !(await isLinked(owner, String((clean as { fingerprint?: unknown }).fingerprint ?? '')))) {
        clean = { ...clean, metadata: applyVisibility(md, false) };
      }
      const built = await buildStoredContactNow(clean as unknown as ContactRecord);
      expects.set(`contacts|${String(rec.id)}`, { store: 'contacts', key: String(rec.id), expected: rec as StoredRow } as Expect);
      for (const e of built.expects) expects.set(`${(e as { store: string }).store}|${(e as { key: string }).key}`, e);
      ops.push({ store: 'contacts', value: built.row }); entries.push(toManifestEntry(clean as unknown as ContactRecord));
      if (stripped > 0) { strippedRows++; strippedFields += stripped; }
    }
    ops.push(await buildContactManifestOp(owner, entries));
    assertLive(snap);
    if (await sealedCommit(await openDB(), [...expects.values()], ops)) { _healReport.rowsStripped += strippedRows; _healReport.fieldsStripped += strippedFields; return 'sealed'; }
  }
  return 'lost';
}
/** Does this device hold contact rows of this owner that are not protected by the passphrase and therefore not used? Asked of the rows as they are now, never of a stored flag. */
export async function hasUnprotectedContactRows(owner: string): Promise<boolean> {
  const rows = await txGetByIndex<Record<string, unknown>>('contacts', 'owner', owner);
  return rows.some((r) => !openedWithKey(r)) && (await bookWasEverSealed(owner, rows));
}
/** Before any other write to an old book: sealing one row alone would make the rest of it look planted. */
async function healBeforeWrite(owner: string): Promise<void> {
  if ((await healOwnerBook(owner)) === 'lost') throw new Error('the contacts of this device could not be sealed just now; nothing was changed');
}

/** One contact of this owner's book, by its id: the same answer as the list (getAllContacts). A row that carries another owner is nobody here, so a caller always says whose book it means. */
export async function getContact(id: string, ownerFingerprint: string): Promise<ContactRecord | null> {
  const memory = _people;
  const rec = await txGet<any>('contacts', id);
  if (!rec || rec.owner_fingerprint !== ownerFingerprint) return null;
  if (!openedWithKey(rec) && (await bookWasEverSealed(rec.owner_fingerprint, await txGetByIndex<Record<string, unknown>>('contacts', 'owner', rec.owner_fingerprint)))) return null;
  return openContact(rec, await identityMap(ownerFingerprint), memory);
}

export async function getContactByFingerprint(ownerFingerprint: string, fingerprint: string): Promise<ContactRecord | null> {
  const memory = _people;
  // By the PERSON (person-lookup.ts): the id the rows' own keys give, or the exact spelling one was stored under. The blinded index is not asked: it sits outside the seal, and it
  // knows only one spelling. So an index migration that lands in between cannot turn a contact into "not a contact" either.
  const asked = spellingOf(fingerprint);
  if (!asked) return null;
  const rows = await rowsInUse(ownerFingerprint, await txGetByIndex<Record<string, unknown>>('contacts', 'owner', ownerFingerprint));
  if (_lookupBetween) await _lookupBetween(0);
  const { people, closed } = await peopleOf(ownerFingerprint, rows);
  const answer = whoAnswers(people, asked);
  if (!answer) {
    // A miss is only ever "not a contact". A row that will not open may be this very person: its index says so, as far as anything can, and then this is an error.
    for (const row of closed) if (await indexNames(ownerFingerprint, row, fingerprint)) await decryptContactIfNeeded(row);
    return null;
  }
  const rec = await openContact(rows.find((r) => r.id === answer.id)!, await identityMap(ownerFingerprint), memory);
  return answer.blocked ? { ...rec, ...blockPatch(rec, true) } : rec;
}

/**
 * What the look-up remembers: per row, the bytes it was read from and whose row it is. One derivation per row per unlock; a row whose bytes changed is asked again. It holds the full
 * ids of the book, so it is in memory only and is dropped at every lock and every identity switch. The map is REPLACED then, never emptied: a look-up that is still running fills the
 * old one, which nothing reads any more.
 */
type PeopleMemory = Map<string, { row: Record<string, unknown>; who: PersonRow }>;
let _people: PeopleMemory = new Map();
/** The same for the block question: every full id a row stands for (personIdsOfRow), under the same terms. Asked for every answer that arrives, so without it anybody who ever had an invite could make this device work through the keys of the whole book, again and again. */
let _idsOfRows = new Map<string, { row: Record<string, unknown>; ids: string[] }>();
/** The same for the book's manifest: the id and version inside each sealed row, under the same terms. Without it every single write opens the whole book again. */
let _entries = new Map<string, { row: Record<string, unknown>; entry: ManifestEntry }>();
onSessionLock(() => { _people = new Map(); _idsOfRows = new Map(); _entries = new Map(); });
/** The manifest entries of the book as it is stored now. A row that was opened before in this unlock, and whose bytes are the same, isn't opened again; one that doesn't open is an error, as in getAllContacts. */
async function storedEntries(owner: string): Promise<ManifestEntry[]> {
  const rows = await rowsInUse(owner, await txGetByIndex<Record<string, unknown>>('contacts', 'owner', owner));
  const snap = rows.some(openedWithKey) ? sealSnapshot() : null;
  const remembered = _entries;
  const held = new Set<string>();
  const entries = await Promise.all(rows.map(async (row) => {
    const key = `${owner}|${String(row.id)}`;
    held.add(key);
    const known = remembered.get(key);
    if (known && sameStoredRow(known.row as StoredRow, row as StoredRow)) return known.entry;
    const entry = toManifestEntry(await decryptContactIfNeeded(row));
    remembered.set(key, { row, entry });
    return entry;
  }));
  for (const key of remembered.keys()) if (key.startsWith(`${owner}|`) && !held.has(key)) remembered.delete(key);
  if (snap) assertLive(snap);
  return entries;
}
/** For tests: how many rows are remembered. */
export function rememberedPeopleForTests(): number { return _people.size; }

/** Whose row is each of these (rows in use of one owner)? `closed` = sealed rows that this session's key does not open. A lock on the way is an error, never a closed row. */
async function peopleOf(owner: string, rows: Array<Record<string, unknown>>): Promise<{ people: PersonRow[]; closed: Array<Record<string, unknown>> }> {
  const snap = rows.some(openedWithKey) ? sealSnapshot() : null;
  const remembered = _people;
  const people: PersonRow[] = [], closed: Array<Record<string, unknown>> = [];
  const held = new Set<string>();
  for (const row of rows) {
    if (typeof row.id !== 'string') continue;
    const key = `${owner}|${row.id}`;
    held.add(key);
    const known = remembered.get(key);
    if (known && sameStoredRow(known.row as StoredRow, row as StoredRow)) { people.push(known.who); continue; }
    let rec: ContactRecord;
    try { rec = await decryptContactIfNeeded(row); } catch { if (snap) assertLive(snap); closed.push(row); continue; }
    people.push(await rememberedPerson(row, rec, remembered));
  }
  for (const key of remembered.keys()) if (key.startsWith(`${owner}|`) && !held.has(key)) remembered.delete(key);
  if (snap) assertLive(snap);
  return { people, closed };
}

/** Does this row's blinded index name that spelling, under the owner's own key or the one from before the migration? */
async function indexNames(owner: string, row: Record<string, unknown>, fingerprint: string): Promise<boolean> {
  if (!_contactKeys) throw new Error('Session locked — cannot look a contact up');
  const held = row.fingerprint;
  return typeof held === 'string' && (held === (await blindFingerprint(await ownerOwnIndexKey(owner), fingerprint)) || held === (await blindFingerprint(_contactKeys.indexKey, fingerprint)));
}

/**
 * THE INDEX NEVER STOPS A WRITE. `stored` is a row about to be written; its index value is unique in the whole store, so a value that another row holds would fail the commit.
 *  - Held by a row of this owner that is in use: the index is put right for every row in use, from what each one's seal says. When two rows have the same value, the one that answers
 *    for the person keeps it.
 *  - Held by anything else (another identity's row, a row that is not used): that row stays as it is, and `stored` goes in WITHOUT an index. Nobody is looked up by it any more; a
 *    later write puts it back when the value is free.
 * Returns what has to happen in the same commit, before the row is written. `gone` = rows this commit deletes anyway.
 */
async function freeIndexFor(owner: string, stored: Record<string, unknown>, next: ContactRecord, gone: ReadonlySet<string> = new Set()): Promise<{ expects: Expect[]; ops: TxOp[] }> {
  const none = { expects: [], ops: [] };
  const holderOf = async (value: string) => (await txGetByIndex<Record<string, unknown>>('contacts', 'fingerprint', value)).find((r) => !gone.has(String(r.id)));
  if (typeof stored.fingerprint !== 'string') return none;
  const holder = await holderOf(stored.fingerprint);
  if (!holder || holder.id === stored.id) return none;
  const rows = (await rowsInUse(owner, await txGetByIndex<Record<string, unknown>>('contacts', 'owner', owner))).filter((r) => !gone.has(String(r.id)));
  if (!rows.some((r) => r.id === holder.id)) { delete stored.fingerprint; return none; }
  const { people } = await peopleOf(owner, rows);
  const mine = await personRowOf(String(stored.id), next);
  const ik = await indexKeyFor(owner);
  const want = new Map<string, string>(); // value -> the row that gets it
  const valueOf = new Map<string, string>([[mine.id, stored.fingerprint]]);
  for (const who of [...people.filter((p) => p.id !== mine.id), mine].sort(answersBefore)) {
    const raw = rows.find((r) => r.id === who.id);
    if (who.id !== mine.id) { const fp = ((await decryptContactIfNeeded(raw)).fingerprint ?? '').trim(); if (fp) valueOf.set(who.id, await blindFingerprint(ik.key, fp)); }
    const value = valueOf.get(who.id);
    if (value === undefined || want.has(value)) continue;
    const at = await holderOf(value);
    if (!at || rows.some((r) => r.id === at.id)) want.set(value, who.id); // free, or held by a row that is put right here
  }
  if (want.get(stored.fingerprint) !== stored.id) delete stored.fingerprint;
  const expects: Expect[] = [], cleared: TxOp[] = [], set: TxOp[] = [];
  for (const raw of rows) {
    const value = valueOf.get(String(raw.id));
    const right = value !== undefined && want.get(value) === raw.id ? value : undefined;
    if (raw.fingerprint === right && raw.id !== stored.id) continue;
    const bare = { ...withoutForeignIdentityFields(raw) };
    delete bare.fingerprint;
    if (raw.id !== stored.id) expects.push({ store: 'contacts', key: String(raw.id), expected: raw as StoredRow });
    cleared.push({ store: 'contacts', value: bare }); // every wrong value goes first, so no two rows hold one value at any moment of the commit
    if (right !== undefined && raw.id !== stored.id) set.push({ store: 'contacts', value: { ...bare, fingerprint: right } });
  }
  return { expects, ops: [...cleared, ...set] };
}

/** 'joined-strict' is 'joined' that throws when the identity list is there but can't be read, instead of leaving every DID out. */
export async function getAllContacts(ownerFingerprint: string, pins?: Expect[], view: 'joined' | 'joined-strict' | 'stored' = 'joined'): Promise<ContactRecord[]> {
  const memory = _people;
  const recs = await rowsInUse(ownerFingerprint, await txGetByIndex<Record<string, unknown>>('contacts', 'owner', ownerFingerprint));
  if (pins) for (const raw of recs) pins.push({ store: 'contacts', key: String(raw.id), expected: raw });
  if (view === 'stored') return Promise.all(recs.map(decryptContactIfNeeded));
  const identities = await identityMap(ownerFingerprint, pins, view === 'joined-strict');
  return Promise.all(recs.map(raw => openContact(raw, identities, memory)));
}

/** A contact row of this book does not open. The book screens show one neutral line for it (never a count or a name), and refuse their writes while it lasts. */
// The refusal class lives in a leaf module so the shared error mappers can recognise it without importing this store.
export { UnreadableContactRows };

/**
 * Before a write a book screen starts: the whole book must open. A row that does not open could be a blocked person's blocked row, and its person is unknown (the fingerprint
 * is inside the seal), so a write on a readable twin could undo that block's effect. While any row does not open: UnreadableContactRows, nothing written. A locked session
 * throws as it does everywhere (it is not an unreadable row).
 */
export async function assertBookOpens(ownerFingerprint: string): Promise<void> {
  const { unreadable } = await listReadableContacts(ownerFingerprint);
  if (unreadable > 0) throw new UnreadableContactRows();
}

/**
 * The book as the two BOOK SCREENS read it (Home and the contacts screen): every row that opens, and HOW MANY did not. A sealed row whose ciphertext does not open
 * is skipped here, never repaired, rewritten or deleted (the decrypt guard is untouched and still refuses it). Only the screens use this: every other reader
 * keeps getAllContacts, which fails closed on such a row. A locked session is not an unreadable row: it throws, as getAllContacts does.
 */
export async function listReadableContacts(ownerFingerprint: string): Promise<{ contacts: ContactRecord[]; unreadable: number }> {
  const memory = _people;
  const recs = await rowsInUse(ownerFingerprint, await txGetByIndex<Record<string, unknown>>('contacts', 'owner', ownerFingerprint));
  if (!_sessionKey && recs.some(openedWithKey)) throw new Error('Session locked — cannot decrypt contact');
  const identities = await identityMap(ownerFingerprint);
  const opened = await Promise.all(recs.map((r) => openContact(r, identities, memory).then((c) => c, () => null)));
  if (!_sessionKey && recs.some(openedWithKey)) throw new Error('Session locked — cannot decrypt contact'); // locked during the reads: not unreadable rows
  const contacts = opened.filter((c): c is ContactRecord => c !== null);
  return { contacts, unreadable: opened.length - contacts.length };
}

// ── enc-b B5: on-unlock heal + book-integrity establish/verify ────
function contactIntegritySettingKey(ownerFingerprint: string): string {
  return `contact_integrity:${ownerFingerprint}`;
}

/**
 * Read the book-integrity status for an owner: 'corrupt' if the last unlock found a manifest mismatch
 * (→ prompt cloud restore), else 'ok'. This is a UX hint, not a security control — the manifest MAC is
 * the tamper-evidence; the flag just surfaces it. (Spec point 5: MAC-fail → cloud restore = wiring.)
 */
export async function getContactBookIntegrity(ownerFingerprint: string): Promise<'ok' | 'corrupt'> {
  const flag = await txGet<{ key: string; value: string }>('settings', contactIntegritySettingKey(ownerFingerprint));
  return flag?.value === 'corrupt' ? 'corrupt' : 'ok';
}

/**
 * Heal legacy plaintext contacts to encrypted-at-rest, then establish or verify each owner's book
 * manifest. Called from initSessionKey once the session + contact subkeys are set.
 *  - Idempotent: encrypted records (enc_version present) are skipped.
 *  - Crash-safe/resumable: each record is re-encrypted with txPut OVERWRITE (never delete-then-write),
 *    so a crash mid-sweep just leaves the remainder for the next unlock.
 *  - Manifest-neutral migration: encrypting a record changes neither its id nor its version, so the
 *    {id,version} manifest stays valid across the sweep; we (re)establish/verify once at the end.
 *  - Best-effort: never throws into the unlock path. A manifest MISMATCH sets a per-owner corrupt flag
 *    (settings:contact_integrity:${owner}) for the recovery/cloud-restore UI — it does not raise.
 */
let _healReport = { rowsStripped: 0, fieldsStripped: 0 };
/** What the last unlock heal dropped from plaintext-shape rows before sealing them (counted, not shown on any screen). */
export function getUnlockHealReport(): { rowsStripped: number; fieldsStripped: number } { return { ..._healReport }; }

/**
 * ONE owner's book manifest, over the given (decrypted) book: establish it when the owner has none (first run, after an upgrade, or after the legacy-device step removed a
 * stray one), otherwise VERIFY it and, on a mismatch, set the owner's integrity flag for the recovery screen (never raise, never silently re-anchor a book that a
 * passphrase already anchored). The unlock runs it for every verified owner; the mixed-device unlock runs it for the owner it just verified. Throws when it cannot finish.
 * The establish is one compare-and-commit expecting no manifest row, so a manifest written meanwhile is never overwritten.
 */
async function establishOrVerifyContactManifest(owner: string, book: ContactRecord[]): Promise<void> {
  if (!_contactKeys) throw new Error('Session locked — cannot compute contact manifest (enc-b fail-closed)');
  const entries = book.map(toManifestEntry);
  const existing = await txGet<{ key: string; value: string }>('settings', contactManifestSettingKey(owner));
  if (!existing) {
    const snap = sealSnapshot(); // taken BEFORE the manifest is built, so the MAC and the write are judged by the same session
    const op = await buildContactManifestOp(owner, entries);
    if (!(await sealedCommit(await openDB(), [{ store: 'settings', key: contactManifestSettingKey(owner), expected: null }, epochExpectOf(snap)], [op]))) {
      throw new Error('a contact manifest was written while this one was being established');
    }
    return;
  }
  const ok = await verifyManifestMAC(_contactKeys.manifestKey, entries, entries.length, existing.value);
  if (!ok) {
    await txPut('settings', { key: contactIntegritySettingKey(owner), value: 'corrupt' }, { plain: true });
    console.warn(`[enc-b] contact book manifest MISMATCH for ${owner} — flagged for recovery`);
  } else {
    // Book verifies → clear any stale corrupt flag from a prior false-alarm/repair.
    await txDelete('settings', contactIntegritySettingKey(owner), { plain: true }).catch(() => {});
  }
}

async function migrateAndVerifyContactsOnUnlock(): Promise<void> {
  if (!_sessionKey || !_contactKeys) return; // guard; never called locked
  _healReport = { rowsStripped: 0, fieldsStripped: 0 };
  let stored: Array<Record<string, unknown>>;
  try {
    stored = await txGetAll<Record<string, unknown>>('contacts');
  } catch {
    return; // store unavailable — nothing to do this unlock
  }
  if (stored.length === 0) return; // fresh identity / empty book

  // 1. An old book is sealed whole, with its first manifest, in one commit. A plaintext row in a book that was sealed before is left where it is and never used.
  // 2. Then each verified owner's manifest is established or verified over the rows in use. One owner per try: a throw for one does not skip the others.
  for (const owner of new Set(stored.map((r) => String(r?.owner_fingerprint)))) {
    if (!_unlockVerifiedOwners.has(owner)) continue;
    try {
      const healed = await healOwnerBook(owner);
      if (healed === 'lost') { console.warn('[enc-b] contact migration: the book changed while it was sealed (retries next unlock)'); continue; }
      const book = await getAllContacts(owner);
      if (book.length > 0 || healed === 'planted') await establishOrVerifyContactManifest(owner, book);
    } catch (e) {
      console.warn('[enc-b] contact heal or manifest skipped for one owner this unlock', (e as { name?: unknown })?.name);
    }
  }
}

/**
 * The unlock privacy sweep's decision, pure: for the record held NOW, the patch that clears open_visibility on a contact that is not trusted
 * (a non-trusted contact must not carry it), or an empty patch when there is nothing to do (it is trusted, or it is already private). Other
 * share settings and every other metadata key are kept. `edgeTrusted` is the reveal derivation: an explicit `trusted: false` wins over trust_level.
 */
export function clearOpenVisibilityIfUntrusted(fresh: ContactRecord): Partial<ContactRecord> {
  const md = (fresh.metadata as Record<string, unknown> | undefined) ?? {};
  const ss = (md.share_settings as { open_visibility?: boolean } | undefined) ?? {};
  if (edgeTrusted(fresh as { trusted?: boolean; trust_level?: string }) || ss.open_visibility !== true) return {};
  return { metadata: { ...md, share_settings: { ...ss, open_visibility: false } } } as Partial<ContactRecord>;
}

/**
 * piece-1 / #111-LEGACY sweep (survivor-safety, Archie do-no-harm ruling #158835). The two-layer reveal
 * drops `&& e.trusted` from getKnownPeers — FIX B's read-side mask over legacy untrusted-open edges
 * (#111 FIX A was handler-only, no migration → pre-FIX-A untrust left open_visibility SET). Without this,
 * the drop REVEALS them = unhonored-severance surfacing. This clears open_visibility on every NON-trusted
 * contact → "no untrusted-open edge" true-by-construction → the drop has zero transitional-reveal. Must
 * land WITH the drop. Idempotent (re-run clears nothing new), best-effort (never throws into unlock).
 *
 * ★★ TRUSTED-DEFINITION CONSISTENCY (Athena #158853): `trusted` here MUST match the REVEAL's derivation
 * (contact-edge.ts: `c.trusted ?? (trust_level === 'verified' || 'trusted')`), NOT trust_level-only — an
 * explicit `c.trusted === false` WINS over trust_level (?? short-circuits on the explicit false), so a
 * {trusted:false, trust_level:'trusted'} edge (which the reveal HIDES) is swept and no clamp/reveal gap reopens.
 */
async function migratePerContactPrivacyOnUnlock(): Promise<void> {
  if (!_sessionKey || !_contactKeys) return;
  let stored: Array<Record<string, unknown>>;
  try { stored = await txGetAll<Record<string, unknown>>('contacts'); } catch { return; }
  for (const rec of stored) {
    if (!_unlockVerifiedOwners.has(String(rec?.owner_fingerprint)) || !openedWithKey(rec)) continue; // still plaintext after the heal: unused, or waiting for the next unlock
    try {
      const c = await decryptContactIfNeeded(rec);
      // ★★ edgeTrusted (shared reveal derivation): explicit c.trusted===false WINS over trust_level (?? semantics).
      const trusted = edgeTrusted(c as { trusted?: boolean; trust_level?: string });
      const md = (c.metadata as Record<string, unknown>) ?? {};
      const ss = (md.share_settings as { open_visibility?: boolean }) ?? {};
      if (!trusted && ss.open_visibility === true) {
        // Honor the severance: a non-trusted contact must not carry open_visibility (two-layer: UI only
        // sets open_vis on trusted; any untrusted-open edge is legacy #111 drift). Preserve other share_settings.
        // Decided again on the record held when the write runs: a change since the snapshot above (now trusted, or already private) wins.
        // A write that protects the owner: it takes the book lock (shared) and the contact's lock so another tab's poll cannot make it lose its comparison.
        await withSafetyWrite(c.id, () => updateContact(c.id, clearOpenVisibilityIfUntrusted));
      }
    } catch (e) {
      console.warn('[piece-1] #111-legacy privacy sweep skipped a record (retries next unlock)', e);
    }
  }
}

/**
 * #593 affirm-wire removal — one-time, idempotent, logged PURGE of the device-held mutual-trust taint.
 *
 * The removed affirm-wire (deposit→consume→applyMutual) persisted `mutual.{they_trust_me,reciprocal,
 * last_affirm_at}` onto contact records — a device-held "they trust me" bit that is FALSE SECURITY
 * (defeated by inspecting the device). The wire is code-ripped; this scrubs the values it ALREADY WROTE
 * on existing stores (dev users + any two-seat that consumed an affirmation) so the taint doesn't linger.
 *
 * DO-NO-HARM SCOPE (what Flint co-verifies, all-bearers): touches ONLY the three affirm-wire bits — it
 * NEVER touches the owner's own sovereign trust (trusted / trust_level / trusted_since / trust_history) or
 * the rest of the book. `mutual.last_sync` (a benign interaction timestamp, not taint) is PRESERVED;
 * `last_affirm_at` is dropped. Idempotent: a record already at the benign default is skipped (no write),
 * so re-running every unlock is a no-op. Best-effort: a per-record hiccup leaves it for the next unlock
 * and never throws into the unlock path. Mutual is re-grounded on the blind PSI intersection (#588).
 *
 * Runs over txGetAll('contacts') = EVERY contact across ALL owner books in the store (all bearers).
 */
async function purgeAffirmWireMutualTaintOnUnlock(): Promise<void> {
  if (!_sessionKey || !_contactKeys) return;
  let stored: Array<Record<string, unknown>>;
  try { stored = await txGetAll<Record<string, unknown>>('contacts'); } catch { return; }
  let scrubbed = 0;
  for (const rec of stored) {
    if (!_unlockVerifiedOwners.has(String(rec?.owner_fingerprint)) || !openedWithKey(rec)) continue; // still plaintext after the heal: unused, or waiting for the next unlock
    try {
      const c = await decryptContactIfNeeded(rec);
      const res = scrubAffirmWireMutual(c.mutual);
      if (!res.changed) continue; // idempotent: already at the benign default → no write
      // Write ONLY the scrubbed `mutual` — nothing else on the record is touched.
      await updateContact((c as { id: string }).id, { mutual: res.mutual } as Partial<ContactRecord>);
      scrubbed++;
    } catch (e) {
      console.warn('[#593] affirm-wire mutual-taint purge skipped a record (retries next unlock)', e);
    }
  }
  if (scrubbed > 0) console.info(`[#593] purged device-held mutual-trust taint from ${scrubbed} contact record(s)`);
}

/**
 * enc-b Blocker-C (eager-migrate half): on unlock, proactively re-encrypt any plaintext-fallback
 * records in the four identity stores (keys / pq_keys / vaults / shards). loadKey/loadPQKeys/loadVault/
 * loadShards already lazy-migrate a plaintext record to encrypted-at-rest as a side effect when the
 * session is unlocked — but only for records that are READ. Recovery material (esp. shards) is read
 * rarely, so a written-never-read-post-unlock plaintext record would otherwise sit exposed indefinitely.
 * Eager-calling the loaders once per identity on unlock heals those stragglers. No re-key (same
 * _sessionKey the lazy path uses). Best-effort: never throws into the unlock path.
 *
 * NOTE: this is the SAFE half of Blocker-C. The OTHER half — removing the `else { plaintext }` fallback
 * branches so storeKey/storePQKeys/storeVault/storeShards are fail-closed — is DEFERRED: a caller audit
 * found live paths (importAll JSON restore, the passphrase-free seed/recovery-code restore, two vault-
 * restore branches) that write identity key material while the session is still locked, so fail-closing
 * as-is would break restore/recovery. That removal needs those paths fixed first + a product decision on
 * the passphrase-free recovery path. Escalated to Flint (security) + Archie (product).
 */
async function eagerMigrateIdentityStoresOnUnlock(): Promise<void> {
  if (!_sessionKey) return; // guard; never called locked
  let identities: IdentityRecord[];
  try {
    identities = await listIdentities();
  } catch {
    return;
  }
  for (const idRec of identities) {
    const fp = idRec.fingerprint;
    if (!_unlockVerifiedOwners.has(fp)) continue;
    try { await loadKeyChecked(fp, 'public-only'); } catch (e) { console.warn('[enc-b] eager key migrate skipped', fp, (e as { name?: unknown })?.name); }
    try { await loadPQKeysChecked(fp, 'public-only'); } catch (e) { console.warn('[enc-b] eager pq_keys migrate skipped', fp, (e as { name?: unknown })?.name); }
    try { await loadVault(fp); } catch (e) { console.warn('[enc-b] eager vault migrate skipped', fp, e); }
    try { await loadShards(fp); } catch (e) { console.warn('[enc-b] eager shards migrate skipped', fp, e); }
  }
}

export async function searchContacts(ownerFingerprint: string, query: string): Promise<ContactRecord[]> {
  const contacts = await getAllContacts(ownerFingerprint);
  const q = query.toLowerCase();
  return contacts.filter(c =>
    c.name?.toLowerCase().includes(q) ||
    c.email?.toLowerCase().includes(q) ||
    c.fingerprint?.toLowerCase().includes(q)
  );
}

// ── Export / Import (full sovereign backup) ──────────────────────

export interface SovereignBackup {
  version: '1.0';
  exported_at: string;
  identity: any;
  keys?: { privateKey: string; passphrase: string };
  pq_keys?: any;
  vault?: any;
  shards?: ShardsData;
  // piece-2: the serialized device-mailbox keypair (secrets) — carried under includePrivateKeys so a
  // restore preserves onion mailbox continuity (no mailbox_fp churn on migration). Optional/absent on
  // pre-feature backups; a malformed value is skipped on import (a fresh mailbox inits on unlock).
  device_mailbox?: ReturnType<typeof serializeMailboxKeypair>;
  // task #714 R2a: the owner's GLOBAL delivery-receipt default, so a restore keeps it. Optional/absent on older backups (a restore then asks).
  // A plaintext file is untrusted: importAll accepts only 'off' from it. The passphrase-authenticated vault may carry any of the three.
  delivery_receipts_default?: DeliveryDefaultValue;
  contacts: ContactRecord[];
}

/**
 * What locks the backup file of an identity whose keys need the second secret: the recovery envelope and W. null = another kind of identity, whose file is as before.
 * Without the envelope the recovery words could never bring it back from the file, and without W the file has no lock: no file, then. The caller wipes `fileKey`.
 */
export async function readFileLockParts(fingerprint: string): Promise<{ envelope: KeyVault; fileKey: Uint8Array } | null> {
  if (!marksSecret(await loadIdentity(fingerprint))) return null;
  const envelope = await readEnvelopeHere(fingerprint);
  if (!envelope) throw new BackupWithoutEnvelope();
  const fileKey = await loadFileKey(fingerprint);
  if (!fileKey) throw new BackupWithoutFileKey();
  return { envelope, fileKey };
}

export async function exportAll(fingerprint: string, includePrivateKeys: boolean = false, book?: 'defer-book'): Promise<SovereignBackup> {
  const identity = await loadIdentity(fingerprint);
  if (!identity) throw new Error('Identity not found');

  const backup: SovereignBackup = {
    version: '1.0',
    exported_at: new Date().toISOString(),
    identity,
    contacts: book === 'defer-book' ? [] : await getAllContacts(fingerprint, undefined, 'stored'),
  };
  // Only a record we could READ is exported; an absent or unreadable one is left out, never guessed.
  const delivery = await readDeliveryDefault(fingerprint);
  if (delivery.state === 'ok') backup.delivery_receipts_default = delivery.rec.value;

  if (includePrivateKeys) {
    // The one way out for this kind of identity is the locked file without keys (vault-v5.ts), made by the vault export.
    if (marksSecret(identity)) throw new KeysInNoFile();
    backup.keys = await loadKey(fingerprint) ?? undefined;
    backup.pq_keys = await loadPQKeys(fingerprint) ?? undefined;
    backup.vault = await loadVault(fingerprint) ?? undefined;
    if (!madeFromWords(identity) && backup.vault?.shamir?.threshold !== 0) {
      const shards = await loadShards(fingerprint);
      if (shards) backup.shards = shards;
    }
    // Device mailbox is a liveness nicety, not a launch-blocker — a corrupt one must NOT fail the
    // whole (critical-key) backup, so guard the read rather than letting a decrypt-fail throw propagate.
    try {
      const dmbKp = await loadDeviceMailbox(fingerprint);
      if (dmbKp) backup.device_mailbox = serializeMailboxKeypair(dmbKp);
    } catch (e) {
      console.warn('[export] device-mailbox skipped (present but unreadable)', e);
    }
  }

  return backup;
}

/**
 * Plaintext JSON backup is untrusted. Drop claimed trust / owner_verify / Gate
 * provenance so a crafted file cannot land Trusted, a fake verify mark, or a
 * Grow-Gate holding-room row. Persistence still goes through addContact
 * (fail-closed fingerprint↔key binding). Encrypted vault restore is unchanged.
 */
export function contactFromPlaintextBackup(
  raw: ContactRecord,
): Omit<ContactRecord, 'id' | 'added_at' | 'owner_fingerprint'> {
  // The owner-made state (stamp, grant, mutual, distress) comes off through the ONE shared list; the import-only provenance is dropped here.
  // The fields the store never keeps come off here too, by the same function: a keyless person is recognised by their metadata, so the file's row and the stored one must lose the same.
  const next: Record<string, unknown> = { ...withoutForeignIdentityFields(stripOwnerMadeState(raw as unknown as Record<string, unknown>).clean) };
  delete next.id;
  delete next.added_at;
  delete next.owner_fingerprint;
  delete next.grow_gate;
  delete next.grow_invite_nonce;
  delete next.grow_mint_channel;
  // A file never says which signed card a beacon key came from: the signer is written only by the intake of a verified card (a key kept from a file stays signerless).
  delete next.beacon_key_signer;
  // Nor does it say that a mailbox block came from a signed card: a block that matches itself is kept WITHOUT the mark. So nothing is ever sealed to it, and the person's own marked card takes its place.
  const block = validateMailboxPublic(next.device_mailbox);
  if (block) next.device_mailbox = block; else delete next.device_mailbox;
  // An untrusted file may only TIGHTEN the delivery-receipt choice for a contact; 'on' (or anything else) is dropped.
  const dr = restrictOnly(next.delivery_receipts);
  if (dr) next.delivery_receipts = dr; else delete next.delivery_receipts;
  next.trust_level = 'known';
  next.verification = { method: 'none', verified_at: null };
  if (next.metadata && typeof next.metadata === 'object') {
    const meta = { ...(next.metadata as Record<string, unknown>) };
    delete meta.grow_gate;
    delete meta.grow_invite_nonce;
    delete meta.grow_mint_channel;
    // What other people's frames say about me is learned only from a verified frame, never from a file.
    delete meta[SHOWS_ME_KEY];
    // The owner's ANSWER about showing this person is never taken from a file: somebody who comes in this way is private until the owner is asked. The legacy flag may
    // still tighten (per_contact_private: true is kept).
    if (meta.share_settings && typeof meta.share_settings === 'object' && !Array.isArray(meta.share_settings)) {
      const kept: Record<string, unknown> = { ...(meta.share_settings as Record<string, unknown>) };
      delete kept[KNOW_CHOICE_KEY];
      delete kept[KNOW_ORIGIN_KEY]; // a file's claim about who added them is dropped too
      meta.share_settings = kept;
    }
    next.metadata = meta;
  }
  return next as Omit<ContactRecord, 'id' | 'added_at' | 'owner_fingerprint'>;
}

export type PlaintextImportReport = {
  fingerprint: string;
  kept: number;
  skipped: number;
  /** Rows the device already held (the same contact from an earlier run, or one added since). Not added again, never overwritten. */
  alreadyPresent: number;
  /** Existing rows whose block this restore SET because the backup had them blocked (it never clears one). */
  blockTightened: number;
  /** How many of those were on this device before the restore. Only they were "already here" AND changed. */
  blockTightenedHere: number;
  /** Rows that were on this device before the restore, shown here, that the backup didn't show: now private. A backup never shows anybody. */
  hiddenAgainHere: number;
  /** The file's recovery-pieces record was not a usable set, so it was left out and the rest was restored, AND this device holds no record of its own after the import. The screen says so; this device does not know who holds the pieces. */
  shardsDropped?: true;
};

/** Owner-facing tally. Unbindable rows never persist; they are counted, not hidden. */
export function formatPlaintextImportReport(report: Pick<PlaintextImportReport, 'kept' | 'skipped'>): string {
  const known = `${report.kept} landed Known`;
  if (report.skipped <= 0) return known;
  return `${known}, ${report.skipped} skipped (key didn't match)`;
}

/**
 * Fail-closed identity binding for an untrusted plaintext backup. Refuse before any
 * IndexedDB write so a forged fingerprint leaves no partial state.
 */
export async function assertPlaintextBackupIdentityBinds(backup: SovereignBackup): Promise<string> {
  const fingerprint = (backup.identity?.identity?.fingerprint || '').trim();
  if (!fingerprint) throw new Error('Invalid backup: no fingerprint');
  const identityPub = backup.identity?.identity?.public_key || '';
  const identityPq = backup.identity?.post_quantum;
  if (!(await fingerprintMatchesKey(fingerprint, identityPub, {
    kem_public_key: identityPq?.kem_public_key,
    sig_public_key: identityPq?.sig_public_key,
  }))) {
    throw new Error(
      'fingerprint↔key binding failed — refusing to persist an identity whose fingerprint does not match its public key',
    );
  }
  return fingerprint;
}

/**
 * importAll cannot store imported keys without an unlocked passphrase session (they are encrypted at rest, never stored in the clear). Not a wrong-password
 * error: the file may have opened perfectly. Callers decide on `code`, never on the message text.
 */
export class PlaintextImportNeedsSession extends Error {
  readonly code = 'needs-device-passphrase' as const;
  constructor() { super('Set or enter your device passphrase before importing a plaintext backup — imported keys are encrypted at rest, never stored in the clear.'); this.name = 'PlaintextImportNeedsSession'; }
}

// DEVICE_PASSWORD_MIN lives in device-password.ts (pure) so the restore sentences read the same constant; it is re-exported here for every existing importer.
export { DEVICE_PASSWORD_MIN };

/**
 * A restore on a device with no session needs a password to protect the restored keys at rest, and neither the file's own password (absent, or shorter than
 * DEVICE_PASSWORD_MIN) nor a chosen one is usable. Thrown BEFORE any write; the screen asks for a new device password and tries again.
 */
export class DevicePasswordRequired extends Error {
  readonly code = 'needs-device-password' as const;
  constructor() { super(`Choose a device password of at least ${DEVICE_PASSWORD_MIN} characters before this backup is saved.`); this.name = 'DevicePasswordRequired'; }
}

/** The fields that say two KEYLESS contacts are the same row. Exact equality only: a near-duplicate is a new row, never a merge. */
const KEYLESS_MATCH_FIELDS = ['name', 'email', 'metadata'] as const;

function stableStringify(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(stableStringify).join(',')}]`;
  if (v && typeof v === 'object') {
    const o = v as Record<string, unknown>;
    return `{${Object.keys(o).sort().map((k) => `${JSON.stringify(k)}:${stableStringify(o[k])}`).join(',')}}`;
  }
  return JSON.stringify(v ?? null);
}

/** The block flag is not part of who a contact IS: a row blocked in the backup and the same row unblocked here are the same contact (the restore then tightens it). */
function withoutBlockFlag(metadata: unknown): unknown {
  if (!metadata || typeof metadata !== 'object' || Array.isArray(metadata)) return metadata ?? null;
  const rest = { ...(metadata as Record<string, unknown>) };
  delete rest.blocked;
  return Object.keys(rest).length > 0 ? rest : null;
}

/** Nor is what the owner holds ABOUT them: the answer about showing them (share_settings.know_choice, and the old mark share_settings.per_contact_private that applyVisibility writes
 *  in step with it), who added them (share_settings.know_origin) and what their frames said about me (metadata.know_shows_me) are dropped at exactly those paths, so every other
 *  key still has to match. A share_settings left empty by that counts as none. */
function withoutOwnerState(metadata: unknown): unknown {
  const rest = withoutBlockFlag(metadata);
  if (!rest || typeof rest !== 'object' || Array.isArray(rest)) return rest;
  const m = { ...(rest as Record<string, unknown>) };
  delete m[SHOWS_ME_KEY];
  const ss = m.share_settings;
  if (ss && typeof ss === 'object' && !Array.isArray(ss)) {
    const kept = { ...(ss as Record<string, unknown>) };
    delete kept[KNOW_CHOICE_KEY];
    delete kept[KNOW_ORIGIN_KEY];
    delete kept.per_contact_private;
    if (Object.keys(kept).length > 0) m.share_settings = kept; else delete m.share_settings;
  }
  return Object.keys(m).length > 0 ? m : null;
}

function keylessSignature(c: Record<string, unknown>): string {
  return stableStringify(KEYLESS_MATCH_FIELDS.map((f) => (f === 'metadata' ? withoutOwnerState(c[f]) : c[f] ?? null)));
}

/** The backup may only TIGHTEN the answer about showing somebody, as with a block: it lets a row stay shown only when it says shown or holds no answer at all. A private or pending
 *  answer, the old private mark, or anything unreadable there hides them. */
function backupHides(metadata: unknown): boolean {
  const answer = readKnowChoice(metadata);
  return readVisibility(metadata) === 'unreadable' || readsLegacyPrivate(metadata) || (answer !== 'shown' && answer !== 'unasked');
}

/** A block is kept in two places (c.blocked and c.metadata.blocked); a reader may check either. */
function isBlockedEither(c: Record<string, unknown>): boolean {
  const meta = c.metadata as Record<string, unknown> | null | undefined;
  return !!(c.blocked || (meta && typeof meta === 'object' && meta.blocked));
}

/**
 * Persist plaintext contacts via addContact. Unbindable rows skip and are counted.
 *
 * Safe to run again with the same file (a restore that stopped half way): a row the device already holds is counted `alreadyPresent`, not added a second time
 * and never overwritten. A KEYED row is already present when an existing row has its fingerprint, or belongs to the same person. A KEYLESS row is matched as a MULTISET: each incoming row
 * consumes ONE identical existing row (exact equality on KEYLESS_MATCH_FIELDS), so two identical rows in the file come out as exactly two on the device.
 * A backup can only TIGHTEN a contact: when it says blocked and the existing row is not, both block fields are set; it never clears one. When it hides somebody shown here
 * (backupHides), the row is written private through applyVisibility (counted in hiddenAgainHere); the file's own value is never copied. Who added them and what their frames said about me stay as the device holds them.
 */
export async function importPlaintextContacts(
  ownerFingerprint: string,
  contacts: ContactRecord[] | undefined,
): Promise<{ kept: number; skipped: number; alreadyPresent: number; blockTightened: number; blockTightenedHere: number; hiddenAgainHere: number }> {
  let skipped = 0;
  let blockTightened = 0;
  let blockTightenedHere = 0; // of those, the ones who were on this device before the import
  let hiddenAgainHere = 0; // people who were on this device before, shown here, whom the backup didn't show: now private
  // Entries on this device, not rows of the file: a file can hold one person more than once.
  const present = new Set<string>();
  const brought = new Set<string>();
  const incoming = contacts || [];
  const existing: ContactRecord[] = incoming.length > 0 ? await getAllContacts(ownerFingerprint) : [];
  const hereBefore = new Set(existing.map((e) => e.id)); // somebody this same file brought a moment ago was not "already on this device"
  const blockHere = async (id: string) => {
    // M4: a Block from the owner's backup takes the person's set in the same commit, like a tapped one (the flag alone would leave K and the passes behind).
    const here = await getContact(id, ownerFingerprint);
    let setsWrote = false;
    let counted = false; // its own flag: a person with none of the records still moved the viewer counter
    const tightened = await updateContactIfWithin(id, (ex) => (ex.blocked && (ex.metadata as Record<string, unknown> | undefined)?.blocked ? null : { blocked: true, metadata: { ...((ex.metadata as object) || {}), blocked: true } }), async (snap) => {
      const sets = await personSetsLeaveRows(ownerFingerprint, here ? ((await idOfEntry(here)) ?? here.fingerprint) : '', undefined, snap);
      setsWrote = sets.took;
      counted = sets.counted;
      return sets;
    });
    if (setsWrote) fireTrustEvidenceChange(ownerFingerprint);
    if (counted) clearKnowViewerGoneSoon(ownerFingerprint);
    if (!tightened.applied) return;
    blockTightened++;
    if (hereBefore.has(id)) blockTightenedHere++;
  };
  const hideHere = async (id: string) => {
    const hidden = await updateContactIf(id, (ex) => (readVisibility(ex.metadata) === 'visible' ? { metadata: applyVisibility(ex.metadata, false) as ContactRecord['metadata'] } : null));
    if (hidden.applied && hereBefore.has(id)) hiddenAgainHere++;
  };
  const byFingerprint = new Map<string, ContactRecord>();
  const keylessPool = new Map<string, ContactRecord[]>();
  for (const e of existing) {
    if (e.fingerprint && (e.public_key || '').trim()) byFingerprint.set(e.fingerprint, e);
    else {
      const sig = keylessSignature(e as Record<string, unknown>);
      keylessPool.set(sig, [...(keylessPool.get(sig) ?? []), e]);
    }
  }
  for (const contact of incoming) {
    try {
      const next = contactFromPlaintextBackup(contact) as Record<string, unknown>;
      const backupBlocked = isBlockedEither(contact as Record<string, unknown>);
      const keyed = !!((next.public_key as string) || '').trim();
      let match: ContactRecord | undefined;
      if (keyed) {
        match = byFingerprint.get(next.fingerprint as string); // under another spelling the add below finds them, by their keys
      } else {
        const sig = keylessSignature(next);
        const pool = keylessPool.get(sig);
        if (pool && pool.length > 0) { match = pool.shift(); }
      }
      if (match) {
        if (backupBlocked && !(match.blocked && (match.metadata as Record<string, unknown> | undefined)?.blocked)) {
          await blockHere(match.id);
        }
        const fileMeta = (contact as { metadata?: unknown }).metadata; // the file's own row, not the sanitized one
        if (backupHides(fileMeta)) await hideHere(match.id);
        (hereBefore.has(match.id) ? present : brought).add(match.id);
        continue;
      }
      if (backupBlocked) { next.blocked = true; next.metadata = { ...((next.metadata as object) || {}), blocked: true }; }
      const stored = await addContactFromFile(ownerFingerprint, next as Omit<ContactRecord, 'id' | 'added_at' | 'owner_fingerprint'>);
      if (backupBlocked && admitContact(stored)) await blockHere(stored.id); // they were here already, under another spelling or added by another tab just now: the add gave that entry back, and a general add never blocks
      (hereBefore.has(stored.id) ? present : brought).add(stored.id);
    } catch (e) {
      // A row addContact refused is skipped and counted. A write that FAILED is not: it stops the restore, so the same file can be run again.
      if (!(e instanceof ContactRefused)) throw e;
      skipped++;
    }
  }
  return { kept: brought.size, skipped, alreadyPresent: present.size, blockTightened, blockTightenedHere, hiddenAgainHere };
}

export async function importAll(backup: SovereignBackup): Promise<PlaintextImportReport> {
  // 3a/block (Blocker-C, Archie #133842): a plaintext SovereignBackup carries no secret to derive
  // an at-rest key from, so refuse to import unless a passphrase session is already established
  // (the key stores are fail-closed). Block cleanly BEFORE any write — no partial import, no
  // plaintext-at-rest window.
  if (!isSessionUnlocked()) {
    throw new PlaintextImportNeedsSession();
  }
  const fingerprint = await assertPlaintextBackupIdentityBinds(backup);
  await assertOlderFileFits(fingerprint, backup.identity);
  // The pieces record is stored as the file has it, so it is judged here with the other reads, before anything is written. One that is not a usable set is NOT stored, and the rest of the
  // backup still restores: the identity and keys matter more than a record of who holds the pieces. It is never silent when the device is left with no record: the report says so and the screen tells the person.
  const shardsUsable = !backup.shards || (!madeFromWords(backup.identity) && !(await rowHereFromWords(fingerprint)) && backup.vault?.shamir?.threshold !== 0 && backupShardsProblem(backup.shards, fingerprint) === null);
  await assertRestoreKeepsOwnerDomain(fingerprint, '', 'keeps-open-session');
  // Asked once, before the first write: an envelope that is here stays (see importVaultContentsReport).
  const envelopeHere = await readEnvelopeHere(fingerprint);

  await storeIdentity(fingerprint, backup.identity);
  // After the identity: a restore whose first owner write fails then leaves nothing of the owner's here, the install marker included,
  // so its verdict stays 'none' and the person is never told part of it was saved (restore-with-password e2e (k)).
  await renewInstall(fingerprint);
  // A restore: the choice is UNKNOWN on this device unless the file tightens it (a plaintext file may only say 'off').
  await writeDeliveryDefaultIfAbsent(fingerprint, restrictOnly(backup.delivery_receipts_default) === 'off' ? { v: 1, value: 'off' } : { v: 1, value: 'unknown' });

  if (backup.keys) {
    await storeKey(fingerprint, backup.keys.privateKey, backup.keys.passphrase);
  }
  if (backup.pq_keys) {
    await storePQKeys(fingerprint, backup.pq_keys);
  }
  if (backup.vault && !envelopeHere) {
    await storeVault(fingerprint, backup.vault);
  }
  // The pieces belong to the envelope they were made with: beside one that stayed, only pieces of the same recovery secret come in.
  const shardsComeIn = shardsUsable && (!envelopeHere || envelopeHere.master_secret_hash === backup.vault?.master_secret_hash);
  if (backup.shards && shardsComeIn) {
    await storeShards(fingerprint, backup.shards);
  }
  if (backup.device_mailbox) {
    // Validate the untrusted serialized shape BEFORE persisting — a malformed value would store fine
    // but fail every later decrypt (present-but-unreadable → ensure won't overwrite → a soft-lock). On
    // a bad shape, SILENTLY SKIP (this import region is log-free by invariant — skips surface via the
    // returned report, not console): a fresh mailbox inits on next unlock (under-reveal, fail-closed).
    // Only the SHAPE check may skip. A failed WRITE is a failed restore (it surfaces, and the same file can be run again); swallowing it would report
    // "restored" for a device that is missing its mailbox.
    let validShape = true;
    try {
      deserializeMailboxKeypair(backup.device_mailbox);
    } catch {
      validShape = false; /* malformed backup mailbox — skip; a fresh one inits on next unlock (fail-closed under-reveal) */
    }
    if (validShape) await storeDeviceMailbox(fingerprint, backup.device_mailbox);
  }

  // Same persistence gate as importVaultContents: never raw-put a contact from
  // an untrusted file. Unbindable rows skip; the identity import still completes.
  const { kept, skipped, alreadyPresent, blockTightened, blockTightenedHere, hiddenAgainHere } = await importPlaintextContacts(fingerprint, backup.contacts);

  await setActiveFingerprint(fingerprint);
  // A record left out matters only if the device ends up with NO record of its own. Restoring onto a device that already holds a good one (the import is safe to run again) keeps it, and nothing was lost from this
  // device's view, so the screen says nothing. Read after every write; a record this device cannot read counts as none, and a failed read must not fail a restore that has already written.
  let shardsDropped = false;
  if (backup.shards && !shardsComeIn) {
    try { shardsDropped = (await loadShards(fingerprint)) === null; } catch { shardsDropped = true; }
  }
  return { fingerprint, kept, skipped, alreadyPresent, blockTightened, blockTightenedHere, hiddenAgainHere, ...(shardsDropped ? { shardsDropped: true as const } : {}) };
}

export type DeviceUnlock = 'already-open' | 'file-password' | 'new-password';

/**
 * Restore a backup on a device that may have no session yet. The order is the point: every check that only READS runs first, then the session key, then
 * importAll's writes, so a refusal leaves no salt and no session behind.
 *  1. the identity binds to its fingerprint;
 *  2. the restore stays in the owner's passphrase domain (every held key record opens with the password that will be used);
 *  3. the session key is set from: the open session (nothing to do) | the file's own password if it is at least DEVICE_PASSWORD_MIN | a chosen device password.
 *     A device that already holds this owner is never asked for a new password: the file's password must already open what is held.
 * A password shorter than the floor only OPENS the file; it never becomes the device password on a device that did not already use it.
 */
export async function importAllWithPassword(
  backup: SovereignBackup,
  opts: { filePassword?: string; devicePassword?: string } = {},
): Promise<PlaintextImportReport & { deviceUnlock: DeviceUnlock }> {
  const fingerprint = await assertPlaintextBackupIdentityBinds(backup);
  await assertOlderFileFits(fingerprint, backup.identity); // before the session key is set up
  const filePassword = opts.filePassword ?? '';
  const devicePassword = opts.devicePassword ?? '';
  let use: string | null = null;
  let deviceUnlock: DeviceUnlock = 'already-open';
  if (!isSessionUnlocked()) {
    if (await deviceHoldsOwner(fingerprint)) {
      use = filePassword;
      deviceUnlock = 'file-password';
    } else if (filePassword.length >= DEVICE_PASSWORD_MIN) {
      use = filePassword;
      deviceUnlock = 'file-password';
    } else if (devicePassword.length >= DEVICE_PASSWORD_MIN) {
      use = devicePassword;
      deviceUnlock = 'new-password';
    } else {
      throw new DevicePasswordRequired();
    }
  }
  await assertRestoreKeepsOwnerDomain(fingerprint, use ?? '', 'keeps-open-session');
  if (use !== null) await initSessionKey(use);
  // The snapshot is taken after the session step (the device salt is an unlock parameter, not one of this owner's records) and BEFORE the first owner-record write.
  let before: OwnerSnapshot | null = null;
  try { before = await snapshotOwnerRows(fingerprint); } catch { before = null; }
  try {
    const report = await importAll(backup);
    return { ...report, deviceUnlock };
  } catch (err) {
    let after: OwnerSnapshot | null = null;
    try { after = await snapshotOwnerRows(fingerprint); } catch { after = null; }
    tagRestoreWrites(err, restoreWritesVerdict(before, after));
    throw err;
  }
}

/**
 * Persist an already-decrypted .svrnty VaultContents to IndexedDB — the
 * restore-onto-this-device / daily passphrase-unlock path. Converges to the SAME
 * at-rest state as genesis (browser-identity.ts) — encrypted — so a passphrase
 * restore STICKS across reload instead of only hydrating in-memory state (the
 * data-safety launch-blocker: before this, "Open Vault" set React state but wrote
 * nothing → reload = identity lost).
 *
 * AT-REST MODEL (2026-09-11 — Blocker-C fail-closed, Archie #133842): ALL key-material write
 * paths now converge to encrypted-at-rest or fail closed. genesis + this (importVaultContents) +
 * the passphrase-free recovery-code path (restoreIdentityFromSeedVault now requires a device
 * passphrase + initSessionKey before writing) + the encrypted-key import all establish a session
 * key first. The stores (storeKey/storePQKeys/storeVault/storeShards) THROW rather than ever
 * writing plaintext, so there is no plaintext-at-rest window — not even transiently. Plaintext
 * SovereignBackup import (importAll) blocks unless a session is established (no secret to derive
 * an at-rest key from).
 *
 * SECURITY (persist SAFELY, not just persist):
 *  • Self-guarding like addContact: the identity's public_key MUST bind to `fingerprint`
 *    (fingerprintMatchesKey) — a .svrnty file is untrusted-importable, so refuse to
 *    persist a forged identity whose fingerprint does not match its key.
 *  • Contacts go through addContact, inheriting its fail-closed fingerprint↔key binding
 *    (never persist a forged contact) + keyless handling + fingerprint-idempotency.
 *  • AT-REST EQUIVALENCE: the caller MUST initSessionKey() first so keys/pq_keys/vault
 *    are encrypted at rest exactly as genesis stores them (else the plaintext fallback
 *    would be a weaker at-rest form on the restore path).
 * The caller (vaultPassphraseRestore adapter) additionally binds the PRIVATE key to the
 * fingerprint and passes the DERIVED (not merely claimed) fingerprint as `fingerprint`.
 */
export async function importVaultContents(
  contents: VaultContents,
  fingerprint: string,
): Promise<string> {
  return (await importVaultContentsReport(contents, fingerprint)).fingerprint;
}

/** importVaultContents, plus what happened to the contacts: how many restored and which the store refused (named, with a plain reason). */
export async function importVaultContentsReport(
  contents: VaultContents,
  fingerprint: string,
): Promise<{ fingerprint: string } & ListsReport> {
  const fp = (fingerprint || contents.identity?.identity?.fingerprint || '').trim();
  if (!fp) throw new Error('Invalid vault: no fingerprint');

  // Fail-closed identity binding (mirrors addContact): refuse a forged identity before
  // any write, so a rejected vault leaves NO partial state.
  const identityPub = contents.identity?.identity?.public_key || '';
  const identityPq = contents.identity?.post_quantum;
  if (!(await fingerprintMatchesKey(fp, identityPub, {
    kem_public_key: identityPq?.kem_public_key,
    sig_public_key: identityPq?.sig_public_key,
  }))) {
    throw new Error(
      'fingerprint↔key binding failed — refusing to persist an identity whose fingerprint does not match its public key',
    );
  }

  await assertOlderFileFits(fp, contents.identity);
  // The session check that renewInstall made first stays first (the same error), so a locked phone still writes nothing; the install marker
  // itself is renewed after the identity, so a restore whose first owner write fails leaves nothing of the owner's here.
  if (!_sessionKey) throw new Error('Session locked');
  // Read before the write below. Either one says it; a record here that can't be read counts as seed-derived, so its file alone never lets a held root be replaced.
  const seedDerived = madeFromWords(contents.identity) || await rowHereFromWords(fp);
  // Before the first write too. Whoever knows an old file's password can write one with a dead envelope, so an envelope that is here STAYS. Only the
  // restore with the words typed replaces it, because there the words have just opened the new one.
  const envelopeHere = await readEnvelopeHere(fp);
  await storeIdentity(fp, contents.identity);
  await renewInstall(fp);
  const lists = await bringListsBack(fp, contents, { mailboxRoot: contents.keys?.mailbox_auth, seedDerived, envelopeHere: envelopeHere !== null });
  await setActiveFingerprint(fp);
  return { fingerprint: fp, ...lists };
}

/** The backup's own date, null when it has none that can be read. */
export const madeAtOf = (sync: { lastModified?: unknown } | null | undefined): string | null =>
  (typeof sync?.lastModified === 'string' && Number.isFinite(Date.parse(sync.lastModified)) ? sync.lastModified : null);

/** What came back with the lists of a file. */
export interface ListsReport { contacts: VaultContactsReport; latches: RelatchReport; links: LinksRestoreReport; linksInFile: RestoreMark['links']; mailboxRoot: 'restored' | 'kept' | 'refused' | 'missing'; gate: GateRestoreReport; outbound?: OutboundRestoreReport }

/**
 * The lists of an opened file, in the ONE order that is safe: the block list before any path that can deposit something, the mailbox root last. Both roads use it: the password road (v3, v4)
 * and the words with a v5 file, which has no key, no envelope and no root in it, so those steps are skipped there and the root the words made is `given`.
 * `given` is found by the caller before its first write; nothing here reads the identity again to decide it. The caller makes the identity active, after this.
 */
export async function bringListsBack(
  fp: string, contents: Pick<VaultContents, 'trustGraph' | 'sync'> & { keys?: Partial<VaultContents['keys']>; recovery?: VaultContents['recovery'] },
  given: { mailboxRoot: unknown; seedDerived: boolean; envelopeHere: boolean },
): Promise<ListsReport> {
  // A restore: keep what the passphrase-authenticated vault carries (any of the three), else the choice is unknown here. Never overwrites a
  // record this device already holds.
  const carried = (contents.trustGraph as unknown as { delivery_receipts_default?: unknown } | null)?.delivery_receipts_default;
  const carriedParsed = parseDeliveryDefault({ v: 1, value: carried });
  await writeDeliveryDefaultIfAbsent(fp, { v: 1, value: carriedParsed.state === 'ok' ? carriedParsed.rec.value : 'unknown' });
  // The owner's suppression record and removed list ride the PASSPHRASE-AUTHENTICATED vault only (importAll, the plaintext path, never reads them). Strictly parsed and applied by tightening only:
  // a device with no record gets the carried persons and groups with global ON, and a backup's global-off waits for the person's confirmation. Best-effort (see restoreCarriedSuppression).
  await restoreCarriedSuppression(fp, (contents.trustGraph as unknown as { suppression?: unknown } | null)?.suppression, contents.sync?.lastModified);

  const classical = contents.keys?.classical;
  if (classical?.privateKey) {
    await storeKey(fp, classical.privateKey, classical.passphrase);
  }
  if (contents.keys?.pq) {
    await storePQKeys(fp, contents.keys.pq);
  }
  // #588: the beacon secret rides the backup (optional, additive; an old backup has none). Strictly validated, created only if none is held, and a bad or
  // failing record must never fail the restore.
  if (contents.keys?.beacon !== undefined) {
    try { await importBeaconKeyRecord(fp, contents.keys.beacon); } catch { /* best-effort: restore continues */ }
  }
  // v4 dual-envelope recovery KeyVault (Shamir metadata) — the same store genesis and
  // the recovery-code path write via storeVault. Absent on v3 → skipped.
  if (contents.recovery && !given.envelopeHere) {
    await storeVault(fp, contents.recovery);
  }

  // Contacts / trust network ride the encrypted body as a raw ContactRecord[]
  // (VaultExportDialog stashes the exportAll contacts on trustGraph.contacts). Persist
  // each via the restore's add (the plain ones in groups) so it inherits the fail-closed binding check; the spread carries
  // the security-relevant epoch/version/pq fields — only the local id/added_at re-mint.
  // A single unbindable/malformed contact is skipped (fail-closed) rather than aborting
  // the whole restore: the identity + keys are the launch-blocker, not one bad contact.
  const counts = await restoreIdentities(fp, contents.keys).catch(() => ({ ...noIdentities, refused: 1 }));
  const contacts = (contents.trustGraph as unknown as { contacts?: unknown } | null)?.contacts;
  const contactsReport = await restoreVaultContacts(contacts, (contact, backAsKnown, blockTightened) => addContactFromProvenRestore(fp, contact, backAsKnown, blockTightened), { size: KEYED_GROUP, add: (group) => addPlainFromProvenRestore(fp, group) });
  contactsReport.provenIdentities = counts;
  await tidyIdentities(fp).catch(() => undefined);

  // The outbound passes ride the passphrase-authenticated vault only (keys.gate_outbound, optional and additive). Strict, never lowering a pass held here, NONE stored for a person the re-latch
  // below will latch (a block means vanish), REPORTED either way; a throw (locked, or an unreadable record that is never written over) leaves the field out and must not fail the restore.
  const carriedKeys = contents.keys;
  const carriedOutbound = carriedKeys?.gate_outbound;
  const madeAt = madeAtOf(contents.sync);
  const carriesLinks = carriedKeys?.links !== undefined || carriedKeys?.links_left_out !== undefined; // a file that knows about links never restores a pass alone
  const latched = carriedOutbound === undefined && !carriesLinks ? new Set<string>() : await latchedPeersForRestore(fp, (contents.trustGraph as unknown as { suppression?: unknown } | null)?.suppression).catch(() => null);
  // With the links in the backup, each person's set goes back whole, outbound pass included. A backup from before that has the outbound passes alone and restores as it always did.
  const links: LinksRestoreReport = await restoreCarriedLinks(fp, carriedKeys?.links, carriedOutbound, latched, { root: given.mailboxRoot, madeAt, seedDerived: given.seedDerived }).catch(() => ({ state: 'refused' as const, ...NO_LINKS_CHANGE }));
  const outbound = carriesLinks ? undefined : await restoreCarriedOutboundPasses(fp, carriedOutbound, contactsReport.restored, latched).catch(() => undefined);
  await restoreCarriedDeviceMailbox(fp, carriedKeys?.device_mailbox).catch(() => undefined); // best-effort: without it the next unlock makes one, as before

  // The record, the removed list AND the book are now on this device; latch every person the record names and every removed id whose contact is NOT back in the book, BEFORE any
  // depositing path can run (a removed contact who is in the restored book follows Block / Trust, not the append-only list). Best-effort, but the outcome is REPORTED (counts only; not ok when
  // partial, unreadable or failed) and a failure is repaired at the next unlock.
  const latches = await relatchBlocksForOwner(fp).then(relatchReport, () => RELATCH_ERROR);
  await restoreEndedInvites(fp, carriedKeys?.ended_invites, carriedKeys?.links).catch(() => undefined); // after the links and the latches: both decide whether a mark is still true
  // Who waits at the Gate, after the book and the block list: both decide who comes back. All of it or nothing, and it never stops the rest of the restore.
  const gate: GateRestoreReport = await restoreCarriedGate(fp, carriedKeys?.gate, carriedKeys?.gate_left_out, (contents.trustGraph as unknown as { suppression?: unknown } | null)?.suppression, Date.now(), carriedKeys?.gate_documents)
    .catch(() => ({ state: 'refused' as const, ...NO_GATE_CHANGE }));
  // THE ROOT LAST, and only when the links are back (restoreCarriedMailboxRoot says why). A failure leaves no root, which is reported.
  const mailboxRoot = links.state === 'other-mailbox' ? 'refused' : links.rootReplaced ? 'restored'
    : links.state === 'restored' ? await restoreCarriedMailboxRoot(fp, given.mailboxRoot, madeAt).catch(() => 'refused' as const) : 'missing';
  // The root's own commit wrote the mark; every other way to end here says it now (markFileRestore). Links kept out for another mailbox leave the mark as it was.
  if (mailboxRoot !== 'restored' && links.state !== 'other-mailbox') await markFileRestore(fp, linksInFile(carriedKeys, links.state), madeAt, links.restored > 0).catch(() => undefined);
  return { contacts: contactsReport, latches, links, linksInFile: linksInFile(carriedKeys, links.state), mailboxRoot, gate, ...(outbound ? { outbound } : {}) };
}

// ── Check if identity exists (for UI flow) ──────────────────────

export async function hasIdentity(): Promise<boolean> {
  const fp = await getActiveFingerprint();
  if (!fp) return false;
  const identity = await loadIdentity(fp);
  if (!identity) return false;
  // Verify key record exists (don't decrypt — session key may not be set yet)
  const keyRecord = await txGet<any>('keys', fp);
  return keyRecord !== null && keyRecord !== undefined;
}

// ── Clear all data (nuclear option) ─────────────────────────────

export async function clearAll(confirm: 'I understand this deletes all keys'): Promise<void> {
  if (confirm !== 'I understand this deletes all keys') {
    throw new Error('clearAll requires explicit confirmation string');
  }
  // The owner's own contact data may still lie in its old plaintext keys (never moved: no unlock since). First, and it throws when one stays: then nothing else was deleted and
  // the owner can try again, instead of reading "deleted" over a phone number that is still there.
  removeAllOwnerDataPlaintext();
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const storeNames = Array.from(db.objectStoreNames);
    const tx = rwTx(db, storeNames);
    for (const name of storeNames) {
      tx.objectStore(name).clear();
    }
    tx.oncomplete = () => { db.close(); resolve(); };
    tx.onerror = () => { db.close(); reject(tx.error); };
  });
}

// ── Issued Grow-code tracking (R1 pending-joiner accept-oracle, giver-side) ───
// ── Contacts at rest (#828): the shared sealed-record rules ─────────────────────────────────────────────────────────
// The Gate queue and the issued Grow-code bag are owner-local contact data. They use the same cipher path as the other
// owner-sealed records: no new key material, a reserved AAD id, the owner as authenticated data, and the session key.
// Writes fail closed while locked; reads throw on anything but genuine absence. While a sealed row is absent, the old
// plaintext row still answers once so migration can seal it; that owner's plaintext slice is deleted in the same commit as the sealed write.
export class AtRestLockedError extends Error {
  constructor(store: string) {
    super(`at-rest store "${store}" is locked`);
    this.name = 'AtRestLockedError';
  }
}
/** A latch row is there and doesn't open while the session is unlocked: THIS person's row is damaged (not a lock, not a store fault). */
export class LatchUnreadableError extends Error {
  constructor() {
    super('the latch cannot be read');
    this.name = 'LatchUnreadableError';
  }
}
export class AtRestUnreadableError extends Error {
  constructor(store: string) {
    super(`at-rest store "${store}" is present but unreadable`);
    this.name = 'AtRestUnreadableError';
  }
}

/** The only lines a person may ever see from an at-rest failure: no record id, cipher text or stack crosses the glass. */
export const ATREST_COPY = {
  locked: 'Unlock svrnty to continue.',
  unreadable: "Your invites couldn't be read on this device.",
  unreadableUnchanged: "Your invites couldn't be read on this device. Nothing was changed.",
  lockedList: "Unlock to see who's waiting at your Gate.",
} as const;

/** Map an at-rest failure to its person-facing line. Unknown errors return null, so the caller keeps its own neutral wording. */
export function describeAtRestError(err: unknown): string | null {
  if (err instanceof AtRestLockedError) return ATREST_COPY.locked;
  if (err instanceof AtRestUnreadableError) return ATREST_COPY.unreadable;
  return null;
}

/** The unreadable line for a read-only or compare-and-commit-no-op path, where the device truly changed nothing. */
export function describeAtRestUnchangedError(err: unknown): string | null {
  if (err instanceof AtRestLockedError) return ATREST_COPY.locked;
  if (err instanceof AtRestUnreadableError) return ATREST_COPY.unreadableUnchanged;
  return null;
}

// The person-facing fault bit, in memory only: which owner's invite records failed to open since they last opened cleanly.
// It carries no record id, ciphertext or fingerprint beyond the owner the caller already knows, and a lock does not clear it.
const _atRestUnreadable = new Map<string, Set<string>>();
const _atRestFaultListeners = new Set<(ownerFingerprint: string) => void>();
function markAtRestUnreadable(recordId: string, ownerFingerprint: string, unreadable: boolean): void {
  let rows = _atRestUnreadable.get(ownerFingerprint);
  const had = rows?.has(recordId) === true;
  if (unreadable && !had) {
    if (!rows) { rows = new Set(); _atRestUnreadable.set(ownerFingerprint, rows); }
    rows.add(recordId);
  } else if (!unreadable && had) {
    rows!.delete(recordId);
    if (rows!.size === 0) _atRestUnreadable.delete(ownerFingerprint);
  } else {
    return;
  }
  for (const listener of _atRestFaultListeners) {
    try { listener(ownerFingerprint); } catch { /* a screen never breaks the store */ }
  }
}

/** True while an invite-record read for this owner has failed and no later read of that row has opened cleanly. */
export function inviteRecordsUnreadable(ownerFingerprint: string): boolean {
  return (_atRestUnreadable.get(ownerFingerprint)?.size ?? 0) > 0;
}

/** Subscribe to the invite-record fault bit. The listener gets the owner whose bit changed; return value unsubscribes. */
export function subscribeInviteRecordFaults(listener: (ownerFingerprint: string) => void): () => void {
  _atRestFaultListeners.add(listener);
  return () => _atRestFaultListeners.delete(listener);
}

const isPlainRecord = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);

/**
 * Read one sealed at-rest row. Locked throws AtRestLockedError; a tag/decrypt failure or a strict-shape refusal throws
 * AtRestUnreadableError. Only a genuinely absent row returns null. `row` may be supplied by a compare-and-commit caller
 * so the bytes decrypted are exactly the bytes later pinned in the transaction.
 */
async function readAtRestRecord<T extends object>(
  recordId: string,
  ownerFingerprint: string,
  parse: (x: unknown) => T | null,
  row?: StoredRow,
): Promise<T | null> {
  const stored = row !== undefined
    ? row
    : ((await txGet<Record<string, unknown>>('settings', `${recordId}:${ownerFingerprint}`)) ?? null);
  if (stored === null) {
    markAtRestUnreadable(recordId, ownerFingerprint, false);
    return null; // ONLY genuine absence is empty: a present row with no usable payload is unreadable, not absent
  }
  const key = _sessionKey;
  const sessionAtRead = _snapshot;
  if (!key || !sessionAtRead) throw new AtRestLockedError(recordId);
  let decoded: unknown;
  try {
    decoded = await decryptContactRecord<unknown>(key, recordId, ownerFingerprint, stored.value as { iv: string; ciphertext: string; enc_version?: number });
  } catch {
    markAtRestUnreadable(recordId, ownerFingerprint, true);
    throw new AtRestUnreadableError(recordId);
  }
  // The decrypt is asynchronous. A lock (or another unlock) that landed while it was running must not let this call hand back
  // plaintext of a session that is no longer open; the caller treats the row as unreadable and retries after the next unlock.
  if (_sessionKey !== key || _snapshot !== sessionAtRead || sessionAtRead.revoked) {
    markAtRestUnreadable(recordId, ownerFingerprint, true);
    throw new AtRestUnreadableError(recordId);
  }
  const parsed = parse(decoded);
  if (parsed === null) {
    markAtRestUnreadable(recordId, ownerFingerprint, true);
    throw new AtRestUnreadableError(recordId);
  }
  markAtRestUnreadable(recordId, ownerFingerprint, false);
  return parsed;
}

/** Parse the pre-seal plaintext row. Absent is null; present but malformed is unreadable, never empty. */
function parseLegacySettingMap(recordId: string, setting: { key?: string; value?: unknown } | null): Record<string, unknown> | null {
  if (setting === null) return null; // ONLY genuine absence is empty: a present row that is empty or not a string is malformed
  if (typeof setting.value !== 'string' || setting.value.length === 0) throw new AtRestUnreadableError(recordId);
  try {
    const parsed = JSON.parse(setting.value);
    if (isPlainRecord(parsed)) return parsed;
  } catch { /* falls through to the throw */ }
  throw new AtRestUnreadableError(recordId);
}

/** Read the pre-seal plaintext row. */
async function loadLegacySettingMap(recordId: string, legacyKey: string): Promise<Record<string, unknown> | null> {
  return parseLegacySettingMap(recordId, (await txGet<{ key: string; value: string }>('settings', legacyKey)) ?? null);
}

/**
 * The write that ends one owner's clear-row fallback: remove only that owner's slice from the shared legacy row, or the row itself
 * when nothing else remains. Other owners' slices are copied through untouched (they migrate at their own verified unlock).
 */
function legacyOwnerSliceDeleteOp(recordId: string, legacyKey: string, legacyRow: StoredRow | null, ownerFp: string): TxOp | null {
  if (!legacyRow) return null;
  const legacy = parseLegacySettingMap(recordId, legacyRow as { key?: string; value?: unknown });
  if (!legacy || !Object.hasOwn(legacy, ownerFp)) return null;
  const rest: Record<string, unknown> = Object.create(null);
  for (const [owner, slice] of Object.entries(legacy)) if (owner !== ownerFp) rest[owner] = slice;
  return Object.keys(rest).length === 0
    ? { store: 'settings', delete: legacyKey }
    : { store: 'settings', value: { key: legacyKey, value: JSON.stringify(rest) } };
}

// One direct seal call per reserved id, so the owner-sealed-settings static guard can see exactly which record each write uses.
// A11/M9: a session key alone is not enough. The owner's own sealed key record must open under this session before either bag
// is written; otherwise a mistyped passphrase could seal the queue under a key the owner can never open again.
async function sealIssuedCodes(ownerFingerprint: string, value: unknown, snap: SessionSnapshot): Promise<unknown> {
  if (!(await sessionMayWriteOwner(ownerFingerprint))) throw new AtRestLockedError(ATREST_CODES_RECORD_ID);
  return encryptContactRecord(snap.key, ATREST_CODES_RECORD_ID, ownerFingerprint, value);
}
async function sealGateArrivals(ownerFingerprint: string, value: unknown, snap: SessionSnapshot): Promise<unknown> {
  if (!(await sessionMayWriteOwner(ownerFingerprint))) throw new AtRestLockedError(ATREST_GATE_RECORD_ID);
  return encryptContactRecord(snap.key, ATREST_GATE_RECORD_ID, ownerFingerprint, value);
}

type LegacyMigrationBag<T extends object> = { bag: Record<string, T>; dropped: number };

/** Merge a legacy plaintext bag into the bag already sealed. A key the sealed row already carries stays sealed-row authoritative;
 *  the legacy row is the older writer's input, never permission to overwrite a newer sealed decision. Legacy-only entries are adopted. */
function mergeLegacyBag<T extends object>(sealed: Record<string, T>, legacy: Record<string, T>): Record<string, T> {
  const out: Record<string, T> = Object.create(null);
  for (const [k, v] of Object.entries(legacy)) out[k] = v;
  for (const [k, v] of Object.entries(sealed)) out[k] = v;
  return out;
}

/** The migration drops malformed legacy entries, never names them: the count is the whole log line. */
function logLegacyMigrationDrop(recordId: string, dropped: number): void {
  if (dropped > 0) console.warn(`[contacts-at-rest] legacy migration dropped ${dropped} malformed ${recordId} entr${dropped === 1 ? 'y' : 'ies'}`);
}

/**
 * One owner's clear-row migration, in ONE compare-and-commit when the sealed row is absent: the sealed write and the deletion
 * of exactly that owner's plaintext slice land together, pinned to the bytes both inputs were read from. When a sealed row already
 * exists it must first OPEN under this session before the clear slice is deleted; a corrupt sealed row is never overwritten and
 * never made the only copy. Best-effort: a lost compare leaves both rows for the next unlock or the first ordinary write.
 */
async function migrateAtRestStore<T extends object>(
  ownerFp: string,
  recordId: string,
  legacyKey: string,
  settingKey: string,
  seal: (owner: string, value: unknown, snap: SessionSnapshot) => Promise<unknown>,
  loadLegacyBag: (owner: string, row?: StoredRow | null) => Promise<LegacyMigrationBag<T> | null>,
  parseSealed: (x: unknown) => Record<string, T> | null,
): Promise<boolean> {
  const source = (await txGet<Record<string, unknown>>('settings', legacyKey)) ?? null;
  const legacyRead = await loadLegacyBag(ownerFp, source);
  const bag = legacyRead?.bag ?? Object.create(null);
  const clear = legacyOwnerSliceDeleteOp(recordId, legacyKey, source, ownerFp);
  const snap = sealSnapshot();
  const key = settingKey;
  const row = (await txGet<Record<string, unknown>>('settings', key)) ?? null;
  if (row) {
    let sealedBag: Record<string, T>;
    try {
      const opened = await readAtRestRecord(recordId, ownerFp, parseSealed, row);
      if (!opened) return false;
      sealedBag = opened;
    } catch {
      return false; // present but not openable here: the legacy slice is evidence, not something to delete
    }
    if (!clear) return true;
    if (!legacyRead) return true; // no plaintext slice of this owner: the sealed row is already the whole record
    // A plaintext slice can have been written by a tab that still ran the pre-seal build after this owner already migrated.
    // Merge those entries before the slice is deleted; without this the first unlock sweep would drop a live mint or arrival.
    const ops: TxOp[] = [clear];
    if (Object.keys(bag).length > 0) ops.unshift({ store: 'settings', value: { key, value: await seal(ownerFp, mergeLegacyBag(sealedBag, bag), snap) } });
    const committed = await sealedCommit(await openDB(), [
      { store: 'settings', key, expected: row },
      { store: 'settings', key: legacyKey, expected: source },
      epochExpectOf(snap),
    ], ops);
    if (committed) logLegacyMigrationDrop(recordId, legacyRead?.dropped ?? 0);
    return committed;
  }
  // Even an owner with no legacy slice gets the sealed empty bag: after this unlock a planted clear row must never become its first record.
  const payload = await seal(ownerFp, bag, snap);
  const committed = await sealedCommit(await openDB(), [
    { store: 'settings', key, expected: null },
    { store: 'settings', key: legacyKey, expected: source },
    epochExpectOf(snap),
  ], [{ store: 'settings', value: { key, value: payload } }, ...(clear ? [clear] : [])]);
  if (committed) logLegacyMigrationDrop(recordId, legacyRead?.dropped ?? 0);
  return committed;
}

/**
 * Move each session-verified owner's legacy Gate/code bags into sealed rows at unlock, before polling can read them.
 * Verified-owner-only is the same A11 rule as the other unlock migrations: a mistyped passphrase must never seal data under
 * a key that cannot open the owner's existing rows. Best-effort per owner and store; a corrupt sealed row is never overwritten.
 */
async function migrateAtRestStoresForOwners(ownerFps: Iterable<string>): Promise<void> {
  for (const ownerFp of ownerFps) {
    try {
      await migrateAtRestStore(ownerFp, ATREST_CODES_RECORD_ID, ISSUED_GROW_CODES_KEY, atrestCodesSettingKey(ownerFp), sealIssuedCodes, loadLegacyIssuedCodeBagForMigration, parseIssuedCodeBag);
    } catch { /* left for the first unlocked write or the next unlock; never throw into unlock */ }
    try {
      await migrateAtRestStore(ownerFp, ATREST_GATE_RECORD_ID, GROW_GATE_ARRIVALS_KEY, atrestGateSettingKey(ownerFp), sealGateArrivals, loadLegacyGateBagForMigration, parseGateBag);
    } catch { /* same */ }
  }
}

async function migrateAtRestStoresOnUnlock(): Promise<void> {
  await migrateAtRestStoresForOwners(_unlockVerifiedOwners);
}

// When a giver mints a Grow invite (createRelay), we remember the shortcode. A
// joiner's SIGNED response binds this code as its inviteNonce (the
// verifyJoinerResponse); the giver's accept-oracle admits the response only if the
// code is one WE issued, still within the ACCEPTANCE WINDOW, under the invite cap,
// and this joiner hasn't already been accepted on it. Layered on the crypto's
// joiner-sig + giverFp-bind + giver-only-decrypt + Invariant-1 defenses. The binding
// is "which invite," not secrecy — the PUBLIC shortcode is fine here.
//
// MULTI-USE: a Grow link accepts up to GROW_INVITE_CAP DISTINCT
// joiners — key the accepted-set by (code, joinerFp), NEVER consume the code.
// Same-joiner replay is dropped here AND idempotent at addContact (fp-dedup).
//
// ACCEPTANCE WINDOW = the mailbox envelope TTL (~7d), NOT the relay's 15-min
// dead-drop: the giver may be offline and poll days later; a legit response must
// still be admitted. Aligns to RELAY_ENVELOPE_TTL_MS default (mailbox-config.ts).
//
// The acceptNonce predicate is SYNC but IndexedDB is async — so the consume
// path loads the map ONCE per poll (loadIssuedCodeMap), builds a sync predicate
// over that snapshot (isCodeOutstanding + codeUnderCap + alreadyAccepted), and
// records accepts back (markAcceptedInMap on the snapshot so later envelopes in the
// same poll see it; recordAcceptedJoiner persists). Codes are per-device, stored in
// the 'settings' k/v store keyed by owner fp so a multi-identity device never crosses
// one issuer's codes into another identity's oracle.

const ISSUED_GROW_CODES_KEY = 'issued_grow_codes';
// Acceptance window matches the mailbox envelope TTL (~7d) so a giver polling days
// after issuing still admits a joiner-response — NOT the 15-min relay dead-drop.
const R1_ACCEPTANCE_WINDOW_MS = 7 * 24 * 60 * 60 * 1000;

/** Ceiling for a per-link distinct-joiner cap. */
const ISSUED_CODE_CAP_MAX = 1000;
/** The most replies one code will count: a fixed ceiling so the number can never grow without bound (an attacker holding a link can send as many as they like). */
export const ISSUED_REPLAYS_CEILING = 999_999;
/** Clamp a per-link cap to an integer in [1, ISSUED_CODE_CAP_MAX]; junk → 1 (single-use, the safe default). */
function clampCodeCap(n: unknown): number {
  const v = Math.floor(Number(n));
  if (!Number.isFinite(v)) return 1;
  return Math.max(1, Math.min(ISSUED_CODE_CAP_MAX, v));
}

/** How a Grow code was minted. Legacy entries with no field normalize to remote (fail-closed). */
export type GrowMintChannel = 'in_person' | 'remote';

/** One issued code: when it stops accepting (epoch ms), which joiner fps it has accepted, and the
 *  per-code distinct-joiner cap (issuer-chosen at generation; default 1 = single-use). */
export interface IssuedCodeEntry {
  acceptUntil: number;
  accepted: string[];
  cap: number;
  channel: GrowMintChannel;
  /** Places on this code released when the user REMOVED someone who had joined through it: a COUNT only, nobody is named. A released place stays USED, so a spent link stays spent. Absent = 0. */
  consumed?: number;
  /** BLOCKED people whose place on this code is already counted in `consumed`, so that one person never uses a second place. Only a Block puts an id here (it is on the sealed block list of this device too); a
   *  decline and a Remove name nobody. Never more ids than `consumed`. The id stays until the row goes, or until the person, unblocked by then, answers again and moves back to `accepted`. */
  turnedAway?: string[];
  /** Replies counted against this code that were not a new joiner, in THREE separate numbers: SATURATING, written once per cycle per code, nobody named, absent = 0.
   *  replaySpent: the link was full or past its window (the only class that can be a missed real person). replayForged: it claimed an already-accepted pair and failed the checks.
   *  replayFailed: the link was outstanding with room but the reply failed a check. */
  replaySpent?: number;
  replayForged?: number;
  replayFailed?: number;
  /** Set ONCE, by the first counted failed-check reply on this code, and never cleared by traffic (the notice is once per code). */
  noticedFailed?: true;
  /** The failed count (replayFailed) the owner's dismissal covered, set by dismissJoinerNotices; survives a restart and a re-issue. The notice is pending again only when replayFailed has grown past it. */
  dismissedAtFailed?: number;
  /** Set ONCE, by the first counted spent reply on this code (a signed reply to a link that was full or past its window). ONE notice per link, for good: nothing re-arms it. */
  noticedSpent?: true;
  /** Set by dismissJoinerNotices when the owner dismisses the spent notice; survives a restart and a re-issue. Later spent replies raise replaySpent only. */
  dismissedSpent?: true;
}
/** One cycle's replay counts for one code (see IssuedCodeEntry): each class is its own number. */
export interface JoinerReplayCounts { spent?: number; forged?: number; failed?: number }
const REPLAY_FIELDS = [['spent', 'replaySpent'], ['forged', 'replayForged'], ['failed', 'replayFailed']] as const;
/** A stored count read back as a whole number in [0, ceiling]; anything else is 0. */
function replayCount(v: unknown): number {
  return typeof v === 'number' && Number.isFinite(v) ? Math.max(0, Math.min(ISSUED_REPLAYS_CEILING, Math.floor(v))) : 0;
}
/** ownerFp -> { shortcode -> entry } */
export type IssuedCodeMap = Record<string, Record<string, IssuedCodeEntry>>;

function normalizeEntry(e: unknown): IssuedCodeEntry | null {
  if (!e || typeof e !== 'object') return null;
  const r = e as Record<string, unknown>;
  if (!Number.isFinite(r.acceptUntil as number)) return null;
  // cap: a legacy entry (pre-cap) defaults to 1 (single-use) — it must NOT retroactively become
  // multi-use. A present cap is clamped to [1, MAX].
  const cap = r.cap === undefined ? 1 : clampCodeCap(r.cap);
  const channel: GrowMintChannel = r.channel === 'in_person' ? 'in_person' : 'remote';
  const replaySpent = replayCount(r.replaySpent);
  const replayForged = replayCount(r.replayForged);
  const replayFailed = replayCount(r.replayFailed);
  const consumedRaw = r.consumed;
  const consumed = typeof consumedRaw === 'number' && Number.isFinite(consumedRaw) ? Math.max(0, Math.min(ISSUED_CODE_CAP_MAX, Math.floor(consumedRaw))) : 0;
  const accepted = Array.isArray(r.accepted) ? (r.accepted as string[]) : [];
  const turnedAway = Array.isArray(r.turnedAway) ? [...new Set((r.turnedAway as unknown[]).filter((x): x is string => typeof x === 'string' && x !== '' && !accepted.includes(x)))].slice(0, consumed) : [];
  return {
    acceptUntil: r.acceptUntil as number,
    accepted,
    cap,
    channel,
    ...(consumed > 0 ? { consumed } : {}), // a legacy row stays byte-identical
    ...(turnedAway.length > 0 ? { turnedAway } : {}),
    ...(replaySpent > 0 ? { replaySpent } : {}),
    ...(replayForged > 0 ? { replayForged } : {}),
    ...(replayFailed > 0 ? { replayFailed } : {}),
    ...(r.noticedFailed === true ? { noticedFailed: true as const } : {}),
    ...(r.noticedSpent === true ? { noticedSpent: true as const } : {}),
    ...(r.dismissedSpent === true ? { dismissedSpent: true as const } : {}),
    ...(typeof r.dismissedAtFailed === 'number' && Number.isFinite(r.dismissedAtFailed) && r.dismissedAtFailed >= 0 ? { dismissedAtFailed: replayCount(r.dismissedAtFailed) } : {}),
  };
}

/**
 * Pure: how many of this code's places are USED: the joiners accepted on it plus the places released when the user removed one (a count; nobody is named). The ONE answer to "is this code used up?": codeUnderCap and
 * issuedCodeSpent both read it, and a source pin forbids comparing accepted.length with a cap anywhere else.
 */
export function issuedCodeUsedSlots(e: IssuedCodeEntry | undefined | null): number {
  if (!e) return 0;
  const accepted = Array.isArray(e.accepted) ? e.accepted.length : 0;
  const consumed = typeof e.consumed === 'number' && Number.isFinite(e.consumed) && e.consumed > 0 ? Math.floor(e.consumed) : 0;
  return accepted + consumed;
}

/**
 * Pure: drop entries once they are past acceptUntil + the relay's hold. Owners left empty are removed. EVERY row is KEPT that long, used or not, and is non-outstanding after its window (isCodeOutstanding still tests acceptUntil):
 * a reply can arrive for as long as the relay still holds the envelope, and without the row it would look like a stranger's reply (the false "couldn't be opened"), also for a link nobody had used.
 */
/** A row that carries a failed-check notice nobody has dismissed is KEPT at least this long past its window (then pruned undismissed): the row is the only place the notice lives. Every row is kept for the relay's hold
 *  anyway, so what counts is the LONGER of the two; with a hold of 30 days they are the same. A reply from the last days of the hold is shown only until then, and after that in the count of notices that expired unseen. */
export const ISSUED_NOTICE_KEEP_MS = 30 * 24 * 60 * 60 * 1000;

/** Pure: does this row carry a failed-check notice the owner has not seen? Flagged, and either never dismissed or failed again since the dismissal (a NEW failed reply; a spent or forged count never re-arms). */
export function isNoticePending(e: IssuedCodeEntry | undefined | null): boolean {
  return !!e && e.noticedFailed === true && (e.dismissedAtFailed === undefined || replayCount(e.replayFailed) > e.dismissedAtFailed);
}

/** Pure: does this row carry a spent notice the owner has not dismissed? Flagged by the first counted spent reply, cleared only by a dismissal, and NEVER re-armed: a later spent reply raises replaySpent and nothing else. */
export function isSpentNoticePending(e: IssuedCodeEntry | undefined | null): boolean {
  return !!e && e.noticedSpent === true && e.dismissedSpent !== true;
}

export function pruneIssuedCodes(map: IssuedCodeMap, nowMs: number, holdMs: number = RELAY_ENVELOPE_HOLD_MS): IssuedCodeMap {
  const out: IssuedCodeMap = Object.create(null);
  for (const [fp, codes] of Object.entries(map || {})) {
    const kept: Record<string, IssuedCodeEntry> = Object.create(null);
    for (const [code, raw] of Object.entries(codes || {})) {
      const entry = normalizeEntry(raw);
      const heldForNotice = !!entry && (isNoticePending(entry) || isSpentNoticePending(entry)) && entry.acceptUntil + ISSUED_NOTICE_KEEP_MS > nowMs;
      if (entry && (entry.acceptUntil + holdMs > nowMs || heldForNotice)) kept[code] = entry;
    }
    if (Object.keys(kept).length > 0) out[fp] = kept;
  }
  return out;
}

/**
 * Pure: the row for a code, read ONLY through OWN keys. A code that arrives from outside (a joiner reply's invite_nonce) is attacker-chosen text: "__proto__" or "constructor" must not find Object.prototype or a built-in and call it a row (a plain `map[fp][code]` does, and a count written onto it lands on every object in the page).
 */
export function issuedCodeEntry(map: IssuedCodeMap | null | undefined, ownerFp: string, code: string): IssuedCodeEntry | undefined {
  if (!map || typeof ownerFp !== 'string' || typeof code !== 'string' || !Object.hasOwn(map, ownerFp)) return undefined;
  const bag = map[ownerFp];
  return bag && Object.hasOwn(bag, code) ? bag[code] : undefined;
}

/** Pure: did this owner issue this code, still within its acceptance window? */
export function isCodeOutstanding(map: IssuedCodeMap, ownerFp: string, code: string, nowMs: number): boolean {
  const e = issuedCodeEntry(map, ownerFp, code);
  return !!e && Number.isFinite(e.acceptUntil) && e.acceptUntil > nowMs;
}

/** Pure: is this code still under its PER-CODE distinct-joiner cap (stored in the entry, issuer-chosen
 *  at generation; default 1 = single-use)? */
export function codeUnderCap(map: IssuedCodeMap, ownerFp: string, code: string): boolean {
  const e = issuedCodeEntry(map, ownerFp, code);
  if (!e) return false;
  const cap = Number.isFinite(e.cap) ? e.cap : 1;
  return issuedCodeUsedSlots(e) < cap;
}

/** Pure: has this exact joiner already been accepted on this code? */
export function alreadyAccepted(map: IssuedCodeMap, ownerFp: string, code: string, joinerFp: string): boolean {
  const e = issuedCodeEntry(map, ownerFp, code);
  return !!e && Array.isArray(e.accepted) && e.accepted.includes(joinerFp);
}

/** Pure: is this a person whose place on this code was counted when they were turned away as blocked? */
export function turnedAwayOn(map: IssuedCodeMap, ownerFp: string, code: string, joinerFp: string): boolean {
  return issuedCodeEntry(map, ownerFp, code)?.turnedAway?.includes(joinerFp) === true;
}

/** One place more is counted on this row, for a blocked person who is named so that they are counted once. */
function countTurnedAway(e: IssuedCodeEntry, joinerFp: string): void {
  e.consumed = Math.min(ISSUED_CODE_CAP_MAX, (e.consumed ?? 0) + 1);
  if (!e.turnedAway?.includes(joinerFp) && (e.turnedAway?.length ?? 0) < e.consumed) e.turnedAway = [...(e.turnedAway ?? []), joinerFp];
}

/**
 * Pure: a BLOCKED person answered this code. Their place is counted exactly as a declined person's is, once per person. Says whether the row changed: not for somebody already counted, not on a code that is
 * full or past its window (there nobody takes a place), and not on a code with no row.
 */
export function turnAwayInMap(map: IssuedCodeMap, ownerFp: string, code: string, joinerFp: string, nowMs: number): boolean {
  const e = issuedCodeEntry(map, ownerFp, code);
  if (!e || !joinerFp || e.turnedAway?.includes(joinerFp)) return false;
  if (alreadyAccepted(map, ownerFp, code, joinerFp)) {
    e.accepted = e.accepted.filter((f) => f !== joinerFp); // the place they had is the place that stays counted
    countTurnedAway(e, joinerFp);
    return true;
  }
  if (!isCodeOutstanding(map, ownerFp, code, nowMs) || !codeUnderCap(map, ownerFp, code)) return false;
  countTurnedAway(e, joinerFp);
  return true;
}

/** Pure: mint channel for a code. Missing / junk → remote (never upgrade to in-person). */
export function issuedCodeChannel(map: IssuedCodeMap, ownerFp: string, code: string): GrowMintChannel {
  return issuedCodeEntry(map, ownerFp, code)?.channel === 'in_person' ? 'in_person' : 'remote';
}

/** Pure: distinct-joiner cap reached (in-person codes should regen after this). */
export function issuedCodeSpent(map: IssuedCodeMap, ownerFp: string, code: string): boolean {
  const e = issuedCodeEntry(map, ownerFp, code);
  if (!e) return false;
  const cap = Number.isFinite(e.cap) ? e.cap : 1;
  return issuedCodeUsedSlots(e) >= cap;
}

/** Pure: record a VERIFIED joiner fp as accepted on a code (idempotent). Somebody turned away on it before takes back the place that was counted for them, never a second one. Mutates + returns map. */
export function markAcceptedInMap(map: IssuedCodeMap, ownerFp: string, code: string, joinerFp: string): IssuedCodeMap {
  const e = issuedCodeEntry(map, ownerFp, code);
  if (!e) return map;
  if (!Array.isArray(e.accepted)) e.accepted = [];
  if (!e.accepted.includes(joinerFp)) e.accepted.push(joinerFp);
  if (e.turnedAway?.includes(joinerFp)) {
    const others = e.turnedAway.filter((f) => f !== joinerFp);
    const consumed = (e.consumed ?? 0) - 1;
    if (others.length > 0) e.turnedAway = others; else delete e.turnedAway;
    if (consumed > 0) e.consumed = consumed; else delete e.consumed;
  }
  return map;
}

/**
 * Add this poll's replay counts (per code) to the owner's code rows: SATURATING, one write for the whole cycle, nothing for a code that has no row on this device. Numbers only: nobody is named.
 */
export async function recordJoinerReplays(ownerFp: string, counts: Record<string, JoinerReplayCounts>): Promise<void> {
  const entries = Object.entries(counts || {}).filter(([, c]) => c && REPLAY_FIELDS.some(([k]) => Number.isFinite(c[k]) && (c[k] as number) > 0));
  if (!ownerFp || entries.length === 0) return;
  await updateIssuedCodeMap(ownerFp, (map) => {
    let changed = false;
    for (const [code, c] of entries) {
      const e = issuedCodeEntry(map, ownerFp, code);
      if (!e) continue;
      for (const [k, field] of REPLAY_FIELDS) {
        const n = c[k];
        if (!Number.isFinite(n) || (n as number) <= 0) continue;
        e[field] = Math.min(ISSUED_REPLAYS_CEILING, replayCount(e[field]) + Math.floor(n as number));
        changed = true;
        if (k === 'failed' && !e.noticedFailed) e.noticedFailed = true; // the FIRST counted failure flags the code, in the same write; nothing here ever clears it
        if (k === 'spent' && !e.noticedSpent) e.noticedSpent = true; // the FIRST counted spent reply flags the code, in the same write; only a dismissal clears it, and nothing re-arms it
      }
    }
    return changed;
  });
}

/** One pending notice: when its link EXPIRES (the row's window end: a re-issue starts a fresh window, so this is the latest one), which class it is (a reply that failed a check, or a signed reply to a link that was full or had expired), and, for the failed class only, whether it is back after a dismissal (`again`). Nothing about who: no fingerprint, no code text. */
export interface PendingJoinerNotice { expiresAt: number; kind: 'failed' | 'spent'; again?: true }

/** The (code, row) pairs of this owner's pending failed-check notices: the rows themselves, so a caller inside an update can edit them. */
function pendingNoticeEntries(map: IssuedCodeMap, ownerFp: string): Array<[string, IssuedCodeEntry]> {
  const bag = Object.hasOwn(map, ownerFp) ? map[ownerFp] : undefined;
  return Object.entries(bag ?? {}).filter(([, e]) => isNoticePending(e));
}
function asPendingNotice(e: IssuedCodeEntry): PendingJoinerNotice {
  return { expiresAt: e.acceptUntil, kind: 'failed', ...(e.dismissedAtFailed !== undefined ? { again: true as const } : {}) };
}
/** The (code, row) pairs of this owner's pending spent notices. */
function pendingSpentEntries(map: IssuedCodeMap, ownerFp: string): Array<[string, IssuedCodeEntry]> {
  const bag = Object.hasOwn(map, ownerFp) ? map[ownerFp] : undefined;
  return Object.entries(bag ?? {}).filter(([, e]) => isSpentNoticePending(e));
}
function asPendingSpentNotice(e: IssuedCodeEntry): PendingJoinerNotice {
  return { expiresAt: e.acceptUntil, kind: 'spent' };
}
/** Every pending notice of this owner, both classes, soonest expiry first. */
function allPendingNotices(map: IssuedCodeMap, ownerFp: string): PendingJoinerNotice[] {
  return [...pendingNoticeEntries(map, ownerFp).map(([, e]) => asPendingNotice(e)), ...pendingSpentEntries(map, ownerFp).map(([, e]) => asPendingSpentNotice(e))].sort((a, b) => a.expiresAt - b.expiresAt);
}

/** This owner's notices nobody has seen (both classes), soonest expiry first. A row past its window is kept while it carries one, up to ISSUED_NOTICE_KEEP_MS past expiry (pruneIssuedCodes); after that it is dropped and counted (countExpiredJoinerNotices). */
export async function listPendingJoinerNotices(ownerFp: string): Promise<PendingJoinerNotice[]> {
  if (!ownerFp) return [];
  return allPendingNotices(await loadIssuedCodeMap(ownerFp), ownerFp);
}

/**
 * What one read of the owner's notices SHOWED: the failed count of each link it listed and the expired count it reported. The screen keeps it and hands it back to dismissJoinerNotices, so a dismissal covers what was shown and not
 * what landed since. OPAQUE: it holds link keys, so a screen never opens it, prints it or sends it anywhere; only these two functions look inside.
 */
export interface JoinerNoticeSeen { readonly owner: string; readonly failed: ReadonlyMap<string, number>; readonly spent: ReadonlySet<string>; readonly expired: number; readonly spentExpired: number }
export interface JoinerNoticeRead { pending: PendingJoinerNotice[]; expired: number; expiredSpent: number; seen: JoinerNoticeSeen }

/** One read for the screen: the pending links (oldest first), the expired count, and the token to dismiss exactly that. Same answers as listPendingJoinerNotices and countExpiredJoinerNotices. */
export async function readJoinerNotices(ownerFp: string): Promise<JoinerNoticeRead> {
  if (!ownerFp) return { pending: [], expired: 0, expiredSpent: 0, seen: { owner: '', failed: new Map(), spent: new Set(), expired: 0, spentExpired: 0 } };
  const map = await loadIssuedCodeMap(ownerFp);
  const rows = pendingNoticeEntries(map, ownerFp);
  const spentRows = pendingSpentEntries(map, ownerFp);
  const expired = await countExpiredJoinerNotices(ownerFp);
  const expiredSpent = await countExpiredSpentNotices(ownerFp);
  return {
    pending: allPendingNotices(map, ownerFp),
    expired,
    expiredSpent,
    seen: { owner: ownerFp, failed: new Map(rows.map(([code, e]) => [code, replayCount(e.replayFailed)] as [string, number])), spent: new Set(spentRows.map(([code]) => code)), expired, spentExpired: expiredSpent },
  };
}

/**
 * The user's dismissal of what a read showed, in ONE atomic write: each link THAT READ LISTED records the failed count the read saw (never the count now), and the expired count the read reported is taken off this owner's count
 * (never zeroed). A failure, a link or an expiry that landed after the read is not covered: it shows on the next read. A token from another owner, or none, dismisses nothing. Returns how many links were dismissed.
 */
export async function dismissJoinerNotices(ownerFp: string, seen: JoinerNoticeSeen): Promise<number> {
  if (!ownerFp || !seen || seen.owner !== ownerFp || !(seen.failed instanceof Map)) return 0;
  const seenExpired = Number.isSafeInteger(seen.expired) && seen.expired > 0 ? seen.expired : 0;
  const seenSpent: ReadonlySet<string> = seen.spent instanceof Set ? seen.spent : new Set<string>();
  const seenSpentExpired = Number.isSafeInteger(seen.spentExpired) && seen.spentExpired > 0 ? seen.spentExpired : 0;
  let dismissed = 0;
  await updateIssuedCodeMap(ownerFp, (map) => {
    let inThisAttempt = 0; // the decide function can run again after a lost compare; assign, never accumulate across attempts
    for (const [code, e] of pendingNoticeEntries(map, ownerFp)) {
      const covered = seen.failed.get(code);
      if (covered === undefined) continue; // not on the screen the user read
      e.dismissedAtFailed = Math.min(replayCount(covered), replayCount(e.replayFailed));
      inThisAttempt++;
    }
    for (const [code, e] of pendingSpentEntries(map, ownerFp)) {
      if (!seenSpent.has(code)) continue; // not on the screen the user read: a spent notice that landed since stays pending
      e.dismissedSpent = true;
      inThisAttempt++;
    }
    dismissed = inThisAttempt;
    // Written only when something the screen showed can change: a shown expired count comes off even when no link is pending,
    // while an empty or foreign bag with nothing shown writes nothing (and never creates an empty sealed row).
    return inThisAttempt > 0 || seenExpired > 0 || seenSpentExpired > 0;
  }, { subtractExpired: { owner: ownerFp, n: seenExpired }, subtractSpentExpired: { owner: ownerFp, n: seenSpentExpired } });
  return dismissed;
}

/** How many of this owner's notices expired unseen: rows dropped at the ceiling while still pending. Numbers only (no dates, no links). Counts the rows already dropped (stored) and the ones already past the ceiling that no write has dropped yet, so the answer does not wait for a write. The count a dismissal covers is the one its read showed (dismissJoinerNotices). */
export async function countExpiredJoinerNotices(ownerFp: string): Promise<number> {
  if (!ownerFp) return 0;
  const stored = parseExpiredCounts((await txGet<{ key: string; value: string }>('settings', ISSUED_NOTICES_EXPIRED_KEY))?.value);
  const raw = await loadRawIssuedCodeMap(ownerFp);
  const unpersisted = droppedNoticeCounts(raw, pruneIssuedCodes(raw, Date.now()));
  const n = (Object.hasOwn(stored, ownerFp) ? stored[ownerFp] : 0) + (Object.hasOwn(unpersisted, ownerFp) ? unpersisted[ownerFp] : 0);
  return Math.min(ISSUED_REPLAYS_CEILING, n);
}

/**
 * The spent class's own count of notices that expired unseen: spent notices dropped at the ceiling while still pending. A separate number from the failed-check one (its advice differs), kept in the SAME stored object under the
 * owner's fingerprint behind SPENT_EXPIRED_PREFIX, so both counts move in the one write. Counts the rows already dropped (stored) and the ones already past the ceiling that no write has dropped yet.
 */
export async function countExpiredSpentNotices(ownerFp: string): Promise<number> {
  if (!ownerFp) return 0;
  const stored = parseExpiredCounts((await txGet<{ key: string; value: string }>('settings', ISSUED_NOTICES_EXPIRED_KEY))?.value);
  const raw = await loadRawIssuedCodeMap(ownerFp);
  const unpersisted = droppedNoticeCounts(raw, pruneIssuedCodes(raw, Date.now()), isSpentNoticePending);
  const key = SPENT_EXPIRED_PREFIX + ownerFp;
  const n = (Object.hasOwn(stored, key) ? stored[key] : 0) + (Object.hasOwn(unpersisted, ownerFp) ? unpersisted[ownerFp] : 0);
  return Math.min(ISSUED_REPLAYS_CEILING, n);
}

/**
 * Pure: take this person off EVERY code of ONE owner (the identity that removed them) and keep each place USED as a count (`consumed`). Returns how many places were released. Another identity on the same device is
 * never touched: removing someone is one identity's act, and stripping them from another identity's rows would be a side effect the user never chose and would stop that identity recognising a redelivery. Idempotent:
 * a person already off the owner's codes releases nothing, so consumed is never bumped twice. Nothing in the owner's rows names the person afterwards, with one exception: `blocked` keeps the id in `turnedAway`, so
 * that a blocked person who answers the same code again doesn't take a second place.
 */
export function releaseAcceptedInMap(map: IssuedCodeMap, ownerFp: string, joinerFp: string, blocked = false): number {
  if (!ownerFp || !joinerFp) return 0;
  let released = 0;
  const bag = map && Object.hasOwn(map, ownerFp) ? map[ownerFp] : undefined;
  for (const e of Object.values(bag || {})) {
    if (!e || !Array.isArray(e.accepted)) continue;
    const kept = e.accepted.filter((f) => f !== joinerFp);
    const n = e.accepted.length - kept.length;
    if (n === 0) continue;
    e.accepted = kept;
    e.consumed = Math.min(ISSUED_CODE_CAP_MAX, (typeof e.consumed === 'number' && Number.isFinite(e.consumed) && e.consumed > 0 ? Math.floor(e.consumed) : 0) + n);
    if (blocked && !e.turnedAway?.includes(joinerFp) && (e.turnedAway?.length ?? 0) < e.consumed) e.turnedAway = [...(e.turnedAway ?? []), joinerFp];
    released += n;
  }
  return released;
}

/**
 * Decline's release: exactly the id the Gate entry carries (the link's row holds the same id, as both come from the reply's keys), with NO read of the contact book. A declined stranger is not in the book, and one
 * damaged contact must never stop the owner from declining them. One write, and none at all when they are on no code. Block uses releaseAcceptedJoiner below, which also finds the person's saved entries.
 */
export async function releaseAcceptedId(ownerFp: string, joinerFp: string): Promise<number> {
  if (!ownerFp || !joinerFp) return 0;
  let released = 0;
  await updateIssuedCodeMap(ownerFp, (map) => {
    released = releaseAcceptedInMap(map, ownerFp, joinerFp);
    return released > 0;
  });
  return released;
}

/**
 * Persist the release for one person: they leave every code row on this device and their places stay used. One write, and none at all when they are on no code. A Block calls this in
 * the SAME step, so nothing the user removed outlives the removal. `blocked`: the person is on the block list, so each row keeps their id as turned away (see releaseAcceptedInMap).
 */
export async function releaseAcceptedJoiner(ownerFp: string, joinerFp: string, blocked = false): Promise<number> {
  if (!ownerFp || !joinerFp) return 0;
  // The book is read WITHOUT a catch: if it can't be read, an id may stay behind, so this must fail and Block says unfinished (the retry finishes).
  const entries = await entriesOfPerson(await getAllContacts(ownerFp), joinerFp);
  const ids = await joinerIdsToRelease(joinerFp, entries);
  let released = 0;
  await updateIssuedCodeMap(ownerFp, (map) => {
    released = ids.reduce((n, id) => n + releaseAcceptedInMap(map, ownerFp, id, blocked), 0);
    return released > 0;
  });
  return released;
}

/** The full id a contact's own keys give, when they fit the spelling it was saved under; null when they don't or can't be read. Never throws. */
async function idOfEntry(c: ContactRecord): Promise<string | null> {
  if (!c.fingerprint || !c.public_key) return null;
  try {
    return await derivedIdIfKeyMatches(c.fingerprint, c.public_key, { kem_public_key: c.pq_kem_public_key, sig_public_key: c.pq_sig_public_key });
  } catch {
    return null;
  }
}

/** Is there another entry in the book of the same person as `gone` (the same id from READABLE keys)? Only entries whose saved spelling can name that id are opened. */
async function anotherEntryOfSamePerson(book: readonly ContactRecord[], gone: ContactRecord): Promise<boolean> {
  // An entry whose keys can't be read still names a person by its saved text when that text is a full id: a readable entry of THAT id staying means the person stays.
  const id = (await idOfEntry(gone)) ?? canonicalPersonId(gone.fingerprint || '');
  if (id === null) return false;
  for (const o of book) {
    if (o.id === gone.id || !o.fingerprint || !canonicalClaimMatches(o.fingerprint, id)) continue;
    if ((await idOfEntry(o)) === id) return true;
  }
  return false;
}

/**
 * Every entry of the person `given` names: the entries saved under that text or named by it, and the other entries whose keys give the same id. The first set is read by the same loose
 * spelling rule the look-up uses, so a Block also releases the spelling a link row still holds. It is reached only from a Block (releaseAcceptedJoiner, which block-latch-wiring calls
 * inside its Block branch), where the clicked row is already flagged.
 */
async function entriesOfPerson(book: readonly ContactRecord[], given: string): Promise<ContactRecord[]> {
  const seeds = book.filter((c) => !!c.fingerprint && (c.fingerprint === given || canonicalClaimMatches(c.fingerprint, given)));
  const people = new Set<string>();
  for (const c of seeds) {
    const id = await idOfEntry(c);
    if (id !== null) people.add(id);
  }
  const out = [...seeds];
  for (const c of book) {
    if (out.includes(c) || !c.fingerprint) continue;
    for (const id of people) {
      if (canonicalClaimMatches(c.fingerprint, id) && (await idOfEntry(c)) === id) { out.push(c); break; }
    }
  }
  return out;
}

/**
 * Every id that names this person on a code row: the spelling the caller has, the full id their OWN keys give (when the keys fit), and every spelling their entries were saved under. The row holds the derived
 * id (a reply is named by the id derived from its keys), an old row may hold a saved spelling, and a release by plain text alone would leave one behind. A saved spelling that gives no id is released as it is.
 */
async function joinerIdsToRelease(spelling: string, entries: readonly ContactRecord[]): Promise<string[]> {
  const ids = [spelling];
  const add = (v: string | null | undefined) => { if (v && !ids.includes(v)) ids.push(v); };
  for (const c of entries) {
    add(c.fingerprint);
    add(await idOfEntry(c));
  }
  return ids;
}

/**
 * The sealed issued-code rows for a release composed into removeContact's own commit. The bag is NOT pruned here: this commit does not touch the
 * expired-unseen counts, so pruning would drop a row that still carries an unseen notice without counting it. The rows read are returned as expects
 * whether or not a release writes, because the decision "nothing to release" was made from exactly those bytes.
 */
async function issuedCodeReleaseRows(ownerFp: string, joinerIds: readonly string[], snap: SessionSnapshot, blocked = false): Promise<{ expects: Expect[]; ops: TxOp[]; released: number; unreadable?: true }> {
  const key = atrestCodesSettingKey(ownerFp);
  const sealedRow = (await txGet<Record<string, unknown>>('settings', key)) ?? null;
  const legacyRow = (await txGet<Record<string, unknown>>('settings', ISSUED_GROW_CODES_KEY)) ?? null;
  let bag: Record<string, IssuedCodeEntry>;
  try {
    bag = (await readIssuedCodeBagForWrite(ownerFp, sealedRow, legacyRow)).bag;
  } catch (e) {
    // Row-local containment: a Remove is already recorded in the durable removed list before the contact delete. The corrupt
    // invite row stays corrupt and untouched; the unlock repair retries the release when the row opens again.
    if (e instanceof AtRestUnreadableError) return { expects: [], ops: [], released: 0, unreadable: true };
    throw e;
  }
  const map: IssuedCodeMap = Object.create(null);
  map[ownerFp] = bag;
  const released = joinerIds.reduce((n, id) => n + releaseAcceptedInMap(map, ownerFp, id, blocked), 0);
  const expects: Expect[] = [{ store: 'settings', key, expected: sealedRow }];
  expects.push({ store: 'settings', key: ISSUED_GROW_CODES_KEY, expected: legacyRow });
  if (released === 0) return { expects, ops: [], released };
  const payload = await sealIssuedCodes(ownerFp, bag, snap);
  const clearLegacy = legacyOwnerSliceDeleteOp(ATREST_CODES_RECORD_ID, ISSUED_GROW_CODES_KEY, legacyRow, ownerFp);
  return { expects, ops: [{ store: 'settings', value: { key, value: payload } }, ...(clearLegacy ? [clearLegacy] : [])], released };
}

const ISSUED_NOTICES_EXPIRED_KEY = 'issued_grow_notices_expired';
/** The spent class's expired-unseen count sits in the same stored object as the failed-check one, under the owner's fingerprint with this prefix (a fingerprint is hex, so the two never collide). */
const SPENT_EXPIRED_PREFIX = 'spent:';

/** The per-owner expired-notice counts as stored: ownerFp -> a whole number. Built without a prototype (the key is an owner fingerprint), numbers only, anything else dropped. */
function parseExpiredCounts(raw: string | undefined): Record<string, number> {
  const out: Record<string, number> = Object.create(null);
  if (!raw) return out;
  try {
    const parsed: unknown = JSON.parse(raw);
    if (parsed && typeof parsed === 'object') for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) if (replayCount(v) > 0) out[k] = replayCount(v);
  } catch {
    /* an unreadable counter is no counter */
  }
  return out;
}

/** Per owner, how many rows of `raw` are missing from `pruned` while carrying a pending notice. A pending row is kept until the ceiling, so a missing one was dropped AT it. */
function droppedNoticeCounts(raw: IssuedCodeMap, pruned: IssuedCodeMap, isPending: (e: IssuedCodeEntry) => boolean = isNoticePending): Record<string, number> {
  const out: Record<string, number> = Object.create(null);
  for (const [fp, codes] of Object.entries(raw || {})) {
    for (const [code, rawEntry] of Object.entries(codes || {})) {
      const entry = normalizeEntry(rawEntry);
      if (!entry || !isPending(entry)) continue;
      if (Object.hasOwn(pruned, fp) && Object.hasOwn(pruned[fp], code)) continue;
      out[fp] = (out[fp] ?? 0) + 1;
    }
  }
  return out;
}

/** Strictly read one stored code entry. Legacy entries may omit cap/channel and the later notice fields; anything malformed
 *  or unknown is unreadable, never silently dropped (a partial read would make a later write lose live codes or notices). */
const ISSUED_ENTRY_FIELDS = new Set([
  'acceptUntil', 'accepted', 'cap', 'channel', 'consumed', 'turnedAway',
  'replaySpent', 'replayForged', 'replayFailed',
  'noticedFailed', 'dismissedAtFailed', 'noticedSpent', 'dismissedSpent',
]);
function strictIssuedEntry(raw: unknown): IssuedCodeEntry | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  if (Object.keys(r).some((k) => !ISSUED_ENTRY_FIELDS.has(k))) return null;
  if (typeof r.acceptUntil !== 'number' || !Number.isFinite(r.acceptUntil)) return null;
  if (r.accepted !== undefined && (!Array.isArray(r.accepted) || r.accepted.some((x) => typeof x !== 'string'))) return null;
  if (r.turnedAway !== undefined) {
    const t = r.turnedAway;
    if (!Array.isArray(t) || t.length === 0 || t.some((x) => typeof x !== 'string' || x === '') || new Set(t).size !== t.length) return null;
    if (typeof r.consumed !== 'number' || t.length > r.consumed) return null; // each one named has a counted place
    if (Array.isArray(r.accepted) && t.some((x) => (r.accepted as unknown[]).includes(x))) return null;
  }
  if (r.cap !== undefined && (typeof r.cap !== 'number' || !Number.isFinite(r.cap))) return null;
  if (r.channel !== undefined && r.channel !== 'in_person' && r.channel !== 'remote') return null;
  for (const k of ['consumed', 'replaySpent', 'replayForged', 'replayFailed', 'dismissedAtFailed'] as const) {
    if (r[k] !== undefined && (typeof r[k] !== 'number' || !Number.isFinite(r[k] as number))) return null;
  }
  for (const k of ['noticedFailed', 'noticedSpent', 'dismissedSpent'] as const) {
    if (r[k] !== undefined && r[k] !== true) return null;
  }
  return normalizeEntry(r);
}

/** Strictly read one owner's bag of code rows into a null-prototype object. ANY bad entry makes the whole bag unreadable. */
function parseIssuedCodeBag(x: unknown): Record<string, IssuedCodeEntry> | null {
  if (!isPlainRecord(x)) return null;
  const out: Record<string, IssuedCodeEntry> = Object.create(null);
  for (const [code, raw] of Object.entries(x)) {
    const entry = strictIssuedEntry(raw);
    if (!entry) return null;
    out[code] = entry;
  }
  return out;
}

/** Entry-by-entry for MIGRATION only: valid legacy rows are carried, malformed rows are dropped and counted.
 *  Sealed rows still use parseIssuedCodeBag above, where one bad row makes the sealed bag unreadable rather than silently partial. */
function parseIssuedCodeBagForMigration(x: unknown): LegacyMigrationBag<IssuedCodeEntry> {
  const out: Record<string, IssuedCodeEntry> = Object.create(null);
  if (!isPlainRecord(x)) return { bag: out, dropped: 1 };
  let dropped = 0;
  for (const [code, raw] of Object.entries(x)) {
    const entry = strictIssuedEntry(raw);
    if (!entry) { dropped++; continue; }
    out[code] = entry;
  }
  return { bag: out, dropped };
}

/** This owner's bag from the pre-seal global plaintext row, or null when that row has no own entry for them. */
async function loadLegacyIssuedCodeBag(ownerFp: string, legacyRow?: StoredRow | null): Promise<Record<string, IssuedCodeEntry> | null> {
  const legacy = legacyRow === undefined
    ? await loadLegacySettingMap(ATREST_CODES_RECORD_ID, ISSUED_GROW_CODES_KEY)
    : parseLegacySettingMap(ATREST_CODES_RECORD_ID, legacyRow as { key?: string; value?: unknown } | null);
  if (!legacy || !Object.hasOwn(legacy, ownerFp)) return null;
  const parsed = parseIssuedCodeBag(legacy[ownerFp]);
  if (!parsed) throw new AtRestUnreadableError(ATREST_CODES_RECORD_ID);
  return parsed;
}

/** The legacy bag as migration input: strict outer row, entry-by-entry inside the owner's slice. */
async function loadLegacyIssuedCodeBagForMigration(ownerFp: string, legacyRow?: StoredRow | null): Promise<LegacyMigrationBag<IssuedCodeEntry> | null> {
  const legacy = legacyRow === undefined
    ? await loadLegacySettingMap(ATREST_CODES_RECORD_ID, ISSUED_GROW_CODES_KEY)
    : parseLegacySettingMap(ATREST_CODES_RECORD_ID, legacyRow as { key?: string; value?: unknown } | null);
  if (!legacy || !Object.hasOwn(legacy, ownerFp)) return null;
  return parseIssuedCodeBagForMigration(legacy[ownerFp]);
}

/** A write path's input: a sealed row is strict; a legacy plaintext slice is migration input (valid entries kept, malformed counted). */
async function readIssuedCodeBagForWrite(ownerFp: string, row?: StoredRow, legacyRow?: StoredRow | null): Promise<LegacyMigrationBag<IssuedCodeEntry>> {
  const sealed = await readAtRestRecord(ATREST_CODES_RECORD_ID, ownerFp, parseIssuedCodeBag, row);
  const legacy = await loadLegacyIssuedCodeBagForMigration(ownerFp, legacyRow);
  if (sealed) {
    return legacy
      ? { bag: mergeLegacyBag(sealed, legacy.bag), dropped: legacy.dropped }
      : { bag: sealed, dropped: 0 };
  }
  return legacy ?? { bag: Object.create(null), dropped: 0 };
}

/** This owner's issued-code bag, sealed first and legacy only while the sealed row is genuinely absent. */
async function readIssuedCodeBag(ownerFp: string, row?: StoredRow, legacyRow?: StoredRow | null): Promise<Record<string, IssuedCodeEntry>> {
  const sealed = await readAtRestRecord(ATREST_CODES_RECORD_ID, ownerFp, parseIssuedCodeBag, row);
  if (sealed) return sealed;
  return (await loadLegacyIssuedCodeBag(ownerFp, legacyRow)) ?? Object.create(null);
}

/**
 * The ONE write path for this owner's issued-code bag. The read, decision and seal are compare-and-committed: the sealed row,
 * the plaintext notice-count row (numbers only, no contact data) and the device key epoch are re-read in ONE transaction and
 * the writes land only if all three are exactly what this attempt read. A lost compare runs the whole attempt again on the
 * newer rows; never a stale read-modify-write. `mutate` edits the pruned map in place and must be pure: it can run once per attempt.
 */
async function updateIssuedCodeMap(ownerFp: string, mutate: (map: IssuedCodeMap) => boolean, opts: { before?: () => Promise<void>; subtractExpired?: { owner: string; n: number }; subtractSpentExpired?: { owner: string; n: number }; extra?: (snap: SessionSnapshot) => Promise<ContactWriteExtra> } = {}): Promise<boolean> {
  if (!ownerFp) return false;
  if (!_sessionKey) throw new AtRestLockedError(ATREST_CODES_RECORD_ID);
  await casRetry('issued-codes', async () => {
    const snap = sealSnapshot();
    const key = atrestCodesSettingKey(ownerFp);
    const sealedRow = (await txGet<Record<string, unknown>>('settings', key)) ?? null;
    const countsRow = (await txGet<Record<string, unknown>>('settings', ISSUED_NOTICES_EXPIRED_KEY)) ?? null;
    // The legacy row is input even after migration: a still-open pre-seal tab may have written there. Its exact bytes join the compare set too.
    const legacyRow = (await txGet<Record<string, unknown>>('settings', ISSUED_GROW_CODES_KEY)) ?? null;
    const migrationRead = await readIssuedCodeBagForWrite(ownerFp, sealedRow, legacyRow);
    const bag = migrationRead.bag;
    const raw: IssuedCodeMap = Object.create(null);
    if (Object.keys(bag).length > 0) raw[ownerFp] = bag;
    const map = pruneIssuedCodes(raw, Date.now());
    const dropped = droppedNoticeCounts(raw, map); // the rows this write drops while they still carry a pending notice
    const droppedSpent = droppedNoticeCounts(raw, map, isSpentNoticePending); // the same, for the spent class
    if (opts.before) await opts.before();
    if (!mutate(map)) return true;
    const counts = parseExpiredCounts(typeof countsRow?.value === 'string' ? countsRow.value : undefined);
    for (const [fp, n] of Object.entries(dropped)) counts[fp] = Math.min(ISSUED_REPLAYS_CEILING, (Object.hasOwn(counts, fp) ? counts[fp] : 0) + n);
    for (const [fp, n] of Object.entries(droppedSpent)) { const key = SPENT_EXPIRED_PREFIX + fp; counts[key] = Math.min(ISSUED_REPLAYS_CEILING, (Object.hasOwn(counts, key) ? counts[key] : 0) + n); }
    if (opts.subtractSpentExpired && Object.hasOwn(counts, SPENT_EXPIRED_PREFIX + opts.subtractSpentExpired.owner)) {
      const key = SPENT_EXPIRED_PREFIX + opts.subtractSpentExpired.owner;
      const left = counts[key] - opts.subtractSpentExpired.n; // what the screen SHOWED goes; a spent notice that expired since the read stays counted
      if (left > 0) counts[key] = left; else delete counts[key];
    }
    if (opts.subtractExpired && Object.hasOwn(counts, opts.subtractExpired.owner)) {
      const left = counts[opts.subtractExpired.owner] - opts.subtractExpired.n; // what the screen SHOWED goes; a notice that expired since the read stays counted
      if (left > 0) counts[opts.subtractExpired.owner] = left; else delete counts[opts.subtractExpired.owner];
    }
    const nextBag = Object.hasOwn(map, ownerFp) ? map[ownerFp] : Object.create(null);
    const payload = await sealIssuedCodes(ownerFp, nextBag, snap);
    const clearLegacy = legacyOwnerSliceDeleteOp(ATREST_CODES_RECORD_ID, ISSUED_GROW_CODES_KEY, legacyRow, ownerFp);
    const extra = opts.extra ? await opts.extra(snap) : { expects: [], ops: [] };
    const committed = await sealedCommit(await openDB(), [
      { store: 'settings', key, expected: sealedRow },
      { store: 'settings', key: ISSUED_GROW_CODES_KEY, expected: legacyRow },
      { store: 'settings', key: ISSUED_NOTICES_EXPIRED_KEY, expected: countsRow },
      epochExpectOf(snap),
      ...extra.expects,
    ], [
      { store: 'settings', value: { key, value: payload } },
      { store: 'settings', value: { key: ISSUED_NOTICES_EXPIRED_KEY, value: JSON.stringify(counts) } },
      ...(clearLegacy ? [clearLegacy] : []),
      ...extra.ops,
    ]);
    if (committed) logLegacyMigrationDrop(ATREST_CODES_RECORD_ID, migrationRead.dropped);
    return committed;
  });
  return true;
}

/** The unpruned owner-scoped map. Internal readers that need rows already past their date (the expired-notice counts) use this; the poll uses the pruned wrapper below. */
async function loadRawIssuedCodeMap(ownerFp: string): Promise<IssuedCodeMap> {
  const bag = await readIssuedCodeBag(ownerFp);
  const out: IssuedCodeMap = Object.create(null);
  if (Object.keys(bag).length > 0) out[ownerFp] = bag;
  return out;
}

/**
 * Load this owner's pruned issued-code map for building the SYNC accept-oracle in the consume
 * path. Load ONCE per poll, then pass the snapshot to the pure helpers above.
 */
export async function loadIssuedCodeMap(ownerFp: string): Promise<IssuedCodeMap> {
  return pruneIssuedCodes(await loadRawIssuedCodeMap(ownerFp), Date.now());
}

/** Remember a Grow shortcode this owner just issued, opening a ~7d acceptance window with a per-code
 *  distinct-joiner cap (issuer-chosen at generation; default 1 = single-use, max 1000).
 *  In-person codes are forced cap 1. Omit `channel` to preserve a prior mint channel on cap edits. */
export async function recordIssuedGrowCode(
  ownerFp: string,
  code: string,
  cap: number = 1,
  channel?: GrowMintChannel,
): Promise<void> {
  if (!ownerFp || !code) return;
  await updateIssuedCodeMap(ownerFp, (map) => {
    if (!Object.hasOwn(map, ownerFp)) map[ownerFp] = Object.create(null);
    const prior = map[ownerFp][code];
    const nextChannel: GrowMintChannel =
      channel === 'in_person' || channel === 'remote'
        ? channel
        : prior?.channel === 'in_person'
          ? 'in_person'
          : 'remote';
    // Fresh window on (re)issue; preserve any joiners already accepted on this code. In-person is
    // always single-use; remote cap is the issuer's choice, clamped to [1, 1000].
    map[ownerFp][code] = {
      acceptUntil: Date.now() + R1_ACCEPTANCE_WINDOW_MS,
      accepted: prior?.accepted ?? [],
      cap: nextChannel === 'in_person' ? 1 : clampCodeCap(cap),
      channel: nextChannel,
      ...(prior?.consumed ? { consumed: prior.consumed } : {}), // a released place survives a re-issue: a person cannot be un-counted by issuing the link again
      ...(prior?.turnedAway ? { turnedAway: prior.turnedAway } : {}),
      ...(prior?.replaySpent ? { replaySpent: prior.replaySpent } : {}),
      ...(prior?.replayForged ? { replayForged: prior.replayForged } : {}),
      ...(prior?.replayFailed ? { replayFailed: prior.replayFailed } : {}),
      ...(prior?.noticedFailed ? { noticedFailed: true as const } : {}), // a notice cannot be un-noticed, and a dismissal cannot be undone, by issuing the link again
      ...(typeof prior?.dismissedAtFailed === 'number' ? { dismissedAtFailed: prior.dismissedAtFailed } : {}),
      ...(prior?.noticedSpent ? { noticedSpent: true as const } : {}), // the same for the spent notice: not un-noticed, and a dismissal not undone, by issuing the link again
      ...(prior?.dismissedSpent ? { dismissedSpent: true as const } : {}),
    };
    return true;
  });
}

/** The accept commit re-read the code and this joiner no longer fits on it. This is a refusal, not a store failure: nothing was written. */
export class IssuedCodeAcceptRefusedError extends Error {
  constructor(readonly reason: 'missing' | 'full') {
    super(`issued-code accept refused (${reason})`);
    this.name = 'IssuedCodeAcceptRefusedError';
  }
}

/** Decide whether one verified joiner may take a place on the code row present in THIS compare attempt. */
function acceptJoinerDecision(map: IssuedCodeMap, ownerFp: string, code: string, verifiedJoinerFp: string): 'recorded' | 'already-accepted' | 'missing' | 'full' {
  const e = issuedCodeEntry(map, ownerFp, code);
  if (!e) return 'missing';
  if (Array.isArray(e.accepted) && e.accepted.includes(verifiedJoinerFp)) return 'already-accepted';
  const cap = Number.isFinite(e.cap) ? e.cap : 1;
  if (issuedCodeUsedSlots(e) >= cap && !e.turnedAway?.includes(verifiedJoinerFp)) return 'full'; // somebody turned away before, and unblocked since, already has a place
  markAcceptedInMap(map, ownerFp, code, verifiedJoinerFp);
  return 'recorded';
}

/**
 * Persist a VERIFIED joiner fp as accepted on a code (giver-side, after a non-null
 * verifyJoinerResponse). Records ONLY the crypto-verified fp — never a pre-check claim.
 * The cap is re-checked inside the compare-and-commit retry loop: a second accept that loses the race
 * reads the winner's row and is refused instead of taking a second place on a full code.
 */
export async function recordAcceptedJoiner(ownerFp: string, code: string, verifiedJoinerFp: string): Promise<void> {
  if (!ownerFp || !code || !verifiedJoinerFp) return;
  let decision: ReturnType<typeof acceptJoinerDecision> = 'missing';
  await updateIssuedCodeMap(ownerFp, (map) => {
    decision = acceptJoinerDecision(map, ownerFp, code, verifiedJoinerFp);
    return decision === 'recorded';
  });
  if (decision === 'missing' || decision === 'full') throw new IssuedCodeAcceptRefusedError(decision);
}

/**
 * Async single-code outstanding check (convenience). The consume path prefers
 * loadIssuedCodeMap + the sync helpers so the accept-oracle stays synchronous.
 */
export async function isOutstandingIssuedCode(ownerFp: string, code: string): Promise<boolean> {
  return isCodeOutstanding(await loadIssuedCodeMap(ownerFp), ownerFp, code, Date.now());
}

// ── Grow Gate arrivals (glass) ───────────────────────────────────────────────
// Remote (and in-person) joiners land here until the owner ADMITS them as Known.
// Not a contact yet — Galaxy / Contacts / PSI must not see them. The return-channel
// still consumes the mailbox and marks the issued code accepted (cap / single-use).
// Identity forge/restore "Gate" is a different machine (SoverentityFrontend).

const GROW_GATE_ARRIVALS_KEY = 'grow_gate_arrivals';

/** A solicited arrival waiting at the Gate — not yet a star. Owner-local only. */
export interface GateArrival {
  fingerprint: string;
  displayName: string;
  publicKeyArmored: string;
  pqSigPublicKey?: string;
  pqKemPublicKey?: string;
  /** The card's next_authority_commitment, kept only from a card whose signature verified. First write wins: see mergeArrivalPin (trust/grow-gate). */
  nextAuthorityCommitment?: string;
  epoch: number;
  inviteNonce: string;
  mintChannel: GrowMintChannel;
  arrivedAt: string;
  /** inbound_joiner = giver consumed a return-channel; scanned_giver = joiner gated the card they scanned. */
  direction: 'inbound_joiner' | 'scanned_giver';
}

/** ownerFp -> { peerFp -> arrival } */
export type GateArrivalMap = Record<string, Record<string, GateArrival>>;

function isGrowMintChannel(v: unknown): v is GrowMintChannel {
  return v === 'in_person' || v === 'remote';
}

export function normalizeArrival(raw: unknown): GateArrival | null {
  if (!raw || typeof raw !== 'object') return null;
  const r = raw as Record<string, unknown>;
  if (typeof r.fingerprint !== 'string' || !r.fingerprint) return null;
  if (typeof r.publicKeyArmored !== 'string' || !r.publicKeyArmored) return null;
  if (typeof r.inviteNonce !== 'string' || !r.inviteNonce) return null;
  const epoch = Number.isSafeInteger(r.epoch) ? (r.epoch as number) : 0;
  const direction = r.direction === 'scanned_giver' ? 'scanned_giver' : 'inbound_joiner';
  const arrival: GateArrival = {
    fingerprint: r.fingerprint,
    displayName: typeof r.displayName === 'string' ? r.displayName : '',
    publicKeyArmored: r.publicKeyArmored,
    epoch,
    inviteNonce: r.inviteNonce,
    mintChannel: isGrowMintChannel(r.mintChannel) ? r.mintChannel : 'remote',
    arrivedAt: typeof r.arrivedAt === 'string' ? r.arrivedAt : new Date().toISOString(),
    direction,
  };
  if (typeof r.pqSigPublicKey === 'string' && r.pqSigPublicKey) arrival.pqSigPublicKey = r.pqSigPublicKey;
  if (typeof r.pqKemPublicKey === 'string' && r.pqKemPublicKey) arrival.pqKemPublicKey = r.pqKemPublicKey;
  const pin = canonicalAuthorityPin(r.nextAuthorityCommitment);
  if (pin) arrival.nextAuthorityCommitment = pin;
  return arrival;
}

/** Strictly read one stored Gate arrival. Missing optional fields keep their legacy defaults; malformed or unknown fields make the row unreadable. */
const GATE_ARRIVAL_FIELDS = new Set(['fingerprint', 'displayName', 'publicKeyArmored', 'pqSigPublicKey', 'pqKemPublicKey', 'nextAuthorityCommitment', 'epoch', 'inviteNonce', 'mintChannel', 'arrivedAt', 'direction']);
function strictGateArrival(raw: unknown): GateArrival | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  if (Object.keys(r).some((k) => !GATE_ARRIVAL_FIELDS.has(k))) return null;
  if (r.displayName !== undefined && typeof r.displayName !== 'string') return null;
  if (r.epoch !== undefined && !Number.isSafeInteger(r.epoch)) return null;
  if (r.mintChannel !== undefined && !isGrowMintChannel(r.mintChannel)) return null;
  if (r.arrivedAt !== undefined && typeof r.arrivedAt !== 'string') return null;
  if (r.direction !== undefined && r.direction !== 'inbound_joiner' && r.direction !== 'scanned_giver') return null;
  for (const k of ['pqSigPublicKey', 'pqKemPublicKey'] as const) if (r[k] !== undefined && (typeof r[k] !== 'string' || !r[k])) return null;
  if (r.nextAuthorityCommitment !== undefined && canonicalAuthorityPin(r.nextAuthorityCommitment) === null) return null;
  return normalizeArrival(r);
}

/** Strictly read one owner's Gate bag into a null-prototype object. ANY bad arrival makes the whole bag unreadable. */
function parseGateBag(x: unknown): Record<string, GateArrival> | null {
  if (!isPlainRecord(x)) return null;
  const out: Record<string, GateArrival> = Object.create(null);
  for (const [peer, raw] of Object.entries(x)) {
    const arrival = strictGateArrival(raw);
    if (!arrival || peer !== arrival.fingerprint) return null; // a row keyed one way and naming another is corrupt, never silently re-keyed
    out[peer] = arrival;
  }
  return out;
}

/** Entry-by-entry for MIGRATION only: valid legacy arrivals are carried, malformed or mis-keyed rows are dropped and counted.
 *  Sealed rows still use parseGateBag above, where one bad row makes the sealed bag unreadable rather than silently partial. */
function parseGateBagForMigration(x: unknown): LegacyMigrationBag<GateArrival> {
  const out: Record<string, GateArrival> = Object.create(null);
  if (!isPlainRecord(x)) return { bag: out, dropped: 1 };
  let dropped = 0;
  for (const [peer, raw] of Object.entries(x)) {
    const arrival = strictGateArrival(raw);
    if (!arrival || peer !== arrival.fingerprint) { dropped++; continue; }
    out[peer] = arrival;
  }
  return { bag: out, dropped };
}

/** This owner's bag from the pre-seal global plaintext row, or null when that row has no own entry for them. */
async function loadLegacyGateBag(ownerFp: string, legacyRow?: StoredRow | null): Promise<Record<string, GateArrival> | null> {
  const legacy = legacyRow === undefined
    ? await loadLegacySettingMap(ATREST_GATE_RECORD_ID, GROW_GATE_ARRIVALS_KEY)
    : parseLegacySettingMap(ATREST_GATE_RECORD_ID, legacyRow as { key?: string; value?: unknown } | null);
  if (!legacy || !Object.hasOwn(legacy, ownerFp)) return null;
  const parsed = parseGateBag(legacy[ownerFp]);
  // A bad legacy Gate slice is empty, never a block on the rest of the device: these are waiting arrivals, not the issued-code
  // accept oracle. Migration seals the empty bag and deletes that slice, so the malformed plaintext cannot live forever.
  if (!parsed) return Object.create(null);
  return parsed;
}

/** The legacy Gate bag as migration input: strict outer row, entry-by-entry inside the owner's slice. */
async function loadLegacyGateBagForMigration(ownerFp: string, legacyRow?: StoredRow | null): Promise<LegacyMigrationBag<GateArrival> | null> {
  const legacy = legacyRow === undefined
    ? await loadLegacySettingMap(ATREST_GATE_RECORD_ID, GROW_GATE_ARRIVALS_KEY)
    : parseLegacySettingMap(ATREST_GATE_RECORD_ID, legacyRow as { key?: string; value?: unknown } | null);
  if (!legacy || !Object.hasOwn(legacy, ownerFp)) return null;
  return parseGateBagForMigration(legacy[ownerFp]);
}

/** A write path's Gate input: a sealed row is strict; a legacy plaintext slice is migration input and merges into it when both exist. */
async function readGateBagForWrite(ownerFp: string, row?: StoredRow, legacyRow?: StoredRow | null): Promise<LegacyMigrationBag<GateArrival>> {
  const sealed = await readAtRestRecord(ATREST_GATE_RECORD_ID, ownerFp, parseGateBag, row);
  const legacy = await loadLegacyGateBagForMigration(ownerFp, legacyRow);
  if (sealed) {
    return legacy
      ? { bag: mergeLegacyBag(sealed, legacy.bag), dropped: legacy.dropped }
      : { bag: sealed, dropped: 0 };
  }
  return legacy ?? { bag: Object.create(null), dropped: 0 };
}

/** This owner's Gate bag, sealed first and legacy only while the sealed row is genuinely absent. */
async function readGateBag(ownerFp: string, row?: StoredRow, legacyRow?: StoredRow | null): Promise<Record<string, GateArrival>> {
  const sealed = await readAtRestRecord(ATREST_GATE_RECORD_ID, ownerFp, parseGateBag, row);
  if (sealed) return sealed;
  return (await loadLegacyGateBag(ownerFp, legacyRow)) ?? Object.create(null);
}

/** The put op for this owner's whole sealed Gate bag. Throws when locked: never stored unencrypted. */
async function gateArrivalsPutOp(ownerFp: string, bag: Record<string, GateArrival>, snap: SessionSnapshot): Promise<TxOp> {
  const payload = await sealGateArrivals(ownerFp, bag, snap);
  return { store: 'settings', value: { key: atrestGateSettingKey(ownerFp), value: payload } };
}

/**
 * The ONE write path for this owner's Gate bag, outside the admit cleanup composition. The read, decision and seal are
 * compare-and-committed in ONE transaction exactly as for the issued codes: a lost compare decides again on the newer row.
 */
async function updateGateBag(ownerFp: string, mutate: (bag: Record<string, GateArrival>) => boolean, more?: (snap: SessionSnapshot) => Promise<ContactWriteExtra>): Promise<boolean> {
  if (!ownerFp) return false;
  if (!_sessionKey) throw new AtRestLockedError(ATREST_GATE_RECORD_ID);
  await casRetry('gate-arrivals', async () => {
    const snap = sealSnapshot();
    const key = atrestGateSettingKey(ownerFp);
    const row = (await txGet<Record<string, unknown>>('settings', key)) ?? null;
    const legacyRow = (await txGet<Record<string, unknown>>('settings', GROW_GATE_ARRIVALS_KEY)) ?? null;
    const migrationRead = await readGateBagForWrite(ownerFp, row, legacyRow);
    const bag = migrationRead.bag;
    const next: Record<string, GateArrival> = Object.create(null);
    for (const [peer, arrival] of Object.entries(bag)) next[peer] = arrival;
    if (!mutate(next)) return true;
    const op = await gateArrivalsPutOp(ownerFp, next, snap);
    const clearLegacy = legacyOwnerSliceDeleteOp(ATREST_GATE_RECORD_ID, GROW_GATE_ARRIVALS_KEY, legacyRow, ownerFp);
    const x = more ? await more(snap) : { expects: [], ops: [] };
    const committed = await sealedCommit(await openDB(), [
      { store: 'settings', key, expected: row },
      { store: 'settings', key: GROW_GATE_ARRIVALS_KEY, expected: legacyRow },
      ...x.expects,
      epochExpectOf(snap),
    ], [op, ...(clearLegacy ? [clearLegacy] : []), ...x.ops]);
    if (committed) logLegacyMigrationDrop(ATREST_GATE_RECORD_ID, migrationRead.dropped);
    return committed;
  });
  return true;
}

// The bag is keyed by fingerprints, and a fingerprint is text from outside (a scanned card, a reply). Stored bags are parsed into
// null-prototype objects, so "__proto__" is an ordinary key that stringifies and parses back as itself, and every read goes through Object.hasOwn.
/** Load Gate arrivals for one owner (not contacts — not on Galaxy). */
export async function loadGateArrivals(ownerFp: string): Promise<GateArrival[]> {
  if (!ownerFp) return [];
  const bag = await readGateBag(ownerFp);
  return Object.values(bag).sort((a, b) => (a.arrivedAt < b.arrivedAt ? 1 : -1));
}

export async function getGateArrival(ownerFp: string, peerFp: string): Promise<GateArrival | null> {
  if (!ownerFp || !peerFp) return null;
  const bag = await readGateBag(ownerFp);
  return Object.hasOwn(bag, peerFp) ? bag[peerFp] : null;
}

/**
 * The giver's set rows for an Admit, from the set held for this person NOW: read in every attempt and pinned, never the one the screen was drawn from, so a newer answer that lands during the
 * tap is the one admitted. No set held, or a record that doesn't open: 'no-set', and the person is admitted without a link. The held set itself leaves in admitCleanupRows.
 * THE SET NEVER STOPS AN ADMIT FOR GOOD: it is on disk now, so a refusal that a reload used to clear would stand for ever. A damaged neighbour record, an answer already used, a frozen latch:
 * 'no-set' with the reason, nothing written over anything. Only the block list refuses (admitStanding), and it is asked BEFORE the held set is read, so a damaged record can't get a blocked person in.
 * `given`: the standing the whole Admit was judged by, pinned there; without it these rows ask and pin it themselves.
 */
export async function heldSetAdmitRows(ownerFp: string, person: { fingerprint: string; publicKeyArmored: string }, decided: (d: GiverSetDecision, why?: NoLinkReason) => void, nowSeconds?: number, snap?: SessionSnapshot, given?: BlockStanding): Promise<ContactWriteExtra> {
  requireUnlockedBook();
  const asked = given ? null : await admitStanding(ownerFp, person.fingerprint);
  const standing = given ?? asked!;
  const lift = asked?.lift ?? [];
  const key = heldAnswersSettingKey(ownerFp);
  const row = (await txGet<SealedRow>('settings', key)) ?? null;
  const held = await decodeSealed(row, ownerFp, HELD_ANSWERS_RECORD_ID, parseHeldAnswers);
  const mine = held.state === 'ok' ? held.value.find((e) => e.peer === person.fingerprint) : undefined;
  const set = mine ? { pass: mine.pass, passId: mine.passId, seq: mine.seq, mailboxId: mine.mailboxId, pairKey: mine.pairKey } : null;
  const pins: Expect[] = [...(asked?.pins ?? []), { store: 'settings', key, expected: row as StoredRow }];
  if (held.state === 'unreadable') {
    decided('no-set', 'unreadable');
    return { expects: pins, ops: lift };
  }
  try {
    const rows = await giverSetRows(ownerFp, { fingerprint: person.fingerprint, inviteNonce: mine?.invite ?? '', publicKeyArmored: person.publicKeyArmored }, set, decided, nowSeconds, snap, standing, mine?.mine);
    return { expects: [...pins, ...rows.expects], ops: [...rows.ops, ...lift] };
  } catch (e) {
    if (!(e instanceof GiverSetCannot)) throw e;
    decided('no-set', e.why);
    return { expects: [...pins, ...e.expects], ops: lift };
  }
}
/** What this device knows about a Block of one person. 'on-list': the block list names them, or a contact entry of theirs carries the flag. 'cannot-tell': neither says so, but the list is missing or doesn't
 *  open, or some contact entry doesn't open (it could be the blocked one). 'clear': everything opened and nothing says blocked. */
export interface BlockStanding {
  kind: 'on-list' | 'cannot-tell' | 'clear';
  latch: 'none' | 'removed' | 'frozen' | 'unreadable';
  latchPin: Expect | null;
  /** The only reason for the doubt is that this device has no block list at all (no damage): waiting doesn't change that. Words only, it decides nothing. */
  noList: boolean;
  /** Everything the answer rests on, as it was read: the list, the latch, the contact entries that stand for this person or didn't open, and the book's manifest for an entry that appears meanwhile. A flag changes
   *  no manifest, so the entries themselves are in here. */
  pins: Expect[];
}

/** The one question about a Block, asked by the Gate and by every Admit, inside the attempt whose commit carries `pins`. Nothing is written. A locked session THROWS, also when the lock lands during the reads: it is
 *  never 'cannot-tell'. The entries are opened one by one, so a damaged one is a doubt and never an error. */
export async function blockStanding(ownerFp: string, peer: string): Promise<BlockStanding> {
  requireUnlockedBook();
  const session = sealSnapshot();
  const person = canonicalPersonId(peer);
  if (person === null) throw new Error('not a person id; nothing was asked');
  const manifestKey = contactManifestSettingKey(ownerFp);
  const pins: Expect[] = [{ store: 'settings', key: manifestKey, expected: await txGet<StoredRow>('settings', manifestKey) }];
  const raws = await rowsInUse(ownerFp, await txGetByIndex<Record<string, unknown>>('contacts', 'owner', ownerFp));
  const listKey = suppressionSettingKey(ownerFp);
  const listRow = (await txGet<SealedRow>('settings', listKey)) ?? null;
  pins.push({ store: 'settings', key: listKey, expected: listRow as StoredRow });
  const list = await decodeSealed(listRow, ownerFp, SUPPRESSION_RECORD_ID, (x) => (isSuppressionRecord(x) ? x : null));
  let onList = list.state === 'ok' && list.value.persons.some((p) => canonicalPersonId(p) === person);
  let doubt = list.state !== 'ok';
  let damage = list.state === 'unreadable' || (list.state === 'absent' && list.emptied === true);
  const remembered = _idsOfRows;
  const inBook = new Set<string>();
  for (const raw of raws) {
    const rowKey = `${ownerFp}|${String(raw.id)}`;
    inBook.add(rowKey);
    const known = remembered.get(rowKey);
    let ids = known && sameStoredRow(known.row as StoredRow, raw as StoredRow) ? known.ids : null; // other bytes = asked again
    if (ids !== null && ids.length > 0 && !ids.includes(person)) continue; // somebody else's entry, flagged or not: not even opened
    const row = await decryptContactIfNeeded(raw).then((c) => c, () => null);
    if (row !== null) {
      if (ids === null) {
        ids = await personIdsOfRow(row);
        remembered.set(rowKey, { row: raw, ids });
      }
      if (ids.length > 0 ? !ids.includes(person) : !(await rowBlocksPerson({ ...row, blocked: true }, person))) continue;
    }
    pins.push({ store: 'contacts', key: String(raw.id), expected: raw });
    if (row === null) doubt = damage = true;
    else if (!admitContact(row)) onList = true;
  }
  for (const k of remembered.keys()) if (k.startsWith(`${ownerFp}|`) && !inBook.has(k)) remembered.delete(k);
  let latch: BlockStanding['latch'] = 'none';
  let latchPin: Expect | null = null;
  try {
    const ports = createBeaconPorts(ownerFp);
    const pairId = await ports.pairIdFor(person);
    const key = `beacon_latch:${ownerFp}:local:${pairId}`;
    latchPin = { store: 'settings', key, expected: ((await txGet<StoredRow>('settings', key)) ?? null) as StoredRow };
    pins.push(latchPin);
    latch = (await ports.latch.exactKindOf(pairId, 'local')) ?? 'none'; // never kindOf: it reads a damaged row as 'removed', and an Admit lifts that one
  } catch {
    latch = 'unreadable';
  }
  assertLive(session); // locked during the reads, also when it is open again by now: nothing above means anything
  return { kind: onList ? 'on-list' : doubt ? 'cannot-tell' : 'clear', latch, latchPin, noList: list.state === 'absent' && !damage, pins };
}

/** The standing as an Admit may use it. Refused, nothing written: somebody on the block list, and somebody latched while the list can't be asked (the latch alone doesn't say Block or Remove). `lift`: they were
 *  removed once and are not blocked, so the owner's own Admit takes the latch away in the same commit. A 'frozen' latch is never lifted here. */
export async function admitStanding(ownerFp: string, peer: string): Promise<BlockStanding & { lift: TxOp[] }> {
  const s = await blockStanding(ownerFp, peer);
  if (s.kind === 'on-list') throw new AdmitBlockedError('on-list');
  if (s.kind === 'cannot-tell' && s.latch !== 'none') throw new AdmitBlockedError(s.noList ? 'no-list' : 'cannot-tell');
  return { ...s, lift: s.kind === 'clear' && s.latch === 'removed' && s.latchPin ? [{ store: 'settings', delete: s.latchPin.key }] : [] };
}

/** An answer from somebody who is still in the book: when they are blocked their place is counted as at the Gate, and nothing else happens. Says whether they are on the list. */
export async function turnAwayIfBlocked(ownerFp: string, code: string, verifiedJoinerFp: string): Promise<boolean> {
  let standing!: BlockStanding;
  await updateIssuedCodeMap(ownerFp, (map) => standing.kind === 'on-list' && turnAwayInMap(map, ownerFp, code, verifiedJoinerFp, Date.now()), {
    before: async () => { standing = await blockStanding(ownerFp, verifiedJoinerFp); },
    extra: async () => ({ expects: standing.pins, ops: [] }),
  });
  return standing.kind === 'on-list';
}

/** What became of a verified answer. 'new': the person waits now. 'refilled': they waited without a held set, and this one is kept. 'replaced': a newer answer took the place of the
 *  older one. The others change nothing for the person who waits: 'same' set, an 'older' one, a number 'out-of-range', 'no-set' carried. 'not-waiting': a repeat for somebody admitted,
 *  removed or dismissed. 'blocked': on the owner's block list. Nothing arrives and no set is kept; their place on the invite is counted, once. */
export type GateAnswerTaken = 'new' | 'refilled' | 'replaced' | 'same' | 'older' | 'out-of-range' | 'no-set' | 'not-waiting' | 'blocked';
export interface GateAnswerResult {
  taken: GateAnswerTaken;
  /** The answer named another authority pin than the one the Gate already holds: the first stays. */
  pinConflict: boolean;
  /** The held-answer record could not be read while the session was open and was started afresh. */
  startedAfresh: boolean;
}
/** Of two answers from one person the newer one: the higher number, and with equal numbers the higher pass id. */
function answerIsNewer(a: { seq: number; passId: string }, b: { seq: number; passId: string }): boolean {
  return a.seq !== b.seq ? a.seq > b.seq : a.passId > b.passId;
}
class NothingToWrite extends Error {}
/** The giver's own pass for somebody whose answer just came. Its number is above every pass given out so far. The book does not count it, so two people who answer in the same second get the same
 *  number: sets are ranked per person only. A pass book that does not open gives none: the Admit makes one then. */
async function makePassAhead(ownerFp: string): Promise<{ mine?: MadePass }> {
  const book = await readGateBook(ownerFp);
  if (book.state === 'unreadable') return {};
  const { hwm, passes } = book.state === 'ok' ? book.value : { hwm: 0, passes: [] };
  return { mine: { passId: freshPassId(new Set(passes.map((e) => e.passId))), pass: bytesToHex(newGatePass()), seq: nextGatePassSeq(hwm, realNowSeconds()) } };
}

/** A repeat cannot write through the invite commit (NothingToWrite is exactly "no invite row may move"). Its document therefore goes in this small commit of its own:
 * both Gate rows are pinned, the person is asked about again, and the document row is pinned ABSENT (`expected null`), so one written in between stays.
 */
async function writeRepeatGateDocument(ownerFp: string, peer: string, document: FirstDocument): Promise<void> {
  await casRetry('gate-document-repeat', async () => {
    const snap = sealSnapshot();
    const gateKey = atrestGateSettingKey(ownerFp);
    const gateRow = (await txGet<Record<string, unknown>>('settings', gateKey)) ?? null;
    const legacyGateRow = (await txGet<Record<string, unknown>>('settings', GROW_GATE_ARRIVALS_KEY)) ?? null;
    let waiting = false;
    try {
      waiting = Object.hasOwn((await readGateBagForWrite(ownerFp, gateRow, legacyGateRow)).bag, peer);
    } catch (e) {
      if (e instanceof AtRestUnreadableError) return true; // cannot ask whether they still wait: nothing is written
      throw e;
    }
    if (!waiting) return true;
    const read = await readGateDocumentRow(ownerFp, peer);
    if (read.row) return true; // a row is never overwritten on a repeat
    const op = await sealGateDocument(ownerFp, read.key, document, snap);
    return sealedCommit(await openDB(), [
      { store: 'settings', key: gateKey, expected: gateRow },
      { store: 'settings', key: GROW_GATE_ARRIVALS_KEY, expected: legacyGateRow },
      { store: 'settings', key: read.key, expected: null },
      epochExpectOf(snap),
    ], [op]);
  });
}

/**
 * Take a VERIFIED answer at the Gate in ONE compare-and-commit: the place on the invite, the Gate entry, the held set and the used answers. While a person waits their NEWEST answer counts, by
 * whatever invite it comes, the same one included (plan v8 :96). Whether they wait is decided here, on the Gate row pinned in this commit: an Admit, a Dismiss or a Block that lands
 * first makes it run again and find nobody waiting.
 * The invite's own sealed row has to open in this same attempt before anything is decided, so a held-answer record that doesn't open is damaged, never merely locked: it is started afresh,
 * pinned on the exact bytes that were read.
 * `onlyIfWaiting`: the answer was recognised as a REPEAT before this commit. A Dismiss in between releases the person from the invite, and without this the repeat would put them back.
 */
export async function takeAnswerAtGate(ownerFp: string, arrival: GateArrival, code: string, verifiedJoinerFp: string, carried: GiverCarriedSet | null, onlyIfWaiting = false, document?: FirstDocument | null): Promise<GateAnswerResult> {
  if (!ownerFp || !code || !verifiedJoinerFp) throw new IssuedCodeAcceptRefusedError('missing');
  const normalized = normalizeArrival(arrival);
  if (!normalized || normalized.fingerprint !== verifiedJoinerFp || normalized.inviteNonce !== code) throw new IssuedCodeAcceptRefusedError('missing');
  // A2's check, against the verified joiner and BEFORE any commit. A bad one is exactly "this answer has none".
  const goodDocument = firstDocumentForPerson(document, verifiedJoinerFp) ? document as FirstDocument : undefined;
  let decision: ReturnType<typeof acceptJoinerDecision> = 'missing';
  let standing!: BlockStanding;
  let blocked = false as boolean;
  let gateDropped = 0;
  let out: GateAnswerResult = { taken: 'not-waiting', pinConflict: false, startedAfresh: false };
  try {
    await updateIssuedCodeMap(ownerFp, (map) => {
      blocked = standing.kind === 'on-list' && issuedCodeEntry(map, ownerFp, code) !== undefined;
      if (blocked) return turnAwayInMap(map, ownerFp, code, verifiedJoinerFp, Date.now());
      decision = acceptJoinerDecision(map, ownerFp, code, verifiedJoinerFp);
      return decision === 'recorded' || decision === 'already-accepted';
    }, {
      before: async () => { standing = await blockStanding(ownerFp, verifiedJoinerFp); }, // in every attempt, and pinned below: a Block that lands meanwhile is seen by the next one
      extra: async (snap) => {
        if (blocked) return { expects: standing.pins, ops: [] };
        const repeat = onlyIfWaiting || decision === 'already-accepted';
        out = { taken: 'not-waiting', pinConflict: false, startedAfresh: false };
        const gateKey = atrestGateSettingKey(ownerFp);
        const gateRow = (await txGet<Record<string, unknown>>('settings', gateKey)) ?? null;
        const legacyGateRow = (await txGet<Record<string, unknown>>('settings', GROW_GATE_ARRIVALS_KEY)) ?? null;
        const migrationRead = await readGateBagForWrite(ownerFp, gateRow, legacyGateRow);
        gateDropped = migrationRead.dropped;
        const heldKey = heldAnswersSettingKey(ownerFp);
        const heldRow = (await txGet<SealedRow>('settings', heldKey)) ?? null;
        const held = await decodeSealed(heldRow, ownerFp, HELD_ANSWERS_RECORD_ID, parseHeldAnswers);
        const usedKey = consumedAnswersSettingKey(ownerFp);
        const usedRow = (await txGet<SealedRow>('settings', usedKey)) ?? null;
        const used = await decodeSealed(usedRow, ownerFp, CONSUMED_ANSWERS_RECORD_ID, parseConsumedAnswers);
        const documentRow = await readGateDocumentRow(ownerFp, verifiedJoinerFp);
        if (gateAnswerDocumentReadForTests) await gateAnswerDocumentReadForTests(documentRow, verifiedJoinerFp);
        const documentPut = goodDocument ? await sealGateDocument(ownerFp, documentRow.key, goodDocument, snap) : null;
        const expects: Expect[] = [
          { store: 'settings', key: gateKey, expected: gateRow },
          { store: 'settings', key: GROW_GATE_ARRIVALS_KEY, expected: legacyGateRow },
          { store: 'settings', key: heldKey, expected: heldRow as StoredRow },
          { store: 'settings', key: usedKey, expected: usedRow as StoredRow },
          { store: 'settings', key: documentRow.key, expected: documentRow.row },
          ...standing.pins,
        ];
        const nothing = (taken: GateAnswerTaken): ContactWriteExtra => {
          out.taken = taken;
          if (repeat) throw new NothingToWrite(); // no place to record either, and no invite row may move
          // An answer that changes nothing for the person still fills an ABSENT document row; a row already there is unchanged. 'not-waiting' writes nothing.
          const fill = taken !== 'not-waiting' && documentRow.row === null && documentPut ? [documentPut] : [];
          return { expects, ops: fill }; // the place on this other invite is used all the same, as before
        };
        const bag = migrationRead.bag;
        const waiting = Object.hasOwn(bag, verifiedJoinerFp) ? bag[verifiedJoinerFp] : null;
        if (!waiting && repeat) return nothing('not-waiting');
        const list = held.state === 'ok' ? held.value : [];
        const mine = waiting ? list.find((e) => e.peer === verifiedJoinerFp) : undefined; // a set nobody waits with is never compared
        const usedList = used.state === 'ok' ? used.value : [];
        // They are not in the book, so this device holds no number for them: the fixed bound counts, as it will at the Admit.
        const good = carried !== null && numberTaken(carried.seq, 0) && used.state !== 'unreadable' && !usedList.some((e) => e.peer === verifiedJoinerFp && e.set === carried.passId);
        if (waiting) {
          if (carried === null) return nothing('no-set');
          if (mine && mine.passId === carried.passId) return nothing('same');
          if (!numberTaken(carried.seq, 0)) return nothing('out-of-range');
          if (!good || (mine && !answerIsNewer(carried, mine))) return nothing('older');
        }
        const heldPin = waiting?.nextAuthorityCommitment;
        const entry: GateArrival = { ...normalized };
        if (heldPin) {
          out.pinConflict = entry.nextAuthorityCommitment !== undefined && entry.nextAuthorityCommitment !== heldPin;
          entry.nextAuthorityCommitment = heldPin; // the first pin stays
        }
        const nextBag: Record<string, GateArrival> = Object.create(null);
        for (const [peer, a] of Object.entries(bag)) nextBag[peer] = a;
        nextBag[verifiedJoinerFp] = entry;
        const ops: TxOp[] = [await gateArrivalsPutOp(ownerFp, nextBag, snap)];
        const clearLegacy = legacyOwnerSliceDeleteOp(ATREST_GATE_RECORD_ID, GROW_GATE_ARRIVALS_KEY, legacyGateRow, ownerFp);
        if (clearLegacy) ops.push(clearLegacy);
        const rest = list.filter((e) => e.peer !== verifiedJoinerFp);
        const nextHeld: HeldAnswer[] = good && carried ? [...rest, { peer: verifiedJoinerFp, invite: code, passId: carried.passId, pass: carried.pass, seq: carried.seq, mailboxId: carried.mailboxId, pairKey: carried.pairKey, ...(await makePassAhead(ownerFp)) }] : rest;
        if (nextHeld.length !== list.length || nextHeld !== rest || held.state === 'unreadable') {
          ops.push({ store: 'settings', value: { key: heldKey, value: await sealHeldAnswers(ownerFp, nextHeld, snap) } });
          out.startedAfresh = held.state === 'unreadable';
        }
        if (mine) ops.push({ store: 'settings', value: { key: usedKey, value: await sealConsumedAnswers(ownerFp, withUsedAnswer(usedList, { peer: verifiedJoinerFp, set: mine.passId }), snap) } });
        // The document of THIS answer takes the place of any older row; without one (or with a bad one) an older row goes.
        if (documentPut) ops.push(documentPut);
        else if (documentRow.row) ops.push({ store: 'settings', delete: documentRow.key });
        out.taken = !waiting ? 'new' : mine ? 'replaced' : 'refilled';
        return { expects, ops };
      },
    });
  } catch (e) {
    if (!(e instanceof NothingToWrite)) throw e;
    const repeat = onlyIfWaiting || String(decision) === 'already-accepted';
    if (repeat && goodDocument && out.taken !== 'not-waiting') await writeRepeatGateDocument(ownerFp, verifiedJoinerFp, goodDocument);
    return out;
  }
  if (blocked) return { taken: 'blocked', pinConflict: false, startedAfresh: false };
  if (decision === 'missing' || decision === 'full') throw new IssuedCodeAcceptRefusedError(decision);
  if (out.taken === 'new' || out.taken === 'replaced' || out.taken === 'refilled') logLegacyMigrationDrop(ATREST_GATE_RECORD_ID, gateDropped);
  return out;
}

// ── The Gate and the open invites in the passphrase-sealed vault ──────────────────────────────────────────────────────────────────────────────────────
/** The rows a backup of the Gate is made of, in the order gateMemberOf and heldGate take them. */
const gateSettingKeys = (ownerFp: string): string[] => [
  atrestGateSettingKey(ownerFp), GROW_GATE_ARRIVALS_KEY, atrestCodesSettingKey(ownerFp), ISSUED_GROW_CODES_KEY,
  pendingVisibilitySettingKey(ownerFp), heldAnswersSettingKey(ownerFp), consumedAnswersSettingKey(ownerFp),
];

/** The records behind those rows, opened. Who waits, the codes and the choices THROW when they do not open; the two others say so. */
async function openGateRows(ownerFp: string, rows: ReadonlyArray<SealedRow | null>) {
  const [gateRow, legacyGateRow, codesRow, legacyCodesRow, choicesRow, answersRow, usedRow] = rows as unknown as StoredRow[];
  const waiting = (await readGateBagForWrite(ownerFp, gateRow, legacyGateRow)).bag;
  const codes = (await readIssuedCodeBagForWrite(ownerFp, codesRow, legacyCodesRow)).bag;
  const choices = await decodeSealed(choicesRow as unknown as SealedRow | null, ownerFp, PENDING_VISIBILITY_RECORD_ID, parsePendingVisibilityRecord);
  if (choices.state === 'unreadable') throw new AtRestUnreadableError(PENDING_VISIBILITY_RECORD_ID);
  return {
    waiting, codes, choices: choices.state === 'ok' ? choices.value : { map: Object.create(null) as PendingVisibilityMap, lostAt: null },
    answers: await decodeSealed(answersRow as unknown as SealedRow | null, ownerFp, HELD_ANSWERS_RECORD_ID, parseHeldAnswers),
    used: await decodeSealed(usedRow as unknown as SealedRow | null, ownerFp, CONSUMED_ANSWERS_RECORD_ID, parseConsumedAnswers),
  };
}

async function gateMemberOf(ownerFp: string, rows: ReadonlyArray<SealedRow | null>): Promise<Pick<VaultLinkMembers, 'gate' | 'gate_left_out' | 'gate_documents'>> {
  let open: Awaited<ReturnType<typeof openGateRows>>;
  try { open = await openGateRows(ownerFp, rows); } catch (e) {
    if (e instanceof AtRestUnreadableError) return { gate_left_out: true };
    throw e; // locked
  }
  const { waiting, codes, choices, answers, used } = open;
  const blocks = await readSuppressionCarryStatus(ownerFp);
  // Documents ride as a member of their own, never inside `gate`. Only people who still wait are carried; one row that cannot be opened is simply left out.
  const documents: CarriedGateDocuments['entries'] = Object.create(null);
  for (const peer of Object.keys(waiting)) {
    const person = canonicalPersonId(peer);
    if (!person) continue;
    const read = await readGateDocumentRow(ownerFp, person);
    if (read.document) documents[person] = { v: 1, first: toBase64(read.document.first), firstKeys: toBase64(read.document.firstKeys) };
  }
  return {
    ...(Object.keys(documents).length > 0 ? { gate_documents: { v: 1 as const, entries: documents } } : {}),
    gate: {
      v: 1, waiting, codes, choices: { v: 1, entries: choices.map, ...(choices.lostAt === null ? {} : { lost_at: choices.lostAt }) },
      // An answer without the list of the used ones could be used twice.
      ...(answers.state !== 'unreadable' && used.state !== 'unreadable' ? { answers: answers.state === 'ok' ? answers.value : [] } : {}),
      ...(used.state !== 'unreadable' ? { used: used.state === 'ok' ? used.value : [] } : {}),
      ...(blocks === 'left-out' ? { blocks_left_out: true as const } : {}),
    },
  };
}

/** The strict reader of the member: each part by its record's own reader, no unknown field; one bad entry refuses all of it. */
export function parseCarriedGate(x: unknown): (GateLists & { blocksLeftOut: boolean }) | null {
  if (!isPlainRecord(x)) return null;
  const r = x as Record<string, unknown>;
  if (r.v !== 1 || Object.keys(r).some((k) => !['v', 'waiting', 'answers', 'choices', 'codes', 'used', 'blocks_left_out'].includes(k))) return null;
  if (r.blocks_left_out !== undefined && r.blocks_left_out !== true) return null;
  const waiting = parseGateBag(r.waiting);
  const codes = parseIssuedCodeBag(r.codes);
  const choices = parsePendingVisibilityRecord(r.choices);
  const answers = r.answers === undefined ? [] : parseHeldAnswers(r.answers);
  const used = r.used === undefined ? [] : parseConsumedAnswers(r.used);
  if (!waiting || !codes || !choices || !answers || !used) return null;
  return { waiting, codes, choices: choices.map, lostAt: choices.lostAt, answers, used, blocksLeftOut: r.blocks_left_out === true };
}

/** 'missing' = a file from before backups carried the Gate; 'left-out' = this file says it could not carry it. Counts only: no person is ever in a report. */
export type GateRestoreReport = { state: 'restored' | 'missing' | 'left-out' | 'refused' } & {
  /** People who wait at the Gate again. */
  back: number;
  /** People who already waited here: nothing of theirs was changed. */
  here: number;
  inBook: number;
  blocked: number;
  /** Entries whose id is not the one their keys give. */
  otherKeys: number;
  /** People left out because this device cannot tell who is blocked. */
  cannotTell: number;
  /** Links from the backup that still take answers. */
  openLinks: number;
};
const NO_GATE_CHANGE: Omit<GateRestoreReport, 'state'> = { back: 0, here: 0, inBook: 0, blocked: 0, otherKeys: 0, cannotTell: 0, openLinks: 0 };

/**
 * Put the vault's Gate back: ONE commit over the five records. Runs after the contacts and the block list. STRICT: one bad entry in the member refuses all of it, and a record here that
 * does not open THROWS (never written over). Nobody comes back who is in the book, or blocked in the file or here (blockStanding, whose pins are in this commit). If it cannot be told who
 * is blocked, nobody comes back; the codes and the choices do. A phone that never had a block list is not in doubt when the file has none either.
 */
export async function restoreCarriedGate(ownerFp: string, carried: unknown, leftOut: unknown, carriedSuppression: unknown, nowMs: number = Date.now(), carriedDocuments?: unknown): Promise<GateRestoreReport> {
  requireUnlockedBook();
  if (carried === undefined) return { state: leftOut === undefined ? 'missing' : 'left-out', ...NO_GATE_CHANGE };
  const file = parseCarriedGate(carried);
  if (!file) return { state: 'refused', ...NO_GATE_CHANGE };
  const blockList = carriedSuppression === undefined || carriedSuppression === null ? { persons: [] } : parseCarriedSuppression(carriedSuppression);
  const blockedInFile = new Set((blockList?.persons ?? []).map((p) => canonicalPersonId(p) ?? p));
  const keysFit = new Map<string, boolean>();
  for (const [peer, a] of Object.entries(file.waiting)) {
    keysFit.set(peer, (await idFromKeys({ fingerprint: a.fingerprint, public_key: a.publicKeyArmored, pq_kem_public_key: a.pqKemPublicKey, pq_sig_public_key: a.pqSigPublicKey })) === peer);
  }
  const fromFile: GateLists = {
    ...file, choices: prunePendingVisibility(file.choices, nowMs), lostAt: pendingChoicesLost(file.lostAt, nowMs) ? file.lostAt : null,
    codes: pruneIssuedCodes(Object.assign(Object.create(null), { [ownerFp]: file.codes }), nowMs)[ownerFp] ?? {},
  };
  // CHECK FIRST: every carried document is cryptographically checked against the person named in the file BEFORE the first restore attempt. One bad one drops alone;
  // a malformed member as a whole means nobody has a document. Inside an attempt only the fate is asked.
  const carriedDocumentMember = carriedDocuments === undefined ? null : parseCarriedGateDocuments(carriedDocuments);
  const checkedDocuments = new Map<string, FirstDocument>();
  if (carriedDocumentMember) {
    for (const [peer, raw] of Object.entries(carriedDocumentMember.entries)) {
      try {
        const document = { first: fromBase64(raw.first), firstKeys: fromBase64(raw.firstKeys) };
        if (firstDocumentForPerson(document, peer)) checkedDocuments.set(peer, document);
      } catch { /* one bad document drops alone */ }
    }
  }
  let report: GateRestoreReport = { state: 'restored', ...NO_GATE_CHANGE };
  await casRetry('gate-restore', () => commitExtra(async (snap) => {
    const keys = gateSettingKeys(ownerFp);
    const rows = await txGetTogether(keys.map((key) => ({ store: 'settings', key }))) as Array<SealedRow | null>;
    const pins: Expect[] = keys.map((key, i) => ({ store: 'settings', key, expected: rows[i] as unknown as StoredRow }));
    const open = await openGateRows(ownerFp, rows);
    if (open.answers.state === 'unreadable' || open.used.state === 'unreadable') throw new AtRestUnreadableError(HELD_ANSWERS_RECORD_ID);
    const held: GateLists = {
      waiting: open.waiting, codes: open.codes, choices: open.choices.map, lostAt: open.choices.lostAt,
      answers: open.answers.state === 'ok' ? open.answers.value : [], used: open.used.state === 'ok' ? open.used.value : [],
    };
    const manifestKey = contactManifestSettingKey(ownerFp);
    pins.push({ store: 'settings', key: manifestKey, expected: ((await txGet<StoredRow>('settings', manifestKey)) ?? null) as StoredRow }); // before the book: somebody added meanwhile decides again
    const inBook = new Set<string>();
    for (const c of await getAllContacts(ownerFp)) for (const id of await personIdsOfRow(c)) inBook.add(id);
    const fate = new Map<string, WaitingFate>();
    let doubt = blockList === null || file.blocksLeftOut;
    for (const peer of Object.keys(file.waiting)) {
      if (!keysFit.get(peer)) fate.set(peer, 'other-keys');
      else if (inBook.has(peer)) fate.set(peer, 'in-book');
      else if (Object.hasOwn(held.waiting, peer)) fate.set(peer, 'here');
      else if (blockedInFile.has(peer)) fate.set(peer, 'blocked');
      else {
        const standing = await blockStanding(ownerFp, peer);
        pins.push(...standing.pins);
        if (standing.kind === 'cannot-tell' && !standing.noList) doubt = true;
        fate.set(peer, standing.kind === 'on-list' ? 'blocked' : 'back');
      }
    }
    if (doubt) for (const [peer, what] of fate) if (what === 'back') fate.set(peer, 'cannot-tell');
    const next = mergeCarriedGate(held, fromFile, fate, inBook, nowMs, { slots: issuedCodeUsedSlots, mostPlaces: ISSUED_CODE_CAP_MAX });
    const used = next.used === held.used ? held.used : next.used.reduce(withUsedAnswer, []);
    const count = (what: WaitingFate): number => [...fate.values()].filter((f) => f === what).length;
    const all: IssuedCodeMap = Object.assign(Object.create(null), { [ownerFp]: next.codes });
    report = {
      state: 'restored', back: count('back'), here: count('here'), inBook: count('in-book'), blocked: count('blocked'), otherKeys: count('other-keys'), cannotTell: count('cannot-tell'),
      openLinks: Object.keys(fromFile.codes).filter((code) => next.codes[code].channel === 'remote' && isCodeOutstanding(all, ownerFp, code, nowMs) && codeUnderCap(all, ownerFp, code)).length,
    };
    const changed = (a: unknown, b: unknown): boolean => JSON.stringify(a) !== JSON.stringify(b);
    const ops: TxOp[] = [];
    const clear = (op: TxOp | null): void => { if (op) ops.push(op); };
    // DECIDE INSIDE: only this attempt's fate counts. `back` writes also over a leftover row; `here` writes only into an absent row. Every row read is pinned, absent as null.
    for (const [peer, document] of checkedDocuments) {
      const what = fate.get(peer);
      if (what !== 'back' && what !== 'here') continue;
      const read = await readGateDocumentRow(ownerFp, peer);
      pins.push({ store: 'settings', key: read.key, expected: read.row });
      if (what === 'back' || read.row === null) ops.push(await sealGateDocument(ownerFp, read.key, document, snap));
    }
    if (changed(held.waiting, next.waiting)) {
      ops.push(await gateArrivalsPutOp(ownerFp, next.waiting, snap));
      clear(legacyOwnerSliceDeleteOp(ATREST_GATE_RECORD_ID, GROW_GATE_ARRIVALS_KEY, rows[1] as unknown as StoredRow, ownerFp));
    }
    if (changed(held.codes, next.codes)) {
      ops.push({ store: 'settings', value: { key: keys[2], value: await sealIssuedCodes(ownerFp, next.codes, snap) } });
      clear(legacyOwnerSliceDeleteOp(ATREST_CODES_RECORD_ID, ISSUED_GROW_CODES_KEY, rows[3] as unknown as StoredRow, ownerFp));
    }
    if (changed([held.choices, held.lostAt], [next.choices, next.lostAt])) ops.push(await pendingVisibilityPutOp(ownerFp, next.choices, next.lostAt, snap));
    if (changed(held.answers, next.answers)) ops.push({ store: 'settings', value: { key: keys[5], value: await sealHeldAnswers(ownerFp, next.answers, snap) } });
    if (changed(held.used, used)) ops.push({ store: 'settings', value: { key: keys[6], value: await sealConsumedAnswers(ownerFp, used, snap) } });
    return { expects: withoutRepeats(pins), ops };
  }));
  return report;
}

/** The same row read as the same bytes is compared once: every person's standing pins the list and the manifest. Two different readings of one row both stay, and the commit fails. */
function withoutRepeats(pins: Expect[]): Expect[] {
  const seen = new Map<string, Expect[]>();
  return pins.filter((p) => {
    const at = JSON.stringify([p.store, p.key]);
    const before = seen.get(at) ?? [];
    if (before.some((b) => sameStoredRow(b.expected as StoredRow, p.expected as StoredRow))) return false;
    seen.set(at, [...before, p]);
    return true;
  });
}

/** Idempotent by fingerprint: a retry overwrites the same arrival. */
export async function enqueueGateArrival(ownerFp: string, arrival: GateArrival): Promise<void> {
  if (!ownerFp) return;
  const normalized = normalizeArrival(arrival);
  if (!normalized) return;
  await updateGateBag(ownerFp, (bag) => {
    bag[normalized.fingerprint] = normalized;
    return true;
  });
}

export async function removeGateArrival(ownerFp: string, peerFp: string): Promise<void> {
  if (!ownerFp || !peerFp) return;
  await updateGateBag(ownerFp, (bag) => {
    if (!Object.hasOwn(bag, peerFp)) return false;
    delete bag[peerFp];
    return true;
  }, async () => readGateDocumentDeleteRows(ownerFp, peerFp));
}

/**
 * The Gate rows without one person, for the commit of a Block: whoever waits at the Gate when they are blocked doesn't wait there any more. The person is named by id, however the entry was keyed. A Gate record that doesn't
 * open is left exactly as it is and never stops a Block (a locked session throws, as everywhere). Both rows are pinned, so an answer that lands meanwhile makes the attempt run again.
 */
export async function blockedLeavesGateRows(ownerFp: string, peer: string, snap: SessionSnapshot): Promise<ContactWriteExtra> {
  const person = canonicalPersonId(peer);
  if (!ownerFp || person === null) return { expects: [], ops: [] };
  const key = atrestGateSettingKey(ownerFp);
  const row = (await txGet<Record<string, unknown>>('settings', key)) ?? null;
  const legacyRow = (await txGet<Record<string, unknown>>('settings', GROW_GATE_ARRIVALS_KEY)) ?? null;
  const documentRows = await readGateDocumentDeleteRows(ownerFp, person);
  const expects: Expect[] = [{ store: 'settings', key, expected: row }, { store: 'settings', key: GROW_GATE_ARRIVALS_KEY, expected: legacyRow }, ...documentRows.expects];
  let bag: Record<string, GateArrival>;
  try {
    bag = (await readGateBagForWrite(ownerFp, row, legacyRow)).bag;
  } catch (e) {
    if (e instanceof AtRestUnreadableError) return { expects, ops: documentRows.ops };
    throw e;
  }
  const stay = Object.entries(bag).filter(([id]) => canonicalPersonId(id) !== person);
  if (stay.length === Object.keys(bag).length) return { expects, ops: documentRows.ops };
  const next: Record<string, GateArrival> = Object.create(null);
  for (const [id, arrival] of stay) next[id] = arrival;
  const clearLegacy = legacyOwnerSliceDeleteOp(ATREST_GATE_RECORD_ID, GROW_GATE_ARRIVALS_KEY, legacyRow, ownerFp);
  return { expects, ops: [await gateArrivalsPutOp(ownerFp, next, snap), ...(clearLegacy ? [clearLegacy] : []), ...documentRows.ops] };
}

/**
 * The rows that leave with an admitted arrival, for addContactWithin / updateContactIfWithin / commitExtra:
 * the gate-map row without this arrival, and the pending-visibility record without this fingerprint's entry (expired entries
 * dropped too). Each row is expected to be exactly what was read here. A pending record that will not open is left as it is
 * (expected unchanged, not rewritten): admitting never needs it, and rewriting it would drop every other entry.
 */
export async function admitCleanupRows(ownerFp: string, peerFp: string, now: number = Date.now(), judge?: (pending: PendingVisibilityRecordRead) => void, snap?: SessionSnapshot, documentRow?: { key: string; row: StoredRow | null }): Promise<ContactWriteExtra> {
  snap = snap ?? sealSnapshot(); // a composed caller passes the attempt's own; a direct caller's snapshot is fixed before the reads below
  const expects: Expect[] = [];
  const ops: TxOp[] = [];
  const gateKey = atrestGateSettingKey(ownerFp);
  const gateRow = (await txGet<Record<string, unknown>>('settings', gateKey)) ?? null;
  expects.push({ store: 'settings', key: gateKey, expected: gateRow });
  const legacyGateRow = (await txGet<Record<string, unknown>>('settings', GROW_GATE_ARRIVALS_KEY)) ?? null;
  expects.push({ store: 'settings', key: GROW_GATE_ARRIVALS_KEY, expected: legacyGateRow });
  const documentRows = peerFp
    ? (documentRow ? gateDocumentDeleteRows(documentRow.key, documentRow.row) : await readGateDocumentDeleteRows(ownerFp, peerFp))
    : { expects: [], ops: [] };
  expects.push(...documentRows.expects);
  if (peerFp) {
    // The bytes decrypted here are exactly the rows pinned above. A legacy plaintext bag can answer only while that sealed row is absent.
    const bag = (await readGateBagForWrite(ownerFp, gateRow, legacyGateRow)).bag;
    if (Object.hasOwn(bag, peerFp)) {
      const next: Record<string, GateArrival> = Object.create(null);
      for (const [peer, arrival] of Object.entries(bag)) if (peer !== peerFp) next[peer] = arrival;
      ops.push(await gateArrivalsPutOp(ownerFp, next, snap));
      const clearLegacy = legacyOwnerSliceDeleteOp(ATREST_GATE_RECORD_ID, GROW_GATE_ARRIVALS_KEY, legacyGateRow, ownerFp);
      if (clearLegacy) ops.push(clearLegacy);
    }
  }
  // The person's held set leaves with their Gate entry, on an Admit and on a Dismiss alike. A record that doesn't open is started afresh and never stops either (locked threw above).
  const heldKey = heldAnswersSettingKey(ownerFp);
  const heldRow = (await txGet<SealedRow>('settings', heldKey)) ?? null;
  expects.push({ store: 'settings', key: heldKey, expected: heldRow as StoredRow });
  const held = await decodeSealed(heldRow, ownerFp, HELD_ANSWERS_RECORD_ID, parseHeldAnswers);
  if (held.state === 'unreadable') ops.push({ store: 'settings', delete: heldKey });
  else if (held.state === 'ok' && held.value.some((e) => e.peer === peerFp)) {
    ops.push({ store: 'settings', value: { key: heldKey, value: await sealHeldAnswers(ownerFp, held.value.filter((e) => e.peer !== peerFp), snap) } });
  }
  const pending = await readPendingVisibilityRecord(ownerFp);
  judge?.(pending); // the caller's comparison sees THE read whose row is pinned just below: one read, one pin
  expects.push({ store: 'settings', key: pendingVisibilitySettingKey(ownerFp), expected: pending.row });
  if (pending.state === 'ok') {
    const kept = prunePendingVisibility(pending.map, now);
    const changed = peerFp in kept || Object.keys(kept).length !== Object.keys(pending.map).length;
    delete kept[peerFp];
    if (changed) ops.push(await pendingVisibilityPutOp(ownerFp, kept, pending.lostAt, snap));
  }
  return { expects, ops: [...ops, ...documentRows.ops] };
}

// ── The joiner's pending visibility choice, ONE sealed per-owner record ───────────────────────────────────────────────────────────
// Same pattern as the delivery-receipt record: the `settings` store, encryptContactRecord under a reserved AAD id, so the blob cannot be
// moved onto a contact row or another owner. ONE record per owner holding a map {peerFp: {v, at}}, NOT one row per peer: a row key naming
// the peer would show who the joiner met to anyone reading device storage. Entries older than 30 days read as absent and are dropped by
// the next write; a read never writes.
// PENDING_VISIBILITY_RECORD_ID is declared above OWNER_SEALED_SETTINGS (the list is built at module load).
export const PENDING_VISIBILITY_TTL_MS = 30 * 24 * 3600 * 1000;
const PENDING_VIS_FP = /^[0-9a-f]{64}$/;
export type PendingVisibilityEntry = { v: 'on' | 'off'; at: number };
export type PendingVisibilityMap = Record<string, PendingVisibilityEntry>;
export type PendingVisibilityRecordRead =
  | { state: 'absent'; row: null }
  | { state: 'ok'; row: StoredRow; map: PendingVisibilityMap; lostAt: number | null }
  | { state: 'unreadable'; row: StoredRow };

export function pendingVisibilitySettingKey(ownerFingerprint: string): string {
  return `pending_visibility:${ownerFingerprint}`;
}

/** Strict: ANY malformed part makes the whole record unreadable (never a partial map). Null-prototype map: keys come from storage. */
export function parsePendingVisibilityRecord(x: unknown): { map: PendingVisibilityMap; lostAt: number | null } | null {
  if (!x || typeof x !== 'object' || Array.isArray(x)) return null;
  const r = x as { v?: unknown; entries?: unknown; lost_at?: unknown };
  if (r.lost_at !== undefined && (typeof r.lost_at !== 'number' || !Number.isFinite(r.lost_at))) return null;
  if (r.v !== 1 || !r.entries || typeof r.entries !== 'object' || Array.isArray(r.entries)) return null;
  const out: PendingVisibilityMap = Object.create(null);
  for (const [fp, e] of Object.entries(r.entries as Record<string, unknown>)) {
    if (!PENDING_VIS_FP.test(fp) || !e || typeof e !== 'object') return null;
    const { v, at } = e as { v?: unknown; at?: unknown };
    if ((v !== 'on' && v !== 'off') || typeof at !== 'number' || !Number.isFinite(at)) return null;
    out[fp] = { v, at };
  }
  return { map: out, lostAt: (r.lost_at as number | undefined) ?? null };
}

/** Earlier choices were lost, and one of them could still have been live: until then "no entry" must not be taken for "no choice". A date in the future counts as now. */
export function pendingChoicesLost(lostAt: number | null, now: number): boolean {
  return lostAt !== null && now - Math.min(lostAt, now) <= PENDING_VISIBILITY_TTL_MS;
}

/** Entries not older than the TTL (a copy; the input is untouched). An entry dated in the future counts as now. */
export function prunePendingVisibility(map: PendingVisibilityMap, now: number): PendingVisibilityMap {
  const out: PendingVisibilityMap = Object.create(null);
  for (const [fp, e] of Object.entries(map)) if (now - Math.min(e.at, now) <= PENDING_VISIBILITY_TTL_MS) out[fp] = e;
  return out;
}

/** Read the record. Throws when locked (callers fail closed). A row that will not open or parse is 'unreadable', never 'absent'. */
export async function readPendingVisibilityRecord(ownerFingerprint: string): Promise<PendingVisibilityRecordRead> {
  const snap = sealSnapshot(); // throws when locked
  const row = (await txGet<Record<string, unknown>>('settings', pendingVisibilitySettingKey(ownerFingerprint))) ?? null;
  if (!row) return { state: 'absent', row: null };
  try {
    const sealed = row.value as { iv: string; ciphertext: string; enc_version?: number };
    const parsed = parsePendingVisibilityRecord(await decryptContactRecord<unknown>(snap.key, PENDING_VISIBILITY_RECORD_ID, ownerFingerprint, sealed));
    return parsed ? { state: 'ok', row, ...parsed } : { state: 'unreadable', row };
  } catch {
    return { state: 'unreadable', row };
  }
}

/** The put op for the whole record (sealed). Throws when locked: never stored unencrypted. */
export async function pendingVisibilityPutOp(ownerFingerprint: string, map: PendingVisibilityMap, lostAt: number | null, boundSnap?: SessionSnapshot): Promise<TxOp> {
  const snap = boundSnap ?? sealSnapshot(); // throws when locked: never stored unencrypted
  const entries: Record<string, PendingVisibilityEntry> = {};
  for (const [fp, e] of Object.entries(map)) entries[fp] = { v: e.v, at: e.at };
  const payload = await encryptContactRecord(snap.key, PENDING_VISIBILITY_RECORD_ID, ownerFingerprint, { v: 1, entries, ...(lostAt === null ? {} : { lost_at: lostAt }) });
  return { store: 'settings', value: { key: pendingVisibilitySettingKey(ownerFingerprint), value: payload } };
}

/** Where a record that will not open is kept when a new one takes its place: its stored value, unchanged. One per owner; a later one replaces it. */
export function pendingVisibilityDamagedKey(ownerFingerprint: string): string {
  return `pending_visibility_damaged:${ownerFingerprint}`;
}

// ── #822 (a) S1b: the IndexedDB glue under the beacon ports (DARK; nothing calls createBeaconPorts yet) ───────────────────────────────────────────
// beacon-ports.ts holds the rules (sealed, compare-and-swap, fail-closed) over two injected things; this block is those two things on the real database:
//  - the KV is rows of the `settings` store ({key, value: <string>}). A write is commitIfUnchanged, so the compare and the write happen in ONE
//    transaction; the row is compared by its JSON (no top-level enc_version), and `expected` is built in the same property order as the put.
//  - the sealer is the same AAD-bound AES path as the records above, keyed by the session key. A locked session THROWS (the store then cannot read or
//    write, and the latch reads 'removed'); a stored blob that does not open is an error, never "absent".
// Rows are `beacon_pair:<owner>:<pairId>` and `beacon_latch:<owner>:<source>:<pairId>` (source local|remote; the kind is inside the sealed value); nothing else in this file enumerates the settings store EXCEPT the gate-claim rows (gc:<owner>:<tag>:) and the Know session rows (know_session:<owner>:), which are read by the same bounded key range and never by a whole-store read.
async function txKeysWithPrefix(storeName: string, prefix: string, limit?: number): Promise<string[]> {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, 'readonly');
    const request = tx.objectStore(storeName).getAllKeys(IDBKeyRange.bound(prefix, `${prefix}\uffff`), limit);
    request.onsuccess = () => resolve((request.result as IDBValidKey[]).filter((k): k is string => typeof k === 'string'));
    request.onerror = () => reject(request.error);
    tx.oncomplete = () => db.close();
    tx.onabort = () => { db.close(); reject(tx.error ?? new Error('transaction aborted')); };
  });
}

/** The string keys under `range` that are NOT under `keep`, at most `limit`: the two ranges around `keep`, [range, keep) and (keep+\uffff, range+\uffff], so the budget is spent on candidates only. */
async function txKeysOutside(storeName: string, range: string, keep: string, limit: number): Promise<string[]> {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, 'readonly');
    const store = tx.objectStore(storeName);
    const strings = (r: unknown): string[] => (r as IDBValidKey[]).filter((k): k is string => typeof k === 'string');
    const lower = store.getAllKeys(IDBKeyRange.bound(range, keep, false, true), limit);
    lower.onsuccess = () => {
      const first = strings(lower.result);
      if (first.length >= limit) { resolve(first); return; }
      const upper = store.getAllKeys(IDBKeyRange.bound(`${keep}\uffff`, `${range}\uffff`, true, false), limit - first.length);
      upper.onsuccess = () => resolve([...first, ...strings(upper.result)]);
      upper.onerror = () => reject(upper.error);
    };
    lower.onerror = () => reject(lower.error);
    tx.oncomplete = () => db.close();
    tx.onabort = () => { db.close(); reject(tx.error ?? new Error('transaction aborted')); };
  });
}

// S15: every read pins the view BEFORE it reads and checks the marker AFTER (a moved marker THROWS, which the latch reads as 'removed' and the store
// passes up); every swap carries the pinned marker in its compare set, and a lost swap whose marker moved throws instead of looping on a dead name.
/** For tests: run inside getContactByFingerprint between its marker read and its row read (a migration lands here). */
let _lookupBetween: ((attempt: number) => Promise<void>) | null = null;
export function setLookupBetweenForTests(f: ((attempt: number) => Promise<void>) | null): void { _lookupBetween = f; }
/** For tests: run just before a beacon swap commits (another tab's migration lands here). */
let _beaconSwapHook: (() => Promise<void>) | null = null;
export function setBeaconSwapHookForTests(f: (() => Promise<void>) | null): void { _beaconSwapHook = f; }
/** One operation's snapshot, pinned at its FIRST use like the index view: every seal and every commit of the ports built around it are judged by the same session. Reused across a lock it is refused as locked, never replaced. */
function pinnedSnapshot(): () => SessionSnapshot {
  let pinned: SessionSnapshot | null = null;
  return () => (pinned ??= sealSnapshot());
}

function beaconSettingsKV(view: IndexView, snapshot: () => SessionSnapshot): BeaconKV {
  return {
    async get(key) {
      await view.expects();
      const row = await txGet<{ key: string; value: unknown }>('settings', key);
      await view.check();
      if (!row) return undefined;
      if (typeof row.value !== 'string') throw new BeaconRowShapeError();
      return row.value;
    },
    async swap(key, expected, next) {
      if (_beaconSwapHook) await _beaconSwapHook();
      const snap = snapshot();
      const won = await sealedCommit(
        await openDB(),
        [{ store: 'settings', key, expected: expected === undefined ? null : { key, value: expected } }, ...(await view.expects()), epochExpectOf(snap)],
        [next === undefined ? { store: 'settings', delete: key } : { store: 'settings', value: { key, value: next } }],
      );
      if (!won) await view.check();
      return won;
    },
    async keys(prefix) {
      await view.expects();
      const keys = await txKeysWithPrefix('settings', prefix);
      await view.check();
      return keys;
    },
  };
}

function beaconSessionSealer(ownerFingerprint: string, snapshot: () => SessionSnapshot): Sealer {
  return {
    async seal(aad, value) {
      if (!_sessionKey) throw new Error('Session locked — refusing to store a beacon record unencrypted (fail-closed)');
      return JSON.stringify(await encryptContactRecord(snapshot().key, aad, ownerFingerprint, value));
    },
    async open(aad, blob) {
      if (!_sessionKey) throw new Error('beacon record unreadable: session locked');
      const payload = JSON.parse(blob) as { iv?: unknown; ciphertext?: unknown; enc_version?: number } | null;
      if (!payload || typeof payload.iv !== 'string' || typeof payload.ciphertext !== 'string') throw new Error('beacon record unreadable: malformed');
      return decryptContactRecord<unknown>(_sessionKey, aad, ownerFingerprint, { iv: payload.iv, ciphertext: payload.ciphertext, enc_version: payload.enc_version });
    },
  };
}

/** The two persistence ports createBeaconClient needs, over the app's IndexedDB, scoped to one owner, plus the pair id under the SAME pinned index key
 * (build one per operation; a pair id from another view would not be covered by this view's marker checks). */
export function createBeaconPorts(ownerFingerprint: string, view: IndexView = indexViewFor(ownerFingerprint)): { store: BeaconStorePort; latch: LatchPort & ExactLatch; pairIdFor: (durableId: string) => Promise<string> } {
  if (view.owner !== ownerFingerprint) throw new Error('beacon ports: the index view is for another owner');
  const snapshot = pinnedSnapshot(); // the seal and the swap of one operation share it
  const kv = beaconSettingsKV(view, snapshot);
  const sealer = beaconSessionSealer(ownerFingerprint, snapshot);
  return { store: createBeaconStore(kv, sealer, ownerFingerprint), latch: createBeaconLatch(kv, sealer, ownerFingerprint, fireTrustEvidenceChange), pairIdFor: view.pairIdFor }; // a latch write is a trust-evidence write: the mirror hears of it
}

// ── the Know session rows (know-session-store.ts): a sealed CACHE collection, not an owner record ─────────────────────────────────────────────────────
// Rows `know_session:<owner>:<rowId>`, rowId = HMAC(the owner's row-id key, peer), each sealed under its own AAD (knowSessionAad). Short-lived protocol state
// (an open exchange, the current roll's region, an unanswered initiate of theirs), so, like the trust-line tables: never in the restore's held set, never in
// exportAll, the vault or a backup, and an unreadable row is reset (resetUnreadable), never kept. Accounted for BY NAME, not in OWNER_SEALED_CACHES (that list
// holds one key per owner): legacy-key-device P2 names the seal site, owner-sealed-settings S1b pins that the held set and exportAll never read it.
async function knowRowIdKey(ownerFingerprint: string): Promise<CryptoKey> {
  const keys = _contactKeys;
  if (!keys) throw new Error('Session locked — refusing to derive a Know row id. Call initSessionKey() first.');
  let p = _knowRowIdKeys.get(ownerFingerprint);
  if (!p) {
    const map = _knowRowIdKeys;
    p = deriveKnowRowIdKey(keys, ownerFingerprint);
    map.set(ownerFingerprint, p);
    p.catch(() => map.delete(ownerFingerprint));
  }
  return p;
}

// The keyed row id of one peer: the Know session rows and the sender's viewer rows (know-viewer-store.ts) both use it, under their own family prefix.
async function knowRowIdOf(ownerFingerprint: string, peer: string): Promise<string> {
  return bytesToHex(new Uint8Array(await crypto.subtle.sign('HMAC', await knowRowIdKey(ownerFingerprint), new TextEncoder().encode(peer))));
}

function knowSettingsKV(snapshot: () => SessionSnapshot): KnowKV {
  return {
    async get(key) {
      const row = await txGet<{ key: string; value: unknown }>('settings', key);
      if (!row) return undefined;
      if (typeof row.value !== 'string') throw new Error('know kv: a stored row is not readable');
      return row.value;
    },
    async swap(key, expected, next) {
      const snap = snapshot();
      return sealedCommit(
        await openDB(),
        [{ store: 'settings', key, expected: expected === undefined ? null : { key, value: expected } }, epochExpectOf(snap)],
        [next === undefined ? { store: 'settings', delete: key } : { store: 'settings', value: { key, value: next } }],
      );
    },
    keys: (prefix) => txKeysWithPrefix('settings', prefix),
  };
}

function knowSessionSealer(ownerFingerprint: string, snapshot: () => SessionSnapshot): KnowSealer {
  return {
    async seal(knowAad, value) {
      if (!_sessionKey) throw new Error('Session locked — refusing to store a Know session row unencrypted (fail-closed)');
      return JSON.stringify(await encryptContactRecord(snapshot().key, knowAad, ownerFingerprint, value));
    },
    async open(knowAad, blob) {
      if (!_sessionKey) throw new Error('Know session row unreadable: session locked');
      const payload = JSON.parse(blob) as { iv?: unknown; ciphertext?: unknown; enc_version?: number } | null;
      if (!payload || typeof payload.iv !== 'string' || typeof payload.ciphertext !== 'string') throw new Error('Know session row unreadable: malformed');
      return decryptContactRecord<unknown>(_sessionKey, knowAad, ownerFingerprint, { iv: payload.iv, ciphertext: payload.ciphertext, enc_version: payload.enc_version });
    },
  };
}

/** The Know session store over the app's IndexedDB for one owner (build one per operation: its seals and swaps share one pinned snapshot). Nothing calls it yet. */
export function createKnowSessionPorts(ownerFingerprint: string, record: (r: KnowRecord) => void = () => {}): KnowSessionStore {
  const snapshot = pinnedSnapshot();
  return createKnowSessionStore({
    kv: knowSettingsKV(snapshot),
    sealer: knowSessionSealer(ownerFingerprint, snapshot),
    owner: ownerFingerprint,
    rowIdOf: (peer) => knowRowIdOf(ownerFingerprint, peer),
    unlocked: () => _sessionKey !== null,
    record,
  });
}

/** The sender's viewer rows (know-viewer-store.ts) over the app's IndexedDB for one owner, sealed like the Know session rows (same sealer, same row-id key, own
 *  family). Build one per operation: its seals and swaps share one pinned snapshot. A Remove or Block changes them through personSetsLeaveRows; step 1 of a send
 *  is sendKnowViewerRows only (it pins the counter); nothing else writes a new row. Nothing sends yet. */
export function createKnowViewerPorts(ownerFingerprint: string): KnowViewerStore {
  const snapshot = pinnedSnapshot();
  return createSealedKnowViewerStore({ owner: ownerFingerprint, rowIdOf: (v) => knowRowIdOf(ownerFingerprint, v), kv: knowSettingsKV(snapshot), sealer: knowSessionSealer(ownerFingerprint, snapshot) });
}

/** The tables received from contacts (know-table-store.ts) over the app's IndexedDB for one owner, sealed like the Know session rows (same sealer, same row-id key, own
 *  family). Build one per operation: its seals and swaps share one pinned snapshot. A session locked BEFORE a call is refused first by the row-id key (knowRowIdKey
 *  throws, the store answers 'storage'); `unlocked` is the second net, for a lock that lands between the row id and the open, so that row is never taken for a
 *  damaged one. Only know-fill.ts builds it, and nothing in the app calls that yet. */
export function createKnowTablePorts(ownerFingerprint: string): KnowTableStore {
  const snapshot = pinnedSnapshot();
  return createSealedKnowTableStore({
    owner: ownerFingerprint, rowIdOf: (c) => knowRowIdOf(ownerFingerprint, c), kv: knowSettingsKV(snapshot), sealer: knowSessionSealer(ownerFingerprint, snapshot),
    unlocked: () => _sessionKey !== null,
  });
}

// ── the mark "everybody is owed a Know run" and the walk's place (know-owed.ts) ──────────────
/** The two rows for one owner, for the filler's walk. `raw` is a stored value as read (null = no row): every write here is compared with one, so it loses to any act that marked meanwhile. */
export interface KnowOwedPorts {
  /** The mark's stored value, unopened: the same value as last time = nothing new. */
  peek(): Promise<string | null>;
  /** null = missing or not readable: owed, without a value. A locked session throws. */
  open(raw: string | null): Promise<KnowOwed | null>;
  /** Writes a fresh "owed" over `raw`: a missing or unreadable mark has no value a lap could be compared by. Returns what is stored now, or null when it lost. */
  renew(raw: string | null): Promise<string | null>;
  /** Writes "nothing owed" over `raw`. False = something marked meanwhile, and that mark stays. */
  clear(raw: string): Promise<boolean>;
  /** The walk's place; lap null = none, or not readable. */
  readLap(): Promise<{ raw: string | null; lap: KnowLap | null }>;
  /** Returns what is stored now, or null when `raw` is no longer there. */
  writeLap(raw: string | null, lap: KnowLap): Promise<string | null>;
}

/** Build one per walk: its reads and writes share one pinned snapshot, so nothing is written after a lock or another unlock. know-fill.ts hands it to the filler. */
export function createKnowOwedPorts(ownerFingerprint: string): KnowOwedPorts {
  const snapshot = pinnedSnapshot();
  const sealer = knowSessionSealer(ownerFingerprint, snapshot);
  const owedKey = KNOW_OWED_FAMILY + ownerFingerprint;
  const lapKey = KNOW_LAP_FAMILY + ownerFingerprint;
  // A value that is no string is damage: handed on as text no seal opens, so it reads as "not readable" and the compare below refuses to write over it blind.
  const read = async (key: string): Promise<string | null> => {
    assertLive(snapshot());
    const row = await txGet<{ key: string; value: unknown }>('settings', key);
    return row ? (typeof row.value === 'string' ? row.value : '') : null;
  };
  const open = async <T>(aad: string, raw: string | null, parse: (v: unknown) => T | null): Promise<T | null> => {
    if (raw === null) return null;
    let out: T | null = null;
    try { out = parse(await sealer.open(aad + ownerFingerprint, raw)); } catch { /* judged below: a lock throws there, never reads as a damaged row */ }
    assertLive(snapshot());
    return out;
  };
  const swap = async (key: string, raw: string | null, value: string): Promise<string | null> => {
    const snap = snapshot();
    assertLive(snap); // before the compare: an ended session is refused as that, never answered as a lost race
    const before = (await txGet<{ key: string; value: unknown }>('settings', key)) ?? null;
    const same = before === null ? raw === null : raw === (typeof before.value === 'string' ? before.value : '');
    if (!same) return null;
    const won = await sealedCommit(await openDB(), [{ store: 'settings', key, expected: before as StoredRow }, epochExpectOf(snap)], [{ store: 'settings', value: { key, value } }]);
    return won ? value : null;
  };
  return {
    peek: () => read(owedKey),
    open: (raw) => open(KNOW_OWED_AAD, raw, parseOwed),
    renew: async (raw) => swap(owedKey, raw, await sealKnowOwed(ownerFingerprint, true, snapshot())),
    clear: async (raw) => (await swap(owedKey, raw, await sealKnowOwed(ownerFingerprint, false, snapshot()))) !== null,
    async readLap() {
      const raw = await read(lapKey);
      return { raw, lap: await open(KNOW_LAP_AAD, raw, parseLap) };
    },
    writeLap: async (raw, lap) => swap(lapKey, raw, await sealer.seal(KNOW_LAP_AAD + ownerFingerprint, lapBody(lap))),
  };
}

// ── the periodic check's stored time (know-filler.ts): one sealed row per owner ──────────────────────────────────────────────────────────────────────────────
// Row `know_clock:<owner>`: the time in ms at which the last periodic round began. Sealed by the Know sealer under its own AAD (know-clock:<owner>). Like the Know
// session rows it is in no held set, no export, no vault, no backup and no import: on a new phone a restore is a first run. Unlike them it is never reset: a row that
// will not open reads as absent only with proof (the bytes were read, the open was tried under a session this unlock verified for the owner, and that session is
// still live after the open), and the next write replaces it. One write site, no clear, no only-forward rule. Only the periodic check reads it.
const KNOW_CLOCK_FAMILY = 'know_clock:';
const KNOW_CLOCK_AAD = 'know-clock:';

/** The periodic check's stored time for one owner. Build one per round: its read and its write share one pinned snapshot, so a write after a lock or another unlock is
 *  refused, and a write with no read before it on this port (or only a read that threw) is refused too: it never takes the current session as its own. A read
 *  that found nothing does count (the first run). A session not verified for the owner can neither read nor write it. Nothing in the app hands it to the filler yet. */
export function createKnowClockPorts(ownerFingerprint: string): { read(): Promise<number | null>; write(at: number): Promise<void> } {
  const snapshot = pinnedSnapshot();
  const sealer = knowSessionSealer(ownerFingerprint, snapshot);
  const key = KNOW_CLOCK_FAMILY + ownerFingerprint;
  const aad = KNOW_CLOCK_AAD + ownerFingerprint;
  let span: SessionSnapshot | null = null; // set only by the last read, if it answered (a time, or null): the write is judged by that session and no other
  const proved = (snap: SessionSnapshot): void => {
    assertLive(snap);
    if (!isOwnerVerifiedBySession(ownerFingerprint)) throw new Error('Know clock: this session is not proved for the owner; nothing was read or written');
  };
  return {
    async read() {
      span = null; // only the last read counts: one that throws leaves nothing to write on
      const snap = snapshot();
      proved(snap);
      const row = await txGet<{ key: string; value: unknown }>('settings', key);
      let value: unknown = null;
      if (row) {
        try {
          if (typeof row.value === 'string') value = await sealer.open(aad, row.value);
        } catch {
          value = null; // judged by the proof below: a lock in between throws there, never reads as a damaged row
        }
      }
      proved(snap);
      span = snap;
      return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : null;
    },
    async write(at) {
      if (!Number.isSafeInteger(at) || at < 0) throw new Error('Know clock: a time is a whole, non-negative number of ms');
      const snap = span;
      if (!snap) throw new Error('Know clock: no read on this port before the write; nothing was written');
      proved(snap);
      const blob = await sealer.seal(aad, at);
      if (!(await sealedCommit(await openDB(), [epochExpectOf(snap)], [{ store: 'settings', value: { key, value: blob } }]))) throw new Error('Know clock: the write did not land');
    },
  };
}

function knowViewerDeps(ownerFingerprint: string, snap: SessionSnapshot): KnowViewerLeaveDeps {
  return { owner: ownerFingerprint, rowIdOf: (v) => knowRowIdOf(ownerFingerprint, v), keys: (p) => txKeysWithPrefix('settings', p),
    get: async (key) => { const row = await txGet<{ key: string; value: unknown }>('settings', key); return row ? { value: row.value } : undefined; },
    sealer: knowSessionSealer(ownerFingerprint, () => snap), unlocked: () => _sessionKey !== null };
}
const knowViewerExtra = (r: { pins: KnowViewerSend['pins']; writes: KnowViewerSend['writes'] }): ContactWriteExtra => ({
  expects: r.pins.map((pin) => ({ store: 'settings', key: pin.key, expected: pin.row === null ? null : { key: pin.key, value: pin.row.value } as StoredRow })),
  ops: r.writes.map((w) => (w.blob === undefined ? { store: 'settings', delete: w.key } : { store: 'settings', value: { key: w.key, value: w.blob } })),
});
const KNOW_VIEWER_ATTEMPTS = 8;

/**
 * Step 1 of a send to one viewer: the counter, then the viewer's row, then `decide` (the plan, which reads the contacts only then), in ONE commit
 * with the counter and the row pinned. Any pin that moved (a Remove, another send) = everything is read again, contacts included. An unreadable
 * counter is committed as a wipe of every viewer row first. Returns the row stored. `decide` must return null for a viewer who is no longer an
 * admitted contact: else a send right after a Block would make the blocked person a row again, with a letter.
 */
export async function sendKnowViewerRows(ownerFingerprint: string, viewer: string, decide: (row: KnowViewerRow | null) => Promise<KnowViewerRow | null>): Promise<KnowViewerRow | null> {
  for (let i = 0; i < KNOW_VIEWER_ATTEMPTS; i++) {
    let sent: KnowViewerSend | null = null;
    const landed = await commitExtra(async (snap) => {
      sent = await knowViewerSendRows(knowViewerDeps(ownerFingerprint, snap), viewer, decide);
      return knowViewerExtra(sent);
    });
    const s = sent as KnowViewerSend | null;
    if (landed && s && !s.wiped) return s.row;
  }
  throw new Error('[know] a send kept losing to other writes');
}

/**
 * One clearing pass, no retry. Step 1: every viewer row is cleaned in its OWN commit (that row and the counter pinned), one row at a time; a
 * lost one is skipped and the next pass takes it. With a counter that reads and nobody in `gone`, it stops after that one read. Step 2: one commit drops the `gone` entries every row is clean of. Returns step 2's
 * outcome: 'empty' (nothing to drop), 'landed', or 'lost' (a pin moved; the next Remove or unlock takes it up). A locked session throws.
 */
export async function clearKnowViewerGoneOnce(ownerFingerprint: string, pause?: () => Promise<void>): Promise<'empty' | 'landed' | 'lost'> {
  if (await knowViewerPassStart(knowViewerDeps(ownerFingerprint, sealSnapshot())) === 'empty') return 'empty'; // nobody to drop: one read, no listing, no commit
  const rowKeys = await knowViewerRowKeys({ owner: ownerFingerprint, keys: (p) => txKeysWithPrefix('settings', p) });
  // No counter and no viewer row: nothing a lost counter could hide, so no commit (an owner who never removed anyone opens no write at unlock).
  if (rowKeys.length === 0 && (await txGet('settings', KNOW_VIEWER_COUNT_FAMILY + ownerFingerprint)) === null) return 'empty'; // txGet gives null for a missing row
  for (const key of rowKeys) {
    if (pause) await pause(); // one row at a time, so a tap is never held up behind the pass
    await commitExtra(async (snap) => knowViewerExtra((await knowViewerCleanRow(knowViewerDeps(ownerFingerprint, snap), key)) ?? { pins: [], writes: [] }));
  }
  let empty = false;
  const landed = await commitExtra(async (snap) => {
    const pass = await knowViewerClearPass(knowViewerDeps(ownerFingerprint, snap), pause);
    empty = pass === null;
    return knowViewerExtra(pass ?? { pins: [], writes: [] });
  });
  return empty ? 'empty' : landed ? 'landed' : 'lost';
}

const _knowViewerPasses = new Map<string, { again: boolean; done: Promise<void> }>();
const knowViewerPause = () => new Promise<void>((resolve) => setTimeout(resolve, 0));

/**
 * The clearing pass in the background: after the commit of a Remove or Block, and at the end of each unlock. It cleans every viewer
 * row (so a removed person leaves a quiet viewer's row too), then drops the `gone` entries; a pass that fails leaves each row to its next send's cleaning. One pass per owner at a time; a
 * call during one makes it run once more afterwards. A lock stops it and nothing is decided (never read as an unreadable row). Counts only in
 * the log, no retry loop. Returns nothing, never throws.
 */
export function clearKnowViewerGoneSoon(ownerFingerprint: string): void {
  const running = _knowViewerPasses.get(ownerFingerprint);
  if (running) { running.again = true; return; }
  const state = { again: false, done: Promise.resolve() };
  _knowViewerPasses.set(ownerFingerprint, state);
  state.done = (async () => {
    const seen = { empty: 0, landed: 0, lost: 0 };
    try {
      do {
        state.again = false;
        if (_sessionKey === null) break;
        seen[await clearKnowViewerGoneOnce(ownerFingerprint, knowViewerPause)]++;
      } while (state.again);
    } catch {
      console.warn(`[know] the clearing pass stopped (${seen.landed} landed, ${seen.lost} lost); the next Remove or unlock takes it up`);
    } finally {
      _knowViewerPasses.delete(ownerFingerprint);
    }
  })();
}

/** For tests: resolves when this owner's background pass (if any) has finished. */
export function knowViewerPassSettled(ownerFingerprint: string): Promise<void> {
  return _knowViewerPasses.get(ownerFingerprint)?.done ?? Promise.resolve();
}

// ── the update carrier's sealed store (carrier-store.ts) ──────────────────────────────────────────────────────────────────────────
// Rows `carrier_<kind>:<owner>:...`, a contact's keyed by its tag = HMAC(the owner's carrier tag key, peer), each sealed under its own AAD (carrierAad, from the row KEY).
// DEVICE ONLY: never in the restore's held set, exportAll, the vault or a backup (a restore = keys kept, rows gone). Unlike a cache, an unreadable row is NOT
// reset here in bulk: the carrier's guard decides one row at a time (update-carrier.ts UNREADABLE ROWS). Accounted for BY NAME (legacy-key-device P2,
// owner-sealed-settings S3), like the Know session rows.
async function carrierRowIdKey(ownerFingerprint: string): Promise<CryptoKey> {
  const keys = _contactKeys;
  if (!keys) throw new Error('Session locked — refusing to derive a carrier tag. Call initSessionKey() first.');
  let p = _carrierRowIdKeys.get(ownerFingerprint);
  if (!p) {
    const map = _carrierRowIdKeys;
    p = deriveCarrierRowIdKey(keys, ownerFingerprint);
    map.set(ownerFingerprint, p);
    p.catch(() => map.delete(ownerFingerprint));
  }
  return p;
}

function carrierSettingsKV(snapshot: () => SessionSnapshot): CarrierKV {
  const swapAll: CarrierKV['swapAll'] = async (ops) => {
    const snap = snapshot();
    return sealedCommit(
      await openDB(),
      [...ops.map((o) => ({ store: 'settings' as const, key: o.key, expected: o.expected === undefined ? null : { key: o.key, value: o.expected } })), epochExpectOf(snap)],
      ops.map((o) => (o.next === undefined ? { store: 'settings' as const, delete: o.key } : { store: 'settings' as const, value: { key: o.key, value: o.next } })),
    );
  };
  return {
    async get(key) {
      const row = await txGet<{ key: string; value: unknown }>('settings', key);
      if (!row) return undefined;
      if (typeof row.value !== 'string') throw new Error('carrier kv: a stored row is not readable');
      return row.value;
    },
    swap: (key, expected, next) => swapAll([{ key, expected, next }]),
    swapAll,
    keys: (prefix) => txKeysWithPrefix('settings', prefix),
  };
}

function carrierSealer(ownerFingerprint: string, snapshot: () => SessionSnapshot): CarrierSealer {
  return {
    async seal(carrierAad, value) {
      if (!_sessionKey) throw new Error('Session locked — refusing to store a carrier row unencrypted (fail-closed)');
      return JSON.stringify(await encryptContactRecord(snapshot().key, carrierAad, ownerFingerprint, value));
    },
    async open(carrierAad, blob) {
      if (!_sessionKey) throw new Error('carrier row unreadable: session locked');
      const payload = JSON.parse(blob) as { iv?: unknown; ciphertext?: unknown; enc_version?: number } | null;
      if (!payload || typeof payload.iv !== 'string' || typeof payload.ciphertext !== 'string') throw new Error('carrier row unreadable: malformed');
      return decryptContactRecord<unknown>(_sessionKey, carrierAad, ownerFingerprint, { iv: payload.iv, ciphertext: payload.ciphertext, enc_version: payload.enc_version });
    },
  };
}

/** The update carrier's sealed store over the app's IndexedDB for one owner (build one per unlock: its seals and swaps share one pinned snapshot). Nothing calls it yet. */
export function createCarrierStorePorts(ownerFingerprint: string): SealedCarrierStores {
  const snapshot = pinnedSnapshot();
  return createSealedCarrierStores({
    kv: carrierSettingsKV(snapshot),
    sealer: carrierSealer(ownerFingerprint, snapshot),
    owner: ownerFingerprint,
    peerTag: async (peer) => bytesToHex(new Uint8Array(await crypto.subtle.sign('HMAC', await carrierRowIdKey(ownerFingerprint), new TextEncoder().encode(peer)))),
    unlocked: () => _sessionKey !== null,
  });
}

// ── the identity hold rows (identity-hold-store.ts): OWNER RECORDS on the device, one sealed row per person ─────────────────────────────────────────────
// Rows `identity_hold:<owner>:<rowId>`, rowId = HMAC(the owner's hold row-id key, DID), each sealed under its own AAD (holdRowAad, from the ROW KEY) by a sealer of
// its own, so a change to another collection's sealer can't move these. Unlike the Know and carrier rows they ARE members of the held set (readHeldSet): what a
// friend's phone knows of a person's key changes must never silently read as "nothing". Their index is the 'identity-hold-index' record. Never in exportAll.
async function holdRowIdKey(ownerFingerprint: string): Promise<CryptoKey> {
  const keys = _contactKeys;
  if (!keys) throw new Error('Session locked — refusing to derive an identity hold row id. Call initSessionKey() first.');
  let p = _holdRowIdKeys.get(ownerFingerprint);
  if (!p) {
    const map = _holdRowIdKeys;
    p = deriveHoldRowIdKey(keys, ownerFingerprint);
    map.set(ownerFingerprint, p);
    p.catch(() => map.delete(ownerFingerprint));
  }
  return p;
}

function holdSealer(ownerFingerprint: string, snapshot: () => SessionSnapshot): HoldSealer {
  return {
    async seal(holdAad, value) {
      if (!_sessionKey) throw new Error('Session locked — refusing to store an identity hold row unencrypted (fail-closed)');
      return JSON.stringify(await encryptContactRecord(snapshot().key, holdAad, ownerFingerprint, value));
    },
    async open(holdAad, blob) {
      if (!_sessionKey) throw new Error('identity hold row unreadable: session locked');
      const payload = JSON.parse(blob) as { iv?: unknown; ciphertext?: unknown; enc_version?: number } | null;
      if (!payload || typeof payload.iv !== 'string' || typeof payload.ciphertext !== 'string') throw new Error('identity hold row unreadable: malformed');
      return decryptContactRecord<unknown>(_sessionKey, holdAad, ownerFingerprint, { iv: payload.iv, ciphertext: payload.ciphertext, enc_version: payload.enc_version });
    },
  };
}

/**
 * The identity hold store's ports over the app's IndexedDB for one owner (build one per operation: its seals and its commit share one pinned snapshot), and the
 * commit of a plan made with them: every pinned row must still be as it was read, with the key epoch. false = a pin moved, nothing was written; read and plan again.
 * Nothing calls it yet.
 */
export function createIdentityHoldPorts(ownerFingerprint: string): { deps: HoldDeps; commit: (plan: HoldWritePlan) => Promise<boolean> } {
  const snapshot = pinnedSnapshot();
  const deps: HoldDeps = {
    owner: ownerFingerprint,
    rowIdOf: async (input) => bytesToHex(new Uint8Array(await crypto.subtle.sign('HMAC', await holdRowIdKey(ownerFingerprint), new TextEncoder().encode(input)))),
    async get(key) {
      const row = await txGet<{ key: string; value: unknown }>('settings', key);
      return row ? { value: row.value } : undefined;
    },
    keys: (prefix) => txKeysWithPrefix('settings', prefix),
    sealer: holdSealer(ownerFingerprint, snapshot),
    index: {
      async seal(value) {
        if (!_sessionKey) throw new Error('Session locked — refusing to store the identity hold index unencrypted (fail-closed)');
        return encryptContactRecord(snapshot().key, IDENTITY_HOLD_INDEX_RECORD_ID, ownerFingerprint, value);
      },
      async open(stored) {
        if (!_sessionKey) throw new Error('identity hold index unreadable: session locked');
        const payload = stored as { iv?: unknown; ciphertext?: unknown; enc_version?: number } | null;
        if (!payload || typeof payload.iv !== 'string' || typeof payload.ciphertext !== 'string') throw new Error('identity hold index unreadable: malformed');
        return decryptContactRecord<unknown>(_sessionKey, IDENTITY_HOLD_INDEX_RECORD_ID, ownerFingerprint, { iv: payload.iv, ciphertext: payload.ciphertext, enc_version: payload.enc_version });
      },
    },
    unlocked: () => _sessionKey !== null,
  };
  const commit = async (plan: HoldWritePlan) => {
    const snap = snapshot();
    return sealedCommit(
      await openDB(),
      [...plan.pins.map((pin) => ({ store: 'settings' as const, key: pin.key, expected: pin.row === null ? null : { key: pin.key, value: pin.row.value } })), epochExpectOf(snap)],
      plan.writes.map((w) => (w.value === undefined ? { store: 'settings' as const, delete: w.key } : { store: 'settings' as const, value: { key: w.key, value: w.value } })),
    );
  };
  return { deps, commit };
}

/**
 * The stored rows that one Know event's shared read is worked out from, apart from the contact rows and the latch: the four that the key list and
 * "linked" are read from (pair keys, second sets, passes issued, passes held), the identity hold's index, which every write of a hold record
 * seals again, the marker that says which key gives the row ids (a plain value: it can only appear or go), and the identity list, which joins a
 * contact with the DID the hold is asked by. Their settings keys, in the order
 * the stamp reads them.
 */
export function knowSharedReadStampKeys(ownerFingerprint: string): string[] {
  return [
    pairKeysSettingKey(ownerFingerprint), secondSetsSettingKey(ownerFingerprint), gatePassesSettingKey(ownerFingerprint), gateOutboundSettingKey(ownerFingerprint),
    holdIndexKey(ownerFingerprint), indexV2MarkerKey(ownerFingerprint), provenIdentitiesSettingKey(ownerFingerprint),
    KNOW_OWED_FAMILY + ownerFingerprint,
  ];
}

/**
 * Those rows as ONE string of their stored forms, read in one transaction. Every write of a sealed one seals it again under a new nonce, so two
 * equal stamps mean that no tab wrote any of them in between. It opens nothing. Throws when locked. Only know-fill.ts calls it, to tell whether
 * a read it shares is still good.
 */
export async function knowSharedReadStamp(ownerFingerprint: string): Promise<string> {
  requireUnlockedBook();
  const rows = await txGetTogether(knowSharedReadStampKeys(ownerFingerprint).map((key) => ({ store: 'settings', key })));
  return JSON.stringify(rows.map((r) => (r !== null && typeof r === 'object' ? (r as { value?: unknown }).value ?? null : null)));
}

/** The update carrier's key provider readers for one owner (carrier-keys.ts). Each throws when locked or unreadable; none writes. Nothing calls it yet. */
export function createCarrierKeyPorts(ownerFingerprint: string): CarrierKeyDeps {
  return {
    pairKey: (peer) => getPairKey(ownerFingerprint, peer),
    second: (peer) => secondSetsFor(ownerFingerprint, peer),
    async issuedPassIds(peer) {
      requireUnlockedBook();
      const r = await readIssuedGatePasses(ownerFingerprint);
      if (r.state === 'unreadable') throw new Error('the pass book is unreadable; refusing to treat it as empty');
      return r.state === 'ok' ? r.value.filter((e) => e.peer === peer).map((e) => e.passId) : [];
    },
  };
}

// ── the one-time move of an owner's rows from the shared index key to the owner's own ─────────────────────
// Per owner, at unlock, once: M0 durable ids from the contacts, the suppression record's persons and the removed list; M1 every new value computed
// OUTSIDE any transaction (WebCrypto awaits would auto-commit one); M2 ONE readwrite transaction over [contacts, settings], taken only under the book
// lock EXCLUSIVE + ifAvailable (S12; no lock manager = no migration, S13), that re-reads the owner's whole KEY SET and every row M1 read and commits
// only if all are unchanged (S8), then writes every new value, deletes every old beacon row, re-keys the confirmed map (S14) and writes the marker.
// All or nothing: an owner is wholly old or wholly new. The marker is only ever ADDED: nothing in this file deletes or rewrites index_v2:<owner> (S21).
// Any attempt that ends without the marker adds 1 to the owner's stall counter (`index_v2_stall:<owner>`, counts only); the marker's commit clears it.
export type IndexStallReason = 'lock_busy' | 'no_lock_manager' | 'compare_failed' | 'cant_rebuild' | 'unopenable_latch';
export interface IndexStall { consecutive: number; by_reason: Partial<Record<IndexStallReason, number>>; skipped: number }
export type IndexMigrationOutcome =
  | { outcome: 'migrated'; contacts: number; beaconRows: number; rebuilt: number; skipped: number; confirmedDropped: number }
  | { outcome: 'already' }
  | { outcome: 'stalled'; reason: IndexStallReason }
  | { outcome: 'locked' };

export function indexV2StallKey(ownerFingerprint: string): string {
  return `index_v2_stall:${ownerFingerprint}`;
}
const STALL_REASONS: ReadonlyArray<IndexStallReason> = ['lock_busy', 'no_lock_manager', 'compare_failed', 'cant_rebuild', 'unopenable_latch'];
export function parseIndexStall(row: StoredRow): IndexStall | null {
  const v = row?.value as Record<string, unknown> | undefined;
  if (!v || typeof v !== 'object' || Array.isArray(v)) return null;
  const n = (x: unknown) => (Number.isSafeInteger(x) && (x as number) >= 0 ? (x as number) : null);
  const consecutive = n(v.consecutive), skipped = n(v.skipped);
  const br = v.by_reason as Record<string, unknown> | undefined;
  if (consecutive === null || skipped === null || !br || typeof br !== 'object' || Array.isArray(br)) return null;
  const by_reason: IndexStall['by_reason'] = {};
  for (const [k, c] of Object.entries(br)) {
    if (!STALL_REASONS.includes(k as IndexStallReason) || n(c) === null) return null;
    by_reason[k as IndexStallReason] = c as number;
  }
  return { consecutive, by_reason, skipped };
}
/** The owner's stall counter (counts only), or null when there is none. For tests and a future surface; nothing outside this device reads it. */
export async function readIndexStall(ownerFingerprint: string): Promise<IndexStall | null> {
  return parseIndexStall(((await txGet<Record<string, unknown>>('settings', indexV2StallKey(ownerFingerprint))) ?? null) as StoredRow);
}

/** The part of LockManager the migration uses (a test supplies a fake). */
type IndexLocks = { request(name: string, options: { mode?: 'exclusive' | 'shared'; ifAvailable?: boolean }, cb: (lock: unknown) => Promise<unknown>): Promise<unknown> };
let _indexLocksOverride: { locks: IndexLocks | null } | null = null;
/** For tests: the lock manager the migration sees (null = none). Pass undefined to go back to navigator.locks. */
export function setIndexMigrationLocksForTests(locks: IndexLocks | null | undefined): void {
  _indexLocksOverride = locks === undefined ? null : { locks };
}
function indexLocks(): IndexLocks | null {
  if (_indexLocksOverride) return _indexLocksOverride.locks;
  try { return ((globalThis as { navigator?: { locks?: IndexLocks } }).navigator?.locks) ?? null; } catch { return null; }
}

async function bumpIndexStallRow(ownerFingerprint: string, reason: IndexStallReason): Promise<void> {
  const key = indexV2StallKey(ownerFingerprint);
  for (let i = 0; i < 4; i++) {
    const row = ((await txGet<Record<string, unknown>>('settings', key)) ?? null) as StoredRow;
    const cur = parseIndexStall(row) ?? { consecutive: 0, by_reason: {}, skipped: 0 };
    const next: IndexStall = { consecutive: cur.consecutive + 1, by_reason: { ...cur.by_reason, [reason]: (cur.by_reason[reason] ?? 0) + 1 }, skipped: cur.skipped };
    if (await plainCommit(await openDB(), [{ store: 'settings', key, expected: row }, indexMarkerExpect(ownerFingerprint, null)], [{ store: 'settings', value: { key, value: next } }])) {
      if (next.consecutive > 3 && process.env.NODE_ENV !== 'production') console.warn(`[index-v2] an owner's index migration has not completed ${next.consecutive} unlocks in a row (counts only)`);
      return;
    }
    if (!(await indexMarkerUnchanged(ownerFingerprint, null))) return; // migrated meanwhile (another tab): nothing to count
  }
}

const DURABLE = /^[0-9a-f]{64}$/;

interface IndexMigrationPlan {
  owner: string;
  contactIds: string[];
  contactExpect: Map<string, StoredRow>;
  contactPuts: Array<Record<string, unknown>>;
  beaconKeys: { pair: string[]; latch: string[] };
  beaconExpect: Map<string, StoredRow>;
  beaconPuts: Array<{ key: string; value: string }>;
  beaconDeletes: string[];
  settingsExpect: Map<string, StoredRow>; // suppression, removed, confirmed, marker (null), stall
  confirmedPut: { key: string; value: unknown } | null;
  stallAfter: IndexStall | null; // what the stall row becomes in the marker's commit (null = deleted)
  snap: SessionSnapshot; // the ONE snapshot the whole plan was sealed under; its epoch is in settingsExpect and the commit refuses it once revoked
}

/** For tests: break M2 at a point (after N write requests were issued, the transaction is aborted). */
let _indexCommitFault: { abortAfterOps: number } | null = null;
export function setIndexCommitFaultForTests(f: { abortAfterOps: number } | null): void { _indexCommitFault = f; }
/** For tests: run between M1 and M2 (a concurrent write lands here). */
let _indexBetween: (() => Promise<void>) | null = null;
export function setIndexBetweenForTests(f: (() => Promise<void>) | null): void { _indexBetween = f; }

/** M2: ONE transaction. Compares the key sets and every row, then writes everything. Decisions in request callbacks only (no awaited non-IndexedDB promise). */
function commitIndexMigration(db: IDBDatabase, plan: IndexMigrationPlan): Promise<boolean> {
  return new Promise((resolve, reject) => {
    assertLive(plan.snap); // a plan sealed in a session that has since ended is refused before any transaction opens
    const tx = rwTx(db, ['contacts', 'settings']);
    const contacts = tx.objectStore('contacts');
    const settings = tx.objectStore('settings');
    let conflict = false;
    let firstError: unknown = null;
    let waiting = 0;
    const sameSet = (got: unknown, want: string[]) => {
      const g = (got as IDBValidKey[]).filter((k): k is string => typeof k === 'string').sort();
      const w = [...want].sort();
      return g.length === w.length && g.every((k, i) => k === w[i]);
    };
    const look = (req: IDBRequest, ok: (r: unknown) => boolean) => {
      waiting++;
      req.onsuccess = () => { if (!ok(req.result)) conflict = true; if (--waiting === 0) settle(); };
      req.onerror = () => { firstError = firstError ?? req.error; };
    };
    const settle = () => {
      if (conflict) { tx.abort(); return; }
      // A lock can land inside this open transaction, after the early check and before the writes are issued here: a plan sealed in a session that has ended is never written.
      try { assertLive(plan.snap); } catch (e) { firstError = firstError ?? e; tx.abort(); return; }
      let issued = 0;
      const write = (req: IDBRequest) => {
        req.onerror = () => { firstError = firstError ?? req.error; };
        issued++;
        if (_indexCommitFault && issued >= _indexCommitFault.abortAfterOps) { firstError = firstError ?? new Error('injected fault'); tx.abort(); throw new Error('stop'); }
      };
      try {
        for (const row of plan.contactPuts) write(contacts.put(row));
        for (const key of plan.beaconDeletes) write(settings.delete(key));
        for (const row of plan.beaconPuts) write(settings.put(row));
        if (plan.confirmedPut) write(settings.put(plan.confirmedPut));
        const stallKey = indexV2StallKey(plan.owner);
        write(plan.stallAfter ? settings.put({ key: stallKey, value: plan.stallAfter }) : settings.delete(stallKey));
        write(settings.put({ key: indexV2MarkerKey(plan.owner), value: INDEX_V2_MARKER_VALUE }));
      } catch { /* the injected fault aborted the transaction */ }
    };
    look(contacts.index('owner').getAllKeys(plan.owner), (r) => sameSet(r, plan.contactIds));
    for (const [id, want] of plan.contactExpect) look(contacts.get(id), (r) => sameStoredRow((r ?? null) as StoredRow, want));
    const [pairPrefix, latchPrefix] = beaconRowPrefixes(plan.owner);
    look(settings.getAllKeys(IDBKeyRange.bound(pairPrefix, `${pairPrefix}\uffff`)), (r) => sameSet(r, plan.beaconKeys.pair));
    look(settings.getAllKeys(IDBKeyRange.bound(latchPrefix, `${latchPrefix}\uffff`)), (r) => sameSet(r, plan.beaconKeys.latch));
    for (const [key, want] of plan.beaconExpect) look(settings.get(key), (r) => sameStoredRow((r ?? null) as StoredRow, want));
    for (const [key, want] of plan.settingsExpect) look(settings.get(key), (r) => sameStoredRow((r ?? null) as StoredRow, want));
    tx.oncomplete = () => { db.close(); resolve(true); };
    tx.onabort = () => { db.close(); if (conflict && firstError === null) resolve(false); else reject(firstError ?? tx.error ?? new Error('transaction aborted')); };
    tx.onerror = () => { firstError = firstError ?? tx.error; };
  });
}

/** M0 + M1 for one owner: reads only, then computes every new value. Returns the plan, or the reason the owner must stay on the old key. */
async function planIndexMigration(owner: string): Promise<IndexMigrationPlan | { stall: IndexStallReason }> {
  const keys = _contactKeys;
  if (!keys || !_sessionKey) throw new BeaconConfirmedLocked();
  const snap = sealSnapshot(); // ONE snapshot for the whole plan: every row below is sealed with it, and its epoch is what the commit compares
  const sessionKey = snap.key;
  const oldKey = keys.indexKey;
  const newKey = await ownerOwnIndexKey(owner);
  const settingsExpect = new Map<string, StoredRow>();
  const readSetting = async (key: string): Promise<StoredRow> => {
    const row = ((await txGet<Record<string, unknown>>('settings', key)) ?? null) as StoredRow;
    settingsExpect.set(key, row);
    return row;
  };
  settingsExpect.set(KEY_EPOCH_KEY, snap.epochRow); // a plan sealed under an epoch that has since moved is not committed (M2 compares it with the rest)
  const markerRow = await readSetting(indexV2MarkerKey(owner));
  if (markerRow !== null) throw new Error('index migration: the owner is already migrated');
  const stallRow = await readSetting(indexV2StallKey(owner));
  const suppressionRow = await readSetting(suppressionSettingKey(owner));
  const removedRow = await readSetting(removedSettingKey(owner));
  const confirmedRow = await readSetting(beaconConfirmedSettingKey(owner));

  // M0: the durable ids, from all three sources (S3).
  const persons = await decodeSealed<SuppressionRecord>(suppressionRow as SealedRow | null, owner, SUPPRESSION_RECORD_ID, (x) => (isSuppressionRecord(x) ? x : null));
  const removed = await decodeSealed<string[]>(removedRow as SealedRow | null, owner, REMOVED_RECORD_ID, parseRemovedList);
  const rawContacts = await txGetByIndex<Record<string, unknown>>('contacts', 'owner', owner);
  const contactExpect = new Map<string, StoredRow>();
  const contactIds: string[] = [];
  const contactPuts: Array<Record<string, unknown>> = [];
  const bookIds: string[] = [];
  let skipped = 0;
  for (const raw of rawContacts) {
    const id = String(raw.id);
    contactIds.push(id);
    contactExpect.set(id, raw as StoredRow);
    if (!raw.enc_version || typeof raw.ciphertext !== 'string') { if (typeof raw.fingerprint === 'string' && raw.fingerprint) skipped++; continue; } // a plaintext row is not ours to re-blind here
    let rec: ContactRecord;
    try {
      rec = withoutForeignIdentityFields(await decryptContactRecord<ContactRecord>(sessionKey, id, owner, {
        enc_version: raw.enc_version as number, iv: raw.iv as string, ciphertext: raw.ciphertext as string,
      }));
    }
    catch { skipped++; continue; } // M5: a contact that won't open is skipped, never deleted, and counted (a lost contact)
    const fp = String((rec as { fingerprint?: unknown }).fingerprint ?? '').trim();
    if (DURABLE.test(fp.toLowerCase())) bookIds.push(fp.toLowerCase());
    if (raw.fingerprint === undefined) continue; // keyless: no index
    if (!fp) { skipped++; continue; }
    contactPuts.push({ ...withoutForeignIdentityFields(raw), fingerprint: await blindFingerprint(newKey, fp) }); // an ENVELOPE-INDEX write: version and manifest untouched (S5)
  }
  const durable = new Set<string>(bookIds);
  if (persons.state === 'ok') for (const p of persons.value.persons) if (DURABLE.test(String(p).toLowerCase())) durable.add(String(p).toLowerCase());
  if (removed.state === 'ok') for (const r of removed.value) if (DURABLE.test(String(r).toLowerCase())) durable.add(String(r).toLowerCase());
  const oldToDurable = new Map<string, string>();
  for (const d of durable) oldToDurable.set(await beaconPairId(oldKey, d), d);
  const newPairOf = async (d: string) => beaconPairId(newKey, d);
  // The rebuild set for a latch that won't open is EXACTLY latchTargets (M3c); an unreadable source means it can't be known, so nothing is rebuilt.
  const targets = persons.state !== 'unreadable' && removed.state !== 'unreadable'
    ? latchTargets({ persons: persons.state === 'ok' ? persons.value.persons : [], removed: removed.state === 'ok' ? removed.value : [], bookIds }).ids
    : new Set<string>();

  // M1, beacon rows (S1: open under the OLD AAD, rewrite the inner pairId, re-seal under the NEW AAD).
  const sealer = beaconSessionSealer(owner, () => snap);
  const [pairPrefix, latchPrefix] = beaconRowPrefixes(owner);
  const pairKeys = await txKeysWithPrefix('settings', pairPrefix);
  const latchKeys = await txKeysWithPrefix('settings', latchPrefix);
  const beaconExpect = new Map<string, StoredRow>();
  const beaconPuts: Array<{ key: string; value: string }> = [];
  const beaconDeletes: string[] = [];
  let rebuilt = 0;
  for (const key of pairKeys) {
    const row = ((await txGet<Record<string, unknown>>('settings', key)) ?? null) as StoredRow;
    beaconExpect.set(key, row);
    const oldPid = key.slice(pairPrefix.length);
    const d = oldToDurable.get(oldPid);
    const aad = beaconRowAad(owner, key);
    if (!d || aad === null || typeof row?.value !== 'string') return { stall: 'unopenable_latch' };
    let rec: unknown;
    try { rec = await sealer.open(aad, row.value); } catch { return { stall: 'unopenable_latch' }; }
    if (!isPairRecord(rec, oldPid)) return { stall: 'unopenable_latch' };
    const newPid = await newPairOf(d);
    const newKeyName = `${pairPrefix}${newPid}`;
    beaconPuts.push({ key: newKeyName, value: await sealer.seal(beaconRowAad(owner, newKeyName)!, { ...(rec as object), pairId: newPid }) });
    beaconDeletes.push(key);
  }
  for (const key of latchKeys) {
    const row = ((await txGet<Record<string, unknown>>('settings', key)) ?? null) as StoredRow;
    beaconExpect.set(key, row);
    const rest = key.slice(latchPrefix.length);
    const cut = rest.indexOf(':');
    const source = cut < 0 ? '' : rest.slice(0, cut);
    const oldPid = cut < 0 ? '' : rest.slice(cut + 1);
    const aad = beaconRowAad(owner, key);
    const d = oldToDurable.get(oldPid);
    let value: { v: 1; kind: 'removed' | 'frozen' } | null = null;
    if (aad !== null && typeof row?.value === 'string') {
      try {
        const v = (await sealer.open(aad, row.value)) as { v?: unknown; kind?: unknown } | null;
        if (v && typeof v === 'object' && v.v === 1 && (v.kind === 'removed' || v.kind === 'frozen') && Object.keys(v).length === 2) value = { v: 1, kind: v.kind };
      } catch { value = null; }
    }
    if (!d) return { stall: value === null ? 'cant_rebuild' : 'unopenable_latch' }; // an orphan latch (no durable id from M0) is NEVER skipped: it blocks the marker
    if (value === null) {
      if (!targets.has(d) || (source !== 'local' && source !== 'remote')) return { stall: 'cant_rebuild' }; // M3c: only a latch the restore rule would set again is rebuilt
      value = { v: 1, kind: 'removed' };
      rebuilt++;
    }
    const newKeyName = `${latchPrefix}${source}:${await newPairOf(d)}`;
    beaconPuts.push({ key: newKeyName, value: await sealer.seal(beaconRowAad(owner, newKeyName)!, value) });
    beaconDeletes.push(key);
  }

  // S14: the confirmed map's keys are pair ids. An unreadable row is left as it is (its pair ids then point nowhere = not confirmed, the safe side; nothing is deleted).
  let confirmedPut: IndexMigrationPlan['confirmedPut'] = null;
  let confirmedDropped = 0;
  if (confirmedRow && (confirmedRow as { value?: unknown }).value) {
    let m: unknown = null;
    try { m = await decryptContactRecord<unknown>(sessionKey, BEACON_CONFIRMED_RECORD_ID, owner, (confirmedRow as { value: { iv: string; ciphertext: string; enc_version?: number } }).value); } catch { m = null; }
    if (isBeaconConfirmed(m)) {
      const next: BeaconConfirmed = {};
      for (const [pid, entry] of Object.entries(m)) {
        const d = oldToDurable.get(pid);
        if (!d) { confirmedDropped++; continue; }
        next[await newPairOf(d)] = entry;
      }
      if (!_sessionKey) throw new BeaconConfirmedLocked(); // locked meanwhile: nothing is written (the caller reports 'locked')
      confirmedPut = { key: beaconConfirmedSettingKey(owner), value: await encryptContactRecord(snap.key, BEACON_CONFIRMED_RECORD_ID, owner, next) };
    }
  }
  const prevStall = parseIndexStall(stallRow);
  return {
    owner, contactIds, contactExpect, contactPuts,
    beaconKeys: { pair: pairKeys, latch: latchKeys }, beaconExpect, beaconPuts, beaconDeletes,
    settingsExpect, confirmedPut, snap,
    stallAfter: skipped > 0 ? { consecutive: 0, by_reason: {}, skipped } : null,
    ...{ _report: { rebuilt, skipped, confirmedDropped, prevStall } },
  } as IndexMigrationPlan;
}

/**
 * Move ONE owner to its own index key, or count why not. Never throws into unlock (a fault is counted as compare_failed and retried at the next unlock).
 * One attempt per call; the caller is the unlock (and the birth of a new identity, which has no rows).
 */
export async function migrateIndexKeysForOwner(owner: string, opts: { count?: boolean } = {}): Promise<IndexMigrationOutcome> {
  if (!_contactKeys || !_sessionKey) return { outcome: 'locked' };
  const bumpIndexStall = opts.count === false ? async () => undefined : bumpIndexStallRow;
  try {
    if (!(await indexMarkerUnchanged(owner, null))) return { outcome: 'already' };
    const locks = indexLocks();
    if (!locks) { await bumpIndexStall(owner, 'no_lock_manager'); return { outcome: 'stalled', reason: 'no_lock_manager' }; } // S13
    const plan = await planIndexMigration(owner);
    if ('stall' in plan) { await bumpIndexStall(owner, plan.stall); return { outcome: 'stalled', reason: plan.stall }; }
    if (_indexBetween) await _indexBetween();
    const result = (await locks.request(SAFETY_BOOK_LOCK, { mode: 'exclusive', ifAvailable: true }, async (lock) => {
      if (!lock) return 'lock_busy' as const; // S12: never queued; a safety write in flight or waiting wins
      return (await commitIndexMigration(await openDB(), plan)) ? ('ok' as const) : ('compare_failed' as const);
    })) as 'ok' | 'lock_busy' | 'compare_failed';
    if (result !== 'ok') { await bumpIndexStall(owner, result); return { outcome: 'stalled', reason: result }; }
    const r = (plan as unknown as { _report: { rebuilt: number; skipped: number; confirmedDropped: number } })._report;
    return { outcome: 'migrated', contacts: plan.contactPuts.length, beaconRows: plan.beaconPuts.length, rebuilt: r.rebuilt, skipped: r.skipped, confirmedDropped: r.confirmedDropped };
  } catch (e) {
    if (e instanceof BeaconConfirmedLocked) return { outcome: 'locked' };
    try { if (opts.count !== false && (await indexMarkerUnchanged(owner, null))) await bumpIndexStallRow(owner, 'compare_failed'); } catch { /* storage gone: nothing to count */ }
    return { outcome: 'stalled', reason: 'compare_failed' };
  }
}

/** At unlock: every owner this session verifies. Counts only in the log. */
async function migrateIndexKeysOnUnlock(): Promise<void> {
  for (const owner of _unlockVerifiedOwners) {
    const r = await migrateIndexKeysForOwner(owner);
    if (r.outcome === 'stalled') console.info(`[index-v2] an owner stays on the shared index key this unlock (${r.reason})`);
  }
}

/** The send gate's and the trust read's default ports: one view per call, so the pair id and the latch read cannot straddle a migration. */
function latchReadPorts(ownerFingerprint: string): {
  pairIdFor: (durableId: string) => Promise<string>;
  kindOf: (pairId: string, source?: 'local' | 'remote') => Promise<unknown>;
  exactKindOf: (pairId: string, source: 'local' | 'remote') => Promise<unknown>;
} {
  const ports = createBeaconPorts(ownerFingerprint);
  return { pairIdFor: ports.pairIdFor, kindOf: (pairId, source) => ports.latch.kindOf(pairId, source), exactKindOf: (pairId, source) => ports.latch.exactKindOf(pairId, source) };
}


// ── The persisted replay store for the v2 gate (gate claims) ─────────────────────────────────────────────────────────────────────────────────────────────────
// The pure state machine is ../sync/gate-claim-store.ts; this is the glue to the app's IndexedDB, beside the beacon glue and for the same reason: the primitives it needs (the session
// key, openDB, the transaction helpers) are private to this file. DARK: nothing outside tests calls getGateClaimStore.
//  - Rows are `settings` rows { key: 'gc:<owner>:<tag>:<K>', value: <JSON of { iv, ciphertext, enc_version }> }: NO new object store, so NO database version bump. The salt is ONE sealed
//    row `gc_salt:<owner>`, outside every owner range. NEITHER is in OWNER_SEALED_SETTINGS or in any export, backup or vault: they are a cache of replay protection, not owner records.
//  - A row is sealed under the session key with the ROW KEY as the record id (AAD) and the owner as the AAD owner: a value moved to another key, or another owner's row, does not open.
//  - open() answers null (CORRUPT) ONLY for a row that does not parse, has the wrong shape, has invalid base64, or fails AES-GCM authentication (OperationError). A locked session or any
//    other failure THROWS: a fault, never corrupt, so nothing is deleted or reset on it.
//  - BUFFER OWNERSHIP: the module zeroes the salt buffers it holds. So load() returns a FRESH buffer on every call (fromBase64 allocates), create()/rotateIfEmpty()/replaceCorrupt() only
//    READ the buffers they are handed (toBase64 copies), and a row read from IndexedDB is a fresh structured clone that is never mutated.
//  - Lock = UNLOAD: onSessionLock drops every cached store (its salt is zeroed); the rows stay sealed on disk and the next getGateClaimStore reads them again.
const GATE_CLAIM_SALT_PREFIX = 'gc_salt:';
const gateClaimSaltKey = (owner: string): string => `${GATE_CLAIM_SALT_PREFIX}${owner}`;
/** The record id the claim salt is sealed under (it goes into the AES-GCM AAD). Exported ONLY so the e2e harness builds the salt's AAD from it: its barrier engages on exactly this decrypt (e2e/helpers/gate-claim-harness.ts, pinned by unit G31). Nothing in the app imports it. */
export const GATE_CLAIM_SALT_RECORD_ID = 'gate-claim-salt:v1';
const gateClaimRecordId = (rowKey: string): string => `gate-claim:${rowKey}`;

async function txCountPrefix(storeName: string, prefix: string): Promise<number> {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, 'readonly');
    const request = tx.objectStore(storeName).count(IDBKeyRange.bound(prefix, `${prefix}\uffff`));
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
    tx.oncomplete = () => db.close();
    tx.onabort = () => { db.close(); reject(tx.error ?? new Error('transaction aborted')); };
  });
}

/** ONE transaction: write `ops` only if NO row exists under `prefix` AND `expect` still holds. The decision is made in request callbacks (no awaited non-IndexedDB promise), like commitIfUnchanged. */
export function commitIfRangeEmpty(db: IDBDatabase, prefix: string, expect: Expect, ops: TxOp[], also: Expect[] = [], lost?: Expect[]): Promise<boolean> {
  return new Promise((resolve, reject) => {
    const carried = also.find(isEpochExpect)?.snap;
    if (carried) assertLive(carried); // a revoked snapshot is refused before a transaction opens; a raw range commit with no epoch in its compare set is not a sealed write
    const tx = rwTx(db, 'settings');
    const store = tx.objectStore('settings');
    let refused = false;
    let firstError: unknown = null;
    let waiting = 2 + also.length;
    const decide = () => {
      if (--waiting > 0) return;
      if (refused) { tx.abort(); return; } // nothing has been written; onabort resolves false
      // A lock can land inside this open transaction, after the early check and before the writes are issued here: a revoked snapshot's writes are never issued.
      if (carried) { try { assertLive(carried); } catch (e) { firstError = firstError ?? e; tx.abort(); return; } }
      for (const op of ops) {
        const req = 'delete' in op ? store.delete(op.delete) : store.put(op.value);
        req.onerror = () => { firstError = firstError ?? req.error; };
      }
    };
    const count = store.count(IDBKeyRange.bound(prefix, `${prefix}\uffff`));
    count.onsuccess = () => { if (count.result !== 0) refused = true; decide(); };
    count.onerror = () => { firstError = firstError ?? count.error; };
    const held = store.get(expect.key);
    held.onsuccess = () => { if (!sameStoredRow((held.result ?? null) as StoredRow, expect.expected)) refused = true; decide(); };
    held.onerror = () => { firstError = firstError ?? held.error; };
    for (const e of also) {
      const r = store.get(e.key); // extra compare rows (the device key epoch), decided in the same transaction as the rest
      r.onsuccess = () => { if (!sameStoredRow((r.result ?? null) as StoredRow, e.expected)) { refused = true; lost?.push(e); } decide(); };
      r.onerror = () => { firstError = firstError ?? r.error; };
    }
    tx.oncomplete = () => { db.close(); resolve(true); };
    tx.onabort = () => {
      db.close();
      if (refused && firstError === null) resolve(false);
      else reject(firstError ?? tx.error ?? new Error('transaction aborted'));
    };
    tx.onerror = () => { firstError = firstError ?? tx.error; };
  });
}

/** ONE transaction: delete every row under `prefix` and the one row `key`. */
async function txDeleteRangeAndKey(prefix: string, key: string, snap: SessionSnapshot): Promise<void> {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const state: GuardState = { moved: false };
    try {
      const tx = rwTx(db, 'settings');
      tx.oncomplete = () => { db.close(); resolve(); };
      tx.onabort = () => { db.close(); reject(state.moved ? new KeyEpochMoved() : state.thrown ?? tx.error ?? new Error('transaction aborted')); };
      guarded(tx, { snap }, state, () => {
        const store = tx.objectStore('settings');
        store.delete(IDBKeyRange.bound(prefix, `${prefix}\uffff`));
        store.delete(key);
      });
    } catch (e) { db.close(); reject(e); }
  });
}

/** The snapshot each sealed claim row was sealed under, keyed by the row object itself: the store seals a row in one call and hands it to add / cas in another, and this is what ties the two. */
const _claimRowSealedUnder = new WeakMap<object, SessionSnapshot>();

async function sealGateClaimRow(recordId: string, ownerFingerprint: string, rowKey: string, value: unknown, carried?: SessionSnapshot): Promise<{ key: string; value: string }> {
  if (!_sessionKey) throw new Error('Session locked — refusing to store a replay record unencrypted (fail-closed)');
  const snap = carried ?? sealSnapshot();
  const row = { key: rowKey, value: JSON.stringify(await encryptContactRecord(snap.key, recordId, ownerFingerprint, value)) };
  _claimRowSealedUnder.set(row, snap);
  return row;
}

/** The opened value, or null when the row is CORRUPT (see above). A locked session and every other failure THROW. */
async function openGateClaimRow(recordId: string, ownerFingerprint: string, raw: unknown): Promise<unknown | null> {
  const key = _sessionKey;
  if (!key) throw new Error('Session locked — the replay store cannot be read');
  const row = raw as { value?: unknown } | null;
  if (!row || typeof row.value !== 'string') return null;
  let payload: { iv?: unknown; ciphertext?: unknown; enc_version?: number } | null;
  try {
    payload = JSON.parse(row.value);
  } catch {
    return null;
  }
  if (!payload || typeof payload.iv !== 'string' || typeof payload.ciphertext !== 'string') return null;
  try {
    return await decryptContactRecord<unknown>(key, recordId, ownerFingerprint, { iv: payload.iv, ciphertext: payload.ciphertext, enc_version: payload.enc_version });
  } catch (e) {
    const name = (e as { name?: string } | null)?.name;
    if (name === 'OperationError' || name === 'InvalidCharacterError' || e instanceof SyntaxError) return null;
    throw e;
  }
}

/**
 * The claim rows. The claim's write is ONE transaction that also requires the SALT ROW to still be exactly the token the claim loaded (commitIfUnchanged compares the raw rows by full value, with the
 * decision made in request callbacks: no awaited WebCrypto inside, which would auto-commit it and split the check from the write). The SEALED value is computed by the store BEFORE it calls add or cas;
 * nothing here seals. Every seal draws a fresh IV, so a rotated or re-sealed salt row can never equal the old token (no ABA). When the write fails the salt row is re-read to say WHY: 'stale' (it
 * is no longer the token) or 'exists' / 'lost' (the claim row changed). The ONE write path without the salt expectation is cas called with NO token: settle's (a wrong prefix finds no row).
 */
function gateClaimRows(ownerFingerprint: string): ClaimRows {
  const saltKey = gateClaimSaltKey(ownerFingerprint);
  const saltIs = async (token: unknown): Promise<boolean> => sameStoredRow(((await txGet<Record<string, unknown>>('settings', saltKey)) ?? null) as StoredRow, token as StoredRow);
  return {
    async add(key, sealed, token) {
      const row = sealed as { key?: unknown } | null;
      if (!row || row.key !== key) throw new Error('replay row: the sealed value is not for this key');
      const sealedUnder = _claimRowSealedUnder.get(row); // none = this row was not sealed by this module's sealer: the commit refuses it as locked
      if (await sealedCommit(await openDB(), [{ store: 'settings', key: saltKey, expected: token as StoredRow }, { store: 'settings', key, expected: null }, ...(sealedUnder ? [epochExpectOf(sealedUnder)] : [])], [{ store: 'settings', value: row }])) return 'added';
      return (await saltIs(token)) ? 'exists' : 'stale';
    },
    async get(key) {
      return (await txGet<Record<string, unknown>>('settings', key)) ?? null;
    },
    async cas(key, expected, next, token) {
      const expects: Expect[] = [{ store: 'settings', key, expected: expected as StoredRow }];
      if (token !== undefined) expects.unshift({ store: 'settings', key: saltKey, expected: token as StoredRow }); // no token = settle's cas, the one write without the salt expectation
      const sealedUnder = next !== null && typeof next === 'object' ? _claimRowSealedUnder.get(next) : undefined; // none = not sealed by this module's sealer: refused as locked
      if (sealedUnder) expects.push(epochExpectOf(sealedUnder));
      if (await sealedCommit(await openDB(), expects, [{ store: 'settings', value: next }])) return 'ok';
      return token !== undefined && !(await saltIs(token)) ? 'stale' : 'lost';
    },
    async remove(key, expected) {
      const snap = sealSnapshot(); // a delete seals nothing: it is judged by the session it runs in
      return sealedCommit(await openDB(), [{ store: 'settings', key, expected: expected as StoredRow }, epochExpectOf(snap)], [{ store: 'settings', delete: key }]);
    },
    count: (prefix) => txCountPrefix('settings', prefix),
    keys: (prefix, limit) => txKeysWithPrefix('settings', prefix, limit),
    keysOutside: (range, keep, limit) => txKeysOutside('settings', range, keep, limit),
    async removeAllIfSalt(keys, token) {
      const ops = keys.map((key) => ({ store: 'settings' as const, delete: key }));
      const snap = sealSnapshot(); // a delete seals nothing: it is judged by the session it runs in
      return (await sealedCommit(await openDB(), [{ store: 'settings', key: saltKey, expected: token as StoredRow }, epochExpectOf(snap)], ops)) ? 'ok' : 'stale';
    },
  };
}

/** Exported ONLY so the salt port's buffer-ownership contract can be tested on the port itself (the module never reuses a port, so it cannot be seen from outside): nothing else calls it. */
export function gateClaimSalt(ownerFingerprint: string): ClaimSalt {
  const saltKey = gateClaimSaltKey(ownerFingerprint);
  let failing: StoredRow = null; // the raw row the LAST load() rejected: the compare token of replaceCorrupt
  const decode = async (row: unknown): Promise<Uint8Array | null> => {
    const v = (await openGateClaimRow(GATE_CLAIM_SALT_RECORD_ID, ownerFingerprint, row)) as { s?: unknown } | null;
    if (!v || typeof v.s !== 'string') return null;
    let bytes: Uint8Array;
    try {
      bytes = fromBase64(v.s); // a NEW buffer on every call
    } catch {
      return null;
    }
    return bytes.length === 32 ? bytes : null;
  };
  const sealSalt = (salt: Uint8Array, snap: SessionSnapshot) => sealGateClaimRow(GATE_CLAIM_SALT_RECORD_ID, ownerFingerprint, saltKey, { s: toBase64(salt) }, snap);
  return {
    async load() {
      const row = await txGet<Record<string, unknown>>('settings', saltKey);
      if (!row) return null;
      const bytes = await decode(row);
      if (bytes === null) {
        failing = row;
        throw new ClaimSaltCorrupt();
      }
      return { salt: bytes, token: row }; // the token is the sealed row exactly as read: the generation of this salt
    },
    async replaceCorrupt(fresh) {
      const token = failing;
      failing = null;
      if (!token) return false;
      const snap = sealSnapshot(); // ONE snapshot: the salt is sealed with it and its epoch is what the commit compares
      const sealed = await sealSalt(fresh, snap);
      return sealedCommit(await openDB(), [{ store: 'settings', key: saltKey, expected: token }, epochExpectOf(snap)], [{ store: 'settings', value: sealed }]);
    },
    async create(salt) {
      const snap = sealSnapshot();
      return (await txAdd('settings', await sealSalt(salt, snap), { snap })) === 'added';
    },
    async rotateIfEmpty(prefix, expected, next) {
      const held = await txGet<Record<string, unknown>>('settings', saltKey);
      if (!held) return false;
      const current = await decode(held);
      if (current === null || current.length !== expected.length || !current.every((b, i) => b === expected[i])) return false;
      const snap = sealSnapshot();
      const sealed = await sealSalt(next, snap);
      const lost: Expect[] = [];
      const won = await commitIfRangeEmpty(await openDB(), prefix, { store: 'settings', key: saltKey, expected: held }, [{ store: 'settings', value: sealed }], [epochExpectOf(snap)], lost);
      if (!won && lost.length > 0) throw new KeyEpochMoved();
      return won;
    },
    async purge(prefix) {
      await txDeleteRangeAndKey(prefix, saltKey, sealSnapshot());
    },
  };
}

/** The real ports, sealer and clock of one owner's store. Exported ONLY so a test can build a SECOND store over the same database (= a second tab); nothing else calls it, and getGateClaimStore is the one registered path. */
export function gateClaimDeps(ownerFingerprint: string, opts: { cap?: number } = {}): ClaimDeps {
  return {
    owner: ownerFingerprint,
    rows: gateClaimRows(ownerFingerprint),
    salt: gateClaimSalt(ownerFingerprint),
    seal: (value, rowKey) => sealGateClaimRow(gateClaimRecordId(rowKey), ownerFingerprint, rowKey, value),
    open: (raw, rowKey) => openGateClaimRow(gateClaimRecordId(rowKey), ownerFingerprint, raw),
    now: () => Date.now(),
    random: (n) => crypto.getRandomValues(new Uint8Array(n)),
    ...(opts.cap === undefined ? {} : { cap: opts.cap }),
  };
}

// The store AND the cap it was made with, together: the cap is one config per unlock, so a lock or a purge that drops the entry drops the cap with it (no second map to keep in step).
const _gateClaimStores = new Map<string, { store: GateClaimStore; cap: number }>();

/** The replay store of one owner for this unlock. DARK: nothing calls it yet. A non-canonical owner THROWS (it is never registered). `cap` is the store's row cap (default 100,000), ONE config per unlock: the FIRST call for an owner creates the store with it, a later call may repeat it (or leave it out) but a DIFFERENT cap THROWS rather than being silently ignored. */
export function getGateClaimStore(ownerFingerprint: string, opts: { cap?: number } = {}): GateClaimStore {
  const held = _gateClaimStores.get(ownerFingerprint);
  if (held) {
    if (opts.cap !== undefined && opts.cap !== held.cap) {
      throw new Error(`getGateClaimStore: this owner's store was made with cap ${held.cap}; a later call passed a different cap (${opts.cap}); the cap is one config per unlock`);
    }
    return held.store;
  }
  const store = createGateClaimStore(gateClaimDeps(ownerFingerprint, opts));
  _gateClaimStores.set(ownerFingerprint, { store, cap: opts.cap ?? CLAIM_CAP });
  return store;
}

/**
 * Delete this owner's claim rows and salt. Run it BEFORE the session is re-keyed: the OLD key must still open the salt, so nothing is orphaned and nothing is guessed. Replay protection
 * restarts afterwards; if the re-key then fails the key is unchanged and the next claim simply makes a fresh salt (harmless).
 */
export async function purgeGateClaims(ownerFingerprint: string): Promise<void> {
  try {
    await getGateClaimStore(ownerFingerprint).purge();
  } finally {
    _gateClaimStores.delete(ownerFingerprint); // also when the port failed: purge locks the store first, so a retry must get a FRESH one, not a store locked forever
  }
}

onSessionLock(() => {
  try {
    for (const held of _gateClaimStores.values()) {
      try {
        held.store.unload();
      } catch {
        // one store failing to unload must not leave the others loaded; it is already locked (unload sets that first)
      }
    }
  } finally {
    _gateClaimStores.clear();
  }
});

// ── The queue of fetched letters ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
// The pure half is ../sync/inbox-queue.ts; this is its IndexedDB, beside the replay store because the two share ONE commit. DARK: nothing outside tests calls getInboxQueue.
//  - `settings` rows { key, value: <JSON of { iv, ciphertext, enc_version }> }, as the replay store's: no new object store, so no database version bump. They are in no export, backup or vault.
//  - Sealed under the session key, with the kind and the number of the row as the record id and the owner beside it.
//  - Unlike a replay mark, a queue row may be the ONLY copy of a letter: once the mailbox was told to delete it, it is nowhere else. So the commit asks for the data to be on disk, and nothing here deletes
//    or resets a row that does not open. Whoever changes the session key (a new passphrase) must have the queue empty, or seal it again, first.

/** The pass book as the page check needs it: the passes AND the row they were read from, in one read. Hand `row` to append() with the letters that were checked against `passes`. Locked or unreadable THROWS. */
export async function passBookForPage(ownerFingerprint: string): Promise<{ passes: IssuedGatePass[]; row: unknown | null }> {
  requireUnlockedBook();
  const row = (await txGet<SealedRow>('settings', gatePassesSettingKey(ownerFingerprint))) ?? null;
  const held = await decodeSealed(row, ownerFingerprint, GATE_PASSES_RECORD_ID, parseGateBook);
  if (held.state === 'unreadable') throw new Error('the pass book is unreadable; refusing to treat it as empty');
  return { passes: held.state === 'ok' ? held.value.passes : [], row };
}

/** A full disk, by the name the browsers give it. */
const isDiskFull = (e: unknown): boolean => (e as { name?: string } | null)?.name === 'QuotaExceededError';

function inboxQueuePorts(ownerFingerprint: string): QueuePorts {
  const read = async (key: string, sealedAs: string): Promise<{ raw: unknown; value: unknown | null } | null> => {
    const raw = await txGet<Record<string, unknown>>('settings', key);
    return raw ? { raw, value: await openGateClaimRow(sealedAs, ownerFingerprint, raw) } : null;
  };
  return {
    owner: ownerFingerprint,
    readState: (key) => read(key, queueSealedAs('state', 0)),
    readRow: read,
    count: (prefix) => txCountPrefix('settings', prefix),
    seal: (key, sealedAs, value) => sealGateClaimRow(sealedAs, ownerFingerprint, key, value),
    async commit(c) {
      const rows = [...c.marks.map((m) => m.sealed), c.state.sealed, c.row.sealed] as object[];
      // Every row must be sealed in ONE session: the commit compares one epoch, so a row from an older session among them would go in unseen.
      const snap = _claimRowSealedUnder.get(rows[0]);
      if (!snap || rows.some((r) => _claimRowSealedUnder.get(r) !== snap)) throw new Error('Session locked — the page was not sealed in one session; nothing was written');
      const salt: Expect = { store: 'settings', key: gateClaimSaltKey(ownerFingerprint), expected: c.salt as StoredRow };
      const book: Expect = { store: 'settings', key: gatePassesSettingKey(ownerFingerprint), expected: c.book as StoredRow };
      const state: Expect = { store: 'settings', key: queueStateKey(ownerFingerprint), expected: c.state.was as StoredRow };
      const row: Expect = { store: 'settings', key: c.row.key, expected: null };
      const marks = c.marks.map((m): Expect => ({ store: 'settings', key: m.key, expected: m.expected as StoredRow }));
      const lost: Expect[] = [];
      try {
        if (await sealedCommit(await openDB(), [epochExpectOf(snap), salt, book, state, row, ...marks], rows.map((value) => ({ store: 'settings', value })), true, lost)) return 'ok';
      } catch (e) {
        if (isDiskFull(e)) return 'disk-full';
        throw e;
      }
      return lost.map((e) => (e === salt ? 'salt' : e === book ? 'book' : e === state ? 'state' : e === row ? 'row' : 'mark'));
    },
  };
}

/** The queue of one owner. It holds nothing in memory, so a lock has nothing to drop here; the marks go through the owner's one registered replay store. `claims` is a test seam (a second tab). DARK. */
export function getInboxQueue(ownerFingerprint: string, claims: Pick<GateClaimStore, 'takePage'> = { takePage: (a) => getGateClaimStore(ownerFingerprint).takePage(a) }): InboxQueue {
  return createInboxQueue(inboxQueuePorts(ownerFingerprint), claims);
}
