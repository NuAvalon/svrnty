// src/lib/trust/beacon-contact-key.ts — #822 (a) S2a: what to do with the beacon key a contact's signed card carries (pure; storage and screens are the callers').
//
// classifyImportedCard has already done the checking: d.beaconKey is non-null ONLY under a valid signature, for a key that passes checkBeaconPublicKey and the
// generation rules, and d.beaconKeyDropped says why a present key was dropped. This module decides what the caller does with that, in ONE place, so the two
// intake paths (the paste/QR import and the Grow-link ceremony) cannot drift.
//
// Rules:
//  - Stored for EVERY contact the card is valid for, whatever their trust level (a stored key enables nothing by itself).
//  - A held key is NEVER replaced here, and a verdict never carries it in `fields`. A valid card with a higher generation is 'replace': the caller must go
//    through replaceHeldBeaconKey (beacon-key-replace.ts), which first plans and queues the withdraw of the rows deposited under the old key while the old key
//    can still name them and only then writes the new one. The new key travels in `replace`, and `fields` stays EMPTY, so no generic write (the back-fill
//    both screens do with `fields`) can ever put it on the contact without that release-first step.
//  - The same generation with a different key is 'loud': nothing changes, and the caller shows ONE fixed sentence that carries no key and no generation.
//  - A contact whose record holds a beacon key but a missing or garbled generation (a mangled restored record) STILL holds that key: it is kept, counted as
//    'held-malformed', and never written over.
//  - The key is stored WITH its signer: the id of the identity whose signed card it came from (the classifier derives it from the verifying keys). Key, generation and signer are
//    written together or not at all, and only when the signer is exactly the id the contact row's OWN keys hash to (`rowId`, derived by the caller with rowDerivedId; this module
//    never derives). A valid card from ANOTHER identity never puts a key on this row, and a higher generation signed by another identity is refused loud, never a replace.
//  - A key for a contact that holds none (an existing row) is a 'backfill' verdict with `fields` EMPTY and the key, generation and signer apart in `keyBackfill`: the write is a compare-and-set that
//    re-checks the fresh row (no key yet, the same keys the id was derived from). `fields` is written ONLY for an 'add' (a contact not stored yet).
//  - A row whose own keys bind to no id (stored without its post-quantum keys) gets no key this time ('signer-unbound', not a conflict); the rest of the card applies as before.
//  - A held key with NO signer (stored before signers existed) gets its signer from a valid card at the SAME key and generation, signed by the row's own id: its own verdict
//    (`backfill-signer`), with `fields` EMPTY, applied only through a compare-and-set that re-checks the row (beacon-key-intake-real.ts). A row that already has a signer is never
//    written by a keep, even with the same value.
//  - If this device's OWN beacon key cannot be read, the card's key is dropped (the reflection check cannot run): the contact is still added, and a later
//    re-share fills the key in. No "pending, unchecked" key is ever stored.
import type { BeaconKeyRead } from '../identity/client-store';
import type { BeaconKeyRecord } from '../identity/beacon-key-record';
import { sameRowKeys, type RowKeys } from './beacon-row-id';
import type { HeldKey } from './beacon-key-replace';

export interface HeldBeaconKey { beacon_public_key?: string; beacon_key_generation?: number; beacon_key_signer?: unknown }
export interface CardBeacon {
  beaconKey: { publicKey: string; keyGeneration: number } | null;
  beaconKeyDropped?: string;
  /** the full id the verifying card's keys hash to (classifyImportedCard): present exactly when beaconKey is */
  beaconKeySigner?: string | null;
}

export type BeaconIntakeVerdict = 'add' | 'backfill' | 'backfill-signer' | 'keep' | 'replace' | 'loud' | 'none';
export interface BeaconIntake {
  verdict: BeaconIntakeVerdict;
  /** the fields to write on the contact: non-empty ONLY for 'add' and 'backfill' (never for 'replace') */
  fields: { beacon_public_key?: string; beacon_key_generation?: number; beacon_key_signer?: string };
  /** the newer key a 'replace' is to move the contact to: present ONLY for 'replace', and applied ONLY by replaceHeldBeaconKey */
  replace?: { publicKey: string; keyGeneration: number; signer: string };
  /** the signer to add to the key a contact ALREADY holds (same key, same generation): present ONLY for 'backfill-signer', and applied ONLY by the compare-and-set that re-checks the row */
  signerBackfill?: { publicKey: string; keyGeneration: number; signer: string };
  /** the key to put on a contact that holds NONE (an existing row): present ONLY for 'backfill', with `fields` EMPTY; applied ONLY by the compare-and-set that re-checks the row (keyBackfillPatch), never by a generic update */
  keyBackfill?: { publicKey: string; keyGeneration: number; signer: string };
  /** a fixed word counting why a present key was not stored, or undefined */
  counted?: string;
}

const NONE: BeaconIntake = { verdict: 'none', fields: {} };

/** What the classifier needs about this device's own key: the key to refuse to reflect, or "unreadable". */
export type OwnBeacon = { state: 'readable'; publicKey: string | undefined } | { state: 'unreadable' };

/** Reads this device's own beacon public key with the STRICT reader (never mints). 'none' = no key was ever held, so there is nothing a card could reflect. */
export async function ownBeaconFrom(
  read: () => Promise<BeaconKeyRead>,
  publicKeyOf: (rec: BeaconKeyRecord) => Promise<string>,
): Promise<OwnBeacon> {
  let r: BeaconKeyRead;
  try { r = await read(); } catch { return { state: 'unreadable' }; }
  if (r.state === 'none') return { state: 'readable', publicKey: undefined };
  if (r.state !== 'held') return { state: 'unreadable' };
  try { return { state: 'readable', publicKey: await publicKeyOf(r.record) }; } catch { return { state: 'unreadable' }; }
}

/** The held key as the classifier's knownBeacon option, or undefined: both fields must be well-formed (a generation is a real integer). */
export function knownBeaconOf(existing: HeldBeaconKey | undefined): { publicKey: string; keyGeneration: number } | undefined {
  if (!existing || typeof existing.beacon_public_key !== 'string') return undefined;
  const g = existing.beacon_key_generation;
  if (typeof g !== 'number' || !Number.isSafeInteger(g)) return undefined;
  return { publicKey: existing.beacon_public_key, keyGeneration: g };
}

/** A durable id: exactly 64 lowercase hex. Anything else is a spelling, not an id. */
const DURABLE_ID = /^[0-9a-f]{64}$/;

/** The card's signer when it IS the row's own id (both a durable id, byte-equal), else null: no normalising, a spelling is never an id. */
function signerForRow(card: CardBeacon, rowId: string | null): string | null {
  const s = card.beaconKeySigner;
  return typeof s === 'string' && typeof rowId === 'string' && DURABLE_ID.test(s) && s === rowId ? s : null;
}

/** `rowId` = the full id the contact row's OWN stored keys hash to (rowDerivedId), or null when they bind to none. For a contact not yet stored it is the id of the keys about to be stored. */
export function decideBeaconIntake(existing: HeldBeaconKey | undefined, card: CardBeacon, own: OwnBeacon, rowId: string | null): BeaconIntake {
  if (own.state === 'unreadable') return card.beaconKey || card.beaconKeyDropped ? { verdict: 'none', fields: {}, counted: 'own-key-unreadable' } : NONE;
  const held = knownBeaconOf(existing);
  // a key is present but the record is not well-formed: it is still HELD. Treating it as 'none held' would let a valid card overwrite it.
  if (existing && existing.beacon_public_key !== undefined && existing.beacon_public_key !== null && !held) {
    return card.beaconKey || card.beaconKeyDropped ? { verdict: 'keep', fields: {}, counted: 'held-malformed' } : NONE;
  }
  const k = card.beaconKey;
  if (!k) {
    if (card.beaconKeyDropped === 'conflict') return { verdict: 'loud', fields: {}, counted: 'conflict' };
    if (card.beaconKeyDropped) return { verdict: held ? 'keep' : 'none', fields: {}, counted: card.beaconKeyDropped };
    return NONE; // the card carried no beacon key
  }
  // From here a key would be written or moved: only for the identity this row IS. Another identity's valid card (or a row whose keys bind to no id) stores nothing.
  const signer = signerForRow(card, rowId);
  // A row whose own keys bind to NO id (a contact stored without its post-quantum keys) is not a conflict: no key is stored this time, counted, and the rest of the card applies exactly as before.
  // The key can land in a LATER exchange, once the row holds its keys and its id derives.
  const bound = typeof rowId === 'string' && DURABLE_ID.test(rowId);
  if (!held) {
    if (!bound) return { verdict: 'none', fields: {}, counted: 'signer-unbound' };
    if (!signer) return existing ? { verdict: 'loud', fields: {}, counted: 'signer-mismatch' } : { verdict: 'none', fields: {}, counted: 'signer-mismatch' }; // an existing row: nothing from this card applies
    if (existing) return { verdict: 'backfill', fields: {}, keyBackfill: { publicKey: k.publicKey, keyGeneration: k.keyGeneration, signer } };
    return { verdict: 'add', fields: { beacon_public_key: k.publicKey, beacon_key_generation: k.keyGeneration, beacon_key_signer: signer } };
  }
  if (k.keyGeneration > held.keyGeneration) {
    if (!bound) return { verdict: 'keep', fields: {}, counted: 'signer-unbound' };
    if (!signer) return { verdict: 'loud', fields: {}, counted: 'signer-mismatch' }; // a rotation signed by someone else is not designed: refused, never a replace
    return { verdict: 'replace', fields: {}, replace: { publicKey: k.publicKey, keyGeneration: k.keyGeneration, signer } };
  }
  if (k.keyGeneration === held.keyGeneration && k.publicKey === held.publicKey) {
    if (existing && existing.beacon_key_signer !== undefined) return { verdict: 'keep', fields: {} }; // a signer is already there (any spelling): never written by a keep
    if (!bound) return { verdict: 'keep', fields: {}, counted: 'signer-unbound' };
    if (!signer) return { verdict: 'loud', fields: {}, counted: 'signer-mismatch' }; // a card signed by someone else at our key: nothing from it applies
    return { verdict: 'backfill-signer', fields: {}, signerBackfill: { publicKey: held.publicKey, keyGeneration: held.keyGeneration, signer } };
  }
  // the classifier drops these two before they get here; refuse them anyway so a classifier change cannot turn them into a write
  if (k.keyGeneration === held.keyGeneration) return { verdict: 'loud', fields: {}, counted: 'conflict' };
  return { verdict: 'keep', fields: {}, counted: 'rollback' };
}

// ---------- the two compare-and-set decisions (run by updateContactIf on the FRESH row, once per attempt) ----------
// Each write is bound to the row keys the id was derived from (sameRowKeys): the id and the row it is checked against are then one read, and a row whose keys changed between the
// read and the write is refused. A decision returns the patch, or null for "do not write".
type Held = HeldBeaconKey & RowKeys;

/** The patch of a key replacement: key, generation and signer TOGETHER, only while the fresh row still holds the old key, generation and signer and the bound keys. */
export function keyReplacePatch(
  cur: Held,
  expected: HeldKey,
  next: HeldKey,
): { beacon_public_key: string; beacon_key_generation: number; beacon_key_signer: string } | null {
  if (typeof next.signer !== 'string' || !DURABLE_ID.test(next.signer)) return null;
  if (!sameRowKeys(cur, next.rowKeys)) return null;
  if (cur.beacon_public_key !== expected.publicKey || cur.beacon_key_generation !== expected.generation || cur.beacon_key_signer !== expected.signer) return null;
  return { beacon_public_key: next.publicKey, beacon_key_generation: next.generation, beacon_key_signer: next.signer };
}

/** The patch of a signer backfill: the signer ALONE, only while the fresh row still holds that key at that generation, has NO signer, and has the bound keys. */
export function signerBackfillPatch(
  cur: Held,
  target: { publicKey: string; keyGeneration: number; signer: string; rowKeys?: RowKeys },
): { beacon_key_signer: string } | null {
  if (typeof target.signer !== 'string' || !DURABLE_ID.test(target.signer)) return null;
  if (!sameRowKeys(cur, target.rowKeys)) return null;
  if (cur.beacon_public_key !== target.publicKey || cur.beacon_key_generation !== target.keyGeneration || cur.beacon_key_signer !== undefined) return null;
  return { beacon_key_signer: target.signer };
}

/** The patch of a key backfill onto an existing row: key, generation and signer TOGETHER, only while the fresh row still holds NO key, no generation and no signer, and has the bound keys. */
export function keyBackfillPatch(
  cur: Held,
  target: { publicKey: string; keyGeneration: number; signer: string; rowKeys?: RowKeys },
): { beacon_public_key: string; beacon_key_generation: number; beacon_key_signer: string } | null {
  if (typeof target.signer !== 'string' || !DURABLE_ID.test(target.signer)) return null;
  if (!sameRowKeys(cur, target.rowKeys)) return null;
  if (cur.beacon_public_key !== undefined || cur.beacon_key_generation !== undefined || cur.beacon_key_signer !== undefined) return null;
  return { beacon_public_key: target.publicKey, beacon_key_generation: target.keyGeneration, beacon_key_signer: target.signer };
}

/** Which line the Contacts import shows after a non-replace update. A key backfill that was REFUSED (raced, or the row's keys moved) stored nothing: if no generic write (post-quantum, mailbox, pin)
 *  ran either, the contact is unchanged and the line says so; otherwise something WAS stored and the update line is true. */
export function updateLineAfterBackfill(keyBackfillRefused: boolean, genericWriteRan: boolean): 'updated' | 'already-have' {
  return keyBackfillRefused && !genericWriteRan ? 'already-have' : 'updated';
}
