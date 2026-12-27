// src/lib/identity/owner-data.ts
// The in-memory copy of the owner's OWN contact data (method history, owner card, signal / site drafts), held only while the session is unlocked, loaded from the
// three owner-sealed rows in client-store, and the one-time move out of the plaintext localStorage keys they used to live in.
//
// The rules, each pinned by a test (owner-data.test.ts):
//  - Locked, or not loaded yet: every read is the empty value. Nothing is ever read from plaintext into memory except by the migration, which seals it first.
//  - M1 no save before load: a save for a row that is not loaded (for this owner, under this session) is REFUSED: nothing is written, and the held row is untouched.
//  - M2 the sealed row wins: when a sealed row and a plaintext key both exist, the sealed value is taken and the plaintext is only removed, never merged or written over it.
//  - M3 a load never lands after a lock or switch: every load and save carries the store's session stamp (openSessionStamp, the one counter for "is this still the same unlock"); a result whose stamp is stale is dropped,
//    and so is its plaintext removal (the next unlock retries).
//  - M4 unreadable is not absent: a row that cannot be opened stays 'unreadable': saves refused, nothing written over it, the plaintext kept. The same when there is no sealed
//    row yet and reading the plaintext FAILS (a failed read is not an empty value).
//  - M7 a save is one atomic update over the HELD row: the change is applied to what is stored now (rebased), or refused and reloaded when it cannot be (a whole-card
//    replace decided on an older card); never "write my copy".
//  - M8 remove by enumeration: the plaintext is found by walking localStorage for every key named exactly <prefix> + this owner's id, the id compared without case, colons or spaces
//    (never a prefix match on the id: a longer id is another owner). No sealed row yet: every spelling found is moved in (unioned where the row can union, e.g. history by
//    revision id; a row that cannot union two different values is not migrated at all and reads 'unreadable', so nothing is lost). Sealed row present: M2, every spelling removed.
//  - ONE OWNER FORM: every entry point turns the owner into its canonical form (ownerDataOwner: lower-case hex) first, so every spelling a caller passes reaches one
//    slot and one sealed row (two spellings would otherwise be two half-rows that cannot open as each other).
//  - M9 the owner's own sealed key record must open under this session (sessionMayWriteOwner) before anything is written or removed: no other record that opens is enough.
//  - Migration, per owner and per row, on the first load after unlock: sealed write (reported only once it is on disk), reread ok, THEN removeItem of every key collected for that row. A crash between leaves the
//    plaintext for one more unlock, never a loss. Other owners' keys are never touched.
//  - A save whose seal began before a lock, a switch or another unlock does NOT commit: the store revokes the snapshot it was sealed under, and the commit refuses it.

import {
  KeyEpochMoved,
  isSessionUnlocked,
  onSessionLock,
  openSessionStamp,
  ownerDataOwner,
  readOwnerDataRow,
  readOwnerDataRowJudged,
  sessionMayWriteOwner,
  setOwnerRowAside,
  updateOwnerDataRow,
  type OwnerDataRow,
  type OwnerRowWhy,
  type SealedRow,
  type SetAsideOutcome,
} from './client-store';
import { collectLegacy, joinLegacy, type OwnerRowRules } from './owner-data-legacy';
import { SET_ASIDE_RULES, type SetAsideRow } from './owner-data-rows';

export type OwnerRowState = 'not-loaded' | 'ok' | 'unreadable' | 'unverified';

/** Why a row is 'unreadable' (S113). The store's three reasons, and 'old-copy': an old plaintext copy is there that can't be read or joined, and it may be the only one left. */
export type OwnerRowCannot = OwnerRowWhy | 'old-copy';

/** How one row is stored, read and migrated. `parse` is the strict reader for a stored value (null = refuse). */
export interface OwnerRowSpec<T> extends OwnerRowRules<T> {
  row: OwnerDataRow;
}

type Stamp = object | null; // null = made while locked
type Slot = { state: OwnerRowState; value: unknown; stamp: Stamp; loading: boolean; queue: Promise<unknown>; pending: number; plain: string[]; why: OwnerRowCannot | null; judged: SealedRow | null };

const slots = new Map<string, Slot>();
const listeners = new Set<() => void>();
let version = 0;

/** Was this stamp made in the session that is open now? A stamp made while locked (null) is never current. */
const isCurrent = (s: Stamp): boolean => s !== null && s === openSessionStamp();
const slotKey = (owner: string, row: OwnerDataRow): string => `${row}\u0000${owner}`;
const clone = <T,>(v: T): T => (v === undefined ? v : (JSON.parse(JSON.stringify(v)) as T));
/** A value as it will read back from the store (stored as JSON, read with the strict reader), or null when the reader would refuse it: such a value is never written. */
const asStored = <T,>(spec: OwnerRowSpec<T>, v: T): T | null => {
  try { return spec.parse(JSON.parse(JSON.stringify(v))); } catch { return null; }
};

function notify(): void {
  version += 1;
  for (const fn of [...listeners]) {
    try { fn(); } catch { /* a listener must never break the store */ }
  }
}

// Lock and identity switch both fire the lock hooks: forget everything, and make every in-flight load or save stale.
onSessionLock(() => {
  // A removal that failed after the sealed copy was read back is tried once more here. Only for a row that is 'ok': any other state may have its only copy in the plaintext.
  for (const s of slots.values()) if (s.state === 'ok') removeLegacy(s.plain);
  slots.clear();
  notify();
});

/** For a re-render hook (useSyncExternalStore): subscribe, and a version that moves whenever any held row changes. */
export function subscribeOwnerData(fn: () => void): () => void {
  listeners.add(fn);
  return () => { listeners.delete(fn); };
}
export function ownerDataVersion(): number {
  return version;
}

/** The current slot for this owner and row, or null when there is none for THIS session (a stale one is dropped). */
function currentSlot(owner: string, row: OwnerDataRow): Slot | null {
  const k = slotKey(owner, row);
  const s = slots.get(k);
  if (!s) return null;
  if (!isCurrent(s.stamp)) {
    slots.delete(k);
    return null;
  }
  return s;
}

function removeLegacy(names: string[]): void {
  for (const name of names) {
    try {
      if (typeof localStorage !== 'undefined') localStorage.removeItem(name);
    } catch { /* the next load retries */ }
  }
}

/** Is this slot still the live one for its row, under the session it was made in? (Checked before every write and before any result lands.) */
function isLive(owner: string, row: OwnerDataRow, s: Slot): boolean {
  return slots.get(slotKey(owner, row)) === s && isCurrent(s.stamp);
}

function settle(owner: string, row: OwnerDataRow, s: Slot, state: OwnerRowState, value: unknown): boolean {
  if (!isLive(owner, row, s)) return false; // M3: a lock, switch or reload happened meanwhile; drop the result
  s.state = state;
  s.value = value;
  s.loading = false;
  notify();
  return true;
}

/**
 * Load one row for one owner (once per session; a second call while it runs or after it landed does nothing). Resolves when the row has settled or the load went stale.
 * Never throws.
 */
export async function loadOwnerRow<T>(spec: OwnerRowSpec<T>, ownerFingerprint: string): Promise<void> {
  const owner = ownerDataOwner(ownerFingerprint);
  if (!owner || !isSessionUnlocked()) return;
  const existing = currentSlot(owner, spec.row);
  if (existing && (existing.loading || existing.state !== 'not-loaded')) {
    if (existing.loading) await existing.queue.catch(() => undefined);
    return;
  }
  let done!: () => void;
  const running = new Promise<void>((r) => { done = r; });
  const slot: Slot = { state: 'not-loaded', value: null, stamp: openSessionStamp(), loading: true, queue: running, pending: 0, plain: [], why: null, judged: null };
  slots.set(slotKey(owner, spec.row), slot);
  try {
    await runLoad(spec, owner, slot);
  } catch {
    slot.why = 'read-failed';
    settle(owner, spec.row, slot, 'unreadable', null);
  } finally {
    done();
  }
}

/** May a new record start while these old plaintext copies are there: none at all, or every one readable and joinable into one value? */
function oldCopiesUsable<T>(spec: OwnerRowSpec<T>, owner: string): boolean {
  const old = collectLegacy(spec, owner);
  return old.allRead && old.values.length === old.names.length && (old.values.length === 0 || joinLegacy(spec, old.values) !== null);
}

async function runLoad<T>(spec: OwnerRowSpec<T>, owner: string, slot: Slot): Promise<void> {
  const row = spec.row;
  const live = (): boolean => isLive(owner, row, slot);
  // M9: nothing is read into memory, written or removed for an owner this session cannot prove it opens.
  if (!(await sessionMayWriteOwner(owner))) {
    settle(owner, row, slot, 'unverified', null);
    return;
  }
  if (!live()) return;
  const first = await readOwnerDataRowJudged<T>(owner, row, spec.parse);
  let held = first.held;
  if (!live()) return;
  if (held.state === 'unreadable') {
    slot.why = first.why === 'wont-open' && !oldCopiesUsable(spec, owner) ? 'old-copy' : first.why;
    slot.judged = first.judged;
    settle(owner, row, slot, 'unreadable', null); // M4: no write, plaintext kept
    return;
  }
  const found = collectLegacy(spec, owner);
  slot.plain = found.names;
  if (held.state === 'absent') {
    if (!found.allRead) {
      slot.why = 'old-copy';
      settle(owner, row, slot, 'unreadable', null); // M4: an old copy may be there and could not be read: nothing written, nothing removed, the next unlock tries again
      return;
    }
    if (found.values.length === 0) {
      // nothing readable stored anywhere: an empty row, written on the first save (a refused plaintext value goes with it: the old reader showed nothing for it either)
      if (settle(owner, row, slot, 'ok', spec.empty())) removeLegacy(found.names);
      return;
    }
    const legacy = joinLegacy(spec, found.values);
    if (legacy === null) {
      slot.why = 'old-copy';
      settle(owner, row, slot, 'unreadable', null); // M8: two different copies this row cannot join; nothing written, nothing removed
      return;
    }
    // Migrate: one atomic write decided on the held row. Another tab that migrated first wins (its row is no longer absent: nothing is written here).
    // On disk before it counts: the plaintext it replaces lies in another store and is removed right after.
    await updateOwnerDataRow<T>(owner, row, spec.parse, live, true)((h) => (h.state === 'absent' ? { write: legacy, result: null } : { result: null }));
    if (!live()) return;
    held = await readOwnerDataRow<T>(owner, row, spec.parse); // reread: the plaintext goes only once the sealed copy opens
    if (!live()) return;
    if (held.state !== 'ok') {
      settle(owner, row, slot, 'unreadable', null);
      return;
    }
  }
  // M2: the sealed value is the value; the plaintext (every spelling collected above) is only removed.
  if (settle(owner, row, slot, 'ok', held.value)) removeLegacy(found.names);
}

/** The row as held now: its state, and its value (a copy; the empty value unless ok). Starts the load when the session is unlocked and the row is not loaded. */
export function readOwnerRow<T>(spec: OwnerRowSpec<T>, ownerFingerprint: string): { state: OwnerRowState; value: T } {
  const owner = ownerDataOwner(ownerFingerprint);
  if (!owner) return { state: 'not-loaded', value: spec.empty() };
  const s = currentSlot(owner, spec.row);
  if (!s) {
    if (isSessionUnlocked()) void loadOwnerRow(spec, owner);
    return { state: 'not-loaded', value: spec.empty() };
  }
  if (s.state !== 'ok') return { state: s.state, value: spec.empty() };
  return { state: 'ok', value: clone(s.value as T) };
}

/**
 * How a background write ended. 'changed-elsewhere' is ONLY the M7 refusal: the change could not be applied to the stored row, which is newer than the copy it was decided on.
 * 'not-written' is everything else (a lock, another unlock, a row that can't be opened, a failed write) and names no cause.
 */
export type OwnerWrite = 'written' | 'changed-elsewhere' | 'not-written';

/**
 * What a save did: accepted (the change is applied here at once and sealed in the background) or refused (nothing applied or written; `state` says why, and `stale` that the
 * change could not be applied to the copy held here).
 */
export type OwnerSave<T> = { accepted: true; value: T; written: Promise<OwnerWrite> } | { accepted: false; state: OwnerRowState; stale: boolean; value: T };

/**
 * Save one change. `apply` takes a held value and returns the changed value, or null when the change cannot be applied to it (a whole-card replace decided on an older card).
 * It runs twice: on the copy held here (applied at once), then on the row as stored (one atomic update: M7). `written` resolves 'written' when the sealed row holds the change.
 * A refused or failed background write reloads the row from the sealed copy, so this copy never keeps a change the stored row does not have.
 */
export function saveOwnerRow<T>(spec: OwnerRowSpec<T>, ownerFingerprint: string, apply: (held: T) => T | null): OwnerSave<T> {
  const owner = ownerDataOwner(ownerFingerprint);
  const s = owner ? currentSlot(owner, spec.row) : null;
  if (!s || s.state !== 'ok' || s.loading) {
    if (owner && !s && isSessionUnlocked()) void loadOwnerRow(spec, owner);
    return { accepted: false, state: s ? s.state : 'not-loaded', stale: false, value: spec.empty() }; // M1
  }
  const applied = apply(clone(s.value as T));
  const next = applied === null ? null : asStored(spec, applied);
  if (next === null) return { accepted: false, state: 'ok', stale: applied === null, value: clone(s.value as T) };
  const slot = s;
  slot.value = clone(next);
  slot.pending += 1;
  notify();
  const written = slot.queue.catch(() => undefined).then(() => writeChange(spec, owner, slot, apply));
  slot.queue = written;
  return { accepted: true, value: clone(next), written };
}

/**
 * Resolves once every save queued so far for this owner's row has been tried: true only when the last one COMMITTED (the sealed row holds it). False when it was refused or
 * failed, when nothing was saved, or when the row is not open. For copy that may say "saved and locked" only after the sealed write commits. Never throws.
 */
export async function whenOwnerRowWritten<T>(spec: OwnerRowSpec<T>, ownerFingerprint: string): Promise<boolean> {
  const owner = ownerDataOwner(ownerFingerprint);
  const s = owner ? currentSlot(owner, spec.row) : null;
  if (!s || s.state !== 'ok') return false;
  const last = await s.queue.catch(() => undefined);
  return last === 'written';
}

async function writeChange<T>(spec: OwnerRowSpec<T>, owner: string, slot: Slot, apply: (held: T) => T | null): Promise<OwnerWrite> {
  const live = (): boolean => isLive(owner, spec.row, slot);
  try {
    // M1 per epoch: a save queued under one session (or before a reload) never writes after a lock, switch or reload. `live` is checked again right before the seal.
    if (!live()) return 'not-written';
    let committed: T | null = null;
    let stale = false; // set by the LAST decision: a lost comparison decides again on the newer row
    try {
      committed = await updateOwnerDataRow<T>(owner, spec.row, spec.parse, live)((held) => {
        stale = false;
        if (held.state === 'unreadable') return { result: null }; // M4: never written over
        const applied = apply(clone(held.state === 'ok' ? held.value : spec.empty()));
        stale = applied === null;
        const changed = applied === null ? null : asStored(spec, applied);
        return changed === null ? { result: null } : { write: changed, result: changed };
      });
    } catch {
      committed = null;
      stale = false;
    }
    if (!live()) return committed !== null ? 'written' : 'not-written'; // a lock or switch after the commit: the row holds it; nothing lands here
    if (committed !== null) {
      // The stored row (with any other tab's changes) becomes the copy, unless a later save is still queued here: it was applied on top and lands in turn.
      if (slot.pending === 1) {
        slot.value = clone(committed);
        notify();
      }
      return 'written';
    }
    // Refused or failed: reload from the sealed copy, so this copy never shows a change the stored row does not hold. A new slot: saves queued behind this one abort.
    slots.delete(slotKey(owner, spec.row));
    notify();
    void loadOwnerRow(spec, owner);
    return stale ? 'changed-elsewhere' : 'not-written';
  } finally {
    slot.pending -= 1;
  }
}

/** Why this row can't be used, or null: not loaded, open, or not proven to be this owner's. */
export function ownerRowCannot<T>(spec: OwnerRowSpec<T>, ownerFingerprint: string): OwnerRowCannot | null {
  const owner = ownerDataOwner(ownerFingerprint);
  const s = owner ? currentSlot(owner, spec.row) : null;
  return s && s.state === 'unreadable' ? s.why : null;
}

/** Is the way out offered for this row? Only for a row on the short list whose record was read and doesn't open: never while locked, after a failed read, or beside an unusable old copy. */
export function mayStartOver<T>(spec: OwnerRowSpec<T>, ownerFingerprint: string): boolean {
  return ownerRowCannot(spec, ownerFingerprint) === 'wont-open' && Object.prototype.hasOwnProperty.call(SET_ASIDE_RULES, spec.row);
}

/**
 * The owner's tap: set the record that won't open aside and start a new one. 'keys-changed': another tab changed this device's keys, so only a reload helps, never another tap.
 * 'not-written': a lock or a failed write. Whatever happened, the row is read again from the store, so the screen shows what is stored and not what was hoped for.
 */
export async function startOwnerRowOver<T>(spec: OwnerRowSpec<T>, ownerFingerprint: string): Promise<SetAsideOutcome | 'keys-changed' | 'not-written'> {
  const owner = ownerDataOwner(ownerFingerprint);
  const s = owner ? currentSlot(owner, spec.row) : null;
  if (!s || !s.judged || !mayStartOver(spec, owner)) return 'refused';
  let outcome: SetAsideOutcome | 'keys-changed' | 'not-written';
  try {
    outcome = await setOwnerRowAside(owner, spec.row as SetAsideRow, s.judged);
  } catch (e) {
    outcome = e instanceof KeyEpochMoved ? 'keys-changed' : 'not-written';
  }
  if (isLive(owner, spec.row, s)) {
    slots.delete(slotKey(owner, spec.row));
    notify();
    await loadOwnerRow(spec, owner);
  }
  return outcome;
}

/** Tests only: forget every held row (the module state between test cases). */
export function __resetOwnerDataForTests(): void {
  slots.clear();
  listeners.clear();
  version = 0;
}
