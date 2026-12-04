// src/lib/identity/owner-data.ts
// #1081: the in-memory copy of the owner's OWN contact data (method history, owner card, signal / site drafts), held only while the session is unlocked, loaded from the
// three owner-sealed rows in client-store, and the one-time move out of the plaintext localStorage keys they used to live in.
//
// The rules, each pinned by a test (owner-data.test.ts):
//  - Locked, or not loaded yet: every read is the empty value. Nothing is ever read from plaintext into memory except by the migration, which seals it first.
//  - M1 no save before load: a save for a row that is not loaded (for this owner, under this session) is REFUSED: nothing is written, and the held row is untouched.
//  - M2 the sealed row wins: when a sealed row and a plaintext key both exist, the sealed value is taken and the plaintext is only removed, never merged or written over it.
//  - M3 a load never lands after a lock or switch: every load and save carries a stamp (the lock epoch and the session generation); a result whose stamp is stale is dropped,
//    and so is its plaintext removal (the next unlock retries).
//  - M4 unreadable is not absent: a row that cannot be opened stays 'unreadable': saves refused, nothing written over it, the plaintext kept.
//  - M7 a save is one atomic update over the HELD row: the change is applied to what is stored now (rebased), or refused and reloaded when it cannot be (a whole-card
//    replace decided on an older card); never "write my copy".
//  - M8 remove by enumeration: the plaintext is found by walking localStorage for every key named exactly <prefix> + this owner's id, the id compared case-insensitively
//    (never a prefix match on the id: a longer id is another owner). No sealed row yet: every spelling found is moved in (unioned where the row can union, e.g. history by
//    revision id; a row that cannot union two different values is not migrated at all and reads 'unreadable', so nothing is lost). Sealed row present: M2, every spelling removed.
//  - ONE OWNER FORM: every entry point turns the owner into its canonical form (ownerDataOwner: lower-case hex) first, so every spelling a caller passes reaches one
//    slot and one sealed row (two spellings would otherwise be two half-rows that cannot open as each other).
//  - M9 the session must prove it opens this owner (sessionMayWriteOwner) before anything is written or removed: a key that cannot open the owner's records never seals their data.
//  - Migration, per owner and per row, on the first load after unlock: sealed write, reread ok, THEN removeItem of every key collected for that row. A crash between leaves the
//    plaintext for one more unlock, never a loss. Other owners' keys are never touched.
// BOUND: a save whose seal began before a lock or switch can still commit; it carries this owner's data, sealed under the key this owner was loaded with, into this owner's row.

import {
  isSessionUnlocked,
  onSessionLock,
  ownerDataOwner,
  readOwnerDataRow,
  sessionGeneration,
  sessionMayWriteOwner,
  updateOwnerDataRow,
  type OwnerDataRow,
} from './client-store';

export type OwnerRowState = 'not-loaded' | 'ok' | 'unreadable' | 'unverified';

/** How one row is stored, read and migrated. `parse` is the strict reader for a stored value (null = refuse). */
export interface OwnerRowSpec<T> {
  row: OwnerDataRow;
  empty: () => T;
  parse: (x: unknown) => T | null;
  /** The plaintext localStorage keys this row used to live in: exactly this prefix, then the owner's id in that store's own form (compared case-insensitively). */
  legacyPrefix: string;
  legacyId: (ownerFingerprint: string) => string;
  /** Join two or more plaintext copies of the row (spellings of the same owner) into one value, losing nothing. Absent: the row cannot be joined (see M8). */
  union?: (values: T[]) => T;
}

type Slot = { state: OwnerRowState; value: unknown; stamp: string; loading: boolean; queue: Promise<unknown>; pending: number };

let lockEpoch = 0;
const slots = new Map<string, Slot>();
const listeners = new Set<() => void>();
let version = 0;

const stampNow = (): string => `${lockEpoch}:${sessionGeneration()}`;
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
  lockEpoch += 1;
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
  if (s.stamp !== stampNow()) {
    slots.delete(k);
    return null;
  }
  return s;
}

/**
 * M8: every plaintext key of this row for this owner, found by walking localStorage once (names collected first, nothing removed while walking), and the values that parse.
 * A key matches only when its name is exactly the prefix followed by the owner's id, compared case-insensitively. A value the reader refuses is collected (and removed with
 * the rest once the sealed row holds the data) but never moved in: the old readers showed nothing for it either.
 */
function collectLegacy<T>(spec: OwnerRowSpec<T>, owner: string): { names: string[]; values: T[] } {
  const names: string[] = [];
  const values: T[] = [];
  try {
    if (typeof localStorage === 'undefined') return { names, values };
    const id = spec.legacyId(owner).toLowerCase();
    if (!id) return { names, values };
    for (let i = 0; i < localStorage.length; i += 1) {
      const name = localStorage.key(i);
      if (name !== null && name.startsWith(spec.legacyPrefix) && name.slice(spec.legacyPrefix.length).toLowerCase() === id) names.push(name);
    }
    for (const name of names) {
      try {
        const raw = localStorage.getItem(name);
        const v = raw ? spec.parse(JSON.parse(raw)) : null;
        if (v !== null) values.push(v);
      } catch { /* refused: not moved in */ }
    }
  } catch { /* storage unavailable: nothing found */ }
  return { names, values };
}

/** The one value to move in, or null when the copies differ and the row cannot join them (then nothing is migrated: the plaintext stays, no loss). */
function joinLegacy<T>(spec: OwnerRowSpec<T>, values: T[]): T | null {
  if (values.length === 1) return values[0];
  if (spec.union) return spec.union(values);
  const first = JSON.stringify(values[0]);
  return values.every((v) => JSON.stringify(v) === first) ? values[0] : null;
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
  return slots.get(slotKey(owner, row)) === s && stampNow() === s.stamp;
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
  const slot: Slot = { state: 'not-loaded', value: null, stamp: stampNow(), loading: true, queue: running, pending: 0 };
  slots.set(slotKey(owner, spec.row), slot);
  try {
    await runLoad(spec, owner, slot);
  } catch {
    settle(owner, spec.row, slot, 'unreadable', null);
  } finally {
    done();
  }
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
  let held = await readOwnerDataRow<T>(owner, row, spec.parse);
  if (!live()) return;
  if (held.state === 'unreadable') {
    settle(owner, row, slot, 'unreadable', null); // M4: no write, plaintext kept
    return;
  }
  const found = collectLegacy(spec, owner);
  if (held.state === 'absent') {
    if (found.values.length === 0) {
      // nothing readable stored anywhere: an empty row, written on the first save (a refused plaintext value goes with it: the old reader showed nothing for it either)
      if (settle(owner, row, slot, 'ok', spec.empty())) removeLegacy(found.names);
      return;
    }
    const legacy = joinLegacy(spec, found.values);
    if (legacy === null) {
      settle(owner, row, slot, 'unreadable', null); // M8: two different copies this row cannot join; nothing written, nothing removed
      return;
    }
    // Migrate: one atomic write decided on the held row. Another tab that migrated first wins (its row is no longer absent: nothing is written here).
    await updateOwnerDataRow<T>(owner, row, spec.parse, live)((h) => (h.state === 'absent' ? { write: legacy, result: null } : { result: null }));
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

/** What a save did: accepted (the change is applied here at once and sealed in the background) or refused (nothing applied or written; `state` says why). */
export type OwnerSave<T> = { accepted: true; value: T; written: Promise<boolean> } | { accepted: false; state: OwnerRowState; value: T };

/**
 * Save one change. `apply` takes a held value and returns the changed value, or null when the change cannot be applied to it (a whole-card replace decided on an older card).
 * It runs twice: on the copy held here (applied at once), then on the row as stored (one atomic update: M7). `written` resolves true when the sealed row holds the change.
 * A refused or failed background write reloads the row from the sealed copy, so this copy never keeps a change the stored row does not have.
 */
export function saveOwnerRow<T>(spec: OwnerRowSpec<T>, ownerFingerprint: string, apply: (held: T) => T | null): OwnerSave<T> {
  const owner = ownerDataOwner(ownerFingerprint);
  const s = owner ? currentSlot(owner, spec.row) : null;
  if (!s || s.state !== 'ok' || s.loading) {
    if (owner && !s && isSessionUnlocked()) void loadOwnerRow(spec, owner);
    return { accepted: false, state: s ? s.state : 'not-loaded', value: spec.empty() }; // M1
  }
  const applied = apply(clone(s.value as T));
  const next = applied === null ? null : asStored(spec, applied);
  if (next === null) return { accepted: false, state: 'ok', value: clone(s.value as T) };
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
  const last = await s.queue.catch(() => false);
  return last === true;
}

async function writeChange<T>(spec: OwnerRowSpec<T>, owner: string, slot: Slot, apply: (held: T) => T | null): Promise<boolean> {
  const live = (): boolean => isLive(owner, spec.row, slot);
  try {
    // M1 per epoch: a save queued under one session (or before a reload) never writes after a lock, switch or reload. `live` is checked again right before the seal.
    if (!live()) return false;
    let committed: T | null = null;
    try {
      committed = await updateOwnerDataRow<T>(owner, spec.row, spec.parse, live)((held) => {
        if (held.state === 'unreadable') return { result: null }; // M4: never written over
        const applied = apply(clone(held.state === 'ok' ? held.value : spec.empty()));
        const changed = applied === null ? null : asStored(spec, applied);
        return changed === null ? { result: null } : { write: changed, result: changed };
      });
    } catch {
      committed = null;
    }
    if (!live()) return committed !== null; // a lock or switch after the commit: the row holds it; nothing lands here
    if (committed !== null) {
      // The stored row (with any other tab's changes) becomes the copy, unless a later save is still queued here: it was applied on top and lands in turn.
      if (slot.pending === 1) {
        slot.value = clone(committed);
        notify();
      }
      return true;
    }
    // Refused or failed: reload from the sealed copy, so this copy never shows a change the stored row does not hold. A new slot: saves queued behind this one abort.
    slots.delete(slotKey(owner, spec.row));
    notify();
    void loadOwnerRow(spec, owner);
    return false;
  } finally {
    slot.pending -= 1;
  }
}

/** Tests only: forget every held row (the module state between test cases). */
export function __resetOwnerDataForTests(): void {
  lockEpoch += 1;
  slots.clear();
  listeners.clear();
  version = 0;
}
