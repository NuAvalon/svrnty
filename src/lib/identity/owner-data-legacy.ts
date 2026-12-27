// The plaintext localStorage keys the owner's own contact data used to live in. ONE list: the move into the sealed rows (owner-data.ts) and "Delete local copy" (clearAll in
// client-store.ts) both read it, so a key that is moved can never be one that a delete forgets. No imports, so any module may use it.

export const OWNER_DATA_LEGACY_PREFIX = {
  'method-history': 'svrnty.method-history.v1:',
  'owner-card': 'svrnty.owner-card.',
  'local-methods': 'svrnty.local-methods.',
} as const;

/** Remove every one of these keys, for EVERY owner on this device. Throws when storage cannot be read, or when a key is still there afterwards: a delete must never claim more than it did. */
export function removeAllOwnerDataPlaintext(): void {
  if (typeof localStorage === 'undefined') return;
  const found = (): string[] => {
    const names: string[] = [];
    for (let i = 0; i < localStorage.length; i += 1) {
      const name = localStorage.key(i);
      if (name !== null && Object.values(OWNER_DATA_LEGACY_PREFIX).some((p) => name.startsWith(p))) names.push(name);
    }
    return names;
  };
  for (const name of found()) localStorage.removeItem(name);
  if (found().length > 0) throw new Error('Could not delete local copy');
}

/** How one row's stored value is read, and how its old plaintext copies are found and joined. `parse` is the strict reader for a stored value (null = refuse). */
export interface OwnerRowRules<T> {
  empty: () => T;
  parse: (x: unknown) => T | null;
  /** The plaintext localStorage keys this row used to live in: exactly this prefix, then the owner's id in that store's own form (compared case-insensitively). */
  legacyPrefix: string;
  legacyId: (ownerFingerprint: string) => string;
  /** Join two or more plaintext copies of the row (spellings of the same owner) into one value, losing nothing. Absent: the row cannot be joined (see M8 in owner-data.ts). */
  union?: (values: T[]) => T;
  /** What a NEW record written by the way out holds, made from the empty value or the old copy. Absent: exactly that. Never used by the ordinary move out of plaintext. */
  startOver?: (start: T) => T;
}

/** An id as it may be spelled in an old key name: upper or lower case, with or without colons and spaces. Any other character stays, so a longer name is still another name. */
const idSpelling = (id: string): string => id.toLowerCase().replace(/[:\s]/g, '');

/**
 * M8: every plaintext key of this row for this owner, found by walking localStorage once (nothing removed while walking), and the values that parse.
 * A key matches only when its name is exactly the prefix followed by the owner's id (idSpelling). A value the reader REFUSES is collected (and removed with the rest once the
 * sealed row holds the data) but never moved in: the old readers showed nothing for it either. A read that FAILS is not a refused value: the name is not collected, so nothing
 * ever removes it, and `allRead` is false, so the caller cannot take "nothing found" for "nothing there".
 */
export function collectLegacy<T>(spec: OwnerRowRules<T>, owner: string): { names: string[]; values: T[]; allRead: boolean } {
  const names: string[] = [];
  const values: T[] = [];
  try {
    if (typeof localStorage === 'undefined') return { names, values, allRead: true };
    const id = idSpelling(spec.legacyId(owner));
    if (!id) return { names, values, allRead: true };
    const matches: string[] = [];
    for (let i = 0; i < localStorage.length; i += 1) {
      const name = localStorage.key(i);
      if (name !== null && name.startsWith(spec.legacyPrefix) && idSpelling(name.slice(spec.legacyPrefix.length)) === id) matches.push(name);
    }
    for (const name of matches) {
      const raw = localStorage.getItem(name); // outside the inner try: a failed read ends the walk
      names.push(name);
      try {
        const v = raw ? spec.parse(JSON.parse(raw)) : null;
        if (v !== null) values.push(v);
      } catch { /* refused: not moved in */ }
    }
    return { names, values, allRead: true };
  } catch {
    return { names, values, allRead: false };
  }
}

/** The one value to move in, or null when the copies differ and the row cannot join them (then nothing is migrated: the plaintext stays, no loss). */
export function joinLegacy<T>(spec: OwnerRowRules<T>, values: T[]): T | null {
  if (values.length === 1) return values[0];
  if (spec.union) return spec.union(values);
  const first = JSON.stringify(values[0]);
  return values.every((v) => JSON.stringify(v) === first) ? values[0] : null;
}
