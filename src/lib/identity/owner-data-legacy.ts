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
