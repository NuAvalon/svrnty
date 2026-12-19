// src/components/notes/read-if-still-owner.ts
// A read the inbox starts for one identity can land after the identity switched or the notes store locked: the switch fires the session-lock hooks, and the inbox stays mounted. This returns what the read found ONLY when the notes
// store is open for the same owner both before the read starts and after it lands; otherwise null, and the caller shows nothing. Both loaders of the inbox (the cant-open rows and the failed-check notice) use it.

/** `storeOwner` is notesStoreOwner: the identity the unlocked notes store was opened for, null while locked. A failing read fails the caller, which shows nothing. */
export async function readIfStillOwner<T>(owner: string, read: () => Promise<T>, storeOwner: () => string | null): Promise<T | null> {
  if (!owner || storeOwner() !== owner) return null;
  const value = await read();
  return storeOwner() === owner ? value : null;
}
