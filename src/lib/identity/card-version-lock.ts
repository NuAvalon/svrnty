// src/lib/identity/card-version-lock.ts
// The one cross-tab exclusion for card_version reads and writes. Every writer that reads the identity row before
// writing it must enter this lock, so a retry bump cannot land in the middle and then be put back by the older copy.

export interface LockManagerLike {
  request<T>(name: string, callback: () => Promise<T>): Promise<T>;
  request<T>(name: string, options: { ifAvailable?: boolean }, callback: (lock: unknown) => Promise<T>): Promise<T>;
}

const memoryLocks = new Map<string, Promise<unknown>>();

function lockManager(injected?: LockManagerLike): LockManagerLike | null {
  if (injected) return injected;
  const nav = typeof navigator !== 'undefined' ? (navigator as { locks?: LockManagerLike }).locks : undefined;
  return nav ?? null;
}

/** Serialize every card_version read-bump-persist for one owner. Two tabs cannot read the same version. */
export async function withCardVersionLock<T>(ownerFingerprint: string, fn: () => Promise<T>, injected?: LockManagerLike): Promise<T> {
  const name = `svrnty:card-version:${ownerFingerprint}`;
  const locks = lockManager(injected);
  if (locks) return locks.request(name, fn);
  const prior = memoryLocks.get(name) ?? Promise.resolve();
  const run = prior.catch(() => undefined).then(fn);
  const tracked = run.then(() => undefined, () => undefined).finally(() => {
    if (memoryLocks.get(name) === tracked) memoryLocks.delete(name);
  });
  memoryLocks.set(name, tracked);
  return run;
}
