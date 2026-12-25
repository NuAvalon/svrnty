// The store's lock/unlock notices can't be given back (their registration has no "stop"), so each is taken once here and passed on to whichever screens are open.
import { onSessionLock, onSessionUnlock } from './client-store';

const listeners = new Set<() => void>();
onSessionLock(() => {
  for (const tell of [...listeners]) {
    try { tell(); } catch { /* one screen that fails must not keep the notice from the others */ }
  }
});

/** Calls `tell` on every lock and every identity switch in this tab, until the returned function is called. */
export function subscribeSessionLock(tell: () => void): () => void {
  listeners.add(tell);
  return () => { listeners.delete(tell); };
}

const unlockListeners = new Set<(owner: string | null) => void>();
onSessionUnlock((owner) => {
  for (const tell of [...unlockListeners]) {
    try { tell(owner); } catch { /* one screen that fails must not keep the notice from the others */ }
  }
});

/** Calls `tell` on every unlock and every unlocked identity switch in this tab, until the returned function is called. */
export function subscribeSessionUnlock(tell: (owner: string | null) => void): () => void {
  unlockListeners.add(tell);
  return () => { unlockListeners.delete(tell); };
}
