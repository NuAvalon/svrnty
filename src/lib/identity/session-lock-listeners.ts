// The store's lock notice can't be given back (onSessionLock has no "stop"), so it is taken once here and passed on to whichever screens are open.
import { onSessionLock } from './client-store';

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
