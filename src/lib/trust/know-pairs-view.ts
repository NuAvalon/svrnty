// src/lib/trust/know-pairs-view.ts
// Where the trust map asks for Know's lines. It holds nothing and starts nothing: the page's carrier (carrier-app.ts) is put in when it starts, whichever came first.
// No carrier (Know off, another tab has the run, a server render) = "unreadable", and the map draws no Know line. Kept apart so the map doesn't load the carrier.
import { useEffect, useState } from 'react';
import type { KnowPairsRead } from './peer-trust-chords';

export interface KnowPairsSource {
  pairs(): KnowPairsRead;
  readingSince(): number | null;
  onPairs(told: () => void): () => void;
}
const NONE: KnowPairsRead = Object.freeze({ state: 'unreadable' });

let source: KnowPairsSource | null = null;
let off: () => void = () => {};
const watchers = new Set<() => void>();
const tell = (): void => { for (const told of [...watchers]) { try { told(); } catch { /* the screen's own fault */ } } };

/** The page's carrier, or null when it ends. Everybody who watches is told, also those who came before it. */
export function setKnowPairsSource(next: KnowPairsSource | null): void {
  off();
  source = next;
  off = next ? next.onPairs(tell) : () => {};
  tell();
}
export const knowPairsNow = (): KnowPairsRead => source?.pairs() ?? NONE;
/** When the pass over the stored tables that is at work now began; null while none is. */
export const knowReadingSince = (): number | null => source?.readingSince() ?? null;
/** Told at every change, a run that starts or ends included. Returns the way to stop. */
export function watchKnowPairs(told: () => void): () => void {
  watchers.add(told);
  return () => { watchers.delete(told); };
}

function useWatched<T>(read: () => T, start: T): T {
  const [value, setValue] = useState<T>(start);
  useEffect(() => {
    const now = () => setValue(() => read());
    const stop = watchKnowPairs(now); // first watch, then read: nothing falls in between
    now();
    return stop;
  }, [read]);
  return value;
}
export const useKnowPairs = (): KnowPairsRead => useWatched(knowPairsNow, NONE);
export const useKnowReadingSince = (): number | null => useWatched(knowReadingSince, null);
