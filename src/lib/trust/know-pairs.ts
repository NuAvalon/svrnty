// src/lib/trust/know-pairs.ts
// The lines of one run: the index of ties in memory, how it is filled from the stored tables after an unlock, and what the map may draw from it.
//  - THE FIRST PASS reads each contact's stored table once, before the unlock repair sends anything. Until it has ended there is no answer ("unreadable"), never
//    an empty list: an empty list would say that nobody knows anybody.
//  - A PASS THAT COULD NOT START OR END (the book can't be read, the run ended) is tried again at a later look. So is a person whose row couldn't be read, alone, and
//    only while they still get Know letters. Each try that fails doubles the wait, up to KNOW_PAIRS_MAX_WAIT_LOOKS.
//  - THE END of the run is told at once: from then on the answer is "unreadable", nothing more is read, and a change still waiting to be told is dropped.
//  - A CHANGE is told at once, and the ones that follow it within KNOW_PAIRS_GAP_MS together, so a burst of letters is one more redraw.
// It sends nothing, writes nothing and never throws.
import type { KnowPairsRead } from './peer-trust-chords';
import { createKnowTies } from './know-ties';
import type { KnowReceiver } from './know-wiring';

export const KNOW_PAIRS_GAP_MS = 1_000;
export const KNOW_PAIRS_MAX_WAIT_LOOKS = 36;
/** One object, so a screen that asks again sees no change. */
export const NO_KNOW_PAIRS: KnowPairsRead = Object.freeze({ state: 'unreadable' });

export interface KnowPairsDeps {
  fillTies: KnowReceiver['fillTies'];
  pause(): Promise<void>;
  now(): number;
  /** read() or readingSince() has another answer. */
  changed(): void;
  /** Runs fn after ms; returns a cancel. */
  later?(fn: () => void, ms: number): () => void;
}

export interface KnowPairs {
  ties: ReturnType<typeof createKnowTies>;
  /** The first pass over `peers`, unless one has ended already. `same` = still the session it was started in. */
  fill(peers: readonly string[], same: () => boolean): Promise<void>;
  /** The repair begins: from here on the looks try until a pass has ended, also when the repair can't even read who there is. */
  want(): void;
  /** At every look: tries what is still missing, when it is time; null when there is nothing to try. `admitted` reads who gets Know letters now, and is asked only then. */
  look(admitted: () => Promise<readonly string[]>, same: () => boolean): Promise<void> | null;
  /** The same object until the lines are others. */
  read(): KnowPairsRead;
  /** When the first pass that is at work now began; null while none is. A try for the skipped people doesn't count. */
  readingSince(): number | null;
  end(): void;
}

export function createKnowPairs(d: KnowPairsDeps): KnowPairs {
  const later = d.later ?? ((fn: () => void, ms: number) => { const t = setTimeout(fn, ms); return () => clearTimeout(t); });
  let wanted = false;
  let done = false;
  let ended = false;
  let busy = false;
  let since: number | null = null;
  let skipped: readonly string[] = [];
  let wait = 1;
  let left = 1;
  let stale = true;
  let last: KnowPairsRead = NO_KNOW_PAIRS;
  let toldAt = -Infinity;
  let cancel: (() => void) | null = null;

  function tell(): void {
    cancel?.();
    cancel = null;
    toldAt = d.now();
    try { d.changed(); } catch { /* the listener's own fault */ }
  }

  function touched(): void {
    stale = true;
    if (!done || ended || cancel) return;
    const gap = Math.min(KNOW_PAIRS_GAP_MS, toldAt + KNOW_PAIRS_GAP_MS - d.now()); // a clock that went back makes no longer wait
    if (gap <= 0) tell();
    else cancel = later(() => { cancel = null; if (!ended) tell(); }, gap);
  }
  const ties = createKnowTies(touched);

  function again(failed: boolean): void {
    wait = failed ? Math.min(wait * 2, KNOW_PAIRS_MAX_WAIT_LOOKS) : 1;
    left = wait;
  }

  /** Null = it did not end. */
  async function pass(peers: readonly string[], same: () => boolean): Promise<string[] | null> {
    try { return await d.fillTies(peers, { going: () => !ended && same(), pause: d.pause }); } catch { return null; }
  }

  async function first(peers: readonly string[], same: () => boolean): Promise<void> {
    since = d.now();
    tell();
    const out = await pass(peers, same);
    since = null;
    if (ended) return; // end() has told it
    if (out) { done = true; skipped = out; }
    again(out === null);
    tell();
  }

  return {
    ties,
    want() { wanted = true; },
    async fill(peers, same) {
      if (done || busy || ended) return;
      busy = true;
      try { await first(peers, same); } finally { busy = false; }
    },
    look(admitted, same) {
      if (!wanted || busy || ended || (done && skipped.length === 0)) return null;
      left -= 1;
      if (left > 0) return null;
      busy = true;
      return (async () => {
        try {
          let people: readonly string[];
          try { people = await admitted(); } catch { again(true); return; }
          if (ended || !same()) return;
          if (!done) { await first(people, same); return; }
          const still = new Set(people);
          const out = await pass(skipped.filter((p) => still.has(p)), same);
          if (out) skipped = out;
          again(out === null || out.length > 0);
        } finally { busy = false; }
      })();
    },
    read() {
      if (!done || ended) return NO_KNOW_PAIRS;
      if (stale) {
        const value = ties.ties();
        stale = false;
        const old = last.state === 'ok' ? last.value : null;
        if (!old || old.length !== value.length || value.some((p, i) => p[0] !== old[i][0] || p[1] !== old[i][1])) last = { state: 'ok', value };
      }
      return last;
    },
    readingSince: () => (ended ? null : since),
    end() {
      if (ended) return;
      ended = true;
      last = NO_KNOW_PAIRS;
      tell();
    },
  };
}
