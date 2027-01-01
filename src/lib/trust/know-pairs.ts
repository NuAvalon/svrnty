// src/lib/trust/know-pairs.ts
// The lines of one run: the index of ties in memory, how it is filled from the stored tables after an unlock, and what the map may draw from it.
//  - THE FIRST PASS reads each contact's stored table once, before the unlock repair sends anything. While it runs the answer is "reading" with the lines found so
//    far, and only after it "ok": an empty list may say that nobody knows anybody only then. Before it, and after one that broke off, there is no answer ("unreadable").
//  - A PASS THAT COULD NOT START OR END (the book can't be read, the run ended) is tried again at a later look. So is a person whose row couldn't be read, alone, and
//    only while they still get Know letters. Each try that fails doubles the wait, up to KNOW_PAIRS_MAX_WAIT_LOOKS.
//  - THE END of the run is told at once: from then on the answer is "unreadable", nothing more is read, and a change still waiting to be told is dropped.
//  - A CHANGE is told at once. What changes while the screen still draws the last one is told together, after a wait as long as that redraw took, so the drawing takes
//    at most about half of the time. Changes that don't stop for KNOW_PAIRS_STEADY_MS get a wait KNOW_PAIRS_STEADY_FACTOR times as long. Never longer than
//    KNOW_PAIRS_MAX_GAP_MS.
// It sends nothing, writes nothing and never throws.
import type { KnowPairsRead } from './peer-trust-chords';
import { createKnowTies } from './know-ties';
import type { KnowReceiver } from './know-wiring';

export const KNOW_PAIRS_MAX_GAP_MS = 1_000;
export const KNOW_PAIRS_STEADY_MS = 5_000;
export const KNOW_PAIRS_STEADY_FACTOR = 4;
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
  /** Runs fn once the screen shows what was told last. It must always call fn, exactly once: nothing more is told until it has. */
  drawn?(fn: () => void): void;
}

/** After the next two frames: the screen may hand in its work only after the first has begun. A hidden page has no frames, so it isn't waited for; one that is hidden
 *  meanwhile counts as drawn after KNOW_PAIRS_MAX_GAP_MS. */
function afterPaint(fn: () => void): void {
  if (typeof requestAnimationFrame !== 'function' || (typeof document !== 'undefined' && document.hidden)) { setTimeout(fn, 0); return; }
  let called = false;
  const once = () => { if (!called) { called = true; clearTimeout(t); fn(); } };
  const t = setTimeout(once, KNOW_PAIRS_MAX_GAP_MS);
  requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(once, 0)));
}

export interface KnowPairs {
  ties: ReturnType<typeof createKnowTies>;
  /** The first pass over `peers`, unless one has ended already. `same` = still the session it was started in. */
  fill(peers: readonly string[], same: () => boolean): Promise<void>;
  /** The repair begins: from here on the looks try until a pass has ended, also when the repair can't even read who there is. */
  want(): void;
  /** At every look: tries what is still missing, when it is time; null when there is nothing to try. `admitted` reads who gets Know letters now, and is asked only then. */
  look(admitted: () => Promise<readonly string[]>, same: () => boolean): Promise<void> | null;
  /** The same object until the lines are others, or the pass has ended. */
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
  let turn = 0; // the newest redraw
  let drawing = false;
  let waiting = false; // something changed since the last time it was told
  let drawnAt = 0;
  let gap = 0;
  let busySince: number | null = null; // since when changes haven't stopped
  let cancel: (() => void) | null = null;
  const drawn = d.drawn ?? afterPaint;

  function tell(): void {
    cancel?.();
    cancel = null;
    waiting = false;
    drawing = true;
    const mine = ++turn;
    const at = d.now();
    try { d.changed(); } catch { /* the listener's own fault */ }
    drawn(() => {
      if (mine !== turn) return;
      drawing = false;
      drawnAt = d.now();
      const steady = done && busySince !== null && drawnAt - busySince >= KNOW_PAIRS_STEADY_MS;
      gap = Math.min(KNOW_PAIRS_MAX_GAP_MS, Math.max(0, drawnAt - at) * (steady ? KNOW_PAIRS_STEADY_FACTOR : 1));
      if (waiting) soon();
    });
  }

  function soon(): void {
    const ms = Math.min(gap, drawnAt + gap - d.now()); // a clock that went back makes no longer wait
    if (ms <= 0) tell();
    else cancel = later(() => { cancel = null; if (!ended) tell(); }, ms);
  }

  function touched(): void {
    stale = true;
    if ((!done && since === null) || ended || waiting) return;
    const now = d.now();
    if (busySince === null || (!drawing && now - drawnAt > KNOW_PAIRS_MAX_GAP_MS)) busySince = now;
    waiting = true;
    if (!drawing) soon();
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
    busySince = null; // the pass itself was no stream of changes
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
      if (ended || (!done && since === null)) return NO_KNOW_PAIRS;
      const state = done ? 'ok' : 'reading';
      const old = last.state === 'unreadable' ? null : last.value;
      if (stale || old === null) {
        const value = ties.ties();
        stale = false;
        if (!old || old.length !== value.length || value.some((p, i) => p[0] !== old[i][0] || p[1] !== old[i][1])) return (last = { state, value });
      }
      if (last.state !== state) last = { state, value: old! };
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
