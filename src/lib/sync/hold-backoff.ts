// src/lib/sync/hold-backoff.ts
// When a HELD ratchet-desync envelope is tried again. The wait doubles with every failed try, from RETRY_FIRST_MS up to an hour.
//
// A desync frame stays on the relay while we hold it, so without this every poll would re-run the ratchet open on it, for as long as
// the hold lasts. A letter far ahead makes that open long, and a contact can send letters that only look far ahead. So there are two rules:
//   PER LETTER   the wait doubles: about a dozen tries in the first hour, then one an hour.
//   PER PERSON   after a LONG walk that opened nothing, no other long walk for that person for an hour. Their far letters stay held, untried;
//                the next long walk goes to the one tried least.
// What heals a session is a letter that opens, and that ends both waits at once (opened, wake), so a wait costs no message.
//
// Memory only, by design (like the receipt outbox): losing it on a reload only means one extra retry, never a lost frame. A skipped
// envelope is NOT undecided: the caller still counts it as held with its recorded reason + fingerprint, so the keep bound and the
// dead-letter record behave exactly as if it had been tried and failed again.
//
//   due(id, now)              true when this held envelope should be tried now.
//   attempted(id, fp, now)    the try ended HELD again: one more failure, and the wait starts from now.
//   untried(id, fp, now)      it was left alone because its walk is long: not due while the person's hour runs, and no failure of its own.
//   forget(id)                the envelope opened / was consumed / is no longer a desync hold.
//   mayWalkLong(fp, now)      false for an hour after longWalkFailed(fp, now).
//   opened(fp)                a letter of theirs opened: the person's hour is over.
//   wake(fp, seen)            the same, and their letters are due ONE more time, but for those already retried in this round (`seen`).
//                             Their failures stay counted, so a letter that fails again goes back to its long wait.
//   keepOnly(ids)             drop every entry whose envelope is gone from the relay (acked, expired, released).
//
// Two mailboxes are polled (v1 and v2), each with its own list of letters: keepOnly names what ONE mailbox still holds and says nothing of the other.
// What belongs to the PERSON is shared: a letter that opens in one mailbox ends the waits in both, and their one long walk an hour is one for both.

export const RETRY_FIRST_MS = 1_500; // the active poll
export const SLOW_EVERY_MS = 60 * 60_000;
export const MAX_TRACKED = 1000; // beyond this an envelope is simply not tracked: it is retried every poll, the status quo

export interface HoldBackoff {
  due(id: string, nowMs: number): boolean;
  attempted(id: string, fp: string | undefined, nowMs: number): void;
  fpOf(id: string): string | undefined;
  forget(id: string): void;
  keepOnly(ids: ReadonlySet<string>): void;
  /** Optional, these five, so that a stand-in without them still works: then that sender's letters wait for their own time. */
  wake?(fp: string, seen: { has(id: string): boolean }): void;
  untried?(id: string, fp: string | undefined, nowMs: number): void;
  mayWalkLong?(fp: string, nowMs: number): boolean;
  longWalkFailed?(fp: string, nowMs: number): void;
  opened?(fp: string): void;
  clear(): void;
  /** For tests / diagnostics only. */
  size(): number;
}

type Entries = Map<string, { fails: number; last: number; fp?: string; far?: boolean }>;

/** One schedule for each mailbox, `n` in all, with the person's side shared. */
export function createHoldBackoffs(n: number): HoldBackoff[] {
  const lists: Entries[] = Array.from({ length: n }, () => new Map());
  const farFailed = new Map<string, number>(); // person -> when their last long walk failed
  return lists.map((m) => scheduleOf(m, lists, farFailed));
}
export const createHoldBackoff = (): HoldBackoff => createHoldBackoffs(1)[0];

function scheduleOf(m: Entries, lists: readonly Entries[], farFailed: Map<string, number>): HoldBackoff {
  /** Has `ms` passed since `from`? A clock that was set back counts as passed: a wait must never become longer than it was. */
  const over = (from: number, ms: number, nowMs: number) => nowMs < from || nowMs - from >= ms;
  const mayWalkLong = (fp: string, nowMs: number) => {
    const at = farFailed.get(fp.toLowerCase());
    return at === undefined || over(at, SLOW_EVERY_MS, nowMs);
  };
  /** One long walk an hour: it belongs to the far letter tried least, or a bad letter in front would take it every time from a good one behind. */
  const lessTried = (fp: string, fails: number) => {
    for (const l of lists) for (const o of l.values()) if (o.far && o.fails < fails && o.fp?.toLowerCase() === fp.toLowerCase()) return true;
    return false;
  };
  const entry = (id: string, fp: string | undefined) => {
    let e = m.get(id);
    if (!e && m.size < MAX_TRACKED) m.set(id, (e = { fails: 0, last: -Infinity }));
    if (e && fp !== undefined) e.fp = fp;
    return e;
  };
  return {
    due(id, nowMs) {
      const e = m.get(id);
      if (!e) return true; // never seen as a desync hold: try it
      // Asked of every letter that failed, far or not: a try takes the `far` mark away, and with polls an hour apart nothing would set it again.
      if (e.fp !== undefined && (mayWalkLong(e.fp, nowMs) ? lessTried(e.fp, e.fails) : e.far)) return false;
      return e.fails === 0 || over(e.last, Math.min(SLOW_EVERY_MS, RETRY_FIRST_MS * 2 ** (e.fails - 1)), nowMs);
    },
    attempted(id, fp, nowMs) {
      const e = entry(id, fp);
      if (e) Object.assign(e, { fails: e.fails + 1, last: nowMs, far: false });
    },
    untried(id, fp) {
      const e = entry(id, fp);
      if (e) e.far = true;
    },
    fpOf: (id) => m.get(id)?.fp,
    forget: (id) => void m.delete(id),
    keepOnly(ids) {
      for (const id of [...m.keys()]) if (!ids.has(id)) m.delete(id);
    },
    mayWalkLong,
    longWalkFailed: (fp, nowMs) => void farFailed.set(fp.toLowerCase(), nowMs),
    opened: (fp) => void farFailed.delete(fp.toLowerCase()),
    wake(fp, seen) {
      farFailed.delete(fp.toLowerCase());
      for (const l of lists) for (const [id, e] of l) if (e.fp?.toLowerCase() === fp.toLowerCase() && !(l === m && seen.has(id))) e.last = -Infinity;
    },
    clear: () => { m.clear(); farFailed.clear(); },
    size: () => m.size,
  };
}

/** The tab's own, v1 and v2. Cleared on session lock / identity switch (live-book-poll.ts): they belong to the identity that was unlocked. */
export const [holdBackoff, holdBackoffV2] = createHoldBackoffs(2);
