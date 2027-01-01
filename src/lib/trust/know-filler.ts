// src/lib/trust/know-filler.ts
// The Know filler: WHEN the Know wiring's letters leave this phone. The wiring (know-wiring.ts) knows how to plan and send for one
// viewer and how to take a table; this module decides which viewers run, after which event, and how often. DARK: nothing ships that
// calls it. It takes no lock and holds no carrier of its own: it runs only with the wiring it is handed, by the one who holds the
// carrier for this owner.
//
// RULES:
//  - Locked plans nothing. Every entry that would read the book first asks unlocked(); when it answers false the entry throws
//    (a look returns without reading: a timer is not an error).
//  - A person whose key is unsettled (the identity hold says so, or the hold can't be read) is treated on the way OUT as having no
//    key: holdGuardedKeySets answers null, so no letter is planned for them as a viewer and their place is emptied in other tables.
//    On the way IN, holdGuardedDeliver fails the handler, so their letter writes nothing and is handed over again later.
//  - An event runs every viewer who gets letters now, one at a time. A Block or a Remove sends NOTHING to that person, of any kind:
//    their own row with its waiting letters is deleted and never run; the others go out at once.
//  - The latch is read before anything of a person is forgotten, and "could not be read" is never "latched": it throws.
//  - An event (one nudge and every viewer it runs) may share one read of the book and of the contacts' key sets, when the one who
//    builds this hands it `shared`. EVERY nudge drops that shared read before it does anything else, so no plan after a change takes
//    an answer from before it. 'held' is the event of the identity hold: whoever writes a hold record for a contact, or clears one,
//    nudges with it, and every viewer is planned again. A look's marked retries are no event: each plan reads for itself.
//    The walk is one event: its plans share one read.
//    The two-week round inside them is one event of its own.
//  - A viewer whose run ends with a letter still waiting, WHATEVER the reason (its round limit, a send that was refused or failed, a
//    throw of any kind), is marked. A look runs only the marked viewers, so a look with nothing marked reads no stored row. The wait
//    for a marked viewer doubles in looks (1, 2, 4 ...) up to KNOW_FILLER_MAX_WAIT_LOOKS; an event for that viewer or an unlock
//    starts it again at one.
//  - The unlock repair walks the book once, in slices with a pause between them, one contact at a time and with no lock held, so a
//    message can be handled while it is in the middle. For each: the row is opened (the wiring reads the latch after), an ASK goes
//    if the row is empty, and the viewer is run, which also sends what a stop left behind.
//  - THE WALK (when the one who builds this hands it `owed`): the unlock repair, a nudge's run over everybody and the look are ONE
//    walk over a stored mark that says everybody is owed a run. An unlock renews the mark; the viewers with a letter waiting run
//    first, each by a normal run (plan, then send), never by sending the old letters as they are. The walk then goes on from the
//    stored place, one viewer at a time, and stores the place after each. A viewer whose run threw is kept in the stored lap and run
//    again before the mark is cleared; a lap that failed waits a minute before the next walk. The mark is cleared only with the value
//    the walk itself renewed or opened, so a change written while it ran keeps the mark. One walk runs at a time.
//
//  - THE PERIODIC CHECK (when the one who builds this hands it `digest`): one stored time per owner. At the unlock repair's end,
//    and at a look once KNOW_DIGEST_ROUND_GAP_MS has passed since that time, a round asks each viewer whether one of its instants
//    (know-tables.ts knowDigestDue) lies after the stored time and not after the round's begin; only those are planned, with a digest.
//    No stored time, or one later than now (a clock that was wrong): store now, send nothing; a time kept in memory further than one
//    gap away counts the same. After a round the time it BEGAN is stored, so nobody who fell due while it ran is skipped. A round
//    cut short by a lock stores nothing: the next one goes again. Any other failure part way (the list, the clock write) waits out
//    the gap: it never goes again at every look. A viewer the round could not ask, or whose run threw, is kept with the window it
//    missed and asked from there at the next round; the others go on.
//    The clock is read once per app run and then only when a round is due, so a look with nothing marked reads no stored row else.
//
// BOUNDS: the marks live in memory and start again with the app; the repair then finds what waits. So do the viewers a round missed:
// after a restart they wait for their next instant. Both hold viewer ids for the life of this one filler, one owner's, and are never
// stored or logged: whoever wires it drops the filler whole at an identity switch. A viewer may get a digest once more at the next
// round: after a clock write that failed (the old time stays), after a lock cut the round short (those already served), and when a
// run threw after its plan had stored the digest. Nothing here spreads letters in time: after an event they leave as fast as the
// carrier takes them.

import type { CarrierIncoming, CarrierKeySets } from '@/lib/carrier/update-carrier';
import type { KnowLap, KnowOwed } from './know-owed';
import type { KnowPairs } from './know-pairs';
import type { KnowDigestWindow, KnowReceiver, KnowSender } from './know-wiring';

/** A marked viewer waits at most this many looks between two tries (36 looks of 5 s = 3 minutes). */
export const KNOW_FILLER_MAX_WAIT_LOOKS = 36;
/** Contacts handled between two pauses of the unlock repair. */
export const KNOW_FILLER_REPAIR_SLICE = 8;
/** A walk that ended with somebody not done waits this long before a look walks again, doubling up to the cap (in memory only). */
export const KNOW_WALK_WAIT_MS = 60 * 1000;
export const KNOW_WALK_MAX_WAIT_MS = 60 * 60 * 1000;
/** A look starts a periodic-check round at most this often. */
export const KNOW_DIGEST_ROUND_GAP_MS = 24 * 60 * 60 * 1000;

export class KnowFillerLockedError extends Error {
  constructor() { super('the session is locked'); this.name = 'KnowFillerLockedError'; }
}
export class KnowKeyUnsettledError extends Error {
  constructor() { super("this person's key is unsettled"); this.name = 'KnowKeyUnsettledError'; }
}

/** "Is this person's key unsettled": required, never defaulted. A read that fails counts as unsettled. */
export type KnowUnsettled = (peer: string) => Promise<boolean>;

async function unsettledOrFailed(unsettled: KnowUnsettled, peer: string): Promise<boolean> {
  try { return (await unsettled(peer)) !== false; } catch { return true; }
}

/** The key provider the wiring is handed: no key sets while the person's key is unsettled, as a viewer and as a contact in a table. */
export function holdGuardedKeySets(inner: (peer: string) => Promise<CarrierKeySets | null>, unsettled: KnowUnsettled): (peer: string) => Promise<CarrierKeySets | null> {
  if (typeof unsettled !== 'function') throw new TypeError('the Know filler needs the reader of unsettled keys');
  return async (peer) => ((await unsettledOrFailed(unsettled, peer)) ? null : inner(peer));
}

/** Wraps a carrier handler: a letter from a person whose key is unsettled fails here, before anything is read or written. */
export function holdGuardedDeliver(handler: (msg: CarrierIncoming) => Promise<void>, unsettled: KnowUnsettled): (msg: CarrierIncoming) => Promise<void> {
  if (typeof unsettled !== 'function') throw new TypeError('the Know filler needs the reader of unsettled keys');
  return async (msg) => {
    if (await unsettledOrFailed(unsettled, msg.peer)) throw new KnowKeyUnsettledError();
    await handler(msg);
  };
}

export type KnowFillerEvent =
  /** One contact's visibility, or the default, changed: every table may differ. */
  | { kind: 'shown' }
  /** This contact is linked now. */
  | { kind: 'linked'; contact: string }
  /** Block or Remove of this contact. The caller has latched first. */
  | { kind: 'gone'; contact: string }
  /** The identity hold wrote a record for this contact, or cleared one: their key became unsettled, or settled. Whoever writes a hold record tells the filler. */
  | { kind: 'held'; contact: string };

/** The fill's shared read of an event could not be made. Inside the periodic check's round it ends the round: the stored time stays,
 *  and the gap rule keeps the next look from going again, so nobody after it tries the whole read once more. */
export class KnowSharedReadError extends Error {
  constructor(readonly cause: unknown) { super('the shared read of the book could not be made'); this.name = 'KnowSharedReadError'; }
}

/** What one event's plans share, in the fill. Left out: nothing is shared and every plan reads for itself. */
export interface KnowSharedRead {
  /** Runs one event: plans started inside it may take the book and the contacts' key sets from one shared read. */
  event<T>(run: () => Promise<T>): Promise<T>;
  /** Drops the shared read: the next plan reads again. */
  drop(): void;
}

/** The stored mark "everybody is owed a run" and the walk's place, one set per walk (createKnowOwedPorts). Every write is compared
 *  with a value read before, so it loses to any act that marked meanwhile. */
export interface KnowWalkPorts {
  peek(): Promise<string | null>;
  open(raw: string | null): Promise<KnowOwed | null>;
  renew(raw: string | null): Promise<string | null>;
  clear(raw: string): Promise<boolean>;
  readLap(): Promise<{ raw: string | null; lap: KnowLap | null }>;
  writeLap(raw: string | null, lap: KnowLap): Promise<string | null>;
}

export interface KnowFillerDeps {
  sender: Pick<KnowSender, 'run'> & Partial<Pick<KnowSender, 'digestDue'>>;
  receiver: Pick<KnowReceiver, 'openKnowRow' | 'forgetKnowPeer' | 'askForEmptyKnowRows'>;
  /** The lines of this run (know-pairs.ts): filled from the stored tables before the repair sends anything, and tried again at the looks. */
  pairs?: Pick<KnowPairs, 'want' | 'fill' | 'look'>;
  /** The real session's state. */
  unlocked(): boolean;
  /** Everyone who gets Know letters now (linked, not blocked, not latched), read from the book. Throws when it can't be read. */
  viewers(): Promise<string[]>;
  /** True when latched, false when not; THROWS when it can't be read. */
  latched(peer: string): Promise<boolean>;
  /** Deletes this person's own sender row, waiting letters included. */
  forgetRow(viewer: string): Promise<void>;
  /** Yields between two slices of the unlock repair. */
  pause(): Promise<void>;
  /** The shared read of one event. EVERY nudge drops it before anything else, then runs as one event. A look's marked retries are no event; the walk and the two-week round are one each. */
  shared?: KnowSharedRead;
  /** The periodic check: its one stored time for this owner (read throws when it can't be read), the time now, and the session's
   *  identity (a round that sees it change stops). One object, each part required: left out, no periodic check. */
  digest?: { clock: { read(): Promise<number | null>; write(at: number): Promise<void> }; now(): number; session(): unknown };
  /** The walk's rows, one set per walk. Given, the unlock repair, a nudge's run over everybody and the look are ONE walk over the
   *  stored mark; left out, today's runs over everybody. */
  owed?: () => KnowWalkPorts;
  /** Viewers with a letter waiting: at an unlock they run first, each by a normal run (plan, then send). */
  waiting?: (viewers: string[]) => Promise<string[]>;
  /** The time, for the walk's wait after a failed lap. Default Date.now. */
  now?: () => number;
}

export interface KnowFiller {
  /** Something the owner did. Throws when locked, and when the latch of a person to forget can't be read. */
  nudge(event: KnowFillerEvent): Promise<void>;
  /** One look of the carrier's runtime: runs the marked viewers whose wait is over. Reads nothing when nothing is marked. */
  look(): Promise<void>;
  /** Once after an unlock. */
  repair(): Promise<void>;
  /** The marked viewers, for tests and for a screen that wants to say "still sending". */
  marked(): string[];
  /** A run started elsewhere threw: mark the viewer for the next look; `ask` makes that run answer their ASK. Reads and sends nothing. */
  owe(viewer: string, ask: boolean): void;
}

export function createKnowFiller(d: KnowFillerDeps): KnowFiller {
  const g = d.digest;
  if (g !== undefined && (typeof g?.clock?.read !== 'function' || typeof g.clock.write !== 'function' || typeof g.now !== 'function' || typeof g.session !== 'function')) {
    throw new TypeError('the periodic check needs its clock, the time and the session together');
  }
  /** viewer -> looks to wait after a failed try, looks left until the next, and whether that run owes an ASK its answer. */
  const marks = new Map<string, { wait: number; left: number; ask?: boolean }>();

  const requireUnlocked = (): void => { if (!d.unlocked()) throw new KnowFillerLockedError(); };

  /** One viewer; a letter that still waits afterwards marks them. `fresh` starts the wait again at one look. False when the run threw. */
  async function runOne(viewer: string, fresh: boolean, digest?: KnowDigestWindow): Promise<boolean> {
    let waiting: boolean;
    let ran = true;
    const had = marks.get(viewer);
    const run = digest ? d.sender.run(viewer, had?.ask ? { digest, ask: true } : { digest }) : had?.ask ? d.sender.run(viewer, { ask: true }) : d.sender.run(viewer);
    try { waiting = (await run).waiting; } catch (e) { if (digest && e instanceof KnowSharedReadError) throw e; waiting = true; ran = false; }
    if (!waiting) { marks.delete(viewer); return ran; }
    const wait = fresh || !had ? 1 : Math.min(had.wait * 2, KNOW_FILLER_MAX_WAIT_LOOKS);
    marks.set(viewer, had?.ask || marks.get(viewer)?.ask ? { wait, left: wait, ask: true } : { wait, left: wait });
    return ran;
  }

  /** When the next round may start: unknown until the clock was read once. */
  let roundAt: number | null = null;
  let rounding = false;
  /** Viewers a round could not ask or plan, each with the start of the oldest window they missed. In memory only: after a restart they wait for their next instant. */
  const missed = new Map<string, number>();

  /** One periodic-check round, if one is due. Never throws: a clock or a list that can't be read waits for the next try. */
  async function round(): Promise<void> {
    const digestDue = d.sender.digestDue;
    if (!g || !digestDue || rounding) return;
    const clock = g.clock;
    const begin = g.now();
    const session = g.session();
    // A time further away than one gap came from a clock that was ahead: it counts as unknown, so the stored time is read again.
    if (roundAt !== null && begin < roundAt && roundAt - begin <= KNOW_DIGEST_ROUND_GAP_MS) return;
    rounding = true;
    try {
      const stored = await clock.read();
      if (stored === null || stored > begin) {
        await clock.write(begin);
        roundAt = begin + KNOW_DIGEST_ROUND_GAP_MS;
        return;
      }
      roundAt = stored + KNOW_DIGEST_ROUND_GAP_MS;
      if (begin < roundAt) return;
      // Set before anything here can fail: a round that fails part way waits out the gap instead of going again at every look.
      roundAt = begin + KNOW_DIGEST_ROUND_GAP_MS;
      // ONE event of the fill's shared read: the list and every plan take the book from one read, and a viewer's "unsettled"
      // from it too. A shared read that fails ends the round here (the time was moved on above, the stored time is not).
      d.shared?.drop();
      const inRound = async (): Promise<boolean> => {
        const viewers = await d.viewers();
        for (let i = 0; i < viewers.length; i++) {
          if (i > 0 && i % KNOW_FILLER_REPAIR_SLICE === 0) await d.pause();
          if (!d.unlocked() || g.session() !== session) {
            roundAt = null; // cut short (a lock, or a lock and an unlock under it): nothing stored, the next round goes again
            return false;
          }
          const viewer = viewers[i];
          const window = { since: missed.get(viewer) ?? stored, now: begin };
          let due: boolean;
          try { due = await digestDue(viewer, window); } catch (e) {
            if (e instanceof KnowSharedReadError) throw e;
            missed.set(viewer, window.since);
            continue;
          }
          if (due && !(await runOne(viewer, true, window))) missed.set(viewer, window.since);
          else missed.delete(viewer);
        }
        const still = new Set(viewers);
        for (const viewer of [...missed.keys()]) if (!still.has(viewer)) missed.delete(viewer);
        return true;
      };
      let ended: boolean;
      try { ended = await (d.shared ? d.shared.event(inRound) : inRound()); } catch (e) {
        if (e instanceof KnowSharedReadError) return; // the stored time stays; roundAt keeps the gap
        throw e;
      }
      if (!ended) return;
      if (!d.unlocked() || g.session() !== session) { roundAt = null; return; }
      await clock.write(begin);
    } catch {
      // the clock or the book could not be read: the next look tries again
    } finally {
      rounding = false;
    }
  }

  /** Still the session this loop began in: unlocked, and no lock and unlock under it (when the fill gave a session). */
  const sameSession = (s: unknown): boolean => d.unlocked() && (!g || g.session() === s);

  /** One walk at a time: a look, a nudge or an unlock during a walk joins it, and it goes round once more. */
  let walking: Promise<void> | null = null;
  let again = false;
  /** An unlock's lap, asked for until that lap is STORED: a walk that fails before it, or a session that ends, leaves it asked for. */
  let unlockOwed = false;
  /** An unlock or a nudge has come since the last walk began: that one walk doesn't wait. */
  let fresh = false;
  /** The mark's stored bytes at the last look that opened it: the same bytes again = nothing new. */
  let lastSeen: string | null | undefined;
  /** The last lap ended with a viewer not done: the mark stays owed although its bytes did not change. */
  let owedInMemory = false;
  /** A nudge asks for a whole lap, whether or not its cause wrote a mark: until that lap is stored, as above. */
  let wanted = false;
  /** Who had their row opened and their ASK since the last unlock; null before the first unlock. */
  let asked: Set<string> | null = null;
  /** After a lap with somebody not done: a look walks again only after this, unless the mark's bytes changed or an unlock came. */
  let waitMs = 0;
  let waitUntil = 0;
  const nowMs = (): number => (d.now ?? Date.now)();

  const failed = (): void => {
    waitMs = waitMs === 0 ? KNOW_WALK_WAIT_MS : Math.min(waitMs * 2, KNOW_WALK_MAX_WAIT_MS);
    waitUntil = nowMs() + waitMs;
  };

  function walk(fromUnlock: boolean): Promise<void> {
    if (fromUnlock) unlockOwed = fresh = true;
    if (walking) {
      again = true;
      return walking;
    }
    walking = (async () => {
      try {
        do {
          again = false;
          const s = g?.session();
          try { await walkOnce(); } catch (e) {
            // A lock in the middle: the rows refuse to be written. Not an error of the act that began the walk: the unlock goes on with it.
            if (sameSession(s)) {
              failed(); // the book or a row can't be read: the looks wait as after a lap with somebody not done
              throw e;
            }
            owedInMemory = true;
            if (!again || !unlockOwed) break; // an unlock came under the walk: its own lap begins now
          }
        } while (again && d.unlocked());
      } finally {
        walking = null;
      }
    })();
    return walking;
  }

  /** One viewer of a lap: done = ran, nothing waits. After an unlock their row is opened and asked first, once. */
  async function step(viewer: string): Promise<boolean> {
    if (asked && !asked.has(viewer)) {
      let row: 'open' | 'latched';
      try { row = await d.receiver.openKnowRow(viewer); } catch { return false; } // not run: counts like a throw
      asked.add(viewer);
      if (row !== 'open') return true; // latched: never run, counts as done
      try { await d.receiver.askForEmptyKnowRows([viewer]); } catch { /* the empty row stays the sign that a table is owed */ }
    }
    return (await runOne(viewer, true)) && !marks.has(viewer);
  }

  async function walkOnce(): Promise<void> {
    const p = d.owed?.();
    if (!p) return;
    const s = g?.session();
    // The mark is read first, before the shared read is dropped and the book is read.
    const whole = unlockOwed || wanted; // a new lap, never the rest of an old one
    if (whole) owedInMemory = true;
    if (fresh) { fresh = false; waitMs = 0; }
    let raw = await p.peek();
    if (raw === lastSeen && !owedInMemory) return;
    if (raw === lastSeen && waitMs > 0 && nowMs() < waitUntil) return; // a failed lap waits; a new mark ends the wait
    let o = await p.open(raw);
    if (unlockOwed || o === null) {
      // Every unlock begins a new lap (and a missing or unreadable mark gets a value a lap can be compared by). A renew that
      // loses met an act that marked meanwhile: that value is just as fresh, so the walk goes on with it.
      for (;;) {
        const r = await p.renew(raw);
        if (r !== null) { raw = r; break; }
        if (!sameSession(s)) return;
        raw = await p.peek();
        const seen = await p.open(raw);
        if (seen?.owed) break;
      }
      o = await p.open(raw);
      if (o === null) return;
    }
    lastSeen = raw;
    if (!o.owed && !owedInMemory) return;
    owedInMemory = true; // until this lap has ended clean: a book that can't be read, or a lost write, must not read as "nothing new"
    const opened = raw;
    if (opened === null) return; // an owed mark always has a stored value; a missing one was renewed above
    const mark = o.mark;
    let { raw: lr, lap } = await p.readLap();
    if (whole || !lap || lap.mark !== mark) {
      const place = lap ? lap.last : '';
      lap = { mark, start: place, last: place };
      lr = await p.writeLap(lr, lap);
      if (lr === null) return;
      unlockOwed = wanted = false; // stored: this lap reads the book after everything that asked for it
    }
    d.shared?.drop();
    const pass = async (): Promise<boolean | null> => {
      let l = lap as KnowLap;
      const viewers = [...(await d.viewers())].sort();
      // Sorted order from the first id after the place, round to the lap's start: the start itself runs again (it was done
      // under the old mark); a start that left the book ends the lap where it stood. start = last = a whole round.
      const key = (v: string): [number, string] => [v > l.last ? 0 : 1, v];
      const before = (a: [number, string], b: [number, string]): boolean => a[0] < b[0] || (a[0] === b[0] && a[1] <= b[1]);
      const end = key(l.start);
      const todo = viewers.filter((v) => l.start === l.last || before(key(v), end)).sort((a, b) => (before(key(a), key(b)) ? -1 : 1));
      let clean = true;
      for (let i = 0; i < todo.length; i++) {
        if (i > 0 && i % KNOW_FILLER_REPAIR_SLICE === 0) await d.pause();
        if (!sameSession(s)) return null;
        const viewer = todo[i];
        // A viewer not done doesn't stop the walk: the lap begins again at them, so it must come round past them again.
        if (await step(viewer)) l = { ...l, last: viewer };
        else { l = { ...l, start: viewer, last: viewer }; clean = false; }
        lr = await p.writeLap(lr, l);
        if (lr === null) return null;
      }
      return clean;
    };
    const clean = await (d.shared ? d.shared.event(pass) : pass());
    if (clean === null) { owedInMemory = true; return; } // stopped: the place survives, the next look goes on (short visits add up)
    if (!clean) {
      owedInMemory = true;
      failed();
      return;
    }
    owedInMemory = false;
    waitMs = 0;
    // Only the value this walk opened: a newer mark stands, and the clear loses to it: one more lap.
    if (!(await p.clear(opened))) again = true;
  }

  async function runAll(except: string | null): Promise<void> {
    const s = g?.session();
    for (const viewer of await d.viewers()) {
      if (viewer === except) continue;
      if (!sameSession(s)) return; // locked meanwhile: the unlock repair takes it from here
      await runOne(viewer, true);
    }
  }

  async function handle(event: KnowFillerEvent): Promise<void> {
    if (event.kind === 'gone') {
      // Nothing goes to this person at this moment, of any kind: their row is deleted, never run.
      if ((await d.latched(event.contact)) !== true) throw new Error('a Block or a Remove latches before the Know filler is told');
      marks.delete(event.contact);
      await d.forgetRow(event.contact);
      await d.receiver.forgetKnowPeer(event.contact);
      if (d.owed) wanted = fresh = true;
      await (d.owed ? walk(false) : runAll(event.contact));
      return;
    }
    if (event.kind === 'linked') {
      if ((await d.receiver.openKnowRow(event.contact)) === 'open') {
        // An ASK that can't be sent now (no key yet, the carrier refuses) must not stop the tables: the empty row stays the sign that one is owed.
        try { await d.receiver.askForEmptyKnowRows([event.contact]); } catch { /* the repair after the next unlock asks again */ }
      }
    }
    // 'shown' and 'held' change nothing here themselves: every viewer is planned again from what is stored now.
    if (d.owed) wanted = fresh = true;
    await (d.owed ? walk(false) : runAll(null));
  }

  return {
    async nudge(event) {
      requireUnlocked();
      // Something changed: no plan from here on may take its answers from a read made before this.
      d.shared?.drop();
      await (d.shared ? d.shared.event(() => handle(event)) : handle(event));
    },

    async look() {
      if (!d.unlocked()) return;
      const s = g?.session();
      const lines = d.pairs?.look(() => d.viewers(), () => sameSession(s));
      if (lines) {
        await lines;
        if (!sameSession(s)) return;
      }
      await round();
      if (!sameSession(s)) return;
      // The marked viewers' own retries first: a viewer the walk below marks waits for its next look, as today.
      for (const [viewer, m] of [...marks]) {
        m.left -= 1;
        if (m.left > 0) continue;
        if (!sameSession(s)) return;
        await runOne(viewer, false);
      }
      if (d.owed && sameSession(s)) await walk(false);
    },

    async repair() {
      requireUnlocked();
      const s = g?.session();
      d.pairs?.want();
      const viewers = await d.viewers();
      await d.pairs?.fill(viewers, () => sameSession(s));
      if (d.owed) {
        asked = new Set();
        // Letters already waiting first, each by a normal run (plan, then send), before any other viewer's plan.
        let first: string[] = [];
        try { first = (await d.waiting?.(viewers)) ?? []; } catch { /* the walk below runs everybody anyway */ }
        for (const viewer of first) {
          if (!sameSession(s)) return;
          await runOne(viewer, true);
        }
        if (sameSession(s)) await walk(true);
        if (sameSession(s)) await round();
        return;
      }
      for (let i = 0; i < viewers.length; i++) {
        if (i > 0 && i % KNOW_FILLER_REPAIR_SLICE === 0) await d.pause();
        if (!sameSession(s)) return;
        const viewer = viewers[i];
        // One contact at a time, nothing held across the awaits: a message can be handled in between.
        let row: 'open' | 'latched';
        try { row = await d.receiver.openKnowRow(viewer); } catch { continue; } // a latch or a row that can't be read now: the next unlock tries again
        if (row !== 'open') continue;
        try { await d.receiver.askForEmptyKnowRows([viewer]); } catch { /* the empty row stays the sign that a table is owed */ }
        await runOne(viewer, true);
      }
      if (sameSession(s)) await round();
    },

    marked() {
      return [...marks.keys()];
    },

    owe(viewer, ask) {
      const had = marks.get(viewer);
      marks.set(viewer, ask || had?.ask ? { wait: 1, left: 1, ask: true } : { wait: 1, left: 1 });
    },
  };
}
