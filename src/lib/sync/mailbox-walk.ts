// src/lib/sync/mailbox-walk.ts
// What bounds one round over a mailbox that is collected in pages (consume-mailbox.ts), and what a poller remembers between rounds when the
// mailbox doesn't fit in one: the time budget, the request share, the two places. Pure: no storage, no network, no browser code.

/** One round takes no new letter and no new page after this. The v2 cycle is cut at 30 s, so the closing steps always get their turn. */
export const WALK_BUDGET_MS = 20_000;
/** Requests a minute for one road (v1 or v2), over all of its polls and acks. Fixed shares, never one pot: a relay that fills the v1 mailbox must not see which blinded mailbox slows down. */
export const REQUESTS_PER_MINUTE = 90;
/** A page and the acks it can need (48 letters, 20 to an ack). A page is asked for only when there is room for all of it. */
export const PAGE_COST = 4;

/** One round takes in no further page after this much: everything a round remembers (the letters it holds, the gate's own notes on each) is bounded by it. A page is at most 1 MiB, or one letter. */
export const WALK_MAX_BYTES = 16 * 1024 * 1024;

/** Never goes back, unlike the wall clock. */
export const monotonicMs = (): number => performance.now();

export interface RequestShare {
  free(): number;
  use(): void; // always counts, never refuses: an ack that is due is sent
}
export function createRequestShare(max: number = REQUESTS_PER_MINUTE, clock: () => number = monotonicMs): RequestShare {
  let used: number[] = [];
  return {
    free: () => {
      const from = clock() - 60_000;
      used = used.filter((t) => t > from);
      return Math.max(0, max - used.length);
    },
    use: () => {
      used.push(clock());
    },
  };
}

/** A letter under a pass this book does not have, remembered by id and size only. `lap` = the last lap it was seen in. */
export interface CarriedLetter { id: string; bytes: number; lap: number }
/** A letter that stays because its date is outside the window, and the pass it came under. In memory only, like everything here. `lap` as above. */
export interface MisdatedLetter { passId: string; lap: number; spare?: true /* beside the pass's own room, see `undecided` */ }

/**
 * Where the rounds stand in a mailbox that doesn't fit in one. Both places name the last letter HANDLED that is still at the relay ('' = the start).
 * `tail`: behind it only new letters come. `lap`: how far the present lap over the letters that stay has come.
 */
export interface WalkPlaces {
  tail: string;
  lap: string;
  lapNo: number;
  lapFirst: boolean; // the last round began at the tail and did not get to its lap: the next one begins with the lap. In turn, so neither starves the other
  carried: ReadonlyMap<string, CarriedLetter>;
  misdated: ReadonlyMap<string, MisdatedLetter>; // by letter id
  passKey: string; // the passes this was judged under; any other key = all of it is void
}

/** A full round again after this long, whatever is remembered: a net for a place that is wrong. */
export const FULL_ROUND_EVERY_MS = 15 * 60_000;
/**
 * Letters that stay with no wait of their own (a local fault, a date outside the window, a write or an ack that failed; also a held one the retry schedule
 * has no room for) are offered again after this. A full round that gets none of them off the relay doubles the pause, up to FULL_ROUND_EVERY_MS.
 */
export const OFFER_AGAIN_MS = 5_000;
/** A NEW letter of that kind starts the short pause again, but only once in this time: else a letter every few seconds would keep the full rounds coming. */
export const RESTART_PAUSE_MS = 60_000;

/**
 * What a COMPLETE round left on the relay. While none of it can have changed, the next rounds are SHORT: they ask only for what came in behind the
 * last of these letters, one request and none of their bytes. A short round is never COMPLETE, so it forgets nothing.
 * `why` a letter stays says what brings a full round back: 'timed' = its own retry schedule, 'key' = this device's hybrid key was missing,
 * 'pass' = a pass this book doesn't have (`passKey` covers it), 'soon' = anything else.
 */
export interface StayingLetter { why: 'timed' | 'key' | 'pass' | 'soon' | 'left' /* for another tab: asked for again when this one can take it */; held: boolean; expiresAt?: unknown; past?: boolean /* its date had passed when it was last seen: the relay still had it, so the date brings no further round */ }
export interface RestPlace {
  tail: string; // the last of them
  letters: ReadonlyMap<string, StayingLetter>;
  carried: ReadonlyMap<string, CarriedLetter>;
  misdated: ReadonlyMap<string, MisdatedLetter>;
  passKey: string;
  fullAt: number; // when the last full round ended, by the walk's clock (never the wall clock: one that is set back would switch the net off)
  pause: number; // how long the 'soon' letters wait for the next full round
  helpAt: number; // something was stored: one full round for the 'soon' letters at this time, whatever the pause (Infinity = none)
  helpedAt: number; // when that was last granted: once in RESTART_PAUSE_MS
  restartedAt: number; // when a new letter last made that pause short again
  epoch: number | undefined; // v2: the epoch those letters were judged in
}

export interface WalkMemory {
  /** The places kept for this mailbox, and the way to replace them (null = the mailbox fits in one round, or nothing kept is true any more). */
  open(mailboxId: string): { places: WalkPlaces | null; save(next: WalkPlaces | null): void; rest: RestPlace | null; saveRest(next: RestPlace | null): void;
    /** Ids of letters this device could not judge in some round (a local fault). A newer letter may have taken their room then, so later they get one beside it. Kept until a lock, whatever else is dropped. */
    undecided: Set<string> };
}
/**
 * In memory only. `stamp` changes at every session lock: what was kept before is gone, and a round that began before can write nothing after.
 * `looked` changes when another round over the same mailbox may have taken letters off the relay (pull-to-refresh): what a complete round left is then
 * no longer known, also for a round that is under way. The places in a big mailbox stay true.
 */
export function createWalkMemory(stamp: () => number = () => 0, looked: () => number = () => 0): WalkMemory {
  let kept: { mailboxId: string; stamp: number; looked: number; places: WalkPlaces | null; rest: RestPlace | null } | null = null; // one of the two, never both
  let undecided: { mailboxId: string; stamp: number; ids: Set<string> } | null = null;
  return {
    open: (mailboxId) => {
      const at = stamp();
      if (!undecided || undecided.mailboxId !== mailboxId || undecided.stamp !== at) undecided = { mailboxId, stamp: at, ids: new Set() };
      const seen = looked();
      return {
        undecided: undecided.ids,
        places: kept && kept.mailboxId === mailboxId && kept.stamp === at ? kept.places : null,
        rest: kept && kept.mailboxId === mailboxId && kept.stamp === at && kept.looked === seen ? kept.rest : null,
        save: (places) => {
          if (stamp() === at) kept = places ? { mailboxId, stamp: at, looked: seen, places, rest: null } : null;
        },
        saveRest: (rest) => {
          if (stamp() === at) kept = rest ? { mailboxId, stamp: at, looked: seen, places: null, rest } : null;
        },
      };
    },
  };
}

export interface WalkControl {
  startedAt?: number; // by `clock`; default = when the round begins. The v2 cycle passes the moment its own 30 s began
  clock?: () => number;
  share?: RequestShare; // omit = no request limit
  whole?: true; // the person asked: this round begins at the start and leaves nothing for a short one
  memory?: WalkMemory; // omit = every round begins at the start, and no byte limit (it would never get past letters that stay)
}
