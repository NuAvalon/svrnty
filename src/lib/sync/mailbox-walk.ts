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
  passKey: string; // the passes this was judged under; any other key = all of it is void
}

export interface WalkMemory {
  /** The places kept for this mailbox, and the way to replace them (null = the mailbox fits in one round, or nothing kept is true any more). */
  open(mailboxId: string): { places: WalkPlaces | null; save(next: WalkPlaces | null): void };
}
/** In memory only. `stamp` changes at every session lock: what was kept before is gone, and a round that began before can write nothing after. */
export function createWalkMemory(stamp: () => number = () => 0): WalkMemory {
  let kept: { mailboxId: string; stamp: number; places: WalkPlaces } | null = null;
  return {
    open: (mailboxId) => {
      const at = stamp();
      return {
        places: kept && kept.mailboxId === mailboxId && kept.stamp === at ? kept.places : null,
        save: (places) => {
          if (stamp() === at) kept = places ? { mailboxId, stamp: at, places } : null;
        },
      };
    },
  };
}

export interface WalkControl {
  startedAt?: number; // by `clock`; default = when the round begins. The v2 cycle passes the moment its own 30 s began
  clock?: () => number;
  share?: RequestShare; // omit = no request limit
  memory?: WalkMemory; // omit = every round begins at the start, and no byte limit (it would never get past letters that stay)
}
