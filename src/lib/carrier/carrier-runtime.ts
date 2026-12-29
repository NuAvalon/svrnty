// src/lib/carrier/carrier-runtime.ts
// When the update carrier RUNS. One carrier per owner per device: a tab asks for the browser lock "svrnty-carrier:<owner>" only
// after an unlock that VERIFIED that owner (a mistyped passphrase opens another, empty generation and starts nothing), and waits for it; the
// tab holding it runs the carrier, the others send nothing themselves. Lock, restore, import and switch all reach stop(), which releases the
// lock, so a tab that locked but stayed open never keeps it, and a lock request still waiting is withdrawn. Under the lock: repair() once over
// the known contacts, then a look every TICK_MS (the due index keeps an idle look to a few ms and no row opened). The DOORBELL only means
// "look now": the listener never reads the message, at most one look is in flight, and looks are at least DOORBELL_GAP_MS apart, so a flood of
// rings gives a few looks. A look that throws is dropped (no screen shows an error's text) and the next one runs on time. Nothing calls this
// yet: switching it on is a separate step.
import type { UpdateCarrier } from './update-carrier';

export const TICK_MS = 5_000;
export const DOORBELL_GAP_MS = 250;
export const carrierLockName = (owner: string) => `svrnty-carrier:${owner}`;

/** The part of the Web Locks API the runtime uses (navigator.locks): exclusive, queued, withdrawn by its signal. */
export interface CarrierLocks {
  request(name: string, opts: { signal: AbortSignal }, cb: () => Promise<void>): Promise<void>;
}

export interface CarrierRuntimeDeps {
  /** Did this session's unlock verify the owner (their records open under the key)? */
  verified(owner: string): boolean;
  /** A carrier for this owner, over this unlock's ports. */
  build(owner: string): Pick<UpdateCarrier, 'tick' | 'repair'> & {
    /** Other work of this owner that waits for its time, asked at every look after the tick. Must cost next to nothing when none is due. */
    due?(now: number): Promise<void>;
  };
  /** The owner's known contacts, for the one repair pass at start. */
  knownPeers(owner: string): Promise<string[]>;
  locks: CarrierLocks;
  now(): number;
  /** Run fn after ms; returns a cancel. */
  schedule(fn: () => void, ms: number): () => void;
}

export interface CarrierRuntime {
  /** The session unlocked, or switched while unlocked, to this owner (null when unknown). */
  onUnlock(owner: string | null): void;
  /** The session locked, or the identity is switching (restore and import route through it). */
  onLock(): void;
  /** The doorbell: look now. Takes nothing, so no message can say what to send. */
  ring(): void;
  /** The owner this tab is running the carrier for, or null (waiting for the lock counts as not running). */
  running(): string | null;
  /** How often `due` threw since this tab opened. A number only: no screen shows an error's text. */
  dueDropped(): number;
}

export function createCarrierRuntime(d: CarrierRuntimeDeps): CarrierRuntime {
  let gen = 0;
  let wanted: string | null = null;
  let holder: string | null = null;
  let dueDropped = 0;
  let stop: (() => void) | null = null;
  let ringNow: (() => void) | null = null;

  function halt(): void {
    gen += 1;
    wanted = null;
    holder = null;
    ringNow = null;
    const s = stop;
    stop = null;
    s?.();
  }

  function start(owner: string): void {
    halt();
    wanted = owner;
    const my = gen;
    const ctrl = new AbortController();
    let release!: () => void;
    const held = new Promise<void>((r) => { release = r; });
    let cancelTimer: (() => void) | null = null;
    stop = () => {
      ctrl.abort();
      cancelTimer?.();
      cancelTimer = null;
      release();
    };
    const live = () => my === gen;
    d.locks
      .request(carrierLockName(owner), { signal: ctrl.signal }, async () => {
        if (!live() || !d.verified(owner)) return; // a grant can arrive after a lock or a switch: ask again, under the lock
        const carrier = d.build(owner);
        holder = owner;
        let inFlight = false;
        let again = false;
        let last = -Infinity;
        let dueAt = Infinity;
        let current: Promise<void> = Promise.resolve(); // the look in flight, if any
        const arm = (at: number) => {
          if (!live() || at >= dueAt) return;
          cancelTimer?.();
          dueAt = at;
          cancelTimer = d.schedule(() => {
            cancelTimer = null;
            dueAt = Infinity;
            void look();
          }, Math.max(0, at - d.now()));
        };
        const look = async (): Promise<void> => {
          if (!live()) return;
          if (inFlight) { again = true; return; }
          inFlight = true;
          current = Promise.resolve().then(() => carrier.tick(d.now())).then(
            () => undefined,
            () => undefined, // dropped: the next look runs on time
          ).then(() => (live() ? carrier.due?.(d.now()) : undefined)).then(
            () => undefined,
            () => { dueDropped += 1; }, // dropped on its own, and counted: neither the tick nor this one stops the other
          );
          await current;
          inFlight = false;
          last = d.now();
          if (!live()) return;
          const soon = again;
          again = false;
          arm(soon ? last + DOORBELL_GAP_MS : last + TICK_MS);
        };
        try {
          await carrier.repair(await d.knownPeers(owner), d.now());
        } catch {
          // a failed repair pass leaves the rows to the guard on each visit
        }
        if (!live()) return;
        // The doorbell is answered only from here on: a ring during the repair above is dropped, and nothing is lost, the first look runs next.
        ringNow = () => {
          if (!live()) return;
          arm(Math.max(d.now(), last + DOORBELL_GAP_MS)); // a ring during a look lands in look(): one more after it
        };
        void look();
        await held;
        await current; // a look still in flight finishes under the lock: never two carriers for one owner
      })
      .catch(() => {
        // withdrawn (AbortError) or the lock manager refused: nothing runs
      });
  }

  return {
    onUnlock(owner) {
      if (owner === null || !d.verified(owner)) {
        halt();
        return;
      }
      if (owner === wanted) return;
      start(owner);
    },
    onLock() {
      halt();
    },
    ring() {
      ringNow?.();
    },
    running() {
      return holder;
    },
    dueDropped() {
      return dueDropped;
    },
  };
}

/** The browser's lock manager, or null where there is none (then the carrier does not run: never two carriers for lack of a lock). */
export function navigatorCarrierLocks(): CarrierLocks | null {
  const locks = (globalThis.navigator as { locks?: { request: (n: string, o: { signal: AbortSignal }, cb: () => Promise<void>) => Promise<void> } } | undefined)?.locks;
  return locks ? { request: (n, o, cb) => locks.request(n, o, cb) } : null;
}

/** Ring the runtime on every message on this same-origin channel. The listener never reads the message. Returns a close. */
export function listenCarrierDoorbell(channelName: string, runtime: Pick<CarrierRuntime, 'ring'>): () => void {
  const ch = new BroadcastChannel(channelName);
  ch.onmessage = () => runtime.ring();
  return () => ch.close();
}
