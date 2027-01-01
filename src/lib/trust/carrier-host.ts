// src/lib/trust/carrier-host.ts
// The one place that BUILDS the update carrier for the active owner and hands it to the Know fill, and that starts and stops it from the
// session's lock and unlock notices (carrier-runtime.ts decides WHEN it runs: one carrier per owner per device, a verified unlock only).
// What a caller may rely on:
//  - current() is not null ONLY while this tab holds the owner's lock AND its start has finished (the repair pass over the book was tried).
//    Waiting for the lock, building, or a build that threw: null. So two tabs never both say yes.
//  - Every lock and every identity switch (the store fires the lock notice from both) ends the run, and so does an unlock notice for
//    another owner, an unlock that did not verify the owner, or an owner with no transport bound. The Know fill is dropped then.
//  - A carrier somebody kept after its run ended is dead: every method throws "carrier stopped" before it reaches a store. It does not
//    lean on the store's ports happening to refuse. The carrier's store ports go through the same guard, so a call already in flight
//    when the run ends is refused at its next store step and leaves the rows as they were; only a write that had already begun finishes.
//  - The carrier's tick is followed by the Know look, its repair by the Know repair; a Know step that throws never stops the carrier's.
// The transport (how a cell leaves and arrives) and the pair's break counter are PORTS: their app side is built elsewhere. With no
// transport for an owner, nothing starts. DARK: nothing in the app calls createCarrierHost yet; switching it on is a separate step.
import { createCarrierRuntime, type CarrierLocks, type CarrierRuntime } from '../carrier/carrier-runtime';
import { createCarrierKeys } from '../carrier/carrier-keys';
import { createUpdateCarrier, type CarrierTransport, type UpdateCarrier } from '../carrier/update-carrier';
import { createCarrierKeyPorts, createCarrierStorePorts, isOwnerVerifiedBySession } from '../identity/client-store';
import { subscribeSessionLock, subscribeSessionUnlock } from '../identity/session-lock-listeners';
import { createKnowFill, type KnowFill } from './know-fill';
import { createRunReports, type KnowReport, type RunReports } from './carrier-reports';
import { NO_KNOW_PAIRS } from './know-pairs';
import type { KnowPairsRead } from './peer-trust-chords';
import { replaceableLineLetter } from './line-visibility/wire';
import { KNOW_FEATURE, KNOW_FULL_FEATURE } from './know-wiring';

type HostKnow = Pick<KnowFill, 'filler' | 'drop' | 'book'> & Partial<Pick<KnowFill, 'pairs'>>;
export type CarrierGuard = <T extends object>(ports: T) => T;

export interface CarrierHostDeps {
  /** How a cell leaves this phone and arrives, for this owner. null = not bound: nothing is built and nothing starts. */
  transportFor(owner: string): CarrierTransport | null;
  /** The pair's current break counter, for this owner's carrier. */
  gOf(owner: string): (peer: string) => Promise<number>;
  locks: CarrierLocks;
  now(): number;
  /** Run fn after ms; returns a cancel. */
  schedule(fn: () => void, ms: number): () => void;
  /** Tests only; the app leaves these out. */
  verified?(owner: string): boolean;
  make?(owner: string, transport: CarrierTransport, guard: CarrierGuard, reports: RunReports, onPairs: () => void): { carrier: UpdateCarrier; know: HostKnow };
  sessions?: { onUnlock(tell: (owner: string | null) => void): () => void; onLock(tell: () => void): () => void };
}

export interface CarrierHost {
  runtime: CarrierRuntime;
  /** The carrier and Know fill of the run this tab holds, once its start finished; else null. Never kept across a lock or a switch. */
  current(): { owner: string; carrier: UpdateCarrier; know: HostKnow } | null;
  /** What the owner should be told about this tab's run (carrier-reports.ts); null without one. */
  report(): KnowReport | null;
  /** Does only linking again help with this person? Read from the carrier's standing flag, so a new run knows it too. Null = nobody can say: no run here, a read that failed, or a run that ended while it was asked. A yes is asked again about once a minute until it ends, and the end is told. */
  linkAgain(peer: string): Promise<boolean | null>;
  /** Called when report() has another answer, the end of a run included. Returns the way to stop. */
  onReport(told: () => void): () => void;
  /** Know's lines for the map (know-pairs.ts): "unreadable" without a run in this tab, after a lock or a switch, and until the stored tables were read once. */
  pairs(): KnowPairsRead;
  /** When the first pass over the stored tables that is at work now began; null while none is. */
  readingSince(): number | null;
  /** Called when pairs() or readingSince() has another answer; the end of a run is told in the same step. Returns the way to stop. */
  onPairs(told: () => void): () => void;
  /** Something failed that may have been the book: it is read after the next look. */
  doubtBook(): void;
  /** Stops listening to the session and ends the run. */
  dispose(): void;
}

type Run = { owner: string; carrier: UpdateCarrier; know: HostKnow; flag: { dead: boolean }; ready: boolean; reports: RunReports };

// Every method of `raw`, and of any object it holds (the store's due index), throws once the run is dead, before it does anything.
function guarded<T extends object>(raw: T, run: { dead: boolean }): T {
  return new Proxy(raw, {
    get(target, prop, receiver) {
      const value = Reflect.get(target, prop, receiver);
      if (typeof value === 'function') {
        return (...args: unknown[]) => {
          if (run.dead) throw new Error('carrier stopped');
          return (value as (...a: unknown[]) => unknown).apply(target, args);
        };
      }
      if (value !== null && typeof value === 'object' && !ArrayBuffer.isView(value) && !(value instanceof Promise)) return guarded(value, run);
      return value;
    },
  });
}

function makeParts(owner: string, transport: CarrierTransport, guard: CarrierGuard, gOf: (peer: string) => Promise<number>, now: () => number, reports: RunReports, onPairs: () => void) {
  const raw = createCarrierStorePorts(owner);
  const stores = { store: guard(raw.store), device: guard(raw.device), repairs: guard(raw.repairs) };
  const carrier = guard(createUpdateCarrier({
    me: owner,
    // Know's letters die with their key set: after a new pair key the moved ones would apply an old table again (a hidden tie lit again);
    // the plan that sees the new key (keyMark) sends a whole table instead.
    diesWithSet: [KNOW_FEATURE, KNOW_FULL_FEATURE],
    replaceable: replaceableLineLetter,
    keys: createCarrierKeys(createCarrierKeyPorts(owner)), // the plain list, which throws when it can't tell; never the fill's guarded one (no-keys-answer.test.ts)
    transport,
    store: stores.store,
    device: stores.device,
    repairs: stores.repairs,
    gOf,
    now,
    features: [KNOW_FEATURE, KNOW_FULL_FEATURE],
  }));
  // Each of the carrier's reports has a listener here: one without any stays owed, and its row is written again at every look.
  carrier.onRelinkNeeded(async () => { reports.onLinkAgain(); });
  carrier.onResetHeld(async (why) => { reports.onStuck(why); });
  carrier.onPeerRestored(async () => { /* nothing to tell: a phone that restored asks for its table by itself */ });
  return { carrier, know: createKnowFill(owner, carrier, { now, onCut: reports.onCut, onUnreadable: reports.onUnreadable, onPairs }) };
}

export function createCarrierHost(d: CarrierHostDeps): CarrierHost {
  const verified = d.verified ?? isOwnerVerifiedBySession;
  let run: Run | null = null;
  let wanted: string | null = null;
  const listeners = new Set<() => void>();
  const pairListeners = new Set<() => void>();
  const pairsChanged = (): void => { for (const told of [...pairListeners]) { try { told(); } catch { /* the listener's own fault */ } } };
  const changed = (): void => { for (const told of [...listeners]) { try { told(); } catch { /* the listener's own fault */ } } };

  function end(): void {
    const r = run;
    run = null;
    if (!r) return;
    r.flag.dead = true;
    try { r.know.drop(); } catch { /* dropping must never block a lock */ }
    try { r.know.pairs?.end(); } catch { /* nor this */ }
    pairsChanged(); // the lines go in the same step as the lock
    changed();
  }

  const runtime = createCarrierRuntime({
    verified,
    build(owner) {
      end();
      const transport = d.transportFor(owner);
      if (!transport) throw new Error('no transport');
      const flag = { dead: false };
      const guard: CarrierGuard = (x) => guarded(x, flag);
      const reports = createRunReports(() => { if (!flag.dead) changed(); });
      const parts = (d.make ?? ((o, t, g, n, p) => makeParts(o, t, g, d.gOf(o), d.now, n, p)))(owner, transport, guard, reports, () => { if (!flag.dead) pairsChanged(); });
      const r: Run = { owner, carrier: guard(parts.carrier), know: parts.know, flag, ready: false, reports };
      run = r;
      return {
        async tick(now) {
          r.ready = true;
          let failed: unknown = null;
          try { await r.carrier.tick(now); } catch (e) { failed = e; }
          if (!flag.dead) { try { await r.know.filler.look(); } catch { /* dropped: the next look runs on time */ } }
          if (!flag.dead) {
            await reports.check({
              book: async () => r.know.book(), noAnswers: async (at) => r.carrier.relayHealthNotice(at),
              waiting: () => r.know.filler.marked().length > 0, relink: async (peer) => r.carrier.relinkReading(peer),
            }, now);
          }
          if (failed) throw failed;
        },
        async repair(peers, now) {
          try {
            const answer = await r.carrier.repair(peers, now);
            if (!flag.dead) { try { await r.know.filler.repair(); } catch { /* the guard on each visit repairs what this missed */ } }
            return answer;
          } finally {
            r.ready = true;
          }
        },
      };
    },
    async knownPeers(owner) {
      const r = run;
      if (!r || r.owner !== owner) return [];
      try {
        const book = await r.know.book();
        r.reports.onBook(true);
        return book.map((e) => e.peer);
      } catch (e) {
        r.reports.onBook(false);
        throw e;
      }
    },
    locks: d.locks,
    now: d.now,
    schedule: d.schedule,
  });

  function onUnlock(owner: string | null): void {
    if (owner === null || !verified(owner) || !d.transportFor(owner)) {
      wanted = null;
      end();
      runtime.onLock();
      return;
    }
    if (owner === wanted) return;
    wanted = owner;
    end();
    runtime.onUnlock(owner);
  }
  function onLock(): void {
    wanted = null;
    end();
    runtime.onLock();
  }

  const s = d.sessions ?? { onUnlock: subscribeSessionUnlock, onLock: subscribeSessionLock };
  const offUnlock = s.onUnlock(onUnlock);
  const offLock = s.onLock(onLock);

  return {
    runtime,
    current() {
      const r = run;
      if (!r || r.flag.dead || !r.ready || runtime.running() !== r.owner) return null;
      return { owner: r.owner, carrier: r.carrier, know: r.know };
    },
    report() { return run && !run.flag.dead ? run.reports.read() : null; },
    async linkAgain(peer) {
      const r = run;
      if (!r || r.flag.dead || !r.ready) return null;
      try {
        const yes = await r.carrier.relinkReading(peer);
        if (r.flag.dead) return null;
        r.reports.onLinkSaid(peer, yes);
        return yes;
      } catch { return null; }
    },
    onReport(told) { listeners.add(told); return () => { listeners.delete(told); }; },
    pairs() { return run && !run.flag.dead ? run.know.pairs?.read() ?? NO_KNOW_PAIRS : NO_KNOW_PAIRS; },
    readingSince() { return run && !run.flag.dead ? run.know.pairs?.readingSince() ?? null : null; },
    onPairs(told) { pairListeners.add(told); return () => { pairListeners.delete(told); }; },
    doubtBook() { run?.reports.doubtBook(); },
    dispose() {
      offUnlock();
      offLock();
      onLock();
    },
  };
}
