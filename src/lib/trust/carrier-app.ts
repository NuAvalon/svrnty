// src/lib/trust/carrier-app.ts
// The app's side of Know: builds THE carrier host of this page and hands the poll its port. Off in every shipped app (know-live.ts): then nothing here is built,
// no lock is asked for, and the poll's call is the same call as without this file.
//
//  - ONE HOST PER PAGE. A second call gives the first one back. The host itself follows every lock, unlock and switch of identity (carrier-host.ts).
//  - IN A BROWSER ONLY. Without a window (a server render) or without the browser's lock manager nothing is built. Letters for the carrier then stay at the relay,
//    unclaimed, until another tab or a newer browser runs it; `noLocks` in the counts says so.
//  - AN UNLOCK BEFORE THIS CALL IS NOT MISSED: the owner who is active now is told to the host once, unless a lock, a switch or a newer notice came first.
//  - A NEW, RESTORED OR IMPORTED IDENTITY starts at once: the unlock came before its keys, so the session's proof is asked again for it before the host is told.
//  - SOMETHING CHANGED: whoever shows, links, blocks or removes somebody calls nudge() after their own write. It never throws, never waits and never slows the act.
//    With the run in this tab the event goes to the Know filler. Without it (another tab holds the lock, or the run here is still starting) the tabs are told only THAT
//    something changed, never what or whom, and the one with the run walks the whole book as after an unlock. Locked: nothing, the next unlock's walk finds it.
//    A person removed in another tab keeps their waiting Know row until then; the latch, not that row, is what keeps their letters here.
//  - WHAT LEAVES IT: whether it runs, a ring, a nudge, the port for the poll and the counts. Never the runtime: whoever could call its onLock() would leave a kept carrier alive.
//  - A PAGE THAT STARTS IN THE MIDDLE OF AN UNLOCK can have the carrier up before the unlock's repairs (blocks, latches) are done. Accepted for a test build; before Know is on
//    for people the start has to wait for the unlock's end.
//  - THE GATE comes from live-gate.ts and nowhere else.
//  - THE BREAK COUNTER is 0 for everybody until Trust goes on: Know's letters say nothing about Trust, and the carrier never judges a letter by it.
import { carrierLetter } from '@/lib/carrier/carrier-letter';
import { carrierTransportDepsFor, type CarrierRecipient } from '@/lib/carrier/carrier-binding';
import { navigatorCarrierLocks, type CarrierLocks } from '@/lib/carrier/carrier-runtime';
import { createCarrierTransport, newSendingWindow } from '@/lib/carrier/carrier-transport';
import type { CarrierTransport } from '@/lib/carrier/update-carrier';
import { getActiveFingerprint, getAllContacts, isPeerLatchedAnySource, isSessionUnlocked, proveOwnerInSession } from '@/lib/identity/client-store';
import { keysUnsettled } from '@/lib/identity/identity-hold-reader';
import { subscribeSessionLock, subscribeSessionUnlock } from '@/lib/identity/session-lock-listeners';
import { CARRIER_PACE } from '@/lib/relay/carrier-pace';
import type { CarrierPollPort } from '@/lib/sync/live-book-poll';
import { liveGate, pollGate } from '@/lib/sync/live-gate';
import { createCarrierHost, type CarrierHost } from './carrier-host';
import type { KnowReport } from './carrier-reports';
import type { KnowFillerEvent } from './know-filler';
import { setKnowPairsSource, type KnowPairsSource } from './know-pairs-view';
import { setKnowReportSource } from './know-report-view';

const RELAY_BASE = '/api/relay';

/** The person as the book holds them now. The keys come from a row that carries the person's DID when any row does: the store gives the DID only to a row whose own keys
 *  give this person's id, and the hold is asked for that DID, so its answer is about these keys. An entry with other keys is passed over then. Without a DID: rows that disagree about the keys, a locked store, a book or an identity list that can't be read: throws. Not in the book: null. */
export async function carrierRecipient(owner: string, peer: string): Promise<CarrierRecipient | null> {
  if (!isSessionUnlocked()) throw new Error('the session is locked');
  const rows = (await getAllContacts(owner, undefined, 'joined-strict')).filter((r) => r.fingerprint === peer);
  if (rows.length === 0) return null;
  const named = rows.filter((r) => typeof r.did === 'string' && r.did.length > 0);
  const from = named.length > 0 ? named : rows;
  const keysOf = (r: typeof rows[number]) => JSON.stringify([r.public_key ?? null, r.pq_kem_public_key ?? null, r.pq_sig_public_key ?? null]);
  if (from.some((r) => keysOf(r) !== keysOf(from[0]))) throw new Error('two entries of one person hold different keys');
  return {
    publicKeyArmored: from[0].public_key,
    pqKemPublicKey: from[0].pq_kem_public_key,
    pqSigPublicKey: from[0].pq_sig_public_key,
    dids: [...new Set(named.map((r) => r.did as string))],
  };
}

export interface CarrierInApp extends KnowPairsSource {
  /** Look now. Takes nothing, so no caller can say what to send. */
  ring(): void;
  /** The owner this tab runs the carrier for, or null. */
  running(): string | null;
  /** Something changed that the Know tables may show. Call it after the write. Returns at once and never throws. */
  nudge(event: KnowFillerEvent): void;
  /** What the owner should be told (carrier-reports.ts); null while no run is in this tab. A screen in another tab has nothing to say: the tab with the run says it. */
  report(): KnowReport | null;
  /** Does only linking again help with this person? For their card, asked when it opens and at every onReport. Null = nobody can say (no run in this tab, or a read that failed). */
  linkAgain(peer: string): Promise<boolean | null>;
  /** Called when report() or somebody's linkAgain() has another answer. Returns the way to stop. */
  onReport(told: () => void): () => void;
}

/** One sending window for the page: the host builds a transport at every unlock, and the relay counts them together. */
let sendingWindow = newSendingWindow();
let host: CarrierHost | null = null;
let shown: CarrierInApp | null = null;
/** The tabs of this browser. A message says that something changed and carries nothing. */
let bell: BroadcastChannel | null = null;
const BELL = 'svrnty-know-changed-v1';
const BELL_RETRY_MS = 1_000;
let goAgain: () => void = () => {};
const counts = new Map<string, number>();
const count = (reason: string) => { counts.set(reason, (counts.get(reason) ?? 0) + 1); };

/** Numbers only, for a developer: how often each reason held a letter back, letters whose size nobody knows, and a browser without a lock manager. */
export function carrierCounts(): Readonly<Record<string, number>> {
  const sizeFaults = host?.current()?.carrier.sizeFaults() ?? 0;
  return { ...Object.fromEntries(counts), ...(sizeFaults > 0 ? { 'size-fault': sizeFaults } : {}) };
}

function transportFor(owner: string): CarrierTransport | null {
  const gate = liveGate();
  if (!gate) return null;
  return createCarrierTransport(carrierTransportDepsFor(owner, {
    recipient: (peer) => carrierRecipient(owner, peer),
    isLatched: (peer) => isPeerLatchedAnySource(owner, peer),
    keysUnsettled: (dids) => keysUnsettled(owner, dids),
    gate,
    fetch: (url, init) => fetch(url, init),
    relayBase: RELAY_BASE,
    now: () => Date.now(),
    count,
    ...CARRIER_PACE,
  }), sendingWindow);
}

/** The session's notices, and the unlock that came before anybody listened. */
function onUnlockAlsoNow(tell: (owner: string | null) => void): () => void {
  let last = 0; // the newest notice; an older one that is still being worked out says nothing
  const tellProved = async (mine: number, whose: () => Promise<string | null>): Promise<void> => {
    try {
      const owner = await whose();
      if (owner !== null) await proveOwnerInSession(owner); // a new identity's keys were written after the unlock: without this it would wait for the next one
      // The answer above isn't asked here: an owner it could not prove is refused by the host's own verified check (carrier-host.ts), so that check must stay.
      if (mine === last && isSessionUnlocked()) tell(owner);
    } catch { if (mine === last) count('unlock-unread'); /* the next unlock tells */ }
  };
  const offUnlock = subscribeSessionUnlock((owner) => { void tellProved(++last, async () => owner); });
  const offLock = subscribeSessionLock(() => { last++; });
  if (isSessionUnlocked()) void tellProved(++last, getActiveFingerprint);
  return () => { last++; offUnlock(); offLock(); };
}

/** Walk the book once more in the tab that has the run. While the run is still starting: ask again shortly, for its own first walk may already be past the person. */
function walkAgain(made: CarrierHost): void {
  let waiting = false;
  let walking = false;
  let again = false;
  const go = async (): Promise<void> => {
    if (walking) { again = true; return; }
    const run = made.current();
    if (!run) {
      if (waiting || made.runtime.running() === null) return; // not this tab's to do
      waiting = true;
      setTimeout(() => { waiting = false; void go(); }, BELL_RETRY_MS);
      return;
    }
    walking = true;
    try { await run.know.filler.repair(); } catch { count('walk-dropped'); made.doubtBook(); }
    walking = false;
    if (again) { again = false; void go(); }
  };
  goAgain = () => { void go(); };
}

function nudgeIn(made: CarrierHost, event: KnowFillerEvent): void {
  try {
    const run = made.current();
    if (run) { void run.know.filler.nudge(event).catch(() => { count('nudge-dropped'); made.doubtBook(); }); return; }
    if (!isSessionUnlocked()) return;
    bell?.postMessage(null);
    goAgain();
  } catch { count('nudge-dropped'); }
}

/** Starts Know's carrier for this page, once. Null when the switch is off, outside a browser, or without a lock manager. */
export function startCarrierInApp(locks: () => CarrierLocks | null = navigatorCarrierLocks): CarrierInApp | null {
  if (typeof window === 'undefined' || !liveGate()) return null;
  if (shown) return shown;
  const found = locks();
  if (!found) { if (!counts.has('no-locks')) count('no-locks'); return null; }
  const made = createCarrierHost({
    transportFor,
    gOf: () => async () => 0,
    locks: found,
    now: () => Date.now(),
    schedule: (fn, ms) => { const t = setTimeout(fn, ms); return () => clearTimeout(t); },
    sessions: { onUnlock: onUnlockAlsoNow, onLock: subscribeSessionLock },
  });
  host = made;
  walkAgain(made);
  if (typeof BroadcastChannel !== 'undefined') {
    bell = new BroadcastChannel(BELL);
    (bell as BroadcastChannel & { unref?: () => void }).unref?.();
    bell.onmessage = () => goAgain(); // never read: any message means the same
  }
  shown = Object.freeze({ ring: () => made.runtime.ring(), running: () => made.runtime.running(), nudge: (event: KnowFillerEvent) => nudgeIn(made, event), report: () => made.report(), linkAgain: (peer: string) => made.linkAgain(peer), onReport: (told: () => void) => made.onReport(told),
    pairs: () => made.pairs(), readingSince: () => made.readingSince(), onPairs: (told: () => void) => made.onPairs(told) });
  setKnowReportSource(shown);
  setKnowPairsSource(shown);
  return shown;
}

/** What the poll asks for each letter: the carrier this tab runs NOW. Null while none runs, and then the letter stays at the relay. */
const port: CarrierPollPort = { current: () => host?.current() ?? null, letter: carrierLetter };

/** The poll's options for the app: the gate, and with it the carrier. The switch off = no key at all, today's call. */
export function appPollGate() {
  const g = pollGate();
  return g.v2 ? { v2: { ...g.v2, carrier: port } } : {};
}

/** TESTS ONLY: ends the page's host, so a test can load the page again. */
export function _endCarrierForTests(): void {
  host?.dispose();
  bell?.close();
  bell = null;
  goAgain = () => {};
  host = null;
  shown = null;
  setKnowReportSource(null);
  setKnowPairsSource(null);
  counts.clear();
  sendingWindow = newSendingWindow();
}

/** TESTS ONLY: the page's sending window. */
export const _windowForTests = () => sendingWindow;

/** TESTS ONLY: the run this page holds, to put a Know row on its way by hand until the app's own events do (part B). */
export const _currentForTests = () => host?.current() ?? null;
