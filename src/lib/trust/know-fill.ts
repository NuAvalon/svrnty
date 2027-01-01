// src/lib/trust/know-fill.ts
// The Know wiring over the app's OWN stores for one owner: the book, the latch, the hold, the key list, the viewer rows and the
// received tables, put behind the ports that know-wiring.ts and know-filler.ts ask for. It is HANDED a carrier: nothing here
// builds or starts one. DARK: nothing in the app calls this yet.
//
// What each read means here:
//  - The book is the contacts as stored now, one entry per person id (64 lower-case hex). A row with any other id gets no entry,
//    so that person gets no Know letter and is in nobody's table. Two rows with one id count as one person with the stricter
//    answer of each kind. linked is linkedOrThrow, never isLinked: a read that fails must fail the whole book, never read as
//    "not linked" (which would empty a place for a storage fault). One exception: a latch row that is there and doesn't open while
//    unlocked darkens only that person (latched), keeps the row and is told through onLatchUnreadable.
//  - blocked is per PERSON (a twin row of a blocked person reads blocked too), the rule the rest of the app uses.
//  - A key is unsettled when the identity hold has a waiting or unreadable record for the person's identity. A contact with no
//    identity on its row can have no record: settled. Somebody who is not in the book at all: unsettled (nothing is sent, nothing
//    is taken). The identity is looked up under the spelling the contact row carries; the arrival side that writes hold records
//    must use the same spelling, or a record is never found here.
//  - The Trust field is a stand-in: zeros at the full fixed width in every letter, never a break. The real field is its own change.
//
// COST: a plan reads the whole book once (the rows, each person's link and latch, the hold asked once for all) and takes every
// contact's "unsettled" from that read. A letter that arrives, and the carrier's key list, ask about ONE person: that reads the
// contact rows once and nobody's link or latch.
//
// ONE EVENT, ONE READ. An event is one nudge of the filler and every viewer it runs. Inside it the book is read ONCE and each
// contact's key sets are read ONCE, and every viewer's plan takes them from that shared read, so an event costs in proportion to the
// book and no longer to its square. What keeps an old answer out:
//  - The viewer's OWN link, latch, hold and key sets are read new at their own plan, never taken from the shared read.
//  - A shared key set is handed out only through the hold's guard, with "unsettled" from the book of the same plan.
//  - Every nudge drops the shared read first: a new event never starts from an older one's, and a plan that starts after a nudge
//    reads again. A read that was under way when the nudge came is used by the plan that made it and never kept for the next.
//  - At every plan eight stored rows are compared, stored form against stored form, with what they were when the shared read
//    began: the four the key list and "linked" come from (pair keys, second sets, passes issued, passes held), the identity
//    hold's index, the marker that says which key gives the row ids, the identity list, which joins a contact with its DID, and
//    the walk's mark, which every act that changes an answer writes in its own commit (so a hide in another tab is seen at once).
//    A write of a sealed one, by any tab, seals it again (every hold record's write seals the index again), so the next plan
//    sees a difference and reads again. The forms are taken BEFORE the shared read, never after.
//  - "linked" may also come from the carrier's rows: once something fills the relink holder (nothing in the app does yet), the
//    linked read also reads them. The standing relink row marks in its own commit, so the compare above sees it at the next plan. A
//    carrier row that only OWES that relink row marks nothing until the carrier's next tick writes it: until then, and at most for
//    KNOW_EVENT_READ_MAX_AGE_MS, a line can be drawn, or missing, on an old "linked". The piece that fills the holder brings an event
//    test for it.
//  - A plan that starts more than KNOW_EVENT_READ_MAX_AGE_MS after the shared read ENDED, or before it by the clock, reads again. So a row
//    in use is at most that limit plus the time one book read took old. That limit alone covers a
//    contact row or a latch written with no nudge (another tab, or a caller that does not nudge yet).
//  - A key-set read that fails is never kept; the next plan asks again. No pair key (null) is an answer and is kept.
//  - When the age ALONE made a read (the compare said the eight rows are as they were, and no nudge or lock came), the
//    key sets already read go to the new read: a key set comes from compared rows only, so "same" covers it. Only for people the
//    new book still has. Any other reason for a read starts with none. A key row written while such a read is under way is seen
//    by the next plan, not by the one that made the read.
//  - It lives in memory, in this one owner's fill: gone when the last event in progress ends, and never used after a lock or an
//    identity switch.
// Outside an event (a look's marked retries, one viewer run alone) nothing is shared: a book per plan, as before. The walk, started by
// a look or by the unlock, is one event: its plans share one read.
//
// Each store object is built per operation, because each pins one session snapshot at its first use.
import { bytesToHex, randomBytes } from '@noble/hashes/utils.js';
import type { CarrierIncoming, CarrierKeySets, UpdateCarrier } from '@/lib/carrier/update-carrier';
import { createCarrierKeys } from '@/lib/carrier/carrier-keys';
import { readVisibility } from '@/lib/contacts/contact-visibility';
import {
  createCarrierKeyPorts, createKnowClockPorts, createKnowOwedPorts, createKnowTablePorts, createKnowViewerPorts, getAllContacts,
  isPeerLatchedAnySource, isSessionUnlocked, knowSharedReadStamp, LatchUnreadableError, linkedOrThrow, linkedPortsForMany, onSessionLock,
  sendKnowViewerRows,
} from '@/lib/identity/client-store';
import { keysUnsettled } from '@/lib/identity/identity-hold-reader';
import { blockedPersonIndex } from './admit-person';
import { createKnowFiller, holdGuardedDeliver, holdGuardedKeySets, KnowSharedReadError, type KnowFiller, type KnowUnsettled } from './know-filler';
import { KNOW_LETTER_FIELD_BYTES } from './know-letter';
import type { KnowTableStore } from './know-table-store';
import { createKnowPairs, type KnowPairs } from './know-pairs';
import type { KnowRandom } from './know-viewer-plan';
import { createKnowAskBudget, createKnowWiring, knowAdmitted, type KnowBookEntry, type KnowReceiver, type KnowSender } from './know-wiring';

const PERSON_ID = /^[0-9a-f]{64}$/;
/** Inside an event, a plan that starts later than this after the shared read ended reads again. */
export const KNOW_EVENT_READ_MAX_AGE_MS = 3_000;
// Moved by every lock and every identity switch. A shared read made before a move is never used after it.
let lockEpoch = 0;
onSessionLock(() => { lockEpoch += 1; });
const STRICTER = { visible: 0, hidden: 1, unreadable: 2 } as const;

export type KnowFillCarrier = Pick<UpdateCarrier, 'onDeliver' | 'onRowReset' | 'send' | 'onPhoneAcked'>;

export interface KnowFillOptions {
  /** Contacts left out of a viewer's table because it is full (the latest report, never a tally; an empty list = over). */
  onCut?(viewer: string, cut: readonly string[]): void;
  /** Contacts whose own setting could not be understood at a plan and so count as hidden. */
  onUnreadable?(viewer: string, contacts: readonly string[]): void;
  /** A contact whose latch row is there and doesn't open: they get no Know and are in nobody's table until it is rewritten. Told at every read. */
  onLatchUnreadable?(contact: string): void;
  /** Yields between two slices of the unlock repair. Default: the next task. */
  pause?(): Promise<void>;
  now?(): number;
  /** The lines, or whether they are being read, have another answer: ask `pairs` (know-pairs.ts). */
  onPairs?(): void;
  /** Told at every read: 'book' = the whole book with each person's link, latch and hold; 'rows' = the contact rows alone; 'own' = one viewer's own link, latch and hold at their plan in an event; 'sets' = one contact's key sets read for the shared read. For a count in a test. */
  onRead?(kind: 'book' | 'rows' | 'own' | 'sets'): void | Promise<void>;
  /** A test seam: stands in for the read of one person's key sets from the key list. Whatever it answers still passes the hold's guard. */
  rawKeySets?(peer: string): Promise<CarrierKeySets | null>;
}

export interface KnowFill {
  filler: KnowFiller;
  receiver: KnowReceiver;
  sender: KnowSender;
  /** What the map may draw from the received tables. end() when the run ends: nothing more is read, and the answer is "unreadable" at once. */
  pairs: Pick<KnowPairs, 'read' | 'readingSince' | 'end'>;
  /** The key list with the hold in front of it, for Know's own plans. NEVER the carrier's key provider: it answers "no key sets" while a key is unsettled or a read fails,
   *  and to the carrier that means the pair is over (the row goes, with what waits in it: no-keys-answer.test.ts). The carrier gets the plain list, which throws. */
  keySets(peer: string): Promise<CarrierKeySets | null>;
  /** The key list as the wiring's plan for `viewer` reads it: "unsettled" from the book that plan read. No such plan in progress: no key sets. */
  planKeySets(peer: string, viewer?: string): Promise<CarrierKeySets | null>;
  /** Drops the shared read of any event in progress. The filler calls it at every nudge; a writer of something a plan shares may call it too. */
  drop(): void;
  /** The book as it is now. Throws when any part of it can't be read. */
  book(): Promise<KnowBookEntry[]>;
  /** True while this person's key is unsettled, or they are not in the book. Throws when locked or unreadable. */
  unsettled: KnowUnsettled;
}

interface Row { blocked: boolean; visibility: KnowBookEntry['visibility']; dids: string[] }
interface Person { entry: KnowBookEntry; dids: string[]; unsettled: boolean }
/** What one event's plans share. `gen` and `lock` say when it was made; `stamp` is the compared rows' sealed form just before the read began. */
interface Shared { people: Map<string, Person>; sets: Map<string, CarrierKeySets | null>; at: number; stamp: string; gen: number; lock: number }
/** One plan in progress: the book it read, and the shared read it came from (null outside an event). */
interface Plan { people: Map<string, Person>; from: Shared | null }

/** The contact rows alone, per person: one read of the contacts and nothing per row. */
async function readRows(owner: string): Promise<Map<string, Row>> {
  if (!isSessionUnlocked()) throw new Error('know fill: the session is locked');
  const rows = await getAllContacts(owner, undefined, 'joined-strict');
  const blockedOf = blockedPersonIndex(rows);
  const people = new Map<string, Row>();
  for (const row of rows) {
    const peer = row.fingerprint;
    if (typeof peer !== 'string' || !PERSON_ID.test(peer)) continue;
    const visibility = readVisibility(row.metadata);
    const blocked = blockedOf(row);
    const did = typeof row.did === 'string' && row.did.length > 0 ? row.did : null;
    const had = people.get(peer);
    if (had) {
      had.blocked = had.blocked || blocked;
      if (STRICTER[visibility] > STRICTER[had.visibility]) had.visibility = visibility;
      if (did && !had.dids.includes(did)) had.dids.push(did);
      continue;
    }
    people.set(peer, { blocked, visibility, dids: did ? [did] : [] });
  }
  return people;
}

/**
 * The whole book in one pass: the rows, each person's link and latch, and the hold asked ONCE for every identity in the book. A plan
 * reads this once and takes every answer from it, so the cost of a plan grows with the book and not with its square.
 */
async function readPeople(owner: string, onLatchUnreadable?: (contact: string) => void): Promise<Map<string, Person>> {
  const rows = await readRows(owner);
  const dids = [...new Set([...rows.values()].flatMap((r) => r.dids))];
  const waits = new Set<string>();
  if (dids.length > 0) (await keysUnsettled(owner, dids)).forEach((u, i) => { if (u) waits.add(dids[i]); });
  const people = new Map<string, Person>();
  // One set of ports for this pass: the two pass lists are opened once for the whole book, and each person's latch once (the link asks it, then the line below).
  const ports = linkedPortsForMany(owner);
  for (const [peer, r] of rows) {
    // One person's latch row that doesn't open (the session unlocked, so it is that row) darkens only them: not linked and latched, so no
    // viewer and in nobody's table; the row is kept and the owner told. A lock or a store fault still fails the whole book.
    let linked: boolean;
    let latched: boolean;
    try {
      linked = await linkedOrThrow(owner, peer, ports);
      latched = await ports.latched(peer);
    } catch (e) {
      if (!(e instanceof LatchUnreadableError)) throw e;
      linked = false;
      latched = true;
      onLatchUnreadable?.(peer);
    }
    people.set(peer, { entry: { peer, linked, blocked: r.blocked, latched, visibility: r.visibility }, dids: r.dids, unsettled: r.dids.some((d) => waits.has(d)) });
  }
  return people;
}

const random: KnowRandom = {
  bytes: (n) => randomBytes(n),
  index(k) {
    if (!Number.isInteger(k) || k <= 0 || k > 0x1_0000_0000) throw new Error('know fill: a bad range for a random index');
    // No modulo bias: a draw at or above the largest whole multiple of k is thrown away.
    const limit = Math.floor(0x1_0000_0000 / k) * k;
    for (;;) {
      const b = randomBytes(4);
      const v = ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
      if (v < limit) return v % k;
    }
  },
};

/** The received tables, a new store object per call (each pins its own snapshot). */
function tablesOf(owner: string): KnowTableStore {
  const each = () => createKnowTablePorts(owner);
  return {
    open: (c) => each().open(c),
    take: (c, table, at) => each().take(c, table, at),
    drop: (c, at) => each().drop(c, at),
    reset: (c) => each().reset(c),
    rowOf: (c) => each().rowOf(c),
    tableOf: (c) => each().tableOf(c),
    all: (cs) => each().all(cs),
    forgetOrder: (c) => each().forgetOrder(c),
    forget: (c) => each().forget(c),
    wipeAll: () => each().wipeAll(),
  };
}

export function createKnowFill(owner: string, carrier: KnowFillCarrier, opts: KnowFillOptions = {}): KnowFill {
  const now = opts.now ?? (() => Date.now());
  const readBook = async (): Promise<Map<string, Person>> => {
    await opts.onRead?.('book'); // awaited, so a test can put a write between the stamp and the read
    return readPeople(owner, opts.onLatchUnreadable);
  };
  const book = async (): Promise<KnowBookEntry[]> => [...(await readBook()).values()].map((p) => p.entry);

  // The shared read of the events in progress (the header says what keeps an old answer out of it).
  let shared: Shared | null = null;
  let generation = 0;
  let events = 0;
  const drop = (): void => { generation += 1; shared = null; };
  const current = (s: Shared): boolean => s.gen === generation && s.lock === lockEpoch;
  /** The shared read for a plan that starts now: the kept one while it is current, young and the key rows are as they were; else a new one. */
  const sharedNow = async (): Promise<Shared> => {
    const kept = shared;
    const age = kept ? now() - kept.at : -1; // a clock set back gives a negative age: that counts as too old
    // The eight compared rows, absent ones included, as one string. A compare that can't be read counts as changed.
    const seen = kept && current(kept) ? await knowSharedReadStamp(owner).catch(() => null) : null;
    const same = kept !== null && seen !== null && seen === kept.stamp && current(kept);
    if (kept && same && age >= 0 && age <= KNOW_EVENT_READ_MAX_AGE_MS) return kept;
    const gen = generation;
    const lock = lockEpoch;
    // BEFORE the reads: a write that lands during them shows at the next plan's compare. The compare just made serves when it was "same".
    let stamp: string; let people: Map<string, Person>;
    try {
      stamp = same && seen !== null ? seen : await knowSharedReadStamp(owner);
      people = await readBook();
    } catch (e) {
      if (!isSessionUnlocked()) throw e; // a lock stays a lock: the round is cut short and goes again after the unlock
      throw new KnowSharedReadError(e);
    }
    // ONLY the age made this read (the compare said "same", and no nudge or lock came since): the key sets already read stay,
    // for the people the new book still has (a read that failed was never among them). Any other reason starts with none.
    const sets = new Map<string, CarrierKeySets | null>();
    if (kept && same && current(kept)) {
      for (const [peer, got] of kept.sets) if (people.has(peer)) sets.set(peer, got);
    }
    // The age counts from the END of the read, taken after its last row. Counted from the start, a read slower than the limit would
    // be too old before anybody used it, and every plan would read the book for itself.
    const made: Shared = { people, sets, at: now(), stamp, gen, lock };
    // A read that a nudge or a lock overtook, or that ends with no event in progress, serves the plan that made it and is never kept.
    if (events > 0 && current(made)) shared = made;
    return made;
  };
  const event = async <T,>(run: () => Promise<T>): Promise<T> => {
    events += 1;
    try {
      return await run();
    } finally {
      events -= 1;
      if (events === 0) shared = null;
    }
  };

  // The plans in progress, by viewer: the book each read, for its key reads. With two plans for one viewer at once it is the book the
  // later one read, which a plan in progress really read. Gone when that viewer's last plan ends, so a key read outside a plan has no
  // book: its guard reads that as unsettled and gives no key sets, never an answer from an old book.
  const plans = new Map<string, Plan>();
  const planning = new Map<string, number>();
  // The wiring's own book read, inside its plan for this viewer.
  const planBook = async (viewer?: string): Promise<KnowBookEntry[]> => {
    if (typeof viewer !== 'string') return book();
    let people: Map<string, Person>;
    let from: Shared | null = null;
    if (events > 0) {
      from = await sharedNow();
      people = new Map(from.people);
      const had = people.get(viewer);
      if (had) {
        // The viewer's own answers are never the shared ones.
        opts.onRead?.('own');
        const linked = await linkedOrThrow(owner, viewer);
        const latched = await isPeerLatchedAnySource(owner, viewer);
        const unsettled = had.dids.length > 0 && (await keysUnsettled(owner, had.dids)).some(Boolean);
        people.set(viewer, { entry: { ...had.entry, linked, latched }, dids: had.dids, unsettled });
      }
    } else {
      people = await readBook();
    }
    if (planning.has(viewer)) plans.set(viewer, { people, from });
    return [...people.values()].map((p) => p.entry);
  };

  // For ONE person, outside a plan (a letter that arrives, the carrier's key list): the rows are read, the link and latch of nobody.
  const unsettled: KnowUnsettled = async (peer) => {
    opts.onRead?.('rows');
    const person = (await readRows(owner)).get(peer);
    if (!person) return true;
    if (person.dids.length === 0) return false;
    return (await keysUnsettled(owner, person.dids)).some(Boolean);
  };

  const rawKeySets = opts.rawKeySets ?? createCarrierKeys(createCarrierKeyPorts(owner));
  const keySets = holdGuardedKeySets(rawKeySets, unsettled);
  /** A contact's key sets for a plan: the viewer's own always read new; another contact's once per shared read. A read that throws is never kept. */
  const setsFor = async (plan: Plan | undefined, peer: string, viewer: string | undefined): Promise<CarrierKeySets | null> => {
    const s = plan?.from;
    if (!s || peer === viewer || !current(s)) return rawKeySets(peer);
    if (s.sets.has(peer)) return s.sets.get(peer) ?? null;
    opts.onRead?.('sets');
    const got = await rawKeySets(peer);
    if (current(s)) s.sets.set(peer, got);
    return got;
  };
  // The same guard for the wiring's plan, answered from the book that plan read. Without such a plan the reader throws, and the guard reads a failed answer as unsettled: no key sets, never "settled".
  const plannedKeySets = (peer: string, viewer?: string): Promise<CarrierKeySets | null> => {
    const plan = typeof viewer === 'string' ? plans.get(viewer) : undefined;
    return holdGuardedKeySets((p) => setsFor(plan, p, viewer), async (p) => {
      if (!plan) throw new Error('know fill: key sets were asked for outside a plan');
      const person = plan.people.get(p);
      return !person || person.unsettled;
    })(peer);
  };

  // True unless in the book, not blocked and not latched. Every read behind it throws when it fails. The latch is read for this one person.
  const receiverLatched = async (peer: string): Promise<boolean> => {
    opts.onRead?.('rows');
    const person = (await readRows(owner)).get(peer);
    return !person || person.blocked || (await isPeerLatchedAnySource(owner, peer));
  };

  const forgetRow = async (viewer: string): Promise<void> => {
    await createKnowViewerPorts(owner).forget(viewer);
    opts.onCut?.(viewer, []); // no table, so nothing is left out of it
    opts.onUnreadable?.(viewer, []);
  };
  const field = () => new Uint8Array(KNOW_LETTER_FIELD_BYTES);

  // The wiring is built before the filler; a run it started that threw is handed to the filler once that exists.
  const late: { filler?: KnowFiller } = {};
  const pause = opts.pause ?? (() => new Promise<void>((r) => setTimeout(r, 0)));
  const pairs = createKnowPairs({ fillTies: (peers, run) => receiver.fillTies(peers, run), pause, now, changed: () => opts.onPairs?.() });
  const { receiver, sender } = createKnowWiring({
    me: owner,
    carrier: {
      send: (out) => carrier.send(out),
      onRowReset: (h) => carrier.onRowReset(h),
      onPhoneAcked: (h) => carrier.onPhoneAcked(h),
      // A table or a letter from somebody whose key is unsettled writes nothing: the handler throws, so the carrier hands it over again.
      onDeliver: (feature, handler: (msg: CarrierIncoming) => Promise<void>) => carrier.onDeliver(feature, holdGuardedDeliver(handler, unsettled)),
    },
    tables: tablesOf(owner),
    ties: pairs.ties,
    latched: receiverLatched,
    onTrustField: async () => {},
    budget: createKnowAskBudget(),
    now,
    newRef: () => bytesToHex(randomBytes(16)),
    book: planBook,
    keySets: plannedKeySets,
    // Inside an event (the periodic check's round is one): "unsettled" from the shared read, read FIRST and outside the guard, so a
    // read that fails ends the round instead of counting as one viewer's missing key. Outside an event: the guarded reader, as before.
    digestKeySets: async (viewer) => {
      if (events === 0) return keySets(viewer);
      const s = await sharedNow();
      return holdGuardedKeySets(rawKeySets, async (peer) => s.people.get(peer)?.unsettled ?? true)(viewer);
    },
    async sendRows(viewer, decide) {
      planning.set(viewer, (planning.get(viewer) ?? 0) + 1);
      try {
        return await sendKnowViewerRows(owner, viewer, decide);
      } finally {
        const left = (planning.get(viewer) ?? 1) - 1;
        if (left > 0) planning.set(viewer, left);
        else { planning.delete(viewer); plans.delete(viewer); }
      }
    },
    async readRow(viewer) {
      const r = await createKnowViewerPorts(owner).read(viewer);
      return r.state === 'read' ? r.row : null;
    },
    clear: (viewer, batchId) => createKnowViewerPorts(owner).clear(viewer, batchId),
    trustField: async () => ({ field: field(), isBreak: false }),
    random,
    onCut: opts.onCut,
    onUnreadable: opts.onUnreadable,
    forgetRow,
    onOwed: (viewer, ask) => late.filler?.owe(viewer, ask),
  });

  // Inside an event the list comes from the shared read; each viewer's own link and latch are read again at their plan.
  const admitted = async () => [...(events > 0 ? (await sharedNow()).people : await readBook()).values()].map((p) => p.entry).filter(knowAdmitted).map((e) => e.peer);
  /** The viewers with a letter waiting, run first at an unlock. A row that can't be read counts as waiting: its own run decides. */
  const waiting = async (viewers: string[]) => {
    const rows = createKnowViewerPorts(owner);
    const out: string[] = [];
    for (const viewer of viewers) {
      const r = await rows.read(viewer);
      if (r.state === 'unreadable' || (r.state === 'read' && r.row.pending.length > 0)) out.push(viewer);
    }
    return out;
  };

  const filler = createKnowFiller({
    sender,
    receiver,
    unlocked: isSessionUnlocked,
    viewers: admitted,
    shared: { event, drop },
    latched: (peer) => isPeerLatchedAnySource(owner, peer),
    forgetRow,
    pause,
    pairs,
    // The periodic check (the 14-day digest round): its one stored time, the time and the session, as one object.
    digest: { clock: createKnowClockPorts(owner), now, session: () => lockEpoch },
    // The walk over the stored mark: the unlock repair, a nudge's run over everybody and the look are one walk, its rows per walk.
    owed: () => createKnowOwedPorts(owner),
    waiting,
    now,
  });
  late.filler = filler;

  return { filler, receiver, sender, pairs, keySets, planKeySets: plannedKeySets, book, unsettled, drop };
}
