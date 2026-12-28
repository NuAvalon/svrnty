// src/lib/trust/know-fill.ts
// The Know wiring over the app's OWN stores for one owner: the book, the latch, the hold, the key list, the viewer rows and the
// received tables, put behind the ports that know-wiring.ts and know-filler.ts ask for. It is HANDED a carrier: nothing here
// builds or starts one. DARK: nothing in the app calls this yet.
//
// What each read means here:
//  - The book is the contacts as stored now, one entry per person id (64 lower-case hex). A row with any other id gets no entry,
//    so that person gets no Know letter and is in nobody's table. Two rows with one id count as one person with the stricter
//    answer of each kind. linked is linkedOrThrow, never isLinked: a read that fails must fail the whole book, never read as
//    "not linked" (which would empty a place for a storage fault).
//  - blocked is per PERSON (a twin row of a blocked person reads blocked too), the rule the rest of the app uses.
//  - A key is unsettled when the identity hold has a waiting or unreadable record for the person's identity. A contact with no
//    identity on its row can have no record: settled. Somebody who is not in the book at all: unsettled (nothing is sent, nothing
//    is taken). The identity is looked up under the spelling the contact row carries; the arrival side that writes hold records
//    must use the same spelling, or a record is never found here.
//  - The Trust field is a stand-in: zeros at the full fixed width in every letter, never a break. The real field is its own change.
//
// Each store object is built per operation, because each pins one session snapshot at its first use.
import { bytesToHex, randomBytes } from '@noble/hashes/utils.js';
import type { CarrierIncoming, CarrierKeySets, UpdateCarrier } from '@/lib/carrier/update-carrier';
import { createCarrierKeys } from '@/lib/carrier/carrier-keys';
import { readVisibility } from '@/lib/contacts/contact-visibility';
import {
  createCarrierKeyPorts, createKnowTablePorts, createKnowViewerPorts, getAllContacts, isPeerLatchedAnySource, isSessionUnlocked,
  linkedOrThrow, sendKnowViewerRows,
} from '@/lib/identity/client-store';
import { keysUnsettled } from '@/lib/identity/identity-hold-reader';
import { blockedPersonIndex } from './admit-person';
import { createKnowFiller, holdGuardedDeliver, holdGuardedKeySets, type KnowFiller, type KnowUnsettled } from './know-filler';
import { KNOW_LETTER_FIELD_BYTES } from './know-letter';
import type { KnowTableStore } from './know-table-store';
import { createKnowTies } from './know-ties';
import type { KnowRandom } from './know-viewer-plan';
import { createKnowAskBudget, createKnowWiring, knowAdmitted, type KnowBookEntry, type KnowReceiver, type KnowSender } from './know-wiring';

const PERSON_ID = /^[0-9a-f]{64}$/;
const STRICTER = { visible: 0, hidden: 1, unreadable: 2 } as const;

export type KnowFillCarrier = Pick<UpdateCarrier, 'onDeliver' | 'onRowReset' | 'send' | 'onPhoneAcked'>;

export interface KnowFillOptions {
  /** Contacts left out of a viewer's table because it is full (the latest report, never a tally). */
  onCut?(viewer: string, cut: readonly string[]): void;
  /** Contacts whose own setting could not be understood at a plan and so count as hidden. */
  onUnreadable?(viewer: string, contacts: readonly string[]): void;
  /** Yields between two slices of the unlock repair. Default: the next task. */
  pause?(): Promise<void>;
  now?(): number;
}

export interface KnowFill {
  filler: KnowFiller;
  receiver: KnowReceiver;
  sender: KnowSender;
  /** The key list with the hold in front of it. Whoever builds the carrier gives it THIS as its key provider. */
  keySets(peer: string): Promise<CarrierKeySets | null>;
  /** The book as it is now. Throws when any part of it can't be read. */
  book(): Promise<KnowBookEntry[]>;
  /** True while this person's key is unsettled, or they are not in the book. Throws when locked or unreadable. */
  unsettled: KnowUnsettled;
}

interface Person { entry: KnowBookEntry; dids: string[] }

/** The book and each person's identities, in one read of the contacts. */
async function readPeople(owner: string): Promise<Map<string, Person>> {
  if (!isSessionUnlocked()) throw new Error('know fill: the session is locked');
  const rows = await getAllContacts(owner);
  const blockedOf = blockedPersonIndex(rows);
  const people = new Map<string, Person>();
  for (const row of rows) {
    const peer = row.fingerprint;
    if (typeof peer !== 'string' || !PERSON_ID.test(peer)) continue;
    const visibility = readVisibility(row.metadata);
    const blocked = blockedOf(row);
    const did = typeof row.did === 'string' && row.did.length > 0 ? row.did : null;
    const had = people.get(peer);
    if (had) {
      had.entry.blocked = had.entry.blocked || blocked;
      if (STRICTER[visibility] > STRICTER[had.entry.visibility]) had.entry.visibility = visibility;
      if (did && !had.dids.includes(did)) had.dids.push(did);
      continue;
    }
    const linked = await linkedOrThrow(owner, peer);
    const latched = await isPeerLatchedAnySource(owner, peer);
    people.set(peer, { entry: { peer, linked, blocked, latched, visibility }, dids: did ? [did] : [] });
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
  const book = async (): Promise<KnowBookEntry[]> => [...(await readPeople(owner)).values()].map((p) => p.entry);

  const unsettled: KnowUnsettled = async (peer) => {
    const person = (await readPeople(owner)).get(peer);
    if (!person) return true;
    if (person.dids.length === 0) return false;
    return (await keysUnsettled(owner, person.dids)).some(Boolean);
  };

  const keySets = holdGuardedKeySets(createCarrierKeys(createCarrierKeyPorts(owner)), unsettled);

  // True unless in the book, not blocked and not latched. Every read behind it throws when it fails.
  const receiverLatched = async (peer: string): Promise<boolean> => {
    const person = (await readPeople(owner)).get(peer);
    return !person || person.entry.blocked || person.entry.latched;
  };

  const forgetRow = (viewer: string) => createKnowViewerPorts(owner).forget(viewer);
  const field = () => new Uint8Array(KNOW_LETTER_FIELD_BYTES);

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
    ties: createKnowTies(),
    latched: receiverLatched,
    onTrustField: async () => {},
    budget: createKnowAskBudget(),
    now: opts.now ?? (() => Date.now()),
    newRef: () => bytesToHex(randomBytes(16)),
    book,
    keySets,
    sendRows: (viewer, decide) => sendKnowViewerRows(owner, viewer, decide),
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
  });

  const filler = createKnowFiller({
    sender,
    receiver,
    unlocked: isSessionUnlocked,
    viewers: async () => (await book()).filter(knowAdmitted).map((e) => e.peer),
    latched: (peer) => isPeerLatchedAnySource(owner, peer),
    forgetRow,
    pause: opts.pause ?? (() => new Promise<void>((r) => setTimeout(r, 0))),
  });

  return { filler, receiver, sender, keySets, book, unsettled };
}
