// src/lib/trust/know-wiring.ts
// Know wiring. The RECEIVER half: a Know letter from the carrier becomes this sender's table in the store, and the ties index follows it.
// The SENDER half: for one viewer, who that viewer may see is read from the book, planned (know-viewer-plan.ts), stored, and handed to the
// carrier. DARK: nothing ships that calls it.
//
// SENDER RULES:
//  - A contact is in a table, and a viewer is shown one, only when linked, not blocked, not latched AND their visibility reads 'visible'.
//    Anything else, an unreadable setting included, is hidden. Linked alone is never enough.
//  - "Not shown a table" never means "nothing is sent". A viewer who is linked, not blocked and not latched always gets the letter,
//    because the Trust field rides in it and hiding Know never touches Trust: a viewer the owner keeps private holds a table of padding
//    only. So a viewer who was shown and is then made private gets the letter that empties what their phone holds, as a break letter,
//    and the relay sees the same letters go to every contact. Only a viewer who is not linked, blocked or latched has no row at all.
//  - ONE contact's setting that is there and can't be understood counts as hidden, and the owner's app is told (onUnreadable), so
//    the emptying is not silent. A book that can't be read AT ALL (locked, not opened yet, a storage fault) is a different thing:
//    book() throws, and then nothing is planned, nothing is emptied and no letter goes for anybody.
//  - The book is read inside the store's commit, after the counter, so a Remove meanwhile makes the commit lose.
//  - No pair key for the viewer = nothing is computed and nothing is sent.
//  - A table holds KNOW_WIRED_TABLE_PLACES places. With more shown contacts than that, the rest are left out and reported (onCut).
//  - A contact whose key list can't be read keeps the places it had ('unreadable'), never "no sets".
//  - The plan goes first, then the stored letters, in order, each in the class the plan named, each cleared only after the carrier has
//    recorded it. The plan's commit cleans the row of anybody removed meanwhile and drops a waiting FULL or SMALL that carries somebody
//    hidden meanwhile (a FULL is owed then). Otherwise a stop's stored bytes go again unchanged: the receiver takes a letter twice
//    without harm. With no usable key for the viewer nothing leaves in that run, and the letters wait.
//  - After every clear the viewer is planned AGAIN, in the same run, until the plan returns no letter. So a hide made while a letter
//    waited goes out right behind it, as a break letter. Between the two the viewer's app holds the slot.
//  - Every letter goes with a ref, so all of them have one form on the wire; the listener for the acks is registered before the first.
//
// RECEIVER RULES:
//  - The sender of a table is the carrier's proven peer (msg.peer), never anything in the letter.
//  - Two feature tags, so a length is never read as a kind: KNOW_FEATURE for the 1,024-byte letters (SMALL, ASK, field-only) and
//    KNOW_FULL_FEATURE for a whole table. The carrier orders handlers per tag only, so the two are ordered here: the row keeps ONE
//    position per sender, every table part that is used or dropped writes it, and a part at or below it is not applied again.
//  - A row exists only for a contact who is in the book and not latched (openKnowRow). A letter for a contact without a row is not
//    read as a table part and is never answered with an ASK; its Trust field still counts.
//  - The Trust field of a letter is handed on FIRST, whatever its table part does.
//  - A table part that can't be used (no table held, another edition, a hash that differs, a refused or unusable part, a damaged own
//    table, a FULL that is not one table of KNOW_WIRED_TABLE_PLACES places) is a lost change: the carrier hands a letter over once
//    and its number is used up. So that sender's whole table is dropped, nothing of theirs is shown, and an ASK goes. Dark, never
//    wrong: the letter may have held a hide.
//  - The drop is written before the ASK is sent. If the app stops in between, the ASK is not lost: an empty row is the standing sign
//    that a table is owed, and askForEmptyKnowRows sends it at the next start.
//  - A handler never throws for a letter it can't use (a throw would hold every later letter of that contact and tag). It throws
//    only when storage fails, so the carrier hands the letter over again.
//  - The index follows the store: setTable only after a take that stored, removeTable after a drop, a reset or a forget.
//  - At most KNOW_ASKS_PER_DAY ASKs go to one sender in a day; one more is dropped and counted.
//
// BOUNDS: this half shows one table per sender at KNOW_WIRED_TABLE_PLACES places; a larger table needs a FULL in parts, which is not
// built. The ASK count is kept by the caller's budget; the default one lives in memory and starts again with the app.

import { bytesToHex } from '@noble/hashes/utils.js';
import { pairKeyId } from '@/lib/carrier/update-seal';
import type { CarrierIncoming, CarrierKeySets, UpdateCarrier } from '@/lib/carrier/update-carrier';
import { KNOW_SLOT_BYTES } from './know-slot';
import type { KnowContactSets } from './know-slot-sets';
import { KNOW_LETTER_FIELD_BYTES, packKnowLetter, readKnowLetter } from './know-letter';
import { applySmall, type SmallResult } from './know-small';
import { KnowTableError } from './know-table';
import { KnowTableUnreadableError, type KnowTablePosition, type KnowTableStore } from './know-table-store';
import { decodeKnowTable, knowDigestDue, knowDigestOffset, knowTableDigest } from './know-tables';
import type { createKnowTies } from './know-ties';
import { planKnowViewer, type KnowRandom, type KnowViewerRow } from './know-viewer-plan';

export const KNOW_FEATURE = 'know';
export const KNOW_FULL_FEATURE = 'know-full';
/** The one table size this wiring sends and takes: one 'bulk' cell. The number a person meets is the owner's to set. */
export const KNOW_WIRED_TABLE_PLACES = 240;
/** ASKs to one sender per day. Ours, not a person's number. */
export const KNOW_ASKS_PER_DAY = 3;
const DAY_MS = 24 * 60 * 60 * 1000;

export interface KnowAskBudget {
  /** True when one more ASK may go to `peer` now; it is counted by this call. */
  take(peer: string, now: number): Promise<boolean>;
}

/** The default budget: in memory, so it starts again with the app. */
export function createKnowAskBudget(): KnowAskBudget {
  const sent = new Map<string, number[]>();
  return {
    async take(peer, now) {
      const live = (sent.get(peer) ?? []).filter((t) => t <= now && now - t < DAY_MS);
      if (live.length >= KNOW_ASKS_PER_DAY) { sent.set(peer, live); return false; }
      sent.set(peer, [...live, now]);
      return true;
    },
  };
}

export interface KnowReceiverDeps {
  carrier: Pick<UpdateCarrier, 'onDeliver' | 'onRowReset' | 'send'>;
  tables: KnowTableStore;
  ties: ReturnType<typeof createKnowTies>;
  /** True unless the contact is in the book, not blocked and not latched. A read that fails THROWS: "could not be read" is never "latched". */
  latched(peer: string): Promise<boolean>;
  /** The Trust field of a letter from `peer`, handed on before its table part. Called again when a letter is handed over twice. */
  onTrustField(peer: string, field: Uint8Array, at: KnowTablePosition): Promise<void>;
  /** `peer` asked for a FULL: the sender half plans that viewer with ask = true. */
  onAsk(peer: string): Promise<void>;
  /** The Trust field as last sent to `peer` (an ASK carries it again, unchanged); zeros before the first. */
  fieldFor(peer: string): Promise<Uint8Array>;
  budget: KnowAskBudget;
  now(): number;
  /** A new ref for one ASK, at most the carrier's ref length. */
  newRef(): string;
}

export interface KnowReceiver {
  /**
   * The ONLY road that makes a row, for linking and for the unlock repair: the row is opened FIRST, then the latch is read, and a
   * latched contact's row is forgotten again. So a Remove that lands between a repair's read of the book and its open leaves no row.
   * A latch that can't be read fails the call: a row that was already there keeps what it holds, and a row made by this call goes again.
   */
  openKnowRow(peer: string): Promise<'open' | 'latched'>;
  /** Remove, Block: the caller has latched first. The row and the contact's ties go. */
  forgetKnowPeer(peer: string): Promise<void>;
  /** An ASK to every contact in `peers` whose row is empty (a table is owed: after linking, a drop, a reset or a restore). */
  askForEmptyKnowRows(peers: readonly string[]): Promise<void>;
  /**
   * After an unlock the ties are empty and the tables are still stored: puts each stored table of `peers` back. It sends nothing and
   * writes nothing. A table that arrives, a Remove or a reset during a read wins over what was read. Returns the contacts whose row
   * could not be read (the others are in), or null when `going` turned false: then nothing more was read or put in.
   */
  fillTies(peers: readonly string[], run: { going(): boolean; pause(): Promise<void> }): Promise<string[] | null>;
  /** ASKs that were due and not sent because the day's count was used up, since this receiver started. */
  asksDropped(): number;
}

const sameBytes = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((v, i) => v === b[i]);

const newer = (at: KnowTablePosition, kept: KnowTablePosition | null): boolean =>
  kept === null || at.era > kept.era || (at.era === kept.era && at.seq > kept.seq);

// A storage fault is the only thing a handler lets through: the carrier hands the letter over again.
const isStorageFault = (e: unknown): boolean => e instanceof KnowTableError && (e.code === 'storage' || e.code === 'contention');

/**
 * Registers both handlers and the reset listener in ONE step. Call it before the carrier hands anything over, with both tags in the
 * carrier's declared features.
 */
export function createKnowReceiver(d: KnowReceiverDeps): KnowReceiver {
  const { carrier, tables, ties } = d;
  let dropped = 0;

  async function ask(peer: string): Promise<void> {
    if (!(await d.budget.take(peer, d.now()))) { dropped += 1; return; }
    const field = await d.fieldFor(peer);
    await carrier.send({ peer, kind: 'letter', feature: KNOW_FEATURE, ref: d.newRef(), body: packKnowLetter({ kind: 2, field }) });
  }

  /** The row as it stands, or null when the letter is not to be read as a table part: no row, or a row that can't be read (it goes). */
  async function standing(peer: string): Promise<{ table: Uint8Array | null; at: KnowTablePosition | null } | null> {
    try {
      return await tables.rowOf(peer);
    } catch (e) {
      if (!(e instanceof KnowTableUnreadableError)) throw e;
      // Its position is lost with it, so nothing can be ordered against it: the row goes, and only the repair opens a new one.
      await tables.forget(peer);
      ties.removeTable(peer);
      return null;
    }
  }

  /** The part at `at` can't be used: that sender's table goes, then the ASK. */
  async function unusable(peer: string, at: KnowTablePosition): Promise<void> {
    if ((await tables.drop(peer, at)) !== 'dropped') return; // no row, or a newer part already stands
    ties.removeTable(peer);
    await ask(peer);
  }

  async function store(peer: string, table: Uint8Array, at: KnowTablePosition): Promise<void> {
    let took: Awaited<ReturnType<KnowTableStore['take']>>;
    let places: Uint8Array;
    try {
      places = decodeKnowTable(table).places;
      took = await tables.take(peer, table, at);
    } catch (e) {
      if (isStorageFault(e) || e instanceof KnowTableUnreadableError) throw e;
      return unusable(peer, at); // not a table
    }
    if (took === 'stored' || took === 'same' || took === 'again') ties.setTable(peer, places);
  }

  async function onLetter(msg: CarrierIncoming): Promise<void> {
    const at = { era: msg.era, seq: msg.seq };
    const read = readKnowLetter(msg.body);
    if (read.state === 'refused') return unusable(msg.peer, at); // no whole field either
    await d.onTrustField(msg.peer, read.field, at);
    if (read.part.kind === 'field-only') return;
    if (read.part.kind === 'ask') return d.onAsk(msg.peer);
    const row = await standing(msg.peer);
    if (row === null || !newer(at, row.at)) return; // not in the book, or this letter was used already
    if (read.part.kind === 'digest') {
      // The periodic check. An empty row is owed a table already (its own road asks). A table that is the one the sender means: nothing,
      // and nothing is written. Any other, or one of ours that can't be read as a table: it goes like a part that can't be used.
      if (row.table === null) return;
      let same = false;
      try { same = sameBytes(knowTableDigest(row.table), read.part.digest); } catch { /* our own table is damaged */ }
      return same ? undefined : unusable(msg.peer, at);
    }
    if (read.part.kind === 'unusable' || row.table === null) return unusable(msg.peer, at);
    let result: SmallResult;
    try {
      result = applySmall(row.table, read.part.bytes);
    } catch {
      result = { state: 'refused' }; // our own table is damaged: it goes like any other that can't be used
    }
    if (result.state !== 'applied') return unusable(msg.peer, at);
    await store(msg.peer, result.table, at);
  }

  async function onFull(msg: CarrierIncoming): Promise<void> {
    const at = { era: msg.era, seq: msg.seq };
    const row = await standing(msg.peer);
    if (row === null || !newer(at, row.at)) return;
    let places = -1;
    try { places = decodeKnowTable(msg.body).places.length / KNOW_SLOT_BYTES; } catch { /* not a table */ }
    if (places !== KNOW_WIRED_TABLE_PLACES) return unusable(msg.peer, at); // never stored, never split by guess
    await store(msg.peer, msg.body, at);
  }

  carrier.onDeliver(KNOW_FEATURE, onLetter);
  carrier.onDeliver(KNOW_FULL_FEATURE, onFull);
  // The carrier's order for this contact starts over: every later table would stand below the kept position and be ignored.
  carrier.onRowReset(async (peer) => {
    if ((await standing(peer)) === null) return;
    await tables.reset(peer);
    ties.removeTable(peer);
    await ask(peer);
  });

  return {
    async openKnowRow(peer) {
      let made: 'opened' | 'present';
      try {
        made = await tables.open(peer);
      } catch (e) {
        if (!(e instanceof KnowTableUnreadableError)) throw e;
        // A row that can't be read is replaced here and nowhere else: this road reads the latch after it.
        await tables.forget(peer);
        ties.removeTable(peer);
        await tables.open(peer);
        made = 'opened';
      }
      let latched: boolean;
      try {
        latched = await d.latched(peer);
      } catch (e) {
        // The latch could not be read: that is not "latched". A row that was already there is left as it is; only the row made just now goes.
        if (made === 'opened') {
          await tables.forget(peer);
          ties.removeTable(peer);
        }
        throw e;
      }
      if (!latched) return 'open';
      await tables.forget(peer);
      ties.removeTable(peer);
      return 'latched';
    },
    async forgetKnowPeer(peer) {
      await tables.forget(peer);
      ties.removeTable(peer);
    },
    async askForEmptyKnowRows(peers) {
      for (const peer of peers) {
        const row = await standing(peer);
        if (row !== null && row.table === null) await ask(peer);
      }
    },
    async fillTies(peers, run) {
      const skipped: string[] = [];
      for (let i = 0; i < peers.length; i++) {
        if (i > 0) await run.pause();
        if (!run.going()) return null;
        const peer = peers[i];
        const before = ties.changesOf(peer);
        let places: Uint8Array | null = null;
        let failed = false;
        try {
          const row = await tables.rowOf(peer);
          if (row?.table) places = decodeKnowTable(row.table).places;
        } catch { failed = true; } // left as it is: only openKnowRow replaces a row
        if (!run.going()) return null;
        if (ties.changesOf(peer) !== before) continue; // something newer than the read is in, or was taken out
        if (failed) skipped.push(peer);
        else if (places) ties.setTable(peer, places);
      }
      return skipped;
    },
    asksDropped: () => dropped,
  };
}

/** One contact as the book holds them now. */
export interface KnowBookEntry {
  peer: string;
  linked: boolean;
  blocked: boolean;
  latched: boolean;
  /** The owner's own stored answer for this contact (readVisibility): only 'visible' shows. */
  visibility: 'visible' | 'hidden' | 'unreadable';
}

/** Gets Know letters at all: linked, not blocked, not latched. */
export const knowAdmitted = (e: KnowBookEntry | undefined): boolean => !!e && e.linked && !e.blocked && !e.latched;

/** Shown to others, and shown others: admitted AND the owner's stored answer reads 'visible'. Never linked alone. */
export const knowShown = (e: KnowBookEntry | undefined): boolean => knowAdmitted(e) && e?.visibility === 'visible';

export interface KnowSenderDeps {
  me: string;
  carrier: Pick<UpdateCarrier, 'send'>;
  /** The book as it is NOW, for this viewer's plan. Called inside the store's commit, after the counter was read. Throws when it can't be read. */
  book(viewer: string): Promise<readonly KnowBookEntry[]>;
  /** A contact's key sets as the carrier's key list gives them, asked by this viewer's plan (the viewer's own included); throws when the list can't be read. */
  keySets(peer: string, viewer: string): Promise<CarrierKeySets | null>;
  /** The viewer's own key for the periodic check's offset, read outside any plan through the guarded reader (unsettled answers null).
   *  Left out: digestDue throws, so every viewer counts as missed at each round. */
  digestKeySets?(viewer: string): Promise<CarrierKeySets | null>;
  /** Step 1 of a send (the store's sendKnowViewerRows): the counter, the row, then `decide`, in one commit. */
  sendRows(viewer: string, decide: (row: KnowViewerRow | null) => Promise<KnowViewerRow | null>): Promise<KnowViewerRow | null>;
  /** The viewer's row as stored, or null (absent or unreadable). */
  readRow(viewer: string): Promise<KnowViewerRow | null>;
  /** Step 3: clears the one pending letter with this batch id. */
  clear(viewer: string, batchId: string): Promise<void>;
  /** The Trust field for this viewer now, and whether it is a break. */
  trustField(viewer: string): Promise<{ field: Uint8Array; isBreak: boolean }>;
  random: KnowRandom;
  now(): number;
  /** Contacts left out of this viewer's table because it is full, so the owner's app can say so. */
  // Both reports are made at every plan, and a run plans again after a clear: the app shows the latest report, never a tally.
  onCut?(viewer: string, cut: readonly string[]): void;
  /** Contacts whose own setting could not be understood at this plan and so count as hidden (the viewer among them when it is theirs). */
  onUnreadable?(viewer: string, contacts: readonly string[]): void;
}

/** The periodic check's window: a viewer whose instant lies after `since` and not after `now` is due. */
export interface KnowDigestWindow { since: number; now: number }

/** How a run ended: `waiting` is true when it stopped at its round limit, so a letter may still wait for this viewer. A run that fails throws. */
export interface KnowRunEnd { waiting: boolean }

export interface KnowSender {
  /** Plans and sends for one viewer until nothing waits. Runs for one viewer never overlap; a call during a run makes it go once more. */
  run(viewer: string, opts?: { ask?: boolean; digest?: KnowDigestWindow }): Promise<KnowRunEnd>;
  /** Whether one of this viewer's periodic-check instants lies in the window. No pair key: false. Throws when the key list can't be read. */
  digestDue(viewer: string, window: KnowDigestWindow): Promise<boolean>;
  /** The Trust field as last sent to `viewer`; zeros before the first letter. */
  fieldFor(viewer: string): Promise<Uint8Array>;
}

/** A run that keeps finding new letters is stopped here and taken up by the next nudge; never a loop without an end. */
const KNOW_SEND_ROUNDS = 8;

export function createKnowSender(d: KnowSenderDeps): KnowSender {
  /** Viewers whose last plan had something to report. */
  const toldCut = new Set<string>();
  const toldUnreadable = new Set<string>();
  const running = new Map<string, { again: boolean; ask: boolean; digest: KnowDigestWindow | null; done: Promise<KnowRunEnd> }>();

  /** The stored letters, in order: each to the carrier, then cleared. Returns whether any went. */
  async function sendPending(viewer: string): Promise<boolean> {
    const row = await d.readRow(viewer);
    if (!row || row.pending.length === 0) return false;
    for (const p of row.pending) {
      const bulk = p.carrierClass === 'bulk';
      await d.carrier.send({
        peer: viewer, kind: p.carrierClass, feature: bulk ? KNOW_FULL_FEATURE : KNOW_FEATURE, breakKind: p.breakKind, ref: p.batchId, body: p.bytes,
      });
      await d.clear(viewer, p.batchId);
    }
    return true;
  }

  /** Returns noKey (nothing may leave: the waiting letters stay) and whether letters then wait. */
  async function plan(viewer: string, ask: boolean, digest: KnowDigestWindow | null): Promise<{ noKey: boolean; waiting: boolean }> {
    let noKey = false;
    let waiting = false;
    let cut: readonly string[] = [];
    let unreadable: readonly string[] = [];
    await d.sendRows(viewer, async (given) => {
      let row = given;
      noKey = false; // a commit that lost runs this again: nothing of the try before may stay
      waiting = false;
      const book = await d.book(viewer); // throws when the book can't be read at all: then nothing is planned
      const to = book.find((e) => e.peer === viewer);
      if (!knowAdmitted(to)) return null; // not linked, blocked or latched: no row, no letter
      const showsOthers = knowShown(to); // a private viewer's table holds padding only
      const own = await d.keySets(viewer, viewer);
      if (!own || own.current === null) { // no usable key: nothing computed, and nothing waiting leaves in this run (A4)
        noKey = true;
        waiting = !!row && row.pending.length > 0;
        return row;
      }
      // Sent under another pair key (or before the mark was kept): nothing old survives. The carrier dropped the letters of the old key,
      // so every waiting letter goes and a FULL is owed; the Trust field and the day's answers stay.
      const keyMark = pairKeyId(own.current.key);
      const fieldUnknown = !!row && row.keyMark !== keyMark;
      if (row && fieldUnknown) row = { ...row, pending: [], fullOwed: true };
      // The table this wiring sends holds KNOW_WIRED_TABLE_PLACES places. More shown contacts than that: the first by fingerprint keep
      // their place (the same ones at every plan, so no place changes hands), the rest are left out and the owner's app says so.
      const shown = showsOthers ? book.filter((e) => e.peer !== viewer && knowShown(e)).map((e) => e.peer).sort() : [];
      const kept = new Set(shown.slice(0, KNOW_WIRED_TABLE_PLACES));
      const left = shown.slice(KNOW_WIRED_TABLE_PLACES);
      const contacts: KnowContactSets[] = [];
      for (const e of book) {
        if (e.peer === viewer) continue;
        if (!kept.has(e.peer)) { contacts.push({ peer: e.peer, kind: 'emptied' }); continue; }
        try {
          contacts.push({ peer: e.peer, kind: 'sets', sets: await d.keySets(e.peer, viewer) });
        } catch {
          contacts.push({ peer: e.peer, kind: 'unreadable' });
        }
      }
      const tf = await d.trustField(viewer);
      const planned = planKnowViewer({
        row, myFp: d.me, viewerFp: viewer, contacts, trustField: tf.field, trustBreak: tf.isBreak, fieldUnknown, ask, now: d.now(), random: d.random,
      });
      cut = [...left, ...planned.cut];
      unreadable = book.filter((e) => knowAdmitted(e) && e.visibility === 'unreadable').map((e) => e.peer);
      const next = { ...planned.row, keyMark };
      return digest && knowDigestDue(knowDigestOffset(own.current.key, d.me, viewer), digest.since, digest.now) ? withDigest(next) : next;
    });
    // Told while there is something to tell, and once more when it is over, so that a standing report can end.
    for (const [list, told, report] of [[cut, toldCut, d.onCut], [unreadable, toldUnreadable, d.onUnreadable]] as const) {
      if (list.length === 0 && !told.has(viewer)) continue;
      if (list.length > 0) told.add(viewer); else told.delete(viewer);
      report?.(viewer, list);
    }
    return { noKey, waiting };
  }

  /**
   * The periodic check's letter, added to the waiting letters in the plan's own commit. Not when a SMALL or a FULL waits: each lets the
   * viewer check the table itself (a SMALL ends in the hash of the table it leads to). A field-only letter checks nothing, so a digest
   * still goes after it. The digest is of the table as it stands after this plan, an empty one too: a lost withdrawal is what it finds.
   */
  function withDigest(row: KnowViewerRow): KnowViewerRow {
    // Not while a FULL is owed either: the stored table may be one the viewer never got (a waiting letter was dropped).
    if (row.fullOwed || row.pending.some((p) => p.carrierClass === 'bulk' || p.bytes[0] === 1)) return row;
    let digest: Uint8Array;
    try { digest = knowTableDigest(row.table); } catch { return row; } // our own table can't be read: the next FULL mends it, no digest of it
    const letter = { batchId: bytesToHex(d.random.bytes(16)), carrierClass: 'letter' as const, bytes: packKnowLetter({ kind: 4, field: row.field, digest }), breakKind: false };
    return { ...row, pending: [...row.pending, letter] };
  }

  /** Returns whether a letter may still wait: the round limit, or no usable key while letters wait. */
  async function once(viewer: string, ask: boolean, digest: KnowDigestWindow | null): Promise<boolean> {
    // The plan goes first, then what waits: its commit cleans the row of anybody removed meanwhile and drops waiting tables that carry
    // somebody hidden meanwhile, so what a stop left behind never leaves past them. After every clear the plan runs again.
    for (let round = 0; round < KNOW_SEND_ROUNDS; round++) {
      const p = await plan(viewer, ask && round === 0, round === 0 ? digest : null);
      if (p.noKey) return p.waiting;
      if (!(await sendPending(viewer))) return false;
    }
    return true;
  }

  return {
    run(viewer, opts = {}) {
      const state = running.get(viewer);
      if (state) {
        state.again = true;
        state.ask = state.ask || !!opts.ask;
        state.digest = state.digest ?? opts.digest ?? null;
        return state.done;
      }
      const next = { again: false, ask: false, digest: null as KnowDigestWindow | null, done: Promise.resolve<KnowRunEnd>({ waiting: false }) };
      next.done = (async () => {
        try {
          let ask = !!opts.ask;
          let digest = opts.digest ?? null;
          for (;;) {
            const waiting = await once(viewer, ask, digest);
            if (!next.again) return { waiting };
            ask = next.ask;
            digest = next.digest;
            next.again = false;
            next.ask = false;
            next.digest = null;
          }
        } finally {
          running.delete(viewer);
        }
      })();
      running.set(viewer, next);
      return next.done;
    },
    async digestDue(viewer, window) {
      // No usable key (unsettled, its read failing, or none) THROWS: the round keeps this window and asks again, where a false would
      // move the clock past it and lose the check for two weeks. Never the plan reader: outside a plan that one refuses.
      if (!d.digestKeySets) throw new Error('know: no reader for the periodic check');
      const own = await d.digestKeySets(viewer);
      if (!own || own.current === null) throw new Error('know: no usable key for the periodic check');
      return knowDigestDue(knowDigestOffset(own.current.key, d.me, viewer), window.since, window.now);
    },
    async fieldFor(viewer) {
      return (await d.readRow(viewer))?.field ?? new Uint8Array(KNOW_LETTER_FIELD_BYTES);
    },
  };
}

/**
 * Both halves in one step. The ack listener is registered before anything can be sent with a ref; then both handlers and the reset
 * listener. Call it before the carrier hands anything over, with KNOW_FEATURE and KNOW_FULL_FEATURE in the carrier's declared features.
 */
export function createKnowWiring(d: Omit<KnowReceiverDeps, 'onAsk' | 'fieldFor' | 'carrier'> & Omit<KnowSenderDeps, 'carrier'> & {
  carrier: Pick<UpdateCarrier, 'onDeliver' | 'onRowReset' | 'send' | 'onPhoneAcked'>;
  /** Deletes the viewer's own sender row, waiting letters included (the store's forget). */
  forgetRow(viewer: string): Promise<void>;
  /** A started run that threw: the viewer is owed one (an answer to their ASK when `ask`). The filler marks them for its next look. */
  onOwed?(viewer: string, ask: boolean): void;
}): { receiver: KnowReceiver; sender: KnowSender } {
  // Nothing rests on the ack itself: a letter is cleared when the carrier has recorded it. The listener is here so that the reports
  // the carrier owes for our refs are taken and don't pile up in its row.
  d.carrier.onPhoneAcked(async () => {});
  const sender = createKnowSender(d);
  // An ASK starts that viewer's run and returns: the run must not be awaited inside the letter's handler. That handler can be running in
  // the very send of this viewer's run (the carrier settles its queue at the end of a send), and the run would wait for itself; a run that
  // throws would also throw the ASK back and hold the viewer's later letters behind it. A run that fails is owed: onOwed marks the viewer,
  // and the filler's next look runs it again with the ASK (a throw handed the letter back before; now the mark does what that did).
  const receiver = createKnowReceiver({ ...d, onAsk: async (peer) => { void sender.run(peer, { ask: true }).catch(() => d.onOwed?.(peer, true)); }, fieldFor: (peer) => sender.fieldFor(peer) });
  // A reset row lost what this phone had sent under it: the viewer starts again with a FULL from the book as it is.
  // The report comes from inside a send (the carrier's settle), so the run is started, not awaited, for the reason given at onAsk. The row IS
  // forgotten before returning: that is what makes the next plan send a whole table, and the report counts as told once this returns.
  d.carrier.onRowReset(async (peer) => {
    await d.forgetRow(peer);
    void sender.run(peer).catch(() => d.onOwed?.(peer, false));
  });
  return { receiver, sender };
}
