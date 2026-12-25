// src/lib/identity/links-backup.ts
// What a backup carries of the owner's LINKS, and the one rule for putting them back. Pure: no storage, no keys, no clock. client-store.ts reads, seals and commits.
//
// A link with one person is ONE SET: the passes issued to them, the pass held from them, and the pair key (current, plus at most one second set). Half a set is worse than
// none: a pass under another key opens nothing, and an old pass beside a new key would hide that. So a restore moves a person's set whole or not at all, never overwrites what
// this device holds, and never mixes the two.
import type { GateBook, IssuedGatePass, OutboundGatePass, PairKeyEntry, SecondSetEntry } from './client-store';

/** The `links` member of the vault's keys. One member, all or none. `gate_outbound` stays its own member, for readers that know only that one. */
export interface CarriedLinks {
  v: 1;
  hwm: number;
  issued: IssuedGatePass[];
  pair: PairKeyEntry[];
  second: SecondSetEntry[];
}

/** The four lists as one device holds them. */
export interface LinkLists {
  book: GateBook;
  outbound: OutboundGatePass[];
  pair: PairKeyEntry[];
  second: SecondSetEntry[];
}

export const NO_LINKS: LinkLists = { book: { hwm: 0, passes: [] }, outbound: [], pair: [], second: [] };

/** Counts only: no person and no key is ever in a report. */
export interface LinksMergeReport {
  /** People whose whole set came back. */
  restored: number;
  /** People this device already had under the same key; a missing part or a newer pass from them may have been added. */
  same: number;
  /** People held here under another key, or with other passes: nothing of theirs was changed. */
  conflicts: number;
  /** People the restore will latch (blocked or removed): nothing was written for them. */
  latched: number;
  /** People with no contact on this device: nothing was written for them. */
  noContact: number;
}

interface PersonSet { issued: IssuedGatePass[]; outbound: OutboundGatePass | null; pair: PairKeyEntry | null; second: SecondSetEntry | null }

function setOf(l: LinkLists, peer: string): PersonSet {
  const issued = l.book.passes.filter((e) => e.peer === peer);
  const second = l.second.find((e) => e.peer === peer) ?? null;
  return {
    issued,
    outbound: l.outbound.find((e) => e.peer === peer) ?? null,
    pair: l.pair.find((e) => e.peer === peer) ?? null,
    // a second set whose pass is not in the book opens nothing
    second: second && issued.some((p) => p.passId === second.passId) ? second : null,
  };
}

const sameOutbound = (a: OutboundGatePass, b: OutboundGatePass): boolean =>
  a.seq === b.seq && a.pass === b.pass && a.passId === b.passId && a.peerMailboxId === b.peerMailboxId;
const keyOf = (s: PersonSet): string | null => s.pair?.key ?? s.second?.key ?? null;

/** Every pass this device holds for the person is one the backup has too, unchanged: then the backup's set is this one, complete. */
function heldIsPartOf(held: PersonSet, carried: PersonSet): boolean {
  if (held.outbound && !(carried.outbound && sameOutbound(held.outbound, carried.outbound))) return false;
  return held.issued.every((h) => carried.issued.some((c) => c.passId === h.passId && c.pass === h.pass && c.seq === h.seq));
}

/**
 * Put the carried sets beside the held ones. `latched` = who the restore will latch; `known` = the people with a contact on this device. Returns the lists to store and the counts.
 * The mark of the pass book is the higher of the two, so nothing issued later can land at or below a pass that came back.
 */
export function mergeCarriedLinks(held: LinkLists, carried: LinkLists, latched: ReadonlySet<string>, known: ReadonlySet<string>): { next: LinkLists; report: LinksMergeReport } {
  const report: LinksMergeReport = { restored: 0, same: 0, conflicts: 0, latched: 0, noContact: 0 };
  const next: LinkLists = {
    book: { hwm: Math.max(held.book.hwm, carried.book.hwm), passes: [...held.book.passes] },
    outbound: [...held.outbound], pair: [...held.pair], second: [...held.second],
  };
  const ids = new Set(held.book.passes.map((e) => e.passId));
  const people = new Set([...carried.book.passes, ...carried.outbound, ...carried.pair, ...carried.second].map((e) => e.peer));
  const addIssued = (c: PersonSet): void => {
    next.book.passes.push(...c.issued);
    for (const e of c.issued) ids.add(e.passId);
    if (c.second) next.second.push(c.second);
  };
  for (const peer of people) {
    if (latched.has(peer)) { report.latched += 1; continue; }
    if (!known.has(peer)) { report.noContact += 1; continue; }
    const h = setOf(held, peer);
    const c = setOf(carried, peer);
    const heldKey = keyOf(h);
    if (c.issued.some((e) => ids.has(e.passId) && !h.issued.some((x) => x.passId === e.passId))) { report.conflicts += 1; continue; } // the id names another person's pass here
    if (heldKey === null && heldIsPartOf(h, c)) {
      next.book.passes = next.book.passes.filter((e) => e.peer !== peer);
      next.outbound = next.outbound.filter((e) => e.peer !== peer);
      next.second = next.second.filter((e) => e.peer !== peer);
      addIssued(c);
      if (c.outbound) next.outbound.push(c.outbound);
      if (c.pair) next.pair.push(c.pair);
      report.restored += 1;
      continue;
    }
    if (heldKey === null || heldKey !== keyOf(c) || (h.pair === null) !== (c.pair === null)) { report.conflicts += 1; continue; }
    // The same key: add a part that is missing here, take a newer pass from them, lower nothing.
    if (h.issued.length === 0) {
      // With none of my passes in the book, a second set held here opens nothing (a block took its pass): the carried one replaces it, or two would sit side by side.
      if (c.second) next.second = next.second.filter((e) => e.peer !== peer);
      addIssued(c);
    }
    if (c.outbound && (!h.outbound || c.outbound.seq > h.outbound.seq)) next.outbound = [...next.outbound.filter((e) => e.peer !== peer), c.outbound];
    report.same += 1;
  }
  return { next, report };
}
