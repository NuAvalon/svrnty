// src/lib/identity/gate-backup.ts
// What a backup carries of the owner's GATE (who waits there, the link each of them offered, the owner's saved choice for them) and of the invites that are still open, and the one rule
// for putting them back. Pure: no storage, no keys, no clock. client-store.ts reads, seals and commits, and decides who may come back.
//
// What this device holds is never overwritten. A person comes back whole (entry, offered link, choice) or not at all, and a used place on an invite is never given back.
import type { ConsumedAnswer, GateArrival, HeldAnswer, IssuedCodeEntry, PendingVisibilityEntry, PendingVisibilityMap } from './client-store';

/** The `gate` member of the vault's keys. One member: who waits, the choices and the codes are in it together or it is not in the file. */
export interface CarriedGate {
  v: 1;
  waiting: Record<string, GateArrival>;
  /** The links they offered. Absent = the record, or the one of the used answers, could not be read: they come back without the offered link. */
  answers?: HeldAnswer[];
  /** The saved choices as their own record has them. */
  choices: { v: 1; entries: Record<string, PendingVisibilityEntry>; lost_at?: number };
  codes: Record<string, IssuedCodeEntry>;
  used?: ConsumedAnswer[];
  /** The block list could not be read whole when the file was made, so nobody can say who of these people is blocked. */
  blocks_left_out?: true;
}

/** The records as one device holds them. */
export interface GateLists {
  waiting: Record<string, GateArrival>;
  answers: HeldAnswer[];
  choices: PendingVisibilityMap;
  lostAt: number | null;
  codes: Record<string, IssuedCodeEntry>;
  used: ConsumedAnswer[];
}

/** What becomes of one person who waits in the backup. */
export type WaitingFate = 'back' | 'here' | 'in-book' | 'blocked' | 'other-keys' | 'cannot-tell';

const union = (a: readonly string[], b: readonly string[]): string[] => [...new Set([...a, ...b])];

/**
 * One code that both sides have. Never fewer places used than either side says; somebody turned away on one side is not accepted by the other; the earlier end counts. `slots` = the store's
 * own count of used places, `most` = the most a code may have.
 */
export function mergeCode(held: IssuedCodeEntry, carried: IssuedCodeEntry, slots: (e: IssuedCodeEntry) => number, most: number): IssuedCodeEntry {
  const turnedAway = union(held.turnedAway ?? [], carried.turnedAway ?? []);
  const accepted = union(held.accepted, carried.accepted).filter((id) => !turnedAway.includes(id));
  const consumed = Math.min(most, Math.max(held.consumed ?? 0, carried.consumed ?? 0, turnedAway.length, Math.max(slots(held), slots(carried)) - accepted.length));
  const next: IssuedCodeEntry = { ...held, acceptUntil: Math.min(held.acceptUntil, carried.acceptUntil), accepted };
  if (carried.channel === 'in_person') Object.assign(next, { channel: 'in_person', cap: 1 });
  if (consumed > 0) next.consumed = consumed;
  if (turnedAway.length > 0) next.turnedAway = turnedAway;
  for (const k of ['replaySpent', 'replayForged', 'replayFailed', 'dismissedAtFailed'] as const) if (carried[k] !== undefined) next[k] = Math.max(held[k] ?? 0, carried[k]!);
  for (const k of ['noticedFailed', 'noticedSpent', 'dismissedSpent'] as const) if (carried[k]) next[k] = true;
  return next;
}

/**
 * The backup's Gate beside this device's. `fate` has everybody who waits in the backup; `inBook` = the people with a contact here. `carried` was cleaned of expired choices and codes by the
 * caller. In-person codes this device does not have come back closed: whoever waits by one is still known, but the Gate calls such an arrival "scanned in person", and a photo of a code from
 * before the restore must not bring anybody in under that name.
 */
export function mergeCarriedGate(
  held: GateLists, carried: GateLists, fate: ReadonlyMap<string, WaitingFate>, inBook: ReadonlySet<string>, now: number,
  rules: { slots: (e: IssuedCodeEntry) => number; mostPlaces: number },
): GateLists {
  const waiting: Record<string, GateArrival> = Object.assign(Object.create(null), held.waiting);
  const choices: PendingVisibilityMap = Object.assign(Object.create(null), held.choices);
  const codes: Record<string, IssuedCodeEntry> = Object.assign(Object.create(null), held.codes);
  let answers = held.answers;
  for (const [peer, what] of fate) {
    if (what !== 'back') continue;
    waiting[peer] = carried.waiting[peer];
    const offered = carried.answers.find((a) => a.peer === peer);
    if (offered || answers.some((a) => a.peer === peer)) answers = [...answers.filter((a) => a.peer !== peer), ...(offered ? [offered] : [])];
  }
  for (const [peer, choice] of Object.entries(carried.choices)) {
    if (Object.hasOwn(choices, peer) || inBook.has(peer)) continue;
    const what = fate.get(peer);
    // A "show" was meant for this arrival alone. A "private" holds for whoever comes later, and for somebody who waits here without a choice.
    if (what === 'back' || (choice.v === 'off' && what !== 'other-keys')) choices[peer] = choice;
  }
  for (const [code, entry] of Object.entries(carried.codes)) {
    if (Object.hasOwn(codes, code)) codes[code] = mergeCode(codes[code], entry, rules.slots, rules.mostPlaces);
    else codes[code] = entry.channel === 'in_person' ? { ...entry, acceptUntil: Math.min(entry.acceptUntil, now) } : entry;
  }
  const same = (a: ConsumedAnswer, b: ConsumedAnswer): boolean => a.peer === b.peer && a.nonce === b.nonce && a.set === b.set;
  const usedElsewhere = carried.used.filter((c) => !held.used.some((h) => same(h, c)));
  return {
    waiting, answers, choices, codes,
    lostAt: held.lostAt === null ? carried.lostAt : carried.lostAt === null ? held.lostAt : Math.max(held.lostAt, carried.lostAt),
    used: usedElsewhere.length > 0 ? [...usedElsewhere, ...held.used] : held.used, // the older ones first: the store lets the oldest go when a person has too many
  };
}

/** The `gate_documents` member of the vault's keys: the documents of waiting people, BESIDE `gate` so its strict reader never sees them. */
export interface CarriedGateDocuments {
  v: 1;
  entries: Record<string, { v: 1; first: string; firstKeys: string }>;
}

/** The strict reader of the whole member: exact shape, canonical person ids, exact document fields. One unknown or malformed field makes the member unreadable as a whole. */
export function parseCarriedGateDocuments(x: unknown): CarriedGateDocuments | null {
  const plain = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
  if (!plain(x)) return null;
  const r = x;
  if (r.v !== 1 || Object.keys(r).sort().join() !== 'entries,v') return null;
  if (!plain(r.entries)) return null;
  const entries: CarriedGateDocuments['entries'] = Object.create(null);
  for (const [peer, raw] of Object.entries(r.entries)) {
    if (!/^[0-9a-f]{64}$/.test(peer) || !plain(raw)) return null;
    if (Object.keys(raw).sort().join() !== 'first,firstKeys,v') return null;
    if (raw.v !== 1 || typeof raw.first !== 'string' || typeof raw.firstKeys !== 'string') return null;
    entries[peer] = { v: 1, first: raw.first, firstKeys: raw.firstKeys };
  }
  return { v: 1, entries };
}
