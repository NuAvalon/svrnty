// src/lib/trust/carried-pass-hold.ts
// #1105 M1c: the GIVER's hold of a joiner's carried pass (the joiner's pass for the giver, its id, seq, mailbox id and the pair key K)
// between the joiner's arrival at the Gate and the giver's own Admit. MEMORY ONLY: nothing here is written to any store, setting, export
// or log, and the module imports nothing. The page's unload ends it (the Map dies with the page); lock, logout and identity switch clear it
// through carried-pass-hold-lock.ts (the session-lock hooks). Keyed by the exact arrival (owner, invite nonce, joiner fp), never the fp alone.
// FIRST HOLD WINS per arrival: an equal second hold is a no-op, a different one is reported and the first is kept.
// Reports carry the person and the kind ONLY (Flint 646): never a pass, id, seq, mailbox id or K.
import type { JoinerCarriedPass } from './joiner-response';

export type HoldResult = 'held' | 'same' | 'conflict' | 'stale';

export type GateReportKind = 'hold-conflict' | 'other-arrival' | 'existing-contact';
/** What the giver's Gate reports about a carried pass it did not keep as sent: the person (fingerprint) and the kind, nothing else. */
export interface GateReport {
  person: string;
  kind: GateReportKind;
}

const holds = new Map<string, JoinerCarriedPass>();
/** Moved by every clear (lock, logout, identity switch). Work that started under an older epoch (the session changed while it was waiting) may not fill a hold. */
let epochNow = 0;
/** The current session epoch. Capture it BEFORE the first await of any work that ends in a hold, and pass it to holdCarried. */
export function holdEpoch(): number {
  return epochNow;
}
const reports: GateReport[] = [];
const REPORTS_MAX = 32;

function keyOf(owner: string, inviteNonce: string, joinerFp: string): string {
  return `${owner}|${inviteNonce}|${joinerFp}`;
}

function copyOf(c: JoinerCarriedPass): JoinerCarriedPass {
  return { pass: c.pass, passId: c.passId, seq: c.seq, mailboxId: c.mailboxId, pairKey: c.pairKey };
}

function sameCarried(a: JoinerCarriedPass, b: JoinerCarriedPass): boolean {
  return a.pass === b.pass && a.passId === b.passId && a.seq === b.seq && a.mailboxId === b.mailboxId && a.pairKey === b.pairKey;
}

/**
 * Hold this arrival's carried pass: 'held' (first), 'same' (an equal one is already held; nothing changes), 'conflict' (a different one is held; the first stays)
 * or 'stale' (atEpoch is not the current epoch: a lock or switch happened since the caller started, so nothing is held and the joiner's next delivery holds it).
 * atEpoch is REQUIRED, so a caller cannot skip the check by forgetting it.
 */
export function holdCarried(owner: string, inviteNonce: string, joinerFp: string, carried: JoinerCarriedPass, atEpoch: number): HoldResult {
  if (atEpoch !== epochNow) return 'stale';
  const k = keyOf(owner, inviteNonce, joinerFp);
  const held = holds.get(k);
  if (held) return sameCarried(held, carried) ? 'same' : 'conflict';
  holds.set(k, copyOf(carried));
  return 'held';
}

/** Take (and forget) this arrival's held pass: a copy, or null when none is held. M2's Admit calls it. */
export function takeHeld(owner: string, inviteNonce: string, joinerFp: string): JoinerCarriedPass | null {
  const k = keyOf(owner, inviteNonce, joinerFp);
  const held = holds.get(k);
  if (!held) return null;
  holds.delete(k);
  return copyOf(held);
}

/** Forget this arrival's held pass (a dismissed arrival). */
export function dropHeld(owner: string, inviteNonce: string, joinerFp: string): void {
  holds.delete(keyOf(owner, inviteNonce, joinerFp));
}

/** Keep a report (person + kind only, copied field by field), the newest REPORTS_MAX. */
export function noteGateReport(r: GateReport): void {
  reports.push({ person: r.person, kind: r.kind });
  if (reports.length > REPORTS_MAX) reports.splice(0, reports.length - REPORTS_MAX);
}

/** Take (and forget) the reports kept so far. */
export function takeGateReports(): GateReport[] {
  return reports.splice(0, reports.length);
}

/** Forget every hold and every report, for every owner: the session-lock hook (lock, logout, identity switch). */
export function clearAllHolds(): void {
  epochNow++;
  holds.clear();
  reports.length = 0;
}
