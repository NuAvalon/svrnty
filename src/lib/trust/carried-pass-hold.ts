// src/lib/trust/carried-pass-hold.ts
// What the giver's Gate reports about a carried set it did not keep as sent. MEMORY ONLY: a report names a person, so it ends with the page, and lock, logout and identity switch clear it
// through carried-pass-hold-lock.ts (the session-lock hooks). Person and kind ONLY: never a pass, id, number, mailbox id or K.
// The set itself is kept in the owner-sealed held answers (client-store.ts), not here.

export type GateReportKind = 'other-arrival' | 'existing-contact' | 'out-of-range' | 'held-restarted'
  /** Admitted, but without the link the answer offered: they are latched here (removed once), a record is unreadable, a key was left behind for somebody not in the
   *  book (a new invite does not repair that), or the answer can't be used. */
  | 'no-link-latched' | 'no-link-unreadable' | 'no-link-refused' | 'no-link-leftover';
export interface GateReport {
  person: string;
  kind: GateReportKind;
}

/** Moved by every clear (lock, logout, identity switch). Work that started under an older epoch files no report. */
let epochNow = 0;
/** The current session epoch. Capture it BEFORE the first await of any work that may end in a report. */
export function holdEpoch(): number {
  return epochNow;
}
const reports: GateReport[] = [];
const REPORTS_MAX = 32;

/** Keep a report (person + kind only, copied field by field), the newest REPORTS_MAX. */
export function noteGateReport(r: GateReport): void {
  reports.push({ person: r.person, kind: r.kind });
  if (reports.length > REPORTS_MAX) reports.splice(0, reports.length - REPORTS_MAX);
}

/** Take (and forget) the reports kept so far. */
export function takeGateReports(): GateReport[] {
  return reports.splice(0, reports.length);
}

/** Forget every report, for every owner: the session-lock hook (lock, logout, identity switch). */
export function clearAllHolds(): void {
  epochNow++;
  reports.length = 0;
}
