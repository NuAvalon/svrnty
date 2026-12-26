// src/lib/notes/held-events.ts
// #720: the latest "blobs this device could not open YET, kept on the relay" report from the shared mailbox poll, for the Chat tab's
// notice. In memory only (nothing is stored at rest). Fed by consume's emitHeld; read by NotesInbox.
//
// Rules: a report REPLACES the last one (0 clears the notice), except an `atLeast` report (the poll did not see the whole mailbox): that one can
// raise the count, never lower or clear it, and the earlier of the two dates stays; an invalid report is ignored rather than guessed at; subscribers are
// only woken when the report actually changed (the poll reports every few seconds); and clearHeldReport() must run on session lock /
// identity switch so identity A's count can never show under identity B.

export interface HeldReport {
  count: number;
  /** ISO deadline from the relay (the earliest of the held envelopes), only when every held envelope carried one. Untrusted. */
  expiresAt?: string;
  /** The mailbox was not seen whole: there may be more. */
  atLeast?: true;
}

type Listener = (report: HeldReport) => void;

const NONE: HeldReport = { count: 0 };
let current: HeldReport = NONE;
const listeners = new Set<Listener>();

function set(next: HeldReport): void {
  if (next.count === current.count && next.expiresAt === current.expiresAt && next.atLeast === current.atLeast) return;
  current = next;
  for (const l of [...listeners]) {
    try {
      l(current);
    } catch {
      /* isolate subscriber errors */
    }
  }
}

/** The earlier of two deadlines; undefined when either is missing or no date (one date has to be true for every message counted). */
function earlier(a: string | undefined, b: string | undefined): string | undefined {
  const [x, y] = [Date.parse(a ?? ''), Date.parse(b ?? '')];
  if (!Number.isFinite(x) || !Number.isFinite(y)) return undefined;
  return x <= y ? a : b;
}

export function reportHeld(count: number, info?: { expiresAt?: string; atLeast?: true }): void {
  if (!Number.isInteger(count) || count < 0) return;
  const expiresAt = typeof info?.expiresAt === 'string' ? info.expiresAt : undefined;
  if (info?.atLeast) {
    if (count === 0) return;
    return set({ count: Math.max(count, current.count), expiresAt: current.count === 0 ? expiresAt : earlier(current.expiresAt, expiresAt), atLeast: true });
  }
  if (count === 0) return set(NONE);
  set({ count, expiresAt });
}

export function getHeldReport(): HeldReport {
  return current;
}

export function clearHeldReport(): void {
  set(NONE);
}

export function subscribeHeld(listener: Listener): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function __resetHeldEventsForTest(): void {
  listeners.clear();
  current = NONE;
}
