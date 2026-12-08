// Inbox-repaint bus (render-glass). Mirrors contact-events so the Notes tab
// can subscribe without touching CODEOWNERS sync/consume.
//
// Same-page send emits immediately. Inbound notes persist via the app-shell
// live-book poll; this tab also re-reads the notes store while it is open.
// Fleet: wire consume's emitNote → emitNoteArrival (live-book-poll.ts) so
// arrivals fan out without the store poll. Do not edit that file from this PR.

export type NoteArrivalEvent = {
  note_id?: string;
  thread_id?: string;
  from_fingerprint?: string;
  /** What arrived. 'note' = an inbound note persisted after a signed + admitted check; 'receipt' = a delivery receipt for one of OUR notes.
   *  Absent = a same-page send or an older emitter: repaint only, never a notification (mail-notifications fails closed on it). */
  kind?: 'note' | 'receipt';
  /** The identity the note was delivered to (the polling owner), so a listener in another tab/identity can ignore it. */
  to_fingerprint?: string;
};

type Listener = (evt: NoteArrivalEvent) => void;

const CHANNEL_NAME = 'svrnty:notes';
const listeners = new Set<Listener>();
let channel: BroadcastChannel | null = null;

function ensureChannel(): BroadcastChannel | null {
  if (channel) return channel;
  if (typeof BroadcastChannel === 'undefined') return null;
  channel = new BroadcastChannel(CHANNEL_NAME);
  channel.onmessage = (e: MessageEvent) => {
    fanout((e.data || {}) as NoteArrivalEvent);
  };
  (channel as unknown as { unref?: () => void }).unref?.();
  return channel;
}

function fanout(evt: NoteArrivalEvent): void {
  for (const l of [...listeners]) {
    try {
      l(evt);
    } catch {
      /* isolate subscriber errors */
    }
  }
}

export function emitNoteArrival(evt: NoteArrivalEvent = {}): void {
  fanout(evt);
  const ch = ensureChannel();
  if (ch) ch.postMessage(evt);
}

export function subscribeNoteArrivals(listener: Listener): () => void {
  ensureChannel();
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

// lab-perf-longpoll-impl-001 (spec win 4, COALESCED INBOX REFRESH): a burst of
// arrivals (backlog drain, reconnect) used to fire every listener once per
// note — N arrivals ⇒ N full inbox rereads. The coalesced subscriber sets a
// dirty flag and fires ONCE per window carrying the last event; the window
// bounds staleness, never drops a repaint (a dirty flag is not an event queue
// — nothing about which note arrived is lost that a reread wouldn't show).
export function subscribeNoteArrivalsCoalesced(listener: Listener, windowMs = 250): () => void {
  let timer: ReturnType<typeof setTimeout> | undefined;
  let pending: NoteArrivalEvent | null = null;
  const unsub = subscribeNoteArrivals((evt) => {
    pending = evt;
    if (timer === undefined) {
      timer = setTimeout(() => {
        timer = undefined;
        const evt2 = pending;
        pending = null;
        if (evt2) listener(evt2);
      }, windowMs);
    }
  });
  return () => {
    unsub();
    if (timer !== undefined) {
      clearTimeout(timer);
      timer = undefined;
    }
  };
}

export function __resetNoteEventsForTest(): void {
  listeners.clear();
  if (channel) {
    channel.close();
    channel = null;
  }
}
