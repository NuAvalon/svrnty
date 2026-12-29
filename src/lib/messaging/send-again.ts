// src/lib/messaging/send-again.ts
// A friend's phone was restored from a backup, so letters we sent into the old chat could not be opened there. Their phone names those letters in the signed
// field `missing` of a note, and this phone sends each of them once more, under its old id, time, thread and text, in the new chat.
//
// The rule, pure, and the round that applies it. A named id is only ever a question about OUR OWN sent notes to exactly this person: an unknown id, somebody
// else's, a received one, one the relay refused, or one whose acceptance is older than the relay's hold is passed over without a word.
//   per letter   taken by the relay (2xx) = done, never again. Anything else = it may go again at a LATER request, SEND_AGAIN_TRIES tries in all. A try is
//                counted in the store BEFORE the sending, in one compare-and-write, so two tabs or a closed app can never lose or double a count.
//   per person   one round per SEND_AGAIN_ROUND_MS, whatever is asked. A definite refusal (4xx) ends the round. Fewest tries go first, then the oldest, so a
//                letter the relay always refuses goes to the back and holds up none of the others.
import { RELAY_ENVELOPE_HOLD_MS } from '@/lib/relay/relay-hold';
import { normalizeResetFp } from './reset-flag';
import { parseSentAtMs } from './session-adopt-policy';
import type { NoteRecord } from './types';

export const SEND_AGAIN_PREFIX = 'send_again:';
/** The most ids read from one request. */
export const SEND_AGAIN_MAX_IDS = 100;
export const SEND_AGAIN_TRIES = 5;
export const SEND_AGAIN_ROUND_MS = 60 * 60 * 1000;
/** One letter every 12 s: the relay takes about 10 deposits a minute from one address, and the owner's own notes and receipts share that. */
export const SEND_AGAIN_PACE_MS = 12_000;

export interface SendAgainRow {
  fp: string;
  /** When the last round for this person started (epoch ms), 0 = never. */
  round_at: number;
  /** Per note id: tries so far, whether the relay took one, and when the first try was (rows go when the letter is past the relay's hold anyway). */
  notes: Record<string, { tries: number; done: boolean; at: number }>;
  /** Letters the relay took since the owner last dismissed the line in this person's chat: the number that line says. */
  untold: number;
}

export function sendAgainKey(peerFp: unknown): string | null {
  const fp = normalizeResetFp(peerFp);
  return fp ? `${SEND_AGAIN_PREFIX}${fp}` : null;
}

const NOTE_ID = /^[A-Za-z0-9._:-]{1,128}$/;
const isCount = (n: unknown): n is number => Number.isInteger(n) && (n as number) >= 0;

/** The ids a request names: distinct, well-formed, the first SEND_AGAIN_MAX_IDS. */
export function askedIds(missing: unknown): string[] {
  if (!Array.isArray(missing)) return [];
  const out = new Set<string>();
  for (const id of missing) {
    if (out.size >= SEND_AGAIN_MAX_IDS) break;
    if (typeof id === 'string' && NOTE_ID.test(id)) out.add(id);
  }
  return [...out];
}

/** Is this one of OUR notes, sent to exactly this person, that the relay may have taken and could still be holding? */
export function mayGoAgain(note: NoteRecord | null, peerFp: string, nowMs: number): note is NoteRecord {
  if (!note || note.direction !== 'outbound' || (note.relay !== undefined && note.relay !== 'taken')) return false;
  const peer = normalizeResetFp(peerFp);
  if (!peer || note.to_fingerprints.length !== 1 || normalizeResetFp(note.to_fingerprints[0]) !== peer) return false;
  const acceptedAt = typeof note.send_again_taken_at === 'string' ? parseSentAtMs(note.send_again_taken_at) : NaN;
  const at = Number.isFinite(acceptedAt) ? acceptedAt : parseSentAtMs(note.sent_at);
  return Number.isFinite(at) && nowMs - at <= RELAY_ENVELOPE_HOLD_MS;
}

/** Strict. A row that is not exactly this shape is null, and the caller then sends NOTHING (a lost count must never mean "no tries yet"). */
export function parseSendAgainRow(v: unknown, peerFp: string): SendAgainRow | null {
  if (!v || typeof v !== 'object') return null;
  const o = v as Partial<SendAgainRow>;
  if (o.fp !== normalizeResetFp(peerFp) || !isCount(o.round_at) || !isCount(o.untold) || !o.notes || typeof o.notes !== 'object' || Array.isArray(o.notes)) return null;
  const notes: SendAgainRow['notes'] = Object.create(null);
  for (const [id, n] of Object.entries(o.notes)) {
    if (!NOTE_ID.test(id) || !n || !isCount(n.tries) || typeof n.done !== 'boolean' || !isCount(n.at)) return null;
    notes[id] = { tries: n.tries, done: n.done, at: n.at };
  }
  return { fp: o.fp as string, round_at: o.round_at, notes, untold: o.untold };
}

export function emptySendAgainRow(peerFp: string): SendAgainRow {
  return { fp: normalizeResetFp(peerFp) ?? '', round_at: 0, notes: Object.create(null), untold: 0 };
}

const openFor = (row: SendAgainRow, id: string): boolean => {
  const n = Object.hasOwn(row.notes, id) ? row.notes[id] : undefined;
  return !n || (!n.done && n.tries < SEND_AGAIN_TRIES);
};

/** Start a round: null = not now (one ran less than an hour ago) or nothing left to send. A clock set back by more than the hour does not lock the person out. */
export function startRound(row: SendAgainRow, ids: readonly string[], nowMs: number): SendAgainRow | null {
  if (row.round_at > 0 && Math.abs(nowMs - row.round_at) < SEND_AGAIN_ROUND_MS) return null;
  if (!ids.some((id) => openFor(row, id))) return null;
  // `at` + the hold: by then the letter itself is past the hold, so mayGoAgain refuses it and its count is no longer needed.
  const notes: SendAgainRow['notes'] = Object.create(null);
  for (const [id, n] of Object.entries(row.notes)) if (nowMs - n.at <= RELAY_ENVELOPE_HOLD_MS) notes[id] = n;
  return { ...row, round_at: nowMs, notes };
}

/** Take one try for this letter, or null when it is done or used up. */
export function takeTry(row: SendAgainRow, id: string, nowMs: number): SendAgainRow | null {
  if (!openFor(row, id)) return null;
  const n = Object.hasOwn(row.notes, id) ? row.notes[id] : { tries: 0, done: false, at: nowMs };
  return { ...row, notes: Object.assign(Object.create(null), row.notes, { [id]: { ...n, tries: n.tries + 1 } }) };
}

export function markTaken(row: SendAgainRow, id: string): SendAgainRow | null {
  const n = Object.hasOwn(row.notes, id) ? row.notes[id] : undefined;
  if (!n || n.done) return null;
  return { ...row, untold: row.untold + 1, notes: Object.assign(Object.create(null), row.notes, { [id]: { ...n, done: true } }) };
}

/** The owner dismissed a line that said `shown`: only that many are told. What was taken since stays for the next line. */
export function markTold(row: SendAgainRow, shown: number): SendAgainRow | null {
  return isCount(shown) && shown > 0 && row.untold > 0 ? { ...row, untold: Math.max(0, row.untold - shown) } : null;
}

export interface SendAgainPorts {
  now: () => number;
  /** Waits between two letters. */
  pause: (ms: number) => Promise<void>;
  getNote: (id: string) => Promise<NoteRecord | null>;
  /** One compare-and-write of this person's row; `decide` gives null to write nothing. Returns whether it wrote. THROWS when the row can't be read or written. */
  update: (peerFp: string, decide: (row: SendAgainRow) => SendAgainRow | null) => Promise<boolean>;
  /** Sends one letter, after asking the book and the session again. 'taken' = 2xx, 'refused' = 4xx, 'unclear' = anything else; 'stop' = this person may not be sent to now, or the app is locked. */
  send: (note: NoteRecord, peerFp: string) => Promise<'taken' | 'refused' | 'unclear' | 'stop'>;
}

/** One round for one person. Returns how many letters the relay took. Never throws: a fault ends the round, and the counts stand. */
export async function runSendAgain(peerFp: string, missing: unknown, ports: SendAgainPorts): Promise<number> {
  let taken = 0;
  try {
    const notes: NoteRecord[] = [];
    for (const id of askedIds(missing)) {
      const note = await ports.getNote(id);
      if (mayGoAgain(note, peerFp, ports.now())) notes.push(note);
    }
    if (notes.length === 0) return 0;
    const tries = new Map<string, number>();
    const started = await ports.update(peerFp, (row) => {
      for (const n of notes) tries.set(n.note_id, Object.hasOwn(row.notes, n.note_id) ? row.notes[n.note_id].tries : 0);
      return startRound(row, notes.map((n) => n.note_id), ports.now());
    });
    if (!started) return 0;
    notes.sort((a, b) => tries.get(a.note_id)! - tries.get(b.note_id)! || parseSentAtMs(a.sent_at) - parseSentAtMs(b.sent_at)); // fewest tries, then as written
    let first = true;
    for (const note of notes) {
      if (!first) await ports.pause(SEND_AGAIN_PACE_MS);
      if (!mayGoAgain(note, peerFp, ports.now())) continue;
      if (!(await ports.update(peerFp, (row) => takeTry(row, note.note_id, ports.now())))) continue; // done, used up, or taken by the other tab
      first = false;
      const r = await ports.send(note, peerFp);
      if (r === 'taken') {
        taken++;
        await ports.update(peerFp, (row) => markTaken(row, note.note_id));
      } else if (r !== 'unclear') break;
    }
  } catch {
    console.warn('[send-again] a round ended early; what is left goes at a later request');
  }
  return taken;
}
