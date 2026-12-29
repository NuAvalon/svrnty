// src/lib/messaging/retry-queue.ts
// Relay-429 retry state for notes. Pure orchestration lives here; the live store/identity/fetch wiring lives in retry-live.ts.
// The sealed blob never leaves the encrypted note row except as the relay POST body.

import type { NoteRecord } from './types';
import type { RecipientGate } from '@/lib/sync/contact-update-gate';
import { listThreadsIncludingHeld, listNotesIncludingHeld, notesStoreOwner, notesStoreGeneration, putNoteIfUnchangedSinceRead, listWaitingStoredNotes, getNote } from './store';
import { RETRY_FLOOR_MS, RETRY_REMIND_DAYS, RETRY_ASK_AGAIN_DAYS, retryStepMs, retryWaitMs, secureRandomUnit, terminalRelayRefusal } from './retry-policy';

export { RETRY_BASE_MS, RETRY_FLOOR_MS, RETRY_JITTER_MIN, RETRY_REMIND_DAYS, RETRY_ASK_AGAIN_DAYS, retryStepMs, retryWaitMs } from './retry-policy';
export const RETRY_PER_MINUTE = 4;
export const RETRY_LOCK_NAME = 'svrnty-note-retry';
export const RETRY_SEALED_CAP_BYTES = 64 * 1024;
/** The same hard upper bound the first send gives the relay POST. */
export const POST_TIMEOUT_MS = 30_000;
/** The one default relay base shared by first sends and waiting retries. */
export const DEFAULT_RELAY_BASE = '/api/relay';

const MINUTE_MS = 60_000;

export interface RetryContactKeys {
  publicKeyArmored?: string;
  pqKemPublicKey?: string;
  pqSigPublicKey?: string;
}

export interface RetrySessionKeys {
  dhPublicKey?: string;
  kemPublicKey?: string;
}

export interface PreparedRetrySeal {
  blob: string;
  mailbox_id: string;
  receipt_nonce?: string;
  receipt_key?: string;
  /** Non-secret public ratchet keys identifying the session instance this inner body was sealed in. Never chain/root/key material. */
  session?: RetrySessionKeys;
}

export interface WaitingRetryPorts {
  now: () => number;
  listNotes: () => Promise<NoteRecord[]>;
  /** Writes the whole encrypted row. When `expected` is given, the write must compare the row with that exact read in the same transaction and write nothing if it changed or is gone. */
  writeNote: (note: NoteRecord, expected?: NoteRecord) => Promise<boolean | void>;
  /** Reads one current row after a compare failure. */
  readNote?: (noteId: string) => Promise<NoteRecord | null>;
  /** A fresh address-book gate, loaded for THIS try. */
  loadRecipientGate: () => Promise<RecipientGate>;
  /** A fresh read of the contact row for THIS try. */
  readContact: (peerFingerprint: string) => Promise<RetryContactKeys | null>;
  /** A fresh read of the public session-instance keys for THIS try. Null means there is no readable ratchet session. */
  readSession?: (peerFingerprint: string) => Promise<RetrySessionKeys | null>;
  /** Seal this stored note for the recipient keys given here. This is the only place bytes are replaced. */
  seal: (note: NoteRecord, contact: RetryContactKeys) => Promise<PreparedRetrySeal>;
  /** Returns the relay status. A throw is an unclear network outcome. */
  post: (mailboxId: string, blob: string) => Promise<number>;
  /** Test seam for the hard POST answer limit; production uses POST_TIMEOUT_MS. */
  postTimeoutMs?: number;
  /** Optional test seam. The default is an in-memory mutex; the live wrapper supplies Web Locks. */
  withLock?: <T>(name: string, run: () => Promise<T>) => Promise<T | undefined>;
  pacer?: RetryPacer;
  /** Test seam for the secure uniform draw used once for every wait. Production uses crypto.getRandomValues. */
  random?: () => number;
}

export class RetryPacer {
  private posts: number[] = [];
  constructor(private readonly limit = RETRY_PER_MINUTE) {}
  tryUse(nowMs: number): boolean {
    // Times in the future are residue of a clock that ran ahead. They are not real posts in this minute and are dropped.
    this.posts = this.posts.filter((at) => at <= nowMs && nowMs - at < MINUTE_MS);
    if (this.posts.length >= this.limit) return false;
    this.posts.push(nowMs);
    return true;
  }
}

/** Back-compat name for the unjittered exponential step. The live schedule uses retryWaitMs so every wait is freshly jittered. */
export function retryBackoffMs(step: number): number {
  return retryStepMs(step);
}

function retryStepOf(note: NoteRecord): number {
  const retry = note.retry;
  if (!retry) return 0;
  const step = retry.step ?? retry.tries ?? 0;
  return Number.isInteger(step) && step > 0 ? step : 0;
}

function scheduleAfterRefusal(note: NoteRecord, nowMs: number, random: () => number): NoteRecord {
  const step = retryStepOf(note);
  const stepMs = retryStepMs(step);
  const floor = note.retry?.floor ?? (stepMs >= RETRY_FLOOR_MS ? { asked_at: iso(nowMs) } : undefined);
  return {
    ...note,
    retry: {
      ...note.retry,
      step: step + 1,
      ...(floor ? { floor } : {}),
      next_try_at: iso(nowMs + retryWaitMs(step, random)),
    },
  };
}

const iso = (ms: number) => new Date(ms).toISOString();
const cleanKey = (v: unknown) => (typeof v === 'string' ? v : '');
const waitingPeer = (note: NoteRecord): string | null =>
  note.direction === 'outbound' && note.relay === 'waiting' && note.to_fingerprints.length === 1 ? note.to_fingerprints[0] : null;

function stripRetry(note: NoteRecord): NoteRecord {
  const next = { ...note };
  delete next.retry;
  return next;
}

function terminalNotSent(note: NoteRecord): NoteRecord {
  const next = { ...stripRetry(note), relay: 'not-sent' as const };
  delete next.receipt_key;
  if (note.retry?.maybe_taken) next.maybe_taken = true; // an earlier try may have arrived: the row must not claim it did not
  return next;
}

/** A definite refusal answers for its own try only: an earlier try whose answer was lost may still have arrived. */
function afterDefiniteNo(committed: NoteRecord, before: NoteRecord): NoteRecord {
  if (before.retry?.maybe_taken || !committed.retry) return committed;
  const retry = { ...committed.retry };
  delete retry.maybe_taken;
  return { ...committed, retry };
}

function terminalTaken(note: NoteRecord, takenAt?: string): NoteRecord {
  const next = { ...stripRetry(note), relay: 'taken' as const };
  if (takenAt) next.send_again_taken_at = takenAt;
  return next;
}


function sameKeys(retry: NonNullable<NoteRecord['retry']>, contact: RetryContactKeys): boolean {
  return cleanKey(retry.peer_public_key_armored) === cleanKey(contact.publicKeyArmored)
    && cleanKey(retry.peer_pq_kem_public_key) === cleanKey(contact.pqKemPublicKey)
    && cleanKey(retry.peer_pq_sig_public_key) === cleanKey(contact.pqSigPublicKey);
}

function sameSession(retry: NonNullable<NoteRecord['retry']>, session: RetrySessionKeys | null): boolean {
  const sealedDh = cleanKey(retry.ratchet_dh_public_key);
  const sealedKem = cleanKey(retry.ratchet_kem_public_key);
  if (!sealedDh && !sealedKem) return true; // a plain inner body does not depend on the chat session
  return !!session && cleanKey(session.dhPublicKey) === sealedDh && cleanKey(session.kemPublicKey) === sealedKem;
}

function due(note: NoteRecord, nowMs: number): boolean {
  const at = note.retry?.next_try_at ? Date.parse(note.retry.next_try_at) : NaN;
  // A clock that was put right must not strand the row: anything farther out than the longest step counts as due.
  return !Number.isFinite(at) || at <= nowMs || at - nowMs > RETRY_FLOOR_MS;
}

async function writeCurrent(ports: WaitingRetryPorts, note: NoteRecord, expected: NoteRecord): Promise<NoteRecord | null> {
  const wrote = await ports.writeNote(note, expected);
  return wrote === false ? null : note;
}

type TakeReset = { ok: true; head: NoteRecord | null } | { ok: false };

/** A relay take resets the person queue to base even when a Drop meanwhile handed state to the next row. Step zero is written,
 * never merely deleted: a deleted step would fall back to that note's old try count. */
async function clearPersonHandoffAfterTake(peerFp: string, ports: WaitingRetryPorts): Promise<TakeReset> {
  for (let attempt = 0; attempt < 4; attempt++) {
    const waiting = (await ports.listNotes())
      .filter((n) => waitingPeer(n) === peerFp)
      .sort((a, b) => a.sent_at.localeCompare(b.sent_at) || a.note_id.localeCompare(b.note_id));
    const head = waiting[0];
    if (!head?.retry) return { ok: true, head: head ?? null };
    if (head.retry.step === 0 && !head.retry.floor) return { ok: true, head };
    const retry: NonNullable<NoteRecord['retry']> = { ...head.retry, step: 0 };
    delete retry.floor;
    const next: NoteRecord = { ...head, retry };
    if ((await ports.writeNote(next, head)) !== false) return { ok: true, head: next };
  }
  return { ok: false };
}

type RetryHandoff = {
  step?: number;
  floor?: NonNullable<NonNullable<NoteRecord['retry']>['floor']>;
};

function handoffOf(note: NoteRecord): RetryHandoff | undefined {
  const retry = note.retry;
  if (!retry) return undefined;
  const step = retryStepOf(note);
  if (step <= 0 && !retry.floor) return undefined;
  return {
    ...(step > 0 ? { step } : {}),
    ...(retry.floor ? { floor: { ...retry.floor } } : {}),
  };
}

function withHandoff(note: NoteRecord, handoff: RetryHandoff): NoteRecord {
  return {
    ...note,
    retry: {
      ...(note.retry ?? {}),
      ...(handoff.step !== undefined ? { step: handoff.step } : {}),
      ...(handoff.floor ? { floor: { ...handoff.floor } } : {}),
    },
  };
}

type Step =
  | { kind: 'taken'; note: NoteRecord; resetHead?: NoteRecord | null }
  | { kind: 'waiting'; note: NoteRecord }
  | { kind: 'terminal'; handoff?: RetryHandoff }
  | { kind: 'stop' };

async function processHead(noteIn: NoteRecord, peerFp: string, ports: WaitingRetryPorts): Promise<Step> {
  const nowMs = ports.now();
  // A verified receipt decides the row before anything else: once delivery is true, the honest local graduation is taken,
  // never a later not-delivered rewrite. No POST happens either way.
  if (noteIn.delivered === true) {
    const taken = terminalTaken(noteIn);
    return (await writeCurrent(ports, taken, noteIn)) ? { kind: 'taken', note: taken } : { kind: 'stop' };
  }

  // Ask due before the address book or contact row is loaded. A future next_try_at farther than the longest step is due (clock put right).
  if (!due(noteIn, nowMs)) return { kind: 'waiting', note: noteIn };

  // A fresh gate answer before every try, before the kept bytes are used.
  const admit = await ports.loadRecipientGate();
  if (!admit(peerFp)) {
    const end = terminalNotSent(noteIn);
    return (await writeCurrent(ports, end, noteIn)) ? { kind: 'terminal', handoff: handoffOf(noteIn) } : { kind: 'stop' };
  }
  // The contact row itself, fresh on every try.
  const contact = await ports.readContact(peerFp);
  if (!contact) {
    const end = terminalNotSent(noteIn);
    return (await writeCurrent(ports, end, noteIn)) ? { kind: 'terminal', handoff: handoffOf(noteIn) } : { kind: 'stop' };
  }

  let session: RetrySessionKeys | null = null;
  if (ports.readSession) {
    session = await ports.readSession(peerFp);
  }

  let note = noteIn;
  const mustSeal = !note.retry?.sealed_blob || !note.retry.mailbox_id || note.retry.reseal === true || !sameKeys(note.retry ?? {}, contact) || !sameSession(note.retry ?? {}, session);
  if (mustSeal) {
    let prepared;
    try {
      prepared = await ports.seal(note, contact);
    } catch {
      // A reseal that cannot complete still never reuses bytes sealed to old keys/session state.
      const unsealed: NoteRecord = { ...note, retry: { ...(note.retry ?? {}), reseal: true } };
      delete unsealed.retry!.sealed_blob;
      delete unsealed.retry!.mailbox_id;
      delete unsealed.retry!.peer_public_key_armored;
      delete unsealed.retry!.peer_pq_kem_public_key;
      delete unsealed.retry!.peer_pq_sig_public_key;
      delete unsealed.retry!.ratchet_dh_public_key;
      delete unsealed.retry!.ratchet_kem_public_key;
      await writeCurrent(ports, unsealed, note);
      return { kind: 'stop' };
    }
    if (new TextEncoder().encode(prepared.blob).length > RETRY_SEALED_CAP_BYTES) {
      const end = terminalNotSent(note);
      return (await writeCurrent(ports, end, note)) ? { kind: 'terminal', handoff: handoffOf(note) } : { kind: 'stop' };
    }
    const firstTry = note.retry?.first_try_at;
    const tries = note.retry?.tries ?? 0;
    const nextTry = note.retry?.next_try_at;
    note = {
      ...note,
      receipt_nonce: note.receipt_nonce ?? prepared.receipt_nonce,
      receipt_key: note.receipt_key ?? prepared.receipt_key,
      retry: {
        ...(note.retry ?? {}),
        sealed_blob: prepared.blob,
        mailbox_id: prepared.mailbox_id,
        first_try_at: firstTry,
        sealed_at: iso(nowMs),
        next_try_at: nextTry,
        tries,
        step: note.retry?.step ?? note.retry?.tries ?? 0,
        peer_public_key_armored: contact.publicKeyArmored,
        peer_pq_kem_public_key: contact.pqKemPublicKey,
        peer_pq_sig_public_key: contact.pqSigPublicKey,
        ...(prepared.session?.dhPublicKey ? { ratchet_dh_public_key: prepared.session.dhPublicKey } : {}),
        ...(prepared.session?.kemPublicKey ? { ratchet_kem_public_key: prepared.session.kemPublicKey } : {}),
      },
    };
    // The freshly sealed bytes are durable before they can be used, whether or not this sweep is due to post yet.
    const sealed = await writeCurrent(ports, note, noteIn);
    if (!sealed) return { kind: 'stop' };
    note = sealed;
  }

  if (!due(note, nowMs)) return { kind: 'waiting', note };
  if (!(ports.pacer ?? sharedPacer).tryUse(nowMs)) return { kind: 'waiting', note };

  const tries = (note.retry?.tries ?? 0) + 1;
  const beforePost: NoteRecord = {
    ...note,
    retry: {
      ...note.retry,
      step: note.retry?.step ?? note.retry?.tries ?? 0,
      first_try_at: note.retry?.first_try_at ?? iso(nowMs),
      tries,
      next_try_at: undefined,
      maybe_taken: true, // true from here until a definite refusal says otherwise, also when the app closes in between
    },
  };
  // The row is written before the POST. If this write cannot commit, the bytes are not used.
  const committed = await writeCurrent(ports, beforePost, note);
  if (!committed) return { kind: 'stop' };

  let status: number | null = null;
  const postTimeoutMs = ports.postTimeoutMs ?? POST_TIMEOUT_MS;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const posted = ports.post(committed.retry!.mailbox_id!, committed.retry!.sealed_blob!);
    posted.catch(() => {}); // if the hard time limit wins, a later rejection is not an unhandled one
    status = await Promise.race([
      posted.then((s) => s, () => null),
      new Promise<null>((resolve) => { timer = setTimeout(() => resolve(null), postTimeoutMs); (timer as unknown as { unref?: () => void }).unref?.(); }),
    ]);
  } catch {
    status = null;
  } finally {
    if (timer) clearTimeout(timer);
  }

  const afterMs = ports.now();
  let after: NoteRecord;
  const accepted = status !== null && status >= 200 && status < 300;
  const settled = status !== null && status >= 400 && status < 500 && status !== 408 ? afterDefiniteNo(committed, note) : committed;
  if (accepted) {
    after = terminalTaken(committed, iso(afterMs));
  } else if (status !== null && terminalRelayRefusal(status)) {
    after = terminalNotSent(settled);
  } else {
    // Only 400 and 413 are final refusals. 429 and every other 4xx keep waiting on schedule, just as an unclear
    // throw/timeout/408/5xx does; an unclear first send is never rewritten as a definite refusal either.
    after = scheduleAfterRefusal(settled, afterMs, ports.random ?? secureRandomUnit);
  }
  const afterCommitted = await writeCurrent(ports, after, committed);
  if (!afterCommitted) {
    // The row moved while the POST was in flight. Read the row that is actually there and decide again. The answer belongs
    // only to the exact bytes/mailbox/session facts that were posted; a receipt still ends the wait, while a reset or other
    // rewrite of the bytes means this answer has nothing to write and the next sweep makes the new decision.
    if (ports.readNote) {
      const current = await ports.readNote(committed.note_id);
      if (current) {
        if (current.delivered === true) {
          const takenCurrent = terminalTaken(current, accepted ? iso(afterMs) : undefined);
          if (await writeCurrent(ports, takenCurrent, current)) await clearPersonHandoffAfterTake(peerFp, ports);
        } else if (accepted && current.direction === 'outbound') {
          // The relay took the bytes that were posted. Whatever relay/retry state the row meanwhile reached, that answer ends
          // this relay wait; only relay/retry state changes and every other meanwhile field is kept.
          const takenCurrent = terminalTaken(current, iso(afterMs));
          if (await writeCurrent(ports, takenCurrent, current)) await clearPersonHandoffAfterTake(peerFp, ports);
        } else if (current.direction === 'outbound' && current.relay === 'waiting') {
          const postedRetry = committed.retry;
          const currentRetry = current.retry;
          const samePostedBytes = !!postedRetry && !!currentRetry
            && currentRetry.reseal !== true
            && currentRetry.sealed_blob === postedRetry.sealed_blob
            && currentRetry.mailbox_id === postedRetry.mailbox_id
            && cleanKey(currentRetry.peer_public_key_armored) === cleanKey(postedRetry.peer_public_key_armored)
            && cleanKey(currentRetry.peer_pq_kem_public_key) === cleanKey(postedRetry.peer_pq_kem_public_key)
            && cleanKey(currentRetry.peer_pq_sig_public_key) === cleanKey(postedRetry.peer_pq_sig_public_key)
            && cleanKey(currentRetry.ratchet_dh_public_key) === cleanKey(postedRetry.ratchet_dh_public_key)
            && cleanKey(currentRetry.ratchet_kem_public_key) === cleanKey(postedRetry.ratchet_kem_public_key);
          if (samePostedBytes) {
            let decision: NoteRecord | null = null;
            if (accepted) decision = terminalTaken(current, iso(afterMs));
            else if (status !== null && terminalRelayRefusal(status)) decision = terminalNotSent(current);
            else {
              decision = scheduleAfterRefusal(current, afterMs, ports.random ?? secureRandomUnit);
            }
            if (decision) await writeCurrent(ports, decision, current);
          }
        }
      }
    }
    return { kind: 'stop' }; // the queue cannot advance past a row whose answer did not commit cleanly
  }
  if (after.relay === 'taken') {
    const reset = await clearPersonHandoffAfterTake(peerFp, ports);
    if (!reset.ok) return { kind: 'stop' };
    return { kind: 'taken', note: after, resetHead: reset.head };
  }
  return after.relay === 'waiting' ? { kind: 'waiting', note: after } : { kind: 'terminal', handoff: handoffOf(committed) };
}

const sharedPacer = new RetryPacer();
let memoryLock: Promise<unknown> = Promise.resolve();
async function withMemoryLock<T>(run: () => Promise<T>): Promise<T> {
  const mine = memoryLock.then(run, run);
  memoryLock = mine.catch(() => {});
  return mine;
}

/** One sweep of every waiting note. Per recipient the oldest goes first; a younger row is never sealed before its turn. */
export async function runWaitingRetryOnce(ports: WaitingRetryPorts): Promise<void> {
  const work = async () => {
    const all = await ports.listNotes();
    const live: NoteRecord[] = [];
    for (const note of all) {
      if (waitingPeer(note)) live.push(note);
    }
    const byPeer = new Map<string, NoteRecord[]>();
    for (const note of live) {
      const peer = waitingPeer(note);
      if (!peer) continue;
      const list = byPeer.get(peer) ?? [];
      list.push(note);
      byPeer.set(peer, list);
    }
    for (const [peer, list] of byPeer) {
      list.sort((a, b) => a.sent_at.localeCompare(b.sent_at) || a.note_id.localeCompare(b.note_id));
      for (let index = 0; index < list.length; index++) {
        const note = list[index];
        let step: Step;
        try {
          step = await processHead(note, peer, ports);
        } catch {
          break; // one unreadable contact/session/store row stops this person's queue only, never everybody after them
        }
        if (step.kind === 'taken' && step.resetHead && index + 1 < list.length && list[index + 1].note_id === step.resetHead.note_id) {
          list[index + 1] = step.resetHead;
        }
        if (step.kind === 'terminal' && step.handoff && index + 1 < list.length) {
          // The person queue's step and at-the-floor state live only inside waiting rows. Before the next head is tried,
          // the leaving head hands them to that row; a taken head deliberately hands nothing, so the person starts at base.
          const target = list[index + 1];
          try {
            const handed = await writeCurrent(ports, withHandoff(target, step.handoff), target);
            if (!handed) break;
            list[index + 1] = handed;
          } catch {
            break;
          }
        }
        if (step.kind === 'waiting' || step.kind === 'stop') break; // only the head is sealed/tried; a taken/terminal head lets the next in order become head
      }
    }
  };
  if (ports.withLock) await ports.withLock(RETRY_LOCK_NAME, work);
  else await withMemoryLock(work);
}

/** True while the at-the-floor line and its three choices belong under this waiting row. No choice made behaves as Keep; an explicit Keep asks again after its longer delay. */
export function retryFloorAskVisible(note: NoteRecord, nowMs: number): boolean {
  if (note.relay !== 'waiting') return false;
  const floor = note.retry?.floor;
  if (!floor) return false;
  if (!floor.choice) return true;
  const at = floor.ask_again_at ? Date.parse(floor.ask_again_at) : NaN;
  return Number.isFinite(at) && at <= nowMs;
}

/** Record Keep or Remind without touching the retry schedule itself: the note keeps trying either way. */
export function answerRetryFloorAsk(note: NoteRecord, choice: 'keep' | 'remind', nowMs: number): NoteRecord {
  const days = choice === 'keep' ? RETRY_ASK_AGAIN_DAYS : RETRY_REMIND_DAYS;
  return {
    ...note,
    retry: {
      ...(note.retry ?? {}),
      floor: {
        asked_at: note.retry?.floor?.asked_at ?? iso(nowMs),
        choice,
        ask_again_at: iso(nowMs + days * 24 * 60 * MINUTE_MS),
      },
    },
  };
}

/** The terminal row a sender Drop writes: exactly today's Not sent, with the sealed bytes and receipt key deleted. */
export function droppedWaitingRow(note: NoteRecord): NoteRecord {
  const end = terminalNotSent(note);
  delete end.send_again_sealed;
  end.dropped_waiting = true;
  return end;
}

export interface WaitingRowWritePorts {
  listNotes: () => Promise<NoteRecord[]>;
  writeNote: (note: NoteRecord, expected?: NoteRecord) => Promise<boolean | void>;
}

/** Drop one waiting note. A take already in the air wins through the ordinary compare failure / accepted-answer path. */
export async function dropWaitingNote(note: NoteRecord, ports: WaitingRowWritePorts): Promise<boolean> {
  if (note.relay !== 'waiting') return false;
  const handoff = handoffOf(note);
  const end = droppedWaitingRow(note);
  const wrote = await ports.writeNote(end, note);
  if (wrote === false) return false;
  if (!handoff) return true;
  const peer = waitingPeer(note);
  if (!peer) return true;
  const waiting = (await ports.listNotes())
    .filter((n) => n.note_id !== note.note_id && waitingPeer(n) === peer)
    .sort((a, b) => a.sent_at.localeCompare(b.sent_at) || a.note_id.localeCompare(b.note_id));
  const next = waiting[0];
  if (!next) return true; // no stored value names this person's step once the last waiting note is gone
  const writeHandoff = async (target: NoteRecord): Promise<boolean> => {
    try {
      return (await ports.writeNote(withHandoff(target, handoff), target)) !== false;
    } catch {
      return false;
    }
  };
  try {
    if (!(await writeHandoff(next))) {
      // Once more, against the row as it stands now. The drop itself is already durable either way and is never resurrected.
      const current = (await ports.listNotes()).find((n) => n.note_id === next.note_id && waitingPeer(n) === peer);
      if (current) await writeHandoff(current);
    }
  } catch {
    // A failed handoff is retried once only and must never resurrect the dropped row.
  }
  return true;
}

/** All notes in the encrypted store, including held threads so owner scope is the one store reader already enforces. */
export async function listAllStoredNotes(): Promise<NoteRecord[]> {
  const out: NoteRecord[] = [];
  for (const thread of await listThreadsIncludingHeld()) out.push(...await listNotesIncludingHeld(thread.thread_id));
  return out;
}

/** Mark every waiting note to this person for a reseal because the chat/session started anew. */
export async function markWaitingReseal(
  peerFingerprint: string,
  io?: {
    listNotes?: () => Promise<NoteRecord[]>;
    writeNote?: (note: NoteRecord, expected?: NoteRecord) => Promise<boolean | void>;
    readNote?: (noteId: string) => Promise<NoteRecord | null>;
  },
): Promise<number> {
  const owner = notesStoreOwner();
  const generation = notesStoreGeneration();
  const list = io?.listNotes ? await io.listNotes() : await listWaitingStoredNotes();
  let marked = 0;
  for (const firstRead of list) {
    if (waitingPeer(firstRead) !== peerFingerprint) continue;
    let note: NoteRecord | null = firstRead;
    let wrote = false;
    // A meanwhile write never gets overwritten and never ends the mark: read the row that is there and decide again.
    for (let attempt = 0; attempt < 4 && note && waitingPeer(note) === peerFingerprint; attempt++) {
      const retry: NonNullable<NoteRecord['retry']> = { ...(note.retry ?? {}), reseal: true };
      delete retry.sealed_blob;
      delete retry.mailbox_id;
      delete retry.peer_public_key_armored;
      delete retry.peer_pq_kem_public_key;
      delete retry.peer_pq_sig_public_key;
      delete retry.ratchet_dh_public_key;
      delete retry.ratchet_kem_public_key;
      const next: NoteRecord = { ...note, retry };
      if (io?.writeNote) {
        wrote = await io.writeNote(next, note) !== false;
      } else {
        wrote = !!owner && await putNoteIfUnchangedSinceRead(next, note, owner, generation);
      }
      if (wrote) break;
      note = await (io?.readNote ? io.readNote(next.note_id) : getNote(next.note_id));
    }
    if (wrote) marked++;
    else if (note && waitingPeer(note) === peerFingerprint) throw new Error('waiting note could not be marked for reseal');
  }
  return marked;
}
