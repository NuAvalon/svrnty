// One user-consumed fresh try for a not-delivered note. The consume is the compare-and-write of
// `send_again_used` INSIDE the sealed note row, before the send begins; two taps or tabs cannot both spend it.
import type { NoteRecord } from '@/lib/messaging/types';
import { noteWithReceiptMaterial } from './notes-send';

export interface SendAgainAttempt {
  outcome: SendAgainOutcome;
  /** Freshly sealed bytes made for this try when the relay definitely refused it. Kept on the row so the next try posts them again. */
  sendAgainSealed?: NoteRecord['send_again_sealed'];
}

export interface SendAgainOncePorts {
  /** Compare-and-write the marked row over the exact object it was read as. False means the row moved underneath us. */
  writeIfUnchanged: (next: NoteRecord, expected: NoteRecord) => Promise<boolean>;
  /** Re-read the visible conversation after a consume or a lost race. */
  reload: (threadId: string) => Promise<void>;
  /** Send the original note once more, byte-identical in id/time/thread/text, and say how the relay try ended. */
  sendAgain: (note: NoteRecord) => Promise<SendAgainOutcome | SendAgainAttempt>;
  /** Read the row again after the try. The take-back is built from this row, never from the pre-tap copy. */
  readNote?: () => Promise<NoteRecord | null>;
  /** Test seam for the acceptance time written when the relay takes the try. */
  now?: () => number;
}

/** 'taken' and 'unclear' may both have arrived, so either spends the one fresh try; a definite no does not. */
export type SendAgainOutcome = 'taken' | 'definite-no' | 'unclear';
export type SendAgainOnceResult = 'already-used' | 'not-claimed' | 'offline' | 'sent' | 'not-sent' | 'write-failed';

function asAttempt(result: SendAgainOutcome | SendAgainAttempt): SendAgainAttempt {
  if (typeof result === 'string') return { outcome: result };
  if (result && (result.outcome === 'taken' || result.outcome === 'definite-no' || result.outcome === 'unclear')) return result;
  return { outcome: 'unclear' };
}

function usableSealedBytes(v: NoteRecord['send_again_sealed'] | undefined): v is NonNullable<NoteRecord['send_again_sealed']> {
  return !!v && typeof v.sealed_blob === 'string' && v.sealed_blob.length > 0 && typeof v.mailbox_id === 'string' && v.mailbox_id.length > 0;
}

/** Build the take-back from the freshest row. The sealed copy is always spent first; only a definite no may put freshly sealed bytes back. */
function takeBackRow(row: NoteRecord, outcome: SendAgainOutcome, attempt: SendAgainAttempt, nowMs: number): NoteRecord {
  const next = { ...row };
  delete next.send_again_sealed;
  delete next.send_again_last;
  if (outcome === 'definite-no') {
    delete next.send_again_used;
    next.send_again_last = 'refused';
    if (usableSealedBytes(attempt.sendAgainSealed)) next.send_again_sealed = attempt.sendAgainSealed;
    else if (usableSealedBytes(row.send_again_sealed)) next.send_again_sealed = row.send_again_sealed; // a refused repost keeps the copy it posted
    return next;
  }
  next.send_again_used = true;
  if (outcome === 'taken') {
    next.relay = 'taken';
    next.send_again_taken_at = new Date(nowMs).toISOString();
  } else {
    next.send_again_last = 'unclear';
  }
  return next;
}

export async function sendNotDeliveredAgainOnce(note: NoteRecord, ports: SendAgainOncePorts): Promise<SendAgainOnceResult> {
  if (note.send_again_used === true) return 'already-used';
  if (typeof navigator !== 'undefined' && navigator.onLine === false) return 'offline';
  // Rows that waited behind another note were never sealed, so they can lack the receipt material. It becomes durable in
  // the same compare-and-write that spends the mark, and the send uses that written row rather than the older read. A row
  // that already carries sealed bytes is never given new receipt material: those bytes sign the material they were made with.
  const withReceipt = note.send_again_sealed?.sealed_blob && note.send_again_sealed.mailbox_id ? note : noteWithReceiptMaterial(note);
  const marked: NoteRecord = { ...withReceipt, send_again_used: true };
  delete marked.send_again_last;
  try {
    if (!(await ports.writeIfUnchanged(marked, note))) {
      await ports.reload(note.thread_id);
      return 'not-claimed';
    }
  } catch {
    await ports.reload(note.thread_id);
    return 'not-claimed';
  }

  let attempt: SendAgainAttempt = { outcome: 'unclear' };
  try {
    attempt = asAttempt(await ports.sendAgain(marked));
  } catch {
    // A port that cannot classify its own throw is treated as unclear: the bytes may have left, so the mark stays spent.
  }
  const outcome = attempt.outcome;
  const nowMs = ports.now?.() ?? Date.now();

  const readCurrent = async (): Promise<NoteRecord | null> => {
    if (!ports.readNote) return marked;
    try {
      return await ports.readNote();
    } catch {
      return null;
    }
  };
  const writeOnce = async (next: NoteRecord, expected: NoteRecord): Promise<boolean> => {
    try {
      return await ports.writeIfUnchanged(next, expected);
    } catch {
      return false;
    }
  };
  const writeTakeBack = async (): Promise<boolean> => {
    // First against the row as it stands after the send; once more against a fresh read when a receipt or another write moved it.
    for (let tries = 0; tries < 2; tries++) {
      const current = await readCurrent();
      if (!current || current.send_again_used !== true) return false;
      if (await writeOnce(takeBackRow(current, outcome, attempt, nowMs), current)) return true;
    }
    return false;
  };

  const written = await writeTakeBack();
  await ports.reload(note.thread_id);
  if (!written) return outcome === 'definite-no' ? 'write-failed' : 'sent'; // for taken/unclear the spent consume mark is the truthful floor
  return outcome === 'definite-no' ? 'not-sent' : 'sent';
}
