// Honest send-status. The blind mailbox has no delivery query — EXCEPT a VERIFIED delivery receipt (the S62 designated-verifier MAC
// receipt, checked in live-book-poll.buildReceiptSeam), which alone graduates "Sent to the relay" → "Delivered".
// Every UNVERIFIED path stays the 2xx floor: Delivered/Read/Expired are forbidden unless receipt-backed.

import { parseSentAtMs } from '@/lib/messaging/session-adopt-policy';
import { RELAY_ENVELOPE_HOLD_MS } from '@/lib/relay/relay-hold';
import { NOTES_COPY } from './notes-copy';

export type NoteBubbleStatus = 'sent-unconfirmed' | 'no-confirmation' | 'inbound' | 'not-sent' | 'saved' | 'delivered' | 'waiting' | 'not-delivered';

/**
 * Outbound status. `delivered` is TRUE only when a cryptographically VERIFIED delivery receipt has
 * been processed for this note (set upstream by verifyReceiptTag in the consume seam — NEVER from an
 * unverified signal, a relay flag, or a bare deposit ack). There is deliberately NO failure state in this enum: a missing receipt proves
 * nothing (S62 v7: no "couldn't verify" / failed state is ever inferred from silence). Without it, the floor holds.
 */
export function outboundStatus(deposited: boolean, delivered = false): NoteBubbleStatus {
  if (delivered) return 'delivered';
  return deposited ? 'sent-unconfirmed' : 'not-sent';
}

/**
 * The status of a STORED note, from the row (and, with `view`, the clock), so it is the same after a reload. A row without a mark says only that it is saved here.
 * 'no-confirmation' = the relay took it, longer ago than it holds a letter, and no receipt came. Nothing is stored for it, so a late receipt still shows Delivered.
 * It is only drawn: no sending again, no mark on the person, no Trust and no count may ever start from it. It goes by this device's clock. An agent contact never sends receipts, so there the silence means nothing and the floor stays; so does a date that can't be read.
 */
export function storedNoteStatus(note: { direction: string; delivered?: unknown; relay?: unknown; sent_at?: unknown; send_again_taken_at?: unknown }, view?: { nowMs: number; agentContact: boolean }): NoteBubbleStatus {
  if (note.direction !== 'outbound') return 'inbound';
  if (note.delivered === true) return 'delivered';
  if (note.relay === 'waiting') return 'waiting';
  if (note.relay === 'not-delivered') return 'not-delivered';
  if (note.relay === 'taken') {
    const acceptedAt = typeof note.send_again_taken_at === 'string' ? note.send_again_taken_at : note.sent_at;
    return view && !view.agentContact && view.nowMs - parseSentAtMs(acceptedAt) > RELAY_ENVELOPE_HOLD_MS ? 'no-confirmation' : outboundStatus(true);
  }
  return note.relay === 'not-sent' ? outboundStatus(false) : 'saved';
}

export function statusLabel(status: NoteBubbleStatus): string {
  if (status === 'delivered') return NOTES_COPY.delivered;
  if (status === 'sent-unconfirmed') return NOTES_COPY.sentToRelay;
  if (status === 'no-confirmation') return NOTES_COPY.noConfirmation;
  if (status === 'not-sent') return NOTES_COPY.notSent;
  if (status === 'waiting') return NOTES_COPY.waiting;
  if (status === 'not-delivered') return NOTES_COPY.notDelivered;
  if (status === 'saved') return NOTES_COPY.savedOnly;
  return '';
}

/**
 * Has this peer already PROVEN it sends delivery receipts? True iff at least one OUTBOUND note in the conversation carries a
 * VERIFIED receipt (`delivered === true`, set only by the receipt consume seam after verifyReceiptTag). Derived from stored
 * notes, so there is nothing new to persist. Strict `=== true`: a truthy non-boolean does not count.
 */
export function peerSendsReceipts(notes: ReadonlyArray<{ direction: string; delivered?: unknown }>): boolean {
  return notes.some((n) => n.direction === 'outbound' && n.delivered === true);
}

/**
 * The secondary hint "Awaiting delivery confirmation" PROMISES that a receipt may arrive. Only the browser sends receipts: our
 * agents never do, and a classical contact cannot. So the promise is made only for a peer who has already proven it sends them
 * (observed capability, same shape as the ratchet's D1 rule); otherwise the note shows the bare floor "Sent to the relay" and
 * nothing that implies a confirmation is coming. (Hypatia #745.) Agents and old apps stay on that floor — true; it never upgrades.
 */
export function showAwaitingHint(a: {
  outbound: boolean;
  status: NoteBubbleStatus;
  hasReceiptNonce: boolean;
  peerSendsReceipts: boolean;
}): boolean {
  return a.outbound && a.status === 'sent-unconfirmed' && a.hasReceiptNonce && a.peerSendsReceipts;
}

/**
 * D2: say "Triple ratchet is off for <name>" only when it is TRUE and useful: we can send to them (a verified kem key, else the send
 * is "not sent" and the line would be beside the point), their card carries ratchet keys, and we have NOT opened a ratchet frame from
 * them. An observed peer (their app sent us a frame, so the session continues) gets nothing extra; an unknown state gets nothing
 * (we do not guess). There is no "on" line: nothing in this app starts a ratchet, so we never announce one.
 */
export function showRatchetOffLine(a: {
  canSend: boolean;
  hasRatchetKeys: boolean;
  status: 'observed' | 'not-observed' | 'unknown';
}): boolean {
  return a.canSend && a.hasRatchetKeys && a.status === 'not-observed';
}

// claim-sweep:ok guard regex that blocks this claim (TG-1 annotation_ok, Hypatia v1.1.1)
const FORBIDDEN_LIVE_STATUS = /\b(Delivered|Read|Expired)\b/;

/** The line under the box when Send again did not go out. It speaks about the NOTE: an earlier try that may have arrived rules out "Not sent". */
export function sendAgainNotSentLine(note: { maybe_taken?: true }): string {
  return note.maybe_taken === true ? NOTES_COPY.triedUnclear : NOTES_COPY.notSent;
}

/**
 * Honesty enforcement (Flint [[green-only-if-enforced]]): a label carrying a live-delivery word
 * (Delivered/Read/Expired) is honest ONLY when the status is 'delivered' — i.e. backed by a VERIFIED
 * receipt — and then ONLY as the exact delivered copy. For every other status the floor holds: no
 * Delivered/Read/Expired, only the floor strings. This is the guard that makes the status enum's
 * verified-only property enforceable, not just conventional.
 */
export function statusIsHonest(status: NoteBubbleStatus, text: string): boolean {
  if (status === 'delivered') {
    // 'Delivered' is permitted ONLY here — and only as the delivered copy, so a 'Read'/'Expired'
    // (or any other forbidden word) can't be smuggled through the delivered branch.
    return text === NOTES_COPY.delivered && !/\b(Read|Expired)\b/.test(text);
  }
  if (FORBIDDEN_LIVE_STATUS.test(text)) return false;
  if (status === 'no-confirmation' || text === NOTES_COPY.noConfirmation) return status === 'no-confirmation' && text === NOTES_COPY.noConfirmation;
  if (status === 'saved' || text === NOTES_COPY.savedOnly) return status === 'saved' && text === NOTES_COPY.savedOnly; // it claims neither a send nor a refusal
  return text === NOTES_COPY.sentToRelay || text === NOTES_COPY.notSent || text === NOTES_COPY.waiting || text === NOTES_COPY.stillPending || text === NOTES_COPY.notDelivered || text === NOTES_COPY.notDeliveredSentAgain || text === NOTES_COPY.sendAgainUnclear || text === NOTES_COPY.triedUnclear || text === NOTES_COPY.sendAgainWriteFailed || text === '';
}

/**
 * The pure floor check (no verified-delivery exception) — retained for callers that assert the
 * unconditional floor. New callers use statusIsHonest(status, text), which permits a verified
 * 'Delivered' only for the 'delivered' status.
 */
export function statusIsHonestFloor(text: string): boolean {
  if (FORBIDDEN_LIVE_STATUS.test(text)) return false;
  return text === NOTES_COPY.sentToRelay || text === NOTES_COPY.notSent || text === NOTES_COPY.waiting || text === NOTES_COPY.stillPending || text === NOTES_COPY.notDelivered || text === NOTES_COPY.notDeliveredSentAgain || text === NOTES_COPY.sendAgainUnclear || text === NOTES_COPY.triedUnclear || text === NOTES_COPY.sendAgainWriteFailed || text === NOTES_COPY.savedOnly || text === '';
}
