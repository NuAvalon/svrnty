// src/lib/contacts/revise-record.ts
// What the method history keeps of a change. The history decides who is ticked for the next change (revise-preselection.ts), so "sent" may name only the people the
// update really went out for: it is written from the send's RESULT, never from who was picked.
import { deriveMailboxId } from '@/lib/relay/mailbox-auth';
import { SENT_UPDATE_NOTE } from './revise-preselection';

/** The picked people whose deposit the relay accepted. A result names deposits by mailbox id; a deposit that matches nobody picked (a v2 id) names nobody. */
export function reachedRecipients(picked: readonly string[], deposited: readonly string[]): string[] {
  const accepted = new Set(deposited);
  return picked.filter((fp) => accepted.has(deriveMailboxId(fp)));
}

/** Who a send reached, by its result: nobody for a failure, and nobody for the stub of a dialog that has no sender. */
export function toldBy(result: { ok: boolean; status?: string; reached?: readonly string[] }): string[] {
  return result.ok && result.status === 'sent' ? [...(result.reached ?? [])] : [];
}

/**
 * The history entry for a saved value, or null when there is nothing to record. An unchanged value is recorded only when it reached someone: a retry after a failed
 * send finds the value already saved, and those people were told.
 */
export function revisionEntry({ saved, before, told }: { saved: string; before: string; told: readonly string[] }) {
  const prev = before.trim();
  if (!saved || (saved === prev && told.length === 0)) return null;
  return {
    value: saved,
    previousValue: prev || undefined,
    recipientFingerprints: [...told],
    note: told.length ? SENT_UPDATE_NOTE : 'Saved locally',
  };
}
