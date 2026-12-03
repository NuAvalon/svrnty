// src/components/contact-update-send-copy.ts
// User-facing result line for a contact-update send. Pure so the wording is testable.
// S14 (HNDL): a recipient with no verified PQ KEM key is SKIPPED ('no-pq-kem'), never downgraded. Say THAT,
// not "no key". Claim-safe wording only ("security upgrade"): never "quantum-safe"/"PQ-secure" before the Nov-5 gate
// (Flint/Hypatia, lane:svrnty).
import type { SendContactUpdateResult } from '@/lib/sync/send-contact-update';

export function contactUpdateSendMessage(
  result: Pick<SendContactUpdateResult, 'deposited' | 'skipped' | 'failed'>,
): { ok: boolean; message: string } {
  const deposited = result.deposited.length;
  const failed = result.failed.length;
  const needsUpgrade = result.skipped.filter((s) => s.reason === 'no-pq-kem').length;
  const blocked = result.skipped.filter((s) => s.reason === 'blocked').length;
  // 4d-3a: a recipient the v2 route HELD (a local fault, nothing to do with their key) is "not sent (retry)", counted on its own: never "no key", never "blocked".
  const held = result.skipped.filter((s) => s.reason === 'held').length;
  const noKey = result.skipped.length - needsUpgrade - blocked - held;
  const plural = (n: number) => (n === 1 ? 'contact needs' : 'contacts need');
  // A legacy contact (pre-canonical card: no kem leg) is fixed by an UPDATED CARD from them, so name that remedy.
  const upgrade = (n: number) => `${n} ${plural(n)} to share an updated contact card (security upgrade)`;
  if (deposited === 0) {
    if (blocked && !needsUpgrade && !noKey && !held && !failed) {
      return { ok: false, message: `Not sent: ${blocked} contact${blocked === 1 ? ' is' : 's are'} blocked or removed.` };
    }
    const parts = [
      needsUpgrade ? upgrade(needsUpgrade) : '',
      blocked ? `${blocked} blocked or removed` : '',
      noKey ? `${noKey} had no key` : '',
      held ? `${held} not sent` : '',
      failed ? `${failed} failed` : '',
    ].filter(Boolean);
    return {
      ok: false,
      // Retrying can only help the failed ones: a blocked or removed contact is refused every time.
      message: `Couldn't deliver${parts.length ? `: ${parts.join(', ')}` : ''}. Saved locally — try Send again later${blocked && failed && !held ? ` for the ${failed} that failed` : ''}${blocked && held ? ` for the ${failed + held} that did not go` : ''}.`,
    };
  }
  return {
    ok: true,
    message:
      `Sent to ${deposited} contact${deposited === 1 ? '' : 's'}` +
      (needsUpgrade ? `, ${upgrade(needsUpgrade)} (not sent)` : '') +
      (blocked ? `, ${blocked} blocked or removed (not sent)` : '') +
      (noKey ? `, ${noKey} skipped (no key yet)` : '') +
      (held ? `, ${held} not sent (retry)` : '') +
      (failed ? `, ${failed} failed (retry)` : '') +
      '.',
  };
}
