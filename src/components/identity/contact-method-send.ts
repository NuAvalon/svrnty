/**
 * CUR-1 — L1 contact-method SEND seam (UI → fleet).
 *
 * ⛔ Per-peer encrypt + mailbox deposit (`encryptContactUpdateTo`,
 * sign ContactUpdateEnvelope, relay deposit) live in the crypto layer. This module is the UI contract only.
 * Do NOT implement crypto here.
 */

import type { MethodKind } from './SovereignIdentityCard';

export type ContactMethodSendRequest = {
  kind: MethodKind;
  value: string;
  /** Fingerprints the user chose to notify this send. Not a constitutional ledger. */
  recipientFingerprints: string[];
};

export type ContactMethodSendResult =
  | { ok: true; status: 'stub-queued'; queued: number; message: string }
  // Real wire result (method-grow): the frontend sendFn calls the crypto layer's sendContactUpdate
  // (crypto stays in that module — NOT here) and maps its {deposited,skipped,failed} onto these counts
  // so the dialog can report "sent to N of M" honestly. status:'sent' ⇒ at least one deposit landed.
  | {
      ok: true;
      status: 'sent';
      deposited: number; // relay accepted (E2E-encrypted deposit landed)
      skipped: number; // recipient had no usable key — never sent to in a downgraded form
      failed: number; // POST failed (retryable — re-send is version-floor idempotent)
      /** Canonical people in this send's first n, when the production sender resolved duplicate contact rows. */
      owedPeople?: string[];
      /** Canonical people already accepted in the first batch. The live count needs the identities, not only a number, so a person who is later blocked or removed leaves both the numerator and the denominator. */
      owedAcceptedPeople?: string[];
      /** Canonical people still owed just after the first batch. */
      owedWaitingPeople?: string[];
      /** How many of those people counted in this send's first n. */
      owedTotal?: number;
      /** People still owed just after the first batch's answers (before the live row count takes over). */
      owedInitial?: number;
      /** The exact method/value this status belongs to, so the live count never reads another change's row. */
      owedMethod?: string;
      owedValue?: string;
      message: string;
    }
  | { ok: false; reason: 'empty-value' | 'no-recipients' | 'stub' | string; message: string };

export type ContactMethodSendFn = (
  req: ContactMethodSendRequest
) => Promise<ContactMethodSendResult>;

/**
 * Stub send — validates UI inputs and reports honestly that the wire is not live.
 * Replace body with the crypto encrypt+deposit when the seam is ready.
 */
export const sendContactMethodUpdate: ContactMethodSendFn = async (req) => {
  const value = req.value.trim();
  if (!value) {
    return {
      ok: false,
      reason: 'empty-value',
      message: 'Enter a value before sending an update.',
    };
  }
  if (!req.recipientFingerprints.length) {
    return {
      ok: false,
      reason: 'no-recipients',
      message: 'Pick at least one person who already has your card.',
    };
  }

  // Fleet seam placeholder — do not encrypt, sign, or deposit from UI code.
  // When live: write per-peer method_delivery awaiting-ack, then acked / undelivered.
  return {
    ok: true,
    status: 'stub-queued',
    queued: req.recipientFingerprints.length,
    message: `Prepared update for ${req.recipientFingerprints.length} peer(s) — wire send is not live yet. Local draft can still be saved.`,
  };
};

/** Map UI method kinds to wire allowlist fields (emails today; others need fleet grow). */
export function methodKindToWireField(kind: MethodKind): 'emails' | 'handles' | 'urls' {
  if (kind === 'email') return 'emails';
  if (kind === 'signal') return 'handles';
  return 'urls';
}

export function methodKindLabel(kind: MethodKind): string {
  if (kind === 'email') return 'Email';
  if (kind === 'signal') return 'Signal';
  return 'Site';
}
