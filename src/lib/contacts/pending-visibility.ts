// STUB — the three gate-screen calls of the visibility-switch slice (Autobots spec v8.2a).
// The screens build against these signatures now; the fleet replaces this file's bodies with the
// real implementations and the signatures stay. Stub behaviour is honest but minimal:
//   • recordPendingVisibility / pendingVisibilityFor use a device-local map (localStorage), keyed by
//     the peer's canonical fingerprint, with the spec's 30-day expiry. A saved 'off' or 'on' survives
//     reloads and becomes the gate screen's starting value; nothing older than TTL_DAYS reads.
//   • Existing-contact rule (v8.2): the calls only ever make a contact MORE private — choosing off
//     applies at once; choosing on leaves the stored value alone. The stub honours that on both
//     writes; a failed apply rejects loudly rather than pretending the value stored.
//   • admitWithVisibility creates the contact via admitGateArrival carrying the Admit sheet's
//     fields (name/tags/notes/verify), then applies the switch bit per the rule above — two writes
//     here because the real atomic write is fleet-side; the screen still makes ONE call.
import type { GateArrival } from '@/lib/identity/client-store';
import { getActiveFingerprint, getContactByFingerprint, updateContactIf, type ContactRecord } from '@/lib/identity/client-store';
import { admitGateArrival, type AdmitOptions } from '@/lib/trust/grow-gate';
import { applyVisibility } from './contact-visibility';

export type PendingVisibility = 'on' | 'off' | 'none';

const TTL_DAYS = 30;
const KEY_PREFIX = 'svrnty_pending_visibility:';
const CANONICAL_FP = /^[0-9a-f]{64}$/;

interface PendingRow {
  v: 'on' | 'off';
  at: number;
}

const store = (): Storage | null => (typeof window === 'undefined' ? null : window.localStorage);

/** The object the screen already holds (arrival, ceremony peer) — only its canonical fingerprint keys the row. */
const fpOf = (x: unknown): string | null => {
  if (typeof x !== 'object' || x === null) return null;
  const fp = (x as { fingerprint?: unknown }).fingerprint;
  return typeof fp === 'string' && CANONICAL_FP.test(fp) ? fp : null;
};

/** Apply the only-more-private rule to an existing contact: off writes private at once; on leaves
 *  the stored value alone. Throws when the write does not apply. */
const applyOnlyMorePrivate = async (contactId: string, visible: boolean): Promise<void> => {
  if (visible) return; // never reopen: 'on' leaves the stored value as it is
  const applied = await updateContactIf(contactId, (existing) => {
    const md = applyVisibility((existing as ContactRecord).metadata, false);
    return { metadata: md };
  });
  if (!applied.applied) throw new Error('pending-visibility: switch write did not apply');
};

/** Screen 3 STUB: save the joiner's choice, on or off, before Confirm runs. Pass the ceremony object
 *  the screen already has — never a name or id built here. When the person already is a contact the
 *  only-more-private rule applies on top of the pending row. Rejects when the ceremony carries no
 *  canonical fingerprint or the write fails. */
export async function recordPendingVisibility(ceremony: unknown, visible: boolean): Promise<void> {
  const fp = fpOf(ceremony);
  if (!fp) throw new Error('pending-visibility: no canonical fingerprint');
  const s = store();
  if (!s) throw new Error('pending-visibility: no device store');
  const row: PendingRow = { v: visible ? 'on' : 'off', at: Date.now() };
  s.setItem(KEY_PREFIX + fp, JSON.stringify(row));
  const ownerFp = await getActiveFingerprint();
  const existing = ownerFp ? await getContactByFingerprint(ownerFp, fp) : null;
  if (existing) await applyOnlyMorePrivate(existing.id, visible);
}

/** Screen 2 STUB: the switch's starting value for an arrival. 'none' = nothing saved (or expired). */
export async function pendingVisibilityFor(arrival: unknown): Promise<PendingVisibility> {
  const fp = fpOf(arrival);
  if (!fp) return 'none';
  const s = store();
  if (!s) return 'none';
  const raw = s.getItem(KEY_PREFIX + fp);
  if (!raw) return 'none';
  try {
    const row = JSON.parse(raw) as PendingRow;
    if ((row.v !== 'on' && row.v !== 'off') || typeof row.at !== 'number') return 'none';
    if (Date.now() - row.at > TTL_DAYS * 24 * 3600 * 1000) {
      s.removeItem(KEY_PREFIX + fp);
      return 'none';
    }
    return row.v;
  } catch {
    return 'none';
  }
}

/** Screen 2 STUB: create the contact (carrying the Admit sheet's fields) and save the switch in one
 *  call — the screen calls this INSTEAD of Admit followed by setVisible. The real implementation
 *  makes the write atomic; here the apply follows the create and a failed apply rejects loudly. */
export async function admitWithVisibility(arrival: GateArrival, visible: boolean, fields: AdmitOptions): Promise<void> {
  const ownerFp = await getActiveFingerprint();
  if (!ownerFp) throw new Error('pending-visibility: no active identity');
  const existed = !!(await getContactByFingerprint(ownerFp, arrival.fingerprint));
  const record = await admitGateArrival(ownerFp, arrival, fields);
  if (existed) {
    await applyOnlyMorePrivate(record.id, visible);
    return;
  }
  const applied = await updateContactIf(record.id, (existing) => {
    const md = applyVisibility((existing as ContactRecord).metadata, visible);
    return { metadata: md };
  });
  if (!applied.applied) throw new Error('pending-visibility: switch write did not apply');
}
