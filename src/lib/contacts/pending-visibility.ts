// STUB — the three gate-screen calls of the visibility-switch slice (Autobots spec v8.1).
// The screens build against these signatures now; the fleet replaces this file's bodies with the
// real implementations and the signatures stay. Stub behaviour is honest but minimal:
//   • recordPendingVisibility / pendingVisibilityFor use a device-local map (localStorage), keyed by
//     the peer's canonical fingerprint, with the spec's 30-day expiry. A saved 'off' or 'on' survives
//     reloads and becomes the gate screen's starting value; nothing older than TTL_DAYS reads.
//   • admitWithVisibility creates the contact via admitGateArrival and then applies the switch bit —
//     two writes here because the real atomic write is fleet-side. The screen still makes ONE call;
//     if the apply fails after the create, the stub rejects loudly rather than silently leaving the
//     default behind.
import type { GateArrival } from '@/lib/identity/client-store';
import { getActiveFingerprint, updateContactIf, type ContactRecord } from '@/lib/identity/client-store';
import { admitGateArrival } from '@/lib/trust/grow-gate';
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

/** Screen 3 STUB: save the joiner's choice, on or off, before Confirm runs. Pass the ceremony object
 *  the screen already has — never a name or id built for the purpose. Rejects when the ceremony
 *  carries no canonical fingerprint or the local write fails. */
export async function recordPendingVisibility(ceremony: unknown, visible: boolean): Promise<void> {
  const fp = fpOf(ceremony);
  if (!fp) throw new Error('pending-visibility: no canonical fingerprint');
  const s = store();
  if (!s) throw new Error('pending-visibility: no device store');
  const row: PendingRow = { v: visible ? 'on' : 'off', at: Date.now() };
  s.setItem(KEY_PREFIX + fp, JSON.stringify(row));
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

/** Screen 2 STUB: create the contact and save the switch in one call — the screen calls this INSTEAD
 *  of Admit followed by setVisible. The real implementation makes the write atomic; here the apply
 *  follows the create and a failed apply rejects loudly. */
export async function admitWithVisibility(arrival: GateArrival, visible: boolean): Promise<void> {
  const ownerFp = await getActiveFingerprint();
  if (!ownerFp) throw new Error('pending-visibility: no active identity');
  const record = await admitGateArrival(ownerFp, arrival, {});
  const applied = await updateContactIf(record.id, (existing) => {
    const md = applyVisibility((existing as ContactRecord).metadata, visible);
    return { metadata: md };
  });
  if (!applied.applied) throw new Error('pending-visibility: switch write did not apply');
}
