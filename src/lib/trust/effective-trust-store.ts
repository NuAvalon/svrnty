// src/lib/trust/effective-trust-store.ts
//
// The wiring between the sealed store and the in-memory trust mirror (effective-trust.ts). It reads only the three sealed lists the decision needs (the owner's grants, who gave the
// owner a pass, who the owner issued a pass to) and the live latch of the people they all name (either side: my own Block or Remove, or a row saying they removed me), and never a contact row. Registered once,
// at module load, because the hook lists are append-only (the same shape as layout-memory-lock.ts):
//   - a write to any of the three lists, or to a latch (after it COMMITTED), drops the mirror at once and reloads it, so a person reads untrusted for the moment between, never trusted on stale facts;
//   - a lock, logout or identity switch clears every mirror.
// An unlock, and an identity switch while unlocked, loads the mirror for the owner who is now active (onSessionUnlock below); until it has run, everyone reads untrusted. Nothing else imports this
// file, so the app imports it at start (app/page.tsx): a registration that never ran left every reader reading untrusted for everyone.
import { isPeerLatchedAnySource, listIssuedGatePassPeers, listOutboundGatePassPeers, listTrustGrants, onSessionLock, onSessionUnlock, onTrustEvidenceChange } from '@/lib/identity/client-store';
import { clearTrustMirror, invalidateTrustMirror, loadTrustMirror, type TrustEvidenceReaders } from './effective-trust';

/**
 * Of `candidates`, the people who are latched. A latch that cannot be read (the pair id cannot be derived, the row cannot be opened) counts as LATCHED for that person: not knowing is
 * not "not latched". `isLatched` is a seam for the test; production asks the live latch.
 */
export async function latchedAmong(owner: string, candidates: readonly string[], isLatched: (owner: string, peer: string) => Promise<boolean> = isPeerLatchedAnySource): Promise<string[]> {
  const out: string[] = [];
  for (const peer of candidates) {
    let latched = true;
    try {
      latched = await isLatched(owner, peer);
    } catch {
      latched = true;
    }
    if (latched) out.push(peer);
  }
  return out;
}

const storeReaders: TrustEvidenceReaders = {
  grants: listTrustGrants,
  outbound: listOutboundGatePassPeers,
  issued: listIssuedGatePassPeers,
  latched: (owner, candidates) => latchedAmong(owner, candidates),
};

/** Read the three lists and publish them. True only when all three were read and nothing changed while they were being read; false means this owner reads untrusted. Never throws. */
export function refreshTrustMirror(ownerFingerprint: string): Promise<boolean> {
  return loadTrustMirror(ownerFingerprint, storeReaders);
}

// The owner the last unlock/switch notice named. The mirror is loaded for that owner only: a write for any other owner (one who was active a moment ago) invalidates but never loads.
let notifiedOwner: string | null = null;
onSessionLock(() => {
  notifiedOwner = null;
  clearTrustMirror();
});
onSessionUnlock((owner) => {
  notifiedOwner = owner;
  if (owner) void refreshTrustMirror(owner);
});
onTrustEvidenceChange((ownerFingerprint) => {
  invalidateTrustMirror(ownerFingerprint);
  if (ownerFingerprint === notifiedOwner) void refreshTrustMirror(ownerFingerprint);
});
