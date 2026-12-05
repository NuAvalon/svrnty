// src/lib/trust/effective-trust-store.ts
//
// The wiring between the sealed store and the in-memory trust mirror (effective-trust.ts). It reads only the three sealed lists the decision needs (the owner's grants, who gave the
// owner a pass, who the owner issued a pass to) and never a contact row. Registered once, at module load, because the hook lists are append-only (the same shape as layout-memory-lock.ts):
//   - a write to any of the three lists (after it COMMITTED) drops the mirror at once and reloads it, so a person reads untrusted for the moment between, never trusted on stale facts;
//   - a lock, logout or identity switch clears every mirror.
// Whoever shows or uses trust calls refreshTrustMirror(owner) after unlock; until it has run, everyone reads untrusted.
import { listIssuedGatePassPeers, listOutboundGatePassPeers, listTrustGrants, onSessionLock, onTrustEvidenceChange } from '@/lib/identity/client-store';
import { clearTrustMirror, invalidateTrustMirror, loadTrustMirror, type TrustEvidenceReaders } from './effective-trust';

const storeReaders: TrustEvidenceReaders = {
  grants: listTrustGrants,
  outbound: listOutboundGatePassPeers,
  issued: listIssuedGatePassPeers,
};

/** Read the three lists and publish them. True only when all three were read and nothing changed while they were being read; false means this owner reads untrusted. Never throws. */
export function refreshTrustMirror(ownerFingerprint: string): Promise<boolean> {
  return loadTrustMirror(ownerFingerprint, storeReaders);
}

onSessionLock(clearTrustMirror);
onTrustEvidenceChange((ownerFingerprint) => {
  invalidateTrustMirror(ownerFingerprint);
  void refreshTrustMirror(ownerFingerprint);
});
