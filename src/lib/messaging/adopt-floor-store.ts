// src/lib/messaging/adopt-floor-store.ts
// L-318a: the adopt floor as an encrypted row in the per-owner notes DB's 'settings' store (same rows API as reset-flag-store.ts; no schema bump).
// Reads THROW while the store is locked, so a caller can tell "locked" from "no floor".
import { getEncryptedSetting, updateEncryptedSetting } from './store';
import { adoptFloorKey, parseAdoptFloorRow, raisedFloor, type AdoptFloorRow } from './adopt-floor';
import { normalizeResetFp } from './reset-flag';

/** The stored floor for this contact (ISO), or undefined when there is none or the row fails validation. THROWS when the store is locked. */
export async function getAdoptFloor(peerFp: string): Promise<string | undefined> {
  const key = adoptFloorKey(peerFp);
  if (!key) return undefined;
  return parseAdoptFloorRow(await getEncryptedSetting<unknown>(key))?.sent_at;
}

/**
 * A session with this contact was just created or adopted from a first frame signed `sentAtIso`: raise the floor to it (never lower it).
 * Reads first, so an unchanged floor costs one read and no write. The write only lands on the row that was read, so a slower raise can never put an older time over a
 * newer one. THROWS on a locked store or a failed write. For an ordinary note the caller treats that as best effort (the note itself is stored and guards too); for a
 * restored phone's request, which is never stored, the floor is the ONLY guard, and the caller commits nothing.
 */
export async function raiseAdoptFloor(peerFp: string, sentAtIso: string): Promise<boolean> {
  const fp = normalizeResetFp(peerFp);
  const key = adoptFloorKey(peerFp);
  if (!fp || !key) return false;
  return updateEncryptedSetting<AdoptFloorRow>(key, (cur) => {
    const next = raisedFloor(parseAdoptFloorRow(cur)?.sent_at, sentAtIso, Date.now()); // a row that can't be read counts as none, as before
    return next === null ? null : { fp, sent_at: next };
  });
}
