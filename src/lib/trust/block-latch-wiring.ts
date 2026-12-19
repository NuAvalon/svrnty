// src/lib/trust/block-latch-wiring.ts: the ONE module the screens call for Block, Unblock and Remove, so the contact book and the trust map cannot drift apart. It binds
// the injected orchestration in block-latch.ts to the real store, the real latch and the real suppression write. DARK: nothing here sends a request (blockLatchPortsFor writes the same
// LOCAL latch createBeaconWire writes while the wire is OFF; when the beacon client gets its first importer that moves to wire.client.removeAtTap, a go-live gate).
//
// It lives here and not in client-store.ts because block-suppression.ts already imports client-store: importing it back would be a cycle.
import { blockLatchPortsFor, recordRemovedContact, releaseAcceptedJoiner, removeContact } from '@/lib/identity/client-store';
import { applyBlockSuppression, type BlockSuppressionResult } from '@/lib/trust/block-suppression';
import { blockWithLatch, removeWithLatch, unblockKeepingLatch, type RemoveLatchResult } from '@/lib/trust/block-latch';

export { BlockUnfinishedError } from '@/lib/trust/block-latch';

/** Remove a contact: record the removal, set the latch, then delete, then drop their outbound pass (a keyless contact is simply deleted). The caller wraps this in withSafetyWrite; the result says whether the drop finished (no screen reads it yet: the unlock sweep is the guarantee). */
export function removeContactWithLatch(ownerFingerprint: string, contactId: string, durableId: string | null | undefined): Promise<RemoveLatchResult> {
  return removeWithLatch({
    durableId: durableId ?? '',
    ...blockLatchPortsFor(ownerFingerprint),
    recordRemoved: (id) => recordRemovedContact(ownerFingerprint, id),
    // The person also leaves every issued-code row in the SAME commit as the delete: nothing the user removed outlives the removal. A keyless contact has no fingerprint to release.
    removeContactRecord: () => removeContact(contactId, { releaseJoinerFp: durableId ?? undefined }),
  });
}

/**
 * Block or Unblock. `writeBlockFlag` is the screen's own flag write (it takes the safety locks). Block: latch, flag, then the AWAITED suppression write; `finished` is false when that write
 * did not finish, and the screen then throws BlockUnfinishedError AFTER it has refreshed. Unblock leaves the latch (a later Trust tap clears its own) and is `finished` as before.
 */
export async function setContactBlocked(
  ownerFingerprint: string,
  durableId: string | null | undefined,
  blocked: boolean,
  writeBlockFlag: () => Promise<void>,
): Promise<{ finished: boolean }> {
  const applySuppression = async (): Promise<BlockSuppressionResult> => {
    const r = await applyBlockSuppression(ownerFingerprint, durableId, blocked);
    // Block also takes the person off every issued-code row, idempotently. blockWithLatch needs this step to NEVER throw and to say whether it finished: a release that fails is 'unfinished' (the
    // screen already shows that and the user retries, the release being safe to repeat), never a thrown error and never silently skipped.
    if (blocked && durableId) {
      try {
        await releaseAcceptedJoiner(ownerFingerprint, durableId);
      } catch {
        return { wrote: r.wrote, outcome: 'skipped-error' };
      }
    }
    return r;
  };
  if (!blocked) {
    await unblockKeepingLatch({ writeBlockFlag, applySuppression });
    return { finished: true };
  }
  const r = await blockWithLatch({ peerDurableId: durableId, ...blockLatchPortsFor(ownerFingerprint), writeBlockFlag, applySuppression });
  return { finished: r.finished };
}
