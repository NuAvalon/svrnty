// src/lib/trust/block-latch-wiring.ts: the ONE module the screens call for Block, Unblock and Remove, so the contact book and the trust map cannot drift apart. It binds
// the injected orchestration in block-latch.ts to the real store, the real latch and the real suppression write. DARK: nothing here sends a request (blockLatchPortsFor writes the same
// LOCAL latch createBeaconWire writes while the wire is OFF; when the beacon client gets its first importer that moves to wire.client.removeAtTap, a go-live gate).
//
// It lives here and not in client-store.ts because block-suppression.ts already imports client-store: importing it back would be a cycle.
import { AtRestUnreadableError, blockedLeavesGateRows, blockLatchPortsFor, clearKnowViewerGoneSoon, deleteMeetAnswerWaitingForGiver, fireTrustEvidenceChange, getAllContacts, getContact, getContactByFingerprint, personSetsLeaveRows, recordRemovedContact, releaseAcceptedJoiner, removeContact, unblockPerson, updateContactIfWithin } from '@/lib/identity/client-store';
import { derivedIdOfStoredRow } from '@/lib/trust/admit-person';
import { blockPatch } from '@/lib/contacts/metadata-patches';
import { applyBlockSuppression, type BlockSuppressionResult } from '@/lib/trust/block-suppression';
import { blockWithLatch, removeWithLatch, unblockKeepingLatch, type RemoveLatchResult } from '@/lib/trust/block-latch';

import type { UnblockEnd } from '@/lib/trust/block-list-error';
import { blockedEntriesOf } from '@/lib/trust/admit-person';
import { canonicalPersonId } from '@/lib/trust/person-id';
import { withSafetyWrite } from '@/lib/contacts/safety-write';

export { BlockUnfinishedError } from '@/lib/trust/block-latch';

/** A Block/Remove also ends every meeting answer waiting for that giver. Never let this local cleanup make the Block or Remove itself fail. */
async function endMeetingAnswersFor(ownerFingerprint: string, person: string | null | undefined): Promise<void> {
  if (!person) return;
  const canonical = canonicalPersonId(person) ?? person;
  try {
    await deleteMeetAnswerWaitingForGiver(ownerFingerprint, canonical);
  } catch {
    // The retry path reads the book again before it posts, so a cleanup failure cannot make a blocked or removed giver receive an answer.
  }
}

/** Remove a contact: record the removal, set the latch, then delete, then drop their outbound pass (a keyless contact is simply deleted). The caller wraps this in withSafetyWrite; the result says whether the drop finished (no screen reads it yet: the unlock sweep is the guarantee). */
export async function removeContactWithLatch(ownerFingerprint: string, contactId: string, durableId: string | null | undefined): Promise<RemoveLatchResult> {
  // The PERSON comes from the row's KEYS, as a Block's does, so a row saved as a short prefix or in another spelling still latches and loses the person's set; the
  // saved string is the fallback when the keys can't be read (a keyless contact: simply deleted).
  const row = await getContact(contactId, ownerFingerprint);
  const person = (row ? await derivedIdOfStoredRow(row) : null) ?? durableId ?? null;
  let inviteDeferred = false;
  const result = await removeWithLatch({
    durableId: person ?? '',
    ...blockLatchPortsFor(ownerFingerprint),
    recordRemoved: (id) => recordRemovedContact(ownerFingerprint, id),
    // The person also leaves every issued-code row in the SAME commit as the delete: nothing the user removed outlives the removal. A keyless contact has no fingerprint to release.
    // M4: their whole set (both passes, K, a waiting or leaving set) leaves in that same commit too (personSetsLeaveRows).
    removeContactRecord: async () => { inviteDeferred = (await removeContact(contactId, { releaseJoinerFp: durableId ?? undefined, personSetsOf: person ?? undefined })).inviteDeferred; },
  });
  await endMeetingAnswersFor(ownerFingerprint, person);
  return inviteDeferred ? { ...result, inviteDeferred: true } : result;
}

/**
 * The Block's FLAG write, with the person's whole set in the SAME commit: the flag, both passes, K and a waiting or leaving set land together or not at
 * all, so a stale K can never meet a pass issued after an Unblock. Whoever waits at the Gate leaves it in that commit too. A keyless contact has no set: the flag alone. The screens pass this as `writeBlockFlag` (inside their safety write).
 */
export async function blockContactWithSets(ownerFingerprint: string, contactId: string, durableId: string | null | undefined): Promise<void> {
  let setsWrote = false; // the attempt that commits says whether the person's sealed lists changed; the trust-evidence mirror hears of it after the commit
  let counted = false; // its own flag: a person with none of the records still moved the viewer counter
  await updateContactIfWithin(contactId, (fresh) => blockPatch(fresh, true), async (snap) => {
    const sets = await personSetsLeaveRows(ownerFingerprint, durableId ?? '', undefined, snap);
    setsWrote = sets.took;
    counted = sets.counted;
    const gate = await blockedLeavesGateRows(ownerFingerprint, durableId ?? '', snap);
    return { expects: [...sets.expects, ...gate.expects], ops: [...sets.ops, ...gate.ops] };
  });
  let person = durableId ?? null;
  try {
    const row = await getContact(contactId, ownerFingerprint);
    person = (row ? await derivedIdOfStoredRow(row) : null) ?? durableId ?? null;
  } catch {
    // The cleanup is best-effort; the retry path's fresh book read is the guarantee.
  }
  await endMeetingAnswersFor(ownerFingerprint, person);
  if (setsWrote) fireTrustEvidenceChange(ownerFingerprint);
  if (counted) clearKnowViewerGoneSoon(ownerFingerprint);
}

/**
 * Block or Unblock. `writeBlockFlag` is the screen's own flag write (it takes the safety locks). Block: latch, flag, then the AWAITED suppression write; `finished` is false when that write
 * did not finish, and the screen then throws BlockUnfinishedError AFTER it has refreshed. Unblock: the list first, then the flag; it leaves the latch (a later Trust tap clears its own). `unblock` says how it
 * ended, and the screen throws UnblockUnfinishedError for anything but 'done', also AFTER it has refreshed.
 */
export async function setContactBlocked(
  ownerFingerprint: string,
  durableId: string | null | undefined,
  blocked: boolean,
  writeBlockFlag: () => Promise<void>,
): Promise<{ finished: boolean; inviteDeferred?: boolean; unblock?: UnblockEnd }> {
  let inviteDeferred = false;
  const applySuppression = async (): Promise<BlockSuppressionResult> => {
    const r = await applyBlockSuppression(ownerFingerprint, durableId, blocked);
    // Block also takes the person off every issued-code row, idempotently. blockWithLatch needs this step to NEVER throw and to say whether it finished: a release that fails is 'unfinished' (the
    // screen already shows that and the user retries, the release being safe to repeat), never a thrown error and never silently skipped.
    if (blocked && durableId) {
      try {
        await releaseAcceptedJoiner(ownerFingerprint, durableId, true);
      } catch (e) {
        // Row-local containment (#828): an unopenable issued-code row cannot be rewritten, but the Block's latch, flag and suppression
        // are already durable and the blocked contact staying in the book closes the Gate retry path. Defer only this row's release;
        // the unlock repair retries it when the row opens. Other store faults still make the Block honestly unfinished.
        if (e instanceof AtRestUnreadableError) { inviteDeferred = true; return r; }
        return { wrote: r.wrote, outcome: 'skipped-error' };
      }
    }
    return r;
  };
  if (!blocked) {
    const { end } = await unblockKeepingLatch({ writeBlockFlag, applySuppression });
    return { finished: end === 'done', unblock: end };
  }
  const r = await blockWithLatch({ peerDurableId: durableId, ...blockLatchPortsFor(ownerFingerprint), writeBlockFlag, applySuppression });
  return { finished: r.finished, ...(inviteDeferred ? { inviteDeferred: true } : {}) };
}

/**
 * The Unblock beside a refused add or Accept: for a person, not for a row on the screen. If an entry of theirs carries the flag, this is the ordinary Unblock of that entry. If only the list names them
 * (blocked, then removed), taking them off the list is all there is to do. The add is not told anything: it asks the list again when the owner taps it.
 * `inContacts`: they have an entry, so after a finished Unblock there is nothing left to add.
 * 'other-entry': an old entry that names somebody else as well keeps them out. Nothing is written: its Unblock would open that other person, so it belongs on the contact screen, where the owner sees whose it is.
 */
export async function unblockBeforeAdding(ownerFingerprint: string, person: string): Promise<{ end: UnblockEnd | 'other-entry'; inContacts: boolean }> {
  const { own: entry, others } = await blockedEntriesOf(await getAllContacts(ownerFingerprint), canonicalPersonId(person) ?? person);
  if (others) return { end: 'other-entry', inContacts: false };
  const { unblock } = await setContactBlocked(ownerFingerprint, person, false, async () => { if (entry) await withSafetyWrite(entry.id, () => unblockPerson(ownerFingerprint, entry.id)); });
  return { end: unblock ?? 'unchanged', inContacts: (await getContactByFingerprint(ownerFingerprint, person)) != null };
}
