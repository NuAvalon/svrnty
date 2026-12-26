// src/lib/trust/unblock-before-adding.ts: what the notice beside a refused add shows after the owner tapped Unblock. Shared by the two add dialogs and the invite screen.
import { ADD_BLOCK_COPY, unblockUnfinishedMessage, UnblockUnfinishedError, type UnblockEnd } from '@/lib/trust/block-list-error';

/** `done` is the screen's own line for a finished Unblock; somebody who is still in the contacts has nothing left to add. The next line, and whether Unblock is still offered: a write that didn't land can be tapped again; a list that doesn't open can't be helped by another tap. */
export function afterUnblock({ end, inContacts }: { end: UnblockEnd | 'other-entry'; inContacts: boolean }, done: string): { line: string; offer: boolean } {
  if (end === 'done') return { line: inContacts ? ADD_BLOCK_COPY.unblockedAlreadyHere : done, offer: false };
  if (end === 'other-entry') return { line: ADD_BLOCK_COPY.otherEntry, offer: false };
  return { line: unblockUnfinishedMessage(new UnblockUnfinishedError(end))!, offer: end !== 'unchecked' };
}
